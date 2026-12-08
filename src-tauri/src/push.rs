//! A Web Push receiver speaking Mozilla's push service WebSocket protocol
//! (the one Firefox uses). It gives the app a push endpoint on
//! updates.push.services.mozilla.com, which OneUptime accepts for "web"
//! devices, and delivers the encrypted messages sent to it.

use anyhow::{anyhow, bail, Result};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

const PUSH_SERVICE: &str = "wss://push.services.mozilla.com/";
const PING_EVERY: Duration = Duration::from_secs(240);
/// No frame at all for this long (pings are answered) means the link is dead,
/// as it is after a suspend.
const SILENCE_LIMIT: Duration = Duration::from_secs(300);

/// What the receiver needs to resume where it left off.
#[derive(Clone, Default)]
pub struct Session {
    pub uaid: Option<String>,
    pub channel_id: Option<String>,
    pub endpoint: Option<String>,
}

pub enum Event {
    Connected,
    Disconnected(String),
    /// The push service handed out a (new) endpoint. Persist `session`.
    Subscribed { session: Session, previous_endpoint: Option<String> },
    /// The push service replaced the user agent id but the channel is the same. Persist.
    SessionChanged(Session),
    /// An encrypted message body (aes128gcm), still to be decrypted.
    Message(Vec<u8>),
}

pub async fn run(mut session: Session, vapid_key: String, events: mpsc::UnboundedSender<Event>) {
    let mut backoff = Duration::from_secs(2);
    loop {
        let started = std::time::Instant::now();
        let reason = match connect_once(&mut session, &vapid_key, &events).await {
            Ok(()) => "connection closed".to_owned(),
            Err(e) => e.to_string(),
        };
        if events.send(Event::Disconnected(reason)).is_err() {
            return; // the app is shutting the receiver down
        }
        if started.elapsed() > Duration::from_secs(60) {
            backoff = Duration::from_secs(2);
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(120));
    }
}

async fn connect_once(session: &mut Session, vapid_key: &str, events: &mpsc::UnboundedSender<Event>) -> Result<()> {
    let (ws, _) = tokio::time::timeout(Duration::from_secs(20), tokio_tungstenite::connect_async(PUSH_SERVICE))
        .await
        .map_err(|_| anyhow!("timed out connecting to the push service"))??;
    let (mut tx, mut rx) = ws.split();

    let hello = json!({
        "messageType": "hello",
        "use_webpush": true,
        "uaid": session.uaid.clone().unwrap_or_default(),
        "broadcasts": {},
    });
    tx.send(Message::Text(hello.to_string().into())).await?;

    let mut ping = tokio::time::interval(PING_EVERY);
    ping.tick().await;
    let mut last_frame = tokio::time::Instant::now();

    loop {
        tokio::select! {
            frame = tokio::time::timeout_at(last_frame + SILENCE_LIMIT, rx.next()) => {
                let frame = match frame {
                    Err(_) => bail!("the push service went silent"),
                    Ok(None) => return Ok(()),
                    Ok(Some(frame)) => frame?,
                };
                last_frame = tokio::time::Instant::now();
                let text = match frame {
                    Message::Text(t) => t.to_string(),
                    Message::Close(_) => return Ok(()),
                    _ => continue,
                };
                let msg: Value = match serde_json::from_str(&text) { Ok(v) => v, Err(_) => continue };
                match msg.get("messageType").and_then(|m| m.as_str()) {
                    Some("hello") => {
                        if msg.get("status").and_then(|s| s.as_u64()) != Some(200) {
                            bail!("the push service refused the hello: {text}");
                        }
                        let uaid = msg.get("uaid").and_then(|u| u.as_str()).map(str::to_owned);
                        if uaid != session.uaid {
                            // A new user agent id: channels registered under the old one are gone.
                            let had_uaid = session.uaid.is_some();
                            session.uaid = uaid;
                            if had_uaid {
                                session.channel_id = None;
                            }
                            let _ = events.send(Event::SessionChanged(session.clone()));
                        }
                        let _ = events.send(Event::Connected);
                        if session.channel_id.is_none() || session.endpoint.is_none() {
                            let channel_id = uuid::Uuid::new_v4().to_string();
                            session.channel_id = Some(channel_id.clone());
                            let register = json!({ "messageType": "register", "channelID": channel_id, "key": vapid_key });
                            tx.send(Message::Text(register.to_string().into())).await?;
                        }
                    }
                    Some("register") => {
                        let status = msg.get("status").and_then(|s| s.as_u64()).unwrap_or(0);
                        let endpoint = msg.get("pushEndpoint").and_then(|e| e.as_str());
                        match (status, endpoint) {
                            (200, Some(endpoint)) => {
                                let previous = session.endpoint.replace(endpoint.to_owned());
                                let _ = events.send(Event::Subscribed { session: session.clone(), previous_endpoint: previous });
                            }
                            _ => bail!("the push service refused the subscription: {text}"),
                        }
                    }
                    Some("notification") => {
                        let channel_id = msg.get("channelID").cloned().unwrap_or(Value::Null);
                        let version = msg.get("version").cloned().unwrap_or(Value::Null);
                        let ack = json!({ "messageType": "ack", "updates": [{ "channelID": channel_id, "version": version }] });
                        tx.send(Message::Text(ack.to_string().into())).await?;
                        if let Some(data) = msg.get("data").and_then(|d| d.as_str()) {
                            use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
                            if let Ok(body) = B64.decode(data.trim_end_matches('=')) {
                                let _ = events.send(Event::Message(body));
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ = ping.tick() => {
                tx.send(Message::Text("{}".to_owned().into())).await?;
            }
        }
    }
}
