//! The OneUptime HTTP API, called the way the official mobile app does it:
//! bearer access tokens, renewed with a refresh token.

use anyhow::{anyhow, bail, Result};
use reqwest::{Client, StatusCode};
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Debug)]
pub enum AuthError {
    /// The session is gone (refresh refused): the user has to sign in again.
    SignedOut,
    Other(anyhow::Error),
}

impl From<anyhow::Error> for AuthError {
    fn from(e: anyhow::Error) -> Self {
        AuthError::Other(e)
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthError::SignedOut => write!(f, "Your OneUptime session has ended. Sign in again."),
            AuthError::Other(e) => write!(f, "{e}"),
        }
    }
}

#[derive(Clone)]
pub struct Tokens {
    pub access: String,
    pub refresh: String,
}

#[derive(Serialize, Clone)]
pub struct TwoFactorMethod {
    pub id: String,
    pub name: String,
}

pub enum LoginOutcome {
    /// Signed in. The `Set-Cookie` headers are the dashboard's session cookies.
    Session(Tokens, Vec<String>),
    TwoFactor(Vec<TwoFactorMethod>),
}

#[derive(Serialize, Clone)]
pub struct Project {
    pub id: String,
    pub name: String,
}

pub fn http() -> Client {
    Client::builder()
        .user_agent(concat!("oneuptime-notifier/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .expect("HTTP client")
}

/// The `message` of an error answer, or the status.
async fn failure(res: reqwest::Response) -> anyhow::Error {
    let status = res.status();
    let text = res.text().await.unwrap_or_default();
    let message = serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(str::to_owned))
        .unwrap_or_else(|| format!("OneUptime answered {status}"));
    anyhow!(message)
}

/// An ObjectID arrives either as a string or as {"_type":"ObjectID","value":"..."}.
fn id_of(v: &Value) -> Option<String> {
    v.as_str()
        .map(str::to_owned)
        .or_else(|| v.get("value").and_then(|x| x.as_str()).map(str::to_owned))
}

fn credentials(email: &str, password: &str) -> Value {
    json!({
        "email": { "_type": "Email", "value": email },
        "password": { "_type": "HashedString", "value": password },
    })
}

fn tokens_in(misc: &Value) -> Option<Tokens> {
    let access = misc.get("accessToken")?.as_str()?.to_owned();
    let refresh = misc.get("refreshToken")?.as_str()?.to_owned();
    (!access.is_empty() && !refresh.is_empty()).then_some(Tokens { access, refresh })
}

fn set_cookies(res: &reqwest::Response) -> Vec<String> {
    res.headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect()
}

async fn identity(http: &Client, server: &str, route: &str, data: Value) -> Result<(Value, Vec<String>)> {
    let res = http
        .post(format!("{server}/identity/{route}"))
        .json(&json!({ "data": data }))
        .send()
        .await?;
    if !res.status().is_success() {
        return Err(failure(res).await);
    }
    let cookies = set_cookies(&res);
    Ok((res.json().await?, cookies))
}

pub async fn login(http: &Client, server: &str, email: &str, password: &str) -> Result<LoginOutcome> {
    let (answer, cookies) = identity(http, server, "login", credentials(email, password)).await?;
    let misc = answer.get("_miscData").cloned().unwrap_or(Value::Null);
    if let Some(tokens) = tokens_in(&misc) {
        return Ok(LoginOutcome::Session(tokens, cookies));
    }
    if misc.get("twoFactorEnrolmentRequired").and_then(|v| v.as_bool()) == Some(true) {
        bail!("Your project requires two-factor authentication. Set it up in the OneUptime dashboard first, then sign in here.");
    }
    let methods: Vec<TwoFactorMethod> = misc
        .get("totpAuthList")
        .and_then(|l| l.as_array())
        .map(|l| {
            l.iter()
                .filter_map(|m| {
                    Some(TwoFactorMethod {
                        id: id_of(m.get("_id")?)?,
                        name: m.get("name").and_then(|n| n.as_str()).unwrap_or("Authenticator").to_owned(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let has_passkeys = misc.get("webAuthnList").and_then(|l| l.as_array()).is_some_and(|l| !l.is_empty());
    if !methods.is_empty() || has_passkeys {
        // Passkeys need a browser; an authenticator code or a backup code works here.
        return Ok(LoginOutcome::TwoFactor(methods));
    }
    bail!("OneUptime did not start a session. Check the server address.")
}

pub async fn verify_totp(http: &Client, server: &str, email: &str, password: &str, method_id: &str, code: &str) -> Result<(Tokens, Vec<String>)> {
    let mut data = credentials(email, password);
    data["code"] = json!(code);
    data["twoFactorAuthId"] = json!(method_id);
    let (answer, cookies) = identity(http, server, "verify-totp-auth", data).await?;
    let tokens = answer.get("_miscData").and_then(tokens_in).ok_or_else(|| anyhow!("The code was accepted but no session came back."))?;
    Ok((tokens, cookies))
}

pub async fn verify_backup_code(http: &Client, server: &str, email: &str, password: &str, code: &str) -> Result<(Tokens, Vec<String>)> {
    let mut data = credentials(email, password);
    data["backupCode"] = json!(code);
    let (answer, cookies) = identity(http, server, "verify-backup-code", data).await?;
    let tokens = answer.get("_miscData").and_then(tokens_in).ok_or_else(|| anyhow!("The code was accepted but no session came back."))?;
    Ok((tokens, cookies))
}

/// Renew the session. `Ok(None)` means the server refused: signed out.
/// Also returns the dashboard cookies the server set for the renewed session.
pub async fn refresh(http: &Client, server: &str, refresh_token: &str) -> Result<Option<(Tokens, Vec<String>)>> {
    let res = http
        .post(format!("{server}/identity/refresh-token"))
        .json(&json!({ "refreshToken": refresh_token }))
        .send()
        .await?;
    if matches!(res.status(), StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::BAD_REQUEST) {
        return Ok(None);
    }
    if !res.status().is_success() {
        return Err(failure(res).await);
    }
    let cookies = set_cookies(&res);
    let answer: Value = res.json().await?;
    Ok(tokens_in(&answer).or_else(|| answer.get("_miscData").and_then(tokens_in)).map(|t| (t, cookies)))
}

/// The server's VAPID public key, which the dashboard reads from env.js.
pub async fn vapid_key(http: &Client, server: &str) -> Result<String> {
    let js = http.get(format!("{server}/dashboard/env.js")).send().await?.error_for_status()?.text().await?;
    let marker = "\"VAPID_PUBLIC_KEY\":\"";
    let start = js.find(marker).ok_or_else(|| anyhow!("The server does not publish a push key."))? + marker.len();
    let key = &js[start..start + js[start..].find('"').unwrap_or(0)];
    if key.is_empty() {
        bail!("Push notifications are not set up on this OneUptime server.");
    }
    Ok(key.to_owned())
}

/// One authenticated POST to `/api{path}`. The caller renews and retries on `SignedOut`.
pub async fn post(http: &Client, server: &str, access: &str, path: &str, body: Value, multi_tenant: bool) -> std::result::Result<Value, AuthError> {
    let mut req = http.post(format!("{server}/api{path}")).bearer_auth(access).json(&body);
    if multi_tenant {
        req = req.header("is-multi-tenant-query", "true");
    }
    let res = req.send().await.map_err(|e| AuthError::Other(e.into()))?;
    if res.status() == StatusCode::UNAUTHORIZED {
        return Err(AuthError::SignedOut);
    }
    if !res.status().is_success() {
        return Err(AuthError::Other(failure(res).await));
    }
    let text = res.text().await.map_err(|e| AuthError::Other(e.into()))?;
    Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
}

pub fn projects_of(answer: &Value) -> Vec<Project> {
    answer
        .get("data")
        .and_then(|d| d.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|p| {
                    Some(Project {
                        id: id_of(p.get("_id")?)?,
                        name: p.get("name").and_then(|n| n.as_str()).unwrap_or("Project").to_owned(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}
