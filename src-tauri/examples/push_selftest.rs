//! Registers with the push service, writes the subscription JSON to the file
//! named by the second argument, waits for one push and prints it decrypted.
use oneuptime_notifier::{ece, push, store::Secrets};

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let vapid = args.next().expect("VAPID public key");
    let out = args.next().expect("subscription output file");
    let mut secrets = Secrets::default();
    let (key, auth) = secrets.push_keys();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(push::run(push::Session::default(), vapid, tx));
    let deadline = tokio::time::sleep(std::time::Duration::from_secs(60));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => { eprintln!("timed out"); std::process::exit(1) }
            Some(ev) = rx.recv() => match ev {
                push::Event::Connected => eprintln!("connected"),
                push::Event::Disconnected(r) => eprintln!("disconnected: {r}"),
                push::Event::SessionChanged(_) => {}
                push::Event::Subscribed { session, .. } => {
                    let token = secrets.device_token(session.endpoint.as_deref().unwrap());
                    std::fs::write(&out, &token).unwrap();
                    eprintln!("subscribed");
                }
                push::Event::Message(body) => {
                    let plain = ece::decrypt(&body, &key, &auth).expect("decrypt");
                    println!("DECRYPTED: {}", String::from_utf8_lossy(&plain));
                    return;
                }
            }
        }
    }
}
