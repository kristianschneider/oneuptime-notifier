//! What the app keeps between runs: settings in a JSON file, secrets in the
//! desktop keyring (GNOME Keyring through the Secret Service), with a private
//! file as the fallback when no keyring is running.

use anyhow::Result;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use p256::{elliptic_curve::sec1::ToEncodedPoint, SecretKey};
use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf};

const KEYRING_USER: &str = "secrets";

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Device {
    pub project_id: String,
    pub project_name: String,
    pub device_id: String,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Config {
    pub server_url: String,
    pub email: Option<String>,
    /// The server's VAPID public key the push channel was registered with.
    pub vapid_key: Option<String>,
    /// Mozilla push service user agent id and channel.
    pub uaid: Option<String>,
    pub channel_id: Option<String>,
    pub endpoint: Option<String>,
    pub devices: Vec<Device>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Secrets {
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    /// P-256 private key (32 bytes, base64url) that push messages are encrypted to.
    pub push_private_key: Option<String>,
    /// Web Push auth secret (16 bytes, base64url).
    pub push_auth: Option<String>,
}

impl Secrets {
    /// The push keys, made on first use.
    pub fn push_keys(&mut self) -> (SecretKey, Vec<u8>) {
        let key = self
            .push_private_key
            .as_ref()
            .and_then(|k| B64.decode(k).ok())
            .and_then(|k| SecretKey::from_slice(&k).ok());
        let auth = self.push_auth.as_ref().and_then(|a| B64.decode(a).ok()).filter(|a| a.len() == 16);
        match (key, auth) {
            (Some(key), Some(auth)) => (key, auth),
            _ => {
                let key = SecretKey::random(&mut rand::rngs::OsRng);
                let auth: [u8; 16] = rand::random();
                self.push_private_key = Some(B64.encode(key.to_bytes()));
                self.push_auth = Some(B64.encode(auth));
                (key, auth.to_vec())
            }
        }
    }

    /// The PushSubscription JSON a browser would send for this endpoint.
    pub fn device_token(&mut self, endpoint: &str) -> String {
        let (key, auth) = self.push_keys();
        let p256dh = B64.encode(key.public_key().to_encoded_point(false).as_bytes());
        serde_json::json!({
            "endpoint": endpoint,
            "expirationTime": null,
            "keys": { "p256dh": p256dh, "auth": B64.encode(auth) }
        })
        .to_string()
    }
}

pub struct Store {
    dir: PathBuf,
    /// Keyring service name: one per app identifier, so a test build never
    /// shares the installed app's session.
    keyring_service: String,
}

impl Store {
    pub fn new(dir: PathBuf, identifier: &str) -> Self {
        let _ = fs::create_dir_all(&dir);
        let keyring_service = if identifier == "dk.khs.oneuptime-notifier" {
            "oneuptime-notifier".to_owned() // the name 0.1 and 0.2 used
        } else {
            identifier.to_owned()
        };
        Self { dir, keyring_service }
    }

    fn config_path(&self) -> PathBuf {
        self.dir.join("config.json")
    }

    fn secrets_path(&self) -> PathBuf {
        self.dir.join("secrets.json")
    }

    pub fn load_config(&self) -> Config {
        let mut cfg: Config = fs::read_to_string(self.config_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        if cfg.server_url.is_empty() {
            cfg.server_url = "https://oneuptime.com".into();
        }
        cfg
    }

    pub fn save_config(&self, cfg: &Config) -> Result<()> {
        write_private(&self.config_path(), &serde_json::to_string_pretty(cfg)?)
    }

    fn keyring(&self) -> keyring::Result<keyring::Entry> {
        keyring::Entry::new(&self.keyring_service, KEYRING_USER)
    }

    pub fn load_secrets(&self) -> Secrets {
        let from_keyring = self.keyring().and_then(|e| e.get_password()).ok();
        let json = from_keyring.or_else(|| fs::read_to_string(self.secrets_path()).ok());
        json.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }

    pub fn save_secrets(&self, secrets: &Secrets) -> Result<()> {
        let json = serde_json::to_string(secrets)?;
        match self.keyring().and_then(|e| e.set_password(&json)) {
            Ok(()) => {
                let _ = fs::remove_file(self.secrets_path());
                Ok(())
            }
            Err(e) => {
                eprintln!("keyring unavailable ({e}); keeping secrets in a private file instead");
                write_private(&self.secrets_path(), &json)
            }
        }
    }
}

fn write_private(path: &PathBuf, contents: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(contents.as_bytes())?;
    f.sync_all()?;
    fs::rename(tmp, path)?;
    Ok(())
}
