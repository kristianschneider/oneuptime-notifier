//! What the icons show: the tray icon turns grey when no pages can arrive and
//! gets a red dot for unread pages; the dock icon shows the unread count.

use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
};
use tauri::{image::Image, AppHandle};
use tokio::sync::mpsc;

pub const TRAY_ID: &str = "main";

/// The installed .desktop file; the dock matches badges to apps by it.
const DOCK_APP_URI: &str = "application://OneUptime Notifier.desktop";
const DOCK_PATH: &str = "/com/canonical/unity/launcherentry/oneuptime_notifier";

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Look {
    /// Signed in and connected to the push service.
    pub live: bool,
    pub unread: u32,
    /// An unread page asked for attention.
    pub urgent: bool,
}

pub fn tray_image(look: Look) -> Image<'static> {
    let bytes: &[u8] = match (look.live, look.unread > 0) {
        (true, false) => include_bytes!("../icons/tray/idle.png"),
        (true, true) => include_bytes!("../icons/tray/unread.png"),
        (false, false) => include_bytes!("../icons/tray/offline.png"),
        (false, true) => include_bytes!("../icons/tray/offline-unread.png"),
    };
    Image::from_bytes(bytes).expect("tray icon")
}

static LAST: Mutex<Option<Look>> = Mutex::new(None);
static DOCK: OnceLock<mpsc::UnboundedSender<Look>> = OnceLock::new();

/// Bring the tray and dock icons up to date; cheap when nothing changed.
pub fn show(app: &AppHandle, look: Look) {
    {
        let mut last = LAST.lock().unwrap();
        if *last == Some(look) {
            return;
        }
        *last = Some(look);
    }
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_icon(Some(tray_image(look)));
        let tooltip = match (look.live, look.unread) {
            (false, _) => "OneUptime: not receiving pages".to_owned(),
            (true, 0) => "OneUptime".to_owned(),
            (true, 1) => "OneUptime: 1 unread page".to_owned(),
            (true, n) => format!("OneUptime: {n} unread pages"),
        };
        let _ = tray.set_tooltip(Some(tooltip));
    }
    let dock = DOCK.get_or_init(|| {
        let (tx, rx) = mpsc::unbounded_channel();
        tauri::async_runtime::spawn(dock_task(rx));
        tx
    });
    let _ = dock.send(look);
}

/// Badges through the Unity launcher API, which the Ubuntu Dock and
/// Dash to Dock read. Desktops without such a dock ignore the signal.
async fn dock_task(mut rx: mpsc::UnboundedReceiver<Look>) {
    let conn = match zbus::Connection::session().await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("no session bus for the dock badge: {e}");
            return;
        }
    };
    while let Some(look) = rx.recv().await {
        let mut props: HashMap<&str, zbus::zvariant::Value> = HashMap::new();
        props.insert("count", (look.unread as i64).into());
        props.insert("count-visible", (look.unread > 0).into());
        props.insert("urgent", look.urgent.into());
        if let Err(e) = conn
            .emit_signal(None::<zbus::names::BusName>, DOCK_PATH, "com.canonical.Unity.LauncherEntry", "Update", &(DOCK_APP_URI, props))
            .await
        {
            eprintln!("could not update the dock badge: {e}");
        }
    }
}
