mod api;
mod indicators;
pub mod ece;
pub mod push;
pub mod store;

use api::{AuthError, LoginOutcome, Tokens};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use store::{Config, Device, Secrets, Store};
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    webview::{Cookie, NewWindowResponse, WebviewBuilder},
    window::WindowBuilder,
    AppHandle, Emitter, LogicalPosition, LogicalSize, Manager, State, WebviewUrl, WindowEvent,
};
use tauri_plugin_autostart::ManagerExt;
use tokio::sync::mpsc;

const HIDDEN_ARG: &str = "--hidden";
const MAIN: &str = "main";
/// The app's own page: the toolbar, and the sign-in and settings views.
const PANEL: &str = "panel";
/// The OneUptime dashboard, a remote page below the toolbar.
const DASHBOARD: &str = "dashboard";
const BAR_HEIGHT: f64 = 52.0;
const REFRESH_COOKIE: &str = "user-refresh-token";
const ACCESS_COOKIE: &str = "user-token";
const EMAIL_COOKIE: &str = "user-email";

#[derive(Serialize, Clone)]
struct Received {
    title: String,
    body: String,
    url: Option<String>,
    at: u64,
}

#[derive(Clone, Copy, PartialEq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    /// Toolbar on top, dashboard below.
    Bar,
    /// The app's page fills the window (sign-in, settings); the dashboard is hidden.
    #[default]
    Full,
}

#[derive(Default)]
struct Runtime {
    connection: String,
    error: Option<String>,
    recent: VecDeque<Received>,
    unread: u32,
    /// An unread page asked for attention.
    urgent_unread: bool,
    mode: Mode,
    /// Debug builds only: lay out the toolbar around a sample page, signed out.
    demo: bool,
    /// Whether the dashboard's cookie jar has held a session since the app signed in.
    jar_had_session: bool,
    /// Email and password kept in memory between the password and the 2FA step.
    pending_login: Option<(String, String, String)>,
    push_task: Option<tauri::async_runtime::JoinHandle<()>>,
}

/// The session in the dashboard's cookie jar.
struct JarSession {
    access: Option<String>,
    refresh: String,
    email: Option<String>,
}

pub struct Core {
    app: OnceLock<AppHandle>,
    http: reqwest::Client,
    store: Store,
    cfg: Mutex<Config>,
    secrets: Mutex<Secrets>,
    rt: Mutex<Runtime>,
}

type Shared = Arc<Core>;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn notify_ui(app: &AppHandle) {
    let _ = app.emit_to(PANEL, "state-changed", ());
    let core = app.state::<Shared>();
    let live = core.signed_in();
    let look = {
        let rt = core.rt.lock().unwrap();
        indicators::Look { live: live && rt.connection == "connected", unread: rt.unread, urgent: rt.urgent_unread }
    };
    indicators::show(app, look);
}

fn percent_decode(value: &str) -> String {
    url::form_urlencoded::parse(format!("v={value}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| value.to_owned())
}

impl Core {
    fn app(&self) -> &AppHandle {
        self.app.get().expect("app handle")
    }

    fn server(&self) -> String {
        self.cfg.lock().unwrap().server_url.trim_end_matches('/').to_owned()
    }

    fn server_url(&self) -> Option<url::Url> {
        url::Url::parse(&self.server()).ok()
    }

    fn signed_in(&self) -> bool {
        self.secrets.lock().unwrap().refresh_token.is_some()
    }

    fn save_cfg(&self) {
        let cfg = self.cfg.lock().unwrap().clone();
        if let Err(e) = self.store.save_config(&cfg) {
            eprintln!("could not save settings: {e}");
        }
    }

    fn save_secrets(&self) {
        let secrets = self.secrets.lock().unwrap().clone();
        if let Err(e) = self.store.save_secrets(&secrets) {
            eprintln!("could not save secrets: {e}");
        }
    }

    fn set_tokens(&self, tokens: Option<Tokens>) {
        {
            let mut s = self.secrets.lock().unwrap();
            s.access_token = tokens.as_ref().map(|t| t.access.clone());
            s.refresh_token = tokens.map(|t| t.refresh);
        }
        self.save_secrets();
    }

    fn set_error(&self, error: Option<String>) {
        self.rt.lock().unwrap().error = error;
        notify_ui(self.app());
    }

    // ----- the shared session: the dashboard's cookie jar is where it lives -----
    //
    // OneUptime rotates the refresh token at every renewal, so the app and the
    // dashboard cannot each keep a copy. The jar holds the current one: the
    // dashboard renews it there as it runs, the app reads it back before each
    // API call, and when the app renews it, it writes the new cookies into the
    // jar. These calls block on the main thread, so they are made from tasks only.

    fn jar(&self) -> Option<Vec<Cookie<'static>>> {
        let dashboard = self.app().get_webview(DASHBOARD)?;
        dashboard.cookies_for_url(self.server_url()?).ok()
    }

    fn jar_session(&self) -> Option<JarSession> {
        let cookies = self.jar()?;
        let get = |name: &str| cookies.iter().find(|c| c.name() == name).map(|c| c.value().to_owned()).filter(|v| !v.is_empty());
        Some(JarSession { access: get(ACCESS_COOKIE), refresh: get(REFRESH_COOKIE)?, email: get(EMAIL_COOKIE).map(|e| percent_decode(&e)) })
    }

    /// Take the jar's session as the app's when it has moved on. Returns whether the jar has one.
    fn adopt_jar(&self) -> bool {
        let Some(jar) = self.jar_session() else { return false };
        self.rt.lock().unwrap().jar_had_session = true;
        let changed = self.secrets.lock().unwrap().refresh_token.as_deref() != Some(jar.refresh.as_str());
        if changed {
            {
                let mut s = self.secrets.lock().unwrap();
                s.refresh_token = Some(jar.refresh);
                s.access_token = jar.access;
            }
            self.save_secrets();
            if let Some(email) = jar.email {
                self.cfg.lock().unwrap().email = Some(email);
                self.save_cfg();
            }
        }
        true
    }

    /// Put the session cookies the server set into the dashboard's jar.
    fn write_cookies(&self, set_cookie_headers: &[String]) {
        let (Some(dashboard), Some(server)) = (self.app().get_webview(DASHBOARD), self.server_url()) else { return };
        let host = server.host_str().unwrap_or_default().to_owned();
        for header in set_cookie_headers {
            let Ok(mut cookie) = Cookie::parse(header.clone()) else { continue };
            if cookie.domain().is_none() {
                cookie.set_domain(host.clone());
            }
            if cookie.path().is_none() {
                cookie.set_path("/");
            }
            if let Err(e) = dashboard.set_cookie(cookie) {
                eprintln!("could not hand a cookie to the dashboard: {e}");
            }
        }
        self.rt.lock().unwrap().jar_had_session = true;
    }

    fn clear_jar(&self) {
        let Some(dashboard) = self.app().get_webview(DASHBOARD) else { return };
        for cookie in self.jar().unwrap_or_default() {
            let _ = dashboard.delete_cookie(cookie);
        }
    }

    /// POST to the API as the signed-in user, renewing the session once if it expired.
    async fn post(&self, path: &str, body: Value, multi_tenant: bool) -> Result<Value, AuthError> {
        self.adopt_jar();
        let server = self.server();
        let access = self.secrets.lock().unwrap().access_token.clone().unwrap_or_default();
        match api::post(&self.http, &server, &access, path, body.clone(), multi_tenant).await {
            Err(AuthError::SignedOut) => {}
            other => return other,
        }
        let refresh = self.secrets.lock().unwrap().refresh_token.clone().ok_or(AuthError::SignedOut)?;
        match api::refresh(&self.http, &server, &refresh).await? {
            None => {
                self.set_tokens(None);
                Err(AuthError::SignedOut)
            }
            Some((tokens, cookies)) => {
                let access = tokens.access.clone();
                self.set_tokens(Some(tokens));
                self.write_cookies(&cookies);
                api::post(&self.http, &server, &access, path, body, multi_tenant).await
            }
        }
    }

    fn device_token(&self) -> Option<String> {
        let endpoint = self.cfg.lock().unwrap().endpoint.clone()?;
        let token = self.secrets.lock().unwrap().device_token(&endpoint);
        Some(token)
    }

    /// Register this computer as a push device in every project the user is in.
    /// Idempotent: the server answers "already registered" with the same device.
    async fn sync_devices(&self) -> Result<(), AuthError> {
        let Some(token) = self.device_token() else { return Ok(()) };
        let list = self
            .post(
                "/project/get-list?skip=0&limit=100",
                json!({ "query": {}, "select": { "_id": true, "name": true }, "sort": { "name": "ASC" } }),
                true,
            )
            .await?;
        let device_name = format!("Linux desktop ({})", hostname());
        let mut devices = Vec::new();
        for project in api::projects_of(&list) {
            let answer = self
                .post(
                    "/user-push/register",
                    json!({ "projectId": project.id, "deviceToken": token, "deviceType": "web", "deviceName": device_name }),
                    false,
                )
                .await;
            match answer {
                Ok(a) => {
                    if let Some(id) = a.get("deviceId").and_then(|d| d.as_str()) {
                        devices.push(Device { project_id: project.id, project_name: project.name, device_id: id.to_owned() });
                    }
                }
                Err(AuthError::SignedOut) => return Err(AuthError::SignedOut),
                Err(e) => eprintln!("could not register in {}: {e}", project.name),
            }
        }
        self.cfg.lock().unwrap().devices = devices;
        self.save_cfg();
        notify_ui(self.app());
        Ok(())
    }

    fn signed_out(&self) {
        self.stop_push();
        self.set_tokens(None);
        self.cfg.lock().unwrap().devices.clear();
        self.save_cfg();
        {
            let mut rt = self.rt.lock().unwrap();
            rt.jar_had_session = false;
            rt.mode = Mode::Full;
        }
        layout(self.app());
        self.set_error(Some(AuthError::SignedOut.to_string()));
    }

    fn stop_push(&self) {
        let mut rt = self.rt.lock().unwrap();
        if let Some(task) = rt.push_task.take() {
            task.abort();
        }
        rt.connection = "off".into();
    }
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname").map(|h| h.trim().to_owned()).unwrap_or_else(|_| "Linux".into())
}

// ---------- window layout ----------

/// Place the two webviews for the current mode and window size.
fn layout(app: &AppHandle) {
    let (Some(window), Some(panel), Some(dashboard)) = (app.get_window(MAIN), app.get_webview(PANEL), app.get_webview(DASHBOARD)) else { return };
    let Ok(size) = window.inner_size() else { return };
    let size = size.to_logical::<f64>(window.scale_factor().unwrap_or(1.0));
    let core = app.state::<Shared>();
    let rt_mode = core.rt.lock().unwrap().mode;
    let mode = if core.signed_in() || core.rt.lock().unwrap().demo { rt_mode } else { Mode::Full };
    match mode {
        Mode::Full => {
            let _ = dashboard.hide();
            let _ = panel.set_position(LogicalPosition::new(0.0, 0.0));
            let _ = panel.set_size(LogicalSize::new(size.width, size.height));
        }
        Mode::Bar => {
            let _ = panel.set_position(LogicalPosition::new(0.0, 0.0));
            let _ = panel.set_size(LogicalSize::new(size.width, BAR_HEIGHT));
            let _ = dashboard.set_position(LogicalPosition::new(0.0, BAR_HEIGHT));
            let _ = dashboard.set_size(LogicalSize::new(size.width, (size.height - BAR_HEIGHT).max(0.0)));
            let _ = dashboard.show();
        }
    }
}

fn set_mode_now(app: &AppHandle, mode: Mode) {
    {
        let core = app.state::<Shared>();
        let mut rt = core.rt.lock().unwrap();
        rt.mode = mode;
        if mode == Mode::Full {
            rt.unread = 0;
            rt.urgent_unread = false;
        }
    }
    layout(app);
    notify_ui(app);
}

fn show_window(app: &AppHandle) {
    if let Some(w) = app.get_window(MAIN) {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// Whether `url` is on the OneUptime server the app is signed in to.
fn on_server(url: &url::Url, server: &str) -> bool {
    url::Url::parse(server).map(|s| s.origin() == url.origin()).unwrap_or(false)
}

/// Show the dashboard, at `target` when that is a page of the OneUptime server
/// (anything else opens in the browser).
fn open_dashboard(app: &AppHandle, target: Option<String>) {
    let core = app.state::<Shared>().inner().clone();
    let server = core.server();
    let target = match target.as_deref().map(url::Url::parse) {
        Some(Ok(u)) if on_server(&u, &server) => Some(u),
        Some(Ok(u)) => {
            let _ = tauri_plugin_opener::open_url(u.as_str(), None::<&str>);
            return;
        }
        _ => None,
    };
    show_window(app);
    if core.signed_in() {
        set_mode_now(app, Mode::Bar);
        if let (Some(t), Some(d)) = (target, app.get_webview(DASHBOARD)) {
            let _ = d.navigate(t);
        }
    }
}

/// Make sure the jar holds the session, then load the dashboard.
async fn load_dashboard(core: Shared) {
    if !core.adopt_jar() {
        let refresh = core.secrets.lock().unwrap().refresh_token.clone();
        if let Some(refresh) = refresh {
            match api::refresh(&core.http, &core.server(), &refresh).await {
                Ok(Some((tokens, cookies))) => {
                    core.set_tokens(Some(tokens));
                    core.write_cookies(&cookies);
                }
                Ok(None) => {
                    core.signed_out();
                    return;
                }
                Err(e) => eprintln!("could not renew the session for the dashboard: {e}"),
            }
        }
    }
    if let (Some(d), Ok(home)) = (core.app().get_webview(DASHBOARD), url::Url::parse(&format!("{}/dashboard", core.server()))) {
        let _ = d.navigate(home);
    }
}

/// Follow the jar: a sign-in made in the dashboard itself (SSO, passkey…) signs
/// the app in too, and signing out there signs the app out.
async fn watch_jar(core: Shared) {
    loop {
        tokio::time::sleep(Duration::from_secs(15)).await;
        let had = core.rt.lock().unwrap().jar_had_session;
        let has = core.jar_session().is_some();
        if core.signed_in() {
            if has {
                core.adopt_jar();
            } else if had {
                core.signed_out();
                core.set_error(Some("You signed out in the dashboard.".into()));
            }
        } else if has && core.adopt_jar() {
            core.rt.lock().unwrap().pending_login = None;
            core.set_error(None);
            set_mode_now(core.app(), Mode::Bar);
            start_push(core.clone());
        }
    }
}

// ---------- push ----------

/// Start (or restart) the push receiver and the loop that handles what it reports.
fn start_push(core: Shared) {
    core.stop_push();
    core.rt.lock().unwrap().connection = "connecting".into();
    notify_ui(core.app());
    let task_core = core.clone();
    let task = tauri::async_runtime::spawn(async move {
        let core = task_core;
        let server = core.server();
        let vapid = match api::vapid_key(&core.http, &server).await {
            Ok(k) => k,
            Err(e) => {
                core.rt.lock().unwrap().connection = "error".into();
                core.set_error(Some(e.to_string()));
                return;
            }
        };
        let session = {
            let mut cfg = core.cfg.lock().unwrap();
            if cfg.vapid_key.as_deref() != Some(vapid.as_str()) {
                // A different server key: the old channel cannot carry this server's pushes.
                cfg.vapid_key = Some(vapid.clone());
                cfg.channel_id = None;
            }
            push::Session { uaid: cfg.uaid.clone(), channel_id: cfg.channel_id.clone(), endpoint: cfg.endpoint.clone() }
        };
        core.save_cfg();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let receiver = tokio::spawn(push::run(session, vapid, tx));
        // Pick up projects joined since the last run.
        if core.cfg.lock().unwrap().endpoint.is_some() {
            if let Err(AuthError::SignedOut) = core.sync_devices().await {
                receiver.abort();
                core.signed_out();
                return;
            }
        }

        while let Some(event) = rx.recv().await {
            match event {
                push::Event::Connected => {
                    core.rt.lock().unwrap().connection = "connected".into();
                    core.set_error(None);
                }
                push::Event::Disconnected(reason) => {
                    core.rt.lock().unwrap().connection = "connecting".into();
                    eprintln!("push service: {reason}");
                    notify_ui(core.app());
                }
                push::Event::SessionChanged(s) => {
                    let mut cfg = core.cfg.lock().unwrap();
                    cfg.uaid = s.uaid;
                    cfg.channel_id = s.channel_id;
                    drop(cfg);
                    core.save_cfg();
                }
                push::Event::Subscribed { session, previous_endpoint } => {
                    let old_token = previous_endpoint.map(|e| core.secrets.lock().unwrap().device_token(&e));
                    {
                        let mut cfg = core.cfg.lock().unwrap();
                        cfg.uaid = session.uaid;
                        cfg.channel_id = session.channel_id;
                        cfg.endpoint = session.endpoint;
                    }
                    core.save_cfg();
                    core.save_secrets(); // push keys are made with the first endpoint
                    if let Some(old) = old_token {
                        let _ = core.post("/user-push/unregister", json!({ "deviceToken": old }), false).await;
                    }
                    if let Err(AuthError::SignedOut) = core.sync_devices().await {
                        receiver.abort();
                        core.signed_out();
                        return;
                    }
                }
                push::Event::Message(body) => {
                    let (key, auth) = core.secrets.lock().unwrap().push_keys();
                    match ece::decrypt(&body, &key, &auth) {
                        Ok(plain) => show_notification(&core, &plain),
                        Err(e) => eprintln!("dropped a push message: {e}"),
                    }
                }
            }
        }
    });
    core.rt.lock().unwrap().push_task = Some(task);
}

fn show_notification(core: &Shared, plain: &[u8]) {
    let payload: Value = serde_json::from_slice(plain).unwrap_or_else(|_| json!({ "body": String::from_utf8_lossy(plain) }));
    let title = payload.get("title").and_then(|t| t.as_str()).unwrap_or("OneUptime").to_owned();
    let body = payload.get("body").and_then(|t| t.as_str()).unwrap_or("").to_owned();
    let server = core.server();
    let url = payload
        .get("url")
        .or_else(|| payload.get("clickAction"))
        .and_then(|u| u.as_str())
        .filter(|u| !u.is_empty())
        .map(|u| if u.starts_with('/') { format!("{server}{u}") } else { u.to_owned() });
    let urgent = payload.get("requireInteraction").and_then(|r| r.as_bool()).unwrap_or(false);

    {
        let mut rt = core.rt.lock().unwrap();
        rt.recent.push_front(Received { title: title.clone(), body: body.clone(), url: url.clone(), at: now() });
        rt.recent.truncate(50);
        rt.unread += 1;
        rt.urgent_unread |= urgent;
    }
    let app = core.app().clone();
    notify_ui(&app);

    std::thread::spawn(move || {
        use notify_rust::{Hint, Notification, Timeout, Urgency};
        let mut n = Notification::new();
        n.appname("OneUptime")
            .summary(&title)
            .body(&body)
            .icon("dialog-warning")
            .hint(Hint::SoundName("message-new-instant".into()))
            .hint(Hint::DesktopEntry("OneUptime Notifier".into()));
        if urgent {
            n.urgency(Urgency::Critical).timeout(Timeout::Never);
        } else {
            n.urgency(Urgency::Normal);
        }
        if url.is_some() {
            n.action("default", "Open").action("open", "Open in dashboard");
        }
        match n.show() {
            Ok(handle) => {
                if let Some(url) = url {
                    handle.wait_for_action(|action| {
                        if action == "default" || action == "open" {
                            let app2 = app.clone();
                            let url = url.clone();
                            let _ = app.run_on_main_thread(move || open_dashboard(&app2, Some(url)));
                        }
                    });
                }
            }
            Err(e) => eprintln!("could not show a notification: {e}"),
        }
    });
}

// ---------- commands the toolbar page calls ----------

#[tauri::command]
fn get_state(core: State<'_, Shared>, app: AppHandle) -> Value {
    let cfg = core.cfg.lock().unwrap().clone();
    let signed_in = core.signed_in();
    let rt = core.rt.lock().unwrap();
    json!({
        "signedIn": signed_in,
        "mode": if signed_in || rt.demo { rt.mode } else { Mode::Full },
        "server": cfg.server_url,
        "email": cfg.email,
        "connection": rt.connection,
        "error": rt.error,
        "twoFactorPending": rt.pending_login.is_some(),
        "devices": cfg.devices,
        "recent": rt.recent,
        "unread": rt.unread,
        "autostart": app.autolaunch().is_enabled().unwrap_or(false),
    })
}

async fn finish_login(core: &Shared, server: String, email: String, tokens: Tokens, cookies: Vec<String>) {
    {
        let mut cfg = core.cfg.lock().unwrap();
        if cfg.server_url != server {
            // Another server: its push key and devices are different.
            cfg.vapid_key = None;
            cfg.channel_id = None;
            cfg.devices.clear();
        }
        cfg.server_url = server;
        cfg.email = Some(email);
    }
    core.save_cfg();
    core.set_tokens(Some(tokens));
    core.write_cookies(&cookies);
    core.rt.lock().unwrap().pending_login = None;
    core.set_error(None);
    set_mode_now(core.app(), Mode::Bar);
    start_push(core.clone());
    load_dashboard(core.clone()).await;
}

fn normalise_server(server: &str) -> Result<String, String> {
    let server = server.trim().trim_end_matches('/');
    let server = if server.starts_with("http://") || server.starts_with("https://") { server.to_owned() } else { format!("https://{server}") };
    url::Url::parse(&server).map_err(|_| "That server address is not valid.".to_owned())?;
    Ok(server)
}

#[tauri::command]
async fn login(core: State<'_, Shared>, server: String, email: String, password: String) -> Result<Value, String> {
    let core: Shared = core.inner().clone();
    let server = normalise_server(&server)?;
    let email = email.trim().to_owned();
    match api::login(&core.http, &server, &email, &password).await.map_err(|e| e.to_string())? {
        LoginOutcome::Session(tokens, cookies) => {
            finish_login(&core, server, email, tokens, cookies).await;
            Ok(json!({ "done": true }))
        }
        LoginOutcome::TwoFactor(methods) => {
            core.rt.lock().unwrap().pending_login = Some((server, email, password));
            Ok(json!({ "done": false, "methods": methods }))
        }
    }
}

#[tauri::command]
async fn verify_code(core: State<'_, Shared>, method_id: Option<String>, code: String, backup: bool) -> Result<(), String> {
    let core: Shared = core.inner().clone();
    let (server, email, password) = core.rt.lock().unwrap().pending_login.clone().ok_or("Start by signing in with your password.")?;
    let code = code.trim().to_owned();
    let (tokens, cookies) = if backup {
        api::verify_backup_code(&core.http, &server, &email, &password, &code).await
    } else {
        let method_id = method_id.ok_or("Choose an authenticator.")?;
        api::verify_totp(&core.http, &server, &email, &password, &method_id, &code).await
    }
    .map_err(|e| e.to_string())?;
    finish_login(&core, server, email, tokens, cookies).await;
    Ok(())
}

#[tauri::command]
fn cancel_login(core: State<'_, Shared>) {
    core.rt.lock().unwrap().pending_login = None;
}

#[tauri::command]
async fn send_test(core: State<'_, Shared>, device_id: String) -> Result<(), String> {
    let core: Shared = core.inner().clone();
    match core.post(&format!("/user-push/{device_id}/test-notification"), json!({}), false).await {
        Ok(_) => Ok(()),
        Err(AuthError::SignedOut) => {
            core.signed_out();
            Err(AuthError::SignedOut.to_string())
        }
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn resync(core: State<'_, Shared>) -> Result<(), String> {
    let core: Shared = core.inner().clone();
    match core.sync_devices().await {
        Err(AuthError::SignedOut) => {
            core.signed_out();
            Err(AuthError::SignedOut.to_string())
        }
        other => other.map_err(|e| e.to_string()),
    }
}

#[tauri::command]
async fn logout(core: State<'_, Shared>) -> Result<(), String> {
    let core: Shared = core.inner().clone();
    if let Some(token) = core.device_token() {
        let _ = core.post("/user-push/unregister", json!({ "deviceToken": token }), false).await;
    }
    let refresh = core.secrets.lock().unwrap().refresh_token.clone();
    if let Some(refresh) = refresh {
        let _ = core
            .http
            .post(format!("{}/identity/logout", core.server()))
            .json(&json!({ "refreshToken": refresh }))
            .send()
            .await;
    }
    core.clear_jar();
    if let Some(d) = core.app().get_webview(DASHBOARD) {
        let _ = d.navigate("about:blank".parse().unwrap());
    }
    core.signed_out();
    core.set_error(None);
    Ok(())
}

#[tauri::command]
fn set_autostart(app: AppHandle, enabled: bool) -> Result<(), String> {
    let launcher = app.autolaunch();
    if enabled { launcher.enable() } else { launcher.disable() }.map_err(|e| e.to_string())
}

#[tauri::command]
fn set_mode(app: AppHandle, mode: String) {
    set_mode_now(&app, if mode == "bar" { Mode::Bar } else { Mode::Full });
}

#[tauri::command]
fn show_dashboard(app: AppHandle, url: Option<String>) {
    open_dashboard(&app, url);
}

#[tauri::command]
fn dashboard_home(app: AppHandle) {
    let server = app.state::<Shared>().server();
    open_dashboard(&app, Some(format!("{server}/dashboard")));
}

#[tauri::command]
fn dashboard_back(app: AppHandle) {
    if let Some(d) = app.get_webview(DASHBOARD) {
        let _ = d.eval("history.back()");
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_window(app)))
        .plugin(tauri_plugin_autostart::init(tauri_plugin_autostart::MacosLauncher::LaunchAgent, Some(vec![HIDDEN_ARG])))
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let store = Store::new(app.path().app_config_dir()?, &app.config().identifier);
            let cfg = store.load_config();
            let secrets = store.load_secrets();
            let core: Shared = Arc::new(Core {
                app: OnceLock::new(),
                http: api::http(),
                store,
                cfg: Mutex::new(cfg),
                secrets: Mutex::new(secrets),
                rt: Mutex::new(Runtime { connection: "off".into(), mode: Mode::Bar, ..Default::default() }),
            });
            let _ = core.app.set(app.handle().clone());
            app.manage(core.clone());

            // One window: the app's toolbar on top, the dashboard below.
            let window = WindowBuilder::new(app, MAIN)
                .title("OneUptime")
                .inner_size(1280.0, 860.0)
                .min_inner_size(720.0, 480.0)
                .visible(false)
                .build()?;
            window.add_child(
                WebviewBuilder::new(PANEL, WebviewUrl::App("index.html".into())),
                LogicalPosition::new(0.0, 0.0),
                LogicalSize::new(1280.0, 860.0),
            )?;
            let link_handle = app.handle().clone();
            let dashboard = WebviewBuilder::new(DASHBOARD, WebviewUrl::External("about:blank".parse().unwrap()))
                // Without a data directory WebKit keeps cookies in memory only and the sign-in is lost on quit.
                .data_directory(app.path().app_local_data_dir()?.join("dashboard-webview"))
                .on_new_window(move |u, _features| {
                    // "Open in new tab" on a OneUptime page stays in the app; the rest goes to the browser.
                    let server = link_handle.state::<Shared>().server();
                    if on_server(&u, &server) {
                        if let Some(d) = link_handle.get_webview(DASHBOARD) {
                            let _ = d.navigate(u);
                        }
                    } else if matches!(u.scheme(), "http" | "https" | "mailto") {
                        let _ = tauri_plugin_opener::open_url(u.as_str(), None::<&str>);
                    }
                    NewWindowResponse::Deny
                });
            window.add_child(dashboard, LogicalPosition::new(0.0, BAR_HEIGHT), LogicalSize::new(1280.0, 860.0 - BAR_HEIGHT))?;
            if cfg!(debug_assertions) {
                if let Ok(demo) = std::env::var("ONEUPTIME_DEMO_URL") {
                    core.rt.lock().unwrap().demo = true;
                    if let (Some(d), Ok(u)) = (app.get_webview(DASHBOARD), url::Url::parse(&demo)) {
                        let _ = d.navigate(u);
                    }
                }
            }
            layout(app.handle());

            let dashboard_item = MenuItem::with_id(app, "dashboard", "Open dashboard", true, None::<&str>)?;
            let settings_item = MenuItem::with_id(app, "settings", "Notifications & settings", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&dashboard_item, &settings_item, &quit])?;
            TrayIconBuilder::with_id(indicators::TRAY_ID)
                .icon(indicators::tray_image(indicators::Look { live: false, unread: 0, urgent: false }))
                .tooltip("OneUptime")
                .menu(&menu)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "dashboard" => open_dashboard(app, None),
                    "settings" => {
                        show_window(app);
                        set_mode_now(app, Mode::Full);
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .build(app)?;

            let hidden = std::env::args().any(|a| a == HIDDEN_ARG);
            if !hidden || !core.signed_in() {
                show_window(app.handle());
            }
            if core.signed_in() {
                start_push(core.clone());
                tauri::async_runtime::spawn(load_dashboard(core.clone()));
            }
            tauri::async_runtime::spawn(watch_jar(core));
            Ok(())
        })
        .on_window_event(|window, event| match event {
            // Closing the window keeps the app running in the tray.
            WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                let _ = window.hide();
            }
            WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. } => layout(window.app_handle()),
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            get_state, login, verify_code, cancel_login, send_test, resync, logout, set_autostart, set_mode, show_dashboard,
            dashboard_home, dashboard_back
        ])
        .run(tauri::generate_context!())
        .expect("error while running OneUptime Notifier");
}
