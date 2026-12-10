<div align="center">

<img src="docs/icon.png" width="96" alt="">

# OneUptime Notifier

**The OneUptime dashboard as a Linux desktop app, with native pop-up notifications for on-call pages, incidents and alerts.**

[![Build](https://github.com/kristianschneider/oneuptime-notifier/actions/workflows/build.yml/badge.svg)](https://github.com/kristianschneider/oneuptime-notifier/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/kristianschneider/oneuptime-notifier?sort=semver)](https://github.com/kristianschneider/oneuptime-notifier/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Tauri 2](https://img.shields.io/badge/Tauri-2-24C8DB?logo=tauri&logoColor=white)

<sub>Unofficial. Not made or supported by OneUptime.</sub>

</div>

<p align="center"><img src="docs/dashboard.png" alt="The app: a slim toolbar with back, home, connection status, notifications and settings above the embedded OneUptime dashboard"></p>

## Features

- 🔔 **Native notifications.** Pages show up as GNOME desktop notifications, with no browser running. A page that asks for attention stays on screen until you dismiss it.
- 🖥️ **The dashboard, built in.** The window is the OneUptime dashboard under a slim toolbar. Clicking a notification opens the incident or alert right there.
- 🔑 **One sign-in.** Sign in once with email, password and 2FA. The app and the dashboard share the session, so you never type it twice.
- 🛡️ **Secrets in GNOME Keyring.** Tokens and push keys never touch a plain file while a keyring is running.
- 🔴 **Icons that tell you something.** The tray icon gets a red dot for unread pages and turns grey when pages can't arrive, for example while signed out or offline. On the Ubuntu Dock or Dash to Dock, the app icon shows the unread count and highlights for pages that ask for attention.
- 🚀 **Runs quietly.** Optional start at login, a tray icon, and closing the window keeps it listening.

<p align="center"><img src="docs/sign-in.png" width="480" alt="The sign-in view"></p>

## Install

Download the latest package from [**Releases**](https://github.com/kristianschneider/oneuptime-notifier/releases/latest):

| Distribution | Package | Install |
| --- | --- | --- |
| Ubuntu, Debian | `.deb` | `sudo apt install ./OneUptime.Notifier_*_amd64.deb` |
| Fedora, openSUSE | `.rpm` | `sudo dnf install ./OneUptime.Notifier-*.x86_64.rpm` |
| Anything else | `.AppImage` | `chmod +x OneUptime*.AppImage && ./OneUptime*.AppImage` |

Open **OneUptime Notifier** from the app grid and sign in. In settings, press **Send test** and turn on **Start at login**.
On Ubuntu, the tray icon needs the AppIndicator extension, which is on by default. Quit the app from the tray menu.

## How it works

```mermaid
flowchart LR
    OU[OneUptime] -- "Web Push (VAPID)" --> MZ[Mozilla push service]
    MZ -- WebSocket --> APP[OneUptime Notifier]
    APP -- "decrypt (RFC 8291)" --> N[Desktop notification]
    APP <-- "shared session cookies" --> DB[Embedded dashboard]
```

OneUptime sends Web Push to the browsers registered under your notification methods, and only to the real browser push services. The app speaks the same WebSocket protocol as Firefox to Mozilla's push service. It gets a push endpoint there and registers it with OneUptime through `/api/user-push/register`, as the dashboard's *Register this browser* button does. OneUptime then pages it like any browser: it adds the default notification rules, and the device shows up under **User Settings → Notification Methods**.

Messages are decrypted in the app (RFC 8291, aes128gcm; see [`ece.rs`](src-tauri/src/ece.rs)) and shown with `notify-rust`.

### One session for app and dashboard

OneUptime replaces the refresh token every time a session renews, so the app and the dashboard can't each keep a copy. The dashboard's cookie jar holds the session, in `~/.local/share/dk.khs.oneuptime-notifier/dashboard-webview`.

- Signing in through the app passes the session cookies OneUptime sets to the dashboard.
- The app reads the session from the jar before each API call. When the app renews the session itself, it writes the new cookies back.
- Signing out in the dashboard signs the app out too.

The dashboard is remote content, and no Tauri capability allows remote origins, so the page can't call the app's commands.

## Build from source

You need Rust, Node 20 or newer, and these packages:

```sh
sudo apt install libwebkit2gtk-4.1-dev libsoup-3.0-dev \
  libayatana-appindicator3-dev librsvg2-dev libxdo-dev
```

```sh
npm install
npm run dev                          # run from source
npm run build                        # packages in src-tauri/target/release/bundle
cd src-tauri && cargo test --lib     # decryption tests
```

`cargo run --example push_selftest <vapid-public-key> <out.json>` checks the push client against the live push service. It writes a subscription and waits for one message; send one with the `web-push` npm package.

### Releases

Each push to `main` is built and tested by [GitHub Actions](.github/workflows/build.yml), and the packages are attached to the run.
Pushing a tag like `v0.3.0` also publishes them as a GitHub release. The tag has to match the version in `tauri.conf.json`.

## Limits

- It relies on Mozilla's push service accepting a client that isn't Firefox. That works today, but Mozilla could stop it.
- SSO sign-in and passkey-only 2FA aren't supported. A passkey account can sign in with a backup code.
- The app registers itself in every project you're a member of. Choose which events page this device in each project's notification rules.
- After a suspend, the app notices the dead connection and rebuilds it within about 5 minutes. The push service queues pages sent in between and delivers them on reconnect.

## License

[MIT](LICENSE)
