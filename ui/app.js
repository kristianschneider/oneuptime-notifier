const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const $ = (id) => document.getElementById(id);
const loginForm = $("login");
const twoFactorForm = $("twofactor");
let twoFactorMethods = [];

function showError(message) {
  $("error").textContent = message || "";
  $("error").hidden = !message;
}

function busy(form, on) {
  for (const el of form.querySelectorAll("button, input, select")) el.disabled = on;
}

function timeAgo(seconds) {
  const diff = Math.max(0, Date.now() / 1000 - seconds);
  if (diff < 60) return "just now";
  if (diff < 3600) return `${Math.floor(diff / 60)} min ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} h ago`;
  return new Date(seconds * 1000).toLocaleString();
}

const CONNECTION = {
  connected: ["ok", "Listening for notifications", "Live"],
  connecting: ["warn", "Connecting to the push service…", "Connecting…"],
  error: ["bad", "Not connected", "Offline"],
  off: ["bad", "Not running", "Off"],
};

function render(state) {
  document.body.className = state.mode === "bar" ? "mode-bar" : "mode-full";
  if (state.error) showError(state.error);

  const [kind, text, short] = CONNECTION[state.connection] || CONNECTION.off;
  $("bar-status").className = `bar-status ${kind}`;
  $("bar-status").querySelector(".dot").className = `dot ${kind}`;
  $("bar-status").querySelector(".label").textContent = short;
  $("bar-status").title = text;
  $("badge").hidden = !state.unread;
  $("badge").textContent = state.unread > 9 ? "9+" : String(state.unread);

  const inTwoFactor = !state.signedIn && state.twoFactorPending && !twoFactorForm.hidden;
  loginForm.hidden = state.signedIn || inTwoFactor;
  twoFactorForm.hidden = state.signedIn || !inTwoFactor;
  $("main").hidden = !state.signedIn;
  $("back-to-dashboard").hidden = !state.signedIn;
  if (!state.signedIn) {
    if (state.email) loginForm.email.value ||= state.email;
    if (state.server) loginForm.server.value = state.server;
    return;
  }

  $("dot").className = `dot ${kind}`;
  $("conn-text").textContent = text;
  $("account").textContent = `${state.email || ""} · ${state.server.replace(/^https?:\/\//, "")}`;
  $("autostart").checked = state.autostart;

  $("devices").replaceChildren(
    ...state.devices.map((d) => {
      const li = document.createElement("li");
      li.className = "row between";
      const name = document.createElement("span");
      name.textContent = d.project_name;
      const btn = document.createElement("button");
      btn.className = "small-btn";
      btn.textContent = "Send test";
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        btn.textContent = "Sending…";
        try {
          await invoke("send_test", { deviceId: d.device_id });
          btn.textContent = "Sent";
          showError("");
        } catch (e) {
          showError(String(e));
          btn.textContent = "Send test";
        }
        setTimeout(() => { btn.disabled = false; btn.textContent = "Send test"; }, 4000);
      });
      li.append(name, btn);
      return li;
    }),
  );
  $("no-devices").hidden = state.devices.length > 0;

  $("recent").replaceChildren(
    ...state.recent.map((n) => {
      const li = document.createElement("li");
      li.className = "notification" + (n.url ? " clickable" : "");
      const title = document.createElement("strong");
      title.textContent = n.title;
      const body = document.createElement("div");
      body.textContent = n.body;
      const when = document.createElement("div");
      when.className = "muted small";
      when.textContent = timeAgo(n.at);
      li.append(title, body, when);
      if (n.url) {
        li.title = "Open in the dashboard";
        li.addEventListener("click", () => invoke("show_dashboard", { url: n.url }).catch((e) => showError(String(e))));
      }
      return li;
    }),
  );
  $("no-recent").hidden = state.recent.length > 0;
}

async function refresh() {
  render(await invoke("get_state"));
}

function showTwoFactor(methods) {
  twoFactorMethods = methods;
  twoFactorForm.method.replaceChildren(
    ...methods.map((m) => {
      const o = document.createElement("option");
      o.value = m.id;
      o.textContent = m.name;
      return o;
    }),
  );
  $("method-row").hidden = methods.length < 2;
  twoFactorForm.backup.checked = methods.length === 0;
  updateBackupLabel();
  loginForm.hidden = true;
  twoFactorForm.hidden = false;
  twoFactorForm.code.value = "";
  twoFactorForm.code.focus();
}

function updateBackupLabel() {
  const backup = twoFactorForm.backup.checked;
  $("code-label").textContent = backup ? "Backup code" : "Code from your authenticator app";
  twoFactorForm.code.inputMode = backup ? "text" : "numeric";
}

loginForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  showError("");
  busy(loginForm, true);
  try {
    const result = await invoke("login", {
      server: loginForm.server.value,
      email: loginForm.email.value,
      password: loginForm.password.value,
    });
    if (result.done) {
      loginForm.password.value = "";
      await refresh();
    } else {
      showTwoFactor(result.methods);
    }
  } catch (err) {
    showError(String(err));
  } finally {
    busy(loginForm, false);
  }
});

twoFactorForm.backup.addEventListener("change", updateBackupLabel);

twoFactorForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  showError("");
  const backup = twoFactorForm.backup.checked;
  if (!backup && twoFactorMethods.length === 0) {
    showError("Your account only has passkeys, which need a browser. Use a backup code.");
    return;
  }
  busy(twoFactorForm, true);
  try {
    await invoke("verify_code", {
      methodId: backup ? null : twoFactorForm.method.value,
      code: twoFactorForm.code.value,
      backup,
    });
    loginForm.password.value = "";
    twoFactorForm.hidden = true;
    await refresh();
  } catch (err) {
    showError(String(err));
  } finally {
    busy(twoFactorForm, false);
  }
});

$("cancel-2fa").addEventListener("click", async () => {
  await invoke("cancel_login");
  twoFactorForm.hidden = true;
  loginForm.hidden = false;
  showError("");
});

$("resync").addEventListener("click", async (e) => {
  e.target.disabled = true;
  try {
    await invoke("resync");
    showError("");
  } catch (err) {
    showError(String(err));
  } finally {
    e.target.disabled = false;
    refresh();
  }
});

$("autostart").addEventListener("change", async (e) => {
  try {
    await invoke("set_autostart", { enabled: e.target.checked });
  } catch (err) {
    showError(String(err));
    e.target.checked = !e.target.checked;
  }
});

$("logout").addEventListener("click", async () => {
  if (!confirm("Sign out and stop notifications on this computer?")) return;
  await invoke("logout");
  showError("");
  refresh();
});

// Toolbar
$("nav-back").addEventListener("click", () => invoke("dashboard_back"));
$("nav-home").addEventListener("click", () => invoke("dashboard_home"));
$("gear").addEventListener("click", () => invoke("set_mode", { mode: "full" }));
$("bell").addEventListener("click", async () => {
  await invoke("set_mode", { mode: "full" });
  $("recent-card").scrollIntoView();
});
$("back-to-dashboard").addEventListener("click", () => {
  showError("");
  invoke("set_mode", { mode: "bar" });
});

listen("state-changed", refresh);
setInterval(refresh, 30000); // keeps the "x min ago" labels fresh
refresh();
