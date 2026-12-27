"""Minimal zero-dependency HTML UI for the Outer Wall login & test dashboard.

All dynamic output is rendered via textContent (never innerHTML) to prevent XSS
if sandbox output contains HTML or <script> tags.
"""
from __future__ import annotations

LOGIN_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Relay Gate</title>
  <style>
    :root { color-scheme: dark; }
    body { margin:0; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; background:#0d1117; color:#e6edf3; display:grid; place-items:center; min-height:100vh; }
    .card { width:min(420px,92vw); background:#161b22; border:1px solid #30363d; border-radius:12px; padding:28px; box-sizing:border-box; }
    h1 { margin:0 0 8px; font-size:18px; }
    p { margin:0 0 18px; font-size:12px; color:#8b949e; line-height:1.5; }
    input { width:100%; padding:11px 12px; box-sizing:border-box; border-radius:8px; border:1px solid #30363d; background:#0d1117; color:#e6edf3; font-family:inherit; font-size:13px; }
    button { margin-top:12px; width:100%; padding:11px; border:0; border-radius:8px; background:#238636; color:#fff; font-weight:600; font-family:inherit; cursor:pointer; }
    button:hover { background:#2ea043; }
    .err { margin-top:12px; color:#f85149; font-size:12px; min-height:16px; }
  </style>
</head>
<body>
  <form class="card" id="loginForm">
    <h1>Layer 1 — Outer Gate</h1>
    <p>Enter your 48-character wall password. Never share this secret with a Web AI chat prompt.</p>
    <input id="pw" type="password" autocomplete="current-password" placeholder="48-char wall password" required />
    <button type="submit">Unlock Relay</button>
    <div class="err" id="err"></div>
  </form>
  <script>
    const form = document.getElementById("loginForm");
    const err = document.getElementById("err");
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      err.textContent = "";
      try {
        const res = await fetch("/login", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Requested-With": "web-ai-relay" },
          body: JSON.stringify({ password: document.getElementById("pw").value }),
        });
        if (res.ok) {
          location.href = "/dashboard";
          return;
        }
        const data = await res.json().catch(() => ({}));
        err.textContent = (typeof data.detail === "string" ? data.detail : (data.detail && data.detail.message)) || data.message || ("Access denied (" + res.status + ")");
      } catch {
        err.textContent = "Network error.";
      }
    });
  </script>
</body>
</html>
"""

DASHBOARD_HTML = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Web AI Sandbox Relay</title>
  <style>
    :root { color-scheme: dark; }
    body { margin:0; padding:24px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; background:#0d1117; color:#e6edf3; }
    .wrap { max-width:860px; margin:0 auto; display:grid; gap:16px; }
    .card { background:#161b22; border:1px solid #30363d; border-radius:12px; padding:18px; }
    .row { display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; }
    h1 { margin:0; font-size:17px; }
    .stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:10px; margin-top:12px; }
    .stat { background:#0d1117; border:1px solid #21262d; border-radius:8px; padding:10px 12px; }
    .label { font-size:11px; color:#8b949e; }
    .val { font-size:16px; font-weight:700; margin-top:4px; }
    label { display:block; font-size:12px; color:#8b949e; margin:12px 0 5px; }
    input, textarea { width:100%; box-sizing:border-box; border-radius:8px; border:1px solid #30363d; background:#0d1117; color:#e6edf3; padding:10px 12px; font-family:inherit; font-size:13px; }
    textarea { min-height:84px; resize:vertical; }
    button { padding:9px 14px; border:0; border-radius:8px; font-family:inherit; font-weight:600; cursor:pointer; }
    .btn-primary { background:#238636; color:#fff; margin-top:12px; }
    .btn-secondary { background:#21262d; color:#e6edf3; border:1px solid #30363d; }
    .alert { background:#3d1d1f; border:1px solid #f85149; border-radius:8px; padding:12px; font-size:12px; white-space:pre-wrap; display:none; }
    .rotate { background:#1c2d42; border:1px solid #58a6ff; border-radius:8px; padding:12px; font-size:12px; display:none; }
    .keybox { font-weight:700; word-break:break-all; padding:8px; margin:8px 0; background:#0d1117; border-radius:6px; border:1px solid #30363d; }
    pre { background:#0d1117; border:1px solid #21262d; border-radius:8px; padding:12px; overflow:auto; font-size:12px; white-space:pre-wrap; word-break:break-word; max-height:360px; }
    .muted { color:#8b949e; font-size:12px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <div class="row">
        <h1>Web AI Sandbox Relay — Dashboard</h1>
        <button class="btn-secondary" id="logoutBtn" type="button">Lock / Logout</button>
      </div>
      <div class="stats">
        <div class="stat"><div class="label">Session Status</div><div class="val" id="sStatus">-</div></div>
        <div class="stat"><div class="label">Active Generation</div><div class="val" id="sGen">-</div></div>
        <div class="stat"><div class="label">Key Remaining</div><div class="val" id="sRem">-</div></div>
        <div class="stat"><div class="label">Total Cap (10+20+30+40)</div><div class="val" id="sTotal">-</div></div>
      </div>
    </div>

    <div class="rotate" id="rotateBox">
      <div><strong>Key rotated!</strong> Old key is now retired (reusing it kills the session). New active key (also mirrored on your PC terminal):</div>
      <div class="keybox" id="newKeyVal"></div>
      <button class="btn-secondary" id="copyKeyBtn" type="button">Copy New Key</button>
    </div>

    <div class="alert" id="alertBox"></div>

    <form class="card" id="cmdForm">
      <h1 style="font-size:15px;">Submit Sandboxed Command</h1>
      <div class="muted">Layer 2 checks your rotating key + auto-generated nonce. Your PC worker audits &amp; executes inside Docker (--network=none).</div>
      <label for="sessionKey">Active Rotating Session Key</label>
      <input id="sessionKey" type="password" placeholder="Paste Gen 1 / 2 / 3 / 4 key" required />
      <label for="cmd">Command (runs inside /workspace)</label>
      <textarea id="cmd" placeholder="ls -la" required></textarea>
      <label for="ttl">Queue TTL seconds (10–60)</label>
      <input id="ttl" type="number" min="10" max="60" value="60" />
      <button class="btn-primary" type="submit">Queue Command</button>
    </form>

    <div class="card">
      <div class="row">
        <h1 style="font-size:15px;">Latest Command Output</h1>
        <span class="muted" id="cmdMeta">No command sent yet.</span>
      </div>
      <pre id="output">(waiting)</pre>
    </div>
  </div>

  <script>
    let lastRotatedKey = "";
    const $ = (id) => document.getElementById(id);

    async function refreshStatus() {
      const res = await fetch("/api/status");
      if (res.status === 401) { location.href = "/"; return; }
      const d = await res.json();
      $("sStatus").textContent = d.status;
      $("sGen").textContent = d.has_session ? ("Gen " + d.current_gen) : "-";
      $("sRem").textContent = d.has_session ? (d.remaining_in_generation + " / " + d.quota_limit_in_generation) : "-";
      $("sTotal").textContent = d.has_session ? (d.total_used + " / " + d.total_cap) : ("0 / " + d.total_cap);
    }

    function showAlert(msg) {
      $("alertBox").textContent = msg;
      $("alertBox").style.display = msg ? "block" : "none";
    }

    $("copyKeyBtn").addEventListener("click", async () => {
      if (!lastRotatedKey) return;
      await navigator.clipboard.writeText(lastRotatedKey).catch(() => {});
      $("copyKeyBtn").textContent = "Copied!";
      setTimeout(() => { $("copyKeyBtn").textContent = "Copy New Key"; }, 1200);
    });

    $("logoutBtn").addEventListener("click", async () => {
      await fetch("/logout", { method: "POST", headers: { "X-Requested-With": "web-ai-relay" } });
      location.href = "/";
    });

    async function pollResult(commandId) {
      for (let i = 0; i < 90; i++) {
        await new Promise((r) => setTimeout(r, 1500));
        const res = await fetch("/commands/" + encodeURIComponent(commandId));
        if (!res.ok) continue;
        const d = await res.json();
        $("cmdMeta").textContent = commandId + " | " + d.status + (d.decision_layer ? (" | " + d.decision_layer) : "");
        if (["completed", "blocked", "denied", "failed", "expired"].includes(d.status)) {
          let txt = "Status: " + d.status;
          if (d.exit_code !== null && d.exit_code !== undefined) txt += " (exit " + d.exit_code + ")";
          if (d.decision_reason) txt += "\nReason: " + d.decision_reason;
          if (d.stdout) txt += "\n\n--- STDOUT ---\n" + d.stdout;
          if (d.stderr) txt += "\n\n--- STDERR ---\n" + d.stderr;
          $("output").textContent = txt;
          refreshStatus();
          return;
        }
      }
      $("cmdMeta").textContent = commandId + " | polling timed out";
    }

    $("cmdForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      showAlert("");
      $("rotateBox").style.display = "none";
      const nonce = (crypto.randomUUID ? crypto.randomUUID() : ("cmd-" + Date.now() + "-" + Math.random().toString(16).slice(2)));
      const payload = {
        command_id: nonce,
        command: $("cmd").value,
        ttl_seconds: parseInt($("ttl").value || "60", 10),
      };
      const res = await fetch("/commands", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Requested-With": "web-ai-relay",
          "X-Session-Key": $("sessionKey").value.trim(),
        },
        body: JSON.stringify(payload),
      });
      const d = await res.json().catch(() => ({}));
      if (res.status === 401 && ((d.detail && d.detail.error === "wall_auth_required") || d.error === "wall_auth_required")) { location.href = "/"; return; }
      if (!res.ok) {
        const msg = (d.detail && typeof d.detail === "object") ? (d.detail.error + ": " + d.detail.message) : ((d.error || "error") + ": " + (d.message || d.detail || res.status));
        showAlert(msg);
        refreshStatus();
        return;
      }
      if (d.key_rotated && d.next_session_key) {
        lastRotatedKey = d.next_session_key;
        $("newKeyVal").textContent = d.next_session_key;
        $("rotateBox").style.display = "block";
        $("sessionKey").value = d.next_session_key;
      } else if (d.session_status === "exhausted") {
        showAlert("Hard cap (100 commands) reached! Mint a new Gen 1 session on your PC.");
      }
      $("cmdMeta").textContent = nonce + " | queued (waiting for PC worker...)";
      $("output").textContent = "Queued at " + new Date().toLocaleTimeString() + "... check your PC terminal if manual approval is needed.";
      refreshStatus();
      pollResult(nonce);
    });

    refreshStatus();
    setInterval(refreshStatus, 5000);
  </script>
</body>
</html>
"""
