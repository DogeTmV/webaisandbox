"""Local PC Worker — outbound poller (Layer 3), Control Center gate (Layer 4c), Docker cage (Layer 5).

Usage:
    python worker/worker.py mint                           # Mint Gen 1 key (10 -> 20 -> 30 -> 40 = 100 cap)
    python worker/worker.py run                            # Start outbound polling loop
    python worker/worker.py trust [list|remove <id>|clear]
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Optional

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from worker.policy import audit_with_ollama, check_hard_rules  # noqa: E402

MAX_OUTPUT_BYTES = 24576
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


def _load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))


_load_dotenv(Path(__file__).resolve().parent / ".env")

RELAY_URL = os.environ.get("RELAY_URL", "http://127.0.0.1:8000").rstrip("/")
WALL_PASSWORD = os.environ.get("WALL_PASSWORD", "").strip()
DEVICE_TOKEN = os.environ.get("DEVICE_TOKEN", "").strip()
WORKSPACE_DIR = Path(os.environ.get("WORKSPACE_DIR", str(ROOT / "workspace"))).resolve()
CONTAINER_RUNTIME = os.environ.get("CONTAINER_RUNTIME", "docker").strip()
SANDBOX_IMAGE = os.environ.get("SANDBOX_IMAGE", "web-ai-sandbox:latest").strip()
CONTAINER_UID_GID = os.environ.get("CONTAINER_UID_GID", "1000:1000").strip()
CONTAINER_TIMEOUT = int(os.environ.get("CONTAINER_TIMEOUT_SECONDS", "25"))
POLL_INTERVAL = float(os.environ.get("POLL_INTERVAL_SECONDS", "2.0"))
ENABLE_OLLAMA = os.environ.get("ENABLE_OLLAMA_AUDITOR", "true").lower() in ("1", "true", "yes")
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434").strip()
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5-coder:3b").strip()
TRUST_AUDITOR_ALLOW = os.environ.get("TRUST_AUDITOR_ALLOW", "false").lower() in ("1", "true", "yes")

WORKER_DIR = Path(__file__).resolve().parent
STATE_DIR = WORKER_DIR / "ui_state"
PENDING_PATH = STATE_DIR / "pending.json"
DECISIONS_DIR = STATE_DIR / "decisions"
HISTORY_PATH = STATE_DIR / "history.jsonl"
HEARTBEAT_PATH = STATE_DIR / "worker_heartbeat.json"
TRUSTED_RULES_PATH = WORKER_DIR / "trusted_rules.json"
ENABLE_CONTROL_APP = os.environ.get("ENABLE_CONTROL_APP", "true").lower() in ("1", "true", "yes")

_TRUST_FORBIDDEN_TOKENS = (";", "&", "|", "`", "$", ">", "<", "\n", "\r", "\x00")
_TRUST_BLOCKED_BINS = frozenset({
    "sh", "bash", "zsh", "dash", "fish", "python", "python3", "node",
    "npm", "npx", "yarn", "pnpm", "pip", "pip3", "perl", "ruby", "php", "lua",
    "go", "cargo", "rustc", "gcc", "g++", "clang", "make", "cmake",
    "eval", "exec", "env", "xargs", "source", ".",
})
_TRUST_BLOCKED_FIND_FLAGS = frozenset({
    "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls",
})


def _headers() -> dict[str, str]:
    return {
        "Authorization": f"Bearer {WALL_PASSWORD}",
        "X-Device-Token": DEVICE_TOKEN,
    }


def _truncate(text: str, max_bytes: int = MAX_OUTPUT_BYTES) -> str:
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return text
    marker = f"\n[...truncated {len(raw) - max_bytes} bytes...]"
    keep = max(0, max_bytes - len(marker.encode("utf-8")))
    return raw[:keep].decode("utf-8", errors="ignore") + marker


def _check_config() -> None:
    if not WALL_PASSWORD or not DEVICE_TOKEN:
        raise SystemExit("Missing WALL_PASSWORD or DEVICE_TOKEN in worker/.env. Run `python scripts/setup.py` first.")
    if CONTAINER_UID_GID in ("0:0", "0", "root", "root:root"):
        raise SystemExit("REFUSED: CONTAINER_UID_GID cannot be root (0:0).")
    if not WORKSPACE_DIR.exists():
        WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)


def _check_container_runtime() -> None:
    try:
        res = subprocess.run(
            [CONTAINER_RUNTIME, "image", "inspect", SANDBOX_IMAGE],
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
        )
    except FileNotFoundError:
        raise SystemExit(f"Container runtime '{CONTAINER_RUNTIME}' not found. Install Docker Desktop (or Podman) first.")
    if res.returncode != 0:
        raise SystemExit(
            f"Sandbox image '{SANDBOX_IMAGE}' not found. Build it first:\n"
            "  Linux/macOS: bash sandbox/build_sandbox.sh\n"
            "  Windows PS:  .\\sandbox\\build_sandbox.ps1"
        )


def _ensure_state_dirs() -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    DECISIONS_DIR.mkdir(parents=True, exist_ok=True)
    for d in (STATE_DIR, DECISIONS_DIR):
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    _ensure_state_dirs()
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def _safe_cmd_id(raw: Any) -> Optional[str]:
    val = str(raw or "").strip()
    if SAFE_ID_RE.match(val):
        return val
    return None


def _write_heartbeat() -> None:
    try:
        _atomic_write_json(HEARTBEAT_PATH, {"updated_at": time.time()})
    except OSError:
        pass


def _clear_pending() -> None:
    try:
        _atomic_write_json(PENDING_PATH, {"requests": []})
    except OSError:
        pass


def _append_history(
    cmd_id: str,
    command: str,
    status: str,
    exit_code: Optional[int],
    layer: str,
    reason: str,
    stdout: str,
    stderr: str,
) -> None:
    _ensure_state_dirs()
    record = {
        "timestamp": time.time(),
        "command_id": cmd_id,
        "command": command,
        "status": status,
        "exit_code": exit_code,
        "decision_layer": layer,
        "decision_reason": reason[:500],
        "stdout": _truncate(stdout),
        "stderr": _truncate(stderr),
    }
    line = json.dumps(record, ensure_ascii=False) + "\n"
    try:
        fd = os.open(str(HISTORY_PATH), os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            os.write(fd, line.encode("utf-8", errors="replace"))
        finally:
            os.close(fd)
    except OSError:
        pass


def _print_events(client: httpx.Client) -> None:
    r = client.get(f"{RELAY_URL}/worker/session/events", headers=_headers(), timeout=10)
    if r.status_code != 200:
        return
    for ev in r.json().get("events", []):
        etype = ev.get("event_type")
        payload = ev.get("payload", {})
        if etype == "key_rotated":
            print("\n" + "=" * 68)
            print(f"[MIRROR] KEY ROTATED -> Gen {payload.get('generation')} (quota {payload.get('quota_limit')}, total used {payload.get('total_used')}/100)")
            print(f"New active key: {payload.get('session_key')}")
            print("(Old key is now retired; reusing it will kill the entire session.)")
            print("=" * 68 + "\n")
        elif etype == "security_alert":
            print("\n" + "!" * 68)
            print(f"[SECURITY ALERT] {payload.get('message')}")
            print(f"Reused generation: {payload.get('reused_generation')}")
            print("!" * 68 + "\n")
        elif etype == "session_exhausted":
            print("\n" + "-" * 68)
            print(f"[SESSION COMPLETE] {payload.get('message')}")
            print("Run `python worker/worker.py mint` to start a new session.")
            print("-" * 68 + "\n")


def _can_trust_command(command: str) -> tuple[bool, str]:
    stripped = command.strip()
    if not stripped:
        return False, "Blank command cannot be trusted."
    if any(tok in stripped for tok in _TRUST_FORBIDDEN_TOKENS):
        return False, "Trust disabled: command contains shell chaining, piping, redirection, or substitution."
    try:
        tokens = shlex.split(stripped, posix=True)
    except ValueError:
        return False, "Trust disabled: command has malformed quoting."
    if not tokens:
        return False, "Trust disabled: empty command."
    binary = Path(tokens[0]).name.lower()
    if binary in _TRUST_BLOCKED_BINS:
        return False, f"Trust disabled: '{binary}' executes code or scripts that can change on disk."
    if binary == "find" and any(t in _TRUST_BLOCKED_FIND_FLAGS for t in tokens[1:]):
        return False, "Trust disabled: 'find' includes write/delete/exec flags."
    return True, "Saves this exact command string to worker/trusted_rules.json."


def _load_trusted_rules() -> list[dict[str, Any]]:
    if not TRUSTED_RULES_PATH.exists():
        return []
    try:
        data = json.loads(TRUSTED_RULES_PATH.read_text(encoding="utf-8"))
        entries = data.get("exact_commands", [])
        return entries if isinstance(entries, list) else []
    except Exception:
        return []


def _save_trusted_rules(entries: list[dict[str, Any]]) -> None:
    _atomic_write_json(TRUSTED_RULES_PATH, {"version": 1, "exact_commands": entries})


def _is_trusted_command(command: str) -> bool:
    can_trust, _ = _can_trust_command(command)
    if not can_trust:
        return False
    target = command.strip()
    return any(str(e.get("command", "")).strip() == target for e in _load_trusted_rules())


def _add_trusted_command(command: str) -> Optional[str]:
    can_trust, _ = _can_trust_command(command)
    if not can_trust:
        return None
    target = command.strip()
    entries = _load_trusted_rules()
    for e in entries:
        if str(e.get("command", "")).strip() == target:
            return str(e.get("id"))
    rule_id = uuid.uuid4().hex[:8]
    entries.append({"id": rule_id, "command": target, "added_at": int(time.time())})
    _save_trusted_rules(entries)
    return rule_id


def _prompt_human_approval_terminal(command: str, risk_level: str, summary: str, reason: str) -> str:
    """Fallback terminal prompt when ENABLE_CONTROL_APP=false."""
    can_trust, trust_note = _can_trust_command(command)
    print("\n" + "=" * 68)
    print(f"[APPROVAL REQUIRED] Risk: {risk_level.upper()}")
    print(f"Summary : {summary}")
    print(f"Auditor : {reason}")
    print(f"Command : {command}")
    if not can_trust:
        print(f"Trust   : {trust_note}")
    print("=" * 68)
    prompt = "Action? [D]eny / [a]llow once / [t]rust exact: " if can_trust else "Action? [D]eny / [a]llow once: "
    try:
        answer = input(prompt).strip().lower()
    except EOFError:
        return "deny"
    if answer in ("a", "y", "yes", "allow"):
        return "allow_once"
    if can_trust and answer in ("t", "trust"):
        return "allow_trust"
    return "deny"


def _wait_control_app_decision(
    command: str,
    risk_level: str,
    summary: str,
    reason: str,
    layer: str,
    command_id: str,
    expires_at: float,
) -> str:
    """Layer 4c: Quiet file-IPC approval gate read by worker/control_app.py (zero popups/notifications)."""
    cid = _safe_cmd_id(command_id)
    if not cid:
        return "deny"

    _ensure_state_dirs()
    decision_file = DECISIONS_DIR / f"{cid}.json"
    if decision_file.exists():
        try:
            decision_file.unlink()
        except OSError:
            pass

    can_trust, trust_note = _can_trust_command(command)
    now = time.time()
    req_entry = {
        "command_id": cid,
        "command": command,
        "risk_level": risk_level,
        "summary": summary,
        "reason": reason,
        "layer": layer,
        "can_trust": can_trust,
        "trust_note": trust_note,
        "created_at": now,
        "expires_at": max(now + 5.0, expires_at),
    }
    _atomic_write_json(PENDING_PATH, {"requests": [req_entry]})
    print(f"[PENDING 4c] {cid}: waiting for decision in Control Center Approvals tab...")

    last_hb = 0.0
    deadline = float(req_entry["expires_at"])
    try:
        while time.time() < deadline:
            t = time.time()
            if t - last_hb >= 2.0:
                _write_heartbeat()
                last_hb = t
            if decision_file.exists():
                try:
                    data = json.loads(decision_file.read_text(encoding="utf-8"))
                    action = str(data.get("action", "deny")).lower()
                except Exception:
                    action = "deny"
                try:
                    decision_file.unlink()
                except OSError:
                    pass
                if action == "allow_trust" and can_trust:
                    return "allow_trust"
                if action == "allow_once":
                    return "allow_once"
                return "deny"
            time.sleep(0.25)
        return "expired"
    finally:
        _clear_pending()
        if decision_file.exists():
            try:
                decision_file.unlink()
            except OSError:
                pass


def _run_in_sandbox(command: str) -> tuple[str, int, str, str]:
    """Layer 5: Run inside locked-down container with ZERO host shell parsing (shell=False)."""
    cname = f"wai-sbx-{uuid.uuid4().hex[:12]}"
    docker_cmd = [
        CONTAINER_RUNTIME, "run", "--rm",
        "--name", cname,
        "--network=none",
        "--read-only",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=128m",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=128",
        "--memory=1g",
        "--cpus=1",
        "--user", CONTAINER_UID_GID,
        "--env", "HOME=/tmp",
        "--env", "PYTHONDONTWRITEBYTECODE=1",
        "--mount", f"type=bind,source={str(WORKSPACE_DIR)},target=/workspace",
        "--workdir", "/workspace",
        SANDBOX_IMAGE,
        "bash", "-c", command,
    ]
    try:
        proc = subprocess.run(
            docker_cmd,
            capture_output=True,
            text=True,
            timeout=CONTAINER_TIMEOUT,
            shell=False,
        )
        status = "completed" if proc.returncode == 0 else "failed"
        return status, proc.returncode, _truncate(proc.stdout), _truncate(proc.stderr)
    except subprocess.TimeoutExpired:
        subprocess.run([CONTAINER_RUNTIME, "rm", "-f", cname], capture_output=True, timeout=10, shell=False)
        return "failed", 124, "", f"Sandbox command timed out after {CONTAINER_TIMEOUT}s and container was killed."
    except Exception as exc:
        return "failed", 1, "", f"Sandbox execution error: {type(exc).__name__}: {exc}"


def _handle_command(client: httpx.Client, item: dict[str, Any]) -> None:
    cmd_id = item["command_id"]
    command = item["command"]
    expires_at = float(item["expires_at"])

    def record_and_post(status: str, exit_code: Optional[int], stdout: str, stderr: str, layer: str, reason: str) -> None:
        safe_out = _truncate(stdout)
        safe_err = _truncate(stderr)
        _append_history(cmd_id, command, status, exit_code, layer, reason, safe_out, safe_err)
        client.post(
            f"{RELAY_URL}/worker/commands/{cmd_id}/result",
            headers=_headers(),
            json={
                "status": status,
                "exit_code": exit_code,
                "stdout": safe_out,
                "stderr": safe_err,
                "decision_layer": layer,
                "decision_reason": reason[:500],
            },
            timeout=15,
        )

    if not _safe_cmd_id(cmd_id):
        print(f"[DROP] Invalid command_id rejected: {cmd_id!r}")
        return

    if time.time() >= expires_at:
        print(f"[DROP] {cmd_id}: expired locally before execution.")
        record_and_post("expired", None, "", "", "layer3_local_ttl", "Expired locally before execution.")
        return

    # Layer 4a: Deterministic hard rules (trusted rules can NEVER bypass BLOCK)
    decision = check_hard_rules(command)
    if decision.verdict == "BLOCK":
        print(f"[BLOCK 4a] {cmd_id}: {decision.summary} | cmd={command}")
        record_and_post("blocked", None, "", f"Blocked by Layer 4a: {decision.summary}", decision.layer, decision.reason)
        return

    # Layer 4b: Stateless local auditor (only for gray-area commands)
    if decision.layer == "layer4a_escalate":
        print(f"[AUDIT 4b] Inspecting {cmd_id} with stateless auditor ({OLLAMA_MODEL})...")
        decision = audit_with_ollama(
            command=command,
            ollama_url=OLLAMA_URL,
            model=OLLAMA_MODEL,
            trust_auditor_allow=TRUST_AUDITOR_ALLOW,
            enabled=ENABLE_OLLAMA,
        )
        if decision.verdict == "BLOCK":
            print(f"[BLOCK 4b] {cmd_id}: {decision.summary} | cmd={command}")
            record_and_post("blocked", None, "", f"Blocked by Layer 4b: {decision.summary}", decision.layer, decision.reason)
            return

    # Layer 4c: Local trust list -> quiet Control Center app
    if decision.verdict == "ASK_HUMAN":
        if _is_trusted_command(command):
            print(f"[AUTO-ALLOW trusted] {cmd_id}: {command}")
            exec_layer = "layer4c_trusted+layer5_docker"
        else:
            if ENABLE_CONTROL_APP:
                action = _wait_control_app_decision(
                    command=command,
                    risk_level=decision.risk_level,
                    summary=decision.summary,
                    reason=decision.reason,
                    layer=decision.layer,
                    command_id=cmd_id,
                    expires_at=expires_at,
                )
            else:
                action = _prompt_human_approval_terminal(command, decision.risk_level, decision.summary, decision.reason)

            if action == "expired":
                print(f"[DROP] {cmd_id}: approval timed out in Control Center.")
                record_and_post("expired", None, "", "Approval timed out before decision.", "layer4c_timeout", decision.summary)
                return
            if action == "deny":
                print(f"[DENIED 4c] {cmd_id}")
                record_and_post("denied", None, "", "Denied by user in local Control Center.", "layer4c_human", decision.summary)
                return
            if action == "allow_trust":
                rid = _add_trusted_command(command)
                print(f"[TRUSTED 4c] {cmd_id} saved as rule {rid}: {command}")
                exec_layer = "layer4c_trusted_saved+layer5_docker"
            else:
                exec_layer = "layer4c_approved+layer5_docker"
    else:
        print(f"[AUTO-ALLOW {decision.layer}] {cmd_id}: {command}")
        exec_layer = f"{decision.layer}+layer5_docker"

    if time.time() >= expires_at + 120:
        print(f"[DROP] {cmd_id}: approval took >120s past expiry.")
        record_and_post("expired", None, "", "", "layer4c_timeout", "Approval waited too long past expiry.")
        return

    status, code, out, err = _run_in_sandbox(command)
    print(f"[DONE] {cmd_id}: status={status} exit={code}")
    record_and_post(status, code, out, err, exec_layer, decision.summary)


def cmd_mint() -> None:
    _check_config()
    with httpx.Client() as client:
        r = client.post(f"{RELAY_URL}/worker/session/mint", headers=_headers(), timeout=15)
        if r.status_code != 200:
            raise SystemExit(f"Failed to mint session ({r.status_code}): {r.text}")
        d = r.json()
    print("\n" + "=" * 68)
    print(f"NEW SESSION MINTED: {d['session_id']}")
    print(f"Quota Schedule    : {d['quota_schedule']} (hard cap = {d['total_cap']} commands)")
    print(f"Gen 1 Key (10 cmds): {d['session_key']}")
    print("Keep this key out of public URLs. Paste ONLY the active session key.")
    print("=" * 68 + "\n")


def cmd_trust(args: list[str]) -> None:
    if not args or args[0] == "list":
        entries = _load_trusted_rules()
        if not entries:
            print("No trusted commands saved yet.")
            return
        print(f"Trusted exact commands ({TRUSTED_RULES_PATH}):")
        for e in entries:
            print(f"  [{e.get('id')}]  {e.get('command')}")
        return
    if args[0] == "remove" and len(args) == 2:
        rid = args[1].strip()
        entries = _load_trusted_rules()
        kept = [e for e in entries if str(e.get("id")) != rid]
        if len(kept) == len(entries):
            raise SystemExit(f"Rule ID not found: {rid}")
        _save_trusted_rules(kept)
        print(f"Removed trusted rule {rid}.")
        return
    if args[0] == "clear" and len(args) == 1:
        _save_trusted_rules([])
        print("Cleared all trusted commands.")
        return
    raise SystemExit("Usage: python worker/worker.py trust [list | remove <id> | clear]")


def cmd_run() -> None:
    _check_config()
    _check_container_runtime()
    _ensure_state_dirs()
    _clear_pending()
    _write_heartbeat()
    print("=" * 68)
    print("Web AI Sandbox Relay — PC Worker ONLINE (outbound polling only)")
    print(f"Relay     : {RELAY_URL}")
    print(f"Workspace : {WORKSPACE_DIR}")
    print(f"Runtime   : {CONTAINER_RUNTIME} ({SANDBOX_IMAGE}, uid={CONTAINER_UID_GID}, --network=none)")
    print(f"Auditor   : {'ON (' + OLLAMA_MODEL + ')' if ENABLE_OLLAMA else 'OFF (fail-closed -> manual approval)'}")
    print(f"Approval  : {'Control Center app (quiet, no notifications)' if ENABLE_CONTROL_APP else 'terminal prompt'} | trust={TRUSTED_RULES_PATH.name}")
    print("Press Ctrl+C to stop.")
    print("=" * 68)

    with httpx.Client() as client:
        while True:
            try:
                _write_heartbeat()
                _print_events(client)
                r = client.get(f"{RELAY_URL}/worker/commands/next", headers=_headers(), timeout=15)
                if r.status_code == 200:
                    _handle_command(client, r.json())
                    continue
                if r.status_code == 204:
                    time.sleep(POLL_INTERVAL)
                    continue
                print(f"[WARN] Unexpected relay status {r.status_code}: {r.text[:200]}")
                time.sleep(POLL_INTERVAL * 2)
            except KeyboardInterrupt:
                _clear_pending()
                print("\nWorker stopped cleanly.")
                break
            except Exception as exc:
                print(f"[WARN] Poll error: {type(exc).__name__}: {exc}")
                time.sleep(POLL_INTERVAL * 2)


def main() -> None:
    if len(sys.argv) >= 2 and sys.argv[1] == "trust":
        cmd_trust(sys.argv[2:])
        return
    if len(sys.argv) != 2 or sys.argv[1] not in ("mint", "run"):
        raise SystemExit("Usage: python worker/worker.py [mint|run|trust]")
    if sys.argv[1] == "mint":
        cmd_mint()
    else:
        cmd_run()


if __name__ == "__main__":
    main()
