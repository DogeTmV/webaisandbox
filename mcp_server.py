"""Thin FastMCP wrapper exposing ONLY the sandbox command endpoints on 127.0.0.1:8001.

Keeps /worker/* and /login strictly off the tunnel.
Reads WALL_PASSWORD from worker/.env so it can talk locally to 127.0.0.1:8000.
"""
from __future__ import annotations

import os
import time
import uuid
from pathlib import Path

import httpx
from fastapi import FastAPI
from fastmcp import FastMCP

ROOT = Path(__file__).resolve().parent


def _load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))


_load_dotenv(ROOT / "worker" / ".env")

RELAY_URL = os.environ.get("RELAY_URL", "http://127.0.0.1:8000").rstrip("/")
WALL_PASSWORD = os.environ.get("WALL_PASSWORD", "").strip()

if not WALL_PASSWORD:
    raise RuntimeError("Missing WALL_PASSWORD in worker/.env")

mcp = FastMCP("Web AI Sandbox Relay")


def _headers(session_key: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {WALL_PASSWORD}"}
    if session_key:
        h["X-Session-Key"] = session_key.strip()
    return h


@mcp.tool
def run_sandbox_command(
    session_key: str,
    command: str,
    ttl_seconds: int = 60,
    wait_seconds: int = 20,
) -> dict:
    """Queue a shell command in the local Docker sandbox using the active session key.

    Waits up to `wait_seconds` (max 45) for a quick result. If the command is waiting
    for manual human approval in Control Center, returns its `command_id` with status
    'pending' so you can poll it with `get_sandbox_result`.
    """
    command_id = str(uuid.uuid4())
    ttl = max(10, min(int(ttl_seconds), 60))
    wait_s = max(0, min(int(wait_seconds), 45))

    with httpx.Client(timeout=15) as client:
        r = client.post(
            f"{RELAY_URL}/commands",
            headers=_headers(session_key),
            json={
                "command_id": command_id,
                "command": command,
                "ttl_seconds": ttl,
            },
        )
        if r.status_code != 200:
            return {"error": f"relay_status_{r.status_code}", "detail": r.text}

        submit_info = r.json()
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            res = client.get(f"{RELAY_URL}/commands/{command_id}", headers=_headers())
            if res.status_code == 200:
                data = res.json()
                if data.get("status") not in ("queued", "pending", "claimed", "running"):
                    return {**submit_info, **data}
            time.sleep(0.75)

        return {
            **submit_info,
            "command_id": command_id,
            "status": "pending",
            "note": "Still waiting (likely for Control Center approval). Call get_sandbox_result later.",
        }


@mcp.tool
def get_sandbox_result(command_id: str) -> dict:
    """Check the status and output of a previously submitted sandbox command."""
    with httpx.Client(timeout=15) as client:
        r = client.get(f"{RELAY_URL}/commands/{command_id.strip()}", headers=_headers())
        if r.status_code != 200:
            return {"error": f"relay_status_{r.status_code}", "detail": r.text}
        return r.json()


mcp_app = mcp.http_app(path="/", json_response=True, stateless_http=True)
app = FastAPI(lifespan=mcp_app.lifespan)
app.mount("/mcp", mcp_app)
