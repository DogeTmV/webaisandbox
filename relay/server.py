"""FastAPI relay server exposing Layers 1, 2, and 3 over HTTPS.

Run locally for testing:
    uvicorn relay.server:app --host 127.0.0.1 --port 8000
"""
from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from relay.core import (
    CookieSigner,
    DEFAULT_TTL_SECONDS,
    RelayError,
    RelayStore,
    SlidingWindowRateLimiter,
    constant_time_hash_equals,
)
from relay.ui import DASHBOARD_HTML, LOGIN_HTML


def _load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))


BASE_DIR = Path(__file__).resolve().parent
_load_dotenv(BASE_DIR / ".env")

WALL_PASSWORD_HASH = os.environ.get("WALL_PASSWORD_HASH", "").strip()
DEVICE_TOKEN_HASH = os.environ.get("DEVICE_TOKEN_HASH", "").strip()
COOKIE_SECRET = os.environ.get("COOKIE_SECRET", "").strip()
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "true").lower() in ("1", "true", "yes")
TRUST_PROXY = os.environ.get("TRUST_PROXY", "false").lower() in ("1", "true", "yes")
ENABLE_KEY_MIRROR = os.environ.get("ENABLE_KEY_MIRROR", "true").lower() in ("1", "true", "yes")
DB_PATH = os.environ.get("RELAY_DB_PATH", str(BASE_DIR / "relay_state.db"))

if not (WALL_PASSWORD_HASH and DEVICE_TOKEN_HASH and COOKIE_SECRET):
    raise RuntimeError(
        "Missing relay secrets! Run `python scripts/setup.py` first to generate relay/.env."
    )

store = RelayStore(DB_PATH, enable_key_mirror=ENABLE_KEY_MIRROR)
signer = CookieSigner(COOKIE_SECRET)
limiter = SlidingWindowRateLimiter(max_attempts=5, window_seconds=60)
COOKIE_NAME = "wall_session"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield
    store.close()


app = FastAPI(title="Web AI Sandbox Relay", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    # Explicitly refuse secrets passed in URL query strings
    for forbidden in ("password", "wall_password", "key", "session_key", "token", "device_token"):
        if forbidden in request.query_params:
            return JSONResponse(
                status_code=400,
                content={"error": "secret_in_url_forbidden", "message": "Never pass secrets in URL query parameters."},
            )
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(RelayError)
async def relay_error_handler(_request: Request, exc: RelayError):
    return JSONResponse(status_code=exc.status_code, content={"error": exc.code, "message": exc.message})


def _client_ip(request: Request) -> str:
    if TRUST_PROXY:
        cf_ip = request.headers.get("CF-Connecting-IP")
        if cf_ip:
            return cf_ip.strip()
        xff = request.headers.get("X-Forwarded-For")
        if xff:
            return xff.split(",", 1)[0].strip()
    return request.client.host if request.client else "unknown"


def _extract_bearer(authorization: Optional[str]) -> str:
    if not authorization:
        return ""
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return ""


def require_wall_auth(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_wall_password: Optional[str] = Header(default=None),
) -> None:
    """Layer 1: Outer 48-char wall check via cookie OR Bearer/X-Wall-Password header."""
    candidate = _extract_bearer(authorization) or (x_wall_password or "").strip()
    if candidate:
        if constant_time_hash_equals(candidate, WALL_PASSWORD_HASH):
            return
        ip = _client_ip(request)
        limiter.record_failure(ip)
        raise HTTPException(status_code=401, detail={"error": "wall_auth_required", "message": "Invalid wall password."})

    cookie_val = request.cookies.get(COOKIE_NAME)
    if signer.verify(cookie_val):
        return
    raise HTTPException(status_code=401, detail={"error": "wall_auth_required", "message": "Wall authentication required."})


def require_worker_auth(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_wall_password: Optional[str] = Header(default=None),
    x_device_token: Optional[str] = Header(default=None),
) -> None:
    """Defense in depth: PC worker MUST present BOTH Outer Wall password AND Device Token."""
    require_wall_auth(request, authorization, x_wall_password)
    if not constant_time_hash_equals((x_device_token or "").strip(), DEVICE_TOKEN_HASH):
        raise HTTPException(status_code=401, detail={"error": "invalid_device_token", "message": "Valid X-Device-Token required."})


# --- Request models ---------------------------------------------------------

class LoginBody(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)


class CommandSubmitBody(BaseModel):
    command_id: str = Field(..., min_length=8, max_length=128)
    command: str = Field(..., min_length=1, max_length=4096)
    ttl_seconds: int = Field(default=DEFAULT_TTL_SECONDS, ge=10, le=60)


class WorkerResultBody(BaseModel):
    status: str
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    decision_layer: str = "layer5_docker"
    decision_reason: str = ""


# --- Layer 1 UI & Auth Routes ----------------------------------------------

@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    if signer.verify(request.cookies.get(COOKIE_NAME)):
        return HTMLResponse(DASHBOARD_HTML)
    return HTMLResponse(LOGIN_HTML)


@app.post("/login")
def login(body: LoginBody, request: Request, response: Response):
    ip = _client_ip(request)
    if limiter.is_limited(ip):
        raise HTTPException(status_code=429, detail="Too many failed login attempts. Wait 60 seconds.")
    if not constant_time_hash_equals(body.password, WALL_PASSWORD_HASH):
        limiter.record_failure(ip)
        raise HTTPException(status_code=401, detail="Invalid wall password.")
    limiter.clear(ip)
    token = signer.issue("wall")
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="strict",
        max_age=signer.ttl_seconds,
        path="/",
    )
    return {"ok": True}


@app.post("/logout", dependencies=[Depends(require_wall_auth)])
def logout(response: Response):
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"ok": True}


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    if not signer.verify(request.cookies.get(COOKIE_NAME)):
        return HTMLResponse(LOGIN_HTML, status_code=401)
    return HTMLResponse(DASHBOARD_HTML)


# --- Layer 2 & 3 AI / Client Routes ----------------------------------------

@app.get("/api/status", dependencies=[Depends(require_wall_auth)])
def api_status():
    return store.get_status()


@app.post("/commands", dependencies=[Depends(require_wall_auth)])
def submit_command(
    body: CommandSubmitBody,
    x_session_key: Optional[str] = Header(default=None),
):
    return store.enqueue_command(
        session_key=(x_session_key or "").strip(),
        command_id=body.command_id.strip(),
        command_text=body.command,
        ttl_seconds=body.ttl_seconds,
    )


@app.get("/commands/{command_id}", dependencies=[Depends(require_wall_auth)])
def get_command(command_id: str):
    item = store.get_command(command_id)
    if item is None:
        raise HTTPException(status_code=404, detail={"error": "command_not_found", "message": "Unknown command_id."})
    return item


# --- Layer 3 Outbound PC Worker Routes (Wall + Device Token required) -------

@app.post("/worker/session/mint", dependencies=[Depends(require_worker_auth)])
def worker_mint_session():
    return store.mint_session()


@app.get("/worker/session/events", dependencies=[Depends(require_worker_auth)])
def worker_pop_events():
    return {"events": store.pop_worker_events()}


@app.get("/worker/commands/next", dependencies=[Depends(require_worker_auth)])
def worker_next_command():
    cmd = store.claim_next_command()
    if cmd is None:
        return Response(status_code=204)
    return cmd


@app.post("/worker/commands/{command_id}/result", dependencies=[Depends(require_worker_auth)])
def worker_submit_result(command_id: str, body: WorkerResultBody):
    return store.submit_result(
        command_id=command_id,
        status=body.status,
        exit_code=body.exit_code,
        stdout=body.stdout,
        stderr=body.stderr,
        decision_layer=body.decision_layer,
        decision_reason=body.decision_reason,
    )
