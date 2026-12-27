"""Core security, auth, key-rotation, and queue engine (Layers 1, 2, 3).

Pure Python standard library + SQLite (WAL mode) so state persists across
restarts (retired key hashes must NEVER be forgotten mid-session) and every
rotation / tripwire transition executes atomically.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import sqlite3
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

# Expanding quota chain: 10 + 20 + 30 + 40 = 100 hard ceiling
QUOTA_SCHEDULE: tuple[int, ...] = (10, 20, 30, 40)
TOTAL_COMMAND_CAP: int = sum(QUOTA_SCHEDULE)
MAX_COMMAND_CHARS: int = 4096
MAX_OUTPUT_BYTES: int = 24576  # 24 KB stdout/stderr cap
MIN_TTL_SECONDS: int = 10
MAX_TTL_SECONDS: int = 60
DEFAULT_TTL_SECONDS: int = 60
MIRROR_TTL_SECONDS: int = 300  # 5 minutes max transient pickup window
COMMAND_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def constant_time_hash_equals(candidate_plaintext: str, expected_hex_hash: str) -> bool:
    if not candidate_plaintext or not expected_hex_hash:
        return False
    digest = sha256_hex(candidate_plaintext)
    return hmac.compare_digest(digest, expected_hex_hash.lower())


def truncate_text(text: str, max_bytes: int = MAX_OUTPUT_BYTES) -> str:
    if not text:
        return ""
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return text
    marker = f"\n[...truncated {len(raw) - max_bytes} bytes...]"
    keep = max(0, max_bytes - len(marker.encode("utf-8")))
    return raw[:keep].decode("utf-8", errors="ignore") + marker


class SlidingWindowRateLimiter:
    """In-memory per-IP sliding window rate limiter for the login wall."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 60) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def is_limited(self, key: str, now: Optional[float] = None) -> bool:
        now = time.time() if now is None else now
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits.get(key)
            if not q:
                return False
            while q and q[0] <= cutoff:
                q.popleft()
            if not q:
                self._hits.pop(key, None)
                return False
            return len(q) >= self.max_attempts

    def record_failure(self, key: str, now: Optional[float] = None) -> None:
        now = time.time() if now is None else now
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            q.append(now)

    def clear(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)


class CookieSigner:
    """HMAC-SHA256 stateless cookie signer for Layer 1 wall sessions."""

    def __init__(self, secret_hex: str, ttl_seconds: int = 12 * 3600) -> None:
        if not secret_hex or len(secret_hex) < 32:
            raise ValueError("COOKIE_SECRET must be at least 32 hex chars.")
        self._key = bytes.fromhex(secret_hex) if _is_hex(secret_hex) else secret_hex.encode("utf-8")
        self.ttl_seconds = ttl_seconds

    def issue(self, subject: str = "wall", now: Optional[float] = None) -> str:
        exp = int((time.time() if now is None else now) + self.ttl_seconds)
        nonce = secrets.token_urlsafe(12)
        payload = f"{subject}.{exp}.{nonce}".encode("utf-8")
        b64 = base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
        sig = hmac.new(self._key, b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{b64}.{sig}"

    def verify(self, token: Optional[str], now: Optional[float] = None) -> bool:
        if not token or "." not in token:
            return False
        parts = token.rsplit(".", 1)
        if len(parts) != 2:
            return False
        b64, sig = parts
        expected = hmac.new(self._key, b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return False
        try:
            padded = b64 + "=" * (-len(b64) % 4)
            decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
            _subject, exp_str, _nonce = decoded.split(".", 2)
            exp = int(exp_str)
        except Exception:
            return False
        cur = time.time() if now is None else now
        return cur < exp


def _is_hex(s: str) -> bool:
    try:
        bytes.fromhex(s)
        return len(s) % 2 == 0
    except ValueError:
        return False


class RelayError(Exception):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


class RelayStore:
    """Atomic SQLite store backing Layers 2 (rotating keys) & 3 (command queue)."""

    def __init__(self, db_path: str | Path, enable_key_mirror: bool = True) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.enable_key_mirror = enable_key_mirror
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_db(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,              -- active | exhausted | compromised | revoked
                    total_used INTEGER NOT NULL DEFAULT 0,
                    total_cap INTEGER NOT NULL,
                    current_gen INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS session_keys (
                    key_hash TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    quota_limit INTEGER NOT NULL,
                    quota_remaining INTEGER NOT NULL,
                    status TEXT NOT NULL,              -- active | retired | revoked
                    created_at REAL NOT NULL,
                    retired_at REAL,
                    FOREIGN KEY(session_id) REFERENCES sessions(session_id)
                );

                CREATE TABLE IF NOT EXISTS commands (
                    command_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    command_text TEXT NOT NULL,
                    status TEXT NOT NULL,              -- pending | running | completed | blocked | denied | failed | expired
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    picked_up_at REAL,
                    completed_at REAL,
                    exit_code INTEGER,
                    stdout TEXT,
                    stderr TEXT,
                    decision_layer TEXT,
                    decision_reason TEXT,
                    FOREIGN KEY(session_id) REFERENCES sessions(session_id)
                );

                CREATE TABLE IF NOT EXISTS worker_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,          -- key_rotated | security_alert | session_exhausted
                    session_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    picked_up INTEGER NOT NULL DEFAULT 0
                );
                """
            )

    def _expire_stale_locked(self, cur: sqlite3.Cursor, now: float) -> None:
        cur.execute(
            "UPDATE commands SET status='expired', decision_layer='layer3_ttl', "
            "decision_reason='Command exceeded queue TTL before worker pickup' "
            "WHERE status='pending' AND expires_at <= ?",
            (now,),
        )
        cur.execute("DELETE FROM worker_events WHERE expires_at <= ? AND picked_up=0 AND event_type='key_rotated'", (now,))

    def mint_session(self, now: Optional[float] = None) -> dict[str, Any]:
        """Mint a brand new Gen 1 session (called ONLY by authenticated PC worker)."""
        now = time.time() if now is None else now
        session_id = f"sess_{secrets.token_hex(8)}"
        gen1_key = secrets.token_urlsafe(32)
        gen1_hash = sha256_hex(gen1_key)
        gen1_quota = QUOTA_SCHEDULE[0]

        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                # Revoke any previously active session so only one session runs at a time
                cur.execute(
                    "UPDATE sessions SET status='revoked', updated_at=? WHERE status='active'",
                    (now,),
                )
                cur.execute(
                    "UPDATE session_keys SET status='revoked', retired_at=? WHERE status='active'",
                    (now,),
                )
                cur.execute(
                    "UPDATE commands SET status='expired', decision_reason='Session replaced by new mint' "
                    "WHERE status='pending'",
                )
                cur.execute(
                    "INSERT INTO sessions(session_id, status, total_used, total_cap, current_gen, created_at, updated_at) "
                    "VALUES(?, 'active', 0, ?, 1, ?, ?)",
                    (session_id, TOTAL_COMMAND_CAP, now, now),
                )
                cur.execute(
                    "INSERT INTO session_keys(key_hash, session_id, generation, quota_limit, quota_remaining, status, created_at) "
                    "VALUES(?, ?, 1, ?, ?, 'active', ?)",
                    (gen1_hash, session_id, gen1_quota, gen1_quota, now),
                )
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise

        return {
            "session_id": session_id,
            "session_key": gen1_key,
            "generation": 1,
            "quota_limit": gen1_quota,
            "quota_schedule": list(QUOTA_SCHEDULE),
            "total_cap": TOTAL_COMMAND_CAP,
        }

    def enqueue_command(
        self,
        session_key: str,
        command_id: str,
        command_text: str,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        now: Optional[float] = None,
    ) -> dict[str, Any]:
        """Validate rotating key + nonce + TTL, rotate on exhaustion, and enqueue."""
        import json

        now = time.time() if now is None else now

        if not session_key:
            raise RelayError(401, "missing_session_key", "Active rotating session key is required.")
        if not COMMAND_ID_RE.match(command_id or ""):
            raise RelayError(400, "invalid_command_id", "command_id must be 8-128 chars [A-Za-z0-9_-].")
        if not command_text or not command_text.strip():
            raise RelayError(400, "empty_command", "Command cannot be empty.")
        if len(command_text) > MAX_COMMAND_CHARS:
            raise RelayError(400, "command_too_long", f"Command exceeds {MAX_COMMAND_CHARS} chars.")
        ttl = max(MIN_TTL_SECONDS, min(MAX_TTL_SECONDS, int(ttl_seconds)))

        key_hash = sha256_hex(session_key)
        next_session_key: Optional[str] = None
        next_generation: Optional[int] = None
        next_quota_limit: Optional[int] = None

        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                self._expire_stale_locked(cur, now)

                row = cur.execute(
                    """
                    SELECT k.key_hash, k.session_id, k.generation, k.quota_limit, k.quota_remaining, k.status AS key_status,
                           s.status AS sess_status, s.total_used, s.total_cap
                    FROM session_keys k
                    JOIN sessions s ON s.session_id = k.session_id
                    WHERE k.key_hash = ?
                    """,
                    (key_hash,),
                ).fetchone()

                if row is None:
                    cur.execute("ROLLBACK")
                    raise RelayError(401, "invalid_session_key", "Unrecognized session key.")

                session_id = row["session_id"]

                # SPENT-KEY REUSE TRIPWIRE: kills entire chain immediately!
                if row["key_status"] in ("retired", "revoked"):
                    cur.execute(
                        "UPDATE sessions SET status='compromised', updated_at=? WHERE session_id=?",
                        (now, session_id),
                    )
                    cur.execute(
                        "UPDATE session_keys SET status='revoked', retired_at=COALESCE(retired_at, ?) "
                        "WHERE session_id=?",
                        (now, session_id),
                    )
                    cur.execute(
                        "UPDATE commands SET status='expired', decision_layer='layer2_tripwire', "
                        "decision_reason='Session killed: retired/revoked key reuse detected' "
                        "WHERE session_id=? AND status='pending'",
                        (session_id,),
                    )
                    alert = {
                        "message": "SPENT OR REVOKED KEY REUSED — entire session chain terminated immediately.",
                        "reused_generation": row["generation"],
                    }
                    cur.execute(
                        "INSERT INTO worker_events(event_type, session_id, payload_json, created_at, expires_at) "
                        "VALUES('security_alert', ?, ?, ?, ?)",
                        (session_id, json.dumps(alert), now, now + 86400),
                    )
                    cur.execute("COMMIT")
                    raise RelayError(
                        403,
                        "session_terminated_spent_key_reuse",
                        "Retired or revoked key reused. Entire session chain has been killed. Mint a new session on your PC.",
                    )

                if row["sess_status"] != "active":
                    cur.execute("ROLLBACK")
                    raise RelayError(
                        403,
                        f"session_{row['sess_status']}",
                        f"Session is {row['sess_status']}. Mint a new Gen 1 session on your PC.",
                    )

                # Single-use nonce replay check
                dup = cur.execute("SELECT 1 FROM commands WHERE command_id=?", (command_id,)).fetchone()
                if dup is not None:
                    cur.execute("ROLLBACK")
                    raise RelayError(409, "duplicate_command_id", "command_id nonce was already used.")

                new_remaining = int(row["quota_remaining"]) - 1
                new_total = int(row["total_used"]) + 1
                total_cap = int(row["total_cap"])
                generation = int(row["generation"])
                expires_at = now + ttl

                cur.execute(
                    "INSERT INTO commands(command_id, session_id, command_text, status, created_at, expires_at) "
                    "VALUES(?, ?, ?, 'pending', ?, ?)",
                    (command_id, session_id, command_text, now, expires_at),
                )

                session_status = "active"
                if new_total >= total_cap:
                    # Hard ceiling (100 commands) reached — stop chain completely
                    cur.execute(
                        "UPDATE session_keys SET quota_remaining=0, status='retired', retired_at=? WHERE key_hash=?",
                        (now, key_hash),
                    )
                    session_status = "exhausted"
                    cur.execute(
                        "UPDATE sessions SET status='exhausted', total_used=?, updated_at=? WHERE session_id=?",
                        (new_total, now, session_id),
                    )
                    ev = {"message": f"Hard cap of {total_cap} commands reached. Session exhausted.", "total_used": new_total}
                    cur.execute(
                        "INSERT INTO worker_events(event_type, session_id, payload_json, created_at, expires_at) "
                        "VALUES('session_exhausted', ?, ?, ?, ?)",
                        (session_id, json.dumps(ev), now, now + 86400),
                    )
                elif new_remaining <= 0:
                    # Exhausted current generation — retire it and rotate to next generation
                    cur.execute(
                        "UPDATE session_keys SET quota_remaining=0, status='retired', retired_at=? WHERE key_hash=?",
                        (now, key_hash),
                    )
                    next_generation = generation + 1
                    next_quota_limit = QUOTA_SCHEDULE[next_generation - 1]
                    next_session_key = secrets.token_urlsafe(32)
                    cur.execute(
                        "INSERT INTO session_keys(key_hash, session_id, generation, quota_limit, quota_remaining, status, created_at) "
                        "VALUES(?, ?, ?, ?, ?, 'active', ?)",
                        (sha256_hex(next_session_key), session_id, next_generation, next_quota_limit, next_quota_limit, now),
                    )
                    cur.execute(
                        "UPDATE sessions SET total_used=?, current_gen=?, updated_at=? WHERE session_id=?",
                        (new_total, next_generation, now, session_id),
                    )
                    if self.enable_key_mirror:
                        ev = {
                            "generation": next_generation,
                            "quota_limit": next_quota_limit,
                            "total_used": new_total,
                            "session_key": next_session_key,
                        }
                        cur.execute(
                            "INSERT INTO worker_events(event_type, session_id, payload_json, created_at, expires_at) "
                            "VALUES('key_rotated', ?, ?, ?, ?)",
                            (session_id, json.dumps(ev), now, now + MIRROR_TTL_SECONDS),
                        )
                else:
                    cur.execute(
                        "UPDATE session_keys SET quota_remaining=? WHERE key_hash=?",
                        (new_remaining, key_hash),
                    )
                    cur.execute(
                        "UPDATE sessions SET total_used=?, updated_at=? WHERE session_id=?",
                        (new_total, now, session_id),
                    )

                cur.execute("COMMIT")
            except RelayError:
                raise
            except Exception:
                cur.execute("ROLLBACK")
                raise

        resp: dict[str, Any] = {
            "command_id": command_id,
            "session_id": session_id,
            "status": "pending",
            "expires_at": expires_at,
            "key_generation": generation,
            "remaining_in_generation": max(0, new_remaining),
            "total_used": new_total,
            "total_cap": total_cap,
            "session_status": session_status,
            "key_rotated": next_session_key is not None,
        }
        if next_session_key is not None:
            resp["next_session_key"] = next_session_key
            resp["next_generation"] = next_generation
            resp["next_quota_limit"] = next_quota_limit
        return resp

    def claim_next_command(self, now: Optional[float] = None) -> Optional[dict[str, Any]]:
        """Atomically expire stale commands and pop the oldest pending job for the PC worker."""
        now = time.time() if now is None else now
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                self._expire_stale_locked(cur, now)
                row = cur.execute(
                    """
                    SELECT c.command_id, c.session_id, c.command_text, c.created_at, c.expires_at
                    FROM commands c
                    JOIN sessions s ON s.session_id = c.session_id
                    WHERE c.status='pending' AND c.expires_at > ? AND s.status IN ('active', 'exhausted')
                    ORDER BY c.created_at ASC
                    LIMIT 1
                    """,
                    (now,),
                ).fetchone()
                if row is None:
                    cur.execute("COMMIT")
                    return None
                cur.execute(
                    "UPDATE commands SET status='running', picked_up_at=? WHERE command_id=?",
                    (now, row["command_id"]),
                )
                cur.execute("COMMIT")
                return {
                    "command_id": row["command_id"],
                    "session_id": row["session_id"],
                    "command": row["command_text"],
                    "created_at": row["created_at"],
                    "expires_at": row["expires_at"],
                }
            except Exception:
                cur.execute("ROLLBACK")
                raise

    def submit_result(
        self,
        command_id: str,
        status: str,
        exit_code: Optional[int] = None,
        stdout: str = "",
        stderr: str = "",
        decision_layer: str = "layer5_docker",
        decision_reason: str = "",
        now: Optional[float] = None,
    ) -> dict[str, Any]:
        now = time.time() if now is None else now
        allowed_statuses = {"completed", "blocked", "denied", "failed", "expired"}
        if status not in allowed_statuses:
            raise RelayError(400, "invalid_status", f"Status must be one of {sorted(allowed_statuses)}.")

        stdout_t = truncate_text(stdout)
        stderr_t = truncate_text(stderr)

        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                row = cur.execute("SELECT status FROM commands WHERE command_id=?", (command_id,)).fetchone()
                if row is None:
                    cur.execute("ROLLBACK")
                    raise RelayError(404, "command_not_found", "Unknown command_id.")
                if row["status"] != "running":
                    cur.execute("ROLLBACK")
                    raise RelayError(409, "invalid_command_state", f"Command is in state '{row['status']}', expected 'running'.")
                cur.execute(
                    """
                    UPDATE commands
                    SET status=?, exit_code=?, stdout=?, stderr=?, decision_layer=?, decision_reason=?, completed_at=?
                    WHERE command_id=?
                    """,
                    (status, exit_code, stdout_t, stderr_t, decision_layer[:64], decision_reason[:500], now, command_id),
                )
                cur.execute("COMMIT")
            except RelayError:
                raise
            except Exception:
                cur.execute("ROLLBACK")
                raise
        return {"command_id": command_id, "status": status}

    def get_command(self, command_id: str) -> Optional[dict[str, Any]]:
        now = time.time()
        with self._lock:
            cur = self._conn.cursor()
            self._expire_stale_locked(cur, now)
            row = cur.execute(
                """
                SELECT command_id, session_id, status, created_at, expires_at, completed_at,
                       exit_code, stdout, stderr, decision_layer, decision_reason
                FROM commands WHERE command_id=?
                """,
                (command_id,),
            ).fetchone()
            return dict(row) if row else None

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            cur = self._conn.cursor()
            self._expire_stale_locked(cur, time.time())
            sess = cur.execute(
                "SELECT session_id, status, total_used, total_cap, current_gen, created_at, updated_at "
                "FROM sessions ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
            if not sess:
                return {"has_session": False, "status": "none", "quota_schedule": list(QUOTA_SCHEDULE), "total_cap": TOTAL_COMMAND_CAP}
            key = cur.execute(
                "SELECT generation, quota_limit, quota_remaining, status FROM session_keys "
                "WHERE session_id=? AND status='active' ORDER BY generation DESC LIMIT 1",
                (sess["session_id"],),
            ).fetchone()
            pending = cur.execute("SELECT COUNT(*) AS c FROM commands WHERE status IN ('pending', 'running')").fetchone()["c"]
            return {
                "has_session": True,
                "session_id": sess["session_id"],
                "status": sess["status"],
                "total_used": sess["total_used"],
                "total_cap": sess["total_cap"],
                "current_gen": sess["current_gen"],
                "remaining_in_generation": key["quota_remaining"] if key else 0,
                "quota_limit_in_generation": key["quota_limit"] if key else 0,
                "pending_or_running": pending,
                "quota_schedule": list(QUOTA_SCHEDULE),
            }

    def pop_worker_events(self, now: Optional[float] = None) -> list[dict[str, Any]]:
        """One-time pickup for rotated keys & security alerts; deletes plaintext key payload immediately."""
        import json

        now = time.time() if now is None else now
        events: list[dict[str, Any]] = []
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                self._expire_stale_locked(cur, now)
                rows = cur.execute(
                    "SELECT event_id, event_type, session_id, payload_json, created_at "
                    "FROM worker_events WHERE picked_up=0 ORDER BY event_id ASC"
                ).fetchall()
                for r in rows:
                    events.append(
                        {
                            "event_id": r["event_id"],
                            "event_type": r["event_type"],
                            "session_id": r["session_id"],
                            "payload": json.loads(r["payload_json"]),
                            "created_at": r["created_at"],
                        }
                    )
                if rows:
                    ids = [r["event_id"] for r in rows]
                    placeholders = ",".join("?" for _ in ids)
                    # Delete rows completely so rotated keys never linger on disk
                    cur.execute(f"DELETE FROM worker_events WHERE event_id IN ({placeholders})", ids)
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
        return events
