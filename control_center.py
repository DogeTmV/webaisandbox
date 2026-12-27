#!/usr/bin/env python3
"""NebulaGate — Galaxy-Themed All-in-One Control Center (PyQt6, zero open ports).

Replaces separate terminals and popup notifications with a single animated desktop app:
  1. Services        — One-click Start/Stop/Restart for Relay (:8000), Worker,
                       MCP (:8001), and Cloudflare Tunnel; Mint/Copy Session Key;
                       Copy Claude /mcp/ URL; live color-coded log viewer.
  2. Approvals       — Quiet pending command queue (Deny / Allow Once / Allow & Trust)
  3. Allowed         — Manage trusted exact commands + view Layer 4a allowlist
  4. Blocked         — Blocked & denied commands with rule/auditor explanations
  5. Command History — Searchable execution history with exit codes, stdout, stderr
  6. Guide           — Live interactive step-by-step setup & usage guide

Features a pure black starfield canvas with crisp white stars falling downward
and small floating purple circles of light that react smoothly to the user's cursor.
Motion can be paused anytime from the header bar.
"""
from __future__ import annotations

import json
import math
import os
import random
import re
import shlex
import shutil
import socket
import sys
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from PyQt6.QtCore import QPointF, QProcess, QProcessEnvironment, Qt, QTimer
from PyQt6.QtGui import (
    QColor,
    QCursor,
    QFont,
    QIcon,
    QLinearGradient,
    QPainter,
    QPen,
    QRadialGradient,
    QTextCursor,
)
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

APP_NAME = "NebulaGate"
APP_VERSION = "1.0"

ROOT = Path(__file__).resolve().parent
ASSETS_DIR = ROOT / "assets"
ICON_PATH = ASSETS_DIR / "nebulagate.svg"

WORKER_DIR = ROOT / "worker"
STATE_DIR = WORKER_DIR / "ui_state"
PENDING_PATH = STATE_DIR / "pending.json"
DECISIONS_DIR = STATE_DIR / "decisions"
HISTORY_PATH = STATE_DIR / "history.jsonl"
HEARTBEAT_PATH = STATE_DIR / "worker_heartbeat.json"
TRUSTED_RULES_PATH = WORKER_DIR / "trusted_rules.json"

VENV_PYTHON = ROOT / ".venv" / "bin" / "python"
VENV_UVICORN = ROOT / ".venv" / "bin" / "uvicorn"

SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
TUNNEL_URL_RE = re.compile(r"https://(?!api\.)([a-zA-Z0-9-]+\.trycloudflare\.com)\b")
MINTED_KEY_RE = re.compile(r"Gen\s+\d+\s+Key[^:]*:\s*(\S+)")
ROTATED_KEY_RE = re.compile(r"New active key:\s*(\S+)")

SERVICE_KEYS = ("relay", "worker", "mcp", "tunnel")
SERVICE_LABELS = {
    "relay": "Relay (:8000)",
    "worker": "Worker",
    "mcp": "MCP (:8001)",
    "tunnel": "Tunnel",
}
SERVICE_DESCS = {
    "relay": "FastAPI relay server bound locally to 127.0.0.1:8000",
    "worker": "Policy gate + Control Center IPC + Docker sandbox poller",
    "mcp": "FastMCP Streamable HTTP bridge on 127.0.0.1:8001",
    "tunnel": "Cloudflare Quick Tunnel exposing only /mcp/ over HTTPS",
}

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

BUILTIN_READONLY_BINS = (
    "ls, pwd, cat, head, tail, wc, grep, stat, file, basename, dirname, echo, find "
    "(inside /workspace only, no shell chaining/redirection, no write/exec find flags)"
)

RISK_STYLES = {
    "low": ("rgba(16, 48, 38, 220)", "#34d399", "#6ee7b7", "LOW"),
    "medium": ("rgba(56, 38, 12, 220)", "#fbbf24", "#fde68a", "MEDIUM"),
    "high": ("rgba(68, 20, 38, 220)", "#fb7185", "#fda4af", "HIGH"),
}

STATUS_COLORS = {
    "completed": "#34d399",
    "failed": "#fbbf24",
    "blocked": "#fb7185",
    "denied": "#f472b6",
    "expired": "#94a3b8",
}


# ---------------------------------------------------------------------------
# Helpers & file IPC
# ---------------------------------------------------------------------------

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
    return val if SAFE_ID_RE.match(val) else None


def _file_sig(path: Path) -> tuple[int, int]:
    try:
        st = path.stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return (0, 0)


def _fmt_ts(ts: Any) -> str:
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return "-"


def _strip_ansi(text: str) -> str:
    return ANSI_ESCAPE_RE.sub("", text)


def _port_open(port: int, host: str = "127.0.0.1") -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.05)
    try:
        return sock.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        sock.close()


def _find_suspicious_chars(text: str) -> list[str]:
    found: set[str] = set()
    for ch in text:
        cp = ord(ch)
        if cp in (0x09, 0x0A, 0x0D):
            continue
        if (
            cp < 0x20
            or cp == 0x7F
            or 0x200B <= cp <= 0x200F
            or 0x202A <= cp <= 0x202E
            or 0x2066 <= cp <= 0x2069
            or cp == 0xFEFF
        ):
            found.add(f"U+{cp:04X}")
    return sorted(found)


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


def _add_trusted_command(command: str) -> tuple[bool, str]:
    ok, note = _can_trust_command(command)
    if not ok:
        return False, note
    target = command.strip()
    entries = _load_trusted_rules()
    for e in entries:
        if str(e.get("command", "")).strip() == target:
            return True, f"Already trusted as rule [{e.get('id')}]."
    rid = uuid.uuid4().hex[:8]
    entries.append({"id": rid, "command": target, "added_at": int(time.time())})
    _save_trusted_rules(entries)
    return True, f"Saved as trusted rule [{rid}]."


def _load_pending() -> list[dict[str, Any]]:
    if not PENDING_PATH.exists():
        return []
    try:
        data = json.loads(PENDING_PATH.read_text(encoding="utf-8"))
        reqs = data.get("requests", [])
        if not isinstance(reqs, list):
            return []
        valid: list[dict[str, Any]] = []
        now = time.time()
        for r in reqs:
            if not isinstance(r, dict):
                continue
            cid = _safe_cmd_id(r.get("command_id"))
            if not cid:
                continue
            if float(r.get("expires_at", 0)) <= now:
                continue
            if (DECISIONS_DIR / f"{cid}.json").exists():
                continue
            r["command_id"] = cid
            valid.append(r)
        return valid
    except Exception:
        return []


def _write_decision(command_id: str, action: str) -> bool:
    cid = _safe_cmd_id(command_id)
    if not cid or action not in ("deny", "allow_once", "allow_trust"):
        return False
    _atomic_write_json(
        DECISIONS_DIR / f"{cid}.json",
        {"command_id": cid, "action": action, "decided_at": time.time()},
    )
    return True


def _load_history(limit: int = 500) -> list[dict[str, Any]]:
    if not HISTORY_PATH.exists():
        return []
    items: list[dict[str, Any]] = []
    try:
        lines = HISTORY_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for raw in lines[-limit:]:
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                items.append(obj)
        except json.JSONDecodeError:
            continue
    items.reverse()
    return items


def _read_heartbeat() -> tuple[bool, str]:
    if not HEARTBEAT_PATH.exists():
        return False, "offline"
    try:
        data = json.loads(HEARTBEAT_PATH.read_text(encoding="utf-8"))
        age = time.time() - float(data.get("updated_at", 0))
        if age <= 8.0:
            return True, "online"
        return False, f"stale ({int(age)}s)"
    except Exception:
        return False, "offline"


def _pick_mono_font(size: int = 10) -> QFont:
    for family in ("JetBrains Mono", "Fira Code", "Cascadia Mono", "DejaVu Sans Mono", "monospace"):
        font = QFont(family, size)
        font.setStyleHint(QFont.StyleHint.Monospace)
        if font.exactMatch() or family == "monospace":
            return font
    return QFont("monospace", size)


# ---------------------------------------------------------------------------
# Animated Black Starfield Backdrop (falling white stars + mouse-reactive orbs)
# ---------------------------------------------------------------------------

class GalaxyBackdrop(QWidget):
    """Paints a pure black sky with falling white stars and mouse-reactive purple orbs."""

    _REACTION_RADIUS = 185.0

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._rng = random.Random(42)
        self._phase = 0.0
        self._anim_enabled = True
        self._last_t = time.monotonic()

        # Track widget size for proportional orb rescaling on resize
        self._last_w = 0.0
        self._last_h = 0.0

        # Cursor tracking (polled globally inside _tick_animation so child widgets
        # like QTabWidget, tables, and scroll areas never swallow mouse motion)
        self._cursor_inside = False
        self._cursor_x = 0.0
        self._cursor_y = 0.0
        self._prev_cursor_x: Optional[float] = None
        self._prev_cursor_y: Optional[float] = None
        self._cursor_vx = 0.0
        self._cursor_vy = 0.0

        # Layer 1: Crisp small white pinpoint stars falling gently downward
        self._stars: list[dict[str, Any]] = []
        for _ in range(105):
            self._stars.append({
                "x": self._rng.random(),
                "y": self._rng.random(),
                "r": self._rng.uniform(0.65, 1.85),
                "vy": self._rng.uniform(0.018, 0.072),
                "alpha": self._rng.uniform(0.32, 0.94),
                "tw_speed": self._rng.uniform(0.8, 2.4),
                "tw_offset": self._rng.uniform(0.0, math.tau),
            })

        # Layer 2: Crisp white falling star streaks moving downward with soft white tails
        self._falling_stars: list[dict[str, Any]] = []
        for _ in range(16):
            self._falling_stars.append(self._make_falling_star(initial=True))

        # Layer 3: Small soft purple circles of light floating & reacting to mouse cursor
        orb_palette = [
            QColor(192, 132, 252),  # lavender
            QColor(168, 85, 247),   # purple
            QColor(147, 51, 234),   # deep purple
            QColor(216, 180, 254),  # pale lilac
            QColor(124, 58, 237),   # violet
        ]
        self._orbs: list[dict[str, Any]] = []
        for i in range(32):
            ang = self._rng.uniform(0.0, math.tau)
            drift_spd = self._rng.uniform(10.0, 26.0)
            self._orbs.append({
                "nx": self._rng.random(),  # used until first layout size is known
                "ny": self._rng.random(),
                "x": 0.0,
                "y": 0.0,
                "drift_vx": math.cos(ang) * drift_spd,
                "drift_vy": math.sin(ang) * drift_spd - 6.0,
                "rvx": 0.0,  # reactive velocity (px/s)
                "rvy": 0.0,
                "r": self._rng.uniform(4.2, 13.5),
                "sway_spd": self._rng.uniform(0.45, 1.15),
                "sway_amp": self._rng.uniform(5.0, 14.0),
                "phase": self._rng.uniform(0.0, math.tau),
                "alpha": self._rng.uniform(0.22, 0.46),
                "color": self._rng.choice(orb_palette),
                "react": 0.0,
                "swirl_sign": -1.0 if (i % 2 == 0) else 1.0,
            })

        self._anim_timer = QTimer(self)
        self._anim_timer.setInterval(33)  # ~30 FPS, light CPU load
        self._anim_timer.timeout.connect(self._tick_animation)
        self._anim_timer.start()

    def _make_falling_star(self, initial: bool = False) -> dict[str, Any]:
        return {
            "x": self._rng.random(),
            "y": self._rng.uniform(-0.25, 1.05) if initial else self._rng.uniform(-0.30, -0.04),
            "vy": self._rng.uniform(0.16, 0.40),
            "length": self._rng.uniform(22.0, 62.0),
            "width": self._rng.uniform(1.0, 2.0),
            "alpha": self._rng.uniform(0.45, 0.96),
        }

    def _ensure_orb_coords(self, w: float, h: float) -> None:
        if self._last_w <= 0.0 or self._last_h <= 0.0:
            for orb in self._orbs:
                orb["x"] = orb["nx"] * w
                orb["y"] = orb["ny"] * h
            self._last_w, self._last_h = w, h
        elif abs(w - self._last_w) > 0.5 or abs(h - self._last_h) > 0.5:
            sx = w / self._last_w
            sy = h / self._last_h
            for orb in self._orbs:
                orb["x"] *= sx
                orb["y"] *= sy
            self._last_w, self._last_h = w, h

    def set_motion_enabled(self, enabled: bool) -> None:
        self._anim_enabled = enabled
        if enabled:
            self._last_t = time.monotonic()
            self._prev_cursor_x = None
            self._prev_cursor_y = None
            if not self._anim_timer.isActive():
                self._anim_timer.start()
        else:
            self._anim_timer.stop()
        self.update()

    def _poll_cursor(self, dt: float) -> None:
        local_pos = self.mapFromGlobal(QCursor.pos())
        inside = self.rect().contains(local_pos)
        self._cursor_inside = inside
        if not inside:
            self._prev_cursor_x = None
            self._prev_cursor_y = None
            self._cursor_vx *= 0.85
            self._cursor_vy *= 0.85
            return

        cx = float(local_pos.x())
        cy = float(local_pos.y())
        if self._prev_cursor_x is not None and self._prev_cursor_y is not None:
            raw_vx = (cx - self._prev_cursor_x) / dt
            raw_vy = (cy - self._prev_cursor_y) / dt
            raw_vx = max(-650.0, min(650.0, raw_vx))
            raw_vy = max(-650.0, min(650.0, raw_vy))
            self._cursor_vx = 0.55 * self._cursor_vx + 0.45 * raw_vx
            self._cursor_vy = 0.55 * self._cursor_vy + 0.45 * raw_vy
        else:
            self._cursor_vx = 0.0
            self._cursor_vy = 0.0
        self._cursor_x = cx
        self._cursor_y = cy
        self._prev_cursor_x = cx
        self._prev_cursor_y = cy

    def _tick_animation(self) -> None:
        if not self._anim_enabled or not self.isVisible() or self.isMinimized():
            return
        w = float(max(1, self.width()))
        h = float(max(1, self.height()))
        self._ensure_orb_coords(w, h)

        now = time.monotonic()
        dt = min(0.08, max(0.001, now - self._last_t))
        self._last_t = now
        self._phase += dt

        self._poll_cursor(dt)

        # 1. Drift crisp white pinpoint stars straight downward
        for s in self._stars:
            s["y"] += s["vy"] * dt
            if s["y"] > 1.03:
                s["y"] = -0.03
                s["x"] = self._rng.random()

        # 2. Drift falling white star streaks continuously downward
        for fs in self._falling_stars:
            fs["y"] += fs["vy"] * dt
            if fs["y"] * h - fs["length"] > h + 20.0:
                new_fs = self._make_falling_star(initial=False)
                fs.update(new_fs)

        # 3. Float small purple orbs & apply smooth mouse reactivity
        rad = self._REACTION_RADIUS
        damping = math.exp(-3.4 * dt)
        for orb in self._orbs:
            sway_x = math.sin(self._phase * orb["sway_spd"] + orb["phase"]) * orb["sway_amp"] * dt
            ox = orb["x"] + orb["drift_vx"] * dt + sway_x
            oy = orb["y"] + orb["drift_vy"] * dt

            target_react = 0.0
            if self._cursor_inside:
                dx = ox - self._cursor_x
                dy = oy - self._cursor_y
                dist = math.hypot(dx, dy)
                if dist < rad:
                    if dist < 1e-3:
                        dx = math.cos(orb["phase"])
                        dy = math.sin(orb["phase"])
                        dist = 1.0
                    nx, ny = dx / dist, dy / dist
                    prox = 1.0 - dist / rad
                    target_react = prox ** 1.55

                    # Smoothly push away + gentle swirl + subtle wake from cursor movement
                    push = 285.0 * (prox ** 1.45) * dt
                    swirl = 95.0 * prox * orb["swirl_sign"] * dt
                    orb["rvx"] += (nx * push) + (-ny * swirl) + (self._cursor_vx * 0.22 * prox * dt)
                    orb["rvy"] += (ny * push) + (nx * swirl) + (self._cursor_vy * 0.22 * prox * dt)

            orb["rvx"] *= damping
            orb["rvy"] *= damping
            ox += orb["rvx"] * dt
            oy += orb["rvy"] * dt

            # Clamp reactive speed so orbs glide smoothly
            rspeed = math.hypot(orb["rvx"], orb["rvy"])
            if rspeed > 260.0:
                scale = 260.0 / rspeed
                orb["rvx"] *= scale
                orb["rvy"] *= scale

            # Wrap softly around window bounds
            margin = orb["r"] * 3.0
            if ox < -margin:
                ox = w + margin
            elif ox > w + margin:
                ox = -margin
            if oy < -margin:
                oy = h + margin
            elif oy > h + margin:
                oy = -margin

            orb["x"] = ox
            orb["y"] = oy

            # Ease visual glow/size reaction smoothly
            ease = 10.5 * dt if target_react > orb["react"] else 4.2 * dt
            orb["react"] += (target_react - orb["react"]) * min(1.0, ease)

        self.update()

    def paintEvent(self, _event) -> None:  # type: ignore[override]
        w = max(1, self.width())
        h = max(1, self.height())
        self._ensure_orb_coords(float(w), float(h))

        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        # 1. Pure black base
        p.fillRect(self.rect(), QColor(0, 0, 0))

        # 2. Small crisp white stars falling downward
        p.setPen(Qt.PenStyle.NoPen)
        for s in self._stars:
            tw = 0.72 + 0.28 * math.sin(self._phase * s["tw_speed"] + s["tw_offset"])
            a = int(min(255, max(35, s["alpha"] * tw * 255)))
            p.setBrush(QColor(255, 255, 255, a))
            p.drawEllipse(QPointF(s["x"] * w, s["y"] * h), s["r"], s["r"])

        # 3. Falling white star streaks (pure white downward trails + bright head)
        for fs in self._falling_stars:
            hx = fs["x"] * w
            hy = fs["y"] * h
            ty = hy - fs["length"]
            alpha_f = fs["alpha"]

            trail = QLinearGradient(QPointF(hx, ty), QPointF(hx, hy))
            trail.setColorAt(0.0, QColor(255, 255, 255, 0))
            trail.setColorAt(0.65, QColor(255, 255, 255, int(115 * alpha_f)))
            trail.setColorAt(1.0, QColor(255, 255, 255, int(245 * alpha_f)))

            pen = QPen()
            pen.setBrush(trail)
            pen.setWidthF(fs["width"])
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            p.setPen(pen)
            p.drawLine(QPointF(hx, ty), QPointF(hx, hy))

            # Subtle pure-white head glow
            hr = fs["width"] * 2.6
            hg = QRadialGradient(QPointF(hx, hy), hr)
            hg.setColorAt(0.0, QColor(255, 255, 255, int(250 * alpha_f)))
            hg.setColorAt(0.45, QColor(255, 255, 255, int(110 * alpha_f)))
            hg.setColorAt(1.0, QColor(255, 255, 255, 0))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(hg)
            p.drawEllipse(QPointF(hx, hy), hr, hr)

        # 4. Small floating mouse-reactive purple circles of light
        for orb in self._orbs:
            ox, oy = orb["x"], orb["y"]
            react = orb["react"]
            pulse = 0.84 + 0.16 * math.sin(self._phase * 1.5 + orb["phase"])
            r = orb["r"] * pulse * (1.0 + 0.72 * react)
            halo_r = r * (2.05 + 0.45 * react)
            col = orb["color"]
            alpha = min(0.95, orb["alpha"] * pulse + 0.48 * react)

            # Soft outer glow halo
            g = QRadialGradient(QPointF(ox, oy), halo_r)
            core_alpha = int(min(255, alpha * (195 + 60 * react)))
            mid_alpha = int(min(255, alpha * (165 + 45 * react)))
            g.setColorAt(0.0, QColor(246, 236, 255, core_alpha))
            g.setColorAt(0.32, QColor(col.red(), col.green(), col.blue(), mid_alpha))
            g.setColorAt(1.0, QColor(col.red(), col.green(), col.blue(), 0))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(g)
            p.drawEllipse(QPointF(ox, oy), halo_r, halo_r)

            # Delicate glowing bokeh circle rim
            rim_alpha = int(min(255, alpha * (105 + 115 * react)))
            rim_col = QColor(233, 213, 255, rim_alpha)
            p.setPen(QPen(rim_col, 0.9 + 0.65 * react))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawEllipse(QPointF(ox, oy), r * 0.74, r * 0.74)

        p.end()

# ---------------------------------------------------------------------------
# Pending Approval Card
# ---------------------------------------------------------------------------

class PendingCard(QFrame):
    def __init__(self, req: dict[str, Any], on_decide) -> None:
        super().__init__()
        self.req = req
        self.cmd_id = str(req["command_id"])
        self.command = str(req.get("command", ""))
        self.expires_at = float(req.get("expires_at", time.time() + 60))
        self.created_at = float(req.get("created_at", time.time()))
        self.total_window = max(5.0, self.expires_at - self.created_at)
        self._on_decide = on_decide
        self._expired_sent = False

        risk = str(req.get("risk_level", "medium")).lower()
        if risk not in RISK_STYLES:
            risk = "high"
        bg, border, fg, label = RISK_STYLES[risk]

        self.setObjectName("pendingCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        dot = QLabel("\u25cf")
        dot.setStyleSheet(f"color:{fg}; font-size:12px; background:transparent;")
        layer_txt = str(req.get("layer", "layer4c"))
        title = QLabel(f"{layer_txt}  \u00b7  id {self.cmd_id[:8]}  \u00b7  --network=none")
        title.setObjectName("mutedText")
        title.setTextFormat(Qt.TextFormat.PlainText)

        badge = QLabel(f"{label} RISK")
        badge.setTextFormat(Qt.TextFormat.PlainText)
        badge.setStyleSheet(
            f"background:{bg}; border:1px solid {border}; color:{fg};"
            "border-radius:10px; padding:3px 10px; font-size:10px; font-weight:700;"
        )
        hdr.addWidget(dot)
        hdr.addWidget(title, 1)
        hdr.addWidget(badge)
        layout.addLayout(hdr)

        summary = QLabel(str(req.get("summary", "Manual review required.")))
        summary.setObjectName("bodyText")
        summary.setTextFormat(Qt.TextFormat.PlainText)
        summary.setWordWrap(True)
        layout.addWidget(summary)

        reason = str(req.get("reason", "")).strip()
        if reason:
            r_lbl = QLabel(f"Auditor: {reason}")
            r_lbl.setObjectName("mutedText")
            r_lbl.setTextFormat(Qt.TextFormat.PlainText)
            r_lbl.setWordWrap(True)
            layout.addWidget(r_lbl)

        suspicious = _find_suspicious_chars(self.command)
        if suspicious:
            warn = QLabel(
                "Warning: hidden/control Unicode characters detected ("
                + ", ".join(suspicious[:6])
                + "). Inspect carefully."
            )
            warn.setObjectName("warnBox")
            warn.setTextFormat(Qt.TextFormat.PlainText)
            warn.setWordWrap(True)
            layout.addWidget(warn)

        cmd_hdr = QHBoxLayout()
        c_lbl = QLabel("COMMAND (/workspace)")
        c_lbl.setObjectName("sectionLabel")
        self.copy_btn = QPushButton("Copy")
        self.copy_btn.setObjectName("smallBtn")
        self.copy_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.copy_btn.clicked.connect(self._copy_cmd)
        cmd_hdr.addWidget(c_lbl)
        cmd_hdr.addStretch(1)
        cmd_hdr.addWidget(self.copy_btn)
        layout.addLayout(cmd_hdr)

        cmd_box = QPlainTextEdit()
        cmd_box.setObjectName("cmdBox")
        cmd_box.setReadOnly(True)
        cmd_box.setFont(_pick_mono_font(10))
        cmd_box.setPlainText(self.command)
        cmd_box.setMinimumHeight(64)
        cmd_box.setMaximumHeight(140)
        layout.addWidget(cmd_box)

        t_row = QHBoxLayout()
        self.timer_lbl = QLabel("")
        self.timer_lbl.setObjectName("mutedText")
        self.bar = QProgressBar()
        self.bar.setObjectName("timerBar")
        self.bar.setRange(0, 1000)
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(5)
        self.bar.setStyleSheet(
            f"QProgressBar#timerBar {{ background:rgba(24,24,28,210); border:none; border-radius:2px; }}"
            f"QProgressBar#timerBar::chunk {{ background:{fg}; border-radius:2px; }}"
        )
        t_row.addWidget(self.timer_lbl)
        t_row.addWidget(self.bar, 1)
        layout.addLayout(t_row)

        can_trust, trust_note = _can_trust_command(self.command)
        if not bool(req.get("can_trust", True)):
            can_trust = False
            trust_note = str(req.get("trust_note", trust_note))

        if trust_note:
            tn = QLabel(trust_note)
            tn.setObjectName("mutedText")
            tn.setTextFormat(Qt.TextFormat.PlainText)
            tn.setWordWrap(True)
            layout.addWidget(tn)

        btns = QHBoxLayout()
        btns.setSpacing(8)

        deny_btn = QPushButton("Deny")
        deny_btn.setObjectName("denyBtn")
        deny_btn.setAutoDefault(False)
        deny_btn.setDefault(False)
        deny_btn.clicked.connect(lambda _c=False: self._on_decide(self.cmd_id, "deny"))

        trust_btn = QPushButton("Allow && Trust")
        trust_btn.setObjectName("trustBtn")
        trust_btn.setAutoDefault(False)
        trust_btn.setDefault(False)
        trust_btn.setEnabled(can_trust)
        trust_btn.clicked.connect(lambda _c=False: self._on_decide(self.cmd_id, "allow_trust"))

        allow_btn = QPushButton("Allow Once")
        allow_btn.setObjectName("allowBtn")
        allow_btn.setAutoDefault(False)
        allow_btn.setDefault(False)
        allow_btn.clicked.connect(lambda _c=False: self._on_decide(self.cmd_id, "allow_once"))

        btns.addWidget(deny_btn)
        btns.addStretch(1)
        btns.addWidget(trust_btn)
        btns.addWidget(allow_btn)
        layout.addLayout(btns)

        self.update_countdown()

    def _copy_cmd(self) -> None:
        QApplication.clipboard().setText(self.command)
        self.copy_btn.setText("Copied!")
        QTimer.singleShot(1100, lambda: self.copy_btn.setText("Copy"))

    def update_countdown(self) -> bool:
        rem = max(0.0, self.expires_at - time.time())
        frac = min(1.0, rem / self.total_window)
        self.bar.setValue(int(frac * 1000))
        secs = int(rem + 0.999)
        m, s = divmod(secs, 60)
        self.timer_lbl.setText(f"Expires in {m:02d}:{s:02d}")
        if rem <= 0.0 and not self._expired_sent:
            self._expired_sent = True
            self._on_decide(self.cmd_id, "deny")
            return False
        return True


# ---------------------------------------------------------------------------
# Main Window — NebulaGate
# ---------------------------------------------------------------------------

class NebulaGateWindow(GalaxyBackdrop):
    def __init__(self) -> None:
        super().__init__()
        self._last_pending_sig: tuple[int, int] = (-1, -1)
        self._last_rules_sig: tuple[int, int] = (-1, -1)
        self._last_hist_sig: tuple[int, int] = (-1, -1)
        self._pending_cards: list[PendingCard] = []
        self._pending_ids_rendered: Optional[list[str]] = None
        self._history_cache: list[dict[str, Any]] = []
        self._blocked_rows: list[dict[str, Any]] = []
        self._filtered_history_rows: list[dict[str, Any]] = []

        self._procs: dict[str, QProcess] = {}
        self._partials: dict[str, str] = {k: "" for k in SERVICE_KEYS}
        self._log_entries: list[tuple[str, str]] = []
        self._start_all_stage = 0
        self._start_all_deadline = 0.0
        self._mint_proc: Optional[QProcess] = None
        self._mint_buf = ""
        self._restart_pending: set[str] = set()
        self._tunnel_url = ""
        self._session_key = ""
        self._header_pills: dict[str, QLabel] = {}
        self._svc_badges: dict[str, QLabel] = {}
        self._svc_btns: dict[str, dict[str, QPushButton]] = {}
        self._guide_step_badges: dict[int, QLabel] = {}

        self.setWindowTitle(f"{APP_NAME} — Cosmic AI Sandbox Control Center")
        if ICON_PATH.exists():
            self.setWindowIcon(QIcon(str(ICON_PATH)))
        self.setMinimumSize(940, 640)
        self.resize(1120, 760)

        self._build_ui()
        self._apply_qss()
        self._refresh_all(force=True)
        self._update_service_indicators()

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(450)
        self._poll_timer.timeout.connect(self._refresh_all)
        self._poll_timer.start()

        self._countdown_timer = QTimer(self)
        self._countdown_timer.setInterval(200)
        self._countdown_timer.timeout.connect(self._tick_countdowns)
        self._countdown_timer.start()

        self._seq_timer = QTimer(self)
        self._seq_timer.setInterval(300)
        self._seq_timer.timeout.connect(self._tick_start_sequence)

    # --- UI Construction ----------------------------------------------------

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 14, 18, 16)
        root.setSpacing(12)

        # Header bar
        hdr = QHBoxLayout()
        hdr.setSpacing(10)

        if ICON_PATH.exists():
            logo = QLabel()
            pix = QIcon(str(ICON_PATH)).pixmap(42, 42)
            logo.setPixmap(pix)
            logo.setFixedSize(42, 42)
            logo.setStyleSheet("background: transparent;")
            hdr.addWidget(logo)

        title_col = QVBoxLayout()
        title_col.setSpacing(1)
        title = QLabel(APP_NAME)
        title.setObjectName("appTitle")
        subtitle = QLabel("Isolated AI sandbox gateway  \u00b7  zero popups  \u00b7  zero extra terminals")
        subtitle.setObjectName("mutedText")
        title_col.addWidget(title)
        title_col.addWidget(subtitle)
        hdr.addLayout(title_col, 1)

        for key in SERVICE_KEYS:
            pill = QLabel(f"\u25cb {SERVICE_LABELS[key]}")
            pill.setObjectName("statusPill")
            pill.setTextFormat(Qt.TextFormat.PlainText)
            self._header_pills[key] = pill
            hdr.addWidget(pill)

        self.motion_btn = QPushButton("\u2728 Motion: ON")
        self.motion_btn.setObjectName("smallBtn")
        self.motion_btn.setCheckable(True)
        self.motion_btn.setChecked(True)
        self.motion_btn.setToolTip("Pause or resume falling white stars and mouse-reactive purple orbs")
        self.motion_btn.clicked.connect(self._toggle_motion)
        hdr.addWidget(self.motion_btn)

        root.addLayout(hdr)

        # Tabs (all translucent over the animated cosmic backdrop)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_services_tab(), "Services")
        self.tabs.addTab(self._build_approvals_tab(), "Approvals")
        self.tabs.addTab(self._build_allowed_tab(), "Allowed")
        self.tabs.addTab(self._build_blocked_tab(), "Blocked")
        self.tabs.addTab(self._build_history_tab(), "Command History")
        self.tabs.addTab(self._build_guide_tab(), "\u2728 Guide")
        root.addWidget(self.tabs, 1)

    def _build_services_tab(self) -> QWidget:
        page = QWidget()
        page.setObjectName("pageContainer")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        # Quick-start banner
        top_bar = QHBoxLayout()
        top_bar.setSpacing(8)
        self.start_all_btn = QPushButton("Start All")
        self.start_all_btn.setObjectName("allowBtn")
        self.start_all_btn.clicked.connect(self._start_all)

        self.stop_all_btn = QPushButton("Stop All")
        self.stop_all_btn.setObjectName("denyBtn")
        self.stop_all_btn.clicked.connect(self._stop_all)

        open_guide_btn = QPushButton("Open Setup Guide \u2192")
        open_guide_btn.setObjectName("trustBtn")
        open_guide_btn.clicked.connect(lambda _c=False: self.tabs.setCurrentIndex(5))

        self.seq_status = QLabel("Click Start All to launch Relay, Worker, MCP, and Tunnel in sequence.")
        self.seq_status.setObjectName("mutedText")
        self.seq_status.setTextFormat(Qt.TextFormat.PlainText)

        top_bar.addWidget(self.start_all_btn)
        top_bar.addWidget(self.stop_all_btn)
        top_bar.addSpacing(8)
        top_bar.addWidget(self.seq_status, 1)
        top_bar.addWidget(open_guide_btn)
        layout.addLayout(top_bar)

        # 2x2 Glass service cards
        grid = QGridLayout()
        grid.setSpacing(10)
        for idx, key in enumerate(SERVICE_KEYS):
            card = QFrame()
            card.setObjectName("card")
            cl = QVBoxLayout(card)
            cl.setContentsMargins(14, 12, 14, 12)
            cl.setSpacing(8)

            row1 = QHBoxLayout()
            name_lbl = QLabel(SERVICE_LABELS[key])
            name_lbl.setObjectName("cardTitle")
            badge = QLabel("STOPPED")
            badge.setTextFormat(Qt.TextFormat.PlainText)
            self._svc_badges[key] = badge
            row1.addWidget(name_lbl, 1)
            row1.addWidget(badge)
            cl.addLayout(row1)

            desc = QLabel(SERVICE_DESCS[key])
            desc.setObjectName("mutedText")
            desc.setTextFormat(Qt.TextFormat.PlainText)
            cl.addWidget(desc)

            row2 = QHBoxLayout()
            row2.setSpacing(6)
            b_start = QPushButton("Start")
            b_start.setObjectName("smallBtn")
            b_start.clicked.connect(lambda _c=False, k=key: self._start_service(k))

            b_stop = QPushButton("Stop")
            b_stop.setObjectName("smallBtn")
            b_stop.clicked.connect(lambda _c=False, k=key: self._stop_service(k))

            b_restart = QPushButton("Restart")
            b_restart.setObjectName("smallBtn")
            b_restart.clicked.connect(lambda _c=False, k=key: self._restart_service(k))

            self._svc_btns[key] = {"start": b_start, "stop": b_stop, "restart": b_restart}
            row2.addWidget(b_start)
            row2.addWidget(b_stop)
            row2.addWidget(b_restart)
            row2.addStretch(1)
            cl.addLayout(row2)

            grid.addWidget(card, idx // 2, idx % 2)
        layout.addLayout(grid)

        # Connector URL & Session Key glass card
        conn_card = QFrame()
        conn_card.setObjectName("card")
        cg = QGridLayout(conn_card)
        cg.setContentsMargins(14, 12, 14, 12)
        cg.setHorizontalSpacing(10)
        cg.setVerticalSpacing(8)

        url_lbl = QLabel("CLAUDE MCP URL")
        url_lbl.setObjectName("sectionLabel")
        self.tunnel_url_edit = QLineEdit()
        self.tunnel_url_edit.setReadOnly(True)
        self.tunnel_url_edit.setFont(_pick_mono_font(10))
        self.tunnel_url_edit.setPlaceholderText("Waiting for Cloudflare Quick Tunnel...")
        self.copy_url_btn = QPushButton("Copy URL")
        self.copy_url_btn.setObjectName("smallBtn")
        self.copy_url_btn.setEnabled(False)
        self.copy_url_btn.clicked.connect(self._copy_tunnel_url)

        cg.addWidget(url_lbl, 0, 0)
        cg.addWidget(self.tunnel_url_edit, 0, 1, 1, 2)
        cg.addWidget(self.copy_url_btn, 0, 3)

        key_lbl = QLabel("SESSION KEY")
        key_lbl.setObjectName("sectionLabel")
        self.session_key_edit = QLineEdit()
        self.session_key_edit.setReadOnly(True)
        self.session_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.session_key_edit.setFont(_pick_mono_font(10))
        self.session_key_edit.setPlaceholderText("Mint a Gen 1 key (kept in memory only, never saved to disk)")

        self.toggle_key_btn = QPushButton("Show")
        self.toggle_key_btn.setObjectName("smallBtn")
        self.toggle_key_btn.clicked.connect(self._toggle_key_visibility)

        key_btns = QHBoxLayout()
        key_btns.setSpacing(6)
        self.copy_key_btn = QPushButton("Copy Key")
        self.copy_key_btn.setObjectName("smallBtn")
        self.copy_key_btn.setEnabled(False)
        self.copy_key_btn.clicked.connect(self._copy_session_key)

        self.mint_btn = QPushButton("Mint Key")
        self.mint_btn.setObjectName("trustBtn")
        self.mint_btn.clicked.connect(self._mint_session_key)
        key_btns.addWidget(self.copy_key_btn)
        key_btns.addWidget(self.mint_btn)

        cg.addWidget(key_lbl, 1, 0)
        cg.addWidget(self.session_key_edit, 1, 1)
        cg.addWidget(self.toggle_key_btn, 1, 2)
        cg.addLayout(key_btns, 1, 3)
        cg.setColumnStretch(1, 1)
        layout.addWidget(conn_card)

        # Unified live log viewer
        log_hdr = QHBoxLayout()
        log_lbl = QLabel("LIVE LOGS")
        log_lbl.setObjectName("sectionLabel")
        self.log_filter = QComboBox()
        self.log_filter.addItems(["All", "relay", "worker", "mcp", "tunnel", "app"])
        self.log_filter.currentTextChanged.connect(lambda _t: self._rebuild_log_view())
        self.autoscroll_chk = QCheckBox("Auto-scroll")
        self.autoscroll_chk.setChecked(True)
        clr_logs_btn = QPushButton("Clear Logs")
        clr_logs_btn.setObjectName("smallBtn")
        clr_logs_btn.clicked.connect(self._clear_logs)

        log_hdr.addWidget(log_lbl)
        log_hdr.addStretch(1)
        log_hdr.addWidget(self.log_filter)
        log_hdr.addWidget(self.autoscroll_chk)
        log_hdr.addWidget(clr_logs_btn)
        layout.addLayout(log_hdr)

        self.log_view = QPlainTextEdit()
        self.log_view.setObjectName("cmdBox")
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(1500)
        self.log_view.setFont(_pick_mono_font(9))
        self.log_view.setMinimumHeight(180)
        layout.addWidget(self.log_view, 1)
        return page

    def _build_approvals_tab(self) -> QWidget:
        page = QWidget()
        page.setObjectName("pageContainer")
        outer = QVBoxLayout(page)
        outer.setContentsMargins(10, 10, 10, 10)
        outer.setSpacing(10)

        self.approvals_scroll = QScrollArea()
        self.approvals_scroll.setObjectName("transparentScroll")
        self.approvals_scroll.setWidgetResizable(True)
        self.approvals_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.approvals_scroll.viewport().setAutoFillBackground(False)

        self.approvals_container = QWidget()
        self.approvals_container.setObjectName("pageContainer")
        self.approvals_layout = QVBoxLayout(self.approvals_container)
        self.approvals_layout.setContentsMargins(2, 2, 2, 2)
        self.approvals_layout.setSpacing(12)
        self.approvals_layout.addStretch(1)

        self.approvals_scroll.setWidget(self.approvals_container)
        outer.addWidget(self.approvals_scroll, 1)
        return page

    def _build_allowed_tab(self) -> QWidget:
        page = QWidget()
        page.setObjectName("pageContainer")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        add_card = QFrame()
        add_card.setObjectName("card")
        add_lay = QVBoxLayout(add_card)
        add_lay.setContentsMargins(14, 12, 14, 12)
        add_lay.setSpacing(8)
        add_title = QLabel("TRUSTED EXACT COMMANDS (worker/trusted_rules.json)")
        add_title.setObjectName("sectionLabel")
        add_lay.addWidget(add_title)

        row = QHBoxLayout()
        self.add_rule_input = QLineEdit()
        self.add_rule_input.setPlaceholderText("Add exact command to trust (e.g. whoami)")
        self.add_rule_input.returnPressed.connect(self._on_add_rule)
        add_btn = QPushButton("Add Rule")
        add_btn.setObjectName("trustBtn")
        add_btn.clicked.connect(self._on_add_rule)
        row.addWidget(self.add_rule_input, 1)
        row.addWidget(add_btn)
        add_lay.addLayout(row)

        self.add_rule_msg = QLabel("")
        self.add_rule_msg.setObjectName("mutedText")
        self.add_rule_msg.setTextFormat(Qt.TextFormat.PlainText)
        add_lay.addWidget(self.add_rule_msg)
        layout.addWidget(add_card)

        self.allowed_table = QTableWidget(0, 3)
        self.allowed_table.setHorizontalHeaderLabels(["Rule ID", "Exact Command", "Added"])
        self.allowed_table.verticalHeader().setVisible(False)
        self.allowed_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.allowed_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.allowed_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        ah = self.allowed_table.horizontalHeader()
        ah.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        ah.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        ah.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.allowed_table, 1)

        bar = QHBoxLayout()
        rm_btn = QPushButton("Remove Selected")
        rm_btn.setObjectName("denyBtn")
        rm_btn.clicked.connect(self._on_remove_rule)
        clear_btn = QPushButton("Clear All Rules")
        clear_btn.setObjectName("smallBtn")
        clear_btn.clicked.connect(self._on_clear_rules)
        bar.addWidget(rm_btn)
        bar.addWidget(clear_btn)
        bar.addStretch(1)
        layout.addLayout(bar)

        info = QFrame()
        info.setObjectName("card")
        il = QVBoxLayout(info)
        il.setContentsMargins(14, 10, 14, 10)
        il.setSpacing(4)
        il_lbl = QLabel("BUILT-IN LAYER 4A READ-ONLY ALLOWLIST")
        il_lbl.setObjectName("sectionLabel")
        il_val = QLabel(BUILTIN_READONLY_BINS)
        il_val.setObjectName("mutedText")
        il_val.setTextFormat(Qt.TextFormat.PlainText)
        il_val.setWordWrap(True)
        il.addWidget(il_lbl)
        il.addWidget(il_val)
        layout.addWidget(info)
        return page

    def _build_blocked_tab(self) -> QWidget:
        page = QWidget()
        page.setObjectName("pageContainer")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        top = QHBoxLayout()
        self.blocked_search = QLineEdit()
        self.blocked_search.setPlaceholderText("Filter blocked/denied commands or reasons...")
        self.blocked_search.textChanged.connect(lambda _t: self._populate_blocked())
        top.addWidget(self.blocked_search, 1)
        layout.addLayout(top)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.blocked_table = QTableWidget(0, 5)
        self.blocked_table.setHorizontalHeaderLabels(["Time", "Status", "Layer", "Command", "Reason"])
        self.blocked_table.verticalHeader().setVisible(False)
        self.blocked_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.blocked_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.blocked_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        bh = self.blocked_table.horizontalHeader()
        bh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        bh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        bh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        bh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        bh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.blocked_table.itemSelectionChanged.connect(self._on_blocked_selected)

        detail_wrap = QWidget()
        detail_wrap.setObjectName("pageContainer")
        dl = QVBoxLayout(detail_wrap)
        dl.setContentsMargins(0, 6, 0, 0)
        dl.setSpacing(6)
        dh = QHBoxLayout()
        dlbl = QLabel("SELECTED BLOCKED / DENIED ENTRY")
        dlbl.setObjectName("sectionLabel")
        copy_b = QPushButton("Copy Command")
        copy_b.setObjectName("smallBtn")
        copy_b.clicked.connect(lambda _c=False: self._copy_selected_cmd(self.blocked_table, self._blocked_rows))
        dh.addWidget(dlbl)
        dh.addStretch(1)
        dh.addWidget(copy_b)
        dl.addLayout(dh)

        self.blocked_detail = QPlainTextEdit()
        self.blocked_detail.setObjectName("cmdBox")
        self.blocked_detail.setReadOnly(True)
        self.blocked_detail.setFont(_pick_mono_font(10))
        self.blocked_detail.setPlainText("Select a row to inspect details.")
        dl.addWidget(self.blocked_detail)

        splitter.addWidget(self.blocked_table)
        splitter.addWidget(detail_wrap)
        splitter.setSizes([320, 160])
        layout.addWidget(splitter, 1)
        return page

    def _build_history_tab(self) -> QWidget:
        page = QWidget()
        page.setObjectName("pageContainer")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        top = QHBoxLayout()
        self.hist_search = QLineEdit()
        self.hist_search.setPlaceholderText("Search command history...")
        self.hist_search.textChanged.connect(lambda _t: self._populate_history())
        self.hist_filter = QComboBox()
        self.hist_filter.addItems(["All", "completed", "failed", "blocked", "denied", "expired"])
        self.hist_filter.currentTextChanged.connect(lambda _t: self._populate_history())
        clr_btn = QPushButton("Clear Log")
        clr_btn.setObjectName("smallBtn")
        clr_btn.clicked.connect(self._on_clear_history)
        top.addWidget(self.hist_search, 1)
        top.addWidget(self.hist_filter)
        top.addWidget(clr_btn)
        layout.addLayout(top)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.hist_table = QTableWidget(0, 5)
        self.hist_table.setHorizontalHeaderLabels(["Time", "Status", "Exit", "Layer", "Command"])
        self.hist_table.verticalHeader().setVisible(False)
        self.hist_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.hist_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.hist_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        hh = self.hist_table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.hist_table.itemSelectionChanged.connect(self._on_history_selected)

        detail_wrap = QWidget()
        detail_wrap.setObjectName("pageContainer")
        dl = QVBoxLayout(detail_wrap)
        dl.setContentsMargins(0, 6, 0, 0)
        dl.setSpacing(6)
        dh = QHBoxLayout()
        dlbl = QLabel("COMMAND OUTPUT & DETAILS")
        dlbl.setObjectName("sectionLabel")
        copy_h = QPushButton("Copy Command")
        copy_h.setObjectName("smallBtn")
        copy_h.clicked.connect(lambda _c=False: self._copy_selected_cmd(self.hist_table, self._filtered_history_rows))
        dh.addWidget(dlbl)
        dh.addStretch(1)
        dh.addWidget(copy_h)
        dl.addLayout(dh)

        self.hist_detail = QPlainTextEdit()
        self.hist_detail.setObjectName("cmdBox")
        self.hist_detail.setReadOnly(True)
        self.hist_detail.setFont(_pick_mono_font(10))
        self.hist_detail.setPlainText("Select a row to inspect stdout, stderr, and decision details.")
        dl.addWidget(self.hist_detail)

        splitter.addWidget(self.hist_table)
        splitter.addWidget(detail_wrap)
        splitter.setSizes([310, 190])
        layout.addWidget(splitter, 1)
        return page

    def _build_guide_tab(self) -> QWidget:
        page = QWidget()
        page.setObjectName("pageContainer")
        outer = QVBoxLayout(page)
        outer.setContentsMargins(10, 10, 10, 10)

        scroll = QScrollArea()
        scroll.setObjectName("transparentScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.viewport().setAutoFillBackground(False)

        inner = QWidget()
        inner.setObjectName("pageContainer")
        lay = QVBoxLayout(inner)
        lay.setContentsMargins(4, 4, 4, 4)
        lay.setSpacing(12)

        def make_step_card(num: int, title_txt: str, body_txt: str) -> tuple[QFrame, QVBoxLayout]:
            card = QFrame()
            card.setObjectName("card")
            cl = QVBoxLayout(card)
            cl.setContentsMargins(16, 14, 16, 14)
            cl.setSpacing(8)
            h = QHBoxLayout()
            badge = QLabel(f"STEP {num}")
            badge.setTextFormat(Qt.TextFormat.PlainText)
            badge.setStyleSheet(
                "background:rgba(124,58,237,95); border:1px solid #a855f7; color:#f3e8ff;"
                "border-radius:10px; padding:2px 10px; font-size:10px; font-weight:700;"
            )
            self._guide_step_badges[num] = badge
            t = QLabel(title_txt)
            t.setObjectName("cardTitle")
            t.setTextFormat(Qt.TextFormat.PlainText)
            h.addWidget(badge)
            h.addSpacing(4)
            h.addWidget(t, 1)
            cl.addLayout(h)
            b = QLabel(body_txt)
            b.setObjectName("mutedText")
            b.setTextFormat(Qt.TextFormat.PlainText)
            b.setWordWrap(True)
            cl.addWidget(b)
            return card, cl

        # Intro card
        intro = QFrame()
        intro.setObjectName("card")
        il = QVBoxLayout(intro)
        il.setContentsMargins(18, 14, 18, 14)
        il.setSpacing(4)
        it = QLabel(f"Welcome to {APP_NAME} \u2728")
        it.setObjectName("appTitle")
        ib = QLabel(
            "Follow these 5 quick steps to connect a Web AI (like Claude) to your locked-down "
            "local Docker sandbox. Each step shows live actions right here inside the app."
        )
        ib.setObjectName("bodyText")
        ib.setWordWrap(True)
        il.addWidget(it)
        il.addWidget(ib)
        lay.addWidget(intro)

        # Step 1
        c1, l1 = make_step_card(
            1,
            "Start All NebulaGate Services",
            "Bring up the local Relay (:8000), Worker (policy gate + Docker sandbox), "
            "MCP Bridge (:8001), and Cloudflare Quick Tunnel in the right order. "
            "Your /worker/* routes and login dashboard stay strictly local and off the tunnel.",
        )
        b1 = QPushButton("Start All Services")
        b1.setObjectName("allowBtn")
        b1.clicked.connect(self._start_all)
        go1 = QPushButton("Go to Services Tab")
        go1.setObjectName("smallBtn")
        go1.clicked.connect(lambda _c=False: self.tabs.setCurrentIndex(0))
        r1 = QHBoxLayout()
        r1.addWidget(b1)
        r1.addWidget(go1)
        r1.addStretch(1)
        l1.addLayout(r1)
        lay.addWidget(c1)

        # Step 2
        c2, l2 = make_step_card(
            2,
            "Connect Claude to Your Tunnel URL",
            "Once Tunnel is running, your temporary HTTPS URL appears below (ending in /mcp/). "
            "In Claude (web or desktop), open Settings \u2192 Connectors (or Customize \u2192 Connectors) "
            "\u2192 + Add custom connector, paste the URL, select No sign-in (or Bearer API key once "
            "you enable edge auth in mcp_server.py), and save. Quick Tunnel URLs change every time "
            "the Tunnel restarts, so update the connector URL whenever you restart it.",
        )
        self.guide_url_preview = QLineEdit()
        self.guide_url_preview.setReadOnly(True)
        self.guide_url_preview.setFont(_pick_mono_font(10))
        self.guide_url_preview.setPlaceholderText("Tunnel URL will appear here after Step 1...")
        self.guide_copy_url_btn = QPushButton("Copy MCP URL")
        self.guide_copy_url_btn.setObjectName("trustBtn")
        self.guide_copy_url_btn.setEnabled(False)
        self.guide_copy_url_btn.clicked.connect(self._copy_tunnel_url)
        r2 = QHBoxLayout()
        r2.addWidget(self.guide_url_preview, 1)
        r2.addWidget(self.guide_copy_url_btn)
        l2.addLayout(r2)
        lay.addWidget(c2)

        # Step 3
        c3, l3 = make_step_card(
            3,
            "Mint a Rotating Session Key",
            "Sessions rotate automatically across 4 generations (10 \u2192 20 \u2192 30 \u2192 40 commands, "
            "100 total cap). Keys live in RAM only and are never saved to disk. If an old retired key "
            "is ever replayed, the relay trips its security alert and terminates the session. "
            "Never put keys inside URLs.",
        )
        self.guide_mint_btn = QPushButton("Mint New Gen 1 Key")
        self.guide_mint_btn.setObjectName("trustBtn")
        self.guide_mint_btn.clicked.connect(self._mint_session_key)
        self.guide_copy_key_btn = QPushButton("Copy Active Key")
        self.guide_copy_key_btn.setObjectName("smallBtn")
        self.guide_copy_key_btn.setEnabled(False)
        self.guide_copy_key_btn.clicked.connect(self._copy_session_key)
        r3 = QHBoxLayout()
        r3.addWidget(self.guide_mint_btn)
        r3.addWidget(self.guide_copy_key_btn)
        r3.addStretch(1)
        l3.addLayout(r3)
        lay.addWidget(c3)

        # Step 4
        c4, l4 = make_step_card(
            4,
            "Send Your First Sandbox Test Prompt",
            "Paste the prompt below into a Claude chat after minting a key. Read-only commands "
            "inside /workspace (ls, cat, grep, find without exec/delete flags) run automatically "
            "inside the isolated --network=none Docker container.",
        )
        self.guide_prompt_btn = QPushButton("Copy Starter Prompt (uses active key)")
        self.guide_prompt_btn.setObjectName("smallBtn")
        self.guide_prompt_btn.clicked.connect(self._copy_starter_prompt)
        r4 = QHBoxLayout()
        r4.addWidget(self.guide_prompt_btn)
        r4.addStretch(1)
        l4.addLayout(r4)
        lay.addWidget(c4)

        # Step 5
        c5, _l5 = make_step_card(
            5,
            "Approve, Trust, or Deny Gray-Area Commands",
            "\u2022 Approvals tab: Commands outside the read-only allowlist appear quietly here with a live countdown.\n"
            "\u2022 Allow Once: Runs the command a single time inside the locked-down Docker container.\n"
            "\u2022 Allow & Trust: Saves that exact command string to worker/trusted_rules.json. Auto-disabled for shell chaining (;, |, >, $) and interpreters (bash, python3, node, etc.) so one click cannot trust code that changes on disk.\n"
            "\u2022 Blocked & Command History tabs: Searchable audit log showing every verdict, exit code, stdout, and stderr.",
        )
        lay.addWidget(c5)

        # Safety & Troubleshooting card
        tips = QFrame()
        tips.setObjectName("card")
        tl = QVBoxLayout(tips)
        tl.setContentsMargins(16, 14, 16, 14)
        tl.setSpacing(6)
        tt = QLabel("SAFETY & TROUBLESHOOTING NOTES")
        tt.setObjectName("sectionLabel")
        tb = QLabel(
            "\u2022 Docker shows 'image not found'? Often it means your shell lacks the docker group — run `newgrp docker` (or log out & back in after setup).\n"
            "\u2022 Port 8000 / 8001 already in use? Close old terminals running uvicorn before clicking Start All.\n"
            "\u2022 Keep secrets out of ./workspace: Layer 4a blocks .env and /proc/ strings, and Docker has --network=none, --cap-drop=ALL, --read-only, and no-new-privileges.\n"
            "\u2022 Layer 1 edge lock: When you are ready, require Authorization: Bearer <WALL_PASSWORD> inside mcp_server.py and switch Claude's connector from No sign-in to API key.\n"
            "\u2022 Need calm visuals? Click the Motion: ON button in the top right to pause the starfield."
        )
        tb.setObjectName("mutedText")
        tb.setTextFormat(Qt.TextFormat.PlainText)
        tb.setWordWrap(True)
        tl.addWidget(tt)
        tl.addWidget(tb)
        lay.addWidget(tips)

        lay.addStretch(1)
        scroll.setWidget(inner)
        outer.addWidget(scroll, 1)
        return page

    def _apply_qss(self) -> None:
        # Note: Qt QSS rgba() uses 0-255 integer alpha (not 0.0-1.0 float).
        self.setStyleSheet(
            """
            QWidget {
                color: #f4f4f6;
                font-family: "Inter", "Noto Sans", "DejaVu Sans", sans-serif;
                font-size: 12px;
                background: transparent;
            }
            QWidget#pageContainer, QScrollArea#transparentScroll {
                background: transparent;
                border: none;
            }
            QLabel#appTitle {
                font-size: 20px;
                font-weight: 800;
                letter-spacing: 0.4px;
                color: #fafafa;
                background: transparent;
            }
            QLabel#cardTitle {
                font-size: 13px;
                font-weight: 700;
                color: #ede9fe;
                background: transparent;
            }
            QLabel#sectionLabel {
                font-size: 10px;
                font-weight: 700;
                letter-spacing: 0.7px;
                color: #c4b5fd;
                background: transparent;
            }
            QLabel#bodyText {
                font-size: 13px;
                color: #f4f4f6;
                background: transparent;
            }
            QLabel#mutedText {
                font-size: 11px;
                color: #a1a1aa;
                background: transparent;
            }
            QLabel#statusPill {
                background-color: rgba(8, 8, 10, 195);
                border: 1px solid rgba(168, 85, 247, 82);
                border-radius: 12px;
                padding: 4px 10px;
                font-size: 11px;
                font-weight: 600;
            }
            QLabel#warnBox {
                background-color: rgba(74, 18, 42, 215);
                border: 1px solid #fb7185;
                border-radius: 8px;
                padding: 8px 10px;
                color: #fda4af;
                font-size: 11px;
                font-weight: 600;
            }
            QFrame#card, QFrame#pendingCard {
                background-color: rgba(6, 6, 8, 162);
                border: 1px solid rgba(168, 85, 247, 82);
                border-radius: 12px;
            }
            QFrame#pendingCard {
                border: 1px solid rgba(192, 132, 252, 135);
            }
            QCheckBox {
                color: #ddd6fe;
                font-size: 11px;
                spacing: 5px;
                background: transparent;
            }
            QTabWidget::pane {
                background-color: rgba(0, 0, 0, 96);
                border: 1px solid rgba(168, 85, 247, 68);
                border-radius: 12px;
                top: -1px;
            }
            QTabBar::tab {
                background-color: rgba(8, 8, 10, 185);
                border: 1px solid rgba(168, 85, 247, 62);
                border-bottom: none;
                border-top-left-radius: 9px;
                border-top-right-radius: 9px;
                color: #a1a1aa;
                padding: 8px 16px;
                margin-right: 4px;
                font-weight: 600;
            }
            QTabBar::tab:selected {
                background-color: rgba(22, 14, 34, 215);
                color: #ffffff;
                border-color: #c084fc;
                border-bottom: 2px solid #c084fc;
            }
            QTabBar::tab:hover:!selected {
                background-color: rgba(18, 16, 24, 205);
                color: #ede9fe;
            }
            QLineEdit, QComboBox {
                background-color: rgba(5, 5, 7, 208);
                border: 1px solid rgba(168, 85, 247, 85);
                border-radius: 8px;
                padding: 6px 10px;
                color: #fafafa;
            }
            QLineEdit:focus, QComboBox:focus {
                border-color: #c084fc;
            }
            QComboBox QAbstractItemView {
                background-color: #09090c;
                border: 1px solid #7c3aed;
                color: #fafafa;
                selection-background-color: #6d28d9;
            }
            QPlainTextEdit#cmdBox {
                background-color: rgba(4, 4, 6, 204);
                border: 1px solid rgba(168, 85, 247, 78);
                border-radius: 9px;
                padding: 8px 10px;
                color: #f3e8ff;
                selection-background-color: #7c3aed;
            }
            QTableWidget {
                background-color: rgba(4, 4, 6, 186);
                border: 1px solid rgba(168, 85, 247, 78);
                border-radius: 10px;
                gridline-color: rgba(168, 85, 247, 30);
                color: #f4f4f6;
                selection-background-color: rgba(109, 40, 217, 175);
                selection-color: #ffffff;
            }
            QHeaderView::section {
                background-color: rgba(12, 12, 15, 226);
                color: #c4b5fd;
                border: none;
                border-bottom: 1px solid rgba(168, 85, 247, 95);
                padding: 7px 8px;
                font-size: 11px;
                font-weight: 700;
            }
            QScrollBar:vertical {
                background: rgba(0, 0, 0, 100);
                width: 8px;
                border-radius: 4px;
            }
            QScrollBar::handle:vertical {
                background: rgba(168, 85, 247, 130);
                min-height: 24px;
                border-radius: 4px;
            }
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
                height: 0px;
            }
            QPushButton {
                border-radius: 8px;
                padding: 7px 14px;
                font-size: 12px;
                font-weight: 600;
            }
            QPushButton#smallBtn {
                background-color: rgba(16, 14, 20, 205);
                border: 1px solid rgba(168, 85, 247, 95);
                color: #e9d5ff;
                padding: 5px 11px;
                font-size: 11px;
            }
            QPushButton#smallBtn:hover {
                background-color: rgba(42, 26, 68, 222);
                border-color: #c084fc;
            }
            QPushButton#smallBtn:disabled {
                color: #71717a;
                background-color: rgba(12, 12, 15, 145);
                border-color: rgba(109, 40, 217, 50);
            }
            QPushButton#denyBtn {
                background-color: rgba(48, 18, 38, 205);
                border: 1px solid rgba(251, 113, 133, 140);
                color: #fda4af;
            }
            QPushButton#denyBtn:hover, QPushButton#denyBtn:focus {
                background-color: rgba(88, 22, 48, 230);
                border-color: #fb7185;
            }
            QPushButton#allowBtn {
                background-color: rgba(16, 112, 84, 225);
                border: 1px solid #34d399;
                color: #ffffff;
            }
            QPushButton#allowBtn:hover, QPushButton#allowBtn:focus {
                background-color: rgba(20, 140, 104, 240);
            }
            QPushButton#trustBtn {
                background-color: rgba(88, 36, 172, 220);
                border: 1px solid #c084fc;
                color: #fafafa;
            }
            QPushButton#trustBtn:hover, QPushButton#trustBtn:focus {
                background-color: rgba(124, 58, 237, 235);
                border-color: #e9d5ff;
            }
            QPushButton#trustBtn:disabled {
                background-color: rgba(12, 12, 15, 145);
                border-color: rgba(109, 40, 217, 50);
                color: #71717a;
            }
            QMessageBox {
                background-color: #09090c;
            }
            """
        )

    def _toggle_motion(self) -> None:
        enabled = self.motion_btn.isChecked()
        self.set_motion_enabled(enabled)
        self.motion_btn.setText("\u2728 Motion: ON" if enabled else "\u2728 Motion: OFF")

    # --- Process Management -------------------------------------------------

    def _service_cmd(self, key: str) -> Optional[tuple[str, list[str]]]:
        if key == "relay":
            if not VENV_UVICORN.exists():
                self._append_log("app", f"Missing {VENV_UVICORN} — run NebulaGate setup.")
                return None
            return (
                str(VENV_UVICORN),
                ["relay.server:app", "--app-dir", str(ROOT), "--host", "127.0.0.1", "--port", "8000"],
            )
        if key == "worker":
            if not VENV_PYTHON.exists():
                self._append_log("app", f"Missing {VENV_PYTHON} — run NebulaGate setup.")
                return None
            return (str(VENV_PYTHON), [str(WORKER_DIR / "worker.py"), "run"])
        if key == "mcp":
            if not VENV_UVICORN.exists():
                self._append_log("app", f"Missing {VENV_UVICORN} — run NebulaGate setup.")
                return None
            return (
                str(VENV_UVICORN),
                ["mcp_server:app", "--app-dir", str(ROOT), "--host", "127.0.0.1", "--port", "8001"],
            )
        if key == "tunnel":
            cf = shutil.which("cloudflared")
            if not cf:
                self._append_log("app", "cloudflared not found. Install it with: sudo pacman -S cloudflared")
                return None
            return (cf, ["tunnel", "--url", "http://127.0.0.1:8001"])
        return None

    def _is_running(self, key: str) -> bool:
        p = self._procs.get(key)
        return p is not None and p.state() != QProcess.ProcessState.NotRunning

    def _start_service(self, key: str) -> bool:
        if self._is_running(key):
            return True
        if key == "relay" and _port_open(8000):
            self._append_log("app", "Port 8000 already in use (close old terminal running relay.server first).")
            return False
        if key == "mcp" and _port_open(8001):
            self._append_log("app", "Port 8001 already in use (close old terminal running mcp_server first).")
            return False

        spec = self._service_cmd(key)
        if spec is None:
            return False
        prog, args = spec

        proc = QProcess(self)
        proc.setWorkingDirectory(str(ROOT))
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        env = QProcessEnvironment.systemEnvironment()
        env.insert("PYTHONUNBUFFERED", "1")
        proc.setProcessEnvironment(env)

        proc.readyReadStandardOutput.connect(lambda k=key: self._on_proc_output(k))
        proc.stateChanged.connect(lambda _s, k=key: self._update_service_indicators())
        proc.finished.connect(lambda code, status, k=key: self._on_proc_finished(k, code, status))
        proc.errorOccurred.connect(lambda err, k=key: self._on_proc_error(k, err))

        self._procs[key] = proc
        self._partials[key] = ""
        if key == "tunnel":
            self._set_tunnel_url("")
        self._append_log("app", f"Starting {SERVICE_LABELS[key]}...")
        proc.start(prog, args)
        self._update_service_indicators()
        return True

    def _stop_service(self, key: str) -> None:
        self._restart_pending.discard(key)
        proc = self._procs.get(key)
        if proc is None or proc.state() == QProcess.ProcessState.NotRunning:
            self._update_service_indicators()
            return
        self._append_log("app", f"Stopping {SERVICE_LABELS[key]}...")
        proc.terminate()
        QTimer.singleShot(2500, lambda p=proc, k=key: self._force_kill_if_alive(k, p))

    def _force_kill_if_alive(self, key: str, proc: QProcess) -> None:
        if self._procs.get(key) is proc and proc.state() != QProcess.ProcessState.NotRunning:
            self._append_log("app", f"Force-killing {SERVICE_LABELS[key]} (did not exit after SIGTERM).")
            proc.kill()

    def _restart_service(self, key: str) -> None:
        if self._is_running(key):
            self._restart_pending.add(key)
            proc = self._procs[key]
            self._append_log("app", f"Restarting {SERVICE_LABELS[key]}...")
            proc.terminate()
            QTimer.singleShot(2500, lambda p=proc, k=key: self._force_kill_if_alive(k, p))
        else:
            self._start_service(key)

    def _start_all(self) -> None:
        if self._start_all_stage != 0:
            return
        self.seq_status.setText("Starting Relay (:8000)...")
        if not self._is_running("relay") and not _port_open(8000):
            if not self._start_service("relay"):
                self.seq_status.setText("Failed to start Relay — check Live Logs.")
                return
        self._start_all_stage = 1
        self._start_all_deadline = time.monotonic() + 12.0
        self._seq_timer.start()

    def _tick_start_sequence(self) -> None:
        now = time.monotonic()
        if self._start_all_stage == 1:
            if _port_open(8000):
                self.seq_status.setText("Relay ready — starting Worker & MCP (:8001)...")
                if not self._is_running("worker"):
                    self._start_service("worker")
                if not self._is_running("mcp") and not _port_open(8001):
                    self._start_service("mcp")
                self._start_all_stage = 2
                self._start_all_deadline = now + 12.0
                return
            if now >= self._start_all_deadline:
                self._seq_timer.stop()
                self._start_all_stage = 0
                self.seq_status.setText("Relay did not open :8000 in time — check Live Logs.")
                return
        elif self._start_all_stage == 2:
            if _port_open(8001):
                self.seq_status.setText("MCP ready — opening Cloudflare Tunnel...")
                if not self._is_running("tunnel"):
                    self._start_service("tunnel")
                self._seq_timer.stop()
                self._start_all_stage = 0
                self.seq_status.setText("All services launched — waiting for trycloudflare.com URL...")
                return
            if now >= self._start_all_deadline:
                self._seq_timer.stop()
                self._start_all_stage = 0
                self.seq_status.setText("MCP did not open :8001 in time — check Live Logs.")
                return

    def _stop_all(self) -> None:
        self._seq_timer.stop()
        self._start_all_stage = 0
        self._restart_pending.clear()
        self.seq_status.setText("Stopping all services...")
        for key in ("tunnel", "mcp", "worker", "relay"):
            if self._is_running(key):
                self._stop_service(key)

    def _on_proc_output(self, key: str) -> None:
        proc = self._procs.get(key)
        if proc is None:
            return
        chunk = bytes(proc.readAllStandardOutput()).decode("utf-8", errors="replace")
        if not chunk:
            return
        buf = self._partials.get(key, "") + chunk
        lines = buf.split("\n")
        self._partials[key] = lines.pop()
        for raw_line in lines:
            clean = _strip_ansi(raw_line.rstrip("\r"))
            if clean:
                self._handle_service_line(key, clean)

    def _handle_service_line(self, key: str, line: str) -> None:
        if key == "tunnel":
            m = TUNNEL_URL_RE.search(line)
            if m:
                self._set_tunnel_url(f"https://{m.group(1)}/mcp/")
                self.seq_status.setText("All services online — copy the MCP URL into Claude!")
        elif key == "worker":
            mk = ROTATED_KEY_RE.search(line)
            if mk:
                self._set_session_key(mk.group(1))
            if "Sandbox image" in line and "not found" in line:
                self._append_log(
                    "app",
                    "Tip: if Docker is running and the image exists, check docker group permissions "
                    "(run `newgrp docker` before launching NebulaGate, or log out & back in).",
                )
        self._append_log(key, line)

    def _on_proc_finished(self, key: str, code: int, status: QProcess.ExitStatus) -> None:
        rem = _strip_ansi(self._partials.get(key, "").strip())
        if rem:
            self._handle_service_line(key, rem)
        self._partials[key] = ""
        kind = "crash" if status == QProcess.ExitStatus.CrashExit else "exit"
        self._append_log("app", f"{SERVICE_LABELS[key]} stopped ({kind}, code={code}).")
        if key == "tunnel":
            self._set_tunnel_url("")
        if key in self._restart_pending:
            self._restart_pending.discard(key)
            QTimer.singleShot(250, lambda k=key: self._start_service(k))
        self._update_service_indicators()

    def _on_proc_error(self, key: str, err: QProcess.ProcessError) -> None:
        proc = self._procs.get(key)
        detail = proc.errorString() if proc is not None else str(err)
        if err == QProcess.ProcessError.FailedToStart:
            self._append_log("app", f"{SERVICE_LABELS[key]} failed to start: {detail}")
        self._update_service_indicators()

    def _append_log(self, source: str, text: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] [{source}] {text}"
        self._log_entries.append((source, line))
        if len(self._log_entries) > 2000:
            self._log_entries = self._log_entries[-1500:]
        cur_filter = self.log_filter.currentText()
        if cur_filter in ("All", source):
            self.log_view.appendPlainText(line)
            if self.autoscroll_chk.isChecked():
                self.log_view.moveCursor(QTextCursor.MoveOperation.End)

    def _rebuild_log_view(self) -> None:
        cur_filter = self.log_filter.currentText()
        lines = [line for src, line in self._log_entries if cur_filter in ("All", src)]
        self.log_view.setPlainText("\n".join(lines[-1500:]))
        if self.autoscroll_chk.isChecked():
            self.log_view.moveCursor(QTextCursor.MoveOperation.End)

    def _clear_logs(self) -> None:
        self._log_entries.clear()
        self.log_view.clear()

    def _set_tunnel_url(self, mcp_url: str) -> None:
        self._tunnel_url = mcp_url
        self.tunnel_url_edit.setText(mcp_url)
        self.copy_url_btn.setEnabled(bool(mcp_url))
        self.guide_url_preview.setText(mcp_url)
        self.guide_copy_url_btn.setEnabled(bool(mcp_url))
        self._update_guide_badges()

    def _copy_tunnel_url(self) -> None:
        if not self._tunnel_url:
            return
        QApplication.clipboard().setText(self._tunnel_url)
        for btn, orig in ((self.copy_url_btn, "Copy URL"), (self.guide_copy_url_btn, "Copy MCP URL")):
            btn.setText("Copied!")
            QTimer.singleShot(1100, lambda b=btn, t=orig: b.setText(t))

    def _set_session_key(self, key: str) -> None:
        self._session_key = key
        self.session_key_edit.setText(key)
        self.copy_key_btn.setEnabled(bool(key))
        self.guide_copy_key_btn.setEnabled(bool(key))
        self._update_guide_badges()

    def _toggle_key_visibility(self) -> None:
        if self.session_key_edit.echoMode() == QLineEdit.EchoMode.Password:
            self.session_key_edit.setEchoMode(QLineEdit.EchoMode.Normal)
            self.toggle_key_btn.setText("Hide")
        else:
            self.session_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
            self.toggle_key_btn.setText("Show")

    def _copy_session_key(self) -> None:
        if not self._session_key:
            return
        QApplication.clipboard().setText(self._session_key)
        for btn, orig in ((self.copy_key_btn, "Copy Key"), (self.guide_copy_key_btn, "Copy Active Key")):
            btn.setText("Copied!")
            QTimer.singleShot(1100, lambda b=btn, t=orig: b.setText(t))

    def _copy_starter_prompt(self) -> None:
        key_val = self._session_key or "<PASTE_YOUR_GEN1_KEY>"
        prompt = f"Using run_sandbox_command with session key {key_val}, run `ls -la` inside /workspace."
        QApplication.clipboard().setText(prompt)
        self.guide_prompt_btn.setText("Copied!")
        QTimer.singleShot(1200, lambda: self.guide_prompt_btn.setText("Copy Starter Prompt (uses active key)"))

    def _mint_session_key(self) -> None:
        if not _port_open(8000):
            self._append_log("app", "Cannot mint key: Relay (:8000) is not running yet.")
            return
        if self._mint_proc is not None and self._mint_proc.state() != QProcess.ProcessState.NotRunning:
            return
        if not VENV_PYTHON.exists():
            self._append_log("app", f"Missing {VENV_PYTHON}")
            return
        self._mint_buf = ""
        self.mint_btn.setEnabled(False)
        self.guide_mint_btn.setEnabled(False)
        proc = QProcess(self)
        proc.setWorkingDirectory(str(ROOT))
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        env = QProcessEnvironment.systemEnvironment()
        env.insert("PYTHONUNBUFFERED", "1")
        proc.setProcessEnvironment(env)
        proc.readyReadStandardOutput.connect(self._on_mint_output)
        proc.finished.connect(self._on_mint_finished)
        self._mint_proc = proc
        proc.start(str(VENV_PYTHON), [str(WORKER_DIR / "worker.py"), "mint"])

    def _on_mint_output(self) -> None:
        if self._mint_proc is None:
            return
        self._mint_buf += bytes(self._mint_proc.readAllStandardOutput()).decode("utf-8", errors="replace")

    def _on_mint_finished(self, code: int, _status: QProcess.ExitStatus) -> None:
        self.mint_btn.setEnabled(True)
        self.guide_mint_btn.setEnabled(True)
        out = _strip_ansi(self._mint_buf)
        self._mint_buf = ""
        if code != 0:
            self._append_log("app", f"Mint failed (code={code}): {out.strip()[:300]}")
            return
        m = MINTED_KEY_RE.search(out)
        if m:
            self._set_session_key(m.group(1))
            self._append_log("app", "Minted new Gen 1 session key (held in RAM only, never saved to disk).")
        else:
            self._append_log("app", "Mint succeeded, but could not parse key from output.")

    def _update_guide_badges(self) -> None:
        hb_ok, _ = _read_heartbeat()
        step_done = {
            1: _port_open(8000) and _port_open(8001) and (self._is_running("worker") or hb_ok),
            2: bool(self._tunnel_url),
            3: bool(self._session_key),
        }
        for num, badge in self._guide_step_badges.items():
            if step_done.get(num):
                badge.setText(f"\u2713 STEP {num}")
                badge.setStyleSheet(
                    "background:rgba(16,64,46,215); border:1px solid #34d399; color:#a7f3d0;"
                    "border-radius:10px; padding:2px 10px; font-size:10px; font-weight:700;"
                )
            else:
                badge.setText(f"STEP {num}")
                badge.setStyleSheet(
                    "background:rgba(124,58,237,95); border:1px solid #a855f7; color:#f3e8ff;"
                    "border-radius:10px; padding:2px 10px; font-size:10px; font-weight:700;"
                )

    def _update_service_indicators(self) -> None:
        hb_ok, _ = _read_heartbeat()
        for key in SERVICE_KEYS:
            managed_running = self._is_running(key)
            external_ok = False
            if not managed_running:
                if key == "relay" and _port_open(8000):
                    external_ok = True
                elif key == "mcp" and _port_open(8001):
                    external_ok = True
                elif key == "worker" and hb_ok:
                    external_ok = True

            if managed_running:
                state_txt, fg, bg, border = "RUNNING", "#6ee7b7", "rgba(16,52,38,215)", "#34d399"
            elif external_ok:
                state_txt, fg, bg, border = "EXTERNAL", "#7dd3fc", "rgba(18,46,72,215)", "#38bdf8"
            else:
                state_txt, fg, bg, border = "STOPPED", "#a78bfa", "rgba(16,16,20,205)", "rgba(139,92,246,85)"

            badge = self._svc_badges[key]
            badge.setText(state_txt)
            badge.setStyleSheet(
                f"background:{bg}; border:1px solid {border}; color:{fg};"
                "border-radius:9px; padding:2px 8px; font-size:10px; font-weight:700;"
            )

            pill = self._header_pills[key]
            sym = "\u25cf" if (managed_running or external_ok) else "\u25cb"
            pill.setText(f"{sym} {SERVICE_LABELS[key]}")
            pill.setStyleSheet(
                f"background:rgba(8,8,10,185); border:1px solid rgba(168,85,247,95);"
                f"border-radius:12px; padding:4px 10px; font-size:11px; font-weight:600; color:{fg};"
            )

            btns = self._svc_btns[key]
            btns["start"].setEnabled(not managed_running and not external_ok)
            btns["stop"].setEnabled(managed_running)
            btns["restart"].setEnabled(managed_running)

        self.stop_all_btn.setEnabled(any(self._is_running(k) for k in SERVICE_KEYS))
        self._update_guide_badges()

    # --- Existing 4-tab polling & handlers ----------------------------------

    def _refresh_all(self, force: bool = False) -> None:
        self._update_service_indicators()

        p_sig = _file_sig(PENDING_PATH)
        if force or p_sig != self._last_pending_sig:
            self._last_pending_sig = p_sig
            self._rebuild_approvals()

        r_sig = _file_sig(TRUSTED_RULES_PATH)
        if force or r_sig != self._last_rules_sig:
            self._last_rules_sig = r_sig
            self._populate_allowed()

        h_sig = _file_sig(HISTORY_PATH)
        if force or h_sig != self._last_hist_sig:
            self._last_hist_sig = h_sig
            self._history_cache = _load_history()
            self._populate_blocked()
            self._populate_history()

    def _clear_approvals_layout(self) -> None:
        self._pending_cards.clear()
        while self.approvals_layout.count():
            item = self.approvals_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()

    def _rebuild_approvals(self) -> None:
        pending = _load_pending()
        ids = [str(r["command_id"]) for r in pending]
        self.tabs.setTabText(1, f"Approvals ({len(pending)})" if pending else "Approvals")
        if ids == self._pending_ids_rendered:
            return
        self._pending_ids_rendered = ids
        self._clear_approvals_layout()

        if not pending:
            empty = QFrame()
            empty.setObjectName("card")
            el = QVBoxLayout(empty)
            el.setContentsMargins(24, 42, 24, 42)
            el.setSpacing(6)
            t = QLabel("All quiet across the galaxy")
            t.setObjectName("cardTitle")
            t.setAlignment(Qt.AlignmentFlag.AlignCenter)
            s = QLabel("No pending requests right now. Gray-area commands appear quietly here — zero popups.")
            s.setObjectName("mutedText")
            s.setAlignment(Qt.AlignmentFlag.AlignCenter)
            s.setWordWrap(True)
            el.addWidget(t)
            el.addWidget(s)
            self.approvals_layout.addWidget(empty)
            self.approvals_layout.addStretch(1)
            return

        for req in pending:
            card = PendingCard(req, self._handle_decision)
            self._pending_cards.append(card)
            self.approvals_layout.addWidget(card)
        self.approvals_layout.addStretch(1)

    def _tick_countdowns(self) -> None:
        if not self._pending_cards:
            return
        any_expired = False
        for card in self._pending_cards:
            if not card.update_countdown():
                any_expired = True
        if any_expired:
            self._pending_ids_rendered = None
            self._last_pending_sig = (-1, -1)
            self._rebuild_approvals()

    def _handle_decision(self, cmd_id: str, action: str) -> None:
        _write_decision(cmd_id, action)
        self._pending_ids_rendered = None
        self._last_pending_sig = (-1, -1)
        self._rebuild_approvals()

    def _populate_allowed(self) -> None:
        entries = _load_trusted_rules()
        self.tabs.setTabText(2, f"Allowed ({len(entries)})" if entries else "Allowed")
        self.allowed_table.setRowCount(len(entries))
        for row, e in enumerate(entries):
            rid = QTableWidgetItem(str(e.get("id", "")))
            cmd = QTableWidgetItem(str(e.get("command", "")))
            cmd.setFont(_pick_mono_font(10))
            added = QTableWidgetItem(_fmt_ts(e.get("added_at")))
            self.allowed_table.setItem(row, 0, rid)
            self.allowed_table.setItem(row, 1, cmd)
            self.allowed_table.setItem(row, 2, added)

    def _on_add_rule(self) -> None:
        raw = self.add_rule_input.text().strip()
        ok, msg = _add_trusted_command(raw)
        self.add_rule_msg.setText(msg)
        color = "#6ee7b7" if ok else "#fda4af"
        self.add_rule_msg.setStyleSheet(f"color:{color}; font-size:11px; background:transparent;")
        if ok:
            self.add_rule_input.clear()
            self._last_rules_sig = (-1, -1)
            self._populate_allowed()

    def _on_remove_rule(self) -> None:
        row = self.allowed_table.currentRow()
        if row < 0:
            return
        item = self.allowed_table.item(row, 0)
        if not item:
            return
        rid = item.text().strip()
        kept = [e for e in _load_trusted_rules() if str(e.get("id", "")) != rid]
        _save_trusted_rules(kept)
        self.add_rule_msg.setText(f"Removed trusted rule [{rid}].")
        self.add_rule_msg.setStyleSheet("color:#a1a1aa; font-size:11px; background:transparent;")
        self._last_rules_sig = (-1, -1)
        self._populate_allowed()

    def _on_clear_rules(self) -> None:
        if not _load_trusted_rules():
            return
        res = QMessageBox.question(
            self,
            "Clear Trusted Rules",
            "Remove all saved exact commands from worker/trusted_rules.json?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if res == QMessageBox.StandardButton.Yes:
            _save_trusted_rules([])
            self._last_rules_sig = (-1, -1)
            self._populate_allowed()

    def _populate_blocked(self) -> None:
        all_blocked = [
            x for x in self._history_cache
            if str(x.get("status", "")).lower() in ("blocked", "denied")
        ]
        self.tabs.setTabText(3, f"Blocked ({len(all_blocked)})" if all_blocked else "Blocked")
        q = self.blocked_search.text().strip().lower()
        rows = [
            x for x in all_blocked
            if not q
            or q in str(x.get("command", "")).lower()
            or q in str(x.get("decision_reason", "")).lower()
            or q in str(x.get("decision_layer", "")).lower()
        ]
        self._blocked_rows = rows
        self.blocked_table.setRowCount(len(rows))
        for r, entry in enumerate(rows):
            st = str(entry.get("status", "")).lower()
            st_item = QTableWidgetItem(st)
            st_item.setForeground(QColor(STATUS_COLORS.get(st, "#f1ecff")))
            cmd_item = QTableWidgetItem(str(entry.get("command", "")).replace("\n", " "))
            cmd_item.setFont(_pick_mono_font(10))
            self.blocked_table.setItem(r, 0, QTableWidgetItem(_fmt_ts(entry.get("timestamp"))))
            self.blocked_table.setItem(r, 1, st_item)
            self.blocked_table.setItem(r, 2, QTableWidgetItem(str(entry.get("decision_layer", ""))))
            self.blocked_table.setItem(r, 3, cmd_item)
            self.blocked_table.setItem(r, 4, QTableWidgetItem(str(entry.get("decision_reason", ""))))

    def _on_blocked_selected(self) -> None:
        row = self.blocked_table.currentRow()
        if not (0 <= row < len(self._blocked_rows)):
            return
        e = self._blocked_rows[row]
        txt = (
            f"Time   : {_fmt_ts(e.get('timestamp'))}\n"
            f"Status : {e.get('status')}\n"
            f"Layer  : {e.get('decision_layer')}\n"
            f"Reason : {e.get('decision_reason')}\n\n"
            f"--- COMMAND ---\n{e.get('command', '')}"
        )
        if e.get("stderr"):
            txt += f"\n\n--- DETAILS ---\n{e.get('stderr')}"
        self.blocked_detail.setPlainText(txt)

    def _populate_history(self) -> None:
        q = self.hist_search.text().strip().lower()
        st_filter = self.hist_filter.currentText().lower()
        rows = [
            x for x in self._history_cache
            if (st_filter == "all" or str(x.get("status", "")).lower() == st_filter)
            and (
                not q
                or q in str(x.get("command", "")).lower()
                or q in str(x.get("decision_reason", "")).lower()
                or q in str(x.get("decision_layer", "")).lower()
            )
        ]
        self._filtered_history_rows = rows
        self.hist_table.setRowCount(len(rows))
        for r, entry in enumerate(rows):
            st = str(entry.get("status", "")).lower()
            st_item = QTableWidgetItem(st)
            st_item.setForeground(QColor(STATUS_COLORS.get(st, "#f1ecff")))
            code = entry.get("exit_code")
            code_str = "-" if code is None else str(code)
            cmd_item = QTableWidgetItem(str(entry.get("command", "")).replace("\n", " "))
            cmd_item.setFont(_pick_mono_font(10))
            self.hist_table.setItem(r, 0, QTableWidgetItem(_fmt_ts(entry.get("timestamp"))))
            self.hist_table.setItem(r, 1, st_item)
            self.hist_table.setItem(r, 2, QTableWidgetItem(code_str))
            self.hist_table.setItem(r, 3, QTableWidgetItem(str(entry.get("decision_layer", ""))))
            self.hist_table.setItem(r, 4, cmd_item)

    def _on_history_selected(self) -> None:
        row = self.hist_table.currentRow()
        if not (0 <= row < len(self._filtered_history_rows)):
            return
        e = self._filtered_history_rows[row]
        code = e.get("exit_code")
        exit_str = f" (exit {code})" if code is not None else ""
        txt = (
            f"Time   : {_fmt_ts(e.get('timestamp'))}\n"
            f"Status : {e.get('status')}{exit_str}\n"
            f"Layer  : {e.get('decision_layer')}\n"
            f"Reason : {e.get('decision_reason')}\n\n"
            f"--- COMMAND ---\n{e.get('command', '')}"
        )
        if e.get("stdout"):
            txt += f"\n\n--- STDOUT ---\n{e.get('stdout')}"
        if e.get("stderr"):
            txt += f"\n\n--- STDERR ---\n{e.get('stderr')}"
        self.hist_detail.setPlainText(txt)

    def _copy_selected_cmd(self, table: QTableWidget, rows: list[dict[str, Any]]) -> None:
        row = table.currentRow()
        if 0 <= row < len(rows):
            QApplication.clipboard().setText(str(rows[row].get("command", "")))

    def _on_clear_history(self) -> None:
        if not HISTORY_PATH.exists():
            return
        res = QMessageBox.question(
            self,
            "Clear Command History",
            "Delete all entries from Command History and Blocked logs?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if res == QMessageBox.StandardButton.Yes:
            try:
                HISTORY_PATH.write_text("", encoding="utf-8")
            except OSError:
                pass
            self._last_hist_sig = (-1, -1)
            self._history_cache = []
            self._populate_blocked()
            self._populate_history()
            self.blocked_detail.setPlainText("Select a row to inspect details.")
            self.hist_detail.setPlainText("Select a row to inspect stdout, stderr, and decision details.")

    # --- Clean shutdown -----------------------------------------------------

    def closeEvent(self, event) -> None:  # type: ignore[override]
        running = [k for k in SERVICE_KEYS if self._is_running(k)]
        if running:
            names = ", ".join(SERVICE_LABELS[k] for k in running)
            ans = QMessageBox.question(
                self,
                "Stop Running Services?",
                f"Closing {APP_NAME} will stop:\n{names}\n\nContinue and shut everything down?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                event.ignore()
                return

        self._anim_timer.stop()
        self._seq_timer.stop()
        self._poll_timer.stop()
        self._countdown_timer.stop()
        self._restart_pending.clear()

        if self._mint_proc is not None and self._mint_proc.state() != QProcess.ProcessState.NotRunning:
            self._mint_proc.terminate()
            if not self._mint_proc.waitForFinished(500):
                self._mint_proc.kill()

        for key in ("tunnel", "mcp", "worker", "relay"):
            proc = self._procs.get(key)
            if proc is not None and proc.state() != QProcess.ProcessState.NotRunning:
                proc.terminate()
        for key in ("tunnel", "mcp", "worker", "relay"):
            proc = self._procs.get(key)
            if proc is not None and proc.state() != QProcess.ProcessState.NotRunning:
                if not proc.waitForFinished(1200):
                    proc.kill()
                    proc.waitForFinished(500)

        event.accept()


def main() -> int:
    _ensure_state_dirs()
    app = QApplication(sys.argv[:1])
    app.setApplicationName("nebulagate")
    app.setDesktopFileName("nebulagate")
    if ICON_PATH.exists():
        app.setWindowIcon(QIcon(str(ICON_PATH)))
    win = NebulaGateWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
