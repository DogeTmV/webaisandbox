#!/usr/bin/env python3
"""Local Control Center app for Web AI Sandbox Relay (PyQt6, zero open ports).

Replaces desktop notifications and pop-up dialogs with a quiet 4-tab window:
  1. Approvals        — Pending requests with Deny / Allow Once / Allow & Trust
  2. Allowed          — Manage trusted exact commands + view Layer 4a allowlist
  3. Blocked          — Blocked & denied commands with rule/auditor reasons
  4. Command History  — Full searchable log with exit codes, stdout, and stderr

Talks to worker.py strictly via local 0700/0600 files inside worker/ui_state/.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import sys
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QFrame,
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

WORKER_DIR = Path(__file__).resolve().parent
STATE_DIR = WORKER_DIR / "ui_state"
PENDING_PATH = STATE_DIR / "pending.json"
DECISIONS_DIR = STATE_DIR / "decisions"
HISTORY_PATH = STATE_DIR / "history.jsonl"
HEARTBEAT_PATH = STATE_DIR / "worker_heartbeat.json"
TRUSTED_RULES_PATH = WORKER_DIR / "trusted_rules.json"

SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")

# Matched to worker.py conservative trust rules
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
    "low": ("#12261e", "#238636", "#3fb950", "LOW"),
    "medium": ("#2a2110", "#9e6a03", "#d29922", "MEDIUM"),
    "high": ("#3d1d1f", "#f85149", "#ff7b72", "HIGH"),
}

STATUS_COLORS = {
    "completed": "#3fb950",
    "failed": "#d29922",
    "blocked": "#f85149",
    "denied": "#ff7b72",
    "expired": "#8b949e",
}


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


def _find_suspicious_chars(text: str) -> list[str]:
    """Detect hidden control chars or Unicode bidi overrides (Trojan Source)."""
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
        return False, "Worker Offline"
    try:
        data = json.loads(HEARTBEAT_PATH.read_text(encoding="utf-8"))
        age = time.time() - float(data.get("updated_at", 0))
        if age <= 8.0:
            return True, "Worker Online"
        return False, f"Worker Stale ({int(age)}s)"
    except Exception:
        return False, "Worker Offline"


def _pick_mono_font(size: int = 10) -> QFont:
    for family in ("JetBrains Mono", "Fira Code", "Cascadia Mono", "DejaVu Sans Mono", "monospace"):
        font = QFont(family, size)
        font.setStyleHint(QFont.StyleHint.Monospace)
        if font.exactMatch() or family == "monospace":
            return font
    return QFont("monospace", size)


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
            f"QProgressBar#timerBar {{ background:#21262d; border:none; border-radius:2px; }}"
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


class RelayControlApp(QWidget):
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

        self.setWindowTitle("Web AI Sandbox Relay — Control Center")
        self.setMinimumSize(820, 560)
        self.resize(980, 680)

        self._build_ui()
        self._apply_qss()
        self._refresh_all(force=True)

        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(450)
        self._poll_timer.timeout.connect(self._refresh_all)
        self._poll_timer.start()

        self._countdown_timer = QTimer(self)
        self._countdown_timer.setInterval(200)
        self._countdown_timer.timeout.connect(self._tick_countdowns)
        self._countdown_timer.start()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(12)

        hdr = QHBoxLayout()
        hdr.setSpacing(12)
        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title = QLabel("Web AI Sandbox Relay")
        title.setObjectName("appTitle")
        subtitle = QLabel("Quiet local approval console  \u00b7  zero popups  \u00b7  zero open ports")
        subtitle.setObjectName("mutedText")
        title_col.addWidget(title)
        title_col.addWidget(subtitle)

        self.worker_pill = QLabel("\u25cb Worker Offline")
        self.worker_pill.setObjectName("statusPill")
        self.worker_pill.setTextFormat(Qt.TextFormat.PlainText)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.setObjectName("smallBtn")
        refresh_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        refresh_btn.clicked.connect(lambda _c=False: self._refresh_all(force=True))

        hdr.addLayout(title_col, 1)
        hdr.addWidget(self.worker_pill)
        hdr.addWidget(refresh_btn)
        root.addLayout(hdr)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_approvals_tab(), "Approvals")
        self.tabs.addTab(self._build_allowed_tab(), "Allowed")
        self.tabs.addTab(self._build_blocked_tab(), "Blocked")
        self.tabs.addTab(self._build_history_tab(), "Command History")
        root.addWidget(self.tabs, 1)

    def _build_approvals_tab(self) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(10, 10, 10, 10)
        outer.setSpacing(10)

        self.approvals_scroll = QScrollArea()
        self.approvals_scroll.setWidgetResizable(True)
        self.approvals_scroll.setFrameShape(QFrame.Shape.NoFrame)

        self.approvals_container = QWidget()
        self.approvals_layout = QVBoxLayout(self.approvals_container)
        self.approvals_layout.setContentsMargins(2, 2, 2, 2)
        self.approvals_layout.setSpacing(12)
        self.approvals_layout.addStretch(1)

        self.approvals_scroll.setWidget(self.approvals_container)
        outer.addWidget(self.approvals_scroll, 1)
        return page

    def _build_allowed_tab(self) -> QWidget:
        page = QWidget()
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

    def _apply_qss(self) -> None:
        self.setStyleSheet(
            """
            QWidget {
                background-color: #0d1117;
                color: #e6edf3;
                font-family: "Inter", "Noto Sans", "DejaVu Sans", sans-serif;
                font-size: 12px;
            }
            QLabel#appTitle {
                font-size: 17px;
                font-weight: 700;
                color: #e6edf3;
                background: transparent;
            }
            QLabel#sectionLabel {
                font-size: 10px;
                font-weight: 700;
                letter-spacing: 0.6px;
                color: #8b949e;
                background: transparent;
            }
            QLabel#bodyText {
                font-size: 13px;
                color: #e6edf3;
                background: transparent;
            }
            QLabel#mutedText {
                font-size: 11px;
                color: #8b949e;
                background: transparent;
            }
            QLabel#statusPill {
                background-color: #161b22;
                border: 1px solid #30363d;
                border-radius: 12px;
                padding: 4px 12px;
                font-size: 11px;
                font-weight: 600;
            }
            QLabel#warnBox {
                background-color: #3d1d1f;
                border: 1px solid #f85149;
                border-radius: 8px;
                padding: 8px 10px;
                color: #ff7b72;
                font-size: 11px;
                font-weight: 600;
            }
            QFrame#card, QFrame#pendingCard {
                background-color: #161b22;
                border: 1px solid #30363d;
                border-radius: 10px;
            }
            QTabWidget::pane {
                border: 1px solid #30363d;
                border-radius: 10px;
                background-color: #0d1117;
                top: -1px;
            }
            QTabBar::tab {
                background-color: #161b22;
                border: 1px solid #30363d;
                border-bottom: none;
                border-top-left-radius: 8px;
                border-top-right-radius: 8px;
                color: #8b949e;
                padding: 8px 16px;
                margin-right: 4px;
                font-weight: 600;
            }
            QTabBar::tab:selected {
                background-color: #0d1117;
                color: #e6edf3;
                border-color: #58a6ff;
                border-bottom: 2px solid #58a6ff;
            }
            QTabBar::tab:hover:!selected {
                background-color: #21262d;
                color: #c9d1d9;
            }
            QLineEdit, QComboBox {
                background-color: #161b22;
                border: 1px solid #30363d;
                border-radius: 8px;
                padding: 7px 10px;
                color: #e6edf3;
            }
            QLineEdit:focus, QComboBox:focus { border-color: #58a6ff; }
            QPlainTextEdit#cmdBox {
                background-color: #161b22;
                border: 1px solid #30363d;
                border-radius: 8px;
                padding: 8px 10px;
                color: #e6edf3;
                selection-background-color: #1f6feb;
            }
            QTableWidget {
                background-color: #161b22;
                border: 1px solid #30363d;
                border-radius: 8px;
                gridline-color: #21262d;
                color: #e6edf3;
                selection-background-color: #1c2d42;
                selection-color: #e6edf3;
            }
            QHeaderView::section {
                background-color: #0d1117;
                color: #8b949e;
                border: none;
                border-bottom: 1px solid #30363d;
                padding: 7px 8px;
                font-size: 11px;
                font-weight: 700;
            }
            QPushButton {
                border-radius: 8px;
                padding: 7px 14px;
                font-size: 12px;
                font-weight: 600;
            }
            QPushButton#smallBtn {
                background-color: #21262d;
                border: 1px solid #30363d;
                color: #c9d1d9;
                padding: 5px 11px;
                font-size: 11px;
            }
            QPushButton#smallBtn:hover { background-color: #30363d; }
            QPushButton#denyBtn {
                background-color: #21262d;
                border: 1px solid #30363d;
                color: #f85149;
            }
            QPushButton#denyBtn:hover, QPushButton#denyBtn:focus {
                background-color: #3d1d1f;
                border-color: #f85149;
            }
            QPushButton#allowBtn {
                background-color: #238636;
                border: 1px solid #2ea043;
                color: #ffffff;
            }
            QPushButton#allowBtn:hover, QPushButton#allowBtn:focus { background-color: #2ea043; }
            QPushButton#trustBtn {
                background-color: #1c2d42;
                border: 1px solid #58a6ff;
                color: #79c0ff;
            }
            QPushButton#trustBtn:hover, QPushButton#trustBtn:focus { background-color: #263f5c; }
            QPushButton#trustBtn:disabled {
                background-color: #161b22;
                border-color: #30363d;
                color: #484f58;
            }
            QScrollArea { background: transparent; }
            """
        )

    def _refresh_all(self, force: bool = False) -> None:
        online, label = _read_heartbeat()
        dot_color = "#3fb950" if online else "#8b949e"
        self.worker_pill.setText(f"\u25cf {label}")
        self.worker_pill.setStyleSheet(
            f"background:#161b22; border:1px solid #30363d; border-radius:12px;"
            f"padding:4px 12px; font-size:11px; font-weight:600; color:{dot_color};"
        )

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
        self.tabs.setTabText(0, f"Approvals ({len(pending)})" if pending else "Approvals")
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
            t = QLabel("No pending requests")
            t.setObjectName("bodyText")
            t.setAlignment(Qt.AlignmentFlag.AlignCenter)
            s = QLabel("Gray-area commands will appear quietly right here — no desktop notifications or popups.")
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
        self.tabs.setTabText(1, f"Allowed ({len(entries)})" if entries else "Allowed")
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
        color = "#3fb950" if ok else "#f85149"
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
        self.add_rule_msg.setStyleSheet("color:#8b949e; font-size:11px; background:transparent;")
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
        self.tabs.setTabText(2, f"Blocked ({len(all_blocked)})" if all_blocked else "Blocked")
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
            st_item.setForeground(QColor(STATUS_COLORS.get(st, "#e6edf3")))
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
            st_item.setForeground(QColor(STATUS_COLORS.get(st, "#e6edf3")))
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


def main() -> int:
    _ensure_state_dirs()
    app = QApplication(sys.argv[:1])
    app.setApplicationName("web-ai-relay-console")
    app.setDesktopFileName("web-ai-relay-console")
    win = RelayControlApp()
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
