#!/usr/bin/env python3
"""Layer 4c: Standalone PyQt6 desktop approval popup for Web AI Sandbox Relay.

Launched by worker.py via /usr/bin/python3 (zero venv deps, zero open ports).
Reads JSON from stdin; writes {"action": "deny"|"allow_once"|"allow_trust"} to stdout.
Strictly fail-closed: closing, Esc, timeout, or any error returns "deny".
"""
from __future__ import annotations

import json
import sys
import time
from typing import Any

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

# Palette matched to relay/ui.py (GitHub Dark)
RISK_STYLES = {
    "low": ("#12261e", "#238636", "#3fb950", "LOW RISK"),
    "medium": ("#2a2110", "#9e6a03", "#d29922", "MEDIUM RISK"),
    "high": ("#3d1d1f", "#f85149", "#ff7b72", "HIGH RISK"),
}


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


def _pick_mono_font(size: int = 11) -> QFont:
    for family in ("JetBrains Mono", "Fira Code", "Cascadia Mono", "DejaVu Sans Mono", "monospace"):
        font = QFont(family, size)
        font.setStyleHint(QFont.StyleHint.Monospace)
        if font.exactMatch() or family == "monospace":
            return font
    return QFont("monospace", size)


class ApprovalDialog(QWidget):
    def __init__(self, payload: dict[str, Any]) -> None:
        super().__init__()
        self.action = "deny"
        self._decided = False

        self.command = str(payload.get("command", ""))
        self.risk_level = str(payload.get("risk_level", "medium")).lower()
        if self.risk_level not in RISK_STYLES:
            self.risk_level = "high"
        self.summary = str(payload.get("summary", "Manual review required."))
        self.reason = str(payload.get("reason", ""))
        self.layer = str(payload.get("layer", "layer4c"))
        self.command_id = str(payload.get("command_id", ""))
        self.can_trust = bool(payload.get("can_trust", False))
        self.trust_note = str(payload.get("trust_note", ""))
        self.timeout_s = max(5, min(int(payload.get("timeout_seconds", 60)), 300))

        self._deadline_mono = time.monotonic() + self.timeout_s

        self._setup_window()
        self._build_ui()
        self._bind_shortcuts()
        self._apply_qss()

        self._timer = QTimer(self)
        self._timer.setInterval(100)
        self._timer.timeout.connect(self._tick)
        self._timer.start()
        self._tick()

    def _setup_window(self) -> None:
        self.setWindowTitle("Web AI Relay — Command Approval")
        self.setWindowFlags(
            Qt.WindowType.Dialog
            | Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.WindowCloseButtonHint
        )
        self.setMinimumSize(540, 380)
        self.resize(660, 460)

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(12)

        card = QFrame()
        card.setObjectName("card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(20, 18, 20, 18)
        card_layout.setSpacing(14)

        header = QHBoxLayout()
        header.setSpacing(10)

        dot = QLabel("\u25cf")
        dot.setTextFormat(Qt.TextFormat.PlainText)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title = QLabel("Approval Required")
        title.setObjectName("title")
        title.setTextFormat(Qt.TextFormat.PlainText)

        short_id = self.command_id[:8] if self.command_id else "unknown"
        subtitle = QLabel(f"{self.layer}  \u00b7  id {short_id}  \u00b7  --network=none")
        subtitle.setObjectName("subtitle")
        subtitle.setTextFormat(Qt.TextFormat.PlainText)

        title_col.addWidget(title)
        title_col.addWidget(subtitle)

        badge_bg, badge_border, badge_fg, badge_text = RISK_STYLES[self.risk_level]
        self._accent = badge_fg
        badge = QLabel(badge_text)
        badge.setTextFormat(Qt.TextFormat.PlainText)
        badge.setStyleSheet(
            f"background:{badge_bg}; border:1px solid {badge_border}; color:{badge_fg};"
            "border-radius:11px; padding:4px 11px; font-size:11px; font-weight:700;"
        )
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        dot.setStyleSheet(f"color:{badge_fg}; font-size:13px;")

        header.addWidget(dot, alignment=Qt.AlignmentFlag.AlignTop)
        header.addLayout(title_col, 1)
        header.addWidget(badge, alignment=Qt.AlignmentFlag.AlignTop)
        card_layout.addLayout(header)

        div = QFrame()
        div.setFrameShape(QFrame.Shape.HLine)
        div.setObjectName("divider")
        card_layout.addWidget(div)

        sum_label = QLabel("SUMMARY")
        sum_label.setObjectName("sectionLabel")
        sum_val = QLabel(self.summary)
        sum_val.setObjectName("bodyText")
        sum_val.setTextFormat(Qt.TextFormat.PlainText)
        sum_val.setWordWrap(True)
        card_layout.addWidget(sum_label)
        card_layout.addWidget(sum_val)

        if self.reason:
            reason_val = QLabel(f"Auditor: {self.reason}")
            reason_val.setObjectName("mutedText")
            reason_val.setTextFormat(Qt.TextFormat.PlainText)
            reason_val.setWordWrap(True)
            card_layout.addWidget(reason_val)

        suspicious = _find_suspicious_chars(self.command)
        if suspicious:
            warn = QLabel(
                "Warning: command contains hidden/control Unicode characters ("
                + ", ".join(suspicious[:6])
                + "). Inspect carefully before allowing."
            )
            warn.setObjectName("warnBox")
            warn.setTextFormat(Qt.TextFormat.PlainText)
            warn.setWordWrap(True)
            card_layout.addWidget(warn)

        cmd_hdr = QHBoxLayout()
        cmd_label = QLabel("COMMAND  (runs inside /workspace)")
        cmd_label.setObjectName("sectionLabel")
        self.copy_btn = QPushButton("Copy")
        self.copy_btn.setObjectName("copyBtn")
        self.copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.copy_btn.clicked.connect(self._copy_cmd)
        cmd_hdr.addWidget(cmd_label)
        cmd_hdr.addStretch(1)
        cmd_hdr.addWidget(self.copy_btn)
        card_layout.addLayout(cmd_hdr)

        self.cmd_box = QPlainTextEdit()
        self.cmd_box.setObjectName("cmdBox")
        self.cmd_box.setReadOnly(True)
        self.cmd_box.setFont(_pick_mono_font(11))
        self.cmd_box.setPlainText(self.command)
        self.cmd_box.setMinimumHeight(92)
        self.cmd_box.setMaximumHeight(180)
        card_layout.addWidget(self.cmd_box, 1)

        timer_row = QHBoxLayout()
        timer_row.setSpacing(10)
        self.timer_label = QLabel("")
        self.timer_label.setObjectName("mutedText")
        self.timer_label.setTextFormat(Qt.TextFormat.PlainText)
        self.progress = QProgressBar()
        self.progress.setObjectName("timerBar")
        self.progress.setRange(0, 1000)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(6)
        timer_row.addWidget(self.timer_label)
        timer_row.addWidget(self.progress, 1)
        card_layout.addLayout(timer_row)

        if self.trust_note:
            tn = QLabel(self.trust_note)
            tn.setObjectName("trustNote")
            tn.setTextFormat(Qt.TextFormat.PlainText)
            tn.setWordWrap(True)
            card_layout.addWidget(tn)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)

        self.deny_btn = QPushButton("Deny  (Esc)")
        self.deny_btn.setObjectName("denyBtn")
        self.deny_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.deny_btn.setAutoDefault(False)
        self.deny_btn.setDefault(False)
        self.deny_btn.clicked.connect(lambda: self._finish("deny"))

        self.allow_btn = QPushButton("Allow Once")
        self.allow_btn.setObjectName("allowBtn")
        self.allow_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.allow_btn.setAutoDefault(False)
        self.allow_btn.setDefault(False)
        self.allow_btn.clicked.connect(lambda: self._finish("allow_once"))

        self.trust_btn = QPushButton("Allow && Trust")
        self.trust_btn.setObjectName("trustBtn")
        self.trust_btn.setAutoDefault(False)
        self.trust_btn.setDefault(False)
        self.trust_btn.setEnabled(self.can_trust)
        if self.can_trust:
            self.trust_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            self.trust_btn.setToolTip("Save exact command string to worker/trusted_rules.json")
        else:
            self.trust_btn.setToolTip(self.trust_note or "This command cannot be permanently trusted.")
        self.trust_btn.clicked.connect(lambda: self._finish("allow_trust"))

        btn_row.addWidget(self.deny_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(self.trust_btn)
        btn_row.addWidget(self.allow_btn)
        card_layout.addLayout(btn_row)

        root.addWidget(card)
        self.deny_btn.setFocus()

    def _bind_shortcuts(self) -> None:
        QShortcut(QKeySequence(Qt.Key.Key_Escape), self, activated=lambda: self._finish("deny"))

    def _apply_qss(self) -> None:
        self.setStyleSheet(
            f"""
            QWidget {{
                background-color: #0d1117;
                color: #e6edf3;
                font-family: "Inter", "Noto Sans", "DejaVu Sans", sans-serif;
                font-size: 13px;
            }}
            QFrame#card {{
                background-color: #161b22;
                border: 1px solid #30363d;
                border-radius: 12px;
            }}
            QFrame#divider {{
                background-color: #21262d;
                max-height: 1px;
                border: none;
            }}
            QLabel#title {{
                font-size: 16px;
                font-weight: 700;
                color: #e6edf3;
                background: transparent;
            }}
            QLabel#subtitle {{
                font-size: 11px;
                color: #8b949e;
                background: transparent;
            }}
            QLabel#sectionLabel {{
                font-size: 10px;
                font-weight: 700;
                letter-spacing: 0.6px;
                color: #8b949e;
                background: transparent;
            }}
            QLabel#bodyText {{
                font-size: 13px;
                color: #e6edf3;
                background: transparent;
            }}
            QLabel#mutedText, QLabel#trustNote {{
                font-size: 11px;
                color: #8b949e;
                background: transparent;
            }}
            QLabel#warnBox {{
                background-color: #3d1d1f;
                border: 1px solid #f85149;
                border-radius: 8px;
                padding: 8px 10px;
                color: #ff7b72;
                font-size: 11px;
                font-weight: 600;
            }}
            QPlainTextEdit#cmdBox {{
                background-color: #0d1117;
                border: 1px solid #30363d;
                border-radius: 8px;
                padding: 10px;
                color: #e6edf3;
                selection-background-color: #1f6feb;
            }}
            QProgressBar#timerBar {{
                background-color: #21262d;
                border: none;
                border-radius: 3px;
            }}
            QProgressBar#timerBar::chunk {{
                background-color: {self._accent};
                border-radius: 3px;
            }}
            QPushButton {{
                border-radius: 8px;
                padding: 9px 16px;
                font-size: 12px;
                font-weight: 600;
            }}
            QPushButton#copyBtn {{
                background-color: #21262d;
                border: 1px solid #30363d;
                color: #c9d1d9;
                padding: 3px 10px;
                font-size: 11px;
                border-radius: 6px;
            }}
            QPushButton#copyBtn:hover {{ background-color: #30363d; }}
            QPushButton#denyBtn {{
                background-color: #21262d;
                border: 1px solid #30363d;
                color: #f85149;
            }}
            QPushButton#denyBtn:hover, QPushButton#denyBtn:focus {{
                background-color: #3d1d1f;
                border: 1px solid #f85149;
            }}
            QPushButton#allowBtn {{
                background-color: #238636;
                border: 1px solid #2ea043;
                color: #ffffff;
            }}
            QPushButton#allowBtn:hover, QPushButton#allowBtn:focus {{ background-color: #2ea043; }}
            QPushButton#trustBtn {{
                background-color: #1c2d42;
                border: 1px solid #58a6ff;
                color: #79c0ff;
            }}
            QPushButton#trustBtn:hover, QPushButton#trustBtn:focus {{ background-color: #263f5c; }}
            QPushButton#trustBtn:disabled {{
                background-color: #161b22;
                border: 1px solid #30363d;
                color: #484f58;
            }}
            """
        )

    def _copy_cmd(self) -> None:
        QApplication.clipboard().setText(self.command)
        self.copy_btn.setText("Copied!")
        QTimer.singleShot(1200, lambda: self.copy_btn.setText("Copy"))

    def _tick(self) -> None:
        remaining = max(0.0, self._deadline_mono - time.monotonic())
        frac = remaining / float(self.timeout_s) if self.timeout_s > 0 else 0.0
        self.progress.setValue(int(frac * 1000))
        secs = int(remaining + 0.999)
        mins, rem = divmod(secs, 60)
        self.timer_label.setText(f"Expires in {mins:02d}:{rem:02d}")
        if remaining <= 0.0:
            self._finish("deny")

    def _finish(self, action: str) -> None:
        if self._decided:
            return
        self._decided = True
        self.action = action
        self._timer.stop()
        self.close()

    def closeEvent(self, event) -> None:  # type: ignore[override]
        if not self._decided:
            self.action = "deny"
            self._decided = True
        self._timer.stop()
        super().closeEvent(event)


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read())
        if not isinstance(payload, dict):
            raise ValueError("Input must be a JSON object")
    except Exception:
        print(json.dumps({"action": "deny"}), flush=True)
        return 1

    app = QApplication(sys.argv[:1])
    app.setApplicationName("web-ai-relay-approval")
    app.setDesktopFileName("web-ai-relay-approval")

    dlg = ApprovalDialog(payload)
    dlg.show()
    dlg.raise_()
    dlg.activateWindow()
    app.exec()

    print(json.dumps({"action": dlg.action}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
