"""Layer 6 Export Airlock - static scanner for ./workspace before host run or publish.

Pure Python standard library. NEVER executes any file inside ./workspace.
Usage:
    python scripts/audit_export.py [optional_path]
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SKIP_DIRS = {".git", "__pycache__", ".venv", "node_modules"}
SCANNABLE_EXTS = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".sh", ".bash", ".zsh", ".bat", ".cmd", ".ps1",
    ".toml", ".yaml", ".yml", ".cfg", ".ini", ".txt",
}
EXEC_EXTS = {".sh", ".bash", ".exe", ".dll", ".bat", ".cmd", ".ps1", ".scr", ".msi"}
DANGEROUS_NPM_HOOKS = {"preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly"}

CODE_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("HIGH", "Dynamic eval/exec call", re.compile(r"\b(eval|exec|__import__)\s*\(")),
    ("HIGH", "Shell / subprocess execution", re.compile(r"\b(os\.system|subprocess\.(Popen|run|call|check_output)|child_process|shell\s*=\s*True|Invoke-Expression)\b")),
    ("HIGH", "Base64 / serialized payload decode", re.compile(r"\b(b64decode|pickle\.loads|marshal\.loads|ctypes)\b")),
    ("HIGH", "Destructive delete command", re.compile(r"\brm\s+-[A-Za-z]*r[A-Za-z]*f\b")),
    ("MED", "Outbound network / URL reference", re.compile(r"(https?://|socket\.|urllib\.request|requests\.(get|post)|fetch\(|\bcurl\b|\bwget\b)")),
)

REQ_SUSPICIOUS_RE = re.compile(r"(^\s*-e\s+|git\+|https?://|--index-url|--extra-index-url|--find-links)", re.I)


def scan_workspace(target: Path) -> list[dict[str, Any]]:
    target = target.resolve()
    findings: list[dict[str, Any]] = []

    if not target.exists():
        raise FileNotFoundError(f"Workspace path does not exist: {target}")

    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        cur = Path(dirpath)

        for name in filenames:
            fpath = cur / name
            rel = str(fpath.relative_to(target))

            if fpath.is_symlink():
                dest = os.readlink(fpath)
                resolved = (fpath.parent / dest).resolve()
                try:
                    resolved.relative_to(target)
                    sev, msg = "MED", f"Symlink inside workspace -> {dest}"
                except ValueError:
                    sev, msg = "HIGH", f"Symlink escapes workspace -> {dest}"
                findings.append({"severity": sev, "file": rel, "line": 0, "rule": msg, "snippet": ""})
                continue

            if fpath.suffix.lower() in EXEC_EXTS:
                findings.append({"severity": "MED", "file": rel, "line": 0, "rule": "Executable/script file", "snippet": name})

            if name == "package.json":
                try:
                    data = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
                    scripts = data.get("scripts", {})
                    if isinstance(scripts, dict):
                        for hook, body in scripts.items():
                            if hook in DANGEROUS_NPM_HOOKS:
                                findings.append({
                                    "severity": "HIGH",
                                    "file": rel,
                                    "line": 0,
                                    "rule": f"npm lifecycle hook '{hook}'",
                                    "snippet": str(body)[:160],
                                })
                except Exception as exc:
                    findings.append({"severity": "MED", "file": rel, "line": 0, "rule": "Unparseable package.json", "snippet": str(exc)})
                continue

            if name.lower().startswith("requirements") and fpath.suffix.lower() == ".txt":
                text = fpath.read_text(encoding="utf-8", errors="replace")
                for i, line in enumerate(text.splitlines(), 1):
                    if REQ_SUSPICIOUS_RE.search(line):
                        findings.append({"severity": "HIGH", "file": rel, "line": i, "rule": "Suspicious pip source/editable install", "snippet": line.strip()[:160]})
                continue

            if fpath.suffix.lower() in SCANNABLE_EXTS:
                try:
                    if fpath.stat().st_size > 2 * 1024 * 1024:
                        continue
                    text = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for i, line in enumerate(text.splitlines(), 1):
                    for sev, label, pat in CODE_RULES:
                        if pat.search(line):
                            findings.append({
                                "severity": sev,
                                "file": rel,
                                "line": i,
                                "rule": label,
                                "snippet": line.strip()[:160],
                            })

    order = {"HIGH": 0, "MED": 1, "INFO": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["file"], f["line"]))
    return findings


def main() -> None:
    default_ws = Path(__file__).resolve().parent.parent / "workspace"
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else default_ws
    findings = scan_workspace(target)
    print(f"=== Layer 6 Export Airlock Scan: {target.resolve()} ===")
    if not findings:
        print("Clean - no suspicious patterns found. (Still glance at `git diff` and dependency names before running outside Docker.)")
        return
    highs = sum(1 for f in findings if f["severity"] == "HIGH")
    meds = sum(1 for f in findings if f["severity"] == "MED")
    for f in findings:
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        print(f"[{f['severity']}] {loc} - {f['rule']}")
        if f["snippet"]:
            print(f"       {f['snippet']}")
    print(f"\nTotal: {highs} HIGH, {meds} MED. Review every HIGH finding before running or publishing outside Docker.")
    if highs > 0:
        sys.exit(2)


if __name__ == "__main__":
    main()
