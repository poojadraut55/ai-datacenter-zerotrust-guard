"""Core Zero-Trust Secret Shield & Env Lock for AI Data Centers & Local Agents."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI / Anthropic Key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Telegram Bot Token", re.compile(r"\b\d{8,11}:AA[A-Za-z0-9_-]{30,}\b")),
    ("Generic Bearer Secret", re.compile(r"(?i)(?:api_key|secret_key|password|access_token)\s*[:=]\s*['\"][^'\"]{12,}['\"]")),
)

SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", "dist", "build"}
TEXT_SUFFIXES = {".py", ".ts", ".tsx", ".js", ".json", ".yml", ".yaml", ".md", ".sh", ".txt", ".toml"}


def audit_env_permissions(root: Path, *, fix: bool = False) -> list[dict[str, Any]]:
    """Audit sensitive .env* files cleanly, optionally locking permissions to 0600."""
    findings: list[dict[str, Any]] = []
    for p in root.rglob(".env*"):
        if any(part in SKIP_DIRS for part in p.parts) or not p.is_file():
            continue
        if p.name.endswith((".example", ".template", ".sample")):
            continue
        mode = stat.S_IMODE(p.stat().st_mode)
        fixed = False
        if fix and mode != 0o600:
            os.chmod(p, 0o600)
            mode = 0o600
            fixed = True
        findings.append({
            "file": str(p),
            "mode": oct(mode),
            "strict_600": mode == 0o600,
            "fixed": fixed,
        })
    return findings


def scan_for_secrets(root: Path) -> list[dict[str, Any]]:
    """Deterministic pre-publish secret leak scanner for local repos & AI agent workspaces."""
    leaks: list[dict[str, Any]] = []
    for p in root.rglob("*"):
        if any(part in SKIP_DIRS for part in p.parts) or not p.is_file():
            continue
        if p.suffix.lower() not in TEXT_SUFFIXES or p.stat().st_size > 1_000_000:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for idx, line in enumerate(text.splitlines(), 1):
            if "EXAMPLE" in line.upper() or "DUMMY" in line.upper():
                continue
            for label, rx in SECRET_PATTERNS:
                if rx.search(line):
                    leaks.append({"file": str(p), "line": idx, "rule": label})
    return leaks
