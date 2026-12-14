"""Tamper-evident audit log.

Each line is a JSON record that stores the SHA-256 of the previous line.
Editing, deleting or reordering any past record breaks the chain, and
`verify()` reports the first line where it breaks.

Arguments are never stored in full: only a redacted preview and a hash, so
the log itself cannot leak the secrets it helped block.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from typing import Any

from .policy import SECRET_PATTERNS, PII_PATTERNS

GENESIS = "0" * 64


def _redact(text: str) -> str:
    for name, rx in SECRET_PATTERNS + PII_PATTERNS:
        text = rx.sub(f"[{name.upper()}]", text)
    return text


def preview(args: dict[str, Any], limit: int = 160) -> str:
    text = _redact(json.dumps(args, sort_keys=True, default=str))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _digest(record: dict[str, Any]) -> str:
    body = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(body.encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._last = GENESIS
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        self._last = json.loads(line)["hash"]

    def write(self, decision: dict[str, Any], args: dict[str, Any], **extra) -> dict[str, Any]:
        with self._lock:
            rec = {
                "ts": round(time.time(), 3),
                **{k: decision.get(k) for k in ("agent", "tool", "action", "rule", "severity", "owasp", "atlas")},
                "reason": decision.get("reason"),
                "args_preview": preview(args),
                "args_sha256": hashlib.sha256(json.dumps(args, sort_keys=True, default=str).encode()).hexdigest(),
                **extra,
                "prev": self._last,
            }
            rec["hash"] = _digest(rec)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, default=str) + "\n")
            self._last = rec["hash"]
            return rec

    def records(self) -> list[dict[str, Any]]:
        if not os.path.exists(self.path):
            return []
        with open(self.path, encoding="utf-8") as f:
            return [json.loads(l) for l in f if l.strip()]


def verify(path: str) -> tuple[bool, int, str]:
    """Return (ok, records_checked, message)."""
    prev = GENESIS
    n = 0
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate((l for l in f if l.strip()), start=1):
            rec = json.loads(line)
            stored = rec.pop("hash", None)
            if rec.get("prev") != prev:
                return False, n, f"line {n}: chain broken (a record before it was removed or reordered)"
            if _digest(rec) != stored:
                return False, n, f"line {n}: record was edited after it was written"
            prev = stored
    return True, n, f"{n} records, chain intact"
