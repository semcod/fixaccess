"""Optional opt-in post-boot/post-upgrade drift watcher with deduplication (FA-19).

Disabled by default. Performs zero writes on repeated runs over a healthy
system, emits a single deduplicated redacted notification on recurrence, and
never triggers an automatic repair loop.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import uuid

SCHEMA = "semcod.fixaccess.watch/v1"
STATE_SCHEMA = "semcod.fixaccess.watch-state/v1"
MAX_STATE_BYTES = 65536
_HOME_RE = re.compile(r"/(?:home|Users)/[^/\s:'\",]+")


def _redact(text: str) -> str:
    return _HOME_RE.sub("<HOME>", str(text))


def _load_seen(path: Path) -> set[str]:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return set()
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_STATE_BYTES:
            return set()
        raw = os.read(fd, MAX_STATE_BYTES + 1)
    except OSError:
        return set()
    finally:
        os.close(fd)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return set()
    if not isinstance(doc, dict) or doc.get("schema") != STATE_SCHEMA:
        return set()
    items = doc.get("seen_fingerprints")
    if not isinstance(items, list):
        return set()
    return {str(x) for x in items if isinstance(x, str)}


def _save_seen(path: Path, seen: set[str]) -> None:
    payload = json.dumps(
        {"schema": STATE_SCHEMA, "seen_fingerprints": sorted(seen)},
        sort_keys=True,
    ).encode("utf-8")
    tmp = path.parent / f".{path.name}.{uuid.uuid4().hex}"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def drift_fingerprint(report: dict, *, boot_id: str | None = None) -> tuple[str | None, list[dict]]:
    """Compute a deterministic redacted fingerprint for non-healthy rows."""
    drifted = []
    for row in report.get("results") or []:
        if not isinstance(row, dict):
            continue
        status = row.get("status")
        if status in ("ok", "skipped"):
            continue
        before = row.get("before") or {}
        drifted.append({
            "id": str(row.get("id") or ""),
            "path": _redact(str(row.get("path") or "")),
            "status": str(status or "unknown"),
            "reason": str(row.get("reason") or ""),
            "uid": before.get("uid"),
            "gid": before.get("gid"),
            "mode": before.get("mode"),
            "device": before.get("device"),
            "inode": before.get("inode"),
        })
    if not drifted:
        return None, []
    digest = hashlib.sha256(
        json.dumps({"boot_id": boot_id, "drifted": drifted}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return digest, drifted


def watch_once(
    report: dict,
    *,
    enabled: bool = False,
    state_path: str | Path | None = None,
    boot_id: str | None = None,
    notify=None,
) -> dict:
    """Evaluate one observation without repairing; disabled by default."""
    if not enabled:
        return {
            "schema": SCHEMA,
            "enabled": False,
            "status": "disabled",
            "notified": False,
            "deduplicated": False,
            "fingerprint": None,
            "writes_performed": False,
            "auto_repair": False,
        }
    fp, drifted = drift_fingerprint(report, boot_id=boot_id)
    if fp is None:
        return {
            "schema": SCHEMA,
            "enabled": True,
            "status": "healthy",
            "notified": False,
            "deduplicated": False,
            "fingerprint": None,
            "writes_performed": False,
            "auto_repair": False,
        }

    path = Path(state_path) if state_path is not None else None
    seen = _load_seen(path) if path is not None else set()
    if fp in seen:
        return {
            "schema": SCHEMA,
            "enabled": True,
            "status": "drift_detected",
            "notified": False,
            "deduplicated": True,
            "fingerprint": fp,
            "writes_performed": False,
            "auto_repair": False,
        }

    summary = f"FixAccess drift detected ({len(drifted)} rule(s))"
    body = "; ".join(f"{d['id']}:{d['path']}:{d['status']}" for d in drifted)
    shown = bool(notify(summary, body)) if notify is not None else False
    writes = False
    if path is not None:
        seen.add(fp)
        _save_seen(path, seen)
        writes = True
    return {
        "schema": SCHEMA,
        "enabled": True,
        "status": "drift_detected",
        "notified": shown,
        "deduplicated": False,
        "fingerprint": fp,
        "findings": drifted,
        "writes_performed": writes,
        "auto_repair": False,
    }
