"""Read-only recurrence comparison and Compose bind-mount inspection (FA-14).

Never connects to Docker, never inspects live containers, never reads secrets,
and never asserts causation from temporal coincidence or mount visibility.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat

SCHEMA = "semcod.fixaccess.recurrence/v1"
MAX_INPUT_BYTES = 1024 * 1024
WATCHED_TARGETS = (
    "/tmp",
    "/tmp/.X11-unix",
    "/tmp/.ICE-unix",
    "/tmp/.XIM-unix",
    "/tmp/.font-unix",
    "/var/tmp",
    "/dev/shm",
)
_HOME_RE = re.compile(r"/(?:home|Users)/[^/\s:'\",]+")
_ABS_POSIX_RE = re.compile(r"^/[^\s]*$")


def redact_path(path: str) -> str:
    """Redact personal home directory names from reported paths."""
    return _HOME_RE.sub("<HOME>", str(path))


def read_input_file(path: str | Path, *, max_bytes: int = MAX_INPUT_BYTES) -> bytes:
    """Read a regular non-symlink file bounded by max_bytes."""
    target = Path(path)
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("input must be a regular file")
        if st.st_size > max_bytes:
            raise ValueError("input exceeds size limit")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("input exceeds size limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _index_rows(report: dict) -> dict[str, dict]:
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise ValueError("report must be a JSON object with a results list")
    indexed: dict[str, dict] = {}
    for row in report["results"]:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            continue
        state = row.get("after") if isinstance(row.get("after"), dict) else row.get("before")
        indexed[row["id"]] = {
            "id": row["id"],
            "path": str(row.get("path") or ""),
            "state": state if isinstance(state, dict) else None,
        }
    return indexed


def compare_observations(before: dict, after: dict) -> dict:
    """Compare two FixAccess reports and separate mutation from recreation."""
    prev_rows = _index_rows(before)
    curr_rows = _index_rows(after)
    prev_boot = before.get("boot_id") if isinstance(before.get("boot_id"), str) else None
    curr_boot = after.get("boot_id") if isinstance(after.get("boot_id"), str) else None
    boot_changed = (prev_boot != curr_boot) if (prev_boot and curr_boot) else None

    findings = []
    for rule_id in sorted(set(prev_rows) | set(curr_rows)):
        p = prev_rows.get(rule_id)
        c = curr_rows.get(rule_id)
        if p is None or c is None or p["state"] is None or c["state"] is None:
            findings.append({
                "id": rule_id,
                "path": redact_path((c or p)["path"]),
                "classification": "incomplete_metadata",
                "same_identity": None,
                "changes": [],
                "culprit_proven": False,
            })
            continue
        ps, cs = p["state"], c["state"]
        same_id = (
            ps.get("device") is not None
            and ps.get("inode") is not None
            and ps.get("device") == cs.get("device")
            and ps.get("inode") == cs.get("inode")
        )
        owner_changed = ps.get("uid") != cs.get("uid") or ps.get("gid") != cs.get("gid")
        mode_changed = ps.get("mode") != cs.get("mode")
        changes = []
        if not same_id:
            if ps.get("device") != cs.get("device"):
                changes.append("device")
            if ps.get("inode") != cs.get("inode"):
                changes.append("inode")
        if owner_changed:
            changes.append("owner")
        if mode_changed:
            changes.append("mode")
        if not same_id:
            classification = "recreated"
        elif owner_changed and mode_changed:
            classification = "ownership_and_mode_changed"
        elif owner_changed:
            classification = "ownership_changed"
        elif mode_changed:
            classification = "mode_changed"
        else:
            classification = "unchanged"
        findings.append({
            "id": rule_id,
            "path": redact_path(c["path"] or p["path"]),
            "classification": classification,
            "same_identity": same_id,
            "changes": changes,
            "before_meta": {k: ps.get(k) for k in ("uid", "gid", "mode")},
            "after_meta": {k: cs.get(k) for k in ("uid", "gid", "mode")},
            "culprit_proven": False,
        })
    return {
        "boot_changed": boot_changed,
        "findings": findings,
        "recurrence_detected": any(
            f["classification"] in {"recreated", "ownership_changed", "mode_changed", "ownership_and_mode_changed"}
            for f in findings
        ),
    }


def _strip_quotes(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1]
    return val


def _strip_inline_comment(line: str) -> str:
    in_quote: str | None = None
    for idx, ch in enumerate(line):
        if ch in ("'", '"') and (idx == 0 or line[idx - 1] != "\\"):
            in_quote = None if in_quote == ch else (ch if in_quote is None else in_quote)
        elif ch == "#" and in_quote is None:
            return line[:idx]
    return line


def _matches_watched(target: str) -> bool:
    norm = os.path.normpath(target)
    return any(norm == w or norm.startswith(w + "/") for w in WATCHED_TARGETS)


def _evaluate_bind(service: str, source: str, target: str, read_only: bool, kind: str) -> dict | None:
    if kind != "bind":
        return None
    if not _ABS_POSIX_RE.match(source) and not source.startswith("."):
        return None
    if not _matches_watched(target) and not _matches_watched(source):
        return None
    return {
        "service": service,
        "source": redact_path(source),
        "target": redact_path(target),
        "read_only": read_only,
        "severity": "info" if read_only else "warning",
        "culprit_proven": False,
    }


def _parse_short_volume(service: str, spec: str) -> dict | None:
    parts = spec.split(":")
    if len(parts) < 2 or len(parts) > 3:
        return None
    source, target = parts[0].strip(), parts[1].strip()
    mode_opts = {m.strip().lower() for m in parts[2].split(",")} if len(parts) == 3 else set()
    if not source.startswith("/") and not source.startswith("."):
        return None
    return _evaluate_bind(service, source, target, "ro" in mode_opts, "bind")


def inspect_compose(raw: bytes | str) -> dict:
    """Inspect user-supplied Compose YAML text for writable watched bind mounts."""
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError("compose input exceeds size limit")
        text = raw.decode("utf-8", errors="replace")
    else:
        if len(raw.encode("utf-8")) > MAX_INPUT_BYTES:
            raise ValueError("compose input exceeds size limit")
        text = raw

    mounts: list[dict] = []
    service: str | None = None
    in_services = False
    services_indent = 0
    service_indent: int | None = None
    volumes_indent: int | None = None
    long_item: dict[str, str] | None = None

    def flush_long() -> None:
        nonlocal long_item
        if long_item and service:
            kind = _strip_quotes(long_item.get("type", "volume")).lower()
            src = _strip_quotes(long_item.get("source", ""))
            tgt = _strip_quotes(long_item.get("target", ""))
            ro_raw = _strip_quotes(long_item.get("read_only", "false")).lower()
            if src and tgt:
                hit = _evaluate_bind(service, src, tgt, ro_raw in ("true", "1", "yes"), kind)
                if hit:
                    mounts.append(hit)
        long_item = None

    for raw_line in text.splitlines():
        cleaned = _strip_inline_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.strip()

        if not in_services:
            if stripped == "services:":
                in_services = True
                services_indent = indent
            continue
        if indent <= services_indent:
            flush_long()
            in_services = False
            service = None
            service_indent = None
            volumes_indent = None
            continue
        if service_indent is None or indent <= service_indent:
            if stripped.endswith(":") and not stripped.startswith("-"):
                flush_long()
                service = _strip_quotes(stripped[:-1])
                service_indent = indent
                volumes_indent = None
            continue
        if volumes_indent is not None and indent <= volumes_indent:
            flush_long()
            volumes_indent = None
        if volumes_indent is None:
            if stripped == "volumes:":
                volumes_indent = indent
            continue
        if stripped.startswith("- "):
            flush_long()
            item = stripped[2:].strip()
            if ":" in item and not item.startswith(("/", ".", "'", '"')):
                key, _, val = item.partition(":")
                if key.strip() in {"type", "source", "target", "read_only"}:
                    long_item = {key.strip(): val.strip()}
                    continue
            if item.startswith(("/", ".", "'", '"')):
                hit = _parse_short_volume(service, _strip_quotes(item))
                if hit:
                    mounts.append(hit)
        elif long_item is not None and ":" in stripped:
            key, _, val = stripped.partition(":")
            long_item[key.strip()] = val.strip()

    flush_long()
    writable = [m for m in mounts if not m["read_only"]]
    return {
        "mounts": mounts,
        "writable_bind_count": len(writable),
        "docker_socket_accessed": False,
        "culprit_proven": False,
        "note": "Mount visibility is an observation hint only, never proof of causation.",
    }


def analyze_recurrence(*, before: dict | None = None, after: dict | None = None, compose_raw: bytes | str | None = None) -> dict:
    """Combine optional report comparison and Compose inspection read-only."""
    if (before is None) != (after is None):
        raise ValueError("provide both --before and --after reports")
    if before is None and compose_raw is None:
        raise ValueError("provide --before/--after reports and/or --compose file")
    comparison = compare_observations(before, after) if before is not None and after is not None else None
    compose = inspect_compose(compose_raw) if compose_raw is not None else None
    detected = bool((comparison and comparison["recurrence_detected"]) or (compose and compose["writable_bind_count"] > 0))
    return {
        "schema": SCHEMA,
        "comparison": comparison,
        "compose": compose,
        "docker_socket_accessed": False,
        "writes_performed": False,
        "culprit_proven": False,
        "exit_code": 1 if detected else 0,
    }


def render_recurrence(report: dict) -> str:
    lines = ["FixAccess recurrence · read-only"]
    comp = report.get("comparison")
    if comp is not None:
        lines.append(f"boot_changed={comp['boot_changed']} · recurrence_detected={comp['recurrence_detected']}")
        for row in comp["findings"]:
            lines.append(f"  {row['id']:>10}  {row['classification']:<28}  {row['path']}  changes={','.join(row['changes']) or '-'}")
    compose = report.get("compose")
    if compose is not None:
        lines.append(f"compose mounts={len(compose['mounts'])} writable={compose['writable_bind_count']} (docker_socket=false)")
        for m in compose["mounts"]:
            mode = "ro" if m["read_only"] else "rw"
            lines.append(f"  {m['service']}: {m['source']} -> {m['target']} ({mode})")
        lines.append(compose["note"])
    lines.append("culprit_proven=false · writes_performed=false")
    return "\n".join(lines)
