"""Read-only shm, disk, inode, logind, and tmpfiles limit diagnostics (FA-16).

Never recommends chmod for capacity, inode, quota, or read-only mount limits.
Never remounts, restarts services, cleans up files, or writes to the host.
"""
from __future__ import annotations

import os
from pathlib import Path

SCHEMA = "semcod.fixaccess.limits/v1"
DEFAULT_TARGETS = ("/dev/shm", "/tmp", "/var/tmp", "/")
WATCHED_TMPFILES_PATHS = frozenset({"/tmp", "/tmp/.X11-unix", "/tmp/.ICE-unix", "/dev/shm"})


def _pct_used(total: int, available: int) -> float | None:
    if total <= 0:
        return None
    used = max(0, total - available)
    return round(min(100.0, (used / total) * 100.0), 2)


def _check_tmpfiles_conflicts(entries: list[dict] | None) -> dict:
    if entries is None:
        return {"evidence_status": "absent", "conflicts": []}
    conflicts = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        path = str(entry.get("path") or "")
        if path not in WATCHED_TMPFILES_PATHS:
            continue
        mode = str(entry.get("mode") or "")
        owner = str(entry.get("user") or "")
        if (owner and owner != "root") or (mode and mode not in {"1777", "01777"}):
            conflicts.append({
                "source": str(entry.get("source") or "unknown"),
                "path": path,
                "owner": owner or None,
                "mode": mode or None,
                "chmod_recommended": False,
            })
    return {"evidence_status": "inspected", "conflicts": conflicts}


def _check_logind(logind_info: dict | None) -> dict:
    if logind_info is None:
        return {"evidence_status": "absent", "findings": []}
    findings = []
    sessions = logind_info.get("sessions")
    sessions_max = logind_info.get("sessions_max")
    if isinstance(sessions, int) and isinstance(sessions_max, int) and sessions_max > 0:
        if sessions >= sessions_max:
            findings.append({"code": "logind_sessions_exhausted", "chmod_recommended": False})
    runtime_used_pct = logind_info.get("runtime_dir_used_pct")
    if isinstance(runtime_used_pct, (int, float)) and runtime_used_pct >= 90.0:
        findings.append({"code": "runtime_dir_pressure", "chmod_recommended": False})
    return {"evidence_status": "inspected", "findings": findings}


def audit_limits(
    *,
    targets: tuple[str, ...] | list[str] = DEFAULT_TARGETS,
    warn_percent: float = 90.0,
    statvfs_fn=os.statvfs,
    mount_fn=None,
    tmpfiles_entries: list[dict] | None = None,
    logind_info: dict | None = None,
) -> dict:
    """Inspect capacity, inode, read-only, logind, and tmpfiles signals read-only."""
    results = []
    for target in targets:
        row = {
            "path": str(target),
            "status": "ok",
            "codes": [],
            "bytes_total": None,
            "bytes_free": None,
            "bytes_used_pct": None,
            "inodes_total": None,
            "inodes_free": None,
            "inodes_used_pct": None,
            "read_only": None,
            "recommendation": "none",
            "chmod_recommended": False,
        }
        try:
            st = statvfs_fn(target)
        except OSError as exc:
            row["status"] = "unavailable"
            row["codes"].append(exc.strerror or "os_error")
            results.append(row)
            continue

        block = st.f_frsize or st.f_bsize
        b_total = st.f_blocks * block
        b_free = st.f_bavail * block
        b_pct = _pct_used(b_total, b_free)
        i_total = st.f_files
        i_free = st.f_favail
        i_pct = _pct_used(i_total, i_free)
        ro = bool(st.f_flag & getattr(os, "ST_RDONLY", 1))
        if mount_fn is not None:
            opts = mount_fn(target)
            if isinstance(opts, (list, tuple, set)) and "ro" in opts:
                ro = True

        row.update({
            "bytes_total": b_total,
            "bytes_free": b_free,
            "bytes_used_pct": b_pct,
            "inodes_total": i_total,
            "inodes_free": i_free,
            "inodes_used_pct": i_pct,
            "read_only": ro,
        })
        if ro:
            row["codes"].append("read_only_mount")
        if b_pct is not None:
            if b_pct >= 99.0:
                row["codes"].append("disk_full")
            elif b_pct >= warn_percent:
                row["codes"].append("disk_pressure")
        if i_pct is not None:
            if i_pct >= 99.0:
                row["codes"].append("inodes_full")
            elif i_pct >= warn_percent:
                row["codes"].append("inodes_pressure")

        if row["codes"]:
            row["status"] = "attention"
            if "read_only_mount" in row["codes"]:
                row["recommendation"] = "inspect_mount_options"
            elif "inodes_full" in row["codes"] or "inodes_pressure" in row["codes"]:
                row["recommendation"] = "inspect_inode_usage"
            else:
                row["recommendation"] = "inspect_disk_usage"
        results.append(row)

    tmpfiles = _check_tmpfiles_conflicts(tmpfiles_entries)
    logind = _check_logind(logind_info)
    return {
        "schema": SCHEMA,
        "results": results,
        "tmpfiles": tmpfiles,
        "logind": logind,
        "chmod_recommended": False,
        "remount_performed": False,
        "restart_performed": False,
        "cleanup_performed": False,
        "writes_performed": False,
    }
