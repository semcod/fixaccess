"""Observation-only USB and printer device diagnostics (FA-17).

Distinguishes disconnected, busy, and permission-denied devices for FixUSB and
FixOS printer diagnostics without modifying device permissions, system sockets,
groups, or spool directories.
"""
from __future__ import annotations

import errno
import os
from pathlib import Path
import stat

SCHEMA = "semcod.fixaccess.devices/v1"


def inspect_device(
    device_id: str,
    path: str | Path,
    *,
    kind: str = "usb",
    open_check=None,
    stat_fn=os.lstat,
) -> dict:
    """Classify a single device node purely by observation."""
    target = Path(path)
    base = {
        "id": device_id,
        "kind": kind,
        "status": "ok",
        "code": "accessible",
        "uid": None,
        "gid": None,
        "mode": None,
        "recommendation": "none",
        "writes_performed": False,
    }
    try:
        st = stat_fn(target)
    except FileNotFoundError:
        return dict(base, status="disconnected", code="device_disconnected",
                    recommendation="check_cable_or_udev_attachment")
    except PermissionError:
        return dict(base, status="permission_denied", code="device_permission_denied",
                    recommendation="inspect_udev_rule_or_user_group")
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENODEV):
            return dict(base, status="disconnected", code="device_disconnected",
                        recommendation="check_cable_or_udev_attachment")
        if exc.errno == errno.EBUSY:
            return dict(base, status="busy", code="device_busy",
                        recommendation="inspect_active_process_or_cups_job")
        if exc.errno in (errno.EACCES, errno.EPERM):
            return dict(base, status="permission_denied", code="device_permission_denied",
                        recommendation="inspect_udev_rule_or_user_group")
        return dict(base, status="unavailable", code=errno.errorcode.get(exc.errno, "os_error"),
                    recommendation="inspect_device_manually")

    base.update(uid=st.st_uid, gid=st.st_gid, mode=f"{stat.S_IMODE(st.st_mode):04o}")
    if open_check is not None:
        try:
            open_check(target)
        except OSError as exc:
            if exc.errno == errno.EBUSY:
                return dict(base, status="busy", code="device_busy",
                            recommendation="inspect_active_process_or_cups_job")
            if exc.errno in (errno.EACCES, errno.EPERM):
                return dict(base, status="permission_denied", code="device_permission_denied",
                            recommendation="inspect_udev_rule_or_user_group")
            if exc.errno in (errno.ENOENT, errno.ENODEV):
                return dict(base, status="disconnected", code="device_disconnected",
                            recommendation="check_cable_or_udev_attachment")
            return dict(base, status="unavailable", code=errno.errorcode.get(exc.errno, "os_error"),
                        recommendation="inspect_device_manually")
    return base


def inspect_devices(specs: list[dict], *, stat_fn=os.lstat, open_check=None) -> dict:
    """Inspect a bounded list of FixUSB / FixOS printer device observations."""
    results = [
        inspect_device(
            str(s["id"]),
            s["path"],
            kind=str(s.get("kind") or "usb"),
            stat_fn=stat_fn,
            open_check=open_check,
        )
        for s in specs
    ]
    return {
        "schema": SCHEMA,
        "results": results,
        "permissions_modified": False,
        "sockets_modified": False,
        "groups_modified": False,
        "spool_modified": False,
        "writes_performed": False,
    }
