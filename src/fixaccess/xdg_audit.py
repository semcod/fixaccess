"""Read-only XDG cache, config, home, and session auth metadata audit (FA-15).

Inspects metadata only via lstat/listxattr/mountinfo. Never opens or reads
session/auth file contents, never performs recursive chown, and never deletes
or modifies files.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat

SCHEMA = "semcod.fixaccess.xdg-audit/v1"
NETWORK_FS = frozenset({"nfs", "nfs4", "cifs", "smb3", "sshfs", "fuse.sshfs"})
_HOME_RE = re.compile(r"/(?:home|Users)/[^/\s:'\",]+")


def redact_path(path: str | Path) -> str:
    """Redact personal home directory names from reported paths."""
    return _HOME_RE.sub("<HOME>", str(path))


def _default_mount_fs(target: Path) -> str | None:
    """Resolve mount filesystem type via /proc/self/mountinfo without following symlinks."""
    try:
        table = Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    norm = os.path.normpath(str(target))
    best_len = -1
    best_fs: str | None = None
    for line in table.splitlines():
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        lparts = left.split()
        rparts = right.split()
        if len(lparts) < 5 or not rparts:
            continue
        mount_point = lparts[4]
        if norm == mount_point or mount_point == "/" or norm.startswith(mount_point.rstrip("/") + "/"):
            if len(mount_point) > best_len:
                best_len = len(mount_point)
                best_fs = rparts[0]
    return best_fs


def _default_targets(home: Path, env: dict[str, str]) -> list[tuple[str, Path, bool]]:
    defaults = [
        ("home", home, False),
        ("xdg_config", Path(env.get("XDG_CONFIG_HOME") or (home / ".config")), bool(env.get("XDG_CONFIG_HOME"))),
        ("xdg_cache", Path(env.get("XDG_CACHE_HOME") or (home / ".cache")), bool(env.get("XDG_CACHE_HOME"))),
        ("xdg_state", Path(env.get("XDG_STATE_HOME") or (home / ".local/state")), bool(env.get("XDG_STATE_HOME"))),
        ("xdg_data", Path(env.get("XDG_DATA_HOME") or (home / ".local/share")), bool(env.get("XDG_DATA_HOME"))),
    ]
    runtime = env.get("XDG_RUNTIME_DIR")
    if runtime:
        defaults.append(("xdg_runtime", Path(runtime), True))
    defaults.append(("auth_xauthority", Path(env.get("XAUTHORITY") or (home / ".Xauthority")), bool(env.get("XAUTHORITY"))))
    defaults.append(("auth_iceauthority", Path(env.get("ICEAUTHORITY") or (home / ".ICEauthority")), bool(env.get("ICEAUTHORITY"))))
    return defaults


def _has_acl(path: Path, xattr_fn) -> bool:
    if xattr_fn is None:
        return False
    try:
        keys = xattr_fn(path, follow_symlinks=False)
    except TypeError:
        try:
            keys = xattr_fn(path)
        except OSError:
            return False
    except OSError:
        return False
    return any("acl" in str(k).lower() for k in keys)


def audit_xdg_paths(
    *,
    home: str | Path | None = None,
    env: dict[str, str] | None = None,
    uid: int | None = None,
    paths: list[tuple[str, str | Path]] | None = None,
    stat_fn=os.lstat,
    mount_fn=_default_mount_fs,
    xattr_fn=None,
) -> dict:
    """Inspect XDG and session auth metadata without reading file contents or writing."""
    env_map = dict(os.environ if env is None else env)
    home_path = Path(home if home is not None else env_map.get("HOME") or Path.home())
    expected_uid = os.geteuid() if uid is None else int(uid)
    if xattr_fn is None and hasattr(os, "listxattr"):
        xattr_fn = os.listxattr

    targets = (
        [(label, Path(p), True) for label, p in paths]
        if paths is not None
        else _default_targets(home_path, env_map)
    )

    results = []
    for label, target, custom_xdg in targets:
        redacted = redact_path(target)
        row = {
            "label": label,
            "path": redacted,
            "custom_xdg": bool(custom_xdg),
            "status": "ok",
            "flags": [],
            "fs_type": None,
            "uid": None,
            "gid": None,
            "mode": None,
            "recommendation": "none",
            "recursive_chown_recommended": False,
        }
        try:
            st = stat_fn(target)
        except FileNotFoundError:
            row["status"] = "missing"
            results.append(row)
            continue
        except OSError as exc:
            row["status"] = "inaccessible"
            row["flags"].append(exc.strerror or "os_error")
            results.append(row)
            continue

        row["uid"] = st.st_uid
        row["gid"] = st.st_gid
        row["mode"] = f"{stat.S_IMODE(st.st_mode):04o}"

        if stat.S_ISLNK(st.st_mode):
            row["status"] = "attention"
            row["flags"].append("symlink")
            row["recommendation"] = "inspect_symlink"
            results.append(row)
            continue

        fs_type = mount_fn(target) if mount_fn is not None else None
        row["fs_type"] = fs_type
        if fs_type and fs_type.lower() in NETWORK_FS:
            row["flags"].append("nfs_or_network_fs")
        if st.st_uid != expected_uid:
            row["flags"].append("foreign_owner")
        if _has_acl(target, xattr_fn):
            row["flags"].append("acl_present")

        mode = stat.S_IMODE(st.st_mode)
        is_auth = label.startswith("auth_")
        if is_auth and (mode & 0o077):
            row["flags"].append("auth_too_permissive")
        elif not is_auth and (mode & 0o022) and not (mode & stat.S_ISVTX):
            row["flags"].append("group_or_world_writable")

        if row["flags"]:
            row["status"] = "attention"
            if "nfs_or_network_fs" in row["flags"]:
                row["recommendation"] = "inspect_network_mount"
            elif "acl_present" in row["flags"]:
                row["recommendation"] = "inspect_acl"
            elif "foreign_owner" in row["flags"]:
                row["recommendation"] = "inspect_owner_manually"
            else:
                row["recommendation"] = "inspect_mode_manually"
        results.append(row)

    attention_count = sum(1 for r in results if r["status"] == "attention")
    return {
        "schema": SCHEMA,
        "results": results,
        "attention_count": attention_count,
        "contents_read": False,
        "writes_performed": False,
        "recursive_chown_recommended": False,
    }
