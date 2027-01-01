"""Local Linux execution. A report is an observation, never executable input."""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager, ExitStack
from dataclasses import replace
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

from . import __version__
from .policy import IDS, RULES, Rule, Refusal, operations, verify_policy

REPORT_SCHEMA = "semcod.fixaccess.report/v1"
REPORT_STATUSES = frozenset({
    "ok", "planned", "needs_root", "repaired",
    "partial", "blocked", "failed", "skipped", "deferred",
})


def report_digest(report: dict) -> str:
    """Return canonical SHA-256 hex digest of a report without report_sha256."""
    body = {k: v for k, v in report.items() if k != "report_sha256"}
    payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _open(name, parent=None):
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                   os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)


def _stat(fd):
    st = os.fstat(fd)
    return dict(uid=st.st_uid, gid=st.st_gid, mode=f"{stat.S_IMODE(st.st_mode):04o}",
                device=st.st_dev, inode=st.st_ino, ctime_ns=st.st_ctime_ns)


def _identity(state):
    return state["device"], state["inode"]


def _mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        for line in info:
            if line.startswith("mnt_id:"):
                return int(line.split(":")[1])
    raise Refusal("mount_unknown")


def _mount(fd):
    mid = _mount_id(fd)
    with open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as table:
        for line in table:
            if line.partition(" ")[0] == str(mid):
                left, sep, right = line.partition(" - ")
                parts = left.split()
                if not sep or len(parts) < 6 or not right.split():
                    break
                return parts[3], parts[4], right.split()[0], parts[5].split(",")
    raise Refusal("mount_unknown")


def _acl(fd):
    if any("acl" in key.lower() for key in os.listxattr(fd)):
        raise Refusal("custom_acl")


def _check_mount(rule, parent, fd):
    own = _mount_id(parent) != _mount_id(fd)
    root, point, fs, opts = _mount(fd)
    if "ro" in opts or os.fstatvfs(fd).f_flag & os.ST_RDONLY:
        raise Refusal("read_only")
    if fs not in {"tmpfs", "ext4", "xfs", "btrfs"}:
        raise Refusal("filesystem")
    if own and (rule.family == "socket" or fs != "tmpfs" or root != "/" or point != rule.path):
        raise Refusal("separate_mount")
    if rule.family == "session" and fs != "tmpfs":
        raise Refusal("session_mount")
    if rule.family == "socket" and point not in {"/", "/tmp"}:
        raise Refusal("separate_mount")
    if rule.family == "socket" and point == "/tmp" and (root != "/" or fs != "tmpfs"):
        raise Refusal("separate_mount")
    if rule.id == "vartmp" and not own and point not in {"/", "/var"}:
        raise Refusal("separate_mount")
    return own


def _parent_trusted(parent, path):
    st = os.fstat(parent)
    if st.st_uid or st.st_gid:
        raise Refusal("unsafe_parent")
    if path == "/tmp":
        if stat.S_IMODE(st.st_mode) != 0o1777:
            raise Refusal("unsafe_tmp")
        _acl(parent)
    elif st.st_mode & 0o022:
        raise Refusal("unsafe_parent")


@contextmanager
def _target(rule):
    with ExitStack() as stack:
        parent = _open("/")
        stack.callback(os.close, parent)
        parts = rule.path.lstrip("/").split("/")
        path = ""
        for part in parts[:-1]:
            _parent_trusted(parent, path or "/")
            parent = _open(part, parent)
            stack.callback(os.close, parent)
            path += "/" + part
        _parent_trusted(parent, path or "/")
        try:
            fd = _open(parts[-1], parent)
        except FileNotFoundError:
            if rule.family == "socket":
                raise Refusal("optional_absent") from None
            raise
        stack.callback(os.close, fd)
        yield parent, fd


def _socket_contents(fd, widening):
    # No names leave the process. Do not follow entries or touch sockets.
    # An unexpected entry, including a symlink, requires manual inspection.
    with os.scandir(fd) as entries:
        for count, item in enumerate(entries, start=1):
            if count > 128 or not stat.S_ISSOCK(item.stat(follow_symlinks=False).st_mode):
                raise Refusal("unexpected_content")
            if widening:
                raise Refusal("active_private_socket")


def _guard(rule: Rule, parent: int, fd: int, state: dict):
    if rule.family == "observe":
        raise Refusal("inspect_mount")
    if any(os.path.lexists(p) for p in ("/.dockerenv", "/run/.containerenv",
                                        "/run/systemd/container", "/mnt/wslg")):
        raise Refusal("non_host")
    _acl(fd)
    own = _check_mount(rule, parent, fd)
    mode = int(state["mode"], 8)
    steps = operations(rule, state["uid"], state["gid"], mode, own)
    if rule.family == "socket":
        _socket_contents(fd, mode & 0o777 != 0o777)
    if rule.family != "session":
        verify_policy(rule.path)
    return steps


def _check_binding(rule, parent, fd, baseline):
    # Re-open every component through a trusted parent without following links.
    with _target(rule) as (p2, f2):
        if (_identity(_stat(p2)) != _identity(_stat(parent))
                or _mount_id(parent) != _mount_id(p2)
                or _mount_id(fd) != _mount_id(f2)
                or _stat(f2) != baseline or _stat(fd) != baseline):
            raise Refusal("stale_target")


def _matches(state, expected):
    return all(state[key] == value for key, value in expected.items())


def _repair(rule, parent, fd, row):
    original = state = row["before"]
    for step in row["plan"]:
        if _matches(state, row["expected"]):
            break
        if step not in _guard(rule, parent, fd, state):
            raise Refusal("plan_changed")
        _check_binding(rule, parent, fd, state)
        if step == "chown":
            os.fchown(fd, 0, 0)
        elif step == "chmod":
            os.fchmod(fd, int(row["expected"]["mode"], 8))
        else:
            raise Refusal("plan_changed")
        row["completed"].append(step)
        state = row["after"] = _stat(fd)
        if (_identity(state) != _identity(original) or state["uid"] != row["expected"]["uid"]
                or (rule.family != "session" and state["gid"] != 0)
                or (step == "chown" and state["mode"] != original["mode"])):
            raise Refusal("verify_failed")
    _check_binding(rule, parent, fd, state)
    _acl(fd)
    _check_mount(rule, parent, fd)
    if not _matches(state, row["expected"]):
        raise Refusal("verify_failed")


def _one(rule, apply):
    session = rule.family == "session"
    uid = os.geteuid() if session else 0
    if session:
        rule = replace(rule, path=f"/run/user/{uid}")
    row = dict(id=rule.id, path=rule.path, reason="", before=None, after=None, plan=[], completed=[],
               readback_ok=None,
               expected={"uid": uid, "mode": "0700"} if session else {"uid": 0, "gid": 0, "mode": "1777"})
    if session and (uid == 0 or os.environ.get("XDG_RUNTIME_DIR") != rule.path):
        return dict(row, status="skipped", reason="no_local_session")
    try:
        with _target(rule) as (parent, fd):
            original = row["before"] = _stat(fd)
            if _matches(original, row["expected"]):
                return dict(row, status="ok", reason="metadata_match")
            row["plan"] = _guard(rule, parent, fd, original)
            if not apply:
                return dict(row, status="planned", reason="dry_run")
            if not session and os.geteuid() != 0:
                return dict(row, status="needs_root", reason="admin_required")
            try:
                _repair(rule, parent, fd, row)
            except (OSError, Refusal, ValueError):
                if row["completed"]:
                    try:
                        row["after"] = _stat(fd)
                        row["readback_ok"] = True
                    except OSError:
                        row["after"] = None
                        row["readback_ok"] = False
                raise
            row["readback_ok"] = True
            return dict(row, status="repaired", reason="verified")
    except Refusal as error:
        reason = str(error)
        if reason == "optional_absent" and row["before"] is not None:
            reason = "stale_target"
        status = "skipped" if reason == "optional_absent" else "blocked"
    except OSError as error:
        reason = errno.errorcode.get(error.errno, "os_error")
        status = "failed" if row["plan"] and apply else "blocked"
    except ValueError:
        reason, status = "metadata_invalid", "blocked"
    if row["completed"]:
        status = "partial"
    return dict(row, status=status, reason=reason)


def run(*, apply: bool = False, only=None) -> dict:
    """Inspect by default. Execute only current internal rules on explicit apply=True."""
    if type(apply) is not bool:
        raise TypeError("apply must be bool")
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Linux required")
    if isinstance(only, str):
        only = [only]
    ids = set(IDS if only is None else only)
    if not ids or not ids.issubset(IDS):
        raise ValueError("Select one or more known rule IDs")
    rows = [_one(rule, apply) for rule in RULES if rule.id in ids]
    if not apply and any(r["id"] == "tmp" and r["status"] == "planned" for r in rows):
        for row in rows:
            if row["reason"] == "unsafe_tmp":
                row.update(status="deferred", reason="after_tmp_repair")
    counts = dict(Counter(row["status"] for row in rows))
    code = max(({"failed": 5, "partial": 5, "blocked": 4, "needs_root": 3,
                 "planned": 1}.get(row["status"], 0) for row in rows), default=0)
    report = dict(schema=REPORT_SCHEMA, version=__version__,
                  utc=datetime.now(timezone.utc).isoformat(), mode="auto" if apply else "dry-run",
                  results=rows, counts=counts, exit_code=code)
    report["report_sha256"] = report_digest(report)
    return report
