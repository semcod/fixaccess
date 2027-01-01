"""Small closed set of operations. No paths, users or commands supplied by the caller."""
from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
import os
from pathlib import Path
import shlex
import stat


@dataclass(frozen=True)
class Rule:
    id: str
    path: str
    family: str


RULES = (
    Rule("tmp", "/tmp", "temp"),
    Rule("vartmp", "/var/tmp", "temp"),
    Rule("x11", "/tmp/.X11-unix", "socket"),
    Rule("ice", "/tmp/.ICE-unix", "socket"),
    Rule("xim", "/tmp/.XIM-unix", "socket"),
    Rule("font", "/tmp/.font-unix", "socket"),
    Rule("shm", "/dev/shm", "observe"),
    Rule("runtime", "/run/user", "session"),
)
IDS = tuple(rule.id for rule in RULES)
_CONFIG = ("/etc/tmpfiles.d", "/run/tmpfiles.d", "/usr/local/lib/tmpfiles.d", "/usr/lib/tmpfiles.d")


class Refusal(Exception):
    """Stable public reason, without file contents or untrusted path fragments."""


def _metadata_lines(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise Refusal("config_untrusted")
        data = stream.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise Refusal("config_too_large")
        for raw in data.decode("utf-8", "strict").splitlines():
            if raw.strip() and not raw.lstrip().startswith("#"):
                yield raw


def _entries():
    # A same-name mask in /etc or /run takes precedence over vendor files.
    seen = set()
    for folder in _CONFIG:
        try:
            files = sorted(Path(folder).iterdir())
        except FileNotFoundError:
            continue
        st = os.lstat(folder)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o022:
            raise Refusal("config_untrusted")
        for file in files:
            if file.suffix != ".conf" or file.name in seen:
                continue
            seen.add(file.name)
            if file.is_symlink() and os.readlink(file) == "/dev/null":
                continue
            for line in _metadata_lines(file):
                # Field 6 and later are age and payload. Never interpret them.
                fields = shlex.split(line, posix=False)
                if len(fields) < 2:
                    raise Refusal("config_ambiguous")
                yield fields[0], fields[1].strip("\"'"), fields[2:5]


def _verify_entries(target: str, entries) -> None:
    matches = 0
    for op, pattern, attrs in entries:
        kind = op[0]
        if kind in {"x", "X"}:  # Cleanup exclusions carry no permission policy.
            continue
        pattern = pattern.replace("%T", "/tmp").replace("%V", "/var/tmp")
        if "\\" in pattern and (pattern.startswith("/tmp") or pattern.startswith("/var/tmp")):
            raise Refusal("config_ambiguous")
        pattern = os.path.normpath(pattern)
        recursive = kind in {"Z", "A", "H", "T", "R"}
        if not fnmatchcase(target, pattern) and not (
            recursive and any(fnmatchcase(str(p), pattern) for p in Path(target).parents)
        ):
            continue
        if (pattern != target or op not in {"d", "d!", "D", "D!", "q", "q!", "Q", "Q!"}
                or len(attrs) != 3 or attrs[0] not in {"1777", "01777"}
                or any(name not in {"0", "root"} for name in attrs[1:])):
            raise Refusal("local_policy_conflict")
        matches += 1
    if matches != 1:
        raise Refusal("no_unique_policy")


def verify_policy(target: str) -> None:
    """Require one explicit local tmpfiles rule; block ambiguous overrides."""
    try:
        _verify_entries(target, _entries())
        try:
            for line in _metadata_lines(Path("/var/lib/dpkg/statoverride")):
                fields = line.split(maxsplit=3)
                if len(fields) == 4 and os.path.normpath(fields[3]) == target:
                    raise Refusal("dpkg_override")
        except FileNotFoundError:
            pass
        try:
            for line in _metadata_lines(Path("/etc/fstab")):
                fields = line.split()
                if len(fields) >= 4 and fields[1] == target:
                    if any(s.startswith(("mode=", "uid=", "gid=", "bind", "rbind"))
                           for s in fields[3].split(",")):
                        raise Refusal("mount_override")
        except FileNotFoundError:
            pass
    except (OSError, ValueError) as error:
        raise Refusal("config_unreadable") from error


def operations(rule: Rule, uid: int, gid: int, mode: int, own_mount: bool) -> list[str]:
    """Return only the two possible metadata operations, or reject the case."""
    if rule.family == "observe":
        raise Refusal("inspect_mount")
    if mode & 0o6000:
        raise Refusal("special_bits")
    if rule.family == "session":
        if uid != os.geteuid() or uid == 0 or uid != os.getuid():
            raise Refusal("session_owner")
        if mode & 0o1700 != 0o700:
            raise Refusal("session_mode")
        return ["chmod"]  # only ever remove group/other bits
    if rule.family == "temp":
        if (uid, gid) != (0, 0):
            raise Refusal("temp_owner")
        if mode != 0o777 and not (mode == 0o755 and not own_mount):
            raise Refusal("temp_mode")
        return ["chmod"]
    if rule.family != "socket" or mode not in {0o755, 0o777, 0o1755, 0o1777}:
        raise Refusal("socket_mode")
    if 65534 in {uid, gid}:
        raise Refusal("unmapped_owner")
    return (["chown"] if uid or gid else []) + (["chmod"] if mode != 0o1777 else [])
