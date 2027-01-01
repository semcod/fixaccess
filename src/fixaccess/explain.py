"""Read-only PL/EN/DE log-snippet classifier (FA-13).

Never reads system logs implicitly, never writes files, never executes commands,
and never echoes raw log text back into the structured report.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat
from typing import Any

MAX_LOG_BYTES = 1024 * 1024

_COMPONENTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("mutter", re.compile(r"\bmutter\b|meta-xwayland", re.IGNORECASE)),
    ("xwayland", re.compile(r"\bxwayland\b|/tmp/\.x11-unix", re.IGNORECASE)),
    ("gdm", re.compile(r"\bgdm(?:3|-launch-environment)?\b|gdm-greeter", re.IGNORECASE)),
    ("apt", re.compile(r"\b(?:apt(?:-get)?|dpkg)\b|/var/cache/apt", re.IGNORECASE)),
    ("xdg", re.compile(r"\bxdg_runtime_dir\b|/run/user/\d+|\bxdg\b", re.IGNORECASE)),
    ("systemd", re.compile(r"\bsystemd\b|systemd-tmpfiles|swap\.target", re.IGNORECASE)),
)

# Order is deterministic; every matching condition is reported separately.
_CONDITIONS: tuple[tuple[str, str, tuple[re.Pattern[str], ...]], ...] = (
    (
        "ENOSPC",
        "Brak wolnego miejsca lub i-węzłów; nie używaj chmod. Sprawdź df -h i df -i.",
        (
            re.compile(r"\benospc\b", re.IGNORECASE),
            re.compile(r"no space left on device", re.IGNORECASE),
            re.compile(r"brak miejsca na urz[aą]dzeniu", re.IGNORECASE),
            re.compile(r"kein speicherplatz(?: mehr)?(?: auf dem ger[aä]t)?", re.IGNORECASE),
        ),
    ),
    (
        "EDQUOT",
        "Przekroczony limit/kwota dyskowa; nie używaj chmod. Sprawdź limity quota użytkownika/systemu plików.",
        (
            re.compile(r"\bedquot\b", re.IGNORECASE),
            re.compile(r"disk quota exceeded|quota exceeded", re.IGNORECASE),
            re.compile(r"przekroczon[yo] limit dysk|przekroczona kwota", re.IGNORECASE),
            re.compile(r"kontingent [uü]berschritten|speicherlimit [uü]berschritten", re.IGNORECASE),
        ),
    ),
    (
        "EROFS",
        "System plików zamontowany tylko do odczytu; nie używaj chmod. Sprawdź mount i stan dysku (dmesg).",
        (
            re.compile(r"\berofs\b", re.IGNORECASE),
            re.compile(r"read-only file ?system", re.IGNORECASE),
            re.compile(r"system plik[oó]w tylko do odczytu", re.IGNORECASE),
            re.compile(r"schreibgesch[uü]tztes dateisystem|nur-lese-dateisystem", re.IGNORECASE),
        ),
    ),
    (
        "POLICY_DENIAL",
        "Odmowa polityki bezpieczeństwa (AppArmor/SELinux/Polkit); sprawdź audit/logi polityki zamiast wyłączać ochronę.",
        (
            re.compile(r'apparmor\s*=\s*"?denied"?', re.IGNORECASE),
            re.compile(r"avc:\s+denied|\bselinux\b", re.IGNORECASE),
            re.compile(r"\bpolkit\b|policykit", re.IGNORECASE),
            re.compile(r"odmowa polityki|naruszenie polityki", re.IGNORECASE),
            re.compile(r"richtlinie(?:nversto[ßs]| verweigert)", re.IGNORECASE),
        ),
    ),
    (
        "BOOT_CYCLE",
        "Wykryto cykl zależności startu systemd; sprawdź fixos fix auto --only boot --dry-run.",
        (
            re.compile(r"ordering cycle|found ordering cycle", re.IGNORECASE),
            re.compile(r"cykl kolejno[sś]ci|cykl zale[zż]no[sś]ci", re.IGNORECASE),
            re.compile(r"reihenfolgezyklus|abh[aä]ngigkeitszyklus", re.IGNORECASE),
        ),
    ),
    (
        "EACCES",
        "Błąd uprawnień lub właściciela katalogu; uruchom bezpieczny podgląd: fixos fix auto --dry-run.",
        (
            re.compile(r"\beacces\b", re.IGNORECASE),
            re.compile(r"permission denied", re.IGNORECASE),
            re.compile(r"not owned by root|wrong owner|invalid owner|bad owner", re.IGNORECASE),
            re.compile(r"brak dost[eę]pu|brak uprawnie[nń]|niew[lł]a[sś]ciwy w[lł]a[sś]ciciel", re.IGNORECASE),
            re.compile(r"keine berechtigung|zugriff verweigert|falscher besitzer", re.IGNORECASE),
        ),
    ),
)

_RECOMMENDED_CHECK = {
    "EACCES": "fixos fix auto --dry-run",
    "BOOT_CYCLE": "fixos fix auto --only boot --dry-run",
    "ENOSPC": None,
    "EDQUOT": None,
    "EROFS": None,
    "POLICY_DENIAL": None,
}


def read_log_file(path: str | Path, *, max_bytes: int = MAX_LOG_BYTES) -> bytes:
    """Read a bounded regular log file without following symlinks."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    target = Path(path)
    if target.is_symlink():
        raise ValueError("symlinked log file refused")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(target, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("log input must be a regular file")
        if info.st_size > max_bytes:
            raise ValueError(f"log input exceeds {max_bytes} byte limit")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"log input exceeds {max_bytes} byte limit")
        return data
    finally:
        os.close(fd)


def explain_log(raw: str | bytes, *, max_bytes: int = MAX_LOG_BYTES) -> dict[str, Any]:
    """Classify a user-supplied log excerpt without echoing raw text or triggering actions."""
    from . import __version__

    if isinstance(raw, str):
        data = raw.encode("utf-8", errors="replace")
    elif isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
    else:
        raise ValueError("log input must be str or bytes")
    if len(data) > max_bytes:
        raise ValueError(f"log input exceeds {max_bytes} byte limit")
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()

    components = [name for name, pattern in _COMPONENTS if pattern.search(text)]
    signals: list[dict[str, Any]] = []
    conditions: list[str] = []
    for code, guidance, patterns in _CONDITIONS:
        matched_lines = [
            idx for idx, line in enumerate(lines, 1) if any(p.search(line) for p in patterns)
        ]
        if matched_lines:
            conditions.append(code)
            signals.append({
                "condition": code,
                "line_numbers": matched_lines[:20],
                "match_count": len(matched_lines),
                "guidance": guidance,
                "recommended_check": _RECOMMENDED_CHECK[code],
                "never_chmod": code in {"ENOSPC", "EDQUOT", "EROFS"},
            })

    if not conditions:
        status = "unknown"
        ambiguous = True
        recommended_check = None
        exit_code = 1
    elif len(conditions) == 1:
        status = "classified"
        ambiguous = False
        recommended_check = _RECOMMENDED_CHECK[conditions[0]]
        exit_code = 0
    else:
        status = "ambiguous"
        ambiguous = True
        recommended_check = None
        exit_code = 1

    return {
        "schema": "semcod.fixaccess.explain/v1",
        "version": __version__,
        "read_only": True,
        "triggers_repair": False,
        "actions_executed": [],
        "status": status,
        "ambiguous": ambiguous,
        "components": components,
        "conditions": conditions,
        "signals": signals,
        "recommended_check": recommended_check,
        "line_count": len(lines),
        "byte_count": len(data),
        "redacted_input_sha256": hashlib.sha256(data).hexdigest(),
        "exit_code": exit_code,
    }


def render_explain(report: dict[str, Any]) -> str:
    """Format an explain report for terminal output without raw log contents."""
    out = [
        f"FixAccess explain {report['version']} · {report['status']} (tylko odczyt, bez akcji)",
        f"Komponenty: {', '.join(report['components']) if report['components'] else 'brak'}",
        f"Warunki: {', '.join(report['conditions']) if report['conditions'] else 'nieznane'}",
    ]
    for sig in report["signals"]:
        lines = ",".join(str(n) for n in sig["line_numbers"])
        out.append(f"  {sig['condition']:>13}  linie [{lines}]  {sig['guidance']}")
    if report["status"] == "ambiguous":
        out.append("Niejednoznaczny wycinek: nie uruchomiono żadnych działań; zweryfikuj każdą przyczynę osobno.")
    elif report["status"] == "unknown":
        out.append("Nie rozpoznano znanych sygnałów Mutter/XWayland/GDM/APT/XDG/systemd; brak działań.")
    elif report["recommended_check"]:
        out.append(f"Zalecana kontrola (tylko odczyt): {report['recommended_check']}")
    return "\n".join(out)
