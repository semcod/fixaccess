"""Read-only report adapters for HostGuard, FixOp, URIBus, and DSLLM (FA-18).

Emits state and plan data only with explicit correlation IDs. Never emits
executable shell commands or ``fix_command`` fields, never grants authority,
and never allows report content to trigger implicit writes.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid

TARGETS = ("hostguard", "fixop", "uribus", "dsllm")
_HOME_RE = re.compile(r"/(?:home|Users)/[^/\s:'\",]+")
_FORBIDDEN_KEYS = frozenset({"fix_command", "command", "shell", "cmd", "exec", "sudo_command"})


def _redact(value):
    if isinstance(value, str):
        return _HOME_RE.sub("<HOME>", value)
    if isinstance(value, list):
        return [_redact(v) for v in value]
    if isinstance(value, dict):
        return {k: _redact(v) for k, v in value.items() if k not in _FORBIDDEN_KEYS}
    return value


def _correlation_id(report: dict, provided: str | None) -> str:
    if provided and str(provided).strip():
        return str(provided).strip()[:128]
    digest = hashlib.sha256(
        json.dumps(
            {"schema": report.get("schema"), "version": report.get("version"), "utc": report.get("utc")},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()[:16]
    return f"fixaccess-{digest}" if digest else uuid.uuid4().hex[:16]


def _extract_state_and_plan(report: dict) -> tuple[list[dict], list[dict]]:
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise ValueError("report must be a dict with a results list")
    states = []
    plans = []
    for row in report["results"]:
        if not isinstance(row, dict):
            continue
        rid = str(row.get("id") or "")
        path = _redact(str(row.get("path") or ""))
        status = str(row.get("status") or "unknown")
        reason = str(row.get("reason") or "")
        states.append({"id": rid, "path": path, "status": status, "reason": reason})
        steps = [str(s) for s in (row.get("plan") or []) if s in ("chown", "chmod")]
        if steps:
            plans.append({"id": rid, "path": path, "proposed_steps": steps, "requires_explicit_apply": True})
    return states, plans


def adapt_report(report: dict, target: str, *, correlation_id: str | None = None) -> dict:
    """Adapt a FixAccess report into a non-executable payload for target."""
    if target not in TARGETS:
        raise ValueError(f"Unsupported adapter target: {target!r}")
    corr = _correlation_id(report, correlation_id)
    states, plans = _extract_state_and_plan(report)
    payload = {
        "schema": f"semcod.fixaccess.adapter.{target}/v1",
        "target": target,
        "correlation_id": corr,
        "source_schema": str(report.get("schema") or ""),
        "source_version": str(report.get("version") or ""),
        "state": states,
        "plan": plans,
        "implicit_writes_allowed": False,
        "grants_authority": False,
        "executable": False,
    }
    if target == "uribus":
        payload["uri"] = f"proc://fixaccess/report/observe"
    elif target == "dsllm":
        payload["mode"] = "observation_only"
    elif target == "fixop":
        payload["mode"] = "plan_only"
    elif target == "hostguard":
        payload["mode"] = "state_only"
    return _redact(payload)


def adapt_all(report: dict, *, correlation_id: str | None = None) -> dict[str, dict]:
    """Produce correlated read-only payloads for all supported ecosystem targets."""
    corr = _correlation_id(report, correlation_id)
    return {t: adapt_report(report, t, correlation_id=corr) for t in TARGETS}
