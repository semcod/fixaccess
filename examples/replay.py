"""Pure offline replay. Never inspect or modify live X11 directories."""
import hashlib
from pathlib import Path
import json
import sys

_SRC = str(Path(__file__).resolve().parents[1] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from fixaccess import __version__
from fixaccess.policy import RULES, operations

fixture = json.loads(Path(__file__).with_name("incident.json").read_text())
rule = next(r for r in RULES if r.id == fixture["id"])
cases = []
for case in fixture["cases"]:
    plan = operations(rule, case["uid"], case["gid"], int(case["mode"], 8), False)
    if plan != case["expected"]:
        raise SystemExit("replay mismatch")
    entry = {"input": case, "plan": plan}
    cases.append(entry)
    print(json.dumps(entry))
digest = hashlib.sha256(
    json.dumps({"version": __version__, "cases": cases}, sort_keys=True, separators=(",", ":")).encode("utf-8")
).hexdigest()
print(json.dumps({
    "schema": "semcod.fixaccess.replay/v1",
    "version": __version__,
    "synthetic": True,
    "host_repair_attested": False,
    "report_sha256": digest,
}, sort_keys=True))
print("FIXACCESS_REPLAY_OK")
