"""Pure offline replay. Never inspect or modify live X11 directories."""
from pathlib import Path
import json

from fixaccess.policy import RULES, operations

fixture = json.loads(Path(__file__).with_name("incident.json").read_text())
rule = next(r for r in RULES if r.id == fixture["id"])
for case in fixture["cases"]:
    plan = operations(rule, case["uid"], case["gid"], int(case["mode"], 8), False)
    if plan != case["expected"]:
        raise SystemExit("replay mismatch")
    print(json.dumps({"input": case, "plan": plan}))
print("FIXACCESS_REPLAY_OK")
