"""Integration with the installed wheel and actual FixOS registry, no writes."""
from importlib.metadata import distribution
import json
from unittest.mock import patch

import fixaccess
from fixos.plugins.registry import PluginRegistry
from fixos.plugins.base import Severity

dist = distribution("semcod-fixaccess")
assert dist.version == fixaccess.__version__
registry = PluginRegistry()
registry._register_external()
plugin = registry.get_plugin("fixaccess")
assert plugin and plugin.can_run()
with patch("os.fchmod", side_effect=AssertionError), patch("os.fchown", side_effect=AssertionError):
    result, = registry.run(["fixaccess"])
    assert result.status in (Severity.OK, Severity.WARNING)
    assert result.raw_data["mode"] == "dry-run"
    assert len(result.raw_data["results"]) == 8
    assert all(f.command is None for f in result.findings)
    json.dumps(result.to_dict())
print(f"OK FixOS registry + semcod-fixaccess {dist.version} · 8 checks · read-only · JSON")
