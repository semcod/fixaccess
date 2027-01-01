"""CLI wiring tests for FixAccess 0.3.0 read-only subcommands (xdg, limits, watch)."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import unittest
from unittest.mock import patch

import fixaccess
from fixaccess import cli


class TestCliV03(unittest.TestCase):
    def test_version_is_0_3_0(self):
        self.assertEqual(fixaccess.__version__, "0.3.0")

    def test_xdg_json_read_only(self):
        out = io.StringIO()
        with patch.object(cli, "audit_xdg_paths", return_value={
            "schema": "semcod.fixaccess.xdg-audit/v1",
            "results": [{"label": "home", "path": "<HOME>", "status": "ok", "flags": []}],
            "attention_count": 0,
            "contents_read": False,
            "writes_performed": False,
            "recursive_chown_recommended": False,
        }), redirect_stdout(out):
            rc = cli.main(["xdg", "--json"])
        self.assertEqual(rc, 0)
        doc = json.loads(out.getvalue())
        self.assertFalse(doc["contents_read"])
        self.assertFalse(doc["writes_performed"])

    def test_limits_json_never_recommends_chmod(self):
        out = io.StringIO()
        with patch.object(cli, "audit_limits", return_value={
            "schema": "semcod.fixaccess.limits/v1",
            "results": [{"path": "/dev/shm", "status": "attention", "codes": ["disk_full"], "chmod_recommended": False}],
            "chmod_recommended": False,
        }), redirect_stdout(out):
            rc = cli.main(["limits", "--json"])
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out.getvalue())["chmod_recommended"])

    def test_watch_disabled_by_default_and_flag_guards(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(["watch", "--json"])
        self.assertEqual(rc, 0)
        doc = json.loads(out.getvalue())
        self.assertFalse(doc["enabled"])
        self.assertEqual(doc["status"], "disabled")
        self.assertFalse(doc["writes_performed"])
        for bad in (["xdg", "--only", "x11"], ["limits", "--dry-run"], ["check", "--enable-watch"]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stop:
                cli.main(bad)
            self.assertEqual(stop.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
