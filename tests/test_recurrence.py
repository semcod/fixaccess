"""Read-only unit tests for FA-14 recurrence detection and Compose bind checks."""
import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from fixaccess import cli
from fixaccess.recurrence import (
    SCHEMA,
    analyze_recurrence,
    compare_observations,
    inspect_compose,
    read_input_file,
    redact_path,
)


def _report(results, boot_id=None):
    doc = {"schema": "semcod.fixaccess.report/v1", "results": results}
    if boot_id is not None:
        doc["boot_id"] = boot_id
    return doc


def _row(rule_id, path, device, inode, uid, gid, mode):
    return {
        "id": rule_id,
        "path": path,
        "before": {"device": device, "inode": inode, "uid": uid, "gid": gid, "mode": mode},
        "after": None,
    }


class TestRecurrence(unittest.TestCase):
    def test_separates_ownership_mutation_from_recreation_and_mode(self):
        before = _report([
            _row("x11", "/tmp/.X11-unix", 10, 100, 0, 0, "1777"),
            _row("ice", "/tmp/.ICE-unix", 10, 101, 0, 0, "1777"),
            _row("xim", "/tmp/.XIM-unix", 10, 102, 0, 0, "1777"),
            _row("tmp", "/tmp", 10, 103, 0, 0, "1777"),
        ], boot_id="boot-a")
        after = _report([
            _row("x11", "/tmp/.X11-unix", 10, 100, 1000, 1000, "1777"),
            _row("ice", "/tmp/.ICE-unix", 10, 999, 1000, 1000, "1777"),
            _row("xim", "/tmp/.XIM-unix", 10, 102, 0, 0, "0755"),
            _row("tmp", "/tmp", 10, 103, 0, 0, "1777"),
        ], boot_id="boot-b")
        res = compare_observations(before, after)
        self.assertTrue(res["boot_changed"])
        self.assertTrue(res["recurrence_detected"])
        by_id = {f["id"]: f for f in res["findings"]}
        self.assertEqual(by_id["x11"]["classification"], "ownership_changed")
        self.assertTrue(by_id["x11"]["same_identity"])
        self.assertEqual(by_id["ice"]["classification"], "recreated")
        self.assertFalse(by_id["ice"]["same_identity"])
        self.assertEqual(by_id["xim"]["classification"], "mode_changed")
        self.assertEqual(by_id["tmp"]["classification"], "unchanged")
        self.assertTrue(all(f["culprit_proven"] is False for f in res["findings"]))

    def test_unchanged_without_boot_id_has_zero_exit(self):
        doc = _report([_row("x11", "/tmp/.X11-unix", 10, 100, 0, 0, "1777")])
        res = analyze_recurrence(before=doc, after=doc)
        self.assertEqual(res["exit_code"], 0)
        self.assertIsNone(res["comparison"]["boot_changed"])
        self.assertFalse(res["culprit_proven"])

    def test_compose_short_and_long_syntax_redacts_home(self):
        compose_yaml = """
services:
  gui:
    image: example/gui:1
    volumes:
      - /tmp/.X11-unix:/tmp/.X11-unix # writable X11 mount
      - /tmp/.ICE-unix:/tmp/.ICE-unix:ro
      - named_vol:/tmp/.XIM-unix
      - /home/alice/work:/tmp/work:rw
  worker:
    image: example/worker:1
    volumes:
      - type: bind
        source: /Users/bob/shared
        target: /var/tmp/shared
        read_only: false
      - type: bind
        source: /tmp/.font-unix
        target: /tmp/.font-unix
        read_only: true
      - type: volume
        source: cache
        target: /tmp/cache
"""
        res = inspect_compose(compose_yaml)
        self.assertFalse(res["docker_socket_accessed"])
        self.assertFalse(res["culprit_proven"])
        self.assertEqual(res["writable_bind_count"], 3)
        raw = json.dumps(res)
        self.assertNotIn("alice", raw)
        self.assertNotIn("bob", raw)
        self.assertIn("<HOME>/work", raw)
        self.assertIn("<HOME>/shared", raw)
        self.assertEqual(redact_path("/home/charlie/.cache"), "<HOME>/.cache")

    def test_symlink_and_incomplete_args_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            real = t / "real.json"
            real.write_text("{}")
            link = t / "link.json"
            link.symlink_to(real)
            with self.assertRaises(OSError):
                read_input_file(link)
        with self.assertRaises(ValueError):
            analyze_recurrence(before=_report([]))
        with self.assertRaises(ValueError):
            analyze_recurrence()

    def test_cli_recurrence_json_and_flag_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            b = t / "before.json"
            a = t / "after.json"
            c = t / "compose.yaml"
            b.write_text(json.dumps(_report([_row("x11", "/tmp/.X11-unix", 1, 2, 0, 0, "1777")])))
            a.write_text(json.dumps(_report([_row("x11", "/tmp/.X11-unix", 1, 9, 1000, 1000, "1777")])))
            c.write_text("services:\n  app:\n    volumes:\n      - /tmp/.X11-unix:/tmp/.X11-unix\n")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli.main(["recurrence", "--before", str(b), "--after", str(a), "--compose", str(c), "--json"])
            self.assertEqual(rc, 1)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["schema"], SCHEMA)
            self.assertFalse(payload["docker_socket_accessed"])
            self.assertFalse(payload["writes_performed"])
            self.assertFalse(payload["culprit_proven"])
            self.assertEqual(payload["comparison"]["findings"][0]["classification"], "recreated")
            self.assertEqual(payload["compose"]["writable_bind_count"], 1)
        for bad in (["recurrence", "--only", "x11"], ["check", "--compose", "x.yml"]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stop:
                cli.main(bad)
            self.assertEqual(stop.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
