"""Non-privileged tests. All write paths terminate in fakes."""
import errno
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from contextlib import contextmanager, redirect_stdout, redirect_stderr
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fixaccess import run
from fixaccess import engine as e, policy as p, cli

X = p.RULES[2]
T = p.RULES[0]
U = p.RULES[-1]
ENTRY = ("D!", X.path, ["1777", "root", "root"])


class TestPolicy(unittest.TestCase):
    def test_existing_incident(self):
        self.assertEqual(p.operations(X, 1000, 1000, 0o1777, False), ["chown"])

    def test_owner_and_mode(self):
        for r in p.RULES[2:6]:
            self.assertEqual(p.operations(r, 1000, 0, 0o755, False), ["chown", "chmod"])

    def test_default_systemd(self):
        for kind in ("D", "D!", "d!", "q", "Q"):
            p._verify_entries(X.path, [(kind, X.path, ["1777", "root", "root"])])

    def test_no_policy_or_duplicate(self):
        for entries in ([], [ENTRY, ENTRY], [("x", X.path, [])]):
            with self.assertRaises(p.Refusal):
                p._verify_entries(X.path, entries)

    def test_policy_override(self):
        for entry in [("d", X.path, ["1777", "tom", "root"]),
                      ("D", X.path, ["0750", "root", "root"]),
                      ("z", "/tmp/.*", []), ("Z", "/tmp", []), ("a+", "%T/.X11-unix", [])]:
            with self.assertRaisesRegex(p.Refusal, "local_policy_conflict"):
                p._verify_entries(X.path, [ENTRY, entry])

    def test_temp_0777_or_shared_0755(self):
        for mode, own in [(0o777, True), (0o777, False), (0o755, False)]:
            self.assertEqual(p.operations(T, 0, 0, mode, own), ["chmod"])

    def test_temp_fail_closed(self):
        for uid, gid, mode, own in [(1000,0,0o777,False), (0,1,0o777,False),
                                    (0,0,0o700,False), (0,0,0o755,True)]:
            with self.assertRaises(p.Refusal):
                p.operations(T, uid, gid, mode, own)

    def test_no_special_bits(self):
        for mode in [0o2777, 0o4755, 0o3777, 0o700]:
            with self.assertRaises(p.Refusal):
                p.operations(X, 0, 0, mode, False)

    def test_overflow_uid(self):
        with self.assertRaisesRegex(p.Refusal, "unmapped_owner"):
            p.operations(X, 65534, 65534, 0o1777, False)

    def test_shm_never_modified(self):
        with self.assertRaisesRegex(p.Refusal, "inspect_mount"):
            p.operations(p.RULES[-2], 0, 0, 0o777, True)

    def test_session_no_owner_change(self):
        with patch("os.geteuid", return_value=1000), patch("os.getuid", return_value=1000):
            self.assertEqual(p.operations(U, 1000, 77, 0o750, True), ["chmod"])
            for uid, mode in [(0, 0o755), (1001, 0o755), (1000, 0o555), (1000, 0o1755)]:
                with self.assertRaises(p.Refusal):
                    p.operations(U, uid, 77, mode, True)

    def test_no_arbitrary_session_target(self):
        with patch("os.geteuid", return_value=1000), patch.dict(os.environ, XDG_RUNTIME_DIR="/tmp/other"), \
                patch.object(e, "_target") as target:
            self.assertEqual(run(apply=True, only="runtime")["counts"], {"skipped": 1})
            target.assert_not_called()

    def test_acl(self):
        for key in ["system.posix_acl_access", "system.posix_acl_default"]:
            with patch("os.listxattr", return_value=[key]), self.assertRaisesRegex(p.Refusal, "custom_acl"):
                e._acl(0)

    def test_reject_bind_even_same_device(self):
        with patch.object(e, "_mount_id", side_effect=[11, 12]), \
                patch.object(e, "_mount", return_value=("/", X.path, "tmpfs", ["rw"])), \
                patch("os.fstatvfs", return_value=SimpleNamespace(f_flag=0)), \
                self.assertRaisesRegex(p.Refusal, "separate_mount"):
            e._check_mount(X, 1, 2)

    def test_ro(self):
        with patch.object(e, "_mount_id", return_value=10), \
                patch.object(e, "_mount", return_value=("/", "/tmp", "tmpfs", ["ro"])), \
                self.assertRaisesRegex(p.Refusal, "read_only"):
            e._check_mount(X, 1, 2)


class TestEngine(unittest.TestCase):
    """Synthetic UID and errno injection. Does not require a multi-UID host."""

    def setUp(self):
        self.state = dict(uid=1000, gid=1000, mode="0755", inode=4, device=5, ctime_ns=1)
        self.writes = []
        self.euid = 0

        @contextmanager
        def fake_target(rule):
            yield 41, 42

        def chown(fd, uid, gid):
            self.assertEqual((fd, uid, gid), (42, 0, 0))
            self.writes.append("chown")
            self.state.update(uid=uid, gid=gid, ctime_ns=2)

        def chmod(fd, mode):
            self.assertEqual(fd, 42)
            self.writes.append("chmod")
            self.state.update(mode=f"{mode:04o}", ctime_ns=3)

        def start(mock):
            self.addCleanup(mock.stop)
            return mock.start()

        for attr, replacement in {
            "_target": fake_target, "_stat": lambda fd: dict(self.state),
            "_mount_id": lambda fd: 1, "_check_mount": lambda *a: False, "_acl": lambda fd: None,
            "verify_policy": lambda path: None, "_socket_contents": lambda *a: None,
        }.items():
            start(patch.object(e, attr, replacement))
        start(patch("os.path.lexists", return_value=False))
        start(patch("os.geteuid", side_effect=lambda: self.euid))
        start(patch("os.fchown", side_effect=chown))
        start(patch("os.fchmod", side_effect=chmod))

    def test_default_is_read_only(self):
        self.assertEqual(run(only="x11")["exit_code"], 1)
        self.assertFalse(self.writes)

    def test_uid1000_then_idempotence(self):
        row = run(apply=True, only=["x11", "x11"])["results"][0]
        self.assertEqual(row["completed"], ["chown", "chmod"])
        self.assertEqual(row["status"], "repaired")
        self.assertEqual(row["before"]["uid"], 1000)
        self.assertEqual((row["after"]["uid"], row["after"]["mode"]), (0, "1777"))
        self.assertEqual(run(apply=True, only="x11")["counts"], {"ok": 1})
        self.assertEqual(self.writes, ["chown", "chmod"])

    def test_chown_only(self):
        self.state["mode"] = "1777"
        self.assertEqual(run(apply=True, only="x11")["exit_code"], 0)
        self.assertEqual(self.writes, ["chown"])

    def test_no_escalation(self):
        self.euid = 1000
        self.assertEqual(run(apply=True, only="x11")["exit_code"], 3)
        self.assertFalse(self.writes)

    def test_session_narrows_mode(self):
        self.euid = 1000
        with patch.dict(os.environ, XDG_RUNTIME_DIR="/run/user/1000"), patch("os.getuid", return_value=1000):
            row = run(apply=True, only="runtime")["results"][0]
            self.assertEqual(row["after"]["mode"], "0700")
            self.assertEqual(self.writes, ["chmod"])

    def test_changed_inode(self):
        reads = 0
        def stale(fd):
            nonlocal reads
            reads += 1
            return dict(self.state, inode=77 if reads > 1 else 4)
        with patch.object(e, "_stat", side_effect=stale):
            row = run(apply=True, only="x11")["results"][0]
            self.assertEqual(row["reason"], "stale_target")
            self.assertFalse(self.writes)

    def test_disappearance_after_plan(self):
        with patch.object(e, "_check_binding", side_effect=p.Refusal("optional_absent")):
            row = run(apply=True, only="x11")["results"][0]
            self.assertEqual((row["status"], row["reason"]), ("blocked", "stale_target"))
            self.assertFalse(self.writes)

    def test_partial(self):
        with patch("os.fchmod", side_effect=OSError(errno.EPERM, "restricted")):
            report = run(apply=True, only="x11")
        self.assertEqual(report["exit_code"], 5)
        row = report["results"][0]
        self.assertEqual((row["status"], row["reason"]), ("partial", "EPERM"))
        self.assertEqual(row["completed"], ["chown"])
        self.assertEqual(row["after"]["uid"], 0)

    def test_initial_failure(self):
        with patch("os.fchown", side_effect=OSError(errno.EROFS, "read-only")):
            self.assertEqual(run(apply=True, only="x11")["counts"], {"failed": 1})
        self.assertFalse(self.writes)

    def test_readback_required(self):
        with patch("os.fchown", return_value=None):
            row = run(apply=True, only="x11")["results"][0]
            self.assertEqual(row["reason"], "verify_failed")
            self.assertEqual(row["status"], "partial")

    def test_policy_changed(self):
        with patch.object(e, "verify_policy", side_effect=[None, p.Refusal("local_policy_conflict")]):
            self.assertEqual(run(apply=True, only="x11")["exit_code"], 4)
            self.assertFalse(self.writes)

    def test_closed_set_and_strict_bool(self):
        for value in ["any", "../../tmp", [], ["x11", "/etc"]]:
            with self.assertRaises(ValueError):
                run(apply=True, only=value)
        for value in [1, "false", None]:
            with self.assertRaises(TypeError):
                run(apply=value, only="x11")
        self.assertFalse(self.writes)

    def test_cli_json(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli.main(["auto", "--only", "x11", "--dry-run", "--json"]), 1)
        self.assertEqual(json.loads(out.getvalue())["mode"], "dry-run")
        self.assertFalse(self.writes)

    def test_cli_invalid(self):
        for args in [["auto", "--only", "bogus"], ["auto", "--path", "/tmp"], ["auto", "--dry"]]:
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                cli.main(args)
            self.assertEqual(exc.exception.code, 2)
        self.assertFalse(self.writes)

    def test_report_schema_and_digest(self):
        report = run(apply=True, only="x11")
        schema_path = Path(__file__).resolve().parents[1] / "schemas" / "report.v1.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertEqual(report["schema"], e.REPORT_SCHEMA)
        self.assertEqual(set(report.keys()), set(schema["required"]))
        self.assertEqual(report["report_sha256"], e.report_digest(report))
        self.assertEqual(len(report["report_sha256"]), 64)
        row = report["results"][0]
        self.assertIn(row["status"], e.REPORT_STATUSES)
        self.assertEqual(set(row.keys()), set(schema["properties"]["results"]["items"]["required"]))
        self.assertTrue(row["readback_ok"])
        try:
            import jsonschema
            jsonschema.validate(report, schema)
        except ModuleNotFoundError:
            pass

    def test_partial_readback_oserror_preserved(self):
        before = dict(self.state)
        after_chown = dict(self.state, uid=0, gid=0, ctime_ns=2)
        with patch.object(e, "_stat", side_effect=[before, after_chown, OSError(errno.EIO, "lost")]), \
                patch.object(e, "_check_binding", return_value=None), \
                patch("os.fchmod", side_effect=OSError(errno.EPERM, "restricted")):
            report = run(apply=True, only="x11")
        self.assertEqual(report["exit_code"], 5)
        self.assertEqual(report["report_sha256"], e.report_digest(report))
        row = report["results"][0]
        self.assertEqual((row["status"], row["reason"]), ("partial", "EPERM"))
        self.assertEqual(row["completed"], ["chown"])
        self.assertIsNone(row["after"])
        self.assertFalse(row["readback_ok"])

    def test_cotutorial_replay_and_receipt(self):
        repo = Path(__file__).resolve().parents[1]
        env = dict(os.environ, PYTHONPATH=str(repo / "src"))
        replay = subprocess.run(
            [sys.executable, "-B", "examples/replay.py"],
            cwd=repo, env=env, capture_output=True, text=True, check=True,
        )
        lines = [line for line in replay.stdout.splitlines() if line.strip()]
        self.assertEqual(lines[-1], "FIXACCESS_REPLAY_OK")
        summary = json.loads(lines[-2])
        self.assertEqual(summary["schema"], "semcod.fixaccess.replay/v1")
        self.assertEqual(summary["version"], report_version := run(only="x11")["version"])
        self.assertTrue(summary["synthetic"])
        self.assertFalse(summary["host_repair_attested"])
        self.assertEqual(len(summary["report_sha256"]), 64)
        self.assertTrue(report_version)
        cotut = shutil.which("cotutorial")
        if cotut:
            with tempfile.TemporaryDirectory() as tmp:
                receipt = Path(tmp) / "receipt.json"
                ran = subprocess.run(
                    [
                        cotut, "run", "cotutorial.json",
                        "--executor", "standard",
                        "--allow-shell-probes",
                        "--command-timeout", "60",
                        "--receipt-out", str(receipt),
                        "--json",
                    ],
                    cwd=repo, capture_output=True, text=True, check=True,
                )
                run_payload = json.loads(ran.stdout)
                self.assertEqual(run_payload["run"]["overall_status"], "completed")
                self.assertIn("FIXACCESS_REPLAY_OK", json.dumps(run_payload["run"]["step_results"]))
                receipt_data = json.loads(receipt.read_text(encoding="utf-8"))
                self.assertEqual(receipt_data["schema"], "cotutorial.run-receipt/v1")
                verified = subprocess.run(
                    [cotut, "receipt", "verify", str(receipt), "--json"],
                    cwd=repo, capture_output=True, text=True, check=True,
                )
                v_payload = json.loads(verified.stdout)
                self.assertTrue(v_payload["ok"])
                self.assertEqual(v_payload["errors"], [])


if __name__ == "__main__":
    unittest.main()
