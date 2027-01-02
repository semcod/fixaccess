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


class TestFA09Matrix(unittest.TestCase):
    """FA-09 (PLF-44593): Ubuntu/Fedora filesystem, ACL, WSLg, bind-mount, policy, and unprivileged matrix."""

    def _run_matrix_case(
        self,
        *,
        only="x11",
        state=None,
        euid=0,
        mount_ids=None,
        mount_info=None,
        statvfs_flag=0,
        xattrs=None,
        lexists=None,
        verify_policy_fn=None,
        parent_stat=None,
        extra_env=None,
    ):
        cur_state = dict(state or dict(uid=1000, gid=1000, mode="0755", inode=10, device=20, ctime_ns=1))
        writes = []
        id_iter = iter(mount_ids) if mount_ids is not None else None

        @contextmanager
        def fake_target(rule):
            yield 51, 52

        def fake_chown(fd, uid, gid):
            writes.append(("chown", fd, uid, gid))
            cur_state.update(uid=uid, gid=gid, ctime_ns=cur_state["ctime_ns"] + 1)

        def fake_chmod(fd, mode):
            writes.append(("chmod", fd, mode))
            cur_state.update(mode=f"{mode:04o}", ctime_ns=cur_state["ctime_ns"] + 1)

        def fake_mount_id(fd):
            if id_iter is not None:
                return next(id_iter)
            return 100

        def fake_lexists(path):
            if lexists is None:
                return False
            return lexists(path) if callable(lexists) else path in lexists

        patches = [
            patch.object(e, "_target", fake_target),
            patch.object(e, "_stat", lambda fd: dict(cur_state)),
            patch.object(e, "_mount_id", fake_mount_id),
            patch.object(e, "_socket_contents", lambda *a: None),
            patch("os.path.lexists", side_effect=fake_lexists),
            patch("os.geteuid", return_value=euid),
            patch("os.getuid", return_value=euid),
            patch("os.fchown", side_effect=fake_chown),
            patch("os.fchmod", side_effect=fake_chmod),
            patch("os.fstatvfs", return_value=SimpleNamespace(f_flag=statvfs_flag)),
        ]
        if mount_info is not None:
            patches.append(patch.object(e, "_mount", return_value=mount_info))
        else:
            patches.append(patch.object(e, "_check_mount", return_value=False))
        if xattrs is not None:
            patches.append(patch("os.listxattr", return_value=list(xattrs)))
        else:
            patches.append(patch.object(e, "_acl", lambda fd: None))
        if verify_policy_fn is not None:
            patches.append(patch.object(e, "verify_policy", side_effect=verify_policy_fn))
        else:
            patches.append(patch.object(e, "verify_policy", lambda path: None))
        if parent_stat is not None:
            patches.append(patch("os.fstat", return_value=parent_stat))
        if extra_env is not None:
            patches.append(patch.dict(os.environ, extra_env, clear=False))

        with contextmanager(lambda: (yield))():
            stack_items = [cm.__enter__() for cm in patches]
            try:
                report = run(apply=True, only=only)
            finally:
                for cm in reversed(patches):
                    cm.__exit__(None, None, None)
        self.assertEqual(stack_items.__len__(), len(patches))
        return report, writes

    def test_supported_ubuntu_and_fedora_filesystems(self):
        # Ubuntu: /tmp and /tmp/.X11-unix on root ext4/btrfs, /var/tmp on / or /var
        for fs in ("ext4", "btrfs"):
            with patch.object(e, "_mount_id", return_value=10), \
                    patch.object(e, "_mount", return_value=("/", "/", fs, ["rw"])), \
                    patch("os.fstatvfs", return_value=SimpleNamespace(f_flag=0)):
                self.assertFalse(e._check_mount(T, 1, 2))
                self.assertFalse(e._check_mount(X, 1, 2))
                self.assertFalse(e._check_mount(p.RULES[1], 1, 2))
            self.assertEqual(p.operations(T, 0, 0, 0o755, False), ["chmod"])
            self.assertEqual(p.operations(X, 1000, 1000, 0o755, False), ["chown", "chmod"])
            with patch.object(e, "_mount_id", return_value=10), \
                    patch.object(e, "_mount", return_value=("/", "/var", fs, ["rw"])), \
                    patch("os.fstatvfs", return_value=SimpleNamespace(f_flag=0)):
                self.assertFalse(e._check_mount(p.RULES[1], 1, 2))

        # Fedora: /tmp on dedicated tmpfs, /tmp/.X11-unix on /tmp tmpfs, Btrfs q/Q subvolume syntax
        with patch.object(e, "_mount_id", side_effect=[10, 11]), \
                patch.object(e, "_mount", return_value=("/", "/tmp", "tmpfs", ["rw"])), \
                patch("os.fstatvfs", return_value=SimpleNamespace(f_flag=0)):
            self.assertTrue(e._check_mount(T, 1, 2))
        self.assertEqual(p.operations(T, 0, 0, 0o777, True), ["chmod"])
        with self.assertRaisesRegex(p.Refusal, "temp_mode"):
            p.operations(T, 0, 0, 0o755, True)

        with patch.object(e, "_mount_id", return_value=11), \
                patch.object(e, "_mount", return_value=("/", "/tmp", "tmpfs", ["rw"])), \
                patch("os.fstatvfs", return_value=SimpleNamespace(f_flag=0)):
            self.assertFalse(e._check_mount(X, 1, 2))

        p._verify_entries("/var/tmp", [("Q!", "/var/tmp", ["1777", "root", "root"])])
        p._verify_entries("/tmp", [("q", "/tmp", ["1777", "root", "root"])])

        # Session /run/user/<uid>: tmpfs allowed, ext4/btrfs refused with session_mount when shared mount
        with patch.object(e, "_mount_id", return_value=20), \
                patch.object(e, "_mount", return_value=("/", "/run/user", "tmpfs", ["rw"])), \
                patch("os.fstatvfs", return_value=SimpleNamespace(f_flag=0)):
            self.assertFalse(e._check_mount(U, 1, 2))
        for fs in ("ext4", "btrfs"):
            with patch.object(e, "_mount_id", return_value=20), \
                    patch.object(e, "_mount", return_value=("/", "/run/user", fs, ["rw"])), \
                    patch("os.fstatvfs", return_value=SimpleNamespace(f_flag=0)), \
                    self.assertRaisesRegex(p.Refusal, "session_mount"):
                e._check_mount(U, 1, 2)

        # Fedora SELinux label alone is not a POSIX ACL refusal
        with patch("os.listxattr", return_value=["security.selinux"]):
            e._acl(0)
        for key in ("system.posix_acl_access", "system.posix_acl_default", "system.nfs4_acl"):
            with patch("os.listxattr", return_value=[key]), \
                    self.assertRaisesRegex(p.Refusal, "custom_acl"):
                e._acl(0)

    def test_unsupported_filesystems_block_without_writes(self):
        for fs in ("overlay", "nfs", "nfs4", "9p", "fuse.lxcfs", "vfat"):
            for rule_id in ("tmp", "vartmp", "x11"):
                state = dict(uid=0, gid=0, mode="0777", inode=10, device=20, ctime_ns=1) if rule_id in ("tmp", "vartmp") else None
                report, writes = self._run_matrix_case(
                    only=rule_id,
                    state=state,
                    mount_ids=[10, 10],
                    mount_info=("/", "/", fs, ["rw"]),
                )
                row = report["results"][0]
                self.assertEqual(report["exit_code"], 4, (fs, rule_id, row))
                self.assertEqual((row["status"], row["reason"]), ("blocked", "filesystem"), (fs, rule_id, row))
                self.assertEqual(row["completed"], [])
                self.assertIsNone(row["after"])
                self.assertEqual(writes, [])

    def test_read_only_mounts_block_without_writes(self):
        for fs in ("tmpfs", "ext4", "btrfs"):
            for opts, flag in ((["ro"], 0), (["rw"], os.ST_RDONLY)):
                report, writes = self._run_matrix_case(
                    only="x11",
                    mount_ids=[10, 10],
                    mount_info=("/", "/", fs, opts),
                    statvfs_flag=flag,
                )
                row = report["results"][0]
                self.assertEqual(report["exit_code"], 4, (fs, opts, flag, row))
                self.assertEqual((row["status"], row["reason"]), ("blocked", "read_only"))
                self.assertEqual(row["completed"], [])
                self.assertIsNone(row["after"])
                self.assertEqual(writes, [])

    def test_container_bind_and_separate_mount_refusals_zero_writes(self):
        cases = [
            ("x11", [10, 11], ("/", "/tmp/.X11-unix", "tmpfs", ["rw"]), None),
            ("tmp", [10, 11], ("/var/lib/containers/tmp", "/tmp", "tmpfs", ["rw"]), dict(uid=0, gid=0, mode="0777", inode=1, device=2, ctime_ns=1)),
            ("tmp", [10, 11], ("/", "/tmp", "ext4", ["rw"]), dict(uid=0, gid=0, mode="0777", inode=1, device=2, ctime_ns=1)),
            ("tmp", [10, 11], ("/", "/tmp", "btrfs", ["rw"]), dict(uid=0, gid=0, mode="0777", inode=1, device=2, ctime_ns=1)),
            ("x11", [10, 10], ("/", "/tmp", "ext4", ["rw"]), None),
            ("x11", [10, 10], ("/", "/tmp", "btrfs", ["rw"]), None),
            ("x11", [10, 10], ("/", "/mnt/container-tmp", "tmpfs", ["rw"]), None),
            ("vartmp", [10, 10], ("/", "/srv", "ext4", ["rw"]), dict(uid=0, gid=0, mode="0777", inode=1, device=2, ctime_ns=1)),
        ]
        for rule_id, ids, minfo, state in cases:
            report, writes = self._run_matrix_case(
                only=rule_id,
                state=state,
                mount_ids=ids,
                mount_info=minfo,
            )
            row = report["results"][0]
            self.assertEqual(report["exit_code"], 4, (rule_id, ids, minfo, row))
            self.assertEqual((row["status"], row["reason"]), ("blocked", "separate_mount"), (rule_id, ids, minfo, row))
            self.assertEqual(row["completed"], [])
            self.assertIsNone(row["after"])
            self.assertEqual(writes, [])

    def test_wslg_and_container_markers_block_without_writes(self):
        markers = ("/.dockerenv", "/run/.containerenv", "/run/systemd/container", "/mnt/wslg")
        for marker in markers:
            for rule_id in ("x11", "tmp"):
                state = dict(uid=0, gid=0, mode="0777", inode=10, device=20, ctime_ns=1) if rule_id == "tmp" else None
                report, writes = self._run_matrix_case(
                    only=rule_id,
                    state=state,
                    lexists={marker},
                )
                row = report["results"][0]
                self.assertEqual(report["exit_code"], 4, (marker, rule_id, row))
                self.assertEqual((row["status"], row["reason"]), ("blocked", "non_host"), (marker, rule_id, row))
                self.assertEqual(row["completed"], [])
                self.assertIsNone(row["after"])
                self.assertEqual(writes, [])

    def test_posix_acl_target_and_parent_block_without_writes(self):
        for key in ("system.posix_acl_access", "system.posix_acl_default"):
            report, writes = self._run_matrix_case(only="x11", xattrs=[key])
            row = report["results"][0]
            self.assertEqual(report["exit_code"], 4)
            self.assertEqual((row["status"], row["reason"]), ("blocked", "custom_acl"))
            self.assertEqual(row["completed"], [])
            self.assertIsNone(row["after"])
            self.assertEqual(writes, [])

            with patch("os.fstat", return_value=SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o1777)), \
                    patch("os.listxattr", return_value=[key]), \
                    self.assertRaisesRegex(p.Refusal, "custom_acl"):
                e._parent_trusted(3, "/tmp")

    def test_local_policy_and_parser_refusal_codes(self):
        conflicts = [
            ("d", X.path, ["0755", "root", "root"]),
            ("d", X.path, ["1777", "tom", "root"]),
            ("a+", "%T/.X11-unix", ["-", "-", "-", "-", "u:alice:rwx"]),
            ("z", X.path, ["1777", "root", "root"]),
            ("Z", "/tmp", ["-", "-", "-", "-"]),
            ("A", "/tmp", ["-", "-", "-", "-"]),
            ("R", "/tmp", ["-", "-", "-", "-"]),
            ("L", X.path, ["-", "-", "-", "-", "/run/x11"]),
            ("d", "/tmp/.*", ["1777", "root", "root"]),
        ]
        for bad in conflicts:
            with self.assertRaisesRegex(p.Refusal, "local_policy_conflict"):
                p._verify_entries(X.path, [ENTRY, bad])

        for entries in ([], [ENTRY, ENTRY], [("x", X.path, [])], [("X", X.path, [])]):
            with self.assertRaisesRegex(p.Refusal, "no_unique_policy"):
                p._verify_entries(X.path, entries)

        with self.assertRaisesRegex(p.Refusal, "config_ambiguous"):
            p._verify_entries(X.path, [("d", r"/tmp/\.X11-unix", ["1777", "root", "root"])])

        # Exercise real _entries(), _metadata_lines(), and verify_policy() against temp files
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            etc_d = base / "etc_tmpfiles.d"
            usr_d = base / "usr_tmpfiles.d"
            etc_d.mkdir()
            usr_d.mkdir()
            statoverride = base / "statoverride"
            fstab = base / "fstab"
            real_lstat = os.lstat
            real_fstat = os.fstat

            def trusted_stat(st):
                return SimpleNamespace(st_mode=st.st_mode & ~0o022, st_uid=0, st_gid=0)

            def patched_lstat(path, *args, **kwargs):
                st = real_lstat(path, *args, **kwargs)
                return trusted_stat(st) if str(path).startswith(str(base)) else st

            def patched_fstat(fd, *args, **kwargs):
                st = real_fstat(fd, *args, **kwargs)
                try:
                    target_path = os.readlink(f"/proc/self/fd/{fd}")
                except OSError:
                    return st
                return trusted_stat(st) if target_path.startswith(str(base)) else st

            with patch.object(p, "_CONFIG", (str(etc_d), str(usr_d))):
                # Masked vendor file yields no_unique_policy
                (usr_d / "x11.conf").write_text("D! /tmp/.X11-unix 1777 root root 10d\n", encoding="utf-8")
                (etc_d / "x11.conf").symlink_to("/dev/null")
                with patch("os.lstat", side_effect=patched_lstat), patch("os.fstat", side_effect=patched_fstat):
                    with self.assertRaisesRegex(p.Refusal, "no_unique_policy"):
                        p._verify_entries(X.path, p._entries())

                # Single-field malformed line yields config_ambiguous
                (etc_d / "x11.conf").unlink()
                (etc_d / "bad.conf").write_text("d\n", encoding="utf-8")
                with patch("os.lstat", side_effect=patched_lstat), patch("os.fstat", side_effect=patched_fstat):
                    with self.assertRaisesRegex(p.Refusal, "config_ambiguous"):
                        list(p._entries())

                # Invalid UTF-8 yields config_unreadable via verify_policy
                (etc_d / "bad.conf").write_bytes(b"\xff\xfe\n")
                with patch("os.lstat", side_effect=patched_lstat), patch("os.fstat", side_effect=patched_fstat):
                    with self.assertRaisesRegex(p.Refusal, "config_unreadable"):
                        p.verify_policy(X.path)

                # Unclosed quote yields ValueError -> config_unreadable via verify_policy
                (etc_d / "bad.conf").write_text('d "/tmp/.X11-unix 1777 root root -\n', encoding="utf-8")
                with patch("os.lstat", side_effect=patched_lstat), patch("os.fstat", side_effect=patched_fstat):
                    with self.assertRaisesRegex(p.Refusal, "config_unreadable"):
                        p.verify_policy(X.path)

                # Oversized .conf (> 1 MiB) yields config_too_large
                (etc_d / "bad.conf").write_bytes(b"#" * (1024 * 1024 + 1))
                with patch("os.lstat", side_effect=patched_lstat), patch("os.fstat", side_effect=patched_fstat):
                    with self.assertRaisesRegex(p.Refusal, "config_too_large"):
                        list(p._entries())

                # Non-root / group-writable directory or file yields config_untrusted
                (etc_d / "bad.conf").write_text("D! /tmp/.X11-unix 1777 root root -\n", encoding="utf-8")
                with patch("os.lstat", return_value=SimpleNamespace(st_mode=0o040775, st_uid=0)), \
                        self.assertRaisesRegex(p.Refusal, "config_untrusted"):
                    list(p._entries())
                with patch("os.lstat", side_effect=patched_lstat), \
                        patch("os.fstat", return_value=SimpleNamespace(st_mode=0o100644, st_uid=1000)):
                    with self.assertRaisesRegex(p.Refusal, "config_untrusted"):
                        list(p._entries())

                # Clean up bad.conf and check Ubuntu dpkg statoverride + /etc/fstab mount overrides
                (etc_d / "bad.conf").unlink()
                real_meta = p._metadata_lines

                def fake_meta(path):
                    if str(path) == "/var/lib/dpkg/statoverride":
                        return real_meta(statoverride)
                    if str(path) == "/etc/fstab":
                        return real_meta(fstab)
                    return real_meta(path)

                statoverride.write_text("root root 755 /tmp/.X11-unix\n", encoding="utf-8")
                fstab.write_text("", encoding="utf-8")
                with patch("os.lstat", side_effect=patched_lstat), \
                        patch("os.fstat", side_effect=patched_fstat), \
                        patch.object(p, "_metadata_lines", side_effect=fake_meta):
                    with self.assertRaisesRegex(p.Refusal, "dpkg_override"):
                        p.verify_policy(X.path)

                statoverride.write_text("", encoding="utf-8")
                for opt in ("mode=1777", "uid=0", "gid=0", "bind", "rbind"):
                    fstab.write_text(f"tmpfs /tmp/.X11-unix tmpfs {opt} 0 0\n", encoding="utf-8")
                    with patch("os.lstat", side_effect=patched_lstat), \
                            patch("os.fstat", side_effect=patched_fstat), \
                            patch.object(p, "_metadata_lines", side_effect=fake_meta):
                        with self.assertRaisesRegex(p.Refusal, "mount_override", msg=opt):
                            p.verify_policy(X.path)

        # Full run(apply=True) preserves zero writes for every refusal code
        for code in (
            "local_policy_conflict",
            "no_unique_policy",
            "config_ambiguous",
            "config_untrusted",
            "config_too_large",
            "config_unreadable",
            "dpkg_override",
            "mount_override",
        ):
            report, writes = self._run_matrix_case(only="x11", verify_policy_fn=p.Refusal(code))
            row = report["results"][0]
            self.assertEqual(report["exit_code"], 4, code)
            self.assertEqual((row["status"], row["reason"]), ("blocked", code))
            self.assertEqual(row["completed"], [])
            self.assertIsNone(row["after"])
            self.assertEqual(writes, [])

    def test_unprivileged_execution_refuses_writes(self):
        for rule_id in ("tmp", "vartmp", "x11", "ice", "xim", "font"):
            state = dict(uid=0, gid=0, mode="0777", inode=10, device=20, ctime_ns=1) if rule_id in ("tmp", "vartmp") else None
            report, writes = self._run_matrix_case(only=rule_id, state=state, euid=1000)
            row = report["results"][0]
            self.assertEqual(report["exit_code"], 3, rule_id)
            self.assertEqual((row["status"], row["reason"]), ("needs_root", "admin_required"))
            self.assertEqual(row["completed"], [])
            self.assertIsNone(row["after"])
            self.assertEqual(writes, [])

        # runtime: wrong XDG_RUNTIME_DIR -> skipped/no_local_session
        report, writes = self._run_matrix_case(
            only="runtime",
            euid=1000,
            state=dict(uid=1000, gid=1000, mode="0755", inode=10, device=20, ctime_ns=1),
            extra_env={"XDG_RUNTIME_DIR": "/run/user/9999"},
        )
        row = report["results"][0]
        self.assertEqual((row["status"], row["reason"]), ("skipped", "no_local_session"))
        self.assertEqual(row["completed"], [])
        self.assertIsNone(row["after"])
        self.assertEqual(writes, [])

        # runtime: foreign owner -> blocked/session_owner
        report, writes = self._run_matrix_case(
            only="runtime",
            euid=1000,
            state=dict(uid=1001, gid=1001, mode="0755", inode=10, device=20, ctime_ns=1),
            extra_env={"XDG_RUNTIME_DIR": "/run/user/1000"},
        )
        row = report["results"][0]
        self.assertEqual(report["exit_code"], 4)
        self.assertEqual((row["status"], row["reason"]), ("blocked", "session_owner"))
        self.assertEqual(row["completed"], [])
        self.assertIsNone(row["after"])
        self.assertEqual(writes, [])


if __name__ == "__main__":
    unittest.main()
