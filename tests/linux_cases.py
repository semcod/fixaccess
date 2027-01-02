"""Integration suite. Execute only through linux-integration.sh."""
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import unittest


def check_private_mounts():
    paths = {"/tmp", "/var", "/etc", "/usr/lib/tmpfiles.d", "/run", "/dev/shm", "/mnt"}
    if os.getuid() != 0 or os.readlink("/proc/self/ns/mnt") == os.environ.get("FIXACCESS_TEST_OUTER_MNT", ""):
        raise SystemExit("Private namespace required")
    if not os.environ.get("FIXACCESS_TEST_OUTER_USER") or os.readlink("/proc/self/ns/user") == os.environ["FIXACCESS_TEST_OUTER_USER"]:
        raise SystemExit("Private user namespace required")
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        if " - tmpfs fixaccess-test " in line:
            paths.discard(line.split()[4])
    if paths:
        raise SystemExit("No test fixture mounts, exiting")


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


X = Path("/tmp/.X11-unix")
ICE = Path("/tmp/.ICE-unix")
XIM = Path("/tmp/.XIM-unix")
FONT = Path("/tmp/.font-unix")
SOCKETS = [X, ICE, XIM, FONT]
LOCAL = Path("/etc/tmpfiles.d/x11.conf")
VENDOR = Path("/usr/lib/tmpfiles.d/x11.conf")
DPKG = Path("/var/lib/dpkg/statoverride")


class LinuxCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check_private_mounts()
        LOCAL.parent.mkdir()
        DPKG.parent.mkdir(parents=True)
        Path("/var/tmp").mkdir()
        for path in SOCKETS:
            path.mkdir()
        VENDOR.write_text("".join(f"D! {path} 1777 root root 10d\n" for path in SOCKETS)
                          + "r! /tmp/.X[0-9]*-lock\n")
        VENDOR.with_name("tmp.conf").write_text("q /tmp 1777 root root 10d\nq /var/tmp 1777 root root 30d\n")

    def setUp(self):
        for path in [*SOCKETS, Path("/tmp"), Path("/var/tmp"), Path("/dev/shm")]:
            path.chmod(0o1777)

    def invoke(self, *args, code=0):
        proc = subprocess.run([*COMMAND, "fix", "auto", "--json", *args],
                              capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(code, report["exit_code"])
        self.assertEqual(report["schema"], "semcod.fixaccess.report/v1")
        return report

    def test_auto_multiple_and_second_pass(self):
        for p in SOCKETS:
            p.chmod(0o755)
        Path("/var/tmp").chmod(0o755)
        summary = self.invoke("--dry-run", code=1)
        self.assertEqual(summary["counts"]["planned"], 5)
        self.assertTrue(all(mode(p) == 0o755 for p in SOCKETS))
        actual = self.invoke()
        self.assertEqual(actual["counts"]["repaired"], 5)
        self.assertEqual(mode("/var/tmp"), 0o1777)
        self.assertTrue(all(mode(p) == 0o1777 for p in SOCKETS))
        before = [p.stat().st_ctime_ns for p in SOCKETS]
        again = self.invoke()
        self.assertEqual(again["counts"], {"ok": 7, "skipped": 1})
        self.assertEqual([p.stat().st_ctime_ns for p in SOCKETS], before)

    def test_socket_inode_and_lock_preserved(self):
        X.chmod(0o777)
        lock = Path("/tmp/.X0-lock")
        lock.write_text("keep")
        self.addCleanup(lock.unlink)
        path = X / "X0"
        os.mknod(path, stat.S_IFSOCK | 0o660)
        self.addCleanup(path.unlink)
        before = path.stat()
        self.assertTrue(stat.S_ISSOCK(before.st_mode))
        self.invoke("--only", "x11")
        self.assertEqual(mode(X), 0o1777)
        self.assertEqual(path.stat(), before)
        self.assertEqual(lock.read_text(), "keep")

    def test_sticky_and_real_socket(self):
        X.chmod(0o777)
        lock = Path("/tmp/.X0-lock")
        lock.write_text("keep")
        path = X / "X0"
        self.addCleanup(lock.unlink)
        try:
            server = socket.socket(socket.AF_UNIX)
        except PermissionError:
            self.skipTest("AF_UNIX socket creation unavailable in this environment")
        with server as sock:
            sock.settimeout(3)
            sock.bind(str(path))
            self.addCleanup(path.unlink)
            sock.listen(1)
            initial = path.stat()
            self.assertEqual(self.invoke("--only", "x11")["counts"], {"repaired": 1})
            self.assertEqual(mode(X), 0o1777)
            self.assertEqual(initial, path.stat())
            self.assertEqual(lock.read_text(), "keep")
            with socket.socket(socket.AF_UNIX) as peer:
                peer.connect(str(path))
                endpoint, _ = sock.accept()
                endpoint.close()

    def test_tmp_then_x11(self):
        Path("/tmp").chmod(0o777)
        X.chmod(0o755)
        self.assertEqual(self.invoke("--only", "x11", code=4)["results"][0]["reason"], "unsafe_tmp")
        self.assertEqual(self.invoke("--dry-run", code=1)["counts"]["deferred"], 4)
        self.assertEqual(self.invoke()["counts"]["repaired"], 2)
        self.assertEqual(mode("/tmp"), 0o1777)
        self.assertEqual(mode(X), 0o1777)

    def test_only(self):
        X.chmod(0o755)
        ICE.chmod(0o755)
        self.invoke("--only", "x11")
        self.assertEqual(mode(X), 0o1777)
        self.assertEqual(mode(ICE), 0o755)

    def test_symlink(self):
        X.rmdir()
        X.symlink_to(ICE)
        self.addCleanup(X.mkdir)
        self.addCleanup(X.unlink)
        ICE.chmod(0o755)
        self.invoke("--only", "x11", code=4)
        self.assertEqual(mode(ICE), 0o755)

    def test_non_directory(self):
        X.rmdir()
        X.write_text("keep")
        self.addCleanup(X.mkdir)
        self.addCleanup(X.unlink)
        self.invoke("--only", "x11", code=4)
        self.assertEqual(X.read_text(), "keep")

    def test_unexpected_content(self):
        X.chmod(0o777)
        marker = X / "preserve"
        marker.write_text("keep")
        self.addCleanup(marker.unlink)
        self.invoke("--only", "x11", code=4)
        self.assertEqual(mode(X), 0o777)
        self.assertEqual(marker.read_text(), "keep")

    def test_bind_mount(self):
        ICE.chmod(0o755)
        subprocess.run(["mount", "--bind", str(ICE), str(X)], check=True)
        self.addCleanup(subprocess.run, ["umount", str(X)], check=True)
        self.assertEqual(self.invoke("--only", "x11", code=4)["results"][0]["reason"], "separate_mount")
        self.assertEqual(mode(ICE), 0o755)

    def test_dpkg(self):
        X.chmod(0o755)
        DPKG.write_text(f"root root 755 {X}\n")
        self.addCleanup(DPKG.unlink)
        self.assertEqual(self.invoke("--only", "x11", code=4)["results"][0]["reason"], "dpkg_override")
        self.assertEqual(mode(X), 0o755)

    def test_local_policy(self):
        X.chmod(0o755)
        LOCAL.write_text(f"d {X} 0755 root root -\n")
        self.addCleanup(LOCAL.unlink)
        self.assertEqual(self.invoke("--only", "x11", code=4)["results"][0]["reason"], "local_policy_conflict")
        self.assertEqual(mode(X), 0o755)

    def test_mask(self):
        X.chmod(0o755)
        LOCAL.symlink_to("/dev/null")
        self.addCleanup(LOCAL.unlink)
        self.assertEqual(self.invoke("--only", "x11", code=4)["results"][0]["reason"], "no_unique_policy")

    def test_shm(self):
        Path("/dev/shm").chmod(0o777)
        self.invoke("--only", "shm", code=4)
        self.assertEqual(mode("/dev/shm"), 0o777)

    def test_missing_optional(self):
        X.rmdir()
        self.addCleanup(X.mkdir)
        result = self.invoke("--only", "x11")
        self.assertEqual(result["counts"], {"skipped": 1})
        self.assertFalse(X.exists())

    def test_wslg_marker_blocks_without_writes(self):
        X.chmod(0o755)
        before_ctime = X.stat().st_ctime_ns
        wslg = Path("/mnt/wslg")
        wslg.mkdir()
        self.addCleanup(wslg.rmdir)
        row = self.invoke("--only", "x11", code=4)["results"][0]
        self.assertEqual((row["status"], row["reason"]), ("blocked", "non_host"))
        self.assertEqual(row["completed"], [])
        self.assertIsNone(row["after"])
        self.assertEqual(mode(X), 0o755)
        self.assertEqual(X.stat().st_ctime_ns, before_ctime)

    def test_container_markers_block_without_writes(self):
        for marker in (Path("/run/.containerenv"), Path("/run/systemd/container")):
            X.chmod(0o755)
            before_ctime = X.stat().st_ctime_ns
            marker.parent.mkdir(parents=True, exist_ok=True)
            marker.write_text("", encoding="utf-8")
            try:
                row = self.invoke("--only", "x11", code=4)["results"][0]
                self.assertEqual((row["status"], row["reason"]), ("blocked", "non_host"), str(marker))
                self.assertEqual(row["completed"], [])
                self.assertIsNone(row["after"])
                self.assertEqual(mode(X), 0o755)
                self.assertEqual(X.stat().st_ctime_ns, before_ctime)
            finally:
                marker.unlink(missing_ok=True)

    def test_fstab_mount_override_blocks_without_writes(self):
        fstab = Path("/etc/fstab")
        self.addCleanup(lambda: fstab.unlink(missing_ok=True))
        for opt in ("bind", "mode=1777"):
            X.chmod(0o755)
            before_ctime = X.stat().st_ctime_ns
            fstab.write_text(f"tmpfs {X} tmpfs {opt} 0 0\n", encoding="utf-8")
            row = self.invoke("--only", "x11", code=4)["results"][0]
            self.assertEqual((row["status"], row["reason"]), ("blocked", "mount_override"), opt)
            self.assertEqual(row["completed"], [])
            self.assertIsNone(row["after"])
            self.assertEqual(mode(X), 0o755)
            self.assertEqual(X.stat().st_ctime_ns, before_ctime)

    def test_unsupported_local_parser_directives_block_without_writes(self):
        override = Path("/etc/tmpfiles.d/zz-override.conf")
        self.addCleanup(lambda: override.unlink(missing_ok=True))
        cases = (
            ("a+ %T/.X11-unix - - - - u:1000:rwx\n", "local_policy_conflict"),
            ("Z /tmp - - - -\n", "local_policy_conflict"),
            (r"d /tmp/\.X11-unix 1777 root root -" + "\n", "config_ambiguous"),
            ("d\n", "config_ambiguous"),
        )
        for content, expected_reason in cases:
            X.chmod(0o755)
            before_ctime = X.stat().st_ctime_ns
            override.write_text(content, encoding="utf-8")
            row = self.invoke("--only", "x11", code=4)["results"][0]
            self.assertEqual((row["status"], row["reason"]), ("blocked", expected_reason), content)
            self.assertEqual(row["completed"], [])
            self.assertIsNone(row["after"])
            self.assertEqual(mode(X), 0o755)
            self.assertEqual(X.stat().st_ctime_ns, before_ctime)

    def test_fedora_btrfs_subvolume_tmpfiles_syntax(self):
        original = VENDOR.read_text(encoding="utf-8")
        self.addCleanup(VENDOR.write_text, original, encoding="utf-8")
        VENDOR.write_text("Q! /tmp/.X11-unix 1777 root root 10d\n", encoding="utf-8")
        X.chmod(0o755)
        result = self.invoke("--only", "x11", code=0)
        self.assertEqual(result["counts"], {"repaired": 1})
        self.assertEqual(mode(X), 0o1777)

    def test_container_style_bind_mount_on_vartmp_blocks_without_writes(self):
        vartmp = Path("/var/tmp")
        ICE.chmod(0o755)
        subprocess.run(["mount", "--bind", str(ICE), str(vartmp)], check=True)
        self.addCleanup(subprocess.run, ["umount", str(vartmp)], check=True)
        before_ctime = vartmp.stat().st_ctime_ns
        row = self.invoke("--only", "vartmp", code=4)["results"][0]
        self.assertEqual((row["status"], row["reason"]), ("blocked", "separate_mount"))
        self.assertEqual(row["completed"], [])
        self.assertIsNone(row["after"])
        self.assertEqual(mode(vartmp), 0o755)
        self.assertEqual(vartmp.stat().st_ctime_ns, before_ctime)


if __name__ == "__main__":
    COMMAND = [sys.executable, "-B", "-m", "fixos.cli"] if os.getenv("FIXACCESS_TEST_NATIVE") == "1" else ["./bin/fixos"]
    unittest.main(verbosity=2)
