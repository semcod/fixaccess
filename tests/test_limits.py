"""Read-only unit tests for FA-16 shm/disk/inode/logind/tmpfiles limit checks."""
import os
from types import SimpleNamespace
import unittest

from fixaccess.limits import SCHEMA, audit_limits


def _vfs(*, blocks=1000, bavail=500, files=1000, favail=500, flag=0, frsize=4096):
    return SimpleNamespace(
        f_bsize=frsize, f_frsize=frsize,
        f_blocks=blocks, f_bavail=bavail,
        f_files=files, f_favail=favail,
        f_flag=flag,
    )


class TestLimits(unittest.TestCase):
    def test_never_recommends_chmod_for_capacity_inodes_or_ro(self):
        cases = {
            "/dev/shm": _vfs(blocks=100, bavail=0),
            "/tmp": _vfs(files=100, favail=0),
            "/var/tmp": _vfs(flag=getattr(os, "ST_RDONLY", 1)),
            "/": _vfs(blocks=100, bavail=80, files=100, favail=80),
        }
        res = audit_limits(targets=list(cases), statvfs_fn=lambda p: cases[p])
        self.assertEqual(res["schema"], SCHEMA)
        self.assertFalse(res["chmod_recommended"])
        self.assertFalse(res["remount_performed"])
        self.assertFalse(res["restart_performed"])
        self.assertFalse(res["cleanup_performed"])
        self.assertFalse(res["writes_performed"])
        by_path = {r["path"]: r for r in res["results"]}
        self.assertIn("disk_full", by_path["/dev/shm"]["codes"])
        self.assertEqual(by_path["/dev/shm"]["recommendation"], "inspect_disk_usage")
        self.assertIn("inodes_full", by_path["/tmp"]["codes"])
        self.assertEqual(by_path["/tmp"]["recommendation"], "inspect_inode_usage")
        self.assertIn("read_only_mount", by_path["/var/tmp"]["codes"])
        self.assertEqual(by_path["/var/tmp"]["recommendation"], "inspect_mount_options")
        self.assertEqual(by_path["/"]["status"], "ok")
        self.assertTrue(all(r["chmod_recommended"] is False for r in res["results"]))

    def test_reports_absent_evidence_and_conflicts_explicitly(self):
        absent = audit_limits(targets=["/tmp"], statvfs_fn=lambda p: _vfs())
        self.assertEqual(absent["tmpfiles"]["evidence_status"], "absent")
        self.assertEqual(absent["logind"]["evidence_status"], "absent")

        inspected = audit_limits(
            targets=["/tmp"],
            statvfs_fn=lambda p: _vfs(),
            tmpfiles_entries=[
                {"source": "local.conf", "path": "/tmp/.X11-unix", "user": "alice", "mode": "0755"},
                {"source": "x11.conf", "path": "/tmp/.X11-unix", "user": "root", "mode": "1777"},
            ],
            logind_info={"sessions": 8192, "sessions_max": 8192, "runtime_dir_used_pct": 95.0},
        )
        self.assertEqual(inspected["tmpfiles"]["evidence_status"], "inspected")
        self.assertEqual(len(inspected["tmpfiles"]["conflicts"]), 1)
        self.assertEqual(inspected["tmpfiles"]["conflicts"][0]["source"], "local.conf")
        self.assertEqual(
            [f["code"] for f in inspected["logind"]["findings"]],
            ["logind_sessions_exhausted", "runtime_dir_pressure"],
        )

    def test_unavailable_path_does_not_crash(self):
        def boom(p):
            raise OSError(13, "Permission denied")

        res = audit_limits(targets=["/tmp"], statvfs_fn=boom)
        self.assertEqual(res["results"][0]["status"], "unavailable")
        self.assertFalse(res["results"][0]["chmod_recommended"])


if __name__ == "__main__":
    unittest.main()
