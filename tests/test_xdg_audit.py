"""Read-only unit tests for FA-15 XDG and session auth metadata audit."""
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest

from fixaccess.xdg_audit import SCHEMA, audit_xdg_paths, redact_path


def _stat(mode, uid=1000, gid=1000):
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)


class TestXdgAudit(unittest.TestCase):
    def test_local_account_healthy_and_redacted(self):
        def fake_stat(p):
            p = str(p)
            if p.endswith("authority"):
                return _stat(stat.S_IFREG | 0o600)
            return _stat(stat.S_IFDIR | 0o700)

        res = audit_xdg_paths(
            home="/home/alice",
            env={"HOME": "/home/alice", "XDG_RUNTIME_DIR": "/run/user/1000"},
            uid=1000,
            stat_fn=fake_stat,
            mount_fn=lambda p: "ext4",
            xattr_fn=lambda p, follow_symlinks=False: [],
        )
        self.assertEqual(res["schema"], SCHEMA)
        self.assertEqual(res["attention_count"], 0)
        self.assertFalse(res["contents_read"])
        self.assertFalse(res["writes_performed"])
        self.assertFalse(res["recursive_chown_recommended"])
        self.assertNotIn("alice", str(res))
        self.assertEqual(redact_path("/Users/bob/.config"), "<HOME>/.config")

    def test_classifies_foreign_owner_nfs_acl_symlink_and_permissive_auth(self):
        cases = {
            "/home/alice/.config": _stat(stat.S_IFDIR | 0o700, uid=0),
            "/home/alice/.cache": _stat(stat.S_IFDIR | 0o777, uid=1000),
            "/home/alice/.local/state": _stat(stat.S_IFLNK | 0o777, uid=1000),
            "/custom/data": _stat(stat.S_IFDIR | 0o700, uid=1000),
            "/home/alice/.Xauthority": _stat(stat.S_IFREG | 0o644, uid=1000),
        }
        mounts = {"/custom/data": "nfs4"}
        acls = {"/home/alice/.cache": ["system.posix_acl_access"]}

        def fake_stat(p):
            if str(p) not in cases:
                raise FileNotFoundError(str(p))
            return cases[str(p)]

        res = audit_xdg_paths(
            home="/home/alice",
            env={"HOME": "/home/alice", "XDG_DATA_HOME": "/custom/data"},
            uid=1000,
            stat_fn=fake_stat,
            mount_fn=lambda p: mounts.get(str(p), "ext4"),
            xattr_fn=lambda p, follow_symlinks=False: acls.get(str(p), []),
        )
        by_label = {r["label"]: r for r in res["results"]}
        self.assertIn("foreign_owner", by_label["xdg_config"]["flags"])
        self.assertFalse(by_label["xdg_config"]["recursive_chown_recommended"])
        self.assertIn("acl_present", by_label["xdg_cache"]["flags"])
        self.assertIn("group_or_world_writable", by_label["xdg_cache"]["flags"])
        self.assertIn("symlink", by_label["xdg_state"]["flags"])
        self.assertTrue(by_label["xdg_data"]["custom_xdg"])
        self.assertIn("nfs_or_network_fs", by_label["xdg_data"]["flags"])
        self.assertIn("auth_too_permissive", by_label["auth_xauthority"]["flags"])
        self.assertEqual(by_label["auth_iceauthority"]["status"], "missing")

    def test_custom_explicit_paths_only(self):
        res = audit_xdg_paths(
            paths=[("shared", Path("/srv/shared"))],
            uid=1000,
            stat_fn=lambda p: _stat(stat.S_IFDIR | 0o1777, uid=0),
            mount_fn=lambda p: "ext4",
            xattr_fn=lambda p, follow_symlinks=False: [],
        )
        self.assertEqual(len(res["results"]), 1)
        row = res["results"][0]
        self.assertIn("foreign_owner", row["flags"])
        # Sticky bit avoids group_or_world_writable flag on shared sticky dirs.
        self.assertNotIn("group_or_world_writable", row["flags"])


if __name__ == "__main__":
    unittest.main()
