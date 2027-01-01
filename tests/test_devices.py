"""Unit tests for FA-17 observation-only USB and printer device diagnostics."""
import errno
import stat
from types import SimpleNamespace
import unittest

from fixaccess.devices import SCHEMA, inspect_device, inspect_devices


def _dev_stat(mode=stat.S_IFCHR | 0o660, uid=0, gid=7):
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)


class TestDevices(unittest.TestCase):
    def test_distinct_codes_for_disconnected_busy_and_denied(self):
        def fake_stat(p):
            p = str(p)
            if p == "/dev/missing":
                raise FileNotFoundError(p)
            if p == "/dev/denied":
                raise PermissionError(errno.EACCES, "Permission denied")
            return _dev_stat()

        def fake_open(p):
            if str(p) == "/dev/busy":
                raise OSError(errno.EBUSY, "Device or resource busy")
            if str(p) == "/dev/open-denied":
                raise OSError(errno.EPERM, "Operation not permitted")

        res = inspect_devices(
            [
                {"id": "usb-1", "path": "/dev/missing", "kind": "usb"},
                {"id": "lp-1", "path": "/dev/busy", "kind": "printer"},
                {"id": "lp-2", "path": "/dev/denied", "kind": "printer"},
                {"id": "usb-2", "path": "/dev/open-denied", "kind": "usb"},
                {"id": "usb-3", "path": "/dev/ok", "kind": "usb"},
            ],
            stat_fn=fake_stat,
            open_check=fake_open,
        )
        self.assertEqual(res["schema"], SCHEMA)
        self.assertFalse(res["permissions_modified"])
        self.assertFalse(res["sockets_modified"])
        self.assertFalse(res["groups_modified"])
        self.assertFalse(res["spool_modified"])
        self.assertFalse(res["writes_performed"])

        by_id = {r["id"]: r for r in res["results"]}
        self.assertEqual(by_id["usb-1"]["code"], "device_disconnected")
        self.assertEqual(by_id["lp-1"]["code"], "device_busy")
        self.assertEqual(by_id["lp-2"]["code"], "device_permission_denied")
        self.assertEqual(by_id["usb-2"]["code"], "device_permission_denied")
        self.assertEqual(by_id["usb-3"]["code"], "accessible")
        self.assertNotEqual(by_id["usb-1"]["recommendation"], by_id["lp-1"]["recommendation"])
        self.assertNotEqual(by_id["lp-1"]["recommendation"], by_id["lp-2"]["recommendation"])

    def test_enodev_maps_to_disconnected(self):
        def boom(p):
            raise OSError(errno.ENODEV, "No such device")

        row = inspect_device("usb-gone", "/dev/bus/usb/001/099", stat_fn=boom)
        self.assertEqual(row["status"], "disconnected")
        self.assertEqual(row["code"], "device_disconnected")


if __name__ == "__main__":
    unittest.main()
