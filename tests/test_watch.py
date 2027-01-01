"""Unit tests for FA-19 opt-in drift watcher with deduplication."""
import json
from pathlib import Path
import tempfile
import unittest

from fixaccess.watch import SCHEMA, watch_once


def _healthy():
    return {
        "schema": "semcod.fixaccess.report/v1",
        "results": [{"id": "x11", "path": "/tmp/.X11-unix", "status": "ok", "reason": "metadata_match"}],
    }


def _drifted(path="/home/alice/.config", uid=1000, inode=55):
    return {
        "schema": "semcod.fixaccess.report/v1",
        "results": [{
            "id": "x11",
            "path": path,
            "status": "planned",
            "reason": "dry_run",
            "before": {"uid": uid, "gid": uid, "mode": "0755", "device": 1, "inode": inode},
        }],
    }


class TestWatch(unittest.TestCase):
    def test_disabled_by_default_and_healthy_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "watch-state.json"
            off = watch_once(_drifted(), state_path=state)
            self.assertEqual(off["schema"], SCHEMA)
            self.assertFalse(off["enabled"])
            self.assertFalse(off["writes_performed"])
            self.assertFalse(off["auto_repair"])
            self.assertFalse(state.exists())

            for _ in range(3):
                ok = watch_once(_healthy(), enabled=True, state_path=state)
                self.assertEqual(ok["status"], "healthy")
                self.assertFalse(ok["writes_performed"])
                self.assertFalse(ok["notified"])
                self.assertFalse(state.exists())

    def test_deduplicates_redacted_notification_without_repair(self):
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "watch-state.json"
            first = watch_once(
                _drifted(),
                enabled=True,
                state_path=state,
                boot_id="boot-1",
                notify=lambda s, b: (calls.append((s, b)), True)[1],
            )
            self.assertTrue(first["notified"])
            self.assertFalse(first["deduplicated"])
            self.assertFalse(first["auto_repair"])
            self.assertEqual((state.stat().st_mode & 0o777), 0o600)
            self.assertNotIn("alice", json.dumps(calls))
            self.assertIn("<HOME>/.config", calls[0][1])

            second = watch_once(
                _drifted(),
                enabled=True,
                state_path=state,
                boot_id="boot-1",
                notify=lambda s, b: (calls.append((s, b)), True)[1],
            )
            self.assertFalse(second["notified"])
            self.assertTrue(second["deduplicated"])
            self.assertFalse(second["writes_performed"])
            self.assertEqual(len(calls), 1)

            # A new boot produces a new notification fingerprint.
            third = watch_once(
                _drifted(),
                enabled=True,
                state_path=state,
                boot_id="boot-2",
                notify=lambda s, b: (calls.append((s, b)), True)[1],
            )
            self.assertTrue(third["notified"])
            self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
