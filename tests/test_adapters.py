"""Unit tests for FA-18 read-only report adapters."""
import json
import unittest

from fixaccess.adapters import TARGETS, adapt_all, adapt_report


def _sample_report():
    return {
        "schema": "semcod.fixaccess.report/v1",
        "version": "0.2.0",
        "utc": "2027-01-01T12:00:00+00:00",
        "results": [
            {
                "id": "x11",
                "path": "/tmp/.X11-unix",
                "status": "planned",
                "reason": "dry_run",
                "plan": ["chown", "sudo rm -rf /"],
                "fix_command": "chown root:root /tmp/.X11-unix",
            },
            {
                "id": "home",
                "path": "/home/alice/.config",
                "status": "ok",
                "reason": "metadata_match",
                "plan": [],
            },
        ],
    }


class TestAdapters(unittest.TestCase):
    def test_all_targets_emit_correlated_non_executable_payloads(self):
        bundle = adapt_all(_sample_report(), correlation_id="corr-123")
        self.assertEqual(set(bundle.keys()), set(TARGETS))
        for target, doc in bundle.items():
            self.assertEqual(doc["correlation_id"], "corr-123")
            self.assertFalse(doc["implicit_writes_allowed"])
            self.assertFalse(doc["grants_authority"])
            self.assertFalse(doc["executable"])
            raw = json.dumps(doc)
            self.assertNotIn("fix_command", raw)
            self.assertNotIn("sudo rm", raw)
            self.assertNotIn("alice", raw)
            self.assertIn("<HOME>/.config", raw)
            self.assertEqual(doc["plan"][0]["proposed_steps"], ["chown"])
            self.assertTrue(doc["plan"][0]["requires_explicit_apply"])

    def test_unknown_target_and_invalid_report_rejected(self):
        with self.assertRaises(ValueError):
            adapt_report(_sample_report(), "shell")
        with self.assertRaises(ValueError):
            adapt_report({}, "hostguard")


if __name__ == "__main__":
    unittest.main()
