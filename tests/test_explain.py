"""Tests for read-only FA-13 fixaccess explain (PL/EN/DE, privacy, ambiguity, zero writes)."""
import contextlib
import hashlib
import io
import json
import unittest
from pathlib import Path
import tempfile

from fixaccess import cli, explain_log
from fixaccess.explain import MAX_LOG_BYTES, read_log_file


class TestExplain(unittest.TestCase):
    def test_en_pl_de_conditions_and_components(self):
        cases = [
            (
                "mutter: /tmp/.X11-unix not owned by root (EACCES)",
                ["mutter", "xwayland"],
                ["EACCES"],
                "fixos fix auto --dry-run",
                0,
                False,
            ),
            (
                "apt-get: Brak miejsca na urządzeniu /var/cache/apt (ENOSPC)",
                ["apt"],
                ["ENOSPC"],
                None,
                0,
                True,
            ),
            (
                "gdm-greeter: XDG_RUNTIME_DIR Kontingent überschritten (EDQUOT)",
                ["gdm", "xdg"],
                ["EDQUOT"],
                None,
                0,
                True,
            ),
            (
                "apt: Schreibgeschütztes Dateisystem beim Schreiben",
                ["apt"],
                ["EROFS"],
                None,
                0,
                True,
            ),
            (
                'kernel: audit: apparmor="DENIED" operation="open" name="/run/user/1000/bus"',
                ["xdg"],
                ["POLICY_DENIAL"],
                None,
                0,
                False,
            ),
            (
                "systemd[1]: swap.target: Found ordering cycle on zram.service/start",
                ["systemd"],
                ["BOOT_CYCLE"],
                "fixos fix auto --only boot --dry-run",
                0,
                False,
            ),
        ]
        for text, comps, conds, rec, code, never_chmod in cases:
            with self.subTest(conds=conds):
                rep = explain_log(text)
                self.assertEqual(rep["schema"], "semcod.fixaccess.explain/v1")
                self.assertTrue(rep["read_only"])
                self.assertFalse(rep["triggers_repair"])
                self.assertEqual(rep["actions_executed"], [])
                self.assertEqual(rep["status"], "classified")
                self.assertFalse(rep["ambiguous"])
                self.assertEqual(rep["exit_code"], code)
                self.assertEqual(rep["conditions"], conds)
                for comp in comps:
                    self.assertIn(comp, rep["components"])
                self.assertEqual(rep["recommended_check"], rec)
                self.assertEqual(rep["signals"][0]["never_chmod"], never_chmod)
                self.assertEqual(rep["redacted_input_sha256"], hashlib.sha256(text.encode()).hexdigest())

    def test_ambiguous_and_unknown_never_trigger_actions(self):
        amb = explain_log("mutter: Permission denied\napt: No space left on device\n")
        self.assertEqual(amb["status"], "ambiguous")
        self.assertTrue(amb["ambiguous"])
        self.assertEqual(amb["exit_code"], 1)
        self.assertIsNone(amb["recommended_check"])
        self.assertEqual(set(amb["conditions"]), {"ENOSPC", "EACCES"})
        self.assertFalse(amb["triggers_repair"])

        unk = explain_log("completely unrelated startup info line\n")
        self.assertEqual(unk["status"], "unknown")
        self.assertTrue(unk["ambiguous"])
        self.assertEqual(unk["exit_code"], 1)
        self.assertEqual(unk["conditions"], [])
        self.assertIsNone(unk["recommended_check"])

    def test_never_echoes_private_log_text(self):
        secret = "alice-private-session-token-98765"
        rep = explain_log(f"XWayland: Permission denied for /home/alice/{secret}")
        rendered = json.dumps(rep, ensure_ascii=False)
        self.assertNotIn(secret, rendered)
        self.assertNotIn("alice", rendered)

    def test_read_log_file_refuses_symlinks_and_oversize(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "sample.log"
            real.write_text("mutter: EACCES\n", encoding="utf-8")
            link = root / "link.log"
            link.symlink_to(real)
            with self.assertRaises(ValueError):
                read_log_file(link)
            big = root / "big.log"
            big.write_bytes(b"a" * (MAX_LOG_BYTES + 1))
            with self.assertRaises(ValueError):
                read_log_file(big)
            self.assertEqual(read_log_file(real), b"mutter: EACCES\n")

    def test_cli_explain_json_and_flag_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "inc.log"
            log.write_text("gdm: Brak dostępu do /tmp/.X11-unix\n", encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["explain", "--file", str(log), "--json"])
            self.assertEqual(rc, 0)
            rep = json.loads(buf.getvalue())
            self.assertEqual(rep["conditions"], ["EACCES"])
            self.assertIn("gdm", rep["components"])
            self.assertIn("xwayland", rep["components"])

            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stop:
                cli.main(["explain", "--only", "x11"])
            self.assertEqual(stop.exception.code, 2)

            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stop:
                cli.main(["check", "--file", str(log)])
            self.assertEqual(stop.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
