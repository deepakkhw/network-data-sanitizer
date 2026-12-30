"""Step 2 tests: CLI export blocking, file decoding and receipt safety (invented data only)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import cli
from sanitizer import build_audit_receipt, sanitize_bundle

CLEAN = "hostname PLUM-R1\nenable secret 0 ZqCliSecret-1\ninterface Gi0/1\n ip address 10.20.30.1 255.255.255.0\n"
# No rule recognises lines 2 and 3, so the leak check must stop them
FLAGGED = "hostname PLUM-R1\ncustom_auth password ZqUnknown-2\nother_auth password ZqUnknown-3\n"


class _CliCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.out = self.dir / "out"
        self.receipt = self.dir / "receipt.json"

    def write(self, name: str, data) -> Path:
        path = self.dir / name
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path

    def run_cli(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(["sanitize", *map(str, args)])
        return code, stdout.getvalue(), stderr.getvalue()


class TestExportBlocking(_CliCase):
    def test_failed_leak_check_prints_and_writes_nothing(self) -> None:
        src = self.write("plum-router.cfg", FLAGGED)
        code, out, err = self.run_cli(src)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("file_1:2", err)
        self.assertNotIn("Zq", err)

        code, out, _ = self.run_cli(src, "--out-dir", self.out, "--receipt", self.receipt)
        self.assertEqual((code, out), (2, ""))
        self.assertFalse(self.out.exists())
        # The receipt has no real values, so the failed attempt is still recorded
        self.assertFalse(json.loads(self.receipt.read_text(encoding="utf-8"))["leak_check"]["passed"])

    def test_one_flagged_file_blocks_the_whole_bundle(self) -> None:
        code, out, _ = self.run_cli(self.write("a.cfg", CLEAN), self.write("b.cfg", FLAGGED))
        self.assertEqual((code, out), (2, ""))

    def test_every_flagged_line_needs_its_own_override(self) -> None:
        src = self.write("a.cfg", FLAGGED)
        code, out, err = self.run_cli(src, "--override", "file_1:2")
        self.assertEqual((code, out), (2, ""))
        self.assertNotIn("file_1:2 [", err)
        self.assertIn("file_1:3 [", err)

        code, out, _ = self.run_cli(src, "--override", "file_1:2", "--override", "file_1:3", "--receipt", self.receipt)
        self.assertEqual(code, 0)
        self.assertIn("custom_auth", out)
        receipt = json.loads(self.receipt.read_text(encoding="utf-8"))
        self.assertFalse(receipt["leak_check"]["passed"])
        self.assertEqual({(o["file_label"], o["line_number"]) for o in receipt["overrides"]}, {("file_1", 2), ("file_1", 3)})

    def test_override_of_an_unflagged_line_is_not_recorded(self) -> None:
        code, _, err = self.run_cli(self.write("a.cfg", CLEAN), "--override", "file_1:1", "--receipt", self.receipt)
        self.assertEqual(code, 0)
        self.assertIn("file_1:1 ignored", err)
        self.assertEqual(json.loads(self.receipt.read_text(encoding="utf-8"))["overrides"], [])

    def test_malformed_override_is_rejected(self) -> None:
        with self.assertRaises(SystemExit):
            self.run_cli(self.write("a.cfg", CLEAN), "--override", "plum-router.cfg")


class TestFileReading(_CliCase):
    def test_every_common_windows_encoding_is_sanitized(self) -> None:
        text = CLEAN.replace("\n", "\r\n")
        for encoding in ("utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32"):
            with self.subTest(encoding):
                code, out, _ = self.run_cli(self.write("a.cfg", text.encode(encoding)))
                self.assertEqual(code, 0)
                self.assertIn("hostname NODE_001", out)
                self.assertIn("enable secret 0 <SECRET_REMOVED_001>", out)
                for value in ("PLUM", "Zq", "10.20.30.1", "\x00"):
                    self.assertNotIn(value, out)

    def test_legacy_code_page_keeps_its_characters(self) -> None:
        code, out, _ = self.run_cli(self.write("a.cfg", "hostname PLUM-R1\nfoo caf\u00e9\n".encode("cp1252")))
        self.assertEqual(code, 0)
        self.assertIn("caf\u00e9", out)

    def test_binary_and_missing_files_are_errors(self) -> None:
        code, out, err = self.run_cli(self.write("a.bin", bytes(range(256)) * 4))
        self.assertEqual((code, out), (1, ""))
        self.assertIn("not a text file", err)
        self.assertEqual(self.run_cli(self.dir / "missing.cfg")[0], 1)

    def test_inputs_are_never_overwritten(self) -> None:
        src = self.write("file_1.txt", CLEAN)
        self.assertEqual(self.run_cli(src, "--out-dir", self.dir)[0], 1)
        self.assertEqual(self.run_cli(src, "--receipt", src)[0], 1)
        self.assertEqual(src.read_text(encoding="utf-8"), CLEAN)

    def test_receipt_hash_matches_the_file_on_disk(self) -> None:
        data = CLEAN.replace("\n", "\r\n").encode("utf-16")
        self.run_cli(self.write("a.cfg", data), "--receipt", self.receipt)
        receipt = json.loads(self.receipt.read_text(encoding="utf-8"))
        self.assertEqual(receipt["inputs"][0]["sha256"], hashlib.sha256(data).hexdigest())


class TestReceipt(unittest.TestCase):
    def test_free_text_in_overrides_never_reaches_the_receipt(self) -> None:
        res = sanitize_bundle([("plum-router.cfg", FLAGGED)])
        receipt = build_audit_receipt(res, overrides=[
            {"file_label": "plum-other.cfg", "line_number": 2, "finding_type": "ZqUnknown-2"},
            {"file_label": "plum-router.cfg", "line_number": 2, "finding_type": "password_keyword"},
            {"file_label": "file_1", "line_number": "10.20.30.1", "finding_type": None},
            {"file_label": "file_1", "line_number": 1020301},
            "plum note",
        ])
        raw = json.dumps(receipt)
        for value in ("plum", "Zq", "10.20.30.1", "1020301"):
            self.assertNotIn(value, raw)
        self.assertEqual(
            [(o["file_label"], o["line_number"], o["finding_type"]) for o in receipt["overrides"]],
            [("unknown_file", 0, "manual_override"), ("file_1", 2, "password_keyword"),
             ("file_1", 0, "manual_override"), ("file_1", 0, "manual_override")],
        )


if __name__ == "__main__":
    unittest.main()
