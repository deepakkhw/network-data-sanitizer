"""Unit tests for Step 2 (audit receipt, cli.py, and FastAPI app.py)."""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import app as app_module
import cli as cli_module
from sanitizer import TOOL_VERSION, build_audit_receipt, sanitize_bundle

_CISCO_INVENTED = """hostname SECRET-CORE-01
ip domain-name internal-bank.example
enable secret 0 TopSecretPass!99
interface GigabitEthernet0/0
 ip address 10.50.60.1 255.255.255.0
snmp-server community SecretComm99 RO
"""

_HAS_FASTAPI_TESTCLIENT = bool(
    importlib.util.find_spec("fastapi") and importlib.util.find_spec("httpx")
)


class TestAuditReceipt(unittest.TestCase):
    def test_receipt_contains_no_real_values_secrets_or_filenames(self) -> None:
        res = sanitize_bundle([("bank-core-router.cfg", _CISCO_INVENTED)])
        receipt = build_audit_receipt(
            res,
            overrides=[
                {
                    "file_label": "bank-core-router.cfg",
                    "line_number": 3,
                    "finding_type": "manual_override",
                }
            ],
        )
        raw_json = json.dumps(receipt)

        # Required metadata
        self.assertEqual(receipt["tool_version"], TOOL_VERSION)
        self.assertFalse(receipt["outbound_network_calls"])
        self.assertEqual(receipt["inputs"][0]["file_label"], "file_1")
        self.assertEqual(len(receipt["inputs"][0]["sha256"]), 64)
        self.assertIn("changed_line_numbers", receipt)
        self.assertIn("counts_by_type", receipt)
        self.assertIn("leak_check", receipt)
        self.assertEqual(receipt["overrides"][0]["file_label"], "file_1")

        # Must NEVER contain real values, secrets, or original filename
        for forbidden in [
            "bank-core-router.cfg",
            "SECRET-CORE-01",
            "internal-bank.example",
            "TopSecretPass!99",
            "SecretComm99",
            "10.50.60.1",
        ]:
            self.assertNotIn(forbidden, raw_json, f"Receipt leaked: {forbidden}")


class TestHeaderValidation(unittest.TestCase):
    def test_allowed_and_rejected_hosts_and_origins(self) -> None:
        self.assertTrue(app_module.is_allowed_host("127.0.0.1:8000"))
        self.assertTrue(app_module.is_allowed_host("localhost:8000"))
        self.assertTrue(app_module.is_allowed_host("127.0.0.1"))
        self.assertFalse(app_module.is_allowed_host("evil.example"))
        self.assertFalse(app_module.is_allowed_host("10.0.0.5:8000"))
        self.assertFalse(app_module.is_allowed_host("testserver"))
        self.assertFalse(app_module.is_allowed_host(None))

        self.assertTrue(app_module.is_allowed_origin(None))
        self.assertTrue(app_module.is_allowed_origin("http://127.0.0.1:8000"))
        self.assertTrue(app_module.is_allowed_origin("http://localhost:8000"))
        self.assertFalse(app_module.is_allowed_origin("https://attacker.example"))


class TestLocalSessionStore(unittest.TestCase):
    def test_sanitize_rehydrate_audit_wipe_lifecycle(self) -> None:
        local_store = app_module.LocalSessionStore()
        san = local_store.sanitize(
            {
                "files": [{"label": "real-secret-name.cfg", "content": _CISCO_INVENTED}],
                "mask_descriptions": True,
            }
        )
        # Neutral label enforced
        self.assertEqual(san["files"][0]["file_label"], "file_1")
        self.assertTrue(san["leak_check"]["passed"])
        self.assertNotIn("TopSecretPass!99", san["files"][0]["content"])

        # Rehydrate restores hostname and IP, never secrets
        fake_ip = local_store.session_map.ip4_map["10.50.60.1"]
        reh = local_store.rehydrate({"text": f"Check NODE_001 at {fake_ip} and <SECRET_REMOVED_001>"})
        self.assertIn("SECRET-CORE-01", reh["text"])
        self.assertIn("10.50.60.1", reh["text"])
        self.assertIn("<SECRET_REMOVED_001>", reh["text"])

        # Audit receipt has no real values or filename
        receipt = local_store.audit(overrides=[])
        raw_receipt = json.dumps(receipt)
        self.assertNotIn("real-secret-name.cfg", raw_receipt)
        self.assertNotIn("TopSecretPass!99", raw_receipt)
        self.assertFalse(receipt["outbound_network_calls"])

        # Wipe clears session
        wiped = local_store.wipe()
        self.assertTrue(wiped["wiped"])
        with self.assertRaises(RuntimeError):
            local_store.rehydrate({"text": "NODE_001"})
        with self.assertRaises(RuntimeError):
            local_store.audit()


class TestCLI(unittest.TestCase):
    def test_cli_sanitize_writes_receipt_and_neutral_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            inp = tmp / "confidential-router.cfg"
            inp.write_text(_CISCO_INVENTED, encoding="utf-8")
            receipt_path = tmp / "audit.json"
            out_dir = tmp / "out"

            rc = cli_module.main(
                [
                    "sanitize",
                    str(inp),
                    "--receipt",
                    str(receipt_path),
                    "--out-dir",
                    str(out_dir),
                    "--include-ai-note",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue((out_dir / "file_1.txt").is_file())
            self.assertTrue(receipt_path.is_file())

            sanitized_text = (out_dir / "file_1.txt").read_text(encoding="utf-8")
            self.assertNotIn("SECRET-CORE-01", sanitized_text)
            self.assertNotIn("TopSecretPass!99", sanitized_text)
            self.assertIn("NOTE FOR AI:", sanitized_text)

            receipt_text = receipt_path.read_text(encoding="utf-8")
            receipt = json.loads(receipt_text)
            self.assertEqual(receipt["inputs"][0]["file_label"], "file_1")
            self.assertFalse(receipt["outbound_network_calls"])
            self.assertNotIn("confidential-router.cfg", receipt_text)
            self.assertNotIn("TopSecretPass!99", receipt_text)


@unittest.skipUnless(_HAS_FASTAPI_TESTCLIENT, "fastapi and httpx not installed in this environment")
class TestFastAPIEndpoints(unittest.TestCase):
    def test_http_endpoints_and_header_rejection(self) -> None:
        from fastapi.testclient import TestClient

        client = TestClient(app_module.create_app("test-key"), base_url="http://127.0.0.1:8000", headers={"X-Access-Key": "test-key"})

        # Reject unexpected Origin
        bad = client.post(
            "/sanitize",
            json={"files": [{"content": _CISCO_INVENTED}]},
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(bad.status_code, 403)

        # Reject unexpected Host, including the test client's default name
        for host in ("testserver", "evil.example", "127.0.0.1.evil.example"):
            self.assertEqual(client.get("/info", headers={"Host": host}).status_code, 403, host)

        # Valid sanitize -> rehydrate -> audit -> wipe flow
        r1 = client.post("/sanitize", json={"files": [{"content": _CISCO_INVENTED}]})
        self.assertEqual(r1.status_code, 200)
        self.assertTrue(r1.json()["leak_check"]["passed"])

        r2 = client.post("/rehydrate", json={"text": "Inspect NODE_001"})
        self.assertEqual(r2.status_code, 200)
        self.assertIn("SECRET-CORE-01", r2.json()["text"])

        r3 = client.get("/audit")
        self.assertEqual(r3.status_code, 200)
        self.assertFalse(r3.json()["outbound_network_calls"])

        r4 = client.post("/wipe")
        self.assertEqual(r4.status_code, 200)
        self.assertTrue(r4.json()["wiped"])


if __name__ == "__main__":
    unittest.main()
