"""Tests for Step 3 (local UI assets, zero CDNs, plain-text safety, and FastAPI routes)."""

from __future__ import annotations

import importlib.util
import os
import sys
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import app as app_module

_INDEX_PATH = _ROOT / "templates" / "index.html"
_JS_PATH = _ROOT / "static" / "app.js"
_CSS_PATH = _ROOT / "static" / "styles.css"

_HAS_FASTAPI_TESTCLIENT = bool(
    importlib.util.find_spec("fastapi") and importlib.util.find_spec("httpx")
)


class TestReviewData(unittest.TestCase):
    """What the server gives the UI for line-by-line review."""

    TEXT = (
        "hostname PLUM-R1\n"
        "-----BEGIN CERTIFICATE-----\nZqBody\n-----END CERTIFICATE-----\n"
        "custom password ZqOne-1 secret ZqTwo-2\n"
        "interface Gi0/1\n"
        "other password ZqThree-3\n"
    )

    def setUp(self) -> None:
        self.data = app_module.LocalSessionStore().sanitize({"files": [{"content": self.TEXT}, {"content": self.TEXT}]})

    def test_each_flagged_line_is_listed_once_with_all_reasons(self) -> None:
        flagged = self.data["leak_check"]["flagged_lines"]
        self.assertEqual(
            [(f["file_label"], f["line_number"]) for f in flagged],
            [("file_1", 5), ("file_1", 7), ("file_2", 5), ("file_2", 7)],
        )
        self.assertEqual(flagged[0]["finding_types"], ["password_keyword", "secret_keyword"])
        self.assertNotIn("Zq", repr(flagged))

    def test_line_numbers_point_at_the_original_line(self) -> None:
        source = self.TEXT.split("\n")
        for f in self.data["files"]:
            lines = f["content"].split("\n")
            self.assertEqual(len(lines), len(f["line_numbers"]))
            row = f["line_numbers"].index(7)
            self.assertEqual(lines[row], source[6])
            self.assertLess(row, 6)  # the certificate was removed, so positions differ

    def test_clean_input_has_nothing_to_review(self) -> None:
        data = app_module.LocalSessionStore().sanitize({"files": [{"content": "hostname PLUM-R1\n"}]})
        self.assertTrue(data["leak_check"]["passed"])
        self.assertEqual(data["leak_check"]["flagged_lines"], [])


class TestStaticUIAssets(unittest.TestCase):
    def test_ui_files_exist_and_have_no_external_cdns(self) -> None:
        for path in (_INDEX_PATH, _JS_PATH, _CSS_PATH):
            self.assertTrue(path.is_file(), f"Missing UI file: {path}")
            content = path.read_text(encoding="utf-8")
            self.assertNotIn("http://", content, f"External HTTP URL found in {path.name}")
            self.assertNotIn("https://", content, f"External HTTPS URL found in {path.name}")
            self.assertNotIn("cdn.", content.lower(), f"CDN reference found in {path.name}")

    def test_js_avoids_browser_storage_and_unsafe_html_injection(self) -> None:
        js = _JS_PATH.read_text(encoding="utf-8")
        for forbidden in ("localStorage", "sessionStorage", "document.cookie", "innerHTML", "eval("):
            self.assertNotIn(forbidden, js, f"Unsafe API '{forbidden}' found in app.js")
        self.assertIn("beforeunload", js)
        self.assertIn("textContent", js)


@unittest.skipUnless(_HAS_FASTAPI_TESTCLIENT, "fastapi and httpx not installed in this environment")
class TestUIServingAndOverrides(unittest.TestCase):
    def test_serves_index_and_static_assets(self) -> None:
        from fastapi.testclient import TestClient

        client = TestClient(app_module.create_app("test-key"), base_url="http://127.0.0.1:8000", headers={"X-Access-Key": "test-key"})

        r_idx = client.get("/")
        self.assertEqual(r_idx.status_code, 200)
        self.assertIn("Network Data Sanitizer", r_idx.text)

        r_js = client.get("/static/app.js")
        self.assertEqual(r_js.status_code, 200)
        self.assertIn("beforeunload", r_js.text)

        r_css = client.get("/static/styles.css")
        self.assertEqual(r_css.status_code, 200)

    def test_leak_check_blocks_and_records_override_in_receipt(self) -> None:
        from fastapi.testclient import TestClient

        client = TestClient(app_module.create_app("test-key"), base_url="http://127.0.0.1:8000", headers={"X-Access-Key": "test-key"})

        # Unknown vendor snippet with an unmatched password-like line triggers leak check
        snippet = "custom_device_auth password MyUnmatchedValue123\n"
        r_san = client.post("/sanitize", json={"files": [{"content": snippet}]})
        self.assertEqual(r_san.status_code, 200)
        data = r_san.json()
        self.assertFalse(data["leak_check"]["passed"])
        self.assertGreater(data["leak_check"]["finding_count"], 0)

        finding = data["leak_check"]["findings"][0]
        r_aud = client.post(
            "/audit",
            json={
                "overrides": [
                    {
                        "file_label": finding["file_label"],
                        "line_number": finding["line_number"],
                        "finding_type": finding["finding_type"],
                    }
                ]
            },
        )
        self.assertEqual(r_aud.status_code, 200)
        receipt = r_aud.json()
        self.assertEqual(len(receipt["overrides"]), 1)
        self.assertNotIn("MyUnmatchedValue123", r_aud.text)

        client.post("/wipe")


if __name__ == "__main__":
    unittest.main()
