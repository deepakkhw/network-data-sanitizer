"""Keep private IPs: RFC 1918 addresses stay real, everything else is still replaced. All data is invented."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from app import LocalSessionStore
from cli import main
from rehydrate import rehydrate_text
from sanitizer import AI_BUNDLE_NOTE, KEEP_PRIVATE_BUNDLE_NOTE, build_audit_receipt, sanitize_bundle, sanitize_text

CISCO = """hostname PLUM-CORE-R1
enable secret PlumXyz9!
interface Vlan10
 description Plum uplink 10.20.30.9
 ip address 10.20.30.1 255.255.255.0
 ip address 172.20.5.1 255.255.255.0 secondary
 ipv6 address 2400:1234:5:6::1/64
 ipv6 address fd12:3456:789a:1::1/64
ip route 0.0.0.0 0.0.0.0 81.2.69.143
ip route 192.168.40.0 255.255.255.0 10.20.30.254
ip route 172.32.1.0 255.255.255.0 100.64.7.1
router bgp 3356
 neighbor 10.20.30.2 remote-as 3356
snmp-server community Kestrel77 RO
"""
PRIVATE = ("10.20.30.1 ", "172.20.5.1 ", "192.168.40.0 ", "10.20.30.254", "10.20.30.2 ")
GONE = ("PLUM-CORE-R1", "PlumXyz9!", "Plum uplink", "2400:1234", "fd12:3456", "81.2.69.143", "172.32.1.0",
        "100.64.7.1", "3356", "Kestrel77")


class TestEngine(unittest.TestCase):
    def test_only_private_ipv4_stays(self) -> None:
        res = sanitize_text(CISCO, keep_private_ips=True)
        out = res.files[0].content
        self.assertTrue(res.leak_check.passed, res.leak_check.findings)
        for real in PRIVATE:
            self.assertIn(real, out)
        for real in GONE:
            self.assertNotIn(real, out)
        self.assertNotIn("10.20.30.9", out)  # inside a masked description
        self.assertIn("private_ipv4", {u.value_type for u in res.unchanged})

    def test_off_by_default(self) -> None:
        res = sanitize_text(CISCO)
        self.assertFalse(res.private_ipv4_kept)
        self.assertEqual(res.ai_note, AI_BUNDLE_NOTE)
        for real in PRIVATE:
            self.assertNotIn(real, res.files[0].content)
        self.assertIs(build_audit_receipt(res)["private_ipv4_kept"], False)

    def test_public_fakes_never_look_private(self) -> None:
        lines = "\n".join(f"ip route 81.{i // 256}.{i % 256}.0 255.255.255.0 10.1.{i % 256}.1" for i in range(700))
        res = sanitize_text("hostname PLUM-R1\n" + lines, keep_private_ips=True)
        self.assertTrue(res.leak_check.passed)
        fakes = [f for f, kind in res.session_map.token_types.items() if kind == "ipv4"]
        self.assertGreater(len(fakes), 600)
        self.assertFalse([f for f in fakes if f.startswith(("10.", "172.", "192.168."))])

    def test_all_files_note_and_receipt(self) -> None:
        res = sanitize_bundle([("file_1", CISCO), ("file_2", CISCO)], keep_private_ips=True)
        self.assertEqual(res.files[0].content, res.files[1].content)
        self.assertEqual(res.ai_note, KEEP_PRIVATE_BUNDLE_NOTE)
        receipt = build_audit_receipt(res)
        self.assertIs(receipt["private_ipv4_kept"], True)
        for real in PRIVATE + GONE[:3]:
            self.assertNotIn(real.strip(), json.dumps(receipt))

    def test_tac_ignores_the_option(self) -> None:
        a, b = (sanitize_text(CISCO, mode="tac", keep_private_ips=x) for x in (True, False))
        self.assertEqual((a.files[0].content, a.ai_note), (b.files[0].content, b.ai_note))
        self.assertIs(build_audit_receipt(b)["private_ipv4_kept"], True)


class TestRestore(unittest.TestCase):
    def test_round_trip_without_false_warnings(self) -> None:
        res = sanitize_text(CISCO, keep_private_ips=True, mask_descriptions=False)
        back = rehydrate_text(res.files[0].content, res.session_map)
        for line in CISCO.splitlines():
            if "secret" not in line and "community" not in line:
                self.assertIn(line, back.text)
        self.assertEqual(back.unknown_addresses, [])

    def test_new_private_address_still_warns(self) -> None:
        res = sanitize_text(CISCO, keep_private_ips=True)
        back = rehydrate_text("ping 10.20.30.1\nping 10.99.1.1", res.session_map)
        self.assertEqual(back.unknown_addresses, ["10.99.1.1"])
        self.assertEqual(back.suggestions, [])

    def test_hard_wipe_forgets_kept_addresses(self) -> None:
        res = sanitize_text(CISCO, keep_private_ips=True)
        self.assertIn("10.20.30.1", res.session_map.kept_private)
        res.session_map.hard_wipe()
        self.assertEqual(res.session_map.kept_private, set())


class TestAppAndCli(unittest.TestCase):
    def test_app_needs_a_clear_yes(self) -> None:
        store = LocalSessionStore()
        files = [{"content": CISCO}]
        data = store.sanitize({"files": files, "keep_private_ips": True})
        self.assertIs(data["private_ipv4_kept"], True)
        self.assertIn("10.20.30.254", data["files"][0]["content"])
        for value in (False, None, "false", "true", 1):
            data = store.sanitize({"files": files, "keep_private_ips": value})
            self.assertIs(data["private_ipv4_kept"], False)
            self.assertNotIn("10.20.30.254", data["files"][0]["content"])

    def test_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "r1.cfg"
            src.write_text(CISCO, encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = main(["sanitize", str(src), "--keep-private-ips", "--out-dir", f"{tmp}/out", "--receipt", f"{tmp}/a.json"])
            out = (Path(tmp) / "out" / "file_1.txt").read_text(encoding="utf-8")
            receipt = json.loads((Path(tmp) / "a.json").read_text(encoding="utf-8"))
        self.assertEqual(code, 0)
        self.assertIn("10.20.30.254", out)
        self.assertNotIn("81.2.69.143", out)
        self.assertIs(receipt["private_ipv4_kept"], True)
        self.assertIn("private IPv4 addresses", err.getvalue())

    def test_page_is_off_by_default_and_reset_by_wipe(self) -> None:
        root = Path(__file__).resolve().parent.parent
        html = (root / "templates" / "index.html").read_text(encoding="utf-8")
        script = (root / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn('<input id="keep-private-ips" type="checkbox" autocomplete="off" />', html)
        self.assertIn("keepPrivateToggle.checked = false;", script)


if __name__ == "__main__":
    unittest.main()
