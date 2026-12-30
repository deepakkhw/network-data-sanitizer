"""TAC mode removes secrets only; every other character must stay as it was. All data is invented."""

import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

from app import LocalSessionStore
from cli import main
from sanitizer import TAC_BUNDLE_NOTE, build_audit_receipt, sanitize_bundle, sanitize_text

CISCO = """hostname PLUM-CORE-R1
enable secret 9 $9$abcDEFghiJKL$mnoPQRstuVWXyz0123456789abcdef
username plumadmin privilege 15 secret PlumXyz9!
ip domain-name plum.example
snmp-server community Kestrel77 RO SNMP-ACL
snmp-server community public RO
snmp-server location Plum House, 4th floor
snmp-server host 10.20.30.40 version 2c Kestrel77
interface GigabitEthernet0/1
 description Link to PLUM-DIST-SW2
 ip address 10.20.30.1 255.255.255.0
 ip ospf message-digest-key 1 md5 OspfPlum88
interface Vlan20
 ipv6 address 2400:1234:5:6::1/64
router bgp 64999
 neighbor 81.2.69.142 remote-as 3356
 neighbor 81.2.69.142 password BgpPlum55
crypto isakmp key IsaPlum66 address 81.2.69.143
banner motd ^Plum network^
"""
CISCO_SECRETS = ["PlumXyz9!", "Kestrel77", "OspfPlum88", "BgpPlum55", "IsaPlum66", "mnoPQRstuVWXyz"]

FORTI = """config system global
    set hostname "PLUM-FW1"
end
config system admin
    edit "plumadmin"
        set password ENC SH2abcdefghijklmnop0123456789=
    next
end
config system snmp community
    edit 1
        set name "Kestrel77"
    next
end
config vpn ipsec phase1-interface
    edit "to-leeds"
        set interface "wan1"
        set remote-gw 81.2.69.143
        set psksecret PskPlum4455
        set comments "Leeds office"
    next
end
config firewall policy
    edit 1
        set name "LAN-to-Leeds"
        set srcaddr "plum-lan"
    next
end
"""
FORTI_SECRETS = ["SH2abcdefghijklmnop0123456789", "Kestrel77", "PskPlum4455"]

EXOS = """configure snmp sysName "PLUM-EXOS1"
configure snmp sysLocation "Plum House"
create account admin plumadmin PlumXyz9!
configure snmp add community readonly Kestrel77
create vlan "PlumStaff"
configure vlan PlumStaff tag 120
configure vlan PlumStaff ipaddress 10.20.40.1 255.255.255.0
configure bgp neighbor 81.2.69.142 password BgpPlum55
configure radius mgmt-access primary shared-secret RadPlum99
"""
EXOS_SECRETS = ["PlumXyz9!", "Kestrel77", "BgpPlum55", "RadPlum99"]

SAMPLES = {"cisco_ios": (CISCO, CISCO_SECRETS), "fortigate": (FORTI, FORTI_SECRETS), "exos": (EXOS, EXOS_SECRETS)}
PLACEHOLDER = re.compile(r"<(?:SECRET_REMOVED_\d+|SECRET_UNCOMPARABLE_\d+|DEFAULT_COMMUNITY_REMOVED)>")


class TestTacEngine(unittest.TestCase):
    def test_only_secrets_change(self) -> None:
        for vendor, (text, planted) in SAMPLES.items():
            with self.subTest(vendor=vendor):
                res = sanitize_text(text, mode="tac")
                out = res.files[0].content
                self.assertEqual(res.files[0].vendor, vendor)
                self.assertTrue(res.leak_check.passed, res.leak_check.findings)
                for secret in planted:
                    self.assertNotIn(secret, out)
                # Every line equals its original with only the placeholder parts different
                before, after = text.split("\n"), out.split("\n")
                self.assertEqual(len(before), len(after))
                for old, new in zip(before, after):
                    pattern = r"\S.*?".join(re.escape(p) for p in PLACEHOLDER.split(new))
                    self.assertRegex(old, rf"\A{pattern}\Z")
                self.assertTrue(all(c.change_type.startswith("secret") for c in res.changes))
                self.assertEqual(res.session_map.reverse, {})

    def test_names_and_addresses_stay(self) -> None:
        out = sanitize_text(CISCO, mode="tac").files[0].content
        for real in ("PLUM-CORE-R1", "plumadmin", "plum.example", "SNMP-ACL", "Plum House, 4th floor", "10.20.30.40",
                     "PLUM-DIST-SW2", "2400:1234:5:6::1/64", "remote-as 3356", "81.2.69.143", "Plum network"):
            self.assertIn(real, out)
        self.assertIn("<DEFAULT_COMMUNITY_REMOVED>", out)

    def test_same_secret_same_number_across_files(self) -> None:
        res = sanitize_bundle([("file_1", CISCO), ("file_2", EXOS)], mode="tac")
        one = re.search(r"snmp-server community (<\S+>) RO SNMP-ACL", res.files[0].content).group(1)
        two = re.search(r"community readonly (<\S+>)", res.files[1].content).group(1)
        self.assertEqual(one, two)

    def test_key_blocks_and_sensitive_words_are_removed(self) -> None:
        text = ("hostname PLUM-CORE-R1\n-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD9\n"
                "-----END RSA PRIVATE KEY-----\ninterface Vlan1\n description Falcon uplink\n")
        out = sanitize_text(text, mode="tac", sensitive_words=["Falcon"]).files[0].content
        self.assertNotIn("MIIBOg", out)
        self.assertIn("<PRIVATE_KEY_REMOVED>", out)
        self.assertNotIn("Falcon", out)
        self.assertIn("PLUM-CORE-R1", out)

    def test_unknown_secret_syntax_still_blocks(self) -> None:
        res = sanitize_text("hostname PLUM-CORE-R1\n widget-password hidden PlumXyz9!\n", mode="tac")
        self.assertFalse(res.leak_check.passed)

    def test_note_receipt_and_bad_mode(self) -> None:
        res = sanitize_text(CISCO, mode="tac")
        self.assertEqual(res.ai_note, TAC_BUNDLE_NOTE)
        self.assertEqual(build_audit_receipt(res)["mode"], "tac")
        self.assertEqual(build_audit_receipt(sanitize_text(CISCO))["mode"], "standard")
        with self.assertRaises(ValueError):
            sanitize_text(CISCO, mode="TAC ")

    def test_standard_stays_the_default(self) -> None:
        res = sanitize_text(CISCO)
        self.assertEqual(res.mode, "standard")
        self.assertNotIn("PLUM-CORE-R1", res.files[0].content)
        self.assertNotIn("10.20.30.40", res.files[0].content)


class TestTacAppAndCli(unittest.TestCase):
    def test_app(self) -> None:
        store = LocalSessionStore()
        files = [{"content": CISCO}]
        data = store.sanitize({"files": files, "mode": "tac"})
        self.assertEqual(data["mode"], "tac")
        self.assertIn("10.20.30.40", data["files"][0]["content"])
        with self.assertRaises(RuntimeError):
            store.rehydrate({"text": "NODE_001"})
        with self.assertRaises(ValueError):
            store.sanitize({"files": files, "mode": "other"})
        self.assertEqual(store.sanitize({"files": files})["mode"], "standard")
        self.assertIn("text", store.rehydrate({"text": "NODE_001"}))

    def test_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "r1.cfg"
            src.write_text(CISCO, encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = main(["sanitize", str(src), "--mode", "tac", "--out-dir", f"{tmp}/out", "--receipt", f"{tmp}/a.json"])
            out = (Path(tmp) / "out" / "file_1.txt").read_text(encoding="utf-8")
            receipt = json.loads((Path(tmp) / "a.json").read_text(encoding="utf-8"))
        self.assertEqual(code, 0)
        self.assertIn("PLUM-CORE-R1", out)
        self.assertNotIn("Kestrel77", out)
        self.assertEqual(receipt["mode"], "tac")
        self.assertIn("Real IP addresses", err.getvalue())


if __name__ == "__main__":
    unittest.main()
