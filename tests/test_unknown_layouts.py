"""Tables pasted without their header, and warnings for output with an unknown layout. All data is invented."""

import json
import re
import unittest

from rehydrate import rehydrate_text
from sanitizer import build_audit_receipt, sanitize_text
from tests.test_show_tables import ASA, CASES, EX, FG, IOS, NX

# Output that no rule covers. Every name holds Leeds, Paris or Qn.
UNKNOWN = [
(IOS, "Load for five secs\nPw Name        Peer ID     VC ID\nLeedsPW        10.1.1.1    100"),
(IOS, "Trustpoint     Issuer Name      Expires\nLeedsTP        LeedsCA          2028"),
(IOS, "Bridge-domain name : LeedsBD"),
(IOS, "SGT Name: Leeds_Staff"),
(IOS, "Site Tag Name                      Description\nLeeds-Floor1                       Leeds first floor"),
(IOS, "Registered to: Leeds"),
(IOS, "Smart Account: Leeds Ltd"),
(IOS, "Parent Policy: LEEDS-QOS, Direction: out"),
(IOS, "20   Leeds_Guest   active   Gi1/0/9"),
(IOS, "SW-LEEDS-01      Gig 1/0/2   141   S I   WS-C2960X   Gig 1/0/1"),
(NX, "Interface-Profile    Leaf      Pod\nLeeds-IntP           101       1"),
(NX, "Contact Person: Leeds NOC"),
(NX, "Tenant          BD             EPG\nLeeds           Leeds-BD       Leeds-EPG"),
(ASA, "Context Name      Class      Interfaces\nLeeds             default    Gi0/1"),
(ASA, "Assigned to group: LeedsVPN"),
(ASA, "GigabitEthernet0/3       LeedsDMZ                 40"),
(FG, "SSID            Radio   Clients\nLeeds-Wifi      1       12"),
(FG, "FortiLink peer: Leeds-SW-1"),
(FG, "Automation stitch: Leeds-alert"),
(FG, "0       Leedsjoe   LeedsVPN   1(1)   291   10.1.1.9 0/0   0/0"),
(EX, "MLAG Peer         : LeedsPeer"),
(EX, "Ring name     Mode    Node\nLeedsRing     Master  1"),
(EX, "UPM Profile          Events\nLeedsUPM             3        Enabled"),
(IOS, "Subscriber       Circuit      State\nQnjoe-01         Vi1.1        up\nLeeds            Vi1.2        up"),
(IOS, "Peer Name          Uptime     Sent\nLeeds              1d02h      100\nParis              2d02h      100"),
(IOS, "Tenant Label : Leeds"),
(IOS, "Call-home profile name: Leeds"),
(IOS, "Active customer: Leeds"),
(NX, "Fabric-Site        Pod   State\nQN-LEEDS-01        1     ok"),
(NX, "Template Name: LeedsBase"),
(ASA, "Cluster Site Name   : Leeds"),
(ASA, "Zone Name     Members    Conns\nLeeds         2          10"),
(FG, "SDN connector name: Leeds"),
(FG, "Device Owner     Seen     OS\nLeeds            10       Linux"),
(EX, "Fabric Attach Server   Port   State\nLeeds                  1      Up"),
(EX, "ESRP Domain: Leeds"),
]

# Output without names
ORDINARY = [
(IOS, "Cisco IOS XE Software, Version 17.09.04a\nSystem image file is \"flash:packages.conf\"\nROM: IOS-XE ROMMON\nLast reload reason: Reload Command"),
(IOS, "Interface              IP-Address      OK? Method Status                Protocol\nGigabitEthernet0/0/0   10.1.1.1        YES NVRAM  up                    up\nLoopback0              unassigned      YES unset  administratively down down"),
(IOS, "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n10.1.1.2        4        65001     100     101       10    0    0 01:02:03        5"),
(IOS, "Neighbor ID     Pri   State           Dead Time   Address         Interface\n10.1.1.2          1   FULL/DR         00:00:33    10.1.1.2        GigabitEthernet0/0"),
(IOS, "  Hardware is iGbE, address is 0011.2233.4455\n  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,\n  Full Duplex, 1000Mbps, link type is auto, media type is RJ45\n  Queueing strategy: fifo\n     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored"),
(IOS, "Switch Ports Model              SW Version        SW Image              Mode\n*    1 65    C9300-48P          17.09.04a         CAT9K_IOSXE           INSTALL"),
(IOS, "Vlan    Mac Address       Type        Ports\n  10    0011.2233.4455    DYNAMIC     Gi1/0/1"),
(IOS, "VLAN0010\n  Spanning tree enabled protocol rstp\nInterface           Role Sts Cost      Prio.Nbr Type\nGi1/0/1             Desg FWD 4         128.1    P2p Edge"),
(IOS, "Group  Port-channel  Protocol    Ports\n1      Po1(SU)         LACP      Gi1/0/1(P) Gi1/0/2(P)"),
(IOS, "NAME: \"Switch 1\", DESCR: \"C9300-48P\"\n Sensor           Location          State             Reading\n PS1 Vout         1                 GOOD              56000 mV"),
(IOS, "interface: Tunnel1\n    transform: esp-256-aes esp-sha256-hmac ,\n    current outbound spi: 0x1A2B3C4D(439041101)\nIKEv2 SA: local 10.1.1.1/500 remote 10.1.1.2/500 Active"),
(IOS, " PID Runtime(ms)     Invoked      uSecs   5Sec   1Min   5Min TTY Process\n   5     1234567       12345        100  0.10%  0.05%  0.01%   0 Check heaps"),
(IOS, "GLBP / Clock\n  address         ref clock       st   when   poll reach  delay  offset   disp\n*~10.1.1.9        .GPS.            1     20     64   377  1.000   0.100  1.020"),
(NX, "Mod Ports             Module-Type                      Model           Status\n--- ----- ------------------------------------- --------------------- ---------\n1    54   48x10/25G + 6x40/100G Ethernet Module N9K-C93180YC-FX       active *"),
(NX, "vPC role                          : primary\nPeer Gateway                      : Enabled\nvPC keep-alive status             : peer is alive"),
(ASA, "Hardware:   FPR-2110, 6588 MB RAM, CPU MIPS 1200 MHz\nLicense mode: Smart Licensing\nMaximum Physical Interfaces       : Unlimited\nVPN-3DES-AES                      : Enabled"),
(FG, "Version: FortiGate-60F v7.4.3,build2573,240201 (GA.F)\nCurrent virtual domain: root\nMax number of virtual domains: 10\nFIPS-CC mode: disable\nSystem time: Wed Dec 30 12:01:01 2026"),
(FG, "CPU states: 1% user 0% system 0% nice 99% idle\nMemory: 1919120k total, 900000k used\nUptime: 10 days,  2 hours,  5 minutes"),
(EX, "Switch          : 800999-00-01 Rev 1.0  BootROM: 1.0.1.7   IMG: 31.7.1.4\nImage   : ExtremeXOS version 31.7.1.4 by release-manager on Mon Jan 5"),
(EX, "Port      Link    Rx         Tx\n          State   Total Pkts Total Pkts\n1         A       1000       2000"),
]

_HEADER_RE = re.compile(r"\s*(?:VLAN\s+Name|VLAN Type|Port\s|Interface\s{2,}|Device[ -]ID|Name\s{2,}|VRF-Name|Line\s+User|AP Name|ID\s+Profile"
                        r"|Index\s+User|Vlan\s{2,}|User Name|System Id|[-=]{4})")
_NAME_RE = re.compile(r"Leeds|LEEDS|Paris|Qn")


def review_warnings(res) -> list:
    return [w for w in res.warnings if "Needs review:" in w]


class TestHeaderless(unittest.TestCase):
    def test_names_are_masked_without_the_header(self) -> None:
        cases = {k: v for k, v in CASES.items() if any(_HEADER_RE.match(x) for x in v.split("\n"))}
        self.assertGreaterEqual(len(cases), 24)
        for title, text in cases.items():
            with self.subTest(title=title):
                text = "\n".join(x for x in text.split("\n") if not _HEADER_RE.match(x))
                res = sanitize_text(text)
                self.assertNotIn("Qn", res.files[0].content)
                back = rehydrate_text(res.files[0].content, res.session_map).text
                self.assertEqual(len(re.findall("Qn", text)), len(re.findall("Qn", back)))

    def test_one_row_is_enough(self) -> None:
        for head, row in ((IOS, "20   Leeds_Guest   active   Gi1/0/9"), (ASA, "GigabitEthernet0/3       LeedsDMZ                 40"),
                          (IOS, "SW-LEEDS-01      Gig 1/0/2   141   S I   WS-C2960X   Gig 1/0/1")):
            with self.subTest(row=row):
                self.assertNotRegex(sanitize_text(head + row + "\n").files[0].content, _NAME_RE)

    def test_ordinary_tables_stay_the_same(self) -> None:
        def plain(text: str) -> str:  # addresses, AS numbers and the hostname are replaced on purpose
            return re.sub(r"NODE_\d+|LAB1|SERIAL_\d+|Rev|\d+(?:\.\d+){3}|\b[46]\d{4,9}\b|[0-9a-f:.]{14,17}|\s+", "", text)
        for head, text in ORDINARY:
            with self.subTest(text=text):
                self.assertEqual(plain(head + text + "\n"), plain(sanitize_text(head + text + "\n").files[0].content))


class TestUnknownLayouts(unittest.TestCase):
    def test_a_name_that_stays_is_always_warned_about(self) -> None:
        for head, text in UNKNOWN:
            with self.subTest(text=text):
                res = sanitize_text(head + text + "\n")
                if _NAME_RE.search(res.files[0].content):
                    self.assertTrue(review_warnings(res))
                self.assertTrue(res.leak_check.passed)  # a warning, not a block

    def test_ordinary_output_gives_no_warning(self) -> None:
        for head, text in ORDINARY + [("", v) for v in CASES.values()]:
            with self.subTest(text=text):
                self.assertEqual(review_warnings(sanitize_text(head + text + "\n")), [])

    def test_the_warning_gives_the_line_and_never_the_name(self) -> None:
        res = sanitize_text(IOS + "!\nPeer Name          Uptime     Sent\nLeeds              1d02h      100\nParis              2d02h      100\n")
        (warning,) = review_warnings(res)
        self.assertTrue(warning.startswith("file_1:5-6: "), warning)
        self.assertNotRegex(warning, _NAME_RE)
        self.assertNotRegex(json.dumps(build_audit_receipt(res)), _NAME_RE)

    def test_many_places_give_a_short_list(self) -> None:
        res = sanitize_text(IOS + "Active customer: Leeds\n\n\n\n\n" * 30)
        found = review_warnings(res)
        self.assertEqual(len(found), 11)
        self.assertIn("20 more places", found[-1])

    def test_no_warning_once_the_name_is_gone(self) -> None:
        text = IOS + "Active customer: Leeds\n"
        self.assertEqual(review_warnings(sanitize_text(text, sensitive_words=["Leeds"])), [])
        self.assertEqual(review_warnings(sanitize_text(text, mode="tac")), [])


if __name__ == "__main__":
    unittest.main()
