"""Secrets and names that used to pass the leak check. All data is invented."""

import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

import cli
from rehydrate import rehydrate_text
from sanitizer import UNSUPPORTED_VENDORS, build_audit_receipt, sanitize_bundle, sanitize_text

IOS = "hostname PLUM-R1\ninterface Loopback0\n ip address 10.1.0.1 255.255.255.255\n"
FGT = "#config-version=FGT60F-7.4.3-FW-build2573-240201:opmode=0:vdom=0\n"
EXOS = "# Module devmgr configuration.\n#\nconfigure vlan Default ipaddress 10.1.0.2 255.255.255.0\n"
WORD = "kettleblue"  # a plain word: nothing about its look gives it away


class _Case(unittest.TestCase):
    def out(self, text: str, mode: str = "standard") -> str:
        res = sanitize_text(text, mode=mode)
        self.assertTrue(res.leak_check.passed, res.leak_check.findings)
        return res.files[0].content

    def assert_removed(self, header: str, lines: dict) -> None:
        for line, expected in lines.items():
            for mode in ("standard", "tac"):
                with self.subTest(line=line, mode=mode):
                    out = self.out(f"{header}{line}\n", mode)
                    self.assertNotIn(WORD, out)
                    if mode == "tac":
                        self.assertIn(expected, out)


class TestCiscoSecrets(_Case):
    def test_event_manager_environment(self) -> None:
        self.assert_removed(IOS, {
            f"event manager environment mail_pw {WORD}": "event manager environment mail_pw <SECRET_REMOVED_001>",
            f"event manager environment _smtp_pass {WORD}": "_smtp_pass <SECRET_REMOVED_001>",
        })
        self.assertIn("_cron_entry 0-59/5 * * * *", self.out(IOS + "event manager environment _cron_entry 0-59/5 * * * *\n"))

    def test_eem_answer_to_a_prompt(self) -> None:
        head = 'event manager applet BACKUP\n event none\n action 1.0 cli command "enable"\n'
        self.assert_removed(IOS + head, {
            f' action 2.0 cli command "{WORD}"': 'action 2.0 cli command "<SECRET_REMOVED_001>"',
            f' action 2.0 cli command "{WORD}" pattern "#"': 'action 2.0 cli command "<SECRET_REMOVED_001>" pattern "#"',
            f' action 2.0 mail server "joe:{WORD}@10.1.1.9" to "x"': 'mail server "joe:<SECRET_REMOVED_001>@10.1.1.9" to "x"',
        })

    def test_eem_command_keeps_its_closing_quote_and_its_copies_are_found(self) -> None:
        text = (IOS + f'event manager applet A\n action 1.0 cli command "username joe password {WORD}"\n'
                f"some unknown line {WORD}\n")
        out = self.out(text, "tac")
        self.assertIn('cli command "username joe password <SECRET_REMOVED_001>"', out)
        self.assertIn("some unknown line <SECRET_REMOVED_001>", out)

    def test_plain_eem_commands_stay(self) -> None:
        for word in ("enable", "conf t", "wr", "end", "y", "show run", "$_cli_result", "copy run start"):
            line = f' action 1.0 cli command "{word}"'
            with self.subTest(word):
                self.assertIn(line, self.out(IOS + "event manager applet A\n" + line + "\n"))

    def test_other_cisco_lines(self) -> None:
        self.assert_removed(IOS, {
            f"aaa server radius dynamic-author\n client 10.1.1.9 server-key {WORD}": "client 10.1.1.9 server-key <SECRET_REMOVED_001>",
            f"license smart trust idtoken {WORD} all": "idtoken <SECRET_REMOVED_001> all",
            f"crypto pki export TP pem terminal 3des {WORD}": "3des <SECRET_REMOVED_001>",
            f"crypto ikev2 profile P\n authentication local pre-share key {WORD}": "pre-share key <SECRET_REMOVED_001>",
            f"router eigrp 9\n authentication mode hmac-sha-256 {WORD}": "hmac-sha-256 <SECRET_REMOVED_001>",
            f"ip sla 1\n http raw http://10.1.1.9\n  Authorization: Basic {WORD}": "Authorization: Basic <SECRET_REMOVED_001>",
        })


class TestFortiGateSecrets(_Case):
    def test_webhooks_headers_and_feeds(self) -> None:
        head = 'config system automation-action\n    edit "hook"\n'
        self.assert_removed(FGT + head, {
            f'        set uri "hooks.example.com/services/T0/B0/{WORD}"': 'set uri "hooks.example.com/<SECRET_REMOVED_001>"',
            f'        set uri "api.example.com/v1?sig={WORD}&v=2"': 'set uri "api.example.com/v1?sig=<SECRET_REMOVED_001>&v=2"',
            f'        set http-headers "Authorization: Basic {WORD}"': '"Authorization: Basic <SECRET_REMOVED_001>"',
            f'        set headers "X-Plum:{WORD}"': '"X-Plum:<SECRET_REMOVED_001>"',
            f'        config http-headers\n            edit 1\n                set key "X-Plum"\n                set value "{WORD}"':
                'set key "X-Plum"\n                set value "<SECRET_REMOVED_001>"',
        })
        self.assert_removed(FGT + 'config system external-resource\n    edit "feed"\n', {
            f'        set resource "https://feeds.example.com/list.txt?key={WORD}"': 'list.txt?key=<SECRET_REMOVED_001>"',
        })

    def test_sensitive_word_in_a_header_name_is_removed(self) -> None:
        text = (FGT + 'config system automation-action\n    edit "hook"\n        config http-headers\n            edit 1\n'
                '                set key "X-PlumBank"\n                set value "text"\n            next\n        end\n    next\nend\n')
        for mode in ("standard", "tac"):
            out = sanitize_text(text, mode=mode, sensitive_words=["PlumBank"]).files[0].content
            self.assertIn('set key "X-<SECRET_REMOVED_', out)
            self.assertNotIn("PlumBank", out)

    def test_harmless_header_stays(self) -> None:
        text = (FGT + 'config system automation-action\n    edit "hook"\n        config http-headers\n            edit 1\n'
                '                set key "Content-Type"\n                set value "application/json"\n            next\n        end\n    next\nend\n')
        self.assertIn('set key "Content-Type"\n                set value "application/json"', self.out(text))


class TestExosSecrets(_Case):
    def test_isis_area_password(self) -> None:
        self.assert_removed(EXOS, {
            f"configure isis area a1 area-password simple {WORD}": "area-password simple <SECRET_REMOVED_001>",
            f"configure isis area a1 domain-password hmac-md5 {WORD}": "domain-password hmac-md5 <SECRET_REMOVED_001>",
            f"configure isis area a1 area-password encrypted simple {WORD}": "encrypted simple <SECRET_UNCOMPARABLE_001>",
        })

    def test_other_exos_lines(self) -> None:
        self.assert_removed(EXOS, {
            f"configure netlogin add mac-list 00:11:22:33:44:55 48 {WORD}": "48 <SECRET_REMOVED_001>",
            f"configure ldap domain d1 bind-user svc {WORD}": "bind-user svc <SECRET_REMOVED_001>",
        })


class TestNames(_Case):
    def test_names_that_used_to_stay(self) -> None:
        cases = [
            (IOS, "Dec 30 12:01:01 KETTLE-CORE01 1234: %SYS-5-CONFIG_I: Configured from console", ["KETTLE-CORE01"]),
            (IOS, "2026-12-30T12:01:01.123Z KETTLE-CORE01 77: %LINK-3-UPDOWN: Interface Gi0/1, changed state to down", ["KETTLE-CORE01"]),
            (IOS, "<189>77: KETTLE-CORE01: *Dec 30 08:01:00.123: %SYS-5-RESTART: System restarted", ["KETTLE-CORE01"]),
            (EXOS, "Dec 30 12:01:01 KETTLE-X1 AAA: Login passed for user jkettle through ssh (10.1.1.9)", ["KETTLE-X1", "jkettle"]),
            (IOS, "wlan KettleGuest 5 Kettle Guest WiFi", ["KettleGuest", "Kettle Guest"]),
            (IOS, "crypto pki trustpoint TP\n subject-name CN=r1.kettle.example,O=Kettle Bank Leeds,C=AE", ["r1.kettle", "Kettle Bank"]),
        ]
        for header, line, names in cases:
            with self.subTest(line):
                out = self.out(f"{header}{line}\n")
                for name in names:
                    self.assertNotIn(name, out)

    def test_key_names_and_serials_are_masked_in_ai_mode(self) -> None:
        self.assertNotIn("KettleKey", self.out(IOS + "crypto gdoi group G\n server local\n  rekey authentication mypubkey rsa KettleKey\n"))
        self.assertNotIn("KettleChain", self.out(
            FGT + 'config router ospf\n    config ospf-interface\n        edit "o"\n            set md5-keychain "KettleChain"\n        next\n    end\nend\n'))
        out = self.out(FGT + 'config system central-management\n    set serial-number "FMG-VMTM24001234" "FAZ-VMTM24001235"\nend\n')
        self.assertNotIn("VMTM", out)

    def test_a_time_zone_is_not_a_hostname(self) -> None:
        for line in ("Dec 30 12:01:01.123 GST: %LINK-3-UPDOWN: Interface Gi0/1, changed state to down",
                     "*Dec 30 12:01:01.123: %SYS-5-RESTART: System restarted"):
            self.assertIn(line, self.out(f"{IOS}{line}\n"))


class TestLargeCommunities(_Case):
    LINES = (
        "route-map M permit 10\n set large-community 3356:100:200 174:1:2 additive",
        "ip large-community-list standard LC permit 3356:100:200",
        "ip large-community-list expanded LX permit ^3356:.*:200$",
        "ip large-community-list expanded LX permit ^(3356|174):[0-9]+:200",
        "  Large Community: 3356:100:200",
        'set set-large-community "3356:100:200"',
    )

    def test_as_number_is_replaced_and_comes_back(self) -> None:
        for line in self.LINES:
            with self.subTest(line):
                text = f"{IOS}router bgp 3356\n{line}\n"
                res = sanitize_text(text)
                out = res.files[0].content
                self.assertTrue(res.leak_check.passed, res.leak_check.findings)
                self.assertNotRegex(out, r"(?<![\d.])(?:3356|174)(?!\.?\d)")  # a fake address may hold 174
                self.assertIn(str(res.session_map.asn_map[3356]), out.splitlines()[-1])
                self.assertIn(":200", out)  # function and value stay
                self.assertEqual(rehydrate_text(out, res.session_map).text, text)

    def test_tac_mode_keeps_it(self) -> None:
        self.assertIn("3356:100:200", self.out(f"{IOS}{self.LINES[1]}\n", "tac"))

    def test_reserved_and_other_colon_values_stay(self) -> None:
        for line in ("ip large-community-list standard LC permit 65535:1:2", "ip large-community-list expanded LX permit [0-9]+:1:2"):
            self.assertIn(line.split("permit ")[1], self.out(f"{IOS}{line}\n"))
        res = sanitize_text(IOS + "description large-community peer 2001:db8:1:2:3:4:5:6\n", mask_descriptions=False)
        self.assertEqual(res.session_map.asn_map, {})


class TestGuessedSecrets(_Case):
    """Values that may be secret or harmless: flagged, never removed on a guess."""

    FEED = FGT + 'config system external-resource\n    edit "f"\n        set resource "https://feeds.example.com/'
    CASES = (
        (IOS + 'ip dhcp pool P\n option 43 ascii "', '"\n'),
        (EXOS + "run script x.py ", "\n"),
        (EXOS + "run script x.py 10.1.1.9 5 ", " 7\n"),
        (FEED, '/list.txt"\n'),
        (FEED + "api/v2/", '"\n'),
        (FGT + 'config system automation-action\n    edit "a"\n        set message "login with ', '"\n'),
    )

    def test_flagged_in_both_modes_without_showing_the_value(self) -> None:
        for before, after in self.CASES:
            for mode in ("standard", "tac"):
                with self.subTest(before=before[-40:], mode=mode):
                    res = sanitize_text(before + WORD + after, mode=mode)
                    self.assertEqual([f.finding_type for f in res.leak_check.findings], ["secret_keyword"])
                    self.assertNotIn(WORD, repr(res.leak_check.findings))

    def test_a_sensitive_word_clears_the_flag(self) -> None:
        for before, after in self.CASES:
            with self.subTest(before[-40:]):
                res = sanitize_text(before + WORD + after, mode="tac", sensitive_words=[WORD])
                self.assertTrue(res.leak_check.passed, res.leak_check.findings)
                self.assertNotIn(WORD, res.files[0].content)

    def test_comment_is_masked_for_ai_and_flagged_for_tac(self) -> None:
        text = f'{FGT}config log syslogd setting\n    set comment "auth is {WORD}"\nend\n'
        self.assertNotIn(WORD, self.out(text))
        self.assertFalse(sanitize_text(text, mode="tac").leak_check.passed)

    def test_harmless_lines_are_not_flagged(self) -> None:
        for text in (IOS + 'ip dhcp pool P\n option 43 ascii "10.1.1.9,10.1.1.8"\n option 43 hex f104.0a01.0109\n option 60 ascii "Cisco AP c1240"\n',
                     EXOS + "run script backup.py\nrun script backup.py 10.1.1.9 5\n",
                     self.FEED + 'lists/ip/block.txt"\n', self.FEED + 'block.txt"\n', self.FEED + 'api/v2/feed"\n', self.FEED + 'drop/drop.txt"\n',
                     IOS + "interface Gi0/1\n description Customer login is handled by ISE\n",
                     IOS + "interface Gi0/1\n description login is blocked, auth is done with your account\n",
                     IOS + "Dec 30 12:01:01 GST: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: joe] at 12:01:01\n"):
            with self.subTest(text[-60:]):
                self.out(text, "tac")


class TestVdomInterfaces(_Case):
    def test_vdom_name_goes_and_comes_back(self) -> None:
        text = (FGT + 'config vdom\n    edit KettleBank\n    next\nend\nconfig system interface\n    edit "ssl.KettleBank"\n        set vdom "KettleBank"\n    next\nend\n'
                'config firewall policy\n    edit 1\n        set srcintf "ssl.KettleBank"\n        set dstintf "ssl.root"\n    next\nend\n')
        res = sanitize_text(text)
        out = res.files[0].content
        self.assertTrue(res.leak_check.passed, res.leak_check.findings)
        self.assertNotIn("Kettle", out)
        self.assertIn('"ssl.root"', out)
        name = [x for x in out.splitlines() if "set vdom" in x][0].split('"')[1]
        self.assertEqual(out.count(f'"ssl.{name}"'), 2)
        self.assertEqual(rehydrate_text(out, res.session_map).text, text)

    def test_known_only_from_the_interface(self) -> None:
        out = self.out(FGT + 'date=2026-12-30 devname="F1" srcintf="ssl.KettleBank" dstintf="port1"\n')
        self.assertNotIn("KettleBank", out)


class TestRandomValues(unittest.TestCase):
    def _kinds(self, line: str, mode: str = "tac"):
        res = sanitize_text(f"{IOS}{line}\n", mode=mode)
        self.assertNotIn(line.split()[-1], repr(res.leak_check.findings))
        return {(f.line_number, f.finding_type) for f in res.leak_check.findings}

    def test_long_random_values_are_flagged(self) -> None:
        for value in ("q7Rk2Zp9Xw4Lm8Vt", "0123456789abcdef0123456789abcdef", "k3v9x2m7q4w8z1p6t5r0", "aB3$xK9!pQ2&mZ7*",
                      "0A 1B 2C 3D 4E 5F 60 71 82 93 A4 B5 C6 D7 E8 F9"):
            for mode in ("standard", "tac"):
                with self.subTest(value=value, mode=mode):
                    self.assertEqual(self._kinds(f"widget option {value}", mode), {(4, "random_value")})

    def test_addresses_never_are(self) -> None:
        # The fake addresses differ in every run, so many of them are tried
        lines = [f"route 2001:db8:{40971 + 16 * i:x}:{i * 77 % 65536:x}::9/128 via 02:a1:b2:c3:d4:{i % 256:02x}" for i in range(400)]
        for mode in ("standard", "tac"):
            res = sanitize_text(IOS + "\n".join(lines), mode=mode)
            self.assertEqual(res.leak_check.findings, [])

    def test_normal_long_words_are_not(self) -> None:
        for line in ("boot system bootflash:cat9k_iosxe.17.09.04a.SPA.bin", "interface TwentyFiveGigE1/1/0/1",
                     "ip http secure-ciphersuite tls-ecdhe-rsa-aes256-gcm-sha384", "snmp-server engineID local 800000090300AABBCC001122",
                     "widget DXB1SW01-GI1024-PLUM-LEEDS", "widget 8c3b1f2a-4d5e-51ee-9a7b-0c1d2e3f4a5b",
                     "PID:C9300-48P,SN:FCW2140L0GH"):
            with self.subTest(line):
                self.assertEqual(self._kinds(line), set())


class TestNxos(_Case):
    CONFIG = ("!Command: show running-config\n!Time: Wed Dec 30 12:01:01 2026\nversion 10.3(3) Bios:version 05.47\nswitchname PLUM-N9K\n"
              "vrf context PLUM-PROD\nrouter bgp 65010\n  template peer LEAFS\n    password 0 kettleblue\n"
              "  neighbor 10.1.1.9\n    inherit peer LEAFS\n    vrf PLUM-PROD\n")

    def test_a_config_passes_and_comes_back(self) -> None:
        res = sanitize_text(self.CONFIG)
        out = res.files[0].content
        self.assertEqual((res.files[0].vendor, res.leak_check.findings, res.warnings), ("cisco_nxos", [], []))
        for real in ("PLUM", "LEAFS", WORD):
            self.assertNotIn(real, out)
        self.assertIn("!Command: show running-config\n!Time:", out)
        self.assertIn("template peer OBJ_", out)
        back = rehydrate_text(out, res.session_map).text
        self.assertEqual(back, self.CONFIG.replace(WORD, "<SECRET_REMOVED_001>"))

    def test_a_snippet_without_signs_is_still_cleaned(self) -> None:
        text = "hostname PLUM-X\nkey chain KC\n  key 1\n    key-octet-string 0 kettleblue\nip msdp password 10.1.1.9 kettleblue\n"
        for mode in ("standard", "tac"):
            self.assertNotIn(WORD, self.out(text, mode))


class TestAsa(_Case):
    CONFIG = (": Saved\n:\nASA Version 9.18(3)\n!\nhostname PLUM-ASA\nname 10.1.1.9 PLUM-DC1\ninterface GigabitEthernet0/0\n nameif outside\n"
              "interface GigabitEthernet0/1\n nameif plum-partner\nobject network PLUM-WEB\n host 10.1.1.9\n"
              "access-list PLUM_IN extended permit tcp any object PLUM-WEB eq https\naccess-group PLUM_IN in interface plum-partner\n"
              "nat (plum-partner,outside) source static PLUM-WEB interface\nroute plum-partner 10.2.0.0 255.255.0.0 10.1.1.9 1\n"
              "banner login Property of Plum Bank\nbanner login Go away\ntunnel-group PLUM-VPN general-attributes\n"
              " default-group-policy PLUM-GP\nfailover key kettleblue\n: end\n")

    def test_a_config_passes_and_comes_back(self) -> None:
        res = sanitize_text(self.CONFIG)
        out = res.files[0].content
        self.assertEqual((res.files[0].vendor, res.leak_check.findings, res.warnings), ("cisco_asa", [], []))
        self.assertNotIn("plum", out.lower())
        self.assertNotIn(WORD, out)
        for kept in (" nameif outside\n", ",outside) source static ", " interface\nroute ", "failover key <SECRET_REMOVED_001>\n: end\n"):
            self.assertIn(kept, out)
        back = rehydrate_text(out, res.session_map).text
        self.assertEqual(back, self.CONFIG.replace(WORD, "<SECRET_REMOVED_001>"))

    def test_snmp_host_keeps_its_address(self) -> None:
        head = "ASA Version 9.18(3)\n"
        for line in ("snmp-server host inside 10.1.1.9 community kettleblue version 2c", "snmp-server host inside 10.1.1.9 poll community 8 kettleblue"):
            out = self.out(head + line + "\n", "tac")
            self.assertEqual(out, head + line.replace(WORD, "<SECRET_REMOVED_001>") + "\n")

    def test_the_kind_of_password_stays_readable(self) -> None:
        out = self.out("ASA Version 9.18(3)\nusername joe password kettleblue encrypted privilege 15\n", "tac")
        self.assertIn("password <SECRET_REMOVED_001> encrypted privilege 15", out)


class TestFtd(_Case):
    CONFIG = (": Saved\n:\nNGFW Version 7.2.5\n!\nhostname PLUM-FTD\ninterface Ethernet1/2\n nameif plum-in\nobject network PLUM-NET\n subnet 10.1.0.0 255.255.0.0\n"
              "access-list CSM_FW_ACL_ remark rule-id 268435456: ACCESS POLICY: Plum Bank Leeds - Mandatory\n"
              "access-list CSM_FW_ACL_ remark rule-id 268435456: L7 RULE: Allow Plum Web\n"
              "access-list CSM_FW_ACL_ advanced permit tcp ifc plum-in object PLUM-NET ifc outside any rule-id 268435456\n"
              "access-group CSM_FW_ACL_ global\n")

    def test_a_config_passes_and_comes_back(self) -> None:
        res = sanitize_text(self.CONFIG)
        out = res.files[0].content
        self.assertEqual((res.files[0].vendor, res.leak_check.findings, res.warnings), ("cisco_ftd", [], []))
        self.assertNotIn("plum", out.lower())
        self.assertIn("access-list CSM_FW_ACL_ remark rule-id 268435456: ACCESS POLICY: OBJ_", out)
        self.assertIn(" - Mandatory\n", out)
        self.assertEqual(rehydrate_text(out, res.session_map).text, self.CONFIG)

    def test_a_rule_has_one_name_in_config_and_log(self) -> None:
        log = "Dec 30 12:01:01 h %FTD-1-430003: ACPolicy: Plum Bank Leeds, AccessControlRuleName: Allow Plum Web, User: jkettle, Client: SSL client\n"
        res = sanitize_bundle([("file_1", self.CONFIG), ("file_2", log)])
        rule = re.search(r"L7 RULE: (\S+)", res.files[0].content).group(1)
        self.assertIn(f"AccessControlRuleName: {rule}, User: ", res.files[1].content)
        self.assertNotIn("jkettle", res.files[1].content)
        self.assertEqual(rehydrate_text(res.files[1].content, res.session_map).text, log)

    def test_registration_key_and_nat_id_are_removed(self) -> None:
        for text in ("configure manager add 10.1.1.9 kettleblue plumnat77\n", "> configure manager add DONTRESOLVE kettleblue plumnat77 FMC1\n"):
            for mode in ("standard", "tac"):
                res = sanitize_text(text, mode=mode)
                out = res.files[0].content
                self.assertEqual(res.files[0].vendor, "cisco_ftd")
                self.assertNotIn(WORD, out)
                self.assertNotIn("plumnat77", out)
                self.assertTrue(res.leak_check.passed)


class TestVendorMixUps(_Case):
    """A line such as "configure firewall ..." must not turn a Cisco device into Extreme EXOS."""

    SNMP = f"snmp-server user jkettle PLUM v3 engineID 80000009 encrypted auth sha {WORD} priv aes 128 {WORD}x9\n"
    FTD_LINES = ("configure high-availability disable", "configure firewall transparent", "configure ssh-access-list 10.0.0.0/8",
                 "configure https-access-list 10.0.0.0/8", "> configure firewall routed")

    def test_ftd_commands_alone_and_with_config(self) -> None:
        head = "Model                     : Cisco Firepower 1120 Threat Defense (78) Version 7.2.4 (Build 165)\n"
        for line in self.FTD_LINES:
            for text in (line + "\n", f"{line}\n{self.SNMP}", f"{head}{line}\r\n{self.SNMP}"):
                for mode in ("standard", "tac"):
                    with self.subTest(text=text, mode=mode):
                        res = sanitize_text(text, mode=mode)
                        self.assertEqual(res.files[0].vendor, "cisco_ftd")
                        self.assertNotIn(WORD, res.files[0].content)

    def test_clear_cisco_signs_beat_one_configure_line(self) -> None:
        for vendor, head in (("cisco_ftd", "NGFW Version 7.2.5\n"), ("cisco_asa", "ASA Version 9.18(3)\n"),
                             ("cisco_nxos", "version 10.3(3) Bios:version 05.47\nfeature bgp\n")):
            for line in ("configure widget plum", "configure session plum", "configure revert timer 5"):
                with self.subTest(vendor=vendor, line=line):
                    self.assertEqual(sanitize_text(f"{head}{line}\n").files[0].vendor, vendor)
        self.assertEqual(sanitize_text(IOS + "configure revert timer 5\n").files[0].vendor, "cisco_ios")

    def test_exos_stays_exos(self) -> None:
        for text in ('configure snmp sysName "PLUM"\n', "create vlan plum\n", "configure vlan plum tag 10\nenable stpd s0\n",
                     "# Module devmgr configuration.\nconfigure vlan plum tag 10\nname 10.1.1.1 x\n"):
            with self.subTest(text=text):
                self.assertEqual(sanitize_text(text).files[0].vendor, "exos")

    def test_the_port_after_sshpass_is_not_a_password(self) -> None:
        out = self.out(IOS + f"sshpass -p {WORD} ssh -p 2222 x\nsshpass -e ssh -p 2222 x\n")
        self.assertNotIn(WORD, out)
        self.assertEqual(out.count("ssh -p 2222"), 2)


class TestUnsupportedVendors(unittest.TestCase):
    NXOS = ("version 10.3(3)\nhostname PLUM-N9K\nfeature bgp\nsnmp-server user admin network-admin auth md5 "
            "0x1234567890abcdef1234567890abcdef priv 0x1234567890abcdef1234567890abcdee localizedkey\n")
    SAMPLES = {
        "cisco_iosxr": "hostname PLUM-XR\ninterface Bundle-Ether10\n ipv4 address 10.1.1.1 255.255.255.0\n",
        "junos": "set system host-name PLUM-J1\nset interfaces ge-0/0/0 unit 0\n",
        "arista_eos": "hostname PLUM-SW1\ninterface Ethernet1\n no switchport\n",
        "unknown": "widget one\nwidget two\n",
    }

    def test_every_one_is_blocked_with_a_warning(self) -> None:
        self.assertEqual(set(self.SAMPLES), set(UNSUPPORTED_VENDORS))
        for vendor, text in self.SAMPLES.items():
            for mode in ("standard", "tac"):
                with self.subTest(vendor=vendor, mode=mode):
                    res = sanitize_text(text, mode=mode)
                    self.assertEqual(res.files[0].vendor, vendor)
                    self.assertFalse(res.leak_check.passed)
                    self.assertIn((0, "unsupported_vendor"), [(f.line_number, f.finding_type) for f in res.leak_check.findings])
                    self.assertIn("not supported", res.files[0].warnings[0])

    def test_arista_streaming_key_is_removed(self) -> None:
        text = "daemon TerminAttr\n exec /usr/bin/TerminAttr -cvaddr=10.1.1.9:9910 -cvauth=key,kettleblue -cvvrf=MGMT\n"
        for mode in ("standard", "tac"):
            self.assertIn("-cvauth=key,<SECRET_REMOVED_001> -cvvrf=", sanitize_text(text, mode=mode).files[0].content)

    def test_nxos_snmp_hashes_are_removed(self) -> None:
        for mode in ("standard", "tac"):
            out = sanitize_text(self.NXOS, mode=mode).files[0].content
            self.assertNotIn("0x1234", out)
            self.assertIn("auth md5 <SECRET_UNCOMPARABLE_001> priv <SECRET_UNCOMPARABLE_002> localizedkey", out)

    def test_ios_is_not_mistaken_for_its_relatives(self) -> None:
        extra = [
            "interface TenGigabitEthernet1/1/0/1\n switchport mode trunk\n",  # four numbers on a StackWise Virtual pair
            "vrf definition RED\n rd 65010:1\n",
            "interface Gi0/1\n description to NX-OS feature bgp nameif outside\n",
            "ipv6 access-list V6\n permit ipv6 any any\n",
            "interface Ethernet0\n no ip address\n",  # ISR with a VDSL port
            "interface Ethernet0/1\n no shutdown\n",
            "interface Gi0/1\n description to PLUM-SW1 interface Ethernet1 management ssh\n",
            "Dec 30 12:01:01 PLUM-R1 77: Dec 30 08:01:01.123 GST: %LINK-3-UPDOWN: Interface Gi0/1, changed state to down\n",
            "Dec 30 12:01:01.123 GST: %SYS-5-RESTART: System restarted\n",
            "PLUM-R1#show lldp neighbors detail\nSystem Description:\nArista Networks EOS version 4.30.2F running on an Arista Networks DCS-7050SX3\n",
            "PLUM-R1#show cdp neighbors detail\nDevice ID: PLUM-N9K\nVersion :\nCisco Nexus Operating System (NX-OS) Software\n",
        ]
        for text in extra:
            with self.subTest(text):
                res = sanitize_text(IOS + text)
                self.assertEqual(res.files[0].vendor, "cisco_ios")
                self.assertTrue(res.leak_check.passed, res.leak_check.findings)

    def test_empty_input_is_not_flagged(self) -> None:
        self.assertTrue(sanitize_text(" \n\n").leak_check.passed)

    def test_command_line_needs_the_risk_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src, receipt = Path(tmp) / "n9k.cfg", Path(tmp) / "r.json"
            src.write_text(self.SAMPLES["junos"] + "snmp-server community kettleblue RO\n", encoding="utf-8")

            def run(*args):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = cli.main(["sanitize", str(src), "--receipt", str(receipt), *args])
                return code, out.getvalue(), err.getvalue()

            code, out, err = run()
            self.assertEqual((code, out), (2, ""))
            self.assertIn("file_1:0 (whole file) [unsupported_vendor]", err)
            code, out, _ = run("--override", "file_1:0")
            self.assertEqual(code, 0)
            self.assertNotIn("kettleblue", out)
            saved = json.loads(receipt.read_text(encoding="utf-8"))
        self.assertEqual(saved["overrides"], [
            {"file_label": "file_1", "line_number": 0, "finding_type": "unsupported_vendor", "acknowledged": True}])
        self.assertEqual(saved["inputs"][0]["vendor"], "junos")

    def test_accepting_line_1_does_not_accept_the_file(self) -> None:
        res = sanitize_text("widget password kettleblue\n")
        self.assertEqual([f.line_number for f in res.leak_check.findings], [0, 1])
        self.assertFalse(build_audit_receipt(res)["leak_check"]["passed"])


if __name__ == "__main__":
    unittest.main()
