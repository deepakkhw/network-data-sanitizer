"""Speed shortcuts must stay quick and must never change what is masked."""

import time
import unittest

import sanitizer


def _config(lines: int) -> str:
    out = ["hostname PLUM-R1"]
    for i in range(lines // 5):
        out += [f"interface Vlan{i % 4000}", f" description site {i} uplink",
                f" ip address 10.{i // 250 % 250}.{i % 250}.1 255.255.255.0", " no shutdown", "!"]
    return "\n".join(out)


class TestSpeed(unittest.TestCase):
    def test_large_config_is_quick(self) -> None:
        # Normally about 0.5 s per MB; the wide margin only catches a slow algorithm
        text = _config(40000)
        start = time.perf_counter()
        result = sanitizer.sanitize_text(text)
        seconds_per_mb = (time.perf_counter() - start) / (len(text) / 1e6)
        self.assertTrue(result.leak_check.passed)
        self.assertLess(seconds_per_mb, 3.0)

    def test_no_address_stays_cached_after_a_run(self) -> None:
        sanitizer.sanitize_text("interface Gi0/1\n ip address 10.77.88.99 255.255.255.0\n")
        self.assertEqual(sanitizer._parse_ipv4.cache_info().currsize, 0)


class TestShortcutsKeepEveryMatch(unittest.TestCase):
    """Each case sits behind a quick check that could wrongly skip the real pattern."""

    def _clean(self, text: str) -> str:
        return sanitizer.sanitize_text(text).files[0].content

    def test_values_in_unusual_positions(self) -> None:
        cases = {
            "router bgp 3356": "3356",
            "set\tas 3356": "3356",
            "neighbor 10.1.1.1 AS 3356 up": "3356",
            "10.9.9.9     4    3356   10  10": "3356",
            "rd 3356:77": "3356",
            "arp 10.1.1.1 AABB.CC11.2233 ARPA": "AABB.CC11.2233",
            "mac aa-bb-cc-11-22-33": "aa-bb-cc-11-22-33",
            "route 2620:1:2:3:4:5:6:7": "2620:1:2:3:4:5:6:7",
            "log from core.plum.example, ok": "plum.example",
            "PASSWORD = ZqValue-11": "ZqValue-11",
            "caf\u00e9 snmp-server community ZqComm-22 RO": "ZqComm-22",
            "Serial Number: FOC1234X0YZ": "FOC1234X0YZ",
        }
        for line, secret in cases.items():
            with self.subTest(line=line):
                self.assertNotIn(secret, self._clean("hostname PLUM-R1\n" + line + "\n"))

    def test_many_names_are_all_replaced_everywhere(self) -> None:
        names = [f"PLUM-SW{i}" for i in range(80)]  # above the limit for one combined pattern
        text = "\n".join([f"username {n} privilege 1" for n in names] + [f"seen {n}, twice {n}" for n in names])
        clean = self._clean("hostname PLUM-R1\n" + text)
        self.assertNotIn("PLUM", clean)


if __name__ == "__main__":
    unittest.main()
