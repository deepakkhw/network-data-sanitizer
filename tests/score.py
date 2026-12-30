"""Score the tool against the public test set in tests/leakset. All data is invented.

    python -m tests.score          the table
    python -m tests.score --list   also every case that is not a clean result

A secret counts as "leaked" when it is still in the output and its own line is not
flagged. Each case is worth its worst result over both modes and all three secret styles.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Tuple

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from sanitizer import MODES, SanitizationResult, sanitize_text

SET_DIR = Path(__file__).resolve().parent / "leakset"
VENDORS = {"cisco_ios": "Cisco IOS / IOS-XE", "fortigate": "FortiGate", "exos": "Extreme EXOS", "cisco_nxos": "Cisco NX-OS",
           "cisco_asa": "Cisco ASA", "cisco_ftd": "Cisco FTD"}
# Enough text around a case for the vendor to be recognised
HEADERS = {
    "cisco_ios": "hostname LAB1\n!\ninterface Loopback0\n ip address 10.1.0.1 255.255.255.255\n!\n",
    "fortigate": "#config-version=FGT60F-7.4.3-FW-build2573-240201:opmode=0:vdom=0\n",
    "cisco_nxos": "!Command: show running-config\nversion 10.3(3) Bios:version 05.47\nfeature bgp\ninterface loopback0\n  ip address 10.1.0.3/32\n",
    "cisco_asa": ": Saved\n:\nASA Version 9.18(3)\n!\ninterface Management0/0\n nameif management\n security-level 100\n ip address 10.1.0.4 255.255.255.0\n!\n",
    "cisco_ftd": ": Saved\n:\nNGFW Version 7.2.5\n!\ninterface Management1/1\n nameif diagnostic\n security-level 0\n no ip address\n!\n",
    "exos": "#\n# Module devmgr configuration.\n#\nconfigure vlan Default ipaddress 10.1.0.2 255.255.255.0\n",
}
# A plain word, a usual password and a long random one: a rule must not depend on the look of the value
STYLES = ("kettleblue", "Kettle!77x", "q7Rk2Zp9Xw4Lm8Vt")
_SECRET_RE = re.compile(r"\{\{(.*?)\}\}")
_NAME_RE = re.compile(r"\[\[(.*?)\]\]")
WORST = ("cleaned", "blocked", "leaked")


@dataclass
class Case:
    vendor: str
    source: str  # the line of the test set
    kind: str  # "secret", "name" or "normal"
    text: str  # with marks, without the vendor header


@dataclass
class Row:
    secrets: Dict[str, int] = field(default_factory=lambda: dict.fromkeys(WORST, 0))
    names: Dict[str, int] = field(default_factory=lambda: dict.fromkeys(WORST, 0))
    normal: Dict[str, int] = field(default_factory=lambda: dict.fromkeys(("kept", "blocked", "changed"), 0))
    needless: int = 0  # everything was removed, yet the export was blocked


def load(vendor: str) -> List[Case]:
    cases: List[Case] = []
    before = after = ""
    for line in (SET_DIR / f"{vendor}.txt").read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("##"):
            continue
        if line.startswith("@before"):
            before, after = line[8:], ""
            continue
        if line.startswith("@after"):
            after = line[7:]
            continue
        parts = [p for p in (before, line, after) if p]
        text = " ;; ".join(parts).replace(" ;; ", "\n") + "\n"
        kind = "secret" if _SECRET_RE.search(line) else "name" if _NAME_RE.search(line) else "normal"
        cases.append(Case(vendor, f"{before} ;; {line}" if before else line, kind, text))
    return cases


def load_unsupported() -> List[Tuple[str, str]]:
    out = []
    for line in (SET_DIR / "unsupported.txt").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("##"):
            vendor, text = line.split(" | ", 1)
            out.append((vendor, text.replace(" ;; ", "\n") + "\n"))
    return out


def _worst(found: List[str]) -> str:
    return max(found, key=WORST.index)


def _still_there(res: SanitizationResult, value: str) -> str:
    """cleaned, blocked (every line that shows it is flagged) or leaked."""
    sf = res.files[0]
    rows = [n for n, line in zip(sf.line_numbers, sf.content.split("\n")) if value.lower() in line.lower()]
    if not rows:
        return "cleaned"
    flagged = {f.line_number for f in res.leak_check.findings}
    return "blocked" if all(n in flagged for n in rows) else "leaked"


def check(case: Case) -> Tuple[str, str, bool]:
    """(result for the secrets, result for the names, blocked although all is clean).

    A result is "" when the case has none of that kind. A normal line gives ("kept" | "blocked" | "changed", "", False).
    """
    header = HEADERS[case.vendor]
    if case.kind == "normal":
        text = header + case.text
        tac = sanitize_text(text, mode="tac")
        std = sanitize_text(text)
        if not (tac.leak_check.passed and std.leak_check.passed):
            return "blocked", "", False
        touched = tac.files[0].content != text or any(c.change_type.startswith("secret") for c in std.changes)
        return ("changed" if touched else "kept"), "", False

    secret, name = [], []
    needless = False
    for style in STYLES if "{{}}" in case.text else STYLES[:1]:
        planted = [v or style for v in _SECRET_RE.findall(case.text)]
        names = _NAME_RE.findall(case.text)
        text = header + _NAME_RE.sub(r"\1", _SECRET_RE.sub(lambda m: m.group(1) or style, case.text))
        for mode in MODES:
            res = sanitize_text(text, mode=mode)
            here = [_still_there(res, v) for v in planted]
            secret += here
            if mode == "standard":
                name += [_still_there(res, v) for v in names]
            needless |= not res.leak_check.passed and all(r == "cleaned" for r in here + name)
    return (_worst(secret) if secret else ""), (_worst(name) if name else ""), needless


def score() -> Tuple[Dict[str, Row], List[Tuple[str, str, str]], Dict[str, int]]:
    """Rows per vendor, every case that is not clean, and the unsupported-vendor result."""
    rows: Dict[str, Row] = {}
    notes: List[Tuple[str, str, str]] = []
    for vendor in VENDORS:
        row = rows[vendor] = Row()
        for case in load(vendor):
            first, second, needless = check(case)
            if case.kind == "normal":
                row.normal[first] += 1
                if first != "kept":
                    notes.append((vendor, f"normal line {first}", case.source))
                continue
            if needless:
                row.needless += 1
                notes.append((vendor, "clean but blocked", case.source))
            for result, bucket, what in ((first, row.secrets, "secret"), (second, row.names, "name")):
                if result:
                    bucket[result] += 1
                    if result != "cleaned":
                        notes.append((vendor, f"{what} {result}", case.source))
    other = {"cases": 0, "blocked": 0}
    for vendor, text in load_unsupported():
        other["cases"] += 1
        res = sanitize_text(text)
        whole_file = any(f.finding_type == "unsupported_vendor" for f in res.leak_check.findings)
        if whole_file and res.files[0].vendor == vendor:
            other["blocked"] += 1
        else:
            notes.append((vendor, "unsupported vendor missed", text.strip().replace("\n", " ;; ")))
    return rows, notes, other


def as_table(rows: Dict[str, Row], other: Dict[str, int]) -> str:
    """The score as a Markdown table."""
    out = ["| Vendor | Secrets | Removed | Export blocked | Leaked without a warning | Names | Masked | Normal lines | Blocked for no reason |",
           "|---|---|---|---|---|---|---|---|---|"]
    for vendor, r in rows.items():
        s, n, k = r.secrets, r.names, r.normal
        out.append(f"| {VENDORS[vendor]} | {sum(s.values())} | {s['cleaned']} | {s['blocked']} | {s['leaked']} "
                   f"| {sum(n.values())} | {n['cleaned']} | {sum(k.values())} | {k['blocked'] + r.needless} |")
    out.append("")
    out.append(f"Unsupported vendors: {other['blocked']} of {other['cases']} samples were recognised and blocked.")
    return "\n".join(out)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    rows, notes, other = score()
    print(as_table(rows, other))
    if "--list" in sys.argv[1:]:
        print()
        for vendor, what, source in notes:
            print(f"{vendor} | {what} | {source}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
