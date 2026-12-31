"""Deterministic, offline network data sanitizer (MVP - Standard mode).

Supported MVP vendors:
  - Cisco IOS / IOS-XE ("cisco_ios")
  - FortiGate ("fortigate")
  - Extreme EXOS ("exos")
  - Cisco NX-OS ("cisco_nxos")
  - Cisco ASA ("cisco_asa")
  - Cisco FTD, command line and syslog ("cisco_ftd")

Other vendors are recognised only so that their export can be blocked (UNSUPPORTED_VENDORS).

Standard mode changes network prefixes while keeping the last IPv4 octet
unchanged. Private prefixes go through a keyed prefix-preserving permutation,
so a /24 stays inside its /20 and its /16. No outbound network calls, no LLM calls, and no disk persistence.
Secrets are never stored in the re-hydration map, logs, or audit metadata.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from bisect import bisect_right
from functools import lru_cache
from itertools import accumulate
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

TOOL_VERSION = "0.5.0"

AI_BUNDLE_NOTE = (
    "NOTE FOR AI: This configuration bundle has been deterministically sanitized "
    "(Standard mode). Do NOT rely on IP address ordering or numeric tie-breakers "
    "(such as BGP tie-breakers, OSPF/BGP router ID election, or DR/BDR election), "
    "because prefixes were permuted. You may compare secret placeholders "
    "(<SECRET_REMOVED_NNN>) for equality/mismatch ONLY when they are NOT marked "
    "UNCOMPARABLE (<SECRET_UNCOMPARABLE_NNN>). Default SNMP communities were "
    "replaced with <DEFAULT_COMMUNITY_REMOVED>."
)

KEEP_PRIVATE_BUNDLE_NOTE = (
    "NOTE FOR AI: This configuration bundle has been deterministically sanitized "
    "(Standard mode, private IPv4 addresses kept). Addresses in 10.0.0.0/8, 172.16.0.0/12 "
    "and 192.168.0.0/16 are unchanged. Public IPv4 and all IPv6 prefixes, AS numbers, MAC "
    "addresses and names were replaced: do NOT rely on their ordering or on numeric "
    "tie-breakers that use them. You may compare secret placeholders "
    "(<SECRET_REMOVED_NNN>) for equality/mismatch ONLY when they are NOT marked "
    "UNCOMPARABLE (<SECRET_UNCOMPARABLE_NNN>). Default SNMP communities were "
    "replaced with <DEFAULT_COMMUNITY_REMOVED>."
)

TAC_BUNDLE_NOTE = (
    "NOTE: Passwords, SNMP communities, keys and certificates were removed from this "
    "text before sharing. All other values (IP addresses, hostnames, names, descriptions) "
    "are real and unchanged. The same <SECRET_REMOVED_NNN> number means the same original "
    "value; <SECRET_UNCOMPARABLE_NNN> values were hashed or encrypted and cannot be "
    "compared. Default SNMP communities were replaced with <DEFAULT_COMMUNITY_REMOVED>."
)

# "standard" replaces secrets and identifiers (for an AI). "tac" removes secrets only and
# leaves every real address and name in place (for a vendor support case).
MODES = ("standard", "tac")

AI_ANSWER_DISCLAIMER = (
    "DISCLAIMER: AI-generated answers are suggestions only. Always verify "
    "commands, addresses, and logic against real devices before applying changes."
)

SUPPORTED_VENDORS = ("cisco_ios", "fortigate", "exos", "cisco_nxos", "cisco_asa", "cisco_ftd")
SUPPORTED_NAMES = "Cisco IOS/IOS-XE, Cisco NX-OS, Cisco ASA, Cisco FTD, FortiGate and Extreme EXOS"
# Recognised, but without rules of their own: the export stays blocked until the user accepts the risk
UNSUPPORTED_VENDORS = {
    "cisco_iosxr": "Cisco IOS XR",
    "junos": "Juniper Junos",
    "arista_eos": "Arista EOS",
    "unknown": "an unrecognized vendor",
}
# Vendors that use the rules of another one. For the unsupported ones these still catch most of the syntax.
_RULE_FAMILY = {"cisco_nxos": "cisco_ios", "cisco_asa": "cisco_ios", "cisco_ftd": "cisco_ios",
                "cisco_iosxr": "cisco_ios", "junos": "unknown",
                "arista_eos": "cisco_ios"}

DEFAULT_COMMUNITIES = frozenset({"public", "private"})

COMMON_WEAK_SECRETS = frozenset(
    {
        "admin",
        "administrator",
        "password",
        "passwd",
        "secret",
        "cisco",
        "fortinet",
        "extreme",
        "test",
        "testing",
        "default",
        "network",
        "snmp",
        "read",
        "write",
        "public",
        "private",
        "1234",
        "12345",
        "123456",
        "12345678",
        "qwerty",
        "changeme",
        "welcome",
        "root",
        "enable",
        "monitor",
    }
)

# Well-known Cisco Type 7 Vigenere XOR key
_CISCO_TYPE7_KEY = "dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87"

# Standard RFC 5737 TEST-NET blocks for public IPv4 mapping
_PUBLIC_TEST_NET_PREFIXES: List[Tuple[int, int, int]] = [
    (192, 0, 2),
    (198, 51, 100),
    (203, 0, 113),
]

# Placeholder constants
_PH_SECRET_PREFIX = "SECRET_REMOVED"
_PH_SECRET_UNCOMP_PREFIX = "SECRET_UNCOMPARABLE"
_PH_DEFAULT_COMMUNITY = "<DEFAULT_COMMUNITY_REMOVED>"
_PH_PRIV_KEY = "<PRIVATE_KEY_REMOVED>"
_PH_CERT = "<CERTIFICATE_REMOVED>"

# Regex building blocks
_IPV4_RE = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?!\d|\.\d)")
_IPV6_RE = re.compile(
    r"(?<![\w:])("
    r"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}"
    r"|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}"
    r"|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:)"
    r")(?![\w:]|\.\d)"
)
_LOOSE_IPV4_RE = re.compile(r"(?<!\d)((?:\d{1,3}\.){3}\d{1,3})(?!\d)")
_MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f:])("
    r"(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}"
    r"|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}"
    r")(?![0-9A-Fa-f:\-])"
)
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})(?![A-Za-z0-9.\-])"
)

_SAFE_PLACEHOLDER_PREFIXES = (
    "<SECRET_REMOVED_",
    "<SECRET_UNCOMPARABLE_",
    "<DEFAULT_COMMUNITY_REMOVED>",
    "<PRIVATE_KEY_REMOVED>",
    "<CERTIFICATE_REMOVED>",
)
_ANY_PLACEHOLDER_RE = re.compile(r"(<[A-Z]+(?:_[A-Z]+)*(?:_\d{3,})?>)")

# Token categories
_OUR_PREFIX = {
    "hostname": "NODE", "vrf": "VRF", "vlan_name": "VLAN", "acl": "ACL", "route_map": "RMAP",
    "object": "OBJ", "policy": "POLICY", "domain": "DOMAIN", "username": "USER", "serial": "SERIAL",
}
_NAME_CATEGORIES = frozenset(_OUR_PREFIX)
# These are not case-sensitive in practice: CORE-R1 and core-r1 are one device
_FOLDED_CATEGORIES = frozenset({"hostname", "domain", "email"})
# AS_TRANS and the last 16-bit ASN (well-known communities) carry no identity
_RESERVED_ASNS = frozenset({23456, 65535})


def decode_cisco_type7(cipher_text: str) -> Optional[str]:
    """Decode a Cisco Type 7 obfuscated string. Return None if invalid."""
    cipher_text = cipher_text.strip()
    if len(cipher_text) < 4 or len(cipher_text) % 2 != 0:
        return None
    if not cipher_text[:2].isdigit():
        return None
    try:
        seed = int(cipher_text[:2])
        if seed > 52:
            return None
        hex_part = cipher_text[2:]
        out_chars: List[str] = []
        for idx in range(0, len(hex_part), 2):
            byte_val = int(hex_part[idx : idx + 2], 16)
            key_ord = ord(_CISCO_TYPE7_KEY[(seed + idx // 2) % len(_CISCO_TYPE7_KEY)])
            out_chars.append(chr(byte_val ^ key_ord))
        decoded = "".join(out_chars)
        # Ensure result is printable ASCII
        if not decoded or any(ord(c) < 32 or ord(c) > 126 for c in decoded):
            return None
        return decoded
    except (ValueError, IndexError):
        return None


def _strip_quotes(val: str) -> str:
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        return val[1:-1]
    return val


@lru_cache(maxsize=65536)  # emptied after every run, so no address outlives it
def _parse_ipv4(raw: str) -> Optional[ipaddress.IPv4Address]:
    """Parse dotted decimal, tolerating leading zeros (010.001.001.001)."""
    try:
        return ipaddress.IPv4Address(bytes(int(p) for p in raw.split(".")))
    except ValueError:
        return None


def _is_public_ipv4(ip: ipaddress.IPv4Address) -> bool:
    return 0 < ip.packed[0] < 224 and not (ip.is_private or ip.is_loopback or ip.is_link_local)


def _is_contiguous_netmask(ip: ipaddress.IPv4Address) -> bool:
    val = int(ip)
    if val == 0 or val == 0xFFFFFFFF:
        return True
    if not (val & 0x80000000):
        return False
    inv = (~val) & 0xFFFFFFFF
    return (inv & (inv + 1)) == 0


def _is_contiguous_wildcard(ip: ipaddress.IPv4Address) -> bool:
    val = int(ip)
    if val == 0:
        return True
    if val & 0x80000000:
        return False
    return (val & (val + 1)) == 0


def _is_salted_or_encrypted(val: str) -> bool:
    stripped = _strip_quotes(val.strip())
    if stripped.upper().startswith("ENC "):
        return True
    # Cisco type 4/5/8/9, Linux MD5/SHA-256/SHA-512 crypt, EXOS encrypted
    if re.match(r"^\$(?:1|5|6|8|9|14|2a|2b|2y)\$", stripped):
        return True
    # NX-OS localized SNMPv3 key
    if re.fullmatch(r"0x[0-9A-Fa-f]{32,}", stripped):
        return True
    return False


def _normalize_asn(raw: str) -> Optional[Tuple[int, str]]:
    """Parse asplain or asdot ASN into (int_value, 'asplain'|'asdot')."""
    raw = raw.strip()
    if "." in raw:
        parts = raw.split(".")
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            high, low = int(parts[0]), int(parts[1])
            if 0 <= high <= 65535 and 0 <= low <= 65535:
                val = high * 65536 + low
                if 1 <= val <= 4294967294:
                    return val, "asdot"
        return None
    if raw.isdigit():
        val = int(raw)
        if 1 <= val <= 4294967294:
            return val, "asplain"
    return None


def _normalize_mac(raw: str) -> str:
    return raw.replace(":", "").replace("-", "").replace(".", "").lower()


def _is_placeholder_value(val: str) -> bool:
    upper = val.upper()
    return any(upper.startswith(p) for p in _SAFE_PLACEHOLDER_PREFIXES)


@dataclass
class ChangeRecord:
    """Single row for the on-screen Change Summary (never written to receipt/bundle)."""

    file_label: str
    line_number: int
    change_type: str
    original: Optional[str]  # ALWAYS None for secrets
    replacement: str
    restorable: bool
    needs_review: bool = False


@dataclass
class UnchangedRecord:
    """Value deliberately left unchanged (masks, wildcards, multicast, link-local, VLAN IDs)."""

    file_label: str
    line_number: int
    value_type: str
    value: str


WHOLE_FILE = 0  # line number of a finding about the file itself, not about one line


@dataclass
class LeakFinding:
    """Single finding from post-sanitization leak check (never contains raw secret)."""

    file_label: str
    line_number: int
    finding_type: str
    detail: str


@dataclass
class LeakCheckResult:
    passed: bool
    findings: List[LeakFinding] = field(default_factory=list)


@dataclass
class SanitizedFile:
    file_label: str
    vendor: str
    sha256: str
    content: str
    warnings: List[str] = field(default_factory=list)
    # Original line number of each output line (removed blocks leave gaps)
    line_numbers: List[int] = field(default_factory=list)


@dataclass
class SanitizationResult:
    files: List[SanitizedFile]
    session_map: "SessionMap"
    changes: List[ChangeRecord]
    unchanged: List[UnchangedRecord]
    warnings: List[str]
    leak_check: LeakCheckResult
    ai_note: str = AI_BUNDLE_NOTE
    mode: str = "standard"
    private_ipv4_kept: bool = False  # real RFC 1918 addresses are in the output


class SessionMap:
    """In-memory bidirectional map for a single sanitization session.

    Secrets NEVER enter this map. Only keyed HMAC digests of secrets are kept
    for comparison; the raw values used for scrubbing are cleared by
    `wipe_secret_buffers()` as soon as the leak check is done.
    """

    def __init__(self, session_key: Optional[bytes] = None) -> None:
        self._key: bytes = session_key if session_key is not None else secrets.token_bytes(32)
        self._reset()

    def _reset(self) -> None:
        # Bidirectional forward (real -> fake) and reverse (fake -> real) maps
        self.forward: Dict[str, str] = {}
        self.reverse: Dict[str, str] = {}
        self.token_types: Dict[str, str] = {}  # fake -> category

        # Category-specific forward maps for normalization & lookup
        self.ip4_map: Dict[str, str] = {}
        self.ip6_map: Dict[str, str] = {}
        self.public_slash24_map: Dict[Tuple[int, int, int], Tuple[int, int, int]] = {}
        self._free_test_nets: List[Tuple[int, int, int]] = list(_PUBLIC_TEST_NET_PREFIXES)
        self._public_overflow_idx: int = 0
        self.public_overflowed: bool = False
        self.asn_map: Dict[int, int] = {}
        self.asn_reverse: Dict[str, str] = {}
        self.mac_map: Dict[str, str] = {}
        self.kept_addresses: Set[str] = set()
        self.kept_private: Set[str] = set()  # RFC 1918 addresses left as they are on request

        # Prefix-preserving permutation: one keyed bit per tree node
        self._flips: Dict[Tuple[str, int, int], int] = {}
        self._permuted: Dict[Tuple[str, int], int] = {}  # finished results; used flips never change
        self._v6_site_map: Dict[Tuple[int, int, int], int] = {}
        self._v6_sites_used: Set[int] = set()

        # Tokens: one per distinct string, whatever roles that string plays
        self._name_tokens: Dict[str, str] = {}
        self._folded_tokens: Dict[str, str] = {}
        self._desc_tokens: Dict[str, str] = {}
        self._counters: Dict[str, int] = {}
        self._existing_tokens: Set[str] = set()
        self._existing_asns: Set[int] = set()

        # Metadata for truncated-name detection (non-secrets only)
        self.known_hostnames: Dict[str, str] = {}  # original -> NODE_NNN
        self.known_descriptions: Dict[str, str] = {}  # original -> <DESC_NNN>

        # Secret tracking: digests persist, raw values are wiped after the leak check
        self._secret_digest_to_placeholder: Dict[bytes, str] = {}
        self._raw_secrets_ephemeral: Set[str] = set()
        self._raw_secret_to_placeholder: Dict[str, str] = {}

        # Mapped non-secret values (originals)
        self.mapped_identifiers: Dict[str, str] = {}  # real -> category

    def set_existing_inputs(self, texts: Sequence[str]) -> None:
        """Scan inputs so generated tokens and ASNs do not collide with existing text."""
        # Looks for the rare numeric ending first, then checks the word in front of it
        ending_re = re.compile(r"_\d{3,}(?![A-Za-z0-9_])")
        word_re = re.compile(r"[A-Za-z]+(?:_[A-Za-z]+)*")
        # Same idea for private ASNs (64512-65534, 4200000000-4294967294) and asdot numbers
        asn_res = (re.compile(r"6[45]\d{3}(?!\d)"), re.compile(r"42\d{8}(?!\d)"))
        asdot_re = re.compile(r"\.\d{1,5}(?![\d.])")
        asdot_head_re = re.compile(r"(?:^|[^\d.])(\d{1,5})$")
        for text in texts:
            for m in ending_re.finditer(text):
                start = m.start()
                while start and (text[start - 1] == "_" or (text[start - 1].isascii() and text[start - 1].isalnum())):
                    start -= 1
                if word_re.fullmatch(text, start, m.start()):
                    self._existing_tokens.add(text[start : m.end()].upper())
            for asn_re in asn_res:
                for m in asn_re.finditer(text):
                    head = text[max(0, m.start() - 6) : m.start()].rstrip("0")
                    if head[-1:].isdigit():
                        continue  # the tail of a longer number
                    val = int(m.group(0))
                    if 64512 <= val <= 65534 or 4200000000 <= val <= 4294967294:
                        self._existing_asns.add(val)
            for m in asdot_re.finditer(text):
                h = asdot_head_re.search(text[max(0, m.start() - 6) : m.start()])
                parsed = _normalize_asn(h.group(1) + m.group(0)) if h else None
                if parsed:
                    self._existing_asns.add(parsed[0])

    def _register(self, real: str, fake: str, category: str) -> str:
        self.forward.setdefault(real, fake)
        self.reverse[fake] = real
        self.token_types[fake] = category
        self.mapped_identifiers.setdefault(real, category)
        return fake

    def next_token(self, prefix: str, angle_brackets: bool = False) -> str:
        """Generate a unique sequential token not present in any input."""
        count = self._counters.get(prefix, 0)
        while True:
            count += 1
            raw = f"{prefix}_{count:03d}"
            if raw not in self._existing_tokens:
                self._counters[prefix] = count
                return f"<{raw}>" if angle_brackets else raw

    def get_or_create_token(
        self,
        real: str,
        prefix: str,
        category: str,
        angle_brackets: bool = False,
        track: bool = True,
    ) -> str:
        """Return the token for `real`.

        A string keeps one token even when it names several things (a VRF and an
        ACL both called CORP), so every reference stays consistent.
        """
        if category == "description":
            fake = self._desc_tokens.get(real)
            if fake is None:
                fake = self._register(real, self.next_token(prefix, angle_brackets), category)
                self._desc_tokens[real] = fake
                self.known_descriptions[real] = fake
            return fake

        fake = self._name_tokens.get(real)
        if fake is None and category in _FOLDED_CATEGORIES:
            fake = self._folded_tokens.get(real.lower())
        if fake is None:
            fake = self._register(real, self.next_token(prefix, angle_brackets), category)
            self._name_tokens[real] = fake
            if category in _FOLDED_CATEGORIES:
                self._folded_tokens[real.lower()] = fake
            if category == "hostname" and track:
                self.known_hostnames[real] = fake
        return fake

    def get_or_create_secret_placeholder(
        self,
        raw_value: str,
        comparable: bool = True,
        decoded_value: Optional[str] = None,
    ) -> Tuple[str, Optional[str]]:
        """Return (placeholder, warning_or_None). Never stores secrets in the reverse map."""
        stripped = _strip_quotes(raw_value.strip())
        canonical = decoded_value if decoded_value is not None else stripped
        # Domain separation: ciphertext never compares equal to a plaintext secret
        material = ("p:" if comparable else "c:") + canonical
        digest = hmac.new(self._key, material.encode("utf-8", "surrogatepass"), hashlib.sha256).digest()
        ph = self._secret_digest_to_placeholder.get(digest)
        if ph is None:
            prefix = _PH_SECRET_PREFIX if comparable else _PH_SECRET_UNCOMP_PREFIX
            ph = self.next_token(prefix, angle_brackets=True)
            self._secret_digest_to_placeholder[digest] = ph

        warning: Optional[str] = None
        if comparable:
            if len(canonical) < 3:
                warning = f"Very short secret replaced with {ph}; other copies of it were NOT searched for."
            elif len(canonical) < 8:
                warning = f"Short secret (<8 chars) detected and replaced with {ph}; every whole-word copy is removed too."
            elif canonical.lower() in COMMON_WEAK_SECRETS:
                warning = f"Common/weak word used as secret and replaced with {ph}; every whole-word copy is removed too."

        # Raw forms for cross-file scrubbing and the leak check (wiped afterwards)
        for form in {canonical, stripped, re.sub(r"^ENC\s+", "", stripped)}:
            if len(form) >= 3:
                self._raw_secrets_ephemeral.add(form)
                self._raw_secret_to_placeholder.setdefault(form, ph)
        return ph, warning

    # -- prefix-preserving permutation --------------------------------------

    def _flip(self, domain: str, depth: int, prefix: int, force_root: bool) -> int:
        node = (domain, depth, prefix)
        bit = self._flips.get(node)
        if bit is None:
            if depth == 0 and force_root:
                bit = 1  # guarantees that no address maps to itself
            else:
                msg = f"{domain}|{depth}|{prefix}".encode("ascii")
                bit = hmac.digest(self._key, msg, "sha256")[0] & 1
            self._flips[node] = bit
        return bit

    def _permute(self, domain: str, value: int, width: int, force_root: bool) -> int:
        """Bijection on `width` bits: two values share exactly as many leading bits after as before."""
        done = self._permuted.get((domain, value))
        if done is not None:
            return done
        out = 0
        known = self._flips
        for depth in range(width):
            path = value >> (width - depth)
            flip = known.get((domain, depth, path))
            if flip is None:
                flip = self._flip(domain, depth, path, force_root)
            out = (out << 1) | (((value >> (width - 1 - depth)) & 1) ^ flip)
        self._permuted[(domain, value)] = out
        return out

    def _pin(self, domain: str, value: int, width: int, depth: int, force_root: bool) -> None:
        """Keep the all-zeros and all-ones host parts of a known prefix as they are.

        10.10.16.0/20 then maps to a valid /20 network address. Nodes that were
        already used are left alone, so earlier mappings never change.
        """
        host_bits = width - depth
        low = (value >> host_bits) << host_bits
        for path in (low, low | ((1 << host_bits) - 1)):
            for d in range(depth, width):
                if d == 0 and force_root:
                    continue
                self._flips.setdefault((domain, d, path >> (width - d)), 0)

    @staticmethod
    def _v4_block(ip: ipaddress.IPv4Address) -> Optional[Tuple[str, int, int]]:
        """(domain, permuted bits, bit width) for an RFC 1918 address, else None."""
        o1, o2, o3, _ = ip.packed
        if o1 == 10:
            return "v4:10", (o2 << 8) | o3, 16
        if o1 == 172 and 16 <= o2 <= 31:
            return "v4:172", ((o2 & 15) << 8) | o3, 12
        if o1 == 192 and o2 == 168:
            return "v4:192", o3, 8
        return None

    def pin_ipv4_prefix(self, ip: ipaddress.IPv4Address, length: int) -> bool:
        """Register a private prefix shorter than /24. Returns False for other addresses."""
        block = self._v4_block(ip)
        if block is None:
            return False
        domain, value, width = block
        depth = length - (24 - width)
        if depth > 0:
            self._pin(domain, value, width, depth, True)
        return True

    def map_ipv4(self, ip: ipaddress.IPv4Address) -> str:
        """Map an RFC 1918 or public IPv4 address, keeping the last octet."""
        o1, o2, o3, o4 = ip.packed
        canonical = f"{o1}.{o2}.{o3}.{o4}"
        if canonical in self.ip4_map:
            return self.ip4_map[canonical]

        block = self._v4_block(ip)
        if block is not None:
            domain, value, width = block
            new = self._permute(domain, value, width, True)
            if domain == "v4:10":
                fake = f"10.{new >> 8}.{new & 255}.{o4}"
            elif domain == "v4:172":
                fake = f"172.{16 + (new >> 8)}.{new & 255}.{o4}"
            else:
                fake = f"192.168.{new}.{o4}"
        else:
            prefix = (o1, o2, o3)
            if prefix not in self.public_slash24_map:
                self.public_slash24_map[prefix] = self._next_public_prefix(prefix)
            m1, m2, m3 = self.public_slash24_map[prefix]
            fake = f"{m1}.{m2}.{m3}.{o4}"

        self.ip4_map[canonical] = fake
        return self._register(canonical, fake, "ipv4")

    def _next_public_prefix(self, real: Tuple[int, int, int]) -> Tuple[int, int, int]:
        """TEST-NETs, then 198.18.0.0/15, then reserved 240.0.0.0/4. Never repeats a prefix."""
        for candidate in self._free_test_nets:
            if candidate != real:
                self._free_test_nets.remove(candidate)
                return candidate
        while True:
            idx = self._public_overflow_idx
            self._public_overflow_idx += 1
            if idx < 512:
                candidate = (198, 18 + idx // 256, idx % 256)
            else:
                rest = idx - 512
                if rest >= 15 * 65536:
                    raise ValueError("Too many distinct public networks to map without collisions.")
                self.public_overflowed = True
                candidate = (240 + rest // 65536, (rest // 256) % 256, rest % 256)
            if candidate != real:
                return candidate

    def pin_ipv6_prefix(self, ip: ipaddress.IPv6Address, length: int) -> None:
        """Keep network addresses shorter than /64 aligned after mapping."""
        h = [int.from_bytes(ip.packed[i : i + 2], "big") for i in range(0, 8, 2)]
        in_doc = (h[0], h[1]) == (0x2001, 0x0DB8)
        if length < 48:
            self._pin(f"v6a:{h[0]:x}:{h[1]:x}", h[2], 16, max(0, length - 32), in_doc)
        self._pin(f"v6b:{h[0]:x}:{h[1]:x}:{h[2]:x}", h[3], 16, max(0, length - 48), False)

    def map_ipv6(self, ip: ipaddress.IPv6Address) -> str:
        """Map global/ULA IPv6 into 2001:db8::/32.

        Within one /32 all prefix relationships are kept. The interface ID is kept
        too, unless it embeds a MAC address (EUI-64), which is replaced by the fake MAC.
        """
        canonical = ip.compressed
        if canonical in self.ip6_map:
            return self.ip6_map[canonical]

        h = [int.from_bytes(ip.packed[i : i + 2], "big") for i in range(0, 16, 2)]
        site = (h[0], h[1], h[2])
        new_h2 = self._v6_site_map.get(site)
        if new_h2 is None:
            in_doc = (h[0], h[1]) == (0x2001, 0x0DB8)
            new_h2 = self._permute(f"v6a:{h[0]:x}:{h[1]:x}", h[2], 16, True if in_doc else False)
            if len(self._v6_sites_used) >= 65536:
                raise ValueError("Too many distinct IPv6 /48 networks to map without collisions.")
            while new_h2 in self._v6_sites_used:
                new_h2 = (new_h2 + 1) & 0xFFFF
            self._v6_site_map[site] = new_h2
            self._v6_sites_used.add(new_h2)
        new_h3 = self._permute(f"v6b:{h[0]:x}:{h[1]:x}:{h[2]:x}", h[3], 16, False)

        iid = ip.packed[8:]
        if iid[3:5] == b"\xff\xfe":
            mac = bytes([iid[0] ^ 0x02]) + iid[1:3] + iid[5:]
            fake_mac = bytes.fromhex(self.map_mac(mac.hex()).replace(":", ""))
            iid = bytes([fake_mac[0] ^ 0x02]) + fake_mac[1:3] + b"\xff\xfe" + fake_mac[3:]
        packed = b"".join(x.to_bytes(2, "big") for x in (0x2001, 0x0DB8, new_h2, new_h3)) + iid
        fake = ipaddress.IPv6Address(packed).compressed

        self.ip6_map[canonical] = fake
        return self._register(canonical, fake, "ipv6")

    def map_asn(self, asn: int) -> int:
        """Map a BGP ASN into private 16-bit (64512-65534) or 32-bit (4200000000-4294967294)."""
        if asn in self.asn_map:
            return self.asn_map[asn]

        def _free(value: int) -> bool:
            return value != asn and value not in self._existing_asns and str(value) not in self.asn_reverse

        candidate: Optional[int] = None
        pools = [(4200000000, 4294967294)] if asn > 65535 else [(64512, 65534), (4200000000, 4294967294)]
        for low, high in pools:
            size = high - low + 1
            seed = hmac.new(self._key, f"asn:{low}:{asn}".encode("ascii"), hashlib.sha256).digest()
            start = int.from_bytes(seed[:8], "big") % size
            candidate = next((low + (start + k) % size for k in range(min(size, 200000)) if _free(low + (start + k) % size)), None)
            if candidate is not None:
                break
        if candidate is None:
            raise ValueError("No unused private ASN is available.")

        self.asn_map[asn] = candidate
        self.asn_reverse[str(candidate)] = str(asn)
        self._register(str(asn), str(candidate), "asn")
        return candidate

    def map_mac(self, raw_mac: str) -> str:
        """Normalize a MAC and map it to a locally administered unicast MAC (02:xx:xx:xx:xx:xx)."""
        norm = _normalize_mac(raw_mac)
        if norm in self.mac_map:
            return self.mac_map[norm]
        tail = int.from_bytes(hmac.digest(self._key, f"mac:{norm}".encode("ascii"), "sha256")[:5], "big")
        while True:
            digits = f"02{tail:010x}"
            fake = ":".join(digits[i : i + 2] for i in range(0, 12, 2))
            if fake not in self.reverse and digits != norm:
                break
            tail = (tail + 1) & 0xFFFFFFFFFF
        self.mac_map[norm] = fake
        return self._register(":".join(norm[i : i + 2] for i in range(0, 12, 2)), fake, "mac")

    def wipe_secret_buffers(self) -> None:
        """Clear raw ephemeral secret buffers after scrubbing and leak check."""
        _parse_ipv4.cache_clear()
        self._raw_secrets_ephemeral.clear()
        self._raw_secret_to_placeholder.clear()

    def hard_wipe(self) -> None:
        """Erase the entire session map and key from memory."""
        _parse_ipv4.cache_clear()
        self._key = b""
        self._reset()


# Anchored on a literal so that a large file is searched quickly
_FGT_CONFIG_RE = re.compile(
    r"config(?=\s+(?:system|firewall|router|vpn|user|log|global|vdom|wireless-controller|switch-controller|webfilter|ips|antivirus)\b)")
_FGT_DEVID_RE = re.compile(r"devid=\"?F[A-Z0-9]{5}")
# Cisco commands that start with "configure" too; the second line is FTD
_NOT_EXOS_CONFIGURE = (r"(?!(?:terminal|replace|memory|network|manager|user|multi-instance|revert|session|profile|maintenance|factory-default"
                       r"|high-availability|firewall|(?:ssh|https)-access-list|disable-https?-access|disable-ssh-access)\b)")
_EXOS_LINE_RES = (
    re.compile(r"configure(?=\s+" + _NOT_EXOS_CONFIGURE + r"[a-z]\S*\s+\S)"),
    re.compile(r"create(?=\s+(?:vlan|account|bgp|vr|stpd|access-list|snmp|ospf|upm|log)\b)"),
    re.compile(r"enable(?=\s+(?:sharing|ipforwarding|snmpv3|stpd)\b)"),
)


def _starts_a_line(rx: "re.Pattern[str]", text: str) -> bool:
    """True when `rx` matches somewhere with only spaces before it on that line."""
    for m in rx.finditer(text):
        before = text[text.rfind("\n", 0, m.start()) + 1 : m.start()]
        if not before or before.isspace():
            return True
    return False


def _maybe_fortigate(text: str) -> bool:
    return "#config-version=F" in text or bool(_FGT_DEVID_RE.search(text)) or _starts_a_line(_FGT_CONFIG_RE, text)


def _maybe_exos(text: str) -> bool:
    if not text.isascii():
        return True
    low = text.lower()
    return "extremexos" in low or "# module " in low or any(_starts_a_line(rx, low) for rx in _EXOS_LINE_RES)


# Signs of the vendors that look like Cisco IOS. Each one must be something IOS / IOS-XE never
# prints at that position, because a match on an unsupported vendor blocks the export.
# Every alternative starts with "^": one that does not makes the search several times slower.
_VENDOR_SIGNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("cisco_ftd", re.compile(
        r"^NGFW Version \d|^(?:[^%\n]*%)+?FTD-(?:\S+-)?\d-\d+|^access-list CSM_FW_ACL_ |^> ?(?:show|configure|system support) |Threat Defense \(\d+\) Version \d"
        r"|^(?:> ?)?configure (?:manager|user|multi-instance|high-availability|firewall|(?:ssh|https)-access-list) \S|^(?:> ?)?configure network (?:hostname|dns|ipv[46]|http-proxy|management-) ?\S"
        r"|^access-list \S+ (?:line \d+ )?remark rule-id \d+: |^={8,}\[ Rule Set: |^-{8,}\[ Rule: ", re.MULTILINE)),
    ("cisco_asa", re.compile(
        r"^(?:ASA|PIX) Version \d|^: Saved\s*$|^\s+nameif \S|^\s+security-level \d|^same-security-traffic "
        r"|^tunnel-group \S+ (?:type|\S*-attributes)|^access-list \S+ (?:line \d+ )?(?:extended|webtype|ethertype) |^group-policy \S|^nat \(|^passwd \S|^object service |^object-group (?:protocol|icmp-type|user) |^ (?:network|service|group|port)-object |^dynamic-access-policy-record |^name \d+\.\d+\.\d+\.\d+ \S|^crypto ca trustpoint .*\n(?=(?: .*\n)* (?:enrollment self|keypair))|^route [A-Za-z]\S* \d|^access-group \S+ (?:in|out|global)\b"
        r"|^object network |^aaa-server \S|^failover (?:lan|key|link|interface|ipsec)\b|^(?:[^%\n]*%)+?(?:ASA|PIX)-(?:\S+-)?\d-\d+", re.MULTILINE)),
    ("cisco_nxos", re.compile(
        r"^!Command: show |^version \d+\.\d+\(\d+\w*\)(?:\S|\s+Bios)|^\s*boot nxos |^vpc domain \d|^vdc \S+ id \d|^interface mgmt0\b"
        r"|^feature (?:bgp|ospf|ospfv3|eigrp|isis|pim|vpc|lacp|lldp|interface-vlan|hsrp|vrrp|vn-segment-vlan-based|nv overlay|tacacs\+"
        r"|ssh|telnet|nxapi|bash-shell|dhcp|udld|bfd|pbr|netflow|sflow|private-vlan|port-security|scp-server|sftp-server|fabric forwarding"
        r"|netconf|restconf|grpc|fcoe|npiv|privilege|telemetry)\s*$"
        r"|^\s*username \S+ (?!.*\bsecret ).*\brole (?:network|vdc)-\w|^\s*snmp-server user \S.*\blocalized\w*key\b"
        r"|^(?:[^%\n]*%)+?\$ VDC-\d+ %\$|^(?:<\d+>)?\d{4} [A-Z][a-z]{2} +\d+ [\d:.]+ \S+ %", re.MULTILINE)),
    ("cisco_iosxr", re.compile(
        r"^!! IOS XR |^\s*interface (?:preconfigure )?(?:Bundle-Ether|TenGigE|FortyGigE|MgmtEth)\d|^\s+ipv4 address \d|^ipv4 access-list \S"
        r"|^(?:prefix|community|as-path|extcommunity)-set \S|^end-(?:policy|set)\s*$|^router static\s*$|^taskgroup \S"
        r"|^(?:[^\n]*\s)?RP/\d+/\S+/CPU\d+:", re.MULTILINE)),
    ("junos", re.compile(
        r"^\s*(?:set|delete|deactivate) (?:system|interfaces|protocols|routing-options|policy-options|security|firewall|vlans"
        r"|routing-instances|snmp|groups|chassis|class-of-service|access|applications|switch-options|forwarding-options|event-options) [\w<]"
        r"|^\s*(?:system|interfaces|protocols|routing-options|policy-options|security|firewall|vlans|routing-instances|snmp|groups"
        r"|chassis|class-of-service|applications|forwarding-options|event-options) \{\s*$"
        r"|^## Last (?:commit|changed): |^Junos: \d|^\s*host-name \S+;", re.MULTILINE)),
    # Cisco has an Ethernet0 but no Ethernet1; its syslog has a number or a time zone where EOS has the agent ("Ebra:")
    ("arista_eos", re.compile(
        r"^! device: \S+ \(|^! Command: show |^interface (?:Ethernet[1-9]\d*|Management\d|Vxlan\d+)\s*$"
        r"|^management (?:api \S|(?:ssh|security|console|telnet|cvx|accounts|defaults)\s*$)|^mlag configuration\s*$|^daemon \S+\s*$"
        r"|^vrf instance \S|^service routing protocols model |^spanning-tree mode mstp\s*$|^transceiver qsfp default-mode "
        r"|^ip virtual-router mac-address |^\s+ip address virtual \d|^\s+vxlan (?:vlan|vrf|source-interface|udp-port) "
        r"|^\s*username \S+ .*\bsecret sha512 |^boot system \S*\bEOS\S*\.swi|^Software image version: \d"
        r"|^(?:<\d+>)?(?:[A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) [^\s:]+ [A-Z][a-z][\w\-]*: %[A-Z]", re.MULTILINE)),
)
# Software banners count only outside neighbour tables, where they describe another device
_VENDOR_BANNERS = (
    ("cisco_nxos", "Cisco Nexus Operating System"),
    ("cisco_asa", "Cisco Adaptive Security Appliance Software"),
    ("cisco_ftd", "Cisco Firepower Threat Defense"),
    ("cisco_iosxr", "Cisco IOS XR Software"),
    ("arista_eos", "Arista DCS-"),
    ("arista_eos", "Arista CCS-"),
    ("arista_eos", "Arista Networks EOS"),
)
_NEIGHBOUR_TABLE_RE = re.compile(r"^\s*(?:Device ID|System Description|Version ?:\s*$|Chassis id)", re.MULTILINE | re.IGNORECASE)


def _vendor_like_ios(text: str) -> Optional[str]:
    """The vendor this text comes from when it is one that only looks like Cisco IOS, or None."""
    for vendor, rx in _VENDOR_SIGNS:
        if rx.search(text):
            return vendor
    for vendor, banner in _VENDOR_BANNERS:
        if banner in text and re.search(rf"^{banner}", text, re.MULTILINE) and not _NEIGHBOUR_TABLE_RE.search(text):
            return vendor
    return None


_EXOS_HEADER_RE = re.compile(r"\bExtremeXOS\b|^# Module \S+ configuration", re.MULTILINE | re.IGNORECASE)


def detect_vendor(text: str) -> str:
    """Detect network vendor from configuration, CLI output or syslog."""
    if _maybe_fortigate(text) and re.search(
        r"^\s*config\s+(?:system|firewall|router|vpn|user|log|global|vdom|wireless-controller|switch-controller|webfilter|ips|antivirus)\b"
        r"|^#config-version=F|\bdevid=\"?F[A-Z0-9]{5}",
        text,
        re.MULTILINE,
    ):
        return "fortigate"
    if _maybe_exos(text) and re.search(
        r"^\s*(?:configure\s+" + _NOT_EXOS_CONFIGURE + r"[a-z]\S*\s+\S|create\s+(?:vlan|account|bgp|vr|stpd|access-list|snmp|ospf|upm|log)\b"
        r"|enable\s+(?:sharing|ipforwarding|snmpv3|stpd)\b)|\bExtremeXOS\b|^# Module \S+ configuration",
        text,
        re.MULTILINE | re.IGNORECASE,
    ):
        # A single "configure ..." line is a weak sign: clear signs of a Cisco firewall or Nexus count for more
        if not _EXOS_HEADER_RE.search(text):
            cisco = _vendor_like_ios(text.replace("\r\n", "\n") if "\r" in text else text)
            if cisco in ("cisco_ftd", "cisco_asa", "cisco_nxos"):
                return cisco
        return "exos"
    other = _vendor_like_ios(text.replace("\r\n", "\n") if "\r" in text else text)
    if other:
        return other
    if re.search(
        r"^\s*(?:hostname\s+\S+|interface\s+(?:GigabitEthernet|FastEthernet|TenGigabitEthernet|TwentyFiveGigE|FortyGigabitEthernet|HundredGigE|Ethernet|Serial|Loopback|Vlan|Port-channel|Tunnel|Virtual-Template|BDI|Dialer|Null|(?:Gi|Te|Fa|Lo|Po|Tu|Vl)\d)"
        r"|router\s+(?:bgp|ospf|eigrp|isis|rip)|snmp-server\s+|enable\s+(?:secret|password)|ip\s+(?:access-list|route|prefix-list)\s+|access-list\s+\d+|route-map\s+\S+\s+(?:permit|deny)"
        r"|(?:tacacs|radius)(?:-server|\s+server)\s|username\s+\S+\s+(?:privilege|secret|password)"
        r"|crypto\s+(?:ikev2|isakmp|ipsec|pki|map)\b|aaa\s+(?:new-model|authentication|authorization|accounting)\b|pre-shared-key\b)"
        r"|\bCisco IOS\b|^[^\s#>]+[#>]\s*sh(?:ow)?\s+(?:run|ip|cdp|int|ver)|%[A-Z0-9_]+-\d-[A-Z0-9_]+:",
        text,
        re.MULTILINE | re.IGNORECASE,
    ):
        return "cisco_ios"
    return "unknown"


# ---------------------------------------------------------------------------
# Working state
# ---------------------------------------------------------------------------


class _FileWorkingState:
    """Mutable line buffer for one file. `nums` keeps ORIGINAL line numbers."""

    def __init__(self, label: str, text: str, vendor: str) -> None:
        self.label = label
        self.vendor = vendor
        self.family = _RULE_FAMILY.get(vendor, vendor)  # decides which rules apply
        self.sha256 = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        clean = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
        self.lines: List[str] = clean.split("\n")
        self.nums: List[int] = list(range(1, len(self.lines) + 1))
        # FortiGate only: (innermost config block, full block path) for each line
        self.ctx: List[Tuple[str, str]] = []
        self.warnings: List[str] = []

    def collapse(self, start: int, end: int, replacement: str) -> None:
        """Replace lines[start..end] (inclusive) with one line, keeping numbering."""
        self.lines[start : end + 1] = [replacement]
        self.nums[start : end + 1] = [self.nums[start]]
        if self.ctx:
            self.ctx[start : end + 1] = [self.ctx[start]]

    def speaks(self, vendor: str) -> bool:
        """Unknown files get every vendor's rules: over-masking beats leaking."""
        return self.family in (vendor, "unknown")


class _Run:
    """Everything the passes share during one sanitize_bundle() call."""

    def __init__(self, smap: SessionMap, mask_descriptions: bool, keep_private_ips: bool = False) -> None:
        self.smap = smap
        self.mask_descriptions = mask_descriptions
        self.keep_private_ips = keep_private_ips
        self.changes: List[ChangeRecord] = []
        self.unchanged: List[UnchangedRecord] = []
        self.warnings: List[str] = []
        self.open_banners: List[Tuple[str, int]] = []  # (file label, line) of banners that never close

    def change(self, f: _FileWorkingState, idx: int, kind: str, original: Optional[str],
               replacement: str, needs_review: bool = False) -> None:
        secret = kind.startswith("secret")
        self.changes.append(
            ChangeRecord(f.label, f.nums[idx], kind, None if secret else original,
                         replacement, not secret, needs_review)
        )

    def keep(self, f: _FileWorkingState, idx: int, kind: str, value: str) -> None:
        self.unchanged.append(UnchangedRecord(f.label, f.nums[idx], kind, value))

    def warn(self, f: _FileWorkingState, idx: int, message: str) -> None:
        self.warnings.append(f"{f.label}:{f.nums[idx]}: {message}")


# Speed helpers. Each one only decides whether a slower pattern is worth running;
# it must never say "no" for text that the pattern would match. Case-insensitive
# patterns have odd non-ASCII matches, so callers skip these shortcuts for such text.

_WORD_BYTES = bytes(
    c if chr(c) in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-\n" else 32 for c in range(256))


def _words_only(text: str) -> str:
    """Same length and lines as `text`, with everything outside [A-Za-z0-9_-] blanked."""
    return text.encode("ascii", "replace").translate(_WORD_BYTES).decode("ascii")


def _line_starts(lines: Sequence[str]) -> List[int]:
    return list(accumulate((len(x) + 1 for x in lines), initial=0))


def _add_lines_with(needle: str, blob: str, starts: List[int], out: Set[int]) -> None:
    """Add the index of every line of `blob` that contains `needle`."""
    pos = blob.find(needle)
    while pos >= 0:
        i = bisect_right(starts, pos) - 1
        out.add(i)
        pos = blob.find(needle, starts[i + 1])


def _splice(m: "re.Match[str]", group: str, new: str) -> str:
    """Return the matched text with one named group replaced."""
    base = m.start()
    whole = m.group(0)
    return whole[: m.start(group) - base] + new + whole[m.end(group) - base :]


_ALNUM_RE = re.compile(r"[A-Za-z0-9]")


def _requote(raw: str, new: str) -> str:
    """Keep the quoting style of the source text around a replacement."""
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return f"{raw[0]}{new}{raw[0]}"
    return new


# ---------------------------------------------------------------------------
# Pass 1: secrets
# ---------------------------------------------------------------------------

_V = r"(?P<s>\"(?:[^\"\\]|\\.)*\"|'[^']*'|\S+)"  # one (possibly quoted) value
_REST = r"(?P<s>\S.*?)(?=\s*$)"  # value that runs to the end of the line
_E = r"(?:(?P<e>\d)\s+)?"  # Cisco encryption type digit
_X = r"(?:(?P<x>encrypted)\s+)?"  # EXOS "encrypted" keyword
_P = r"^(?:\s*[^\s#>]+[#>])?\s*(?:no\s+|do\s+|default\s+)?"  # optional CLI prompt

_SECRET_WORD = r"(?:pass|pw|pwd|secret|key|token|cred|communit|psk|auth)"  # part of a variable's name

SecretRule = Tuple[str, "re.Pattern[str]", str]


def _rules(*items: Tuple[str, str, str]) -> List[SecretRule]:
    return [(trig, re.compile(rx, re.IGNORECASE), kind) for trig, rx, kind in items]


# (lowercase trigger substring, pattern, change type). `s` = secret, `e` = Cisco
# type digit, `x` = present when the value is vendor-encrypted, `h` = hex encoded.
_CISCO_SECRETS = _rules(
    ("snmp-server", r"\bsnmp-server\s+community\s+(?:[08]\s+(?!(?:ro|rw|view)\b))?" + _V, "secret_snmp_community"),
    ("snmp-server", r"\bsnmp-server\s+host(?:-group)?\s.*?\scommunity\s+(?:[08]\s+)?" + _V, "secret_snmp_community"),  # ASA
    ("snmp-server", r"\bsnmp-server\s+host\s+(?!\S+\s+\S+\s+(?:(?:poll|trap)\s+)?community\s|[^\s\d]\S*\s+(?:(?:\d{1,3}\.){3}\d|\S*:\S*:))\S+(?:\s+vrf\s+\S+)?(?:\s+(?:traps|informs))?"
     r"(?:\s+version\s+(?:1|2c))?\s+(?!(?:version|traps|informs|vrf|use-vrf|filter-vrf|source-interface|udp-port)\b)" + _V, "secret_snmp_community"),
    ("snmp-server", r"\bsnmp-server\s+user\s.*?\bv3\s+(?:engineID\s+\S+\s+)?(?:(?P<x>encrypted)\s+)?auth\s+(?:md5|sha\S*)"
     r"(?:\s+(?:224|256|384|512))?\s+" + _V, "secret_snmpv3_auth"),
    ("snmp-server", r"\bsnmp-server\s+user\s.*?\bv3\s+(?:(?P<x>encrypted)\s+)?.*?\bpriv\s+(?:3?des\S*|aes\S*)"
     r"(?:\s+(?:128|192|256))?\s+" + _V, "secret_snmpv3_priv"),
    # NX-OS writes no "v3"
    ("snmp-server", r"\bsnmp-server\s+user\s(?!.*\bv3\b).*?\bauth\s+(?:md5|sha\S*)\s+" + _V, "secret_snmpv3_auth"),
    ("snmp-server", r"\bsnmp-server\s+user\s(?!.*\bv3\b).*?\bpriv\s+(?:(?:3?des|aes)\S*\s+)?" + _V, "secret_snmpv3_priv"),
    ("enable", r"\benable\s+(?:algorithm-type\s+\S+\s+)?(?:secret|password)\s+(?:level\s+\d+\s+)?" + _E
     + r"(?P<s>\S.*?)(?=(?:\s+(?:encrypted|pbkdf2))?\s*$)",
     "secret_enable"),
    ("username", r"\busername\s+\S+\s+(?:.*?\s)?(?:secret|password)\s+(?!\d\s+!\s+role\s)" + _E
     + r"(?P<s>\S.*?)(?=\s+role\s+\S+\s*$|(?:\s+(?:encrypted|pbkdf2|nt-encrypted|mschap))?(?:\s+privilege\s+\d+)?\s*$)", "secret_password"),
    ("neighbor", r"\bneighbor\s+\S+\s+password\s+" + _E + _REST, "secret_bgp_md5"),
    ("message-digest-key", r"\bmessage-digest-key\s+\d+\s+(?:md5|sha\S*)\s+" + _E + _V, "secret_ospf_md5"),
    ("ftp-server", r"\blogging\s+ftp-server\s+\S+\s+\S+\s+\S+\s+" + _E + _V, "secret_password"),  # server, folder, user, password
    ("ntp", r"\bntp\s+authentication-key\s+\d+\s+\S+\s+(?P<s>\S+)(?:\s+(?P<e>\d))?", "secret_ntp_key"),
    ("authentication-key", r"(?<!ntp )\bauthentication-key\s+" + _E + _V, "secret_ospf_auth"),
    ("isis", r"\bisis\s+password\s+" + _E + _V, "secret_isis_password"),
    ("-password", r"\b(?:area|domain)-password\s+" + _E + _V, "secret_isis_password"),
    ("vtp", r"\bvtp\s+password\s+(?:hidden\s+)?" + _V, "secret_vtp_password"),
    ("config-key", r"\bconfig-key\s+password-encrypt(?:ion)?\s+" + _V, "secret_key"),
    ("config-key", r"\bconfig-key\s+newpass\s+" + _V, "secret_key"),
    ("oldpass", r"\bconfig-key\s.*?\soldpass\s+" + _V, "secret_key"),
    ("-server", r"\b(?:tacacs|radius)-server\s+(?:.*?\s)?key\s+" + _E + _REST, "secret_key"),
    ("server-private", r"\bserver-private\s.*?\skey\s+" + _E + _REST, "secret_key"),
    ("md5 key-string", r"\bmd5\s+key-string\s+" + _E + _V, "secret_key"),
    ("key-string", r"(?<!md5 )\bkey-string\s+" + _E + _REST, "secret_key"),
    ("community-map", r"\bcommunity-map\s+" + _V, "secret_snmp_community"),
    ("ah-md5", r"\bah-md5\s+" + _E + _V, "secret_routing_auth"),
    ("hmac-sha-256", r"\bauthentication\s+mode\s+hmac-sha-256\s+" + _E + _V, "secret_routing_auth"),
    ("pre-share key", r"\bpre-share\s+key\s+" + _E + _REST, "secret_psk"),
    ("group", r"^\s*group\s+\S+\s+key\s+" + _E + _V, "secret_psk"),
    ("profile create", r"\bprofile\s+create\s+\d+\s+\S+\s+(?:chap|pap\S*)\s+\S+\s+" + _V, "secret_ppp_password"),
    ("server-key", r"\bserver-key\s+" + _E + _REST, "secret_key"),
    ("map-server", r"\bmap-server\s.*?\skey\s+" + _E + _V, "secret_key"),
    ("cvauth", r"\bcvauth=[\w\-]+,(?P<s>[^\s,]+)", "secret_api_token"),  # Arista TerminAttr
    ("pac key", r"\bpac\s+key\s+" + _E + _V, "secret_key"),
    ("sap pmk", r"\bsap\s+pmk\s+" + _V, "secret_key"),
    ("cts", r"\bcts\s+(?:credentials\s+id\s+\S+|sxp\s+default)\s+password\s+" + _E + _V, "secret_password"),
    ("mpls ldp", r"\bmpls\s+ldp\s+(?:neighbor\s.*?\s)?password\s+(?:option\s+\d+\s+for\s+\S+\s+|fallback\s+)?"
     r"(?!(?:required|rollover|option|fallback)\b)" + _E + _V, "secret_password"),
    ("server password", r"\bmanagement\s+server\s+password\s+" + _E + _V, "secret_password"),
    ("request password", r"\bconnection\s+request\s+password\s+" + _E + _V, "secret_password"),
    ("license smart", r"\blicense\s+smart\s+(?:(?:register|trust)\s+)?(?:idtoken|token)\s+" + _V, "secret_api_token"),
    ("crypto", r"\bcrypto\s+(?:pki|ca|key)\s+(?:export|import)\s.*?\s(?:password|3des|des|aes)\s+" + _V, "secret_password"),
    ("crypto", r"\bcrypto\s+(?:pki|ca|key)\s+(?:export|import)\s.*?\spem\s+(?:usage-keys\s+)?(?:terminal|url\s+\S+)\s+"
     r"(?:exportable\s+)?(?!(?:password|3des|des|aes|exportable)\b)" + _V, "secret_password"),
    ("pkcs12", r"\bpkcs12\s+[a-z]\w*:\S*\s+(?!password\b)" + _V, "secret_password"),
    # FTD: the registration key, then the NAT ID, which works like a second password
    ("manager add", r"\bconfigure\s+manager\s+add\s+\S+\s+" + _V, "secret_key"),
    ("manager add", r"\bconfigure\s+manager\s+add\s+\S+\s+\S+\s+(?=\S{4})" + _V, "secret_key"),
    ("multi-instance", r"\bmulti-instance\s.*?\smanager\s+\S+\s+\S+\s+" + _V, "secret_key"),
    ("multi-instance", r"\bmulti-instance\s.*?\smanager\s+\S+\s+\S+\s+\S+\s+(?=\S{4})" + _V, "secret_key"),
    ("registration key", r"\bregistration\s+key\s*:\s*" + _V, "secret_key"),
    # ASA
    ("passwd", _P + r"passwd\s+" + _V, "secret_password"),
    ("failover key", r"\bfailover\s+key\s+(?:hex\s+)?" + _E + _V, "secret_key"),
    ("common-pw", r"\bradius-common-pw\s+" + _E + _V, "secret_key"),
    ("login-password", r"\bldap-login-password\s+" + _E + _V, "secret_password"),
    ("eigrp", r"\bauthentication\s+key\s+eigrp\s+\S+\s+" + _E + _V, "secret_routing_auth"),
    ("rip auth", r"\brip\s+authentication\s+key\s+(?!mode\b)" + _E + _V, "secret_routing_auth"),
    ("aaa-server", r"\baaa-server\s+\S+\s+(?:\(\S+\)\s+)?host\s+\S+\s+(?!timeout\b)" + _V, "secret_key"),
    ("group", r"\b(?:group-policy\s.*|vpngroup\s+\S+)\spassword\s+" + _E + _V, "secret_password"),
    ("passphrase", _P + r"passphrase\s+(?!(?:encryption|lifetime)\b)" + _E + _V, "secret_password"),
    ("isakmp key", _P + r"isakmp\s+key\s+" + _V, "secret_psk"),
    ("pkcs12", r"\bcrypto\s+ca\s+(?:import|export)\s+\S+\s+pkcs12\s+(?!(?:terminal|url|password)\b|[a-z]\w*:\S*\s+\S)" + _V, "secret_password"),
    ("policy-server-secret", r"\bpolicy-server-secret\s+" + _V, "secret_key"),
    ("import-pac", r"\bimport-pac\s+\S+\s+password\s+" + _E + _V, "secret_password"),
    ("activation", r"\bactivation[\-\s]key(?:\s+is)?\s*:?\s+(?P<s>0x[0-9a-f]+(?:\s+0x[0-9a-f]+)*)", "secret_key"),
    ("key-octet-string", r"\bkey-octet-string\s+" + _E + _V, "secret_key"),
    ("config-key", r"\bconfig-key\s+ascii\s+" + _V, "secret_key"),
    ("authentication text", _P + r"authentication\s+text\s+" + _V, "secret_fhrp_auth"),
    ("msdp", r"\bip\s+msdp\s+password\s+\S+\s+" + _E + _V, "secret_password"),
    ("dhchap", r"\bdhchap\s+(?:devicename\s+\S+\s+)?password\s+" + _E + _V, "secret_password"),
    ("nxapi", r"\bnxapi\s+certificate\s.*?\spassword\s+" + _E + _V, "secret_password"),
    ("ldap-server", r"\bldap-server\s.*?\spassword\s+" + _E + _V, "secret_password"),
    ("environment", r"\bevent\s+manager\s+environment\s+(?=\S*" + _SECRET_WORD + r")\S+\s+" + _REST, "secret_password"),
    ("action", r"^\s*action\s+\S+\s+set\s+(?=\S*" + _SECRET_WORD + r")\S+\s+" + _V, "secret_password"),
    ("mail server", r"\bmail\s+server\s+\"[^\":@]+:(?P<s>[^\"]+)@", "secret_password"),
    ("key", _P + r"(?-i:key)\s+(?!chain\b|config-key\b|\d+\s*$)" + _E + _REST, "secret_key"),
    ("password", _P + r"(?-i:password)\s+(?!(?:encryption|strength-check)\b)" + _E + _REST, "secret_password"),
    ("secret", _P + r"(?-i:secret)\s+" + _E + _REST, "secret_password"),
    ("authentication", r"\b(?:standby|vrrp|glbp)\s+(?:\d+\s+)?authentication\s+(?:text\s+)?(?!(?:md5|text)\b)" + _V,
     "secret_fhrp_auth"),
    ("nhrp", r"\bip(?:v6)?\s+nhrp\s+authentication\s+" + _V, "secret_nhrp_auth"),
    ("ppp", r"\bppp\s+(?:chap|pap|eap)\s+.*?\bpassword\s+" + _E + _V, "secret_ppp_password"),
    ("wpa", r"\bwpa-psk\s+(?:ascii|hex)\s+" + _E + _V, "secret_psk"),
    ("set-key", r"\bset-key\s+(?:ascii|hex)\s+" + _E + _V, "secret_psk"),
    ("crypto", r"\bcrypto\s+(?:isakmp|ikev2)\s+key\s+" + _E + _V, "secret_psk"),
    ("pre-shared-key", r"\bpre-shared-key\s+(?:address|hostname)\s.*?\bkey\s+" + _E + _REST, "secret_psk"),
    ("pre-shared-key", r"\bpre-shared-key\s+(?:(?:local|remote)\s+)?(?:hex\s+)?(?!(?:address|hostname|local|remote|hex)\s)"
     + _E + _REST, "secret_psk"),
    ("spi", r"\bipsec\s+spi\s+\d+\s+esp\s+(?!null\b)\S+\s+(?:(?:128|192|256)\s+)?(?!(?:md5|sha1)\b)" + _E + _V, "secret_key"),
    ("spi", r"\bipsec\s+spi\s+\d+\s+(?:esp\s+\S+\s+(?:(?:128|192|256)\s+)?(?:(?:\d\s+)?<\S+>\s+)?)?(?:md5|sha1)\s+" + _E + _V, "secret_key"),
    ("ftp", r"\bftp\s+password\s+" + _E + _V, "secret_password"),
    ("http", r"\bhttp\s+client\s+password\s+" + _E + _V, "secret_password"),
    ("api", _P + r"api[-_](?:key|token)\s+" + _V, "secret_api_token"),
    ("token", _P + r"(?-i:token)\s+" + _V, "secret_api_token"),
)

_ENC_MARK = r"(?:(?P<x>auth-encrypted|privacy-encrypted|localized-key|encrypted)\s+)*(?:(?P<h>hex)\s+)?"
_EXOS_SECRETS = _rules(
    ("snmpv3", r"\bsnmpv3\s+add\s+community\s+" + _ENC_MARK + _V, "secret_snmp_community"),
    # The community index name normally repeats the community string, so it is removed as well
    ("snmpv3", r"\bsnmpv3\s+add\s+community\s.*?\sname\s+" + _ENC_MARK + _V, "secret_snmp_community"),
    ("snmp", r"\bsnmp\s+(?:add|delete)\s+community\s+(?:readonly|readwrite)\s+" + _ENC_MARK + _V,
     "secret_snmp_community"),
    ("trapreceiver", r"\btrapreceiver\s+\S+\s+community\s+" + _ENC_MARK + _V, "secret_snmp_community"),
    ("snmpv3", r"\bsnmpv3\s+add\s+user\s.*?\sauthentication\s+(?:md5|sha\S*)\s+" + _ENC_MARK + _V,
     "secret_snmpv3_auth"),
    ("snmpv3", r"\bsnmpv3\s+add\s+user\s.*?\sprivacy\s+(?:(?:3?des|aes)\S*\s+)?(?:(?:128|192|256)\s+)?"
     + _ENC_MARK + _V, "secret_snmpv3_priv"),
    ("shared-secret", r"\bshared-secret\s+" + _X + _V, "secret_shared_secret"),
    ("create account", r"\bcreate\s+account\s+\S+\s+(?:\"[^\"]*\"|\S+)\s+" + _X + _V, "secret_account_password"),
    ("configure account", r"\bconfigure\s+account\s+(?:\"[^\"]*\"|\S+)\s+(?:password\s+)?" + _X
     + r"(?!(?:password|password-policy|encrypted|add|delete)\b)" + _V, "secret_account_password"),
    ("local-user", r"\bnetlogin\s+local-user\s+(?:\"[^\"]*\"|\S+)\s+(?:password\s+)?" + _X
     + r"(?!(?:vlan-vsa|security-profile|encrypted)\b)" + _V, "secret_account_password"),
    ("privkey", r"\bssl\s+privkey\s+" + _X + r"passphrase\s+" + _V, "secret_password"),
    ("privkey", r"\bssl\s+privkey\s+(?P<x>encrypted)\s+(?!passphrase\b)" + _V, "secret_password"),
    ("ssh-key", r"\bstacking\s+ssh-key\s+" + _X + _V, "secret_key"),
    # A bare number is the index of a key
    ("sntp-client", r"\bsntp-client\s+(?:primary|secondary)\s+\S+\s+key\s+(?!\d+\s*$)" + _X + _V, "secret_ntp_key"),
    ("shared-key", r"\beaps\s+\S+\s+shared-key\s+" + _X + _V, "secret_key"),
    ("msdp", r"\bmsdp\s+peer\s+\S+\s+password\s+" + _X + r"(?!none\b)" + _V, "secret_password"),
    ("bgp", r"\bbgp\s+(?:neighbor|peer-group)\s+\S+\s+password\s+" + _X + r"(?!none\b)" + _V, "secret_bgp_md5"),
    ("authentication", r"\b(?:ospf|ospfv3|vrrp|rip|isis)\b.*?\bauthentication\s+(?:(?:encrypted\s+)?)"
     r"(?:simple-password|md5\s+\d+)\s+" + _X + _V, "secret_routing_auth"),
    # "simple" and "hmac-md5" name the method; the value comes after them
    ("isis", r"\bisis\b.*?\bpassword\s+(?:vlan\s+\S+\s+)?(?!none\b)" + _X + r"(?:(?:simple|hmac-md5|md5)\s+)?" + r"(?:encrypted\s+)?"
     + _V, "secret_isis_password"),
    ("mac-list", r"\bnetlogin\s+(?:add\s+)?mac-list\s+\S+\s+(?:\d{1,2}\s+)?" + _X + r"(?!(?:ports|\d{1,2}\s*$))" + _V,
     "secret_account_password"),
    ("bind-user", r"\bbind-user\s+(?:\"[^\"]*\"|(?!anonymous\b)\S+)\s+(?:password\s+)?" + _X + r"(?:password\s+)?" + _V, "secret_password"),
    ("failsafe-account", r"\bconfigure\s+failsafe-account\s+" + _X + r"(?!(?:deny|permit)\b)" + _V, "secret_account_password"),
    ("encrypted-auth", r"\b(?P<x>encrypted-auth)\s+" + _V, "secret_password"),
    ("ntp key", r"\bs?ntp\s+key\s+\d+\s+(?:md5|sha\S*)\s+" + _X + _V, "secret_ntp_key"),
    ("cak", r"\bcak\s+" + _X + _V, "secret_key"),
)

_FGT_ENC_RE = re.compile(r"(?P<s>\bENC\s+[^\s\"]+)")
_FGT_SECRETS = _rules(
    ("set", r"\bset\s+(?:[\w-]*(?:password|passwd|secret|psk|pwd|passphrase|-token|api-key|private-key"
     r"|shared-key|authkey|enckey|auth-key|access-key|secret-key|wep-key|key-string"
     r"|ddns-key|secondary-key|tertiary-key|fixed-key|enc-key|authentication-key|activation-code|-pin)\d?"
     r"|key|token|md5-key|keytab|auth-string|auth-password-l[12]|psksecret-remote)\s+"
     r"(?:\d+\s+(?=\S))?(?!(?:enable|disable)\b)" + _V, "secret_fortigate"),
)
_FGT_SECRETS += _rules(
    # Name:value headers of a webhook; the harmless ones stay readable
    ("headers", r"\bset\s+(?:http-)?headers\s+\"?(?!(?:content-type|accept|user-agent|host|connection)\s*:)[\w\-]+\s*:\s*"
     r"(?:(?:basic|bearer|token|apikey)\s+)?(?P<s>[^\s\";]+)", "secret_api_token"),
    ("exec", r"\bexec(?:ute)?\s+(?:backup|restore)\s+\S+\s+s?ftp\s+\S+\s+\S+\s+\S+\s+" + _V, "secret_password"),
    ("exec", r"\bexec(?:ute)?\s+(?:backup|restore|vpn\s+certificate\s+\S+)\s+\S+\s+tftp\s+\S+\s+\S+\s+(?:p12\s+(?=\S)|(?!cer\s*$))" + _V, "secret_password"),
    ("radius-direct", r"\bauthserver\s+radius-direct\s+\S+\s+\d+\s+" + _V, "secret_shared_secret"),
    ("authserver", r"\bauthserver\s+(?:radius\s+\S+\s+\S+|radius-direct\s+\S+\s+\d+\s+\S+\s+\S+|(?!radius)\S+\s+\S+)\s+\S+\s+" + _V, "secret_password"),
)
_FGT_HEADER_KEY_RE = re.compile(r"^\s*set\s+key\s+\"?(?P<n>[^\"\s]+)", re.IGNORECASE)
_FGT_HEADER_VALUE_RE = re.compile(r"^\s*set\s+value\s+\"?(?:(?:basic|bearer|token|apikey)\s+)?(?P<s>[^\"]*[^\"\s])", re.IGNORECASE)
_PLAIN_HEADERS = frozenset({"content-type", "accept", "user-agent", "host", "connection"})
_FGT_NAME_RE = re.compile(r"^\s*set\s+name\s+" + _V, re.IGNORECASE)
_FGT_COMMUNITY_RE = re.compile(r"^\s*set\s+community\s+" + _V, re.IGNORECASE)

_GENERIC_SECRETS = _rules(
    ("authorization", r"\bauthorization\b[\"']?\s*[:=]\s*[\"']?(?:basic|bearer|digest|token|apikey|negotiate)\s+"
     r"(?P<s>[^\s\"',;]+)", "secret_api_token"),
    ("=", r"[?&](?:[\w.\-]*(?:key|sig|signature|token|auth|secret|pass|passwd|pwd|credential)|code|sas)=(?P<s>[^&\s\"'#]+)",
     "secret_url_password"),
    # The whole path after a webhook's host or "hook" folder works like a password
    ("hook", r"(?:https?://|(?<=[\"'\s]))(?:[^\s\"'/]*hook[^\s\"'/]*/|(?:[^\s\"'/]+/)+?[^\s\"'/]*hook[^\s\"'/]*/)"
     r"(?P<s>[^\s\"'?]+)", "secret_url_password"),
    ("securityname", r"\bcommunity\s+securityname\s*:\s*" + _V, "secret_snmp_community"),
    ("/bot", r"/bot\d+:(?P<s>[\w\-]+)", "secret_url_password"),
    ("curl", r"\bcurl\s(?:.*?\s)?(?-i:-u|--user)\s+[\"']?[^\s:\"']+:(?P<s>[^\s\"']+)", "secret_password"),
    ("scp", r"\bscp2?\s(?:.*?\s)?[\w.\-]+:(?P<s>[^\s@/]+)@[\w.\-\[]", "secret_password"),
    # Only an option of sshpass itself: "ssh -p 22" further on is a port
    ("sshpass", r"\bsshpass\s+(?-i:-[ehv]+\s+|-P\s*(?:\"[^\"]*\"|'[^']*'|\S+)\s+)*(?-i:-p)\s*" + _V, "secret_password"),
    ("sshpass", r"\bsshpass=" + _V, "secret_password"),
    ("aaaa", r"\b(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-\S+|user-key\s+\S+)\s+(?P<s>(?-i:AAAA)[\w+/=]+)", "secret_key"),
    ("snmp", r"\bsnmp(?:walk|get|set|getnext|bulkwalk|bulkget|trap|inform|table|status|df|netstat)\b"
     r"(?:.*?\s)-c\s*" + _V, "secret_snmp_community"),
    ("snmp", r"\bsnmp(?:walk|get|set|getnext|bulkwalk|bulkget|trap|inform|table|status)\b(?:.*?\s)(?-i:-A)\s*" + _V,
     "secret_snmpv3_auth"),
    ("snmp", r"\bsnmp(?:walk|get|set|getnext|bulkwalk|bulkget|trap|inform|table|status)\b(?:.*?\s)(?-i:-X)\s*" + _V,
     "secret_snmpv3_priv"),
    ("community", r"\bcommunity(?:\s+string|\s+name)?\s*[=:]\s*(?!\d|no-|internet\b|local-as\b|gshut\b|RT:|<)"
     r"(?P<s>\"[^\"]*\"|[^\s,;]+)", "secret_snmp_community"),
    ("://", r"://[^/\s:@]+:(?P<s>[^@\s/]+)@", "secret_url_password"),
    ("", r"\b(?:password|passwd|pwd|passphrase|psk|secret|api[_-]?key|token)\s*[=:]\s*"
     r"(?P<s>\"[^\"]*\"|[^\s,;]+)", "secret_key_value"),
    ("bearer", r"\bbearer\s+(?P<s>[A-Za-z0-9._~+/=\-]{8,})", "secret_api_token"),
)
_GENERIC_HINTS = ("snmp", "community", "://", "bearer", "authorization", "hook", "/bot", "curl ", "aaaa", "scp", "sshpass")
_URL_QUERY_RE = re.compile(r"[?&][\w.\-]+=")
_KV_HINT_RE = re.compile(r"(?:pass|pwd|psk|secret|key|token)\w*\s*[=:]", re.IGNORECASE)


def _decode_hex_text(value: str) -> Optional[str]:
    """Decode EXOS `hex 50:4c:...` community strings to text, if printable."""
    digits = re.sub(r"[:\s]", "", value)
    try:
        text = bytes.fromhex(digits).decode("ascii")
    except (ValueError, UnicodeDecodeError):
        return None
    return text if text and text.isprintable() else None


def _replace_secret(run: _Run, f: _FileWorkingState, idx: int, raw: str, kind: str,
                    enc: Optional[str] = None, encrypted: bool = False, is_hex: bool = False) -> str:
    """Classify one secret and return its placeholder (same quoting as the source)."""
    value = _strip_quotes(raw.strip())
    if not value or _is_placeholder_value(value) or not value.strip("*"):  # ASA prints ***** for a hidden key
        return raw
    if value in DEFAULT_COMMUNITIES and kind == "secret_snmp_community":
        run.change(f, idx, "secret_default_community", None, _PH_DEFAULT_COMMUNITY)
        return _requote(raw, _PH_DEFAULT_COMMUNITY)

    decoded: Optional[str] = None
    comparable = True
    review = False
    if enc == "7":
        decoded = decode_cisco_type7(value)
        comparable = decoded is not None
        review = not comparable
    elif encrypted or enc in ("4", "5", "6", "8", "9") or _is_salted_or_encrypted(value):
        comparable = False
    elif is_hex:
        decoded = _decode_hex_text(value)

    ph, warning = run.smap.get_or_create_secret_placeholder(value, comparable=comparable, decoded_value=decoded)
    if warning:
        run.warn(f, idx, warning)
    run.change(f, idx, kind, None, ph, needs_review=review)
    return _requote(raw, ph)


def _apply_secret_rules(run: _Run, f: _FileWorkingState, idx: int, line: str, low: str, rules: List[SecretRule]) -> str:
    """`low` is `line.lower()`."""
    for trigger, rx, kind in rules:
        if trigger not in low:
            continue

        def _sub(m: "re.Match[str]") -> str:
            g = m.groupdict()
            return _splice(m, "s", _replace_secret(
                run, f, idx, g["s"], kind, g.get("e"), bool(g.get("x")), bool(g.get("h"))))

        line = rx.sub(_sub, line)
    return line


_PEM_BEGIN_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]+-----")
_BASE64_LINE_RE = re.compile(r"^\s*[A-Za-z0-9+/=]{16,}\s*$")
_HEX_LINE_RE = re.compile(r"^\s*(?:[0-9A-Fa-f]{2,8}(?:\s+|$))+$")
_CISCO_HEX_BLOCK_RE = re.compile(r"^\s*(?:certificate\s+\S.*|key-string\s*)$", re.IGNORECASE)


def _remove_key_blocks(run: _Run, f: _FileWorkingState) -> None:
    """Remove PEM keys/certificates and Cisco hex certificate blocks completely."""

    def _drop(start: int, end: int, kind: str, ph: str, new_line: str) -> None:
        run.change(f, start, kind, None, ph)
        for j in range(start + 1, end + 1):
            run.change(f, j, f"{kind}_line", None, "")
        f.collapse(start, end, new_line)

    blob = "\n".join(f.lines)
    if "-----BEGIN " not in blob and blob.isascii():
        low = blob.lower()
        if "certificate" not in low and "key-string" not in low:
            return

    i = 0
    while i < len(f.lines):
        line = f.lines[i]
        m = _PEM_BEGIN_RE.search(line)
        if m:
            private = "PRIVATE" in m.group(1)
            kind = "secret_private_key" if private else "secret_certificate"
            ph = _PH_PRIV_KEY if private else _PH_CERT
            end, tail = -1, ""
            for j in range(i, len(f.lines)):
                e = _PEM_END_RE.search(f.lines[j], m.end() if j == i else 0)
                if e:
                    end, tail = j, f.lines[j][e.end() :]
                    break
                if j > i and _PEM_BEGIN_RE.search(f.lines[j]):
                    break
            if end < 0:  # truncated paste: remove the base64 body that is there
                end = i
                while end + 1 < len(f.lines) and _BASE64_LINE_RE.match(f.lines[end + 1]):
                    end += 1
                run.warn(f, i, "Key or certificate block has no END line; review the lines after it.")
            _drop(i, end, kind, ph, line[: m.start()] + ph + tail)
            continue  # the tail may open another block
        if f.speaks("cisco_ios") and _CISCO_HEX_BLOCK_RE.match(line):
            end = i
            for j in range(i + 1, len(f.lines)):
                body = f.lines[j]
                if body.strip().lower() == "quit":
                    end = j
                    break
                if not _HEX_LINE_RE.match(body) and (not body[:1].isspace() or not body.strip()):
                    break
            if end == i:
                while end + 1 < len(f.lines) and _HEX_LINE_RE.match(f.lines[end + 1]):
                    end += 1
            if end > i:
                indent = line[: len(line) - len(line.lstrip())]
                _drop(i, end, "secret_certificate", _PH_CERT, f"{indent}{line.split()[0]} {_PH_CERT}")
        i += 1


def _compute_fortigate_context(f: _FileWorkingState) -> None:
    """Record the config block of each line before any text is replaced."""
    stack: List[str] = []
    in_quote = False
    here = ("", "")
    for line in f.lines:
        if not in_quote:
            s = line.strip()
            low = s.lower()
            if low.startswith("config "):
                stack.append(low[7:].strip())
                here = (stack[-1], " / ".join(stack))
            elif low == "end" and stack:
                stack.pop()
                here = (stack[-1] if stack else "", " / ".join(stack))
        f.ctx.append(here)
        if (len(re.findall(r'(?<!\\)"', line)) if "\\" in line else line.count('"')) % 2:
            in_quote = not in_quote


_KEY_TABLE_RE = re.compile(r"^\s*Keyring\s+Hostname/Address\s+Preshared Key\s*$", re.IGNORECASE)
_LAST_COLUMN_RE = re.compile(r"^\s*\S+\s+\S.*?\s{2,}(?P<s>\S+)\s*$")
_EEM_CLI_RE = re.compile(r"^(\s*action\s+\S+\s+cli\s+command\s+\")((?:[^\"\\]|\\.)*)(\".*)$", re.IGNORECASE)
# What an applet sends as a single word. Anything else on its own is an answer to a prompt, usually a password.
_EEM_WORDS = tuple("""
enable disable end exit configure write reload logout quit yes no confirm copy clear show debug undebug all terminal
tclsh abort commit cancel default ping
""".split())


def _clean_eem_command(run: _Run, f: _FileWorkingState, idx: int, command: str, rules: List[SecretRule]) -> str:
    """Clean the text inside `cli command "..."`, so that no rule swallows the closing quote."""
    word = command.strip()
    if " " in word or not _ALNUM_RE.search(word) or word.startswith("$") or (word.isdigit() and len(word) < 4):
        return _apply_secret_rules(run, f, idx, command, command.lower(), rules)
    if any(w.startswith(word.lower()) for w in _EEM_WORDS):
        return command
    return command.replace(word, _replace_secret(run, f, idx, word, "secret_password"))


def _pass1_secrets(run: _Run, f: _FileWorkingState, words: List["re.Pattern[str]"], raw_words: List[str]) -> None:
    rules: List[SecretRule] = []
    if f.speaks("cisco_ios"):
        rules += _CISCO_SECRETS
    if f.speaks("exos"):
        rules += _EXOS_SECRETS
    fortigate = f.speaks("fortigate")
    # Rules whose trigger is nowhere in the file (or in a placeholder) can never fire
    seen = "\n".join(f.lines).lower() + "".join(_SAFE_PLACEHOLDER_PREFIXES).lower()
    rules = [r for r in rules if r[0] in seen]
    generic = [r for r in _GENERIC_SECRETS if r[0] in seen]
    word_lows = [w.lower() if w.isascii() else "" for w in raw_words]
    in_key_table = False  # `show crypto isakmp key` prints the keys in its last column
    header_name = ""  # FortiGate webhook: the header whose value comes next

    def _remove_words(idx: int, new: str, plain: bool) -> str:
        """Remove the user's sensitive words. Every line must go through here."""
        for pat, word, word_low in zip(words, raw_words, word_lows):
            if plain and word_low not in new.lower():
                continue
            if pat.search(new):
                ph, _ = run.smap.get_or_create_secret_placeholder(word)
                replaced = _sub_outside_placeholders(pat, ph, new)
                if replaced != new:
                    new = replaced
                    run.change(f, idx, "secret_sensitive_word", None, ph)
        return new

    for idx, line in enumerate(f.lines):
        if not line:
            continue
        new = line
        low = line.lower()
        plain = line.isascii()
        if fortigate:
            if "ENC" in new:
                new = _FGT_ENC_RE.sub(
                    lambda m: _replace_secret(run, f, idx, m.group("s"), "secret_fortigate", encrypted=True), new)
            block, path = f.ctx[idx]
            # `set name` is a community ONLY inside `config system snmp community`
            rx = None
            if block == "system snmp community":
                rx = _FGT_NAME_RE
            elif ("community" in low or not plain) and "router" not in path:
                rx = _FGT_COMMUNITY_RE
            m = rx.match(new) if rx else None
            if m:
                new = _splice(m, "s", _replace_secret(run, f, idx, m.group("s"), "secret_snmp_community")) + new[m.end() :]
            if block == "http-headers":
                m = _FGT_HEADER_KEY_RE.match(new)
                if m:
                    header_name = m.group("n").lower()
                    f.lines[idx] = _remove_words(idx, new, plain)
                    continue  # `set key` is the header's name here, not a key
                m = _FGT_HEADER_VALUE_RE.match(new)
                if m and header_name not in _PLAIN_HEADERS:
                    new = _splice(m, "s", _replace_secret(run, f, idx, m.group("s"), "secret_api_token")) + new[m.end() :]
            if new is not line:
                low = new.lower()
            new = _apply_secret_rules(run, f, idx, new, low, _FGT_SECRETS)
        if new is not line:
            low = new.lower()
        if _KEY_TABLE_RE.match(new):
            in_key_table = True
        elif in_key_table:
            m = _LAST_COLUMN_RE.match(new)
            in_key_table = bool(m)
            if m:
                new = _splice(m, "s", _replace_secret(run, f, idx, m.group("s"), "secret_psk"))
                low = new.lower()
        if "cli" in low and f.speaks("cisco_ios"):
            m = _EEM_CLI_RE.match(new)
            if m:
                new = m.group(1) + _clean_eem_command(run, f, idx, m.group(2), rules) + m.group(3)
                low = new.lower()
        if rules:
            before = new
            new = _apply_secret_rules(run, f, idx, new, low, rules)
            if new is not before:
                low = new.lower()
        if (any(h in low for h in _GENERIC_HINTS) or ("=" in new and _URL_QUERY_RE.search(new))
                or (("=" in new or ":" in new)
                    and (not plain or "pass" in low or "key" in low or "secret" in low or "token" in low
                         or "psk" in low or "pwd" in low)
                    and _KV_HINT_RE.search(new))):
            new = _apply_secret_rules(run, f, idx, new, low, generic)

        f.lines[idx] = _remove_words(idx, new, plain)


def _sub_outside_placeholders(pat: "re.Pattern[str]", replacement: str, line: str) -> str:
    """Substitute `pat`, but never inside an existing <PLACEHOLDER>."""
    if "<" not in line:
        return pat.sub(lambda _m: replacement, line)
    parts = _ANY_PLACEHOLDER_RE.split(line)
    return "".join(p if i % 2 else pat.sub(lambda _m: replacement, p) for i, p in enumerate(parts))


def _pass2_propagate_secrets(run: _Run, files: List[_FileWorkingState]) -> None:
    """Remove every whole-token copy of a discovered secret from all files."""
    items = sorted(run.smap._raw_secret_to_placeholder.items(), key=lambda kv: -len(kv[0]))
    if not items:
        return
    for f in files:
        blob = "\n".join(f.lines)
        for secret, ph in items:
            if secret not in blob:
                continue
            pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(secret)}(?![A-Za-z0-9_])")
            for idx, line in enumerate(f.lines):
                if secret in line:
                    new = _sub_outside_placeholders(pat, ph, line)
                    if new != line:
                        f.lines[idx] = new
                        run.change(f, idx, "secret_propagated", None, ph)


# ---------------------------------------------------------------------------
# Pass 3: descriptions and names
# ---------------------------------------------------------------------------

_ASA_LIKE = ("cisco_asa", "cisco_ftd")
_CSM_LINE_RE = re.compile(r"\bremark rule-id \d+: |^ description Auto Generated by FMC ")
_DESC_RULES: Dict[str, List["re.Pattern[str]"]] = {
    "cisco_ios": [
        re.compile(_P + r"(?:description|snmp-server\s+(?:location|contact|chassis-id)|street-?address|customer-id|contract-id)\s+(?P<d>\S.*?)\s*$", re.IGNORECASE),
        re.compile(r"^\s*Description:\s+(?P<d>\S.*?)\s*$", re.IGNORECASE),  # show interfaces, show ip bgp neighbors
        re.compile(r"^\s*(?:neighbor|ipv?6?\s+prefix-list)\s+\S+\s+description\s+(?P<d>\S.*?)\s*$", re.IGNORECASE),
        re.compile(r"^\s*(?:access-list\s+\S+\s+(?:line\s+\d+\s+)?|\d+\s+)?remark\s+(?P<d>\S.*?)\s*$", re.IGNORECASE),
        re.compile(r"^\s*!+\s*(?!(?:Command: show |Time: |Running configuration last done at: |NVRAM config last updated at: ))(?P<d>[^!\s].*?)\s*$"),
    ],
    "asa": [  # on top of the Cisco IOS ones; an ASA banner is one line without a delimiter
        re.compile(r"^\s*banner\s+(?:(?:exec|login|motd|asdm)\s+|value\s+)(?P<d>\S.*?)\s*$", re.IGNORECASE),
        re.compile(r"^\s*(?:name\s+\S+\s+\S+|nat\s.*?)\s+description\s+(?P<d>\S.*?)\s*$", re.IGNORECASE),
    ],
    "fortigate": [
        re.compile(r"^\s*set\s+(?:comments?|description|alias|location|contact-info|(?:pre|post)-login-banner|buffer)\s+"
                   r"(?P<d>\"(?:[^\"\\]|\\.)*\"|[^\s\"].*?)\s*$", re.IGNORECASE),
    ],
    "exos": [
        re.compile(r"\b(?:display-string|description-string|description|syslocation|syscontact)\s+"
                   r"(?P<d>\"[^\"]*\"|\S.*?)\s*$", re.IGNORECASE),
        re.compile(r"^\s*configure\s+banner\s+(?:(?:before-login|after-login|during-login|acknowledge|save-to-configuration)\s+)*"
                   r"(?P<d>\"[^\"]*\"|(?!(?:before|after|during)-login|acknowledge|save-to)\S.*?)\s*$", re.IGNORECASE),
        re.compile(r"^\s*#+\s*(?!Module \S+ configuration|String\s+\(or # VLANs\))(?P<d>[^#\s].*?)\s*$"),
    ],
}
_DESC_HINT_RE = re.compile(r"[!#]|desc|remark|set\s|string|sysloc|syscon|banner|location|contact|chassis", re.IGNORECASE)
_DESC_KEYS = ("!", "#", "desc", "remark", "string", "sysloc", "syscon", "banner", "location", "contact", "chassis", "street", "customer-id", "contract-id", "set")
_CISCO_BANNER_RE = re.compile(r"^(\s*banner\s+(?:(?:motd|login|exec|incoming|prompt-timeout|slip-ppp)\s+)?)(\^.|\S)(.*)$", re.IGNORECASE)
_NEXT_BANNER_RE = re.compile(r"^\s*banner\s+(?:motd|login|exec|incoming|prompt-timeout|slip-ppp)\s+\^", re.IGNORECASE)
_FGT_OPEN_TEXT_RE = re.compile(
    r"^(\s*set\s+(?:comments?|description|(?:pre|post)-login-banner|buffer)\s+\")((?:[^\"\\]|\\.)*)$", re.IGNORECASE)
_EXOS_BANNER_OPEN_RE = re.compile(
    r"^\s*configure\s+banner(?:\s+(?:before-login|after-login|during-login|acknowledge|save-to-configuration))*\s*$", re.IGNORECASE)


def _find_banner_end(lines: List[str], start: int, first: str, delim: str, bounded: bool) -> Optional[Tuple[int, str, str]]:
    """(line index, banner text, rest of the closing line), or None when `delim` never comes back.

    `first` is the text after the opening delimiter. A bounded search stops at the next banner.
    """
    parts: List[str] = []
    for j in range(start, len(lines)):
        text = first if j == start else lines[j]
        if bounded and j > start and _NEXT_BANNER_RE.match(text):
            return None
        last, found, rest = text.partition(delim)
        parts.append(last)
        if found:
            return j, "\n".join(parts), found + rest
    return None


def _mask_text(run: _Run, f: _FileWorkingState, idx: int, original: str) -> str:
    tok = run.smap.get_or_create_token(original, "DESC", "description", angle_brackets=True)
    run.change(f, idx, "description", original, tok)
    return tok


def _is_free_text(value: str) -> bool:
    return bool(value) and not _ANY_PLACEHOLDER_RE.fullmatch(value)


def _pass3a_descriptions(run: _Run, f: _FileWorkingState) -> None:
    """Mask descriptions, comments and banners (multi-line text becomes one token)."""
    patterns = [rx for vendor, rxs in _DESC_RULES.items() if f.family == vendor for rx in rxs]
    asa = f.vendor in _ASA_LIKE
    if asa:
        patterns = _DESC_RULES["asa"] + patterns
    if f.family == "unknown":
        # `!` and `#` comment markers are too ambiguous in unknown text
        patterns = _DESC_RULES["cisco_ios"][:4] + _DESC_RULES["fortigate"] + _DESC_RULES["exos"][:1]

    def _collapse(start: int, end: int, head: str, body: str, tail: str) -> None:
        tok = _mask_text(run, f, start, body)
        for j in range(start + 1, end + 1):
            run.change(f, j, "description_line", f.lines[j], "")
        f.collapse(start, end, f"{head}{tok}{tail}")

    seen = "\n".join(f.lines).lower()
    keys = [k for k in _DESC_KEYS if k in seen]
    i = 0
    while i < len(f.lines):
        line = f.lines[i]
        low = line.lower()
        for key in keys:
            if key in low:
                break
        else:
            key = ""
            if line.isascii():
                i += 1
                continue
        # "!" alone is a separator; "set" counts only in front of a space
        if line == "!" or (key in ("", "set") and not _DESC_HINT_RE.search(line)):
            i += 1
            continue
        if not asa and f.speaks("cisco_ios") and low.lstrip().startswith("banner "):
            m = _CISCO_BANNER_RE.match(line)
            if m:
                lead, delim, first = m.groups()
                if len(delim) == 1:
                    tries = [(delim, first, False)]
                else:
                    # "^C" can be Ctrl-C as `show run` prints it, or a plain "^" in front of text
                    tries = [(delim, first, True), ("^", delim[1] + first, True), (delim, first, False)]
                for delim, first, bounded in tries:
                    hit = _find_banner_end(f.lines, i, first, delim, bounded)
                    if hit:
                        break
                if hit:
                    end, body, tail = hit
                else:
                    end, body, tail = i, first, ""
                    run.warn(f, i, "Banner has no closing delimiter; review the lines after it.")
                    if any(x.strip() for x in f.lines[i + 1 :]):
                        run.open_banners.append((f.label, f.nums[i]))
                head = lead + delim
                if body.strip():
                    _collapse(i, end, head, body, tail)
                i += 1
                continue
        if f.speaks("fortigate"):
            m = _FGT_OPEN_TEXT_RE.match(line)
            if m:
                close = next((j for j in range(i + 1, len(f.lines)) if re.search(r'(?<!\\)"', f.lines[j])), -1)
                if close > 0:
                    q = re.search(r'(?<!\\)"', f.lines[close])
                    body = "\n".join([m.group(2)] + f.lines[i + 1 : close] + [f.lines[close][: q.start()]])
                    _collapse(i, close, m.group(1), body, f.lines[close][q.start() :])
                    i += 1
                    continue
        if f.family == "exos" and _EXOS_BANNER_OPEN_RE.match(line):
            end = i
            while end + 1 < len(f.lines) and f.lines[end + 1].strip():
                end += 1
            if end > i:
                body = "\n".join(f.lines[i + 1 : end + 1])
                tok = _mask_text(run, f, i + 1, body)
                for j in range(i + 2, end + 1):
                    run.change(f, j, "description_line", f.lines[j], "")
                f.collapse(i + 1, end, tok)
                i += 2
                continue
        for rx in patterns:
            if asa and _CSM_LINE_RE.search(line):  # generated by the FMC; the names in it are masked as names
                break
            m = rx.search(line)
            if m and _is_free_text(_strip_quotes(m.group("d"))):
                raw = m.group("d")
                line = line[: m.start("d")] + _requote(raw, _mask_text(run, f, i, _strip_quotes(raw))) + line[m.end("d") :]
                f.lines[i] = line
                break
        i += 1


def _is_distinctive_text(text: str) -> bool:
    return len(text) >= 6 and bool(re.search(r"[\s\d_\-]", text)) and "\n" not in text


def _pass3b_description_copies(run: _Run, files: List[_FileWorkingState]) -> None:
    """Mask full or truncated copies of known descriptions, e.g. in `show` tables."""
    by_first_word: Dict[str, List[Tuple[str, str]]] = {}
    for real, tok in run.smap.known_descriptions.items():
        if _is_distinctive_text(real):
            by_first_word.setdefault(real.split()[0].lower(), []).append((real, tok))
    if not by_first_word:
        return
    for lst in by_first_word.values():
        lst.sort(key=lambda t: -len(t[0]))
    keys = by_first_word.keys()
    # A truncated single word can be cut anywhere, so also index 10-character prefixes
    prefix10 = {real[:10].lower(): word for word, lst in by_first_word.items() for real, _ in lst if len(real) > 10}
    for f in files:
        # First words that occur in this file at all; most lines contain none of them
        seen = {w for w in set("\n".join(f.lines).lower().split()) if w in keys or w[:10] in prefix10}
        if not seen:
            continue
        for idx, line in enumerate(f.lines):
            parts = line.lower().split()
            if seen.isdisjoint(parts):
                continue
            words = set(parts)
            hits = words & keys
            hits |= {prefix10[w[:10]] for w in words if w[:10] in prefix10}
            if not hits:
                continue
            for word in hits:
                for real, tok in by_first_word[word]:
                    low, target = line.lower(), real.lower()
                    probe = target[:10] if len(target) > 10 else target
                    pos = low.find(probe)
                    if pos < 0 or (pos and (low[pos - 1].isalnum() or low[pos - 1] in "_-")):
                        continue
                    n = 0
                    while n < len(target) and pos + n < len(low) and low[pos + n] == target[n]:
                        n += 1
                    end = pos + n
                    if end < len(low) and (low[end].isalnum() or low[end] in "_-"):
                        # The next column starts here: fall back to the last whole word
                        cut = low.rfind(" ", pos, end)
                        if cut - pos < 10:
                            continue
                        end, n = cut, 0
                    found = line[pos:end].rstrip()
                    if n == len(target):
                        new_tok = tok
                    else:
                        new_tok = run.smap.get_or_create_token(found, "DESC", "description", angle_brackets=True)
                        run.warn(f, idx, f"Truncated description masked as {new_tok}; it may be the start of {tok}.")
                    line = line[:pos] + new_tok + line[pos + len(found) :]
                    run.change(f, idx, "description", found, new_tok)
            f.lines[idx] = line


_N = r"(?P<n>\"[^\"]*\"|[^\s\"]+)"
_KVN = r"(?P<n>\"[^\"]*\"|[^\s,:;\]\)\"]+)"
NameRule = Tuple[str, "re.Pattern[str]", str, str]


def _names(*items: Tuple[str, str, str, str]) -> List[NameRule]:
    return [(trig, re.compile(rx, re.IGNORECASE), prefix, cat) for trig, rx, prefix, cat in items]


_HOSTNAME = r"(?P<n>[A-Za-z][\w.\-]*)"
_CISCO_NAMES = _names(
    ("hostname", _P + r"(?:hostname|switchname)\s+" + _N, "NODE", "hostname"),
    ("switchname", _P + r"switchname\s+" + _N, "NODE", "hostname"),
    ("domain", r"\bip\s+domain[\s\-](?:name|list)\s+(?:vrf\s+\S+\s+)?" + _N, "DOMAIN", "domain"),
    ("domain", r"\bvtp\s+domain\s+(?!name\s*:)" + _N, "DOMAIN", "domain"),
    ("domain name", r"^\s*VTP\s+Domain\s+Name\s*:\s+" + _N, "DOMAIN", "domain"),
    # lines of `show` output
    ("service-policy", r"^\s*service-policy(?:\s+(?:input|output))?\s*:\s+" + _N, "POLICY", "policy"),
    ("class-map:", r"^\s*class-map:\s+" + _N, "POLICY", "policy"),
    ("map", r"^\s*(?:policy\s+map|class\s+map\s+match-(?:any|all))\s+" + _N, "POLICY", "policy"),
    ("access list", r"^\s*(?:(?:extended|standard|reflexive|role-based)\s+)?(?:ip|ipv6|mac|arp)\s+access\s+list\s+" + _N, "ACL", "acl"),
    ("member of peer-group", r"\bmember\s+of\s+peer-group\s+" + _KVN, "OBJ", "object"),
    ("advertisements is", r"\broute\s+map\s+for\s+.*?\badvertisements\s+is\s+" + _N, "RMAP", "route_map"),
    ("filter list is", r"\bfilter\s+list\s+is\s+" + _N, "ACL", "acl"),
    ("vlan:", r"\bvlan:\s+\d+\s+\((?P<n>[^()]+)\)", "VLAN", "vlan_name"),
    ("user-name:", r"^\s*User-Name:\s+" + _N, "USER", "username"),
    ("auditsessionid", r"\bAuditSessionID\s+\S+\s+user\s+" + _N, "USER", "username"),
    ("sensor-group", r"^\s*sensor-group\s+(?!\d+\b)" + _N, "OBJ", "object"),
    ("trustpoint", r"^\s*(?:associated\s+)?trustpoints?:\s+" + _N, "OBJ", "object"),
    ("(profile", r"\(profile\s+" + _KVN, "OBJ", "object"),
    ("access list is", r"\b(?:outgoing|inbound|outbound|incoming)\s+(?:common\s+)?access\s+list\s+is\s+(?!not\b)" + _N, "ACL", "acl"),
    ("routing table:", r"^\s*routing\s+table:\s+" + _N, "VRF", "vrf"),
    ("pool ", r"^\s*pool\s+(?P<n>[^\s:]+)\s*:", "OBJ", "object"),
    ("group name is", r"\bgroup\s+name\s+is\s+" + _KVN, "OBJ", "object"),
    ("flow ", r"^\s*flow\s+(?:record|exporter|monitor|sampler):\s+" + _N, "OBJ", "object"),
    ("-ipv", r"^\s*EIGRP-IPv[46]\s+VR\((?P<n>[^()\s]+)\)", "OBJ", "object"),
    ("tag ", r"^(?:IS-IS\s+)?Tag\s+(?P<n>[^\s:]+):\s*$", "OBJ", "object"),
    ("nve", r"^nve\d+\s.*\sL3\s+\[" + _KVN, "VRF", "vrf"),
    ("role:", r"^\s*Role:\s+(?!(?:primary|secondary|active|standby|master|slave|member|none)\b)" + _N, "OBJ", "object"),
    ("for vrf", r"\bfor\s+VRF\s+" + _KVN, "VRF", "vrf"),
    ("profile:", r"^\s*Profile:\s+" + _N, "OBJ", "object"),
    ("domain-name", r"^\s*domain-name\s+" + _N, "DOMAIN", "domain"),
    ("vrf", r"\b(?-i:vrf)\s+(?:(?:definition|forwarding|member|context|instance|selection\s+source)\s+)?"
     r"(?!(?:definition|forwarding|member|context|instance|selection|upgrade-cli|receive|detail)\b)" + _N, "VRF", "vrf"),
    ("username", r"\b(?:sent-)?username\s+" + _N, "USER", "username"),
    ("ppp", r"\bppp\s+chap\s+hostname\s+" + _N, "USER", "username"),
    ("snmp-server", r"\bsnmp-server\s+user\s+" + _N, "USER", "username"),
    ("snmp-server", r"\bsnmp-server\s+user\s+\S+\s+" + _N, "OBJ", "object"),
    ("snmp-server", r"\bsnmp-server\s+host\s.*?\bversion\s+3\s+(?:auth|noauth|priv)\s+" + _N, "USER", "username"),
    ("snmp-server", r"\bsnmp-server\s+(?:group|view)\s+" + _N, "OBJ", "object"),
    ("snmp-server", r"(?<=\s)(?:view|read|write|notify)\s+(?!(?:ro|rw)\b)" + _N, "OBJ", "object"),
    ("snmp-server community", r"\s(?:ro|rw)\s+(?:ipv6\s+)?(?!use-ipv)" + _N, "ACL", "acl"),
    ("access-list", r"\bipv?6?\s+access-list\s+(?:(?:extended|standard|resequence|role-based)\s+)?" + _N, "ACL", "acl"),
    ("access-", r"\baccess-(?:group|class)\s+(?:name\s+)?" + _N, "ACL", "acl"),
    ("prefix-list", r"\bprefix-list\s+" + _N, "ACL", "acl"),
    ("match ip", r"\bmatch\s+ip(?:v6)?\s+address\s+(?!prefix-list\b)" + _N, "ACL", "acl"),
    ("distribute-list", r"\bdistribute-list\s+(?!(?:prefix|route-map|gateway)\b)" + _N, "ACL", "acl"),
    ("community-list", r"\b(?:ext|large-)?community-list\s+(?:(?:standard|expanded)\s+)?" + _N, "ACL", "acl"),
    ("route-map", r"\broute-map\s+" + _N, "RMAP", "route_map"),
    ("object-group", r"\bobject-group\s+(?:(?:network|service|security|protocol|icmp-type|user|ip\s+(?:address|port)|v6-network)\s+)?" + _N, "OBJ", "object"),
    ("class", _P + r"class(?:-map)?\s+(?:type\s+\S+\s+(?:subscriber\s+)?)?(?:match-(?:any|all)\s+)?(?!type\b|match-)" + _N, "OBJ", "object"),
    ("policy", r"\b(?:policy-map|service-policy)\s+(?:type\s+\S+(?:\s+(?:subscriber|control))?\s+)?(?:(?:input|output)\s+)?(?!(?:type|input|output)\b)" + _N, "POLICY", "policy"),
    ("key", r"\bkey[\s\-]?chain\s+(?:eigrp\s+\S+\s+)?(?!eigrp\b)" + _N, "OBJ", "object"),
    ("crypto", r"\bcrypto\s+(?:dynamic-)?map\s+(?:tag\s*:\s*)?(?!tag\b)" + _KVN, "OBJ", "object"),
    ("crypto", r"\bcrypto\s+(?:isakmp|ikev2|ipsec|pki|ca)\s+(?:profile|proposal|policy|keyring|transform-set|trustpoint|certificate\s+chain)\s+" + _N, "OBJ", "object"),
    ("crypto", r"\bcrypto\s+keyring\s+" + _N, "OBJ", "object"),
    ("crypto", r"\bcrypto\s+isakmp\s+key\s.*?\shostname\s+" + _N, "NODE", "hostname"),
    ("keyring", r"^\s*(?:match\s+)?keyring\s+(?:local\s+)?(?!local\s*$)" + _N, "OBJ", "object"),
    ("transform-set", r"\bset\s+(?:transform-set|ikev2-profile|isakmp-profile)\s+" + _N, "OBJ", "object"),
    ("profile", r"\b(?:ipsec|ikev2|isakmp)[\s\-]profile\s+" + _N, "OBJ", "object"),
    ("peer", r"^\s+peer\s+" + _N + r"\s*$", "OBJ", "object"),
    ("server", r"\b(?:radius|tacacs)\s+server\s+" + _N, "OBJ", "object"),
    ("server name", r"^\s*server\s+name\s+" + _N, "OBJ", "object"),
    ("aaa ", r"\baaa\s+(?:authentication|authorization|accounting)\s+(?:login|enable|ppp|dot1x|exec|network|connection|system|commands\s+\d+)\s+" + _N, "OBJ", "object"),
    ("aaa ", r"\bgroup\s+(?:server\s+\S+\s+)?(?!(?:server|policy)\b|<)" + _N, "OBJ", "object"),
    ("login authentication", r"\blogin\s+authentication\s+" + _N, "OBJ", "object"),
    ("neighbor", r"^\s*neighbor\s+(?!V\s+AS\b)" + _N, "OBJ", "object"),
    ("peer-group", r"\bneighbor\s+\S+\s+peer-group\s+" + _N, "OBJ", "object"),
    ("router eigrp", r"^\s*router\s+eigrp\s+" + _N, "OBJ", "object"),
    ("pool", r"\b(?:dhcp|local|nat(?:\s+(?:inside|outside))?)\s+pool\s+" + _N, "OBJ", "object"),
    ("pool", r"\bip\s+nat\s+.*?\spool\s+" + _N, "OBJ", "object"),
    ("ip host", r"^\s*ip\s+host\s+(?:vrf\s+\S+\s+)?(?!vrf\b)" + _N, "NODE", "hostname"),
    ("ip route", r"^\s*ip\s+route\s.*?\sname\s+" + _N, "OBJ", "object"),
    ("mypubkey", r"\bauthentication\s+mypubkey\s+\S+\s+" + _N, "OBJ", "object"),
    ("owner", r"^\s+owner\s+" + _N, "USER", "username"),
    ("flow", r"\bflow\s+(?:record|exporter|monitor)\s+" + _N, "OBJ", "object"),
    ("zone", r"\bzone(?:-pair|-member)?\s+security\s+" + _N, "OBJ", "object"),
    ("applet", r"\bmanager\s+applet\s+" + _N, "OBJ", "object"),
    ("access-map", r"\bvlan\s+access-map\s+" + _N, "ACL", "acl"),
    ("ip nat", r"\bip\s+nat\s+\S+\s+source\s+list\s+" + _N, "ACL", "acl"),
    ("parameter-map", r"\bparameter-map\s+type\s+\S+\s+" + _N, "OBJ", "object"),
    ("template", _P + r"(?:source\s+)?template\s+(?!(?:peer|peer-policy|peer-session|type)\b)" + _N, "OBJ", "object"),
    ("template peer", r"\btemplate\s+peer(?:-\S+)?\s+" + _N, "OBJ", "object"),
    ("device-tracking policy", r"\bdevice-tracking\s+policy\s+" + _N, "OBJ", "object"),
    ("certificate map", r"\bcrypto\s+(?:pki|ca)\s+certificate\s+map\s+" + _N, "OBJ", "object"),
    ("tag", r"^\s+tag\s+(?!\d+\s*$)" + _N + r"\s*$", "OBJ", "object"),
    ("wlan", r"^\s*wlan\s+(?!\d+\s*$)" + _N + r"(?=\s+(?:\d+|policy|shutdown)\b|\s*$)", "OBJ", "object"),
    ("wlan", r"^\s*wlan\s+\S+\s+\d+\s+(?P<n>\S.*?)\s*$", "OBJ", "object"),
    ("wlan", r"^\s*wlan\s+\S+\s+policy\s+" + _N, "OBJ", "object"),
    ("wireless", r"\bwireless\s+(?:profile|tag)\s+\S+\s+" + _N, "OBJ", "object"),
    ("ssid", r"^\s*(?:dot11\s+)?ssid\s+" + _N, "OBJ", "object"),
    ("match address", r"\bmatch\s+address\s+(?!(?:local|prefix-list)\b)" + _N, "ACL", "acl"),
    ("keypair", r"^\s+(?:rsa)?keypair\s+" + _N, "OBJ", "object"),
    # NX-OS
    ("inherit", r"^\s*inherit\s+(?:peer|peer-policy|peer-session|port-profile)\s+" + _N, "OBJ", "object"),
    ("port-profile", r"^\s*port-profile\s+(?:type\s+\S+\s+)?(?!type\b)" + _N, "OBJ", "object"),
    ("vdc", r"^\s*(?:switchto\s+)?vdc\s+(?!combined-hostname\b)" + _N, "NODE", "hostname"),
    ("role", r"(?:^\s*role\s+name|\busername\s.*?\srole)\s+(?!(?:network-admin|network-operator|vdc-admin|vdc-operator|priv-\d+|dev-ops)\b)" + _N, "OBJ", "object"),
    ("access-list", r"^\s*(?:mac|arp|ip\s+as-path)\s+access-list\s+(?:extended\s+)?" + _N, "ACL", "acl"),
    ("match", r"^\s*match\s+(?:as-path|community|extcommunity)\s+" + _N, "ACL", "acl"),
    ("vfi", r"^\s*l2(?:vpn)?\s+vfi\s+(?:context\s+)?" + _N, "OBJ", "object"),
    ("sampler", r"\bsampler\s+" + _N, "OBJ", "object"),
    ("rsakeypair", r"\brsakeypair\s+" + _N, "OBJ", "object"),
    ("label", r"\bcrypto\s+key\s.*?\slabel\s+" + _N, "OBJ", "object"),
    ("copp", r"\bcopp\s+copy\s+profile\s+\S+\s+(?:prefix|suffix)\s+" + _N, "OBJ", "object"),
    ("vsan", r"\bvsan\s+\d+\s+name\s+" + _N, "VLAN", "vlan_name"),
    ("name ", r"^\s*(?:zoneset|zone|fcalias|device-alias)\s+(?:(?:activate|clone)\s+)?name\s+" + _N, "OBJ", "object"),
    ("member", r"^\s*member\s+(?:device-alias|fcalias|zone)\s+" + _N, "OBJ", "object"),
    ("device name", r"\bdevice\s+name\s*:\s*" + _N, "NODE", "hostname"),
    ("(", r"^(?P<n>[A-Za-z][\w.\-]*)\([A-Z]{3}\d{4}\w{4}\)", "NODE", "hostname"),  # neighbour tables: NAME(SERIAL)
    ("(", r"^[\w.\-]+\((?P<n>[A-Z]{3}\d{4}\w{4})\)", "SERIAL", "serial"),
    ("community", r"\bsnmp-server\s+community\s.*?\sgroup\s+" + _N, "OBJ", "object"),
    ("use-ipv", r"\buse-ipv[46]acl\s+" + _N, "ACL", "acl"),
    ("snmp-server", r"\bsnmp-server\s+(?:context|mib\s+community-map\s.*?\scontext)\s+" + _N, "OBJ", "object"),
    ("-map", r"\b(?:attribute|unsuppress|suppress|advertise|exist|non-exist|inject)-map\s+" + _N, "RMAP", "route_map"),
    ("filter-list", r"\bfilter-list\s+" + _N, "ACL", "acl"),
    ("tag", r"^\s+tag\s+(?P<n>[A-Za-z]\S*(?:\s+\S+)+)\s*$", "OBJ", "object"),
    ("ldp password", r"\bmpls\s+ldp\s+password\s+required\s+for\s+" + _N, "ACL", "acl"),
    ("time-range", r"\btime-range\s+" + _N, "OBJ", "object"),
    ("ldap", r"\bldap[\s\-](?:search|attribute)-map\s+" + _N, "OBJ", "object"),
    ("certificatemap", r"\bcertificatemap\s+mapname\s+" + _N, "OBJ", "object"),
    ("ttys", r"^(?P<n>[\w.\-]+)\s+ttyS\d+\s", "USER", "username"),
    ("pts/", r"^(?P<n>[\w.\-]+)\s+pts/\d+\s", "USER", "username"),
    ("macsec", r"\bmacsec\s+(?:keychain\s+\S+\s+)?policy\s+" + _N, "OBJ", "object"),
    ("include-tcp", r"^\s*ao\s+" + _N, "OBJ", "object"),
    ("router ", r"\brouter\s+(?:ospf|ospfv3|isis)\s+(?!(?:area|vrf)\b)" + _N, "OBJ", "object"),
    ("traffic-filter", r"\btraffic-filter\s+" + _N, "ACL", "acl"),
    ("crypto", r"\bcrypto\s+(?:ca|pki)\s+(?:authenticate|enroll|import|export)\s+" + _N, "OBJ", "object"),
    ("grpc", r"\bgrpc\s+certificate\s+" + _N, "OBJ", "object"),
    ("scheduler", r"\bscheduler\s+(?:job|schedule)\s+name\s+" + _N, "OBJ", "object"),
    ("group ", r"\b(?:addr|port)group\s+" + _N, "OBJ", "object"),
    ("record", r"^\s+record\s+(?!netflow\b)" + _N, "OBJ", "object"),
    ("exporter", r"^\s+exporter\s+" + _N, "OBJ", "object"),
    ("member", r"^\s+member\s+(?!(?:vni|vlan|pwwn|fwwn|swwn|fcid|domain-id|ip-address|symbolic-nodename|ipv[46]|fcalias|device-alias|zone|interface|pseudowire|vfi)\b"
     r"|(?:[a-z]*ethernet|port-channel|gi|te|eth|po)\S*\d)" + _N + r"\s*$", "OBJ", "object"),
    ("engineid", r"\bengineid\s+(?:local|remote\s+\S+(?:\s+udp-port\s+\d+)?)\s+" + _N, "SERIAL", "serial"),
)
# An ASA interface name. The usual ones say nothing about the customer and help the reader.
_IF = (r"(?!(?:inside|outside|dmz|management|mgmt|diagnostic|global|any[46]?|interface|line|cache|flow-export)[\d_\-]*(?![\w\-]))"
       r"(?P<n>[A-Za-z][\w.\-]*)(?=[\s,):]|$)")
_ASA_NAMES = _names(
    ("nameif", r"^\s*nameif\s+" + _IF, "OBJ", "object"),
    ("route ", _P + r"(?:ipv6\s+)?route\s+" + _IF + r"(?=\s+[\d:a-f])", "OBJ", "object"),
    ("(", r"^\s*(?:nat|static|global)\s+\(" + _IF, "OBJ", "object"),
    ("(", r"^\s*(?:nat|static)\s+\([^\s,()]+,\s*" + _IF, "OBJ", "object"),
    ("(", r"\b(?:aaa-server\s+\S+|address-pools?|\w+-server-group)\s+\(" + _IF, "OBJ", "object"),
    (" interface ", r"^\s*(?:capture|access-group|service-policy|crypto|dhcpd|dhcprelay|ip\s+(?:verify|audit)|ntp|icmp|aaa)\s.*\sinterface\s+" + _IF, "OBJ", "object"),
    ("source ", r"^ntp\s+server\s.*?\ssource\s+" + _IF, "OBJ", "object"),
    (" ", r"^\s*(?:mtu|monitor-interface|arp|failover\s+(?:lan\s+interface|link|interface\s+ip)|(?:snmp-server|logging(?!\s+ftp-server\b)|flow-export\s+destination)\s+(?:host\s+)?"
     r"|crypto\s+(?:ikev[12]|isakmp)\s+enable|sysopt\s+noproxyarp|dns\s+domain-lookup|dhcpd\s+enable|dhcprelay\s+enable|http\s+redirect|ssl\s+trust-point\s+\S+)\s*(?<=\s)"
     + _IF + r"(?=\s+(?:[\d:]|[A-Za-z]+[\d/.]+\s*$|client-services|\S+\s+[\da-f]{4}\.)|\s*$)", "OBJ", "object"),
    (" ", r"^\s*(?:ssh|telnet|http|icmp\s+(?:permit|deny)|tftp-server|dhcpd\s+address|dhcprelay\s+server|sla|ip\s+address)\s+\S*[\d.:/\-]+(?:\s+[\d.]+)?\s+" + _IF + r"(?=\s*$)", "OBJ", "object"),
    ("icmp ", r"^\s*icmp\s+(?:permit|deny)\s+(?:any|host\s+\S+|\S+\s+[\d.]+)(?:\s+(?:echo|echo-reply|unreachable|time-exceeded))?\s+(?!(?:echo|echo-reply|unreachable|time-exceeded)\b)" + _IF + r"(?=\s*$)", "OBJ", "object"),
    (":", r"(?:\b(?:for|to|from|src|dst|on|local-host)\s+)" + _IF + r"(?=:[\d<A-F])", "OBJ", "object"),
    (" on interface ", r"\bon\s+interface\s+" + _IF, "OBJ", "object"),
    ("access-list", r"\baccess-list\s+(?!(?:cached|alert-interval|deny-flow-max|mode)\b)" + _N, "ACL", "acl"),
    ("object ", r"^\s*object\s+(?:network|service|network-service)\s+" + _N, "OBJ", "object"),
    ("object ", r"(?<=\s)object\s+(?!(?:network|service|network-service|id)\b)" + _N, "OBJ", "object"),
    ("object-group", r"\bobject-group-(?:user|security|network-service)\s+" + _N, "OBJ", "object"),
    ("group-object", r"^\s*group-object\s+" + _N, "OBJ", "object"),
    ("name ", r"^\s*name\s+[\d.:a-f]+\s+" + _N, "NODE", "hostname"),
    ("nat ", r"^\s*nat\s.*?\bsource\s+(?:static|dynamic)\s+(?!pat-pool\b)" + _N, "OBJ", "object"),
    ("nat ", r"^\s*nat\s.*?\bsource\s+(?:static|dynamic)\s+\S+\s+(?!(?:interface|pat-pool|destination|service)\b)" + _N, "OBJ", "object"),
    ("nat ", r"^\s*nat\s.*?\bdestination\s+static\s+(?!interface\b)" + _N, "OBJ", "object"),
    ("nat ", r"^\s*nat\s.*?\bdestination\s+static\s+\S+\s+(?!(?:interface|service)\b)" + _N, "OBJ", "object"),
    ("nat ", r"^\s*nat\s.*?\bservice\s+(?!(?:tcp|udp|sctp|any)\b)" + _N, "OBJ", "object"),
    ("nat ", r"^\s*nat\s.*?\bservice\s+(?!(?:tcp|udp|sctp)\b)\S+\s+" + _N, "OBJ", "object"),
    ("nat ", r"^\s*nat\s+(?:\([^()]*\)\s+)?(?:static|dynamic)\s+(?!(?:interface|pat-pool)\b)" + _N, "OBJ", "object"),
    ("pat-pool", r"\bpat-pool\s+" + _N, "OBJ", "object"),
    ("group-policy", r"\bgroup-policy\s+(?!(?:from-server)\b)" + _N, "OBJ", "object"),
    ("tunnel-group", r"\btunnel-group\s+" + _N, "OBJ", "object"),
    ("default-domain", r"\bdefault-domain\s+value\s+" + _N, "DOMAIN", "domain"),
    ("split-dns", r"\bsplit-dns\s+value\s+" + _N, "DOMAIN", "domain"),
    (" value ", r"^\s+(?:anyconnect\s+)?[\w\-]+(?:\s+\S+)?\s+value\s+" + _N, "OBJ", "object"),
    ("address-pool", r"^\s*address-pool\s+(?:\([^()]*\)\s+)?" + _N, "OBJ", "object"),
    ("ipv6-address-pool", r"^\s*ipv6-address-pools?\s+(?:value\s+)?" + _N, "OBJ", "object"),
    ("-server-group", r"^\s*(?:\w+-)*server-group\s+(?:\([^()]*\)\s+)?" + _N, "OBJ", "object"),
    ("server-group", r"\b(?:dns|external)\s+server-group\s+" + _N, "OBJ", "object"),
    ("group-alias", r"\bgroup-alias\s+" + _N, "OBJ", "object"),
    ("aaa-server", r"\baaa-server\s+" + _N, "OBJ", "object"),
    ("console", r"^\s*aaa\s+\S+\s+(?:\S+\s+)?console\s+" + _N, "OBJ", "object"),
    ("aaa ", r"^\s*aaa\s+(?:accounting\s+command|authorization\s+(?:command|exec))\s+(?:privilege\s+\d+\s+)?(?!(?:authentication-server|auto-enable|console)\b)" + _N, "OBJ", "object"),
    ("aaa ", r"^\s*aaa\s+\S+\s+match\s+" + _N, "ACL", "acl"),
    ("transform-set", r"\b(?:ikev1|ipsec)\s+transform-set\s+" + _N, "OBJ", "object"),
    ("ipsec-proposal", r"\bipsec-proposal\s+" + _N, "OBJ", "object"),
    ("dynamic", r"\bipsec-isakmp\s+dynamic\s+" + _N, "OBJ", "object"),
    ("trust", r"\btrust-?point\s+(?:(?:idp|sp)\s+)?" + _N, "OBJ", "object"),
    ("-authentication certificate", r"\b(?:local|remote)-authentication\s+certificate\s+" + _N, "OBJ", "object"),
    ("snmp-server host", r"\bsnmp-server\s+host(?:-group)?\s.*?\bversion\s+3\s+(?!(?:auth|noauth|priv)\b)" + _N, "USER", "username"),
    ("host-group", r"\bsnmp-server\s+host-group\s+\S+\s+" + _N, "OBJ", "object"),
    ("user-list", r"\bsnmp-server\s+user-list\s+" + _N, "OBJ", "object"),
    ("tunnel-group-map", r"\btunnel-group-map\s+(?:default-group\s+)?(?!(?:enable|default-group)\b)" + _N, "OBJ", "object"),
    ("tunnel-group-map", r"\btunnel-group-map\s+\S+\s+\d+\s+" + _N, "OBJ", "object"),
    ("-name ", r"^\s*(?:alt-)?(?:subject|issuer)-name\s+(?:attr\s+\S+\s+)?(?:eq|ne|co|nc)\s+" + _N, "OBJ", "object"),
    ("nt-auth", r"\bnt-auth-domain-controller\s+" + _N, "NODE", "hostname"),
    ("sasl", r"\bsasl-mechanism\s+kerberos\s+" + _N, "OBJ", "object"),
    ("aaa ", r"^\s*aaa\s+\S+\s+(?:include|exclude)\s.*\s" + _N + r"\s*$", "OBJ", "object"),
    ("\\", r"\buser(?:-group)?\s+(?P<n>[\w.\-]+)\\+\S", "DOMAIN", "domain"),
    ("\\", r"\buser\s+[\w.\-]+\\+(?P<n>[^\s\\]+)", "USER", "username"),
    ("\\", r"\buser-group\s+[\w.\-]+\\+(?P<n>[^\s\\]+)", "OBJ", "object"),
    ("packet-tracer", r"\bpacket-tracer\s+input\s+" + _IF, "OBJ", "object"),
    ("capture:", r"\bcapture:(?P<n>[\w.\-]+)", "OBJ", "object"),
    ("login:", r"^\S+\s+login:\s+" + _N, "USER", "username"),
    ("capture ", r"^\s*capture\s+" + _N, "OBJ", "object"),
    ("customization ", r"^\s*customization\s+(?!value\b)" + _N, "OBJ", "object"),
    ("smart-tunnel", r"\bsmart-tunnel\s+(?:auto-signon\s+|list\s+)" + _N, "OBJ", "object"),
    ("tcp-map", r"^\s*tcp-map\s+" + _N, "OBJ", "object"),
    ("advanced-options", r"\badvanced-options\s+" + _N, "OBJ", "object"),
    ("vpdn group", r"\bvpdn\s+group\s+" + _N, "OBJ", "object"),
    ("mount ", r"^\s*mount\s+" + _N + r"(?=\s+type\b)", "OBJ", "object"),
    ("policy (", r"\bgroup\s+policy\s+\((?P<n>[^\s()]+)\)", "OBJ", "object"),
    # show conn, show interface, show ip, show route, show failover
    ("p ", r"^(?:TCP|UDP|ICMP|GRE|ESP|SCTP)\s+" + _IF + r"(?=\s+[\d<])", "OBJ", "object"),
    ("p ", r"^(?:TCP|UDP|ICMP|GRE|ESP|SCTP)\s+\S+\s+\S+\s+" + _IF + r"(?=\s+[\d<])", "OBJ", "object"),
    ("interface ", r"^\s*Interface\s+\S+\s+\"(?!(?:inside|outside|dmz|management|mgmt|diagnostic)[\d_\-]*\")(?P<n>[^\s\"]+)\"", "OBJ", "object"),
    ("interface ", r"^\s*Interface\s+" + _IF + r"(?=\s+\()", "OBJ", "object"),
    (" ", r"^[A-Z][A-Za-z\-]+[\d/.]+\s+" + _IF + r"(?=\s+(?:\d+\.){3}\d+\s+[\d.]+\s+\w+\s*$)", "OBJ", "object"),
    (", ", r"(?:\bvia\s+[\d.]+|\bdirectly\s+connected),\s+" + _IF + r"(?=\s*$)", "OBJ", "object"),
    ("certificate chain", r"\bcrypto\s+ca\s+certificate\s+(?:chain|map)\s+" + _N, "OBJ", "object"),
    ("type inspect", r"\b(?:class|policy)-map\s+type\s+(?:inspect|regex)\s+(?:\S+\s+)??(?:match-(?:any|all)\s+)?" + _N + r"\s*$", "OBJ", "object"),
    ("inspect ", r"^\s*inspect\s+\S+\s+" + _N, "OBJ", "object"),
    ("regex ", r"^\s*(?:match\s+(?:.*?\s)?)?regex\s+(?:class\s+)?" + _N, "OBJ", "object"),
    # show conn, show service-policy
    (":", r"^(?:TCP|UDP|ICMP|ESP|GRE|SCTP)\s+" + _IF + r"(?=:[\d.]+/)", "OBJ", "object"),
    (":", r"^(?:TCP|UDP|ICMP|ESP|GRE|SCTP)\s+[^\s:]+:[\d.]+/\d+(?:\s*\([^)]*\))?\s+" + _IF + r"(?=:[\d.]+/)", "OBJ", "object"),
    ("interface ", r"^\s*Interface\s+" + _IF + r"(?=:\s*$)", "OBJ", "object"),
    ("context ", r"^\s*(?:admin-context|context|changeto\s+context)\s+" + _N, "OBJ", "object"),
    ("cluster", r"^\s*cluster\s+group\s+" + _N, "OBJ", "object"),
    ("local-unit", r"^\s*local-unit\s+" + _N, "NODE", "hostname"),
    ("ftp-server", r"\blogging\s+ftp-server\s+\S+\s+\S+\s+" + _N, "USER", "username"),
    ("logging ", r"\blogging\s+(?:list|buffered|trap|asdm|monitor|console|mail|history)\s+(?!(?:emergencies|alerts|critical|errors|warnings|notifications|informational|debugging)\b)" + _N, "OBJ", "object"),
    ("zone", r"^\s*(?:zone|zone-member)\s+" + _N, "OBJ", "object"),
    ("anyconnect", r"\banyconnect\s+profiles\s+(?!value\b)" + _N, "OBJ", "object"),
    ("access-policy-record", r"\bdynamic-access-policy-record\s+" + _N, "OBJ", "object"),
    ("user-identity", r"\buser-identity\s+(?:domain|default-domain)\s+" + _N, "DOMAIN", "domain"),
    ("domain", r"\bdhcpd\s+domain\s+" + _N, "DOMAIN", "domain"),
    (" by ", r"\b(?:written|modified)\s+by\s+" + _N, "USER", "username"),
    ("uname", r"\buname\s*[:=]\s*" + _KVN, "USER", "username"),
    ("user", r"\b(?:user|username)\s+<(?P<n>[^<>\s]+)>", "USER", "username"),
    ("user", r"\buser\s+(?P<n>'[^'\s]+')", "USER", "username"),
    ("connection", r"\bBuilt\s.*\sconnection\s.*\s\((?P<n>[A-Za-z][^\s()]*)\)\s*$", "USER", "username"),
    ("url-list", r"\burl-list\s+value\s+" + _N, "OBJ", "object"),
    ("group", r"\b(?:tunnel\s?group|group\s?policy|group)\s+<(?P<n>[^<>\s]+)>", "OBJ", "object"),
    ("group", r"\b(?:tunnel\s?group|group\s?policy|group)\s*[=:]\s*" + _KVN, "OBJ", "object"),
    ("\\", r"\((?P<n>[\w.\-]+)\\[^\s()]+\)", "DOMAIN", "domain"),
    ("\\", r"\([\w.\-]+\\(?P<n>[^\s()]+)\)", "USER", "username"),
    ("-3020", r"\bbytes\s+\d+\s.*\((?P<n>[^\s()\\]+)\)\s*$", "USER", "username"),
    (" up ", r"^" + _HOSTNAME + r"\s+up\s+\d+\s+(?:year|day|hour|min|sec)", "NODE", "hostname"),
    ("/", r"^" + _HOSTNAME + r"(?=(?:/[\w\-]+)+(?:\(config[\w\-]*\))?[#>])", "NODE", "hostname"),
    ("/", r"^[\w.\-]+/(?!(?:pri|sec|act|stby|admin|system|master|slave|control|data)\b)(?P<n>[\w\-]+)(?=(?:/[\w\-]+)*(?:\(config[\w\-]*\))?[#>])", "OBJ", "object"),
)
# Policy, rule and zone names from the FMC. They may hold spaces, so each one runs to a fixed end.
_FMC_BUILTIN = (r"(?!(?:Balanced Security and Connectivity|Security Over Connectivity|Connectivity Over Security|Maximum Detection|No Rules Active"
                r"|Default Prefilter Policy|Default Tunnel and Priority Policy|DEFAULT (?:TUNNEL )?ACTION RULE|Default Action|No Authentication Required|Not Found"
                r"|Unknown|None|N/A|Global|Default|Enabled|Disabled|protocol \d.*|(?:inside|outside|dmz|management|any)[\d_\-]*)\s*(?:$|[,(\]]))")
_FMC_NAME = _FMC_BUILTIN + r"(?P<n>[^\s,(\[\]][^\[\]]*?)"
_FTD_NAMES = _names(
    ("manager ", r"\bconfigure\s+manager\s+add\s+" + _N, "NODE", "hostname"),
    ("manager add", r"\bconfigure\s+manager\s+add\s+\S+\s+\S+\s+\S+\s+" + _N, "OBJ", "object"),
    ("manager edit", r"\bconfigure\s+manager\s+(?:edit|delete)\s+" + _N, "SERIAL", "serial"),
    ("manager edit", r"\bconfigure\s+manager\s+edit\s+\S+\s+(?:hostname|displayname)\s+" + _N, "NODE", "hostname"),
    ("multi-instance", r"\bmulti-instance\s.*?\smanager\s+" + _N, "OBJ", "object"),
    ("configure user", r"\bconfigure\s+user\s+[a-z\-]+\s+" + _N, "USER", "username"),
    ("network hostname", r"\bconfigure\s+network\s+hostname\s+" + _N, "NODE", "hostname"),
    ("searchdomains", r"\bsearchdomains\s+(?P<n>[^\s,]+)", "DOMAIN", "domain"),
    ("host ", r"^\s*Host\s+:\s+" + _N, "NODE", "hostname"),
    ("display name", r"^\s*Display\s+name\s*:\s+(?P<n>\S.*?)\s*$", "OBJ", "object"),
    ("domains", r"^\s*Domains\s*:\s+(?P<n>[^\s,]+)", "DOMAIN", "domain"),
    ("alias", r"\bdevice\s+alias\s*:\s*(?P<n>\S.*?)\s*$", "NODE", "hostname"),
    ("", r"^\s*(?:UUID|Identifier)\s*:\s+" + _N, "SERIAL", "serial"),
    ("deviceuuid", r"\bDeviceUUID\s*:\s+" + _KVN, "SERIAL", "serial"),
    ("[ ", r"^\s*={5,}\[\s+(?!(?:System Information|Proxy Information|Rule Set\b.*|IPv[46]|management\d*|eth\d+|br\d+|Advanced Settings|HTTP Block Response.*)\s+\])" + _FMC_NAME + r"(?=\s+\]=)", "OBJ", "object"),
    ("[ ", r"^\s*-{10,}\[\s+(?P<n>[A-Za-z][\w.\-]*)(?=\s+\]-+\s*$)", "NODE", "hostname"),
    ("rule set:", r"\[\s+Rule\s+Set:\s+(?!\()" + _FMC_NAME + r"(?=\s+\()", "OBJ", "object"),
    ("[ rule:", r"\[\s+Rule:\s+" + _FMC_NAME + r"(?=\s+\])", "OBJ", "object"),
    (" : ", r"^\s*(?:Intrusion Policy|Variable Set|File Policy|SSL Policy|Identity Policy|Prefilter Policy|DNS Policy|(?:Source|Destination|Ingress|Egress) (?:Zones?|Networks|Ports)|Users|URLs|URL Category|Realm)"
     r"\s+:\s+" + _FMC_NAME + r"(?=\s+\(|\s*$)", "OBJ", "object"),
    ("policy", r"^\s*(?:(?:Access|Intrusion|SSL|Identity|Prefilter|DNS)\s+)?Policy\s*:\s+" + _FMC_NAME + r"(?=\s*$)", "OBJ", "object"),
    ("rule name", r"^\s*Rule\s+Name\s*:\s+" + _FMC_NAME + r"(?=\s*$)", "OBJ", "object"),
    ("rule-id", r"\bremark\s+rule-id\s+\d+:\s+(?:[A-Z\d]+\s+)*(?:POLICY|RULE):\s+" + _FMC_NAME + r"(?=\s+-\s+(?:Mandatory|Default)\s*$|\s*$)", "OBJ", "object"),
    (" ifc ", r"\bifc\s+" + _IF, "OBJ", "object"),
    ("rule", r"\brule(?:\s+order\s+\d+)?,\s+(?:id\s+\d+\s+)?(?P<n>'[^']+')", "OBJ", "object"),
    ("local", r"^(?P<n>[\w.\-]+)\s+\d+\s+(?:Local|Remote)\s+(?:Config|Basic)\b", "USER", "username"),
    ("@", r"^(?P<n>[\w.\-]+)@[\w.\-]+:\S*[$#]", "USER", "username"),
    ("@", r"^[\w.\-]+@(?P<n>[\w.\-]+):\S*[$#]", "NODE", "hostname"),
    # security events: "Key: value, Key: value"
    (": ", r"(?:^|[,\s])(?:ACPolicy|NAPPolicy|AccessControlRuleName|Prefilter ?Policy|IntrusionPolicy|FilePolicy|SSLPolicy|SSLRuleName|DNSPolicy|IdentityPolicy|TunnelRule"
     r"|(?:Ingress|Egress)(?:Zone|VRF|Interface)|User|Realm|EndpointProfile|FileName|SecurityGroup|(?:Source|Destination)SecurityGroupTag)"
     r":\s+" + _FMC_NAME + r"(?=,\s+[A-Z][\w ]*:|\s*$)", "OBJ", "object"),
)
_CISCO_VLAN_RE = re.compile(r"^\s*vlan\s+\d[\d,\-]*\s*$", re.IGNORECASE)
_CISCO_NAME_RE = re.compile(r"^\s*name\s+" + _N, re.IGNORECASE)

_FGT_PORT = r"(?!(?:port|wan|lan|dmz|internal|mgmt|ha|modem|fortilink|wifi|npu|loopback|any|root)[\d\-_/.]*(?:[\s,]|$))"
_FGT_NAMES = _names(
    # tunnel output: diagnose vpn tunnel list, diagnose vpn ike gateway list, get vpn ipsec tunnel summary, IKE debug
    ("name=", r"^\s*name=" + _KVN + r"(?=\s+ver=\d)", "OBJ", "object"),
    ("proxyid=", r"^\s*proxyid=" + _KVN + r"(?=\s+proto=)", "OBJ", "object"),
    ("name:", r"^\s*name:\s+" + _FGT_PORT + r"(?P<n>'[^']*'|\S+)(?=\s*$|\s+mode:)", "OBJ", "object"),
    ("== [", r"^\s*==\s*\[\s+" + _FGT_PORT + r"(?P<n>\S+)(?=\s+\])", "OBJ", "object"),
    # debug flow, diagnose firewall auth list
    ("received a packet", r"\bfrom\s+" + _FGT_PORT + r"(?P<n>[A-Za-z][\w.\-]*?)(?=\.\s)", "VLAN", "vlan_name"),
    ("ipsec interface-", r"\bIPsec\s+interface-(?P<n>[\w.\-]+)", "OBJ", "object"),
    ("find a route", r"\bvia\s+" + _FGT_PORT + r"(?P<n>[A-Za-z][\w.\-]*)", "VLAN", "vlan_name"),
    (", ", r"^\d+\.\d+\.\d+\.\d+,\s+(?P<n>[A-Za-z][^\s,]*)\s*$", "USER", "username"),
    ("server:", r"^\s+server:\s+" + _N + r"(?=\s*$)", "OBJ", "object"),
    ("group_name:", r"\bgroup_name:\s+" + _N, "OBJ", "object"),
    ("ha cluster index", r"^\s*(?:Primary|Secondary|Master|Slave)\s*:\s+" + _KVN, "NODE", "hostname"),
    ("selectors", r"^\s*(?P<n>'[^']+')(?=\s+[\d.]+:\d+\s+selectors)", "OBJ", "object"),
    ("ike ", r"^\s*(?:\S+\s+\S+\s+)?ike\s+(?:V=[\w\-]+:)?\d+:(?P<n>[A-Za-z][\w.\-]*)(?=:)", "OBJ", "object"),
    ("connected, ", r"\bis\s+directly\s+connected,\s+" + _FGT_PORT + _KVN, "VLAN", "vlan_name"),
    (" via ", r"\]\s+via\s+[\d.]+,\s+" + _FGT_PORT + r"(?P<n>[A-Za-z][^\s,]*)", "VLAN", "vlan_name"),
)

_EXOS_NAMES = _names(
    ("with name", r"^\s*VLAN\s+Interface\s+with\s+name\s+" + _N, "VLAN", "vlan_name"),
    ("stpd:", r"^\s*Stpd:\s+" + _N, "OBJ", "object"),
    ("policy:", r"^\s*Policy:\s+" + _N, "POLICY", "policy"),
    ("ldap", r"\bldap\s+domain\s+(?!(?:default|add|delete)\b)" + _N, "OBJ", "object"),
    ("sysname", r"\bsnmp\s+sysname\s+" + _N, "NODE", "hostname"),
    ("account", r"\bcreate\s+account\s+\S+\s+" + _N, "USER", "username"),
    ("account", r"\bconfigure\s+account\s+" + _N, "USER", "username"),
    ("local-user", r"\bnetlogin\s+local-user\s+" + _N, "USER", "username"),
    ("snmpv3", r"\buser\s+(?:hex\s+)?" + _N, "USER", "username"),
    ("snmpv3", r"\bsnmpv3\s+add\s+(?:group|access|target-addr|target-params|mib-view|notify|filter-profile|filter)\s+(?:hex\s+)?" + _N, "OBJ", "object"),
    ("snmpv3", r"\b(?:param|read-view|write-view|notify-view|group|tag-list)\s+(?:hex\s+)?" + _N, "OBJ", "object"),
    ("engine-id", r"\bengine-id\s+" + _N, "SERIAL", "serial"),
    ("vlan", r"\bvlan\s+(?!(?:add|delete|tag|vid|vlan-list|name|id|statistics|interface\s+with\s+name)\b)" + _N, "VLAN", "vlan_name"),
    ("vr", r"\b(?:vr|vrf|virtual-router)\s+" + _N, "VRF", "vrf"),
    ("access-list", r"\b(?:configure|create|delete)\s+access-list\s+(?!(?:add|delete|zone|rule-compression|vlan-acl-precedence|width|network-zone)\b)" + _N, "POLICY", "policy"),
    ("access-list", r"\baccess-list\s+(?:add|delete)\s+" + _N, "POLICY", "policy"),
    ("policy", r"\b(?:edit|check|refresh|import-policy|export-policy|route-policy(?:\s+(?:in|out))?)\s+(?:policy\s+)?(?!(?:policy|in|out|none)\b)" + _N, "POLICY", "policy"),
    ("peer", r"\b(?:peer-group|mlag\s+peer)\s+" + _N, "OBJ", "object"),
    ("stpd", r"\bstpd\s+" + _N, "OBJ", "object"),
    ("create", r"\bcreate\s+(?:eaps|erps|meter|tunnel|upm\s+(?:profile|timer)|log\s+(?:filter|target)|ldap\s+domain|isis\s+area|identity-management\s+role|esrp|flow-redirect|private-vlan|vman|l2vpn\s+\S+)\s+(?:shared-key\s+)?" + _N, "OBJ", "object"),
    ("vlan", r"\bconfigure\s+vlan\s+\S+\s+name\s+" + _N, "VLAN", "vlan_name"),
    ("virtual-network", r"\bvirtual-network\s+(?!(?:add|delete)\b)" + _N, "OBJ", "object"),
    ("eaps", r"\b(?:configure|enable|disable|delete)\s+eaps\s+(?!(?:shared-port|fast-convergence|config-warnings|cfm|counters)\b)" + _N, "OBJ", "object"),
    ("filter", r"\blog\s.*?\sfilter\s+" + _N, "OBJ", "object"),
    ("create", r"\bcreate\s+(?:mirror|bgp\s+evpn\s+instance|cfm\s+domain\s+\S+)\s+(?!to\b)" + _N, "OBJ", "object"),
    (")", r"\((?:ssh|telnet|serial|web|xml)\)\s+(?P<n>[^\s:]+):", "USER", "username"),
    ("organization", r"\borganization\s+" + _N, "OBJ", "object"),
    ("common-name", r"\bcommon-name\s+" + _N, "NODE", "hostname"),
    ("-", r"^\S[^:]{0,20}:\s*\d{6}-\d\d-\d\d\s+" + _N, "SERIAL", "serial"),  # show version: part number, then serial
    ("domain-suffix", r"\bdomain-suffix\s+" + _N, "DOMAIN", "domain"),
)

_GENERIC_NAMES = _names(
    ("user", r"\b(?:user|username|srcuser|dstuser|unauthuser|xauthuser|loginuser)\s*[=:]\s*" + _KVN, "USER", "username"),
    ("failure for", r"\bfailure\s+for\s+(?:(?:illegal|invalid)\s+user\s+)?" + _KVN + r"(?=\s+from\b)", "USER", "username"),
    ("@", r"@(?:pts/\d+|console\d*|ttyS\d+):" + _KVN + r"(?=:)", "USER", "username"),
    ("logged ", r"(?:^|(?<=[\s:]))(?!(?:user|has|is|was|been|successfully|not|and|or)\s)(?P<n>[\w.\-\\]+)\s+logged\s+(?:in|out)\s+from\b", "USER", "username"),
    ("for user", r"\bfor\s+user\s+(?!(?:interface|access|name|mode)\b)" + _KVN, "USER", "username"),
    ("password for", r"\bpassword\s+for\s+(?:invalid\s+user\s+)?" + _KVN + r"(?=\s+from\b)", "USER", "username"),
    (" by ", r"\b(?:change|updated|configured)\b.*?\bby\s+(?!console\b|vty)" + _KVN, "USER", "username"),
    ("://", r"://(?P<n>[^/\s:@<]+)(?::[^@\s/]*)?@", "USER", "username"),
    ("scp", r"\bscp2?\s(?:.*?\s)?(?P<n>[\w.\-]+)(?::[^\s@/]*)?@[\w.\-\[]", "USER", "username"),
    ("-u", r"\bsnmp\w+\s.*?\s(?-i:-u)\s*" + _N, "USER", "username"),
    ("devname", r"\bdevname=" + _KVN, "NODE", "hostname"),
    ("name=", r"\b(?:srcname|dstname)=" + _KVN, "NODE", "hostname"),
    ("name=", r"\b(?:policyname|tunnelname)=" + _KVN, "OBJ", "object"),
    ("vpntunnel", r"\bvpntunnel=" + _KVN, "OBJ", "object"),
    ("devid", r"\bdevid=" + _KVN, "SERIAL", "serial"),
    ("vd=", r"\bvd=" + _KVN, "OBJ", "object"),
    ("name", r"\b(?:system|switch|host|sys)\s?name\s*:\s*\"?(?P<n>[A-Za-z][^\s(.,\"]*)", "NODE", "hostname"),
    ("device id", r"\bdevice\s+id\s*:\s*(?P<n>[A-Za-z][^\s(.,]*)", "NODE", "hostname"),
    ("device id", r"\bdevice\s+id\s*:\s*[\w.\-]+\((?P<n>[A-Z]{3}\w{8})\)", "SERIAL", "serial"),
    ("(config", r"^\s*(?P<n>[A-Za-z][\w.\-]*)\(config[\w\-]*\)#", "NODE", "hostname"),
    ("s", r"^(?:\*\s*)?(?:Slot-\d+\s+)?(?P<n>[A-Za-z][\w\-]*(?:\.(?!\d)[\w\-]+)*)(?:\.\d+)?\s*(?:\([\w\- ]+\))?\s*[#>$]\s*"
     r"(?:show|sh|ping|traceroute|debug|diagnose|execute|terminal|configure|copy|clear|get|config|exec|diag|exit|end"
     r"|conf|wr|write|reload|more|dir|enable|disable|no|do|undebug|test|telnet|ssh|logout|quit|set|unset|edit|next|abort|append|delete|rename|move|select"
     r"|create|unconfigure|save|upload|download|refresh|check|run|reboot|disable|changeto|packet-tracer|capture|attach|switchto|install)\b", "NODE", "hostname"),
)
_PROMPT_HINT_RE = re.compile(r"^[^\s].{0,80}[#>$]\s*[a-z]")
# A prompt with nothing after it, and FortiGate's "HOST (interface) #"
_EMPTY_PROMPT_RE = re.compile(r"^(?:\*\s*)?(?:Slot-\d+\s+)?(?P<n>[A-Za-z][\w\-]{2,}(?:\.(?!\d)[\w\-]+)*)(?:\.\d+)?(?:\s?\([\w\- ]+\)\s?)?\s?[#>]\s*$")

_SERIAL_HINT_RE = re.compile(r"serial|s/n|\bsn\b|board id|F[A-Z][A-Z0-9]{10}\d{4}|F[A-Z]{2}-VM", re.IGNORECASE)
_SERIAL_RES = [
    re.compile(r"\b(?:serial[\s\-]?(?:number|num|no\.?)|s/n|sn|processor\s+board\s+id)\s*[:=#]?\s*\"?(?P<n>(?=[A-Z0-9\-]*\d)[A-Z0-9][A-Z0-9\-]{7,24})\b", re.IGNORECASE),
    re.compile(r"(?<![\w\-])(?P<n>F[A-Z]{2}-VM[A-Z]{0,6}\d{6,12})(?![\w\-])"),
    re.compile(r"\bserial\s*[:=]\s*(?P<n>(?=[A-Z0-9\-]*\d)[A-Z0-9][A-Z0-9\-]{7,24})\b", re.IGNORECASE),
    re.compile(r"(?<![A-Z0-9_])(?P<n>F[A-Z][A-Z0-9]{10}\d{4})(?![A-Z0-9_])"),  # Fortinet
]

# FortiGate keys whose values are references to named objects
_FGT_REF_RE = re.compile(
    r"^(\s*set\s+(member|srcaddr6?|dstaddr6?|service|poolname|groups?|users?|srcintf|dstintf|interface|associated-interface"
    r"|device|vdom|phase1name|proxyid-src-name|ldap-server|radius-server|tacacs\+-server|authserver|usergroup|authusrgrp"
    r"|exclude-member|security-exempt-list|route-map-(?:in|out)|prefix-list-(?:in|out)|distribute-list-(?:in|out)"
    r"|md5-keychain|vpntunnel|traffic-shaper(?:-reverse)?|per-ip-shaper|server-name|internet-service6?(?:-src)?-(?:custom|group|custom-group)|[\w\-]+-profile|ips-sensor|application-list|dst|src"
    r"|match-ip-address|match-interface|servercert|ssl-certificate|group-name|ssid|sslvpn-portal|portal|certificate|schedule|server-cert)\s+)(.*)$",
    re.IGNORECASE,
)
_FGT_USER_RE = re.compile(r"^\s*set\s+(?:username|user|user-?name|login-?name|email-?from)\s+" + _N, re.IGNORECASE)
_FGT_HOST_RE = re.compile(r"^\s*set\s+hostname\s+" + _N, re.IGNORECASE)
_FGT_DOMAIN_RE = re.compile(r"^\s*set\s+(?:fqdn|wildcard-fqdn|domain|domain-name|search-domain|dns-suffix)\s+\"?(?:\*\.)?(?P<n>[^\s\"]+)", re.IGNORECASE)
_FGT_EDIT_RE = re.compile(r"^\s*edit\s+" + _N, re.IGNORECASE)
_FGT_SETNAME_RE = re.compile(r"^\s*set\s+name\s+" + _N, re.IGNORECASE)
_FGT_SKIP_EDIT = ("system replacemsg", "system custom-language", "system session-helper", "firewall internet-service",
                  "firewall service category", "dlp ")
# These start like a built-in list but hold the user's own names
_FGT_OWN_SERVICES = frozenset({"firewall internet-service-custom", "firewall internet-service-group", "firewall internet-service-custom-group"})
_PORT_NAME_RE = re.compile(
    r"^(?:port|wan|lan|dmz|internal|mgmt|ha|modem|fortilink|wifi|npu\w*|x|s|a|b|loopback|any|ssl\.\w+|l2t\.\w+|naf\.\w+|virtual-wan-link)[\d\-_/.]*$",
    re.IGNORECASE)
_FGT_VDOM_INTERFACE_RE = re.compile(r"(?<![\w.\-/@])(?:ssl|l2t|naf)\.(?P<n>\w[\w\-]*)(?![\w.\-])")  # ends in a VDOM's name
_LDAP_PART_RE = re.compile(r"\b(dc|cn|ou|o|uid)=([^,\"=]+)", re.IGNORECASE)

# Built-in names that identify nobody and carry meaning for the reader
_BUILTIN_NAMES = frozenset("""
id vid any all none always never default global root local console line enable login exec null management mgmt n/a unknown
network-admin network-operator vdc-admin vdc-operator
defaultragroup defaultl2lgroup defaultwebvpngroup dfltgrppolicy dfltaccesspolicy dfltcustomization defaultdns global_policy inspection_default
preset_dns_map migrated_dns_map_1 csm_fw_acl_ dontresolve default-set inside outside dmz any4 any6
radius tacacs tacacs+ ldap krb5 if-authenticated is the for and to on has was are in out input output from with not
vr-default vr-mgmt vr-control v1v2c_ro v1v2c_rw v1v2cnotifygroup v1v2cnotifyparam v1v2cnotifyuser v1v2cnotifyfilter defaultuserview
defaultadminview defaultnotifyview defaultfilter admin_view initial initialmd5 initialsha initialmd5des initialshades s0 class-default
super_admin prof_admin super_admin_readonly g-default certificate-inspection deep-inspection no-inspection
custom-deep-inspection sslvpn_tunnel_addr1 fabric_device firewall_auth_portal_address full-access tunnel-access web-access
default-policy-tag default-site-tag default-rf-tag default-policy-profile default-flex-profile default-ap-profile
fortinet_factory fortinet_ssl fortinet_ca_ssl fortinet_ca_untrusted fortinet_wifi fortinet_gui_server
all_tcp all_udp all_icmp all_icmp6 http https dns ssh telnet ftp ftp_get ftp_put smtp smtps imap imaps pop3 pop3s ping ping6
traceroute ntp snmp syslog smb samba rdp sip h323 ike esp ah gre l2tp pptp dhcp dhcp6 bgp ospf rip tftp nfs kerberos
ldap_udp ms-sql mysql squid socks vnc x-windows winframe rtsp mms radius-old rsh finger gopher wais nntp irc
email web file access authentication network voip tunneling com net org edu gov example
""".split())

# CLI words: a name equal to one of these is replaced where it is defined or quoted,
# never everywhere, because that would destroy the configuration syntax.
_CLI_WORDS = _BUILTIN_NAMES | COMMON_WEAK_SECRETS | frozenset("""
aaa access accounting action active add address admin alias allow area arp auth authorization auto bandwidth banner
bridge broadcast buffer cable class clock community config configure connected control cost create crypto data
database dead debug delete deny description destination device dhcp disable display domain dot1q down duplex dynamic
edit eigrp encapsulation encryption end engine established event exit export extended external filter firewall flow
forwarding full gateway group guest half hello help host hostname icmp id igmp import inactive inside inspect interface
internal internet interval ip ipsec ipv4 ipv6 isakmp isis key lan last level limit link list load location log logging
loopback mac map mask match max member memory metric min mirror mode monitor mpls mtu multicast name nat neighbor
netmask next no node notify object off option other outside override password path peer permit pim policy pool port
ports power primary printer printers priority private process profile protocol proxy public qos query queue range rate
read redistribute reload remark remote replace restart reverse route router routing rule run running save schedule
secondary secret security sequence serial server servers service services session set shared show shutdown source spanning-tree
speed ssid ssl standard standby start state static statistics status storm subnet summary switch switchport system
tag target tcp template terminal text time timeout timer track traffic trap traps trunk trust tunnel type udp unicast
unit up update uplink user username users version vdom view virtual vlan vlans voice vpn vrf vty wan wireless wildcard write zone
""".split())

_NAME_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]+")
_OUR_TOKEN_RE = re.compile(r"(?:NODE|VRF|VLAN|DOMAIN|USER|EMAIL|SERIAL|OBJ|POLICY|ACL|RMAP)_\d{3,}")


_STAMP = (r"(?:[A-Z][a-z]{2}\s+\d{1,2}(?:\s+\d{4})?\s+\d\d:\d\d:\d\d(?:\.\d+)?|\d{4}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d(?:\.\d+)?"
          r"|\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+\-]\d\d:?\d\d)?)")
_HOST = r"(?P<n>(?=[\w.\-]*[A-Za-z])\w[\w.\-]*)"
_SYSLOG_HOST_RES = (
    # "Dec 30 12:01:01 HOST tag: ..." as a syslog server writes it. A time zone ("12:01:01 GST: ") ends in a colon.
    re.compile(r"^\s*(?:<\d+>)?(?:\d+\s+)?" + _STAMP + r"\s+" + _HOST
               + r"(?=\s+(?:[\w./\-]+(?:\[\d+\])?:|%|<|\[|date=|:|\S+\s+\S+\s+\S+\s+[\[\-]))"),
    # "77: HOST: *Dec 30 12:01:01: ..." from `logging origin-id`
    re.compile(r"^\s*(?:<\d+>)?(?:" + _STAMP + r"\s+\S+\s+)?\d+:\s+" + _HOST + r"(?=:\s+(?:\d+:\s+)?[*.]?" + _STAMP + r")"),
)
_CERT_NAME_LINE_RE = re.compile(r"^\s*(?:(?:subject|issuer)-name\s+\S|(?:cn|ou|o|l|st|e|hostname)=)", re.IGNORECASE)
_CERT_NAME_PART_RE = re.compile(
    r"(?<![\w\-])(cn|ou|o|l|st|e|email|emailaddress|street|serialnumber|hostname|unstructuredname)(\s*=\s*)(\"[^\"]*\"|[^,=/\"]*[^,=/\"\s])"
    r"(?=\s*(?:[,/+]|$))", re.IGNORECASE)
_CERT_ALT_NAME_RE = re.compile(r"^\s*(?:fqdn|subject-alt-name)\s+(?!none\b)" + _N, re.IGNORECASE)


def _is_maskable_name(smap: SessionMap, name: str) -> bool:
    if not name or name.isdigit() or name.startswith("<") or name.lower() in _BUILTIN_NAMES:
        return False
    if name in smap.reverse or not _ALNUM_RE.search(name) or name.startswith("FMC_INLINE_"):  # the FMC makes these up
        return False
    if "." in name and _IPV4_RE.fullmatch(name.split("/")[0]):
        return False
    if ":" in name and _IPV6_RE.fullmatch(name.split("/")[0]):
        return False
    return True


def _can_propagate(name: str) -> bool:
    """True when replacing every whole-token copy is safe for the CLI syntax."""
    # CLI keywords are lowercase, so a VLAN called "Guest" is safe to replace but "guest" is not
    if name in _CLI_WORDS or name.lower() in _BUILTIN_NAMES or name.isdigit():
        return False
    return len(name) >= 3 or (len(name) == 2 and any(c.isdigit() for c in name) and name[0].isalpha())


# ---- names in the columns of `show` tables ----
# A group's name says what the column holds; a digit after it keeps the names apart.
_COLUMN_KINDS = {
    "node": ("NODE", "hostname"), "vlan": ("VLAN", "vlan_name"), "vrf": ("VRF", "vrf"),
    "user": ("USER", "username"), "obj": ("OBJ", "object"), "desc": ("DESC", "description"),
}
_PORT = r"(?:[A-Z][A-Za-z\-]*[ ]?\d[\d/.:]*|mgmt\d|\d+(?:[:/]\d+)*)"
_PORT_STATE = (r"(?:connected|notconnec\w*|disabled|err-?dis\w*|inactive|monitor\w*|suspend\w*|suspnd|sfpAbsent|xcvr\w+|noOperMem\w*|linkFl\w+"
               r"|down|up|faulty|channelDo\w*|adminCfg\w*|sfpInvali\w*|routed)")
_PORT_VLAN = r"(?:trunk|routed|f-path|unassigned|\d{1,4}|--|monitoring|suspended|pvlan\S*)"


def _table(header: str, *rows: str) -> Tuple["re.Pattern[str]", Tuple["re.Pattern[str]", ...]]:
    return re.compile(header, re.IGNORECASE), tuple(re.compile(r) for r in rows)


# (header line, row patterns). The first row pattern that matches decides; one without groups means "no name here".
_TABLES = (
    _table(r"\s*VLAN\s+Name\s+Status\b", r"\s*\d{1,4}\s+(?P<vlan>\S.*?)\s+(?:active|suspend\w*|act/\S+|sus/\S+)(?:\s|$)"),
    _table(r"\s*Port\s+Name\s+Status\s+Vlan\b", rf"\s*{_PORT}\s+{_PORT_STATE}\s+{_PORT_VLAN}(?:\s|$)",
           rf"\s*{_PORT}\s+(?P<desc>\S.*?)\s+{_PORT_STATE}\s+{_PORT_VLAN}(?:\s|$)"),
    _table(r"\s*Interface\s+Status\s+Protocol\s+Description\b",
           r"\s*\S+\s+(?:up|down|admin(?:istratively)?\s+down|deleted|reset)\s+(?:up|down)(?:\s+\([^)]*\))?\s+(?P<desc>\S.*?)\s*$"),
    _table(r"\s*(?:Port|Interface)\s+(?:Type\s+Speed\s+)?Description\s*$", rf"\s*{_PORT}\s+(?:eth\s+\S+\s+)?(?P<desc>\S.*?)\s*$"),
    # A name of 20 characters or more touches the next column
    _table(r"\s*Device[ \-]ID\s+Local\s+Int\w*", r"(?P<node>[\w.\-]{20})(?=[A-Z][a-z]+\d[\d/.]*\s+\d+\s)",
           rf"(?P<node>[A-Za-z0-9][\w.\-]*)\s+{_PORT}\s+\d+\s"),
    _table(r"\s*Name\s+Default\s+RD\s+(?:Protocols\s+)?Interfaces\b", r"\s{0,4}(?P<vrf>\S+)\s+(?:<not set>|[\d.]+:\d+)"),
    _table(r"\s*VRF-Name\s+VRF-ID\s+State\b", r"(?P<vrf>\S+)\s+\d+\s+(?:Up|Down)\b"),
    _table(r"\s*Interface\s+VRF-Name\s+VRF-ID\b", r"\S+\s+(?P<vrf>\S+)\s+\d+\s"),
    _table(r"\s*Interface\s+Name\s+(?:Security|IP address)\b", r"\s*\S+\s+(?!diagnostic\s)(?P<obj>\S+)\s+(?:\d{1,3}\s*$|\d+\.\d+\.\d+\.\d+\s|unassigned\b)"),
    _table(r"\s*Line\s+User\s+Host\(s\)", r"[\s*]*\d+\s+(?:vty|con|aux|tty)\s+\d+\s+(?!idle\s)(?P<user>\S+)\s+\S+\s+(?:\d|never)"),
    _table(r"\s*(?:Number of APs|AP Name\s+\S)", 
           r"(?P<node>[A-Za-z][\w.\-]*)\s+\d+\s+\S+\s+(?:[\da-f.:]{12,17}\s+){1,2}(?P<obj>\S.*?)\s{2,}", r"(?P<node>[A-Za-z][\w.\-]*)\s+\d+\s"),
    _table(r"\s*ID\s+Profile Name\s+SSID\s", r"\s*\d+\s+(?P<obj1>\S.*?)\s{2,}(?P<obj2>\S.*?)\s+(?:UP|DOWN)\b"),
    _table(r"\s*System Id\s+Type\s+Interface\b", r"\s*(?P<node>[A-Za-z][\w.\-]*)\s+(?:L1|L2|L1L2)\s"),
    # Extreme EXOS
    _table(r"\s*User Name\s+Access\s+LoginOK\b", r"\s*(?P<user>\S+)\s+(?:R/W|RO)\*?\s+\d"),
    _table(r"\s*Name\s+VID\s+Protocol\b", r"(?P<vlan>\S+)\s+\d{1,4}\s+\S"),
    _table(r"\s*Port\s+Neighbor\s+Neighbor-ID\b", r"\s*\S+\s+(?P<node>\S+)\s+(?:[0-9A-Fa-f]{2}:){7}"),
    _table(r"\s*Port\s+Neighbor Chassis ID\s", r"\s*\d\S*\s.*\s\d+\s+\d+\s+(?P<node>[A-Za-z]\S*)\s*$"),
    _table(r"\s*Port\s+Device-Id\s+Hold", r"\s*\d\S*\s+(?P<node>\S+)\s+\d+\s"),
    _table(r"\s*Port\s+Display\s+VLAN Name\b", r"\s*\d+(?::\d+)?\s+(?:\(\d+\)\s+)?[ED]\s",
           r"\s*\d+(?::\d+)?\s+(?:(?P<desc>\S.*?)\s{2,}|\S+\s+)?(?:\(\d+\)|(?P<vlan>[^\s(]\S*))\s+[ED]\s"),
    # FortiGate
    _table(r"\s*Index\s+User\s+Group\b", r"\s*\d+\s+(?P<user>\S+)\s+(?P<obj>\S+)\s"),
    _table(r"\s*NAME\s+REMOTE-GW\s+PROXY-ID", r"(?P<obj>\S+)\s+\d+\.\d+\.\d+\.\d+"),
)
_NEIGHBOUR_HEADER = _TABLES[4][0]
_WRAPPED_NODE_RE = re.compile(rf"(?P<node>[A-Za-z0-9][\w.\-]*)\s*\n\s+{_PORT}\s+\d+\s")
_ANY_TABLE_RE = re.compile("^(?:" + "|".join(h.pattern for h, _rows in _TABLES) + ")", re.IGNORECASE | re.MULTILINE)
_PROMPT_LINE_RE = re.compile(r"[\w.\-/@*:~ ]+(?:\([\w\- ]+\))?\s?[#>](?:\s|$|[a-z])")
_DEFAULT_COLUMN_RE = re.compile(r"-+|VLAN\d{4}|(?:fddi|token-ring|fddinet|trnet|trcrf|trbrf)-default|default location|n/?a|none", re.IGNORECASE)

# Rows pasted without their header line. Every other column has to fit, because no header confirms them.
_LPORT = r"(?:[A-Z][A-Za-z\-]*[ ]?\d[\d/.:]*|mgmt\d)"  # a port that starts with a letter
_CAPS = r"(?:[A-Za-z](?:[ ,]{1,2}[A-Za-z])*)"  # neighbour capabilities: R S I / B,R
_SPEED = r"(?:a-)?(?:full|half|auto)\s+(?:a-)?(?:auto|\d+(?:\.\d+)?G?)(?:\s|$)"
_ASA_PORT = r"(?:(?:Gigabit|TenGigabit|Fast|FortyGigabit|TwentyFiveGigE|HundredGigE)?Ethernet|Management|Port-channel|Redundant|Vlan|BVI|Tunnel|Internal-Data)\d[\d/.]*"
_LOOSE_ROWS = tuple((vendor, tuple(re.compile(r) for r in rows)) for vendor, rows in (
    ("cisco_ios", (
        rf"\s*\d{{1,4}}\s+(?P<vlan>\S.*?)\s+(?:active|suspended|act/l?shut|act/unsup|sus/l?shut)(?:\s+{_LPORT}(?:,\s*{_LPORT})*,?)?\s*$",
        rf"\s*{_LPORT}\s+{_PORT_STATE}\s+{_PORT_VLAN}\s+{_SPEED}",
        rf"\s*{_LPORT}\s+(?P<desc>\S.*?)\s+{_PORT_STATE}\s+{_PORT_VLAN}\s+{_SPEED}",
        rf"\s*{_LPORT}\s{{2,}}(?:up|down|admin(?:istratively)? down|deleted|reset)\s{{2,}}(?:up|down)\s{{2,}}(?P<desc>\S.*?)\s*$",
        rf"\s*{_LPORT}\s+eth\s+(?:\d+G?|auto|\d+M?)\s+(?P<desc>\S.*?)\s*$",
        rf"(?P<node>[\w.\-]{{20}})(?=[A-Z][a-z]+\d[\d/.]*\s+\d+\s+{_CAPS}\s)",
        rf"(?P<node>[A-Za-z0-9][\w.\-]*)\s+{_LPORT}\s+\d{{1,5}}\s+{_CAPS}\s{{2,}}\S",
        r"\s{0,4}(?P<vrf>\S+)\s+(?:<not set>|[\d.]+:\d+)\s+ipv[46](?:,ipv[46])*(?:\s|$)",
        r"(?P<vrf>\S+)\s+\d+\s+(?:Up|Down)\s+(?:--|\S.*)\s*$",
        rf"{_LPORT}\s+(?P<vrf>\S+)\s+\d+\s+--\s*$",
        r"[\s*]*\d+\s+(?:vty|con|aux|tty)\s+\d+\s+(?!idle\s)(?P<user>\S+)\s+\S+\s+(?:\d\d:\d\d:\d\d|never|\d+[dwy]\S*)",
        rf"\s*(?P<node>[A-Za-z][\w.\-]*)\s+(?:L1|L2|L1L2)\s+{_LPORT}\s+\d+\.\d+\.\d+\.\d+\s",
        r"(?P<node>[A-Za-z][\w.\-]*)\s+\d+\s+\S+\s+(?:[\da-f.:]{12,17}\s+){2}(?P<obj>\S.*?)\s{2,}",
        r"\s*\d+\s+(?P<obj1>\S.*?)\s{2,}(?P<obj2>\S.*?)\s+(?:UP|DOWN)\s+\[",
    )),
    ("asa", (
        rf"\s*{_ASA_PORT}\s+(?!diagnostic\s)(?P<obj>[A-Za-z]\S*)\s+(?:\d{{1,3}}\s*$|\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+\s)",
    )),
    ("exos", (
        r"(?P<vlan>\S+)\s+\d{1,4}\s+(?:\d+\.\d+\.\d+\.\d+\s*/\d+|-{10,})\s*\S*\s+(?:ANY|IP|\S+)\s+\d+\s*/\d+",
        r"\s*\d\S*\s+(?P<node>\S+)\s+(?:[0-9A-Fa-f]{2}:){7}[0-9A-Fa-f]{2}\s",
        r"\s*\d\S*\s+(?:\(\d\)\s*)?(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\s+\S+\s+\d+\s+\d+\s+(?P<node>[A-Za-z]\S*)\s*$",
        r"\s*\d+(?::\d+)?\s+(?:\(\d+\)\s+)?[ED]\s+(?:A|R|NP|L)(?:\s|$)",
        r"\s*\d+(?::\d+)?\s+(?:(?P<desc>\S.*?)\s{2,}|\S+\s+)?(?:\(\d+\)|(?P<vlan>[^\s(]\S*))\s+[ED]\s+(?:A|R|NP|L)(?:\s|$)",
        r"\s*(?P<user>\S+)\s+(?:R/W|RO)\*?\s+\d+\s+\d+\s*$",
    )),
    ("fortigate", (
        r"\s*\d+\s+(?P<user>\S+)\s+(?P<obj>\S+)\s+\d+\(\d+\)\s+\d+\s+\d+\.\d+\.\d+\.\d+\s",
        r"(?P<obj>\S+)\s+\d+\.\d+\.\d+\.\d+(?::\d+)?\s+\S+\s+(?:up|down)\b",
    )),
))
_LOOSE_WRAPPED_RE = re.compile(rf"(?P<node>[A-Za-z0-9][\w.\-]*(?:\([A-Z0-9]+\))?)\s*\n\s{{5,}}{_LPORT}\s+\d{{1,5}}\s+{_CAPS}\s{{2,}}\S")
_COLUMNS_RE = re.compile(r"[^\s](?: {2,}| *\t)[^\s]")  # a gap between two columns

# line number -> (the line as it was read, [(start, end, kind)])
ColumnNames = Dict[int, Tuple[str, List[Tuple[int, int, str]]]]


def _find_column_names(f: _FileWorkingState) -> ColumnNames:
    """Find names by their table column. Runs before other names change the text."""
    found: ColumnNames = {}
    blob = "\n".join(f.lines)
    starts = _line_starts(f.lines)
    for h in _ANY_TABLE_RE.finditer(blob):
        first = bisect_right(starts, h.end() - 1) - 1
        header, rows = next((hd, rw) for hd, rw in _TABLES if hd.match(f.lines[first]))
        any_row = False
        for i in range(first + 1, len(f.lines)):
            line = f.lines[i]
            if not line or line.isspace():
                if any_row:
                    break
                continue
            m = next((x for x in (rx.match(line) for rx in rows) if x), None)
            if m is None and header is _NEIGHBOUR_HEADER and i + 1 < len(f.lines):
                m = _WRAPPED_NODE_RE.match(f"{line}\n{f.lines[i + 1]}")
            if m is None:
                if _PROMPT_LINE_RE.match(line):
                    break
                continue
            any_row = True
            found[f.nums[i]] = (line, _column_spans(m))
    loose = [rx for vendor, rows in _LOOSE_ROWS for rx in rows
             if (f.vendor in _ASA_LIKE or f.family == "unknown" if vendor == "asa" else f.speaks(vendor))]
    for i in _column_lines(blob, starts):
        line = f.lines[i]
        if f.nums[i] in found or "://" in line:
            continue
        m = next((x for x in (rx.match(line) for rx in loose) if x), None)
        if m:
            found[f.nums[i]] = (line, _column_spans(m))
        elif i and line[0] == " " and f.nums[i - 1] not in found and f.speaks("cisco_ios"):
            m = _LOOSE_WRAPPED_RE.match(f"{f.lines[i - 1]}\n{line}")
            if m:
                found[f.nums[i - 1]] = (f.lines[i - 1], _column_spans(m))
                found[f.nums[i]] = (line, [])
    return found


def _column_spans(m: "re.Match[str]") -> List[Tuple[int, int, str]]:
    """The names in a table row, from right to left. Empty when the row holds none."""
    return sorted(((*m.span(g), g.rstrip("0123456789")) for g, v in m.groupdict().items()
                   if v and not _DEFAULT_COLUMN_RE.fullmatch(v) and not _ANY_PLACEHOLDER_RE.search(v)), reverse=True)


def _column_lines(blob: str, starts: List[int]) -> List[int]:
    """Index of every line that has a gap between columns."""
    out: List[int] = []
    for m in _COLUMNS_RE.finditer(blob):
        i = bisect_right(starts, m.start()) - 1
        if not out or out[-1] != i:
            out.append(i)
    return out


# ---- output with a layout that no rule knows ----
# Names cannot be told from ordinary words there, so the engineer is told where to look.
_NAME_LABEL = (r"(?:name|user|username|group|policy|profile|host|hostname|description|location|contact|owner|customer|site|tenant|zone|domain|vrf|realm"
               r"|map|list|pool|server|neighbou?r|peer|device|system|tunnel|vlan|ssid|template|object|filter|context|subscriber|station|caller|branch|connector|responsible|member|account|label|alias|comment|person|(?:registered|assigned|belongs|licensed|issued) to)s?")
_NAME_LABEL_RE = re.compile(rf"(?:^|(?<=\s\s)|(?<=, ))[ \t]*(?:[A-Za-z][\w\-/]*[ \-_]){{0,4}}{_NAME_LABEL}(?:[ \-_](?:name|id|in use|applied))?[ \t]*(?::|=(?=[ \t]))[ \t]*"
                            r"(?P<v>[^\s,;][^,;\n]*?)(?=[ \t]{2,}|[ \t]*(?:[,;]|$))", re.IGNORECASE | re.MULTILINE)
# Any other label, when the value has the shape of a name: "Automation stitch: LEEDS-alert"
_ANY_LABEL_RE = re.compile(r"^[ \t]*[A-Za-z][\w \-/]{1,40}?[ \t]*:[ \t]+(?P<v>[A-Za-z][\w.\-]*)[ \t]*$", re.MULTILINE)
_NAME_HEADING_RE = re.compile(rf"\b{_NAME_LABEL}\b", re.IGNORECASE)
_CELL_RE = re.compile(r"\S+(?: \S+)*")
_SHAPED_NAME_RE = re.compile(r"(?=[\w.\-]*[\-_])(?=[\w.\-]*[A-Z\d])(?=[\w.\-]*[A-Za-z]{2})[A-Za-z][\w.\-]*[A-Za-z\d]")
# Hardware models, optics, ciphers and interface names look like names but identify nobody
_NOT_A_NAME_RE = re.compile(
    r"(?-i:(?:WS|AIR|N\dK|N\d{2}|C\d{3,}\w*|ISR|ASR|ASA|FPR|SFP|QSFP|GLC|PWR|NIM|FG|FGT|FS|FAP|AP\d{3,}|CP|VG|IE)(?:-|\d)[\w.\-]*|\d*G?[Bb]ase[\w\-]*|[A-Z\d]*-?\d+G(?:[Bb]ase)?(?:-\w+)*)"
    r"|(?:AES|SHA|MD5|HMAC|DH|ECDH\w*|RSA|ESP|AH|TLS\w*|DES|3DES|IKE\w*|IPSEC|IPV[46]|UTC|GMT|VR|PID|SPI)[\-_][\w.\-]*"
    r"|CAT\d\w*|(?:up|down|non)-\w+|access-list|(?-i:[A-Z]\w*[\-_](?:Address|Type|Time|Id|ID|Name|State|Status|Count|Port))"
    r"|port-?channel\d*|(?:\w*Ethernet|Gig?|Gig|Te|Ten|Fa|Fas|Eth?|Hu|Fo|Twe?|Two|Fi|App?|Se|Ser|Po|Vl|Vlan|Lo|Loop\w*|Tu|Tunnel|Vi|Vt|BVI?|BDI|nve|Null|port|wan|mgmt|Slot|Serial|Management)-?\d[\d/.:]*"
    r"|(?-i:(?:not|non|pre|post|un|auto|multi|re|sub|in|out|up|down|on|off|per|end|full|half|read|write|point|admin)-[a-z\-]+|[a-z]+_[a-z_]+|mm_\w+|MM_\w+|qm_\w+|QM_\w+)"
    r"|act|yes|no|ok|n/?a|nil|empty|true|false|on|off|open|closed|idle|normal|good|bad|failed|success\w*|complete\w*|configured|automatic|manual|auto|enabled|disabled|ready|running"
    r"|stopped|waiting|local|remote|both|either|permit|deny|allow\w*|standard|basic|advanced|custom|sha\d*|md5|aes\w*|des|cbc|gcm|\w+-cbc|\w+-gcm|seconds?|minutes?|hours?|days?|bytes|packets"
    r"|master|slave|primary|secondary|active|standby|backup|dynamic|static|unassigned|undefined|unspecified|inherited|legacy|ethernet|gigabitethernet|linux|windows|cisco|fortinet|extreme|juniper"
    r"|using|via|from|with|this|that|these|there|can|may|will|only|see|use|total|number|version|unit|slot|module|chassis|supervisor|fabric|broadcast|point|transport|transparent"
    r"|internal|external|public|private|client|initiator|responder|psk|rsa|eap|x?auth\w*|ikev[12]|udp|tcp|icmp", re.IGNORECASE)


_FMC_DEFAULT_RE = re.compile("(?!" + _FMC_BUILTIN + ")", re.IGNORECASE)  # matches Cisco's own policy names


def _maybe_name(word: str) -> bool:
    if _ANY_PLACEHOLDER_RE.search(word):
        return False
    word = word.strip("\"'()[]<>*")
    return (len(word) >= 3 and any(c.isalpha() for c in word) and word.lower() not in _CLI_WORDS
            and not _DEFAULT_COLUMN_RE.fullmatch(word) and not _NOT_A_NAME_RE.fullmatch(word)
            and not re.fullmatch(r"[\da-fA-F.:/x]+|\d[\w.:/%]*|.*/.*", word))


def _find_review_words(f: _FileWorkingState, known: ColumnNames) -> Dict[int, List[str]]:
    """Words that may be names, in output that no table rule recognised. Reads the text before names are replaced."""
    out: Dict[int, List[str]] = {}
    blob = "\n".join(f.lines)
    starts = _line_starts(f.lines)
    labelled: Set[int] = set()
    _add_lines_with(":", blob, starts, labelled)
    _add_lines_with("= ", blob, starts, labelled)
    for i in sorted(labelled):
        if f.nums[i] in known:
            continue
        line = f.lines[i]
        words = [m.group("v").split()[0] for m in _NAME_LABEL_RE.finditer(line) if not _FMC_DEFAULT_RE.match(m.group("v"))]
        shaped = _ANY_LABEL_RE.match(line)
        if shaped and _SHAPED_NAME_RE.fullmatch(shaped.group("v")):
            words.append(shaped.group("v"))
        words = [w for w in words if _maybe_name(w)]
        if words:
            out[i] = words
    header: List[Tuple[int, int]] = []  # name columns of the table we are in
    last = -2
    for i in _column_lines(blob, starts):
        line = f.lines[i]
        if f.nums[i] in known:
            header, last = [], -2
            continue
        cells = [(m.start(), m.end(), m.group(0)) for m in _CELL_RE.finditer(line.expandtabs(8))]
        titled = len(cells) >= 3 or all(w[0].isupper() for w in line.split())
        if titled and not any(c.isdigit() for c in line) and _NAME_HEADING_RE.search(line) and ":" not in line:
            header = [(a, cells[k + 1][0] if k + 1 < len(cells) else 1 << 30) for k, (a, _b, text) in enumerate(cells)
                      if _NAME_HEADING_RE.search(text)]
            last = i
            continue
        if f.lines[i + 1 : i + 2] and re.match(r"\s*[-=]{3}", f.lines[i + 1]):
            continue  # headings of a table without a name column
        if header and any(not x or x.isspace() for x in f.lines[last + 1 : i]) and i - last > 2:
            header = []
        words = []
        for a, b, text in cells:
            for left, right in header:
                if a < right and b > left:
                    words += [w for w in text.split()[:1] if _maybe_name(w)]
            if len(cells) >= 3:
                words += [w for w in text.split() if _SHAPED_NAME_RE.fullmatch(w) and _maybe_name(w)]
        if words:
            out.setdefault(i, []).extend(words)
        if header:
            last = i
    return {f.nums[i]: words for i, words in out.items()}


_MAX_REVIEW_PLACES = 10
REVIEW_WARNING = "Needs review: the tool does not know this output layout, so a name may still be visible here."


def _warn_unknown_layouts(run: _Run, f: _FileWorkingState, words: Dict[int, List[str]]) -> None:
    """Warn about the words that are still there after sanitizing. Never repeats them."""
    lines: List[int] = []
    for idx, num in enumerate(f.nums):
        if num in words and any(re.search(rf"(?<![\w\-]){re.escape(w)}(?![\w\-])", f.lines[idx]) for w in words[num]):
            lines.append(num)
    places: List[List[int]] = []
    for num in lines:
        if places and num - places[-1][1] <= 3:
            places[-1][1] = num
        else:
            places.append([num, num])
    for first, last in places[:_MAX_REVIEW_PLACES]:
        where = f"{first}" if first == last else f"{first}-{last}"
        run.warnings.append(f"{f.label}:{where}: {REVIEW_WARNING}")
    if len(places) > _MAX_REVIEW_PLACES:
        run.warnings.append(f"{f.label}: Needs review: {len(places) - _MAX_REVIEW_PLACES} more places like this, up to line {lines[-1]}.")


def _pass3c_columns(run: _Run, f: _FileWorkingState, found: ColumnNames) -> None:
    """Replace the names that `_find_column_names` saw, unless another pass already did."""
    if not found:
        return
    smap = run.smap
    full_names = [(real.lower(), tok) for real, tok in smap.known_hostnames.items()]
    for idx, num in enumerate(f.nums):
        if num not in found:
            continue
        before, spans = found[num]
        for start, end, kind in spans:  # from right to left, so earlier positions stay valid
            name = before[start:end]
            line = f.lines[idx]
            if line[: end] != before[: end]:
                m = re.search(rf"(?<![\w\-]){re.escape(name)}(?![\w\-])", line)
                if m is None:
                    continue
                start, end = m.span()
            if kind == "desc":
                if not run.mask_descriptions:
                    continue
                f.lines[idx] = line[:start] + _mask_text(run, f, idx, name) + line[end:]
                continue
            if not _is_maskable_name(smap, name):
                continue
            prefix, cat = _COLUMN_KINDS[kind]
            low = name.lower()
            full = next((tok for real, tok in full_names if len(low) >= 6 and real != low and real.startswith(low)), None) if kind == "node" else None
            known = name in smap.forward
            tok = smap.get_or_create_token(name, prefix, cat, track=full is None)
            if full and not known:
                run.warnings.append(f"{f.label}: Possible truncated hostname masked as {tok}; it may be the start of {full}.")
            run.change(f, idx, cat, name, tok)
            gap = " " if line[end : end + 1].isalnum() else ""  # the next column touched the name
            f.lines[idx] = line[:start] + tok + gap + line[end:]


def _pass3c_names(run: _Run, f: _FileWorkingState) -> None:
    """Find names where they are defined or referenced and replace them in place."""
    smap = run.smap
    rules: List[NameRule] = []
    if f.speaks("cisco_ios"):
        rules += _CISCO_NAMES
        if f.vendor in _ASA_LIKE:
            rules += (_FTD_NAMES if f.vendor == "cisco_ftd" else []) + _ASA_NAMES
    if f.speaks("exos"):
        rules += _EXOS_NAMES
    if f.speaks("fortigate"):
        rules += _FGT_NAMES
    in_vlan = False
    cisco, fortigate = f.speaks("cisco_ios"), f.speaks("fortigate")
    seen = "\n".join(f.lines).lower()
    rules = [r for r in rules + _GENERIC_NAMES[:-1] if r[0] in seen]
    if not re.search(r"name\s*:", seen):  # "devname=" on every log line would trigger this rule for nothing
        rules = [r for r in rules if r[0] != "name"]

    def _mask(idx: int, raw: str, prefix: str, cat: str) -> str:
        name = _strip_quotes(raw)
        if not _is_maskable_name(smap, name):
            return raw
        tok = smap.get_or_create_token(name, prefix, cat)
        run.change(f, idx, cat, name, tok)
        return _requote(raw, tok)

    def _apply(idx: int, line: str, rx: "re.Pattern[str]", prefix: str, cat: str) -> str:
        return rx.sub(lambda m: _splice(m, "n", _mask(idx, m.group("n"), prefix, cat)), line)

    for idx, line in enumerate(f.lines):
        if not line or line.isspace():
            continue
        new = line
        if "@" in new:
            def _email(m: "re.Match[str]") -> str:
                tok = smap.get_or_create_token(m.group(1), "EMAIL", "email")
                run.change(f, idx, "email", m.group(1), tok)
                return tok
            new = _EMAIL_RE.sub(_email, new)

        def _dn(m: "re.Match[str]") -> str:
            kind = ("DOMAIN", "domain") if m.group(1).lower() == "dc" else ("OBJ", "object")
            return f"{m.group(1)}={_mask(idx, m.group(2), *kind)}"

        low = new.lower()
        plain = new.isascii()
        if fortigate:
            s = low.lstrip()
            block, path = f.ctx[idx]
            if s.startswith("edit ") and block and (not block.startswith(_FGT_SKIP_EDIT) or block in _FGT_OWN_SERVICES):
                m = _FGT_EDIT_RE.match(new)
                name = _strip_quotes(m.group("n")) if m else ""
                if m and not (block == "system interface" and _PORT_NAME_RE.match(name)):
                    if block == "system interface":
                        kind = ("VLAN", "vlan_name")
                    elif block in ("system admin", "user local", "system snmp user", "system api-user"):
                        kind = ("USER", "username")
                    elif block in ("router access-list", "router prefix-list", "router access-list6", "router prefix-list6"):
                        kind = ("ACL", "acl")
                    elif block == "router route-map":
                        kind = ("RMAP", "route_map")
                    else:
                        kind = ("OBJ", "object")
                    new = _apply(idx, new, _FGT_EDIT_RE, *kind)
            elif s.startswith("set "):
                new = _apply(idx, new, _FGT_HOST_RE, "NODE", "hostname")
                if "=" not in new:
                    new = _apply(idx, new, _FGT_USER_RE, "USER", "username")
                new = _apply(idx, new, _FGT_DOMAIN_RE, "DOMAIN", "domain")
                if s.startswith("set name") and block != "system snmp community":
                    if block == "system snmp user":
                        kind = ("USER", "username")
                    elif "policy" in block:
                        kind = ("POLICY", "policy")
                    else:
                        kind = ("OBJ", "object")
                    new = _apply(idx, new, _FGT_SETNAME_RE, *kind)
                m = _FGT_REF_RE.match(new)
                if m:
                    key = m.group(2).lower()
                    is_intf = "int" in key and "point" not in key or key == "device"

                    def _ref(r: "re.Match[str]") -> str:
                        name = _strip_quotes(r.group("n"))
                        if _PORT_NAME_RE.match(name):
                            return r.group(0)
                        if is_intf:
                            kind = ("VLAN", "vlan_name")
                        elif key.startswith("route-map"):
                            kind = ("RMAP", "route_map")
                        elif "list" in key or key == "match-ip-address":
                            kind = ("ACL", "acl")
                        elif key.startswith("user"):
                            kind = ("USER", "username")
                        else:
                            kind = ("OBJ", "object")
                        return _mask(idx, r.group("n"), *kind)

                    new = m.group(1) + re.sub(_N, _ref, m.group(3))
            if "ssl." in new or "l2t." in new or "naf." in new:
                new = _apply(idx, new, _FGT_VDOM_INTERFACE_RE, "OBJ", "object")
            if "dc=" in low:
                new = _LDAP_PART_RE.sub(_dn, new)

        if cisco:
            if ("vlan" in low or not plain) and _CISCO_VLAN_RE.match(new):
                in_vlan = True
            elif low.lstrip().startswith("name "):
                kind = ("VLAN", "vlan_name") if in_vlan else ("OBJ", "object")
                new = _apply(idx, new, _CISCO_NAME_RE, *kind)
            elif not new[0].isspace():
                in_vlan = False

            if ("=" in new or "-name" in low) and _CERT_NAME_LINE_RE.match(new):
                def _cert(m: "re.Match[str]") -> str:
                    host = m.group(1).lower() in ("cn", "hostname", "unstructuredname")
                    return m.group(1) + m.group(2) + _mask(idx, m.group(3), *(("NODE", "hostname") if host else ("OBJ", "object")))
                new = _CERT_NAME_PART_RE.sub(_cert, new)
            elif "dc=" in low or "cn=" in low or "ou=" in low:
                new = _LDAP_PART_RE.sub(_dn, new)
            elif "fqdn" in low or "alt-name" in low:
                new = _apply(idx, new, _CERT_ALT_NAME_RE, "NODE", "hostname")

        if ":" in new and (new[0] in "< \t0123456789" or new[3:4] == " "):
            for rx in _SYSLOG_HOST_RES:
                m = rx.match(new)
                if m and m.group("n").lower() not in _CLI_WORDS:
                    new = _splice(m, "n", _mask(idx, m.group("n"), "NODE", "hostname")) + new[m.end() :]

        for trigger, rx, prefix, cat in rules:
            if trigger in low:
                new = _apply(idx, new, rx, prefix, cat)
        if ("#" in new or ">" in new or "$" in new) and _PROMPT_HINT_RE.match(new):
            new = _apply(idx, new, _GENERIC_NAMES[-1][1], "NODE", "hostname")
        elif new.rstrip()[-1:] in ("#", ">"):
            m = _EMPTY_PROMPT_RE.match(new)
            if m and m.group("n").lower() not in _CLI_WORDS:
                new = _apply(idx, new, _EMPTY_PROMPT_RE, "NODE", "hostname")
        # "F" is for Fortinet serials, which the masking pattern only accepts in capitals
        if (("F" in new or "serial" in low or "sn" in low or "s/n" in low or "board id" in low or not plain)
                and _SERIAL_HINT_RE.search(new)):
            for rx in _SERIAL_RES:
                new = _apply(idx, new, rx, "SERIAL", "serial")
        f.lines[idx] = new


def _pass3d_propagate_names(run: _Run, files: List[_FileWorkingState]) -> None:
    """Replace every remaining whole-token copy of each known name in all files."""
    smap = run.smap
    names = [(real, tok, smap.token_types[tok]) for tok, real in smap.reverse.items()
             if smap.token_types[tok] in _NAME_CATEGORIES]
    exact: Dict[str, Tuple[str, str]] = {}
    folded: Dict[str, Tuple[str, str]] = {}
    special: List[Tuple[str, str, str]] = []
    context_only: List[Tuple[str, str, str]] = []
    for real, tok, cat in names:
        if not _can_propagate(real):
            context_only.append((real, tok, cat))
            run.warnings.append(
                f"{tok}: this name is very short or a common CLI word, so only recognised uses were replaced. Review the output.")
        elif _NAME_TOKEN_RE.fullmatch(real):
            exact[real] = (tok, cat)
            if re.search(r"[\d_\-]", real) or cat in _FOLDED_CATEGORIES:
                folded.setdefault(real.lower(), (tok, cat))
        else:
            special.append((real, tok, cat))
    special.sort(key=lambda t: -len(t[0]))

    # Truncated hostnames: every prefix of 6+ characters points at its full name
    prefixes: Dict[str, str] = {}
    for real, tok in smap.known_hostnames.items():
        for n in range(6, len(real)):
            prefixes.setdefault(real[:n].lower(), tok)

    ctx_rules: List[Tuple[re.Pattern[str], str, str, str, bool]] = []
    for real, tok, cat in context_only:
        esc = re.escape(real)
        ctx_rules.append((re.compile(rf'(?<==)"{esc}"|(?<=\s)"{esc}"'), f'"{tok}"', real, cat, True))
        if cat == "username":
            ctx_rules.append((re.compile(rf"(?<=user ){esc}(?![\w\-])|(?<=username ){esc}(?![\w\-])|(?<=by ){esc}(?![\w\-])"
                                         rf"|(?<=user=){esc}(?![\w\-])|(?<=user: ){esc}(?![\w\-])", re.IGNORECASE), tok, real, cat, False))
        elif cat == "hostname":
            ctx_rules.append((re.compile(rf"^{esc}(?=(?:\([\w\-]+\))?[#>])"), tok, real, cat, False))

    for f in files:
        blob = "\n".join(f.lines)
        blob_low = blob.lower()
        active = []
        for real, tok, cat in special:
            fold = cat in _FOLDED_CATEGORIES
            if (real.lower() in blob_low) if fold else (real in blob):
                pat = re.compile(rf"(?<![A-Za-z0-9_\-]){re.escape(real)}(?![A-Za-z0-9_\-])", re.IGNORECASE if fold else 0)
                active.append((pat, real.lower() if fold else real, fold, real, tok, cat))
        word_blob = _words_only(blob)
        table: Dict[str, Tuple[str, str]] = {}
        for t in dict.fromkeys(word_blob.split()):
            low = t.lower()
            if t not in exact and low not in folded and low not in prefixes:
                continue
            if t in exact:
                table[t] = exact[t]
            elif _OUR_TOKEN_RE.fullmatch(t) and t in smap.reverse:
                continue
            elif t.lower() in folded and t.lower() not in _CLI_WORDS:
                tok, cat = folded[t.lower()]
                if cat not in _FOLDED_CATEGORIES:  # case-sensitive object: its own token
                    tok = smap.get_or_create_token(t, _OUR_PREFIX[cat], cat)
                table[t] = (tok, cat)
            elif t.lower() in prefixes and re.search(r"[\d_\-]", t) and t.lower() not in _CLI_WORDS:
                full = prefixes[t.lower()]
                tok = smap.get_or_create_token(t, "NODE", "hostname", track=False)
                table[t] = (tok, "hostname")
                run.warnings.append(f"{f.label}: Possible truncated hostname masked as {tok}; it may be the start of {full}.")
        ctx_active = [r for r in ctx_rules if r[2].lower() in blob_low]
        if not (active or table or ctx_active):
            continue
        # One alternation of the names actually present is far cheaper than a callback per word
        table_re = None
        if table:
            alts = "|".join(re.escape(t) for t in sorted(table, key=len, reverse=True)) if len(table) <= 60 else None
            table_re = re.compile(rf"(?<![A-Za-z0-9_\-])(?:{alts})(?![A-Za-z0-9_\-])") if alts else _NAME_TOKEN_RE

        # Only lines that hold at least one of the names need any work
        todo: Set[int] = set()
        starts = _line_starts(f.lines)
        low_starts = starts if len(blob_low) == len(blob) else _line_starts(blob_low.split("\n"))
        for _pat, needle, fold, _real, _tok, _cat in active:
            _add_lines_with(needle, blob_low if fold else blob, low_starts if fold else starts, todo)
        for r in ctx_active:
            _add_lines_with(r[2].lower(), blob_low, low_starts, todo)
        if len(table) <= 60:
            for t in table:
                _add_lines_with(t, blob, starts, todo)
        else:
            names_here = frozenset(table)
            todo.update(i for i, x in enumerate(word_blob.split("\n")) if not names_here.isdisjoint(x.split()))
        if not blob.isascii():
            todo.update(i for i, x in enumerate(f.lines) if not x.isascii())

        for idx in sorted(todo):
            new = f.lines[idx]
            for pat, needle, fold, real, tok, cat in active:
                if needle in (new.lower() if fold else new):
                    new, n = pat.subn(lambda _m: tok, new)
                    if n:
                        run.change(f, idx, cat, real, tok)
            if table_re is not None:
                def _sub(m: "re.Match[str]") -> str:
                    hit = table.get(m.group(0))
                    if hit is None:
                        return m.group(0)
                    run.change(f, idx, hit[1], m.group(0), hit[0])
                    return hit[0]
                new = table_re.sub(_sub, new)
            for pat, repl, real, cat, fgt_only in ctx_active:
                if fgt_only and f.family != "fortigate":
                    continue
                new, n = pat.subn(lambda _m: repl, new)
                if n:
                    run.change(f, idx, cat, real, repl.strip('"'))
            f.lines[idx] = new


_FQDN_RE = re.compile(
    r"(?:(?<=_\d{3}\.)|(?<![A-Za-z0-9_\-.@/\\]))((?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)+"
    r"(?:com|net|org|edu|gov|mil|int|info|biz|local|lan|corp|internal|intranet|example|test|home|cloud|tech|online|site"
    r"|(?!py|sh|gz|db|so|js|md|tx|rx)[a-z]{2}))(?![A-Za-z0-9_\-]|\.[A-Za-z0-9])",
    re.IGNORECASE)
_FQDN_END_RE = re.compile(  # the last label alone; anchored on "." so it is quick
    r"\." + _FQDN_RE.pattern[_FQDN_RE.pattern.index("(?:com|") : _FQDN_RE.pattern.rindex(")(?!")]
    + _FQDN_RE.pattern[_FQDN_RE.pattern.rindex("(?!") :], re.IGNORECASE)
_FQDN_AFTER_SLASH_RE = re.compile(r"(?<=//)" + _FQDN_RE.pattern[_FQDN_RE.pattern.index("(("):], re.IGNORECASE)


def _pass3e_fqdns(run: _Run, f: _FileWorkingState) -> None:
    starts = _line_starts(f.lines)
    todo = {bisect_right(starts, m.start()) - 1 for m in _FQDN_END_RE.finditer("\n".join(f.lines))}
    for idx in sorted(todo):
        line = f.lines[idx]

        def _sub(m: "re.Match[str]") -> str:
            name = m.group(1)
            if not re.search(r"[A-Za-z]{2}", name.rsplit(".", 1)[0]):
                return name
            tok = run.smap.get_or_create_token(name, "DOMAIN", "domain")
            run.change(f, idx, "domain", name, tok)
            return tok

        new = _FQDN_RE.sub(_sub, line)
        if "//" in new:
            new = _FQDN_AFTER_SLASH_RE.sub(_sub, new)
        f.lines[idx] = new


# ---------------------------------------------------------------------------
# Pass 4: ASNs, MACs, IPv6, IPv4
# ---------------------------------------------------------------------------

_ASN = r"\d+(?:\.\d+)?"
_ASN_CONTEXT_RE = re.compile(
    r"(\b(?:(?:router|redistribute)\s+bgp|remote-as(?:-number)?|local-as|AS-number|peer-as|autonomous-system|set\s+as"
    r"|confederation\s+identifier|confederation-id|AS\s+number|(?-i:ASN?))\s*[:=#]?\s*)(" + _ASN + r")\b(?!\.?\d|:\d)",
    re.IGNORECASE)
_ASN_LIST_RE = re.compile(
    r"(\b(?:confederation\s+peers|as-path\s+prepend(?!\s+last-as)|set-aspath|as-path\s+access-list\s+\S+\s+(?:permit|deny))\s+)([^\n]*)",
    re.IGNORECASE)
_ASN_IN_LIST_RE = re.compile(r"(?<![\d\[\-{,.])(" + _ASN + r")(?![\d\]\-},])")
_ASN_PAIR_LINE_RE = re.compile(
    r"(\b(?:route-target|rd|community|communities|extcommunity|extcommunity-list|community-list|comm-list|set-community|set-extcommunity-\w+|rt)\b)([^\n]*)",
    re.IGNORECASE)
_ASN_PAIR_RE = re.compile(r"(?<![\d.])(?<![\d\])*+?.]:)(" + _ASN + r")(?=:\d+(?![\d:]))")
# Large communities, "AS:function:value". An expanded list may hold a regex, such as ^(3356|174):.*:200
_ASN_LARGE_LINE_RE = re.compile(r"(large[\s_\-]?communit(?:y|ies))([^\n]*)", re.IGNORECASE)
_ASN_LARGE_RE = re.compile(r"(?<![^\s\"',`(\[{])[^\s:\"',]+(?=:[^\s:\"',]+:[^\s:\"',]+(?:[\s\"',]|:(?!\S)|$))")
_ASN_IN_LARGE_RE = re.compile(r"(?<![\d\[\]\-{.])(\d+)(?![\d\[\]\-}.*+?])")
_ASN_SUMMARY_RE = re.compile(r"^(\s*[0-9A-Fa-f:.]+\s+4\s+)(" + _ASN + r")(?=\s+\d)", re.MULTILINE)
_ASN_HINT_RE = re.compile(r"as|bgp|commun|route-target|\brd\b|\brt\b|\s4\s", re.IGNORECASE)


def _asn_kinds(text: str, low: str) -> Tuple[bool, bool, bool, bool]:
    """Which of the four ASN patterns (list, context, pair, summary) could match at all."""
    if not text.isascii():
        return True, True, True, True
    confed = "confederation" in low
    return (
        confed or "as-path" in low or "set-aspath" in low,
        confed or "bgp" in low or "-as" in low or "as-number" in low or "AS" in text or "autonomous" in low
        or ("as" in low and ("set" in low or "number" in low)),
        ":" in text and ("rt" in low or "rd" in low or "comm" in low or "route-target" in low),
        "4" in text and "4" in text.split(),
    )


def sub_asns(text: str, fn: Callable[[str], str]) -> str:
    """Apply `fn` to every AS number in a recognised context.

    Shared by sanitizing and re-hydration so both sides always see the same contexts.
    """
    in_list, context, pair, summary = _asn_kinds(text, text.lower())
    if in_list:
        text = _ASN_LIST_RE.sub(lambda m: m.group(1) + _ASN_IN_LIST_RE.sub(lambda n: fn(n.group(1)), m.group(2)), text)
    if context:
        text = _ASN_CONTEXT_RE.sub(lambda m: m.group(1) + fn(m.group(2)), text)
    if pair:
        text = _ASN_PAIR_LINE_RE.sub(lambda m: m.group(1) + _ASN_PAIR_RE.sub(lambda n: fn(n.group(1)), m.group(2)), text)
        text = _ASN_LARGE_LINE_RE.sub(
            lambda m: m.group(1) + _ASN_LARGE_RE.sub(lambda n: _ASN_IN_LARGE_RE.sub(lambda a: fn(a.group(1)), n.group(0)), m.group(2)), text)
    if summary:
        text = _ASN_SUMMARY_RE.sub(lambda m: m.group(1) + fn(m.group(2)), text)
    return text


_ASN_NEEDLES = ("confederation", "as-path", "aspath", "bgp", "-as", "as-number", "autonomous", "comm", "route-target")
_ASN_NEEDLE_RES = (re.compile(r"set(?=\s+as)"), re.compile(r"as(?=\s+number)"), re.compile(r"r[td]\b(?<=\b..)"),
                   re.compile(r"4(?=\s)(?<=\s4)"))


def _asn_lines(lines: List[str]) -> Set[int]:
    """Indexes of the lines in which `sub_asns` could find something."""
    blob = "\n".join(lines)
    if not blob.isascii():
        return {i for i, x in enumerate(lines) if _ASN_HINT_RE.search(x)}
    low = blob.lower()
    starts = _line_starts(lines)
    out: Set[int] = set()
    _add_lines_with("AS", blob, starts, out)
    for needle in _ASN_NEEDLES:
        _add_lines_with(needle, low, starts, out)
    for rx in _ASN_NEEDLE_RES:
        out.update(bisect_right(starts, m.start()) - 1 for m in rx.finditer(low))
    return {i for i in out if any(_asn_kinds(lines[i], lines[i].lower())) and _ASN_HINT_RE.search(lines[i])}


# The RFC 1918 blocks themselves are public knowledge and stay as they are
PRIVATE_BLOCK_RE = re.compile(
    r"10\.0\.0\.0(?:/8(?!\d)|\s+(?:mask\s+)?(?:255\.0\.0\.0|0\.255\.255\.255)(?!\d))"
    r"|172\.16\.0\.0(?:/12(?!\d)|\s+(?:mask\s+)?(?:255\.240\.0\.0|0\.15\.255\.255)(?!\d))"
    r"|192\.168\.0\.0(?:/16(?!\d)|\s+(?:mask\s+)?(?:255\.255\.0\.0|0\.0\.255\.255)(?!\d))"
)
_VERSION_BEFORE_RE = re.compile(r"\b(?:version|ver|firmware|bootrom|bios|build)\b[\s:=,v\"]*$", re.IGNORECASE)
_V4_CONTEXT_RE = re.compile(
    r"ver|firmware|bootrom|bios|build|mask|wildcard|\b(?:10\.0|172\.16|192\.168)\.0\.0\b|\d\s+(?:128|192|224|240|248|252|254)\.0\.0\.0", re.IGNORECASE)
_MASK_BEFORE_RE = re.compile(r"(?:\d{1,3}(?:\.\d{1,3}){3}|\b(?:mask|netmask|wildcard|wildcard-mask|subnet-mask))[\s:]+$", re.IGNORECASE)
_PREFIX4_RE = re.compile(
    r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?=/(\d{1,2})(?!\d)|\s+(?:mask\s+|netmask\s+)?((?:\d{1,3}\.){3}\d{1,3})(?![\d.]))")
_PREFIX6_RE = re.compile(r"([0-9A-Fa-f:]*::?[0-9A-Fa-f:]*)/(\d{1,3})(?!\d)")
_PREFIX6_HINT_RE = re.compile(r":[0-9A-Fa-f:]*/\d")
_VLAN_ID_RE = re.compile(r"\b(?:vlan|tag|vlanid)\s+(\d{1,4})\b", re.IGNORECASE)
_TUNNEL_KEY_RE = re.compile(r"^\s*tunnel\s+key\s+(\d+)\b", re.IGNORECASE)


def _collect_prefixes(run: _Run, files: List[_FileWorkingState]) -> None:
    """Learn the subnet sizes in use so mapped network addresses stay aligned."""
    public_warned = False
    for f in files:
        blob = "\n".join(f.lines)
        # A mask may sit on the next line, so other lines are blanked instead of dropped
        v4_lines = "\n".join(x if x.count(".") >= 3 or not x or x.isspace() else "x" for x in f.lines)
        for addr, plen, mask in set(_PREFIX4_RE.findall(v4_lines)):
            ip = _parse_ipv4(addr)
            if ip is None:
                continue
            if plen:
                length = int(plen)
            else:
                mk = _parse_ipv4(mask)
                if mk is None or int(mk) == 0:
                    continue
                if mk.packed[0] >= 128 and _is_contiguous_netmask(mk):
                    length = bin(int(mk)).count("1")
                elif _is_contiguous_wildcard(mk):
                    length = 32 - bin(int(mk)).count("1")
                else:
                    continue
            if not 1 <= length < 24:
                continue
            if not run.smap.pin_ipv4_prefix(ip, length) and not public_warned and _is_public_ipv4(ip):
                public_warned = True
                run.warnings.append(
                    f"{f.label}: Public prefixes larger than /24 are present; their /24s are mapped separately, "
                    "so containment in the larger public prefix is not preserved.")
        if "::" in blob or "/" in blob:
            v6_lines = "\n".join(x for x in f.lines if "/" in x and ":" in x and _PREFIX6_HINT_RE.search(x))
            for addr, plen in set(_PREFIX6_RE.findall(v6_lines)):
                try:
                    ip6 = ipaddress.IPv6Address(addr)
                except ValueError:
                    continue
                if int(plen) < 64:
                    run.smap.pin_ipv6_prefix(ip6, int(plen))


_MAC_DOTTED_HINT_RE = re.compile(r"\.[0-9A-Fa-f]{4}\.")
_PRIVATE_BLOCK_STARTS = frozenset({"10.0.0.0", "172.16.0.0", "192.168.0.0"})


def _may_hold_mac(line: str) -> bool:
    return line.count(":") >= 5 or line.count("-") >= 5 or (line.count(".") >= 2 and bool(_MAC_DOTTED_HINT_RE.search(line)))


def _v4_needs_context(line: str, low: str) -> bool:
    """Exact replacement for `_V4_CONTEXT_RE.search(line)` that avoids the regex on most lines."""
    if (".0.0" in line or "ver" in low or "mask" in low or "wildcard" in low or "build" in low or "firmware" in low
            or "bios" in low or "bootrom" in low or not line.isascii()):
        return bool(_V4_CONTEXT_RE.search(line))
    return False


def _pass4_network_values(run: _Run, files: List[_FileWorkingState]) -> None:
    smap = run.smap
    for f in files:
        asn_lines = _asn_lines(f.lines)
        for idx, line in enumerate(f.lines):
            if not line:
                continue
            new = line
            # The values replaced below are digits and hex, so these keywords stay valid
            low = line.lower()

            if idx in asn_lines:
                def _asn(raw: str) -> str:
                    parsed = _normalize_asn(raw)
                    if parsed is None or parsed[0] in _RESERVED_ASNS or str(parsed[0]) in smap.asn_reverse:
                        return raw
                    fake = str(smap.map_asn(parsed[0]))
                    run.change(f, idx, "asn", raw, fake)
                    return fake
                new = sub_asns(new, _asn)

            if _may_hold_mac(new):
                def _mac(m: "re.Match[str]") -> str:
                    raw = m.group(1)
                    norm = _normalize_mac(raw)
                    if norm in ("0" * 12, "f" * 12) or int(norm[1], 16) & 1:
                        run.keep(f, idx, "mac_multicast", raw)
                        return raw
                    fake = smap.map_mac(raw)
                    run.change(f, idx, "mac", raw, fake)
                    return fake
                new = _MAC_RE.sub(_mac, new)

            if "::" in new or new.count(":") >= 7:
                def _v6(m: "re.Match[str]") -> str:
                    raw = m.group(1)
                    try:
                        ip = ipaddress.IPv6Address(raw)
                    except ValueError:
                        return raw
                    if ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast:
                        run.keep(f, idx, "ipv6_reserved", raw)
                        if ip.is_link_local and ip.packed[11:13] == b"\xff\xfe":
                            run.warn(f, idx, "Link-local IPv6 address is left unchanged but is derived from a real MAC address.")
                        return raw
                    fake = smap.map_ipv6(ip)
                    run.change(f, idx, "ipv6", ip.compressed, fake)
                    return fake
                new = _IPV6_RE.sub(_v6, new)

            if new.count(".") >= 3:
                src = new
                # Known addresses can skip the context checks unless the line needs them
                plain_line = not _v4_needs_context(src, low)

                def _v4(m: "re.Match[str]") -> str:
                    raw = m.group(1)
                    if plain_line and raw in smap.ip4_map:
                        fake = smap.ip4_map[raw]
                        run.change(f, idx, "ipv4", raw, fake)
                        return fake
                    ip = _parse_ipv4(raw)
                    if ip is None:
                        return raw
                    before = src[max(0, m.start() - 40) : m.start()]
                    first = ip.packed[0]
                    kind = None
                    if raw == "0.0.0.0":
                        kind = "unspecified"
                    elif raw == "255.255.255.255":
                        kind = "broadcast_or_mask"
                    elif first == 255:
                        kind = "netmask"
                    elif first == 0:
                        kind = "wildcard"
                    elif not plain_line and _VERSION_BEFORE_RE.search(before):
                        kind = "software_version"
                    elif ip.packed[3] in (0, 255) and (_is_contiguous_netmask(ip) or _is_contiguous_wildcard(ip)) and _MASK_BEFORE_RE.search(before):
                        kind = "netmask"
                    elif first == 127:
                        kind = "loopback"
                    elif 224 <= first <= 239:
                        kind = "multicast"
                    elif first == 169 and ip.packed[1] == 254:
                        kind = "link_local"
                    elif (first in (10, 172, 192) and str(ip) in _PRIVATE_BLOCK_STARTS
                          and PRIVATE_BLOCK_RE.match(src, m.start())):
                        kind = "private_block"
                    elif run.keep_private_ips and smap._v4_block(ip) is not None:
                        kind = "private_ipv4"
                        smap.kept_private.add(str(ip))
                    if kind:
                        run.keep(f, idx, kind, raw)
                        smap.kept_addresses.add(raw)
                        return raw
                    fake = smap.map_ipv4(ip)
                    run.change(f, idx, "ipv4", raw, fake)
                    return fake

                new = _IPV4_RE.sub(_v4, new)

            if "vlan" in low or "tag" in low:
                for vm in _VLAN_ID_RE.finditer(new):
                    if 1 <= int(vm.group(1)) <= 4094:
                        run.keep(f, idx, "vlan_id", vm.group(1))
            if "tunnel" in low:
                tk = _TUNNEL_KEY_RE.match(new)
                if tk:
                    run.keep(f, idx, "tunnel_key", tk.group(1))
            f.lines[idx] = new


# ---------------------------------------------------------------------------
# Leak check
# ---------------------------------------------------------------------------

_SAFE_AFTER_KEYWORD = frozenset("""
encryption policy password-policy enable enabled disable disabled required authentication authenticate local md5 sha
simple-password encrypted hidden removed name chain type auth priv level is was are for of to and or not set the
recovery prompt change changed expired none text key string authorization ro rw add delete mismatch incorrect invalid
failed failure hex index security-model storage-type prompting-only set-key ckn option fallback rollover
through log all fail strength-check lifetime min-length max-length phrase address hostname table simple default vlan
""".split())
# Folders of a threat feed's address that say nothing; any other folder may be an access key
_FEED_FOLDER = r"(?:<[^>\s]*>|[^/\s\"?<]{1,5}|(?:web)?hooks|v?\d+|domains?|hashes|public|downloads?|static|blocklists?|threats?|export|master|latest)"
_NOT_A_LOGIN = (r"(?!(?:a|an|the|your|you|my|our|no|not|any|each|only|this|that|user|username|account|valid|local|ldap|radius|tacacs\+?|saml|sso|ssh|https?"
                r"|mfa|2fa|certificates?|ok|success|successful|allowed|blocked|denied|permitted|supported|optional|down|up|on|off|done|pending|complete|via"
                r"|by|in|at|from|handled|managed|controlled|performed|processed|checked|provided|disabled|enabled|required|failed)\b)")
# Places where a value may be a secret or may be harmless. They are flagged, not removed: removing a guessed
# word would also remove every other copy of it. Each regex runs only on lines with one of its texts.
_GUESS_PATTERNS: Tuple[Tuple[Tuple[str, ...], "re.Pattern[str]"], ...] = (
    (("option 43 ",), re.compile(r"\boption\s+43\s+(?:instance\s+\d+\s+)?ascii\s+(?!\"?[\d.,:;\s]+\"?\s*$)(\S+)", re.IGNORECASE)),
    (("run script ",), re.compile(r"\brun\s+script\s+\S+\s+(?:(?:[\d.:/]+|[A-Z]+_\d{3,}|<\S+>)\s+)*(?![\d.:/]+(?:\s|$))(\S+)", re.IGNORECASE)),
    (("set resource ",), re.compile(
        r"^\s*set\s+resource\s+\"?(?:https?://)?[^/\s\"?]+/(?:" + _FEED_FOLDER + r"/)*(?!" + _FEED_FOLDER + r"(?:[/\s\"]|$))"
        r"([^/\s\"?]+(?=/)|[^/\s\"?.]{6,}(?=[\"\s]|$))", re.IGNORECASE)),
    ((" is ", " are ", " with ", " using "), re.compile(
        r"\b(?:log\s?[io]n|sign[\s\-]in|auth|credentials?|creds)\s+(?:is|are|with|using)\s+[\"']?" + _NOT_A_LOGIN + r"(\S+)", re.IGNORECASE)),
)
_SUSPICIOUS_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("password_keyword", re.compile(
        r"(?<!\bno)(?<!configure user )(?:password|passwd|passphrase|[\w-]*-pwd)\d?(?![\w\-])(?!\s+[\d.]+\s+(?:\d\s+)?<SECRET)[\\\"']*\s*[:=]?\s*[\\\"']*(?:is\s+)?(?:(?:hidden|encrypted|\d)\s+)?(\S+)", re.IGNORECASE)),
    ("password_keyword", re.compile(r"\b(?:pass|pw|pwd|passcode)(?![\w\-])\s*[:=]?\s*(?:is\s+)?(\S+)", re.IGNORECASE)),
    ("secret_keyword", re.compile(
        r"(?:secret(?!-)|(?<!m)psk(?!-)|key-string|authentication-key|digest-key\s+\d+\s+md5|shared[- ]key)\b[\\\"']*\s*[:=]?\s*[\\\"']*(?:is\s+)?(?:(?:local|remote|hex|ascii)\s+)?(?:(?:encrypted|\d)\s+)?(\S+)", re.IGNORECASE)),
    ("community_keyword", re.compile(r"\bsnmp\S*\s.*?\bcommunity\s+(?:string\s+)?(?:(?:hex|encrypted|readonly|readwrite)\s+)?(\S+)", re.IGNORECASE)),
    ("api_token_keyword", re.compile(r"\b(?:api[-_]?key|api[-_]?token|bearer|token)\b\s*[:=]?\s*(\S+)", re.IGNORECASE)),
    ("key_keyword", re.compile(r"\bkey\s+(?:\d\s+)?((?=\S*[A-Za-z])(?=\S*[\d!@#$%^&*])\S{6,})", re.IGNORECASE)),
]
_SUSPICIOUS_HINTS = ("pass", "secret", "psk", "key", "token", "bearer", "community", "pwd")
_SUSPICIOUS_ANY: List[Tuple[str, "re.Pattern[str]"]] = [
    ("fortigate_enc", re.compile(r"\bENC\s+[A-Za-z0-9+/=]{8,}")),
    ("private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]+-----")),
    ("password_hash", re.compile(r"\$(?:1|5|6|8|9|14|2[aby])\$[^\s\"]{6,}")),
]


# Long values without a meaning: hashes, tokens, generated passwords. Names and commands are made of words,
# so inside them capitals, small letters, digits and symbols alternate far less often than in random text.
_LONG_VALUE_RE = re.compile(r"[^\s\"'<>]{12,}")
_SEGMENT_RE = re.compile(r"[^\-_./:,=()\[\]{}|\\@;]+")  # names are joined with these, so a change there means nothing
_PIECE_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+|\d+|[^A-Za-z0-9]")
_HEX_DUMP_RE = re.compile(r"(?<![\w.:\-])[0-9A-Fa-f]{2}(?:[ :\-]{1,3}[0-9A-Fa-f]{2}){11,}(?![\w.:\-])")  # a key or hash, byte by byte
_MAC_COLUMNS_RE = re.compile(r"(?:(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2} *)+")  # two MAC addresses side by side in a table
_HEX_RUN_RE = re.compile(r"(?:0[xX])?[0-9A-Fa-f]{16,}")
_ODD_SYMBOL_RE = re.compile(r"[!#$%&*+~^?@;|\\`=]")
_SHELL_PROMPT_RE = re.compile(r"[\w.\-]+@[\w.\-]+:[~/][\w./~\-]*[$#]")
_UUID_RE = re.compile(r"[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}")
_RANDOM_IS_NORMAL_RE = re.compile(r"engine-?id|uuid|checksum|fingerprint|thumbprint|self-signed|\bsn:|\bportmode\b", re.IGNORECASE)


def _looks_random(value: str) -> bool:
    if value.lower() in _BUILTIN_NAMES or _UUID_RE.fullmatch(value) or _SHELL_PROMPT_RE.fullmatch(value):
        return False
    if "****" in value:  # a ruler around a title
        value = re.sub(r"\*{4,}", "-", value)
    if value.count(":") >= 2:  # real and fake addresses are hex, but not secrets
        value = _MAC_RE.sub("", _IPV6_RE.sub("", value))
    segments = _SEGMENT_RE.findall(value)
    if any(_HEX_RUN_RE.fullmatch(x) and re.search(r"\d.*\d", x) and re.search(r"[A-Fa-f].*[A-Fa-f]", x) for x in segments):
        return True
    digits = sum(c.isdigit() for c in value)
    lower, upper = any(c.islower() for c in value), any(c.isupper() for c in value)
    size = sum(map(len, segments))
    if sum(c.isalpha() for c in value) < 3 or size < 8:
        return False
    is_url = "://" in value or _URL_QUERY_RE.search(value)
    if lower and upper and digits and not is_url and len(set(_ODD_SYMBOL_RE.findall(value))) >= 3:
        return True
    changes = sum(len(_PIECE_RE.findall(x)) - 1 for x in segments) / size
    if digits < 2:
        return size >= 20 and lower and upper and changes >= 0.35
    if size < 16:  # model numbers look like this too, unless it is one unbroken run
        return len(segments) == 1 and size >= 12 and lower and upper and changes >= 0.4
    return changes >= (0.3 if size < 24 else 0.24)


_ALGORITHM_RE = re.compile(r"(?:[hc]mac-)?(?:sha-?\d*|md5|aes-?\d*)(?:-\d+)?", re.IGNORECASE)


def _is_safe_value(raw: str) -> bool:
    value = raw.strip("\"',;:.()[]")
    return (not _ALNUM_RE.search(value) or value.startswith("<") or value.isdigit() or value.lower() in _SAFE_AFTER_KEYWORD
            or bool(_OUR_TOKEN_RE.fullmatch(value) or _ALGORITHM_RE.fullmatch(value)))


def run_leak_check(files: List[SanitizedFile], smap: SessionMap) -> LeakCheckResult:
    """Scan sanitized output for original values and suspicious patterns.

    Findings never contain the value itself.
    """
    findings: List[LeakFinding] = []

    def _add(label: str, ln: int, kind: str, detail: str) -> None:
        findings.append(LeakFinding(label, ln, kind, detail))

    simple: Dict[str, str] = {}
    special: List[Tuple[str, str]] = []
    descriptions: Dict[str, List[str]] = {}  # first word -> texts
    for tok, real in smap.reverse.items():
        cat = smap.token_types[tok]
        if cat == "description":
            if _is_distinctive_text(real):
                descriptions.setdefault(real.split()[0], []).append(real)
        elif cat in _NAME_CATEGORIES or cat == "email":
            if _can_propagate(real):
                if _NAME_TOKEN_RE.fullmatch(real):
                    simple[real] = cat
                else:
                    special.append((real, cat))
    real_macs = set(smap.mac_map)
    ip_leaks: Dict[str, bool] = {}  # address text -> is it an original that should be gone?

    def _is_leaked_ip(raw: str) -> bool:
        if raw in smap.reverse:
            return False
        ip = _parse_ipv4(raw)
        if ip is None or raw in smap.kept_addresses:
            return False
        return str(ip) in smap.ip4_map and str(ip) not in smap.reverse

    for sf in files:
        nums = sf.line_numbers or list(range(1, sf.content.count("\n") + 2))
        # Placeholders are blanked so that a secret such as "REMOVED" cannot match them
        blanked = _ANY_PLACEHOLDER_RE.sub("<>", sf.content)
        lines = blanked.split("\n")
        raw_lines = sf.content.split("\n")

        for secret in smap._raw_secrets_ephemeral:
            if len(secret) < 3 or secret not in blanked:
                continue
            loose = len(secret) >= 6
            pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(secret)}(?![A-Za-z0-9_])")
            for i, line in enumerate(lines):
                if secret in line and (loose or pat.search(line)):
                    _add(sf.file_label, nums[i], "secret_leak",
                         "A removed secret value appears to remain in the sanitized output.")

        candidates = list(special)
        if descriptions:
            for word in descriptions.keys() & set(blanked.split()):
                candidates += [(real, "description") for real in descriptions[word]]
        for real, cat in candidates:
            if real in blanked:
                pat = re.compile(rf"(?<![A-Za-z0-9_\-]){re.escape(real)}(?![A-Za-z0-9_\-])")
                for i, line in enumerate(lines):
                    if real in line and pat.search(line):
                        _add(sf.file_label, nums[i], f"original_{cat}_remaining",
                             f"Original {cat} value still appears in sanitized output.")

        # Names: whole words, and names embedded in a longer word (x_CORE-SW1)
        bad_words: Dict[str, Tuple[str, str]] = {}
        for word in set(_words_only(blanked).split()) if simple else ():
            if word not in simple and "_" not in word and "-" not in word:
                continue
            if word in smap.reverse:
                continue
            if word in simple:
                bad_words[word] = (f"original_{simple[word]}_remaining",
                                   f"Original {simple[word]} value still appears in sanitized output.")
                continue
            parts = re.split(r"([_\-])", word)
            if 1 < len(parts) <= 25:
                for a in range(0, len(parts), 2):
                    for b in range(a + 1, len(parts) + 1, 2):
                        piece = "".join(parts[a:b])
                        if len(piece) >= 5 and piece in simple:
                            bad_words[word] = ("possible_name_remaining",
                                               f"A longer word contains an original {simple[piece]} value.")

        starts = _line_starts(lines)
        random_lines = {bisect_right(starts, m.start()) - 1 for m in _LONG_VALUE_RE.finditer(blanked)
                        if _looks_random(m.group(0)) and not blanked.endswith("FileSHA256: ", 0, m.start())}  # a file's hash in an FTD log
        random_lines.update(bisect_right(starts, m.start()) - 1 for m in _HEX_DUMP_RE.finditer(blanked)
                            if not _MAC_COLUMNS_RE.fullmatch(m.group(0)))
        for i in random_lines:
            if not _RANDOM_IS_NORMAL_RE.search(lines[i]):
                _add(sf.file_label, nums[i], "random_value", "A long random-looking value that no rule recognised.")

        content_low = sf.content.lower()
        hints = [h for h in _SUSPICIOUS_HINTS if h in content_low]
        guesses = [g for g in _GUESS_PATTERNS if any(h in content_low for h in g[0])]
        asn_lines = _asn_lines(lines) if smap.asn_map else ()
        for i, line in enumerate(lines):
            if not line:
                continue
            ln = nums[i]
            if bad_words:
                for word in _NAME_TOKEN_RE.findall(line):
                    if word in bad_words:
                        _add(sf.file_label, ln, *bad_words[word])
            if line.count(".") >= 3:
                for raw in _LOOSE_IPV4_RE.findall(line):
                    leaked = ip_leaks.get(raw)
                    if leaked is None:
                        leaked = ip_leaks[raw] = _is_leaked_ip(raw)
                    if leaked:
                        _add(sf.file_label, ln, "original_ipv4_remaining",
                             "Original ipv4 value still appears in sanitized output.")
            if "::" in line or line.count(":") >= 7:
                for m in _IPV6_RE.finditer(line):
                    try:
                        c = ipaddress.IPv6Address(m.group(1)).compressed
                    except ValueError:
                        continue
                    if c in smap.ip6_map and c not in smap.reverse:
                        _add(sf.file_label, ln, "original_ipv6_remaining",
                             "Original ipv6 value still appears in sanitized output.")
            if real_macs and _may_hold_mac(line):
                for m in _MAC_RE.finditer(line):
                    if _normalize_mac(m.group(1)) in real_macs:
                        _add(sf.file_label, ln, "original_mac_remaining",
                             "Original mac value still appears in sanitized output.")
            if i in asn_lines:
                left: List[str] = []

                def _see(raw: str) -> str:
                    p = _normalize_asn(raw)
                    if p and p[0] in smap.asn_map and str(p[0]) not in smap.asn_reverse:
                        left.append(raw)
                    return raw
                sub_asns(line, _see)
                if left:
                    _add(sf.file_label, ln, "original_asn_remaining",
                         "Original asn value still appears in sanitized output.")

            raw_line = raw_lines[i]
            low = raw_line.lower()
            for hint in hints:
                if hint in low:
                    break
            else:
                hint = ""
            if hint:
                for name, pat in _SUSPICIOUS_PATTERNS:
                    if any(not _is_safe_value(m.group(1)) for m in pat.finditer(raw_line)):
                        _add(sf.file_label, ln, name, f"Suspicious pattern '{name}' requires human review.")
            for texts, pat in guesses:
                if any(h in low for h in texts) and any(not _is_safe_value(m.group(1)) for m in pat.finditer(raw_line)):
                    _add(sf.file_label, ln, "secret_keyword", "A value here may be a secret and requires human review.")
            if "$" in raw_line or "ENC" in raw_line or "BEGIN" in raw_line:
                for name, pat in _SUSPICIOUS_ANY:
                    if pat.search(raw_line):
                        _add(sf.file_label, ln, name, f"Suspicious pattern '{name}' requires human review.")

    findings.sort(key=lambda x: (x.file_label, x.line_number))
    return LeakCheckResult(passed=not findings, findings=findings)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def sanitize_bundle(
    inputs: Sequence[Tuple[str, str]],
    *,
    mask_descriptions: bool = True,
    sensitive_words: Optional[Sequence[str]] = None,
    session_map: Optional[SessionMap] = None,
    mode: str = "standard",
    keep_private_ips: bool = False,
) -> SanitizationResult:
    """Sanitize one or more `(file_label, text)` inputs using a single session map.

    Neutral labels (`file_1`, `file_2`, ...) are assigned in order if needed.
    Mode "tac" removes secrets and sensitive words only; `mask_descriptions` and
    `keep_private_ips` are ignored. `keep_private_ips` leaves RFC 1918 addresses real;
    public IPv4 and all IPv6 addresses are still replaced.
    """
    if mode not in MODES:
        raise ValueError(f"Unknown mode. Use one of: {', '.join(MODES)}.")
    smap = session_map if session_map is not None else SessionMap()
    smap.set_existing_inputs([text for _, text in inputs])
    run = _Run(smap, mask_descriptions, keep_private_ips)

    raw_words = sorted({w.strip() for w in (sensitive_words or []) if w and w.strip()}, key=lambda w: (-len(w), w))
    word_res = [re.compile(rf"(?<![A-Za-z0-9]){re.escape(w)}(?![A-Za-z0-9])", re.IGNORECASE) for w in raw_words]

    files: List[_FileWorkingState] = []
    unsupported: List[LeakFinding] = []
    for i, (label, text) in enumerate(inputs, start=1):
        f = _FileWorkingState(label or f"file_{i}", text, detect_vendor(text))
        if f.vendor in UNSUPPORTED_VENDORS and text.strip():
            msg = (f"{f.label}: This looks like {UNSUPPORTED_VENDORS[f.vendor]}, which is not supported. Secrets may remain "
                   f"without being flagged. Supported: {SUPPORTED_NAMES}.")
            f.warnings.append(msg)
            run.warnings.append(msg)
            unsupported.append(LeakFinding(
                f.label, WHOLE_FILE, "unsupported_vendor",
                "This vendor is not supported, so secrets may remain without being flagged. Read the whole file before you accept it."))
        files.append(f)

    # Secrets first, in every file, before any other value is touched
    for f in files:
        _remove_key_blocks(run, f)
        if f.speaks("fortigate"):
            _compute_fortigate_context(f)
        _pass1_secrets(run, f, word_res, raw_words)
    _pass2_propagate_secrets(run, files)

    if mode == "standard":
        _collect_prefixes(run, files)
        columns = [_find_column_names(f) for f in files]
        review = [_find_review_words(f, found) if f.vendor not in UNSUPPORTED_VENDORS else {} for f, found in zip(files, columns)]
        if mask_descriptions:
            for f in files:
                _pass3a_descriptions(run, f)
            _pass3b_description_copies(run, files)
        for f in files:
            _pass3c_names(run, f)
        for f, found in zip(files, columns):
            _pass3c_columns(run, f, found)
        _pass3d_propagate_names(run, files)
        for f in files:
            _pass3e_fqdns(run, f)
        _pass4_network_values(run, files)
        for f, words in zip(files, review):
            _warn_unknown_layouts(run, f, words)
    if smap.public_overflowed:
        run.warnings.append("More than 515 public /24 networks: the extra ones were mapped into 240.0.0.0/4.")

    sanitized = [
        SanitizedFile(f.label, f.vendor, f.sha256, "\n".join(f.lines), f.warnings, f.nums) for f in files
    ]
    leak_result = run_leak_check(sanitized, smap)
    # An open banner's text may continue on the next lines, where nothing marks it as banner text
    extra = unsupported + [
        LeakFinding(label, line, "unclosed_banner", "Banner text may continue, unmasked, on the lines after this one.")
        for label, line in run.open_banners
    ]
    if extra:
        leak_result.findings += extra
        leak_result.findings.sort(key=lambda x: (x.file_label, x.line_number))
        leak_result.passed = False
    smap.wipe_secret_buffers()

    return SanitizationResult(
        files=sanitized,
        session_map=smap,
        changes=run.changes,
        unchanged=run.unchanged,
        warnings=run.warnings,
        leak_check=leak_result,
        ai_note=TAC_BUNDLE_NOTE if mode == "tac" else KEEP_PRIVATE_BUNDLE_NOTE if keep_private_ips else AI_BUNDLE_NOTE,
        mode=mode,
        private_ipv4_kept=mode == "tac" or keep_private_ips,
    )


def sanitize_text(
    text: str,
    *,
    file_label: str = "file_1",
    mask_descriptions: bool = True,
    sensitive_words: Optional[Sequence[str]] = None,
    session_map: Optional[SessionMap] = None,
    mode: str = "standard",
    keep_private_ips: bool = False,
) -> SanitizationResult:
    """Convenience wrapper to sanitize a single text snippet."""
    return sanitize_bundle(
        [(file_label, text)],
        mask_descriptions=mask_descriptions,
        sensitive_words=sensitive_words,
        session_map=session_map,
        mode=mode,
        keep_private_ips=keep_private_ips,
    )


def build_audit_receipt(
    result: SanitizationResult,
    *,
    overrides: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Build a JSON-serializable audit receipt with NO real values, secrets, or real filenames.

    Always assigns/preserves neutral labels (`file_1`, `file_2`, ...) and reports
    `outbound_network_calls: False`.

    Overrides come from the caller, so nothing in them is copied as typed: labels
    must belong to this session, types must be real finding types and line numbers
    must exist in the file.
    """
    counts_by_type: Dict[str, int] = {}
    changed_lines: Dict[str, Set[int]] = {}

    # Map internal labels to guaranteed neutral labels (file_1, file_2, ...)
    neutral_map: Dict[str, str] = {}
    inputs_meta: List[Dict[str, Any]] = []
    for idx, sf in enumerate(result.files, start=1):
        neutral = f"file_{idx}"
        neutral_map[sf.file_label] = neutral
        changed_lines[neutral] = set()
        inputs_meta.append(
            {
                "file_label": neutral,
                "sha256": sf.sha256,
                "vendor": sf.vendor,
            }
        )

    neutral_labels = set(changed_lines)

    def _neutral(label: Any) -> str:
        text = str(label)
        if text in neutral_map:
            return neutral_map[text]
        return text if text in neutral_labels else "unknown_file"

    for ch in result.changes:
        counts_by_type[ch.change_type] = counts_by_type.get(ch.change_type, 0) + 1
        neutral = _neutral(ch.file_label)
        changed_lines.setdefault(neutral, set()).add(ch.line_number)

    safe_findings = [
        {
            "file_label": _neutral(f.file_label),
            "line_number": f.line_number,
            "finding_type": f.finding_type,
        }
        for f in result.leak_check.findings
    ]

    known_types = {f.finding_type for f in result.leak_check.findings}
    last_line = {f"file_{i}": max(sf.line_numbers, default=0) for i, sf in enumerate(result.files, start=1)}
    safe_overrides: List[Dict[str, Any]] = []
    for ov in overrides or ():
        if not isinstance(ov, dict):
            continue
        label = _neutral(ov.get("file_label", ""))
        try:
            line = int(ov.get("line_number", 0))
        except (TypeError, ValueError, OverflowError):
            line = 0
        kind = str(ov.get("finding_type", ""))
        safe_overrides.append(
            {
                "file_label": label,
                "line_number": line if 0 < line <= last_line.get(label, 0) else 0,
                "finding_type": kind if kind in known_types else "manual_override",
                "acknowledged": True,
            }
        )

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool_version": TOOL_VERSION,
        "mode": result.mode,
        "private_ipv4_kept": result.private_ipv4_kept,
        "inputs": inputs_meta,
        "counts_by_type": dict(sorted(counts_by_type.items())),
        "changed_line_numbers": {
            label: sorted(lines) for label, lines in sorted(changed_lines.items())
        },
        "leak_check": {
            "passed": result.leak_check.passed,
            "finding_count": len(safe_findings),
            "findings": safe_findings,
        },
        "overrides": safe_overrides,
        "outbound_network_calls": False,
    }
