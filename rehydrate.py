"""Re-hydration module for restoring sanitized tokens from an in-memory SessionMap.

Guarantees:
  - Restores mapped non-secret values (IPs, ASNs, MACs, hostnames, VRFs, VLAN names,
    objects, policies, ACLs, route-maps, domains, usernames, emails, serials, descriptions).
  - Never restores secrets (<SECRET_REMOVED_...>, <SECRET_UNCOMPARABLE_...>,
    <DEFAULT_COMMUNITY_REMOVED>, <PRIVATE_KEY_REMOVED>, <CERTIFICATE_REMOVED>).
  - Highlights unknown tokens and unknown fake-range addresses and leaves them unchanged.
  - Tolerates case changes in tokens (e.g., node_001 -> original hostname) with a warning.
  - Labels AI answers as suggestions to verify against real devices.
  - Never executes or pushes commands to any device.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Dict, List, Set

from sanitizer import (
    _IPV4_RE,
    _IPV6_RE,
    _MAC_RE,
    AI_ANSWER_DISCLAIMER,
    PRIVATE_BLOCK_RE,
    SessionMap,
    sub_asns,
)

_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])("
    r"(?:NODE|VRF|VLAN|DOMAIN|USER|EMAIL|SERIAL|OBJ|POLICY|ACL|RMAP)_\d{3,}"
    r")(?![A-Za-z0-9_])",
    re.IGNORECASE,
)

# An AI may drop the angle brackets
_DESC_TOKEN_RE = re.compile(r"<DESC_\d{3,}>|(?<![A-Za-z0-9_<])DESC_\d{3,}(?![A-Za-z0-9_>])", re.IGNORECASE)

_SECRET_PH_RE = re.compile(
    r"<(?:SECRET_REMOVED_\d{3,}|SECRET_UNCOMPARABLE_\d{3,}|DEFAULT_COMMUNITY_REMOVED|PRIVATE_KEY_REMOVED|CERTIFICATE_REMOVED)>",
    re.IGNORECASE,
)

# Documentation / benchmark ranges that could indicate an unmapped fake IP invented by an AI
_TEST_NET_1 = ipaddress.IPv4Network("192.0.2.0/24")
_TEST_NET_2 = ipaddress.IPv4Network("198.51.100.0/24")
_TEST_NET_3 = ipaddress.IPv4Network("203.0.113.0/24")
_BENCHMARK_NET = ipaddress.IPv4Network("198.18.0.0/15")
_RESERVED_NET = ipaddress.IPv4Network("240.0.0.0/4")
_RFC1918_10 = ipaddress.IPv4Network("10.0.0.0/8")
_RFC1918_172 = ipaddress.IPv4Network("172.16.0.0/12")
_RFC1918_192 = ipaddress.IPv4Network("192.168.0.0/16")
_DOC_V6 = ipaddress.IPv6Network("2001:db8::/32")


@dataclass
class RehydrationResult:
    text: str
    disclaimer: str = AI_ANSWER_DISCLAIMER
    warnings: List[str] = field(default_factory=list)
    unknown_tokens: List[str] = field(default_factory=list)
    unknown_addresses: List[str] = field(default_factory=list)
    case_mismatches: List[str] = field(default_factory=list)
    suggestions: List[Dict[str, str]] = field(default_factory=list)
    restored_values: List[str] = field(default_factory=list)
    restored_count: int = 0


def _is_fake_ipv4_range(ip: ipaddress.IPv4Address) -> bool:
    return (
        ip in _TEST_NET_1
        or ip in _TEST_NET_2
        or ip in _TEST_NET_3
        or ip in _BENCHMARK_NET
        or (ip in _RESERVED_NET and ip.packed[0] != 255)
        or ip in _RFC1918_10
        or ip in _RFC1918_172
        or ip in _RFC1918_192
    )


def rehydrate_text(
    text: str,
    session_map: SessionMap,
    *,
    include_disclaimer: bool = False,
) -> RehydrationResult:
    """Restore mapped non-secret values in `text` using `session_map`.

    Secrets are never restored. Unknown tokens and addresses are left unchanged
    and reported in `unknown_tokens`, `unknown_addresses`, and `warnings`.
    """
    reverse = session_map.reverse
    token_types = session_map.token_types

    # Build lowercase lookup for case-tolerant token restoration
    reverse_lower: Dict[str, str] = {k.lower(): k for k in reverse}
    reverse_asn = session_map.asn_reverse
    # Reverse /24 prefix map (fake_prefix -> real_prefix) for actionable warnings on AI-suggested hosts
    reverse_slash24: Dict[str, str] = {}
    # Reverse IPv6 /64 prefix map (fake_first4_hextets -> real_first4_hextets)
    reverse_v6_64: Dict[tuple, tuple] = {}
    for fake, real in reverse.items():
        if token_types.get(fake) == "ipv4":
            fp = ".".join(fake.split(".")[:3])
            rp = ".".join(real.split(".")[:3])
            reverse_slash24.setdefault(fp, rp)
        elif token_types.get(fake) == "ipv6":
            try:
                f_bytes = ipaddress.IPv6Address(fake).packed
                r_bytes = ipaddress.IPv6Address(real).packed
                fh = tuple(int.from_bytes(f_bytes[i : i + 2], "big") for i in range(0, 8, 2))
                rh = tuple(int.from_bytes(r_bytes[i : i + 2], "big") for i in range(0, 8, 2))
                reverse_v6_64.setdefault(fh, rh)
            except ipaddress.AddressValueError:
                pass

    warnings: List[str] = []
    unknown_tokens: List[str] = []
    unknown_addresses: List[str] = []
    case_mismatches: List[str] = []
    suggestions: List[Dict[str, str]] = []
    seen_unknown_tok: Set[str] = set()
    seen_unknown_addr: Set[str] = set()
    seen_case_warn: Set[str] = set()
    restored_values: List[str] = []
    seen_restored: Set[str] = set()
    restored_count = 0

    # Restored text is swapped for a private-use marker until the end. Otherwise a
    # real address inside a restored description could be mistaken for a fake one
    # and be translated a second time.
    stash: List[str] = []

    def _track_restored(val: str) -> str:
        if val and val not in seen_restored:
            seen_restored.add(val)
            restored_values.append(val)
        stash.append(val)
        return "\ue000" + "".join(chr(0xE010 + int(d)) for d in str(len(stash) - 1)) + "\ue001"

    out = re.sub("[\ue000-\ue01f]", "", text)

    # 1. Record presence of secret placeholders (never restored)
    secret_hits = set(m.group(0) for m in _SECRET_PH_RE.finditer(out))
    if secret_hits:
        warnings.append(
            f"Secret placeholder(s) were left untouched and never restored: {', '.join(sorted(secret_hits))}."
        )

    # 2. Restore <DESC_NNN> tokens (case-tolerant with warning)
    def _sub_desc(m: re.Match[str]) -> str:
        nonlocal restored_count
        tok = m.group(0)
        if not tok.startswith("<"):
            tok = f"<{tok}>"
        if tok in reverse:
            restored_count += 1
            return _track_restored(reverse[tok])
        low = tok.lower()
        if low in reverse_lower:
            canonical = reverse_lower[low]
            if tok not in seen_case_warn:
                seen_case_warn.add(tok)
                case_mismatches.append(tok)
                warnings.append(
                    f"Case change tolerated for token '{tok}' (matched '{canonical}')."
                )
            restored_count += 1
            return _track_restored(reverse[canonical])
        if tok not in seen_unknown_tok:
            seen_unknown_tok.add(tok)
            unknown_tokens.append(tok)
            warnings.append(f"Unknown description token left unchanged: '{tok}'.")
        return tok

    out = _DESC_TOKEN_RE.sub(_sub_desc, out)

    # 3. Restore named tokens (NODE_001, VRF_001, VLAN_001, etc.)
    def _sub_tok(m: re.Match[str]) -> str:
        nonlocal restored_count
        tok = m.group(1)
        if tok in reverse:
            restored_count += 1
            return _track_restored(reverse[tok])
        low = tok.lower()
        if low in reverse_lower:
            canonical = reverse_lower[low]
            if tok not in seen_case_warn:
                seen_case_warn.add(tok)
                case_mismatches.append(tok)
                warnings.append(
                    f"Case change tolerated for token '{tok}' (matched '{canonical}')."
                )
            restored_count += 1
            return _track_restored(reverse[canonical])
        if tok not in seen_unknown_tok:
            seen_unknown_tok.add(tok)
            unknown_tokens.append(tok)
            warnings.append(f"Unknown token left unchanged: '{tok}'.")
        return tok

    out = _TOKEN_RE.sub(_sub_tok, out)

    # 4. Restore ASNs in explicit contexts and community/RD/RT
    def _sub_asn(fake_asn: str) -> str:
        nonlocal restored_count
        if fake_asn in reverse_asn:
            restored_count += 1
            return _track_restored(reverse_asn[fake_asn])
        return fake_asn

    out = sub_asns(out, _sub_asn)
    stray = sorted({n for n in re.findall(r"(?<![\d.:])\d{5,10}(?![\d.])", out) if n in reverse_asn})
    if stray:
        warnings.append(
            f"Sanitized AS number(s) outside a recognised BGP context were left unchanged: {', '.join(stray)}."
        )

    # 5. Restore MAC addresses
    def _sub_mac(m: re.Match[str]) -> str:
        nonlocal restored_count
        raw = m.group(1)
        digits = re.sub(r"[:\-.]", "", raw).lower()
        fake = ":".join(digits[i : i + 2] for i in range(0, 12, 2))
        if fake not in reverse or token_types.get(fake) != "mac":
            return raw
        if raw != raw.lower() and raw not in seen_case_warn:
            seen_case_warn.add(raw)
            case_mismatches.append(raw)
            warnings.append(f"Case change tolerated for MAC '{raw}'.")
        restored_count += 1
        real = reverse[fake]
        if "." in raw:  # answer in the notation the AI used
            plain = real.replace(":", "")
            real = ".".join(plain[i : i + 4] for i in range(0, 12, 4))
        elif "-" in raw:
            real = real.replace(":", "-")
        return _track_restored(real)

    out = _MAC_RE.sub(_sub_mac, out)

    # 6. Restore IPv6 addresses (and flag unknown 2001:db8::/32)
    def _sub_ipv6(m: re.Match[str]) -> str:
        nonlocal restored_count
        raw = m.group(1)
        try:
            ip = ipaddress.IPv6Address(raw)
        except ipaddress.AddressValueError:
            return raw
        comp = ip.compressed
        if comp in reverse and token_types.get(comp) == "ipv6":
            restored_count += 1
            return _track_restored(reverse[comp])
        if ip in _DOC_V6 and comp not in seen_unknown_addr:
            seen_unknown_addr.add(comp)
            unknown_addresses.append(comp)
            f_bytes = ip.packed
            fh = tuple(int.from_bytes(f_bytes[i : i + 2], "big") for i in range(0, 8, 2))
            if fh in reverse_v6_64:
                rh = reverse_v6_64[fh]
                cand_bytes = b"".join(x.to_bytes(2, "big") for x in rh) + f_bytes[8:]
                candidate = ipaddress.IPv6Address(cand_bytes).compressed
                fake_p64 = ipaddress.IPv6Address(b"".join(x.to_bytes(2, "big") for x in fh) + b"\x00" * 8).compressed
                real_p64 = ipaddress.IPv6Address(b"".join(x.to_bytes(2, "big") for x in rh) + b"\x00" * 8).compressed
                suggestions.append({"unknown": raw, "candidate": candidate, "prefix_type": "ipv6_64"})
                warnings.append(
                    f"Unknown IPv6 host '{raw}' left unchanged (not in session map). "
                    f"Its sanitized /64 prefix '{fake_p64}/64' maps to '{real_p64}/64' "
                    f"— verify whether this refers to '{candidate}'."
                )
            else:
                warnings.append(f"Unknown IPv6 documentation address left unchanged: '{raw}'.")
        return raw

    out = _IPV6_RE.sub(_sub_ipv6, out)

    # 7. Restore IPv4 addresses (and flag unknown TEST-NET / benchmark addresses)
    def _sub_ipv4(m: re.Match[str]) -> str:
        nonlocal restored_count
        raw = m.group(1)
        if any(int(p) > 255 for p in raw.split(".")) or PRIVATE_BLOCK_RE.match(m.string, m.start()):
            return raw
        if raw in reverse and token_types.get(raw) == "ipv4":
            restored_count += 1
            return _track_restored(reverse[raw])
        try:
            ip = ipaddress.IPv4Address(raw)
        except ipaddress.AddressValueError:
            return raw
        if raw in session_map.kept_private:
            return raw  # a real address from the input, kept on request
        if _is_fake_ipv4_range(ip) and raw not in seen_unknown_addr:
            seen_unknown_addr.add(raw)
            unknown_addresses.append(raw)
            parts = raw.split(".")
            fake_prefix = ".".join(parts[:3])
            if fake_prefix in reverse_slash24:
                real_prefix = reverse_slash24[fake_prefix]
                candidate = f"{real_prefix}.{parts[3]}"
                suggestions.append({"unknown": raw, "candidate": candidate, "prefix_type": "ipv4_24"})
                warnings.append(
                    f"Unknown IPv4 host '{raw}' left unchanged (not in session map). "
                    f"Its sanitized /24 prefix '{fake_prefix}.0/24' maps to '{real_prefix}.0/24' "
                    f"— in Standard mode (last octet unchanged), verify whether this refers to '{candidate}'."
                )
            else:
                warnings.append(f"Unknown IPv4 address left unchanged (not in session map): '{raw}'.")
        return raw

    out = _IPV4_RE.sub(_sub_ipv4, out)

    out = re.sub(
        "\ue000([\ue010-\ue019]+)\ue001",
        lambda m: stash[int("".join(str(ord(c) - 0xE010) for c in m.group(1)))],
        out,
    )

    if include_disclaimer:
        out = f"{AI_ANSWER_DISCLAIMER}\n\n{out}"

    return RehydrationResult(
        text=out,
        disclaimer=AI_ANSWER_DISCLAIMER,
        warnings=warnings,
        unknown_tokens=unknown_tokens,
        unknown_addresses=unknown_addresses,
        case_mismatches=case_mismatches,
        suggestions=suggestions,
        restored_values=restored_values,
        restored_count=restored_count,
    )
