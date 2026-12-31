"""Offline command-line interface for Local Network Data Sanitizer (MVP).

Usage examples:
    python cli.py sanitize router1.cfg switch1.cfg --receipt audit.json
    python cli.py sanitize router1.cfg --no-mask-descriptions --sensitive-word ProjectX
    python cli.py sanitize router1.cfg --out-dir sanitized_out
    python cli.py sanitize router1.cfg --out-dir sanitized_out --override file_1:42
    python cli.py sanitize router1.cfg --out-dir for_tac --mode tac
    python cli.py sanitize lab1.cfg --out-dir sanitized_out --keep-private-ips

Security guarantees:
    - No sanitized text is printed or written until the leak check passes, or every
      flagged line has been reviewed and overridden with --override.
    - Never writes inputs or the session map to disk or logs.
    - Neutral labels (file_1, file_2, ...) are always used in the audit receipt.
    - Zero outbound network calls.

Exit codes: 0 = done, 1 = file error, 2 = blocked by the leak check (or bad arguments).
"""

from __future__ import annotations

import argparse
import codecs
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from sanitizer import MODES, WHOLE_FILE, SanitizationResult, build_audit_receipt, sanitize_bundle

# UTF-32 must come first: its little-endian mark starts with the UTF-16 one
_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def decode_input(data: bytes) -> str:
    """Decode a text file, including the UTF-16 files that PowerShell's `>` creates.

    A wrongly decoded file would not match any rule and could leak, so data that
    is not recognisable as text is rejected.
    """
    for bom, encoding in _BOMS:
        if data.startswith(bom):
            return data.decode(encoding, errors="replace")
    if b"\x00" in data:
        # UTF-16 without a byte-order mark: mostly-ASCII text has NULs on one side only
        even, odd = data[0::2].count(0), data[1::2].count(0)
        half = len(data) / 2
        if odd > 0.7 * half and even < 0.1 * half:
            return data.decode("utf-16-le", errors="replace")
        if even > 0.7 * half and odd < 0.1 * half:
            return data.decode("utf-16-be", errors="replace")
        raise ValueError("not a text file")
    for encoding in ("utf-8", "cp1252"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1")


def _read_inputs(paths: Sequence[str]) -> Tuple[List[Tuple[str, str]], List[str]]:
    """Return ([(neutral label, text)], [SHA-256 of the file as it is on disk])."""
    items: List[Tuple[str, str]] = []
    hashes: List[str] = []
    for idx, p in enumerate(paths, start=1):
        file_path = Path(p)
        if not file_path.is_file():
            raise FileNotFoundError(f"Input file not found: {file_path}")
        data = file_path.read_bytes()
        try:
            text = decode_input(data)
        except ValueError as exc:
            raise ValueError(f"Cannot read {file_path}: {exc}") from None
        items.append((f"file_{idx}", text))
        hashes.append(hashlib.sha256(data).hexdigest())
    return items, hashes


def _override_arg(value: str) -> Tuple[str, int]:
    m = re.fullmatch(r"(file_\d+):(\d+)", value.strip())
    if not m:
        raise argparse.ArgumentTypeError("expected FILE:LINE as shown in the findings, for example file_1:42")
    return m.group(1), int(m.group(2))


def _check_output_paths(args: argparse.Namespace) -> None:
    """Refuse to overwrite an input file."""
    inputs = {Path(p).resolve() for p in args.files}
    outputs: List[Path] = []
    if args.out_dir:
        outputs += [Path(args.out_dir) / f"file_{i}.txt" for i in range(1, len(args.files) + 1)]
    if args.receipt:
        outputs.append(Path(args.receipt))
    resolved = [p.resolve() for p in outputs]
    for path, full in zip(outputs, resolved):
        if full in inputs:
            raise ValueError(f"Refusing to overwrite an input file: {path}")
    if len(set(resolved)) != len(resolved):
        raise ValueError("The receipt and a sanitized file would use the same path.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="network-sanitizer",
        description="Deterministic, offline network data sanitizer (Standard and TAC modes).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    san = sub.add_parser("sanitize", help="Sanitize one or more config/log files.")
    san.add_argument("files", nargs="+", help="Paths to input files.")
    san.add_argument(
        "--mode",
        choices=MODES,
        default="standard",
        help="standard = hide secrets, addresses and names (for an AI). tac = remove only passwords, SNMP "
        "communities, keys and certificates; real addresses and names stay (for a vendor support case).",
    )
    san.add_argument(
        "--no-mask-descriptions",
        action="store_true",
        help="Keep descriptions, comments, banners, and SNMP location/contact unmasked.",
    )
    san.add_argument(
        "--keep-private-ips",
        action="store_true",
        help="Leave private IPv4 addresses (10.x, 172.16-31.x, 192.168.x) real. Public IPv4 and all IPv6 addresses "
        "are still replaced. Not needed with --mode tac, which keeps every address.",
    )
    san.add_argument(
        "--sensitive-word",
        action="append",
        default=[],
        dest="sensitive_words",
        help="Additional sensitive word to remove from every line (repeatable).",
    )
    san.add_argument(
        "--receipt",
        default=None,
        help="Optional path to write the JSON audit receipt (contains no real values or filenames).",
    )
    san.add_argument(
        "--out-dir",
        default=None,
        help="Optional directory to write sanitized outputs as file_1.txt, file_2.txt, ...",
    )
    san.add_argument(
        "--override",
        action="append",
        default=[],
        type=_override_arg,
        dest="overrides",
        metavar="FILE:LINE",
        help="Accept one flagged line after reviewing it, e.g. file_1:42 (repeatable, recorded in the receipt). "
        "file_1:0 accepts the risk of a file from an unsupported vendor.",
    )
    san.add_argument(
        "--include-ai-note",
        action="store_true",
        help="Prepend the note that explains the placeholders to stdout / output bundle.",
    )
    return parser


def _export(args: argparse.Namespace, result: SanitizationResult) -> None:
    """Write sanitized files, or print them to stdout."""
    if args.out_dir:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        for sf in result.files:
            content = f"{result.ai_note}\n\n{sf.content}" if args.include_ai_note else sf.content
            (out_dir / f"{sf.file_label}.txt").write_text(content, encoding="utf-8")
        return
    if args.include_ai_note:
        print(result.ai_note)
        print()
    for idx, sf in enumerate(result.files):
        if len(result.files) > 1:
            print(f"=== {sf.file_label} ({sf.vendor}) ===")
        print(sf.content)
        if idx < len(result.files) - 1:
            print()


def _run_sanitize(args: argparse.Namespace) -> int:
    _check_output_paths(args)
    inputs, hashes = _read_inputs(args.files)
    result = sanitize_bundle(
        inputs,
        mode=args.mode,
        mask_descriptions=not args.no_mask_descriptions,
        keep_private_ips=args.keep_private_ips,
        sensitive_words=args.sensitive_words,
    )
    try:
        # The receipt must identify the file on disk, not its decoded text
        for sf, digest in zip(result.files, hashes):
            sf.sha256 = digest

        if result.mode == "tac":
            print("NOTE: TAC mode. Real IP addresses, hostnames and names are still in the output.", file=sys.stderr)
        elif result.private_ipv4_kept:
            print("NOTE: Real private IPv4 addresses are still in the output.", file=sys.stderr)

        # Warnings never contain secrets
        for warning in result.warnings:
            print(f"WARNING: {warning}", file=sys.stderr)

        accepted: Set[Tuple[str, int]] = set(args.overrides)
        findings = result.leak_check.findings
        flagged = {(f.file_label, f.line_number) for f in findings}
        for label, line in sorted(accepted - flagged):
            print(f"WARNING: --override {label}:{line} ignored; that line is not flagged.", file=sys.stderr)
        used: List[Dict[str, Any]] = [
            {"file_label": f.file_label, "line_number": f.line_number, "finding_type": f.finding_type}
            for f in findings
            if (f.file_label, f.line_number) in accepted
        ]
        pending = [f for f in findings if (f.file_label, f.line_number) not in accepted]

        # The receipt holds no real values, so it is written even when export is blocked
        if args.receipt:
            receipt = build_audit_receipt(result, overrides=used)
            Path(args.receipt).write_text(json.dumps(receipt, indent=2), encoding="utf-8")

        if pending:
            print(
                f"LEAK CHECK FAILED: {len(pending)} finding(s) require human review. No sanitized text was exported.",
                file=sys.stderr,
            )
            for finding in pending:
                place = f"{finding.file_label}:{finding.line_number}" + (" (whole file)" if finding.line_number == WHOLE_FILE else "")
                print(
                    f"  - {place} [{finding.finding_type}] {finding.detail}",
                    file=sys.stderr,
                )
            print(
                "Check these line numbers in the original files. Fix the input or use --sensitive-word, "
                "or accept a reviewed line with --override FILE:LINE. Line 0 stands for the whole file: "
                "accept it only after you have read all of the output that the web page shows.",
                file=sys.stderr,
            )
            return 2

        if used:
            print(f"WARNING: exported with {len(used)} overridden finding(s).", file=sys.stderr)
        _export(args, result)
        return 0
    finally:
        # Hard-wipe the session map before exiting (CLI is stateless across runs)
        result.session_map.hard_wipe()


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    # A redirected Windows console defaults to a legacy code page that cannot hold all text
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        return _run_sanitize(args)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
