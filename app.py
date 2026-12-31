"""Local-only FastAPI backend for Network Data Sanitizer (MVP).

Security guarantees:
    - Listens on 127.0.0.1 only.
    - Rejects unexpected Host and Origin headers.
    - Optional access key, new at each start, for computers that several people use.
      It is paused: see REQUIRE_ACCESS_KEY.
    - Zero telemetry, zero outbound network calls.
    - Session map and inputs stay strictly in memory; never written to disk or logs.
    - Endpoints: POST /sanitize, POST /rehydrate, GET/POST /audit, POST /wipe.
"""

from __future__ import annotations

import hmac
import json
import secrets
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

_BASE_DIR = Path(__file__).resolve().parent
_TEMPLATES_DIR = _BASE_DIR / "templates"
_STATIC_DIR = _BASE_DIR / "static"

from rehydrate import rehydrate_text
from sanitizer import (
    TOOL_VERSION,
    LeakFinding,
    SanitizationResult,
    SessionMap,
    build_audit_receipt,
    sanitize_bundle,
)

# Allowed local hosts for strict Host / Origin header validation
ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost"})


def _extract_hostname(header_value: str) -> str:
    """Extract lowercase hostname without port from a Host or Origin header."""
    val = header_value.strip().lower()
    if not val:
        return ""
    if "://" in val:
        parsed = urlparse(val)
        return (parsed.hostname or "").lower()
    # Host header (may include :port, or IPv6 [::1]:port)
    if val.startswith("["):
        end = val.find("]")
        return val[1:end] if end != -1 else val
    return val.split(":", 1)[0]


def is_allowed_host(host_header: Optional[str]) -> bool:
    if not host_header:
        return False
    return _extract_hostname(host_header) in ALLOWED_HOSTS


def is_allowed_origin(origin_header: Optional[str]) -> bool:
    # Missing Origin is allowed for direct local API/CLI clients
    if not origin_header:
        return True
    return _extract_hostname(origin_header) in ALLOWED_HOSTS


# Paused. While it is off, anyone signed in to this computer can use the running app.
# Set it to True to need a link with a new key at each start.
REQUIRE_ACCESS_KEY = False

# The page itself holds no data, so it loads without the key and can explain what is missing
ACCESS_KEY_HEADER = "x-access-key"
_OPEN_PATHS = ("/", "/static/")


def new_access_key() -> str:
    return secrets.token_urlsafe(32)


def page_address(access_key: str, port: int = 8000) -> str:
    """The key sits after "#", a part of the address that browsers never send to a server."""
    address = f"http://127.0.0.1:{port}/"
    return f"{address}#key={access_key}" if access_key else address


def needs_access_key(path: str) -> bool:
    return not (path == _OPEN_PATHS[0] or path.startswith(_OPEN_PATHS[1]))


def is_valid_access_key(given: Optional[str], expected: str) -> bool:
    if not given or not expected:
        return False
    return hmac.compare_digest(given.encode("utf-8", "surrogatepass"), expected.encode("utf-8"))


class LocalGuard:
    """ASGI layer in front of every route: Host, Origin, then the access key (an empty key turns that check off)."""

    def __init__(self, app: Any, access_key: str) -> None:
        self.app = app
        self.access_key = access_key

    def refusal(self, path: str, headers: Dict[str, str]) -> Optional[str]:
        if not is_allowed_host(headers.get("host")):
            return "Forbidden: unexpected Host header."
        if not is_allowed_origin(headers.get("origin")):
            return "Forbidden: unexpected Origin header."
        if self.access_key and needs_access_key(path) and not is_valid_access_key(headers.get(ACCESS_KEY_HEADER), self.access_key):
            return "Access key missing or out of date. Open the link shown in the app's window."
        return None

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":
            return  # nothing here uses WebSockets
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or ()}
        reason = self.refusal(scope.get("path", ""), headers)
        if reason is None:
            await self.app(scope, receive, send)
            return
        body = json.dumps({"detail": reason}).encode("utf-8")
        await send({"type": "http.response.start", "status": 403, "headers": [
            (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode("ascii"))]})
        await send({"type": "http.response.body", "body": body})


def group_flagged_lines(findings: List[LeakFinding]) -> List[Dict[str, Any]]:
    """One entry per flagged line, so each line is reviewed and overridden once.

    Holds positions and reasons only, never the text of the line.
    """
    grouped: Dict[Tuple[str, int], List[LeakFinding]] = {}
    for finding in findings:
        grouped.setdefault((finding.file_label, finding.line_number), []).append(finding)
    return [
        {
            "file_label": label,
            "line_number": line,
            "finding_types": sorted({x.finding_type for x in items}),
            "details": sorted({x.detail for x in items}),
        }
        for (label, line), items in grouped.items()
    ]


class LocalSessionStore:
    """In-memory single-session state. Never persisted to disk or logs."""

    def __init__(self) -> None:
        self.session_map: Optional[SessionMap] = None
        self.last_result: Optional[SanitizationResult] = None
        self.overrides: List[Dict[str, Any]] = []

    def sanitize(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        raw_files = payload.get("files") or []
        if not isinstance(raw_files, list) or not raw_files:
            raise ValueError("Request must include a non-empty 'files' list.")

        # Always assign neutral labels (file_1, file_2, ...) regardless of input names
        inputs: List[Tuple[str, str]] = []
        for idx, item in enumerate(raw_files, start=1):
            if not isinstance(item, dict) or "content" not in item:
                raise ValueError("Each item in 'files' must be an object with a 'content' string.")
            inputs.append((f"file_{idx}", str(item["content"])))

        mask_descriptions = bool(payload.get("mask_descriptions", True))
        sensitive_words = payload.get("sensitive_words") or []
        if not isinstance(sensitive_words, list):
            raise ValueError("'sensitive_words' must be a list of strings.")

        result = sanitize_bundle(
            inputs,
            mode=str(payload.get("mode", "standard")),
            mask_descriptions=mask_descriptions,
            keep_private_ips=payload.get("keep_private_ips") is True,  # anything unclear means: replace them
            sensitive_words=[str(w) for w in sensitive_words],
        )
        self.overrides = []  # they belonged to the previous run
        self.session_map = result.session_map
        self.last_result = result

        return {
            "files": [
                {
                    "file_label": sf.file_label,
                    "vendor": sf.vendor,
                    "sha256": sf.sha256,
                    "content": sf.content,
                    # Original line number of each output line (removed blocks leave gaps)
                    "line_numbers": sf.line_numbers,
                    "warnings": sf.warnings,
                }
                for sf in result.files
            ],
            "mode": result.mode,
            "private_ipv4_kept": result.private_ipv4_kept,
            "ai_note": result.ai_note,
            "warnings": result.warnings,
            "leak_check": {
                "passed": result.leak_check.passed,
                "finding_count": len(result.leak_check.findings),
                "findings": [asdict(f) for f in result.leak_check.findings],
                "flagged_lines": group_flagged_lines(result.leak_check.findings),
            },
            # On-screen only (never written to receipt or bundle; original=None for secrets)
            "change_summary": [asdict(ch) for ch in result.changes],
            "unchanged": [asdict(u) for u in result.unchanged],
        }

    def rehydrate(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        if self.session_map is None:
            raise RuntimeError("No active session map. Run /sanitize first.")
        if self.last_result is not None and self.last_result.mode == "tac":
            raise RuntimeError("Nothing to restore: TAC mode keeps the real names and addresses.")
        text = str(payload.get("text", ""))
        include_disclaimer = bool(payload.get("include_disclaimer", True))
        reh = rehydrate_text(
            text,
            self.session_map,
            include_disclaimer=include_disclaimer,
        )
        return {
            "text": reh.text,
            "disclaimer": reh.disclaimer,
            "warnings": reh.warnings,
            "unknown_tokens": reh.unknown_tokens,
            "unknown_addresses": reh.unknown_addresses,
            "case_mismatches": reh.case_mismatches,
            "suggestions": reh.suggestions,
            "restored_values": reh.restored_values,
            "restored_count": reh.restored_count,
        }

    def audit(self, overrides: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        if self.last_result is None:
            raise RuntimeError("No sanitization result available. Run /sanitize first.")
        if overrides is not None:
            self.overrides = overrides
        return build_audit_receipt(self.last_result, overrides=self.overrides)

    def wipe(self) -> Dict[str, Any]:
        if self.session_map is not None:
            self.session_map.hard_wipe()
        self.session_map = None
        self.last_result = None
        self.overrides = []
        return {"wiped": True}


store = LocalSessionStore()


def create_app(access_key: Optional[str] = None) -> Any:
    """Create and configure the FastAPI application.

    A given key is always checked. Without one, REQUIRE_ACCESS_KEY decides if a new key is made.
    """
    from fastapi import Body, FastAPI, HTTPException
    from fastapi.responses import FileResponse
    from fastapi.staticfiles import StaticFiles

    app = FastAPI(
        title="Network Data Sanitizer (MVP)",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.access_key = access_key or (new_access_key() if REQUIRE_ACCESS_KEY else "")
    app.add_middleware(LocalGuard, access_key=app.state.access_key)

    if _STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    @app.get("/")
    async def index_endpoint() -> FileResponse:
        return FileResponse(_TEMPLATES_DIR / "index.html", media_type="text/html")

    @app.get("/info")
    async def info_endpoint() -> Dict[str, Any]:
        return {
            "tool_version": TOOL_VERSION,
            "mode": "Standard",
            "vendors": ["Cisco IOS/IOS-XE", "Cisco NX-OS", "Cisco ASA", "Cisco FTD", "FortiGate", "Extreme EXOS"],
            "outbound_network_calls": False,
        }

    @app.post("/sanitize")
    async def sanitize_endpoint(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
        try:
            return store.sanitize(payload)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/rehydrate")
    async def rehydrate_endpoint(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
        try:
            return store.rehydrate(payload)
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/audit")
    async def audit_get_endpoint() -> Dict[str, Any]:
        try:
            return store.audit()
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/audit")
    async def audit_post_endpoint(payload: Dict[str, Any] = Body(default={})) -> Dict[str, Any]:
        overrides = payload.get("overrides") if isinstance(payload, dict) else None
        if overrides is not None and not isinstance(overrides, list):
            raise HTTPException(status_code=400, detail="'overrides' must be a list.")
        try:
            return store.audit(overrides=overrides)
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/wipe")
    async def wipe_endpoint() -> Dict[str, Any]:
        return store.wipe()

    return app


def run_server(port: int = 8000) -> None:
    """Run the FastAPI server bound strictly to 127.0.0.1."""
    import uvicorn

    app = create_app()
    print("Open this link in your browser. It works until you stop the app:")
    print(f"\n    {page_address(app.state.access_key, port)}\n", flush=True)
    if app.state.access_key:
        print("Do not share the link.")
    print("Press Ctrl+C here to stop.", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    run_server()
