"""Local-only FastAPI backend for Network Data Sanitizer (MVP).

Security guarantees:
    - Listens on 127.0.0.1 only.
    - Rejects unexpected Host and Origin headers.
    - Zero telemetry, zero outbound network calls.
    - Session map and inputs stay strictly in memory; never written to disk or logs.
    - Endpoints: POST /sanitize, POST /rehydrate, GET/POST /audit, POST /wipe.
"""

from __future__ import annotations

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


def create_app() -> Any:
    """Create and configure the FastAPI application."""
    from fastapi import Body, FastAPI, HTTPException, Request
    from fastapi.responses import FileResponse, JSONResponse
    from fastapi.staticfiles import StaticFiles

    app = FastAPI(
        title="Network Data Sanitizer (MVP)",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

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
            "vendors": ["Cisco IOS/IOS-XE", "FortiGate", "Extreme EXOS"],
            "outbound_network_calls": False,
        }

    @app.middleware("http")
    async def validate_local_headers(request: Request, call_next: Any) -> Any:
        host = request.headers.get("host")
        origin = request.headers.get("origin")
        if not is_allowed_host(host):
            return JSONResponse(
                status_code=403,
                content={"detail": "Forbidden: unexpected Host header."},
            )
        if not is_allowed_origin(origin):
            return JSONResponse(
                status_code=403,
                content={"detail": "Forbidden: unexpected Origin header."},
            )
        return await call_next(request)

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
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    run_server()
