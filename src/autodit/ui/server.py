"""High-performance, localhost-guarded FastAPI server for the AutoDIT UI."""

from __future__ import annotations

import re
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import anyio.to_thread
import requests
import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

import autodit.scanner.checks  # noqa: F401 - ensure CheckRegistry is populated
from autodit import __version__
from autodit.models import RoleContext, ScanConfig
from autodit.reporting.html_renderer import render_html
from autodit.reporting.pdf_renderer import render_pdf
from autodit.reporting.prioritizer import prioritize_findings
from autodit.reporting.renderers import (
    render_json,
    render_markdown,
    render_sarif,
    summarize_findings,
)
from autodit.scanner.base_check import CheckRegistry
from autodit.scanner.engine import execute_scan
from autodit.scanner.http_client import is_local_or_private_target, validate_target_url
from autodit.scanner.roles import PRIVILEGE_RANK
from autodit.ui.schemas import (
    MAX_SPEC_BYTES,
    InspectSpecRequest,
    ScanRequest,
    StoredReport,
    extract_spec_metadata,
    find_demo_spec,
    parse_spec_content,
    serialize_endpoint,
    serialize_finding,
)

_DEFAULT_PROBE_TARGETS = (
    "http://127.0.0.1:5050",
    "http://127.0.0.1:5000",
    "http://127.0.0.1:8000",
    "http://127.0.0.1:8080",
    "http://127.0.0.1:3000",
)
_HTML_TITLE_RE = re.compile(r"<title[^>]*>([^<]+)</title>", re.IGNORECASE)


def _probe_target(
    session: requests.Session, base_url: str, timeout: float = 0.2
) -> dict[str, Any] | None:
    """Probe a loopback target for advertised OpenAPI metadata or a root service name.

    Returns ``None`` when the target is unreachable. When the target advertises an
    OpenAPI document at ``/openapi.json`` the response also includes its title and
    path list so the console can warn about a spec/target mismatch before scanning.
    """
    clean_base = base_url.rstrip("/")
    advertised_title: str | None = None
    advertised_paths: list[str] = []
    try:
        spec_resp = session.get(f"{clean_base}/openapi.json", timeout=timeout)
        if spec_resp.status_code == 200:
            payload = spec_resp.json()
            if isinstance(payload, dict):
                info = payload.get("info")
                if isinstance(info, dict) and isinstance(info.get("title"), str):
                    title = info["title"].strip()
                    if title:
                        advertised_title = title
                paths = payload.get("paths")
                if isinstance(paths, dict):
                    advertised_paths = sorted(str(path) for path in paths)[:200]
    except (requests.RequestException, ValueError):
        pass

    name = advertised_title
    if not name:
        try:
            root_resp = session.get(f"{clean_base}/", timeout=timeout)
        except requests.RequestException:
            return None

        name = ""
        try:
            body = root_resp.json()
            if isinstance(body, dict):
                for key in ("title", "name", "service", "app", "message"):
                    val = body.get(key)
                    if isinstance(val, str) and val.strip():
                        name = val.strip()[:48]
                        break
        except ValueError:
            match = _HTML_TITLE_RE.search(root_resp.text[:1024])
            if match:
                name = match.group(1).strip()[:48]

    return {
        "name": name,
        "advertised_title": advertised_title,
        "advertised_paths": advertised_paths,
    }


def probe_local_targets(extra_target: str | None = None) -> list[dict[str, Any]]:
    """Probe common local loopback ports (and optional extra local target) for live APIs."""
    candidates: list[str] = list(_DEFAULT_PROBE_TARGETS)
    if extra_target:
        cleaned = extra_target.strip().rstrip("/")
        if cleaned and cleaned not in candidates:
            candidates.insert(0, cleaned)

    results: list[dict[str, Any]] = []
    with requests.Session() as session:
        session.trust_env = False
        for url in candidates:
            info = _probe_target(session, url)
            if info is not None:
                results.append({"url": url, "live": True, **info})
    return results


_MAX_CACHED_SCANS = 8
_ALLOWED_UI_HOSTS = {"127.0.0.1", "localhost", "::1"}
_WILDCARD_UI_HOSTS = {"0.0.0.0"}


def _load_static_assets() -> dict[str, tuple[bytes, str]]:
    static_root = resources.files("autodit.ui").joinpath("static")
    return {
        "index.html": (static_root.joinpath("index.html").read_bytes(), "text/html; charset=utf-8"),
        "styles.css": (static_root.joinpath("styles.css").read_bytes(), "text/css; charset=utf-8"),
        "app.js": (
            static_root.joinpath("app.js").read_bytes(),
            "application/javascript; charset=utf-8",
        ),
        "theme-init.js": (
            static_root.joinpath("theme-init.js").read_bytes(),
            "application/javascript; charset=utf-8",
        ),
    }


def create_ui_app(allow_remote_hosts: bool = False) -> FastAPI:
    """Create the FastAPI application for AutoDIT's local security console.

    ``allow_remote_hosts`` is only set when the operator explicitly opted into
    binding the wildcard address (``--host 0.0.0.0``). In that mode the Host
    guard cannot enumerate LAN addresses, so origin checks fall back to a
    same-origin comparison against the received Host header.
    """
    app = FastAPI(
        title="AutoDIT Console",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    assets = _load_static_assets()
    cache_lock = threading.Lock()
    scan_cache: OrderedDict[str, StoredReport] = OrderedDict()

    @app.middleware("http")
    async def _local_security_guard(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        host_header = (request.headers.get("host") or "").split(":")[0].strip("[]").lower()
        if (
            not allow_remote_hosts
            and host_header
            and host_header not in _ALLOWED_UI_HOSTS
            and host_header != "testserver"
        ):
            return JSONResponse(status_code=403, content={"detail": "Forbidden Host header."})

        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = request.headers.get("origin")
            if origin:
                origin_host = (urlparse(origin).hostname or "").lower()
                if allow_remote_hosts:
                    if not host_header or origin_host != host_header:
                        return JSONResponse(
                            status_code=403,
                            content={"detail": "Cross-origin requests are blocked."},
                        )
                elif origin_host not in _ALLOWED_UI_HOSTS:
                    return JSONResponse(
                        status_code=403, content={"detail": "Cross-origin requests are blocked."}
                    )
            content_len = request.headers.get("content-length")
            if content_len and content_len.isdigit() and int(content_len) > MAX_SPEC_BYTES + 65536:
                return JSONResponse(
                    status_code=413, content={"detail": "Request payload too large."}
                )

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'",
        )
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.get("/", response_class=HTMLResponse)
    def get_index() -> Response:
        body, media_type = assets["index.html"]
        return Response(content=body, media_type=media_type)

    @app.get("/static/{asset_name}")
    def get_static(asset_name: str) -> Response:
        if asset_name not in assets or asset_name == "index.html":
            raise HTTPException(status_code=404, detail="Asset not found.")
        body, media_type = assets[asset_name]
        return Response(content=body, media_type=media_type, headers={"Cache-Control": "no-cache"})

    @app.get("/api/meta")
    def get_meta() -> dict[str, Any]:
        checks = [
            {"check_id": cls.check_id, "name": cls.name, "description": cls.description}
            for cls in CheckRegistry.get_all()
        ]
        return {
            "version": __version__,
            "checks": checks,
            "privileges": [p for p in PRIVILEGE_RANK if p != "anonymous"],
            "has_demo_preset": find_demo_spec() is not None,
            "default_target": "http://127.0.0.1:5050",
        }

    @app.get("/api/targets/probe")
    async def probe_targets(target: str | None = Query(default=None)) -> dict[str, Any]:
        if target is not None and target.strip():
            try:
                validate_target_url(target)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            if not is_local_or_private_target(target):
                raise HTTPException(
                    status_code=400,
                    detail="Target probe is restricted to localhost and private network addresses.",
                )
        discovered = await anyio.to_thread.run_sync(probe_local_targets, target)
        return {"targets": discovered}

    @app.get("/api/presets/vuln-api")
    def get_vuln_api_preset() -> dict[str, Any]:
        demo_path = find_demo_spec()
        if demo_path is None:
            raise HTTPException(status_code=404, detail="Bundled vuln_api/openapi.yaml not found.")
        content = demo_path.read_text(encoding="utf-8")
        api_title, servers = extract_spec_metadata(content)
        return {
            "spec_filename": "vuln_api/openapi.yaml",
            "spec_content": content,
            "target_url": "http://127.0.0.1:5050",
            "api_title": api_title,
            "servers": servers,
        }

    @app.post("/api/inspect-spec")
    async def inspect_spec(payload: InspectSpecRequest) -> dict[str, Any]:
        t0 = time.perf_counter()
        endpoints = await anyio.to_thread.run_sync(
            parse_spec_content, payload.spec_content, payload.spec_filename
        )
        api_title, servers = extract_spec_metadata(payload.spec_content)
        return {
            "parse_ms": round((time.perf_counter() - t0) * 1000, 2),
            "api_title": api_title,
            "servers": servers,
            "endpoints": [serialize_endpoint(ep) for ep in endpoints],
        }

    @app.post("/api/scan")
    async def run_ui_scan(payload: ScanRequest) -> dict[str, Any]:
        try:
            validate_target_url(payload.target_url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if not payload.allow_remote and not is_local_or_private_target(payload.target_url):
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Target '{payload.target_url}' is external. "
                    "Enable 'Allow Remote Target' explicitly to scan non-local hosts."
                ),
            )

        t_total = time.perf_counter()
        t_parse = time.perf_counter()
        endpoints = await anyio.to_thread.run_sync(
            parse_spec_content, payload.spec_content, payload.spec_filename
        )
        parse_ms = (time.perf_counter() - t_parse) * 1000

        if payload.selected_endpoints is not None:
            allowed_keys = set(payload.selected_endpoints)
            endpoints = [ep for ep in endpoints if f"{ep.method} {ep.path}" in allowed_keys]

        roles: list[RoleContext] = []
        for role in payload.roles:
            priv = role.privilege.lower()
            if priv not in PRIVILEGE_RANK:
                raise HTTPException(
                    status_code=400, detail=f"Invalid privilege '{role.privilege}'."
                )
            roles.append(
                RoleContext(
                    name=role.name.strip(),
                    token=role.token or None,
                    headers=role.headers,
                    privilege=priv,
                )
            )

        enabled_checks = (
            frozenset(payload.enabled_checks) if payload.enabled_checks is not None else None
        )
        config = ScanConfig(
            target_url=payload.target_url,
            spec_path=Path(payload.spec_filename),
            allow_remote=payload.allow_remote,
            allow_state_changing=payload.allow_state_changing,
            rate_limit_burst=payload.rate_burst,
            timeout=payload.timeout,
            roles=roles,
            enabled_checks=enabled_checks,
        )

        t_scan = time.perf_counter()
        scan_result = await anyio.to_thread.run_sync(execute_scan, endpoints, config)
        scan_ms = (time.perf_counter() - t_scan) * 1000

        t_prio = time.perf_counter()
        findings = prioritize_findings(scan_result.findings)
        prioritize_ms = (time.perf_counter() - t_prio) * 1000
        total_ms = (time.perf_counter() - t_total) * 1000

        scan_id = secrets.token_hex(12)
        stored = StoredReport(
            findings=findings,
            errors=scan_result.errors,
            scan_status=scan_result.status,
            include_timestamp=payload.include_timestamp,
            target_url=payload.target_url,
            spec_filename=payload.spec_filename,
        )
        with cache_lock:
            scan_cache[scan_id] = stored
            while len(scan_cache) > _MAX_CACHED_SCANS:
                scan_cache.popitem(last=False)

        api_title, servers = extract_spec_metadata(payload.spec_content)

        return {
            "scan_id": scan_id,
            "api_title": api_title,
            "servers": servers,
            "summary": {
                "status": scan_result.status,
                "total": len(findings),
                "by_severity": summarize_findings(findings),
                "error_count": len(scan_result.errors),
                "endpoints_audited": len(endpoints),
            },
            "telemetry": {
                "parse_ms": round(parse_ms, 2),
                "scan_ms": round(scan_ms, 2),
                "prioritize_ms": round(prioritize_ms, 2),
                "total_ms": round(total_ms, 2),
                "checks_attempted": scan_result.checks_attempted,
                "checks_succeeded": scan_result.checks_succeeded,
                "requests_sent": scan_result.requests_sent,
            },
            "endpoints": [serialize_endpoint(ep) for ep in endpoints],
            "findings": [serialize_finding(f) for f in findings],
            "warnings": scan_result.warnings,
            "errors": [
                {"endpoint": err.endpoint, "check_id": err.check_id, "message": err.message}
                for err in scan_result.errors
            ],
        }

    @app.get("/api/export/{scan_id}")
    def export_report(
        scan_id: str,
        fmt: str = Query(default="pdf", pattern="^(pdf|markdown|md|json|sarif|html)$"),
    ) -> Response:
        with cache_lock:
            stored = scan_cache.get(scan_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="Scan report not found or expired.")

        normalized = "markdown" if fmt == "md" else fmt.lower()
        if normalized == "pdf":
            return Response(
                content=render_pdf(
                    stored.findings,
                    errors=stored.errors,
                    scan_status=stored.scan_status,
                    include_timestamp=stored.include_timestamp,
                    target_url=stored.target_url,
                    spec_path=stored.spec_filename,
                ),
                media_type="application/pdf",
                headers={"Content-Disposition": 'attachment; filename="autodit-report.pdf"'},
            )
        if normalized == "html":
            return Response(
                content=render_html(
                    stored.findings,
                    errors=stored.errors,
                    scan_status=stored.scan_status,
                    include_timestamp=stored.include_timestamp,
                    target_url=stored.target_url,
                    spec_path=stored.spec_filename,
                ).encode("utf-8"),
                media_type="text/html; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="autodit-report.html"'},
            )
        if normalized == "json":
            return Response(
                content=render_json(
                    stored.findings,
                    errors=stored.errors,
                    scan_status=stored.scan_status,
                    include_timestamp=stored.include_timestamp,
                ).encode("utf-8"),
                media_type="application/json; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="autodit-report.json"'},
            )
        if normalized == "sarif":
            return Response(
                content=render_sarif(
                    stored.findings,
                    errors=stored.errors,
                    scan_status=stored.scan_status,
                    include_timestamp=stored.include_timestamp,
                    spec_path=stored.spec_filename,
                ).encode("utf-8"),
                media_type="application/sarif+json; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="autodit-report.sarif"'},
            )

        return Response(
            content=render_markdown(
                stored.findings,
                errors=stored.errors,
                scan_status=stored.scan_status,
                include_timestamp=stored.include_timestamp,
            ).encode("utf-8"),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="autodit-report.md"'},
        )

    return app


def serve_ui(host: str = "127.0.0.1", port: int = 8080) -> None:
    """Run the FastAPI UI server bound to localhost, or 0.0.0.0 when explicitly opted in."""
    allow_remote_hosts = host in _WILDCARD_UI_HOSTS
    if not allow_remote_hosts and host not in _ALLOWED_UI_HOSTS:
        raise ValueError(
            f"Refusing to bind AutoDIT UI to non-local host '{host}'. "
            "Use 127.0.0.1, localhost, or 0.0.0.0 (with --host, exposes the console on your network)."
        )
    uvicorn.run(
        create_ui_app(allow_remote_hosts=allow_remote_hosts),
        host=host,
        port=port,
        log_level="warning",
    )
