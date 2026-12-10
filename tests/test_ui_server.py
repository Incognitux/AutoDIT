"""Live FastAPI + Uvicorn tests for the local UI server, security guards, and exports."""

import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
import requests
import uvicorn

from autodit.ui.server import create_ui_app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture
def ui_base_url() -> Iterator[str]:
    """Run the FastAPI UI app on an ephemeral loopback port."""
    port = _find_free_port()
    config = uvicorn.Config(create_ui_app(), host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    session = requests.Session()
    session.trust_env = False
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            if session.get(f"{base_url}/api/meta", timeout=0.5).status_code == 200:
                break
        except requests.RequestException:
            time.sleep(0.05)
    else:
        server.should_exit = True
        thread.join(timeout=2.0)
        raise RuntimeError("UI test server failed to become ready within 5s")

    try:
        yield base_url
    finally:
        session.close()
        server.should_exit = True
        thread.join(timeout=5.0)


def _session() -> requests.Session:
    sess = requests.Session()
    sess.trust_env = False
    return sess


def test_ui_serves_dark_console_assets_and_metadata(ui_base_url: str) -> None:
    with _session() as client:
        index_resp = client.get(f"{ui_base_url}/", timeout=2.0)
        assert index_resp.status_code == 200
        assert "AutoDIT" in index_resp.text
        assert index_resp.headers["x-content-type-options"] == "nosniff"
        assert index_resp.headers["x-frame-options"] == "DENY"
        assert "default-src 'self'" in index_resp.headers["content-security-policy"]

        css_resp = client.get(f"{ui_base_url}/static/styles.css", timeout=2.0)
        assert css_resp.status_code == 200
        assert "--bg: #0a0c10" in css_resp.text
        assert ".scan-progress-bar" in css_resp.text
        assert ".scan-overlay-pill" in css_resp.text

        js_resp = client.get(f"{ui_base_url}/static/app.js", timeout=2.0)
        assert js_resp.status_code == 200
        assert "/api/scan" in js_resp.text
        assert "startScanFeedback" in js_resp.text
        assert "stopScanFeedback" in js_resp.text
        assert 'id="scan-progress"' in index_resp.text
        assert 'id="scan-overlay"' in index_resp.text

        assert client.get(f"{ui_base_url}/static/index.html", timeout=2.0).status_code == 404

        meta_resp = client.get(f"{ui_base_url}/api/meta", timeout=2.0)
        assert meta_resp.headers["cache-control"] == "no-store"
        meta = meta_resp.json()
        check_ids = {c["check_id"] for c in meta["checks"]}
        assert {
            "AUTH-001",
            "CORS-001",
            "DATA-001",
            "HEADERS-001",
            "INPUT-001",
            "RATE-001",
        } <= check_ids

        preset = client.get(f"{ui_base_url}/api/presets/vuln-api", timeout=2.0)
        assert preset.status_code == 200
        assert "/api/v1/users/{user_id}" in preset.json()["spec_content"]


def test_ui_security_guards_csrf_host_size_and_remote_target(ui_base_url: str) -> None:
    with _session() as client:
        bad_host = client.get(
            f"{ui_base_url}/api/meta",
            headers={"Host": "evil.example:8080"},
            timeout=2.0,
        )
        assert bad_host.status_code == 403

        csrf = client.post(
            f"{ui_base_url}/api/inspect-spec",
            json={"spec_content": "openapi: 3.0.3", "spec_filename": "a.yaml"},
            headers={"Origin": "https://attacker.example"},
            timeout=2.0,
        )
        assert csrf.status_code == 403

        oversized = client.post(
            f"{ui_base_url}/api/inspect-spec",
            json={"spec_content": "x" * (2 * 1024 * 1024 + 10), "spec_filename": "big.yaml"},
            timeout=5.0,
        )
        assert oversized.status_code == 413

        remote_blocked = client.post(
            f"{ui_base_url}/api/scan",
            json={
                "spec_content": "openapi: 3.0.3\ninfo:\n  title: T\n  version: '1'\npaths: {}\n",
                "spec_filename": "t.yaml",
                "target_url": "https://example.com",
                "allow_remote": False,
            },
            timeout=2.0,
        )
        assert remote_blocked.status_code == 400
        assert "Allow Remote Target" in remote_blocked.json()["detail"]


def test_ui_live_scan_high_control_filtering_and_multiformat_exports(
    ui_base_url: str,
    vuln_api_url: str,
    sample_spec_path: Path,
) -> None:
    spec_text = sample_spec_path.read_text(encoding="utf-8")

    with _session() as client:
        inspect_resp = client.post(
            f"{ui_base_url}/api/inspect-spec",
            json={"spec_content": spec_text, "spec_filename": "vuln_api/openapi.yaml"},
            timeout=5.0,
        )
        assert inspect_resp.status_code == 200
        assert len(inspect_resp.json()["endpoints"]) == 7

        # High-control scan: single endpoint + single check + masked role token
        filtered_resp = client.post(
            f"{ui_base_url}/api/scan",
            json={
                "spec_content": spec_text,
                "spec_filename": "vuln_api/openapi.yaml",
                "target_url": vuln_api_url,
                "enabled_checks": ["DATA-001"],
                "selected_endpoints": ["GET /api/v1/users/{user_id}"],
                "roles": [{"name": "user", "privilege": "user", "token": "super-secret-ui-token"}],
            },
            timeout=5.0,
        )
        assert filtered_resp.status_code == 200
        filtered = filtered_resp.json()
        assert filtered["summary"]["total"] == 1
        assert filtered["summary"]["endpoints_audited"] == 1
        assert filtered["findings"][0]["check_id"] == "DATA-001"
        assert "super-secret-ui-token" not in filtered_resp.text

        # Full scan + all 5 downloadable report formats
        full_resp = client.post(
            f"{ui_base_url}/api/scan",
            json={
                "spec_content": spec_text,
                "spec_filename": "vuln_api/openapi.yaml",
                "target_url": vuln_api_url,
                "allow_state_changing": True,
                "rate_burst": 15,
            },
            timeout=10.0,
        )
        assert full_resp.status_code == 200
        full = full_resp.json()
        assert full["summary"]["total"] == 7
        assert "total_ms" in full["telemetry"]
        scan_id = full["scan_id"]

        pdf_dl = client.get(f"{ui_base_url}/api/export/{scan_id}?fmt=pdf", timeout=5.0)
        assert pdf_dl.status_code == 200
        assert pdf_dl.headers["content-type"] == "application/pdf"
        assert "autodit-report.pdf" in pdf_dl.headers["content-disposition"]
        assert pdf_dl.content.startswith(b"%PDF-1.4\n")

        md_dl = client.get(f"{ui_base_url}/api/export/{scan_id}?fmt=markdown", timeout=5.0)
        assert md_dl.status_code == 200
        assert "# AutoDIT Security Audit Report" in md_dl.text

        json_dl = client.get(f"{ui_base_url}/api/export/{scan_id}?fmt=json", timeout=5.0)
        assert json_dl.status_code == 200
        assert json_dl.json()["summary"]["total"] == 7

        sarif_dl = client.get(f"{ui_base_url}/api/export/{scan_id}?fmt=sarif", timeout=5.0)
        assert sarif_dl.status_code == 200
        assert sarif_dl.json()["version"] == "2.1.0"

        html_dl = client.get(f"{ui_base_url}/api/export/{scan_id}?fmt=html", timeout=5.0)
        assert html_dl.status_code == 200
        assert "<!DOCTYPE html>" in html_dl.text

        assert (
            client.get(f"{ui_base_url}/api/export/nonexistent?fmt=pdf", timeout=2.0).status_code
            == 404
        )


def test_ui_target_probe_and_spec_metadata(ui_base_url: str, vuln_api_url: str) -> None:
    with _session() as client:
        ext_probe = client.get(
            f"{ui_base_url}/api/targets/probe",
            params={"target": "https://example.com"},
            timeout=2.0,
        )
        assert ext_probe.status_code == 400

        probe_resp = client.get(
            f"{ui_base_url}/api/targets/probe",
            params={"target": vuln_api_url},
            timeout=5.0,
        )
        assert probe_resp.status_code == 200
        targets = probe_resp.json()["targets"]
        matched = [t for t in targets if t["url"] == vuln_api_url.rstrip("/")]
        assert len(matched) == 1
        assert matched[0]["live"] is True
        assert "AutoDIT" in matched[0]["name"]
        assert "AutoDIT" in matched[0]["advertised_title"]
        assert "/api/v1/health" in matched[0]["advertised_paths"]

        preset = client.get(f"{ui_base_url}/api/presets/vuln-api", timeout=2.0).json()
        assert "AutoDIT" in preset["api_title"]
        assert isinstance(preset["servers"], list)

        inspect_resp = client.post(
            f"{ui_base_url}/api/inspect-spec",
            json={
                "spec_content": (
                    "openapi: 3.0.3\n"
                    "info:\n  title: VAmPI\n  version: 1.0.0\n"
                    "servers:\n  - url: http://127.0.0.1:5000\n"
                    "paths:\n  /me:\n    get:\n      responses:\n        '200':\n          description: OK\n"
                ),
                "spec_filename": "vampi.yaml",
            },
            timeout=2.0,
        )
        assert inspect_resp.status_code == 200
        inspect_data = inspect_resp.json()
        assert inspect_data["api_title"] == "VAmPI"
        assert inspect_data["servers"] == ["http://127.0.0.1:5000"]

        js_text = client.get(f"{ui_base_url}/static/app.js", timeout=2.0).text
        assert "/api/targets/probe" in js_text
        assert "combobox-opt-name" in js_text

        mismatch_resp = client.post(
            f"{ui_base_url}/api/scan",
            json={
                "spec_content": (
                    "openapi: 3.0.3\n"
                    "info:\n  title: Unrelated API\n  version: 1.0.0\n"
                    "paths:\n"
                    "  /nonexistent/route/one:\n    get:\n      responses:\n        '200':\n          description: OK\n"
                    "  /nonexistent/route/two:\n    get:\n      responses:\n        '200':\n          description: OK\n"
                ),
                "spec_filename": "unrelated.yaml",
                "target_url": vuln_api_url,
                "rate_burst": 2,
            },
            timeout=5.0,
        )
        assert mismatch_resp.status_code == 200
        mismatch_data = mismatch_resp.json()
        assert any(
            "Loaded OpenAPI spec does not match target" in w for w in mismatch_data["warnings"]
        )

        partial_mismatch_resp = client.post(
            f"{ui_base_url}/api/scan",
            json={
                "spec_content": (
                    "openapi: 3.0.3\n"
                    "info:\n  title: Partially Unrelated API\n  version: 1.0.0\n"
                    "paths:\n"
                    "  /api/v1/health:\n    get:\n      responses:\n        '200':\n          description: OK\n"
                    "  /nonexistent/route/three:\n    get:\n      responses:\n        '200':\n          description: OK\n"
                ),
                "spec_filename": "partial.yaml",
                "target_url": vuln_api_url,
                "rate_burst": 2,
            },
            timeout=5.0,
        )
        assert partial_mismatch_resp.status_code == 200
        partial_data = partial_mismatch_resp.json()
        assert any(
            "Loaded OpenAPI spec does not match target" in w and "1 of 2" in w
            for w in partial_data["warnings"]
        )
