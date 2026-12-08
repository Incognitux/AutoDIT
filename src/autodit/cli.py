"""Click CLI commands and options for AutoDIT."""

import threading
import webbrowser
from pathlib import Path

import click

from autodit.ingestion.parser import parse_openapi_spec
from autodit.models import RoleContext, ScanConfig, Severity
from autodit.reporting.html_renderer import render_html
from autodit.reporting.pdf_renderer import render_pdf
from autodit.reporting.prioritizer import SEVERITY_ORDER, prioritize_findings
from autodit.reporting.renderers import (
    render_json,
    render_markdown,
    render_sarif,
    summarize_findings,
)
from autodit.scanner.engine import execute_scan
from autodit.scanner.http_client import is_local_or_private_target, validate_target_url
from autodit.scanner.roles import load_roles_file


@click.group()
@click.version_option()
def cli() -> None:
    """AutoDIT: Deterministic, zero-configuration API security auditing engine."""


@cli.command()
@click.argument("spec", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--target",
    default="http://localhost:5050",
    show_default=True,
    help="Target API base URL to audit.",
)
@click.option(
    "--allow-remote",
    is_flag=True,
    default=False,
    help="Explicitly permit scanning remote (non-localhost) targets.",
)
@click.option(
    "--allow-state-changing",
    is_flag=True,
    default=False,
    help="Explicitly permit scanning state-changing HTTP methods (POST/PUT/PATCH/DELETE).",
)
@click.option(
    "--rate-burst",
    type=click.IntRange(1, 50),
    default=50,
    show_default=True,
    help="Bounded request burst size for rate-limit probing (max 50).",
)
@click.option(
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Output file path for the report.",
)
@click.option(
    "--format",
    "report_format",
    type=click.Choice(["markdown", "json", "sarif", "html", "pdf"], case_sensitive=False),
    default="markdown",
    show_default=True,
    help="Report output format.",
)
@click.option(
    "--fail-on",
    type=click.Choice(["none", "low", "medium", "high", "critical"], case_sensitive=False),
    default="none",
    show_default=True,
    help="Exit with code 1 if any finding meets or exceeds this severity.",
)
@click.option(
    "--token",
    default=None,
    help="Optional bearer token for primary user role simulation.",
)
@click.option(
    "--low-priv-token",
    default=None,
    help="Optional bearer token for low-privilege role (BFLA detection).",
)
@click.option(
    "--alt-user-token",
    default=None,
    help="Optional bearer token for alternate user role (BOLA/IDOR detection).",
)
@click.option(
    "--admin-token",
    default=None,
    help="Optional bearer token for admin/high-privilege role.",
)
@click.option(
    "--roles-file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Optional JSON/YAML file defining multi-role contexts.",
)
@click.option(
    "--include-timestamp",
    is_flag=True,
    default=False,
    help="Include UTC timestamp in report output (disables byte-identical determinism).",
)
def scan(
    spec: Path,
    target: str,
    allow_remote: bool,
    allow_state_changing: bool,
    rate_burst: int,
    output: Path | None,
    report_format: str,
    fail_on: str,
    token: str | None,
    low_priv_token: str | None,
    alt_user_token: str | None,
    admin_token: str | None,
    roles_file: Path | None,
    include_timestamp: bool,
) -> None:
    """Scan an API target against an OpenAPI specification."""
    try:
        validate_target_url(target)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    if not allow_remote and not is_local_or_private_target(target):
        raise click.ClickException(
            f"Target '{target}' is external. Scanning remote targets requires --allow-remote."
        )

    try:
        endpoints = parse_openapi_spec(spec)
    except Exception as exc:
        raise click.ClickException(f"Failed to parse OpenAPI spec '{spec}': {exc}") from exc

    roles: list[RoleContext] = []
    if roles_file is not None:
        try:
            roles.extend(load_roles_file(roles_file))
        except Exception as exc:
            raise click.ClickException(f"Failed to load roles file '{roles_file}': {exc}") from exc
    if token:
        roles.append(RoleContext(name="user", token=token, privilege="user"))
    if low_priv_token:
        roles.append(RoleContext(name="low_priv", token=low_priv_token, privilege="low"))
    if alt_user_token:
        roles.append(RoleContext(name="alt_user", token=alt_user_token, privilege="alt_user"))
    if admin_token:
        roles.append(RoleContext(name="admin", token=admin_token, privilege="admin"))

    config = ScanConfig(
        target_url=target,
        spec_path=spec,
        allow_remote=allow_remote,
        allow_state_changing=allow_state_changing,
        rate_limit_burst=rate_burst,
        roles=roles,
    )

    scan_result = execute_scan(endpoints, config)
    findings = prioritize_findings(scan_result.findings)
    for warning in scan_result.warnings:
        click.echo(f"Warning: {warning}", err=True)

    fmt = report_format.lower()
    if fmt == "pdf" and output is None:
        raise click.ClickException("PDF format requires --output <file.pdf>.")

    rendered_bytes: bytes | None = None
    rendered = ""
    if fmt == "pdf":
        rendered_bytes = render_pdf(
            findings,
            errors=scan_result.errors,
            scan_status=scan_result.status,
            include_timestamp=include_timestamp,
            target_url=target,
            spec_path=spec,
        )
    elif fmt == "html":
        rendered = render_html(
            findings,
            errors=scan_result.errors,
            scan_status=scan_result.status,
            include_timestamp=include_timestamp,
            target_url=target,
            spec_path=spec,
        )
    elif fmt == "json":
        rendered = render_json(
            findings,
            errors=scan_result.errors,
            scan_status=scan_result.status,
            include_timestamp=include_timestamp,
        )
    elif fmt == "sarif":
        rendered = render_sarif(
            findings,
            errors=scan_result.errors,
            scan_status=scan_result.status,
            include_timestamp=include_timestamp,
            spec_path=spec,
        )
    else:
        rendered = render_markdown(
            findings,
            errors=scan_result.errors,
            scan_status=scan_result.status,
            include_timestamp=include_timestamp,
        )

    if output is not None:
        counts = summarize_findings(findings)
        summary_str = ", ".join(
            f"{sev}={counts[sev]}" for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        )
        output.parent.mkdir(parents=True, exist_ok=True)
        if rendered_bytes is not None:
            output.write_bytes(rendered_bytes)
        else:
            output.write_text(rendered + "\n", encoding="utf-8")
        click.echo(
            f"Report written to {output} ({len(findings)} finding(s): {summary_str}, status={scan_result.status})"
        )
    else:
        click.echo(rendered)

    if scan_result.errors:
        click.echo(
            f"Scan {scan_result.status}: {len(scan_result.errors)} check error(s) encountered.",
            err=True,
        )
        raise SystemExit(2)

    if fail_on.lower() != "none":
        threshold = SEVERITY_ORDER[Severity(fail_on.upper())]
        if any(SEVERITY_ORDER[f.severity] <= threshold for f in findings):
            raise SystemExit(1)


@cli.command()
@click.option(
    "--host",
    default="127.0.0.1",
    show_default=True,
    help=(
        "Interface to bind (127.0.0.1 or localhost). Use 0.0.0.0 to expose the "
        "console on your local network (not recommended)."
    ),
)
@click.option(
    "--port",
    type=click.IntRange(1, 65535),
    default=8080,
    show_default=True,
    help="Local TCP port for the AutoDIT web console.",
)
@click.option(
    "--no-browser",
    is_flag=True,
    default=False,
    help="Do not automatically open the browser when starting the UI.",
)
def ui(host: str, port: int, no_browser: bool) -> None:
    """Launch the local AutoDIT web console and downloadable report viewer."""
    try:
        from autodit.ui.server import serve_ui
    except ImportError as exc:
        raise click.ClickException(
            'AutoDIT UI dependencies missing. Install them with: pip install -e ".[ui]"'
        ) from exc

    url_host = "127.0.0.1" if host == "0.0.0.0" else host
    url = f"http://{url_host}:{port}"
    if host == "0.0.0.0":
        click.echo(
            "WARNING: binding to 0.0.0.0 exposes the AutoDIT console to your local network. "
            "Anyone who can reach this port can run scans against configured targets. "
            "Only use this on a trusted network.",
            err=True,
        )
    click.echo(f"Starting AutoDIT Console at {url} (Ctrl+C to stop)")
    if not no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        serve_ui(host=host, port=port)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc


def main() -> None:
    """CLI entrypoint."""
    cli()
