"""Self-contained, print-ready HTML report renderer."""

import html
from datetime import UTC, datetime
from pathlib import Path

from autodit import __version__
from autodit.models import Finding, ScanError, Severity
from autodit.reporting.renderers import summarize_findings

_HTML_CSS = """
:root {
  --bg: #ffffff;
  --surface: #f5f7fa;
  --elevated: #eceff4;
  --hairline: rgba(17, 24, 39, 0.09);
  --text: #111827;
  --text-secondary: #4b5565;
  --muted: #6b7487;
  --crit: #dc2626;
  --crit-bg: #fef2f2;
  --high: #c2410c;
  --high-bg: #fff7ed;
  --med: #a16207;
  --med-bg: #fefce8;
  --low: #1d4ed8;
  --low-bg: #eff6ff;
  --pass: #15803d;
  --pass-bg: #f0fdf4;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: "Inter", "Geist", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  color: var(--text);
  background: var(--bg);
  line-height: 1.5;
  font-size: 14px;
  font-weight: 400;
  -webkit-font-smoothing: antialiased;
}
.mono {
  font-family: "JetBrains Mono", "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-variant-numeric: tabular-nums;
}
.page { max-width: 960px; margin: 0 auto; padding: 32px 24px 48px; }
.report-header {
  border-top: 2px solid var(--text);
  border-bottom: 1px solid var(--hairline);
  padding: 20px 0 16px;
  margin-bottom: 24px;
}
.brand-row {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 8px;
}
.brand-row h1 {
  margin: 0;
  font-size: 22px;
  font-weight: 500;
  line-height: 1.2;
  color: var(--text);
}
.report-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 16px;
  font-size: 12px;
  line-height: 16px;
  color: var(--muted);
}
.summary-strip {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr);
  gap: 12px;
  margin-bottom: 24px;
}
.kpi-group {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}
.kpi {
  border: 1px solid var(--hairline);
  background: var(--surface);
  border-radius: 12px;
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.kpi-label { font-size: 12px; line-height: 16px; color: var(--muted); }
.kpi-val { font-size: 24px; font-weight: 500; line-height: 1; font-variant-numeric: tabular-nums; color: var(--text); }
.posture-card {
  border: 1px solid var(--hairline);
  background: var(--surface);
  border-radius: 12px;
  padding: 16px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 12px;
}
.posture-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
}
.posture-item { display: flex; flex-direction: column; gap: 4px; }
.posture-label { font-size: 12px; line-height: 16px; color: var(--muted); }
.posture-val { font-size: 20px; font-weight: 500; line-height: 1; font-variant-numeric: tabular-nums; }
.posture-val.CRITICAL { color: var(--crit); }
.posture-val.HIGH { color: var(--high); }
.posture-val.MEDIUM { color: var(--med); }
.posture-val.LOW { color: var(--low); }
.posture-bar {
  height: 8px;
  width: 100%;
  background: var(--elevated);
  border-radius: 4px;
  overflow: hidden;
  display: flex;
  gap: 2px;
}
.posture-seg { height: 100%; }
.posture-seg.CRITICAL { background: var(--crit); }
.posture-seg.HIGH { background: var(--high); }
.posture-seg.MEDIUM { background: var(--med); }
.posture-seg.LOW { background: var(--low); }
h2 {
  font-size: 15px;
  font-weight: 500;
  line-height: 20px;
  color: var(--text);
  margin: 24px 0 12px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--hairline);
}
.finding {
  border: 1px solid var(--hairline);
  border-left-width: 3px;
  border-radius: 12px;
  padding: 16px 20px;
  margin-bottom: 12px;
  background: var(--bg);
  break-inside: avoid;
}
.finding.CRITICAL { border-left-color: var(--crit); }
.finding.HIGH { border-left-color: var(--high); }
.finding.MEDIUM { border-left-color: var(--med); }
.finding.LOW { border-left-color: var(--low); }
.finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 8px; }
.badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 500;
  line-height: 16px;
}
.badge.CRITICAL { background: var(--crit-bg); color: var(--crit); }
.badge.HIGH { background: var(--high-bg); color: var(--high); }
.badge.MEDIUM { background: var(--med-bg); color: var(--med); }
.badge.LOW { background: var(--low-bg); color: var(--low); }
.check-id { font-size: 12px; font-weight: 500; color: var(--muted); }
.finding-title { font-weight: 500; font-size: 15px; color: var(--text); }
.endpoint {
  font-size: 12px;
  line-height: 16px;
  color: var(--text-secondary);
  background: var(--surface);
  border: 1px solid var(--hairline);
  padding: 4px 8px;
  border-radius: 6px;
  display: inline-block;
  margin-bottom: 12px;
}
.desc { margin: 0 0 12px; color: var(--text-secondary); font-size: 13px; line-height: 20px; }
.wire-trace {
  border: 1px solid var(--hairline);
  border-radius: 8px;
  overflow: hidden;
  margin-bottom: 12px;
}
.wire-bar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 8px 12px;
  background: var(--elevated);
  border-bottom: 1px solid var(--hairline);
  font-size: 12px;
  line-height: 16px;
  color: var(--text);
}
.wire-status { color: var(--text-secondary); flex-shrink: 0; }
.evidence {
  margin: 0;
  background: var(--surface);
  padding: 12px;
  font-size: 12px;
  line-height: 18px;
  color: var(--text-secondary);
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
}
.remediation { font-size: 13px; line-height: 20px; color: var(--text-secondary); margin: 0; }
.remediation strong { font-weight: 500; color: var(--text); }
.empty {
  border: 1px solid var(--hairline);
  background: var(--surface);
  padding: 16px 20px;
  border-radius: 12px;
  color: var(--text-secondary);
}
.err-item {
  border: 1px solid #fecaca;
  background: var(--crit-bg);
  color: var(--crit);
  padding: 12px;
  border-radius: 8px;
  margin-bottom: 8px;
  font-size: 12px;
  line-height: 18px;
}
@media print {
  body { background: #ffffff; }
  .page { max-width: 100%; padding: 0; }
  .badge, .posture-seg, .wire-bar { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
@media (max-width: 720px) {
  .summary-strip { grid-template-columns: 1fr; }
  .posture-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
"""


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _format_sev_label(sev: str) -> str:
    lower = sev.lower()
    return lower.capitalize()


def render_html(
    findings: list[Finding],
    *,
    errors: list[ScanError] | None = None,
    scan_status: str = "completed",
    include_timestamp: bool = False,
    target_url: str = "",
    spec_path: Path | str | None = None,
) -> str:
    """Render findings and scan status as a clean, deterministic, self-contained HTML report."""
    error_list = errors or []
    counts = summarize_findings(findings)
    total = len(findings)
    denom = total if total > 0 else 1

    meta_parts = [
        f"AutoDIT v{_esc(__version__)}",
        f"Status: {_esc(scan_status.capitalize())}",
    ]
    if target_url:
        meta_parts.append(f"Target: {_esc(target_url)}")
    if spec_path is not None:
        meta_parts.append(f"Spec: {_esc(Path(spec_path).name)}")
    if include_timestamp:
        meta_parts.append(f"Generated: {_esc(datetime.now(tz=UTC).isoformat())}")

    meta_html = "".join(f'<span class="mono">{part}</span>' for part in meta_parts)

    sev_items = []
    bar_segs = []
    for sev_enum in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        sev_key = sev_enum.value
        count = counts[sev_key]
        pct = (count / denom) * 100
        sev_items.append(
            f'<div class="posture-item">'
            f'<span class="posture-label">{_esc(_format_sev_label(sev_key))}</span>'
            f'<span class="posture-val mono {_esc(sev_key)}">{count}</span>'
            f"</div>"
        )
        bar_segs.append(
            f'<span class="posture-seg {_esc(sev_key)}" style="width: {pct:.2f}%"></span>'
        )

    body_blocks: list[str] = []
    if not findings and not error_list:
        body_blocks.append('<div class="empty">No security vulnerabilities detected.</div>')
    elif not findings and error_list:
        body_blocks.append(
            '<div class="empty">Scan did not complete cleanly; zero findings does not indicate absence of vulnerabilities.</div>'
        )

    for f in findings:
        sev = f.severity.value
        wire_req = f"{f.evidence.request_method} {f.evidence.request_url}"
        wire_status = f"HTTP {f.evidence.response_status}"
        ev_lines: list[str] = []
        if f.evidence.request_headers:
            ev_lines.append(f"Headers: {f.evidence.request_headers}")
        if f.evidence.response_body_excerpt:
            ev_lines.append(f.evidence.response_body_excerpt.strip())
        if not ev_lines:
            ev_lines.append("No response body excerpt captured")
        evidence_text = "\n".join(ev_lines)
        body_blocks.append(
            f'<article class="finding {_esc(sev)}">'
            f'<div class="finding-head">'
            f'<span class="badge {_esc(sev)}">{_esc(_format_sev_label(sev))}</span>'
            f'<span class="check-id mono">{_esc(f.check_id)}</span>'
            f'<span class="finding-title">{_esc(f.title)}</span>'
            f"</div>"
            f'<div class="endpoint mono">{_esc(f.endpoint)}</div>'
            f'<p class="desc">{_esc(f.description)}</p>'
            f'<div class="wire-trace">'
            f'<div class="wire-bar mono"><span>{_esc(wire_req)}</span>'
            f'<span class="wire-status">{_esc(wire_status)}</span></div>'
            f'<pre class="evidence mono">{_esc(evidence_text)}</pre>'
            f"</div>"
            f'<p class="remediation"><strong>Remediation:</strong> {_esc(f.remediation)}</p>'
            f"</article>"
        )

    error_section = ""
    if error_list:
        err_items = "".join(
            f'<div class="err-item mono">{_esc(err.endpoint)} ({_esc(err.check_id)}): '
            f"{_esc(err.message)}</div>"
            for err in error_list
        )
        error_section = f"<h2>Scan errors ({len(error_list)})</h2>{err_items}"

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "<title>AutoDIT Security Audit Report</title>\n"
        f"<style>{_HTML_CSS}</style>\n</head>\n<body>\n"
        '<main class="page">\n'
        '<header class="report-header">\n'
        '<div class="brand-row">'
        '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
        'stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<path d="M12 3l7 3v5c0 4.8-3 8.8-7 10-4-1.2-7-5.2-7-10V6l7-3z"/>'
        '<path d="M9.5 12l1.8 1.8 3.4-3.6"/></svg>'
        "<h1>AutoDIT Security Audit Report</h1>"
        "</div>\n"
        f'<div class="report-meta">{meta_html}</div>\n'
        "</header>\n"
        '<section class="summary-strip">\n'
        '<div class="kpi-group">'
        f'<div class="kpi"><span class="kpi-label">Total findings</span><span class="kpi-val">{total}</span></div>'
        f'<div class="kpi"><span class="kpi-label">Scan errors</span><span class="kpi-val">{len(error_list)}</span></div>'
        "</div>\n"
        '<div class="posture-card">'
        f'<div class="posture-grid">{"".join(sev_items)}</div>'
        f'<div class="posture-bar">{"".join(bar_segs)}</div>'
        "</div>\n"
        "</section>\n"
        f"<h2>Findings ({total})</h2>\n"
        f"{''.join(body_blocks)}\n"
        f"{error_section}\n"
        "</main>\n</body>\n</html>"
    )
