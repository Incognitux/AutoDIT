"""Zero-dependency, deterministic PDF 1.4 report generator."""

import textwrap
from datetime import UTC, datetime
from pathlib import Path

from autodit import __version__
from autodit.models import Finding, ScanError, Severity
from autodit.reporting.renderers import summarize_findings

_PAGE_WIDTH = 612
_PAGE_HEIGHT = 792
_MARGIN_X = 48
_CONTENT_WIDTH = _PAGE_WIDTH - (2 * _MARGIN_X)
_TOP_Y = 744
_BOTTOM_Y = 54

_INK_PRIMARY = (0.07, 0.09, 0.15)
_INK_SECONDARY = (0.29, 0.33, 0.40)
_INK_MUTED = (0.42, 0.45, 0.53)
_HAIRLINE = (0.88, 0.90, 0.93)
_SURFACE = (0.97, 0.98, 0.99)
_ELEVATED = (0.93, 0.94, 0.96)

_SEV_COLORS: dict[Severity, tuple[float, float, float]] = {
    Severity.CRITICAL: (0.86, 0.15, 0.15),
    Severity.HIGH: (0.76, 0.25, 0.05),
    Severity.MEDIUM: (0.63, 0.38, 0.03),
    Severity.LOW: (0.11, 0.31, 0.85),
}

_SEV_TINTS: dict[Severity, tuple[float, float, float]] = {
    Severity.CRITICAL: (0.99, 0.95, 0.95),
    Severity.HIGH: (1.00, 0.97, 0.93),
    Severity.MEDIUM: (0.99, 0.98, 0.91),
    Severity.LOW: (0.94, 0.96, 1.00),
}


def _pdf_escape(text: str) -> str:
    """Normalize text to WinAnsi-safe ASCII and escape PDF string literals."""
    safe = text.encode("ascii", errors="replace").decode("ascii")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap(text: str, width: int = 86) -> list[str]:
    lines: list[str] = []
    for raw_line in text.splitlines() or [""]:
        wrapped = textwrap.wrap(
            raw_line, width=width, break_long_words=True, break_on_hyphens=False
        )
        lines.extend(wrapped or [""])
    return lines


class _PdfCanvas:
    """Minimal multi-page PDF 1.4 drawing canvas using built-in Type1 fonts."""

    def __init__(self) -> None:
        self.pages: list[list[str]] = []
        self._commands: list[str] = []
        self.y: float = float(_TOP_Y)
        self.new_page()

    def new_page(self) -> None:
        if self._commands:
            self.pages.append(self._commands)
        self._commands = []
        self.y = float(_TOP_Y)

    def ensure_space(self, needed_height: float) -> None:
        if self.y - needed_height < _BOTTOM_Y:
            self.new_page()

    def fill_rect(
        self,
        x: float,
        y_bottom: float,
        width: float,
        height: float,
        rgb: tuple[float, float, float],
    ) -> None:
        r, g, b = rgb
        self._commands.append(
            f"q {r:.3f} {g:.3f} {b:.3f} rg {x:.1f} {y_bottom:.1f} {width:.1f} {height:.1f} re f Q"
        )

    def stroke_rect(
        self,
        x: float,
        y_bottom: float,
        width: float,
        height: float,
        rgb: tuple[float, float, float] = _HAIRLINE,
    ) -> None:
        r, g, b = rgb
        self._commands.append(
            f"q {r:.3f} {g:.3f} {b:.3f} RG 0.6 w {x:.1f} {y_bottom:.1f} {width:.1f} {height:.1f} re S Q"
        )

    def draw_text(
        self,
        x: float,
        y: float,
        text: str,
        *,
        font: str = "F1",
        size: int = 10,
        rgb: tuple[float, float, float] = _INK_PRIMARY,
    ) -> None:
        r, g, b = rgb
        escaped = _pdf_escape(text)
        self._commands.append(
            f"BT /{font} {size} Tf {r:.3f} {g:.3f} {b:.3f} rg 1 0 0 1 {x:.1f} {y:.1f} Tm ({escaped}) Tj ET"
        )

    def finalize_bytes(self) -> bytes:
        pages = [*self.pages, self._commands]
        total_pages = len(pages)
        for idx, page_cmds in enumerate(pages, start=1):
            page_cmds.append(
                f"BT /F1 8 Tf {_INK_MUTED[0]:.3f} {_INK_MUTED[1]:.3f} {_INK_MUTED[2]:.3f} rg "
                f"1 0 0 1 {_MARGIN_X:.1f} 28.0 Tm "
                f"(AutoDIT Deterministic Security Report | Page {idx} of {total_pages}) Tj ET"
            )

        objects: list[bytes] = []
        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        page_obj_nums: list[int] = []
        next_id = 6  # 1=Catalog, 2=Pages, 3=F1, 4=F2, 5=F3
        for _ in pages:
            page_obj_nums.append(next_id)
            next_id += 2

        kids_ref = " ".join(f"{num} 0 R" for num in page_obj_nums)
        objects.append(
            f"<< /Type /Pages /Kids [{kids_ref}] /Count {total_pages} >>".encode("ascii")
        )
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

        for idx, page_cmds in enumerate(pages):
            page_id = page_obj_nums[idx]
            content_id = page_id + 1
            stream_bytes = "\n".join(page_cmds).encode("latin-1", errors="replace")
            objects.append(
                (
                    f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {_PAGE_WIDTH} {_PAGE_HEIGHT}] "
                    f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                    f"/Contents {content_id} 0 R >>"
                ).encode("ascii")
            )
            objects.append(
                f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
                + stream_bytes
                + b"\nendstream"
            )

        out = bytearray(b"%PDF-1.4\n")
        offsets: list[int] = [0]
        for obj_num, body in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{obj_num} 0 obj\n".encode("ascii"))
            out.extend(body)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for offset in offsets[1:]:
            out.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
        out.extend(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(out)


def render_pdf(
    findings: list[Finding],
    *,
    errors: list[ScanError] | None = None,
    scan_status: str = "completed",
    include_timestamp: bool = False,
    target_url: str = "",
    spec_path: Path | str | None = None,
) -> bytes:
    """Render findings and scan status as deterministic PDF 1.4 bytes."""
    error_list = errors or []
    counts = summarize_findings(findings)
    canvas = _PdfCanvas()

    # Editorial print header (2pt top rule + title + metadata + hairline)
    canvas.fill_rect(_MARGIN_X, canvas.y - 2, _CONTENT_WIDTH, 2, _INK_PRIMARY)
    canvas.draw_text(
        _MARGIN_X,
        canvas.y - 22,
        "AutoDIT Security Audit Report",
        font="F2",
        size=16,
        rgb=_INK_PRIMARY,
    )
    meta = [f"v{__version__}", f"Status: {scan_status.capitalize()}"]
    if target_url:
        meta.append(f"Target: {target_url}")
    if spec_path is not None:
        meta.append(f"Spec: {Path(spec_path).name}")
    if include_timestamp:
        meta.append(f"UTC: {datetime.now(tz=UTC).strftime('%Y-%m-%dT%H:%M:%SZ')}")
    meta_line = " | ".join(meta)
    canvas.draw_text(
        _MARGIN_X,
        canvas.y - 38,
        meta_line[:92],
        font="F3",
        size=8,
        rgb=_INK_MUTED,
    )
    canvas.fill_rect(_MARGIN_X, canvas.y - 48, _CONTENT_WIDTH, 0.8, _HAIRLINE)
    canvas.y -= 60

    # Summary KPI strip on 8pt spacing grid
    kpis = [
        ("Total", str(len(findings)), _INK_PRIMARY),
        ("Critical", str(counts[Severity.CRITICAL.value]), _SEV_COLORS[Severity.CRITICAL]),
        ("High", str(counts[Severity.HIGH.value]), _SEV_COLORS[Severity.HIGH]),
        ("Medium", str(counts[Severity.MEDIUM.value]), _SEV_COLORS[Severity.MEDIUM]),
        ("Low", str(counts[Severity.LOW.value]), _SEV_COLORS[Severity.LOW]),
        ("Errors", str(len(error_list)), _INK_SECONDARY),
    ]
    box_gap = 8
    box_w = (_CONTENT_WIDTH - (box_gap * (len(kpis) - 1))) / len(kpis)
    box_h = 44
    for idx, (label, value, color) in enumerate(kpis):
        bx = _MARGIN_X + idx * (box_w + box_gap)
        canvas.fill_rect(bx, canvas.y - box_h, box_w, box_h, _SURFACE)
        canvas.stroke_rect(bx, canvas.y - box_h, box_w, box_h, _HAIRLINE)
        canvas.draw_text(bx + 10, canvas.y - 16, label, font="F1", size=8, rgb=_INK_MUTED)
        canvas.draw_text(bx + 10, canvas.y - 34, value, font="F2", size=14, rgb=color)
    canvas.y -= box_h + 8

    # Proportional severity posture bar
    bar_h = 6
    canvas.fill_rect(_MARGIN_X, canvas.y - bar_h, _CONTENT_WIDTH, bar_h, _ELEVATED)
    if findings:
        cursor_x = float(_MARGIN_X)
        total = len(findings)
        for sev_enum in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
            cnt = counts[sev_enum.value]
            if cnt > 0:
                seg_w = (_CONTENT_WIDTH * cnt) / total
                canvas.fill_rect(cursor_x, canvas.y - bar_h, seg_w, bar_h, _SEV_COLORS[sev_enum])
                cursor_x += seg_w
    canvas.y -= bar_h + 22

    canvas.draw_text(_MARGIN_X, canvas.y, f"Findings ({len(findings)})", font="F2", size=11)
    canvas.y -= 16

    if not findings and not error_list:
        canvas.draw_text(
            _MARGIN_X,
            canvas.y,
            "No security vulnerabilities detected.",
            font="F1",
            size=10,
            rgb=_INK_SECONDARY,
        )
        canvas.y -= 16
    elif not findings and error_list:
        canvas.draw_text(
            _MARGIN_X,
            canvas.y,
            "Scan did not complete cleanly; zero findings does not indicate absence of flaws.",
            font="F1",
            size=10,
            rgb=_SEV_COLORS[Severity.CRITICAL],
        )
        canvas.y -= 16

    for finding in findings:
        desc_lines = _wrap(finding.description, 84)
        wire_head = (
            f"{finding.evidence.request_method} {finding.evidence.request_url}"
            f"  [HTTP {finding.evidence.response_status}]"
        )
        ev_body_raw = (
            finding.evidence.response_body_excerpt.strip()
            if finding.evidence.response_body_excerpt
            else "No response body excerpt captured"
        )
        ev_lines = _wrap(ev_body_raw, 78)
        rem_lines = _wrap(f"Remediation: {finding.remediation}", 84)

        ev_box_h = 16 + (len(ev_lines) * 11) + 8
        card_h = 52 + (len(desc_lines) * 12) + ev_box_h + (len(rem_lines) * 12) + 22
        canvas.ensure_space(card_h + 12)

        card_bottom = canvas.y - card_h
        canvas.stroke_rect(_MARGIN_X, card_bottom, _CONTENT_WIDTH, card_h, _HAIRLINE)
        sev_rgb = _SEV_COLORS.get(finding.severity, _INK_SECONDARY)
        sev_tint = _SEV_TINTS.get(finding.severity, _SURFACE)
        canvas.fill_rect(_MARGIN_X, card_bottom, 3, card_h, sev_rgb)

        cur_y = canvas.y - 16
        canvas.fill_rect(_MARGIN_X + 12, cur_y - 3, 52, 14, sev_tint)
        canvas.draw_text(
            _MARGIN_X + 16,
            cur_y,
            finding.severity.value.capitalize(),
            font="F2",
            size=8,
            rgb=sev_rgb,
        )
        canvas.draw_text(
            _MARGIN_X + 72,
            cur_y,
            f"{finding.check_id}  {finding.title}"[:70],
            font="F2",
            size=10,
            rgb=_INK_PRIMARY,
        )
        cur_y -= 16
        canvas.draw_text(
            _MARGIN_X + 12, cur_y, finding.endpoint[:80], font="F3", size=8, rgb=_INK_MUTED
        )
        cur_y -= 16

        for line in desc_lines:
            canvas.draw_text(_MARGIN_X + 12, cur_y, line, font="F1", size=9, rgb=_INK_SECONDARY)
            cur_y -= 12

        cur_y -= 4
        box_x = _MARGIN_X + 12
        box_w_inner = _CONTENT_WIDTH - 24
        box_bottom = cur_y - ev_box_h + 10
        canvas.fill_rect(box_x, box_bottom, box_w_inner, ev_box_h, _SURFACE)
        canvas.fill_rect(box_x, box_bottom + ev_box_h - 16, box_w_inner, 16, _ELEVATED)
        canvas.stroke_rect(box_x, box_bottom, box_w_inner, ev_box_h, _HAIRLINE)
        canvas.draw_text(
            box_x + 8,
            cur_y - 2,
            wire_head[:82],
            font="F3",
            size=8,
            rgb=_INK_PRIMARY,
        )
        cur_y -= 16
        for line in ev_lines:
            canvas.draw_text(
                box_x + 8,
                cur_y,
                line,
                font="F3",
                size=8,
                rgb=_INK_SECONDARY,
            )
            cur_y -= 11
        cur_y -= 8

        for line in rem_lines:
            canvas.draw_text(
                _MARGIN_X + 12,
                cur_y,
                line,
                font="F1",
                size=9,
                rgb=_INK_SECONDARY,
            )
            cur_y -= 12

        canvas.y = card_bottom - 12

    if error_list:
        canvas.ensure_space(40)
        canvas.y -= 6
        canvas.draw_text(
            _MARGIN_X,
            canvas.y,
            f"SCAN ERRORS ({len(error_list)})",
            font="F2",
            size=11,
            rgb=_SEV_COLORS[Severity.CRITICAL],
        )
        canvas.y -= 14
        for err in error_list:
            for line in _wrap(f"{err.endpoint} ({err.check_id}): {err.message}", 82):
                canvas.ensure_space(16)
                canvas.draw_text(
                    _MARGIN_X, canvas.y, line, font="F3", size=8, rgb=_SEV_COLORS[Severity.CRITICAL]
                )
                canvas.y -= 11

    return canvas.finalize_bytes()
