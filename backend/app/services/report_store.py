import hashlib
import html
import json
import base64
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas as pdf_canvas

from app.core.config import settings
from app.services.fs_utils import atomic_write_json, atomic_write_text


class WatermarkCanvas(pdf_canvas.Canvas):
    def __init__(self, *args, watermark_drawer=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []
        self._watermark_drawer = watermark_drawer

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        for state in self._saved_page_states:
            self.__dict__.update(state)
            if self._watermark_drawer:
                self._watermark_drawer(self)
            super().showPage()
        super().save()


class ReportStore:
    def __init__(self) -> None:
        self.root = settings.data_root / "reports"
        self.root.mkdir(parents=True, exist_ok=True)

    def report_dir(self, scan_id: str) -> Path:
        path = self.root / scan_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def write_report_bundle(self, scan_id: str, report: dict[str, Any]) -> dict[str, str]:
        directory = self.report_dir(scan_id)
        report_name = self._report_basename(report.get("target"))
        txt_path = directory / f"{report_name}.txt"
        html_path = directory / f"{report_name}.html"
        pdf_path = directory / f"{report_name}.pdf"
        sarif_path = directory / f"{report_name}.sarif"
        compatibility_txt_path = directory / "report.txt"
        compatibility_html_path = directory / "report.html"
        compatibility_pdf_path = directory / "report.pdf"
        compatibility_sarif_path = directory / "report.sarif"
        txt_report = self._txt_report(report)
        html_report = self._html_report(report)
        sarif_report = self._sarif_report(report)
        atomic_write_text(txt_path, txt_report, encoding="utf-8")
        atomic_write_text(compatibility_txt_path, txt_report, encoding="utf-8")
        atomic_write_text(html_path, html_report, encoding="utf-8")
        atomic_write_text(compatibility_html_path, html_report, encoding="utf-8")
        atomic_write_text(sarif_path, sarif_report, encoding="utf-8")
        atomic_write_text(compatibility_sarif_path, sarif_report, encoding="utf-8")
        self._pdf_report(report, pdf_path)
        compatibility_pdf_path.write_bytes(pdf_path.read_bytes())

        # Generate manifest.json containing metadata and hashes of report files
        files = {
            "txt": txt_path,
            "html": html_path,
            "pdf": pdf_path,
            "sarif": sarif_path,
        }
        manifest = self._manifest(report, files)
        manifest_path = directory / "manifest.json"
        atomic_write_json(manifest_path, manifest)

        return {
            "txt": str(txt_path),
            "html": str(html_path),
            "pdf": str(pdf_path),
            "sarif": str(sarif_path),
            "manifest": str(manifest_path),
        }

    def delete_bundle(self, scan_id: str) -> None:
        directory = self.root / scan_id
        if not directory.exists():
            return
        for child in directory.iterdir():
            try:
                child.unlink(missing_ok=True)
            except Exception:
                continue
        try:
            directory.rmdir()
        except Exception:
            pass

    def history_for_target(self, target: str) -> list[dict[str, Any]]:
        reports: list[dict[str, Any]] = []
        scans_dir = self.root.parent / "scans"
        for path in scans_dir.glob("*.json"):
            try:
                report = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            if report.get("target") != target:
                continue
            reports.append(report)
        reports.sort(key=self._history_sort_key, reverse=True)

        rows: list[dict[str, Any]] = []
        for index, report in enumerate(reports):
            previous = reports[index + 1] if index + 1 < len(reports) else None
            fingerprint_delta = self._history_fingerprint_delta(report, previous)
            row = {
                "id": report.get("id"),
                "target": report.get("target"),
                "status": report.get("status"),
                "created_at": report.get("created_at"),
                "updated_at": report.get("updated_at"),
                "findings_total": len(report.get("findings") or []),
                "severity_breakdown": self._severity_breakdown(report),
                "highest_risk_score": self._highest_risk_score(report),
                "average_risk_score": self._average_risk_score(report),
                "overall_posture_score": (report.get("summary") or {}).get("overall_posture_score"),
                "top_categories": self._top_categories(report),
                "recurring_fingerprints": fingerprint_delta["recurring"],
                "new_fingerprints": fingerprint_delta["new"],
                "resolved_fingerprints": fingerprint_delta["resolved"],
                "delta": self._history_delta(report, previous),
                "remediation_priorities": self._remediation_priority_items(report),
                "technology_products": self._technology_products(report),
                "cve_count": len((report.get("summary") or {}).get("cve_matches") or []),
            }
            rows.append(row)
        return rows

    @staticmethod
    def _parse_dt(value: Any) -> datetime:
        text = str(value or "").strip()
        if not text:
            return datetime.min.replace(tzinfo=UTC)
        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00"))
        except Exception:
            return datetime.min.replace(tzinfo=UTC)

    def _history_sort_key(self, row: dict[str, Any]) -> datetime:
        return self._parse_dt(row.get("updated_at") or row.get("created_at") or row.get("id"))

    def _txt_report(self, report: dict[str, Any]) -> str:
        summary = report.get("summary") or {}
        findings = self._sorted_findings(report)
        severity = self._severity_breakdown(report)
        lines = [
            "Vulnerability Assessment and Penetration Testing Report",
            "=" * 82,
            f"Client / Target: {report.get('target', 'n/a')}",
            f"Assessment Date: {self._report_date(report)}",
            "Prepared By: Astra-Scan",
            "Created by Dhuranjaya",
            "",
            "About",
            "-" * 82,
            self._about_text(),
            "",
            "Private and Confidential",
            "-" * 82,
            self._confidentiality_text(report.get('target', 'the assessed target')),
            "",
            "Table of Contents",
            "-" * 82,
            *self._toc_items(),
            "",
            "1. Web Application Penetration Testing",
            "-" * 82,
            "1.1 Executive Summary",
            self._executive_summary(report),
            "",
            "1.2 Background",
            self._background_text(report.get('target', 'the assessed target')),
            "",
            "1.3 Objectives",
            "- Identify exploitable vulnerabilities and security control gaps.",
            "- Assess risk, business impact, exploitability, and evidence confidence.",
            "- Provide actionable remediation guidance for the project team.",
            "",
            "1.4 Scope of Assessment",
            f"URLs: {report.get('target', 'n/a')}",
            "Tests: information gathering, endpoint discovery, form analysis, input validation testing, injection checks, security header review, network service exposure analysis, API posture review, technology fingerprinting, and professional reporting.",
            "",
            "1.5 Out of Scope",
            "- Social engineering",
            "- Denial-of-service or destructive testing",
            "- Unauthorized data modification",
            "- Vulnerability fixes",
            "",
            "1.6 Tools Used",
            "- Astra-Scan native scanner",
            "- Native crawler, form analyzer, API and header assessment engines",
            "- Response comparison, technology fingerprinting, CVE enrichment, and reporting engines",
            "",
            "1.7 Summary of Findings",
            "-" * 82,
            self._summary_sentence(report),
            self._normalization_note(report),
            "S. No. | Name | Affected URL | Severity | Risk Score | Status",
        ]
        for index, finding in enumerate(findings, 1):
            lines.append(f"{index}. | {finding.get('title', 'Finding')} | {self._affected_summary(finding)} | {str(finding.get('severity', 'info')).upper()} | {float(finding.get('risk_score', 0.0) or 0.0):.1f}/10 | Unresolved")
        if not findings:
            lines.append("No vulnerabilities recorded.")
        lines += [
            "",
            "Severity Totals",
            f"CRITICAL: {severity.get('critical', 0)}",
            f"HIGH: {severity.get('high', 0)}",
            f"MEDIUM: {severity.get('medium', 0)}",
            f"LOW: {severity.get('low', 0)}",
            f"INFO: {severity.get('info', 0)}",
            "",
            "2. Vulnerability Details",
            "-" * 82,
        ]
        for index, finding in enumerate(findings, 1):
            lines.extend(self._finding_text_block(index, finding))
        if not findings:
            lines.append("No vulnerability details are available.")
        lines += ["", "2.1 Module Evidence Summary", "-" * 82, *self._module_evidence_text(summary)]
        lines += ["", "2.2 Intelligence Summary", "-" * 82]
        lines.extend([
            f"Executive Summary: {self._executive_summary(report)}",
            f"Technical Summary: {self._technical_summary(report)}",
            f"Trend Summary: {self._trend_snapshot(str(report.get('id') or ''), report.get('target'))}",
            f"Highest Risk: {self._highest_risk_score(report):.1f}/10",
            f"Average Risk: {self._average_risk_score(report):.1f}/10",
            f"Confidence Breakdown: {self._flat_breakdown(self._confidence_breakdown(report))}",
            f"Severity Breakdown: critical={self._severity_breakdown(report).get('critical', 0)}, high={self._severity_breakdown(report).get('high', 0)}, medium={self._severity_breakdown(report).get('medium', 0)}, low={self._severity_breakdown(report).get('low', 0)}, info={self._severity_breakdown(report).get('info', 0)}",
            f"Category Breakdown: {self._flat_breakdown(self._category_breakdown(report))}",
            f"ML Classification Summary: {self._ml_classification_summary(summary)}",
            f"ML Dataset Summary: {self._ml_dataset_summary(summary)}",
            f"CVE Matches: {self._cve_summary(summary)}",
            f"Technology Inventory: {self._technology_inventory(summary)}",
            f"Attack Surface Summary: {self._attack_surface_summary(report)}",
            f"Advanced Posture Summary: {self._advanced_posture_summary(summary)}",
            f"Finding Families: {self._finding_families_summary(report)}",
            f"Remediation Priorities: {self._remediation_priorities(report)}",
            f"Report Integrity: {self._integrity_summary(report)}",
            f"JavaScript Assets Discovered: {summary.get('javascript_assets_discovered', 0)}",
            f"JavaScript Routes Discovered: {summary.get('javascript_routes_discovered', 0)}",
            f"JavaScript Route Inventory: {self._javascript_route_inventory(summary)}",
            f"Surface Probe Pages Reviewed: {summary.get('surface_probe_pages_reviewed', 0)}",
            f"Passive Pages Reviewed: {summary.get('passive_pages_reviewed', 0)}",
            "",
            "2.3 Attack Surface Inventory",
            "-" * 82,
            *self._attack_surface_inventory_text(summary),
            "",
            "2.4 Remediation Roadmap",
            "-" * 82,
            *self._remediation_roadmap_text(report),
            "",
            "2.5 Module Coverage Appendix",
            "-" * 82,
            *self._module_coverage_appendix_text(summary),
            "",
            "3. Testing Methodology",
            "-" * 82,
            self._methodology_text(),
            "",
            "4. Common Vulnerabilities",
            "-" * 82,
            self._common_vulnerabilities_text(),
            "",
            "5. Risk Assessment",
            "-" * 82,
            self._risk_assessment_text(),
            "",
            "6. Terms and Conditions",
            "-" * 82,
            self._terms_text(),
            "",
            "Astra-Scan attribution: Created by Dhuranjaya",
        ])
        return "\n".join(lines)

    def _html_report(self, report: dict[str, Any]) -> str:
        summary = report.get("summary") or {}
        findings = self._sorted_findings(report)
        sev = {
            "CRITICAL": self._severity_breakdown(report).get("critical", 0),
            "HIGH": self._severity_breakdown(report).get("high", 0),
            "MEDIUM": self._severity_breakdown(report).get("medium", 0),
            "LOW": self._severity_breakdown(report).get("low", 0),
            "INFO": self._severity_breakdown(report).get("info", 0),
        }
        rows = "".join(
            f"<tr><td>{idx}</td><td>{self._safe(item.get('title','Finding'))}</td><td>{self._safe(self._affected_summary(item))}</td><td class='sev-{str(item.get('severity','info')).upper()}'>{self._safe(str(item.get('severity','info')).upper())}</td><td>{float(item.get('risk_score',0.0) or 0.0):.1f}/10</td><td>Unresolved</td></tr>"
            for idx, item in enumerate(findings, 1)
        )
        logo_data_uri = self._logo_data_uri()
        logo_css = (
            f".report-watermark{{position:absolute;left:50%;top:50%;width:min(420px,58vw);aspect-ratio:3/1;transform:translate(-50%,-50%);background:url('{logo_data_uri}') center center/contain no-repeat;opacity:.16;pointer-events:none;z-index:20}}"
            if logo_data_uri
            else ""
        )
        logo_markup = "<div class='report-watermark' aria-hidden='true'></div>" if logo_data_uri else ""
        details = "".join(
            f"<section class='report-page'>{logo_markup}{self._finding_html(index, finding)}</section>"
            for index, finding in enumerate(findings, 1)
        )
        return f"""<!doctype html><html><head><meta charset='utf-8'/><meta name='viewport' content='width=device-width,initial-scale=1'/>
<title>Astra-Scan VAPT Report - {self._safe(report.get('target','n/a'))}</title>
<style>
body{{margin:0;background:#f4f6fa;color:#172033;font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:1.52}}{logo_css}.report-document{{max-width:1050px;margin:0 auto}}.report-page{{position:relative;min-height:1122px;background:white;padding:44px 56px;margin:0 auto 22px;box-shadow:0 12px 42px #1f29371f;box-sizing:border-box;overflow:hidden}}.report-page>*:not(.report-watermark){{position:relative;z-index:10}}.cover{{min-height:900px;display:flex;flex-direction:column;justify-content:center;border-bottom:8px solid #123a6f}}h1{{font-size:38px;color:#123a6f;margin:0 0 18px}}h2,h3,h4,h5{{font-size:18px;font-weight:700;color:#123a6f;margin-top:28px}}h2{{border-bottom:2px solid #d7deea;padding-bottom:8px}}.muted{{color:#5b677a}}.conf{{background:#f1f5fb;border-left:5px solid #123a6f;padding:14px;margin:18px 0}}table{{border-collapse:collapse;width:100%;margin:14px 0;table-layout:fixed}}th,td{{border:1px solid #b7c2d2;padding:9px;vertical-align:top;overflow-wrap:anywhere;word-break:break-word;font-size:14px}}th{{background:#123a6f;color:white;text-align:left;font-weight:700}}.toc td{{border:0;border-bottom:1px dotted #aeb8c8}}.charts{{display:grid;grid-template-columns:250px 1fr;gap:28px;align-items:center}}.pie{{width:220px;height:220px;border-radius:50%;background:{self._conic_gradient(sev)};border:1px solid #9aa9bd}}.legend span{{display:block;margin:7px 0}}.legend i{{display:inline-block;width:13px;height:13px;margin-right:8px}}.barrow{{display:grid;grid-template-columns:95px 1fr 36px;gap:8px;align-items:center;margin:8px 0}}.bar{{height:18px;background:#e5e7eb}}.bar b{{display:block;height:18px}}.sev-CRITICAL{{color:#c00000;font-weight:bold}}.sev-HIGH{{color:#ff0000;font-weight:bold}}.sev-MEDIUM{{color:#9a6b00;font-weight:bold}}.sev-LOW{{color:#3d7b16;font-weight:bold}}.sev-INFO{{color:#1f5f99;font-weight:bold}}.finding{{page-break-inside:avoid;border-top:4px solid #123a6f;margin-top:24px;padding-top:10px}}.param th:first-child{{width:170px}}.evidence-wrap{{margin-top:8px}}.evidence-card{{border:1px solid #cbd5e1;background:rgba(248,250,252,.86);margin:10px 0;padding:12px;page-break-inside:avoid}}.evidence-grid{{display:grid;grid-template-columns:190px minmax(0,1fr);border-top:1px solid #d7deea;border-left:1px solid #d7deea}}.evidence-label,.evidence-value{{padding:9px;border-right:1px solid #d7deea;border-bottom:1px solid #d7deea;font-size:14px;overflow-wrap:anywhere;word-break:break-word}}.evidence-label{{font-weight:700;background:rgba(234,240,248,.9);color:#123a6f}}.evidence-value{{background:rgba(255,255,255,.86)}}.proof-code{{white-space:pre-wrap;background:rgba(255,255,255,.86);border:1px solid #d7deea;padding:10px;overflow-wrap:anywhere;word-break:break-word;font-family:Consolas,monospace;font-size:14px}}pre{{white-space:pre-wrap;background:rgba(243,246,251,.86);border:1px solid #cbd5e1;padding:10px;overflow:auto;overflow-wrap:anywhere;word-break:break-word;font-size:14px}}.footer{{margin-top:38px;border-top:1px solid #cbd5e1;padding-top:12px;color:#667085}}@media print{{body{{background:white}}.report-document{{max-width:none}}.report-watermark{{width:320px;-webkit-print-color-adjust:exact;print-color-adjust:exact}}.report-page{{box-shadow:none;margin:0;min-height:100vh;page-break-after:always;break-after:page;overflow:hidden}}}}
</style></head><body><main class='report-document'>
<section class='report-page'>{logo_markup}<div class='cover'><h1>Vulnerability Assessment and<br/>Penetration Testing Report</h1><p><b>Client / Target:</b> {self._safe(report.get('target','n/a'))}</p><p><b>Assessment Date:</b> {self._safe(self._report_date(report))}</p><p><b>Prepared By:</b> Astra-Scan</p><p class='muted'>Created by Dhuranjaya</p></div></section>
<section class='report-page'>{logo_markup}<h2>About Astra-Scan</h2><p>{self._safe(self._about_text())}</p><div class='conf'><b>Private and Confidential.</b> {self._safe(self._confidentiality_text(report.get('target','the assessed target')))}</div>
<h2>Table of Contents</h2><table class='toc'>{''.join(f'<tr><td>{self._safe(item)}</td></tr>' for item in self._toc_items())}</table></section>
<section class='report-page'>{logo_markup}<h2>1. Web Application Penetration Testing</h2><h3>1.1 Executive Summary</h3><p>{self._safe(self._executive_summary(report))}</p><h3>1.2 Background</h3><p>{self._safe(self._background_text(report.get('target','the assessed target')))}</p><h3>1.3 Objectives</h3><ul><li>Identify exploitable vulnerabilities and security control gaps.</li><li>Assess risk, business impact, exploitability, and evidence confidence.</li><li>Provide actionable remediation guidance for the project team.</li></ul>
<h3>1.4 Scope of Assessment</h3><table><tr><th>Parameter</th><th>Description</th></tr><tr><td>URL</td><td>{self._safe(report.get('target','n/a'))}</td></tr><tr><td>Accessibility</td><td>Internet</td></tr><tr><td>Environment</td><td>Production or supplied target environment</td></tr><tr><td>Assessment Type</td><td>Web application vulnerability assessment and penetration testing</td></tr></table>
<h3>1.5 Out of Scope</h3><ul><li>Social engineering</li><li>Denial-of-service or destructive testing</li><li>Unauthorized data modification</li><li>Vulnerability fixes</li></ul>
<h3>1.6 Tools Used</h3><ul><li>Astra-Scan native scanner</li><li>Native crawler, form analyzer, API and header assessment engines</li><li>Response comparison, technology fingerprinting, CVE enrichment, and reporting engines</li></ul>
<h3>1.7 Summary of Findings</h3><p>{self._safe(self._summary_sentence(report))}</p><p class='muted'>{self._safe(self._normalization_note(report))}</p><table><tr><th>S. No.</th><th>Name</th><th>Affected URL</th><th>Severity</th><th>Risk Score</th><th>Status</th></tr>{rows or '<tr><td colspan="6">No vulnerabilities recorded.</td></tr>'}</table>
<div class='charts'><div class='pie'></div><div class='legend'>{self._severity_legend_html(sev)}{self._bar_chart_html(sev)}</div></div></section>
{details or f"<section class='report-page'>{logo_markup}<h2>2. Vulnerability Details</h2><p>No vulnerability details are available.</p></section>"}
<section class='report-page'>{logo_markup}<h2>2.1 Module Evidence Summary</h2>{self._module_evidence_html(summary)}
<h2>2.2 Intelligence Summary</h2><p><strong>Executive Summary:</strong> {self._safe(self._executive_summary(report))}</p><p><strong>Technical Summary:</strong> {self._safe(self._technical_summary(report))}</p><p><strong>Trend Summary:</strong> {self._safe(self._trend_snapshot(str(report.get('id') or ''), report.get('target')))}</p><p><strong>Highest Risk:</strong> {self._highest_risk_score(report):.1f}/10</p><p><strong>Average Risk:</strong> {self._average_risk_score(report):.1f}/10</p><p><strong>Confidence Breakdown:</strong> {self._safe(self._flat_breakdown(self._confidence_breakdown(report)))}</p><p><strong>Severity Breakdown:</strong> critical={self._severity_breakdown(report).get('critical', 0)} | high={self._severity_breakdown(report).get('high', 0)} | medium={self._severity_breakdown(report).get('medium', 0)} | low={self._severity_breakdown(report).get('low', 0)} | info={self._severity_breakdown(report).get('info', 0)}</p><p><strong>Category Breakdown:</strong> {self._safe(self._flat_breakdown(self._category_breakdown(report)))}</p><p><strong>JavaScript Assets:</strong> {summary.get('javascript_assets_discovered', 0)}</p><p><strong>JavaScript Routes:</strong> {summary.get('javascript_routes_discovered', 0)}</p><p><strong>JavaScript Route Inventory:</strong> {self._safe(self._javascript_route_inventory(summary))}</p><p><strong>Surface Probe Pages Reviewed:</strong> {summary.get('surface_probe_pages_reviewed', 0)}</p><p><strong>Passive Pages Reviewed:</strong> {summary.get('passive_pages_reviewed', 0)}</p><p><strong>Attack Surface Summary:</strong> {self._safe(self._attack_surface_summary(report))}</p><p><strong>Advanced Posture Summary:</strong> {self._safe(self._advanced_posture_summary(summary))}</p><p><strong>ML Dataset Summary:</strong> {self._safe(self._ml_dataset_summary(summary))}</p><p><strong>Remediation Priorities:</strong> {self._safe(self._remediation_priorities(report))}</p><table class='param'><tr><th>Metric</th><th>Value</th></tr>{self._intelligence_rows_html(report)}</table></section>
<section class='report-page'>{logo_markup}<h2>2.3 Attack Surface Inventory</h2>{self._attack_surface_inventory_html(summary)}
<h2>2.4 Remediation Roadmap</h2>{self._remediation_roadmap_html(report)}
<h2>2.5 Module Coverage Appendix</h2>{self._module_coverage_appendix_html(summary)}</section>
<section class='report-page'>{logo_markup}<h2>3. Testing Methodology</h2><p>{self._safe(self._methodology_text())}</p>
<h2>4. Common Vulnerabilities</h2><p>{self._safe(self._common_vulnerabilities_text())}</p>
<h2>5. Risk Assessment</h2><p>{self._safe(self._risk_assessment_text())}</p>
<h2>6. Terms and Conditions</h2><p>{self._safe(self._terms_text())}</p>
<p class='footer'>Astra-Scan attribution: Created by Dhuranjaya</p></section></main></body></html>"""

    def _add_watermark(self, canvas, doc):
        self._draw_logo_watermark(canvas, doc.pagesize, alpha=0.16)

    def _add_watermark_overlay(self, canvas):
        self._draw_logo_watermark(canvas, canvas._pagesize, alpha=0.16)

    def _draw_logo_watermark(self, canvas, pagesize, *, alpha: float) -> None:
        logo_path = self._logo_path()
        if logo_path:
            canvas.saveState()
            page_width, page_height = pagesize
            image = ImageReader(str(logo_path))
            image_width, image_height = image.getSize()
            max_width = page_width * 0.62
            max_height = page_height * 0.28
            scale = min(max_width / image_width, max_height / image_height)
            logo_width = image_width * scale
            logo_height = image_height * scale
            x = (page_width - logo_width) / 2
            y = (page_height - logo_height) / 2
            canvas.setFillAlpha(alpha)
            canvas.drawImage(image, x, y, width=logo_width, height=logo_height, mask="auto")
            canvas.setFillAlpha(1.0)
            canvas.restoreState()

    @staticmethod
    def _logo_path() -> Path | None:
        root = Path(__file__).resolve().parents[3]
        candidates = [
            root / "frontend_runtime" / "public" / "brand" / "astra-scan.png",
            root / "frontend_runtime" / "public" / "favicon.png",
            root / "frontend" / "public" / "brand" / "astra-scan.png",
            root / "frontend" / "static" / "astra-scan.png",
            root / "frontend" / "public" / "favicon.png",
        ]
        for path in candidates:
            if path.is_file():
                return path
        return None

    def _logo_data_uri(self) -> str:
        logo_path = self._logo_path()
        if not logo_path:
            return ""
        mime_type = "image/png" if logo_path.suffix.lower() == ".png" else "image/jpeg"
        encoded = base64.b64encode(logo_path.read_bytes()).decode("ascii")
        return f"data:{mime_type};base64,{encoded}"

    def _pdf_report(self, report: dict[str, Any], output_path: Path) -> None:
        summary = report.get("summary") or {}
        findings = report.get("findings") or []
        styles = getSampleStyleSheet()
        styles.add(ParagraphStyle(name="CoverTitle", parent=styles["Title"], fontSize=28, leading=34, alignment=TA_CENTER, textColor=colors.HexColor("#123a6f"), spaceAfter=24))
        styles["Normal"].fontSize = 14
        styles["Normal"].leading = 18
        for name in ("Heading1", "Heading2", "Heading3"):
            styles[name].fontSize = 18
            styles[name].leading = 22
            styles[name].fontName = "Helvetica-Bold"
        styles.add(ParagraphStyle(name="EvidenceTitle", parent=styles["Heading3"], fontSize=18, leading=22, fontName="Helvetica-Bold", textColor=colors.HexColor("#123a6f"), spaceBefore=4, spaceAfter=6))
        styles.add(ParagraphStyle(name="EvidenceLabel", parent=styles["Normal"], fontSize=14, leading=18, fontName="Helvetica-Bold", textColor=colors.HexColor("#123a6f"), wordWrap="CJK", splitLongWords=1))
        styles.add(ParagraphStyle(name="EvidenceValue", parent=styles["Normal"], fontSize=14, leading=18, wordWrap="CJK", splitLongWords=1))
        styles.add(ParagraphStyle(name="Tiny", parent=styles["Normal"], fontSize=10, leading=12))
        doc = SimpleDocTemplate(str(output_path), pagesize=A4, rightMargin=0.55 * inch, leftMargin=0.55 * inch, topMargin=0.55 * inch, bottomMargin=0.55 * inch)
        story: list[Any] = [
            Spacer(1, 2.0 * inch),
            Paragraph("Vulnerability Assessment and<br/>Penetration Testing Report", styles["CoverTitle"]),
            Paragraph(f"<b>Client / Target:</b> {self._safe(report.get('target','n/a'))}", styles["Normal"]),
            Paragraph(f"<b>Assessment Date:</b> {self._safe(self._report_date(report))}", styles["Normal"]),
            Paragraph("<b>Prepared By:</b> Astra-Scan", styles["Normal"]),
            Paragraph("Created by Dhuranjaya", styles["Normal"]),
            PageBreak(),
            Paragraph("About Astra-Scan", styles["Heading1"]),
            Paragraph(self._safe(self._about_text()), styles["Normal"]),
            Spacer(1, 10),
            Paragraph("Private and Confidential", styles["Heading2"]),
            Paragraph(self._safe(self._confidentiality_text(report.get('target','the assessed target'))), styles["Normal"]),
            PageBreak(),
            Paragraph("Table of Contents", styles["Heading1"]),
            self._toc_table(),
            PageBreak(),
            Paragraph("1. Web Application Penetration Testing", styles["Heading1"]),
            Paragraph("1.1 Executive Summary", styles["Heading2"]),
            Paragraph(self._safe(self._executive_summary(report)), styles["Normal"]),
            Paragraph("1.2 Background", styles["Heading2"]),
            Paragraph(self._safe(self._background_text(report.get('target','the assessed target'))), styles["Normal"]),
            Paragraph("1.3 Objectives", styles["Heading2"]),
            self._bullet_table([
                "Identify exploitable vulnerabilities and security control gaps.",
                "Assess risk, business impact, exploitability, and evidence confidence.",
                "Provide actionable remediation guidance for the project team.",
            ]),
            Paragraph("1.4 Scope of Assessment", styles["Heading2"]),
            self._basic_table([["Parameter", "Description"], ["URL", report.get("target", "n/a")], ["Accessibility", "Internet"], ["Environment", "Production or supplied target environment"], ["Assessment Type", "Web application VAPT"]], header=True, widths=[1.7 * inch, 4.35 * inch]),
            Paragraph("1.5 Out of Scope", styles["Heading2"]),
            self._bullet_table(["Social engineering", "Denial-of-service or destructive testing", "Unauthorized data modification", "Vulnerability fixes"]),
            Paragraph("1.6 Tools Used", styles["Heading2"]),
            self._bullet_table(["Astra-Scan native scanner", "Native crawler, form analyzer, API and header assessment engines", "Response comparison, technology fingerprinting, CVE enrichment, and reporting engines"]),
            Paragraph("1.7 Summary of Findings", styles["Heading2"]),
            Paragraph(self._safe(self._summary_sentence(report)), styles["Normal"]),
            Paragraph(self._safe(self._normalization_note(report)), styles["Normal"]),
            self._findings_summary_table(findings),
            Spacer(1, 10),
            self._severity_pie({"CRITICAL": self._severity_breakdown(report).get("critical", 0), "HIGH": self._severity_breakdown(report).get("high", 0), "MEDIUM": self._severity_breakdown(report).get("medium", 0), "LOW": self._severity_breakdown(report).get("low", 0), "INFO": self._severity_breakdown(report).get("info", 0)}),
            Spacer(1, 10),
            self._severity_bar({"CRITICAL": self._severity_breakdown(report).get("critical", 0), "HIGH": self._severity_breakdown(report).get("high", 0), "MEDIUM": self._severity_breakdown(report).get("medium", 0), "LOW": self._severity_breakdown(report).get("low", 0), "INFO": self._severity_breakdown(report).get("info", 0)}),
            PageBreak(),
            Paragraph("2. Vulnerability Details", styles["Heading1"]),
        ]
        if not findings:
            story.append(Paragraph("No vulnerability details are available.", styles["Normal"]))
        for index, finding in enumerate(findings, 1):
            story.extend(self._finding_pdf_block(index, finding, styles))
        story.extend([
            Paragraph("2.1 Module Evidence Summary", styles["Heading1"]),
            self._basic_table([["Module", "Evidence"], *self._module_evidence_rows(summary)], header=True, widths=[1.8 * inch, 4.2 * inch]),
            Paragraph("2.2 Intelligence Summary", styles["Heading1"]),
            self._basic_table([["Metric", "Value"], *self._intelligence_rows(report)], header=True, widths=[1.85 * inch, 4.15 * inch]),
            PageBreak(),
            Paragraph("3. Testing Methodology", styles["Heading1"]),
            Paragraph(self._safe(self._methodology_text()), styles["Normal"]),
            Paragraph("4. Common Vulnerabilities", styles["Heading1"]),
            Paragraph(self._safe(self._common_vulnerabilities_text()), styles["Normal"]),
            Paragraph("5. Risk Assessment", styles["Heading1"]),
            Paragraph(self._safe(self._risk_assessment_text()), styles["Normal"]),
            Paragraph("6. Terms and Conditions", styles["Heading1"]),
            Paragraph(self._safe(self._terms_text()), styles["Normal"]),
            Spacer(1, 12),
            Paragraph("Astra-Scan attribution: Created by Dhuranjaya", styles["Tiny"]),
        ])
        doc.build(story, canvasmaker=lambda *args, **kwargs: WatermarkCanvas(*args, watermark_drawer=self._add_watermark_overlay, **kwargs))

    def _report_date(self, report: dict[str, Any]) -> str:
        return str(report.get("updated_at") or report.get("created_at") or "n/a").split("T", 1)[0]

    @staticmethod
    def _about_text() -> str:
        return "Astra-Scan is an enterprise web vulnerability assessment platform that performs reconnaissance, crawling, security header analysis, payload-driven testing, API checks, technology fingerprinting, evidence collection, and professional reporting for authorized security assessments."

    @staticmethod
    def _confidentiality_text(target: Any) -> str:
        return f"This report is confidential and intended only for the authorized owner or assessor of {target}. The contents must not be copied, distributed, or disclosed to third parties without permission."

    @staticmethod
    def _background_text(target: Any) -> str:
        return f"This assessment was performed against {target} to identify exploitable vulnerabilities and insufficiently configured security controls using automated and heuristic web application testing techniques."

    @staticmethod
    def _toc_items() -> list[str]:
        return [
            "1. Web Application Penetration Testing",
            "1.1 Executive Summary",
            "1.2 Background",
            "1.3 Objectives",
            "1.4 Scope of Assessment",
            "1.5 Out of Scope",
            "1.6 Tools Used",
            "1.7 Summary of Findings",
            "2. Vulnerability Details",
            "2.1 Module Evidence Summary",
            "2.2 Intelligence Summary",
            "3. Testing Methodology",
            "4. Common Vulnerabilities",
            "5. Risk Assessment",
            "6. Terms and Conditions",
        ]

    def _summary_sentence(self, report: dict[str, Any]) -> str:
        sev = self._severity_breakdown(report)
        findings = report.get("findings") or []
        return (
            f"The target was exposed to {len(findings)} finding(s): "
            f"{sev.get('critical', 0)} Critical, {sev.get('high', 0)} High, "
            f"{sev.get('medium', 0)} Medium, {sev.get('low', 0)} Low, and {sev.get('info', 0)} Informational."
        )

    def _normalization_note(self, report: dict[str, Any]) -> str:
        summary = report.get("summary") or {}
        raw = int(summary.get("raw_findings_total", len(report.get("findings") or [])) or 0)
        unique = len(report.get("findings") or [])
        removed = max(0, raw - unique)
        if raw <= unique:
            return "Raw scanner evidence was normalized by vulnerability class, affected route, parameter, and evidence strength; no duplicate reportable findings were removed."
        return f"Raw scanner evidence was normalized by vulnerability class, affected route, parameter, and evidence strength. This report presents {unique} reportable finding(s) from {raw} raw observation(s); {removed} duplicate or lower-strength observation(s) were consolidated."

    @staticmethod
    def _affected_summary(finding: dict[str, Any]) -> str:
        urls = [str(url) for url in (finding.get("affected_urls") or []) if str(url).strip()]
        if len(urls) > 1:
            return f"{len(urls)} affected instance(s); primary: {urls[0]}"
        return urls[0] if urls else str(finding.get("url", ""))

    @staticmethod
    def _affected_instances_text(finding: dict[str, Any], limit: int = 12) -> str:
        urls = [str(url) for url in (finding.get("affected_urls") or []) if str(url).strip()]
        if not urls:
            return str(finding.get("url", ""))
        rows = [f"{index}. {url}" for index, url in enumerate(urls[:limit], 1)]
        if len(urls) > limit:
            rows.append(f"... {len(urls) - limit} additional instance(s) retained in JSON artifacts")
        return "\n".join(rows)

    def _finding_text_block(self, index: int, finding: dict[str, Any]) -> list[str]:
        return [
            f"2.{index} {finding.get('title', 'Finding')}",
            "Parameter | Description",
            f"Severity | {str(finding.get('severity', 'info')).upper()}",
            f"Impact | {finding.get('description', '')}",
            f"Risk Score | {float(finding.get('risk_score', 0.0) or 0.0):.1f}/10",
            f"Affected URL | {self._affected_summary(finding)}",
            f"Affected Instances | {self._affected_instances_text(finding)}",
            f"CWE / OWASP | {finding.get('cwe_id', '')} / {finding.get('owasp_category', '')}",
            f"Validation Payloads | {finding.get('evidence', {}).get('payload') or 'See request/response proof'}",
            f"Threat | {finding.get('description', '')}",
            f"How Confirmed | {self._finding_classification_summary(finding)}",
            "Steps to Reproduce",
            f"1. Access the affected URL: {finding.get('url', '')}",
            "2. Submit or observe the structured proof shown in the Evidence section.",
            f"3. Confirm that the behavior matches the finding: {finding.get('description', '')}",
            "Evidence",
            self._evidence_text(finding),
            "Resolution of Vulnerability",
            f"What/Where To Fix: Application route or security configuration listed above.",
            f"Exact Remediation: {finding.get('remediation', '')}",
            "Authoritative References",
            *[f"- {ref}" for ref in (finding.get('references') or [])],
            "",
        ]

    def _module_evidence_rows(self, summary: dict[str, Any]) -> list[list[str]]:
        tech = self._technology_inventory(summary)
        open_ports = self._open_ports_summary(summary)
        js_routes = self._javascript_route_inventory(summary)
        advanced = self._advanced_posture_summary(summary)
        return [
            ["Technology Fingerprinting", tech],
            ["Network / Service Exposure", open_ports],
            ["JavaScript Route Discovery", js_routes],
            ["Pages and Forms", f"pages={summary.get('pages_discovered', 0)}, forms_discovered={summary.get('forms_discovered', 0)}, forms_tested={summary.get('forms_tested', 0)}"],
            ["API / Surface Probing", f"surface_probe_pages_reviewed={summary.get('surface_probe_pages_reviewed', 0)}, parameterized_candidates={summary.get('parameterized_candidates', 0)}"],
            ["Advanced API / Abuse Review", advanced],
            ["CVE / ML Enrichment", f"cve_matches={len(summary.get('cve_matches') or [])}, ml_model={((summary.get('ml_classification') or {}).get('model') or 'n/a')}"],
        ]

    def _module_evidence_text(self, summary: dict[str, Any]) -> list[str]:
        return [f"{module}: {value}" for module, value in self._module_evidence_rows(summary)]

    def _module_evidence_html(self, summary: dict[str, Any]) -> str:
        rows = "".join(f"<tr><th>{self._safe(module)}</th><td>{self._safe(value)}</td></tr>" for module, value in self._module_evidence_rows(summary))
        return f"<table class='param'>{rows}</table>"

    def _intelligence_rows(self, report: dict[str, Any]) -> list[list[str]]:
        summary = report.get("summary") or {}
        return [
            ["ML Classification Summary", self._ml_classification_summary(summary)],
            ["CVE Matches", self._cve_summary(summary)],
            ["Technology Inventory", self._technology_inventory(summary)],
            ["Attack Surface Summary", self._attack_surface_summary(report)],
            ["Advanced Posture Summary", self._advanced_posture_summary(summary)],
            ["Finding Families", self._finding_families_summary(report)],
            ["Remediation Priorities", self._remediation_priorities(report)],
            ["Report Integrity", self._integrity_summary(report)],
            ["Trend Summary", self._trend_snapshot(str(report.get('id') or ''), report.get('target'))],
        ]

    def _intelligence_rows_html(self, report: dict[str, Any]) -> str:
        return "".join(f"<tr><th>{self._safe(label)}</th><td>{self._safe(value)}</td></tr>" for label, value in self._intelligence_rows(report))

    @staticmethod
    def _report_basename(target: Any) -> str:
        text = str(target or "target").strip().lower()
        for prefix in ("https://", "http://"):
            if text.startswith(prefix):
                text = text[len(prefix):]
        text = text.strip("/").split("/", 1)[0] or "target"
        safe = "".join(char if char.isalnum() or char in {".", "-"} else "-" for char in text).strip("-") or "target"
        return f"{safe}-Astra-Scan"

    def _sorted_findings(self, report: dict[str, Any]) -> list[dict[str, Any]]:
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings = list(report.get("findings") or [])
        return sorted(
            findings,
            key=lambda finding: (
                severity_order.get(str(finding.get("severity") or "info").lower(), 5),
                -float(finding.get("risk_score", 0.0) or 0.0),
                -int(finding.get("instance_count", 1) or 1),
                str(finding.get("title") or ""),
            ),
        )

    def _finding_html(self, index: int, finding: dict[str, Any]) -> str:
        rows = [
            ("Severity", str(finding.get("severity", "info")).upper()),
            ("Impact", str(finding.get("description", ""))),
            ("Risk Score", f"{float(finding.get('risk_score', 0.0) or 0.0):.1f}/10"),
            ("Affected URL", self._affected_summary(finding)),
            ("Affected Instances", self._affected_instances_text(finding)),
            ("CWE / OWASP", f"{finding.get('cwe_id', '')} / {finding.get('owasp_category', '')}"),
            ("Validation Payloads", str((finding.get("evidence") or {}).get("payload") or "See request/response proof")),
            ("Threat", str(finding.get("description", ""))),
            ("How Confirmed", self._finding_classification_summary(finding)),
        ]
        table_rows = "".join(f"<tr><th>{self._safe(key)}</th><td>{self._safe(value)}</td></tr>" for key, value in rows)
        return f"<section class='finding'><h3>2.{index} {self._safe(finding.get('title', 'Finding'))}</h3><table class='param'>{table_rows}</table><h4>Steps to Reproduce</h4><ol><li>Access the affected URL: {self._safe(finding.get('url', ''))}</li><li>Submit or observe the recorded payload/evidence shown below.</li><li>Confirm the behavior matches: {self._safe(finding.get('description', ''))}</li></ol><h4>Evidence</h4>{self._evidence_html(finding)}<h4>Resolution of Vulnerability</h4><p><b>What/Where To Fix:</b> Application route or security configuration listed above.</p><p>{self._safe(finding.get('remediation', ''))}</p><h4>Authoritative References</h4><ul>{''.join(f'<li>{self._safe(ref)}</li>' for ref in (finding.get('references') or [])) or '<li>No public reference mapped.</li>'}</ul></section>"

    def _evidence_sections(self, finding: dict[str, Any]) -> list[tuple[str, list[tuple[str, str]]]]:
        evidence = finding.get("evidence") or {}
        request_parameters = self._compact_json_block(evidence.get("request_parameters") or {}, max_chars=900)
        response_headers = self._compact_headers(evidence.get("response_headers") or {}, max_items=16, max_chars=1200)
        response_excerpt = self._limit_text_block(str(evidence.get("response_excerpt") or ""), max_chars=1400)
        evidence_notes = self._limit_text_block(" | ".join(evidence.get("notes") or []), max_chars=900)
        return [
            ("Assessment Input", [("What was used", str(evidence.get("payload") or "Not payload-based")), ("Where it was used", str(finding.get("url", ""))), ("Validated area", str(finding.get("title", "")))]),
            ("Request Proof", [("Request Method", str(evidence.get("request_method") or "GET")), ("Parameter", str(evidence.get("parameter") or "route")), ("Request Parameters", request_parameters), ("Validation Result", self._finding_classification_summary(finding))]),
            ("Response Proof", [("HTTP Status", str(evidence.get("status_code") or "")), ("Final URL", str(evidence.get("final_url") or finding.get("url") or "")), ("Response Time", str(evidence.get("response_time_ms") or "")), ("Relevant Response Headers", response_headers), ("Response Excerpt", response_excerpt), ("Evidence Notes", evidence_notes)]),
        ]

    def _evidence_text(self, finding: dict[str, Any]) -> str:
        lines: list[str] = []
        for title, rows in self._evidence_sections(finding):
            lines.append(title)
            lines.append("-" * len(title))
            for label, value in rows:
                if value:
                    lines.append(f"{label}: {value}")
            lines.append("")
        return "\n".join(lines).strip()

    def _evidence_html(self, finding: dict[str, Any]) -> str:
        cards: list[str] = []
        for title, rows in self._evidence_sections(finding):
            visible_rows = [(label, value) for label, value in rows if value]
            if not visible_rows:
                continue
            row_html = []
            for label, value in visible_rows:
                value_markup = f"<pre class='proof-code'>{self._safe(value)}</pre>" if label in {"Relevant Response Headers", "Request Parameters", "Response Excerpt"} else self._safe(value).replace("\n", "<br/>")
                row_html.append(f"<div class='evidence-label'>{self._safe(label)}</div><div class='evidence-value'>{value_markup}</div>")
            cards.append(f"<section class='evidence-card'><h5>{self._safe(title)}</h5><div class='evidence-grid'>{''.join(row_html)}</div></section>")
        return f"<div class='evidence-wrap'>{''.join(cards)}</div>"

    def _toc_table(self) -> Table:
        rows = [[item, ""] for item in self._toc_items()]
        return self._basic_table(rows, header=False, widths=[4.8 * inch, 0.8 * inch])

    def _bullet_table(self, items: list[str]) -> Table:
        return self._basic_table([["-", item] for item in items], header=False, widths=[0.25 * inch, 5.6 * inch])

    def _basic_table(self, rows: list[list[Any]], *, header: bool, widths: list[float] | None = None) -> Table:
        safe_rows = [[self._pdf_cell(cell, is_header=header and row_index == 0) for cell in row] for row_index, row in enumerate(rows)]
        table = Table(safe_rows, hAlign="LEFT", colWidths=widths, repeatRows=1 if header else 0, splitByRow=1)
        commands = [("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#b7c2d2")), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("PADDING", (0, 0), (-1, -1), 6)]
        if header:
            commands += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123a6f")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold")]
        table.setStyle(TableStyle(commands))
        return table

    def _evidence_table(self, rows: list[tuple[str, str]], styles) -> Table:
        safe_rows = [[self._pdf_evidence_cell(label, styles, is_label=True), self._pdf_evidence_cell(value, styles)] for label, value in rows if value]
        if not safe_rows:
            safe_rows = [[self._pdf_evidence_cell("Evidence", styles, is_label=True), self._pdf_evidence_cell("No evidence captured.", styles)]]
        table = Table(safe_rows, hAlign="LEFT", colWidths=[1.65 * inch, 4.45 * inch], splitByRow=1)
        table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eaf0f8")), ("BACKGROUND", (1, 0), (1, -1), colors.white), ("PADDING", (0, 0), (-1, -1), 7)]))
        return table

    def _pdf_evidence_cell(self, value: Any, styles, *, is_label: bool = False) -> Paragraph:
        style = styles["EvidenceLabel"] if is_label else styles["EvidenceValue"]
        return Paragraph(self._safe(value).replace("\n", "<br/>"), style)

    def _pdf_cell(self, value: Any, *, is_header: bool = False) -> Paragraph:
        base = getSampleStyleSheet()
        style = ParagraphStyle("HeaderCell" if is_header else "BodyCell", parent=base["BodyText"], fontName="Helvetica-Bold" if is_header else "Helvetica", fontSize=8 if not is_header else 8.5, leading=10, textColor=colors.white if is_header else colors.HexColor("#172033"), wordWrap="CJK", splitLongWords=1)
        return Paragraph(self._safe(value), style)

    def _findings_summary_table(self, findings: list[dict[str, Any]]) -> Table:
        rows = [["S. No.", "Name", "Affected URL", "Severity", "Risk Score", "Status"]]
        for index, finding in enumerate(findings, 1):
            rows.append([index, finding.get("title", "Finding"), self._affected_summary(finding), str(finding.get("severity", "info")).upper(), f"{float(finding.get('risk_score', 0.0) or 0.0):.1f}/10", "Unresolved"])
        if len(rows) == 1:
            rows.append(["-", "No vulnerabilities recorded", "-", "-", "-", "-"])
        return self._basic_table(rows, header=True, widths=[0.45 * inch, 1.65 * inch, 2.0 * inch, 0.75 * inch, 0.9 * inch, 0.75 * inch])

    def _finding_pdf_block(self, index: int, finding: dict[str, Any], styles) -> list[Any]:
        parameter_rows = [["Parameter", "Description"], ["Severity", str(finding.get("severity", "info")).upper()], ["Impact", finding.get("description", "")], ["Risk Score", f"{float(finding.get('risk_score', 0.0) or 0.0):.1f}/10"], ["Affected URL", self._affected_summary(finding)], ["Affected Instances", self._affected_instances_text(finding)], ["CWE / OWASP", f"{finding.get('cwe_id', '')} / {finding.get('owasp_category', '')}"], ["Validation Payloads", str((finding.get('evidence') or {}).get('payload') or "See request/response proof")], ["Threat", finding.get("description", "")], ["How Confirmed", self._finding_classification_summary(finding)]]
        block: list[Any] = [Paragraph(f"2.{index} {self._safe(finding.get('title', 'Finding'))}", styles["Heading2"]), self._basic_table(parameter_rows, header=True, widths=[1.45 * inch, 4.6 * inch]), Paragraph("Steps to Reproduce", styles["Heading3"]), self._bullet_table([f"Access the affected URL: {finding.get('url', '')}", "Submit or observe the recorded payload/evidence shown below.", f"Confirm the behavior matches: {finding.get('description', '')}"]), Paragraph("Evidence", styles["Heading3"])]
        for title, rows in self._evidence_sections(finding):
            visible_rows = [(label, value) for label, value in rows if value]
            if visible_rows:
                block.extend([Paragraph(self._safe(title), styles["EvidenceTitle"]), self._evidence_table(visible_rows, styles), Spacer(1, 8)])
        block.extend([Paragraph("Resolution of Vulnerability", styles["Heading3"]), Paragraph("<b>What/Where To Fix:</b> Application route or security configuration listed above.", styles["Normal"]), Paragraph(self._safe(finding.get("remediation", "")), styles["Normal"]), Paragraph("Authoritative References", styles["Heading3"]), self._bullet_table([str(ref) for ref in (finding.get("references") or [])] or ["No public reference mapped."]), Spacer(1, 12)])
        return block

    @staticmethod
    def _severity_palette() -> dict[str, str]:
        return {"CRITICAL": "#c00000", "HIGH": "#ff0000", "MEDIUM": "#ffc000", "LOW": "#92d050", "INFO": "#5b9bd5"}

    def _conic_gradient(self, severity: dict[str, int]) -> str:
        total = sum(severity.values())
        if total <= 0:
            return "#d9e2ef"
        start = 0.0
        parts = []
        palette = self._severity_palette()
        for key, value in severity.items():
            pct = (value / total) * 100
            end = start + pct
            if value:
                parts.append(f"{palette[key]} {start:.2f}% {end:.2f}%")
            start = end
        return f"conic-gradient({', '.join(parts)})" if parts else "#d9e2ef"

    def _severity_legend_html(self, sev: dict[str, int]) -> str:
        palette = self._severity_palette()
        return "".join(f'<span><i style="background:{palette[key]}"></i>{key}: {value}</span>' for key, value in sev.items())

    def _bar_chart_html(self, sev: dict[str, int]) -> str:
        palette = self._severity_palette()
        max_value = max(sev.values()) if sev else 0
        max_value = max(max_value, 1)
        rows = []
        for key, value in sev.items():
            width = int((value / max_value) * 100)
            rows.append(f"<div class='barrow'><span>{key}</span><div class='bar'><b style='width:{width}%;background:{palette[key]}'></b></div><span>{value}</span></div>")
        return "".join(rows)

    def _severity_pie(self, severity: dict[str, int]) -> Drawing:
        values = [int(severity.get(key, 0)) for key in self._severity_palette()]
        drawing = Drawing(260, 150)
        pie = Pie()
        pie.x = 65
        pie.y = 8
        pie.width = 135
        pie.height = 135
        pie.data = values if sum(values) else [1]
        pie.labels = [f"{key} ({severity.get(key, 0)})" for key in self._severity_palette()] if sum(values) else ["No findings"]
        palette = [colors.HexColor(value) for value in self._severity_palette().values()] if sum(values) else [colors.HexColor("#d9e2ef")]
        for index, color in enumerate(palette[: len(pie.data)]):
            pie.slices[index].fillColor = color
        drawing.add(pie)
        return drawing

    def _severity_bar(self, severity: dict[str, int]) -> Drawing:
        drawing = Drawing(360, 170)
        palette = self._severity_palette()
        values = {key: int(severity.get(key, 0)) for key in palette}
        max_value = max(max(values.values()), 1)
        y = 130
        for key, value in values.items():
            width = 220 * (value / max_value)
            drawing.add(Pie()) if False else None
            from reportlab.graphics.shapes import Rect, String
            drawing.add(String(8, y + 3, key, fontSize=8, fillColor=colors.HexColor("#1f2937")))
            drawing.add(Rect(92, y, 220, 12, strokeColor=colors.HexColor("#d1d5db"), fillColor=colors.HexColor("#f3f4f6")))
            drawing.add(Rect(92, y, width, 12, strokeColor=colors.HexColor(palette[key]), fillColor=colors.HexColor(palette[key])))
            drawing.add(String(320, y + 3, str(value), fontSize=8, fillColor=colors.HexColor("#1f2937")))
            y -= 24
        return drawing



    def _ml_dataset_summary(self, summary: dict[str, Any]) -> str:
        dataset = summary.get("ml_dataset") or {}
        return (
            f"rows={dataset.get('rows', 0)}; "
            f"model={dataset.get('model', 'n/a')}; "
            f"version={dataset.get('model_version', 'n/a')}; "
            f"trained_at={dataset.get('trained_at') or 'n/a'}; "
            f"samples={dataset.get('sample_count', 0)}; "
            f"calibration={(dataset.get('calibration') or {}).get('status', 'n/a')}"
        )

    def _attack_surface_inventory_rows(self, summary: dict[str, Any]) -> list[list[str]]:
        inventory = summary.get("attack_surface_inventory") or {}
        return [
            ["Open Ports", ", ".join(inventory.get("open_ports") or []) or "none observed"],
            ["JavaScript Routes", str(inventory.get("javascript_routes", 0))],
            ["Forms Discovered", str(inventory.get("forms_discovered", 0))],
            ["API Route Candidates", str(inventory.get("api_route_candidates", 0))],
            ["Sensitive Routes", str(inventory.get("sensitive_routes", 0))],
            ["Upload Surfaces", str(inventory.get("upload_surfaces", 0))],
            ["Resource Identifiers", ", ".join(inventory.get("resource_identifier_parameters") or []) or "none observed"],
        ]

    def _attack_surface_inventory_text(self, summary: dict[str, Any]) -> list[str]:
        return [f"{label}: {value}" for label, value in self._attack_surface_inventory_rows(summary)]

    def _attack_surface_inventory_html(self, summary: dict[str, Any]) -> str:
        rows = "".join(f"<tr><th>{self._safe(label)}</th><td>{self._safe(value)}</td></tr>" for label, value in self._attack_surface_inventory_rows(summary))
        return f"<table class='param'><tr><th>Metric</th><th>Value</th></tr>{rows}</table>"

    def _remediation_roadmap_rows(self, report: dict[str, Any]) -> list[list[str]]:
        findings = self._sorted_findings(report)
        roadmap: list[list[str]] = []
        seen: set[str] = set()
        for finding in findings:
            severity = str(finding.get("severity") or "info").lower()
            if severity == "critical":
                priority = "Immediate"
            elif severity == "high":
                priority = "Priority"
            elif severity == "medium":
                priority = "Planned"
            else:
                priority = "Routine"
            action = str(finding.get("remediation") or finding.get("title") or "Review finding")
            key = f"{priority}|{action}"
            if key in seen:
                continue
            seen.add(key)
            roadmap.append([priority, action])
            if len(roadmap) >= 8:
                break
        return roadmap or [["Routine", "No remediations required from the current finding set."]]

    def _remediation_roadmap_text(self, report: dict[str, Any]) -> list[str]:
        return [f"{priority}: {action}" for priority, action in self._remediation_roadmap_rows(report)]

    def _remediation_roadmap_html(self, report: dict[str, Any]) -> str:
        rows = "".join(f"<tr><th>{self._safe(priority)}</th><td>{self._safe(action)}</td></tr>" for priority, action in self._remediation_roadmap_rows(report))
        return f"<table class='param'><tr><th>Priority</th><th>Action</th></tr>{rows}</table>"

    def _module_coverage_appendix_rows(self, summary: dict[str, Any]) -> list[list[str]]:
        modules = summary.get("modules") or {}
        rows: list[list[str]] = []
        for name, meta in sorted(modules.items()):
            status = str((meta or {}).get("status") or "unknown")
            rows.append([name, status])
        return rows or [["n/a", "No module coverage recorded."]]

    def _module_coverage_appendix_text(self, summary: dict[str, Any]) -> list[str]:
        return [f"{module}: {coverage}" for module, coverage in self._module_coverage_appendix_rows(summary)]

    def _module_coverage_appendix_html(self, summary: dict[str, Any]) -> str:
        rows = "".join(f"<tr><th>{self._safe(module)}</th><td>{self._safe(coverage)}</td></tr>" for module, coverage in self._module_coverage_appendix_rows(summary))
        return f"<table class='param'><tr><th>Module</th><th>Coverage</th></tr>{rows}</table>"

    @staticmethod
    def _methodology_text() -> str:
        return "The assessment followed a web application testing methodology covering information gathering, endpoint discovery, form analysis, input validation testing, injection checks, security header review, network infrastructure probing, service exposure analysis, technology fingerprinting, API testing, evidence capture, risk scoring, and remediation mapping."

    @staticmethod
    def _common_vulnerabilities_text() -> str:
        return "Common vulnerability classes considered include injection, cross-site scripting, broken access control, insecure configuration, vulnerable components, security header gaps, file exposure, local file inclusion, open redirect, API anomalies, and information disclosure."

    @staticmethod
    def _risk_assessment_text() -> str:
        return "Risk ratings use CVSS-like qualitative score bands so the numeric score remains synchronized with the displayed severity: Informational 0.0, Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, and Critical 9.0-10.0. Within each band, likelihood and impact modifiers adjust prioritization using confidence, exposure, reproducibility, and evidence strength."

    @staticmethod
    def _terms_text() -> str:
        return "Testing results represent a point-in-time assessment. Absence of findings does not guarantee absence of vulnerabilities. Remediation should be validated through retesting after fixes are deployed."

    @staticmethod
    def _severity_breakdown(report: dict[str, Any]) -> dict[str, int]:
        breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for finding in report.get("findings") or []:
            severity = str(finding.get("severity", "info")).lower()
            breakdown[severity] = breakdown.get(severity, 0) + 1
        return breakdown

    @staticmethod
    def _confidence_breakdown(report: dict[str, Any]) -> dict[str, int]:
        breakdown = {"confirmed": 0, "high": 0, "medium": 0, "low": 0, "false-positive": 0}
        for finding in report.get("findings") or []:
            confidence = str(finding.get("confidence", "low")).lower()
            breakdown[confidence] = breakdown.get(confidence, 0) + 1
        return breakdown

    @staticmethod
    def _category_breakdown(report: dict[str, Any]) -> dict[str, int]:
        breakdown: dict[str, int] = {}
        for finding in report.get("findings") or []:
            category = str(finding.get("category", "uncategorized")).lower()
            breakdown[category] = breakdown.get(category, 0) + 1
        return dict(sorted(breakdown.items(), key=lambda item: (-item[1], item[0])))

    @staticmethod
    def _risk_values(report: dict[str, Any]) -> list[float]:
        values: list[float] = []
        for finding in report.get("findings") or []:
            try:
                values.append(float(finding.get("risk_score", 0.0) or 0.0))
            except Exception:
                values.append(0.0)
        return values

    def _highest_risk_score(self, report: dict[str, Any]) -> float:
        values = self._risk_values(report)
        return round(max(values) if values else 0.0, 1)

    def _average_risk_score(self, report: dict[str, Any]) -> float:
        values = self._risk_values(report)
        return round(sum(values) / len(values), 1) if values else 0.0

    def _executive_summary(self, report: dict[str, Any]) -> str:
        breakdown = self._severity_breakdown(report)
        total = len(report.get("findings") or [])
        if total == 0:
            return "No vulnerabilities were recorded during this assessment. Periodic testing is still recommended after code, configuration, dependency, or infrastructure changes."
        critical_high = int(breakdown.get("critical", 0)) + int(breakdown.get("high", 0))
        return f"The assessment identified {total} unique security finding(s), including {critical_high} critical/high risk item(s). Findings should be remediated based on severity, risk score, exploitability, affected route, and confidence."

    def _technical_summary(self, report: dict[str, Any]) -> str:

        summary = report.get("summary") or {}
        return (
            f"Native crawl reviewed {summary.get('pages_discovered', 0)} pages, "
            f"completed passive review on {summary.get('passive_pages_reviewed', 0)} pages, "
            f"performed surface probing on {summary.get('surface_probe_pages_reviewed', 0)} pages, "
            f"inventoried {summary.get('javascript_assets_discovered', 0)} JavaScript assets and "
            f"{summary.get('javascript_routes_discovered', 0)} JavaScript-discovered routes, "
            f"tested {summary.get('parameterized_candidates', 0)} parameterized targets, "
            f"and evaluated {summary.get('forms_tested', 0)} forms."
        )

    def _trend_snapshot(self, current_scan_id: str, target: str | None = None) -> str:
        previous_reports: list[dict[str, Any]] = []
        scans_dir = self.root.parent / "scans"
        for path in scans_dir.glob("*.json"):
            if path.stem == current_scan_id:
                continue
            try:
                report = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            if target and report.get("target") != target:
                continue
            previous_reports.append(report)
        if not previous_reports:
            return "No historical trend baseline available yet."
        previous_reports.sort(key=lambda row: self._parse_dt(row.get("updated_at") or row.get("created_at") or row.get("id")))
        latest = previous_reports[-1]
        latest_count = len(latest.get("findings") or [])
        if len(previous_reports) == 1:
            return f"One prior stored report exists with {latest_count} findings."
        previous_count = len(previous_reports[-2].get("findings") or [])
        delta = latest_count - previous_count
        direction = "increase" if delta > 0 else "decrease" if delta < 0 else "no change"
        return f"Compared with the previous stored report, the latest historical run showed a {direction} of {abs(delta)} finding(s)."

    @staticmethod
    def _flat_breakdown(breakdown: dict[str, int]) -> str:
        if not breakdown:
            return "n/a"
        return ", ".join(f"{key}={value}" for key, value in breakdown.items())

    def _attack_surface_summary(self, report: dict[str, Any]) -> str:
        summary = report.get("summary") or {}
        authz = summary.get("authorization_posture") or {}
        advanced = summary.get("advanced_abuse_review") or {}
        route_clusters = authz.get("route_clusters") or []
        cluster_preview = ", ".join(f"{item.get('route')} ({item.get('count')})" for item in route_clusters[:3]) or "n/a"
        identifiers = ", ".join(authz.get("resource_identifier_parameters") or []) or "none observed"
        return (
            f"Route clusters: {cluster_preview}; "
            f"sensitive routes: {authz.get('sensitive_route_count', 0)}; "
            f"resource identifiers: {identifiers}; "
            f"resource routes: {authz.get('resource_route_count', 0)}; "
            f"api-like routes: {advanced.get('api_route_candidates', 0)}."
        )

    @staticmethod
    def _advanced_posture_summary(summary: dict[str, Any]) -> str:
        advanced = summary.get("advanced_abuse_review") or {}
        categories = ", ".join(advanced.get("advanced_categories") or []) or "none"
        preview = ", ".join(advanced.get("api_route_preview") or []) or "none observed"
        return (
            f"advanced_findings={advanced.get('advanced_findings', 0)}; "
            f"api_route_candidates={advanced.get('api_route_candidates', 0)}; "
            f"upload_surfaces={advanced.get('upload_surfaces', 0)}; "
            f"parameterized_surfaces={advanced.get('parameterized_surfaces', 0)}; "
            f"categories={categories}; "
            f"api_preview={preview}"
        )

    def _history_delta(self, current: dict[str, Any], previous: dict[str, Any] | None) -> dict[str, Any]:
        if not previous:
            return {"findings_delta": 0, "highest_risk_delta": 0.0, "posture_delta": 0.0, "baseline": False}
        current_total = len(current.get("findings") or [])
        previous_total = len(previous.get("findings") or [])
        current_risk = self._highest_risk_score(current)
        previous_risk = self._highest_risk_score(previous)
        current_posture = float(((current.get("summary") or {}).get("overall_posture_score")) or 0.0)
        previous_posture = float(((previous.get("summary") or {}).get("overall_posture_score")) or 0.0)
        return {
            "findings_delta": current_total - previous_total,
            "highest_risk_delta": round(current_risk - previous_risk, 1),
            "posture_delta": round(current_posture - previous_posture, 1),
            "baseline": True,
        }

    def _history_fingerprint_delta(self, current: dict[str, Any], previous: dict[str, Any] | None) -> dict[str, list[str]]:
        current_set = self._finding_fingerprints(current)
        previous_set = self._finding_fingerprints(previous or {})
        return {
            "recurring": sorted(current_set & previous_set)[:12],
            "new": sorted(current_set - previous_set)[:12],
            "resolved": sorted(previous_set - current_set)[:12],
        }

    def _finding_families_summary(self, report: dict[str, Any]) -> str:
        rows: dict[str, int] = {}
        for finding in report.get("findings") or []:
            family = str(finding.get("owasp_category") or finding.get("category") or "other").strip() or "other"
            rows[family] = rows.get(family, 0) + 1
        if not rows:
            return "n/a"
        ordered = sorted(rows.items(), key=lambda item: (-item[1], item[0]))
        return ", ".join(f"{name}={count}" for name, count in ordered[:8])

    def _finding_fingerprints(self, report: dict[str, Any]) -> set[str]:
        return {
            str(row.get("fingerprint") or "").strip()
            for row in (report.get("findings") or [])
            if str(row.get("fingerprint") or "").strip()
        }

    @staticmethod
    def _javascript_route_inventory(summary: dict[str, Any]) -> str:
        routes = summary.get("javascript_routes") or []
        if not routes:
            return "none observed"
        preview = []
        for row in routes[:8]:
            url = str(row.get("url", ""))
            source = str(row.get("source", "javascript"))
            if url:
                preview.append(f"{url} ({source})")
        total = int(summary.get("javascript_routes_discovered", len(routes)) or 0)
        suffix = f"; +{total - len(preview)} more" if total > len(preview) else ""
        return ", ".join(preview) + suffix if preview else "none observed"

    def _remediation_priorities(self, report: dict[str, Any]) -> str:
        items = self._remediation_priority_items(report)
        return " | ".join(f"{row['title']}: {row['remediation']}" for row in items) if items else "No immediate remediation items."

    def _remediation_priority_items(self, report: dict[str, Any]) -> list[dict[str, Any]]:
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        grouped: dict[str, dict[str, Any]] = {}
        for finding in report.get("findings") or []:
            title = str(finding.get("title", "")).strip()
            if not title:
                continue
            current = grouped.setdefault(
                title,
                {
                    "title": title,
                    "remediation": str(finding.get("remediation", "")).strip() or "Review and remediate.",
                    "severity": str(finding.get("severity", "info")).lower(),
                    "risk_score": float(finding.get("risk_score", 0.0) or 0.0),
                    "instances": 0,
                },
            )
            current["instances"] += int(finding.get("instance_count", 1) or 1)
            current["risk_score"] = max(current["risk_score"], float(finding.get("risk_score", 0.0) or 0.0))
            if severity_order.get(str(finding.get("severity", "info")).lower(), 5) < severity_order.get(current["severity"], 5):
                current["severity"] = str(finding.get("severity", "info")).lower()
        ordered = sorted(
            grouped.values(),
            key=lambda row: (
                severity_order.get(str(row["severity"]).lower(), 5),
                -float(row["risk_score"]),
                -int(row["instances"]),
                str(row["title"]),
            ),
        )
        return ordered[:5]

    @staticmethod
    def _finding_classification_summary(finding: dict[str, Any]) -> str:
        classification = finding.get("classification") or {}
        predicted_severity = classification.get("predicted_severity")
        predicted_confidence = classification.get("predicted_confidence")
        model = classification.get("model")
        if not predicted_severity and not predicted_confidence:
            return "n/a"
        return f"{predicted_severity or 'n/a'} / {predicted_confidence or 'n/a'} ({model or 'unknown-model'})"

    def _top_categories(self, report: dict[str, Any]) -> list[dict[str, Any]]:
        categories = self._category_breakdown(report)
        return [{"category": name, "count": count} for name, count in list(categories.items())[:5]]

    def _recurring_fingerprints(self, report: dict[str, Any], previous: dict[str, Any] | None) -> list[str]:
        if not previous:
            return []
        current = {str(row.get("fingerprint") or "") for row in (report.get("findings") or []) if row.get("fingerprint")}
        prior = {str(row.get("fingerprint") or "") for row in (previous.get("findings") or []) if row.get("fingerprint")}
        return sorted(current & prior)[:10]

    def _technology_products(self, report: dict[str, Any]) -> list[str]:
        rows = ((report.get("summary") or {}).get("technology_fingerprints") or [])
        return [str(row.get("product")) for row in rows[:8] if row.get("product")]

    @staticmethod
    def _ml_classification_summary(summary: dict[str, Any]) -> str:
        row = summary.get("ml_classification") or {}
        severity = row.get("severity_distribution") or {}
        confidence = row.get("confidence_distribution") or {}
        if not severity and not confidence:
            return "n/a"
        severity_text = ", ".join(f"{key}={value}" for key, value in severity.items() if value)
        confidence_text = ", ".join(f"{key}={value}" for key, value in confidence.items() if value)
        return f"model={row.get('model', 'n/a')}; severity: {severity_text or 'none'}; confidence: {confidence_text or 'none'}"

    @staticmethod
    def _cve_summary(summary: dict[str, Any]) -> str:
        matches = summary.get("cve_matches") or []
        if not matches:
            return "No product/version CVE matches were fingerprinted during this run."
        return ", ".join(str(item) for item in matches)

    @staticmethod
    def _integrity_summary(report: dict[str, Any]) -> str:
        payload = {
            "id": report.get("id"),
            "target": report.get("target"),
            "status": report.get("status"),
            "updated_at": report.get("updated_at"),
            "findings": [
                {
                    "fingerprint": row.get("fingerprint"),
                    "title": row.get("title"),
                    "severity": row.get("severity"),
                    "risk_score": row.get("risk_score"),
                }
                for row in (report.get("findings") or [])
            ],
        }
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()[:20]
        return f"sha256:{digest}; finding_fingerprints={len(payload['findings'])}"

    def _manifest(self, report: dict[str, Any], files: dict[str, Path]) -> dict[str, Any]:
        artifacts: dict[str, dict[str, Any]] = {}
        for kind, path in files.items():
            payload = path.read_bytes()
            artifacts[kind] = {
                "path": str(path),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "size_bytes": len(payload),
            }
        return {
            "scan_id": report.get("id"),
            "target": report.get("target"),
            "generated_at": report.get("updated_at") or report.get("created_at"),
            "integrity": self._integrity_summary(report),
            "artifact_count": len(artifacts),
            "artifacts": artifacts,
        }

    def _manifest_summary(self, report: dict[str, Any]) -> str:
        scan_id = str(report.get("id") or "")
        if not scan_id:
            return "manifest unavailable"
        return f"manifest.json generated for report bundle {scan_id} with integrity-tracked json/txt/html/pdf artifacts"

    @staticmethod
    def _technology_inventory(summary: dict[str, Any]) -> str:
        rows = summary.get("technology_fingerprints") or []
        if not rows:
            return "none observed"
        preview = []
        for row in rows[:8]:
            product = row.get("product") or "unknown"
            confidence = row.get("confidence") or "medium"
            sources = row.get("sources") or row.get("source") or "unknown"
            cpe = row.get("cpe") or ""
            suffix = f" [{cpe}]" if cpe else ""
            preview.append(f"{product} ({confidence}) via {sources}{suffix}")
        extra = len(rows) - len(preview)
        suffix = f"; +{extra} more" if extra > 0 else ""
        return ", ".join(preview) + suffix

    @staticmethod
    def _open_ports_summary(summary: dict[str, Any]) -> str:
        rows = summary.get("open_ports") or []
        if not rows:
            profile = summary.get("port_probe_profile", "common")
            port_range = summary.get("port_probe_range", profile)
            return f"none observed (profile={profile}, range={port_range})"
        preview = []
        for row in rows[:10]:
            port = row.get("port")
            service = row.get("service", "unknown")
            preview.append(f"{port}/{service}")
        extra = len(rows) - len(preview)
        suffix = f"; +{extra} more" if extra > 0 else ""
        profile = summary.get("port_probe_profile", "common")
        port_range = summary.get("port_probe_range", profile)
        return f"{', '.join(preview)}{suffix} (profile={profile}, range={port_range})"

    @staticmethod
    def _owasp_top10_summary(summary: dict[str, Any]) -> str:
        if not summary:
            return "n/a"
        coverage = summary.get("coverage") or {}
        parts = []
        for code, row in sorted(coverage.items()):
            count = int((row or {}).get("finding_count", 0))
            status = (row or {}).get("status", "unknown")
            parts.append(f"{code}={count} ({status})")
        excluded = ", ".join(summary.get("excluded") or [])
        suffix = f"; excluded from unauthenticated active coverage: {excluded}" if excluded else ""
        return ", ".join(parts) + suffix

    @staticmethod
    def _limit_text_block(value: str, *, max_chars: int) -> str:
        text = str(value or "").strip()
        if len(text) <= max_chars:
            return text
        omitted = len(text) - max_chars
        return f"{text[:max_chars].rstrip()} ... [truncated {omitted} chars]"

    def _compact_json_block(self, value: Any, *, max_chars: int) -> str:
        try:
            rendered = json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)
        except Exception:
            rendered = str(value)
        return self._limit_text_block(rendered, max_chars=max_chars)

    def _compact_headers(self, headers: dict[str, Any], *, max_items: int, max_chars: int) -> str:
        rows = headers.items() if isinstance(headers, dict) else []
        rendered: list[str] = []
        for index, (key, value) in enumerate(rows):
            if index >= max_items:
                remaining = len(headers) - max_items
                rendered.append(f"... {remaining} additional header(s) omitted")
                break
            rendered.append(f"{key}: {value}")
        if not rendered:
            return ""
        return self._limit_text_block("\n".join(rendered), max_chars=max_chars)

    @staticmethod
    def _safe(value: Any) -> str:
        return html.escape(str(value or ""))

    def _sarif_report(self, report: dict[str, Any]) -> str:
        """Generate SARIF (Static Analysis Results Interchange Format) report."""
        import json
        from datetime import datetime, timezone

        findings = report.get("findings") or []

        # SARIF structure
        sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Astra-Scan",
                            "informationUri": "https://astra-scan.com",
                            "version": "0.1",
                            "rules": []
                        }
                    },
                    "results": [],
                    "invocations": [
                        {
                            "executionSuccessful": True,
                            "startTimeUtc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                        }
                    ]
                }
            ]
        }

        # Add rules for each finding category
        rules_dict = {}
        for finding in findings:
            category = finding.get("category", "unknown")
            if category not in rules_dict:
                rule_id = f"ASTRA-{category.upper()}-001"
                rule = {
                    "id": rule_id,
                    "name": finding.get("title", "Unknown Finding"),
                    "shortDescription": {
                        "text": finding.get("description", "")[:100]
                    },
                    "fullDescription": {
                        "text": finding.get("description", "")
                    },
                    "defaultConfiguration": {
                        "level": self._sarif_severity_level(finding.get("severity", "info"))
                    },
                    "properties": {
                        "tags": finding.get("tags", []),
                        "cwe": finding.get("cwe_id"),
                        "owaspCategory": finding.get("owasp_category", ""),
                        "riskScore": finding.get("risk_score", 0.0)
                    }
                }

                # Add references if available
                references = finding.get("references", [])
                if references:
                    rule["helpUri"] = references[0] if isinstance(references, list) and len(references) > 0 else ""
                    rule["help"] = {
                        "text": "\n".join(references) if isinstance(references, list) else str(references)
                    }

                rules_dict[category] = rule
                sarif["runs"][0]["tool"]["driver"]["rules"].append(rule)

        # Add results for each finding
        for finding in findings:
            category = finding.get("category", "unknown")
            rule_id = f"ASTRA-{category.upper()}-001"

            result = {
                "ruleId": rule_id,
                "ruleIndex": len([r for r in sarif["runs"][0]["tool"]["driver"]["rules"] if r["id"] == rule_id]) - 1,
                "level": self._sarif_severity_level(finding.get("severity", "info")),
                "message": {
                    "text": finding.get("title", "Unknown Finding")
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.get("url", "")
                            },
                            "region": {
                                "startLine": 1,
                                "startColumn": 1
                            }
                        }
                    }
                ],
                "properties": {
                    "description": finding.get("description", ""),
                    "remediation": finding.get("remediation", ""),
                    "confidence": finding.get("confidence", "unknown"),
                    "riskScore": finding.get("risk_score", 0.0),
                    "cwe": finding.get("cwe_id"),
                    "owaspCategory": finding.get("owasp_category", ""),
                    "tags": finding.get("tags", []),
                    "sequence": []
                }
            }

            # Add evidence as sequence items
            evidence = finding.get("evidence", {})
            if evidence:
                sequence = []
                if evidence.get("payload"):
                    sequence.append({
                        "description": {
                            "text": f"Payload: {evidence['payload']}"
                        }
                    })
                if evidence.get("parameter"):
                    sequence.append({
                        "description": {
                            "text": f"Parameter: {evidence['parameter']}"
                        }
                    })
                if evidence.get("request_method"):
                    sequence.append({
                        "description": {
                            "text": f"Method: {evidence['request_method']}"
                        }
                    })

                if sequence:
                    result["properties"]["sequence"] = sequence

                sarif["runs"][0]["results"].append(result)

        return json.dumps(sarif, indent=2, ensure_ascii=False)

    def _sarif_severity_level(self, severity: str) -> str:
        """Convert Astra-Scan severity to SARIF level."""
        severity_map = {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "note",
            "info": "note"
        }
        return severity_map.get(severity.lower(), "note")


report_store = ReportStore()
