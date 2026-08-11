import os
import json
from datetime import datetime

from core.report_generator import (
    generate_pdf_report,
    render_html_report,
    ReportGeneratorError,
)

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUTPUT_DIR = os.path.join(_PROJECT_ROOT, "output")


class ExporterError(Exception):
    
    pass


def _default_output_path(target: str, extension: str) -> str:
    
    os.makedirs(DEFAULT_OUTPUT_DIR, exist_ok=True)
    safe_target = target.replace(".", "_").replace(":", "_")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(DEFAULT_OUTPUT_DIR, f"ScopeHawk_Report_{safe_target}_{timestamp}.{extension}")


def _export_json(scan_result: dict, output_path: str | None) -> str:
    if output_path is None:
        output_path = _default_output_path(scan_result.get("target", "unknown"), "json")

    try:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(scan_result, f, indent=2, ensure_ascii=False)
    except OSError as e:
        raise ExporterError(f"JSON export fail hui: {e}")

    return output_path


def _export_html(scan_result: dict, output_path: str | None) -> str:
    if output_path is None:
        output_path = _default_output_path(scan_result.get("target", "unknown"), "html")

    try:
        html_content = render_html_report(scan_result)
    except ReportGeneratorError as e:
        raise ExporterError(f"HTML render fail hui: {e}")

    try:
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)
    except OSError as e:
        raise ExporterError(f"HTML export fail hui: {e}")

    return output_path


def _export_txt(scan_result: dict, output_path: str | None) -> str:
    """
    Plain-text summary — CI/CD pipelines ya grep-friendly log ke liye,
    jahan PDF/HTML overkill hai. Har CVE ek single line mein.
    """
    if output_path is None:
        output_path = _default_output_path(scan_result.get("target", "unknown"), "txt")

    lines = []
    lines.append("=" * 70)
    lines.append("SCOPEHAWK VAPT REPORT")
    lines.append("=" * 70)
    lines.append(f"Target:          {scan_result.get('target', 'Unknown')}")
    lines.append(f"Scan Type:       {scan_result.get('scan_type_used', 'N/A')}")
    lines.append(f"Overall Risk:    {scan_result.get('overall_risk_severity', 'UNKNOWN')} "
                 f"(CVSS {scan_result.get('overall_max_cvss', 'N/A')})")
    lines.append("")

    for port in scan_result.get("open_ports", []):
        lines.append("-" * 70)
        lines.append(f"Port {port.get('port')}/{port.get('protocol')} — "
                     f"{port.get('product', '')} {port.get('version', '')}".strip())
        lines.append(f"  Risk: {port.get('port_risk_severity', 'NONE')} "
                     f"(Max CVSS: {port.get('port_max_cvss', '—')})")

        for plugin_result in port.get("plugin_findings", []):
            all_findings = plugin_result.get("passive_findings", []) + plugin_result.get("active_findings", [])
            for finding in all_findings:
                lines.append(f"  [MISCONFIG] {finding.get('severity')}: {finding.get('title')}")

        for cve in port.get("cves", []):
            lines.append(f"  [{cve.get('risk_severity')}] {cve.get('cve_id')} "
                         f"(CVSS {cve.get('cvss_score', 'N/A')}) — {cve.get('exploit_tag', '')}")

    lines.append("")
    lines.append("=" * 70)

    try:
        with open(output_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
    except OSError as e:
        raise ExporterError(f"TXT export fail hui: {e}")

    return output_path


def export_report(scan_result: dict, output_format: str = "pdf", output_path: str | None = None) -> str:
    
    output_format = output_format.lower()

    if output_format == "pdf":
        return generate_pdf_report(scan_result, output_path=output_path)
    elif output_format == "json":
        return _export_json(scan_result, output_path)
    elif output_format == "html":
        return _export_html(scan_result, output_path)
    elif output_format == "txt":
        return _export_txt(scan_result, output_path)
    else:
        raise ExporterError(
            f"Unsupported output format: '{output_format}'. "
            f"Supported: pdf, json, txt, html."
        )


