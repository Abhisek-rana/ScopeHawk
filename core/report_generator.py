import os
import re
from datetime import datetime
from jinja2 import Environment, FileSystemLoader
from weasyprint import HTML


class ReportGeneratorError(Exception):
    
    pass



_CONTROL_CHAR_RE = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
_MIN_MEANINGFUL_ALNUM = 2  


def _sanitize_text(value: str) -> str:
    if not value:
        return value
    return _CONTROL_CHAR_RE.sub('', value).strip()


def _sanitize_evidence(value: str) -> str:
    
    cleaned = _sanitize_text(value)
    if not cleaned:
        return cleaned

    alnum_count = sum(1 for ch in cleaned if ch.isalnum())
    if alnum_count < _MIN_MEANINGFUL_ALNUM:
        return ""

    return cleaned



_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATES_DIR = os.path.join(_PROJECT_ROOT, "templates")
DEFAULT_OUTPUT_DIR = os.path.join(_PROJECT_ROOT, "output")

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"]

_SEVERITY_SORT_RANK = {sev: i for i, sev in enumerate(SEVERITY_ORDER)}


def _cve_sort_key(cve: dict) -> tuple:
    
    severity = cve.get("risk_severity", "UNKNOWN")
    rank = _SEVERITY_SORT_RANK.get(severity, len(SEVERITY_ORDER))
    cvss = cve.get("cvss_score") or 0
    return (rank, -cvss)

def _compute_severity_counts(open_ports: list) -> dict:
    
    counts = {sev: 0 for sev in SEVERITY_ORDER}

    for port in open_ports:
        for cve in port.get("cves", []):
            sev = cve.get("risk_severity", "UNKNOWN")
            if sev in counts:
                counts[sev] += 1

        for plugin_result in port.get("plugin_findings", []):
            all_findings = (
                plugin_result.get("passive_findings", []) +
                plugin_result.get("active_findings", [])
            )
            for finding in all_findings:
                sev = finding.get("severity", "INFO")
                if sev in counts and sev != "NONE":
                    counts[sev] += 1

    return counts

METASPLOIT_RANK_NAMES = {
    600: "Excellent", 500: "Great", 400: "Good",
    300: "Normal", 200: "Average", 100: "Low", 0: "Manual",
}

def _metasploit_rank_label(rank) -> str:
    
    try:
        rank_int = int(rank)
    except (ValueError, TypeError):
        return "Unknown"
    return METASPLOIT_RANK_NAMES.get(rank_int, f"Rank {rank_int}")


def _generic_recommendation(cve: dict) -> str:
    
    severity = cve.get("risk_severity", "UNKNOWN")
    has_exploit = cve.get("exploit_availability", {}).get("has_known_exploit", False)

    if has_exploit:
        return ("A publicly available exploit exists for this vulnerability — "
                "immediate remediation is strongly recommended.")
    elif severity in ("CRITICAL", "HIGH"):
        return "This is a high-severity vulnerability and should be remediated as a priority."
    elif severity == "MEDIUM":
        return "This vulnerability should be remediated within the next scheduled patch cycle."
    else:
        return "This vulnerability should be addressed as part of routine maintenance."


def _port_remediation_summary(product_label: str) -> str:
    
    return (
        f"Upgrade {product_label} to the latest stable version that addresses the "
        f"vulnerabilities listed above, or apply the relevant vendor-supplied patches. "
        f"If immediate patching is not feasible, consider compensating controls such as "
        f"network segmentation, WAF rules, or access restrictions."
    )

def _metasploit_usage(module_path: str) -> str:
    
    return f"msfconsole -q -x \"use {module_path}\""


def _exploitdb_usage(edb_path: str) -> str:
    
    if not edb_path:
        return "N/A"
    return f"searchsploit -m {edb_path}"

def _prepare_template_context(scan_result: dict) -> dict:
    
    open_ports = scan_result.get("open_ports", [])
    total_cves = sum(len(p.get("cves", [])) for p in open_ports)

    
    for port in open_ports:
        product_label = f"{port.get('product', '')} {port.get('version', '')}".strip()
        port["remediation_summary"] = _port_remediation_summary(product_label) if port.get("cves") else None

        
        dir_enum = port.get("directory_enum")
        if dir_enum:
            for entry in dir_enum.get("discovered", []):
                entry["evidence"] = _sanitize_text(f"{entry.get('status_code', '')} — {entry.get('url', '')}")

        
        for plugin_result in port.get("plugin_findings", []):
            all_findings = plugin_result.get("passive_findings", []) + plugin_result.get("active_findings", [])
            for finding in all_findings:
                finding["evidence"] = _sanitize_evidence(finding.get("evidence", ""))
                finding["description"] = _sanitize_text(finding.get("description", ""))

        
        port["cves"] = sorted(port.get("cves", []), key=_cve_sort_key)

        for cve in port.get("cves", []):
            exploit_data = cve.get("exploit_availability", {})

            for ms_entry in exploit_data.get("metasploit", []):
                ms_entry["rank_label"] = _metasploit_rank_label(ms_entry.get("rank"))
                ms_entry["usage_command"] = _metasploit_usage(ms_entry.get("module_name", ""))

            for edb_entry in exploit_data.get("exploit_db", []):
                edb_entry["usage_command"] = _exploitdb_usage(edb_entry.get("path", ""))

            cve["recommendation"] = _generic_recommendation(cve)

    return {
        "target": scan_result.get("target", "Unknown Target"),
        "scan_date": datetime.now().strftime("%B %d, %Y — %H:%M"),
        "scan_type_used": scan_result.get("scan_type_used", "N/A"),
        "open_ports": open_ports,
        "total_cves": total_cves,
        "overall_risk_severity": scan_result.get("overall_risk_severity", "UNKNOWN"),
        "overall_max_cvss": scan_result.get("overall_max_cvss"),
        "severity_counts": _compute_severity_counts(open_ports),
    }


def render_html_report(scan_result: dict) -> str:
    
    if not os.path.exists(TEMPLATES_DIR):
        raise ReportGeneratorError(f"[!] Error: 'templates' directory not found. Please ensure the templates folder exists for report generation: {TEMPLATES_DIR}")

    template_path = os.path.join(TEMPLATES_DIR, "report_template.html")
    if not os.path.exists(template_path):
        raise ReportGeneratorError(f"[!] Error: Required template file not found. Please ensure the template exists in the correct directory: {template_path}")

    try:
        env = Environment(loader=FileSystemLoader(TEMPLATES_DIR), autoescape=True)
        template = env.get_template("report_template.html")
        context = _prepare_template_context(scan_result)
        return template.render(**context)
    except Exception as e:
        raise ReportGeneratorError(f"[!] Error: HTML rendering failed. Please check the template syntax and ensure all data fields are mapped correctly: {e}")


def generate_pdf_report(scan_result: dict, output_path: str | None = None) -> str:
    
    html_content = render_html_report(scan_result)

    if output_path is None:
        os.makedirs(DEFAULT_OUTPUT_DIR, exist_ok=True)
        safe_target = scan_result.get("target", "unknown").replace(".", "_").replace(":", "_")
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = os.path.join(DEFAULT_OUTPUT_DIR, f"ScopeHawk_Report_{safe_target}_{timestamp}.pdf")

    try:
        HTML(string=html_content).write_pdf(output_path)
    except Exception as e:
        raise ReportGeneratorError(f"PDF generation fail hui: {e}")

    print(f"[*] Report generated: {output_path}")
    return output_path


