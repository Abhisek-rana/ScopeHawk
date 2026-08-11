import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "core"))
sys.path.insert(0, os.path.dirname(__file__))  

from scanner import run_scan, ScannerError
from cve_lookup import enrich_scan_with_cves, CVELookupError
from exploit_mapper import enrich_scan_with_exploits
from risk_engine import score_scan_result

from plugins.plugin_runner import enrich_scan_with_plugins
from web.directory_enum import enrich_scan_with_directory_enum

from utils.safe_mode import set_safe_mode
from utils.parser import parse_args
from utils.banner import print_banner
from utils.exporter import export_report, ExporterError
from utils.cli_output import (
    print_stage_header,
    print_info,
    print_success,
    print_warning,
    print_error,
    print_final_summary,
)

TOTAL_STAGES = 7  


def run_pipeline(args) -> dict:
    
    set_safe_mode(not args.unsafe)

    # --- Stage 1: Scanning ---
    print_stage_header(1, f"Scanning {args.target} (depth={args.depth}, timing=T{args.timing})...")
    try:
        scan_result = run_scan(
            args.target, timing_template=args.timing, depth=args.depth,
            scan_type=args.scan_type,
        )
    except (ValueError, ScannerError) as e:
        print_error(f"Scan failed: {e}")
        sys.exit(1)

    if scan_result["status"] != "up":
        print_error("Host is down or unreachable.")
        sys.exit(1)

    print_success(f"{len(scan_result['open_ports'])} open port(s) found.")

    # --- Stage 2: Plugin-Based Misconfiguration Checks ---
    print_stage_header(2, "Running port-wise misconfiguration checks...")
    scan_result = enrich_scan_with_plugins(scan_result)
    print_success("Plugin checks complete.")

    # --- Stage 3: CVE Lookup (NVD) ---
    print_stage_header(3, "Correlating service versions against NVD...")
    scan_result = enrich_scan_with_cves(scan_result, use_api_key=args.use_api_key)

    # --- Stage 4: Exploit Mapping ---
    print_stage_header(4, "Checking Exploit-DB, Metasploit, and GitHub for public exploits...")
    scan_result = enrich_scan_with_exploits(scan_result, check_github=not args.no_github)

    # --- Stage 5: Web Enumeration ---
    print_stage_header(5, "Running directory/file enumeration on web-facing ports...")
    scan_result = enrich_scan_with_directory_enum(scan_result)
    print_success("Web enumeration complete.")

    # --- Stage 6: Risk Scoring ---
    print_stage_header(6, "Computing risk scores (CVSS + plugin findings)...")
    scan_result = score_scan_result(scan_result)
    print_success(
        f"Overall risk: {scan_result['overall_risk_severity']} "
        f"(CVSS {scan_result.get('overall_max_cvss', 'N/A')})"
    )

    # --- Stage 7: Report Export ---
    print_stage_header(7, f"Exporting report as {args.output.upper()}...")
    try:
        output_path = export_report(scan_result, output_format=args.output, output_path=args.output_path)
        print_success(f"Report saved: {output_path}")
    except ExporterError as e:
        print_error(f"Report export failed: {e}")
        
    except Exception as e:
        print_error(f"Unexpected error during report export: {e}")

    return scan_result


def main():
    print_banner()
    args = parse_args()

    
    scan_result = run_pipeline(args)
    print_final_summary(scan_result)


if __name__ == "__main__":
    main()