import os
import re
import time
import threading
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed
from dotenv import load_dotenv
from packaging import version as pkg_version

from utils.api_handler import get_with_retry, APIRequestError

load_dotenv()

CVE_LOOKUP_MAX_WORKERS = 5  

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


VENDOR_ALIAS_MAP = {
    "vsftpd:vsftpd": "vsftpd_project:vsftpd",
}

KNOWN_UNRELIABLE_FINGERPRINTS = {
    "apache:coyote_http_connector",
}


def _is_unreliable_fingerprint(cpe: str | None) -> bool:
    if not cpe or not cpe.startswith("cpe:/"):
        return False
    parts = cpe.replace("cpe:/", "").split(":")
    if len(parts) < 3:
        return False
    vendor_product = f"{parts[1]}:{parts[2]}".lower()
    return vendor_product in KNOWN_UNRELIABLE_FINGERPRINTS


def _normalize_vendor_product(vendor: str, product: str) -> tuple[str, str]:
    
    key = f"{vendor}:{product}"
    corrected = VENDOR_ALIAS_MAP.get(key)
    if corrected:
        return tuple(corrected.split(":", 1))
    return vendor, product


class CVELookupError(Exception):
    
    pass


class _RateLimiter:
    

    def __init__(self, min_interval: float):
        self.min_interval = min_interval
        self._lock = threading.Lock()
        self._last_call = 0.0

    def wait(self):
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_call
            if elapsed < self.min_interval:
                time.sleep(self.min_interval - elapsed)
            self._last_call = time.monotonic()


def _get_api_key(use_api_key: bool) -> str | None:
    if not use_api_key:
        return None

    key = os.getenv("NVD_API_KEY")
    if not key:
        print("[!] Error: '--use-api-key' flag detected, but 'NVD_API_KEY' is not set in the .env file. Please add your API key to continue. "
              "[*] No API key detected. Falling back to unauthenticated mode (slower rate limit).")
        return None

    return key


def _get_rate_limit_delay(api_key: str | None) -> float:
    if api_key:
        return 30 / 50
    return 30 / 5


def _split_version_and_update(version: str) -> tuple[str, str]:
    
    version = version.strip()

    
    core_version = version.split('-', 1)[0]

    match = re.match(r'^([\d.]+)([a-zA-Z]\d*)?$', core_version)

    if not match:
        return version, "*"

    base_version = match.group(1)
    update = match.group(2) if match.group(2) else "*"
    return base_version, update


def _clean_version_for_search(version: str) -> str:
    base_version, _ = _split_version_and_update(version)
    return base_version


def _build_cpe_search_string(product: str, version: str) -> str:
    
    cleaned_product = product.strip()
    cleaned_version = version.strip()

    product_normalization = {
        "apache httpd": "Apache HTTP Server",
        "apache": "Apache HTTP Server",
    }
    normalized = product_normalization.get(cleaned_product.lower(), cleaned_product)

    return f"{normalized} {cleaned_version}".strip()

def _version_in_range(target_version: str, cpe_match: dict) -> bool:
    
    try:
        target = pkg_version.parse(target_version)
    except Exception:
        return False  

    start_incl = cpe_match.get("versionStartIncluding")
    start_excl = cpe_match.get("versionStartExcluding")
    end_incl = cpe_match.get("versionEndIncluding")
    end_excl = cpe_match.get("versionEndExcluding")

    try:
        if start_incl and target < pkg_version.parse(start_incl):
            return False
        if start_excl and target <= pkg_version.parse(start_excl):
            return False
        if end_incl and target > pkg_version.parse(end_incl):
            return False
        if end_excl and target >= pkg_version.parse(end_excl):
            return False
    except Exception:
        return False  

    
    if not any([start_incl, start_excl, end_incl, end_excl]):
        return False

    return True

def _filter_relevant_cves(vulnerabilities: list, expected_cpe: str | None) -> list:
    
    if not expected_cpe:
        return vulnerabilities

    parts = expected_cpe.replace("cpe:/", "").split(":")
    if len(parts) < 3:
        return vulnerabilities

    norm_vendor, norm_product = _normalize_vendor_product(parts[1].lower(), parts[2].lower())
    vendor_product_key = f"{norm_vendor}:{norm_product}"
    raw_target_version = parts[3] if len(parts) > 3 else None
    target_base_version, _ = _split_version_and_update(raw_target_version) if raw_target_version and raw_target_version != "*" else (None, None)

    filtered = []
    for vuln in vulnerabilities:
        cve = vuln.get("cve", {})
        configurations = cve.get("configurations", [])

        matched = False
        for config in configurations:
            for node in config.get("nodes", []):
                for cpe_match in node.get("cpeMatch", []):
                    if not cpe_match.get("vulnerable", False):
                        continue

                    criteria = cpe_match.get("criteria", "").lower()
                    if vendor_product_key not in criteria:
                        continue

                    if not target_base_version:
                        matched = True
                        break

                    
                    criteria_parts = criteria.split(":")
                    embedded_version = criteria_parts[5] if len(criteria_parts) > 5 else "*"

                    if embedded_version not in ("*", "-") and embedded_version == target_base_version.lower():
                        matched = True
                        break

                    
                    if _version_in_range(target_base_version, cpe_match):
                        matched = True
                        break

                if matched:
                    break
            if matched:
                break

        if matched:
            filtered.append(vuln)

    return filtered


def _build_cpe_match_string(cpe: str) -> str | None:
    """
    CPE 2.2 -> CPE 2.3, patch-suffix ko sahi 'update' field mein daalke.
    """
    if not cpe or not cpe.startswith("cpe:/"):
        return None

    parts = cpe.replace("cpe:/", "").split(":")

    if len(parts) < 3:
        return None

    cpe_type = parts[0]
    vendor, product = _normalize_vendor_product(parts[1].lower(), parts[2].lower())
    raw_version = parts[3] if len(parts) > 3 else "*"

    if raw_version != "*":
        version, update = _split_version_and_update(raw_version)
    else:
        version, update = "*", "*"

    cpe23 = f"cpe:2.3:{cpe_type}:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*"
    return cpe23


def _query_nvd(params: dict, headers: dict, rate_limiter: "_RateLimiter") -> tuple[int, dict]:
    rate_limiter.wait()

    try:
        
        response = get_with_retry(NVD_BASE_URL, params=params, headers=headers, timeout=15)
    except APIRequestError as e:
        raise CVELookupError(f"NVD API request failed after retries: {e}")

    if response.status_code == 429:
        raise CVELookupError("NVD rate limit exceeded (HTTP 429) even after retries.")

    if response.status_code not in (200, 404):
        raise CVELookupError(f"NVD API returned HTTP {response.status_code}: {response.text[:200]}")

    try:
        data = response.json() if response.status_code == 200 else {}
    except ValueError:
        data = {}

    return response.status_code, data


def _parse_cve_entries(data: dict) -> list[dict]:
    vulnerabilities = data.get("vulnerabilities", [])
    results = []

    for vuln in vulnerabilities:
        cve = vuln.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN")

        descriptions = cve.get("descriptions", [])
        description = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"),
            "No description available."
        )

        cvss_score = None
        severity = "UNKNOWN"
        cvss_version = None  
        metrics = cve.get("metrics", {})
        for metric_key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if metric_key in metrics and metrics[metric_key]:
                cvss_data = metrics[metric_key][0].get("cvssData", {})
                cvss_score = cvss_data.get("baseScore")
                severity = metrics[metric_key][0].get(
                    "baseSeverity", cvss_data.get("baseSeverity", "UNKNOWN")
                )
                
                cvss_version = "v2" if metric_key == "cvssMetricV2" else "v3"
                break

        cwe_ids = set()
        weaknesses = cve.get("weaknesses", [])
        for weakness in weaknesses:
            for desc in weakness.get("description", []):
                if desc.get("lang") == "en" and desc.get("value", "").startswith("CWE-"):
                    cwe_ids.add(desc["value"])

        results.append({
            "cve_id": cve_id,
            "cvss_score": cvss_score,
            "severity": severity,
            "cvss_version": cvss_version,
            "cwe_ids": sorted(cwe_ids) if cwe_ids else ["N/A"],
            "description": description,
        })

    return results


def lookup_cves_for_service(product: str, version: str, cpe: str | None = None,
                             api_key: str | None = None, results_limit: int = 10,
                             rate_limiter: "_RateLimiter | None" = None) -> list[dict]:
    """
    3-tier fallback + relevance filtering (Tier 2/3 par).
    """
    if not product or not version:
        return []

    if _is_unreliable_fingerprint(cpe):
        print(f"    [!] {product} {version}: known-unreliable version fingerprint "
              f"({cpe} — connector/module version, not application version). "
              f"[*] Warn: Missing version info. CVE lookup skipped to maintain report accuracy. "
              f"[!] Warning: Incomplete version data detected. Skipping CVE lookup to avoid generating misleading or invalid findings.")
        return []

    if rate_limiter is None:
        rate_limiter = _RateLimiter(0)  

    headers = {}
    if api_key:
        headers["apiKey"] = api_key

    vulnerabilities_data = {}

    
    cpe23 = _build_cpe_match_string(cpe) if cpe else None
    if cpe23:
        status, data = _query_nvd({"cpeName": cpe23, "resultsPerPage": results_limit}, headers, rate_limiter)
        if status == 200 and data.get("vulnerabilities"):
            filtered = _filter_relevant_cves(data["vulnerabilities"], cpe)
            if filtered:
                data["vulnerabilities"] = filtered
                vulnerabilities_data = data

    
    if not vulnerabilities_data.get("vulnerabilities"):
        keyword = _build_cpe_search_string(product, version)
        status, data = _query_nvd({"keywordSearch": keyword, "resultsPerPage": results_limit}, headers, rate_limiter)
        if status == 200 and data.get("vulnerabilities"):
            filtered = _filter_relevant_cves(data["vulnerabilities"], cpe)
            if filtered:
                data["vulnerabilities"] = filtered
                vulnerabilities_data = data

    
    if not vulnerabilities_data.get("vulnerabilities"):
        cleaned_version = _clean_version_for_search(version)
        if cleaned_version != version.strip():
            keyword = f"{product.strip()} {cleaned_version}"
            status, data = _query_nvd({"keywordSearch": keyword, "resultsPerPage": results_limit}, headers, rate_limiter)
            if status == 200 and data.get("vulnerabilities"):
                filtered = _filter_relevant_cves(data["vulnerabilities"], cpe)
                if filtered:
                    data["vulnerabilities"] = filtered
                    vulnerabilities_data = data

    return _parse_cve_entries(vulnerabilities_data)


def enrich_scan_with_cves(scan_result: dict, use_api_key: bool = False) -> dict:
    api_key = _get_api_key(use_api_key)
    delay = _get_rate_limit_delay(api_key)
    rate_limiter = _RateLimiter(delay)

    mode_msg = "API key mode (fast)" if api_key else "No-key mode (rate-limited, slower)"
    print(f"[*] CVE lookup starting — {mode_msg}")

    open_ports = scan_result.get("open_ports", [])

    
    tasks = []
    for port_entry in open_ports:
        if port_entry.get("confidence") == "low":
            print(f"[*] Port {port_entry['port']}: low confidence, CVE lookup skip.")
            port_entry["cves"] = []
        else:
            tasks.append(port_entry)

    def _run_one(port_entry):
        product = port_entry.get("product", "")
        version = port_entry.get("version", "")
        cves = lookup_cves_for_service(
            product, version, cpe=port_entry.get("cpe"),
            api_key=api_key, rate_limiter=rate_limiter,
        )
        return cves

    with ThreadPoolExecutor(max_workers=CVE_LOOKUP_MAX_WORKERS) as executor:
        futures = {executor.submit(_run_one, port_entry): port_entry for port_entry in tasks}

        for future in as_completed(futures):
            port_entry = futures[future]
            product = port_entry.get("product", "")
            version = port_entry.get("version", "")
            try:
                cves = future.result()
                port_entry["cves"] = cves
                print(f"[*] {product} {version} (port {port_entry['port']}) -> {len(cves)} CVE(s) found.")
            except CVELookupError as e:
                print(f"[*] {product} {version} (port {port_entry['port']}) -> [!] Lookup failed: {e}")
                port_entry["cves"] = []

    return scan_result


