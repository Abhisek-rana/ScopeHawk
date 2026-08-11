"""
core/risk_engine.py
----------------------
ScopeHawk ka chautha pipeline stage: Risk scoring.
exploit_mapper.py se aaye poore-enriched scan_result ko leta hai aur
CVSS-score-based risk ratings assign karta hai — port-level aur
target-level dono par. Exploit-availability sirf informational tag
ki tarah saath rehta hai, scoring formula ko affect nahi karta.
"""

# NVD ke official CVSS v3.x severity thresholds
SEVERITY_THRESHOLDS = [
    (9.0, 10.0, "CRITICAL"),
    (7.0, 8.9, "HIGH"),
    (4.0, 6.9, "MEDIUM"),
    (0.1, 3.9, "LOW"),
    (0.0, 0.0, "NONE"),
]

RISK_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "NONE": 1, "UNKNOWN": 0}


def _severity_from_cvss(cvss_score: float | None, cvss_version: str | None = None) -> str:
    """
    CVSS numeric score ko severity band mein map karta hai.

    IMPORTANT: CVSS v2.0 scale mein "CRITICAL" tier exist hi nahi karta —
    NVD khud v2-scores ko max "HIGH" tak hi label karta hai (7.0-10.0 range
    ke liye bhi). Isliye agar score CVSS v2 se aaya hai, CRITICAL-band ko
    cap karke HIGH kar dete hain — warna purani (pre-2016) CVEs, jinke paas
    sirf v2 data hota hai, NVD ke apne official severity se inconsistent
    (overclaimed) severity dikhayengi report mein.

    Score None ho (missing CVSS data) to 'UNKNOWN' return karta hai.
    """
    if cvss_score is None:
        return "UNKNOWN"

    for low, high, label in SEVERITY_THRESHOLDS:
        if low <= cvss_score <= high:
            if cvss_version == "v2" and label == "CRITICAL":
                return "HIGH"
            return label

    return "UNKNOWN"


def _build_exploit_tag(exploit_availability: dict | None) -> str:
    """
    Exploit-availability data se ek short, human-readable display tag banata hai.
    Ye sirf informational hai — risk score ko affect nahi karta.
    """
    if not exploit_availability or not exploit_availability.get("has_known_exploit"):
        return "No known public exploit"

    sources = []
    if exploit_availability.get("exploit_db"):
        sources.append("Exploit-DB")
    if exploit_availability.get("metasploit"):
        sources.append("Metasploit")
    if exploit_availability.get("github_poc"):
        sources.append("GitHub PoC")

    return f"Publicly exploitable ({', '.join(sources)})"


def score_cve(cve_entry: dict) -> dict:
    """
    Ek single CVE entry ko severity band aur exploit-tag ke saath enrich karta hai.

    Args:
        cve_entry: cve_lookup.py + exploit_mapper.py se enriched CVE dict

    Returns:
        Same dict, with 'risk_severity' aur 'exploit_tag' keys add ho jaayengi
    """
    cvss_score = cve_entry.get("cvss_score")
    exploit_availability = cve_entry.get("exploit_availability")

    cve_entry["risk_severity"] = _severity_from_cvss(cvss_score, cve_entry.get("cvss_version"))
    cve_entry["exploit_tag"] = _build_exploit_tag(exploit_availability)

    return cve_entry

# Plugin findings apni severity khud "CRITICAL"|"HIGH"|"MEDIUM"|"LOW"|"INFO"
# string se batate hain (CVSS score nahi hota, kyunki ye CVE nahi hote).
# Risk-engine ke RISK_RANK ke saath compare karne ke liye INFO ko NONE
# treat karte hain — INFO sirf informational hai, koi risk nahi represent karta.
PLUGIN_SEVERITY_TO_RISK = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "INFO": "NONE",
}


def _plugin_findings_max_severity(port_entry: dict) -> str:
    """
    Ek port ke saare plugin_findings (passive + active, sab plugins ke)
    flatten karke sabse high-severity finding dhoondhta hai. Ye CVE-scoring
    se bilkul independent hai — misconfigurations (jaise MongoDB unauth
    access) apni khud ki severity carry karte hain.

    Returns:
        Highest severity string ("CRITICAL".."LOW"), ya "NONE" agar koi
        risk-bearing (non-INFO) finding na mile.
    """
    worst = "NONE"

    for plugin_result in port_entry.get("plugin_findings", []):
        all_findings = (
            plugin_result.get("passive_findings", []) +
            plugin_result.get("active_findings", [])
        )
        for finding in all_findings:
            mapped = PLUGIN_SEVERITY_TO_RISK.get(finding.get("severity", "INFO"), "NONE")
            if RISK_RANK.get(mapped, 0) > RISK_RANK.get(worst, 0):
                worst = mapped

    return worst



def score_port(port_entry: dict) -> dict:
    """
    Ek port ke saare CVEs ko score karta hai, aur us port ka overall
    risk rating nikalta hai — sabse critical CVE (highest CVSS) ke basis
    par, AUR plugin-detected misconfigurations (jinka CVSS nahi hota) ke
    basis par bhi. Dono mein se jo zyada severe ho, wahi final rating banta hai.

    Args:
        port_entry: scanner.py + cve_lookup.py + exploit_mapper.py +
                    plugin_runner.py se enriched port dict

    Returns:
        Same dict, with 'port_risk_severity' aur 'port_max_cvss' keys add ho jaayengi
    """
    cves = port_entry.get("cves", [])

    for cve_entry in cves:
        score_cve(cve_entry)

    # Sabse critical CVE dhoondo — highest CVSS score wala
    scored_cves = [c for c in cves if c.get("cvss_score") is not None]

    if not cves:
        cve_severity, cve_cvss = "NONE", None
    elif not scored_cves:
        cve_severity, cve_cvss = "UNKNOWN", None
    else:
        worst_cve = max(scored_cves, key=lambda c: c["cvss_score"])
        cve_severity, cve_cvss = worst_cve["risk_severity"], worst_cve["cvss_score"]

    # Plugin findings (misconfigurations) ki severity CVE-severity se compare
    # karo — jo bhi zyada severe ho, wahi port ka final risk-rating banega.
    # port_max_cvss hamesha CVE-based hi rehta hai (plugin findings CVSS
    # carry nahi karte), None bhi ho sakta hai agar koi scored CVE na mila ho.
    plugin_severity = _plugin_findings_max_severity(port_entry)

    if RISK_RANK.get(plugin_severity, 0) > RISK_RANK.get(cve_severity, 0):
        port_entry["port_risk_severity"] = plugin_severity
    else:
        port_entry["port_risk_severity"] = cve_severity

    port_entry["port_max_cvss"] = cve_cvss

    return port_entry


def score_scan_result(scan_result: dict) -> dict:
    
    open_ports = scan_result.get("open_ports", [])

    if not open_ports:
        scan_result["overall_risk_severity"] = "NONE"
        scan_result["overall_max_cvss"] = None
        return scan_result

    for port_entry in open_ports:
        score_port(port_entry)

    
    worst_port = max(
        open_ports,
        key=lambda p: (
            RISK_RANK.get(p.get("port_risk_severity", "UNKNOWN"), 0),
            p.get("port_max_cvss") or 0,
        )
    )

    scan_result["overall_risk_severity"] = worst_port["port_risk_severity"]
    scan_result["overall_max_cvss"] = worst_port["port_max_cvss"]

    return scan_result


