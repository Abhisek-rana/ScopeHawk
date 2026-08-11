import os
import shutil
import subprocess
import nmap


KNOWN_PRODUCT_CPE_MAP = {
    "vsftpd": "cpe:/a:vsftpd_project:vsftpd",
    "proftpd": "cpe:/a:proftpd:proftpd",
    "pure-ftpd": "cpe:/a:pureftpd:pure-ftpd",
    "openssh": "cpe:/a:openbsd:openssh",
    "apache httpd": "cpe:/a:apache:http_server",
    "mysql": "cpe:/a:mysql:mysql",
    "postfix": "cpe:/a:postfix:postfix",
    "mongodb": "cpe:/a:mongodb:mongodb",
    "redis": "cpe:/a:redis:redis",
    "samba smbd": "cpe:/a:samba:samba",
    "postgresql": "cpe:/a:postgresql:postgresql",
    "isc bind": "cpe:/a:isc:bind",
}


KNOWN_SERVICE_CPE_MAP = {
    "ssh": "cpe:/a:openbsd:openssh",
    "http": "cpe:/a:apache:http_server",
    "smtp": "cpe:/a:postfix:postfix",
    "telnet": "cpe:/a:gnu:inetutils",
    "mongodb": "cpe:/a:mongodb:mongodb",
    "ms-wbt-server": "cpe:/a:microsoft:remote_desktop_services",
    "redis": "cpe:/a:redis:redis",
    "microsoft-ds": "cpe:/a:samba:samba",
    "netbios-ssn": "cpe:/a:samba:samba",
}


class ScannerError(Exception):
    
    pass

def _build_fallback_cpe(service_name: str, product: str, version: str) -> str | None:
    
    if not version:
        return None

    product_lower = product.lower().strip()

    
    for known_product, base_cpe in KNOWN_PRODUCT_CPE_MAP.items():
        if known_product in product_lower:
            return f"{base_cpe}:{version}"

    
    base_cpe = KNOWN_SERVICE_CPE_MAP.get(service_name.lower())
    if base_cpe:
        return f"{base_cpe}:{version}"

def has_root_privileges() -> bool:
    
    return os.geteuid() == 0


def _nmap_has_raw_socket_capability() -> bool:
    
    nmap_path = shutil.which("nmap")
    if not nmap_path:
        return False

    try:
        result = subprocess.run(
            ["getcap", nmap_path],
            capture_output=True, text=True, timeout=5,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False

    return "cap_net_raw" in result.stdout


def get_scan_type_flag(scan_type: str = "auto") -> str:
    
    if scan_type == "connect":
        return "-sT"

    has_raw_access = has_root_privileges() or _nmap_has_raw_socket_capability()

    if scan_type == "syn":
        if not has_raw_access:
            raise ValueError(
                "The '--scan-type syn' flag was specified, but SYN scans (-sS) require "
                "root privileges or the 'cap_net_raw' capability on the Nmap binary. "
                "Please run the tool with 'sudo', grant capabilities using "
                "'sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip $(which nmap)', "
                "or fallback to '--scan-type connect'."
            )
        return "-sS"

    # scan_type == "auto" (default)
    return "-sS" if has_raw_access else "-sT"


def _map_scan_depth(depth: str) -> str:
    
    depth_map = {
        "quick": "--top-ports 100",
        "standard": "--top-ports 1000",
        "full": "-p-",
        "aggressive": "-A --top-ports 1000",
    }
    return depth_map.get(depth.lower(), "--top-ports 1000")


def run_scan(target: str, timing_template: int = 3, depth: str = "standard",
             scan_type: str = "auto") -> dict:
    
    if not (0 <= timing_template <= 5):
        raise ValueError("timing_template must be between 0 and 5")

    scan_flag = get_scan_type_flag(scan_type)

    scan_flag = get_scan_type_flag()
    depth_flag = _map_scan_depth(depth)
    arguments = f"{scan_flag} -sV -T{timing_template} {depth_flag}"

    scanner = nmap.PortScanner()

    try:
        scanner.scan(hosts=target, arguments=arguments)
    except nmap.PortScannerError as e:
        raise ScannerError(f"Nmap execution failed: {e}")
    except Exception as e:
        raise ScannerError(f"Unexpected error during scan: {e}")

    all_hosts = scanner.all_hosts()

    if not all_hosts:
        raise ScannerError(
            f"[!] Target Unreachable: Host '{target}' was not found in the scan results. "
            f"The host may be down or blocking ICMP probes. Try running with ping override (-Pn)."
        )

    
    resolved_host = all_hosts[0]
    host_data = scanner[resolved_host]

    if host_data.state() != "up":
        return {
            "target": target,
            "status": "down",
            "scan_type_used": scan_flag,
            "open_ports": [],
        }

    open_ports = []

    for proto in host_data.all_protocols():
        ports = host_data[proto].keys()
        for port in sorted(ports):
            port_info = host_data[proto][port]

            if port_info.get("state") != "open":
                continue

            product = port_info.get("product", "")
            version_full = port_info.get("version", "")
            cpe = port_info.get("cpe", None)

            
            version = version_full.split()[0] if version_full.split() else version_full

            
            service_name = port_info.get("name", "unknown")

            if not cpe or not cpe.startswith("cpe:/a:"):
                cpe = _build_fallback_cpe(service_name, product, version)

            # Confidence flagging (Proposal Section 7.6)
            confidence = "high" if (product and version) else "low"

            open_ports.append({
                "port": port,
                "protocol": proto,
                "service_name": port_info.get("name", "unknown"),
                "product": product,
                "version": version,
                "version_full": version_full,
                "cpe": cpe,
                "confidence": confidence,
            })

    return {
        "target": target,
        "status": "up",
        "scan_type_used": scan_flag,
        "open_ports": open_ports,
    }


