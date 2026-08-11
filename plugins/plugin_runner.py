from concurrent.futures import ThreadPoolExecutor, as_completed

from plugins.ftp_plugin import FTPPlugin
from plugins.ssh_plugin import SSHPlugin
from plugins.telnet_plugin import TelnetPlugin
from plugins.mysql_plugin import MySQLPlugin
from plugins.mongodb_plugin import MongoDBPlugin
from plugins.redis_plugin import RedisPlugin
from plugins.smtp_plugin import SMTPPlugin
from plugins.rdp_plugin import RDPPlugin
from plugins.smb_plugin import SMBPlugin

PLUGIN_RUNNER_MAX_WORKERS = 8  


PLUGIN_REGISTRY = [
    FTPPlugin(),
    SSHPlugin(),
    TelnetPlugin(),
    MySQLPlugin(),
    MongoDBPlugin(),
    RedisPlugin(),
    SMTPPlugin(),
    RDPPlugin(),
    SMBPlugin(),
]


def run_plugins_for_port(target: str, port_info: dict) -> list[dict]:
    
    results = []

    for plugin in PLUGIN_REGISTRY:
        if plugin.is_applicable(port_info):
            print(f"    [*] Running {plugin.plugin_name} on port {port_info.get('port')}...")
            try:
                result = plugin.run(target, port_info)
                results.append(result)

                total_findings = len(result["passive_findings"]) + len(result["active_findings"])
                skip_note = " (active checks skipped — safe mode ON)" if result["active_checks_skipped"] else ""
                print(f"        -> {total_findings} finding(s){skip_note}")

            except Exception as e:
                print(f"        [!] Plugin {plugin.plugin_name} crashed: {e}")

    return results


def enrich_scan_with_plugins(scan_result: dict) -> dict:
    
    target = scan_result.get("target")
    open_ports = scan_result.get("open_ports", [])

    if not open_ports:
        return scan_result

    with ThreadPoolExecutor(max_workers=PLUGIN_RUNNER_MAX_WORKERS) as executor:
        futures = {
            executor.submit(run_plugins_for_port, target, port_info): port_info
            for port_info in open_ports
        }

        for future in as_completed(futures):
            port_info = futures[future]
            try:
                port_info["plugin_findings"] = future.result()
            except Exception as e:
                print(f"    [!] Plugin checks crashed for port {port_info.get('port')}: {e}")
                port_info["plugin_findings"] = []

    return scan_result


if __name__ == "__main__":
    import sys
    import json
    from utils.safe_mode import set_safe_mode

    
    if len(sys.argv) < 2:
        print("Usage: python3 -m plugins.plugin_runner <target-ip> [--unsafe]")
        sys.exit(1)

    test_target = sys.argv[1]
    unsafe_mode = "--unsafe" in sys.argv

    set_safe_mode(not unsafe_mode)

    
    sample_scan_result = {
        "target": test_target,
        "status": "up",
        "scan_type_used": "-sT",
        "open_ports": [
            {"port": 21, "service": "ftp", "banner": "220 (vsFTPd 2.3.4)"},
            {"port": 22, "service": "ssh", "banner": "SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1"},
            {"port": 23, "service": "telnet", "banner": ""},
            {"port": 25, "service": "smtp", "banner": ""},
            {"port": 80, "service": "http", "banner": ""},
            {"port": 139, "service": "smb", "banner": ""},
            {"port": 445, "service": "smb", "banner": ""},
            {"port": 3306, "service": "mysql", "banner": ""},
            {"port": 3389, "service": "rdp", "banner": ""},
            {"port": 27017, "service": "mongodb", "banner": ""},
            {"port": 6379, "service": "redis", "banner": ""},
        ],
    }

    result = enrich_scan_with_plugins(sample_scan_result)
    print(json.dumps(result, indent=2))