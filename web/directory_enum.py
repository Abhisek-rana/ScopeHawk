import os
import json
import shutil
import subprocess
import tempfile

FEROXBUSTER_TIMEOUT = 300  
DEFAULT_WORDLIST = "/usr/share/wordlists/dirb/common.txt"  


WEB_SERVICE_NAMES = {"http", "https", "http-proxy", "ssl/http"}
WEB_PORTS = {80, 443, 8080, 8443}


class DirectoryEnumError(Exception):
    
    pass


def _feroxbuster_available() -> bool:
    return shutil.which("feroxbuster") is not None


def _is_web_port(port_info: dict) -> bool:
    
    service_name = port_info.get("service_name", "").lower()
    port_number = port_info.get("port")

    if service_name in WEB_SERVICE_NAMES:
        return True
    if port_number in WEB_PORTS:
        return True
    return False


def _build_target_url(target: str, port_info: dict) -> str:
    
    port = port_info.get("port")
    service_name = port_info.get("service_name", "").lower()

    scheme = "https" if ("https" in service_name or "ssl" in service_name or port == 443) else "http"
    return f"{scheme}://{target}:{port}"


def run_directory_enum(target: str, port_info: dict, wordlist: str = DEFAULT_WORDLIST,
                        timeout: int = FEROXBUSTER_TIMEOUT) -> dict:
    
    target_url = _build_target_url(target, port_info)

    result = {
        "target_url": target_url,
        "discovered": [],
        "tool_available": True,
        "error": None,
    }

    if not _feroxbuster_available():
        result["tool_available"] = False
        result["error"] = "feroxbuster not installed"
        return result

    if not os.path.exists(wordlist):
        result["error"] = f"Wordlist not found: {wordlist}"
        return result

    
    with tempfile.NamedTemporaryFile(mode="r", suffix=".jsonl", delete=False) as tmp:
        output_path = tmp.name

    try:
        subprocess.run(
            [
                "feroxbuster",
                "--url", target_url,
                "--wordlist", wordlist,
                "--json",
                "--output", output_path,
                "--silent",
                "--no-recursion",  
                "--timeout", "10",
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        result["error"] = f"feroxbuster timed out after {timeout}s"
        _cleanup(output_path)
        return result
    except (FileNotFoundError, OSError) as e:
        result["error"] = f"feroxbuster execution failed: {e}"
        _cleanup(output_path)
        return result

    try:
        with open(output_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue

                
                if entry.get("type") != "response":
                    continue

                result["discovered"].append({
                    "url": entry.get("url", ""),
                    "status_code": entry.get("status", 0),
                    "content_length": entry.get("content_length", 0),
                })
    except OSError as e:
        result["error"] = f"Could not read feroxbuster output: {e}"

    _cleanup(output_path)
    return result


def _cleanup(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def enrich_scan_with_directory_enum(scan_result: dict, wordlist: str = DEFAULT_WORDLIST) -> dict:
    
    target = scan_result.get("target")
    open_ports = scan_result.get("open_ports", [])

    web_ports_found = [p for p in open_ports if _is_web_port(p)]

    if not web_ports_found:
        return scan_result

    if not _feroxbuster_available():
        print("[!] Dependency Missing: 'feroxbuster' not detected in PATH. Bypassing web directory enumeration.")

    for port_info in web_ports_found:
        print(f"[*] Running directory enumeration on port {port_info.get('port')}...")
        enum_result = run_directory_enum(target, port_info, wordlist=wordlist)
        port_info["directory_enum"] = enum_result

        if enum_result["error"]:
            print(f"    [!] {enum_result['error']}")
        else:
            print(f"    -> {len(enum_result['discovered'])} path(s) discovered.")

    return scan_result


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python3 -m web.directory_enum <target-ip>")
        sys.exit(1)

    sample_scan_result = {
        "target": sys.argv[1],
        "open_ports": [
            {"port": 80, "protocol": "tcp", "service_name": "http", "product": "Apache httpd"},
        ],
    }

    enriched = enrich_scan_with_directory_enum(sample_scan_result)
    print(json.dumps(enriched, indent=2))