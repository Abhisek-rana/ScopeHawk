import socket
from plugins.base_plugin import BasePlugin, PluginFinding


class SSHPlugin(BasePlugin):
    plugin_name = "ssh_plugin"
    applicable_service_names = ["ssh"]
    applicable_ports = [22]

    def run_passive(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        version_full = port_info.get("version_full", "")

        if "protocol 1.0" in version_full.lower() or "protocol 1." in version_full.lower():
            findings.append(PluginFinding(
                title="Deprecated SSH Protocol Version Detected",
                severity="HIGH",
                description=(
                    "The server appears to support SSH protocol version 1, which contains "
                    "known cryptographic weaknesses and has been deprecated in favor of SSH-2."
                ),
                evidence=version_full,
                is_intrusive=False,
            ))

        product = port_info.get("product", "")
        version = port_info.get("version", "")
        if product or version:
            findings.append(PluginFinding(
                title="SSH Service Banner Identified",
                severity="INFO",
                description=f"SSH service fingerprinted as: {product} {version}".strip(),
                evidence=version_full,
                is_intrusive=False,
            ))

        return findings

    def run_active(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        port = port_info.get("port", 22)

        try:
            sock = socket.create_connection((target, port), timeout=8)
            banner = sock.recv(256).decode(errors="ignore").strip()
            sock.close()

            if banner:
                findings.append(PluginFinding(
                    title="SSH Raw Banner Captured",
                    severity="INFO",
                    description="Raw SSH protocol banner captured via direct socket connection.",
                    evidence=banner,
                    is_intrusive=True,
                ))

        except (socket.error, OSError, TimeoutError) as e:
            findings.append(PluginFinding(
                title="SSH Banner Capture Failed",
                severity="INFO",
                description=f"Could not capture raw SSH banner: {e}",
                evidence="",
                is_intrusive=True,
            ))

        return findings