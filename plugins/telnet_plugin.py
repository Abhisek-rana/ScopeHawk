import socket
from plugins.base_plugin import BasePlugin, PluginFinding


class TelnetPlugin(BasePlugin):
    plugin_name = "telnet_plugin"
    applicable_service_names = ["telnet"]
    applicable_ports = [23]

    def run_passive(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = [
            PluginFinding(
                title="Telnet Service Exposed (Unencrypted Protocol)",
                severity="HIGH",
                description=(
                    "The Telnet service transmits all data, including authentication "
                    "credentials, in plaintext. This allows attackers with network access "
                    "to intercept credentials via passive traffic capture. Telnet should be "
                    "disabled in favor of SSH."
                ),
                evidence=f"Port {port_info.get('port')} — {port_info.get('version_full', 'Telnet')}",
                is_intrusive=False,
            )
        ]
        return findings

    def run_active(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        port = port_info.get("port", 23)

        try:
            sock = socket.create_connection((target, port), timeout=8)
            banner = sock.recv(512).decode(errors="ignore").strip()
            sock.close()

            if banner:
                findings.append(PluginFinding(
                    title="Telnet Login Banner Captured",
                    severity="INFO",
                    description="Raw Telnet banner/login-prompt captured — may reveal OS/device information.",
                    evidence=banner,
                    is_intrusive=True,
                ))

        except (socket.error, OSError, TimeoutError) as e:
            findings.append(PluginFinding(
                title="Telnet Banner Capture Failed",
                severity="INFO",
                description=f"Could not capture Telnet banner: {e}",
                evidence="",
                is_intrusive=True,
            ))

        return findings