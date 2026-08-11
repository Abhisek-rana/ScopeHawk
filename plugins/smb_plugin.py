from plugins.base_plugin import BasePlugin, PluginFinding

try:
    from impacket.smbconnection import SMBConnection
    IMPACKET_AVAILABLE = True
except ImportError:
    IMPACKET_AVAILABLE = False


class SMBPlugin(BasePlugin):
    plugin_name = "smb_plugin"
    applicable_service_names = ["microsoft-ds", "netbios-ssn"]
    applicable_ports = [445, 139]

    def run_passive(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        product = port_info.get("product", "")
        version = port_info.get("version", "")

        if product or version:
            findings.append(PluginFinding(
                title="SMB Service Banner Identified",
                severity="INFO",
                description=f"SMB service fingerprinted as: {product} {version}".strip(),
                evidence=port_info.get("version_full", ""),
                is_intrusive=False,
            ))

        return findings

    def run_active(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        port = port_info.get("port", 445)

        if not IMPACKET_AVAILABLE:
            findings.append(PluginFinding(
                title="SMB Active Check Skipped",
                severity="INFO",
                description="The 'impacket' library is not installed — SMB null-session and SMBv1 checks were skipped.",
                evidence="",
                is_intrusive=True,
            ))
            return findings

        try:
            conn = SMBConnection(target, target, sess_port=port, timeout=8)

            # --- SMBv1 detection ---
            dialect = conn.getDialect()
            if dialect is not None and "SMB 1" in str(dialect):
                findings.append(PluginFinding(
                    title="SMBv1 Protocol Enabled (Critical Legacy Risk)",
                    severity="CRITICAL",
                    description=(
                        "The server supports the legacy SMBv1 protocol, which contains "
                        "critical remote-code-execution vulnerabilities (e.g. EternalBlue, "
                        "exploited by WannaCry ransomware). SMBv1 should be disabled immediately."
                    ),
                    evidence=f"Negotiated dialect: {dialect}",
                    is_intrusive=True,
                ))

            # --- Null-session / anonymous login test ---
            try:
                conn.login("", "")  # empty username + password = null session
                findings.append(PluginFinding(
                    title="SMB Null Session Allowed",
                    severity="HIGH",
                    description=(
                        "The SMB server accepts an unauthenticated (null) session, which may "
                        "allow attackers to enumerate shares, users, and system information "
                        "without valid credentials."
                    ),
                    evidence="Login succeeded with empty username and password.",
                    is_intrusive=True,
                ))
                conn.logoff()
            except Exception:
                pass  # null session rejected — good security posture

        except Exception as e:
            findings.append(PluginFinding(
                title="SMB Active Checks Failed",
                severity="INFO",
                description=f"Could not complete SMB misconfiguration checks: {e}",
                evidence="",
                is_intrusive=True,
            ))

        return findings