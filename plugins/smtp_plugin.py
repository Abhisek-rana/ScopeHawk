import smtplib
from plugins.base_plugin import BasePlugin, PluginFinding


class SMTPPlugin(BasePlugin):
    plugin_name = "smtp_plugin"
    applicable_service_names = ["smtp"]
    applicable_ports = [25, 587]

    def run_passive(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        product = port_info.get("product", "")
        version = port_info.get("version", "")

        if product or version:
            findings.append(PluginFinding(
                title="SMTP Service Banner Identified",
                severity="INFO",
                description=f"SMTP service fingerprinted as: {product} {version}".strip(),
                evidence=port_info.get("version_full", ""),
                is_intrusive=False,
            ))

        return findings

    def run_active(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        port = port_info.get("port", 25)

        try:
            server = smtplib.SMTP(target, port, timeout=8)
            server.ehlo_or_helo_if_needed()

            
            try:
                code, _ = server.mail("scopehawk-test@example.com")
                if code == 250:
                    code2, _ = server.rcpt("scopehawk-test-recipient@example.org")
                    if code2 == 250:
                        findings.append(PluginFinding(
                            title="SMTP Open Relay Detected",
                            severity="HIGH",
                            description=(
                                "The SMTP server accepted a relay request between two external "
                                "(non-local) addresses without authentication. This allows the "
                                "server to be abused for sending unsolicited spam or phishing email."
                            ),
                            evidence=f"MAIL FROM accepted (250), RCPT TO accepted (250) for external addresses.",
                            is_intrusive=True,
                        ))
                server.rset()
            except smtplib.SMTPResponseException:
                pass  # relay rejected — good security posture

            # --- VRFY command test (username enumeration) ---
            try:
                code, message = server.verify("root")
                if code == 250:
                    findings.append(PluginFinding(
                        title="SMTP VRFY Command Enabled (User Enumeration)",
                        severity="MEDIUM",
                        description=(
                            "The SMTP server's VRFY command is enabled and responds with valid "
                            "usernames, allowing attackers to enumerate valid email accounts "
                            "for use in phishing or brute-force attacks."
                        ),
                        evidence=f"VRFY root -> {code} {message}",
                        is_intrusive=True,
                    ))
            except smtplib.SMTPException:
                pass  # VRFY disabled/rejected — good

            server.quit()

        except (smtplib.SMTPException, OSError, TimeoutError) as e:
            findings.append(PluginFinding(
                title="SMTP Active Checks Failed",
                severity="INFO",
                description=f"Could not complete SMTP misconfiguration checks: {e}",
                evidence="",
                is_intrusive=True,
            ))

        return findings