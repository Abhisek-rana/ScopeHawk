import ftplib
from plugins.base_plugin import BasePlugin, PluginFinding


class FTPPlugin(BasePlugin):
    plugin_name = "ftp_plugin"
    applicable_service_names = ["ftp"]
    applicable_ports = [21]

    def run_passive(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []

        product = port_info.get("product", "")
        version = port_info.get("version", "")

        if product or version:
            findings.append(PluginFinding(
                title="FTP Service Banner Identified",
                severity="INFO",
                description=f"FTP service fingerprinted as: {product} {version}".strip(),
                evidence=port_info.get("version_full", ""),
                is_intrusive=False,
            ))

        return findings

    def run_active(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        port = port_info.get("port", 21)

        try:
            ftp = ftplib.FTP()
            ftp.connect(target, port, timeout=8)
            ftp.login("anonymous", "scopehawk@assessment.local")

            # Login successful — anonymous access allowed
            try:
                dir_listing = ftp.nlst()
                evidence = f"Anonymous login succeeded. Directory listing: {dir_listing[:10]}"
            except ftplib.error_perm:
                evidence = "Anonymous login succeeded, but directory listing was denied."

            findings.append(PluginFinding(
                title="Anonymous FTP Login Allowed",
                severity="HIGH",
                description=(
                    "The FTP server accepts anonymous authentication, allowing unauthenticated "
                    "users to access the file system. This may expose sensitive files or provide "
                    "a foothold for further attacks."
                ),
                evidence=evidence,
                is_intrusive=True,
            ))

            ftp.quit()

        except ftplib.error_perm:
            # Anonymous login explicitly rejected — good security posture, no finding needed
            pass
        except (ftplib.all_errors, ConnectionRefusedError, OSError, TimeoutError) as e:
            findings.append(PluginFinding(
                title="FTP Anonymous Login Check Failed",
                severity="INFO",
                description=f"Could not complete anonymous-login check due to a connection error: {e}",
                evidence="",
                is_intrusive=True,
            ))

        return findings