from plugins.base_plugin import BasePlugin, PluginFinding

try:
    import pymysql
    PYMYSQL_AVAILABLE = True
except ImportError:
    PYMYSQL_AVAILABLE = False


EOL_VERSION_PREFIXES = ["5.5.", "5.6.", "5.7."]  # MySQL 8.0+ still supported (as of assessment)


class MySQLPlugin(BasePlugin):
    plugin_name = "mysql_plugin"
    applicable_service_names = ["mysql"]
    applicable_ports = [3306]

    def run_passive(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        version = port_info.get("version", "")

        if any(version.startswith(prefix) for prefix in EOL_VERSION_PREFIXES):
            findings.append(PluginFinding(
                title="End-of-Life MySQL Version Detected",
                severity="MEDIUM",
                description=(
                    f"The detected MySQL version ({version}) has reached end-of-life and no "
                    f"longer receives security patches from the vendor. Upgrading to a "
                    f"currently supported version is recommended."
                ),
                evidence=port_info.get("version_full", ""),
                is_intrusive=False,
            ))

        return findings

    def run_active(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        port = port_info.get("port", 3306)

        if not PYMYSQL_AVAILABLE:
            findings.append(PluginFinding(
                title="MySQL Active Check Skipped",
                severity="INFO",
                description="The 'pymysql' library is not installed — root passwordless-login check was skipped.",
                evidence="",
                is_intrusive=True,
            ))
            return findings

        try:
            conn = pymysql.connect(
                host=target, port=port, user="root", password="",
                connect_timeout=8,
            )
            conn.close()

            findings.append(PluginFinding(
                title="MySQL Root Account Has No Password",
                severity="CRITICAL",
                description=(
                    "The MySQL 'root' account allows authentication without a password. "
                    "This provides an attacker with full administrative access to the "
                    "database, including the ability to read, modify, or delete all data."
                ),
                evidence="Successful connection as 'root' with empty password.",
                is_intrusive=True,
            ))

        except pymysql.err.OperationalError:
            # Login denied — good, root has a password / access restricted
            pass
        except Exception as e:
            findings.append(PluginFinding(
                title="MySQL Root Login Check Failed",
                severity="INFO",
                description=f"Could not complete root-login check: {e}",
                evidence="",
                is_intrusive=True,
            ))

        return findings