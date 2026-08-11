from plugins.base_plugin import BasePlugin, PluginFinding

try:
    import pymongo
    PYMONGO_AVAILABLE = True
except ImportError:
    PYMONGO_AVAILABLE = False


class MongoDBPlugin(BasePlugin):
    plugin_name = "mongodb_plugin"
    applicable_service_names = ["mongodb"]
    applicable_ports = [27017]

    def run_passive(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        product = port_info.get("product", "")
        version = port_info.get("version", "")

        if product or version:
            findings.append(PluginFinding(
                title="MongoDB Service Banner Identified",
                severity="INFO",
                description=f"MongoDB service fingerprinted as: {product} {version}".strip(),
                evidence=port_info.get("version_full", ""),
                is_intrusive=False,
            ))

        return findings

    def run_active(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        port = port_info.get("port", 27017)

        if not PYMONGO_AVAILABLE:
            findings.append(PluginFinding(
                title="MongoDB Active Check Skipped",
                severity="INFO",
                description="The 'pymongo' library is not installed — unauthenticated-access check was skipped.",
                evidence="",
                is_intrusive=True,
            ))
            return findings

        try:
            client = pymongo.MongoClient(
                host=target, port=port,
                serverSelectionTimeoutMS=8000,
                connectTimeoutMS=8000,
            )
            db_list = client.list_database_names()

            findings.append(PluginFinding(
                title="MongoDB Unauthenticated Access Allowed",
                severity="CRITICAL",
                description=(
                    "The MongoDB instance does not require authentication, allowing any "
                    "network-connected user to read, modify, or delete all stored data. "
                    "This is one of the most commonly exploited database misconfigurations."
                ),
                evidence=f"Accessible databases (unauthenticated): {db_list}",
                is_intrusive=True,
            ))

            client.close()

        except pymongo.errors.OperationFailure:
            # Auth required — good security posture
            pass
        except pymongo.errors.ServerSelectionTimeoutError:
            findings.append(PluginFinding(
                title="MongoDB Connection Timeout",
                severity="INFO",
                description="Could not establish a connection to MongoDB within the timeout window.",
                evidence="",
                is_intrusive=True,
            ))
        except Exception as e:
            findings.append(PluginFinding(
                title="MongoDB Access Check Failed",
                severity="INFO",
                description=f"Could not complete unauthenticated-access check: {e}",
                evidence="",
                is_intrusive=True,
            ))

        return findings