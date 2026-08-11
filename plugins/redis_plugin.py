from plugins.base_plugin import BasePlugin, PluginFinding

try:
    import redis as redis_lib
    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False


class RedisPlugin(BasePlugin):
    plugin_name = "redis_plugin"
    applicable_service_names = ["redis"]
    applicable_ports = [6379]

    def run_passive(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        product = port_info.get("product", "")
        version = port_info.get("version", "")

        if product or version:
            findings.append(PluginFinding(
                title="Redis Service Banner Identified",
                severity="INFO",
                description=f"Redis service fingerprinted as: {product} {version}".strip(),
                evidence=port_info.get("version_full", ""),
                is_intrusive=False,
            ))

        return findings

    def run_active(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        port = port_info.get("port", 6379)

        if not REDIS_AVAILABLE:
            findings.append(PluginFinding(
                title="Redis Active Check Skipped",
                severity="INFO",
                description="The 'redis' library is not installed — unauthenticated-access check was skipped.",
                evidence="",
                is_intrusive=True,
            ))
            return findings

        try:
            client = redis_lib.Redis(
                host=target, port=port,
                socket_connect_timeout=8, socket_timeout=8,
            )
            info = client.info()

            findings.append(PluginFinding(
                title="Redis Unauthenticated Access Allowed",
                severity="CRITICAL",
                description=(
                    "The Redis instance does not require authentication, allowing any "
                    "network-connected user to read and modify all stored data. In certain "
                    "configurations, this can also be leveraged for remote code execution "
                    "via module-loading or configuration-write primitives."
                ),
                evidence=f"Unauthenticated INFO command succeeded. Redis version: {info.get('redis_version', 'unknown')}",
                is_intrusive=True,
            ))

            client.close()

        except redis_lib.exceptions.AuthenticationError:
            # Auth required — good security posture
            pass
        except redis_lib.exceptions.ConnectionError as e:
            findings.append(PluginFinding(
                title="Redis Connection Failed",
                severity="INFO",
                description=f"Could not establish a connection to Redis: {e}",
                evidence="",
                is_intrusive=True,
            ))
        except Exception as e:
            findings.append(PluginFinding(
                title="Redis Access Check Failed",
                severity="INFO",
                description=f"Could not complete unauthenticated-access check: {e}",
                evidence="",
                is_intrusive=True,
            ))

        return findings