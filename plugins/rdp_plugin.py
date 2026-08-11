import socket
import struct
from plugins.base_plugin import BasePlugin, PluginFinding



_RDP_NEG_REQUEST = bytes([
    0x03, 0x00, 0x00, 0x13,  # TPKT header (version 3, length 19)
    0x0e,                     # X.224 length
    0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,  # X.224 Connection Request
    0x01, 0x00, 0x08, 0x00,  # RDP Negotiation Request (type 1)
    0x03, 0x00, 0x00, 0x00,  # requestedProtocols: PROTOCOL_SSL | PROTOCOL_HYBRID (NLA)
])


class RDPPlugin(BasePlugin):
    plugin_name = "rdp_plugin"
    applicable_service_names = ["ms-wbt-server"]  # Nmap ka RDP service-name
    applicable_ports = [3389]

    def run_passive(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        product = port_info.get("product", "")
        version = port_info.get("version", "")

        findings.append(PluginFinding(
            title="RDP Service Exposed",
            severity="INFO",
            description=(
                f"RDP service identified: {product} {version}".strip() +
                ". Exposing RDP directly to the internet significantly increases "
                "attack surface; VPN-gated access is recommended."
            ),
            evidence=port_info.get("version_full", ""),
            is_intrusive=False,
        ))

        return findings

    def run_active(self, target: str, port_info: dict) -> list[PluginFinding]:
        findings = []
        port = port_info.get("port", 3389)

        try:
            sock = socket.create_connection((target, port), timeout=8)
            sock.send(_RDP_NEG_REQUEST)
            response = sock.recv(64)
            sock.close()

            if len(response) >= 19:
                # RDP Negotiation Response — byte at offset 15 = negotiation type,
                # byte at offset 16 (flags) may indicate failure/protocol mismatch
                neg_type = response[14]

                if neg_type == 0x02:  # RDP_NEG_FAILURE
                    findings.append(PluginFinding(
                        title="RDP Negotiation Failure (Possible Legacy/No-NLA Config)",
                        severity="MEDIUM",
                        description=(
                            "The RDP server rejected the TLS/NLA negotiation request, which "
                            "may indicate it is configured to only support legacy, less-secure "
                            "authentication modes. Manual verification is recommended."
                        ),
                        evidence=f"RDP_NEG_FAILURE received (raw bytes: {response.hex()})",
                        is_intrusive=True,
                    ))
                elif neg_type == 0x01:  # RDP_NEG_RSP — successfully negotiated
                    findings.append(PluginFinding(
                        title="RDP Network Level Authentication (NLA) Supported",
                        severity="INFO",
                        description=(
                            "The RDP server responded successfully to an NLA/TLS negotiation "
                            "request, indicating NLA is likely supported. This is a positive "
                            "security control, though enforcement should still be manually verified."
                        ),
                        evidence=f"RDP_NEG_RSP received (raw bytes: {response.hex()})",
                        is_intrusive=True,
                    ))
            else:
                findings.append(PluginFinding(
                    title="RDP Negotiation Response Incomplete",
                    severity="INFO",
                    description="The RDP server's response to the negotiation request was too short to parse.",
                    evidence=f"Received {len(response)} bytes.",
                    is_intrusive=True,
                ))

        except (socket.error, OSError, TimeoutError) as e:
            findings.append(PluginFinding(
                title="RDP Negotiation Check Failed",
                severity="INFO",
                description=f"Could not complete RDP negotiation check: {e}",
                evidence="",
                is_intrusive=True,
            ))

        return findings