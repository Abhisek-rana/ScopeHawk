import argparse
import ipaddress


def _valid_target(value: str) -> str:
    
    try:
        ipaddress.ip_address(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"Invalid target '{value}'. ScopeHawk strictly requires a valid, single IP address"
            f"(CIDR notation and IP ranges are not supported)."
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scopehawk",
        description="ScopeHawk — Scope-Controlled Vulnerability & Attack Surface Recon Tool",
    )

    parser.add_argument(
        "target",
        type=_valid_target,
        help="Target IP address (single host only, e.g. 192.168.1.10)",
    )

    parser.add_argument(
        "--depth",
        choices=["quick", "standard", "full", "aggressive"],
        default="standard",
        help="Nmap scan depth (default: standard)",
    )

    parser.add_argument(
        "--timing",
        type=int,
        choices=range(0, 6),
        default=3,
        metavar="[0-5]",
        help="Nmap -T timing template, 0=paranoid .. 5=insane (default: 3)",
    )

    parser.add_argument(
        "--scan-type",
        choices=["auto", "syn", "connect"],
        default="auto",
        help="Nmap scan-type: 'auto' (root/capability ke hisaab se -sS ya -sT), "
             "'syn' (forces -sS, requires root or cap_net_raw capability), "
             "'connect' (forces unprivileged -sT). Default: auto.",
    )

    parser.add_argument(
        "--unsafe",
        action="store_true",
        help="Disable safe-mode to allow intrusive checks (e.g., active vulnerability probes, credential attempts). "
             "WARNING: Execute only within explicitly authorized engagement scopes.",
    )

    parser.add_argument(
        "--use-api-key",
        action="store_true",
        help="Authenticate with the NVD API (requires NVD_API_KEY in .env) to bypass strict rate limits and accelerate scans.",
    )

    parser.add_argument(
        "--no-github",
        action="store_true",
        help="Disable GitHub PoC lookups to conserve API rate limits (recommended for large-scale assessments).",
    )

    parser.add_argument(
        "--output",
        choices=["pdf", "json", "txt", "html"],
        default="pdf",
        help="Report output format (default: pdf)",
    )

    parser.add_argument(
        "--output-path",
        type=str,
        default=None,
        help="Specify a custom file path for the assessment report. If omitted, an auto-generated file will be saved in the 'output/' directory.",
    )

    return parser


def parse_args(argv=None) -> argparse.Namespace:
    parser = build_parser()
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = parse_args()
    print(args)