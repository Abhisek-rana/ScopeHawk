from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

console = Console()

SEVERITY_COLORS = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "bold yellow",
    "LOW": "cyan",
    "NONE": "dim",
    "UNKNOWN": "dim",
    "INFO": "dim",
}

STAGE_NAMES = {
    1: "Scanning",
    2: "Plugin-Based Misconfiguration Checks",
    3: "CVE Lookup (NVD)",
    4: "Exploit Mapping (Exploit-DB + Metasploit + GitHub)",
    5: "Web Enumeration",
    6: "Risk Scoring",
    7: "Report Export",
}
TOTAL_STAGES = len(STAGE_NAMES)


def print_stage_header(stage_num: int, detail: str = "") -> None:
    
    name = STAGE_NAMES.get(stage_num, f"Stage {stage_num}")
    label = f"[bold cyan]STAGE {stage_num}/{TOTAL_STAGES}[/bold cyan] — {name}"
    if detail:
        label += f"\n[dim]{detail}[/dim]"
    console.print(Panel(label, expand=False, border_style="cyan"))


def print_info(message: str) -> None:
    console.print(f"[dim][*][/dim] {message}")


def print_success(message: str) -> None:
    console.print(f"[bold green][OK][/bold green] {message}")


def print_warning(message: str) -> None:
    console.print(f"[bold yellow][!][/bold yellow] {message}")


def print_error(message: str) -> None:
    console.print(f"[bold red][FATAL][/bold red] {message}")


def severity_badge(severity: str) -> str:
    """Ek severity-string ko rich-markup-wrapped badge mein convert karta hai."""
    style = SEVERITY_COLORS.get(severity.upper(), "white")
    return f"[{style}]{severity.upper()}[/{style}]"


def new_progress_bar() -> Progress:
    
    return Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
    )


def print_findings_summary_table(scan_result: dict) -> None:
    
    table = Table(title=f"Findings Summary — {scan_result.get('target', 'Unknown')}")
    table.add_column("Port", style="dim")
    table.add_column("Service")
    table.add_column("Version")
    table.add_column("CVEs", justify="right")
    table.add_column("Max CVSS", justify="right")
    table.add_column("Risk")

    for port in scan_result.get("open_ports", []):
        table.add_row(
            f"{port.get('port')}/{port.get('protocol')}",
            port.get("service_name", ""),
            f"{port.get('product', '')} {port.get('version', '')}".strip(),
            str(len(port.get("cves", []))),
            str(port.get("port_max_cvss", "—")),
            severity_badge(port.get("port_risk_severity", "UNKNOWN")),
        )

    console.print(table)


def print_final_summary(scan_result: dict) -> None:
    
    overall = scan_result.get("overall_risk_severity", "UNKNOWN")
    max_cvss = scan_result.get("overall_max_cvss", "N/A")

    console.print()
    console.print(Panel(
        f"[bold]Target:[/bold] {scan_result.get('target')}\n"
        f"[bold]Overall Risk:[/bold] {severity_badge(overall)} (CVSS {max_cvss})\n"
        f"[bold]Open Ports:[/bold] {len(scan_result.get('open_ports', []))}",
        title="SCAN SUMMARY",
        border_style="bold cyan",
    ))

    print_findings_summary_table(scan_result)


