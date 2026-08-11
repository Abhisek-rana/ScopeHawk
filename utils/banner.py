import pyfiglet
from rich.console import Console

console = Console()

TAGLINE = "Scope-Controlled Vulnerability & Attack Surface Recon Tool"
VERSION = "1.0.0"


def print_banner() -> None:
    
    ascii_art = pyfiglet.figlet_format("ScopeHawk", font="slant")
    console.print(f"[bold cyan]{ascii_art}[/bold cyan]")
    console.print(f"[dim]{TAGLINE}[/dim]")
    console.print(f"[dim]v{VERSION}[/dim]\n")


if __name__ == "__main__":
    print_banner()