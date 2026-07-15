import sys
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

TOOL_MATRIX = {
    "stealth": {
        "recon":     ("bloodhound-python", "DCOnly — só LDAP ao DC, sem tocar em workstations"),
        "kerb":      ("impacket-GetUserSPNs", "Tráfego KRB5 normal, mínimo evento 4769"),
        "asrep":     ("impacket-GetNPUsers", "Sem pré-auth, tráfego KRB5 padrão"),
        "dcsync":    ("impacket-secretsdump -just-dc-user", "Um usuário por vez → volume mínimo de eventos 4662/4756"),
        "lateral":   ("impacket-wmiexec", "Sem criação de serviço → sem event 7045"),
    },
    "aggressive": {
        "recon":     ("bloodhound-python", "All — LDAP + SMB + RPC em todos os objetos"),
        "kerb":      ("Rubeus.exe", "Mais rápido, suporta AES, requer acesso ao beacon"),
        "asrep":     ("impacket-GetNPUsers", "Sem pré-auth"),
        "dcsync":    ("impacket-secretsdump -just-dc", "Dump completo de todos os hashes de uma vez"),
        "lateral":   ("impacket-psexec / smbexec", "Mais estável, cria serviço temporário"),
    },
}

EVENT_WARNINGS = {
    "recon":   [],
    "kerb":    ["4769 — TGS request (visível apenas se SACL ativo no objeto)"],
    "asrep":   ["4768 — AS-REQ sem pré-auth"],
    "dcsync":  ["4662 — acesso a propriedade de replicação", "4756 — membro adicionado a grupo protegido"],
    "golden":  ["4768 — TGT request com ticket forjado", "4769 — uso do ticket"],
    "lateral": {
        "stealth":    ["4624 — logon de rede (tipo 3)"],
        "aggressive": ["7045 — novo serviço criado (PsExec)", "4624 — logon de rede"],
    },
}

LSASS_WARNING = (
    "[bold red]ATENÇÃO:[/bold red] Dump de LSASS (event [bold]4689[/bold]) "
    "é alerta crítico em qualquer EDR moderno. "
    "Este pipeline NUNCA toca LSASS diretamente."
)


def print_mode_banner(mode: str) -> None:
    color = "yellow" if mode == "stealth" else "red"
    label = "STEALTH (com EDR)" if mode == "stealth" else "AGGRESSIVE (sem EDR)"
    console.print(Panel(f"[bold {color}]Modo: {label}[/bold {color}]", expand=False))


def print_phase_info(phase: str, mode: str) -> None:
    tool, note = TOOL_MATRIX[mode].get(phase, ("?", "?"))
    warns = EVENT_WARNINGS.get(phase, [])
    if isinstance(warns, dict):
        warns = warns.get(mode, [])

    tbl = Table(show_header=False, box=None, padding=(0, 1))
    tbl.add_row("[dim]Ferramenta[/dim]", f"[cyan]{tool}[/cyan]")
    tbl.add_row("[dim]OPSEC[/dim]", note)
    if warns:
        tbl.add_row("[dim]Event IDs[/dim]", "[yellow]" + ", ".join(warns) + "[/yellow]")
    console.print(tbl)


def gate(phase_name: str, summary_lines: list[str]) -> bool:
    console.print(f"\n[bold yellow]{'='*60}[/bold yellow]")
    console.print(f"[bold yellow]GATE — {phase_name}[/bold yellow]")
    for line in summary_lines:
        console.print(f"  [white]{line}[/white]")
    console.print(f"[bold yellow]{'='*60}[/bold yellow]")
    try:
        answer = input("\n[!] Prosseguir? [s/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        answer = "n"
    if answer not in ("s", "sim", "y", "yes"):
        console.print("[bold red][-] Gate recusado — pipeline interrompido.[/bold red]")
        console.print("[dim]Loot salvo até este ponto.[/dim]")
        return False
    return True
