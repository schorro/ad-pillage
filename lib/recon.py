import os
import json
import subprocess
from pathlib import Path
from rich.console import Console
from .opsec import print_phase_info

console = Console()


def _run(cmd: list[str], dry_run: bool = False) -> tuple[int, str, str]:
    console.print(f"[dim]$ {' '.join(cmd)}[/dim]")
    if dry_run:
        return 0, "", ""
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.stdout:
        console.print(r.stdout, end="")
    if r.returncode != 0 and r.stderr:
        console.print(f"[red]{r.stderr}[/red]", end="")
    return r.returncode, r.stdout, r.stderr


def run_bloodhound(domain: str, dc: str, user: str, password: str | None,
                   ntlm_hash: str | None, loot_dir: Path,
                   mode: str, dry_run: bool = False) -> Path:
    out = loot_dir / "bloodhound"
    out.mkdir(parents=True, exist_ok=True)

    print_phase_info("recon", mode)

    collection = "DCOnly" if mode == "stealth" else "All"
    cmd = [
        "bloodhound-python",
        "-u", user,
        "-d", domain,
        "--dc", dc,
        "-c", collection,
        "--zip",
        "-o", str(out),
        "--dns-tcp",
    ]
    if password:
        cmd += ["-p", password]
    elif ntlm_hash:
        lm, nt = _split_hash(ntlm_hash)
        cmd += ["--hashes", f"{lm}:{nt}"]

    rc, stdout, _ = _run(cmd, dry_run)
    if rc != 0 and not dry_run:
        console.print("[red][-] bloodhound-python falhou.[/red]")
    else:
        console.print(f"[green][+] BloodHound data em {out}[/green]")

    return out


def parse_bloodhound_users(bloodhound_dir: Path) -> list[str]:
    users = []
    for jf in bloodhound_dir.glob("*users*.json"):
        try:
            data = json.loads(jf.read_text())
            nodes = data.get("data", [])
            for n in nodes:
                name = n.get("Properties", {}).get("name", "")
                if name:
                    users.append(name.split("@")[0])
        except Exception:
            pass
    # fallback — arquivo zip foi gerado mas não extraído
    if not users:
        console.print("[yellow][!] Nenhum JSON de usuários encontrado. "
                      "Extraia o ZIP do BloodHound manualmente.[/yellow]")
    return users


def parse_dcsync_rights(bloodhound_dir: Path) -> list[str]:
    accounts = []
    for jf in bloodhound_dir.glob("*.json"):
        try:
            data = json.loads(jf.read_text())
            for edge in data.get("data", []):
                if edge.get("label") in ("DCSync", "AllExtendedRights", "GenericAll"):
                    src = edge.get("source", "")
                    if src:
                        accounts.append(src)
        except Exception:
            pass
    return accounts


def dump_users_file(bloodhound_dir: Path, loot_dir: Path) -> Path | None:
    users = parse_bloodhound_users(bloodhound_dir)
    if not users:
        return None
    out = loot_dir / "bloodhound" / "users.txt"
    out.write_text("\n".join(users))
    console.print(f"[green][+] {len(users)} usuários extraídos → {out}[/green]")
    return out


def _split_hash(h: str) -> tuple[str, str]:
    if ":" in h:
        parts = h.split(":")
        if len(parts) == 2:
            return parts[0] or "aad3b435b51404eeaad3b435b51404ee", parts[1]
        return parts[0], parts[-1]
    return "aad3b435b51404eeaad3b435b51404ee", h
