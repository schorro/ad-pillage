# AD Pillage

Pipeline automatizado de pós-exploração de Active Directory que encadeia recon, abuso de ADCS, delegation, ACL, Kerberoasting/AS-REP, coerção NTLM, DCSync, Silver/Golden Ticket e lateral movement em uma única ferramenta CLI. Suporta modos stealth (com EDR) e aggressive (sem EDR), com gates de confirmação e dry-run.

## Funcionalidades

- Pipeline encadeado de 16 fases: timesync, recon, pre2k, timeroast, adcs, delegation, badsuccessor, acl, kerb, asrep, mssql, coerce, gmsa, dcsync, silver, golden, lateral
- Recon via bloodhound-python (DCOnly em stealth / All em aggressive) com parsing de usuários e edges DCSync dos JSONs
- Kerberoasting (impacket-GetUserSPNs) e AS-REP Roasting (impacket-GetNPUsers) com cracking automático via hashcat (-m 13100 / 18200)
- Timeroast CVE-2020-23064 (nxc ntp) para hashes NTLM sem autenticação + crack hashcat -m 31300
- DCSync via impacket-secretsdump (stealth extrai krbtgt/Administrator um por vez; aggressive faz dump completo -just-dc)
- Golden Ticket e Silver Ticket via impacket-ticketer (Silver com SPN específico, sem tocar no DC)
- Enumeração ADCS com certipy find (ESC1, ESC2, ESC3, ESC4, ESC6, ESC8, ESC16) e exploração ESC1 (certipy req + auth)
- Abuso de delegation: getST (S4U2Self/Proxy com altservice), RBCD (addcomputer + rbcd + getST) e descoberta de targets no BloodHound
- BadSuccessor CVE-2025-62215 — dMSA abuse em Windows Server 2025 via impacket-getTGT -dmsa
- Abuso de ACL: Shadow Credentials (pywhisker), WriteDACL concedendo DCSync (impacket-dacledit) e ForceChangePassword (impacket-changepasswd)
- Dump de gMSA (gMSADumper.py com fallback nxc ldap --gmsa, suportando Kerberos -k)
- Coerção NTLM: PetitPotam, nxc coerce_plus, ntlmrelayx para ADCS (ESC8) ou SMB, krbrelayx para WinRM e Responder
- Exploração MSSQL: enum linked servers, check sysadmin, habilitar/exec xp_cmdshell (direto ou via linked server), xp_dirtree coercion e reverse shell PowerShell
- Lateral movement: impacket-wmiexec (stealth, sem event 7045) ou impacket-psexec (aggressive) e uso de Golden Ticket
- Verificação de LDAP signing e channel binding (nmap + crackmapexec)
- Enumeração de computer accounts pré-2000 (senha padrão = hostname lowercase) via pre2k
- Geração de ZIP malicioso CVE-2025-24071 (.library-ms) para leak NTLMv2 via UNC path
- Sincronização de clock com o DC (ntpdate/rdate) pré-Kerberos e cálculo de skew via SMB
- Modos stealth/aggressive com matriz OPSEC por fase (ferramentas e Event IDs esperados)
- Gates de confirmação interativos para fases de alto impacto (DCSync e Golden Ticket)
- Modo --dry-run que exibe comandos sem executar
- Resumo final com tabela de hashes coletados e sugestões de próximos passos

## Requisitos

- Python 3.10+ (sintaxe X | None e type hints modernos)
- Bibliotecas Python: click, rich, impacket
- bloodhound-python (recon)
- certipy (ADCS)
- crackmapexec / netexec (nxc, cme) — LDAP signing, coerce_plus, gmsa, timeroast
- hashcat (cracking offline, modos 13100/18200/31300/10900)
- pywhisker (Shadow Credentials)
- gMSADumper.py (dump gMSA)
- PetitPotam.py (coerção NTLM)
- krbrelayx (relay Kerberos para WinRM)
- Responder (captura NTLMv2)
- pre2k (enumeração contas pré-2000)
- ntpdate e rdate (sincronização de tempo)
- nmap (LDAP signing check)
- Wordlist em ~/Tools/Wordlists/wordsList (cracking automático)

## Instalacao

```bash
pip install click rich impacket
```

## Uso

```bash
python3 pillage.py -d <dominio> --dc <ip_dc> -u <usuario> -p <senha>
```

## Arquivos

- `pillage.py` — CLI principal (click) que orquestra as 16 fases do pipeline, gerencia estado compartilhado (hashes, tickets, SIDs) e imprime resumo final
- `lib/__init__.py` — Marcador de pacote Python (vazio)
- `lib/recon.py` — Recon com bloodhound-python e parsing de JSONs (usuários, edges DCSync) gerando users.txt
- `lib/creds.py` — DCSync (secretsdump), obtenção de Domain SID (lookupsid), criação de Golden e Silver Tickets (ticketer)
- `lib/adcs.py` — Enumeração ADCS (certipy find), exploração ESC1 e autenticação com PFX para extrair NT hash
- `lib/delegation.py` — Abuso de delegation: getST, RBCD (3 passos), descoberta de targets no BloodHound e BadSuccessor/dMSA (CVE-2025-62215)
- `lib/acl.py` — Abuso de ACL: Shadow Credentials (pywhisker), WriteDACL→DCSync (dacledit), ForceChangePassword e dump de gMSA (gMSADumper + nxc)
- `lib/kerberos.py` — Kerberoasting, AS-REP Roasting, Timeroast e cracking via hashcat (incluindo PBKDF2 -m 10900)
- `lib/coerce.py` — Coerção NTLM e relay: PetitPotam, nxc coerce_plus, ntlmrelayx (ADCS/SMB), krbrelayx (WinRM), Responder e parse do PFX de relay
- `lib/mssql.py` — Exploração MSSQL: linked servers, sysadmin check, xp_cmdshell, xp_dirtree coercion e reverse shell via linked server
- `lib/lateral.py` — Lateral movement via wmiexec (stealth) ou psexec (aggressive) e uso de Golden Ticket
- `lib/utils.py` — Utilitários: sync de tempo (ntpdate/rdate), check LDAP signing/channel binding, enum pre2k e geração de ZIP CVE-2025-24071
- `lib/opsec.py` — Matriz OPSEC por modo/fase (ferramentas e Event IDs), banners, aviso LSASS e gates de confirmação interativos
- `README.md` — Descrição curta do projeto em uma linha
- `.gitignore` — Ignora binários, build artifacts, IDE e arquivos sensíveis (.env, .pem, .key, id_rsa, credentials)

## Estrutura do Projeto

```
./
./lib/
./lib/__pycache__/
./loot/
./loot/corp.local/
./loot/test.local/
```

## Licenca

Distribuido sob a licenca `MIT`. Veja o arquivo LICENSE para detalhes.

## Autor

schorro
