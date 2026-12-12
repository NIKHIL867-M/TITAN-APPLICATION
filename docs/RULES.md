# TITAN detection rules

TITAN judges what the sensors record with three rule sources that run together. Every rule is plain text in `CUSTOM RULE/data/rule_packs/`.

| Source | Folder | Rules | Role |
|---|---|---|---|
| **TITAN behaviour packs** | `titan/` | 26 | Behaviour-based rules written for TITAN: what a program *does*, not what it is called |
| **Sigma** | `sigma/` | 1367 | Community detection rules for Windows (process, file, network, DNS, registry, PowerShell) |
| **Wazuh** | `wazuh/` | 8 rule files | Windows, Sysmon, PowerShell and Defender rule sets |
| **Your own rules** | `data/rules.jsonl` | — | Rules written in plain language through the Custom Rule wizard |

## Behaviour-based detection

TITAN does not rely only on names and signatures. Its own rules look at behaviour:

- **What was run with which arguments** (full command line from the Security 4688 journal).
- **Where a file appears and what it is called**, for example a program in a shared folder, a script in Downloads, a credential-dump name or a ransom note.
- **How much happens in a short time**: a per-process burst detector flags mass renames, repeated unusual extensions and mass deletion.
- **Where a connection goes**: ports commonly used by backdoors, dynamic-DNS, tunnelling and paste-site domains, and long random-looking DNS names.
- **Cross-sensor context**: the correlator joins process, network, file and application records so one incident reads as one story.

## TITAN rule packs

| Rule | Level | Event | MITRE ATT&CK |
|---|---|---|---|
| Program or script written to a shared, user-writable folder | medium | file.create | T1204.002 |
| Script or launcher file saved to Downloads or Desktop | medium | file.create | T1204.002, T1059 |
| Program or script placed in the Startup folder (runs at every logon) | high | file.create | T1547.001 |
| File named like a Windows system program created outside the Windows folder | high | file.create | T1036.005 |
| File that looks like a credential dump (lsass dump, ntds.dit copy or registry hive copy) | high | file.create | T1003 |
| File that looks like a ransomware note | high | file.create | T1486 |
| File created with a known ransomware extension | high | file.create | T1486 |
| Hidden-style program or script (file name starts with a dot) created | medium | file.create | T1564.001 |
| Antivirus test file (EICAR) written | medium | file.create | T1204.002 |
| Office app or script host wrote an executable file | high | file.create | T1204.002, T1105 |
| Outbound connection to a port commonly used by backdoors and C2 tools | medium | network.connect | T1571 |
| Lookup of a dynamic-DNS, tunnelling or paste-site domain | medium | dns.query | T1071.004, T1102 |
| DNS name with a very long random-looking label (possible DNS tunnelling) | medium | dns.query | T1071.004, T1048.003 |
| COM InprocServer32 value written under HKCU (COM hijacking) | medium | process.start | T1546.015 |
| Program added to a Run registry key (starts at every logon) | medium | process.start | T1547.001 |
| Scheduled task created that runs a shell, script host or LOLBin | medium | process.start | T1053.005 |
| Registry hive SAM, SECURITY or SYSTEM saved to a file (offline password theft) | high | process.start | T1003.002 |
| Windows Defender switched off or exclusions added | high | process.start | T1562.001 |
| File permissions opened to Everyone with full control | medium | process.start | T1222.001 |
| Well-known offensive security tool executed (by program name) | high | process.start | T1588.002 |
| Windows Remote Shell (winrs) run against another host | medium | process.start | T1021.006 |
| Windows Credential Manager vault listed | medium | process.start | T1555.004 |
| Files searched for passwords with findstr | medium | process.start | T1552.001 |
| PowerShell loading a .NET assembly from memory | medium | process.start | T1620 |
| File timestamps overwritten from a command line (timestomping) | medium | process.start | T1070.006 |
| Archive created with a password (data staging for exfiltration) | medium | process.start | T1560.001 |

## Sigma rules by area

| Area | Rules |
|---|---|
| Process creation (command lines, LOLBins, tools) | 966 |
| other | 188 |
| File creation and changes | 140 |
| Network connections | 43 |
| DNS lookups | 14 |
| file delete | 10 |
| posh ps | 6 |

Sigma rules are under the Detection Rule License; Wazuh rules keep their original notice (`wazuh/LICENSE-NOTICE.txt`).
