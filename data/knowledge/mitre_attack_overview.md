# MITRE ATT&CK Framework — Key Techniques for SOC Analysts

## Initial Access

### T1190 — Exploit Public-Facing Application
Adversaries may exploit vulnerabilities in internet-facing applications (web servers, VPNs, firewalls) to gain initial access. Common targets include Apache, Nginx, Exchange, and VPN appliances. Detection: monitor for unexpected process creation from web server processes, unusual outbound connections from DMZ hosts.

### T1078 — Valid Accounts
Adversaries may steal or guess credentials to gain access using legitimate accounts. This includes default credentials, credential stuffing, and purchased credentials from dark web markets. Detection: monitor for logins from unusual locations, impossible travel, logins outside business hours.

## Credential Access

### T1110 — Brute Force
Adversaries may use brute force to gain access to accounts when passwords are unknown. Sub-techniques include password guessing (T1110.001), password cracking (T1110.002), password spraying (T1110.003), and credential stuffing (T1110.004). Detection: multiple failed login attempts from a single source IP, especially targeting root/admin accounts. Threshold: 5+ failed attempts within 5 minutes is suspicious.

### T1003 — OS Credential Dumping
Adversaries may dump credentials from the operating system. Tools like Mimikatz can extract plaintext passwords, hashes, and Kerberos tickets from memory. Sub-techniques target LSASS memory, SAM database, NTDS.dit, and /etc/shadow. Detection: monitor for unusual access to LSASS process, SAM registry hive access, and tools like procdump or mimikatz.

## Lateral Movement

### T1021.002 — Remote Services: SMB/Windows Admin Shares
Adversaries may use SMB (port 445) and admin shares (C$, ADMIN$, IPC$) for lateral movement. Tools like PsExec, smbexec, and wmiexec facilitate this. Detection: monitor for new SMB sessions, especially to admin shares, and execution of services via remote service creation.

### T1021.001 — Remote Services: Remote Desktop Protocol
Adversaries may use RDP (port 3389) for lateral movement. Detection: monitor for RDP connections from unexpected sources, multiple RDP sessions from a single account, and RDP connections to servers that don't normally receive them.

## Persistence

### T1136 — Create Account
Adversaries may create accounts to maintain access. This includes local accounts (T1136.001), domain accounts (T1136.002), and cloud accounts (T1136.003). Detection: Windows Event ID 4720 (account created), Linux useradd/adduser commands, unexpected accounts in cloud IAM.

### T1053 — Scheduled Task/Job
Adversaries may schedule tasks for persistence or privilege escalation. Detection: new scheduled tasks (schtasks, crontab), Windows Event ID 4698.

## Defense Evasion

### T1070.001 — Indicator Removal: Clear Windows Event Logs
Adversaries may clear event logs to remove evidence. Detection: Windows Event ID 1102 (audit log cleared), gaps in log timeline, Security log cleared events.

### T1562.001 — Impair Defenses: Disable or Modify Tools
Adversaries may disable security tools like antivirus, EDR, or firewalls. Detection: service stop events for security products, registry modifications to security tool configurations.

## Exfiltration

### T1048 — Exfiltration Over Alternative Protocol
Adversaries may exfiltrate data using protocols not associated with normal traffic patterns. DNS tunneling (T1048.003) encodes data in DNS queries. Detection: unusually long DNS queries, high volume of DNS requests to a single domain, DNS TXT record queries.

## Common IOCs (Indicators of Compromise)

- Multiple failed login attempts from a single IP (brute force)
- Login from known malicious IP ranges (threat intel feeds)
- Unusual process execution (powershell -enc, cmd /c, bash -i)
- New user accounts created outside of normal provisioning
- Clearing of audit or event logs
- Large outbound data transfers during off-hours
- DNS queries with encoded subdomains (potential tunneling)
- SMB connections to admin shares from workstations
