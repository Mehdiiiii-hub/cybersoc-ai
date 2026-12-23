"""MITRE ATT&CK technique mapping for common security events.

Matching uses regular expressions with word boundaries so that, for example,
"sam" does not match "same" and a plain mention of "root" is not treated as
privilege escalation.
"""

import re

# Subset of ATT&CK techniques relevant to log-based detection
TECHNIQUE_MAP: dict[str, dict] = {
    "brute_force": {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries may use brute force techniques to gain access to accounts.",
        "patterns": [
            r"failed password",
            r"authentication failure",
            r"invalid user",
            r"failed login",
            r"\b4625\b",
        ],
    },
    "credential_dumping": {
        "id": "T1003",
        "name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "description": "Adversaries may attempt to dump credentials from the OS.",
        "patterns": [r"\bmimikatz\b", r"\blsass\b", r"\bsecretsdump\b", r"/etc/shadow", r"\bntds\.dit\b"],
    },
    "lateral_movement_smb": {
        "id": "T1021.002",
        "name": "Remote Services: SMB/Windows Admin Shares",
        "tactic": "Lateral Movement",
        "description": "Adversaries may use SMB to move laterally within a network.",
        "patterns": [r"\badmin\$", r"\bc\$", r"\bipc\$", r"\bpsexec\b", r"port 445\b"],
    },
    "sudo_abuse": {
        "id": "T1548.003",
        "name": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        "tactic": "Privilege Escalation",
        "description": "Adversaries may use sudo to run commands with elevated privileges.",
        "patterns": [r"USER=root\s*;\s*COMMAND="],
    },
    "privilege_exploit": {
        "id": "T1068",
        "name": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation",
        "description": "Adversaries may exploit vulnerabilities to escalate privileges.",
        "patterns": [r"\bpkexec\b", r"\bdirty ?pipe\b", r"\bdirty ?cow\b", r"kernel exploit"],
    },
    "log_clearing": {
        "id": "T1070.001",
        "name": "Indicator Removal: Clear Windows Event Logs",
        "tactic": "Defense Evasion",
        "description": "Adversaries may clear event logs to cover their tracks.",
        "patterns": [r"audit log cleared", r"\b1102\b", r"clear-eventlog", r"wevtutil cl"],
    },
    "persistence_account": {
        "id": "T1136",
        "name": "Create Account",
        "tactic": "Persistence",
        "description": "Adversaries may create an account to maintain access.",
        "patterns": [r"account created", r"\buseradd\b", r"net user .* /add", r"\b4720\b"],
    },
    "command_execution": {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "Adversaries may abuse command-line interpreters to execute commands.",
        "patterns": [r"powershell(\.exe)? .*-enc", r"\bcmd\.exe /c\b", r"COMMAND=/bin/(ba)?sh\b", r"bash -i"],
    },
    "exfiltration_dns": {
        "id": "T1048.003",
        "name": "Exfiltration Over Alternative Protocol: DNS",
        "tactic": "Exfiltration",
        "description": "Adversaries may exfiltrate data via DNS queries.",
        "patterns": [r"dns tunnel", r"txt record", r"\biodine\b", r"\bdnscat"],
    },
}

_COMPILED = {
    key: [re.compile(p, re.IGNORECASE) for p in t["patterns"]]
    for key, t in TECHNIQUE_MAP.items()
}


def detect_techniques(text: str) -> list[dict]:
    """Detect MITRE ATT&CK techniques from log text or an alert message."""
    return [
        technique
        for key, technique in TECHNIQUE_MAP.items()
        if any(p.search(text) for p in _COMPILED[key])
    ]


def format_techniques(techniques: list[dict]) -> str:
    """Format detected techniques for display."""
    if not techniques:
        return "No MITRE ATT&CK techniques detected."
    return "\n".join(
        f"- **{t['id']}** — {t['name']} ({t['tactic']})  \n  {t['description']}"
        for t in techniques
    )
