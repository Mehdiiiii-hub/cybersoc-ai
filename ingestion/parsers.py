"""Log format parsers for common security log sources."""

import re
import json
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ParsedLog:
    """A normalized log entry."""
    timestamp: str
    source: str
    severity: str
    message: str
    raw: str
    metadata: dict


def parse_auth_log(filepath: str) -> list[ParsedLog]:
    """Parse Linux auth.log / secure log entries."""
    entries = []
    pattern = re.compile(
        r"^(\w{3}\s+\d+\s+[\d:]+)\s+(\S+)\s+(\S+?)(?:\[\d+\])?: (.+)$"
    )
    with open(filepath, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            match = pattern.match(line)
            if match:
                timestamp, host, service, message = match.groups()
                severity = _auth_severity(message)
                entries.append(ParsedLog(
                    timestamp=timestamp,
                    source=f"{host}/{service}",
                    severity=severity,
                    message=message,
                    raw=line,
                    metadata={"host": host, "service": service},
                ))
    return entries


def parse_suricata_json(filepath: str) -> list[ParsedLog]:
    """Parse Suricata EVE JSON log entries."""
    entries = []
    with open(filepath, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            alert = event.get("alert", {})
            entries.append(ParsedLog(
                timestamp=event.get("timestamp", ""),
                source=f"suricata/{event.get('event_type', 'unknown')}",
                severity=_suricata_severity(alert.get("severity", 4)),
                message=alert.get("signature", event.get("event_type", "")),
                raw=line,
                metadata={
                    "src_ip": event.get("src_ip", ""),
                    "dest_ip": event.get("dest_ip", ""),
                    "src_port": event.get("src_port", ""),
                    "dest_port": event.get("dest_port", ""),
                    "category": alert.get("category", ""),
                    "signature_id": alert.get("signature_id", ""),
                },
            ))
    return entries


def parse_windows_json(filepath: str) -> list[ParsedLog]:
    """Parse Windows Security Event Log exports (JSON format)."""
    entries = []
    with open(filepath, encoding="utf-8") as f:
        data = json.load(f)

    events = data if isinstance(data, list) else [data]
    for event in events:
        sys_info = event.get("System", {})
        event_data = event.get("EventData", {})
        event_id = str(sys_info.get("EventID", ""))
        entries.append(ParsedLog(
            timestamp=sys_info.get("TimeCreated", {}).get("SystemTime", ""),
            source=f"windows/{sys_info.get('Channel', 'Security')}",
            severity=_windows_severity(event_id),
            message=f"EventID {event_id}: {_windows_event_summary(event_id, event_data)}",
            raw=json.dumps(event),
            metadata={"event_id": event_id, **event_data},
        ))
    return entries


def _auth_severity(message: str) -> str:
    lower = message.lower()
    if "failed" in lower or "invalid user" in lower or "authentication failure" in lower:
        return "HIGH"
    if "user=root" in lower and "command=" in lower:
        return "MEDIUM"  # sudo to root: legitimate or not, an analyst should see it
    return "INFO"


def _suricata_severity(level: int) -> str:
    return {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM"}.get(level, "LOW")


def _windows_severity(event_id: str) -> str:
    critical_ids = {"4720", "4726", "4732", "4756", "1102"}
    high_ids = {"4625", "4648", "4672", "4688", "4697"}
    if event_id in critical_ids:
        return "CRITICAL"
    if event_id in high_ids:
        return "HIGH"
    return "MEDIUM"


def _windows_event_summary(event_id: str, data: dict) -> str:
    summaries = {
        "4624": f"Successful logon — user {data.get('TargetUserName', '?')}",
        "4625": f"Failed logon — user {data.get('TargetUserName', '?')}",
        "4648": f"Explicit credential logon — user {data.get('TargetUserName', '?')}",
        "4672": f"Special privileges assigned — user {data.get('SubjectUserName', '?')}",
        "4688": f"Process created — {data.get('NewProcessName', '?')}",
        "4720": f"User account created — {data.get('TargetUserName', '?')}",
        "4726": f"User account deleted — {data.get('TargetUserName', '?')}",
        "1102": "Audit log cleared",
    }
    return summaries.get(event_id, f"Event {event_id}")
