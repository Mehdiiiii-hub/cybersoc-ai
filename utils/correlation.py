"""Per-IP correlation of authentication events.

A single failed login is noise; many failures from the same source in a short
window is a brute force attempt, and a success right after those failures is a
possible compromise. This module groups events by source IP to surface both.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ingestion.parsers import ParsedLog

_IP = re.compile(r"\bfrom (\d{1,3}(?:\.\d{1,3}){3})\b")
_FAILURE = re.compile(r"failed password|invalid user|authentication failure", re.IGNORECASE)
_SUCCESS = re.compile(r"accepted (password|publickey)", re.IGNORECASE)
_USER = re.compile(r"for (?:invalid user )?(\S+) from")

BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW = timedelta(minutes=5)


@dataclass
class IpActivity:
    """Authentication activity seen from one source IP."""
    ip: str
    failures: list[datetime] = field(default_factory=list)
    successes: list[datetime] = field(default_factory=list)
    users_tried: set[str] = field(default_factory=set)

    @property
    def max_failures_in_window(self) -> int:
        """Largest number of failures inside any BRUTE_FORCE_WINDOW."""
        times = sorted(self.failures)
        best = start = 0
        for end in range(len(times)):
            while times[end] - times[start] > BRUTE_FORCE_WINDOW:
                start += 1
            best = max(best, end - start + 1)
        return best

    @property
    def is_brute_force(self) -> bool:
        return self.max_failures_in_window >= BRUTE_FORCE_THRESHOLD

    @property
    def success_after_failures(self) -> bool:
        """True if a login succeeded after at least one failure from this IP."""
        if not self.failures or not self.successes:
            return False
        return max(self.successes) > min(self.failures)

    @property
    def verdict(self) -> str:
        if self.is_brute_force and self.success_after_failures:
            return "CRITICAL — brute force followed by successful login"
        if self.is_brute_force:
            return "HIGH — brute force"
        if self.success_after_failures:
            return "MEDIUM — success after failed attempts"
        if self.failures:
            return "LOW — isolated failures"
        return "INFO — successful logins only"


def _parse_time(ts: str) -> datetime | None:
    # Syslog timestamps have no year. A fixed leap year keeps Feb 29 valid and
    # does not affect time differences within one log file.
    try:
        return datetime.strptime("2000 " + " ".join(ts.split()), "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def correlate_by_ip(entries: list[ParsedLog]) -> list[IpActivity]:
    """Group authentication events by source IP, most suspicious first."""
    activity: dict[str, IpActivity] = defaultdict(lambda: IpActivity(ip=""))
    for entry in entries:
        ip_match = _IP.search(entry.message)
        when = _parse_time(entry.timestamp)
        if not ip_match or when is None:
            continue
        ip = ip_match.group(1)
        item = activity[ip]
        item.ip = ip
        user = _USER.search(entry.message)
        if _FAILURE.search(entry.message):
            item.failures.append(when)
            if user:
                item.users_tried.add(user.group(1))
        elif _SUCCESS.search(entry.message):
            item.successes.append(when)

    def rank(a: IpActivity) -> tuple:
        return (a.is_brute_force and a.success_after_failures, a.is_brute_force,
                a.success_after_failures, len(a.failures))

    return sorted(activity.values(), key=rank, reverse=True)
