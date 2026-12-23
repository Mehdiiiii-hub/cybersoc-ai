"""Threat severity scoring for security events."""

import re
from dataclasses import dataclass

from ingestion.parsers import ParsedLog
from utils.mitre import detect_techniques


@dataclass
class ThreatScore:
    """Computed threat score for a log entry or group of entries."""
    score: int  # 0-100
    level: str  # Critical / High / Medium / Low / Informational
    factors: list[str]


_FAILURE = re.compile(r"failed|invalid user|authentication failure", re.IGNORECASE)
_PRIVILEGED_TARGET = re.compile(r"\b(root|admin|administrator)\b", re.IGNORECASE)


def score_log_entry(entry: ParsedLog) -> ThreatScore:
    """Score a single log entry based on heuristics."""
    score = 0
    factors = []

    # Severity assigned by the parser
    severity_scores = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 15, "LOW": 5}
    base = severity_scores.get(entry.severity, 0)
    if base:
        score += base
        factors.append(f"Base severity: {entry.severity} (+{base})")

    # MITRE technique detection
    techniques = detect_techniques(entry.message)
    if techniques:
        tech_score = min(len(techniques) * 15, 30)
        score += tech_score
        names = ", ".join(t["id"] for t in techniques)
        factors.append(f"ATT&CK techniques: {names} (+{tech_score})")

    # A failed attempt against a privileged account is worse than one against
    # a regular user. A successful, routine root/admin session is not boosted.
    if _FAILURE.search(entry.message) and _PRIVILEGED_TARGET.search(entry.message):
        score += 10
        factors.append("Failed attempt on a privileged account (+10)")

    score = min(score, 100)
    return ThreatScore(score=score, level=_score_to_level(score), factors=factors)


def score_log_batch(entries: list[ParsedLog]) -> ThreatScore:
    """Score a batch of related log entries (e.g. a brute force pattern)."""
    if not entries:
        return ThreatScore(score=0, level="Informational", factors=["No entries"])

    individual_scores = [score_log_entry(e) for e in entries]
    avg = sum(s.score for s in individual_scores) // len(individual_scores)
    factors = [f"Average score across {len(entries)} entries: {avg}"]

    high_count = sum(1 for s in individual_scores if s.score >= 50)
    if high_count >= 5:
        avg = min(avg + 20, 100)
        factors.append(f"Volume escalation: {high_count} high-severity entries (+20)")

    return ThreatScore(score=avg, level=_score_to_level(avg), factors=factors)


def _score_to_level(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 40:
        return "Medium"
    if score >= 20:
        return "Low"
    return "Informational"
