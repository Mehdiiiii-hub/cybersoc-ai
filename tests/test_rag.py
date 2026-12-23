"""Tests for parsing, MITRE mapping, scoring and correlation."""

from pathlib import Path

from ingestion.parsers import ParsedLog, parse_auth_log
from utils.correlation import correlate_by_ip
from utils.mitre import detect_techniques
from utils.scoring import score_log_entry

SAMPLE_LOG = Path(__file__).parent.parent / "data" / "logs" / "auth.log"


def _entry(message: str, severity: str = "INFO") -> ParsedLog:
    return ParsedLog(timestamp="Dec 22 03:14:01", source="web/sshd",
                     severity=severity, message=message, raw="", metadata={})


def _ids(text: str) -> set[str]:
    return {t["id"] for t in detect_techniques(text)}


def test_parse_auth_log(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Dec 22 03:14:01 web sshd[123]: Failed password for root from 10.0.0.1 port 22 ssh2\n"
        "Dec 22 03:15:00 web sshd[124]: Accepted password for user1 from 10.0.0.2 port 22 ssh2\n"
        "Dec 22 03:15:02 web sudo[125]: deploy : TTY=pts/0 ; PWD=/home ; USER=root ; COMMAND=/bin/bash\n"
    )
    entries = parse_auth_log(str(log))
    assert [e.severity for e in entries] == ["HIGH", "INFO", "MEDIUM"]


def test_failed_root_login_is_brute_force_not_privesc():
    ids = _ids("Failed password for root from 10.0.0.1 port 22 ssh2")
    assert ids == {"T1110"}


def test_sudo_root_shell_maps_to_sudo_and_shell():
    ids = _ids("deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash")
    assert ids == {"T1548.003", "T1059"}


def test_no_substring_false_positives():
    assert _ids("same session opened") == set()
    assert _ids("pam_unix(cron:session): session opened for user root") == set()


def test_routine_privileged_sessions_score_zero():
    assert score_log_entry(_entry("pam_unix(cron:session): session opened for user root")).score == 0
    assert score_log_entry(_entry("Accepted publickey for admin from 10.0.0.1 port 52100 ssh2")).score == 0


def test_failed_root_scores_higher_than_failed_regular_user():
    root = score_log_entry(_entry("Failed password for root from 1.2.3.4 port 22 ssh2", "HIGH"))
    user = score_log_entry(_entry("Failed password for invalid user test from 1.2.3.4 port 22 ssh2", "HIGH"))
    assert root.score > user.score
    assert root.level in ("Medium", "High")


def test_correlation_on_sample_log():
    activity = {a.ip: a for a in correlate_by_ip(parse_auth_log(str(SAMPLE_LOG)))}
    attacker = activity["192.168.1.100"]
    assert len(attacker.failures) == 8
    assert attacker.is_brute_force
    assert attacker.users_tried == {"root", "admin", "test", "guest"}
    assert not activity["203.0.113.42"].is_brute_force  # only 3 failures
    assert activity["10.0.0.5"].verdict.startswith("INFO")


def test_success_after_brute_force_is_critical(tmp_path):
    lines = [f"Dec 22 03:14:0{i} web sshd[1]: Failed password for root from 6.6.6.6 port 22 ssh2"
             for i in range(6)]
    lines.append("Dec 22 03:14:09 web sshd[1]: Accepted password for root from 6.6.6.6 port 22 ssh2")
    log = tmp_path / "auth.log"
    log.write_text("\n".join(lines) + "\n")
    (a,) = correlate_by_ip(parse_auth_log(str(log)))
    assert a.verdict.startswith("CRITICAL")
