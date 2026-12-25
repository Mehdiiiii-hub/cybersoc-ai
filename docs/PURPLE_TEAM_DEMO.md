# Purple Team Demo — SSH Brute Force Detection

End-to-end demonstration of CyberSOC AI detecting a **real** attack in a self-hosted lab:
a red-team SSH brute force is launched against a Debian server, and the blue-team
side (this project) ingests the resulting logs, correlates them per source IP,
scores them, and maps them to MITRE ATT&CK.

> **Scope:** every host in this exercise belongs to my own VMware lab. No third
> party is involved.

---

## 1. Lab topology

| Role | Host | Address |
|------|------|---------|
| Target (blue) | `SERV-WEB1` — Debian 13, OpenSSH 10, Apache 2.4.72 | `172.20.0.11` (isolated segment) / `192.168.218.135` (NAT) |
| Attacker (red) | brute-force source | appears as `192.168.218.1` in the logs |
| Analysis (blue) | CyberSOC AI (this repo) | runs on the host, Ollama + Streamlit |

The lab runs on an isolated VMware segment (`172.20.0.0/24`); a second NAT
interface on the target exposes it to the host for the exercise.

---

## 2. Attack phase (red)

An SSH password brute force is run against `root` on the target. A small
wordlist of common passwords is replayed, generating a burst of failed
authentications:

```bash
for p in 123456 password root toor admin letmein qwerty abc123 \
         root123 azerty motdepasse admin123 welcome monkey dragon; do
  sshpass -p "$p" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    root@192.168.218.135 exit 2>/dev/null
done
```

![SSH brute force — burst of failed root authentications in the target's log](screenshots/01-attack-bruteforce.png)

**Real-world finding — OpenSSH 10 `PerSourcePenalties`.** Modern OpenSSH ships
with built-in brute-force mitigation: after a few failed authentications it
*drops* subsequent connections from the same source (`drop connection ...
penalty: failed authentication`). The first attack run was partially blocked by
this feature — a useful reminder that recent servers defend themselves. For the
detection demo the penalty was temporarily disabled to simulate an older /
unhardened server, then restored afterwards.

**Log collection gotcha.** Since OpenSSH 9.8, each connection is handled by a
separate `sshd-session` process, so the authentication-failure lines are logged
under `sshd-session`, *not* `sshd`. Collect them with:

```bash
LC_ALL=C journalctl _COMM=sshd-session --since today \
  | grep -E "Failed password|Accepted password" \
  | sed 's/sshd-session/sshd/' > auth_attack.log
```

(`LC_ALL=C` forces English month names so the file matches the standard
`auth.log` syslog format the parser expects.)

---

## 3. Detection phase (blue)

The collected `auth_attack.log` is uploaded in the **Log Analysis** tab. The
pipeline runs automatically:

1. `ingestion/parsers.py` → normalizes each syslog line into a `ParsedLog`.
2. `utils/scoring.py` → scores each entry; failed auths are flagged **HIGH**.
3. `utils/correlation.py` → groups events by source IP and counts failures
   inside a sliding 5-minute window to detect brute force.
4. `utils/mitre.py` → maps the activity to MITRE ATT&CK techniques.

![CyberSOC AI — parsed events, severity breakdown, and per-event scoring](screenshots/02-detection-overview.png)

---

## 4. Results

**Parsed:** 25 entries — 22 HIGH, 0 Critical, 0 Medium.

**Source IP correlation:**

| Source IP | Failures | Max failures / 5 min | Successes | Accounts tried | Verdict |
|-----------|----------|----------------------|-----------|----------------|---------|
| `192.168.218.1` | 22 | 14 | 3 | `root` | **CRITICAL — brute force followed by successful login** |

> 🔴 **Brute force detected from 192.168.218.1: 14 failures within 5 minutes against root.**

**MITRE ATT&CK mapping:**

- **T1110 — Brute Force** (Credential Access) — *Adversaries may use brute force
  techniques to gain access to accounts.*

![Source IP correlation, CRITICAL verdict, and MITRE ATT&CK T1110 mapping](screenshots/03-correlation-mitre.png)

---

## 5. Analyst note (triage)

The verdict reads *"brute force followed by successful login"* because the same
source IP (`192.168.218.1`) also shows 3 **successful** logins. In this exercise
those successes are **my own legitimate admin connections** (SSH / `scp`) coming
from the same NAT gateway address as the attack traffic.

This is a realistic false-correlation: the tool cannot, on log data alone,
distinguish the administrator from the attacker when both share a NATed source
address. A human analyst would:

- confirm whether the successful logins are expected admin activity,
- pivot on timestamps and session metadata,
- and either escalate (confirmed compromise) or whitelist the known admin source.

It is a good illustration of why automated correlation **assists** triage rather
than replacing it.

---

## 6. Reproduce

1. Start the target VM and ensure SSH is reachable.
2. Run the brute-force loop above from an attacker host.
3. Collect the logs into `auth_attack.log` (section 2).
4. `streamlit run app/main.py` → **Log Analysis** tab → upload `auth_attack.log`.
5. Review the Source IP correlation, verdict, and MITRE mapping.

---

*Part of a personal purple-team lab — CyberSOC AI (blue) + AI Recon Assistant (red).*
