# 🛡️ CyberSOC AI

**A local, privacy-first SOC assistant: log triage, per-IP attack correlation and MITRE ATT&CK mapping, with a RAG-grounded LLM running entirely on your machine.**

CyberSOC AI parses security logs, scores each event, correlates activity by
source IP to surface brute force attempts, maps what it sees to MITRE ATT&CK,
and lets you ask a local LLM (Ollama) for an analysis grounded in a knowledge
base stored in ChromaDB. No log line ever leaves your network.

Blue-team companion to [AI Recon Assistant](https://github.com/Mehdiiiii-hub/ai-recon-assistant)
(red team). Together they form a [purple team lab](https://github.com/Mehdiiiii-hub/ai-recon-assistant/blob/main/docs/PURPLE_TEAM.md).

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Ollama](https://img.shields.io/badge/LLM-Ollama%20(local)-black)
![RAG](https://img.shields.io/badge/RAG-ChromaDB-orange)
![Tests](https://img.shields.io/badge/tests-8%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

---

## Demo

**Log analysis** — on the included `auth.log`, the per-IP correlation flags
`192.168.1.100` (8 failed logins in under 5 minutes against `root`, `admin`,
`test`, `guest`) as a brute force, while `203.0.113.42` (3 failures) stays
below the threshold. The `sudo` to a root shell is mapped to T1548.003.

![Log analysis](docs/screenshots/log-analysis.png)

**RAG chat** — the detection threshold in this answer ("5+ failed attempts
within 5 minutes") comes from the local knowledge base, not from the model's
memory.

![SOC chat](docs/screenshots/chat.png)

## Features

- **Log parsing** — Linux `auth.log` and Suricata EVE JSON in the dashboard;
  a Windows Security event (JSON export) parser is also included in
  `ingestion/parsers.py`.
- **Per-IP correlation** (`utils/correlation.py`) — groups authentication
  events by source IP, finds the densest 5-minute window of failures, lists
  the accounts tried and gives a verdict:

  | Verdict | Condition |
  |---|---|
  | CRITICAL | brute force followed by a successful login (possible compromise) |
  | HIGH | ≥ 5 failures from one IP within 5 minutes |
  | MEDIUM | success after earlier failures |
  | LOW | isolated failures |

- **MITRE ATT&CK mapping** (`utils/mitre.py`) — regex rules with word
  boundaries for T1110, T1003, T1021.002, T1548.003, T1068, T1070.001, T1136,
  T1059 and T1048.003. A plain mention of `root` is **not** treated as
  privilege escalation; the rules are tested against such false positives.
- **Threat scoring** (`utils/scoring.py`) — 0–100 score per event from parser
  severity, ATT&CK matches and failed attempts on privileged accounts.
  Routine root/admin sessions (cron, key-based logins) score 0.
- **RAG pipeline** (`rag/`) — knowledge documents are chunked, embedded with
  `nomic-embed-text` and stored in ChromaDB; the top matches are injected into
  the prompt of a local Ollama model.
- **AI log analysis** — the model receives the raw log lines **and** the
  pre-computed per-IP findings, so its analysis starts from facts.
- **100% local** — Ollama, ChromaDB and Streamlit all run on your machine.

## Architecture

```mermaid
flowchart LR
    L["Log file<br/>auth.log / Suricata"] --> P["Parsers"]
    P --> S["Scoring"]
    P --> C["Per-IP<br/>correlation"]
    P --> M["ATT&CK<br/>mapping"]
    K["Knowledge base<br/>(Markdown)"] --> E["Embeddings<br/>nomic-embed-text"] --> DB[("ChromaDB")]
    C --> Q["Prompt"]
    DB -- "top-k context" --> Q
    Q --> LLM["Ollama LLM<br/>(llama3)"]
    S --> UI["Streamlit<br/>dashboard"]
    C --> UI
    M --> UI
    LLM --> UI
```

## Quick start

Requirements: Python 3.11+ and [Ollama](https://ollama.com).

**Windows (PowerShell)**

```powershell
git clone https://github.com/Mehdiiiii-hub/cybersoc-ai.git
cd cybersoc-ai
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
ollama pull llama3
ollama pull nomic-embed-text
python -m ingestion.ingest
streamlit run app/main.py --server.address localhost
```

**Linux / macOS**

```bash
git clone https://github.com/Mehdiiiii-hub/cybersoc-ai.git
cd cybersoc-ai
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
ollama pull llama3 && ollama pull nomic-embed-text
python -m ingestion.ingest
streamlit run app/main.py --server.address localhost
```

`python -m ingestion.ingest` builds the vector store from `data/knowledge/`
(and the sample logs). Run it again after adding documents.

Then open the **Log Analysis** tab and upload `data/logs/auth.log`, or ask a
question in the **Chat** tab. The command line works too:

```bash
python -m rag.chain --query "How do I detect SSH brute force in auth.log?"
```

## Project structure

```
cybersoc-ai/
├── app/main.py                 # Streamlit dashboard (Chat, Log Analysis, About)
├── ingestion/
│   ├── parsers.py              # auth.log, Suricata EVE JSON, Windows JSON
│   └── ingest.py               # chunk + embed documents into ChromaDB
├── rag/
│   ├── embeddings.py           # Ollama embeddings
│   ├── retriever.py            # ChromaDB vector store
│   └── chain.py                # RAG chain + CLI
├── utils/
│   ├── correlation.py          # per-IP brute force detection
│   ├── mitre.py                # ATT&CK mapping
│   └── scoring.py              # event scoring
├── data/
│   ├── knowledge/              # MITRE ATT&CK notes for the RAG
│   └── logs/auth.log           # sample log with a brute force
├── docs/screenshots/
└── tests/test_rag.py           # 8 tests
```

## Tests

```bash
pytest -q
```

Covers log parsing and severities, ATT&CK mapping (including the "root is not
privilege escalation" false positive), scoring of routine vs. failed
privileged logins, and per-IP correlation, including the CRITICAL case of a
successful login after a brute force.

## Limitations

- The LLM can still be wrong. In the chat demo above, the model lists
  *Aircrack-ng* as a password cracking tool to monitor; it is a Wi-Fi
  auditing suite. Treat AI output as a draft for an analyst, not a verdict.
  [AI Recon Assistant](https://github.com/Mehdiiiii-hub/ai-recon-assistant)
  goes further and automatically verifies the identifiers its model cites.
- Syslog timestamps have no year; correlation windows assume a single log file.
- The knowledge base is a small curated ATT&CK subset, not the full framework.

## Roadmap

- [ ] Windows Event Log upload in the dashboard
- [ ] Sigma rules as an additional detection source
- [ ] Full MITRE ATT&CK STIX import into the knowledge base
- [ ] Verifier for identifiers cited by the LLM (as in AI Recon Assistant)
- [ ] Suricata sensor in the purple team lab

## License

MIT — see [LICENSE](LICENSE).

## Author

**Mehdi Guellaf** — Cybersecurity student @ ESILV (Paris La Défense)
