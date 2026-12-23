# CyberSOC AI — Local AI-Powered SOC Assistant

A local, privacy-first SOC (Security Operations Center) assistant powered by **Ollama** and **RAG** (Retrieval-Augmented Generation). Analyze security logs, detect threats, and get contextualized responses enriched with MITRE ATT&CK knowledge — all running on your machine, no data leaves your network.

## Features

- **Log Analysis** — Parse and analyze Syslog, Windows Event Logs, and Suricata/Snort alerts
- **RAG Pipeline** — Retrieval-Augmented Generation with a local vector database (ChromaDB)
- **MITRE ATT&CK Context** — Automatic mapping of detected threats to ATT&CK techniques
- **Threat Scoring** — AI-powered severity scoring and alert prioritization
- **Interactive UI** — Streamlit-based dashboard for log upload and real-time analysis
- **100% Local** — No cloud dependency, all data stays on-premise

## Architecture

```
┌─────────────┐     ┌──────────────┐     ┌───────────┐
│  Log Source  │────▶│  Ingestion   │────▶│ ChromaDB  │
│  (files)     │     │  + Chunking  │     │ (vectors) │
└─────────────┘     └──────────────┘     └─────┬─────┘
                                               │
┌─────────────┐     ┌──────────────┐           │
│    User      │────▶│  Ollama LLM  │◀──────────┘
│   Query      │     │  + RAG Chain │   context retrieval
└─────────────┘     └──────┬───────┘
                           │
                    ┌──────▼───────┐
                    │   Response   │
                    │ + ATT&CK map │
                    └──────────────┘
```

## Tech Stack

| Component | Technology |
|-----------|-----------|
| LLM | Ollama (Llama 3 / Mistral) |
| Embeddings | `nomic-embed-text` via Ollama |
| Vector DB | ChromaDB |
| RAG Framework | LangChain |
| UI | Streamlit |
| Language | Python 3.11+ |

## Quick Start

### Prerequisites

- [Ollama](https://ollama.com) installed and running
- Python 3.11+

### Installation

```bash
# Clone the repo
git clone https://github.com/Mehdiiiii-hub/cybersoc-ai.git
cd cybersoc-ai

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# venv\Scripts\activate   # Windows

# Install dependencies
pip install -r requirements.txt

# Pull required Ollama models
ollama pull llama3
ollama pull nomic-embed-text

# Ingest the knowledge base (MITRE ATT&CK, sample logs)
python -m ingestion.ingest

# Launch the app
streamlit run app/main.py
```

**Windows (PowerShell):**

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
ollama pull llama3
ollama pull nomic-embed-text
python -m ingestion.ingest
streamlit run app/main.py
```

## Project Structure

```
cybersoc-ai/
├── app/
│   ├── main.py              # Streamlit UI entrypoint
│   └── components.py        # UI components
├── data/
│   ├── logs/                # Sample log files for testing
│   └── knowledge/           # MITRE ATT&CK & threat intel docs
├── ingestion/
│   ├── __init__.py
│   ├── ingest.py            # Document ingestion pipeline
│   └── parsers.py           # Log format parsers
├── rag/
│   ├── __init__.py
│   ├── chain.py             # RAG chain with Ollama
│   ├── embeddings.py        # Embedding generation
│   └── retriever.py         # ChromaDB retriever
├── utils/
│   ├── __init__.py
│   ├── mitre.py             # MITRE ATT&CK mapping
│   └── scoring.py           # Threat severity scoring
├── tests/
│   └── test_rag.py
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

## Usage Examples

### Analyze a log file
Upload a log file through the Streamlit UI or use the CLI:

```bash
python -m rag.chain --query "Analyze these failed SSH login attempts and identify potential brute force attacks"
```

### Ask about a threat
```bash
python -m rag.chain --query "What MITRE ATT&CK techniques involve lateral movement via SMB?"
```

## Sample Logs Included

- `auth.log` — Linux authentication logs with brute force patterns
- `suricata.json` — Suricata IDS alerts (ET rules)
- `windows_security.evtx.json` — Windows Security Event Log exports

## Roadmap

- [ ] Real-time log streaming (syslog receiver)
- [ ] Sigma rule integration
- [ ] YARA scanning + AI summary
- [ ] Multi-model comparison (Llama vs Mistral vs Phi)
- [ ] PDF report generation

## License

MIT

## Author

**Mehdi Guellaf** — Cybersecurity Engineering Student @ ESILV
