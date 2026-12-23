"""CyberSOC AI — Streamlit Dashboard."""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st

from rag.chain import query
from ingestion.parsers import parse_auth_log, parse_suricata_json
from utils.mitre import detect_techniques, format_techniques
from utils.scoring import score_log_entry
from utils.correlation import correlate_by_ip

st.set_page_config(
    page_title="CyberSOC AI",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ CyberSOC AI")
st.caption("Local AI-Powered SOC Assistant — Ollama + RAG")

tab_chat, tab_logs, tab_about = st.tabs(["💬 Chat", "📋 Log Analysis", "ℹ️ About"])

# --- Chat Tab ---
with tab_chat:
    st.subheader("Ask the SOC Assistant")

    if "messages" not in st.session_state:
        st.session_state.messages = []

    for msg in st.session_state.messages:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    if prompt := st.chat_input("Ask a security question..."):
        st.session_state.messages.append({"role": "user", "content": prompt})
        with st.chat_message("user"):
            st.markdown(prompt)

        with st.chat_message("assistant"):
            with st.spinner("Analyzing with RAG pipeline..."):
                response = query(prompt)
            st.markdown(response)

        st.session_state.messages.append({"role": "assistant", "content": response})

# --- Log Analysis Tab ---
with tab_logs:
    st.subheader("Upload & Analyze Security Logs")

    uploaded = st.file_uploader(
        "Upload a log file",
        type=["log", "txt", "json"],
        help="Supported: auth.log, Suricata EVE JSON",
    )

    if uploaded:
        content = uploaded.read().decode("utf-8", errors="replace")
        tmp_path = Path(tempfile.gettempdir()) / uploaded.name
        tmp_path.write_text(content, encoding="utf-8")

        # Auto-detect format
        if uploaded.name.endswith(".json"):
            entries = parse_suricata_json(str(tmp_path))
            st.info(f"Parsed as Suricata JSON — {len(entries)} events")
        else:
            entries = parse_auth_log(str(tmp_path))
            st.info(f"Parsed as auth log — {len(entries)} entries")

        if entries:
            # Summary metrics
            col1, col2, col3, col4 = st.columns(4)
            severities = [e.severity for e in entries]
            col1.metric("Total Events", len(entries))
            col2.metric("Critical", severities.count("CRITICAL"))
            col3.metric("High", severities.count("HIGH"))
            col4.metric("Medium", severities.count("MEDIUM"))

            # Detailed table
            st.dataframe(
                [
                    {
                        "Timestamp": e.timestamp,
                        "Source": e.source,
                        "Severity": e.severity,
                        "Message": e.message[:120],
                        "Score": score_log_entry(e).score,
                    }
                    for e in entries[:200]
                ],
                width="stretch",
            )

            # Per-IP correlation
            st.subheader("🌐 Source IP Correlation")
            ip_activity = correlate_by_ip(entries)
            if ip_activity:
                st.dataframe(
                    [
                        {
                            "Source IP": a.ip,
                            "Failures": len(a.failures),
                            "Max failures / 5 min": a.max_failures_in_window,
                            "Successes": len(a.successes),
                            "Accounts tried": ", ".join(sorted(a.users_tried)),
                            "Verdict": a.verdict,
                        }
                        for a in ip_activity
                    ],
                    width="stretch",
                )
                for a in ip_activity:
                    if a.is_brute_force:
                        st.error(
                            f"Brute force detected from **{a.ip}**: "
                            f"{a.max_failures_in_window} failures within 5 minutes "
                            f"against {', '.join(sorted(a.users_tried))}."
                        )
            else:
                st.write("No source IPs found in this log batch.")

            # MITRE mapping
            st.subheader("🎯 MITRE ATT&CK Mapping")
            all_text = "\n".join(e.message for e in entries)
            techniques = detect_techniques(all_text)
            if techniques:
                st.markdown(format_techniques(techniques))
            else:
                st.write("No ATT&CK techniques detected in this log batch.")

            # AI analysis button
            if st.button("🤖 Run AI Analysis"):
                sample = "\n".join(e.raw for e in entries[:30])
                findings = "\n".join(
                    f"- {a.ip}: {len(a.failures)} failures, {len(a.successes)} successes, "
                    f"verdict {a.verdict}"
                    for a in ip_activity
                )
                with st.spinner("Analyzing logs with Ollama..."):
                    analysis = query(
                        "Analyze these security logs and identify threats, IOCs, "
                        "and recommended actions.\n\n"
                        f"Pre-computed per-IP findings:\n{findings}\n\n"
                        f"Raw logs:\n{sample}"
                    )
                st.markdown(analysis)

# --- About Tab ---
with tab_about:
    st.subheader("About CyberSOC AI")
    st.markdown("""
    **CyberSOC AI** is a privacy-first SOC assistant that runs entirely on your local machine.

    **Stack:** Ollama + LangChain + ChromaDB + Streamlit

    **Capabilities:**
    - RAG-powered security Q&A with MITRE ATT&CK context
    - Log parsing (auth.log, Suricata, Windows Events)
    - Automated threat scoring and severity classification
    - Zero cloud dependency — your data never leaves your machine

    **Author:** Mehdi Guellaf — ESILV Cybersecurity
    """)
