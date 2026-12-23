"""Ingest knowledge base documents and sample logs into ChromaDB."""

from pathlib import Path
from langchain_community.document_loaders import TextLoader
from langchain_text_splitters import RecursiveCharacterTextSplitter

from rag.retriever import get_vectorstore

KNOWLEDGE_DIR = Path(__file__).parent.parent / "data" / "knowledge"
LOGS_DIR = Path(__file__).parent.parent / "data" / "logs"


def ingest_knowledge():
    """Load and embed all knowledge base documents."""
    store = get_vectorstore()

    splitter = RecursiveCharacterTextSplitter(
        chunk_size=1000,
        chunk_overlap=200,
        separators=["\n## ", "\n### ", "\n\n", "\n", " "],
    )

    if not KNOWLEDGE_DIR.exists():
        print(f"[!] Knowledge directory not found: {KNOWLEDGE_DIR}")
        return

    docs = []
    for filepath in KNOWLEDGE_DIR.glob("*.md"):
        print(f"[+] Loading {filepath.name}")
        loader = TextLoader(str(filepath), encoding="utf-8")
        docs.extend(loader.load())

    for filepath in KNOWLEDGE_DIR.glob("*.txt"):
        print(f"[+] Loading {filepath.name}")
        loader = TextLoader(str(filepath), encoding="utf-8")
        docs.extend(loader.load())

    if not docs:
        print("[!] No documents found in knowledge directory")
        return

    chunks = splitter.split_documents(docs)
    print(f"[+] Split into {len(chunks)} chunks")

    store.add_documents(chunks)
    print(f"[+] Ingested {len(chunks)} chunks into ChromaDB")


def ingest_sample_logs():
    """Load sample log files as documents for analysis context."""
    store = get_vectorstore()

    splitter = RecursiveCharacterTextSplitter(
        chunk_size=500,
        chunk_overlap=50,
    )

    if not LOGS_DIR.exists():
        print(f"[!] Logs directory not found: {LOGS_DIR}")
        return

    docs = []
    for filepath in LOGS_DIR.glob("*"):
        if filepath.suffix in (".log", ".txt", ".json"):
            print(f"[+] Loading log: {filepath.name}")
            loader = TextLoader(str(filepath), encoding="utf-8")
            docs.extend(loader.load())

    if not docs:
        print("[!] No log files found")
        return

    chunks = splitter.split_documents(docs)
    store.add_documents(chunks)
    print(f"[+] Ingested {len(chunks)} log chunks into ChromaDB")


if __name__ == "__main__":
    print("=== CyberSOC AI — Knowledge Ingestion ===\n")
    ingest_knowledge()
    print()
    ingest_sample_logs()
    print("\n[+] Done!")
