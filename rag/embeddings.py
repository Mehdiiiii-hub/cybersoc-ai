"""Embedding generation using Ollama's local models."""

import os
from langchain_ollama import OllamaEmbeddings
from dotenv import load_dotenv

load_dotenv()


def get_embeddings() -> OllamaEmbeddings:
    """Return an Ollama embedding model instance."""
    return OllamaEmbeddings(
        base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434"),
        model=os.getenv("OLLAMA_EMBED_MODEL", "nomic-embed-text"),
    )
