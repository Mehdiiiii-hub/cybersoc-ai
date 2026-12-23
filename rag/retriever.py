"""ChromaDB vector store and retriever."""

import os
from langchain_chroma import Chroma
from dotenv import load_dotenv

from rag.embeddings import get_embeddings

load_dotenv()

CHROMA_DIR = os.getenv("CHROMA_PERSIST_DIR", "./chroma_db")
COLLECTION_NAME = "cybersoc_knowledge"


def get_vectorstore() -> Chroma:
    """Return the ChromaDB vector store, creating it if needed."""
    return Chroma(
        collection_name=COLLECTION_NAME,
        embedding_function=get_embeddings(),
        persist_directory=CHROMA_DIR,
    )


def get_retriever(k: int = 5):
    """Return a retriever that fetches the top-k relevant documents."""
    store = get_vectorstore()
    return store.as_retriever(search_kwargs={"k": k})
