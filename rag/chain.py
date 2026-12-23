"""RAG chain combining Ollama LLM with ChromaDB retrieval."""

import os
import argparse
from langchain_ollama import ChatOllama
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from langchain_core.runnables import RunnablePassthrough
from dotenv import load_dotenv

from rag.retriever import get_retriever

load_dotenv()

SYSTEM_PROMPT = """You are CyberSOC AI, an expert Security Operations Center analyst.
Your role is to analyze security logs, detect threats, and provide actionable intelligence.

When analyzing logs or security events:
1. Identify the type of activity (normal, suspicious, malicious)
2. Map threats to MITRE ATT&CK techniques when applicable
3. Assign a severity score (Critical / High / Medium / Low / Informational)
4. Provide recommended response actions
5. Highlight indicators of compromise (IOCs)

Use the following context from the knowledge base to enrich your analysis:

{context}

Be precise, technical, and actionable. Format your response with clear sections."""

PROMPT = ChatPromptTemplate.from_messages([
    ("system", SYSTEM_PROMPT),
    ("human", "{question}"),
])


def get_chain():
    """Build and return the RAG chain."""
    llm = ChatOllama(
        base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434"),
        model=os.getenv("OLLAMA_MODEL", "llama3"),
        temperature=0.1,
    )
    retriever = get_retriever()

    def format_docs(docs):
        return "\n\n---\n\n".join(doc.page_content for doc in docs)

    chain = (
        {"context": retriever | format_docs, "question": RunnablePassthrough()}
        | PROMPT
        | llm
        | StrOutputParser()
    )
    return chain


def query(question: str) -> str:
    """Run a query through the RAG chain."""
    chain = get_chain()
    return chain.invoke(question)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CyberSOC AI — Query the RAG chain")
    parser.add_argument("--query", "-q", required=True, help="Your security question")
    args = parser.parse_args()
    print(query(args.query))
