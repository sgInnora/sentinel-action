"""
Vector Database Knowledge System
-------------------------------

This package provides a vector database for storing and retrieving knowledge.
It supports multiple types of knowledge, including code, binary analysis results,
security findings, and general knowledge.
"""

from src.knowledge.vector_db.knowledge_retriever import KnowledgeRetriever
from src.knowledge.vector_db.vector_db_service import KnowledgeEntry, VectorDatabaseService


__all__ = ["VectorDatabaseService", "KnowledgeRetriever", "KnowledgeEntry"]
