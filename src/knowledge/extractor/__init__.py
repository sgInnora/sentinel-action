"""
知识提取模块
----------

从文本中提取结构化知识，并管理知识条目。
"""

from .chunker import ChunkingStrategy, TextChunker
from .knowledge_extractor import KnowledgeExtractor, KnowledgeItem


__all__ = ["KnowledgeExtractor", "KnowledgeItem", "TextChunker", "ChunkingStrategy"]
