"""
Knowledge Base Data Models
------------------------

Data models for knowledge base system.
"""

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Union


class KnowledgeCategory(StrEnum):
    """Categories of knowledge entries"""

    VULNERABILITY = "vulnerability"
    PATTERN = "pattern"
    ALGORITHM = "algorithm"
    HEURISTIC = "heuristic"
    CODE_SNIPPET = "code_snippet"
    DOCUMENTATION = "documentation"
    EXPERIENCE = "experience"
    REFERENCE = "reference"


class KnowledgeSource(StrEnum):
    """Sources of knowledge entries"""

    ANALYSIS_RESULT = "analysis_result"
    USER_INPUT = "user_input"
    EXTERNAL_DATABASE = "external_database"
    LEARNING = "learning"
    DOCUMENTATION = "documentation"
    INFERENCE = "inference"


@dataclass
class KnowledgeEntry:
    """A knowledge entry in the knowledge base"""

    id: str
    """Unique identifier for the knowledge entry"""

    content: str
    """The actual knowledge content"""

    category: KnowledgeCategory
    """Category of knowledge"""

    source: KnowledgeSource
    """Source of the knowledge"""

    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    """When the entry was created"""

    updated_at: Optional[str] = None
    """When the entry was last updated"""

    confidence: float = 1.0
    """Confidence score (0.0 to 1.0)"""

    embedding_id: Optional[str] = None
    """ID of associated vector embedding"""

    related_ids: List[str] = field(default_factory=list)
    """IDs of related knowledge entries"""

    tags: List[str] = field(default_factory=list)
    """Tags for categorization"""

    metadata: Dict[str, Any] = field(default_factory=dict)
    """Additional metadata"""

    @classmethod
    def create(
        cls,
        content: str,
        category: Union[KnowledgeCategory, str],
        source: Union[KnowledgeSource, str],
        confidence: float = 1.0,
        tags: List[str] = None,
        metadata: Dict[str, Any] = None,
    ) -> "KnowledgeEntry":
        """
        Create a new knowledge entry

        Args:
            content: The knowledge content
            category: Knowledge category
            source: Knowledge source
            confidence: Confidence score (0.0 to 1.0)
            tags: Optional tags
            metadata: Optional metadata

        Returns:
            New KnowledgeEntry instance
        """
        # Convert string to enum if needed
        if isinstance(category, str):
            category = KnowledgeCategory(category)

        if isinstance(source, str):
            source = KnowledgeSource(source)

        # Generate unique ID
        entry_id = str(uuid.uuid4())

        return cls(
            id=entry_id,
            content=content,
            category=category,
            source=source,
            confidence=confidence,
            tags=tags or [],
            metadata=metadata or {},
        )

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for storage"""
        result = {
            "id": self.id,
            "content": self.content,
            "category": self.category.value,
            "source": self.source.value,
            "created_at": self.created_at,
            "confidence": self.confidence,
        }

        if self.updated_at:
            result["updated_at"] = self.updated_at

        if self.embedding_id:
            result["embedding_id"] = self.embedding_id

        if self.related_ids:
            result["related_ids"] = self.related_ids

        if self.tags:
            result["tags"] = self.tags

        if self.metadata:
            result["metadata"] = self.metadata

        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "KnowledgeEntry":
        """Create from dictionary"""
        return cls(
            id=data["id"],
            content=data["content"],
            category=KnowledgeCategory(data["category"]),
            source=KnowledgeSource(data["source"]),
            created_at=data["created_at"],
            updated_at=data.get("updated_at"),
            confidence=data.get("confidence", 1.0),
            embedding_id=data.get("embedding_id"),
            related_ids=data.get("related_ids", []),
            tags=data.get("tags", []),
            metadata=data.get("metadata", {}),
        )
