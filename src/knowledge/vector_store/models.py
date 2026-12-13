"""
Vector Store Data Models
----------------------

Data models for vector storage system.
"""

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Union


@dataclass
class DocumentMetadata:
    """Metadata for a vector document"""

    source: str
    """Source of the document (file path, URL, etc.)"""

    doc_type: str
    """Type of document (binary, apk, source_code, etc.)"""

    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    """Creation timestamp"""

    updated_at: Optional[str] = None
    """Last update timestamp"""

    author: Optional[str] = None
    """Author or creator of the document"""

    title: Optional[str] = None
    """Title or name of the document"""

    description: Optional[str] = None
    """Brief description of the document"""

    tags: List[str] = field(default_factory=list)
    """Tags or categories for the document"""

    properties: Dict[str, Any] = field(default_factory=dict)
    """Additional document properties"""

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for storage"""
        result = {
            "source": self.source,
            "doc_type": self.doc_type,
            "created_at": self.created_at,
        }

        if self.updated_at:
            result["updated_at"] = self.updated_at

        if self.author:
            result["author"] = self.author

        if self.title:
            result["title"] = self.title

        if self.description:
            result["description"] = self.description

        if self.tags:
            result["tags"] = self.tags

        if self.properties:
            result["properties"] = self.properties

        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DocumentMetadata":
        """Create from dictionary"""
        return cls(
            source=data.get("source", "unknown"),
            doc_type=data.get("doc_type", "unknown"),
            created_at=data.get("created_at", datetime.now().isoformat()),
            updated_at=data.get("updated_at"),
            author=data.get("author"),
            title=data.get("title"),
            description=data.get("description"),
            tags=data.get("tags", []),
            properties=data.get("properties", {}),
        )


@dataclass
class VectorDocument:
    """Document with vector embedding"""

    id: str
    """Unique document ID"""

    text: str
    """Document text content"""

    embedding: Optional[List[float]] = None
    """Vector embedding of the document"""

    metadata: DocumentMetadata = field(
        default_factory=lambda: DocumentMetadata(source="unknown", doc_type="unknown")
    )
    """Document metadata"""

    @classmethod
    def create(
        cls,
        text: str,
        source: str,
        doc_type: str,
        embedding: Optional[List[float]] = None,
        **metadata_kwargs: Any,
    ) -> "VectorDocument":
        """
        Create a new document with specified text and metadata

        Args:
            text: Document text
            source: Document source
            doc_type: Document type
            embedding: Optional embedding vector
            **metadata_kwargs: Additional metadata properties

        Returns:
            New VectorDocument instance
        """
        # Create unique ID
        doc_id = str(uuid.uuid4())

        # Create metadata
        metadata = DocumentMetadata(source=source, doc_type=doc_type, **metadata_kwargs)

        return cls(id=doc_id, text=text, embedding=embedding, metadata=metadata)


@dataclass
class QueryResult:
    """Result of a vector search query"""

    document: VectorDocument
    """The matched document"""

    score: float
    """Similarity score"""

    distance: float
    """Distance in the vector space"""

    @property
    def text(self) -> str:
        """Get document text"""
        return self.document.text

    @property
    def metadata(self) -> DocumentMetadata:
        """Get document metadata"""
        return self.document.metadata

    @property
    def id(self) -> str:
        """Get document ID"""
        return self.document.id
