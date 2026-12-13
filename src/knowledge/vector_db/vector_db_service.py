#!/usr/bin/env python3
"""
Vector Database Service
---------------------

This module provides a service for storing and retrieving knowledge in a vector database.
It allows saving various types of knowledge with metadata, computing and storing vectors,
and retrieving knowledge by similarity search.
"""

import hashlib
import json
import logging
import os
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# Configure logging
logger = logging.getLogger(__name__)

# Try to import required dependencies
try:
    import chromadb
    import numpy as np
    from chromadb.utils import embedding_functions
    from sentence_transformers import SentenceTransformer

    DEPENDENCIES_AVAILABLE = True
except Exception as e:
    logger.warning(f"Vector database dependencies not available: {e}")
    logger.warning("Install with: pip install chromadb sentence-transformers")
    DEPENDENCIES_AVAILABLE = False


@dataclass
class KnowledgeEntry:
    """Knowledge entry with content and metadata"""

    # Content fields
    content: str
    source: str

    # Metadata fields
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    type: str = "general"
    category: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    language: Optional[str] = None
    confidence: float = 1.0
    timestamp: float = field(default_factory=time.time)

    # Additional metadata
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert entry to dictionary"""
        # Use dataclass asdict but handle special fields
        result = asdict(self)

        # Convert timestamp to string format for better readability
        if "timestamp" in result:
            result["timestamp_str"] = datetime.fromtimestamp(result["timestamp"]).strftime(
                "%Y-%m-%d %H:%M:%S"
            )

        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "KnowledgeEntry":
        """Create entry from dictionary"""
        # Extract standard fields from data
        content = data.pop("content", "")
        source = data.pop("source", "unknown")

        # Handle timestamp if it's in string format
        if "timestamp_str" in data and "timestamp" not in data:
            try:
                timestamp_str = data.pop("timestamp_str")
                data["timestamp"] = datetime.strptime(
                    timestamp_str, "%Y-%m-%d %H:%M:%S"
                ).timestamp()
            except (ValueError, TypeError):
                pass

        # Create instance with basic fields
        entry = cls(content=content, source=source)

        # Update with remaining fields from data
        for key, value in data.items():
            if hasattr(entry, key):
                setattr(entry, key, value)
            else:
                # Add to metadata for unknown fields
                entry.metadata[key] = value

        return entry


class VectorDatabaseService:
    """
    Service for storing and retrieving knowledge in a vector database

    This service provides methods for:
    - Storing knowledge entries with metadata
    - Retrieving knowledge by ID, search terms, or similarity
    - Managing collections of knowledge
    - Vector computation and storage
    """

    def __init__(
        self,
        persistent_path: Optional[str] = None,
        embedding_model: str = "all-MiniLM-L6-v2",
        max_sequence_length: int = 384,
        server_mode: bool = False,
        server_host: str = "localhost",
        server_port: int = 8000,
    ):
        """
        Initialize vector database service

        Args:
            persistent_path: Path for persistent storage. If None, uses a temporary directory.
            embedding_model: Name of the sentence-transformers model to use for embeddings
            max_sequence_length: Maximum sequence length for embedding model
            server_mode: Whether to run in client mode connecting to a server
            server_host: ChromaDB server host if in server_mode
            server_port: ChromaDB server port if in server_mode
        """
        self.persistent_path = persistent_path
        self.embedding_model_name = embedding_model
        self.max_sequence_length = max_sequence_length
        self.server_mode = server_mode
        self.server_host = server_host
        self.server_port = server_port

        # Initialize lock for thread safety
        self._lock = threading.RLock()

        # Check if dependencies are available
        if not DEPENDENCIES_AVAILABLE:
            logger.warning(
                "Vector database dependencies not available. Service will be non-functional."
            )
            self.client = None
            self.embedding_function = None
            return

        # Create persistent directory if specified
        if persistent_path:
            os.makedirs(persistent_path, exist_ok=True)
            logger.info(f"Using persistent vector database at {persistent_path}")
        else:
            # Use temporary directory for non-persistent storage
            self.persistent_path = tempfile.mkdtemp(prefix="innora_vectordb_")
            logger.warning(
                f"Using temporary vector database at {self.persistent_path}. Data will be lost on restart."
            )

        # Initialize embedding function
        try:
            self.embedding_function = embedding_functions.SentenceTransformerEmbeddingFunction(
                model_name=embedding_model,
                device="cuda" if self._check_cuda_available() else "cpu",
                max_seq_length=max_sequence_length,
            )
            logger.info(
                f"Using embedding model: {embedding_model} on {self.embedding_function.device}"
            )
        except Exception as e:
            logger.error(f"Failed to initialize embedding function: {e}")
            # Fall back to default embedding function
            self.embedding_function = None

        # Initialize ChromaDB client
        try:
            if server_mode:
                self.client = chromadb.HttpClient(host=server_host, port=server_port)
                logger.info(f"Connected to ChromaDB server at {server_host}:{server_port}")
            else:
                self.client = chromadb.PersistentClient(path=self.persistent_path)
                logger.info(f"Using local ChromaDB at {self.persistent_path}")
        except Exception as e:
            logger.error(f"Failed to initialize ChromaDB client: {e}")
            self.client = None

        # Create default collections
        self._create_default_collections()

    def _check_cuda_available(self) -> bool:
        """Check if CUDA is available for faster embeddings"""
        try:
            import torch

            return torch.cuda.is_available()
        except ImportError:
            return False

    def _create_default_collections(self) -> None:
        """Create default collections if they don't exist"""
        if not self.client:
            return

        # Define default collections
        default_collections = [
            "general",  # General knowledge
            "code",  # Code snippets and functions
            "binary_analysis",  # Binary analysis results
            "security",  # Security findings and vulnerabilities
            "documentation",  # Documentation and guides
        ]

        # Get existing collections
        existing_collections = {col.name for col in self.client.list_collections()}

        # Create missing collections with metadata
        for collection_name in default_collections:
            if collection_name not in existing_collections:
                try:
                    self.client.create_collection(
                        name=collection_name,
                        embedding_function=self.embedding_function,
                        metadata={"type": collection_name, "created": time.time()},
                    )
                    logger.info(f"Created collection: {collection_name}")
                except Exception as e:
                    logger.error(f"Failed to create collection {collection_name}: {e}")

    def get_collection(self, collection_name: str = "general") -> None:
        """
        Get a collection by name

        Args:
            collection_name: Name of the collection

        Returns:
            ChromaDB collection or None if not available
        """
        if not self.client:
            logger.warning("ChromaDB client not available")
            return None

        try:
            return self.client.get_collection(
                name=collection_name, embedding_function=self.embedding_function
            )
        except Exception as e:
            logger.error(f"Failed to get collection {collection_name}: {e}")
            return None

    def create_collection(
        self, collection_name: str, metadata: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        Create a new collection

        Args:
            collection_name: Name of the collection
            metadata: Optional metadata for the collection

        Returns:
            ChromaDB collection or None if creation failed
        """
        if not self.client:
            logger.warning("ChromaDB client not available")
            return None

        try:
            return self.client.create_collection(
                name=collection_name,
                embedding_function=self.embedding_function,
                metadata=metadata or {},
            )
        except Exception as e:
            logger.error(f"Failed to create collection {collection_name}: {e}")
            return None

    def delete_collection(self, collection_name: str) -> bool:
        """
        Delete a collection

        Args:
            collection_name: Name of the collection

        Returns:
            True if deletion was successful, False otherwise
        """
        if not self.client:
            logger.warning("ChromaDB client not available")
            return False

        try:
            self.client.delete_collection(collection_name)
            logger.info(f"Deleted collection: {collection_name}")
            return True
        except Exception as e:
            logger.error(f"Failed to delete collection {collection_name}: {e}")
            return False

    def list_collections(self) -> List[str]:
        """
        List all available collections

        Returns:
            List of collection names
        """
        if not self.client:
            logger.warning("ChromaDB client not available")
            return []

        try:
            collections = self.client.list_collections()
            return [col.name for col in collections]
        except Exception as e:
            logger.error(f"Failed to list collections: {e}")
            return []

    def add_entry(self, entry: KnowledgeEntry, collection_name: Optional[str] = None) -> bool:
        """
        Add a knowledge entry to the database

        Args:
            entry: Knowledge entry to add
            collection_name: Collection to add to. If None, determined from entry.type

        Returns:
            True if addition was successful, False otherwise
        """
        if not self.client:
            logger.warning("ChromaDB client not available")
            return False

        # Determine collection name from entry type if not specified
        if not collection_name:
            collection_name = entry.type if entry.type in self.list_collections() else "general"

        # Get collection
        collection = self.get_collection(collection_name)
        if not collection:
            logger.error(f"Collection {collection_name} not found")
            return False

        try:
            # Prepare metadata
            metadata = {"source": entry.source, "type": entry.type, "timestamp": entry.timestamp}

            # Add optional fields to metadata if present
            if entry.category:
                metadata["category"] = entry.category
            if entry.language:
                metadata["language"] = entry.language
            if entry.tags:
                metadata["tags"] = ", ".join(entry.tags)
            if entry.confidence:
                metadata["confidence"] = float(entry.confidence)

            # Add additional metadata
            for key, value in entry.metadata.items():
                # Skip complex nested structures
                if isinstance(value, (str, int, float, bool)):
                    metadata[key] = value

            # Add entry to collection
            collection.add(ids=[entry.id], documents=[entry.content], metadatas=[metadata])

            logger.info(f"Added entry {entry.id} to collection {collection_name}")
            return True
        except Exception as e:
            logger.error(f"Failed to add entry {entry.id} to collection {collection_name}: {e}")
            return False

    def add_entries(
        self, entries: List[KnowledgeEntry], collection_name: Optional[str] = None
    ) -> int:
        """
        Add multiple knowledge entries to the database

        Args:
            entries: List of knowledge entries to add
            collection_name: Collection to add to. If None, determined from entry.type

        Returns:
            Number of entries successfully added
        """
        if not self.client:
            logger.warning("ChromaDB client not available")
            return 0

        if not entries:
            return 0

        # Group entries by collection
        collections = {}
        for entry in entries:
            col_name = collection_name or (
                entry.type if entry.type in self.list_collections() else "general"
            )
            if col_name not in collections:
                collections[col_name] = []
            collections[col_name].append(entry)

        # Add entries to each collection
        successful_adds = 0
        for col_name, col_entries in collections.items():
            collection = self.get_collection(col_name)
            if not collection:
                logger.error(f"Collection {col_name} not found")
                continue

            try:
                # Prepare batch data
                ids = []
                documents = []
                metadatas = []

                for entry in col_entries:
                    # Prepare metadata
                    metadata = {
                        "source": entry.source,
                        "type": entry.type,
                        "timestamp": entry.timestamp,
                    }

                    # Add optional fields to metadata if present
                    if entry.category:
                        metadata["category"] = entry.category
                    if entry.language:
                        metadata["language"] = entry.language
                    if entry.tags:
                        metadata["tags"] = ", ".join(entry.tags)
                    if entry.confidence:
                        metadata["confidence"] = float(entry.confidence)

                    # Add additional metadata (only simple types)
                    for key, value in entry.metadata.items():
                        if isinstance(value, (str, int, float, bool)):
                            metadata[key] = value

                    ids.append(entry.id)
                    documents.append(entry.content)
                    metadatas.append(metadata)

                # Add batch to collection
                collection.add(ids=ids, documents=documents, metadatas=metadatas)

                successful_adds += len(col_entries)
                logger.info(f"Added {len(col_entries)} entries to collection {col_name}")
            except Exception as e:
                logger.error(f"Failed to add entries to collection {col_name}: {e}")

        return successful_adds

    def get_entry(
        self, entry_id: str, collection_name: Optional[str] = None
    ) -> Optional[KnowledgeEntry]:
        """
        Get a knowledge entry by ID

        Args:
            entry_id: ID of the entry to retrieve
            collection_name: Collection to search in. If None, searches all collections.

        Returns:
            Knowledge entry if found, None otherwise
        """
        if not self.client:
            logger.warning("ChromaDB client not available")
            return None

        # If collection specified, search only that collection
        if collection_name:
            collection = self.get_collection(collection_name)
            if not collection:
                logger.error(f"Collection {collection_name} not found")
                return None

            try:
                result = collection.get(ids=[entry_id])
                if result and result["ids"] and result["documents"]:
                    return self._create_entry_from_result(result, 0)
            except Exception as e:
                logger.error(
                    f"Failed to get entry {entry_id} from collection {collection_name}: {e}"
                )
                return None

        # If collection not specified, search all collections
        for col_name in self.list_collections():
            collection = self.get_collection(col_name)
            try:
                result = collection.get(ids=[entry_id])
                if result and result["ids"] and result["documents"]:
                    return self._create_entry_from_result(result, 0)
            except Exception as e:
                continue

        logger.warning(f"Entry {entry_id} not found in any collection")
        return None

    def _create_entry_from_result(self, result: Any, index: int) -> Optional[KnowledgeEntry]:
        """Create a knowledge entry from a ChromaDB query result"""
        try:
            # Extract data from result
            entry_id = result["ids"][index]
            content = result["documents"][index]
            metadata = result["metadatas"][index] if "metadatas" in result else {}

            # Extract standard fields from metadata
            source = metadata.pop("source", "unknown")
            entry_type = metadata.pop("type", "general")
            timestamp = metadata.pop("timestamp", time.time())
            category = metadata.pop("category", None)

            # Handle tags (stored as comma-separated string)
            tags = []
            if "tags" in metadata:
                tags = [tag.strip() for tag in metadata.pop("tags").split(",")]

            # Extract other standard fields
            language = metadata.pop("language", None)
            confidence = float(metadata.pop("confidence", 1.0))

            # Create entry
            entry = KnowledgeEntry(
                id=entry_id,
                content=content,
                source=source,
                type=entry_type,
                category=category,
                tags=tags,
                language=language,
                confidence=confidence,
                timestamp=timestamp,
                metadata=metadata,
            )

            return entry
        except Exception as e:
            logger.error(f"Failed to create entry from result: {e}")
            return None

    def delete_entry(self, entry_id: str, collection_name: Optional[str] = None) -> bool:
        """
        Delete a knowledge entry by ID

        Args:
            entry_id: ID of the entry to delete
            collection_name: Collection to delete from. If None, tries all collections.

        Returns:
            True if deletion was successful, False otherwise
        """
        if not self.client:
            logger.warning("ChromaDB client not available")
            return False

        # If collection specified, delete only from that collection
        if collection_name:
            collection = self.get_collection(collection_name)
            if not collection:
                logger.error(f"Collection {collection_name} not found")
                return False

            try:
                collection.delete(ids=[entry_id])
                logger.info(f"Deleted entry {entry_id} from collection {collection_name}")
                return True
            except Exception as e:
                logger.error(
                    f"Failed to delete entry {entry_id} from collection {collection_name}: {e}"
                )
                return False

        # If collection not specified, try deleting from all collections
        deleted = False
        for col_name in self.list_collections():
            collection = self.get_collection(col_name)
            try:
                collection.delete(ids=[entry_id])
                logger.info(f"Deleted entry {entry_id} from collection {col_name}")
                deleted = True
            except Exception:
                continue

        return deleted

    def search(
        self,
        query: str,
        collection_name: Optional[str] = None,
        n_results: int = 10,
        where: Optional[Dict[str, Any]] = None,
        where_document: Optional[Dict[str, Any]] = None,
        include_metadata: bool = True,
    ) -> List[KnowledgeEntry]:
        """
        Search for knowledge entries by query

        Args:
            query: Query string to search for
            collection_name: Collection to search in. If None, searches all collections.
            n_results: Maximum number of results to return
            where: Filter conditions for metadata
            where_document: Filter conditions for document content
            include_metadata: Whether to include entry metadata in results

        Returns:
            List of matching knowledge entries
        """
        if not self.client:
            logger.warning("ChromaDB client not available")
            return []

        results = []

        # If collection specified, search only that collection
        if collection_name:
            collection = self.get_collection(collection_name)
            if not collection:
                logger.error(f"Collection {collection_name} not found")
                return []

            try:
                result = collection.query(
                    query_texts=[query],
                    n_results=n_results,
                    where=where,
                    where_document=where_document,
                    include=(
                        ["metadatas", "documents", "distances"]
                        if include_metadata
                        else ["documents", "distances"]
                    ),
                )

                if result and result["ids"][0]:
                    for i in range(len(result["ids"][0])):
                        entry = self._create_entry_from_result(
                            {
                                "ids": [result["ids"][0][i]],
                                "documents": [result["documents"][0][i]],
                                "metadatas": (
                                    [result["metadatas"][0][i]]
                                    if include_metadata and "metadatas" in result
                                    else [{}]
                                ),
                                "distances": (
                                    [result["distances"][0][i]] if "distances" in result else [0]
                                ),
                            },
                            0,
                        )

                        if entry:
                            if "distances" in result:
                                entry.metadata["distance"] = result["distances"][0][i]
                            results.append(entry)
            except Exception as e:
                logger.error(f"Failed to search in collection {collection_name}: {e}")
                return []
        else:
            # If collection not specified, search all collections
            for col_name in self.list_collections():
                collection = self.get_collection(col_name)
                try:
                    result = collection.query(
                        query_texts=[query],
                        n_results=n_results,
                        where=where,
                        where_document=where_document,
                        include=(
                            ["metadatas", "documents", "distances"]
                            if include_metadata
                            else ["documents", "distances"]
                        ),
                    )

                    if result and result["ids"][0]:
                        for i in range(len(result["ids"][0])):
                            entry = self._create_entry_from_result(
                                {
                                    "ids": [result["ids"][0][i]],
                                    "documents": [result["documents"][0][i]],
                                    "metadatas": (
                                        [result["metadatas"][0][i]]
                                        if include_metadata and "metadatas" in result
                                        else [{}]
                                    ),
                                    "distances": (
                                        [result["distances"][0][i]]
                                        if "distances" in result
                                        else [0]
                                    ),
                                },
                                0,
                            )

                            if entry:
                                if "distances" in result:
                                    entry.metadata["distance"] = result["distances"][0][i]
                                entry.metadata["collection"] = col_name
                                results.append(entry)
                except Exception as e:
                    logger.error(f"Failed to search in collection {col_name}: {e}")
                    continue

        # Sort results by distance if available
        if results and all("distance" in entry.metadata for entry in results):
            results.sort(key=lambda x: x.metadata["distance"])

        return results[:n_results]

    def compute_embedding(self, text: str) -> Optional[List[float]]:
        """
        Compute embedding for text using the embedding model

        Args:
            text: Text to compute embedding for

        Returns:
            Embedding vector or None if computation failed
        """
        if not self.embedding_function:
            logger.warning("Embedding function not available")
            return None

        try:
            # Get embedding function from a dummy collection
            collection = self.get_collection("general")
            if not collection:
                logger.error("Failed to get general collection")
                return None

            # Get embedding function
            ef = collection._embedding_function
            embeddings = ef([text])

            return embeddings[0].tolist() if embeddings else None
        except Exception as e:
            logger.error(f"Failed to compute embedding: {e}")
            return None

    def get_stats(self) -> Dict[str, Any]:
        """
        Get statistics about the vector database

        Returns:
            Dictionary with database statistics
        """
        if not self.client:
            logger.warning("ChromaDB client not available")
            return {"status": "unavailable"}

        stats = {
            "status": "available",
            "collections": {},
            "total_entries": 0,
            "embedding_model": self.embedding_model_name,
            "persistent_path": self.persistent_path,
            "server_mode": self.server_mode,
        }

        # Get collection stats
        for col_name in self.list_collections():
            collection = self.get_collection(col_name)
            if not collection:
                continue

            try:
                count = collection.count()
                stats["collections"][col_name] = {"count": count, "metadata": collection.metadata}
                stats["total_entries"] += count
            except Exception as e:
                logger.error(f"Failed to get stats for collection {col_name}: {e}")
                stats["collections"][col_name] = {"count": 0, "error": str(e)}

        return stats

    def peek(self, collection_name: str = "general", limit: int = 10) -> List[KnowledgeEntry]:
        """
        Peek at the first N entries in a collection

        Args:
            collection_name: Collection to peek at
            limit: Maximum number of entries to return

        Returns:
            List of knowledge entries
        """
        if not self.client:
            logger.warning("ChromaDB client not available")
            return []

        collection = self.get_collection(collection_name)
        if not collection:
            logger.error(f"Collection {collection_name} not found")
            return []

        try:
            result = collection.peek(limit=limit)

            entries = []
            for i in range(len(result["ids"])):
                entry = self._create_entry_from_result(result, i)
                if entry:
                    entries.append(entry)

            return entries
        except Exception as e:
            logger.error(f"Failed to peek at collection {collection_name}: {e}")
            return []

    def backup(self, backup_path: str) -> bool:
        """
        Backup the vector database to a file

        Args:
            backup_path: Path to save the backup to

        Returns:
            True if backup was successful, False otherwise
        """
        if not self.client:
            logger.warning("ChromaDB client not available")
            return False

        try:
            # Create backup directory if it doesn't exist
            os.makedirs(os.path.dirname(backup_path), exist_ok=True)

            # Get all entries from all collections
            backup_data = {"collections": {}}

            for col_name in self.list_collections():
                collection = self.get_collection(col_name)
                if not collection:
                    continue

                try:
                    # Get collection metadata
                    backup_data["collections"][col_name] = {
                        "metadata": collection.metadata,
                        "entries": [],
                    }

                    # Get all entries
                    result = collection.get()

                    for i in range(len(result["ids"])):
                        entry = self._create_entry_from_result(result, i)
                        if entry:
                            backup_data["collections"][col_name]["entries"].append(entry.to_dict())
                except Exception as e:
                    logger.error(f"Failed to backup collection {col_name}: {e}")
                    continue

            # Save to file
            with open(backup_path, "w", encoding="utf-8") as f:
                json.dump(backup_data, f, indent=2, ensure_ascii=False)

            logger.info(f"Backed up vector database to {backup_path}")
            return True
        except Exception as e:
            logger.error(f"Failed to backup vector database: {e}")
            return False

    def restore(self, backup_path: str, overwrite: bool = False) -> bool:
        """
        Restore the vector database from a backup

        Args:
            backup_path: Path to restore from
            overwrite: Whether to overwrite existing collections

        Returns:
            True if restore was successful, False otherwise
        """
        if not self.client:
            logger.warning("ChromaDB client not available")
            return False

        try:
            # Read backup file
            with open(backup_path, encoding="utf-8") as f:
                backup_data = json.load(f)

            if "collections" not in backup_data:
                logger.error("Invalid backup format")
                return False

            # Process each collection
            for col_name, col_data in backup_data["collections"].items():
                # Check if collection exists
                exists = col_name in self.list_collections()

                if exists and not overwrite:
                    logger.warning(f"Collection {col_name} already exists, skipping restore")
                    continue

                if exists:
                    # Delete existing collection
                    logger.info(f"Deleting existing collection {col_name}")
                    self.delete_collection(col_name)

                # Create collection
                collection = self.create_collection(
                    collection_name=col_name, metadata=col_data.get("metadata", {})
                )

                if not collection:
                    logger.error(f"Failed to create collection {col_name}")
                    continue

                # Add entries
                entries = []
                for entry_data in col_data.get("entries", []):
                    entry = KnowledgeEntry.from_dict(entry_data)
                    entries.append(entry)

                if entries:
                    self.add_entries(entries, collection_name=col_name)

            logger.info(f"Restored vector database from {backup_path}")
            return True
        except Exception as e:
            logger.error(f"Failed to restore vector database: {e}")
            return False
