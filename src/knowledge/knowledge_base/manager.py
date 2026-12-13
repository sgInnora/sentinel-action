"""
Knowledge Manager Implementation
-----------------------------

Manages knowledge entries and interfaces with vector store.
"""

import asyncio
import json
import logging
import os
import uuid
from collections.abc import Callable
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple, Union

from ..vector_store import DocumentMetadata, QueryResult, VectorDocument, VectorStore
from .models import KnowledgeCategory, KnowledgeEntry, KnowledgeSource


# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class KnowledgeError(Exception):
    """Base exception for knowledge manager errors"""

    pass


class KnowledgeManager:
    """Manager for knowledge entries with vector store integration"""

    def __init__(
        self,
        vector_store: VectorStore,
        embedding_function: Callable,
        storage_path: Optional[str] = None,
    ):
        """
        Initialize knowledge manager

        Args:
            vector_store: Vector store for embeddings
            embedding_function: Function to convert text to embeddings
            storage_path: Path for file-based storage (optional)
        """
        self.vector_store = vector_store
        self.embedding_function = embedding_function
        self.storage_path = storage_path

        # In-memory storage (will be persisted if storage_path is set)
        self.entries: Dict[str, KnowledgeEntry] = {}

        logger.info("Initialized KnowledgeManager")

    async def initialize(self) -> None:
        """
        Initialize manager and load entries if available

        Raises:
            KnowledgeError: On initialization error
        """
        try:
            # Load entries from storage if available
            if self.storage_path and os.path.exists(self.storage_path):
                await self._load_entries()

            logger.info(f"Knowledge manager initialized with {len(self.entries)} entries")

        except Exception as e:
            raise KnowledgeError(f"Failed to initialize knowledge manager: {e!s}")

    async def _load_entries(self) -> None:
        """
        Load entries from storage

        Raises:
            KnowledgeError: On load error
        """
        try:
            if not os.path.exists(self.storage_path):
                logger.warning(f"Storage path {self.storage_path} not found, skipping load")
                return

            with open(self.storage_path, encoding="utf-8") as f:
                data = json.load(f)

            # Load entries
            entries_data = data.get("entries", {})
            self.entries = {
                entry_id: KnowledgeEntry.from_dict(entry_data)
                for entry_id, entry_data in entries_data.items()
            }

            logger.info(f"Loaded {len(self.entries)} knowledge entries from {self.storage_path}")

        except Exception as e:
            raise KnowledgeError(f"Failed to load entries: {e!s}")

    async def _save_entries(self) -> None:
        """
        Save entries to storage

        Raises:
            KnowledgeError: On save error
        """
        if not self.storage_path:
            return

        try:
            # Create directory if it doesn't exist
            os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)

            # Prepare data
            data = {
                "entries": {entry_id: entry.to_dict() for entry_id, entry in self.entries.items()},
                "last_updated": datetime.now().isoformat(),
            }

            # Save to file
            with open(self.storage_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)

            logger.debug(f"Saved {len(self.entries)} knowledge entries to {self.storage_path}")

        except Exception as e:
            raise KnowledgeError(f"Failed to save entries: {e!s}")

    async def add_entry(self, entry: KnowledgeEntry, store_embedding: bool = True) -> str:
        """
        Add a knowledge entry

        Args:
            entry: Knowledge entry to add
            store_embedding: Whether to create and store embedding

        Returns:
            Entry ID

        Raises:
            KnowledgeError: On add error
        """
        try:
            # Store entry in memory
            self.entries[entry.id] = entry

            # Create and store embedding if requested
            if store_embedding:
                embedding = await self.embedding_function(entry.content)

                # Create vector document
                doc = VectorDocument(
                    id=entry.id,
                    text=entry.content,
                    embedding=embedding,
                    metadata=DocumentMetadata(
                        source=f"knowledge_{entry.source.value}",
                        doc_type=f"knowledge_{entry.category.value}",
                        title=f"Knowledge: {entry.category.value}",
                        tags=entry.tags,
                        properties={
                            "confidence": entry.confidence,
                            "knowledge_category": entry.category.value,
                            "knowledge_source": entry.source.value,
                        },
                    ),
                )

                # Add to vector store
                doc_id = await self.vector_store.add_document(doc)

                # Update entry with embedding ID
                entry.embedding_id = doc_id
                self.entries[entry.id] = entry

            # Save entries to storage
            await self._save_entries()

            logger.debug(f"Added knowledge entry {entry.id} of category {entry.category.value}")
            return entry.id

        except Exception as e:
            raise KnowledgeError(f"Failed to add knowledge entry: {e!s}")

    async def add_entries(
        self, entries: List[KnowledgeEntry], store_embeddings: bool = True
    ) -> List[str]:
        """
        Add multiple knowledge entries

        Args:
            entries: Knowledge entries to add
            store_embeddings: Whether to create and store embeddings

        Returns:
            List of entry IDs

        Raises:
            KnowledgeError: On add error
        """
        if not entries:
            return []

        try:
            # Store entries in memory
            for entry in entries:
                self.entries[entry.id] = entry

            # Create and store embeddings if requested
            if store_embeddings:
                # Get embeddings in batches
                contents = [entry.content for entry in entries]
                embeddings = await asyncio.gather(
                    *[self.embedding_function(content) for content in contents]
                )

                # Create vector documents
                docs = []
                for i, entry in enumerate(entries):
                    doc = VectorDocument(
                        id=entry.id,
                        text=entry.content,
                        embedding=embeddings[i],
                        metadata=DocumentMetadata(
                            source=f"knowledge_{entry.source.value}",
                            doc_type=f"knowledge_{entry.category.value}",
                            title=f"Knowledge: {entry.category.value}",
                            tags=entry.tags,
                            properties={
                                "confidence": entry.confidence,
                                "knowledge_category": entry.category.value,
                                "knowledge_source": entry.source.value,
                            },
                        ),
                    )
                    docs.append(doc)

                # Add to vector store
                doc_ids = await self.vector_store.add_documents(docs)

                # Update entries with embedding IDs
                for i, entry in enumerate(entries):
                    entry.embedding_id = doc_ids[i]
                    self.entries[entry.id] = entry

            # Save entries to storage
            await self._save_entries()

            logger.debug(f"Added {len(entries)} knowledge entries")
            return [entry.id for entry in entries]

        except Exception as e:
            raise KnowledgeError(f"Failed to add knowledge entries: {e!s}")

    async def get_entry(self, entry_id: str) -> Optional[KnowledgeEntry]:
        """
        Get a knowledge entry by ID

        Args:
            entry_id: Entry ID

        Returns:
            Knowledge entry if found, None otherwise

        Raises:
            KnowledgeError: On get error
        """
        return self.entries.get(entry_id)

    async def update_entry(self, entry: KnowledgeEntry, update_embedding: bool = True) -> bool:
        """
        Update a knowledge entry

        Args:
            entry: Knowledge entry with updated fields
            update_embedding: Whether to update embedding

        Returns:
            True if update succeeded, False if entry not found

        Raises:
            KnowledgeError: On update error
        """
        try:
            # Check if entry exists
            if entry.id not in self.entries:
                return False

            # Update timestamp
            entry.updated_at = datetime.now().isoformat()

            # Update entry in memory
            self.entries[entry.id] = entry

            # Update embedding if requested
            if update_embedding and entry.embedding_id:
                embedding = await self.embedding_function(entry.content)

                # Create vector document
                doc = VectorDocument(
                    id=entry.id,
                    text=entry.content,
                    embedding=embedding,
                    metadata=DocumentMetadata(
                        source=f"knowledge_{entry.source.value}",
                        doc_type=f"knowledge_{entry.category.value}",
                        title=f"Knowledge: {entry.category.value}",
                        tags=entry.tags,
                        properties={
                            "confidence": entry.confidence,
                            "knowledge_category": entry.category.value,
                            "knowledge_source": entry.source.value,
                        },
                    ),
                )

                # Update in vector store
                await self.vector_store.update_document(doc)

            # Save entries to storage
            await self._save_entries()

            logger.debug(f"Updated knowledge entry {entry.id}")
            return True

        except Exception as e:
            raise KnowledgeError(f"Failed to update knowledge entry: {e!s}")

    async def delete_entry(self, entry_id: str) -> bool:
        """
        Delete a knowledge entry

        Args:
            entry_id: Entry ID

        Returns:
            True if deletion succeeded, False if entry not found

        Raises:
            KnowledgeError: On delete error
        """
        try:
            # Check if entry exists
            if entry_id not in self.entries:
                return False

            # Get entry
            entry = self.entries[entry_id]

            # Delete embedding if exists
            if entry.embedding_id:
                await self.vector_store.delete_document(entry.embedding_id)

            # Delete entry from memory
            del self.entries[entry_id]

            # Save entries to storage
            await self._save_entries()

            logger.debug(f"Deleted knowledge entry {entry_id}")
            return True

        except Exception as e:
            raise KnowledgeError(f"Failed to delete knowledge entry: {e!s}")

    async def search(
        self,
        query: str,
        limit: int = 10,
        categories: Optional[List[KnowledgeCategory]] = None,
        sources: Optional[List[KnowledgeSource]] = None,
        min_confidence: float = 0.0,
        tags: Optional[List[str]] = None,
    ) -> List[Tuple[KnowledgeEntry, float]]:
        """
        Search for knowledge entries similar to query

        Args:
            query: Query text
            limit: Maximum number of results
            categories: Filter by categories
            sources: Filter by sources
            min_confidence: Minimum confidence score
            tags: Filter by tags

        Returns:
            List of (entry, score) tuples, sorted by relevance

        Raises:
            KnowledgeError: On search error
        """
        try:
            # Prepare filters
            filters = {}

            if categories:
                category_values = [
                    cat.value if isinstance(cat, KnowledgeCategory) else cat for cat in categories
                ]
                filters["properties.knowledge_category"] = {"$in": category_values}

            if sources:
                source_values = [
                    src.value if isinstance(src, KnowledgeSource) else src for src in sources
                ]
                filters["properties.knowledge_source"] = {"$in": source_values}

            if min_confidence > 0.0:
                filters["properties.confidence"] = {"$gte": min_confidence}

            if tags:
                filters["tags"] = {"$in": tags}

            # Perform vector search
            results = await self.vector_store.search_by_text(
                query_text=query,
                embedding_function=self.embedding_function,
                limit=limit,
                filters=filters if filters else None,
            )

            # Convert to knowledge entries
            entries_with_scores = []
            for result in results:
                entry_id = result.document.id
                if entry_id in self.entries:
                    entries_with_scores.append((self.entries[entry_id], result.score))

            return entries_with_scores

        except Exception as e:
            raise KnowledgeError(f"Failed to search knowledge entries: {e!s}")

    async def get_related_entries(
        self, entry_id: str, limit: int = 10
    ) -> List[Tuple[KnowledgeEntry, float]]:
        """
        Get entries related to a specific entry

        Args:
            entry_id: Entry ID
            limit: Maximum number of results

        Returns:
            List of (entry, score) tuples, sorted by relevance

        Raises:
            KnowledgeError: On error
        """
        try:
            # Check if entry exists
            if entry_id not in self.entries:
                return []

            # Get entry
            entry = self.entries[entry_id]

            # Check for explicitly related entries
            explicit_related = []
            for related_id in entry.related_ids:
                if related_id in self.entries:
                    # Use a perfect score for explicitly related entries
                    explicit_related.append((self.entries[related_id], 1.0))

            # Return only explicit relations if available
            if explicit_related:
                return explicit_related[:limit]

            # Otherwise, use semantic search
            return await self.search(
                query=entry.content,
                limit=limit + 1,  # +1 because we'll exclude the entry itself
            )

        except Exception as e:
            raise KnowledgeError(f"Failed to get related entries: {e!s}")

    async def get_entries_by_category(
        self, category: Union[KnowledgeCategory, str]
    ) -> List[KnowledgeEntry]:
        """
        Get entries by category

        Args:
            category: Category to filter by

        Returns:
            List of matching entries

        Raises:
            KnowledgeError: On error
        """
        try:
            # Convert string to enum if needed
            if isinstance(category, str):
                category = KnowledgeCategory(category)

            # Filter entries
            return [entry for entry in self.entries.values() if entry.category == category]

        except Exception as e:
            raise KnowledgeError(f"Failed to get entries by category: {e!s}")

    async def get_entries_by_source(
        self, source: Union[KnowledgeSource, str]
    ) -> List[KnowledgeEntry]:
        """
        Get entries by source

        Args:
            source: Source to filter by

        Returns:
            List of matching entries

        Raises:
            KnowledgeError: On error
        """
        try:
            # Convert string to enum if needed
            if isinstance(source, str):
                source = KnowledgeSource(source)

            # Filter entries
            return [entry for entry in self.entries.values() if entry.source == source]

        except Exception as e:
            raise KnowledgeError(f"Failed to get entries by source: {e!s}")

    async def get_entries_by_tag(self, tag: str) -> List[KnowledgeEntry]:
        """
        Get entries by tag

        Args:
            tag: Tag to filter by

        Returns:
            List of matching entries

        Raises:
            KnowledgeError: On error
        """
        try:
            # Filter entries
            return [entry for entry in self.entries.values() if tag in entry.tags]

        except Exception as e:
            raise KnowledgeError(f"Failed to get entries by tag: {e!s}")

    async def count(
        self,
        categories: Optional[List[KnowledgeCategory]] = None,
        sources: Optional[List[KnowledgeSource]] = None,
        min_confidence: float = 0.0,
        tags: Optional[List[str]] = None,
    ) -> int:
        """
        Count knowledge entries

        Args:
            categories: Filter by categories
            sources: Filter by sources
            min_confidence: Minimum confidence score
            tags: Filter by tags

        Returns:
            Entry count

        Raises:
            KnowledgeError: On error
        """
        try:
            # Start with all entries
            filtered = list(self.entries.values())

            # Apply filters
            if categories:
                category_set = set(categories)
                filtered = [entry for entry in filtered if entry.category in category_set]

            if sources:
                source_set = set(sources)
                filtered = [entry for entry in filtered if entry.source in source_set]

            if min_confidence > 0.0:
                filtered = [entry for entry in filtered if entry.confidence >= min_confidence]

            if tags:
                tag_set = set(tags)
                filtered = [
                    entry for entry in filtered if any(tag in tag_set for tag in entry.tags)
                ]

            return len(filtered)

        except Exception as e:
            raise KnowledgeError(f"Failed to count knowledge entries: {e!s}")
