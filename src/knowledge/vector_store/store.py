"""
Vector Store Implementation
-------------------------

Abstract interface and implementations for vector storage.
"""

import asyncio
import json
import logging
import os
import uuid
from abc import ABC, abstractmethod
from collections.abc import AsyncGenerator
from typing import Any, Dict, List, Optional, Tuple, Union

from .models import DocumentMetadata, QueryResult, VectorDocument


# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class VectorStoreError(Exception):
    """Base exception for vector store errors"""

    pass


class VectorStore(ABC):
    """Abstract interface for vector storage"""

    @abstractmethod
    async def add_document(self, document: VectorDocument) -> str:
        """
        Add a document to the store

        Args:
            document: The document to add

        Returns:
            Document ID

        Raises:
            VectorStoreError: On store error
        """
        pass

    @abstractmethod
    async def add_documents(self, documents: List[VectorDocument]) -> List[str]:
        """
        Add multiple documents to the store

        Args:
            documents: List of documents to add

        Returns:
            List of document IDs

        Raises:
            VectorStoreError: On store error
        """
        pass

    @abstractmethod
    async def get_document(self, document_id: str) -> Optional[VectorDocument]:
        """
        Get a document by ID

        Args:
            document_id: Document ID

        Returns:
            Document if found, None otherwise

        Raises:
            VectorStoreError: On store error
        """
        pass

    @abstractmethod
    async def update_document(self, document: VectorDocument) -> bool:
        """
        Update an existing document

        Args:
            document: Document with updated fields

        Returns:
            True if update succeeded, False if document not found

        Raises:
            VectorStoreError: On store error
        """
        pass

    @abstractmethod
    async def delete_document(self, document_id: str) -> bool:
        """
        Delete a document by ID

        Args:
            document_id: Document ID

        Returns:
            True if deletion succeeded, False if document not found

        Raises:
            VectorStoreError: On store error
        """
        pass

    @abstractmethod
    async def search(
        self, query_vector: List[float], limit: int = 10, filters: Optional[Dict[str, Any]] = None
    ) -> List[QueryResult]:
        """
        Search for documents similar to query vector

        Args:
            query_vector: Query embedding vector
            limit: Maximum number of results
            filters: Optional metadata filters

        Returns:
            List of query results, sorted by relevance

        Raises:
            VectorStoreError: On store error
        """
        pass

    @abstractmethod
    async def search_by_text(
        self,
        query_text: str,
        embedding_function: callable,
        limit: int = 10,
        filters: Optional[Dict[str, Any]] = None,
    ) -> List[QueryResult]:
        """
        Search for documents similar to query text

        Args:
            query_text: Query text
            embedding_function: Function to convert text to embedding
            limit: Maximum number of results
            filters: Optional metadata filters

        Returns:
            List of query results, sorted by relevance

        Raises:
            VectorStoreError: On store error
        """
        pass

    @abstractmethod
    async def count(self, filters: Optional[Dict[str, Any]] = None) -> int:
        """
        Count documents in the store

        Args:
            filters: Optional metadata filters

        Returns:
            Document count

        Raises:
            VectorStoreError: On store error
        """
        pass

    @abstractmethod
    async def clear(self) -> bool:
        """
        Clear all documents from the store

        Returns:
            True if successful

        Raises:
            VectorStoreError: On store error
        """
        pass


class ChromaVectorStore(VectorStore):
    """Implementation of VectorStore using ChromaDB"""

    def __init__(
        self,
        collection_name: str,
        embedding_dimension: int = 1536,
        host: str = "localhost",
        port: int = 8000,
        ssl: bool = False,
        headers: Optional[Dict[str, str]] = None,
        persistent: bool = True,
        persist_directory: Optional[str] = None,
    ):
        """
        Initialize ChromaDB vector store

        Args:
            collection_name: Name of the collection to use
            embedding_dimension: Dimension of embedding vectors
            host: ChromaDB host
            port: ChromaDB port
            ssl: Whether to use SSL
            headers: Optional HTTP headers
            persistent: Whether to persist data to disk
            persist_directory: Directory for persistence (if enabled)

        Raises:
            VectorStoreError: If initialization fails
        """
        self.collection_name = collection_name
        self.embedding_dimension = embedding_dimension
        self.host = host
        self.port = port
        self.ssl = ssl
        self.headers = headers or {}
        self.persistent = persistent
        self.persist_directory = persist_directory

        # Set in initialize
        self.client = None
        self.collection = None
        self.initialized = False

        logger.info(f"Created ChromaVectorStore with collection '{collection_name}'")

    async def initialize(self) -> None:
        """
        Initialize ChromaDB client and collection

        Raises:
            VectorStoreError: If initialization fails
        """
        if self.initialized:
            return

        try:
            # Import chromadb
            import chromadb
            from chromadb.config import Settings

            # Configuration based on params
            settings_kwargs = {
                "chroma_api_impl": "chromadb.api.fastapi.FastAPI",
                "allow_reset": True,
                "anonymized_telemetry": False,
            }

            # Configure persistence if enabled
            if self.persistent and self.persist_directory:
                settings_kwargs["persist_directory"] = self.persist_directory

            # Initialize client
            self.client = chromadb.Client(
                Settings(**settings_kwargs),
                host=self.host,
                port=self.port,
                ssl=self.ssl,
                headers=self.headers,
            )

            # Get or create collection
            self.collection = self.client.get_or_create_collection(
                name=self.collection_name, metadata={"hnsw:space": "cosine"}
            )

            self.initialized = True
            logger.info(f"Initialized ChromaDB collection '{self.collection_name}'")

        except ImportError:
            raise VectorStoreError(
                "ChromaDB package not installed. Please install with 'pip install chromadb'"
            )
        except Exception as e:
            raise VectorStoreError(f"Failed to initialize ChromaDB: {e!s}")

    async def _ensure_initialized(self) -> None:
        """Ensure client is initialized"""
        if not self.initialized:
            await self.initialize()

    async def add_document(self, document: VectorDocument) -> str:
        """
        Add a document to the store

        Args:
            document: The document to add

        Returns:
            Document ID

        Raises:
            VectorStoreError: On store error
        """
        await self._ensure_initialized()

        try:
            doc_id = document.id

            # Ensure document has an embedding
            if document.embedding is None:
                raise VectorStoreError("Document must have an embedding to be added to the store")

            # Add to ChromaDB
            self.collection.add(
                ids=[doc_id],
                embeddings=[document.embedding],
                metadatas=[document.metadata.to_dict()],
                documents=[document.text],
            )

            logger.debug(f"Added document {doc_id} to ChromaDB collection '{self.collection_name}'")
            return doc_id

        except Exception as e:
            raise VectorStoreError(f"Failed to add document to ChromaDB: {e!s}")

    async def add_documents(self, documents: List[VectorDocument]) -> List[str]:
        """
        Add multiple documents to the store

        Args:
            documents: List of documents to add

        Returns:
            List of document IDs

        Raises:
            VectorStoreError: On store error
        """
        await self._ensure_initialized()

        if not documents:
            return []

        try:
            # Ensure all documents have embeddings
            for doc in documents:
                if doc.embedding is None:
                    raise VectorStoreError(
                        f"Document {doc.id} must have an embedding to be added to the store"
                    )

            # Extract components for batch add
            ids = [doc.id for doc in documents]
            embeddings = [doc.embedding for doc in documents]
            metadatas = [doc.metadata.to_dict() for doc in documents]
            contents = [doc.text for doc in documents]

            # Add batch to ChromaDB
            self.collection.add(
                ids=ids, embeddings=embeddings, metadatas=metadatas, documents=contents
            )

            logger.debug(
                f"Added {len(documents)} documents to ChromaDB collection '{self.collection_name}'"
            )
            return ids

        except Exception as e:
            raise VectorStoreError(f"Failed to add documents to ChromaDB: {e!s}")

    async def get_document(self, document_id: str) -> Optional[VectorDocument]:
        """
        Get a document by ID

        Args:
            document_id: Document ID

        Returns:
            Document if found, None otherwise

        Raises:
            VectorStoreError: On store error
        """
        await self._ensure_initialized()

        try:
            # Get from ChromaDB
            result = self.collection.get(
                ids=[document_id], include=["embeddings", "metadatas", "documents"]
            )

            # Check if document was found
            if not result["ids"]:
                return None

            # Create document from result
            metadata = DocumentMetadata.from_dict(result["metadatas"][0])

            return VectorDocument(
                id=result["ids"][0],
                text=result["documents"][0],
                embedding=result["embeddings"][0],
                metadata=metadata,
            )

        except Exception as e:
            raise VectorStoreError(f"Failed to get document from ChromaDB: {e!s}")

    async def update_document(self, document: VectorDocument) -> bool:
        """
        Update an existing document

        Args:
            document: Document with updated fields

        Returns:
            True if update succeeded, False if document not found

        Raises:
            VectorStoreError: On store error
        """
        await self._ensure_initialized()

        try:
            # Check if document exists
            existing = await self.get_document(document.id)
            if not existing:
                return False

            # Ensure document has an embedding
            if document.embedding is None:
                raise VectorStoreError("Document must have an embedding to be updated in the store")

            # Update in ChromaDB
            self.collection.update(
                ids=[document.id],
                embeddings=[document.embedding],
                metadatas=[document.metadata.to_dict()],
                documents=[document.text],
            )

            logger.debug(
                f"Updated document {document.id} in ChromaDB collection '{self.collection_name}'"
            )
            return True

        except Exception as e:
            raise VectorStoreError(f"Failed to update document in ChromaDB: {e!s}")

    async def delete_document(self, document_id: str) -> bool:
        """
        Delete a document by ID

        Args:
            document_id: Document ID

        Returns:
            True if deletion succeeded, False if document not found

        Raises:
            VectorStoreError: On store error
        """
        await self._ensure_initialized()

        try:
            # Check if document exists
            existing = await self.get_document(document_id)
            if not existing:
                return False

            # Delete from ChromaDB
            self.collection.delete(ids=[document_id])

            logger.debug(
                f"Deleted document {document_id} from ChromaDB collection '{self.collection_name}'"
            )
            return True

        except Exception as e:
            raise VectorStoreError(f"Failed to delete document from ChromaDB: {e!s}")

    async def search(
        self, query_vector: List[float], limit: int = 10, filters: Optional[Dict[str, Any]] = None
    ) -> List[QueryResult]:
        """
        Search for documents similar to query vector

        Args:
            query_vector: Query embedding vector
            limit: Maximum number of results
            filters: Optional metadata filters

        Returns:
            List of query results, sorted by relevance

        Raises:
            VectorStoreError: On store error
        """
        await self._ensure_initialized()

        try:
            # Prepare ChromaDB where clause from filters if provided
            where_clause = filters if filters else None

            # Query ChromaDB
            results = self.collection.query(
                query_embeddings=[query_vector],
                n_results=limit,
                where=where_clause,
                include=["embeddings", "metadatas", "documents", "distances"],
            )

            query_results = []

            # Convert results to QueryResult objects
            for i in range(len(results["ids"][0])):
                doc_id = results["ids"][0][i]
                text = results["documents"][0][i]
                embedding = results["embeddings"][0][i]
                metadata = DocumentMetadata.from_dict(results["metadatas"][0][i])
                distance = results["distances"][0][i]

                # Create document and query result
                document = VectorDocument(
                    id=doc_id, text=text, embedding=embedding, metadata=metadata
                )

                # Calculate score (1.0 - distance for cosine similarity)
                score = 1.0 - distance

                query_results.append(QueryResult(document=document, score=score, distance=distance))

            return query_results

        except Exception as e:
            raise VectorStoreError(f"Failed to search in ChromaDB: {e!s}")

    async def search_by_text(
        self,
        query_text: str,
        embedding_function: callable,
        limit: int = 10,
        filters: Optional[Dict[str, Any]] = None,
    ) -> List[QueryResult]:
        """
        Search for documents similar to query text

        Args:
            query_text: Query text
            embedding_function: Function to convert text to embedding
            limit: Maximum number of results
            filters: Optional metadata filters

        Returns:
            List of query results, sorted by relevance

        Raises:
            VectorStoreError: On store error
        """
        # Get embedding for query text
        try:
            query_embedding = await embedding_function(query_text)
        except Exception as e:
            raise VectorStoreError(f"Failed to generate embedding for query text: {e!s}")

        # Search with the embedding
        return await self.search(query_embedding, limit, filters)

    async def count(self, filters: Optional[Dict[str, Any]] = None) -> int:
        """
        Count documents in the store

        Args:
            filters: Optional metadata filters

        Returns:
            Document count

        Raises:
            VectorStoreError: On store error
        """
        await self._ensure_initialized()

        try:
            # Prepare ChromaDB where clause from filters if provided
            where_clause = filters if filters else None

            # Count documents in collection
            results = self.collection.count(where=where_clause)

            return results

        except Exception as e:
            raise VectorStoreError(f"Failed to count documents in ChromaDB: {e!s}")

    async def clear(self) -> bool:
        """
        Clear all documents from the store

        Returns:
            True if successful

        Raises:
            VectorStoreError: On store error
        """
        await self._ensure_initialized()

        try:
            # Delete the collection
            self.client.delete_collection(self.collection_name)

            # Recreate the collection
            self.collection = self.client.create_collection(
                name=self.collection_name, metadata={"hnsw:space": "cosine"}
            )

            logger.info(f"Cleared all documents from ChromaDB collection '{self.collection_name}'")
            return True

        except Exception as e:
            raise VectorStoreError(f"Failed to clear collection in ChromaDB: {e!s}")
