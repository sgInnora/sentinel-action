#!/usr/bin/env python3
"""
Knowledge-Enhanced AI Service
---------------------------

Enhances AI service with external knowledge retrieval capabilities.
"""

import asyncio
import concurrent.futures
import json
import logging
import os
import random
import tempfile
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, Dict, Generic, List, Optional, Tuple, TypeVar, Union

from src.infrastructure.ai_clients.core.base import (
    AIService,
    AIServiceError,
    AIServiceFactory,
    ErrorCategory,
    NetworkError,
    RateLimitError,
    ServiceError,
)
from src.knowledge.vector_db.knowledge_retriever import KnowledgeRetriever
from src.knowledge.vector_db.vector_db_service import VectorDatabaseService
from src.utils.search_api import SearchClient


# Type variables for generics
T = TypeVar("T")
R = TypeVar("R")

# Configure logging
logger = logging.getLogger(__name__)


class ExternalAPIError(Exception):
    """Base exception for external API errors"""

    def __init__(
        self, message: str, category: str = "unknown", retry_after: Optional[float] = None
    ):
        super().__init__(message)
        self.category = category
        self.retry_after = retry_after
        self.timestamp = time.time()

    @property
    def is_retriable(self) -> bool:
        """Whether this error type can be retried"""
        return self.category in ["rate_limit", "network", "service", "timeout"]


class ApiRequestHandler[T, R]:
    """
    Robust handler for external API requests with retry logic,
    circuit breaking, and comprehensive error handling
    """

    def __init__(
        self,
        api_name: str,
        max_retries: int = 3,
        initial_backoff: float = 1.0,
        max_backoff: float = 60.0,
        backoff_factor: float = 2.0,
        jitter: float = 0.1,
        circuit_breaker_threshold: int = 5,
        circuit_reset_timeout: int = 300,
    ):
        """
        Initialize the API request handler

        Args:
            api_name: Name of the API for logging
            max_retries: Maximum number of retry attempts
            initial_backoff: Initial backoff time in seconds
            max_backoff: Maximum backoff time in seconds
            backoff_factor: Multiplier for exponential backoff
            jitter: Jitter factor to add randomness to backoff
            circuit_breaker_threshold: Number of failures before opening circuit
            circuit_reset_timeout: Seconds before resetting circuit breaker
        """
        self.api_name = api_name
        self.max_retries = max_retries
        self.initial_backoff = initial_backoff
        self.max_backoff = max_backoff
        self.backoff_factor = backoff_factor
        self.jitter = jitter

        # Circuit breaker state
        self.circuit_breaker_threshold = circuit_breaker_threshold
        self.circuit_reset_timeout = circuit_reset_timeout
        self.failure_count = 0
        self.circuit_open = False
        self.circuit_open_time = 0

        # Statistics
        self.stats = {
            "total_requests": 0,
            "successful_requests": 0,
            "failed_requests": 0,
            "retried_requests": 0,
            "circuit_breaks": 0,
            "errors_by_category": {},
        }

    def execute(
        self,
        operation: Callable[[T], R],
        request_data: T,
        retry_only_retriable: bool = True,
        operation_name: Optional[str] = None,
    ) -> R:
        """
        Execute an API operation with retry logic and circuit breaking

        Args:
            operation: Function that performs the API request
            request_data: Data to pass to the operation
            retry_only_retriable: Only retry errors marked as retriable
            operation_name: Name of the operation for logging

        Returns:
            Operation result

        Raises:
            ExternalAPIError: If the operation fails after all retries
        """
        operation_name = operation_name or "request"

        # Check if circuit breaker is open
        if self._is_circuit_open():
            logger.warning(f"{self.api_name} circuit breaker is open, failing fast")
            raise ExternalAPIError(
                f"{self.api_name} circuit breaker is open, request rejected",
                category="circuit_open",
            )

        self.stats["total_requests"] += 1
        attempt = 0
        last_error = None

        while attempt <= self.max_retries:
            try:
                # Attempt the operation
                result = operation(request_data)

                # Success, update stats and reset failure count
                self.stats["successful_requests"] += 1
                self.failure_count = 0
                return result

            except Exception as e:
                # Convert to ExternalAPIError if needed
                error = self._categorize_error(e) if not isinstance(e, ExternalAPIError) else e
                last_error = error
                attempt += 1

                # Record failure statistics
                self._record_failure(error)

                # Check if we should retry
                if attempt > self.max_retries:
                    logger.warning(
                        f"{self.api_name} {operation_name} max retries ({self.max_retries}) exceeded"
                    )
                    break

                if (
                    retry_only_retriable
                    and hasattr(error, "is_retriable")
                    and not error.is_retriable
                ):
                    logger.warning(
                        f"{self.api_name} {operation_name} error not retriable: {error!s}"
                    )
                    break

                # Calculate backoff time
                backoff_time = self._calculate_backoff_time(attempt, error)

                # Log and sleep
                logger.info(
                    f"{self.api_name} {operation_name} retrying in {backoff_time:.2f}s (attempt {attempt}/{self.max_retries})"
                )
                self.stats["retried_requests"] += 1
                time.sleep(backoff_time)

        # If we get here, all retries failed
        if last_error is not None:
            # Check if circuit breaker should open
            self._check_circuit_breaker()
            raise last_error
        else:
            # This should not happen, but just in case
            generic_error = ExternalAPIError(
                f"{self.api_name} request failed after {self.max_retries} retries"
            )
            self._record_failure(generic_error)
            raise generic_error

    async def execute_async(
        self,
        operation: Callable[[T], Awaitable[R]],
        request_data: T,
        retry_only_retriable: bool = True,
        operation_name: Optional[str] = None,
    ) -> R:
        """
        Execute an async API operation with retry logic and circuit breaking

        Args:
            operation: Async function that performs the API request
            request_data: Data to pass to the operation
            retry_only_retriable: Only retry errors marked as retriable
            operation_name: Name of the operation for logging

        Returns:
            Operation result

        Raises:
            ExternalAPIError: If the operation fails after all retries
        """
        operation_name = operation_name or "async_request"

        # Check if circuit breaker is open
        if self._is_circuit_open():
            logger.warning(f"{self.api_name} circuit breaker is open, failing fast")
            raise ExternalAPIError(
                f"{self.api_name} circuit breaker is open, request rejected",
                category="circuit_open",
            )

        self.stats["total_requests"] += 1
        attempt = 0
        last_error = None

        while attempt <= self.max_retries:
            try:
                # Attempt the operation
                result = await operation(request_data)

                # Success, update stats and reset failure count
                self.stats["successful_requests"] += 1
                self.failure_count = 0
                return result

            except Exception as e:
                # Convert to ExternalAPIError if needed
                error = self._categorize_error(e) if not isinstance(e, ExternalAPIError) else e
                last_error = error
                attempt += 1

                # Record failure statistics
                self._record_failure(error)

                # Check if we should retry
                if attempt > self.max_retries:
                    logger.warning(
                        f"{self.api_name} {operation_name} max retries ({self.max_retries}) exceeded"
                    )
                    break

                if (
                    retry_only_retriable
                    and hasattr(error, "is_retriable")
                    and not error.is_retriable
                ):
                    logger.warning(
                        f"{self.api_name} {operation_name} error not retriable: {error!s}"
                    )
                    break

                # Calculate backoff time
                backoff_time = self._calculate_backoff_time(attempt, error)

                # Log and sleep
                logger.info(
                    f"{self.api_name} {operation_name} retrying in {backoff_time:.2f}s (attempt {attempt}/{self.max_retries})"
                )
                self.stats["retried_requests"] += 1
                await asyncio.sleep(backoff_time)

        # If we get here, all retries failed
        if last_error is not None:
            # Check if circuit breaker should open
            self._check_circuit_breaker()
            raise last_error
        else:
            # This should not happen, but just in case
            generic_error = ExternalAPIError(
                f"{self.api_name} request failed after {self.max_retries} retries"
            )
            self._record_failure(generic_error)
            raise generic_error

    def _categorize_error(self, exception: Exception) -> ExternalAPIError:
        """
        Categorize an exception into an ExternalAPIError

        Args:
            exception: The exception to categorize

        Returns:
            Categorized ExternalAPIError
        """
        error_str = str(exception).lower()
        error_type = type(exception).__name__

        # Check for rate limit errors
        if any(
            term in error_str for term in ["rate limit", "ratelimit", "too many requests", "429"]
        ):
            # Try to extract retry-after if available
            retry_after = None
            if hasattr(exception, "headers") and exception.headers.get("retry-after"):
                try:
                    retry_after = float(exception.headers.get("retry-after"))
                except (ValueError, TypeError):
                    pass
            return ExternalAPIError(
                f"Rate limit exceeded: {exception!s}",
                category="rate_limit",
                retry_after=retry_after,
            )

        # Check for network errors
        if any(
            term in error_str
            for term in ["connection", "timeout", "connect", "network", "socket", "dns"]
        ) or any(cls in error_type for cls in ["Timeout", "Connection", "Network"]):
            return ExternalAPIError(f"Network error: {exception!s}", category="network")

        # Check for service errors
        if any(
            term in error_str
            for term in ["service", "server", "unavailable", "maintenance", "5xx", "500", "503"]
        ):
            return ExternalAPIError(f"Service error: {exception!s}", category="service")

        # Check for authorization errors
        if any(
            term in error_str
            for term in ["auth", "unauthorized", "forbidden", "permission", "401", "403"]
        ):
            return ExternalAPIError(f"Authentication error: {exception!s}", category="auth")

        # Check for not found errors
        if any(term in error_str for term in ["not found", "404"]):
            return ExternalAPIError(f"Not found: {exception!s}", category="not_found")

        # Check for validation errors
        if any(term in error_str for term in ["invalid", "validation", "bad request", "400"]):
            return ExternalAPIError(f"Validation error: {exception!s}", category="validation")

        # Default to unknown
        return ExternalAPIError(f"Unknown error: {exception!s}", category="unknown")

    def _calculate_backoff_time(self, attempt: int, error: ExternalAPIError) -> float:
        """
        Calculate backoff time for retry

        Args:
            attempt: Current attempt number (1-based)
            error: The error that occurred

        Returns:
            Backoff time in seconds
        """
        # If we have a rate limit error with retry_after, use that
        if error.category == "rate_limit" and error.retry_after is not None:
            return error.retry_after

        # Calculate exponential backoff
        backoff_time = min(
            self.initial_backoff * (self.backoff_factor ** (attempt - 1)), self.max_backoff
        )

        # Add jitter
        if self.jitter > 0:
            backoff_time = backoff_time * (1 + random.uniform(-self.jitter, self.jitter))

        return backoff_time

    def _record_failure(self, error: ExternalAPIError) -> None:
        """
        Record a failure for statistics and circuit breaker

        Args:
            error: The error that occurred
        """
        self.stats["failed_requests"] += 1
        category = getattr(error, "category", "unknown")

        # Update category stats
        if category not in self.stats["errors_by_category"]:
            self.stats["errors_by_category"][category] = 0
        self.stats["errors_by_category"][category] += 1

        # Update circuit breaker failure count
        self.failure_count += 1

    def _check_circuit_breaker(self) -> None:
        """Check if circuit breaker should open"""
        if self.failure_count >= self.circuit_breaker_threshold:
            logger.warning(
                f"Opening circuit breaker for {self.api_name} after {self.failure_count} failures"
            )
            self.circuit_open = True
            self.circuit_open_time = time.time()
            self.stats["circuit_breaks"] += 1

    def _is_circuit_open(self) -> bool:
        """
        Check if circuit breaker is open

        Returns:
            True if circuit is open, False otherwise
        """
        if not self.circuit_open:
            return False

        # Check if it's time to reset circuit breaker
        current_time = time.time()
        if current_time - self.circuit_open_time > self.circuit_reset_timeout:
            logger.info(f"Resetting circuit breaker for {self.api_name}")
            self.circuit_open = False
            self.failure_count = 0
            return False

        return True

    def get_stats(self) -> Dict[str, Any]:
        """
        Get request statistics

        Returns:
            Dictionary with request statistics
        """
        # Calculate success rate
        total = self.stats["total_requests"]
        success_rate = (self.stats["successful_requests"] / total) * 100 if total > 0 else 0

        return {
            **self.stats,
            "success_rate": success_rate,
            "circuit_open": self.circuit_open,
            "circuit_open_time": self.circuit_open_time if self.circuit_open else None,
        }


class KnowledgeEnhancedService(AIService):
    """AI service enhanced with external knowledge retrieval"""

    def __init__(
        self,
        ai_service: Optional[AIService] = None,
        provider_name: Optional[str] = None,
        vector_db_service: Optional[VectorDatabaseService] = None,
        vector_db_path: Optional[str] = None,
        search_client: Optional[SearchClient] = None,
        knowledge_base_dir: Optional[str] = None,
        max_retries: int = 3,
        circuit_breaker_threshold: int = 5,
        default_knowledge_limit: int = 5,
        enable_web_search: bool = True,
        use_vector_db: bool = True,
        **kwargs: Any,
    ):
        """
        Initialize knowledge-enhanced AI service

        Args:
            ai_service: Existing AIService instance
            provider_name: AI provider name if ai_service not provided
            vector_db_service: Existing VectorDatabaseService instance
            vector_db_path: Path to vector database directory
            search_client: Existing SearchClient instance
            knowledge_base_dir: Directory for knowledge base files
            max_retries: Maximum number of retry attempts for external API calls
            circuit_breaker_threshold: Number of failures before opening circuit breaker
            default_knowledge_limit: Default number of knowledge entries to retrieve
            enable_web_search: Whether to enable web search
            use_vector_db: Whether to use vector database
            **kwargs: Additional parameters for AIService creation
        """
        # Setup AI service
        self.ai_service = ai_service or AIServiceFactory.create_service(provider_name, **kwargs)

        # Setup vector database
        if use_vector_db:
            self.vector_db = vector_db_service
            if not self.vector_db:
                vector_db_path = vector_db_path or os.path.join(os.getcwd(), "data/vector_db")
                try:
                    self.vector_db = VectorDatabaseService(persist_directory=vector_db_path)
                    logger.info(f"Vector database initialized at {vector_db_path}")
                except Exception as e:
                    logger.warning(
                        f"Failed to initialize vector database: {e}. Some features will be disabled."
                    )
                    self.vector_db = None

            # Setup knowledge retriever if vector database is available
            if self.vector_db:
                self.knowledge_retriever = KnowledgeRetriever(
                    vector_db=self.vector_db, default_limit=default_knowledge_limit
                )

                # Check if vector database is empty and seed if necessary
                self._check_and_seed_vector_db()
            else:
                self.knowledge_retriever = None
        else:
            self.vector_db = None
            self.knowledge_retriever = None

        # Setup web search client if enabled
        if enable_web_search:
            self.search_client = search_client or SearchClient(
                download_dir=knowledge_base_dir or os.path.join(os.getcwd(), "knowledge_base"),
                app_name="innora_sentinel",
            )

            # Knowledge base directory
            self.knowledge_base_dir = self.search_client.download_dir
            os.makedirs(self.knowledge_base_dir, exist_ok=True)
        else:
            self.search_client = None
            self.knowledge_base_dir = None

        # Track knowledge retrieval stats
        self.retrieval_stats = {
            "searches_performed": 0,
            "downloads_completed": 0,
            "knowledge_enhanced_queries": 0,
            "vector_db_queries": 0,
        }

        # Create API request handlers if search is enabled
        if self.search_client:
            self.search_api_handler = ApiRequestHandler(
                api_name="SearchAPI",
                max_retries=max_retries,
                circuit_breaker_threshold=circuit_breaker_threshold,
            )

            self.download_api_handler = ApiRequestHandler(
                api_name="DownloadAPI",
                max_retries=max_retries,
                circuit_breaker_threshold=circuit_breaker_threshold,
            )

        # Configuration
        self.default_knowledge_limit = default_knowledge_limit
        self.enable_web_search = enable_web_search
        self.use_vector_db = use_vector_db

        # Create thread pool for parallel operations
        self.thread_pool = concurrent.futures.ThreadPoolExecutor(max_workers=5)

        logger.info(
            f"Knowledge-Enhanced AI Service initialized with {self.ai_service.get_model_name()}"
        )
        logger.info(f"Vector database: {'Enabled' if self.vector_db else 'Disabled'}")
        logger.info(f"Web search: {'Enabled' if self.search_client else 'Disabled'}")

    def _check_and_seed_vector_db(self) -> None:
        """Check if vector database is empty and seed if necessary"""
        if not self.vector_db or not self.knowledge_retriever:
            return

        # Check if vector database is empty
        stats = self.vector_db.get_stats()
        total_entries = stats.get("total_entries", 0)

        if total_entries == 0:
            logger.info("Vector database is empty. Seeding with initial knowledge...")

            # Seed with initial knowledge
            seed_count = self.knowledge_retriever.populate_with_seeds()
            logger.info(f"Seeded vector database with {seed_count} knowledge entries")

    def generate_response(
        self,
        prompt: str,
        enhance_with_knowledge: bool = True,
        knowledge_query: Optional[str] = None,
        max_knowledge_results: int = None,
        knowledge_sources: Optional[List[str]] = None,
        **kwargs: Any,
    ) -> str:
        """
        Generate a response, optionally enhanced with external knowledge

        Args:
            prompt: The user prompt
            enhance_with_knowledge: Whether to enhance with knowledge retrieval
            knowledge_query: Custom query for knowledge retrieval (if None, extracted from prompt)
            max_knowledge_results: Maximum number of knowledge results to include
            knowledge_sources: Knowledge sources to use ("vector_db", "web_search", or both)
            **kwargs: Additional parameters for AI response generation

        Returns:
            Generated response
        """
        # Track if we performed knowledge enhancement
        did_enhance = False

        # Enhanced context with external knowledge if requested
        if enhance_with_knowledge:
            enhanced_prompt, did_enhance = self._enhance_prompt_with_knowledge(
                prompt,
                knowledge_query,
                max_knowledge_results or self.default_knowledge_limit,
                knowledge_sources,
            )

            if did_enhance:
                prompt = enhanced_prompt
                self.retrieval_stats["knowledge_enhanced_queries"] += 1

        # Generate response with the potentially enhanced prompt
        response = self.ai_service.generate_response(prompt, **kwargs)
        return response

    def _enhance_prompt_with_knowledge(
        self,
        prompt: str,
        knowledge_query: Optional[str] = None,
        max_results: int = None,
        knowledge_sources: Optional[List[str]] = None,
    ) -> Tuple[str, bool]:
        """
        Enhance a prompt with external knowledge

        Args:
            prompt: Original prompt
            knowledge_query: Custom search query
            max_results: Maximum number of search results
            knowledge_sources: Knowledge sources to use ("vector_db", "web_search", or both)

        Returns:
            Tuple of (enhanced prompt, success flag)
        """
        # Set defaults
        max_results = max_results or self.default_knowledge_limit

        # Define available knowledge sources
        available_sources = []
        if (
            self.vector_db
            and self.knowledge_retriever
            and (not knowledge_sources or "vector_db" in knowledge_sources)
        ):
            available_sources.append("vector_db")
        if self.search_client and (not knowledge_sources or "web_search" in knowledge_sources):
            available_sources.append("web_search")

        if not available_sources:
            logger.warning("No knowledge sources available or specified")
            return prompt, False

        # Extract search query if not provided
        if not knowledge_query:
            knowledge_query = self._extract_search_query(prompt)

        if not knowledge_query:
            logger.warning("Could not extract or determine search query")
            return prompt, False

        # Retrieve knowledge from available sources
        all_context = []
        success = False

        for source in available_sources:
            if source == "vector_db":
                # Retrieve from vector database
                try:
                    vector_results = self.knowledge_retriever.retrieve(
                        query=knowledge_query, limit=max_results
                    )

                    if vector_results:
                        context = self._format_vector_results_as_context(vector_results)
                        all_context.append(f"VECTOR DATABASE KNOWLEDGE:\n{context}")
                        self.retrieval_stats["vector_db_queries"] += 1
                        success = True
                except Exception as e:
                    logger.error(f"Vector database retrieval error: {e!s}")

            elif source == "web_search" and self.search_client:
                # Retrieve from web search
                try:
                    search_results = self.search_api_handler.execute(
                        operation=lambda q: self.search_client.search(
                            query=q, search_type="text", max_results=max_results
                        ),
                        request_data=knowledge_query,
                        operation_name="knowledge_search",
                    )

                    self.retrieval_stats["searches_performed"] += 1

                    if search_results:
                        context = self._format_search_results_as_context(search_results)
                        all_context.append(f"WEB SEARCH RESULTS:\n{context}")
                        success = True
                except Exception as e:
                    logger.error(f"Web search error: {e!s}")

        if not success:
            return prompt, False

        # Combine context from all sources
        combined_context = "\n\n".join(all_context)

        # Combine with original prompt
        enhanced_prompt = (
            f"I'll provide you with some relevant information to help answer the question.\n\n"
            f"{combined_context}\n\n"
            f"ORIGINAL QUESTION: {prompt}\n\n"
            f"Using the information provided above, please answer the original question. "
            f"If the information doesn't help, just answer based on your knowledge."
        )

        return enhanced_prompt, True

    def _extract_search_query(self, prompt: str) -> Optional[str]:
        """
        Extract a search query from the prompt

        Args:
            prompt: User prompt

        Returns:
            Extracted search query or None
        """
        # For simple extraction, use the prompt as is but clean it up
        # Remove question words and other common terms
        query = prompt.strip()

        # Remove question marks and other punctuation
        query = query.replace("?", "").replace("!", "").replace(".", "")

        # Remove common question starters
        starters = [
            "what is",
            "what are",
            "how to",
            "how do",
            "can you",
            "could you",
            "please",
            "tell me about",
            "explain",
            "describe",
            "find",
            "search for",
            "look up",
            "get information about",
        ]

        for starter in starters:
            if query.lower().startswith(starter):
                query = query[len(starter) :].strip()

        # Limit query length
        if len(query) > 100:
            query = query[:100]

        # If query is too short, return None
        if len(query) < 3:
            return None

        return query

    def _format_search_results_as_context(self, results: List[Dict[str, Any]]) -> str:
        """
        Format search results as context for the AI

        Args:
            results: Search results from DuckDuckGo

        Returns:
            Formatted context string
        """
        context_parts = []

        for i, result in enumerate(results, 1):
            title = result.get("title", "Untitled")
            body = result.get("body", "")
            url = result.get("url") or result.get("href", "")

            if title and body:
                context_parts.append(f"[{i}] {title}\n{body}\nSource: {url}\n")

        return "\n".join(context_parts)

    def _format_vector_results_as_context(self, results: List[Dict[str, Any]]) -> str:
        """
        Format vector database results as context for the AI

        Args:
            results: Knowledge entries from vector database

        Returns:
            Formatted context string
        """
        context_parts = []

        for i, result in enumerate(results, 1):
            content = result.get("content", "")
            source = result.get("source", "Knowledge Base")
            relevance = result.get("relevance_score", 0)
            category = result.get("category", "")

            if content:
                entry = f"[{i}] "
                if category:
                    entry += f"[{category}] "
                entry += f"{content}\n"
                entry += f"Source: {source}"
                if relevance:
                    entry += f" (Relevance: {relevance:.2f})"
                context_parts.append(entry)

        return "\n\n".join(context_parts)

    def search_and_retrieve(
        self, query: str, file_types: Optional[List[str]] = None, max_results: int = 5
    ) -> Dict[str, Any]:
        """
        Search for and download relevant files

        Args:
            query: Search query
            file_types: List of file extensions to download
            max_results: Maximum number of results

        Returns:
            Dictionary with search and download results
        """
        if not self.search_client:
            logger.warning("Web search is disabled")
            return {"error": "Web search is disabled", "search_results": [], "download_results": []}

        if file_types is None:
            file_types = ["pdf", "txt", "docx", "md"]

        # Define operation wrapper for search and download
        def perform_search_and_download(request_data: Any) -> Any:
            """Wrapper function for search and download operation"""
            q, types, limit, output_dir = request_data
            return self.search_client.search_and_download(
                query=q,
                search_type="text",
                file_types=types,
                max_downloads=limit,
                output_dir=output_dir,
            )

        try:
            # Use robust API handler for search and download
            results = self.download_api_handler.execute(
                operation=perform_search_and_download,
                request_data=(query, file_types, max_results, self.knowledge_base_dir),
                operation_name="search_and_download",
            )

            # Update stats
            self.retrieval_stats["searches_performed"] += 1
            self.retrieval_stats["downloads_completed"] += results["successful_downloads"]

            return results

        except ExternalAPIError as e:
            logger.error(f"File retrieval error: {e!s} (category: {e.category})")

            # Provide specific fallback behavior
            if e.category == "circuit_open":
                logger.warning("Download API circuit breaker open, returning empty results")

            # Return empty results structure on error
            return {
                "search_results": [],
                "download_results": [],
                "successful_downloads": 0,
                "error": str(e),
                "error_category": e.category,
            }

        except Exception as e:
            logger.error(f"Unexpected error in search_and_retrieve: {e!s}")
            return {
                "search_results": [],
                "download_results": [],
                "successful_downloads": 0,
                "error": str(e),
            }

    def search_apks(
        self, query: str, max_results: int = 3, download: bool = True
    ) -> Dict[str, Any]:
        """
        Search for APK files and optionally download them

        Args:
            query: Search query
            max_results: Maximum number of results
            download: Whether to download the APKs

        Returns:
            Dictionary with search and download results
        """
        if not self.search_client:
            logger.warning("Web search is disabled")
            return {"error": "Web search is disabled", "search_results": [], "download_results": []}

        # Add APK specific terms to the query
        enhanced_query = f"{query} APK Android app download"

        if download:
            # Define wrapper for search and download
            def perform_apk_download(request_data: Any) -> Any:
                """Wrapper for APK search and download"""
                q, limit, output_dir = request_data
                return self.search_client.search_and_download(
                    query=q,
                    search_type="text",
                    file_types=["apk", "xapk"],
                    max_downloads=limit,
                    output_dir=output_dir,
                )

            try:
                # Use robust API handler
                results = self.download_api_handler.execute(
                    operation=perform_apk_download,
                    request_data=(enhanced_query, max_results, self.knowledge_base_dir),
                    operation_name="apk_download",
                )

                # Update stats
                self.retrieval_stats["searches_performed"] += 1
                self.retrieval_stats["downloads_completed"] += results["successful_downloads"]

                return results

            except ExternalAPIError as e:
                logger.error(f"APK download error: {e!s} (category: {e.category})")
                return {
                    "search_results": [],
                    "download_results": [],
                    "successful_downloads": 0,
                    "error": str(e),
                    "error_category": e.category,
                }

            except Exception as e:
                logger.error(f"Unexpected error in APK search and download: {e!s}")
                return {
                    "search_results": [],
                    "download_results": [],
                    "successful_downloads": 0,
                    "error": str(e),
                }

        else:
            # Just search without downloading
            def perform_apk_search(request_data: Any) -> Any:
                """Wrapper for APK search"""
                q, limit = request_data
                return self.search_client.search(query=q, search_type="text", max_results=limit)

            try:
                # Use robust API handler
                search_results = self.search_api_handler.execute(
                    operation=perform_apk_search,
                    request_data=(enhanced_query, max_results),
                    operation_name="apk_search",
                )

                # Update stats
                self.retrieval_stats["searches_performed"] += 1

                return {"search_results": search_results, "download_results": []}

            except ExternalAPIError as e:
                logger.error(f"APK search error: {e!s} (category: {e.category})")
                return {
                    "search_results": [],
                    "download_results": [],
                    "error": str(e),
                    "error_category": e.category,
                }

            except Exception as e:
                logger.error(f"Unexpected error in APK search: {e!s}")
                return {"search_results": [], "download_results": [], "error": str(e)}

    def analyze_with_knowledge(
        self, content: str, context_query: str, **kwargs: Any
    ) -> Dict[str, Any]:
        """
        Analyze content with enhanced knowledge

        Args:
            content: Content to analyze
            context_query: Query to search for additional context
            **kwargs: Additional parameters for AI analysis

        Returns:
            Analysis results
        """
        # Get knowledge from vector database first if available
        vector_context = ""
        if self.vector_db and self.knowledge_retriever:
            try:
                vector_results = self.knowledge_retriever.retrieve(
                    query=context_query, limit=self.default_knowledge_limit
                )

                if vector_results:
                    vector_context = self._format_vector_results_as_context(vector_results)
                    self.retrieval_stats["vector_db_queries"] += 1
            except Exception as e:
                logger.error(f"Vector database retrieval error: {e!s}")

        # Get knowledge from web search if enabled
        web_context = ""
        if self.search_client:
            try:
                # Define search operation
                def perform_context_search(query_data: Any) -> Any:
                    """Wrapper for context search"""
                    query, limit = query_data
                    return self.search_client.search(
                        query=query, search_type="text", max_results=limit
                    )

                # Use robust API handler for context search
                search_results = self.search_api_handler.execute(
                    operation=perform_context_search,
                    request_data=(context_query, 3),
                    operation_name="context_search",
                )

                self.retrieval_stats["searches_performed"] += 1

                # Format context
                if search_results:
                    web_context = self._format_search_results_as_context(search_results)
            except Exception as e:
                logger.error(f"Web search error: {e!s}")

        # Combine contexts
        combined_context = ""
        if vector_context:
            combined_context += f"VECTOR DATABASE KNOWLEDGE:\n{vector_context}\n\n"
        if web_context:
            combined_context += f"WEB SEARCH RESULTS:\n{web_context}"

        # Create an enhanced prompt with context
        if combined_context:
            system_prompt = (
                "You are a security analysis expert. Use both the provided context "
                "and your knowledge to analyze the content thoroughly."
            )

            analysis_prompt = (
                f"CONTEXT INFORMATION:\n{combined_context}\n\n"
                f"CONTENT TO ANALYZE:\n{content}\n\n"
                f"Please analyze the content above with respect to security implications, "
                f"potential vulnerabilities, and best practices. Focus on identifying any "
                f"security risks and provide specific recommendations."
            )

            # Generate analysis with circuit breaker pattern for AI service too
            try:
                # Use the code analysis function if analyzing code
                if "language" in kwargs or "code" in kwargs:
                    code = content
                    language = kwargs.get("language", "unknown")

                    # Extract code if it's in a dictionary
                    if isinstance(content, dict) and "code" in content:
                        code = content["code"]
                        language = content.get("language", language)

                    # Use search results as system context but keep original code
                    analysis_result = self.ai_service.analyze_code(
                        code=code,
                        language=language,
                        system_prompt=f"Use this context for your analysis:\n{combined_context}",
                        **kwargs,
                    )

                    analysis_result["context_used"] = True
                    return analysis_result
                # For general content, use generate_response
                response = self.ai_service.generate_response(
                    prompt=analysis_prompt, system_prompt=system_prompt, **kwargs
                )

                return {"analysis": response, "context_used": True}
            except AIServiceError as e:
                logger.error(f"AI service error in analysis: {e!s}")
                return {"error": str(e), "analysis": "Analysis failed due to an AI service error."}
        else:
            # No context available, use regular analysis
            try:
                if "language" in kwargs or "code" in kwargs:
                    code = content
                    language = kwargs.get("language", "unknown")

                    if isinstance(content, dict) and "code" in content:
                        code = content["code"]
                        language = content.get("language", language)

                    analysis_result = self.ai_service.analyze_code(
                        code=code, language=language, **kwargs
                    )

                    analysis_result["context_used"] = False
                    return analysis_result
                response = self.ai_service.generate_response(
                    prompt=f"Please analyze this content for security issues:\n\n{content}",
                    system_prompt="You are a security analysis expert. Analyze the content thoroughly.",
                    **kwargs,
                )

                return {"analysis": response, "context_used": False}
            except Exception as e:
                logger.error(f"AI service error in analysis without context: {e!s}")
                return {"error": str(e), "analysis": "Analysis failed due to an error."}

    def analyze_binary(self, binary_info: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
        """
        Analyze binary data for security issues

        Args:
            binary_info: Information about the binary
            **kwargs: Additional parameters for AI analysis

        Returns:
            Analysis results as a dictionary
        """
        # Extract context query from binary info
        file_type = binary_info.get("file_type", "unknown")
        architecture = binary_info.get("architecture", "unknown")

        # Build context query
        context_query = f"binary analysis {file_type} {architecture} security"

        # Extract key sections for analysis
        sections_to_analyze = []

        # Add functions if available
        functions = binary_info.get("functions", [])
        if functions:
            func_str = "Functions:\n"
            for i, f in enumerate(functions[:10]):  # Limit to first 10
                name = f.get("name", f"function_{i}")
                addr = f.get("address", "unknown")
                size = f.get("size", "unknown")
                func_str += f"- {name} (address: {addr}, size: {size})\n"
            sections_to_analyze.append(func_str)

        # Add imports if available
        imports = binary_info.get("imports", [])
        if imports:
            imp_str = "Imports:\n"
            for i, imp in enumerate(imports[:20]):  # Limit to first 20
                if isinstance(imp, dict):
                    name = imp.get("name", f"import_{i}")
                    lib = imp.get("library", "unknown")
                    imp_str += f"- {name} from {lib}\n"
                else:
                    imp_str += f"- {imp}\n"
            sections_to_analyze.append(imp_str)

        # Add strings if available
        strings = binary_info.get("strings", [])
        if strings:
            str_str = "Interesting strings:\n"
            interesting_count = 0
            for s in strings:
                if isinstance(s, str) and len(s) > 5 and not s.isdigit():
                    str_str += f"- {s}\n"
                    interesting_count += 1
                    if interesting_count >= 20:  # Limit to 20 interesting strings
                        break
            if interesting_count > 0:
                sections_to_analyze.append(str_str)

        # Add headers or metadata if available
        headers = binary_info.get("headers", {})
        if headers:
            header_str = "Headers/Metadata:\n"
            for key, value in headers.items():
                header_str += f"- {key}: {value}\n"
            sections_to_analyze.append(header_str)

        # Combine sections
        binary_content = "\n\n".join(sections_to_analyze)

        # Fall back to simple representation if too little info
        if not binary_content:
            binary_content = json.dumps(binary_info, indent=2)

        # Enhance analysis with knowledge
        return self.analyze_with_knowledge(
            content=binary_content, context_query=context_query, **kwargs
        )

    def generate_verification_code(self, issue_info: Dict[str, Any], **kwargs: Any) -> str:
        """
        Generate verification code for a security issue

        Args:
            issue_info: Information about the security issue
            **kwargs: Additional parameters for generation

        Returns:
            Generated verification code
        """
        # Build context query based on issue type
        issue_type = issue_info.get("type", "vulnerability")
        language = issue_info.get("language", "")
        cve_id = issue_info.get("cve_id", "")

        context_query = f"{issue_type} verification code {language}"
        if cve_id:
            context_query += f" {cve_id}"

        # Create system prompt
        system_prompt = (
            "You are a security expert specialized in creating proof-of-concept code "
            "to verify vulnerabilities. Create a verification script that checks for "
            "the presence of the vulnerability without exploiting it in a harmful way."
        )

        # Create user prompt
        user_prompt = (
            f"I need a verification script for the following security issue:\n\n"
            f"{json.dumps(issue_info, indent=2)}\n\n"
            f"Please provide a verification script that safely checks for this vulnerability "
            f"without causing any harm. The code should demonstrate the issue exists "
            f"but not exploit it in a way that could damage systems."
        )

        # Get knowledge enhancement
        if self.vector_db and self.knowledge_retriever:
            try:
                # Retrieve relevant knowledge
                vector_results = self.knowledge_retriever.retrieve(query=context_query, limit=3)

                if vector_results:
                    # Format as context
                    context = self._format_vector_results_as_context(vector_results)

                    # Add to system prompt
                    system_prompt += f"\n\nReference information:\n{context}"

                    self.retrieval_stats["vector_db_queries"] += 1
            except Exception as e:
                logger.error(f"Vector database retrieval error: {e!s}")

        # Generate verification code
        code = self.ai_service.generate_response(
            prompt=user_prompt, system_prompt=system_prompt, **kwargs
        )

        return code

    def generate_security_report(self, analysis_results: Dict[str, Any], **kwargs: Any) -> str:
        """
        Generate a security report from analysis results

        Args:
            analysis_results: Results of security analysis
            **kwargs: Additional parameters including format, detail_level, etc.

        Returns:
            Generated security report in specified format
        """
        # Extract parameters
        format_type = kwargs.get("format", "markdown")
        detail_level = kwargs.get("detail_level", "standard")
        include_mitigations = kwargs.get("include_mitigations", True)

        # Create system prompt
        system_prompt = (
            f"You are a security analyst preparing a {detail_level} security report in {format_type} format. "
            f"Focus on clarity, accuracy, and actionable recommendations. "
            f"{'Include detailed mitigation steps for each finding.' if include_mitigations else ''}"
        )

        # Create user prompt
        user_prompt = (
            f"Generate a comprehensive security report based on the following analysis results:\n\n"
            f"{json.dumps(analysis_results, indent=2)}\n\n"
            f"The report should include:\n"
            f"1. Executive summary\n"
            f"2. Overview of the analysis\n"
            f"3. Key findings and vulnerabilities\n"
            f"{'4. Detailed mitigation recommendations\n' if include_mitigations else ''}"
            f"{'5. Technical details of each finding\n' if detail_level == 'detailed' else ''}"
            f"6. Risk assessment and severity ratings\n"
            f"7. Conclusion and next steps\n\n"
            f"Please format the report in {format_type}."
        )

        # Get knowledge enhancement for common vulnerabilities
        vulnerabilities = []

        # Extract vulnerabilities from findings
        if "findings" in analysis_results:
            vulnerabilities = analysis_results["findings"]
        elif "vulnerabilities" in analysis_results:
            vulnerabilities = analysis_results["vulnerabilities"]

        # Build context query based on vulnerabilities
        if vulnerabilities and self.vector_db and self.knowledge_retriever:
            vuln_types = []
            for vuln in vulnerabilities:
                if isinstance(vuln, dict):
                    vuln_type = vuln.get("type") or vuln.get("name") or vuln.get("title")
                    if vuln_type:
                        vuln_types.append(vuln_type)

            if vuln_types:
                context_query = f"security vulnerability {' '.join(vuln_types[:3])} mitigation"

                try:
                    # Retrieve relevant knowledge
                    vector_results = self.knowledge_retriever.retrieve(query=context_query, limit=5)

                    if vector_results:
                        # Format as context
                        context = self._format_vector_results_as_context(vector_results)

                        # Add to system prompt
                        system_prompt += (
                            f"\n\nReference information for these vulnerability types:\n{context}"
                        )

                        self.retrieval_stats["vector_db_queries"] += 1
                except Exception as e:
                    logger.error(f"Vector database retrieval error: {e!s}")

        # Generate report
        report = self.ai_service.generate_response(
            prompt=user_prompt, system_prompt=system_prompt, **kwargs
        )

        return report

    def get_model_name(self) -> str:
        """
        Get the name of the currently used model

        Returns:
            Model name
        """
        return self.ai_service.get_model_name()

    def get_stats(self) -> Dict[str, Any]:
        """
        Get comprehensive statistics about the knowledge service

        Returns:
            Dictionary with retrieval statistics and API health metrics
        """
        stats = {
            # Basic retrieval stats
            **self.retrieval_stats,
            # Status of components
            "components": {
                "ai_service": self.ai_service.__class__.__name__,
                "model": self.get_model_name(),
                "vector_db": "Available" if self.vector_db else "Unavailable",
                "web_search": "Available" if self.search_client else "Unavailable",
            },
        }

        # Add web search API stats if available
        if hasattr(self, "search_api_handler") and self.search_api_handler:
            search_api_stats = self.search_api_handler.get_stats()
            download_api_stats = self.download_api_handler.get_stats()

            # Overall API success rates
            total_api_requests = (
                search_api_stats["total_requests"] + download_api_stats["total_requests"]
            )
            total_api_success = (
                search_api_stats["successful_requests"] + download_api_stats["successful_requests"]
            )
            overall_success_rate = (
                (total_api_success / total_api_requests) * 100 if total_api_requests > 0 else 0
            )

            # Merge all errors by category
            errors_by_category = {}
            for category, count in search_api_stats["errors_by_category"].items():
                errors_by_category[category] = errors_by_category.get(category, 0) + count

            for category, count in download_api_stats["errors_by_category"].items():
                errors_by_category[category] = errors_by_category.get(category, 0) + count

            # Add API health metrics
            stats["api_health"] = {
                "total_requests": total_api_requests,
                "successful_requests": total_api_success,
                "failed_requests": total_api_requests - total_api_success,
                "overall_success_rate": overall_success_rate,
                "errors_by_category": errors_by_category,
                "circuit_breakers_open": [
                    "search" if search_api_stats["circuit_open"] else None,
                    "download" if download_api_stats["circuit_open"] else None,
                ],
                "search_api": {
                    "success_rate": search_api_stats["success_rate"],
                    "retried_requests": search_api_stats["retried_requests"],
                    "circuit_breaks": search_api_stats["circuit_breaks"],
                    "circuit_open": search_api_stats["circuit_open"],
                },
                "download_api": {
                    "success_rate": download_api_stats["success_rate"],
                    "retried_requests": download_api_stats["retried_requests"],
                    "circuit_breaks": download_api_stats["circuit_breaks"],
                    "circuit_open": download_api_stats["circuit_open"],
                },
            }

        # Add vector database stats if available
        if self.vector_db:
            try:
                vector_stats = self.vector_db.get_stats()
                stats["vector_db"] = {
                    "total_entries": vector_stats.get("total_entries", 0),
                    "collections": {
                        name: count
                        for name, count in [
                            (name, coll.get("count", 0))
                            for name, coll in vector_stats.get("collections", {}).items()
                        ]
                    },
                    "embedding_model": vector_stats.get("embedding_model", ""),
                }
            except Exception as e:
                logger.error(f"Failed to get vector database stats: {e}")
                stats["vector_db"] = {"error": str(e)}

        return stats
