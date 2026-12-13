"""
System Integration Module for Knowledge Graph Inference Engine.

This module provides integration capabilities with external systems including:
- Neo4j Graph Database
- Vector Storage Systems
- AI Model APIs
- Unified Analysis Engine

It offers optimized interfaces, connection management, and data transformation
utilities to seamlessly connect the inference engine with these external systems.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import sys
import threading
import time
import traceback
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum, auto
from functools import lru_cache, wraps
from pathlib import Path
from typing import Any, Dict, Generic, List, Optional, Set, Tuple, TypeVar, Union


# Import system modules — use relative imports with fallback
try:
    from .integration_module import KnowledgeGraphInferenceSystem
except ImportError:
    KnowledgeGraphInferenceSystem = None

try:
    from ..neo4j_connection_manager import Neo4jConnectionManager, QueryResult, TransactionManager
except ImportError:
    Neo4jConnectionManager = None
    QueryResult = None
    TransactionManager = None

try:
    from .performance_optimization import PerformanceOptimizationModule, QueryOptimizationManager
except ImportError:
    try:
        from ..performance_optimization import (
            PerformanceOptimizationModule,
            QueryOptimizationManager,
        )
    except ImportError:
        PerformanceOptimizationModule = None
        QueryOptimizationManager = None

try:
    from .relation_inference_enhancement import RelationInferenceEnhancement
except ImportError:
    RelationInferenceEnhancement = None

# Import inference engine components
try:
    from .rule_engine import Rule, RuleContext, RuleEngine, RuleResult
except ImportError:
    Rule = RuleContext = RuleEngine = RuleResult = None

try:
    from .rule_engine_enhancement import EnhancedRule, EnhancedRuleEngine, RulePerformanceTracker
except ImportError:
    EnhancedRule = EnhancedRuleEngine = RulePerformanceTracker = None

try:
    from .rule_engine_enhancement_extension import RuleReasoningEnhancement
except ImportError:
    RuleReasoningEnhancement = None

try:
    from ..vector_storage import EmbeddingUtility, VectorStorageManager
except ImportError:
    EmbeddingUtility = VectorStorageManager = None


# Type aliases for clarity
NodeId = str
RelationId = str
PropertyDict = Dict[str, Any]
QueryParams = Dict[str, Any]
T = TypeVar("T")

# Set up logging
logger = logging.getLogger(__name__)


class IntegrationType(Enum):
    """Types of system integrations supported."""

    NEO4J = auto()
    VECTOR_STORAGE = auto()
    AI_MODEL = auto()
    ANALYSIS_ENGINE = auto()
    API_SERVICE = auto()


class ModelType(Enum):
    """Types of AI models that can be integrated."""

    LLM = auto()
    EMBEDDING = auto()
    CLASSIFICATION = auto()
    ENTITY_EXTRACTION = auto()
    RELATION_EXTRACTION = auto()
    CUSTOM = auto()


@dataclass
class IntegrationConfig:
    """Configuration for system integration components."""

    integration_type: IntegrationType
    connection_params: Dict[str, Any] = field(default_factory=dict)
    retry_attempts: int = 3
    timeout_seconds: int = 30
    batch_size: int = 100
    cache_enabled: bool = True
    cache_ttl_seconds: int = 3600
    connection_pool_size: int = 10
    connection_timeout: int = 5


class IntegrationMetrics:
    """Tracks metrics for system integration performance."""

    def __init__(self) -> None:
        self.request_count = 0
        self.success_count = 0
        self.failure_count = 0
        self.retry_count = 0
        self.total_latency = 0.0
        self.max_latency = 0.0
        self.request_timestamps: List[float] = []
        self.operation_counters: Dict[str, int] = {}
        self.lock = threading.RLock()

    def record_request(
        self, operation: str, success: bool, latency: float, retries: int = 0
    ) -> None:
        """Record metrics for a request."""
        with self.lock:
            self.request_count += 1
            self.request_timestamps.append(time.time())

            if success:
                self.success_count += 1
            else:
                self.failure_count += 1

            self.retry_count += retries
            self.total_latency += latency
            self.max_latency = max(self.max_latency, latency)

            # Update operation counter
            self.operation_counters[operation] = self.operation_counters.get(operation, 0) + 1

    def get_request_rate(self, window_seconds: int = 60) -> float:
        """Calculate request rate over the specified time window."""
        with self.lock:
            now = time.time()
            # Filter timestamps within the window
            recent_timestamps = [ts for ts in self.request_timestamps if now - ts <= window_seconds]
            # Update the list to prevent unlimited growth
            self.request_timestamps = recent_timestamps
            # Calculate rate
            return len(recent_timestamps) / window_seconds if window_seconds > 0 else 0

    def get_avg_latency(self) -> float:
        """Calculate average latency."""
        with self.lock:
            return self.total_latency / self.request_count if self.request_count > 0 else 0

    def get_success_rate(self) -> float:
        """Calculate success rate."""
        with self.lock:
            return self.success_count / self.request_count if self.request_count > 0 else 0

    def get_metrics_summary(self) -> Dict[str, Any]:
        """Get a summary of all metrics."""
        with self.lock:
            return {
                "request_count": self.request_count,
                "success_count": self.success_count,
                "failure_count": self.failure_count,
                "retry_count": self.retry_count,
                "avg_latency": self.get_avg_latency(),
                "max_latency": self.max_latency,
                "success_rate": self.get_success_rate(),
                "request_rate_per_minute": self.get_request_rate(60),
                "operation_distribution": self.operation_counters.copy(),
            }


def retry_operation(
    max_attempts: int = 3, initial_backoff: float = 0.5, backoff_factor: float = 2
) -> Any:
    """Decorator for retrying operations with exponential backoff."""

    def decorator(func: Any) -> Any:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            metrics = None
            if (
                args
                and hasattr(args[0], "metrics")
                and isinstance(args[0].metrics, IntegrationMetrics)
            ):
                metrics = args[0].metrics

            attempt = 0
            last_exception = None
            operation_name = func.__name__

            while attempt < max_attempts:
                start_time = time.time()
                success = False

                try:
                    result = func(*args, **kwargs)
                    success = True
                    latency = time.time() - start_time

                    if metrics:
                        metrics.record_request(operation_name, True, latency, attempt)

                    return result

                except Exception as e:
                    last_exception = e
                    latency = time.time() - start_time

                    # Log the exception
                    logger.warning(
                        f"Operation {operation_name} failed (attempt {attempt + 1}/{max_attempts}): {e!s}"
                    )

                    # Calculate backoff time
                    backoff_time = initial_backoff * (backoff_factor**attempt)

                    # Wait before retrying
                    time.sleep(backoff_time)

                    attempt += 1

            # If we get here, all attempts failed
            if metrics:
                metrics.record_request(operation_name, False, time.time() - start_time, attempt)

            logger.error(
                f"Operation {operation_name} failed after {max_attempts} attempts. Last error: {last_exception!s}"
            )
            raise last_exception

        return wrapper

    return decorator


class Neo4jIntegration:
    """Enhanced Neo4j integration with advanced features."""

    def __init__(self, config: IntegrationConfig) -> None:
        """Initialize Neo4j integration with configuration."""
        self.config = config
        self.connection_manager = Neo4jConnectionManager(
            uri=config.connection_params.get("uri", "bolt://localhost:7687"),
            username=config.connection_params.get("username", "neo4j"),
            password=config.connection_params.get("password", "password"),
            max_connection_pool_size=config.connection_pool_size,
            connection_timeout=config.connection_timeout,
        )
        self.metrics = IntegrationMetrics()
        self._query_cache: Dict[str, Tuple[float, Any]] = {}
        self.cache_lock = threading.RLock()

    @retry_operation()
    def execute_query(
        self,
        query: str,
        params: Optional[Dict[str, Any]] = None,
        read_only: bool = True,
        cache: bool = None,
    ) -> QueryResult:
        """Execute a Cypher query with caching support."""
        # Determine if caching should be used
        use_cache = self.config.cache_enabled if cache is None else cache

        if use_cache and read_only:
            # Generate cache key from query and parameters
            cache_key = self._generate_cache_key(query, params)

            # Check cache
            with self.cache_lock:
                if cache_key in self._query_cache:
                    timestamp, result = self._query_cache[cache_key]
                    # Check if cache entry is still valid
                    if time.time() - timestamp <= self.config.cache_ttl_seconds:
                        logger.debug(f"Cache hit for query: {query[:100]}...")
                        return result

        # Execute query
        result = self.connection_manager.execute_query(query, params, read_only)

        # Cache result if needed
        if use_cache and read_only:
            with self.cache_lock:
                self._query_cache[self._generate_cache_key(query, params)] = (time.time(), result)

        return result

    def _generate_cache_key(self, query: str, params: Optional[Dict[str, Any]]) -> str:
        """Generate a unique cache key for a query and its parameters."""
        params_str = json.dumps(params, sort_keys=True) if params else ""
        return hashlib.md5(f"{query}:{params_str}".encode()).hexdigest()  # nosec B324

    @retry_operation()
    def batch_operation(self, operations: List[Tuple[str, Dict[str, Any]]]) -> List[QueryResult]:
        """Execute a batch of operations in a single transaction."""
        tx = self.connection_manager.begin_transaction()
        results = []

        try:
            for query, params in operations:
                result = tx.run(query, params)
                results.append(QueryResult(result.data(), result.summary()))

            tx.commit()
            return results

        except Exception as e:
            tx.rollback()
            logger.error(f"Batch operation failed: {e!s}")
            raise

    def optimize_query(self, query: str, params: Optional[Dict[str, Any]] = None) -> str:
        """Optimize a Cypher query based on execution plan analysis."""
        # Get execution plan
        plan_query = f"EXPLAIN {query}"
        plan_result = self.connection_manager.execute_query(plan_query, params, read_only=True)

        # Basic query optimization logic (placeholder for more sophisticated implementations)
        optimized_query = query

        # Check for missing indexes in the plan
        if "Scan" in str(plan_result) and "NodeIndexScan" not in str(plan_result):
            logger.warning(f"Query may benefit from an index: {query}")

        # Check for cartesian products
        if "CartesianProduct" in str(plan_result):
            logger.warning(
                f"Query contains cartesian product which may impact performance: {query}"
            )

        return optimized_query

    def clear_cache(self) -> None:
        """Clear the query cache."""
        with self.cache_lock:
            self._query_cache.clear()

    def warmup_cache(self, common_queries: List[Tuple[str, Dict[str, Any]]]) -> None:
        """Pre-populate cache with common queries."""
        for query, params in common_queries:
            try:
                self.execute_query(query, params, read_only=True, cache=True)
            except Exception as e:
                logger.warning(f"Failed to cache query {query[:100]}...: {e!s}")


class VectorStorageIntegration:
    """Enhanced vector storage integration with advanced features."""

    def __init__(self, config: IntegrationConfig) -> None:
        """Initialize vector storage integration with configuration."""
        self.config = config
        self.vector_storage = VectorStorageManager(
            collection_name=config.connection_params.get("collection_name", "knowledge_graph"),
            embedding_dimension=config.connection_params.get("embedding_dimension", 1536),
            persistence_path=config.connection_params.get("persistence_path", "./vector_db"),
        )
        self.embedding_utility = EmbeddingUtility(
            model_name=config.connection_params.get("embedding_model", "text-embedding-ada-002")
        )
        self.metrics = IntegrationMetrics()
        self._search_cache: Dict[str, Tuple[float, Any]] = {}
        self.cache_lock = threading.RLock()

    @retry_operation()
    def add_vectors(
        self, texts: List[str], metadata: List[Dict[str, Any]], ids: Optional[List[str]] = None
    ) -> bool:
        """Add vectors to the vector storage."""
        try:
            # Generate embeddings
            embeddings = self.embedding_utility.get_embeddings(texts)

            # Add to vector storage
            self.vector_storage.add_vectors(
                texts=texts, embeddings=embeddings, metadata=metadata, ids=ids
            )
            return True
        except Exception as e:
            logger.error(f"Failed to add vectors: {e!s}")
            raise

    @retry_operation()
    def search_similar(
        self,
        query: str,
        top_k: int = 5,
        filter_metadata: Optional[Dict[str, Any]] = None,
        cache: bool = None,
    ) -> List[Dict[str, Any]]:
        """Search for similar items in vector storage with caching support."""
        # Determine if caching should be used
        use_cache = self.config.cache_enabled if cache is None else cache

        if use_cache:
            # Generate cache key from query and parameters
            filter_str = json.dumps(filter_metadata, sort_keys=True) if filter_metadata else ""
            cache_key = hashlib.md5(f"{query}:{top_k}:{filter_str}".encode()).hexdigest()  # nosec B324

            # Check cache
            with self.cache_lock:
                if cache_key in self._search_cache:
                    timestamp, result = self._search_cache[cache_key]
                    # Check if cache entry is still valid
                    if time.time() - timestamp <= self.config.cache_ttl_seconds:
                        logger.debug(f"Cache hit for vector search: {query}")
                        return result

        # Generate embedding for query
        query_embedding = self.embedding_utility.get_embeddings([query])[0]

        # Perform search
        results = self.vector_storage.search_by_vector(
            query_embedding=query_embedding, top_k=top_k, filter_metadata=filter_metadata
        )

        # Cache result if needed
        if use_cache:
            with self.cache_lock:
                self._search_cache[cache_key] = (time.time(), results)

        return results

    @retry_operation()
    def hybrid_search(
        self, query: str, top_k: int = 5, filter_metadata: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """Perform hybrid search combining vector similarity and keyword matching."""
        # Perform vector search
        vector_results = self.search_similar(
            query, top_k=top_k * 2, filter_metadata=filter_metadata
        )

        # Extract content for keyword matching
        contents = [result["content"] for result in vector_results]

        # Perform basic keyword matching (simplified for illustration)
        query_terms = set(query.lower().split())
        keyword_scores = []

        for i, content in enumerate(contents):
            content_terms = set(content.lower().split())
            # Calculate Jaccard similarity between query terms and content terms
            intersection = len(query_terms.intersection(content_terms))
            union = len(query_terms.union(content_terms))
            score = intersection / union if union > 0 else 0
            keyword_scores.append((i, score))

        # Sort by keyword score
        keyword_scores.sort(key=lambda x: x[1], reverse=True)

        # Calculate combined scores (50% vector similarity, 50% keyword match)
        combined_results = []
        for i, result in enumerate(vector_results):
            vector_score = result["score"]
            # Find keyword score for this result
            keyword_score = 0
            for idx, score in keyword_scores:
                if idx == i:
                    keyword_score = score
                    break

            # Combined score (equal weighting for simplicity)
            combined_score = 0.5 * vector_score + 0.5 * keyword_score

            # Create combined result
            combined_result = result.copy()
            combined_result["original_score"] = vector_score
            combined_result["keyword_score"] = keyword_score
            combined_result["score"] = combined_score
            combined_results.append(combined_result)

        # Sort by combined score and return top_k
        combined_results.sort(key=lambda x: x["score"], reverse=True)
        return combined_results[:top_k]

    def clear_cache(self) -> None:
        """Clear the search cache."""
        with self.cache_lock:
            self._search_cache.clear()

    @retry_operation()
    def delete_vectors(self, ids: List[str]) -> bool:
        """Delete vectors from storage by IDs."""
        try:
            self.vector_storage.delete_vectors(ids)
            return True
        except Exception as e:
            logger.error(f"Failed to delete vectors: {e!s}")
            raise

    @retry_operation()
    def update_vectors(
        self, texts: List[str], metadata: List[Dict[str, Any]], ids: List[str]
    ) -> bool:
        """Update existing vectors with new text and metadata."""
        try:
            # Delete existing vectors
            self.delete_vectors(ids)

            # Add new vectors with the same IDs
            self.add_vectors(texts, metadata, ids)

            return True
        except Exception as e:
            logger.error(f"Failed to update vectors: {e!s}")
            raise


class AIModelIntegration:
    """Integration with AI models for knowledge extraction and reasoning."""

    def __init__(self, config: IntegrationConfig) -> None:
        """Initialize AI model integration with configuration."""
        self.config = config
        self.model_type = config.connection_params.get("model_type", ModelType.LLM)
        self.model_provider = config.connection_params.get("model_provider", "openai")
        self.model_name = config.connection_params.get("model_name", "gpt-4")
        self.api_key = config.connection_params.get("api_key", "")
        self.max_tokens = config.connection_params.get("max_tokens", 1000)
        self.temperature = config.connection_params.get("temperature", 0.0)

        # Load the appropriate client based on provider
        self._initialize_client()

        # Set up metrics
        self.metrics = IntegrationMetrics()

        # Set up result cache
        self._result_cache: Dict[str, Tuple[float, Any]] = {}
        self.cache_lock = threading.RLock()

    def _initialize_client(self) -> None:
        """Initialize the appropriate client based on the provider."""
        if self.model_provider == "openai":
            try:
                import openai

                openai.api_key = self.api_key
                self.client = openai
            except ImportError:
                logger.error("OpenAI package not found. Please install it with: pip install openai")
                raise
        elif self.model_provider == "anthropic":
            try:
                import anthropic

                self.client = anthropic.Anthropic(api_key=self.api_key)
            except ImportError:
                logger.error(
                    "Anthropic package not found. Please install it with: pip install anthropic"
                )
                raise
        elif self.model_provider == "huggingface":
            try:
                from huggingface_hub import InferenceClient

                self.client = InferenceClient(token=self.api_key)
            except ImportError:
                logger.error(
                    "Hugging Face package not found. Please install it with: pip install huggingface_hub"
                )
                raise
        else:
            raise ValueError(f"Unsupported model provider: {self.model_provider}")

    @retry_operation()
    def generate_text(
        self, prompt: str, system_prompt: Optional[str] = None, cache: bool = None
    ) -> str:
        """Generate text using the LLM."""
        # Determine if caching should be used
        use_cache = self.config.cache_enabled if cache is None else cache

        if use_cache:
            # Generate cache key
            system_prompt_str = system_prompt or ""
            cache_key = hashlib.md5(
                f"{prompt}:{system_prompt_str}:{self.model_name}:{self.temperature}".encode()
            ).hexdigest()  # nosec B324

            # Check cache
            with self.cache_lock:
                if cache_key in self._result_cache:
                    timestamp, result = self._result_cache[cache_key]
                    # Check if cache entry is still valid
                    if time.time() - timestamp <= self.config.cache_ttl_seconds:
                        logger.debug(f"Cache hit for LLM prompt: {prompt[:50]}...")
                        return result

        # Generate response based on provider
        if self.model_provider == "openai":
            messages = []
            if system_prompt:
                messages.append({"role": "system", "content": system_prompt})
            messages.append({"role": "user", "content": prompt})

            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=messages,
                max_tokens=self.max_tokens,
                temperature=self.temperature,
            )
            result = response.choices[0].message.content

        elif self.model_provider == "anthropic":
            message = self.client.messages.create(
                model=self.model_name,
                max_tokens=self.max_tokens,
                temperature=self.temperature,
                system=system_prompt,
                messages=[{"role": "user", "content": prompt}],
            )
            result = message.content[0].text

        elif self.model_provider == "huggingface":
            if system_prompt:
                full_prompt = f"{system_prompt}\n\n{prompt}"
            else:
                full_prompt = prompt

            result = self.client.text_generation(
                prompt=full_prompt,
                model=self.model_name,
                max_new_tokens=self.max_tokens,
                temperature=self.temperature,
            )

        # Cache result if needed
        if use_cache:
            with self.cache_lock:
                self._result_cache[cache_key] = (time.time(), result)

        return result

    @retry_operation()
    def extract_entities(self, text: str) -> List[Dict[str, Any]]:
        """Extract entities from text using the AI model."""
        system_prompt = """
        You are an entity extraction assistant. Extract entities from the provided text.
        Return your response in JSON format with the following structure:
        {
            "entities": [
                {
                    "entity": "entity name",
                    "type": "entity type",
                    "confidence": confidence score between 0 and 1
                }
            ]
        }
        """

        prompt = f"Extract entities from the following text:\n\n{text}"

        try:
            response = self.generate_text(prompt, system_prompt)
            result = json.loads(response)
            return result["entities"]
        except (json.JSONDecodeError, KeyError) as e:
            logger.error(f"Failed to parse entity extraction result: {e!s}")
            return []

    @retry_operation()
    def extract_relations(self, text: str) -> List[Dict[str, Any]]:
        """Extract relations between entities from text using the AI model."""
        system_prompt = """
        You are a relation extraction assistant. Extract relations between entities from the provided text.
        Return your response in JSON format with the following structure:
        {
            "relations": [
                {
                    "source": "source entity",
                    "target": "target entity",
                    "relation": "relation type",
                    "confidence": confidence score between 0 and 1
                }
            ]
        }
        """

        prompt = f"Extract relations between entities from the following text:\n\n{text}"

        try:
            response = self.generate_text(prompt, system_prompt)
            result = json.loads(response)
            return result["relations"]
        except (json.JSONDecodeError, KeyError) as e:
            logger.error(f"Failed to parse relation extraction result: {e!s}")
            return []

    @retry_operation()
    def verify_knowledge(self, statement: str) -> Dict[str, Any]:
        """Verify a knowledge statement using the AI model."""
        system_prompt = """
        You are a knowledge verification assistant. Verify the accuracy of the provided statement.
        Return your response in JSON format with the following structure:
        {
            "is_valid": true or false,
            "confidence": confidence score between 0 and 1,
            "reasoning": "explanation of your verification",
            "suggested_correction": "corrected statement if invalid"
        }
        """

        prompt = f"Verify the accuracy of the following statement:\n\n{statement}"

        try:
            response = self.generate_text(prompt, system_prompt)
            result = json.loads(response)
            return result
        except (json.JSONDecodeError, KeyError) as e:
            logger.error(f"Failed to parse knowledge verification result: {e!s}")
            return {
                "is_valid": False,
                "confidence": 0,
                "reasoning": f"Failed to verify due to error: {e!s}",
                "suggested_correction": None,
            }

    def clear_cache(self) -> None:
        """Clear the result cache."""
        with self.cache_lock:
            self._result_cache.clear()


class UnifiedAnalysisEngine:
    """Unified analysis engine that coordinates different integrations."""

    def __init__(
        self,
        neo4j_integration: Neo4jIntegration,
        vector_integration: VectorStorageIntegration,
        ai_integration: AIModelIntegration,
    ):
        """Initialize the unified analysis engine with component integrations."""
        self.neo4j = neo4j_integration
        self.vector = vector_integration
        self.ai = ai_integration
        self.metrics = IntegrationMetrics()

        # Initialize thread pool for parallel operations
        self.thread_pool = ThreadPoolExecutor(max_workers=10)

        # Set up async event loop
        self.loop = asyncio.new_event_loop()

    @retry_operation()
    def enriched_knowledge_query(
        self, query: str, include_vectors: bool = True, include_ai_verification: bool = False
    ) -> Dict[str, Any]:
        """Perform an enriched knowledge query using multiple systems."""
        start_time = time.time()

        try:
            # Get results from Neo4j
            cypher_query = """
            MATCH (n)-[r]->(m)
            WHERE n.name CONTAINS $query OR m.name CONTAINS $query OR r.type CONTAINS $query
            RETURN n, r, m LIMIT 20
            """
            graph_results = self.neo4j.execute_query(cypher_query, {"query": query})

            # Structure graph results
            structured_graph = self._structure_graph_results(graph_results)

            # Get vector search results if requested
            vector_results = None
            if include_vectors:
                vector_results = self.vector.search_similar(query, top_k=5)

            # Get AI verification if requested
            ai_verification = None
            if include_ai_verification and structured_graph["nodes"]:
                # Construct a statement to verify from the graph results
                node_names = [node["name"] for node in structured_graph["nodes"]]
                statement = f"The following entities are related: {', '.join(node_names)}"
                ai_verification = self.ai.verify_knowledge(statement)

            # Combine results
            result = {
                "graph_results": structured_graph,
                "vector_results": vector_results,
                "ai_verification": ai_verification,
                "query_time_ms": int((time.time() - start_time) * 1000),
            }

            self.metrics.record_request("enriched_knowledge_query", True, time.time() - start_time)
            return result

        except Exception as e:
            self.metrics.record_request("enriched_knowledge_query", False, time.time() - start_time)
            logger.error(f"Enriched knowledge query failed: {e!s}")
            raise

    def _structure_graph_results(self, graph_results: QueryResult) -> Dict[str, Any]:
        """Structure Neo4j graph results into a usable format."""
        nodes = set()
        relationships = []

        for record in graph_results.records:
            if "n" in record and "r" in record and "m" in record:
                source = record["n"]
                relationship = record["r"]
                target = record["m"]

                # Add nodes to set (to avoid duplicates)
                nodes.add((source["id"], source["name"], source.get("type", "entity")))
                nodes.add((target["id"], target["name"], target.get("type", "entity")))

                # Add relationship
                relationships.append(
                    {
                        "source_id": source["id"],
                        "target_id": target["id"],
                        "type": relationship["type"],
                        "properties": {k: v for k, v in relationship.items() if k != "type"},
                    }
                )

        # Convert nodes set to list of dictionaries
        structured_nodes = [
            {"id": node_id, "name": name, "type": node_type} for node_id, name, node_type in nodes
        ]

        return {"nodes": structured_nodes, "relationships": relationships}

    async def async_multi_system_query(self, query: str) -> Dict[str, Any]:
        """Perform queries across multiple systems asynchronously."""
        # Create tasks for each system
        graph_task = self.loop.run_in_executor(
            self.thread_pool,
            lambda: self.neo4j.execute_query(
                "MATCH (n)-[r]->(m) WHERE n.name CONTAINS $query OR m.name CONTAINS $query RETURN n, r, m LIMIT 10",
                {"query": query},
            ),
        )

        vector_task = self.loop.run_in_executor(
            self.thread_pool, lambda: self.vector.search_similar(query, top_k=5)
        )

        ai_task = self.loop.run_in_executor(
            self.thread_pool,
            lambda: self.ai.generate_text(
                f"Provide insights about: {query}", "You are a knowledge graph assistant."
            ),
        )

        # Await all tasks
        graph_results, vector_results, ai_insights = await asyncio.gather(
            graph_task, vector_task, ai_task
        )

        # Structure graph results
        structured_graph = self._structure_graph_results(graph_results)

        # Combine results
        return {
            "graph_results": structured_graph,
            "vector_results": vector_results,
            "ai_insights": ai_insights,
        }

    def multi_system_query(self, query: str) -> Dict[str, Any]:
        """Perform queries across multiple systems using thread pool."""
        # Create futures for each system
        graph_future = self.thread_pool.submit(
            self.neo4j.execute_query,
            "MATCH (n)-[r]->(m) WHERE n.name CONTAINS $query OR m.name CONTAINS $query RETURN n, r, m LIMIT 10",
            {"query": query},
        )

        vector_future = self.thread_pool.submit(self.vector.search_similar, query, 5)

        ai_future = self.thread_pool.submit(
            self.ai.generate_text,
            f"Provide insights about: {query}",
            "You are a knowledge graph assistant.",
        )

        # Get results
        graph_results = graph_future.result()
        vector_results = vector_future.result()
        ai_insights = ai_future.result()

        # Structure graph results
        structured_graph = self._structure_graph_results(graph_results)

        # Combine results
        return {
            "graph_results": structured_graph,
            "vector_results": vector_results,
            "ai_insights": ai_insights,
        }

    @retry_operation()
    def knowledge_verification_pipeline(self, statement: str) -> Dict[str, Any]:
        """Run a statement through a verification pipeline using multiple systems."""
        # 1. Check if the statement matches existing knowledge in Neo4j
        entities = self.ai.extract_entities(statement)
        entity_names = [entity["entity"] for entity in entities]

        # Find matching entities in Neo4j
        entity_query = """
        MATCH (n)
        WHERE n.name IN $entity_names
        RETURN n
        """
        entity_results = self.neo4j.execute_query(entity_query, {"entity_names": entity_names})

        # Extract relations
        relations = self.ai.extract_relations(statement)

        # Check if relations match existing knowledge
        matches = []
        for relation in relations:
            relation_query = """
            MATCH (n)-[r]->(m)
            WHERE n.name = $source AND m.name = $target
            RETURN n, r, m
            """
            relation_results = self.neo4j.execute_query(
                relation_query, {"source": relation["source"], "target": relation["target"]}
            )

            if relation_results.records:
                matches.append(
                    {"relation": relation, "match": True, "evidence": relation_results.records[0]}
                )
            else:
                matches.append({"relation": relation, "match": False, "evidence": None})

        # 2. Check if there are similar statements in vector store
        vector_results = self.vector.search_similar(statement, top_k=3)

        # 3. Get AI verification
        ai_verification = self.ai.verify_knowledge(statement)

        # 4. Combine results
        return {
            "statement": statement,
            "entities": entities,
            "relations": relations,
            "neo4j_matches": matches,
            "vector_similarities": vector_results,
            "ai_verification": ai_verification,
            "confidence": self._calculate_verification_confidence(
                matches, vector_results, ai_verification
            ),
        }

    def _calculate_verification_confidence(
        self, matches: Any, vector_results: Any, ai_verification: Any
    ) -> Any:
        """Calculate overall confidence score for verification."""
        # Get proportion of matching relations
        if matches:
            match_ratio = sum(1 for m in matches if m["match"]) / len(matches)
        else:
            match_ratio = 0

        # Get average similarity score from vector results
        if vector_results:
            avg_similarity = sum(result["score"] for result in vector_results) / len(vector_results)
        else:
            avg_similarity = 0

        # Get AI verification confidence
        ai_confidence = ai_verification.get("confidence", 0)

        # Combine scores (weighted average)
        combined_confidence = 0.4 * match_ratio + 0.3 * avg_similarity + 0.3 * ai_confidence

        return combined_confidence


class APIService:
    """API service for exposing system integration capabilities."""

    def __init__(self, analysis_engine: UnifiedAnalysisEngine) -> None:
        """Initialize API service with analysis engine."""
        self.analysis_engine = analysis_engine
        self.metrics = IntegrationMetrics()

    def query_knowledge(
        self, query: str, include_vectors: bool = True, include_ai_verification: bool = False
    ) -> Dict[str, Any]:
        """API endpoint for querying knowledge."""
        start_time = time.time()
        try:
            result = self.analysis_engine.enriched_knowledge_query(
                query, include_vectors, include_ai_verification
            )
            self.metrics.record_request("query_knowledge", True, time.time() - start_time)
            return result
        except Exception as e:
            self.metrics.record_request("query_knowledge", False, time.time() - start_time)
            logger.error(f"API query_knowledge failed: {e!s}")
            return {"error": str(e), "query_time_ms": int((time.time() - start_time) * 1000)}

    def verify_statement(self, statement: str) -> Dict[str, Any]:
        """API endpoint for verifying knowledge statements."""
        start_time = time.time()
        try:
            result = self.analysis_engine.knowledge_verification_pipeline(statement)
            self.metrics.record_request("verify_statement", True, time.time() - start_time)
            return result
        except Exception as e:
            self.metrics.record_request("verify_statement", False, time.time() - start_time)
            logger.error(f"API verify_statement failed: {e!s}")
            return {
                "error": str(e),
                "statement": statement,
                "verification_time_ms": int((time.time() - start_time) * 1000),
            }

    def parallel_query(self, query: str) -> Dict[str, Any]:
        """API endpoint for parallel multi-system queries."""
        start_time = time.time()
        try:
            result = self.analysis_engine.multi_system_query(query)
            self.metrics.record_request("parallel_query", True, time.time() - start_time)
            return result
        except Exception as e:
            self.metrics.record_request("parallel_query", False, time.time() - start_time)
            logger.error(f"API parallel_query failed: {e!s}")
            return {"error": str(e), "query_time_ms": int((time.time() - start_time) * 1000)}

    def get_api_metrics(self) -> Dict[str, Any]:
        """API endpoint for getting metrics."""
        return self.metrics.get_metrics_summary()


class SystemIntegration:
    """Main system integration coordinator."""

    def __init__(self, config: Dict[str, Any]) -> None:
        """Initialize system integration with configuration."""
        self.config = config
        self.metrics = IntegrationMetrics()

        # Initialize Neo4j integration
        neo4j_config = IntegrationConfig(
            integration_type=IntegrationType.NEO4J, connection_params=config.get("neo4j", {})
        )
        self.neo4j_integration = Neo4jIntegration(neo4j_config)

        # Initialize Vector Storage integration
        vector_config = IntegrationConfig(
            integration_type=IntegrationType.VECTOR_STORAGE,
            connection_params=config.get("vector_storage", {}),
        )
        self.vector_integration = VectorStorageIntegration(vector_config)

        # Initialize AI Model integration
        ai_config = IntegrationConfig(
            integration_type=IntegrationType.AI_MODEL, connection_params=config.get("ai_model", {})
        )
        self.ai_integration = AIModelIntegration(ai_config)

        # Initialize Unified Analysis Engine
        self.analysis_engine = UnifiedAnalysisEngine(
            self.neo4j_integration, self.vector_integration, self.ai_integration
        )

        # Initialize API Service
        self.api_service = APIService(self.analysis_engine)

        # Set up inference system integration
        self.inference_system = KnowledgeGraphInferenceSystem()

        # Initialize rule components
        self.rule_engine = EnhancedRuleEngine()
        self.performance_optimization = PerformanceOptimizationModule()
        self.relation_inference = RelationInferenceEnhancement()
        self.rule_reasoning = RuleReasoningEnhancement()

        logger.info("System integration initialized successfully")

    def initialize(self) -> bool:
        """Initialize all components and establish connections."""
        try:
            # Connect to Neo4j
            logger.info("Connecting to Neo4j...")
            # Test connection with a simple query
            self.neo4j_integration.execute_query("RETURN 1 as test")
            logger.info("Neo4j connection established")

            # Initialize vector storage
            logger.info("Initializing vector storage...")
            # Create collection if needed (method should be idempotent)
            self.vector_integration.vector_storage.create_collection_if_not_exists()
            logger.info("Vector storage initialized")

            # Initialize inference system
            logger.info("Initializing inference system...")
            self.inference_system.initialize()
            logger.info("Inference system initialized")

            logger.info("All systems initialized successfully")
            return True

        except Exception as e:
            logger.error(f"Initialization failed: {e!s}")
            logger.error(traceback.format_exc())
            return False

    def integrate_inference_components(self) -> bool:
        """Integrate all inference engine components."""
        try:
            logger.info("Integrating inference components...")

            # Register performance optimization
            self.inference_system.register_module(self.performance_optimization)

            # Register relation inference
            self.inference_system.register_module(self.relation_inference)

            # Register rule reasoning
            self.inference_system.register_module(self.rule_reasoning)

            # Connect to external systems
            self.inference_system.connect_database(self.neo4j_integration.connection_manager)
            self.inference_system.connect_vector_storage(self.vector_integration.vector_storage)

            logger.info("Inference components integrated successfully")
            return True

        except Exception as e:
            logger.error(f"Integration failed: {e!s}")
            logger.error(traceback.format_exc())
            return False

    def perform_knowledge_query(self, query_text: str) -> Dict[str, Any]:
        """Perform an integrated knowledge query using all systems."""
        return self.api_service.query_knowledge(query_text, True, True)

    def verify_knowledge_statement(self, statement: str) -> Dict[str, Any]:
        """Verify a knowledge statement using all systems."""
        return self.api_service.verify_statement(statement)

    def get_system_metrics(self) -> Dict[str, Dict[str, Any]]:
        """Get metrics from all subsystems."""
        return {
            "system_integration": self.metrics.get_metrics_summary(),
            "neo4j": self.neo4j_integration.metrics.get_metrics_summary(),
            "vector_storage": self.vector_integration.metrics.get_metrics_summary(),
            "ai_model": self.ai_integration.metrics.get_metrics_summary(),
            "analysis_engine": self.analysis_engine.metrics.get_metrics_summary(),
            "api_service": self.api_service.metrics.get_metrics_summary(),
        }

    def shutdown(self) -> bool:
        """Shutdown all systems gracefully."""
        logger.info("Shutting down systems...")

        try:
            # Shutdown Neo4j connections
            self.neo4j_integration.connection_manager.close()

            # Shutdown thread pools
            self.analysis_engine.thread_pool.shutdown()

            # Close any other resources
            self.inference_system.shutdown()

            logger.info("All systems shut down successfully")
            return True

        except Exception as e:
            logger.error(f"Shutdown failed: {e!s}")
            logger.error(traceback.format_exc())
            return False


def create_system_integration(config_path: str = None) -> SystemIntegration:
    """Factory function to create and initialize a system integration instance."""
    # Default configuration
    default_config = {
        "neo4j": {"uri": "bolt://localhost:7687", "username": "neo4j", "password": "password"},
        "vector_storage": {
            "collection_name": "knowledge_graph",
            "embedding_dimension": 1536,
            "persistence_path": "./vector_db",
        },
        "ai_model": {
            "model_provider": "openai",
            "model_name": "gpt-4",
            "api_key": os.environ.get("OPENAI_API_KEY", ""),
        },
    }

    # Load configuration from file if provided
    config = default_config
    if config_path:
        try:
            with open(config_path, encoding="utf-8") as f:
                file_config = json.load(f)
                # Update default config with file config
                for key, value in file_config.items():
                    if key in config and isinstance(config[key], dict) and isinstance(value, dict):
                        config[key].update(value)
                    else:
                        config[key] = value
        except Exception as e:
            logger.error(f"Failed to load configuration from {config_path}: {e!s}")
            logger.warning("Using default configuration")

    # Create system integration instance
    system = SystemIntegration(config)

    # Initialize systems
    if not system.initialize():
        logger.error("Failed to initialize system integration")
        raise RuntimeError("System integration initialization failed")

    # Integrate inference components
    if not system.integrate_inference_components():
        logger.error("Failed to integrate inference components")
        raise RuntimeError("Inference component integration failed")

    return system
