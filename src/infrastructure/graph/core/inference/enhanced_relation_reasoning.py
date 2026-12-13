"""
Enhanced Relation Reasoning module.

This module enhances the base relation reasoning capabilities with advanced features
including improved transitive reasoning, optimized symmetric relation handling,
enhanced composite relation reasoning, dynamic relation weight and confidence adjustment,
incremental reasoning with caching, and vector similarity-based reasoning.

Author: Innora Team
Date: 2025-05-08
"""

import json
import logging
import os
import pickle
import time
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np
from sklearn.metrics.pairwise import cosine_similarity


# Configure logger
logger = logging.getLogger(__name__)


class RelationCache:
    """Cache for relation reasoning results."""

    def __init__(self, max_size: int = 10000, ttl: int = 3600) -> None:
        """
        Initialize relation cache.

        Args:
            max_size: Maximum number of entries in cache
            ttl: Time-to-live in seconds
        """
        self.max_size = max_size
        self.ttl = ttl  # TTL in seconds
        self.cache = {}  # key -> (value, timestamp)
        self.access_count = defaultdict(int)  # key -> access count

    def get(self, key: str) -> Optional[Any]:
        """
        Get value from cache.

        Args:
            key: Cache key

        Returns:
            Cached value or None if not found or expired
        """
        if key not in self.cache:
            return None

        value, timestamp = self.cache[key]
        current_time = time.time()

        # Check if expired
        if current_time - timestamp > self.ttl:
            del self.cache[key]
            if key in self.access_count:
                del self.access_count[key]
            return None

        # Update access count
        self.access_count[key] += 1

        return value

    def put(self, key: str, value: Any) -> None:
        """
        Put value in cache.

        Args:
            key: Cache key
            value: Value to cache
        """
        # Check if cache is full
        if len(self.cache) >= self.max_size and key not in self.cache:
            # Evict least accessed item
            min_key = min(self.access_count.items(), key=lambda x: x[1])[0]
            del self.cache[min_key]
            del self.access_count[min_key]

        # Add to cache
        self.cache[key] = (value, time.time())
        self.access_count[key] = 1

    def clear(self) -> None:
        """Clear the cache."""
        self.cache.clear()
        self.access_count.clear()

    def evict_expired(self) -> int:
        """
        Evict expired entries from cache.

        Returns:
            Number of entries evicted
        """
        current_time = time.time()
        keys_to_evict = []

        for key, (_, timestamp) in self.cache.items():
            if current_time - timestamp > self.ttl:
                keys_to_evict.append(key)

        for key in keys_to_evict:
            del self.cache[key]
            if key in self.access_count:
                del self.access_count[key]

        return len(keys_to_evict)

    def get_size(self) -> int:
        """
        Get current size of cache.

        Returns:
            Number of entries in cache
        """
        return len(self.cache)

    def get_hit_rate(self) -> float:
        """
        Get cache hit rate.

        Returns:
            Hit rate between 0 and 1
        """
        total_access = sum(self.access_count.values())
        if total_access == 0:
            return 0.0

        return total_access / (total_access + len(self.access_count))


class CompositeRelationDefinition:
    """Definition of a composite relation based on component relations."""

    def __init__(
        self,
        name: str,
        component_relations: List[str],
        description: str = "",
        weight: float = 1.0,
        confidence: float = 1.0,
        confidence_decay: float = 0.9,
        bidirectional: bool = False,
    ):
        """
        Initialize composite relation definition.

        Args:
            name: Name of the composite relation
            component_relations: List of component relation names in sequence
            description: Description of the relation
            weight: Weight of the relation
            confidence: Base confidence of the relation
            confidence_decay: Confidence decay factor for longer paths
            bidirectional: Whether the relation is bidirectional
        """
        self.name = name
        self.component_relations = component_relations
        self.description = description
        self.weight = weight
        self.confidence = confidence
        self.confidence_decay = confidence_decay
        self.bidirectional = bidirectional

    def calculate_confidence(self, path_length: int, component_confidences: List[float]) -> float:
        """
        Calculate confidence for a composite relation instance.

        Args:
            path_length: Length of the path
            component_confidences: Confidence values of component relations

        Returns:
            Calculated confidence value
        """
        # Base case: no component confidences
        if not component_confidences:
            return self.confidence

        # Calculate confidence based on component confidences and decay
        # Using geometric mean for components and decay factor for length
        confidence = np.power(np.prod(component_confidences), 1.0 / len(component_confidences))

        # Apply decay based on path length
        confidence *= np.power(self.confidence_decay, path_length - len(self.component_relations))

        return min(confidence, 1.0)

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert to dictionary.

        Returns:
            Dictionary representation
        """
        return {
            "name": self.name,
            "component_relations": self.component_relations,
            "description": self.description,
            "weight": self.weight,
            "confidence": self.confidence,
            "confidence_decay": self.confidence_decay,
            "bidirectional": self.bidirectional,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CompositeRelationDefinition":
        """
        Create from dictionary.

        Args:
            data: Dictionary representation

        Returns:
            CompositeRelationDefinition instance
        """
        return cls(
            name=data["name"],
            component_relations=data["component_relations"],
            description=data.get("description", ""),
            weight=data.get("weight", 1.0),
            confidence=data.get("confidence", 1.0),
            confidence_decay=data.get("confidence_decay", 0.9),
            bidirectional=data.get("bidirectional", False),
        )


class RelationDefinition:
    """Definition of a relation with properties and configuration."""

    def __init__(
        self,
        name: str,
        description: str = "",
        symmetric: bool = False,
        transitive: bool = False,
        transitive_max_depth: int = 3,
        weight: float = 1.0,
        confidence: float = 1.0,
        confidence_decay: float = 0.9,
        inverse_relation: Optional[str] = None,
    ):
        """
        Initialize relation definition.

        Args:
            name: Relation name
            description: Relation description
            symmetric: Whether the relation is symmetric
            transitive: Whether the relation is transitive
            transitive_max_depth: Maximum depth for transitive reasoning
            weight: Weight of the relation
            confidence: Base confidence of the relation
            confidence_decay: Confidence decay factor for longer paths
            inverse_relation: Name of inverse relation, if any
        """
        self.name = name
        self.description = description
        self.symmetric = symmetric
        self.transitive = transitive
        self.transitive_max_depth = transitive_max_depth
        self.weight = weight
        self.confidence = confidence
        self.confidence_decay = confidence_decay
        self.inverse_relation = inverse_relation

    def calculate_transitive_confidence(self, depth: int) -> float:
        """
        Calculate confidence for a transitive relation at given depth.

        Args:
            depth: Depth of transitivity

        Returns:
            Calculated confidence value
        """
        if depth <= 1:
            return self.confidence

        # Apply decay based on depth
        confidence = self.confidence * np.power(self.confidence_decay, depth - 1)

        return confidence

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert to dictionary.

        Returns:
            Dictionary representation
        """
        return {
            "name": self.name,
            "description": self.description,
            "symmetric": self.symmetric,
            "transitive": self.transitive,
            "transitive_max_depth": self.transitive_max_depth,
            "weight": self.weight,
            "confidence": self.confidence,
            "confidence_decay": self.confidence_decay,
            "inverse_relation": self.inverse_relation,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RelationDefinition":
        """
        Create from dictionary.

        Args:
            data: Dictionary representation

        Returns:
            RelationDefinition instance
        """
        return cls(
            name=data["name"],
            description=data.get("description", ""),
            symmetric=data.get("symmetric", False),
            transitive=data.get("transitive", False),
            transitive_max_depth=data.get("transitive_max_depth", 3),
            weight=data.get("weight", 1.0),
            confidence=data.get("confidence", 1.0),
            confidence_decay=data.get("confidence_decay", 0.9),
            inverse_relation=data.get("inverse_relation"),
        )


class ReasonedRelation:
    """Representation of a relation inferred through reasoning."""

    def __init__(
        self,
        source_id: str,
        relation_type: str,
        target_id: str,
        confidence: float,
        weight: float,
        reasoning_path: Optional[List[Dict[str, Any]]] = None,
        meta: Optional[Dict[str, Any]] = None,
    ):
        """
        Initialize reasoned relation.

        Args:
            source_id: Source entity ID
            relation_type: Relation type
            target_id: Target entity ID
            confidence: Confidence value
            weight: Weight value
            reasoning_path: Optional path of reasoning
            meta: Optional metadata
        """
        self.source_id = source_id
        self.relation_type = relation_type
        self.target_id = target_id
        self.confidence = confidence
        self.weight = weight
        self.reasoning_path = reasoning_path or []
        self.meta = meta or {}

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert to dictionary.

        Returns:
            Dictionary representation
        """
        return {
            "source_id": self.source_id,
            "relation_type": self.relation_type,
            "target_id": self.target_id,
            "confidence": self.confidence,
            "weight": self.weight,
            "reasoning_path": self.reasoning_path,
            "meta": self.meta,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ReasonedRelation":
        """
        Create from dictionary.

        Args:
            data: Dictionary representation

        Returns:
            ReasonedRelation instance
        """
        return cls(
            source_id=data["source_id"],
            relation_type=data["relation_type"],
            target_id=data["target_id"],
            confidence=data["confidence"],
            weight=data["weight"],
            reasoning_path=data.get("reasoning_path", []),
            meta=data.get("meta", {}),
        )


class RelationReasoningOptions:
    """Options for relation reasoning."""

    def __init__(
        self,
        enable_transitive: bool = True,
        enable_symmetric: bool = True,
        enable_inverse: bool = True,
        enable_composite: bool = True,
        enable_vector_similarity: bool = False,
        enable_cycle_detection: bool = True,
        max_transitive_depth: int = 3,
        min_confidence: float = 0.1,
        similarity_threshold: float = 0.7,
        use_cache: bool = True,
        max_relation_per_entity: int = 100,
    ):
        """
        Initialize reasoning options.

        Args:
            enable_transitive: Whether to enable transitive reasoning
            enable_symmetric: Whether to enable symmetric reasoning
            enable_inverse: Whether to enable inverse reasoning
            enable_composite: Whether to enable composite reasoning
            enable_vector_similarity: Whether to enable vector similarity reasoning
            enable_cycle_detection: Whether to enable cycle detection
            max_transitive_depth: Maximum depth for transitive reasoning
            min_confidence: Minimum confidence for inferred relations
            similarity_threshold: Threshold for vector similarity
            use_cache: Whether to use caching
            max_relation_per_entity: Maximum relations per entity
        """
        self.enable_transitive = enable_transitive
        self.enable_symmetric = enable_symmetric
        self.enable_inverse = enable_inverse
        self.enable_composite = enable_composite
        self.enable_vector_similarity = enable_vector_similarity
        self.enable_cycle_detection = enable_cycle_detection
        self.max_transitive_depth = max_transitive_depth
        self.min_confidence = min_confidence
        self.similarity_threshold = similarity_threshold
        self.use_cache = use_cache
        self.max_relation_per_entity = max_relation_per_entity

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert to dictionary.

        Returns:
            Dictionary representation
        """
        return {
            "enable_transitive": self.enable_transitive,
            "enable_symmetric": self.enable_symmetric,
            "enable_inverse": self.enable_inverse,
            "enable_composite": self.enable_composite,
            "enable_vector_similarity": self.enable_vector_similarity,
            "enable_cycle_detection": self.enable_cycle_detection,
            "max_transitive_depth": self.max_transitive_depth,
            "min_confidence": self.min_confidence,
            "similarity_threshold": self.similarity_threshold,
            "use_cache": self.use_cache,
            "max_relation_per_entity": self.max_relation_per_entity,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RelationReasoningOptions":
        """
        Create from dictionary.

        Args:
            data: Dictionary representation

        Returns:
            RelationReasoningOptions instance
        """
        return cls(
            enable_transitive=data.get("enable_transitive", True),
            enable_symmetric=data.get("enable_symmetric", True),
            enable_inverse=data.get("enable_inverse", True),
            enable_composite=data.get("enable_composite", True),
            enable_vector_similarity=data.get("enable_vector_similarity", False),
            enable_cycle_detection=data.get("enable_cycle_detection", True),
            max_transitive_depth=data.get("max_transitive_depth", 3),
            min_confidence=data.get("min_confidence", 0.1),
            similarity_threshold=data.get("similarity_threshold", 0.7),
            use_cache=data.get("use_cache", True),
            max_relation_per_entity=data.get("max_relation_per_entity", 100),
        )


class EnhancedRelationReasoning:
    """
    Enhanced relation reasoning engine with advanced features.
    """

    def __init__(self, kg_connector: Any) -> None:
        """
        Initialize enhanced relation reasoning.

        Args:
            kg_connector: Knowledge graph connector
        """
        self.kg_connector = kg_connector

        # Caches
        self.relation_cache = RelationCache(max_size=100000, ttl=3600)
        self.transitive_cache = RelationCache(max_size=50000, ttl=1800)
        self.composite_cache = RelationCache(max_size=20000, ttl=1800)
        self.vector_cache = RelationCache(max_size=10000, ttl=7200)

        # Definitions
        self.relation_definitions = {}  # name -> RelationDefinition
        self.composite_definitions = {}  # name -> CompositeRelationDefinition

        # State
        self.last_cache_cleanup = time.time()
        self.cache_cleanup_interval = 300  # 5 minutes

        # Statistics
        self.stats = {
            "transitive_inferences": 0,
            "symmetric_inferences": 0,
            "inverse_inferences": 0,
            "composite_inferences": 0,
            "vector_inferences": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "total_inferences": 0,
            "inference_time": 0.0,
        }

    def load_relation_definitions(self, definitions: List[Dict[str, Any]]) -> int:
        """
        Load relation definitions.

        Args:
            definitions: List of relation definitions

        Returns:
            Number of definitions loaded
        """
        count = 0

        for definition_data in definitions:
            try:
                definition = RelationDefinition.from_dict(definition_data)
                self.relation_definitions[definition.name] = definition
                count += 1
            except Exception as e:
                logger.error(f"Error loading relation definition: {e}")

        logger.info(f"Loaded {count} relation definitions")
        return count

    def load_composite_definitions(self, definitions: List[Dict[str, Any]]) -> int:
        """
        Load composite relation definitions.

        Args:
            definitions: List of composite relation definitions

        Returns:
            Number of definitions loaded
        """
        count = 0

        for definition_data in definitions:
            try:
                definition = CompositeRelationDefinition.from_dict(definition_data)
                self.composite_definitions[definition.name] = definition
                count += 1
            except Exception as e:
                logger.error(f"Error loading composite relation definition: {e}")

        logger.info(f"Loaded {count} composite relation definitions")
        return count

    def add_relation_definition(self, definition: RelationDefinition) -> None:
        """
        Add a relation definition.

        Args:
            definition: Relation definition
        """
        self.relation_definitions[definition.name] = definition

    def add_composite_definition(self, definition: CompositeRelationDefinition) -> None:
        """
        Add a composite relation definition.

        Args:
            definition: Composite relation definition
        """
        self.composite_definitions[definition.name] = definition

    def infer_relations(
        self,
        entity_id: str,
        relation_types: Optional[List[str]] = None,
        target_entity_types: Optional[List[str]] = None,
        options: Optional[RelationReasoningOptions] = None,
    ) -> List[ReasonedRelation]:
        """
        Infer relations for an entity.

        Args:
            entity_id: Entity ID
            relation_types: Optional list of relation types to consider
            target_entity_types: Optional list of target entity types
            options: Reasoning options

        Returns:
            List of inferred relations
        """
        # Start timing
        start_time = time.time()

        # Initialize options
        if options is None:
            options = RelationReasoningOptions()

        # Check cache
        if options.use_cache:
            cache_key = self._build_inference_cache_key(
                entity_id, relation_types, target_entity_types, options
            )
            cached_result = self.relation_cache.get(cache_key)

            if cached_result is not None:
                self.stats["cache_hits"] += 1
                return cached_result

            self.stats["cache_misses"] += 1

        # Periodically clean up caches
        self._maybe_cleanup_caches()

        # Initialize result
        inferred_relations = []

        # Run inference methods based on options
        if options.enable_transitive:
            transitive_relations = self._infer_transitive_relations(
                entity_id, relation_types, target_entity_types, options
            )
            inferred_relations.extend(transitive_relations)
            self.stats["transitive_inferences"] += len(transitive_relations)

        if options.enable_symmetric:
            symmetric_relations = self._infer_symmetric_relations(
                entity_id, relation_types, target_entity_types, options
            )
            inferred_relations.extend(symmetric_relations)
            self.stats["symmetric_inferences"] += len(symmetric_relations)

        if options.enable_inverse:
            inverse_relations = self._infer_inverse_relations(
                entity_id, relation_types, target_entity_types, options
            )
            inferred_relations.extend(inverse_relations)
            self.stats["inverse_inferences"] += len(inverse_relations)

        if options.enable_composite:
            composite_relations = self._infer_composite_relations(
                entity_id, relation_types, target_entity_types, options
            )
            inferred_relations.extend(composite_relations)
            self.stats["composite_inferences"] += len(composite_relations)

        if options.enable_vector_similarity:
            vector_relations = self._infer_vector_similarity_relations(
                entity_id, relation_types, target_entity_types, options
            )
            inferred_relations.extend(vector_relations)
            self.stats["vector_inferences"] += len(vector_relations)

        # Remove duplicates and filter by confidence
        unique_relations = self._deduplicate_relations(inferred_relations, options.min_confidence)

        # Limit number of relations per entity if specified
        if (
            options.max_relation_per_entity > 0
            and len(unique_relations) > options.max_relation_per_entity
        ):
            # Sort by confidence and weight
            sorted_relations = sorted(
                unique_relations, key=lambda r: r.confidence * r.weight, reverse=True
            )
            unique_relations = sorted_relations[: options.max_relation_per_entity]

        # Update statistics
        self.stats["total_inferences"] += len(unique_relations)
        end_time = time.time()
        inference_time = end_time - start_time
        self.stats["inference_time"] += inference_time

        # Cache result if enabled
        if options.use_cache:
            self.relation_cache.put(cache_key, unique_relations)

        return unique_relations

    def _build_inference_cache_key(
        self,
        entity_id: str,
        relation_types: Optional[List[str]],
        target_entity_types: Optional[List[str]],
        options: RelationReasoningOptions,
    ) -> str:
        """
        Build a cache key for inference results.

        Args:
            entity_id: Entity ID
            relation_types: Optional list of relation types
            target_entity_types: Optional list of target entity types
            options: Reasoning options

        Returns:
            Cache key string
        """
        # Combine elements into a cache key
        key_parts = [
            f"entity:{entity_id}",
            f"relations:{','.join(sorted(relation_types or []))}",
            f"types:{','.join(sorted(target_entity_types or []))}",
            f"options:{hash(json.dumps(options.to_dict(), sort_keys=True))}",
        ]

        return "|".join(key_parts)

    def _maybe_cleanup_caches(self) -> None:
        """Periodically clean up caches."""
        current_time = time.time()

        if current_time - self.last_cache_cleanup > self.cache_cleanup_interval:
            # Clean up caches
            self.relation_cache.evict_expired()
            self.transitive_cache.evict_expired()
            self.composite_cache.evict_expired()
            self.vector_cache.evict_expired()

            self.last_cache_cleanup = current_time

    def _deduplicate_relations(
        self, relations: List[ReasonedRelation], min_confidence: float
    ) -> List[ReasonedRelation]:
        """
        Deduplicate relations and filter by confidence.

        Args:
            relations: List of relations
            min_confidence: Minimum confidence value

        Returns:
            Deduplicated and filtered relations
        """
        # Group by source, relation type and target
        grouped = {}

        for relation in relations:
            if relation.confidence < min_confidence:
                continue

            key = (relation.source_id, relation.relation_type, relation.target_id)

            if key not in grouped or grouped[key].confidence < relation.confidence:
                grouped[key] = relation

        return list(grouped.values())

    def _infer_transitive_relations(
        self,
        entity_id: str,
        relation_types: Optional[List[str]] = None,
        target_entity_types: Optional[List[str]] = None,
        options: Optional[RelationReasoningOptions] = None,
    ) -> List[ReasonedRelation]:
        """
        Infer transitive relations.

        Args:
            entity_id: Entity ID
            relation_types: Optional list of relation types to consider
            target_entity_types: Optional list of target entity types
            options: Reasoning options

        Returns:
            List of inferred transitive relations
        """
        if options is None:
            options = RelationReasoningOptions()

        # Filter relation types to only transitive ones
        transitive_relation_types = []

        if relation_types:
            # Filter specified relation types
            for rel_type in relation_types:
                if (
                    rel_type in self.relation_definitions
                    and self.relation_definitions[rel_type].transitive
                ):
                    transitive_relation_types.append(rel_type)
        else:
            # Use all transitive relation types
            for rel_type, definition in self.relation_definitions.items():
                if definition.transitive:
                    transitive_relation_types.append(rel_type)

        if not transitive_relation_types:
            return []

        # Check cache
        if options.use_cache:
            cache_key = f"transitive|{entity_id}|{','.join(sorted(transitive_relation_types))}|{','.join(sorted(target_entity_types or []))}"
            cached_result = self.transitive_cache.get(cache_key)

            if cached_result is not None:
                return cached_result

        # Infer transitive relations
        inferred_relations = []

        for rel_type in transitive_relation_types:
            definition = self.relation_definitions[rel_type]
            max_depth = min(definition.transitive_max_depth, options.max_transitive_depth)

            # Find transitive paths using BFS
            inferred = self._find_transitive_paths(
                entity_id, rel_type, max_depth, options.enable_cycle_detection, target_entity_types
            )

            inferred_relations.extend(inferred)

        # Cache result if enabled
        if options.use_cache:
            self.transitive_cache.put(cache_key, inferred_relations)

        return inferred_relations

    def _find_transitive_paths(
        self,
        entity_id: str,
        relation_type: str,
        max_depth: int,
        enable_cycle_detection: bool,
        target_entity_types: Optional[List[str]] = None,
    ) -> List[ReasonedRelation]:
        """
        Find transitive paths using BFS.

        Args:
            entity_id: Source entity ID
            relation_type: Relation type
            max_depth: Maximum path depth
            enable_cycle_detection: Whether to detect cycles
            target_entity_types: Optional list of target entity types

        Returns:
            List of inferred relations
        """
        if max_depth <= 1:
            return []

        # Get relation definition
        definition = self.relation_definitions.get(relation_type)
        if not definition or not definition.transitive:
            return []

        # Initialize BFS
        queue = deque([(entity_id, [], 1)])  # (entity_id, path, depth)
        visited = {entity_id} if enable_cycle_detection else set()
        inferred_relations = []

        while queue:
            current_id, path, depth = queue.popleft()

            if depth >= max_depth:
                continue

            # Get direct relations
            direct_relations = self.kg_connector.get_entity_relations(
                current_id, relation_type, target_entity_types=target_entity_types
            )

            for relation in direct_relations:
                target_id = relation["target_id"]

                # Skip visited entities to avoid cycles
                if enable_cycle_detection and target_id in visited:
                    continue

                # Add to visited
                if enable_cycle_detection:
                    visited.add(target_id)

                # Add to path
                new_path = path + [relation]

                # Add inferred relation (from source to current target)
                if target_id != entity_id:  # Avoid self-relations
                    # Only add if there's no direct relation
                    if not self.kg_connector.has_relation(entity_id, target_id, relation_type):
                        confidence = definition.calculate_transitive_confidence(depth + 1)

                        inferred_relation = ReasonedRelation(
                            source_id=entity_id,
                            relation_type=relation_type,
                            target_id=target_id,
                            confidence=confidence,
                            weight=definition.weight,
                            reasoning_path=new_path,
                            meta={"inference_type": "transitive", "depth": depth + 1},
                        )

                        inferred_relations.append(inferred_relation)

                # Continue BFS if not at max depth
                if depth + 1 < max_depth:
                    queue.append((target_id, new_path, depth + 1))

        return inferred_relations

    def _infer_symmetric_relations(
        self,
        entity_id: str,
        relation_types: Optional[List[str]] = None,
        target_entity_types: Optional[List[str]] = None,
        options: Optional[RelationReasoningOptions] = None,
    ) -> List[ReasonedRelation]:
        """
        Infer symmetric relations.

        Args:
            entity_id: Entity ID
            relation_types: Optional list of relation types to consider
            target_entity_types: Optional list of target entity types
            options: Reasoning options

        Returns:
            List of inferred symmetric relations
        """
        if options is None:
            options = RelationReasoningOptions()

        # Filter relation types to only symmetric ones
        symmetric_relation_types = []

        if relation_types:
            # Filter specified relation types
            for rel_type in relation_types:
                if (
                    rel_type in self.relation_definitions
                    and self.relation_definitions[rel_type].symmetric
                ):
                    symmetric_relation_types.append(rel_type)
        else:
            # Use all symmetric relation types
            for rel_type, definition in self.relation_definitions.items():
                if definition.symmetric:
                    symmetric_relation_types.append(rel_type)

        if not symmetric_relation_types:
            return []

        # Infer symmetric relations
        inferred_relations = []

        # Find entities that have relations to this entity
        for rel_type in symmetric_relation_types:
            # Get relation definition
            definition = self.relation_definitions[rel_type]

            # Get entities that have this relation to the target entity
            incoming_relations = self.kg_connector.get_incoming_relations(entity_id, rel_type)

            for relation in incoming_relations:
                source_id = relation["source_id"]

                # Skip if there's already a symmetric relation
                if self.kg_connector.has_relation(entity_id, source_id, rel_type):
                    continue

                # Filter by target entity type if specified
                if target_entity_types:
                    source_type = self.kg_connector.get_entity_type(source_id)
                    if source_type not in target_entity_types:
                        continue

                # Add inferred symmetric relation
                inferred_relation = ReasonedRelation(
                    source_id=entity_id,
                    relation_type=rel_type,
                    target_id=source_id,
                    confidence=definition.confidence,
                    weight=definition.weight,
                    reasoning_path=[relation],
                    meta={"inference_type": "symmetric"},
                )

                inferred_relations.append(inferred_relation)

        return inferred_relations

    def _infer_inverse_relations(
        self,
        entity_id: str,
        relation_types: Optional[List[str]] = None,
        target_entity_types: Optional[List[str]] = None,
        options: Optional[RelationReasoningOptions] = None,
    ) -> List[ReasonedRelation]:
        """
        Infer inverse relations.

        Args:
            entity_id: Entity ID
            relation_types: Optional list of relation types to consider
            target_entity_types: Optional list of target entity types
            options: Reasoning options

        Returns:
            List of inferred inverse relations
        """
        if options is None:
            options = RelationReasoningOptions()

        # Filter relation types that have inverse relations
        inverse_pairs = []

        if relation_types:
            # Filter specified relation types
            for rel_type in relation_types:
                if (
                    rel_type in self.relation_definitions
                    and self.relation_definitions[rel_type].inverse_relation
                ):
                    inverse_rel = self.relation_definitions[rel_type].inverse_relation
                    inverse_pairs.append((rel_type, inverse_rel))
        else:
            # Find all relation types with inverse relations
            for rel_type, definition in self.relation_definitions.items():
                if definition.inverse_relation:
                    inverse_rel = definition.inverse_relation
                    inverse_pairs.append((rel_type, inverse_rel))

        if not inverse_pairs:
            return []

        # Infer inverse relations
        inferred_relations = []

        for rel_type, inverse_rel in inverse_pairs:
            # Get relation definitions
            definition = self.relation_definitions[rel_type]
            inverse_definition = self.relation_definitions.get(inverse_rel)

            if not inverse_definition:
                continue

            # Get relations of the inverse type
            inverse_relations = self.kg_connector.get_entity_relations(
                entity_id, inverse_rel, target_entity_types=target_entity_types
            )

            for relation in inverse_relations:
                target_id = relation["target_id"]

                # Skip if there's already a relation of the original type
                if self.kg_connector.has_relation(target_id, entity_id, rel_type):
                    continue

                # Add inferred inverse relation
                inferred_relation = ReasonedRelation(
                    source_id=target_id,
                    relation_type=rel_type,
                    target_id=entity_id,
                    confidence=min(definition.confidence, inverse_definition.confidence),
                    weight=definition.weight,
                    reasoning_path=[relation],
                    meta={"inference_type": "inverse", "inverse_relation": inverse_rel},
                )

                inferred_relations.append(inferred_relation)

        return inferred_relations

    def _infer_composite_relations(
        self,
        entity_id: str,
        relation_types: Optional[List[str]] = None,
        target_entity_types: Optional[List[str]] = None,
        options: Optional[RelationReasoningOptions] = None,
    ) -> List[ReasonedRelation]:
        """
        Infer composite relations.

        Args:
            entity_id: Entity ID
            relation_types: Optional list of relation types to consider
            target_entity_types: Optional list of target entity types
            options: Reasoning options

        Returns:
            List of inferred composite relations
        """
        if options is None:
            options = RelationReasoningOptions()

        # Filter composite relations
        composite_relations = []

        if relation_types:
            # Filter specified relation types
            for rel_type in relation_types:
                if rel_type in self.composite_definitions:
                    composite_relations.append(self.composite_definitions[rel_type])
        else:
            # Use all composite relations
            composite_relations = list(self.composite_definitions.values())

        if not composite_relations:
            return []

        # Check cache
        if options.use_cache:
            composite_names = [r.name for r in composite_relations]
            cache_key = f"composite|{entity_id}|{','.join(sorted(composite_names))}|{','.join(sorted(target_entity_types or []))}"
            cached_result = self.composite_cache.get(cache_key)

            if cached_result is not None:
                return cached_result

        # Infer composite relations
        inferred_relations = []

        for composite in composite_relations:
            # Find paths that match the composite relation
            paths = self._find_composite_paths(
                entity_id, composite, target_entity_types, options.enable_cycle_detection
            )

            for path_info in paths:
                target_id = path_info["target_id"]
                path = path_info["path"]

                # Skip if there's already a direct relation
                if self.kg_connector.has_relation(entity_id, target_id, composite.name):
                    continue

                # Calculate confidence
                component_confidences = [r.get("confidence", 1.0) for r in path]
                confidence = composite.calculate_confidence(len(path), component_confidences)

                # Add inferred composite relation
                inferred_relation = ReasonedRelation(
                    source_id=entity_id,
                    relation_type=composite.name,
                    target_id=target_id,
                    confidence=confidence,
                    weight=composite.weight,
                    reasoning_path=path,
                    meta={
                        "inference_type": "composite",
                        "component_relations": composite.component_relations,
                    },
                )

                inferred_relations.append(inferred_relation)

        # Cache result if enabled
        if options.use_cache:
            self.composite_cache.put(cache_key, inferred_relations)

        return inferred_relations

    def _find_composite_paths(
        self,
        entity_id: str,
        composite: CompositeRelationDefinition,
        target_entity_types: Optional[List[str]] = None,
        enable_cycle_detection: bool = True,
    ) -> List[Dict[str, Any]]:
        """
        Find paths matching a composite relation.

        Args:
            entity_id: Source entity ID
            composite: Composite relation definition
            target_entity_types: Optional list of target entity types
            enable_cycle_detection: Whether to detect cycles

        Returns:
            List of path information
        """
        if not composite.component_relations:
            return []

        # Special case: single component relation
        if len(composite.component_relations) == 1:
            rel_type = composite.component_relations[0]
            relations = self.kg_connector.get_entity_relations(
                entity_id, rel_type, target_entity_types=target_entity_types
            )

            return [
                {"target_id": relation["target_id"], "path": [relation]} for relation in relations
            ]

        # Handle multi-component relations
        paths = []

        # Start with the first relation
        first_rel = composite.component_relations[0]
        first_relations = self.kg_connector.get_entity_relations(entity_id, first_rel)

        # Keep track of intermediate entities and their paths
        intermediates = [(r["target_id"], [r]) for r in first_relations]

        # Process remaining relations
        for i in range(1, len(composite.component_relations)):
            rel_type = composite.component_relations[i]
            new_intermediates = []

            for int_id, path in intermediates:
                # Get relations of the current type
                next_relations = self.kg_connector.get_entity_relations(int_id, rel_type)

                for relation in next_relations:
                    target_id = relation["target_id"]

                    # Skip cycles if enabled
                    if enable_cycle_detection:
                        cycle_detected = False
                        for r in path:
                            if r["source_id"] == target_id or r["target_id"] == target_id:
                                cycle_detected = True
                                break

                        if cycle_detected:
                            continue

                    # Add to intermediates if not the last relation
                    if i < len(composite.component_relations) - 1:
                        new_intermediates.append((target_id, path + [relation]))
                    else:
                        # Check target entity type if specified
                        if target_entity_types:
                            target_type = self.kg_connector.get_entity_type(target_id)
                            if target_type not in target_entity_types:
                                continue

                        # Add to final paths
                        paths.append({"target_id": target_id, "path": path + [relation]})

            intermediates = new_intermediates

        return paths

    def _infer_vector_similarity_relations(
        self,
        entity_id: str,
        relation_types: Optional[List[str]] = None,
        target_entity_types: Optional[List[str]] = None,
        options: Optional[RelationReasoningOptions] = None,
    ) -> List[ReasonedRelation]:
        """
        Infer relations based on vector similarity.

        Args:
            entity_id: Entity ID
            relation_types: Optional list of relation types to consider
            target_entity_types: Optional list of target entity types
            options: Reasoning options

        Returns:
            List of inferred relations
        """
        if options is None:
            options = RelationReasoningOptions()

        # Check if vectors are available
        if not hasattr(self.kg_connector, "get_entity_vector"):
            return []

        # Get entity vector
        entity_vector = self.kg_connector.get_entity_vector(entity_id)
        if entity_vector is None:
            return []

        # Check cache
        if options.use_cache:
            relation_key = ",".join(sorted(relation_types or []))
            type_key = ",".join(sorted(target_entity_types or []))
            cache_key = (
                f"vector|{entity_id}|{relation_key}|{type_key}|{options.similarity_threshold}"
            )
            cached_result = self.vector_cache.get(cache_key)

            if cached_result is not None:
                return cached_result

        # Get candidates for similarity comparison
        candidates = self._get_similarity_candidates(entity_id, target_entity_types, relation_types)

        if not candidates:
            return []

        # Calculate similarities and infer relations
        inferred_relations = []

        for candidate in candidates:
            candidate_id = candidate["id"]
            candidate_vector = candidate.get("vector")

            if candidate_vector is None:
                continue

            # Calculate similarity
            similarity = cosine_similarity([entity_vector], [candidate_vector])[0][0]

            # Check threshold
            if similarity < options.similarity_threshold:
                continue

            # Determine relation type
            rel_type = candidate.get("relation_type")
            if not rel_type and relation_types:
                rel_type = relation_types[0]

            if not rel_type:
                continue

            # Add inferred relation
            confidence = similarity  # Use similarity as confidence

            inferred_relation = ReasonedRelation(
                source_id=entity_id,
                relation_type=rel_type,
                target_id=candidate_id,
                confidence=confidence,
                weight=1.0,  # Default weight
                reasoning_path=[],
                meta={"inference_type": "vector_similarity", "similarity": similarity},
            )

            inferred_relations.append(inferred_relation)

        # Cache result if enabled
        if options.use_cache:
            self.vector_cache.put(cache_key, inferred_relations)

        return inferred_relations

    def _get_similarity_candidates(
        self,
        entity_id: str,
        target_entity_types: Optional[List[str]] = None,
        relation_types: Optional[List[str]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Get candidates for similarity comparison.

        Args:
            entity_id: Entity ID
            target_entity_types: Optional list of target entity types
            relation_types: Optional list of relation types

        Returns:
            List of candidate entities with vectors
        """
        # Strategy for getting candidates depends on the KB size
        # For small KBs, we can get all entities of the target types
        # For large KBs, we need a more selective approach

        # Try to get candidates from the connector if it supports similarity candidates
        if hasattr(self.kg_connector, "get_similarity_candidates"):
            candidates = self.kg_connector.get_similarity_candidates(
                entity_id, target_entity_types, relation_types
            )

            if candidates:
                return candidates

        # Fallback: Get entities that share some properties with the source entity
        candidates = []

        # Get entity properties
        entity_properties = self.kg_connector.get_entity_properties(entity_id)

        if not entity_properties:
            return []

        # Find entities with similar properties
        # This is a simplified approach - real implementation would be more sophisticated
        for key, value in entity_properties.items():
            if not isinstance(value, (str, int, float, bool)):
                continue

            # Find entities with the same property value
            similar_entities = self.kg_connector.find_entities_by_property(
                key, value, target_entity_types
            )

            for entity in similar_entities:
                if entity["id"] == entity_id:
                    continue

                # Get vector if not already provided
                if "vector" not in entity:
                    entity["vector"] = self.kg_connector.get_entity_vector(entity["id"])

                if entity["vector"] is not None:
                    candidates.append(entity)

        return candidates

    def batch_infer_relations(
        self,
        entity_ids: List[str],
        relation_types: Optional[List[str]] = None,
        target_entity_types: Optional[List[str]] = None,
        options: Optional[RelationReasoningOptions] = None,
    ) -> Dict[str, List[ReasonedRelation]]:
        """
        Batch infer relations for multiple entities.

        Args:
            entity_ids: List of entity IDs
            relation_types: Optional list of relation types to consider
            target_entity_types: Optional list of target entity types
            options: Reasoning options

        Returns:
            Dictionary mapping entity IDs to inferred relations
        """
        if options is None:
            options = RelationReasoningOptions()

        # Use ThreadPoolExecutor for parallel inference
        results = {}

        with ThreadPoolExecutor(max_workers=min(8, len(entity_ids))) as executor:
            future_to_entity = {
                executor.submit(
                    self.infer_relations, entity_id, relation_types, target_entity_types, options
                ): entity_id
                for entity_id in entity_ids
            }

            for future in future_to_entity:
                entity_id = future_to_entity[future]
                try:
                    inferred_relations = future.result()
                    results[entity_id] = inferred_relations
                except Exception as e:
                    logger.error(f"Error inferring relations for entity {entity_id}: {e}")
                    results[entity_id] = []

        return results

    def infer_incremental(
        self,
        entity_id: str,
        updated_relations: List[Dict[str, Any]],
        relation_types: Optional[List[str]] = None,
        target_entity_types: Optional[List[str]] = None,
        options: Optional[RelationReasoningOptions] = None,
    ) -> List[ReasonedRelation]:
        """
        Incrementally infer relations after updates.

        Args:
            entity_id: Entity ID
            updated_relations: List of updated relations
            relation_types: Optional list of relation types to consider
            target_entity_types: Optional list of target entity types
            options: Reasoning options

        Returns:
            List of newly inferred relations
        """
        if options is None:
            options = RelationReasoningOptions()

        # Identify affected relation types
        affected_types = set()

        for relation in updated_relations:
            rel_type = relation.get("relation_type")
            if rel_type:
                affected_types.add(rel_type)

                # Add related types (inverse, composite components, etc.)
                affected_types.update(self._get_related_relation_types(rel_type))

        # Filter relation types to consider
        filtered_types = None

        if relation_types:
            filtered_types = [rt for rt in relation_types if rt in affected_types]
        else:
            filtered_types = list(affected_types)

        if not filtered_types:
            return []

        # Invalidate cache entries for affected relation types
        self._invalidate_entity_caches(entity_id, filtered_types)

        # Run inference with filtered relation types
        return self.infer_relations(entity_id, filtered_types, target_entity_types, options)

    def _get_related_relation_types(self, relation_type: str) -> Set[str]:
        """
        Get relation types related to a given relation type.

        Args:
            relation_type: Relation type

        Returns:
            Set of related relation types
        """
        related_types = set()

        # Check for inverse relations
        definition = self.relation_definitions.get(relation_type)
        if definition and definition.inverse_relation:
            related_types.add(definition.inverse_relation)

        # Check for relation types that have this as their inverse
        for rel_type, rel_def in self.relation_definitions.items():
            if rel_def.inverse_relation == relation_type:
                related_types.add(rel_type)

        # Check for composite relations that include this relation
        for composite_name, composite_def in self.composite_definitions.items():
            if relation_type in composite_def.component_relations:
                related_types.add(composite_name)

        return related_types

    def _invalidate_entity_caches(self, entity_id: str, relation_types: List[str]) -> None:
        """
        Invalidate cache entries for an entity and relation types.

        Args:
            entity_id: Entity ID
            relation_types: List of relation types
        """
        # Get all cache keys for this entity
        keys_to_remove = []

        # Check relation cache
        for key in list(self.relation_cache.cache.keys()):
            if f"entity:{entity_id}" in key:
                keys_to_remove.append(key)

        # Check transitive cache
        for key in list(self.transitive_cache.cache.keys()):
            if entity_id in key and any(rel_type in key for rel_type in relation_types):
                keys_to_remove.append(key)

        # Check composite cache
        for key in list(self.composite_cache.cache.keys()):
            if entity_id in key:
                keys_to_remove.append(key)

        # Remove keys
        for key in keys_to_remove:
            if key in self.relation_cache.cache:
                del self.relation_cache.cache[key]
                if key in self.relation_cache.access_count:
                    del self.relation_cache.access_count[key]

            if key in self.transitive_cache.cache:
                del self.transitive_cache.cache[key]
                if key in self.transitive_cache.access_count:
                    del self.transitive_cache.access_count[key]

            if key in self.composite_cache.cache:
                del self.composite_cache.cache[key]
                if key in self.composite_cache.access_count:
                    del self.composite_cache.access_count[key]

    def materialize_inferred_relations(
        self, relations: List[ReasonedRelation], min_confidence: float = 0.5
    ) -> int:
        """
        Materialize inferred relations in the knowledge graph.

        Args:
            relations: List of relations to materialize
            min_confidence: Minimum confidence threshold

        Returns:
            Number of relations materialized
        """
        # Filter by confidence
        filtered_relations = [r for r in relations if r.confidence >= min_confidence]

        if not filtered_relations:
            return 0

        # Materialize relations
        count = 0

        for relation in filtered_relations:
            # Skip if relation already exists
            if self.kg_connector.has_relation(
                relation.source_id, relation.target_id, relation.relation_type
            ):
                continue

            # Add relation to knowledge graph
            success = self.kg_connector.add_relation(
                source_id=relation.source_id,
                relation_type=relation.relation_type,
                target_id=relation.target_id,
                confidence=relation.confidence,
                weight=relation.weight,
                metadata={
                    "inferred": True,
                    "inference_type": relation.meta.get("inference_type", "unknown"),
                    "materialization_time": time.time(),
                },
            )

            if success:
                count += 1

        return count

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get reasoning statistics.

        Returns:
            Dictionary with statistics
        """
        stats = self.stats.copy()

        # Add cache statistics
        stats.update(
            {
                "relation_cache_size": self.relation_cache.get_size(),
                "transitive_cache_size": self.transitive_cache.get_size(),
                "composite_cache_size": self.composite_cache.get_size(),
                "vector_cache_size": self.vector_cache.get_size(),
                "relation_cache_hit_rate": self.relation_cache.get_hit_rate(),
                "last_cache_cleanup": self.last_cache_cleanup,
            }
        )

        return stats

    def reset_statistics(self) -> None:
        """Reset reasoning statistics."""
        self.stats = {
            "transitive_inferences": 0,
            "symmetric_inferences": 0,
            "inverse_inferences": 0,
            "composite_inferences": 0,
            "vector_inferences": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "total_inferences": 0,
            "inference_time": 0.0,
        }

    def save_definitions(self, file_path: str) -> bool:
        """
        Save relation and composite definitions to file.

        Args:
            file_path: File path

        Returns:
            True if successful, False otherwise
        """
        try:
            # Convert definitions to dictionaries
            relation_defs = {
                name: definition.to_dict() for name, definition in self.relation_definitions.items()
            }

            composite_defs = {
                name: definition.to_dict()
                for name, definition in self.composite_definitions.items()
            }

            # Create data to save
            data = {"relation_definitions": relation_defs, "composite_definitions": composite_defs}

            # Save to file
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)

            return True

        except Exception as e:
            logger.error(f"Error saving definitions: {e}")
            return False

    def load_definitions(self, file_path: str) -> bool:
        """
        Load relation and composite definitions from file.

        Args:
            file_path: File path

        Returns:
            True if successful, False otherwise
        """
        try:
            # Load from file
            with open(file_path, encoding="utf-8") as f:
                data = json.load(f)

            # Load relation definitions
            relation_defs = data.get("relation_definitions", {})
            for name, definition_data in relation_defs.items():
                try:
                    definition = RelationDefinition.from_dict(definition_data)
                    self.relation_definitions[name] = definition
                except Exception as e:
                    logger.error(f"Error loading relation definition {name}: {e}")

            # Load composite definitions
            composite_defs = data.get("composite_definitions", {})
            for name, definition_data in composite_defs.items():
                try:
                    definition = CompositeRelationDefinition.from_dict(definition_data)
                    self.composite_definitions[name] = definition
                except Exception as e:
                    logger.error(f"Error loading composite definition {name}: {e}")

            logger.info(
                f"Loaded {len(relation_defs)} relation definitions and {len(composite_defs)} composite definitions"
            )
            return True

        except Exception as e:
            logger.error(f"Error loading definitions: {e}")
            return False


# Export key classes for easy imports
__all__ = [
    "RelationCache",
    "RelationDefinition",
    "CompositeRelationDefinition",
    "ReasonedRelation",
    "RelationReasoningOptions",
    "EnhancedRelationReasoning",
]
