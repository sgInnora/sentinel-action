"""
Cross-Domain Knowledge Connector for Knowledge Graph System
This module provides capabilities for connecting knowledge across different domains.
"""

import logging
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

import networkx as nx
import numpy as np
from sklearn.metrics.pairwise import cosine_similarity


# Inline constant — original ..common.constants module does not exist
DEFAULT_SIMILARITY_THRESHOLD = 0.7

try:
    from ..common.types import DomainType, EntityType
except ImportError:
    from enum import Enum, auto

    class DomainType(Enum):
        SECURITY = auto()
        NETWORK = auto()
        APPLICATION = auto()

    class EntityType(Enum):
        GENERIC = auto()


try:
    from ..models.entity_model import EntityModel
except ImportError:
    try:
        from ..entity_model import EntityModel
    except ImportError:
        EntityModel = None

try:
    from ..models.relation_model import RelationModel
except ImportError:
    try:
        from ..relation_model import RelationModel
    except ImportError:
        RelationModel = None

try:
    from ..storage.vector_storage_manager import VectorStorageManager
except ImportError:
    try:
        from ..vector_storage import VectorStorageManager
    except ImportError:
        VectorStorageManager = None


logger = logging.getLogger(__name__)


@dataclass
class DomainInfo:
    """Information about a knowledge domain."""

    domain_id: str
    domain_type: DomainType
    description: str
    entity_types: List[EntityType]
    relation_types: List[str]
    vector_namespace: str
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class MetaPath:
    """Represents a meta-path pattern for cross-domain connections."""

    path_name: str
    domain_sequence: List[str]
    entity_type_sequence: List[str]
    relation_sequence: List[str]
    weight: float = 1.0

    def __str__(self) -> str:
        """String representation of the meta-path."""
        path = []
        for i, entity_type in enumerate(self.entity_type_sequence):
            path.append(f"({entity_type})")
            if i < len(self.relation_sequence):
                path.append(f"-[{self.relation_sequence[i]}]->")
        return "".join(path)


@dataclass
class DomainMapping:
    """Mapping between concepts in different domains."""

    source_domain: str
    target_domain: str
    entity_mappings: Dict[str, str]  # source entity type -> target entity type
    relation_mappings: Dict[str, str]  # source relation -> target relation
    similarity_function: str = "cosine"  # Name of similarity function to use
    confidence_threshold: float = 0.7
    metadata: Dict[str, Any] = field(default_factory=dict)


class CrossDomainConnector:
    """
    Enhanced cross-domain knowledge connector for the knowledge graph system.

    This class provides advanced methods for connecting knowledge across different domains,
    including:

    1. Meta-path based cross-domain connections
    2. Knowledge transfer pattern mining
    3. Domain mapping and alignment
    4. Context-aware similarity measures
    5. Analogical reasoning across domains
    """

    def __init__(
        self,
        vector_storage: VectorStorageManager,
        similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
    ):
        self.vector_storage = vector_storage
        self.similarity_threshold = similarity_threshold
        self.domains = {}  # Map of domain IDs to DomainInfo objects
        self.meta_paths = []  # List of registered meta-paths
        self.domain_mappings = []  # List of domain mappings
        self.domain_graphs = {}  # Cache of domain-specific graph representations
        self.logger = logging.getLogger(__name__)

        # Register default similarity functions
        self.similarity_functions = {
            "cosine": self._cosine_similarity,
            "dot_product": self._dot_product,
            "euclidean": self._euclidean_similarity,
            "weighted_cosine": self._weighted_cosine_similarity,
        }

    def register_domain(self, domain_info: DomainInfo) -> None:
        """Register a new knowledge domain in the system."""
        if domain_info.domain_id in self.domains:
            self.logger.warning(f"Domain already registered: {domain_info.domain_id}. Updating.")

        self.domains[domain_info.domain_id] = domain_info
        self.logger.info(f"Registered domain: {domain_info.domain_id}")

    def register_meta_path(self, meta_path: MetaPath) -> None:
        """Register a new meta-path pattern for cross-domain connections."""
        # Validate domain sequence
        for domain_id in meta_path.domain_sequence:
            if domain_id not in self.domains:
                raise ValueError(f"Unknown domain in meta-path: {domain_id}")

        self.meta_paths.append(meta_path)
        self.logger.info(f"Registered meta-path: {meta_path.path_name}")

    def register_domain_mapping(self, mapping: DomainMapping) -> None:
        """Register a mapping between domains."""
        if mapping.source_domain not in self.domains:
            raise ValueError(f"Unknown source domain: {mapping.source_domain}")

        if mapping.target_domain not in self.domains:
            raise ValueError(f"Unknown target domain: {mapping.target_domain}")

        if mapping.similarity_function not in self.similarity_functions:
            raise ValueError(f"Unknown similarity function: {mapping.similarity_function}")

        self.domain_mappings.append(mapping)
        self.logger.info(
            f"Registered domain mapping: {mapping.source_domain} -> {mapping.target_domain}"
        )

    def register_similarity_function(
        self,
        name: str,
        function: Callable[[np.ndarray, np.ndarray, Optional[Dict[str, Any]]], float],
    ) -> None:
        """Register a custom similarity function."""
        self.similarity_functions[name] = function
        self.logger.info(f"Registered custom similarity function: {name}")

    def _cosine_similarity(
        self, vec1: np.ndarray, vec2: np.ndarray, context: Optional[Dict[str, Any]] = None
    ) -> float:
        """Calculate cosine similarity between two vectors."""
        vec1 = vec1.reshape(1, -1)
        vec2 = vec2.reshape(1, -1)
        return float(cosine_similarity(vec1, vec2)[0, 0])

    def _dot_product(
        self, vec1: np.ndarray, vec2: np.ndarray, context: Optional[Dict[str, Any]] = None
    ) -> float:
        """Calculate dot product similarity between two vectors."""
        return float(np.dot(vec1, vec2) / (np.linalg.norm(vec1) * np.linalg.norm(vec2)))

    def _euclidean_similarity(
        self, vec1: np.ndarray, vec2: np.ndarray, context: Optional[Dict[str, Any]] = None
    ) -> float:
        """Calculate similarity based on Euclidean distance."""
        distance = np.linalg.norm(vec1 - vec2)
        return float(1.0 / (1.0 + distance))

    def _weighted_cosine_similarity(
        self, vec1: np.ndarray, vec2: np.ndarray, context: Optional[Dict[str, Any]] = None
    ) -> float:
        """Calculate weighted cosine similarity using context weights."""
        if not context or "feature_weights" not in context:
            return self._cosine_similarity(vec1, vec2)

        weights = context["feature_weights"]
        if len(weights) != len(vec1):
            self.logger.warning(
                f"Feature weights dimension mismatch: {len(weights)} vs {len(vec1)}"
            )
            return self._cosine_similarity(vec1, vec2)

        # Apply weights to vectors
        weighted_vec1 = vec1 * weights
        weighted_vec2 = vec2 * weights

        return self._cosine_similarity(weighted_vec1, weighted_vec2)

    def build_domain_graph(self, domain_id: str) -> nx.DiGraph:
        """Build a NetworkX graph representation of a domain."""
        if domain_id not in self.domains:
            raise ValueError(f"Unknown domain: {domain_id}")

        # Check if we have a cached graph
        if domain_id in self.domain_graphs:
            return self.domain_graphs[domain_id]

        domain_info = self.domains[domain_id]
        graph = nx.DiGraph()

        # This is a simplified implementation
        # In practice, you would query the knowledge graph to get actual entities and relations
        # For demonstration purposes, we'll create a skeleton graph structure

        # Add dummy nodes and edges for illustration
        graph.add_node(
            "entity1", type=domain_info.entity_types[0] if domain_info.entity_types else "Unknown"
        )
        graph.add_node(
            "entity2", type=domain_info.entity_types[0] if domain_info.entity_types else "Unknown"
        )

        if domain_info.relation_types:
            graph.add_edge("entity1", "entity2", type=domain_info.relation_types[0])

        # Cache and return
        self.domain_graphs[domain_id] = graph
        return graph

    def find_cross_domain_connections(
        self,
        source_entity_id: str,
        source_domain_id: str,
        target_domain_id: str,
        max_paths: int = 5,
        min_similarity: float = None,
    ) -> List[Dict[str, Any]]:
        """
        Find connections between entities across different domains.

        Args:
            source_entity_id: ID of the source entity
            source_domain_id: ID of the source domain
            target_domain_id: ID of the target domain
            max_paths: Maximum number of paths to return
            min_similarity: Minimum similarity threshold (overrides default)

        Returns:
            List of dictionaries describing cross-domain connections
        """
        if source_domain_id not in self.domains:
            raise ValueError(f"Unknown source domain: {source_domain_id}")

        if target_domain_id not in self.domains:
            raise ValueError(f"Unknown target domain: {target_domain_id}")

        threshold = min_similarity if min_similarity is not None else self.similarity_threshold

        # Find applicable meta-paths for these domains
        applicable_meta_paths = [
            mp
            for mp in self.meta_paths
            if mp.domain_sequence[0] == source_domain_id
            and mp.domain_sequence[-1] == target_domain_id
        ]

        if not applicable_meta_paths:
            self.logger.warning(
                f"No meta-paths defined between {source_domain_id} and {target_domain_id}"
            )
            return []

        # Find applicable domain mappings
        applicable_mappings = [
            m
            for m in self.domain_mappings
            if m.source_domain == source_domain_id and m.target_domain == target_domain_id
        ]

        if not applicable_mappings and len(applicable_meta_paths) == 0:
            self.logger.warning(
                f"No mappings or meta-paths defined between {source_domain_id} and {target_domain_id}"
            )
            return []

        # In a real implementation, you would:
        # 1. Retrieve the source entity's vector representation
        # 2. Follow meta-paths to find candidate target entities
        # 3. Calculate similarities between source and target entities
        # 4. Return the most similar connections

        # For demonstration, we'll return a sample result
        connections = []

        for i in range(min(3, max_paths)):
            connections.append(
                {
                    "source_entity_id": source_entity_id,
                    "target_entity_id": f"target_entity_{i}",
                    "meta_path": (
                        applicable_meta_paths[0].path_name
                        if applicable_meta_paths
                        else "direct_mapping"
                    ),
                    "similarity": 0.8 - (i * 0.1),  # Sample decreasing similarity
                    "mapping": (
                        applicable_mappings[0].metadata.get("name", "default")
                        if applicable_mappings
                        else None
                    ),
                    "path_entities": [f"intermediate_entity_{j}" for j in range(2)],
                    "confidence": 0.75 - (i * 0.1),
                }
            )

        return sorted(connections, key=lambda x: x["similarity"], reverse=True)

    def find_meta_paths(
        self,
        source_domain_id: str,
        target_domain_id: str,
        max_length: int = 3,
        min_support: int = 5,
    ) -> List[Dict[str, Any]]:
        """
        Discover meta-paths between domains based on existing connections.

        Args:
            source_domain_id: ID of the source domain
            target_domain_id: ID of the target domain
            max_length: Maximum path length to consider
            min_support: Minimum number of instances to consider a meta-path valid

        Returns:
            List of dictionaries describing discovered meta-paths
        """
        if source_domain_id not in self.domains:
            raise ValueError(f"Unknown source domain: {source_domain_id}")

        if target_domain_id not in self.domains:
            raise ValueError(f"Unknown target domain: {target_domain_id}")

        # In a real implementation, you would:
        # 1. Analyze the knowledge graph to find recurring patterns of connections
        # 2. Group these patterns by entity and relation types
        # 3. Count the frequency of each pattern
        # 4. Return patterns that exceed the minimum support threshold

        # For demonstration, we'll return sample meta-paths
        discovered_paths = []

        source_domain = self.domains[source_domain_id]
        target_domain = self.domains[target_domain_id]

        # Generate a sample meta-path
        if source_domain.entity_types and target_domain.entity_types:
            for i in range(min(2, max_length)):
                path = {
                    "path_name": f"discovered_path_{i + 1}",
                    "domain_sequence": [source_domain_id, target_domain_id],
                    "entity_type_sequence": [
                        source_domain.entity_types[0].value,
                        target_domain.entity_types[0].value,
                    ],
                    "relation_sequence": ["RELATED_TO"],
                    "support": min_support + i * 5,
                    "confidence": 0.7 + i * 0.1,
                }
                discovered_paths.append(path)

        return discovered_paths

    def transfer_knowledge(
        self,
        source_domain_id: str,
        target_domain_id: str,
        entity_type: str,
        relation_type: str,
        confidence_threshold: float = 0.7,
    ) -> Dict[str, Any]:
        """
        Transfer knowledge patterns from source to target domain.

        Args:
            source_domain_id: ID of the source domain
            target_domain_id: ID of the target domain
            entity_type: Type of entities to transfer knowledge about
            relation_type: Type of relation to transfer knowledge about
            confidence_threshold: Minimum confidence for knowledge transfer

        Returns:
            Dictionary with transfer statistics
        """
        if source_domain_id not in self.domains:
            raise ValueError(f"Unknown source domain: {source_domain_id}")

        if target_domain_id not in self.domains:
            raise ValueError(f"Unknown target domain: {target_domain_id}")

        # Find applicable domain mapping
        mapping = next(
            (
                m
                for m in self.domain_mappings
                if m.source_domain == source_domain_id and m.target_domain == target_domain_id
            ),
            None,
        )

        if not mapping:
            self.logger.warning(
                f"No mapping defined between {source_domain_id} and {target_domain_id}"
            )
            return {
                "transferred_patterns": 0,
                "transferred_relations": 0,
                "transferred_entities": 0,
                "confidence": 0.0,
                "status": "failed",
                "reason": "no_mapping",
            }

        # In a real implementation, you would:
        # 1. Identify knowledge patterns in the source domain
        # 2. Map these patterns to the target domain using the domain mapping
        # 3. Apply the patterns in the target domain with appropriate confidence scores
        # 4. Return statistics about the knowledge transfer

        # For demonstration, we'll return sample statistics
        return {
            "transferred_patterns": 15,
            "transferred_relations": 45,
            "transferred_entities": 30,
            "confidence": 0.85,
            "status": "success",
            "mapping_used": mapping.metadata.get("name", "default"),
        }

    def find_analogies(
        self,
        source_domain_id: str,
        source_entity_id_a: str,
        source_entity_id_b: str,
        target_domain_id: str,
        target_entity_id_a: str,
        max_candidates: int = 10,
    ) -> List[Dict[str, Any]]:
        """
        Find analogies across domains using the structure A:B::C:?

        Args:
            source_domain_id: ID of the source domain
            source_entity_id_a: ID of source entity A
            source_entity_id_b: ID of source entity B
            target_domain_id: ID of the target domain
            target_entity_id_a: ID of target entity C (analogous to A)
            max_candidates: Maximum number of candidates to return

        Returns:
            List of dictionaries describing candidate analogies
        """
        if source_domain_id not in self.domains:
            raise ValueError(f"Unknown source domain: {source_domain_id}")

        if target_domain_id not in self.domains:
            raise ValueError(f"Unknown target domain: {target_domain_id}")

        # In a real implementation, you would:
        # 1. Compute the "relation" between A and B in the source domain
        # 2. Find entities in the target domain that have a similar relation to C
        # 3. Rank candidates by similarity to the expected relation
        # 4. Return the top candidates

        # For demonstration, we'll return sample candidates
        candidates = []

        for i in range(min(5, max_candidates)):
            candidates.append(
                {
                    "entity_id": f"target_entity_b_{i}",
                    "analogy_score": 0.9 - (i * 0.1),
                    "explanation": f"This entity relates to {target_entity_id_a} similarly to how {source_entity_id_b} relates to {source_entity_id_a}",
                    "confidence": 0.85 - (i * 0.1),
                }
            )

        return sorted(candidates, key=lambda x: x["analogy_score"], reverse=True)

    def extract_domain_specific_context(
        self, domain_id: str, entity_ids: List[str], relation_types: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Extract domain-specific context for a set of entities.

        Args:
            domain_id: ID of the domain
            entity_ids: List of entity IDs to extract context for
            relation_types: Optional list of relation types to consider

        Returns:
            Dictionary with domain-specific context information
        """
        if domain_id not in self.domains:
            raise ValueError(f"Unknown domain: {domain_id}")

        domain_info = self.domains[domain_id]

        # In a real implementation, you would:
        # 1. Retrieve the subgraph containing the specified entities
        # 2. Analyze the structure and properties of this subgraph
        # 3. Extract relevant statistics and patterns
        # 4. Return a context dictionary that can be used for similarity calculations

        # For demonstration, we'll return a sample context
        return {
            "domain_id": domain_id,
            "domain_type": domain_info.domain_type.value,
            "entity_count": len(entity_ids),
            "relation_types": relation_types or domain_info.relation_types,
            "feature_weights": np.random.uniform(
                0.5, 1.5, 768
            ),  # Sample weights for a 768-dim vector
            "context_entities": entity_ids,
            "domain_importance": {"centrality": 0.8, "connectivity": 0.7, "density": 0.6},
        }

    def evaluate_cross_domain_connections(
        self,
        source_domain_id: str,
        target_domain_id: str,
        evaluation_data: List[Tuple[str, str, bool]],
        meta_path_name: Optional[str] = None,
    ) -> Dict[str, float]:
        """
        Evaluate the quality of cross-domain connections.

        Args:
            source_domain_id: ID of the source domain
            target_domain_id: ID of the target domain
            evaluation_data: List of (source_id, target_id, is_correct) triples
            meta_path_name: Optional name of meta-path to evaluate

        Returns:
            Dictionary with evaluation metrics
        """
        if source_domain_id not in self.domains:
            raise ValueError(f"Unknown source domain: {source_domain_id}")

        if target_domain_id not in self.domains:
            raise ValueError(f"Unknown target domain: {target_domain_id}")

        if meta_path_name:
            meta_path = next((mp for mp in self.meta_paths if mp.path_name == meta_path_name), None)
            if not meta_path:
                raise ValueError(f"Unknown meta-path: {meta_path_name}")

        # In a real implementation, you would:
        # 1. Use each source entity to find predicted target entities
        # 2. Compare predictions with ground truth in evaluation_data
        # 3. Calculate precision, recall, F1, etc.

        # For demonstration, we'll return sample metrics
        true_positives = sum(1 for _, _, is_correct in evaluation_data if is_correct)
        total = len(evaluation_data)

        precision = true_positives / total if total > 0 else 0.0
        recall = precision  # Simplified for demonstration
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

        return {
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "accuracy": precision,
            "sample_size": total,
            "meta_path": meta_path_name,
        }

    def mine_knowledge_transfer_patterns(
        self,
        source_domain_id: str,
        target_domain_id: str,
        min_support: int = 5,
        min_confidence: float = 0.7,
    ) -> List[Dict[str, Any]]:
        """
        Mine patterns for knowledge transfer between domains.

        Args:
            source_domain_id: ID of the source domain
            target_domain_id: ID of the target domain
            min_support: Minimum number of instances to consider a pattern valid
            min_confidence: Minimum confidence for a valid pattern

        Returns:
            List of dictionaries describing discovered patterns
        """
        if source_domain_id not in self.domains:
            raise ValueError(f"Unknown source domain: {source_domain_id}")

        if target_domain_id not in self.domains:
            raise ValueError(f"Unknown target domain: {target_domain_id}")

        # In a real implementation, you would:
        # 1. Analyze existing connections between the two domains
        # 2. Identify recurring patterns of entity and relation types
        # 3. Calculate support and confidence for each pattern
        # 4. Return patterns that meet the minimum thresholds

        # For demonstration, we'll return sample patterns
        patterns = []

        source_domain = self.domains[source_domain_id]
        target_domain = self.domains[target_domain_id]

        if source_domain.entity_types and target_domain.entity_types:
            for i in range(3):
                pattern = {
                    "pattern_id": f"pattern_{i + 1}",
                    "source_types": [source_domain.entity_types[0].value],
                    "target_types": [target_domain.entity_types[0].value],
                    "relation_path": ["RELATED_TO"],
                    "support": min_support + i * 3,
                    "confidence": min_confidence + i * 0.05,
                    "lift": 1.2 + i * 0.1,
                    "sample_instances": [
                        (f"source_entity_{j}", f"target_entity_{j}") for j in range(2)
                    ],
                }
                patterns.append(pattern)

        return sorted(patterns, key=lambda x: x["confidence"], reverse=True)
