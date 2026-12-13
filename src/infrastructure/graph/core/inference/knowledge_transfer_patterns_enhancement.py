"""
Enhanced Knowledge Transfer Patterns module.

This module contains advanced classes and methods for discovering, evaluating,
and applying knowledge transfer patterns across different domains. It enhances
the base functionality provided in domain_transfer_patterns.py with more
sophisticated pattern mining, confidence scoring, and application strategies.

Author: Innora Team
Date: 2025-05-08
"""

import logging
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import networkx as nx
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import precision_recall_fscore_support
from sklearn.model_selection import train_test_split

from .cross_domain import DomainInfo, DomainMapping, MetaPath
from .cross_domain_connector import CrossDomainConnector
from .domain_transfer_patterns import DomainTransferPattern, DomainTransferPatternMiner
from .utils import cosine_similarity, entity_to_embedding


# Configure logger
logger = logging.getLogger(__name__)


class PatternFeature:
    """Class to represent features of a transfer pattern for evaluation."""

    def __init__(
        self, pattern: DomainTransferPattern, source_domain: str, target_domain: str
    ) -> None:
        """
        Initialize a PatternFeature.

        Args:
            pattern: The domain transfer pattern
            source_domain: The source domain
            target_domain: The target domain
        """
        self.pattern = pattern
        self.source_domain = source_domain
        self.target_domain = target_domain
        self.features = {}
        self._extract_basic_features()

    def _extract_basic_features(self) -> None:
        """Extract basic pattern features for evaluation."""
        # Pattern structure features
        self.features["path_length"] = len(self.pattern.meta_path.path)
        self.features["distinct_node_types"] = len(
            set(node.node_type for node in self.pattern.meta_path.path)
        )
        self.features["distinct_edge_types"] = len(
            set(edge.edge_type for edge in self.pattern.meta_path.edges())
        )

        # Pattern usage features
        self.features["usage_count"] = self.pattern.usage_count
        self.features["success_rate"] = self.pattern.success_count / max(
            self.pattern.usage_count, 1
        )

        # Domain features
        self.features["cross_domain_jumps"] = self._count_domain_transitions()

    def _count_domain_transitions(self) -> int:
        """Count the number of transitions between domains in the pattern."""
        transitions = 0
        current_domain = self.source_domain

        for node in self.pattern.meta_path.path:
            node_domain = node.domain if hasattr(node, "domain") else current_domain
            if node_domain != current_domain:
                transitions += 1
                current_domain = node_domain

        return transitions

    def update_with_confidence_metrics(
        self, accuracy: float, precision: float, recall: float, f1_score: float
    ) -> None:
        """
        Update features with confidence metrics from pattern evaluation.

        Args:
            accuracy: Accuracy score of the pattern
            precision: Precision score of the pattern
            recall: Recall score of the pattern
            f1_score: F1 score of the pattern
        """
        self.features["accuracy"] = accuracy
        self.features["precision"] = precision
        self.features["recall"] = recall
        self.features["f1_score"] = f1_score

    def get_feature_vector(self) -> np.ndarray:
        """
        Get pattern features as a numerical vector.

        Returns:
            Feature vector as numpy array
        """
        # Ensure features are in a consistent order
        feature_keys = sorted(self.features.keys())
        return np.array([self.features[key] for key in feature_keys])

    def get_feature_dict(self) -> Dict[str, float]:
        """
        Get pattern features as a dictionary.

        Returns:
            Dictionary of feature name to value
        """
        return self.features


class EnhancedPatternEvaluator:
    """Class for evaluating the quality and reliability of transfer patterns."""

    def __init__(self, kg_connector: Any) -> None:
        """
        Initialize a pattern evaluator.

        Args:
            kg_connector: Connector to the knowledge graph
        """
        self.kg_connector = kg_connector
        self.pattern_scores = {}  # Pattern ID to score mapping
        self.pattern_features = {}  # Pattern ID to PatternFeature mapping
        self.classifier = RandomForestClassifier(n_estimators=100, random_state=42)
        self.is_trained = False

    def evaluate_pattern(
        self,
        pattern: DomainTransferPattern,
        source_domain: str,
        target_domain: str,
        test_entities: Optional[List[str]] = None,
        min_test_cases: int = 50,
    ) -> Dict[str, float]:
        """
        Evaluate a pattern by testing its effectiveness on entities.

        Args:
            pattern: The pattern to evaluate
            source_domain: Source domain name
            target_domain: Target domain name
            test_entities: List of entity IDs to test on (if None, samples from KG)
            min_test_cases: Minimum number of test cases to evaluate

        Returns:
            Dictionary with evaluation metrics
        """
        # If no test entities provided, sample from the knowledge graph
        if test_entities is None or len(test_entities) < min_test_cases:
            sampled_entities = self._sample_entities(source_domain, min_test_cases)
            if test_entities:
                # Combine provided and sampled entities
                test_entities = list(set(test_entities + sampled_entities))
            else:
                test_entities = sampled_entities

        # Apply pattern to test entities and collect results
        results = []
        for entity_id in test_entities:
            # Get known connections through any means
            known_connections = self._get_known_connections(entity_id, target_domain)

            # Apply the pattern to get predicted connections
            predicted_connections = self._apply_pattern(pattern, entity_id)

            # Compare results
            true_positives = len(set(predicted_connections) & set(known_connections))
            false_positives = len(set(predicted_connections) - set(known_connections))
            false_negatives = len(set(known_connections) - set(predicted_connections))

            # Record individual result
            results.append(
                {
                    "entity_id": entity_id,
                    "true_positives": true_positives,
                    "false_positives": false_positives,
                    "false_negatives": false_negatives,
                    "precision": true_positives / max(true_positives + false_positives, 1),
                    "recall": true_positives / max(true_positives + false_negatives, 1),
                }
            )

        # Calculate overall metrics
        total_tp = sum(r["true_positives"] for r in results)
        total_fp = sum(r["false_positives"] for r in results)
        total_fn = sum(r["false_negatives"] for r in results)

        precision = total_tp / max(total_tp + total_fp, 1)
        recall = total_tp / max(total_tp + total_fn, 1)
        f1 = 2 * precision * recall / max(precision + recall, 1e-10)
        accuracy = total_tp / max(total_tp + total_fp + total_fn, 1)

        # Create and store pattern features
        pattern_feature = PatternFeature(pattern, source_domain, target_domain)
        pattern_feature.update_with_confidence_metrics(accuracy, precision, recall, f1)
        self.pattern_features[pattern.id] = pattern_feature

        # Calculate overall score and store
        pattern_score = self._calculate_pattern_score(pattern_feature)
        self.pattern_scores[pattern.id] = pattern_score

        # Return evaluation metrics
        return {
            "accuracy": accuracy,
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "overall_score": pattern_score,
            "total_test_cases": len(test_entities),
            "true_positives": total_tp,
            "false_positives": total_fp,
            "false_negatives": total_fn,
        }

    def _sample_entities(self, domain: str, sample_size: int) -> List[str]:
        """
        Sample entities from a domain for pattern testing.

        Args:
            domain: Domain to sample from
            sample_size: Number of entities to sample

        Returns:
            List of entity IDs
        """
        # Query the knowledge graph for entities of the given domain
        domain_entities = self.kg_connector.get_entities_by_domain(domain)

        # If not enough entities, return all available
        if len(domain_entities) <= sample_size:
            return domain_entities

        # Otherwise sample randomly
        return np.random.choice(domain_entities, size=sample_size, replace=False).tolist()

    def _get_known_connections(self, entity_id: str, target_domain: str) -> List[str]:
        """
        Get known connections from the entity to the target domain.

        Args:
            entity_id: Source entity ID
            target_domain: Target domain name

        Returns:
            List of connected entity IDs in the target domain
        """
        # Use KG connector to find connections to the target domain
        connected_entities = self.kg_connector.get_connected_entities(
            entity_id, target_domain=target_domain
        )
        return [e.id for e in connected_entities]

    def _apply_pattern(self, pattern: DomainTransferPattern, entity_id: str) -> List[str]:
        """
        Apply a pattern to an entity to get predicted connections.

        Args:
            pattern: Pattern to apply
            entity_id: Source entity ID

        Returns:
            List of predicted connected entity IDs
        """
        # Use the pattern to predict connections
        results = pattern.apply(entity_id, kg_connector=self.kg_connector)
        return [r.id for r in results]

    def _calculate_pattern_score(self, pattern_feature: PatternFeature) -> float:
        """
        Calculate an overall score for a pattern based on its features.

        Args:
            pattern_feature: Features of the pattern

        Returns:
            Overall score between 0 and 1
        """
        features = pattern_feature.get_feature_dict()

        # If we have trained a classifier, use it
        if self.is_trained:
            # Extract feature vector in the expected order
            feature_vec = pattern_feature.get_feature_vector()
            # Get prediction probability
            prob = self.classifier.predict_proba([feature_vec])[0][1]
            return float(prob)

        # Otherwise use a simple weighted combination of metrics
        weights = {
            "accuracy": 0.25,
            "precision": 0.25,
            "recall": 0.25,
            "f1_score": 0.25,
            "success_rate": 0.15,
            "usage_count": 0.1,  # Normalized by log scale in the calculation
        }

        base_score = sum(
            weights.get(k, 0) * features.get(k, 0) for k in weights.keys() if k != "usage_count"
        )

        # Add usage count with logarithmic scaling
        if "usage_count" in features and features["usage_count"] > 0:
            usage_factor = np.log1p(features["usage_count"]) / np.log1p(
                100
            )  # Normalize to [0,1] assuming 100 is high
            base_score += weights["usage_count"] * min(usage_factor, 1.0)

        return min(max(base_score, 0.0), 1.0)  # Ensure score is between 0 and 1

    def train_evaluator(
        self,
        patterns: List[DomainTransferPattern],
        source_domains: List[str],
        target_domains: List[str],
        labels: List[int],
    ) -> Dict[str, float]:
        """
        Train the pattern evaluator using labeled pattern data.

        Args:
            patterns: List of patterns
            source_domains: List of source domains (same length as patterns)
            target_domains: List of target domains (same length as patterns)
            labels: Binary labels (1=good, 0=poor) for each pattern

        Returns:
            Dictionary with training metrics
        """
        # Create features for each pattern
        X = []
        for i, pattern in enumerate(patterns):
            feature = PatternFeature(pattern, source_domains[i], target_domains[i])
            # Apply pattern to get evaluation metrics
            evaluation = self.evaluate_pattern(pattern, source_domains[i], target_domains[i])

            # Update features with evaluation metrics
            feature.update_with_confidence_metrics(
                evaluation["accuracy"],
                evaluation["precision"],
                evaluation["recall"],
                evaluation["f1_score"],
            )

            # Add to training data
            X.append(feature.get_feature_vector())

        # Convert to numpy arrays
        X = np.array(X)
        y = np.array(labels)

        # Split data for training and validation
        X_train, X_val, y_train, y_val = train_test_split(X, y, test_size=0.2, random_state=42)

        # Train the classifier
        self.classifier.fit(X_train, y_train)

        # Evaluate on validation set
        y_pred = self.classifier.predict(X_val)
        precision, recall, f1, _ = precision_recall_fscore_support(y_val, y_pred, average="binary")

        # Mark as trained
        self.is_trained = True

        return {
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "training_samples": len(X_train),
            "validation_samples": len(X_val),
        }

    def get_pattern_score(self, pattern_id: str) -> float:
        """
        Get the score for a specific pattern.

        Args:
            pattern_id: ID of the pattern

        Returns:
            Score between 0 and 1, or 0 if pattern not evaluated
        """
        return self.pattern_scores.get(pattern_id, 0.0)

    def get_top_patterns(self, n: int = 10) -> List[Tuple[str, float]]:
        """
        Get the top N patterns by score.

        Args:
            n: Number of patterns to return

        Returns:
            List of (pattern_id, score) tuples
        """
        sorted_patterns = sorted(self.pattern_scores.items(), key=lambda x: x[1], reverse=True)
        return sorted_patterns[:n]


class EnhancedPatternMiner(DomainTransferPatternMiner):
    """Enhanced version of pattern miner with advanced mining capabilities."""

    def __init__(
        self,
        kg_connector: Any,
        min_support: float = 0.01,
        min_confidence: float = 0.3,
        use_ml: bool = True,
    ):
        """
        Initialize enhanced pattern miner.

        Args:
            kg_connector: Knowledge graph connector
            min_support: Minimum support threshold for pattern mining
            min_confidence: Minimum confidence threshold for pattern acceptance
            use_ml: Whether to use ML for pattern evaluation
        """
        super().__init__(kg_connector, min_support, min_confidence)
        self.pattern_evaluator = EnhancedPatternEvaluator(kg_connector)
        self.use_ml = use_ml
        self.pattern_clusters = {}  # Clusters of similar patterns

    def mine_transfer_patterns(
        self,
        source_domain: str,
        target_domain: str,
        max_path_length: int = 5,
        min_pattern_count: int = 10,
        sample_size: int = 1000,
    ) -> List[DomainTransferPattern]:
        """
        Mine transfer patterns between source and target domains.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            max_path_length: Maximum length of meta-paths to consider
            min_pattern_count: Minimum number of patterns to mine
            sample_size: Number of entities to sample for mining

        Returns:
            List of mined transfer patterns
        """
        logger.info(f"Mining enhanced transfer patterns from {source_domain} to {target_domain}")

        # Sample entities from source domain
        entities = self._sample_source_entities(source_domain, sample_size)
        if not entities:
            logger.warning(f"No entities found in domain {source_domain}")
            return []

        # Find paths from sampled entities to target domain
        all_paths = []
        connected_entities = 0

        for entity_id in entities:
            # Find all paths to target domain within max length
            paths = self._find_paths_to_target(entity_id, target_domain, max_length=max_path_length)

            if paths:
                connected_entities += 1
                all_paths.extend(paths)

        # If no paths found, return empty list
        if not all_paths:
            logger.warning(f"No paths found from {source_domain} to {target_domain}")
            return []

        # Calculate connectivity ratio
        connectivity_ratio = connected_entities / len(entities)
        logger.info(
            f"Connectivity ratio: {connectivity_ratio:.2f} "
            f"({connected_entities}/{len(entities)} entities connected)"
        )

        # Extract patterns from paths
        patterns = self._extract_patterns(all_paths)

        # Filter patterns by support and confidence
        filtered_patterns = self._filter_patterns(
            patterns, self.min_support * connectivity_ratio, self.min_confidence
        )

        # If patterns are fewer than minimum, lower thresholds adaptively
        if len(filtered_patterns) < min_pattern_count and patterns:
            # Sort patterns by support
            sorted_patterns = sorted(patterns, key=lambda p: p.support, reverse=True)
            # Take top min_pattern_count patterns
            filtered_patterns = sorted_patterns[:min_pattern_count]

        # Evaluate and score patterns
        self._evaluate_patterns(filtered_patterns, source_domain, target_domain)

        # Cluster similar patterns
        self._cluster_patterns(filtered_patterns)

        # Return patterns sorted by score
        return sorted(
            filtered_patterns,
            key=lambda p: self.pattern_evaluator.get_pattern_score(p.id),
            reverse=True,
        )

    def _sample_source_entities(self, domain: str, sample_size: int) -> List[str]:
        """
        Sample entities from source domain, prioritizing those with connections.

        Args:
            domain: Domain to sample from
            sample_size: Number of entities to sample

        Returns:
            List of entity IDs
        """
        # Get all entities from the domain
        all_entities = self.kg_connector.get_entities_by_domain(domain)
        if not all_entities:
            return []

        # If fewer entities than sample size, return all
        if len(all_entities) <= sample_size:
            return all_entities

        # Try to get entities that have cross-domain connections
        connected_entities = []
        for entity_id in all_entities:
            # Check if entity has any cross-domain connections
            if self.kg_connector.has_cross_domain_connections(entity_id):
                connected_entities.append(entity_id)
                # Break if we have enough connected entities
                if len(connected_entities) >= sample_size:
                    break

        # If we have enough connected entities, return them
        if len(connected_entities) >= sample_size:
            return connected_entities

        # Otherwise, supplement with random entities
        remaining_entities = list(set(all_entities) - set(connected_entities))
        random_entities = np.random.choice(
            remaining_entities,
            size=min(sample_size - len(connected_entities), len(remaining_entities)),
            replace=False,
        ).tolist()

        return connected_entities + random_entities

    def _find_paths_to_target(
        self, entity_id: str, target_domain: str, max_length: int = 5
    ) -> List[List[Dict]]:
        """
        Find all paths from entity to target domain.

        Args:
            entity_id: Source entity ID
            target_domain: Target domain name
            max_length: Maximum path length

        Returns:
            List of paths, where each path is a list of node dictionaries
        """
        # Implementation depends on the knowledge graph structure
        # This is a placeholder for the actual implementation
        paths = self.kg_connector.find_paths(
            source_id=entity_id, target_domain=target_domain, max_length=max_length
        )

        # Convert paths to standard format if needed
        standardized_paths = []
        for path in paths:
            std_path = []
            for node in path:
                if isinstance(node, dict):
                    std_path.append(node)
                else:
                    # Convert node object to dictionary
                    std_path.append(
                        {
                            "id": node.id if hasattr(node, "id") else str(node),
                            "type": node.node_type if hasattr(node, "node_type") else "unknown",
                            "domain": node.domain if hasattr(node, "domain") else "unknown",
                        }
                    )
            standardized_paths.append(std_path)

        return standardized_paths

    def _extract_patterns(self, paths: List[List[Dict]]) -> List[DomainTransferPattern]:
        """
        Extract transfer patterns from paths.

        Args:
            paths: List of paths, where each path is a list of node dictionaries

        Returns:
            List of transfer patterns
        """
        # Convert paths to meta-paths
        meta_paths = []
        for path in paths:
            # Extract node types and edge types to form meta-path
            node_types = [node["type"] for node in path]
            # Assuming consecutive nodes are connected by edges
            edge_types = []
            for i in range(len(path) - 1):
                # Get edge type from KG or use default
                edge_type = self.kg_connector.get_edge_type(path[i]["id"], path[i + 1]["id"])
                edge_types.append(edge_type if edge_type else "connected_to")

            # Create meta-path
            meta_path = MetaPath(node_types, edge_types)
            meta_paths.append(meta_path)

        # Group paths by meta-path structure
        meta_path_groups = defaultdict(list)
        for i, meta_path in enumerate(meta_paths):
            # Use string representation as key
            key = str(meta_path)
            meta_path_groups[key].append(i)

        # Create patterns from meta-path groups
        patterns = []
        for key, indices in meta_path_groups.items():
            # Create meta-path from first path in group
            meta_path = meta_paths[indices[0]]

            # Calculate support
            support = len(indices) / len(paths)

            # Create pattern
            pattern = DomainTransferPattern(
                meta_path=meta_path,
                support=support,
                confidence=1.0,  # Will be updated in evaluation
                usage_count=len(indices),
            )

            # Set pattern examples
            pattern.examples = [paths[i] for i in indices[:5]]  # Store up to 5 examples

            patterns.append(pattern)

        return patterns

    def _filter_patterns(
        self, patterns: List[DomainTransferPattern], min_support: float, min_confidence: float
    ) -> List[DomainTransferPattern]:
        """
        Filter patterns by support and confidence thresholds.

        Args:
            patterns: List of patterns to filter
            min_support: Minimum support threshold
            min_confidence: Minimum confidence threshold

        Returns:
            Filtered list of patterns
        """
        filtered = [
            p for p in patterns if p.support >= min_support and p.confidence >= min_confidence
        ]

        logger.info(
            f"Filtered {len(patterns)} patterns to {len(filtered)} "
            f"(min_support={min_support}, min_confidence={min_confidence})"
        )

        return filtered

    def _evaluate_patterns(
        self, patterns: List[DomainTransferPattern], source_domain: str, target_domain: str
    ) -> None:
        """
        Evaluate patterns to assign confidence scores.

        Args:
            patterns: List of patterns to evaluate
            source_domain: Source domain name
            target_domain: Target domain name
        """
        for pattern in patterns:
            # Evaluate pattern
            evaluation = self.pattern_evaluator.evaluate_pattern(
                pattern, source_domain, target_domain
            )

            # Update pattern confidence
            pattern.confidence = evaluation["precision"]
            pattern.recall = evaluation["recall"]
            pattern.f1_score = evaluation["f1_score"]

            logger.debug(
                f"Pattern {pattern.id} evaluated: "
                f"precision={pattern.confidence:.2f}, "
                f"recall={pattern.recall:.2f}, "
                f"f1={pattern.f1_score:.2f}"
            )

    def _cluster_patterns(self, patterns: List[DomainTransferPattern]) -> None:
        """
        Cluster similar patterns together for better organization.

        Args:
            patterns: List of patterns to cluster
        """
        if not patterns:
            return

        # Create similarity matrix
        n = len(patterns)
        similarity_matrix = np.zeros((n, n))

        for i in range(n):
            for j in range(i, n):
                # Calculate pattern similarity
                sim = self._pattern_similarity(patterns[i], patterns[j])
                similarity_matrix[i, j] = sim
                similarity_matrix[j, i] = sim

        # Create graph from similarity matrix
        G = nx.Graph()
        for i in range(n):
            G.add_node(i, pattern=patterns[i])

        # Add edges for similarities above threshold
        similarity_threshold = 0.7  # Adjust as needed
        for i in range(n):
            for j in range(i + 1, n):
                if similarity_matrix[i, j] >= similarity_threshold:
                    G.add_edge(i, j, weight=similarity_matrix[i, j])

        # Find connected components (clusters)
        clusters = list(nx.connected_components(G))

        # Store clusters
        self.pattern_clusters = {}
        for i, cluster in enumerate(clusters):
            cluster_id = f"cluster_{i}"
            self.pattern_clusters[cluster_id] = [patterns[idx] for idx in cluster]

    def _pattern_similarity(self, p1: DomainTransferPattern, p2: DomainTransferPattern) -> float:
        """
        Calculate similarity between two patterns.

        Args:
            p1: First pattern
            p2: Second pattern

        Returns:
            Similarity score between 0 and 1
        """
        # Compare meta-path structures
        mp1 = p1.meta_path
        mp2 = p2.meta_path

        # If paths are of different lengths, use normalized edit distance
        if len(mp1.path) != len(mp2.path):
            return self._normalized_path_similarity(mp1, mp2)

        # Otherwise calculate exact similarity
        node_type_similarity = sum(
            1 for a, b in zip(mp1.path, mp2.path) if a.node_type == b.node_type
        ) / len(mp1.path)

        # Compare edge types if paths have edges
        edge_similarity = 1.0
        if mp1.edges() and mp2.edges():
            edge_similarity = sum(
                1 for a, b in zip(mp1.edges(), mp2.edges()) if a.edge_type == b.edge_type
            ) / len(mp1.edges())

        # Weighted combination
        return 0.7 * node_type_similarity + 0.3 * edge_similarity

    def _normalized_path_similarity(self, mp1: MetaPath, mp2: MetaPath) -> float:
        """
        Calculate normalized similarity between paths of different lengths.

        Args:
            mp1: First meta-path
            mp2: Second meta-path

        Returns:
            Normalized similarity score
        """
        # Extract node types from meta-paths
        types1 = [node.node_type for node in mp1.path]
        types2 = [node.node_type for node in mp2.path]

        # Calculate Levenshtein distance for node types
        distance = self._levenshtein_distance(types1, types2)

        # Normalize by maximum length
        max_len = max(len(types1), len(types2))
        return 1 - (distance / max_len)

    def _levenshtein_distance(self, s1: List[str], s2: List[str]) -> int:
        """
        Calculate Levenshtein (edit) distance between two lists.

        Args:
            s1: First list
            s2: Second list

        Returns:
            Edit distance
        """
        if len(s1) < len(s2):
            return self._levenshtein_distance(s2, s1)

        if not s2:
            return len(s1)

        previous_row = range(len(s2) + 1)
        for i, c1 in enumerate(s1):
            current_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (c1 != c2)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row

        return previous_row[-1]

    def get_pattern_clusters(self) -> Dict[str, List[DomainTransferPattern]]:
        """
        Get clusters of similar patterns.

        Returns:
            Dictionary of cluster ID to list of patterns
        """
        return self.pattern_clusters


class KnowledgeTransferOptimizer:
    """Class for optimizing knowledge transfer across domains."""

    def __init__(
        self,
        kg_connector: Any,
        pattern_miner: EnhancedPatternMiner,
        pattern_evaluator: EnhancedPatternEvaluator,
    ):
        """
        Initialize knowledge transfer optimizer.

        Args:
            kg_connector: Knowledge graph connector
            pattern_miner: Pattern miner for discovering transfer patterns
            pattern_evaluator: Pattern evaluator for scoring patterns
        """
        self.kg_connector = kg_connector
        self.pattern_miner = pattern_miner
        self.pattern_evaluator = pattern_evaluator
        self.domain_affinities = {}  # Cache for domain affinity scores
        self.domain_transfer_strategies = {}  # Domain pair to strategy mapping

    def compute_domain_affinities(self, domains: List[str] = None) -> Dict[Tuple[str, str], float]:
        """
        Compute affinity scores between all domain pairs.

        Args:
            domains: List of domains to consider (if None, uses all domains)

        Returns:
            Dictionary mapping domain pairs to affinity scores
        """
        # If no domains provided, get all domains from KG
        if domains is None:
            domains = self.kg_connector.get_all_domains()

        # Initialize affinity matrix
        affinities = {}

        # Compute affinities for each domain pair
        for i, domain1 in enumerate(domains):
            for domain2 in domains[i + 1 :]:  # Only compute for pairs, not reflexive
                # Skip if already computed
                pair = (domain1, domain2)
                if pair in self.domain_affinities:
                    affinities[pair] = self.domain_affinities[pair]
                    affinities[(domain2, domain1)] = self.domain_affinities[pair]
                    continue

                # Compute affinity based on shared concepts, connection density, etc.
                affinity = self._compute_domain_pair_affinity(domain1, domain2)

                # Store in cache and result
                self.domain_affinities[pair] = affinity
                affinities[pair] = affinity
                affinities[(domain2, domain1)] = affinity  # Symmetric

        return affinities

    def _compute_domain_pair_affinity(self, domain1: str, domain2: str) -> float:
        """
        Compute affinity between two domains.

        Args:
            domain1: First domain name
            domain2: Second domain name

        Returns:
            Affinity score between 0 and 1
        """
        # Get domain metrics
        metrics = self.kg_connector.get_cross_domain_metrics(domain1, domain2)

        if not metrics or sum(metrics.values()) == 0:
            return 0.0

        # Calculate score based on various metrics
        weights = {
            "shared_entity_count": 0.3,
            "connection_count": 0.3,
            "avg_path_length": -0.2,  # Negative weight (shorter is better)
            "semantic_similarity": 0.2,
        }

        # Normalize avg_path_length to [0,1] where 1 is good (short paths)
        if "avg_path_length" in metrics and metrics["avg_path_length"] > 0:
            max_path = 5.0  # Maximum reasonable path length
            metrics["avg_path_length"] = 1.0 - min(metrics["avg_path_length"] / max_path, 1.0)
        else:
            metrics["avg_path_length"] = 0.0

        # Calculate weighted score
        affinity = sum(weights.get(k, 0) * metrics.get(k, 0) for k in weights)

        # Normalize to [0,1]
        return max(0.0, min(affinity, 1.0))

    def optimize_transfer_strategy(self, source_domain: str, target_domain: str) -> Dict[str, Any]:
        """
        Optimize transfer strategy between two domains.

        Args:
            source_domain: Source domain
            target_domain: Target domain

        Returns:
            Dictionary with optimized transfer strategy
        """
        # Check if strategy already computed
        pair = (source_domain, target_domain)
        if pair in self.domain_transfer_strategies:
            return self.domain_transfer_strategies[pair]

        # Mine transfer patterns
        patterns = self.pattern_miner.mine_transfer_patterns(source_domain, target_domain)

        # Get pattern scores
        pattern_scores = {p.id: self.pattern_evaluator.get_pattern_score(p.id) for p in patterns}

        # Select top patterns
        top_patterns = sorted(patterns, key=lambda p: pattern_scores.get(p.id, 0), reverse=True)

        # Develop transfer strategy
        strategy = {
            "source_domain": source_domain,
            "target_domain": target_domain,
            "affinity": self.compute_domain_affinities([source_domain, target_domain]).get(
                (source_domain, target_domain), 0
            ),
            "primary_patterns": top_patterns[: min(5, len(top_patterns))],
            "fallback_patterns": top_patterns[5 : min(10, len(top_patterns))],
            "pattern_combinations": self._get_pattern_combinations(top_patterns[:5]),
            "bidirectional": False,  # Will be set to True if bidirectional strategy created
        }

        # Cache the strategy
        self.domain_transfer_strategies[pair] = strategy

        # Optionally create bidirectional strategy
        if source_domain != target_domain:
            # Check if reverse direction exists
            reverse_pair = (target_domain, source_domain)
            if reverse_pair not in self.domain_transfer_strategies:
                reverse_strategy = self.optimize_transfer_strategy(target_domain, source_domain)

                # Mark both as bidirectional
                strategy["bidirectional"] = True
                reverse_strategy["bidirectional"] = True

        return strategy

    def _get_pattern_combinations(
        self, patterns: List[DomainTransferPattern], max_combinations: int = 3
    ) -> List[List[DomainTransferPattern]]:
        """
        Generate effective combinations of patterns for transfer.

        Args:
            patterns: List of patterns to combine
            max_combinations: Maximum number of combinations to generate

        Returns:
            List of pattern combinations (each a list of patterns)
        """
        if not patterns or len(patterns) < 2:
            return []

        # Start with pairs of complementary patterns
        combinations = []
        scores = []

        # Try all pairs
        for i in range(len(patterns)):
            for j in range(i + 1, len(patterns)):
                p1, p2 = patterns[i], patterns[j]

                # Check if patterns are complementary
                if self._are_patterns_complementary(p1, p2):
                    combination = [p1, p2]
                    combinations.append(combination)

                    # Score the combination (e.g., by coverage)
                    coverage = self._estimate_combination_coverage(combination)
                    scores.append(coverage)

        # Sort by score and take top max_combinations
        if combinations:
            sorted_combinations = [x for _, x in sorted(zip(scores, combinations), reverse=True)]
            return sorted_combinations[:max_combinations]

        return []

    def _are_patterns_complementary(
        self, p1: DomainTransferPattern, p2: DomainTransferPattern
    ) -> bool:
        """
        Check if two patterns are complementary for transfer.

        Args:
            p1: First pattern
            p2: Second pattern

        Returns:
            True if patterns are complementary
        """
        # Patterns are complementary if they cover different aspects
        # This is a simplified version - actual implementation would be more complex

        # Check if patterns use different node types
        p1_nodes = set(node.node_type for node in p1.meta_path.path)
        p2_nodes = set(node.node_type for node in p2.meta_path.path)

        # Check if patterns use different edge types
        p1_edges = set(edge.edge_type for edge in p1.meta_path.edges())
        p2_edges = set(edge.edge_type for edge in p2.meta_path.edges())

        # Patterns are complementary if they use at least some different node types
        # or edge types, but not completely different (some overlap is good)
        node_overlap = len(p1_nodes & p2_nodes)
        edge_overlap = len(p1_edges & p2_edges)

        # Ideally, patterns share some nodes/edges but also have unique elements
        return 0 < node_overlap < len(p1_nodes) or 0 < edge_overlap < len(p1_edges)

    def _estimate_combination_coverage(self, patterns: List[DomainTransferPattern]) -> float:
        """
        Estimate coverage of a pattern combination.

        Args:
            patterns: List of patterns to evaluate

        Returns:
            Estimated coverage score
        """
        if not patterns:
            return 0.0

        # Use pattern scores and estimated uniqueness
        pattern_scores = [self.pattern_evaluator.get_pattern_score(p.id) for p in patterns]

        # Base score is average of pattern scores
        base_score = sum(pattern_scores) / len(pattern_scores)

        # Estimate additional coverage from combination
        # This is a simplified version - actual implementation would be more complex

        # For each pair, estimate complementary coverage
        complementary_bonus = 0.0
        if len(patterns) >= 2:
            for i in range(len(patterns)):
                for j in range(i + 1, len(patterns)):
                    p1, p2 = patterns[i], patterns[j]
                    if self._are_patterns_complementary(p1, p2):
                        # Add bonus for complementary patterns
                        complementary_bonus += 0.05

        # Cap the bonus
        complementary_bonus = min(complementary_bonus, 0.2)

        # Final score
        return min(base_score + complementary_bonus, 1.0)

    def apply_transfer_strategy(
        self, entity_id: str, source_domain: str, target_domain: str
    ) -> List[Dict[str, Any]]:
        """
        Apply optimized transfer strategy to an entity.

        Args:
            entity_id: Source entity ID
            source_domain: Source domain
            target_domain: Target domain

        Returns:
            List of results with connected entities and explanations
        """
        # Get or create transfer strategy
        pair = (source_domain, target_domain)
        if pair not in self.domain_transfer_strategies:
            self.optimize_transfer_strategy(source_domain, target_domain)

        strategy = self.domain_transfer_strategies[pair]

        # Apply primary patterns
        results = []
        for pattern in strategy["primary_patterns"]:
            pattern_results = pattern.apply(entity_id, kg_connector=self.kg_connector)

            # Add metadata to results
            for result in pattern_results:
                # Convert result to dictionary if needed
                if not isinstance(result, dict):
                    result_dict = {
                        "id": result.id if hasattr(result, "id") else str(result),
                        "type": result.node_type if hasattr(result, "node_type") else "unknown",
                        "domain": target_domain,
                        "confidence": self.pattern_evaluator.get_pattern_score(pattern.id),
                        "pattern_id": pattern.id,
                    }
                else:
                    result_dict = result
                    result_dict["confidence"] = self.pattern_evaluator.get_pattern_score(pattern.id)
                    result_dict["pattern_id"] = pattern.id

                results.append(result_dict)

        # If no results from primary patterns, try fallback patterns
        if not results and strategy.get("fallback_patterns"):
            for pattern in strategy["fallback_patterns"]:
                pattern_results = pattern.apply(entity_id, kg_connector=self.kg_connector)

                # Add metadata to results
                for result in pattern_results:
                    # Convert result to dictionary if needed
                    if not isinstance(result, dict):
                        result_dict = {
                            "id": result.id if hasattr(result, "id") else str(result),
                            "type": result.node_type if hasattr(result, "node_type") else "unknown",
                            "domain": target_domain,
                            "confidence": self.pattern_evaluator.get_pattern_score(pattern.id)
                            * 0.8,  # Lower confidence for fallback
                            "pattern_id": pattern.id,
                            "is_fallback": True,
                        }
                    else:
                        result_dict = result
                        result_dict["confidence"] = (
                            self.pattern_evaluator.get_pattern_score(pattern.id) * 0.8
                        )
                        result_dict["pattern_id"] = pattern.id
                        result_dict["is_fallback"] = True

                    results.append(result_dict)

        # If still no results, try pattern combinations
        if not results and strategy.get("pattern_combinations"):
            for combination in strategy["pattern_combinations"]:
                combination_results = self._apply_pattern_combination(entity_id, combination)

                results.extend(combination_results)

        # Remove duplicates by entity ID
        unique_results = {}
        for result in results:
            result_id = result["id"]
            if (
                result_id not in unique_results
                or unique_results[result_id]["confidence"] < result["confidence"]
            ):
                unique_results[result_id] = result

        # Sort by confidence
        sorted_results = sorted(
            unique_results.values(), key=lambda r: r["confidence"], reverse=True
        )

        return sorted_results

    def _apply_pattern_combination(
        self, entity_id: str, patterns: List[DomainTransferPattern]
    ) -> List[Dict[str, Any]]:
        """
        Apply a combination of patterns to get better results.

        Args:
            entity_id: Source entity ID
            patterns: List of patterns to combine

        Returns:
            List of enhanced results
        """
        results = []

        # Apply each pattern separately
        pattern_results = {}
        for pattern in patterns:
            pattern_results[pattern.id] = pattern.apply(entity_id, kg_connector=self.kg_connector)

        # Find entities that appear in multiple pattern results
        entity_counts = defaultdict(int)
        entity_patterns = defaultdict(list)

        for pattern_id, pattern_res in pattern_results.items():
            for result in pattern_res:
                result_id = result.id if hasattr(result, "id") else str(result)
                entity_counts[result_id] += 1
                entity_patterns[result_id].append(pattern_id)

        # Collect results with boosted confidence for entities found by multiple patterns
        for result_id, count in entity_counts.items():
            if count > 1:  # Found by multiple patterns
                # Calculate boosted confidence
                pattern_ids = entity_patterns[result_id]
                base_confidences = [
                    self.pattern_evaluator.get_pattern_score(pid) for pid in pattern_ids
                ]

                # Boost confidence by number of patterns that found it
                # Using a formula that increases with count but has diminishing returns
                boosted_confidence = min(
                    sum(base_confidences) / len(base_confidences) + 0.1 * (count - 1), 1.0
                )

                # Get entity details from first pattern result
                first_pattern_id = pattern_ids[0]
                entity_details = next(
                    (
                        r
                        for r in pattern_results[first_pattern_id]
                        if (hasattr(r, "id") and r.id == result_id) or str(r) == result_id
                    ),
                    None,
                )

                if entity_details:
                    # Convert to dictionary if needed
                    if not isinstance(entity_details, dict):
                        result_dict = {
                            "id": (
                                entity_details.id
                                if hasattr(entity_details, "id")
                                else str(entity_details)
                            ),
                            "type": (
                                entity_details.node_type
                                if hasattr(entity_details, "node_type")
                                else "unknown"
                            ),
                            "domain": (
                                entity_details.domain
                                if hasattr(entity_details, "domain")
                                else "unknown"
                            ),
                            "confidence": boosted_confidence,
                            "pattern_ids": pattern_ids,
                            "is_combination": True,
                        }
                    else:
                        result_dict = entity_details.copy()
                        result_dict["confidence"] = boosted_confidence
                        result_dict["pattern_ids"] = pattern_ids
                        result_dict["is_combination"] = True

                    results.append(result_dict)

        return results


class EnhancedCrossDomainKnowledgeTransfer:
    """Enhanced class for cross-domain knowledge transfer."""

    def __init__(self, kg_connector: Any) -> None:
        """
        Initialize enhanced cross-domain knowledge transfer.

        Args:
            kg_connector: Knowledge graph connector
        """
        self.kg_connector = kg_connector

        # Create pattern miner and evaluator
        self.pattern_evaluator = EnhancedPatternEvaluator(kg_connector)
        self.pattern_miner = EnhancedPatternMiner(
            kg_connector=kg_connector, min_support=0.01, min_confidence=0.3, use_ml=True
        )

        # Create knowledge transfer optimizer
        self.transfer_optimizer = KnowledgeTransferOptimizer(
            kg_connector=kg_connector,
            pattern_miner=self.pattern_miner,
            pattern_evaluator=self.pattern_evaluator,
        )

        # Cache for transfer patterns
        self.transfer_patterns_cache = {}

        # Keep track of domain affinities
        self.domain_affinities = {}

    def compute_all_domain_affinities(self) -> Dict[Tuple[str, str], float]:
        """
        Compute affinity scores between all domain pairs.

        Returns:
            Dictionary mapping domain pairs to affinity scores
        """
        # Get all domains
        domains = self.kg_connector.get_all_domains()

        # Compute affinities
        affinities = self.transfer_optimizer.compute_domain_affinities(domains)

        # Store in instance variable
        self.domain_affinities = affinities

        return affinities

    def get_domain_affinity(self, domain1: str, domain2: str) -> float:
        """
        Get affinity score between two domains.

        Args:
            domain1: First domain name
            domain2: Second domain name

        Returns:
            Affinity score between 0 and 1
        """
        # Check cache first
        pair = (domain1, domain2)
        reverse_pair = (domain2, domain1)

        if pair in self.domain_affinities:
            return self.domain_affinities[pair]
        if reverse_pair in self.domain_affinities:
            return self.domain_affinities[reverse_pair]

        # Compute affinity
        affinity = self.transfer_optimizer._compute_domain_pair_affinity(domain1, domain2)

        # Cache result
        self.domain_affinities[pair] = affinity

        return affinity

    def mine_domain_transfer_patterns(
        self, source_domain: str, target_domain: str, force_refresh: bool = False
    ) -> List[DomainTransferPattern]:
        """
        Mine transfer patterns between domains.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            force_refresh: If True, force mining even if cached

        Returns:
            List of transfer patterns
        """
        # Check cache first
        pair = (source_domain, target_domain)
        if not force_refresh and pair in self.transfer_patterns_cache:
            return self.transfer_patterns_cache[pair]

        # Mine patterns
        patterns = self.pattern_miner.mine_transfer_patterns(
            source_domain=source_domain, target_domain=target_domain
        )

        # Cache results
        self.transfer_patterns_cache[pair] = patterns

        return patterns

    def get_related_entities(
        self, entity_id: str, target_domain: str, max_results: int = 10, min_confidence: float = 0.5
    ) -> List[Dict[str, Any]]:
        """
        Get related entities in target domain using optimized transfer strategy.

        Args:
            entity_id: Source entity ID
            target_domain: Target domain to find related entities in
            max_results: Maximum number of results to return
            min_confidence: Minimum confidence threshold for results

        Returns:
            List of related entities with metadata
        """
        # Get entity domain
        entity_domain = self.kg_connector.get_entity_domain(entity_id)
        if not entity_domain:
            logger.warning(f"Entity {entity_id} has no domain")
            return []

        # Apply transfer strategy
        results = self.transfer_optimizer.apply_transfer_strategy(
            entity_id=entity_id, source_domain=entity_domain, target_domain=target_domain
        )

        # Filter by confidence and limit results
        filtered_results = [r for r in results if r["confidence"] >= min_confidence]

        # Return top results
        return filtered_results[:max_results]

    def get_transfer_paths(
        self, entity_id: str, target_entity_id: str, explain: bool = True
    ) -> List[Dict[str, Any]]:
        """
        Find and explain paths between two entities across domains.

        Args:
            entity_id: Source entity ID
            target_entity_id: Target entity ID
            explain: Whether to generate explanations for paths

        Returns:
            List of paths with metadata
        """
        # Get entity domains
        source_domain = self.kg_connector.get_entity_domain(entity_id)
        target_domain = self.kg_connector.get_entity_domain(target_entity_id)

        if not source_domain or not target_domain:
            logger.warning(
                f"Entities must have domains: {entity_id} ({source_domain}), "
                f"{target_entity_id} ({target_domain})"
            )
            return []

        # Find all paths between entities
        raw_paths = self.kg_connector.find_paths(
            source_id=entity_id, target_id=target_entity_id, max_length=5
        )

        if not raw_paths:
            return []

        # Process and enrich paths
        enriched_paths = []
        for path in raw_paths:
            # Convert path to standard format if needed
            std_path = []
            for node in path:
                if isinstance(node, dict):
                    std_path.append(node)
                else:
                    # Convert node object to dictionary
                    std_path.append(
                        {
                            "id": node.id if hasattr(node, "id") else str(node),
                            "type": node.node_type if hasattr(node, "node_type") else "unknown",
                            "domain": node.domain if hasattr(node, "domain") else "unknown",
                        }
                    )

            # Extract meta-path
            node_types = [node["type"] for node in std_path]

            # Assuming consecutive nodes are connected by edges
            edge_types = []
            for i in range(len(std_path) - 1):
                # Get edge type from KG or use default
                edge_type = self.kg_connector.get_edge_type(
                    std_path[i]["id"], std_path[i + 1]["id"]
                )
                edge_types.append(edge_type if edge_type else "connected_to")

            # Create meta-path
            meta_path = MetaPath(node_types, edge_types)

            # Calculate path confidence based on domain transitions
            confidence = self._calculate_path_confidence(std_path)

            # Generate explanation if requested
            explanation = None
            if explain:
                explanation = self._generate_path_explanation(
                    std_path, source_domain, target_domain
                )

            # Create enriched path
            enriched_path = {
                "path": std_path,
                "meta_path": str(meta_path),
                "length": len(std_path),
                "confidence": confidence,
                "domains_crossed": self._count_domain_transitions(std_path),
                "explanation": explanation,
            }

            enriched_paths.append(enriched_path)

        # Sort by confidence
        sorted_paths = sorted(enriched_paths, key=lambda p: p["confidence"], reverse=True)

        return sorted_paths

    def _calculate_path_confidence(self, path: List[Dict[str, Any]]) -> float:
        """
        Calculate confidence score for a path.

        Args:
            path: List of path nodes

        Returns:
            Confidence score between 0 and 1
        """
        if not path or len(path) <= 1:
            return 0.0

        # Base confidence decreases with path length
        length_factor = 1.0 / (1.0 + 0.2 * (len(path) - 2))  # Path length penalty

        # Domain transition penalty
        domains = [node.get("domain", "unknown") for node in path]
        unique_domains = len(set(domains))
        domain_transitions = sum(1 for i in range(len(domains) - 1) if domains[i] != domains[i + 1])

        # More domain transitions reduce confidence
        domain_factor = 1.0 / (1.0 + 0.15 * domain_transitions)

        # Calculate average edge confidence if available
        edge_confidence = 1.0
        edge_count = 0
        for i in range(len(path) - 1):
            source_id = path[i]["id"]
            target_id = path[i + 1]["id"]
            conf = self.kg_connector.get_edge_confidence(source_id, target_id)
            if conf is not None:
                edge_confidence *= conf
                edge_count += 1

        # Apply geometric mean for edge confidence
        if edge_count > 0:
            edge_confidence = edge_confidence ** (1.0 / edge_count)

        # Combine factors
        confidence = length_factor * domain_factor * edge_confidence

        return min(max(confidence, 0.0), 1.0)

    def _count_domain_transitions(self, path: List[Dict[str, Any]]) -> int:
        """
        Count number of domain transitions in a path.

        Args:
            path: List of path nodes

        Returns:
            Number of domain transitions
        """
        if not path or len(path) <= 1:
            return 0

        transitions = 0
        current_domain = path[0].get("domain", "unknown")

        for node in path[1:]:
            node_domain = node.get("domain", "unknown")
            if node_domain != current_domain:
                transitions += 1
                current_domain = node_domain

        return transitions

    def _generate_path_explanation(
        self, path: List[Dict[str, Any]], source_domain: str, target_domain: str
    ) -> str:
        """
        Generate human-readable explanation for a path.

        Args:
            path: List of path nodes
            source_domain: Source domain
            target_domain: Target domain

        Returns:
            Explanation text
        """
        if not path or len(path) <= 1:
            return "Direct connection with no intermediary nodes."

        # Get entity names or labels
        node_labels = []
        for node in path:
            node_id = node["id"]
            label = self.kg_connector.get_entity_label(node_id)
            node_labels.append(label if label else node_id)

        # Get edge labels
        edge_labels = []
        for i in range(len(path) - 1):
            source_id = path[i]["id"]
            target_id = path[i + 1]["id"]
            label = self.kg_connector.get_edge_label(source_id, target_id)
            edge_labels.append(label if label else "is connected to")

        # Generate path description
        description = f"Path from {source_domain} to {target_domain}: "

        for i in range(len(path)):
            description += node_labels[i]
            if i < len(edge_labels):
                description += f" → {edge_labels[i]} → "

        # Add domain transition information
        if self._count_domain_transitions(path) > 0:
            description += "\n\nThis path crosses multiple domains: "
            current_domain = path[0].get("domain", "unknown")
            description += current_domain

            for i in range(1, len(path)):
                node_domain = path[i].get("domain", "unknown")
                if node_domain != current_domain:
                    description += f" → {node_domain}"
                    current_domain = node_domain

        return description

    def suggest_new_connections(
        self, entity_id: str, target_domain: str, max_suggestions: int = 5
    ) -> List[Dict[str, Any]]:
        """
        Suggest new connections to entities in the target domain.

        Args:
            entity_id: Source entity ID
            target_domain: Target domain
            max_suggestions: Maximum number of suggestions

        Returns:
            List of suggested connections with metadata
        """
        # Get entity domain
        entity_domain = self.kg_connector.get_entity_domain(entity_id)
        if not entity_domain:
            logger.warning(f"Entity {entity_id} has no domain")
            return []

        # Get existing connections to target domain
        existing = set(
            self.kg_connector.get_connected_entities(entity_id, target_domain=target_domain)
        )

        # Get related entities with optimized strategy
        results = self.transfer_optimizer.apply_transfer_strategy(
            entity_id=entity_id, source_domain=entity_domain, target_domain=target_domain
        )

        # Filter out existing connections
        new_connections = []
        for result in results:
            result_id = result["id"]
            # Check if this is not an existing connection
            if result_id not in existing:
                # Enhance with entity details
                result["entity_details"] = self.kg_connector.get_entity_details(result_id)
                new_connections.append(result)

        # Return top suggestions
        return new_connections[:max_suggestions]


# Export key classes for easy imports
__all__ = [
    "PatternFeature",
    "EnhancedPatternEvaluator",
    "EnhancedPatternMiner",
    "KnowledgeTransferOptimizer",
    "EnhancedCrossDomainKnowledgeTransfer",
]
