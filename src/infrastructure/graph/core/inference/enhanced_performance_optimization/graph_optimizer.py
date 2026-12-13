"""
Enhanced Performance Optimization Module for Knowledge Graph Inference Engine.

This module provides comprehensive performance optimization capabilities for the knowledge graph inference engine.
It includes parallel processing, caching mechanisms, query optimization, memory management, and resource adaptation.

Classes:
    ParallelInferenceProcessor: Implements parallel processing for inference tasks
    ResultCache: Provides caching and incremental update mechanisms
    LargeGraphOptimizer: Optimizes inference strategies for large-scale knowledge graphs
    QueryOptimizer: Implements query optimization and execution planning
    MemoryManager: Provides memory usage optimization and garbage collection
    ResourceAdaptationManager: Implements resource-adaptive scheduling and allocation
    EnhancedPerformanceOptimizer: Main class that integrates all performance optimization capabilities
"""

import concurrent.futures
import gc
import hashlib
import heapq
import json
import logging
import os
import pickle
import queue
import sys
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable, Generator
from datetime import datetime, timedelta
from functools import lru_cache, wraps
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

import networkx as nx
import numpy as np
import psutil


# Configure logging
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


class LargeGraphOptimizer:
    """
    Optimizes inference strategies for large-scale knowledge graphs.

    This class provides strategies for handling inference on large knowledge graphs,
    including partitioning, selective reasoning, and distributed processing.
    """

    def __init__(self, graph_size_threshold: int = 1000000) -> None:
        """
        Initialize the large graph optimizer.

        Args:
            graph_size_threshold: Threshold for considering a graph "large"
        """
        self.graph_size_threshold = graph_size_threshold
        self.partitioning_strategies = {
            "domain": self._partition_by_domain,
            "relation_type": self._partition_by_relation_type,
            "node_degree": self._partition_by_node_degree,
            "community": self._partition_by_community,
            "random": self._partition_randomly,
        }
        self.selective_reasoning_strategies = {
            "relevance": self._select_by_relevance,
            "recency": self._select_by_recency,
            "importance": self._select_by_importance,
            "confidence": self._select_by_confidence,
        }

    def is_large_graph(self, entity_count: int, relation_count: int) -> bool:
        """
        Determine if a graph is considered "large" based on size.

        Args:
            entity_count: Number of entities in the graph
            relation_count: Number of relations in the graph

        Returns:
            True if the graph is considered large, False otherwise
        """
        total_size = entity_count + relation_count
        return total_size >= self.graph_size_threshold

    def partition_graph(
        self, graph_data: Dict, strategy: str = "domain", num_partitions: int = 4, **kwargs: Any
    ) -> List[Dict]:
        """
        Partition a large graph into smaller subgraphs for processing.

        Args:
            graph_data: Dictionary containing graph data
            strategy: Partitioning strategy to use
            num_partitions: Number of partitions to create
            **kwargs: Additional parameters for the partitioning strategy

        Returns:
            List of subgraph dictionaries
        """
        if strategy not in self.partitioning_strategies:
            raise ValueError(f"Unknown partitioning strategy: {strategy}")

        partition_function = self.partitioning_strategies[strategy]
        return partition_function(graph_data, num_partitions, **kwargs)

    def _partition_by_domain(
        self, graph_data: Dict, num_partitions: int, **kwargs: Any
    ) -> List[Dict]:
        """Partition graph by domain."""
        # Extract entities and their domains
        entities = graph_data.get("entities", [])

        # Group entities by domain
        domain_entities = defaultdict(list)
        for entity in entities:
            domain = entity.get("domain", "unknown")
            domain_entities[domain].append(entity)

        # If there are fewer domains than requested partitions, use other strategies
        if len(domain_entities) < num_partitions:
            # For each large domain, split it further
            large_domains = [
                domain
                for domain, entities in domain_entities.items()
                if len(entities) > len(entities) / num_partitions
            ]

            for domain in large_domains:
                if len(domain_entities) >= num_partitions:
                    break

                # Split this domain by node degree or another property
                domain_entities_list = domain_entities[domain]
                if len(domain_entities_list) > 2:
                    # Sort by some property and split
                    domain_entities_list.sort(
                        key=lambda e: len(e.get("relations", [])), reverse=True
                    )
                    mid = len(domain_entities_list) // 2
                    domain_entities[domain] = domain_entities_list[:mid]
                    domain_entities[f"{domain}_2"] = domain_entities_list[mid:]

        # Build subgraphs from domain groups
        subgraphs = []

        # Merge small domains if needed
        if len(domain_entities) > num_partitions:
            # Sort domains by size
            sorted_domains = sorted(domain_entities.items(), key=lambda x: len(x[1]))

            # Merge smallest domains until we have the desired number
            while len(sorted_domains) > num_partitions:
                smallest1, smallest2 = sorted_domains[0], sorted_domains[1]
                merged = (f"{smallest1[0]}_{smallest2[0]}", smallest1[1] + smallest2[1])
                sorted_domains = sorted_domains[2:] + [merged]
                sorted_domains.sort(key=lambda x: len(x[1]))

            # Convert back to dict
            domain_entities = dict(sorted_domains)

        # Create subgraphs
        for domain, domain_entities_list in domain_entities.items():
            entity_ids = [e["id"] for e in domain_entities_list]

            # Extract relations for these entities
            relations = []
            for rel in graph_data.get("relations", []):
                if rel.get("source") in entity_ids or rel.get("target") in entity_ids:
                    relations.append(rel)

            subgraphs.append(
                {
                    "domain": domain,
                    "entities": domain_entities_list,
                    "relations": relations,
                    "entity_count": len(domain_entities_list),
                    "relation_count": len(relations),
                }
            )

        return subgraphs

    def _partition_by_relation_type(
        self, graph_data: Dict, num_partitions: int, **kwargs: Any
    ) -> List[Dict]:
        """Partition graph by relation type."""
        # Extract relations and their types
        relations = graph_data.get("relations", [])

        # Group relations by type
        type_relations = defaultdict(list)
        for relation in relations:
            rel_type = relation.get("type", "unknown")
            type_relations[rel_type].append(relation)

        # Build entity sets for each relation type
        type_entities = defaultdict(set)
        for rel_type, rel_list in type_relations.items():
            for relation in rel_list:
                source = relation.get("source")
                target = relation.get("target")
                if source:
                    type_entities[rel_type].add(source)
                if target:
                    type_entities[rel_type].add(target)

        # Get all entities
        all_entities = graph_data.get("entities", [])
        entity_dict = {entity["id"]: entity for entity in all_entities}

        # Similar to domain partitioning, handle too few or too many types
        if len(type_relations) < num_partitions:
            # Split large types
            large_types = [
                t
                for t, rels in type_relations.items()
                if len(rels) > len(relations) / num_partitions
            ]

            for rel_type in large_types:
                if len(type_relations) >= num_partitions:
                    break

                # Split this type somehow
                type_rel_list = type_relations[rel_type]
                if len(type_rel_list) > 2:
                    mid = len(type_rel_list) // 2
                    type_relations[rel_type] = type_rel_list[:mid]
                    type_relations[f"{rel_type}_2"] = type_rel_list[mid:]

                    # Update entity sets
                    type_entities[f"{rel_type}_2"] = set()
                    for relation in type_rel_list[mid:]:
                        source = relation.get("source")
                        target = relation.get("target")
                        if source:
                            type_entities[f"{rel_type}_2"].add(source)
                        if target:
                            type_entities[f"{rel_type}_2"].add(target)

        # Merge small types if needed
        if len(type_relations) > num_partitions:
            # Sort types by size
            sorted_types = sorted(type_relations.items(), key=lambda x: len(x[1]))

            # Merge smallest types until we have the desired number
            while len(sorted_types) > num_partitions:
                smallest1, smallest2 = sorted_types[0], sorted_types[1]
                merged_rels = smallest1[1] + smallest2[1]
                merged_name = f"{smallest1[0]}_{smallest2[0]}"
                merged = (merged_name, merged_rels)
                sorted_types = sorted_types[2:] + [merged]
                sorted_types.sort(key=lambda x: len(x[1]))

                # Merge entity sets too
                type_entities[merged_name] = type_entities[smallest1[0]].union(
                    type_entities[smallest2[0]]
                )

            # Convert back to dict
            type_relations = dict(sorted_types)

        # Create subgraphs
        subgraphs = []
        for rel_type, rel_list in type_relations.items():
            # Get entities for this type
            entity_ids = type_entities[rel_type]
            entities = [entity_dict[eid] for eid in entity_ids if eid in entity_dict]

            subgraphs.append(
                {
                    "relation_type": rel_type,
                    "entities": entities,
                    "relations": rel_list,
                    "entity_count": len(entities),
                    "relation_count": len(rel_list),
                }
            )

        return subgraphs

    def _partition_by_node_degree(
        self, graph_data: Dict, num_partitions: int, **kwargs: Any
    ) -> List[Dict]:
        """Partition graph by node degree."""
        # Calculate node degrees
        entities = graph_data.get("entities", [])
        relations = graph_data.get("relations", [])

        # Count incoming and outgoing relations for each entity
        node_degrees = defaultdict(int)
        for relation in relations:
            source = relation.get("source")
            target = relation.get("target")
            if source:
                node_degrees[source] += 1
            if target:
                node_degrees[target] += 1

        # Sort entities by degree
        entities_with_degree = [
            (entity, node_degrees.get(entity.get("id"), 0)) for entity in entities
        ]
        entities_with_degree.sort(key=lambda x: x[1], reverse=True)

        # Split into partitions
        partition_size = max(1, len(entities_with_degree) // num_partitions)
        partitioned_entities = []
        for i in range(0, len(entities_with_degree), partition_size):
            partition = entities_with_degree[i : i + partition_size]
            partitioned_entities.append([e for e, _ in partition])

        # Limit to requested number of partitions
        partitioned_entities = partitioned_entities[:num_partitions]

        # Build subgraphs
        subgraphs = []
        for i, partition in enumerate(partitioned_entities):
            entity_ids = [e.get("id") for e in partition]

            # Get relations for these entities
            partition_relations = []
            for relation in relations:
                source = relation.get("source")
                target = relation.get("target")
                if source in entity_ids or target in entity_ids:
                    partition_relations.append(relation)

            subgraphs.append(
                {
                    "partition_type": f"degree_partition_{i}",
                    "entities": partition,
                    "relations": partition_relations,
                    "entity_count": len(partition),
                    "relation_count": len(partition_relations),
                }
            )

        return subgraphs

    def _partition_by_community(
        self, graph_data: Dict, num_partitions: int, **kwargs: Any
    ) -> List[Dict]:
        """Partition graph by community detection."""
        # Build networkx graph
        G = nx.Graph()

        # Add nodes
        for entity in graph_data.get("entities", []):
            G.add_node(entity.get("id"), **entity)

        # Add edges
        for relation in graph_data.get("relations", []):
            source = relation.get("source")
            target = relation.get("target")
            if source and target:
                G.add_edge(source, target, **relation)

        # Detect communities
        try:
            import community as community_louvain

            partition = community_louvain.best_partition(G)
        except ImportError:
            # Fallback if python-louvain is not installed
            # Use connected components as simple communities
            partition = {}
            for i, component in enumerate(nx.connected_components(G)):
                for node in component:
                    partition[node] = i

        # Group nodes by community
        communities = defaultdict(list)
        entity_dict = {entity["id"]: entity for entity in graph_data.get("entities", [])}

        for node, community_id in partition.items():
            if node in entity_dict:
                communities[community_id].append(entity_dict[node])

        # Merge small communities if needed
        if len(communities) > num_partitions:
            # Sort communities by size
            sorted_communities = sorted(communities.items(), key=lambda x: len(x[1]))

            # Merge smallest communities until we have the desired number
            while len(sorted_communities) > num_partitions:
                smallest1, smallest2 = sorted_communities[0], sorted_communities[1]
                merged = (min(smallest1[0], smallest2[0]), smallest1[1] + smallest2[1])
                sorted_communities = sorted_communities[2:] + [merged]
                sorted_communities.sort(key=lambda x: len(x[1]))

            # Convert back to dict
            communities = dict(sorted_communities)

        # Build subgraphs
        subgraphs = []
        for community_id, community_entities in communities.items():
            entity_ids = [e.get("id") for e in community_entities]

            # Get relations for this community
            community_relations = []
            for relation in graph_data.get("relations", []):
                source = relation.get("source")
                target = relation.get("target")
                if source in entity_ids or target in entity_ids:
                    community_relations.append(relation)

            subgraphs.append(
                {
                    "community_id": community_id,
                    "entities": community_entities,
                    "relations": community_relations,
                    "entity_count": len(community_entities),
                    "relation_count": len(community_relations),
                }
            )

        return subgraphs

    def _partition_randomly(
        self, graph_data: Dict, num_partitions: int, **kwargs: Any
    ) -> List[Dict]:
        """Partition graph randomly."""
        import random

        # Shuffle entities randomly
        entities = list(graph_data.get("entities", []))
        random.shuffle(entities)

        # Split into roughly equal partitions
        partition_size = max(1, len(entities) // num_partitions)
        partitioned_entities = []
        for i in range(0, len(entities), partition_size):
            partition = entities[i : i + partition_size]
            partitioned_entities.append(partition)

        # Limit to requested number of partitions
        partitioned_entities = partitioned_entities[:num_partitions]

        # Build subgraphs
        subgraphs = []
        for i, partition in enumerate(partitioned_entities):
            entity_ids = [e.get("id") for e in partition]

            # Get relations for these entities
            partition_relations = []
            for relation in graph_data.get("relations", []):
                source = relation.get("source")
                target = relation.get("target")
                if source in entity_ids or target in entity_ids:
                    partition_relations.append(relation)

            subgraphs.append(
                {
                    "partition_id": f"random_partition_{i}",
                    "entities": partition,
                    "relations": partition_relations,
                    "entity_count": len(partition),
                    "relation_count": len(partition_relations),
                }
            )

        return subgraphs

    def create_selective_reasoning_context(
        self,
        query: Dict,
        graph_data: Dict,
        strategy: str = "relevance",
        context_size: int = 1000,
        **kwargs: Any,
    ) -> Dict:
        """
        Create a selective reasoning context by choosing most relevant parts of the graph.

        Args:
            query: The inference query
            graph_data: Complete graph data
            strategy: Selection strategy to use
            context_size: Maximum number of entities to include in the context
            **kwargs: Additional parameters for the selection strategy

        Returns:
            Dictionary containing the selective reasoning context
        """
        if strategy not in self.selective_reasoning_strategies:
            raise ValueError(f"Unknown selective reasoning strategy: {strategy}")

        selection_function = self.selective_reasoning_strategies[strategy]
        return selection_function(query, graph_data, context_size, **kwargs)

    def _select_by_relevance(
        self, query: Dict, graph_data: Dict, context_size: int, **kwargs: Any
    ) -> Dict:
        """Select context by relevance to the query."""
        # Extract query entities and types
        query_entities = query.get("entities", [])
        query_entity_ids = [e.get("id") for e in query_entities]
        query_types = set(e.get("type") for e in query_entities if e.get("type"))
        query_relations = set(r.get("type") for r in query.get("relations", []) if r.get("type"))

        # Score entities by relevance
        entities = graph_data.get("entities", [])
        entity_scores = []

        for entity in entities:
            score = 0

            # Direct mention in query
            if entity.get("id") in query_entity_ids:
                score += 100

            # Same type as query entities
            if entity.get("type") in query_types:
                score += 10

            # Related to query entities
            for relation in graph_data.get("relations", []):
                source = relation.get("source")
                target = relation.get("target")
                if source == entity.get("id") and target in query_entity_ids:
                    score += 50
                    # Bonus for relevant relation types
                    if relation.get("type") in query_relations:
                        score += 25
                elif target == entity.get("id") and source in query_entity_ids:
                    score += 50
                    # Bonus for relevant relation types
                    if relation.get("type") in query_relations:
                        score += 25

            # Keyword relevance (if provided)
            keywords = kwargs.get("keywords", [])
            for keyword in keywords:
                # Check various fields for keyword matches
                for field in ["name", "description", "content"]:
                    if field in entity and keyword.lower() in str(entity[field]).lower():
                        score += 15
                        break

            entity_scores.append((entity, score))

        # Sort by score and take top entities
        entity_scores.sort(key=lambda x: x[1], reverse=True)
        selected_entities = [e for e, _ in entity_scores[:context_size]]
        selected_entity_ids = [e.get("id") for e in selected_entities]

        # Get relevant relations for selected entities
        selected_relations = []
        for relation in graph_data.get("relations", []):
            source = relation.get("source")
            target = relation.get("target")
            if source in selected_entity_ids and target in selected_entity_ids:
                selected_relations.append(relation)

        return {
            "context_type": "relevance",
            "query": query,
            "entities": selected_entities,
            "relations": selected_relations,
            "entity_count": len(selected_entities),
            "relation_count": len(selected_relations),
        }

    def _select_by_recency(
        self, query: Dict, graph_data: Dict, context_size: int, **kwargs: Any
    ) -> Dict:
        """Select context by recency of entities and relations."""
        # Sort entities by creation or update time
        entities = list(graph_data.get("entities", []))

        # Check for timestamp fields
        timestamp_fields = ["updated_at", "created_at", "timestamp", "date"]

        def get_timestamp(item: Any) -> int:
            """Extract timestamp from an entity or relation."""
            for field in timestamp_fields:
                if field in item:
                    # Handle different timestamp formats
                    try:
                        # Try parsing as ISO format string
                        if isinstance(item[field], str):
                            return datetime.fromisoformat(item[field]).timestamp()
                        # Try direct numeric timestamp
                        if isinstance(item[field], (int, float)):
                            return float(item[field])
                    except Exception:
                        pass
            return 0  # Default for items without timestamp

        # Sort entities by timestamp
        entities.sort(key=get_timestamp, reverse=True)

        # Take most recent entities up to context_size
        selected_entities = entities[:context_size]
        selected_entity_ids = [e.get("id") for e in selected_entities]

        # Sort relations by timestamp and filter for selected entities
        relations = list(graph_data.get("relations", []))
        relations.sort(key=get_timestamp, reverse=True)

        selected_relations = []
        for relation in relations:
            source = relation.get("source")
            target = relation.get("target")
            if source in selected_entity_ids and target in selected_entity_ids:
                selected_relations.append(relation)

        return {
            "context_type": "recency",
            "query": query,
            "entities": selected_entities,
            "relations": selected_relations,
            "entity_count": len(selected_entities),
            "relation_count": len(selected_relations),
        }

    def _select_by_importance(
        self, query: Dict, graph_data: Dict, context_size: int, **kwargs: Any
    ) -> Dict:
        """Select context by importance/centrality of entities."""
        # Build a graph for centrality calculation
        G = nx.Graph()

        # Add nodes
        for entity in graph_data.get("entities", []):
            G.add_node(entity.get("id"), **entity)

        # Add edges
        for relation in graph_data.get("relations", []):
            source = relation.get("source")
            target = relation.get("target")
            if source and target:
                G.add_edge(source, target, **relation)

        # Calculate centrality (several options)
        centrality_method = kwargs.get("centrality_method", "degree")

        if centrality_method == "degree":
            centrality = nx.degree_centrality(G)
        elif centrality_method == "betweenness":
            # Use approximate betweenness for large graphs
            if len(G) > 1000:
                centrality = nx.approximation.betweenness_centrality(G)
            else:
                centrality = nx.betweenness_centrality(G)
        elif centrality_method == "pagerank":
            centrality = nx.pagerank(G)
        elif centrality_method == "closeness":
            centrality = nx.closeness_centrality(G)
        else:
            # Default to degree centrality
            centrality = nx.degree_centrality(G)

        # Get entity objects with centrality scores
        entity_dict = {entity["id"]: entity for entity in graph_data.get("entities", [])}
        entity_centrality = [
            (entity_dict[node_id], score)
            for node_id, score in centrality.items()
            if node_id in entity_dict
        ]

        # Sort by centrality score
        entity_centrality.sort(key=lambda x: x[1], reverse=True)

        # Take most central entities up to context_size
        selected_entities = [e for e, _ in entity_centrality[:context_size]]
        selected_entity_ids = [e.get("id") for e in selected_entities]

        # Get relations for selected entities
        selected_relations = []
        for relation in graph_data.get("relations", []):
            source = relation.get("source")
            target = relation.get("target")
            if source in selected_entity_ids and target in selected_entity_ids:
                selected_relations.append(relation)

        return {
            "context_type": "importance",
            "centrality_method": centrality_method,
            "query": query,
            "entities": selected_entities,
            "relations": selected_relations,
            "entity_count": len(selected_entities),
            "relation_count": len(selected_relations),
        }

    def _select_by_confidence(
        self, query: Dict, graph_data: Dict, context_size: int, **kwargs: Any
    ) -> Dict:
        """Select context by confidence/certainty of facts."""
        # Look for confidence/certainty scores
        confidence_fields = ["confidence", "certainty", "score", "probability", "weight"]

        def get_confidence(item: Any) -> float:
            """Extract confidence score from an entity or relation."""
            for field in confidence_fields:
                if field in item:
                    try:
                        return float(item[field])
                    except Exception:
                        pass
            return 0.5  # Default confidence

        # Score entities and relations
        entities = list(graph_data.get("entities", []))
        for entity in entities:
            entity["_confidence"] = get_confidence(entity)

        relations = list(graph_data.get("relations", []))
        for relation in relations:
            relation["_confidence"] = get_confidence(relation)

        # Sort by confidence
        entities.sort(key=lambda e: e["_confidence"], reverse=True)

        # Take highest confidence entities up to context_size
        selected_entities = entities[:context_size]
        selected_entity_ids = [e.get("id") for e in selected_entities]

        # Get high-confidence relations for selected entities
        relations.sort(key=lambda r: r["_confidence"], reverse=True)

        selected_relations = []
        for relation in relations:
            source = relation.get("source")
            target = relation.get("target")
            if source in selected_entity_ids and target in selected_entity_ids:
                selected_relations.append(relation)

        return {
            "context_type": "confidence",
            "query": query,
            "entities": selected_entities,
            "relations": selected_relations,
            "entity_count": len(selected_entities),
            "relation_count": len(selected_relations),
        }

    def optimize_query_plan(self, query: Dict, graph_stats: Dict = None) -> Dict:
        """
        Optimize query plan for efficient execution.

        Args:
            query: The inference query
            graph_stats: Optional statistics about the graph

        Returns:
            Dictionary with optimized query plan
        """
        # Analyze query
        query_type = query.get("type", "general")
        query_entities = query.get("entities", [])
        query_relations = query.get("relations", [])

        # Determine appropriate strategy
        is_large = False
        if graph_stats:
            entity_count = graph_stats.get("entity_count", 0)
            relation_count = graph_stats.get("relation_count", 0)
            is_large = self.is_large_graph(entity_count, relation_count)

        # Default plan
        plan = {
            "query_type": query_type,
            "original_query": query,
            "steps": [],
            "parallel_execution": False,
            "caching_strategy": "default",
            "use_partitioning": is_large,
            "partitioning_strategy": "domain" if is_large else None,
            "selective_reasoning": is_large,
            "selective_strategy": "relevance" if is_large else None,
        }

        # Optimize based on query type
        if query_type == "path_finding":
            # For path finding, optimize for connectivity
            plan["steps"] = [
                {"type": "prepare_connectivity_index", "priority": 1},
                {"type": "filter_candidate_paths", "priority": 2},
                {"type": "execute_bidirectional_search", "priority": 3},
                {"type": "rank_paths", "priority": 4},
            ]
            plan["caching_strategy"] = "path_cache"
            plan["parallel_execution"] = True

        elif query_type == "relation_inference":
            # For relation inference, optimize for pattern matching
            plan["steps"] = [
                {"type": "prepare_relation_patterns", "priority": 1},
                {"type": "filter_candidate_entities", "priority": 2},
                {"type": "execute_relation_rules", "priority": 3},
                {"type": "validate_inferred_relations", "priority": 4},
            ]
            plan["caching_strategy"] = "relation_cache"

        elif query_type == "rule_inference":
            # For rule inference, optimize for rule execution
            plan["steps"] = [
                {"type": "prepare_rule_dependencies", "priority": 1},
                {"type": "order_rules_by_dependency", "priority": 2},
                {"type": "execute_rule_chain", "priority": 3},
                {"type": "collect_inferred_facts", "priority": 4},
            ]
            plan["caching_strategy"] = "rule_cache"
            plan["parallel_execution"] = len(query.get("rules", [])) > 5

        else:
            # General purpose plan
            plan["steps"] = [
                {"type": "analyze_query", "priority": 1},
                {"type": "prepare_context", "priority": 2},
                {"type": "execute_inference", "priority": 3},
                {"type": "collect_results", "priority": 4},
            ]

        # Adjust for graph size
        if is_large:
            # Add partitioning and selective reasoning steps
            partition_step = {
                "type": "partition_graph",
                "strategy": plan["partitioning_strategy"],
                "priority": 0,
            }
            plan["steps"].insert(0, partition_step)

            # Add step for merging results from partitions
            merge_step = {"type": "merge_partition_results", "priority": 5}
            plan["steps"].append(merge_step)

        # Optimize for available resources
        resource_stats = self._get_resource_stats()
        cpu_count = resource_stats.get("cpu_count", 1)

        if cpu_count > 4:
            plan["parallel_execution"] = True
            plan["parallel_workers"] = max(1, cpu_count - 1)

        # Add caching instructions
        plan["cache_config"] = self._get_cache_config(query_type, is_large)

        return plan

    def _get_resource_stats(self) -> Dict:
        """Get current system resource stats."""
        stats = {
            "cpu_count": os.cpu_count() or 1,
            "memory_available": psutil.virtual_memory().available if psutil else None,
            "memory_percent": psutil.virtual_memory().percent if psutil else None,
            "cpu_percent": psutil.cpu_percent(interval=0.1, percpu=False) if psutil else None,
        }
        return stats

    def _get_cache_config(self, query_type: str, is_large: bool) -> Dict:
        """Get appropriate cache configuration for the query."""
        if is_large:
            # For large graphs, use more aggressive caching
            return {
                "use_cache": True,
                "ttl": 3600,  # 1 hour
                "max_size": 50000,
                "cache_level": "aggressive",
                "prefetch": True,
                "incremental_updates": True,
            }
        # Default caching strategy
        return {
            "use_cache": True,
            "ttl": 7200,  # 2 hours
            "max_size": 10000,
            "cache_level": "normal",
            "prefetch": False,
            "incremental_updates": True,
        }

    def get_partitioning_strategy_recommendation(self, graph_data: Dict) -> str:
        """
        Recommend the best partitioning strategy for a graph.

        Args:
            graph_data: Dictionary containing graph data

        Returns:
            Recommended partitioning strategy
        """
        entities = graph_data.get("entities", [])
        relations = graph_data.get("relations", [])

        # Check for domain information
        domain_count = len(set(e.get("domain") for e in entities if "domain" in e))
        if domain_count > 1 and domain_count <= 10:
            return "domain"

        # Check for relation type diversity
        relation_types = set(r.get("type") for r in relations if "type" in r)
        if len(relation_types) > 1 and len(relation_types) <= 20:
            return "relation_type"

        # Check for graph connectivity
        if len(entities) > 1000:
            # For very large graphs, avoid expensive connectivity checks
            return "node_degree"

        # Try to build a simple graph to check connectivity
        try:
            G = nx.Graph()
            for relation in relations[:10000]:  # Limit for large graphs
                source = relation.get("source")
                target = relation.get("target")
                if source and target:
                    G.add_edge(source, target)

            # If graph has clear community structure, use community partitioning
            connected_components = list(nx.connected_components(G))
            if len(connected_components) > 1:
                if len(connected_components) <= 10:
                    return "community"

        except Exception as e:
            logger.warning(f"Error during graph analysis: {e}")

        # Default to node degree partitioning
        return "node_degree"

    def get_selective_reasoning_strategy_recommendation(self, query: Dict, graph_data: Dict) -> str:
        """
        Recommend the best selective reasoning strategy for a query.

        Args:
            query: The inference query
            graph_data: Dictionary containing graph data

        Returns:
            Recommended selective reasoning strategy
        """
        # Check for temporal aspects in query
        query_text = str(query).lower()
        if "recent" in query_text or "latest" in query_text or "new" in query_text:
            # If query asks for recent information, use recency
            return "recency"

        # Check for confidence/uncertainty aspects
        if "certain" in query_text or "confident" in query_text or "reliable" in query_text:
            # If query asks for certain information, use confidence
            return "confidence"

        # Check for centrality/importance aspects
        if "important" in query_text or "central" in query_text or "key" in query_text:
            # If query asks for important information, use importance
            return "importance"

        # Default to relevance-based selection
        return "relevance"
