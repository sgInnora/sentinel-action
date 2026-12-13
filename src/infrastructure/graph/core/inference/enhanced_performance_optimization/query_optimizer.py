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


class QueryOptimizer:
    """
    Implements query optimization and execution planning for inference queries.

    This class analyzes inference queries and generates optimized execution plans,
    including query rewriting, join order optimization, and predicate pushdown.
    """

    def __init__(self) -> None:
        """Initialize the query optimizer."""
        self.optimization_strategies = {
            "rewrite": self._rewrite_query,
            "predicate_pushdown": self._apply_predicate_pushdown,
            "join_order": self._optimize_join_order,
            "limit_pushdown": self._apply_limit_pushdown,
            "index_selection": self._select_optimal_indices,
        }

    def optimize_query(
        self, query: Dict, strategies: List[str] = None, schema: Dict = None, stats: Dict = None
    ) -> Dict:
        """
        Optimize an inference query for improved performance.

        Args:
            query: The original inference query
            strategies: List of optimization strategies to apply (default: all)
            schema: Optional schema information for the knowledge graph
            stats: Optional statistics about the knowledge graph

        Returns:
            Optimized query dictionary
        """
        # Make a deep copy of the query to avoid modifying the original
        import copy

        optimized_query = copy.deepcopy(query)

        # If no strategies specified, use all available strategies
        if strategies is None:
            strategies = list(self.optimization_strategies.keys())

        # Apply optimization strategies in sequence
        for strategy in strategies:
            if strategy not in self.optimization_strategies:
                logger.warning(f"Unknown optimization strategy: {strategy}")
                continue

            optimization_func = self.optimization_strategies[strategy]
            try:
                optimized_query = optimization_func(optimized_query, schema, stats)
            except Exception as e:
                logger.error(f"Error applying {strategy} optimization: {e}")

        return optimized_query

    def _rewrite_query(self, query: Dict, schema: Dict = None, stats: Dict = None) -> Dict:
        """Rewrite query for improved performance."""
        # Clone query
        rewritten = query.copy()

        # Check if query has a type
        if "type" not in rewritten:
            # Try to infer query type
            if "relations" in rewritten and len(rewritten.get("relations", [])) > 0:
                rewritten["type"] = "relation_inference"
            elif "paths" in rewritten or "start" in rewritten and "end" in rewritten:
                rewritten["type"] = "path_finding"
            elif "rules" in rewritten:
                rewritten["type"] = "rule_inference"
            else:
                rewritten["type"] = "general"

        # Rewrite different types of queries
        if rewritten["type"] == "path_finding":
            rewritten = self._rewrite_path_finding_query(rewritten)
        elif rewritten["type"] == "relation_inference":
            rewritten = self._rewrite_relation_inference_query(rewritten)
        elif rewritten["type"] == "rule_inference":
            rewritten = self._rewrite_rule_inference_query(rewritten)

        # Add metadata for tracking optimizations
        if "optimizations" not in rewritten:
            rewritten["optimizations"] = []
        rewritten["optimizations"].append("query_rewrite")

        return rewritten

    def _rewrite_path_finding_query(self, query: Dict) -> Dict:
        """Rewrite path finding query."""
        # Check if bidirectional search should be used
        if "bidirectional" not in query:
            query["bidirectional"] = True

        # Check if max_depth is reasonable
        if "max_depth" not in query or query["max_depth"] > 10:
            query["max_depth"] = 6  # Reasonable default for most graphs

        # Add limit if not present
        if "limit" not in query:
            query["limit"] = 10

        # Add search algorithm if not specified
        if "algorithm" not in query:
            query["algorithm"] = "bidirectional_astar"

        return query

    def _rewrite_relation_inference_query(self, query: Dict) -> Dict:
        """Rewrite relation inference query."""
        # Add inference depth if not present
        if "inference_depth" not in query:
            query["inference_depth"] = 2

        # Convert string relation types to list if needed
        if "relation_types" in query and isinstance(query["relation_types"], str):
            query["relation_types"] = [query["relation_types"]]

        # Add confidence threshold if not present
        if "confidence_threshold" not in query:
            query["confidence_threshold"] = 0.5

        return query

    def _rewrite_rule_inference_query(self, query: Dict) -> Dict:
        """Rewrite rule inference query."""
        # Add max iterations if not present
        if "max_iterations" not in query:
            query["max_iterations"] = 10

        # Add rule limit if not present
        if "rule_limit" not in query:
            query["rule_limit"] = 100

        # Convert string rule types to list if needed
        if "rule_types" in query and isinstance(query["rule_types"], str):
            query["rule_types"] = [query["rule_types"]]

        return query

    def _apply_predicate_pushdown(
        self, query: Dict, schema: Dict = None, stats: Dict = None
    ) -> Dict:
        """Apply predicate pushdown optimization."""
        # Clone query
        optimized = query.copy()

        # Check if query has filters
        if "filters" not in optimized:
            return optimized

        filters = optimized.get("filters", [])
        pushed_filters = []
        remaining_filters = []

        for filter_obj in filters:
            # Check if filter can be pushed down
            if self._can_push_down_filter(filter_obj, schema):
                filter_obj["pushed_down"] = True
                pushed_filters.append(filter_obj)
            else:
                remaining_filters.append(filter_obj)

        # Update query with pushed filters
        if pushed_filters:
            optimized["pushed_filters"] = pushed_filters
            optimized["filters"] = remaining_filters

            # Add metadata for tracking optimizations
            if "optimizations" not in optimized:
                optimized["optimizations"] = []
            optimized["optimizations"].append("predicate_pushdown")

        return optimized

    def _can_push_down_filter(self, filter_obj: Dict, schema: Dict = None) -> bool:
        """Check if a filter can be pushed down to the data source."""
        # Simple criteria for pushdown eligibility
        # In a real implementation, this would check the schema and capabilities
        # of the underlying data source

        # For now, we'll use simple heuristics
        if filter_obj.get("type") in ["eq", "lt", "gt", "lte", "gte", "in"]:
            return True

        if filter_obj.get("type") == "and" and all(
            self._can_push_down_filter(subfilter, schema)
            for subfilter in filter_obj.get("conditions", [])
        ):
            return True

        return False

    def _optimize_join_order(self, query: Dict, schema: Dict = None, stats: Dict = None) -> Dict:
        """Optimize join order for multi-entity queries."""
        # Clone query
        optimized = query.copy()

        # Check if query involves multiple entities or relations
        if "joins" not in optimized and len(optimized.get("entities", [])) <= 1:
            return optimized

        # Extract joins or build from relations
        joins = optimized.get("joins", [])
        if not joins and "relations" in optimized:
            # Build implied joins from relations
            relation_map = defaultdict(list)
            for relation in optimized.get("relations", []):
                source = relation.get("source")
                target = relation.get("target")
                rel_type = relation.get("type")

                if source and target and rel_type:
                    relation_map[source].append((target, rel_type))
                    relation_map[target].append((source, rel_type))

            # Create joins from relation map
            joins = []
            for source, targets in relation_map.items():
                for target, rel_type in targets:
                    joins.append(
                        {
                            "left": source,
                            "right": target,
                            "type": rel_type,
                            "direction": "outgoing",  # Assuming direction
                        }
                    )

        # If we have statistics, use them to optimize join order
        if stats and "entity_counts" in stats:
            # Sort joins by selectivity (prefer smaller result sets first)
            def estimate_join_cost(join: Any) -> Any:
                left_count = stats["entity_counts"].get(join["left"], 1000)
                right_count = stats["entity_counts"].get(join["right"], 1000)
                # Simple cost model: product of entity counts
                return left_count * right_count

            joins.sort(key=estimate_join_cost)

        # Update query with optimized joins
        optimized["joins"] = joins

        # Add metadata for tracking optimizations
        if "optimizations" not in optimized:
            optimized["optimizations"] = []
        optimized["optimizations"].append("join_order")

        return optimized

    def _apply_limit_pushdown(self, query: Dict, schema: Dict = None, stats: Dict = None) -> Dict:
        """Apply limit pushdown optimization."""
        # Clone query
        optimized = query.copy()

        # Check if query has a limit
        if "limit" not in optimized:
            return optimized

        limit = optimized.get("limit")

        # Add limit to subqueries if appropriate
        if "subqueries" in optimized:
            for subquery in optimized.get("subqueries", []):
                # Only push down limits to subqueries that don't already have them
                if "limit" not in subquery:
                    # Set a slightly higher limit for subqueries to account for filtering
                    subquery["limit"] = limit * 2
                    subquery["pushed_down_limit"] = True

        # Push down limit to joins if appropriate
        if "joins" in optimized:
            optimized["join_limit"] = limit

        # Add metadata for tracking optimizations
        if "optimizations" not in optimized:
            optimized["optimizations"] = []
        optimized["optimizations"].append("limit_pushdown")

        return optimized

    def _select_optimal_indices(self, query: Dict, schema: Dict = None, stats: Dict = None) -> Dict:
        """Select optimal indices for the query."""
        # Clone query
        optimized = query.copy()

        # Check if schema is available
        if not schema or "indices" not in schema:
            return optimized

        # Get available indices from schema
        available_indices = schema.get("indices", {})

        # Determine which indices to use
        selected_indices = []

        # Check filters for potential index usage
        for filter_obj in optimized.get("filters", []):
            field = filter_obj.get("field")
            if field and field in available_indices:
                selected_indices.append(field)

        # Check joins for potential index usage
        for join in optimized.get("joins", []):
            left = join.get("left")
            right = join.get("right")
            rel_type = join.get("type")

            # Check if we have indices for the join fields
            if left and f"{left}_outgoing" in available_indices:
                selected_indices.append(f"{left}_outgoing")
            if right and f"{right}_incoming" in available_indices:
                selected_indices.append(f"{right}_incoming")
            if rel_type and f"relation_{rel_type}" in available_indices:
                selected_indices.append(f"relation_{rel_type}")

        # Add sort fields if indices exist
        for sort_field in optimized.get("sort", []):
            field = sort_field.get("field")
            if field and field in available_indices:
                selected_indices.append(field)

        # Update query with selected indices
        if selected_indices:
            optimized["indices"] = selected_indices

            # Add metadata for tracking optimizations
            if "optimizations" not in optimized:
                optimized["optimizations"] = []
            optimized["optimizations"].append("index_selection")

        return optimized

    def generate_execution_plan(self, query: Dict, schema: Dict = None, stats: Dict = None) -> Dict:
        """
        Generate an execution plan for an inference query.

        Args:
            query: The inference query (preferably already optimized)
            schema: Optional schema information for the knowledge graph
            stats: Optional statistics about the knowledge graph

        Returns:
            Dictionary with the execution plan
        """
        # First, optimize the query if it hasn't been optimized yet
        if "optimizations" not in query:
            query = self.optimize_query(query, schema=schema, stats=stats)

        # Determine query type
        query_type = query.get("type", "general")

        # Initialize execution plan
        plan = {
            "query_id": self._generate_query_id(query),
            "query_type": query_type,
            "original_query": query,
            "steps": [],
            "estimated_cost": 0.0,
            "parallel": False,
            "use_cache": True,
        }

        # Generate steps based on query type
        if query_type == "path_finding":
            plan = self._generate_path_finding_plan(plan, query, schema, stats)
        elif query_type == "relation_inference":
            plan = self._generate_relation_inference_plan(plan, query, schema, stats)
        elif query_type == "rule_inference":
            plan = self._generate_rule_inference_plan(plan, query, schema, stats)
        else:
            plan = self._generate_general_plan(plan, query, schema, stats)

        # Estimate overall cost
        plan["estimated_cost"] = self._estimate_plan_cost(plan, stats)

        # Determine if parallel execution would be beneficial
        plan["parallel"] = self._should_parallelize(plan, stats)

        # Add caching strategy
        plan["cache_strategy"] = self._get_cache_strategy(plan, query)

        return plan

    def _generate_query_id(self, query: Dict) -> str:
        """Generate a unique ID for a query based on its content."""
        # Create a stable representation of the query
        query_str = json.dumps(query, sort_keys=True)

        # Generate a hash of the query string
        return hashlib.md5(query_str.encode()).hexdigest()  # nosec B324

    def _generate_path_finding_plan(
        self, plan: Dict, query: Dict, schema: Dict = None, stats: Dict = None
    ) -> Dict:
        """Generate execution plan for path finding query."""
        # Extract key parameters
        start = query.get("start")
        end = query.get("end")
        max_depth = query.get("max_depth", 6)
        algorithm = query.get("algorithm", "bidirectional_astar")

        # Check if indices should be used
        use_indices = "indices" in query
        indices = query.get("indices", [])

        # Generate steps
        steps = []

        # 1. Prepare step - load necessary data
        steps.append(
            {
                "id": "prepare",
                "type": "prepare",
                "description": "Prepare path finding data",
                "params": {"load_indices": use_indices, "indices": indices},
                "estimated_cost": 1.0,
            }
        )

        # 2. Apply filters if present
        if "filters" in query or "pushed_filters" in query:
            all_filters = query.get("filters", []) + query.get("pushed_filters", [])
            steps.append(
                {
                    "id": "filter",
                    "type": "filter",
                    "description": "Apply filters to graph",
                    "params": {"filters": all_filters},
                    "estimated_cost": 2.0,
                }
            )

        # 3. Path finding step
        steps.append(
            {
                "id": "find_paths",
                "type": "path_finding",
                "description": f"Find paths using {algorithm}",
                "params": {
                    "start": start,
                    "end": end,
                    "max_depth": max_depth,
                    "algorithm": algorithm,
                    "bidirectional": query.get("bidirectional", True),
                },
                "estimated_cost": self._estimate_path_finding_cost(start, end, max_depth, stats),
            }
        )

        # 4. Post-processing step
        steps.append(
            {
                "id": "process_paths",
                "type": "post_process",
                "description": "Process and rank found paths",
                "params": {
                    "limit": query.get("limit", 10),
                    "sort": query.get("sort", [{"field": "cost", "order": "asc"}]),
                },
                "estimated_cost": 1.0,
            }
        )

        plan["steps"] = steps
        return plan

    def _generate_relation_inference_plan(
        self, plan: Dict, query: Dict, schema: Dict = None, stats: Dict = None
    ) -> Dict:
        """Generate execution plan for relation inference query."""
        # Extract key parameters
        entities = query.get("entities", [])
        relation_types = query.get("relation_types", [])
        inference_depth = query.get("inference_depth", 2)

        # Generate steps
        steps = []

        # 1. Prepare step - load necessary data
        steps.append(
            {
                "id": "prepare",
                "type": "prepare",
                "description": "Prepare relation inference data",
                "params": {"entity_count": len(entities), "relation_types": relation_types},
                "estimated_cost": 1.0,
            }
        )

        # 2. Apply filters if present
        if "filters" in query or "pushed_filters" in query:
            all_filters = query.get("filters", []) + query.get("pushed_filters", [])
            steps.append(
                {
                    "id": "filter",
                    "type": "filter",
                    "description": "Apply filters to entities",
                    "params": {"filters": all_filters},
                    "estimated_cost": 1.5,
                }
            )

        # 3. Load patterns
        steps.append(
            {
                "id": "load_patterns",
                "type": "load_patterns",
                "description": "Load relation patterns",
                "params": {"relation_types": relation_types},
                "estimated_cost": 1.0,
            }
        )

        # 4. Inference step
        for depth in range(1, inference_depth + 1):
            steps.append(
                {
                    "id": f"infer_relations_depth_{depth}",
                    "type": "relation_inference",
                    "description": f"Infer relations at depth {depth}",
                    "params": {
                        "entities": entities,
                        "relation_types": relation_types,
                        "depth": depth,
                        "confidence_threshold": query.get("confidence_threshold", 0.5),
                    },
                    "estimated_cost": self._estimate_relation_inference_cost(
                        len(entities), len(relation_types), depth, stats
                    ),
                }
            )

        # 5. Post-processing step
        steps.append(
            {
                "id": "process_relations",
                "type": "post_process",
                "description": "Process and filter inferred relations",
                "params": {
                    "limit": query.get("limit", 100),
                    "sort": query.get("sort", [{"field": "confidence", "order": "desc"}]),
                },
                "estimated_cost": 1.0,
            }
        )

        plan["steps"] = steps
        return plan

    def _generate_rule_inference_plan(
        self, plan: Dict, query: Dict, schema: Dict = None, stats: Dict = None
    ) -> Dict:
        """Generate execution plan for rule inference query."""
        # Extract key parameters
        rules = query.get("rules", [])
        max_iterations = query.get("max_iterations", 10)

        # Generate steps
        steps = []

        # 1. Prepare step - load necessary data
        steps.append(
            {
                "id": "prepare",
                "type": "prepare",
                "description": "Prepare rule inference data",
                "params": {"rule_count": len(rules)},
                "estimated_cost": 1.0,
            }
        )

        # 2. Analyze rule dependencies
        steps.append(
            {
                "id": "analyze_rules",
                "type": "analyze_rules",
                "description": "Analyze rule dependencies",
                "params": {"rules": rules},
                "estimated_cost": 1.5,
            }
        )

        # 3. Apply filters if present
        if "filters" in query or "pushed_filters" in query:
            all_filters = query.get("filters", []) + query.get("pushed_filters", [])
            steps.append(
                {
                    "id": "filter",
                    "type": "filter",
                    "description": "Apply filters to facts",
                    "params": {"filters": all_filters},
                    "estimated_cost": 1.5,
                }
            )

        # 4. Rule execution steps
        steps.append(
            {
                "id": "execute_rules",
                "type": "rule_inference",
                "description": "Execute inference rules",
                "params": {
                    "rules": rules,
                    "max_iterations": max_iterations,
                    "rule_limit": query.get("rule_limit", 100),
                },
                "estimated_cost": self._estimate_rule_inference_cost(
                    len(rules), max_iterations, stats
                ),
            }
        )

        # 5. Post-processing step
        steps.append(
            {
                "id": "process_facts",
                "type": "post_process",
                "description": "Process and filter inferred facts",
                "params": {
                    "limit": query.get("limit", 1000),
                    "sort": query.get("sort", [{"field": "confidence", "order": "desc"}]),
                },
                "estimated_cost": 1.0,
            }
        )

        plan["steps"] = steps
        return plan

    def _generate_general_plan(
        self, plan: Dict, query: Dict, schema: Dict = None, stats: Dict = None
    ) -> Dict:
        """Generate execution plan for general inference query."""
        # Generate steps
        steps = []

        # 1. Prepare step - load necessary data
        steps.append(
            {
                "id": "prepare",
                "type": "prepare",
                "description": "Prepare inference data",
                "params": {},
                "estimated_cost": 1.0,
            }
        )

        # 2. Apply filters if present
        if "filters" in query or "pushed_filters" in query:
            all_filters = query.get("filters", []) + query.get("pushed_filters", [])
            steps.append(
                {
                    "id": "filter",
                    "type": "filter",
                    "description": "Apply filters",
                    "params": {"filters": all_filters},
                    "estimated_cost": 1.5,
                }
            )

        # 3. Execute joins if present
        if "joins" in query:
            joins = query.get("joins", [])
            steps.append(
                {
                    "id": "execute_joins",
                    "type": "join",
                    "description": "Execute joins",
                    "params": {"joins": joins, "join_limit": query.get("join_limit")},
                    "estimated_cost": self._estimate_join_cost(joins, stats),
                }
            )

        # 4. General inference step
        steps.append(
            {
                "id": "inference",
                "type": "inference",
                "description": "Execute general inference",
                "params": {
                    "entities": query.get("entities", []),
                    "relations": query.get("relations", []),
                },
                "estimated_cost": 5.0,  # Generic cost estimate
            }
        )

        # 5. Post-processing step
        steps.append(
            {
                "id": "process_results",
                "type": "post_process",
                "description": "Process inference results",
                "params": {"limit": query.get("limit", 100), "sort": query.get("sort", [])},
                "estimated_cost": 1.0,
            }
        )

        plan["steps"] = steps
        return plan

    def _estimate_path_finding_cost(
        self, start: Any, end: Any, max_depth: int, stats: Dict = None
    ) -> float:
        """Estimate computational cost for path finding."""
        # In a real implementation, this would use statistics to make a better estimate
        # For now, use a simple heuristic based on max_depth

        # Base cost starts at 1.0
        cost = 1.0

        # Exponential cost based on depth (paths grow exponentially with depth)
        if max_depth <= 2:
            cost *= 1.0
        elif max_depth <= 4:
            cost *= 5.0
        elif max_depth <= 6:
            cost *= 20.0
        else:
            cost *= 100.0

        # If we have statistics, adjust based on node connectivity
        if stats and "avg_node_connections" in stats:
            avg_connections = stats["avg_node_connections"]
            # Higher connectivity means more paths to explore
            cost *= avg_connections / 5.0

        return cost

    def _estimate_relation_inference_cost(
        self, entity_count: int, relation_type_count: int, depth: int, stats: Dict = None
    ) -> float:
        """Estimate computational cost for relation inference."""
        # Base cost
        cost = 1.0

        # Cost increases with entity count
        cost *= max(1.0, entity_count / 10.0)

        # Cost increases with relation type count
        cost *= max(1.0, relation_type_count / 2.0)

        # Cost increases exponentially with depth
        cost *= 2.0**depth

        return cost

    def _estimate_rule_inference_cost(
        self, rule_count: int, max_iterations: int, stats: Dict = None
    ) -> float:
        """Estimate computational cost for rule inference."""
        # Base cost
        cost = 1.0

        # Cost increases with rule count
        cost *= max(1.0, rule_count / 5.0)

        # Cost increases linearly with max iterations
        cost *= max(1.0, max_iterations / 3.0)

        # If we have statistics, adjust based on rule complexity
        if stats and "avg_rule_complexity" in stats:
            avg_complexity = stats["avg_rule_complexity"]
            cost *= avg_complexity

        return cost

    def _estimate_join_cost(self, joins: List[Dict], stats: Dict = None) -> float:
        """Estimate computational cost for joins."""
        # Base cost
        cost = 1.0

        # Cost increases with join count
        cost *= max(1.0, len(joins) / 2.0)

        # If we have statistics, adjust based on entity counts
        if stats and "entity_counts" in stats:
            for join in joins:
                left = join.get("left")
                right = join.get("right")
                left_count = stats["entity_counts"].get(left, 100)
                right_count = stats["entity_counts"].get(right, 100)

                # Simple join cost model: product of sizes
                join_cost = (left_count * right_count) / 10000.0
                cost += join_cost

        return cost

    def _estimate_plan_cost(self, plan: Dict, stats: Dict = None) -> float:
        """Estimate overall cost of an execution plan."""
        total_cost = sum(step.get("estimated_cost", 1.0) for step in plan.get("steps", []))
        return total_cost

    def _should_parallelize(self, plan: Dict, stats: Dict = None) -> bool:
        """Determine if a plan should be executed in parallel."""
        # Check if the plan is expensive enough to benefit from parallelization
        total_cost = plan.get("estimated_cost", 0.0)

        # Simple heuristic: parallelize if cost is above threshold
        cost_threshold = 10.0

        # If we have system stats, adjust based on available CPUs
        cpu_count = os.cpu_count() or 2

        # Only parallelize if we have at least 2 CPUs and cost is high enough
        return cpu_count >= 2 and total_cost >= cost_threshold

    def _get_cache_strategy(self, plan: Dict, query: Dict) -> Dict:
        """Determine appropriate caching strategy for a plan."""
        query_type = query.get("type", "general")

        # Default strategy
        strategy = {
            "use_cache": True,
            "ttl": 3600,  # 1 hour in seconds
            "invalidation_tags": [],
        }

        # Adjust based on query type
        if query_type == "path_finding":
            strategy["ttl"] = 7200  # 2 hours (paths change less frequently)
            strategy["cache_key_fields"] = ["start", "end", "max_depth", "algorithm"]

        elif query_type == "relation_inference":
            strategy["ttl"] = 1800  # 30 minutes (relations may change)
            strategy["cache_key_fields"] = ["entities", "relation_types", "inference_depth"]

        elif query_type == "rule_inference":
            strategy["ttl"] = 900  # 15 minutes (rules may change frequently)
            strategy["cache_key_fields"] = ["rules", "max_iterations"]

        # Add invalidation tags based on query content
        tags = []

        # Add entity IDs as tags
        for entity in query.get("entities", []):
            entity_id = entity.get("id")
            if entity_id:
                tags.append(f"entity:{entity_id}")

        # Add relation types as tags
        for relation in query.get("relations", []):
            rel_type = relation.get("type")
            if rel_type:
                tags.append(f"relation_type:{rel_type}")

        # Add rule IDs as tags
        for rule in query.get("rules", []):
            rule_id = rule.get("id")
            if rule_id:
                tags.append(f"rule:{rule_id}")

        strategy["invalidation_tags"] = tags

        return strategy
