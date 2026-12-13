"""
Enhanced Rule Reasoning module.

This module enhances the base rule reasoning capabilities with advanced features
including rule conflict detection and resolution, fine-grained priority control,
rule chaining and composition, dynamic rule generation, execution efficiency optimization,
and rule execution monitoring and analysis.

Author: Innora Team
Date: 2025-05-08
"""

import json
import logging
import re
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import networkx as nx
import numpy as np

from .models import (
    ConflictDetectionResult,
    ConflictResolutionStrategy,
    DerivationRule,
    PatternRule,
    Rule,
    RuleChain,
    RuleContext,
    RuleExecutionEvent,
    RuleStatus,
    RuleType,
)


# Configure logger
logger = logging.getLogger(__name__)


class RuleFactory:
    """Factory for creating rules from data."""

    @staticmethod
    def create_rule(rule_data: Dict[str, Any]) -> Rule:
        """
        Create rule from data.

        Args:
            rule_data: Rule data

        Returns:
            Rule instance
        """
        rule_type = rule_data.get("rule_type")

        if not rule_type:
            raise ValueError("Rule type is required")

        # Create rule based on type
        if rule_type == RuleType.DERIVATION.value:
            return DerivationRule.from_dict(rule_data)
        if rule_type == RuleType.PATTERN.value:
            return PatternRule.from_dict(rule_data)
        return Rule.from_dict(rule_data)


class RuleSetAnalyzer:
    """Analyzer for rule sets."""

    def __init__(self) -> None:
        """Initialize rule set analyzer."""
        pass

    def analyze_rule_dependencies(
        self, rules: Dict[str, Rule], chains: Dict[str, RuleChain]
    ) -> Dict[str, Any]:
        """
        Analyze dependencies between rules.

        Args:
            rules: Dictionary of rules
            chains: Dictionary of rule chains

        Returns:
            Dictionary with analysis results
        """
        # Create dependency graph
        graph = nx.DiGraph()

        # Add nodes for all rules
        for rule_id in rules:
            graph.add_node(rule_id, type="rule")

        # Add nodes for all chains
        for chain_id in chains:
            graph.add_node(chain_id, type="chain")

        # Add edges for chain dependencies
        for chain_id, chain in chains.items():
            for rule_id in chain.rules:
                if rule_id in rules:
                    graph.add_edge(chain_id, rule_id)

        # Add edges for rule dependencies
        for rule_id, rule in rules.items():
            # For derivation rules, extract dependencies from condition and conclusion
            if isinstance(rule, DerivationRule):
                dependencies = self._extract_rule_dependencies(rule)
                for dep_id in dependencies:
                    if dep_id in rules:
                        graph.add_edge(rule_id, dep_id)

        # Find cycles
        cycles = list(nx.simple_cycles(graph))

        # Find strongly connected components
        components = list(nx.strongly_connected_components(graph))

        # Calculate metrics
        metrics = {
            "total_rules": len(rules),
            "total_chains": len(chains),
            "isolated_rules": len(
                [n for n, d in graph.in_degree() if d == 0 and graph.nodes[n]["type"] == "rule"]
            ),
            "terminal_rules": len(
                [n for n, d in graph.out_degree() if d == 0 and graph.nodes[n]["type"] == "rule"]
            ),
            "cycles": len(cycles),
            "strongly_connected_components": len(components),
            "max_component_size": max([len(c) for c in components]) if components else 0,
            "average_dependencies": (
                sum(d for _, d in graph.out_degree()) / len(graph) if len(graph) > 0 else 0
            ),
        }

        # Return analysis results
        return {
            "metrics": metrics,
            "cycles": cycles,
            "components": [list(c) for c in components],
            "dependency_graph": {"nodes": list(graph.nodes()), "edges": list(graph.edges())},
        }

    def _extract_rule_dependencies(self, rule: DerivationRule) -> Set[str]:
        """
        Extract rule dependencies from expressions.

        Args:
            rule: Derivation rule

        Returns:
            Set of rule IDs this rule depends on
        """
        # This is a simplified implementation
        # In a real system, this would use more sophisticated analysis

        dependencies = set()

        # Check for explicit references to other rules
        for expr in [rule.condition_expr, rule.conclusion_expr]:
            # Look for rule references in the form of 'rule_XXX'
            matches = re.findall(r"rule_([a-zA-Z0-9_]+)", expr)
            dependencies.update(matches)

        return dependencies

    def detect_conflicts(self, rules: Dict[str, Rule]) -> List[ConflictDetectionResult]:
        """
        Detect conflicts between rules.

        Args:
            rules: Dictionary of rules

        Returns:
            List of conflict detection results
        """
        conflicts = []

        # Check for direct contradictions
        contradictions = self._detect_contradictions(rules)
        conflicts.extend(contradictions)

        # Check for redundancy
        redundancies = self._detect_redundancies(rules)
        conflicts.extend(redundancies)

        # Check for subsumption
        subsumptions = self._detect_subsumptions(rules)
        conflicts.extend(subsumptions)

        return conflicts

    def _detect_contradictions(self, rules: Dict[str, Rule]) -> List[ConflictDetectionResult]:
        """
        Detect contradictions between rules.

        Args:
            rules: Dictionary of rules

        Returns:
            List of conflict detection results
        """
        # This is a simplified implementation
        # In a real system, this would use more sophisticated analysis

        contradictions = []

        # Group rules by context constraints
        constraint_groups = defaultdict(list)

        for rule_id, rule in rules.items():
            if not isinstance(rule, DerivationRule):
                continue

            # Create a key for constraint group
            constraint_key = self._create_constraint_key(rule.context_constraints)
            constraint_groups[constraint_key].append(rule)

        # Check for contradictions within each group
        for constraint_key, group_rules in constraint_groups.items():
            if len(group_rules) < 2:
                continue

            # Check pairs of rules for contradictions
            for i in range(len(group_rules)):
                for j in range(i + 1, len(group_rules)):
                    rule1 = group_rules[i]
                    rule2 = group_rules[j]

                    # Check if rules have contradicting conclusions
                    if self._are_conclusions_contradicting(rule1, rule2):
                        # Create conflict result
                        conflict = ConflictDetectionResult(
                            rules=[rule1, rule2],
                            conflict_type="contradiction",
                            description=f"Rules {rule1.id} and {rule2.id} have contradicting conclusions",
                            severity="high",
                            resolution_strategy=ConflictResolutionStrategy.PRIORITY,
                        )

                        contradictions.append(conflict)

        return contradictions

    def _create_constraint_key(self, constraints: Dict[str, Any]) -> str:
        """
        Create a key for grouping rules by constraints.

        Args:
            constraints: Context constraints

        Returns:
            Constraint key
        """
        # Create a sorted string representation of constraints
        if not constraints:
            return "no_constraints"

        parts = []

        for key, value in sorted(constraints.items()):
            if isinstance(value, (list, set)):
                value_str = ",".join(sorted(value))
            else:
                value_str = str(value)

            parts.append(f"{key}:{value_str}")

        return "|".join(parts)

    def _are_conclusions_contradicting(self, rule1: DerivationRule, rule2: DerivationRule) -> bool:
        """
        Check if two rules have contradicting conclusions.

        Args:
            rule1: First rule
            rule2: Second rule

        Returns:
            True if conclusions contradict, False otherwise
        """
        # This is a simplified implementation
        # In a real system, this would use more sophisticated analysis

        # Check for obvious contradictions like opposite relations
        # or contradicting property values

        # For now, we'll just do a simple text-based check
        # In a real implementation, this would be much more sophisticated

        if "infer_relation" in rule1.conclusion_expr and "infer_relation" in rule2.conclusion_expr:
            # Check if they're inferring relations with the same source and target
            # but different relation types

            # Extract relation patterns (this is oversimplified)
            pattern1 = re.search(
                r"infer_relation\((.*?),(.*?),(.*?)(?:,|$|\))", rule1.conclusion_expr
            )
            pattern2 = re.search(
                r"infer_relation\((.*?),(.*?),(.*?)(?:,|$|\))", rule2.conclusion_expr
            )

            if pattern1 and pattern2:
                src1, rel1, tgt1 = pattern1.groups()
                src2, rel2, tgt2 = pattern2.groups()

                # If they refer to the same source and target but different relations
                if (
                    src1.strip() == src2.strip()
                    and tgt1.strip() == tgt2.strip()
                    and rel1.strip() != rel2.strip()
                ):
                    return True

        # Similarly check for contradicting property assignments

        return False

    def _detect_redundancies(self, rules: Dict[str, Rule]) -> List[ConflictDetectionResult]:
        """
        Detect redundant rules.

        Args:
            rules: Dictionary of rules

        Returns:
            List of conflict detection results
        """
        # This is a simplified implementation
        # In a real system, this would use more sophisticated analysis

        redundancies = []

        # Group rules by context constraints and rule type
        rule_groups = defaultdict(list)

        for rule_id, rule in rules.items():
            # Create a key for rule group
            group_key = (
                f"{rule.rule_type.value}|{self._create_constraint_key(rule.context_constraints)}"
            )
            rule_groups[group_key].append(rule)

        # Check for redundancies within each group
        for group_key, group_rules in rule_groups.items():
            if len(group_rules) < 2:
                continue

            # Check pairs of rules for redundancies
            for i in range(len(group_rules)):
                for j in range(i + 1, len(group_rules)):
                    rule1 = group_rules[i]
                    rule2 = group_rules[j]

                    # Check if rules have similar logic
                    if self._are_rules_similar(rule1, rule2):
                        # Create conflict result
                        conflict = ConflictDetectionResult(
                            rules=[rule1, rule2],
                            conflict_type="redundancy",
                            description=f"Rules {rule1.id} and {rule2.id} appear to be redundant",
                            severity="medium",
                            resolution_strategy=ConflictResolutionStrategy.PRIORITY,
                        )

                        redundancies.append(conflict)

        return redundancies

    def _are_rules_similar(self, rule1: Rule, rule2: Rule) -> bool:
        """
        Check if two rules are similar (potentially redundant).

        Args:
            rule1: First rule
            rule2: Second rule

        Returns:
            True if rules are similar, False otherwise
        """
        # This is a simplified implementation
        # In a real system, this would use more sophisticated analysis

        # For derivation rules, compare condition and conclusion expressions
        if isinstance(rule1, DerivationRule) and isinstance(rule2, DerivationRule):
            # Compare conditions
            condition_similarity = self._text_similarity(rule1.condition_expr, rule2.condition_expr)

            # Compare conclusions
            conclusion_similarity = self._text_similarity(
                rule1.conclusion_expr, rule2.conclusion_expr
            )

            # If both condition and conclusion are very similar, rules are redundant
            if condition_similarity > 0.8 and conclusion_similarity > 0.8:
                return True

        # For pattern rules, compare pattern queries and action expressions
        elif isinstance(rule1, PatternRule) and isinstance(rule2, PatternRule):
            # Compare pattern queries
            query_similarity = self._text_similarity(rule1.pattern_query, rule2.pattern_query)

            # Compare action expressions
            action_similarity = self._text_similarity(rule1.action_expr, rule2.action_expr)

            # If both query and action are very similar, rules are redundant
            if query_similarity > 0.8 and action_similarity > 0.8:
                return True

        return False

    def _text_similarity(self, text1: str, text2: str) -> float:
        """
        Calculate similarity between two text strings.

        Args:
            text1: First text
            text2: Second text

        Returns:
            Similarity score between 0 and 1
        """
        # This is a simplified implementation using Jaccard similarity
        # In a real system, this would use more sophisticated text analysis

        if not text1 and not text2:
            return 1.0

        if not text1 or not text2:
            return 0.0

        # Tokenize
        tokens1 = set(text1.lower().split())
        tokens2 = set(text2.lower().split())

        # Calculate Jaccard similarity
        intersection = len(tokens1.intersection(tokens2))
        union = len(tokens1.union(tokens2))

        return intersection / union if union > 0 else 0.0

    def _detect_subsumptions(self, rules: Dict[str, Rule]) -> List[ConflictDetectionResult]:
        """
        Detect subsumption between rules.

        Args:
            rules: Dictionary of rules

        Returns:
            List of conflict detection results
        """
        # This is a simplified implementation
        # In a real system, this would use more sophisticated analysis

        subsumptions = []

        # For each pair of rules, check if one subsumes the other
        rule_list = list(rules.values())

        for i in range(len(rule_list)):
            for j in range(len(rule_list)):
                if i == j:
                    continue

                rule1 = rule_list[i]
                rule2 = rule_list[j]

                # Check if rule1 subsumes rule2
                if self._does_rule_subsume(rule1, rule2):
                    # Create conflict result
                    conflict = ConflictDetectionResult(
                        rules=[rule1, rule2],
                        conflict_type="subsumption",
                        description=f"Rule {rule1.id} subsumes rule {rule2.id}",
                        severity="low",
                        resolution_strategy=ConflictResolutionStrategy.SPECIFICITY,
                    )

                    subsumptions.append(conflict)

        return subsumptions

    def _does_rule_subsume(self, rule1: Rule, rule2: Rule) -> bool:
        """
        Check if rule1 subsumes rule2.

        Args:
            rule1: First rule
            rule2: Second rule

        Returns:
            True if rule1 subsumes rule2, False otherwise
        """
        # Check if rule1's constraints are a subset of rule2's constraints
        for key, value in rule1.context_constraints.items():
            if key not in rule2.context_constraints:
                return False

            if isinstance(value, (list, set)):
                if not set(value).issubset(set(rule2.context_constraints[key])):
                    return False
            elif value != rule2.context_constraints[key]:
                return False

        # For derivation rules, check if conditions and conclusions subsume
        if isinstance(rule1, DerivationRule) and isinstance(rule2, DerivationRule):
            # This is a very simplified check
            # In a real system, this would use more sophisticated logical analysis

            # If rule1 has no condition (always applies) and rule2 has a condition
            if not rule1.condition_expr and rule2.condition_expr:
                # And rule1's conclusion is similar to rule2's
                if self._text_similarity(rule1.conclusion_expr, rule2.conclusion_expr) > 0.7:
                    return True

        return False


class RuleConflictResolver:
    """Resolver for rule conflicts."""

    def __init__(self) -> None:
        """Initialize rule conflict resolver."""
        pass

    def resolve_conflict(self, conflict: ConflictDetectionResult) -> List[Rule]:
        """
        Resolve a conflict.

        Args:
            conflict: Conflict detection result

        Returns:
            List of rules to apply after resolution
        """
        if not conflict.rules:
            return []

        # Apply resolution strategy
        strategy = conflict.resolution_strategy

        if strategy == ConflictResolutionStrategy.PRIORITY:
            return self._resolve_by_priority(conflict.rules)
        if strategy == ConflictResolutionStrategy.SPECIFICITY:
            return self._resolve_by_specificity(conflict.rules)
        if strategy == ConflictResolutionStrategy.RECENCY:
            return self._resolve_by_recency(conflict.rules)
        if strategy == ConflictResolutionStrategy.AUTHORITY:
            return self._resolve_by_authority(conflict.rules)
        if strategy == ConflictResolutionStrategy.COMBINATION:
            return self._resolve_by_combination(conflict.rules)
        # Default to priority
        return self._resolve_by_priority(conflict.rules)

    def _resolve_by_priority(self, rules: List[Rule]) -> List[Rule]:
        """
        Resolve conflict by priority.

        Args:
            rules: List of conflicting rules

        Returns:
            List of rules to apply
        """
        if not rules:
            return []

        # Find highest priority
        max_priority = max(rule.priority for rule in rules)

        # Return rules with highest priority
        return [rule for rule in rules if rule.priority == max_priority]

    def _resolve_by_specificity(self, rules: List[Rule]) -> List[Rule]:
        """
        Resolve conflict by specificity.

        Args:
            rules: List of conflicting rules

        Returns:
            List of rules to apply
        """
        if not rules:
            return []

        # Calculate specificity for each rule
        specificities = [(rule, rule.get_specificity()) for rule in rules]

        # Find highest specificity
        max_specificity = max(spec for _, spec in specificities)

        # Return rules with highest specificity
        return [rule for rule, spec in specificities if spec == max_specificity]

    def _resolve_by_recency(self, rules: List[Rule]) -> List[Rule]:
        """
        Resolve conflict by recency.

        Args:
            rules: List of conflicting rules

        Returns:
            List of rules to apply
        """
        if not rules:
            return []

        # Find most recent rule
        most_recent = max(rules, key=lambda r: r.updated_at)

        return [most_recent]

    def _resolve_by_authority(self, rules: List[Rule]) -> List[Rule]:
        """
        Resolve conflict by authority.

        Args:
            rules: List of conflicting rules

        Returns:
            List of rules to apply
        """
        if not rules:
            return []

        # Find highest authority
        max_authority = max(rule.authority for rule in rules)

        # Return rules with highest authority
        return [rule for rule in rules if rule.authority == max_authority]

    def _resolve_by_combination(self, rules: List[Rule]) -> List[Rule]:
        """
        Resolve conflict by combining all rules.

        Args:
            rules: List of conflicting rules

        Returns:
            List of rules to apply
        """
        # For combination strategy, we return all rules
        # The caller should combine their results according to weights
        return rules


class RuleExecutionMonitor:
    """Monitor for rule execution."""

    def __init__(self, max_events: int = 1000) -> None:
        """
        Initialize rule execution monitor.

        Args:
            max_events: Maximum number of events to store
        """
        self.events = []
        self.max_events = max_events
        self.rule_stats = defaultdict(
            lambda: {
                "executions": 0,
                "successes": 0,
                "failures": 0,
                "total_time": 0.0,
                "avg_time": 0.0,
                "min_time": float("inf"),
                "max_time": 0.0,
                "inferred_facts": 0,
            }
        )

    def add_event(self, event: RuleExecutionEvent) -> None:
        """
        Add an execution event.

        Args:
            event: Rule execution event
        """
        # Add to events list
        self.events.append(event)

        # Trim if needed
        if len(self.events) > self.max_events:
            self.events = self.events[-self.max_events :]

        # Update rule statistics
        stats = self.rule_stats[event.rule_id]
        stats["executions"] += 1

        if event.status == "success":
            stats["successes"] += 1
        elif event.status == "failure":
            stats["failures"] += 1

        stats["total_time"] += event.execution_time
        stats["avg_time"] = stats["total_time"] / stats["executions"]
        stats["min_time"] = min(stats["min_time"], event.execution_time)
        stats["max_time"] = max(stats["max_time"], event.execution_time)
        stats["inferred_facts"] += event.inferred_facts_count

    def get_rule_stats(self, rule_id: str) -> Dict[str, Any]:
        """
        Get statistics for a rule.

        Args:
            rule_id: Rule ID

        Returns:
            Rule statistics
        """
        return dict(self.rule_stats[rule_id])

    def get_all_stats(self) -> Dict[str, Dict[str, Any]]:
        """
        Get statistics for all rules.

        Returns:
            Dictionary mapping rule IDs to statistics
        """
        return {rule_id: dict(stats) for rule_id, stats in self.rule_stats.items()}

    def get_recent_events(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Get recent execution events.

        Args:
            limit: Maximum number of events to return

        Returns:
            List of recent events
        """
        return [event.to_dict() for event in self.events[-limit:]]

    def get_events_by_rule(self, rule_id: str, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Get events for a specific rule.

        Args:
            rule_id: Rule ID
            limit: Maximum number of events to return

        Returns:
            List of rule events
        """
        rule_events = [event for event in self.events if event.rule_id == rule_id]
        return [event.to_dict() for event in rule_events[-limit:]]

    def clear(self) -> None:
        """Clear all events and statistics."""
        self.events = []
        self.rule_stats.clear()


class EnhancedRuleReasoning:
    pass
