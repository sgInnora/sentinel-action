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
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

import networkx as nx
import numpy as np

from .analysis import RuleConflictResolver, RuleExecutionMonitor, RuleSetAnalyzer
from .models import (
    ConflictDetectionResult,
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


class EnhancedRuleReasoning:
    """
    Enhanced rule reasoning engine with advanced features.
    """

    def __init__(self, kg_connector: Any) -> None:
        """
        Initialize enhanced rule reasoning.

        Args:
            kg_connector: Knowledge graph connector
        """
        self.kg_connector = kg_connector
        self.rules = {}  # rule_id -> Rule
        self.rule_chains = {}  # chain_id -> RuleChain

        # Components
        self.analyzer = RuleSetAnalyzer()
        self.resolver = RuleConflictResolver()
        self.monitor = RuleExecutionMonitor()

        # Performance tracking
        self.performance = {
            "total_executions": 0,
            "total_inferences": 0,
            "total_execution_time": 0.0,
            "avg_execution_time": 0.0,
            "max_execution_time": 0.0,
        }

    def add_rule(self, rule: Rule) -> None:
        """
        Add a rule to the engine.

        Args:
            rule: Rule to add
        """
        self.rules[rule.id] = rule

    def add_rule_chain(self, chain: RuleChain) -> None:
        """
        Add a rule chain to the engine.

        Args:
            chain: Rule chain to add
        """
        self.rule_chains[chain.id] = chain

    def execute_rule(self, rule_id: str, context: RuleContext) -> bool:
        """
        Execute a specific rule.

        Args:
            rule_id: Rule ID
            context: Rule execution context

        Returns:
            True if execution succeeded, False otherwise
        """
        # Get rule
        rule = self.rules.get(rule_id)
        if not rule:
            logger.error(f"Rule {rule_id} not found")
            return False

        # Check if rule is applicable
        if not rule.is_applicable(context):
            logger.debug(f"Rule {rule_id} not applicable in context")
            return False

        # Start timing
        start_time = time.time()

        # Check for timeout
        if context.is_timeout():
            logger.warning(f"Timeout before executing rule {rule_id}")
            return False

        # Execute rule
        try:
            # Record execution path
            context.add_to_execution_path(rule_id)

            # Execute rule
            result = rule.execute(context)

            # Record execution time
            execution_time = time.time() - start_time

            # Create execution event
            event = RuleExecutionEvent(
                rule_id=rule_id,
                status="success" if result else "failure",
                execution_time=execution_time,
                context=context,
            )

            # Add event to monitor
            self.monitor.add_event(event)

            # Update performance tracking
            self.performance["total_executions"] += 1
            self.performance["total_inferences"] += len(context.inferred_facts)
            self.performance["total_execution_time"] += execution_time
            self.performance["avg_execution_time"] = (
                self.performance["total_execution_time"] / self.performance["total_executions"]
            )
            self.performance["max_execution_time"] = max(
                self.performance["max_execution_time"], execution_time
            )

            return result

        except Exception as e:
            # Record execution time
            execution_time = time.time() - start_time

            # Log error
            logger.error(f"Error executing rule {rule_id}: {e}")

            # Create execution event
            event = RuleExecutionEvent(
                rule_id=rule_id,
                status="error",
                execution_time=execution_time,
                context=context,
                details={"error": str(e)},
            )

            # Add event to monitor
            self.monitor.add_event(event)

            return False

    def execute_rule_chain(self, chain_id: str, context: RuleContext) -> bool:
        """
        Execute a rule chain.

        Args:
            chain_id: Chain ID
            context: Rule execution context

        Returns:
            True if execution succeeded, False otherwise
        """
        # Get chain
        chain = self.rule_chains.get(chain_id)
        if not chain:
            logger.error(f"Rule chain {chain_id} not found")
            return False

        # Check if chain is applicable
        if not chain.is_applicable(context):
            logger.debug(f"Rule chain {chain_id} not applicable in context")
            return False

        # Execute rules in chain
        success = True

        for rule_id in chain.rules:
            # Execute rule
            rule_success = self.execute_rule(rule_id, context)

            # If any rule fails, the chain fails
            if not rule_success:
                success = False
                break

            # Check for timeout
            if context.is_timeout():
                logger.warning(f"Timeout during rule chain {chain_id} execution")
                success = False
                break

        return success

    def infer_facts(
        self,
        entity_id: str,
        relation_type: Optional[str] = None,
        target_entity_id: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Infer facts using rules.

        Args:
            entity_id: Entity ID
            relation_type: Optional relation type
            target_entity_id: Optional target entity ID
            options: Optional inference options

        Returns:
            List of inferred facts
        """
        # Create context
        context = RuleContext(
            entity_id=entity_id,
            relation_type=relation_type,
            target_id=target_entity_id,
            query_params=options or {},
        )

        # Set timeout if specified
        if options and "timeout" in options:
            context.timeout = options["timeout"]

        # Execute all applicable rules
        applicable_rules = self._get_applicable_rules(context)

        for rule_id in applicable_rules:
            self.execute_rule(rule_id, context)

            # Check for timeout
            if context.is_timeout():
                logger.warning(f"Timeout during inference for entity {entity_id}")
                break

        # Execute all applicable chains
        applicable_chains = self._get_applicable_chains(context)

        for chain_id in applicable_chains:
            self.execute_rule_chain(chain_id, context)

            # Check for timeout
            if context.is_timeout():
                logger.warning(f"Timeout during inference for entity {entity_id}")
                break

        return context.inferred_facts

    def _get_applicable_rules(self, context: RuleContext) -> List[str]:
        """
        Get applicable rules for a context.

        Args:
            context: Rule execution context

        Returns:
            List of applicable rule IDs
        """
        # Find all rules that are applicable
        applicable = []

        for rule_id, rule in self.rules.items():
            if rule.is_applicable(context):
                applicable.append(rule_id)

        # Sort by priority (highest first)
        return sorted(applicable, key=lambda r: self.rules[r].priority, reverse=True)

    def _get_applicable_chains(self, context: RuleContext) -> List[str]:
        """
        Get applicable rule chains for a context.

        Args:
            context: Rule execution context

        Returns:
            List of applicable chain IDs
        """
        # Find all chains that are applicable
        applicable = []

        for chain_id, chain in self.rule_chains.items():
            if chain.is_applicable(context):
                applicable.append(chain_id)

        # Sort by priority (highest first)
        return sorted(applicable, key=lambda c: self.rule_chains[c].priority, reverse=True)

    def detect_rule_conflicts(self) -> List[ConflictDetectionResult]:
        """
        Detect conflicts between rules.

        Returns:
            List of conflict detection results
        """
        return self.analyzer.detect_conflicts(self.rules)

    def analyze_rule_dependencies(self) -> Dict[str, Any]:
        """
        Analyze dependencies between rules.

        Returns:
            Dictionary with analysis results
        """
        return self.analyzer.analyze_rule_dependencies(self.rules, self.rule_chains)

    def batch_infer_facts(
        self,
        entity_ids: List[str],
        relation_type: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        Batch infer facts for multiple entities.

        Args:
            entity_ids: List of entity IDs
            relation_type: Optional relation type
            options: Optional inference options

        Returns:
            Dictionary mapping entity IDs to inferred facts
        """
        # Use ThreadPoolExecutor for parallel inference
        results = {}

        with ThreadPoolExecutor(max_workers=min(8, len(entity_ids))) as executor:
            future_to_entity = {
                executor.submit(
                    self.infer_facts, entity_id, relation_type, None, options
                ): entity_id
                for entity_id in entity_ids
            }

            for future in future_to_entity:
                entity_id = future_to_entity[future]
                try:
                    inferred_facts = future.result()
                    results[entity_id] = inferred_facts
                except Exception as e:
                    logger.error(f"Error inferring facts for entity {entity_id}: {e}")
                    results[entity_id] = []

        return results

    def generate_dynamic_rule(
        self, rule_type: RuleType, entity_id: str, options: Optional[Dict[str, Any]] = None
    ) -> Optional[Rule]:
        """
        Generate a dynamic rule based on entity data.

        Args:
            rule_type: Type of rule to generate
            entity_id: Entity ID to base rule on
            options: Optional generation options

        Returns:
            Generated rule or None if generation failed
        """
        # This is a simplified implementation
        # In a real system, this would use more sophisticated analysis

        try:
            # Get entity properties
            properties = self.kg_connector.get_entity_properties(entity_id)

            if not properties:
                logger.warning(f"No properties found for entity {entity_id}")
                return None

            # Get entity type
            entity_type = self.kg_connector.get_entity_type(entity_id)

            # Generate rule based on type
            if rule_type == RuleType.DERIVATION:
                return self._generate_derivation_rule(entity_id, entity_type, properties, options)
            if rule_type == RuleType.PATTERN:
                return self._generate_pattern_rule(entity_id, entity_type, properties, options)
            logger.warning(f"Dynamic rule generation not supported for type {rule_type}")
            return None

        except Exception as e:
            logger.error(f"Error generating dynamic rule: {e}")
            return None

    def _generate_derivation_rule(
        self,
        entity_id: str,
        entity_type: str,
        properties: Dict[str, Any],
        options: Optional[Dict[str, Any]] = None,
    ) -> Optional[DerivationRule]:
        """
        Generate a derivation rule based on entity data.

        Args:
            entity_id: Entity ID
            entity_type: Entity type
            properties: Entity properties
            options: Optional generation options

        Returns:
            Generated derivation rule or None if generation failed
        """
        # Options
        opts = options or {}
        target_property = opts.get("target_property")
        min_property_value = opts.get("min_property_value")
        relation_type = opts.get("relation_type")

        # Generate rule ID
        rule_id = f"dynamic_derivation_{uuid.uuid4().hex[:8]}"

        # Generate rule name
        rule_name = f"Dynamic Derivation Rule for {entity_type}"

        # Generate rule description
        rule_description = (
            f"Dynamically generated rule for {entity_type} based on entity {entity_id}"
        )

        # Generate condition based on properties
        condition_parts = []

        if target_property and target_property in properties:
            property_value = properties[target_property]

            if isinstance(property_value, (int, float)) and min_property_value is not None:
                # Numeric property comparison
                condition_parts.append(
                    f"get_property(entity_id, '{target_property}', 0) >= {min_property_value}"
                )
            elif isinstance(property_value, str):
                # String property comparison
                condition_parts.append(
                    f"get_property(entity_id, '{target_property}', '') == '{property_value}'"
                )
            elif isinstance(property_value, bool):
                # Boolean property comparison
                condition_parts.append(
                    f"get_property(entity_id, '{target_property}', False) == {str(property_value).lower()}"
                )

        # If no specific conditions from options, use some properties
        if not condition_parts:
            for prop_name, prop_value in properties.items():
                if isinstance(prop_value, (int, float)):
                    condition_parts.append(f"get_property(entity_id, '{prop_name}', 0) > 0")
                    break
                elif isinstance(prop_value, str) and prop_value:
                    condition_parts.append(f"get_property(entity_id, '{prop_name}', '') != ''")
                    break
                elif isinstance(prop_value, bool) and prop_value:
                    condition_parts.append(f"get_property(entity_id, '{prop_name}', False) == True")
                    break

        # If still no conditions, use a default condition
        if not condition_parts:
            condition_parts.append("True")

        # Combine conditions
        condition_expr = " and ".join(condition_parts)

        # Generate conclusion based on relation type
        if relation_type:
            # If a specific relation type is requested
            conclusion_expr = (
                f"infer_relation(entity_id, '{relation_type}', target_id) if target_id else None"
            )
        else:
            # Look for common relations
            relations = self.kg_connector.get_entity_relations(entity_id)

            if relations:
                # Use the most common relation type
                relation_counts = defaultdict(int)
                for relation in relations:
                    rel_type = relation.get("relation_type", "")
                    if rel_type:
                        relation_counts[rel_type] += 1

                if relation_counts:
                    most_common_relation = max(relation_counts.items(), key=lambda x: x[1])[0]
                    conclusion_expr = f"infer_relation(entity_id, '{most_common_relation}', target_id) if target_id else None"
                else:
                    conclusion_expr = "None"
            else:
                conclusion_expr = "None"

        # Create constraints
        context_constraints = {"entity_types": [entity_type]}

        # Create rule
        rule = DerivationRule(
            id=rule_id,
            name=rule_name,
            description=rule_description,
            rule_type=RuleType.DERIVATION,
            status=RuleStatus.TESTING,  # Start as testing
            priority=1,
            confidence=0.7,  # Lower confidence for dynamic rules
            context_constraints=context_constraints,
            condition_expr=condition_expr,
            conclusion_expr=conclusion_expr,
        )

        return rule

    def _generate_pattern_rule(
        self,
        entity_id: str,
        entity_type: str,
        properties: Dict[str, Any],
        options: Optional[Dict[str, Any]] = None,
    ) -> Optional[PatternRule]:
        """
        Generate a pattern rule based on entity data.

        Args:
            entity_id: Entity ID
            entity_type: Entity type
            properties: Entity properties
            options: Optional generation options

        Returns:
            Generated pattern rule or None if generation failed
        """
        # Options
        opts = options or {}
        pattern_depth = opts.get("pattern_depth", 2)
        relation_type = opts.get("relation_type")

        # Generate rule ID
        rule_id = f"dynamic_pattern_{uuid.uuid4().hex[:8]}"

        # Generate rule name
        rule_name = f"Dynamic Pattern Rule for {entity_type}"

        # Generate rule description
        rule_description = (
            f"Dynamically generated pattern rule for {entity_type} based on entity {entity_id}"
        )

        # Generate pattern query
        if relation_type:
            # If a specific relation type is requested
            pattern_query = f"""
            MATCH (source:{entity_type})-[:{relation_type}]->(intermediates)-[*0..{pattern_depth - 1}]->(target)
            WHERE source.id = $entity_id
            RETURN target.id as target_id
            """
        else:
            # Generic pattern
            pattern_query = f"""
            MATCH (source:{entity_type})-[*1..{pattern_depth}]->(target)
            WHERE source.id = $entity_id
            RETURN target.id as target_id
            """

        # Generate action
        action_expr = """
        if 'target_id' in vars:
            infer_relation(entity_id, relation_type or 'related_to', vars['target_id'])
        """

        # Create constraints
        context_constraints = {"entity_types": [entity_type]}

        # Create rule
        rule = PatternRule(
            id=rule_id,
            name=rule_name,
            description=rule_description,
            rule_type=RuleType.PATTERN,
            status=RuleStatus.TESTING,  # Start as testing
            priority=1,
            confidence=0.6,  # Lower confidence for dynamic rules
            context_constraints=context_constraints,
            pattern_query=pattern_query,
            action_expr=action_expr,
        )

        return rule

    def materialize_inferred_facts(
        self, inferred_facts: List[Dict[str, Any]], min_confidence: float = 0.5
    ) -> int:
        """
        Materialize inferred facts into the knowledge graph.

        Args:
            inferred_facts: List of inferred facts
            min_confidence: Minimum confidence threshold

        Returns:
            Number of facts materialized
        """
        # Filter facts by confidence
        filtered_facts = [
            fact for fact in inferred_facts if fact.get("confidence", 0) >= min_confidence
        ]

        # Add facts to knowledge graph
        materialized_count = 0

        for fact in filtered_facts:
            try:
                # Check if relation already exists
                source_id = fact["source_id"]
                relation_type = fact["relation_type"]
                target_id = fact["target_id"]
                confidence = fact["confidence"]
                rule_id = fact["rule_id"]

                # Skip if relation already exists
                if self.kg_connector.has_relation(source_id, target_id, relation_type):
                    continue

                # Add relation
                success = self.kg_connector.add_relation(
                    source_id=source_id,
                    relation_type=relation_type,
                    target_id=target_id,
                    confidence=confidence,
                    metadata={
                        "inferred": True,
                        "inferred_by": rule_id,
                        "materialization_time": time.time(),
                    },
                )

                if success:
                    materialized_count += 1

            except Exception as e:
                logger.error(f"Error materializing fact: {e}")

        return materialized_count

    def get_rule_execution_stats(
        self, rule_id: Optional[str] = None
    ) -> Union[Dict[str, Any], Dict[str, Dict[str, Any]]]:
        """
        Get rule execution statistics.

        Args:
            rule_id: Optional rule ID

        Returns:
            Rule statistics
        """
        if rule_id:
            return self.monitor.get_rule_stats(rule_id)
        return self.monitor.get_all_stats()

    def get_performance_metrics(self) -> Dict[str, Any]:
        """
        Get overall performance metrics.

        Returns:
            Performance metrics
        """
        return self.performance.copy()

    def load_rules_from_json(self, json_str: str) -> int:
        """
        Load rules from JSON string.

        Args:
            json_str: JSON string

        Returns:
            Number of rules loaded
        """
        try:
            data = json.loads(json_str)

            # Load rules
            rules_data = data.get("rules", [])
            rule_count = 0

            for rule_data in rules_data:
                try:
                    rule = RuleFactory.create_rule(rule_data)
                    self.add_rule(rule)
                    rule_count += 1
                except Exception as e:
                    logger.error(f"Error loading rule: {e}")

            # Load chains
            chains_data = data.get("chains", [])
            chain_count = 0

            for chain_data in chains_data:
                try:
                    chain = RuleChain.from_dict(chain_data)
                    self.add_rule_chain(chain)
                    chain_count += 1
                except Exception as e:
                    logger.error(f"Error loading rule chain: {e}")

            logger.info(f"Loaded {rule_count} rules and {chain_count} chains")
            return rule_count + chain_count

        except Exception as e:
            logger.error(f"Error loading rules from JSON: {e}")
            return 0

    def save_rules_to_json(self) -> str:
        """
        Save rules to JSON string.

        Returns:
            JSON string
        """
        try:
            # Convert rules to dictionaries
            rules_data = [rule.to_dict() for rule in self.rules.values()]

            # Convert chains to dictionaries
            chains_data = [chain.to_dict() for chain in self.rule_chains.values()]

            # Create data to save
            data = {"rules": rules_data, "chains": chains_data}

            # Convert to JSON
            return json.dumps(data, indent=2)

        except Exception as e:
            logger.error(f"Error saving rules to JSON: {e}")
            return "{}"


# Export key classes for easy imports
__all__ = [
    "RuleType",
    "RuleStatus",
    "ConflictResolutionStrategy",
    "RuleContext",
    "Rule",
    "DerivationRule",
    "PatternRule",
    "RuleChain",
    "RuleExecutionEvent",
    "ConflictDetectionResult",
    "RuleFactory",
    "RuleSetAnalyzer",
    "RuleConflictResolver",
    "RuleExecutionMonitor",
    "EnhancedRuleReasoning",
]
