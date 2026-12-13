"""
Domain-Specific Inference Rules module.

This module provides functionality for creating, managing, and applying domain-specific
inference rules in a knowledge graph. It allows for specialized reasoning that takes into
account the unique characteristics and requirements of different knowledge domains.

Author: Innora Team
Date: 2025-05-08
"""

from __future__ import annotations

import ast
import datetime
import json
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np

from .rule_types import InferenceRule, RuleEvaluationContext, RuleScope


# Configure logger
logger = logging.getLogger(__name__)


class RuleEngine:
    """Engine for applying inference rules to a knowledge graph."""

    def __init__(self, kg_connector: Any) -> None:
        """
        Initialize the rule engine.

        Args:
            kg_connector: Knowledge graph connector
        """
        self.kg_connector = kg_connector
        self.rules = {}  # Rule ID to rule mapping
        self.domain_rules = {}  # Domain to list of rule IDs mapping
        self.cross_domain_rules = {}  # (source_domain, target_domain) to list of rule IDs mapping
        self.global_rules = []  # List of global rule IDs
        self.context = RuleEvaluationContext(kg_connector)

    def add_rule(self, rule: InferenceRule) -> None:
        """
        Add a rule to the engine.

        Args:
            rule: Rule to add
        """
        # Store rule by ID
        self.rules[rule.id] = rule

        # Update rule mappings based on scope
        if rule.scope == RuleScope.INTRA_DOMAIN:
            # Add to each domain's rules
            for domain in rule.domains:
                if domain not in self.domain_rules:
                    self.domain_rules[domain] = []
                self.domain_rules[domain].append(rule.id)

        elif rule.scope == RuleScope.CROSS_DOMAIN:
            # Add to cross-domain rules
            if len(rule.domains) >= 2:
                # Add for each pair of domains
                for i in range(len(rule.domains)):
                    for j in range(i + 1, len(rule.domains)):
                        source_domain = rule.domains[i]
                        target_domain = rule.domains[j]

                        key = (source_domain, target_domain)
                        if key not in self.cross_domain_rules:
                            self.cross_domain_rules[key] = []
                        self.cross_domain_rules[key].append(rule.id)

                        # Add reverse direction as well
                        key = (target_domain, source_domain)
                        if key not in self.cross_domain_rules:
                            self.cross_domain_rules[key] = []
                        self.cross_domain_rules[key].append(rule.id)

        elif rule.scope == RuleScope.GLOBAL:
            # Add to global rules
            self.global_rules.append(rule.id)

    def remove_rule(self, rule_id: str) -> bool:
        """
        Remove a rule from the engine.

        Args:
            rule_id: ID of rule to remove

        Returns:
            True if rule was removed, False if not found
        """
        if rule_id not in self.rules:
            return False

        # Get rule
        rule = self.rules[rule_id]

        # Remove from rule mappings based on scope
        if rule.scope == RuleScope.INTRA_DOMAIN:
            # Remove from each domain's rules
            for domain in rule.domains:
                if domain in self.domain_rules and rule_id in self.domain_rules[domain]:
                    self.domain_rules[domain].remove(rule_id)

        elif rule.scope == RuleScope.CROSS_DOMAIN:
            # Remove from cross-domain rules
            if len(rule.domains) >= 2:
                # Remove for each pair of domains
                for i in range(len(rule.domains)):
                    for j in range(i + 1, len(rule.domains)):
                        source_domain = rule.domains[i]
                        target_domain = rule.domains[j]

                        key = (source_domain, target_domain)
                        if (
                            key in self.cross_domain_rules
                            and rule_id in self.cross_domain_rules[key]
                        ):
                            self.cross_domain_rules[key].remove(rule_id)

                        # Remove reverse direction as well
                        key = (target_domain, source_domain)
                        if (
                            key in self.cross_domain_rules
                            and rule_id in self.cross_domain_rules[key]
                        ):
                            self.cross_domain_rules[key].remove(rule_id)

        elif rule.scope == RuleScope.GLOBAL:
            # Remove from global rules
            if rule_id in self.global_rules:
                self.global_rules.remove(rule_id)

        # Remove from rules dictionary
        del self.rules[rule_id]

        return True

    def get_rule(self, rule_id: str) -> Optional[InferenceRule]:
        """
        Get a rule by ID.

        Args:
            rule_id: Rule ID

        Returns:
            Rule instance or None if not found
        """
        return self.rules.get(rule_id)

    def get_rules_for_domain(self, domain: str) -> List[InferenceRule]:
        """
        Get all rules applicable to a domain.

        Args:
            domain: Domain name

        Returns:
            List of applicable rules
        """
        rule_ids = self.domain_rules.get(domain, [])
        return [self.rules[rule_id] for rule_id in rule_ids if rule_id in self.rules]

    def get_rules_for_cross_domain(
        self, source_domain: str, target_domain: str
    ) -> List[InferenceRule]:
        """
        Get all rules applicable to a cross-domain pair.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name

        Returns:
            List of applicable rules
        """
        key = (source_domain, target_domain)
        rule_ids = self.cross_domain_rules.get(key, [])
        return [self.rules[rule_id] for rule_id in rule_ids if rule_id in self.rules]

    def get_all_rules(self) -> List[InferenceRule]:
        """
        Get all rules in the engine.

        Returns:
            List of all rules
        """
        return list(self.rules.values())

    def load_rules_from_json(self, json_str: str) -> int:
        """
        Load rules from JSON string.

        Args:
            json_str: JSON string containing rules

        Returns:
            Number of rules loaded
        """
        rules_data = json.loads(json_str)

        if not isinstance(rules_data, list):
            raise ValueError("JSON data must be a list of rules")

        count = 0

        for rule_data in rules_data:
            try:
                rule = RuleFactory.create_rule(rule_data)
                self.add_rule(rule)
                count += 1
            except Exception as e:
                logger.error(f"Error loading rule: {e}")

        return count

    def save_rules_to_json(self) -> str:
        """
        Save rules to JSON string.

        Returns:
            JSON string containing rules
        """
        rules_data = [rule.to_dict() for rule in self.rules.values()]
        return json.dumps(rules_data, indent=2)

    def apply_rule(
        self, rule: InferenceRule, context: RuleEvaluationContext
    ) -> List[Dict[str, Any]]:
        """
        Apply a single rule to the current context.

        Args:
            rule: Rule to apply
            context: Evaluation context

        Returns:
            List of inferred facts
        """
        if not rule.enabled:
            return []

        # Clear inferred facts
        context.clear()

        try:
            # Apply rule based on type
            if rule.rule_type == RuleType.TRANSITIVE:
                self._apply_transitive_rule(rule, context)
            elif rule.rule_type == RuleType.SYMMETRIC:
                self._apply_symmetric_rule(rule, context)
            elif rule.rule_type == RuleType.INVERSE:
                self._apply_inverse_rule(rule, context)
            elif rule.rule_type == RuleType.COMPOSITION:
                self._apply_composition_rule(rule, context)
            elif rule.rule_type == RuleType.EQUIVALENCE:
                self._apply_equivalence_rule(rule, context)
            elif rule.rule_type == RuleType.CONDITIONAL:
                self._apply_conditional_rule(rule, context)
            elif rule.rule_type == RuleType.STATISTICAL:
                self._apply_statistical_rule(rule, context)
            elif rule.rule_type == RuleType.CUSTOM:
                self._apply_custom_rule(rule, context)
        except Exception as e:
            logger.error(f"Error applying rule {rule.id}: {e}")

        return context.inferred_facts

    def _apply_transitive_rule(self, rule: TransitiveRule, context: RuleEvaluationContext) -> None:
        """
        Apply a transitive rule.

        Args:
            rule: Rule to apply
            context: Evaluation context
        """
        if not context.entity_id:
            return

        # Get first-hop connections
        first_hop = self.kg_connector.get_connected_entities(
            context.entity_id, rule.source_relation
        )

        if not first_hop:
            return

        # For each first-hop entity, get second-hop connections
        for entity in first_hop:
            second_hop = self.kg_connector.get_connected_entities(entity.id, rule.source_relation)

            # For each second-hop entity, create a transitive connection
            for target in second_hop:
                # Check if direct connection already exists
                if self.kg_connector.has_relation(
                    context.entity_id, target.id, rule.target_relation
                ):
                    continue

                # Add inferred fact
                context.add_inferred_fact(
                    source_id=context.entity_id,
                    relation_type=rule.target_relation,
                    target_id=target.id,
                    confidence=rule.confidence,
                    rule_id=rule.id,
                )

    def _apply_symmetric_rule(self, rule: SymmetricRule, context: RuleEvaluationContext) -> None:
        """
        Apply a symmetric rule.

        Args:
            rule: Rule to apply
            context: Evaluation context
        """
        if not context.entity_id:
            return

        # Get connected entities
        connected = self.kg_connector.get_connected_entities(
            context.entity_id, rule.source_relation
        )

        if not connected:
            return

        # For each connected entity, create a symmetric connection
        for entity in connected:
            # Check if reverse connection already exists
            if self.kg_connector.has_relation(entity.id, context.entity_id, rule.target_relation):
                continue

            # Add inferred fact
            context.add_inferred_fact(
                source_id=entity.id,
                relation_type=rule.target_relation,
                target_id=context.entity_id,
                confidence=rule.confidence,
                rule_id=rule.id,
            )

    def _apply_inverse_rule(self, rule: InverseRule, context: RuleEvaluationContext) -> None:
        """
        Apply an inverse rule.

        Args:
            rule: Rule to apply
            context: Evaluation context
        """
        if not context.entity_id:
            return

        # Get connected entities
        connected = self.kg_connector.get_connected_entities(
            context.entity_id, rule.source_relation
        )

        if not connected:
            return

        # For each connected entity, create an inverse connection
        for entity in connected:
            # Check if inverse connection already exists
            if self.kg_connector.has_relation(entity.id, context.entity_id, rule.target_relation):
                continue

            # Add inferred fact
            context.add_inferred_fact(
                source_id=entity.id,
                relation_type=rule.target_relation,
                target_id=context.entity_id,
                confidence=rule.confidence,
                rule_id=rule.id,
            )

    def _apply_composition_rule(
        self, rule: CompositionRule, context: RuleEvaluationContext
    ) -> None:
        """
        Apply a composition rule.

        Args:
            rule: Rule to apply
            context: Evaluation context
        """
        if not context.entity_id:
            return

        # Get first-hop connections
        first_hop = self.kg_connector.get_connected_entities(
            context.entity_id, rule.source_relation
        )

        if not first_hop:
            return

        # For each first-hop entity, get second-hop connections
        for entity in first_hop:
            second_hop = self.kg_connector.get_connected_entities(
                entity.id, rule.intermediate_relation
            )

            # For each second-hop entity, create a composed connection
            for target in second_hop:
                # Check if direct connection already exists
                if self.kg_connector.has_relation(
                    context.entity_id, target.id, rule.target_relation
                ):
                    continue

                # Add inferred fact
                context.add_inferred_fact(
                    source_id=context.entity_id,
                    relation_type=rule.target_relation,
                    target_id=target.id,
                    confidence=rule.confidence,
                    rule_id=rule.id,
                )

    def _apply_equivalence_rule(self, rule: RelationRule, context: RuleEvaluationContext) -> None:
        """
        Apply an equivalence rule.

        Args:
            rule: Rule to apply
            context: Evaluation context
        """
        if not context.entity_id:
            return

        # Get connected entities
        connected = self.kg_connector.get_connected_entities(
            context.entity_id, rule.source_relation
        )

        if not connected:
            return

        # For each connected entity, create an equivalent connection
        for entity in connected:
            # Check if equivalent connection already exists
            if self.kg_connector.has_relation(context.entity_id, entity.id, rule.target_relation):
                continue

            # Add inferred fact
            context.add_inferred_fact(
                source_id=context.entity_id,
                relation_type=rule.target_relation,
                target_id=entity.id,
                confidence=rule.confidence,
                rule_id=rule.id,
            )

    def _apply_conditional_rule(
        self, rule: ConditionalRule, context: RuleEvaluationContext
    ) -> None:
        """
        Apply a conditional rule.

        Args:
            rule: Rule to apply
            context: Evaluation context
        """
        if not context.entity_id:
            return

        # Evaluate condition
        if not self._evaluate_condition(rule.condition_expr, context):
            return

        # Execute action
        self._execute_action(rule.action_expr, context, rule)

    def _evaluate_condition(self, condition: str, context: RuleEvaluationContext) -> bool:
        """
        Evaluate a condition expression.

        Args:
            condition: Condition expression
            context: Evaluation context

        Returns:
            True if condition is satisfied, False otherwise
        """
        # Parse condition
        # This is a simplified version - in a real implementation, you would use
        # a proper expression parser or a safe evaluation mechanism

        # Example condition: "has_property(entity, 'age') > 30"
        # Example condition: "has_relation(entity, 'located_in', 'New York')"

        # Check for has_property condition
        property_match = re.match(
            r"has_property\(entity,\s*['\"]([^'\"]+)['\"]\)\s*([<>=!]+)\s*(.+)", condition
        )
        if property_match:
            property_name = property_match.group(1)
            operator = property_match.group(2)
            value_str = property_match.group(3)

            # Get property value
            entity_properties = self.kg_connector.get_entity_properties(context.entity_id)

            if property_name not in entity_properties:
                return False

            # Get property value
            property_value = entity_properties[property_name]

            # Parse comparison value
            comparison_value = self._parse_value(value_str)

            # Compare values
            return self._compare_values(property_value, operator, comparison_value)

        # Check for has_relation condition
        relation_match = re.match(
            r"has_relation\(entity,\s*['\"]([^'\"]+)['\"],\s*['\"]([^'\"]+)['\"]\)", condition
        )
        if relation_match:
            relation_type = relation_match.group(1)
            target_value = relation_match.group(2)

            # Check if relation exists
            related_entities = self.kg_connector.get_connected_entities(
                context.entity_id, relation_type
            )

            # Check if any related entity has the target value as name or ID
            for entity in related_entities:
                if entity.id == target_value or getattr(entity, "name", "") == target_value:
                    return True

            return False

        # Check for domain condition
        domain_match = re.match(r"entity_domain\s*==\s*['\"]([^'\"]+)['\"]\)", condition)
        if domain_match:
            domain = domain_match.group(1)
            entity_domain = self.kg_connector.get_entity_domain(context.entity_id)
            return entity_domain == domain

        # Default
        return False

    def _parse_value(self, value_str: str) -> Any:
        """
        Parse a value string to appropriate Python type.

        Args:
            value_str: Value string

        Returns:
            Parsed value
        """
        # Remove quotes if present
        if value_str.startswith('"') and value_str.endswith('"'):
            return value_str[1:-1]
        if value_str.startswith("'") and value_str.endswith("'"):
            return value_str[1:-1]

        # Try to parse as number
        try:
            # Try as integer
            if value_str.isdigit():
                return int(value_str)

            # Try as float
            return float(value_str)
        except ValueError:
            pass

        # Try as boolean
        if value_str.lower() == "true":
            return True
        if value_str.lower() == "false":
            return False

        # Return as string
        return value_str

    def _compare_values(self, value1: Any, operator: str, value2: Any) -> bool:
        """
        Compare two values with an operator.

        Args:
            value1: First value
            operator: Comparison operator
            value2: Second value

        Returns:
            Comparison result
        """
        if operator == "==":
            return value1 == value2
        if operator == "!=":
            return value1 != value2
        if operator == ">":
            return value1 > value2
        if operator == "<":
            return value1 < value2
        if operator == ">=":
            return value1 >= value2
        if operator == "<=":
            return value1 <= value2
        return False

    def _execute_action(
        self, action: str, context: RuleEvaluationContext, rule: ConditionalRule
    ) -> None:
        """
        Execute an action expression.

        Args:
            action: Action expression
            context: Evaluation context
            rule: Rule being applied
        """
        # Parse action
        # This is a simplified version - in a real implementation, you would use
        # a proper expression parser or a safe evaluation mechanism

        # Example action: "add_relation(entity, 'lives_in', 'New York')"

        # Check for add_relation action
        relation_match = re.match(
            r"add_relation\(entity,\s*['\"]([^'\"]+)['\"],\s*['\"]([^'\"]+)['\"]\)", action
        )
        if relation_match:
            relation_type = relation_match.group(1)
            target_value = relation_match.group(2)

            # Find target entity by name or ID
            target_entity = self.kg_connector.find_entity_by_name_or_id(target_value)

            if target_entity:
                # Add inferred fact
                context.add_inferred_fact(
                    source_id=context.entity_id,
                    relation_type=relation_type,
                    target_id=target_entity.id,
                    confidence=rule.confidence,
                    rule_id=rule.id,
                )

    def _apply_statistical_rule(
        self, rule: StatisticalRule, context: RuleEvaluationContext
    ) -> None:
        """
        Apply a statistical rule.

        Args:
            rule: Rule to apply
            context: Evaluation context
        """
        if not context.entity_id:
            return

        # Check if entity matches source patterns
        matches_all = True

        for pattern in rule.source_patterns:
            if not self._entity_matches_pattern(context.entity_id, pattern):
                matches_all = False
                break

        if not matches_all:
            return

        # Find potential target entities
        target_entities = self.kg_connector.find_entities_by_pattern(rule.target_pattern)

        # For each target entity, add a relationship with confidence
        for entity in target_entities:
            # Extract relation type from target pattern
            relation_type = self._extract_relation_type_from_pattern(rule.target_pattern)

            if not relation_type:
                continue

            # Check if relation already exists
            if self.kg_connector.has_relation(context.entity_id, entity.id, relation_type):
                continue

            # Add inferred fact
            context.add_inferred_fact(
                source_id=context.entity_id,
                relation_type=relation_type,
                target_id=entity.id,
                confidence=rule.confidence,
                rule_id=rule.id,
            )

    def _entity_matches_pattern(self, entity_id: str, pattern: str) -> bool:
        """
        Check if an entity matches a pattern.

        Args:
            entity_id: Entity ID
            pattern: Pattern to match

        Returns:
            True if entity matches pattern, False otherwise
        """
        # Parse pattern
        # This is a simplified version - in a real implementation, you would use
        # a proper pattern matching mechanism

        # Example pattern: "type:Person AND property:age>30"
        # Example pattern: "relation:lives_in:New York"

        # Check for type pattern
        type_match = re.match(r"type:([^:\s]+)", pattern)
        if type_match:
            entity_type = type_match.group(1)
            actual_type = self.kg_connector.get_entity_type(entity_id)

            return entity_type == actual_type

        # Check for property pattern
        property_match = re.match(r"property:([^:]+)([<>=!]+)(.+)", pattern)
        if property_match:
            property_name = property_match.group(1)
            operator = property_match.group(2)
            value_str = property_match.group(3)

            # Get property value
            entity_properties = self.kg_connector.get_entity_properties(entity_id)

            if property_name not in entity_properties:
                return False

            # Get property value
            property_value = entity_properties[property_name]

            # Parse comparison value
            comparison_value = self._parse_value(value_str)

            # Compare values
            return self._compare_values(property_value, operator, comparison_value)

        # Check for relation pattern
        relation_match = re.match(r"relation:([^:]+):(.+)", pattern)
        if relation_match:
            relation_type = relation_match.group(1)
            target_value = relation_match.group(2)

            # Check if relation exists
            related_entities = self.kg_connector.get_connected_entities(entity_id, relation_type)

            # Check if any related entity has the target value as name or ID
            for entity in related_entities:
                if entity.id == target_value or getattr(entity, "name", "") == target_value:
                    return True

            return False

        # Default
        return False

    def _extract_relation_type_from_pattern(self, pattern: str) -> Optional[str]:
        """
        Extract relation type from a pattern.

        Args:
            pattern: Pattern string

        Returns:
            Relation type or None if not found
        """
        # Parse pattern to extract relation type
        relation_match = re.match(r"relation:([^:]+):(.+)", pattern)
        if relation_match:
            return relation_match.group(1)

        return None

    def _apply_custom_rule(self, rule: CustomRule, context: RuleEvaluationContext) -> None:
        """
        Apply a custom rule.

        Args:
            rule: Rule to apply
            context: Evaluation context
        """
        if not context.entity_id:
            return

        # Execute custom code (with restricted builtins + AST validation)
        try:
            # AST validation: reject dangerous constructs
            try:
                tree = ast.parse(rule.code_snippet)
            except SyntaxError as e:
                logger.error(f"Custom rule {rule.id} has syntax error: {e}")
                return

            _dangerous = {"exec", "eval", "compile", "__import__", "open", "getattr"}
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    if node.func.id in _dangerous:
                        logger.error(f"Custom rule {rule.id} uses forbidden call: {node.func.id}()")
                        return
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    logger.error(f"Custom rule {rule.id} attempts import (forbidden)")
                    return

            # Create a local context for execution
            local_context = {
                "entity_id": context.entity_id,
                "context": context,
                "rule": rule,
                "parameters": rule.parameters,
                "infer": lambda src, rel, tgt, conf: context.add_inferred_fact(
                    source_id=src,
                    relation_type=rel,
                    target_id=tgt,
                    confidence=conf,
                    rule_id=rule.id,
                ),
            }

            # Execute code with stripped builtins (no os/sys/subprocess access)
            safe_globals = {"__builtins__": {}}
            exec(rule.code_snippet, safe_globals, local_context)

        except Exception as e:
            logger.error(f"Error executing custom rule {rule.id}: {e}")

    def infer_relations(
        self,
        entity_id: str,
        target_domain: Optional[str] = None,
        relation_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Apply rules to infer relations for an entity.

        Args:
            entity_id: Entity ID
            target_domain: Optional target domain
            relation_type: Optional relation type

        Returns:
            List of inferred facts
        """
        # Get entity domain
        entity_domain = self.kg_connector.get_entity_domain(entity_id)

        if not entity_domain:
            logger.warning(f"Entity {entity_id} has no domain")
            return []

        # Initialize context
        self.context.entity_id = entity_id
        self.context.relation_type = relation_type
        self.context.target_domain = target_domain
        self.context.clear()

        # Get applicable rules
        applicable_rules = []

        # Add domain-specific rules
        applicable_rules.extend(self.get_rules_for_domain(entity_domain))

        # Add cross-domain rules if target domain specified
        if target_domain and target_domain != entity_domain:
            applicable_rules.extend(self.get_rules_for_cross_domain(entity_domain, target_domain))

        # Add global rules
        applicable_rules.extend(
            [self.rules[rule_id] for rule_id in self.global_rules if rule_id in self.rules]
        )

        # Filter by relation type if specified
        if relation_type:
            applicable_rules = [
                rule
                for rule in applicable_rules
                if (
                    isinstance(rule, RelationRule)
                    and (
                        rule.source_relation == relation_type
                        or rule.target_relation == relation_type
                    )
                )
            ]

        # Sort rules by priority
        applicable_rules.sort(key=lambda r: r.priority, reverse=True)

        # Apply rules
        all_inferred_facts = []

        for rule in applicable_rules:
            inferred_facts = self.apply_rule(rule, self.context)
            all_inferred_facts.extend(inferred_facts)

        return all_inferred_facts

    def infer_relations_between_domains(
        self, source_domain: str, target_domain: str
    ) -> List[Dict[str, Any]]:
        """
        Apply rules to infer relations between domains.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name

        Returns:
            List of inferred facts
        """
        # Get applicable rules
        applicable_rules = self.get_rules_for_cross_domain(source_domain, target_domain)

        # Add global rules
        applicable_rules.extend(
            [self.rules[rule_id] for rule_id in self.global_rules if rule_id in self.rules]
        )

        # Sort rules by priority
        applicable_rules.sort(key=lambda r: r.priority, reverse=True)

        # Apply rules to all entities in source domain
        all_inferred_facts = []

        # Get entities from source domain
        source_entities = self.kg_connector.get_entities_by_domain(source_domain)

        for entity_id in source_entities:
            # Initialize context
            self.context.entity_id = entity_id
            self.context.target_domain = target_domain
            self.context.clear()

            # Apply rules
            for rule in applicable_rules:
                inferred_facts = self.apply_rule(rule, self.context)
                all_inferred_facts.extend(inferred_facts)

        return all_inferred_facts

    def materialize_inferred_relations(
        self, inferred_facts: List[Dict[str, Any]], confidence_threshold: float = 0.5
    ) -> int:
        """
        Materialize inferred relations into the knowledge graph.

        Args:
            inferred_facts: List of inferred facts
            confidence_threshold: Minimum confidence threshold

        Returns:
            Number of relations materialized
        """
        # Filter facts by confidence
        filtered_facts = [
            fact for fact in inferred_facts if fact["confidence"] >= confidence_threshold
        ]

        # Add relations to knowledge graph
        count = 0

        for fact in filtered_facts:
            try:
                # Add relation
                self.kg_connector.add_relation(
                    source_id=fact["source_id"],
                    relation_type=fact["relation_type"],
                    target_id=fact["target_id"],
                    confidence=fact["confidence"],
                    metadata={"inferred_by_rule": fact["rule_id"]},
                )

                count += 1
            except Exception as e:
                logger.error(f"Error materializing relation: {e}")

        return count


class DomainSpecificRuleset:
    pass
