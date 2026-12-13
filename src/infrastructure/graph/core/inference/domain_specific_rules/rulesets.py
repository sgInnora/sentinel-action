"""
Domain-Specific Inference Rules module.

This module provides functionality for creating, managing, and applying domain-specific
inference rules in a knowledge graph. It allows for specialized reasoning that takes into
account the unique characteristics and requirements of different knowledge domains.

Author: Innora Team
Date: 2025-05-08
"""

from __future__ import annotations

import datetime
import json
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np

from .engine import RuleEngine
from .rule_types import InferenceRule, RuleScope, TransitiveRule


# Configure logger
logger = logging.getLogger(__name__)


class DomainSpecificRuleset:
    """Class for managing domain-specific rule sets."""

    def __init__(self, domain: str, rule_engine: RuleEngine) -> None:
        """
        Initialize domain-specific ruleset.

        Args:
            domain: Domain name
            rule_engine: Rule engine
        """
        self.domain = domain
        self.rule_engine = rule_engine
        self.rules = {}  # Rule ID to rule mapping

    def add_rule(self, rule: InferenceRule) -> None:
        """
        Add a rule to the ruleset.

        Args:
            rule: Rule to add
        """
        # Ensure rule applies to this domain
        if rule.scope == RuleScope.INTRA_DOMAIN:
            if self.domain not in rule.domains:
                rule.domains.append(self.domain)

        # Add to rule engine
        self.rule_engine.add_rule(rule)

        # Add to local mapping
        self.rules[rule.id] = rule

    def remove_rule(self, rule_id: str) -> bool:
        """
        Remove a rule from the ruleset.

        Args:
            rule_id: ID of rule to remove

        Returns:
            True if rule was removed, False if not found
        """
        if rule_id not in self.rules:
            return False

        # Remove from rule engine
        self.rule_engine.remove_rule(rule_id)

        # Remove from local mapping
        del self.rules[rule_id]

        return True

    def get_all_rules(self) -> List[InferenceRule]:
        """
        Get all rules in the ruleset.

        Returns:
            List of rules
        """
        return list(self.rules.values())

    def create_transitive_rule(
        self,
        name: str,
        description: str,
        relation_type: str,
        priority: int = 1,
        confidence: float = 1.0,
    ) -> TransitiveRule:
        """
        Create and add a transitive rule.

        Args:
            name: Rule name
            description: Rule description
            relation_type: Relation type
            priority: Rule priority
            confidence: Rule confidence

        Returns:
            Created rule
        """
        rule = TransitiveRule(
            id=f"tr_{self.domain}_{relation_type}_{len(self.rules)}",
            name=name,
            description=description,
            rule_type=RuleType.TRANSITIVE,
            scope=RuleScope.INTRA_DOMAIN,
            domains=[self.domain],
            priority=priority,
            confidence=confidence,
            source_relation=relation_type,
            target_relation=relation_type,
        )

        self.add_rule(rule)
        return rule

    def create_symmetric_rule(
        self,
        name: str,
        description: str,
        relation_type: str,
        priority: int = 1,
        confidence: float = 1.0,
    ) -> SymmetricRule:
        """
        Create and add a symmetric rule.

        Args:
            name: Rule name
            description: Rule description
            relation_type: Relation type
            priority: Rule priority
            confidence: Rule confidence

        Returns:
            Created rule
        """
        rule = SymmetricRule(
            id=f"sym_{self.domain}_{relation_type}_{len(self.rules)}",
            name=name,
            description=description,
            rule_type=RuleType.SYMMETRIC,
            scope=RuleScope.INTRA_DOMAIN,
            domains=[self.domain],
            priority=priority,
            confidence=confidence,
            source_relation=relation_type,
            target_relation=relation_type,
        )

        self.add_rule(rule)
        return rule

    def create_inverse_rule(
        self,
        name: str,
        description: str,
        source_relation: str,
        target_relation: str,
        priority: int = 1,
        confidence: float = 1.0,
    ) -> InverseRule:
        """
        Create and add an inverse rule.

        Args:
            name: Rule name
            description: Rule description
            source_relation: Source relation type
            target_relation: Target relation type
            priority: Rule priority
            confidence: Rule confidence

        Returns:
            Created rule
        """
        rule = InverseRule(
            id=f"inv_{self.domain}_{source_relation}_{target_relation}_{len(self.rules)}",
            name=name,
            description=description,
            rule_type=RuleType.INVERSE,
            scope=RuleScope.INTRA_DOMAIN,
            domains=[self.domain],
            priority=priority,
            confidence=confidence,
            source_relation=source_relation,
            target_relation=target_relation,
        )

        self.add_rule(rule)
        return rule

    def create_composition_rule(
        self,
        name: str,
        description: str,
        source_relation: str,
        intermediate_relation: str,
        target_relation: str,
        priority: int = 1,
        confidence: float = 1.0,
    ) -> CompositionRule:
        """
        Create and add a composition rule.

        Args:
            name: Rule name
            description: Rule description
            source_relation: Source relation type
            intermediate_relation: Intermediate relation type
            target_relation: Target relation type
            priority: Rule priority
            confidence: Rule confidence

        Returns:
            Created rule
        """
        rule = CompositionRule(
            id=f"comp_{self.domain}_{source_relation}_{target_relation}_{len(self.rules)}",
            name=name,
            description=description,
            rule_type=RuleType.COMPOSITION,
            scope=RuleScope.INTRA_DOMAIN,
            domains=[self.domain],
            priority=priority,
            confidence=confidence,
            source_relation=source_relation,
            target_relation=target_relation,
            intermediate_relation=intermediate_relation,
        )

        self.add_rule(rule)
        return rule

    def create_conditional_rule(
        self,
        name: str,
        description: str,
        condition_expr: str,
        action_expr: str,
        priority: int = 1,
        confidence: float = 1.0,
    ) -> ConditionalRule:
        """
        Create and add a conditional rule.

        Args:
            name: Rule name
            description: Rule description
            condition_expr: Condition expression
            action_expr: Action expression
            priority: Rule priority
            confidence: Rule confidence

        Returns:
            Created rule
        """
        rule = ConditionalRule(
            id=f"cond_{self.domain}_{len(self.rules)}",
            name=name,
            description=description,
            rule_type=RuleType.CONDITIONAL,
            scope=RuleScope.INTRA_DOMAIN,
            domains=[self.domain],
            priority=priority,
            confidence=confidence,
            condition_expr=condition_expr,
            action_expr=action_expr,
        )

        self.add_rule(rule)
        return rule


class CrossDomainRuleset:
    """Class for managing cross-domain rule sets."""

    def __init__(self, source_domain: str, target_domain: str, rule_engine: RuleEngine) -> None:
        """
        Initialize cross-domain ruleset.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            rule_engine: Rule engine
        """
        self.source_domain = source_domain
        self.target_domain = target_domain
        self.rule_engine = rule_engine
        self.rules = {}  # Rule ID to rule mapping

    def add_rule(self, rule: InferenceRule) -> None:
        """
        Add a rule to the ruleset.

        Args:
            rule: Rule to add
        """
        # Ensure rule applies to these domains
        if rule.scope == RuleScope.CROSS_DOMAIN:
            for domain in [self.source_domain, self.target_domain]:
                if domain not in rule.domains:
                    rule.domains.append(domain)

        # Add to rule engine
        self.rule_engine.add_rule(rule)

        # Add to local mapping
        self.rules[rule.id] = rule

    def remove_rule(self, rule_id: str) -> bool:
        """
        Remove a rule from the ruleset.

        Args:
            rule_id: ID of rule to remove

        Returns:
            True if rule was removed, False if not found
        """
        if rule_id not in self.rules:
            return False

        # Remove from rule engine
        self.rule_engine.remove_rule(rule_id)

        # Remove from local mapping
        del self.rules[rule_id]

        return True

    def get_all_rules(self) -> List[InferenceRule]:
        """
        Get all rules in the ruleset.

        Returns:
            List of rules
        """
        return list(self.rules.values())

    def create_mapping_rule(
        self,
        name: str,
        description: str,
        source_relation: str,
        target_relation: str,
        priority: int = 1,
        confidence: float = 1.0,
    ) -> RelationRule:
        """
        Create and add a mapping rule between domains.

        Args:
            name: Rule name
            description: Rule description
            source_relation: Source relation type
            target_relation: Target relation type
            priority: Rule priority
            confidence: Rule confidence

        Returns:
            Created rule
        """
        rule = RelationRule(
            id=f"map_{self.source_domain}_{self.target_domain}_{source_relation}_{len(self.rules)}",
            name=name,
            description=description,
            rule_type=RuleType.EQUIVALENCE,
            scope=RuleScope.CROSS_DOMAIN,
            domains=[self.source_domain, self.target_domain],
            priority=priority,
            confidence=confidence,
            source_relation=source_relation,
            target_relation=target_relation,
        )

        self.add_rule(rule)
        return rule

    def create_cross_domain_composition(
        self,
        name: str,
        description: str,
        source_relation: str,
        intermediate_relation: str,
        target_relation: str,
        priority: int = 1,
        confidence: float = 0.8,
    ) -> CompositionRule:
        """
        Create and add a cross-domain composition rule.

        Args:
            name: Rule name
            description: Rule description
            source_relation: Source relation type
            intermediate_relation: Intermediate relation type
            target_relation: Target relation type
            priority: Rule priority
            confidence: Rule confidence

        Returns:
            Created rule
        """
        rule = CompositionRule(
            id=f"xcomp_{self.source_domain}_{self.target_domain}_{source_relation}_{len(self.rules)}",
            name=name,
            description=description,
            rule_type=RuleType.COMPOSITION,
            scope=RuleScope.CROSS_DOMAIN,
            domains=[self.source_domain, self.target_domain],
            priority=priority,
            confidence=confidence,
            source_relation=source_relation,
            target_relation=target_relation,
            intermediate_relation=intermediate_relation,
        )

        self.add_rule(rule)
        return rule

    def create_statistical_rule(
        self,
        name: str,
        description: str,
        source_patterns: List[str],
        target_pattern: str,
        confidence_threshold: float = 0.7,
        min_support: int = 10,
        priority: int = 1,
        confidence: float = 0.8,
    ) -> StatisticalRule:
        """
        Create and add a statistical rule.

        Args:
            name: Rule name
            description: Rule description
            source_patterns: List of source patterns
            target_pattern: Target pattern
            confidence_threshold: Confidence threshold
            min_support: Minimum support
            priority: Rule priority
            confidence: Rule confidence

        Returns:
            Created rule
        """
        rule = StatisticalRule(
            id=f"stat_{self.source_domain}_{self.target_domain}_{len(self.rules)}",
            name=name,
            description=description,
            rule_type=RuleType.STATISTICAL,
            scope=RuleScope.CROSS_DOMAIN,
            domains=[self.source_domain, self.target_domain],
            priority=priority,
            confidence=confidence,
            confidence_threshold=confidence_threshold,
            min_support=min_support,
            source_patterns=source_patterns,
            target_pattern=target_pattern,
        )

        self.add_rule(rule)
        return rule

    def create_custom_rule(
        self,
        name: str,
        description: str,
        code_snippet: str,
        parameters: Dict[str, Any] = None,
        priority: int = 1,
        confidence: float = 0.7,
    ) -> CustomRule:
        """
        Create and add a custom rule.

        Args:
            name: Rule name
            description: Rule description
            code_snippet: Python code snippet
            parameters: Rule parameters
            priority: Rule priority
            confidence: Rule confidence

        Returns:
            Created rule
        """
        if parameters is None:
            parameters = {}

        rule = CustomRule(
            id=f"custom_{self.source_domain}_{self.target_domain}_{len(self.rules)}",
            name=name,
            description=description,
            rule_type=RuleType.CUSTOM,
            scope=RuleScope.CROSS_DOMAIN,
            domains=[self.source_domain, self.target_domain],
            priority=priority,
            confidence=confidence,
            code_snippet=code_snippet,
            parameters=parameters,
        )

        self.add_rule(rule)
        return rule


class DomainRuleManager:
    """
    Manager for domain-specific inference rules.
    Provides methods for creating and managing rules for domains.
    """

    def __init__(self, kg_connector: Any) -> None:
        """
        Initialize the domain rule manager.

        Args:
            kg_connector: Knowledge graph connector
        """
        self.kg_connector = kg_connector
        self.rule_engine = RuleEngine(kg_connector)
        self.domain_rulesets = {}  # Domain to ruleset mapping
        self.cross_domain_rulesets = {}  # (source, target) to ruleset mapping

    def get_domain_ruleset(self, domain: str) -> DomainSpecificRuleset:
        """
        Get ruleset for a domain, creating it if it doesn't exist.

        Args:
            domain: Domain name

        Returns:
            Domain-specific ruleset
        """
        if domain not in self.domain_rulesets:
            self.domain_rulesets[domain] = DomainSpecificRuleset(domain, self.rule_engine)

        return self.domain_rulesets[domain]

    def get_cross_domain_ruleset(
        self, source_domain: str, target_domain: str
    ) -> CrossDomainRuleset:
        """
        Get ruleset for a cross-domain pair, creating it if it doesn't exist.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name

        Returns:
            Cross-domain ruleset
        """
        key = (source_domain, target_domain)

        if key not in self.cross_domain_rulesets:
            self.cross_domain_rulesets[key] = CrossDomainRuleset(
                source_domain, target_domain, self.rule_engine
            )

        return self.cross_domain_rulesets[key]

    def create_rule_for_domain(
        self, domain: str, rule_type: RuleType, **kwargs: Any
    ) -> InferenceRule:
        """
        Create a rule for a domain.

        Args:
            domain: Domain name
            rule_type: Type of rule to create
            **kwargs: Rule parameters

        Returns:
            Created rule
        """
        ruleset = self.get_domain_ruleset(domain)

        # Call appropriate creation method based on rule type
        if rule_type == RuleType.TRANSITIVE:
            return ruleset.create_transitive_rule(**kwargs)
        if rule_type == RuleType.SYMMETRIC:
            return ruleset.create_symmetric_rule(**kwargs)
        if rule_type == RuleType.INVERSE:
            return ruleset.create_inverse_rule(**kwargs)
        if rule_type == RuleType.COMPOSITION:
            return ruleset.create_composition_rule(**kwargs)
        if rule_type == RuleType.CONDITIONAL:
            return ruleset.create_conditional_rule(**kwargs)
        raise ValueError(f"Unsupported rule type for domain: {rule_type}")

    def create_rule_for_cross_domain(
        self, source_domain: str, target_domain: str, rule_type: RuleType, **kwargs: Any
    ) -> InferenceRule:
        """
        Create a rule for a cross-domain pair.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            rule_type: Type of rule to create
            **kwargs: Rule parameters

        Returns:
            Created rule
        """
        ruleset = self.get_cross_domain_ruleset(source_domain, target_domain)

        # Call appropriate creation method based on rule type
        if rule_type == RuleType.EQUIVALENCE:
            return ruleset.create_mapping_rule(**kwargs)
        if rule_type == RuleType.COMPOSITION:
            return ruleset.create_cross_domain_composition(**kwargs)
        if rule_type == RuleType.STATISTICAL:
            return ruleset.create_statistical_rule(**kwargs)
        if rule_type == RuleType.CUSTOM:
            return ruleset.create_custom_rule(**kwargs)
        raise ValueError(f"Unsupported rule type for cross-domain: {rule_type}")

    def infer_relations(
        self,
        entity_id: str,
        target_domain: Optional[str] = None,
        relation_type: Optional[str] = None,
        materialize: bool = False,
        confidence_threshold: float = 0.5,
    ) -> List[Dict[str, Any]]:
        """
        Apply rules to infer relations for an entity.

        Args:
            entity_id: Entity ID
            target_domain: Optional target domain
            relation_type: Optional relation type
            materialize: Whether to materialize inferred relations
            confidence_threshold: Minimum confidence threshold for materialization

        Returns:
            List of inferred facts
        """
        # Apply rules
        inferred_facts = self.rule_engine.infer_relations(entity_id, target_domain, relation_type)

        # Materialize if requested
        if materialize and inferred_facts:
            self.rule_engine.materialize_inferred_relations(inferred_facts, confidence_threshold)

        return inferred_facts

    def infer_relations_between_domains(
        self,
        source_domain: str,
        target_domain: str,
        materialize: bool = False,
        confidence_threshold: float = 0.5,
    ) -> List[Dict[str, Any]]:
        """
        Apply rules to infer relations between domains.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            materialize: Whether to materialize inferred relations
            confidence_threshold: Minimum confidence threshold for materialization

        Returns:
            List of inferred facts
        """
        # Apply rules
        inferred_facts = self.rule_engine.infer_relations_between_domains(
            source_domain, target_domain
        )

        # Materialize if requested
        if materialize and inferred_facts:
            self.rule_engine.materialize_inferred_relations(inferred_facts, confidence_threshold)

        return inferred_facts

    def get_rule(self, rule_id: str) -> Optional[InferenceRule]:
        """
        Get a rule by ID.

        Args:
            rule_id: Rule ID

        Returns:
            Rule instance or None if not found
        """
        return self.rule_engine.get_rule(rule_id)

    def delete_rule(self, rule_id: str) -> bool:
        """
        Delete a rule by ID.

        Args:
            rule_id: Rule ID

        Returns:
            True if rule was deleted, False if not found
        """
        return self.rule_engine.remove_rule(rule_id)

    def load_rules_from_json(self, json_str: str) -> int:
        """
        Load rules from JSON string.

        Args:
            json_str: JSON string containing rules

        Returns:
            Number of rules loaded
        """
        return self.rule_engine.load_rules_from_json(json_str)

    def save_rules_to_json(self) -> str:
        """
        Save rules to JSON string.

        Returns:
            JSON string containing rules
        """
        return self.rule_engine.save_rules_to_json()

    def get_all_rules(self) -> List[InferenceRule]:
        """
        Get all rules in the manager.

        Returns:
            List of all rules
        """
        return self.rule_engine.get_all_rules()

    def get_rules_for_domain(self, domain: str) -> List[InferenceRule]:
        """
        Get all rules applicable to a domain.

        Args:
            domain: Domain name

        Returns:
            List of applicable rules
        """
        return self.rule_engine.get_rules_for_domain(domain)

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
        return self.rule_engine.get_rules_for_cross_domain(source_domain, target_domain)


# Export key classes for easy imports
__all__ = [
    "RuleType",
    "RuleScope",
    "InferenceRule",
    "RelationRule",
    "TransitiveRule",
    "SymmetricRule",
    "InverseRule",
    "CompositionRule",
    "ConditionalRule",
    "StatisticalRule",
    "CustomRule",
    "RuleFactory",
    "RuleEngine",
    "DomainSpecificRuleset",
    "CrossDomainRuleset",
    "DomainRuleManager",
]
