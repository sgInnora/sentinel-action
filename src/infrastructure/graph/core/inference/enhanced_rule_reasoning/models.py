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


# Configure logger
logger = logging.getLogger(__name__)


class RuleType(Enum):
    """Types of inference rules."""

    FACT = "fact"
    DERIVATION = "derivation"
    CONSTRAINT = "constraint"
    TRANSFORMATION = "transformation"
    ACTION = "action"
    PATTERN = "pattern"
    QUERY = "query"
    CUSTOM = "custom"


class RuleStatus(Enum):
    """Status of rules."""

    ACTIVE = "active"
    INACTIVE = "inactive"
    TESTING = "testing"
    DEPRECATED = "deprecated"
    DRAFT = "draft"


class ConflictResolutionStrategy(Enum):
    """Strategies for resolving rule conflicts."""

    PRIORITY = "priority"  # Higher priority wins
    SPECIFICITY = "specificity"  # More specific rule wins
    RECENCY = "recency"  # More recently created/updated rule wins
    AUTHORITY = "authority"  # Rule with higher authority wins
    COMBINATION = "combination"  # Combine results according to weights
    CUSTOM = "custom"  # Custom resolution function


@dataclass
class RuleContext:
    """Context for rule execution."""

    # Input context
    entity_id: Optional[str] = None
    target_id: Optional[str] = None
    relation_type: Optional[str] = None
    query_params: Dict[str, Any] = field(default_factory=dict)

    # Execution context
    variables: Dict[str, Any] = field(default_factory=dict)
    results: List[Dict[str, Any]] = field(default_factory=list)
    inferred_facts: List[Dict[str, Any]] = field(default_factory=list)
    visited_entities: Set[str] = field(default_factory=set)
    execution_path: List[str] = field(default_factory=list)

    # Performance tracking
    start_time: float = field(default_factory=time.time)
    timeout: float = 10.0  # Default timeout in seconds

    def elapsed_time(self) -> float:
        """
        Get elapsed execution time.

        Returns:
            Elapsed time in seconds
        """
        return time.time() - self.start_time

    def is_timeout(self) -> bool:
        """
        Check if execution has timed out.

        Returns:
            True if timed out, False otherwise
        """
        return self.elapsed_time() > self.timeout

    def add_result(self, result: Dict[str, Any]) -> None:
        """
        Add a result.

        Args:
            result: Result to add
        """
        self.results.append(result)

    def add_inferred_fact(
        self, source_id: str, relation_type: str, target_id: str, confidence: float, rule_id: str
    ) -> None:
        """
        Add an inferred fact.

        Args:
            source_id: Source entity ID
            relation_type: Relation type
            target_id: Target entity ID
            confidence: Confidence value
            rule_id: ID of the rule that inferred the fact
        """
        self.inferred_facts.append(
            {
                "source_id": source_id,
                "relation_type": relation_type,
                "target_id": target_id,
                "confidence": confidence,
                "rule_id": rule_id,
            }
        )

    def get_variable(self, name: str, default: Any = None) -> Any:
        """
        Get a variable from context.

        Args:
            name: Variable name
            default: Default value if not found

        Returns:
            Variable value or default
        """
        return self.variables.get(name, default)

    def set_variable(self, name: str, value: Any) -> None:
        """
        Set a variable in context.

        Args:
            name: Variable name
            value: Variable value
        """
        self.variables[name] = value

    def mark_entity_visited(self, entity_id: str) -> None:
        """
        Mark an entity as visited.

        Args:
            entity_id: Entity ID
        """
        self.visited_entities.add(entity_id)

    def is_entity_visited(self, entity_id: str) -> bool:
        """
        Check if an entity has been visited.

        Args:
            entity_id: Entity ID

        Returns:
            True if visited, False otherwise
        """
        return entity_id in self.visited_entities

    def add_to_execution_path(self, rule_id: str) -> None:
        """
        Add a rule to the execution path.

        Args:
            rule_id: Rule ID
        """
        self.execution_path.append(rule_id)


@dataclass
class Rule:
    """Base class for inference rules."""

    id: str
    name: str
    description: str
    rule_type: RuleType
    status: RuleStatus = RuleStatus.ACTIVE
    priority: int = 1  # Higher values = higher priority
    confidence: float = 1.0  # Between 0 and 1
    context_constraints: Dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    author: str = ""
    authority: int = 1  # Authority level for conflict resolution

    def is_applicable(self, context: RuleContext) -> bool:
        """
        Check if rule is applicable in the given context.

        Args:
            context: Rule execution context

        Returns:
            True if applicable, False otherwise
        """
        # Check status
        if self.status != RuleStatus.ACTIVE and self.status != RuleStatus.TESTING:
            return False

        # Check context constraints
        if "entity_types" in self.context_constraints and context.entity_id:
            entity_type = self._get_entity_type(context.entity_id)
            if entity_type not in self.context_constraints["entity_types"]:
                return False

        if "relation_types" in self.context_constraints and context.relation_type:
            if context.relation_type not in self.context_constraints["relation_types"]:
                return False

        if "target_types" in self.context_constraints and context.target_id:
            target_type = self._get_entity_type(context.target_id)
            if target_type not in self.context_constraints["target_types"]:
                return False

        return True

    def _get_entity_type(self, entity_id: str) -> str:
        """
        Get entity type.

        Args:
            entity_id: Entity ID

        Returns:
            Entity type
        """
        # This method should be implemented by the actual rule engine
        # Here we return a placeholder
        return "unknown"

    def execute(self, context: RuleContext) -> bool:
        """
        Execute the rule.

        Args:
            context: Rule execution context

        Returns:
            True if execution succeeded, False otherwise
        """
        # Base implementation does nothing
        return True

    def get_specificity(self) -> int:
        """
        Get rule specificity for conflict resolution.

        Returns:
            Specificity score (higher = more specific)
        """
        # Calculate specificity based on context constraints
        specificity = 0

        if "entity_types" in self.context_constraints:
            specificity += len(self.context_constraints["entity_types"])

        if "relation_types" in self.context_constraints:
            specificity += len(self.context_constraints["relation_types"])

        if "target_types" in self.context_constraints:
            specificity += len(self.context_constraints["target_types"])

        return specificity

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert rule to dictionary.

        Returns:
            Dictionary representation
        """
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "rule_type": self.rule_type.value,
            "status": self.status.value,
            "priority": self.priority,
            "confidence": self.confidence,
            "context_constraints": self.context_constraints,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "author": self.author,
            "authority": self.authority,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Rule":
        """
        Create rule from dictionary.

        Args:
            data: Dictionary representation

        Returns:
            Rule instance
        """
        return cls(
            id=data["id"],
            name=data["name"],
            description=data["description"],
            rule_type=RuleType(data["rule_type"]),
            status=RuleStatus(data["status"]) if "status" in data else RuleStatus.ACTIVE,
            priority=data.get("priority", 1),
            confidence=data.get("confidence", 1.0),
            context_constraints=data.get("context_constraints", {}),
            created_at=data.get("created_at", time.time()),
            updated_at=data.get("updated_at", time.time()),
            author=data.get("author", ""),
            authority=data.get("authority", 1),
        )


@dataclass
class DerivationRule(Rule):
    """Rule for deriving new facts from existing ones."""

    condition_expr: str = ""
    conclusion_expr: str = ""

    def execute(self, context: RuleContext) -> bool:
        """
        Execute the derivation rule.

        Args:
            context: Rule execution context

        Returns:
            True if execution succeeded, False otherwise
        """
        # Evaluate condition
        if not self._evaluate_condition(context):
            return False

        # Apply conclusion
        return self._apply_conclusion(context)

    def _evaluate_condition(self, context: RuleContext) -> bool:
        """
        Evaluate rule condition.

        Args:
            context: Rule execution context

        Returns:
            True if condition is satisfied, False otherwise
        """
        # This is a simplified implementation
        # In a real system, this would use a proper expression evaluator

        # For this implementation, we'll use a simplified approach
        # We'll check if the condition expression is true in the context

        # Example condition expressions:
        # "entity.property.age > 18"
        # "entity.has_relation('friend_of', 'entity123')"

        if not self.condition_expr:
            return True

        try:
            # Create a local context for evaluation
            local_vars = {
                "context": context,
                "entity_id": context.entity_id,
                "target_id": context.target_id,
                "relation_type": context.relation_type,
                "vars": context.variables,
                **context.variables,
            }

            # Add helper functions
            local_vars["has_property"] = lambda entity_id, prop, value=None: self._has_property(
                entity_id, prop, value
            )
            local_vars["has_relation"] = lambda entity_id, rel_type, target=None: (
                self._has_relation(entity_id, rel_type, target)
            )
            local_vars["get_property"] = lambda entity_id, prop, default=None: self._get_property(
                entity_id, prop, default
            )

            # Validate and evaluate the condition (AST-restricted)
            import ast

            tree = ast.parse(self.condition_expr, mode="eval")
            _ALLOWED_NAMES = frozenset(local_vars.keys())
            for node in ast.walk(tree):
                if isinstance(node, ast.Name) and node.id not in _ALLOWED_NAMES:
                    raise NameError(f"Disallowed name in condition: {node.id}")
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    raise SyntaxError("Imports not allowed in condition expressions")
            code = compile(tree, "<condition>", "eval")
            result = eval(code, {"__builtins__": {}}, local_vars)
            return bool(result)

        except Exception as e:
            logger.error(f"Error evaluating condition '{self.condition_expr}': {e}")
            return False

    def _apply_conclusion(self, context: RuleContext) -> bool:
        """
        Apply rule conclusion.

        Args:
            context: Rule execution context

        Returns:
            True if conclusion was applied, False otherwise
        """
        # This is a simplified implementation
        # In a real system, this would use a proper expression evaluator

        # Example conclusion expressions:
        # "infer_relation(entity_id, 'works_for', 'company123')"
        # "add_property(entity_id, 'is_adult', true)"

        if not self.conclusion_expr:
            return True

        try:
            # Create a local context for evaluation
            local_vars = {
                "context": context,
                "entity_id": context.entity_id,
                "target_id": context.target_id,
                "relation_type": context.relation_type,
                "vars": context.variables,
                "rule_id": self.id,
                **context.variables,
            }

            # Add helper functions
            local_vars["infer_relation"] = lambda src, rel, tgt, conf=self.confidence: (
                context.add_inferred_fact(
                    source_id=src,
                    relation_type=rel,
                    target_id=tgt,
                    confidence=conf,
                    rule_id=self.id,
                )
            )
            local_vars["add_property"] = lambda entity_id, prop, value: self._add_property(
                entity_id, prop, value
            )
            local_vars["set_variable"] = lambda name, value: context.set_variable(name, value)

            # Validate and evaluate the conclusion (AST-restricted)
            import ast

            tree = ast.parse(self.conclusion_expr, mode="exec")
            _ALLOWED_NAMES = frozenset(local_vars.keys())
            for node in ast.walk(tree):
                if isinstance(node, ast.Name) and node.id not in _ALLOWED_NAMES:
                    raise NameError(f"Disallowed name in conclusion: {node.id}")
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    raise SyntaxError("Imports not allowed in conclusion expressions")
            code = compile(tree, "<conclusion>", "exec")
            exec(code, {"__builtins__": {}}, local_vars)
            return True

        except Exception as e:
            logger.error(f"Error applying conclusion '{self.conclusion_expr}': {e}")
            return False

    def _has_property(self, entity_id: str, prop: str, value: Any = None) -> bool:
        """
        Check if entity has a property.

        Args:
            entity_id: Entity ID
            prop: Property name
            value: Optional value to check

        Returns:
            True if entity has property with value, False otherwise
        """
        # This method should be implemented by the actual rule engine
        # Here we return a placeholder
        return False

    def _has_relation(
        self, entity_id: str, relation_type: str, target_id: Optional[str] = None
    ) -> bool:
        """
        Check if entity has a relation.

        Args:
            entity_id: Entity ID
            relation_type: Relation type
            target_id: Optional target entity ID

        Returns:
            True if entity has relation, False otherwise
        """
        # This method should be implemented by the actual rule engine
        # Here we return a placeholder
        return False

    def _get_property(self, entity_id: str, prop: str, default: Any = None) -> Any:
        """
        Get entity property value.

        Args:
            entity_id: Entity ID
            prop: Property name
            default: Default value

        Returns:
            Property value or default
        """
        # This method should be implemented by the actual rule engine
        # Here we return a placeholder
        return default

    def _add_property(self, entity_id: str, prop: str, value: Any) -> bool:
        """
        Add property to entity.

        Args:
            entity_id: Entity ID
            prop: Property name
            value: Property value

        Returns:
            True if property was added, False otherwise
        """
        # This method should be implemented by the actual rule engine
        # Here we return a placeholder
        return True

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert rule to dictionary.

        Returns:
            Dictionary representation
        """
        data = super().to_dict()
        data.update(
            {"condition_expr": self.condition_expr, "conclusion_expr": self.conclusion_expr}
        )
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DerivationRule":
        """
        Create rule from dictionary.

        Args:
            data: Dictionary representation

        Returns:
            DerivationRule instance
        """
        rule = super().from_dict(data)
        rule.condition_expr = data.get("condition_expr", "")
        rule.conclusion_expr = data.get("conclusion_expr", "")
        return rule


@dataclass
class PatternRule(Rule):
    """Rule based on graph patterns."""

    pattern_query: str = ""
    action_expr: str = ""

    def execute(self, context: RuleContext) -> bool:
        """
        Execute the pattern rule.

        Args:
            context: Rule execution context

        Returns:
            True if execution succeeded, False otherwise
        """
        # Find pattern matches
        matches = self._find_pattern_matches(context)

        if not matches:
            return False

        # Apply actions to each match
        success = False

        for match in matches:
            context.variables.update(match)
            if self._apply_action(context):
                success = True

        return success

    def _find_pattern_matches(self, context: RuleContext) -> List[Dict[str, Any]]:
        """
        Find matches for the pattern query.

        Args:
            context: Rule execution context

        Returns:
            List of match dictionaries
        """
        # This method should be implemented by the actual rule engine
        # Here we return a placeholder
        return []

    def _apply_action(self, context: RuleContext) -> bool:
        """
        Apply rule action.

        Args:
            context: Rule execution context

        Returns:
            True if action was applied, False otherwise
        """
        if not self.action_expr:
            return True

        try:
            # Create a local context for evaluation
            local_vars = {
                "context": context,
                "entity_id": context.entity_id,
                "target_id": context.target_id,
                "relation_type": context.relation_type,
                "vars": context.variables,
                "rule_id": self.id,
                **context.variables,
            }

            # Add helper functions
            local_vars["infer_relation"] = lambda src, rel, tgt, conf=self.confidence: (
                context.add_inferred_fact(
                    source_id=src,
                    relation_type=rel,
                    target_id=tgt,
                    confidence=conf,
                    rule_id=self.id,
                )
            )
            local_vars["add_property"] = lambda entity_id, prop, value: self._add_property(
                entity_id, prop, value
            )
            local_vars["set_variable"] = lambda name, value: context.set_variable(name, value)

            # Evaluate the action
            exec(self.action_expr, {}, local_vars)
            return True

        except Exception as e:
            logger.error(f"Error applying action '{self.action_expr}': {e}")
            return False

    def _add_property(self, entity_id: str, prop: str, value: Any) -> bool:
        """
        Add property to entity.

        Args:
            entity_id: Entity ID
            prop: Property name
            value: Property value

        Returns:
            True if property was added, False otherwise
        """
        # This method should be implemented by the actual rule engine
        # Here we return a placeholder
        return True

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert rule to dictionary.

        Returns:
            Dictionary representation
        """
        data = super().to_dict()
        data.update({"pattern_query": self.pattern_query, "action_expr": self.action_expr})
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PatternRule":
        """
        Create rule from dictionary.

        Args:
            data: Dictionary representation

        Returns:
            PatternRule instance
        """
        rule = super().from_dict(data)
        rule.pattern_query = data.get("pattern_query", "")
        rule.action_expr = data.get("action_expr", "")
        return rule


@dataclass
class RuleChain:
    """Chain of rules that execute in sequence."""

    id: str
    name: str
    description: str
    rules: List[str]  # List of rule IDs in sequence
    condition_expr: str = ""
    status: RuleStatus = RuleStatus.ACTIVE
    priority: int = 1
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    author: str = ""

    def is_applicable(self, context: RuleContext) -> bool:
        """
        Check if chain is applicable in the given context.

        Args:
            context: Rule execution context

        Returns:
            True if applicable, False otherwise
        """
        # Check status
        if self.status != RuleStatus.ACTIVE and self.status != RuleStatus.TESTING:
            return False

        # Evaluate condition if present
        if self.condition_expr:
            try:
                # Create a local context for evaluation
                local_vars = {
                    "context": context,
                    "entity_id": context.entity_id,
                    "target_id": context.target_id,
                    "relation_type": context.relation_type,
                    "vars": context.variables,
                    **context.variables,
                }

                # Evaluate the condition (AST-restricted)
                import ast as _ast

                _tree = _ast.parse(self.condition_expr, mode="eval")
                _allowed = frozenset(local_vars.keys())
                for _node in _ast.walk(_tree):
                    if isinstance(_node, _ast.Name) and _node.id not in _allowed:
                        raise NameError(f"Disallowed name: {_node.id}")
                    if isinstance(_node, (_ast.Import, _ast.ImportFrom)):
                        raise SyntaxError("Imports not allowed")
                _code = compile(_tree, "<chain_condition>", "eval")
                result = eval(_code, {"__builtins__": {}}, local_vars)
                return bool(result)

            except Exception as e:
                logger.error(f"Error evaluating chain condition '{self.condition_expr}': {e}")
                return False

        return True

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert rule chain to dictionary.

        Returns:
            Dictionary representation
        """
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "rules": self.rules,
            "condition_expr": self.condition_expr,
            "status": self.status.value,
            "priority": self.priority,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "author": self.author,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuleChain":
        """
        Create rule chain from dictionary.

        Args:
            data: Dictionary representation

        Returns:
            RuleChain instance
        """
        return cls(
            id=data["id"],
            name=data["name"],
            description=data["description"],
            rules=data["rules"],
            condition_expr=data.get("condition_expr", ""),
            status=RuleStatus(data["status"]) if "status" in data else RuleStatus.ACTIVE,
            priority=data.get("priority", 1),
            created_at=data.get("created_at", time.time()),
            updated_at=data.get("updated_at", time.time()),
            author=data.get("author", ""),
        )


class RuleExecutionEvent:
    """Event for rule execution monitoring."""

    def __init__(
        self,
        rule_id: str,
        status: str,
        execution_time: float,
        context: Optional[RuleContext] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        """
        Initialize rule execution event.

        Args:
            rule_id: Rule ID
            status: Execution status (success, failure, etc.)
            execution_time: Execution time in seconds
            context: Optional rule context
            details: Optional additional details
        """
        self.rule_id = rule_id
        self.status = status
        self.execution_time = execution_time
        self.timestamp = time.time()

        # Extract relevant context
        if context:
            self.entity_id = context.entity_id
            self.target_id = context.target_id
            self.relation_type = context.relation_type
            self.inferred_facts_count = len(context.inferred_facts)
        else:
            self.entity_id = None
            self.target_id = None
            self.relation_type = None
            self.inferred_facts_count = 0

        self.details = details or {}

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert event to dictionary.

        Returns:
            Dictionary representation
        """
        return {
            "rule_id": self.rule_id,
            "status": self.status,
            "execution_time": self.execution_time,
            "timestamp": self.timestamp,
            "entity_id": self.entity_id,
            "target_id": self.target_id,
            "relation_type": self.relation_type,
            "inferred_facts_count": self.inferred_facts_count,
            "details": self.details,
        }


class ConflictDetectionResult:
    """Result of rule conflict detection."""

    def __init__(
        self,
        rules: List[Rule],
        conflict_type: str,
        description: str,
        severity: str,
        resolution_strategy: Optional[ConflictResolutionStrategy] = None,
    ):
        """
        Initialize conflict detection result.

        Args:
            rules: List of conflicting rules
            conflict_type: Type of conflict
            description: Description of the conflict
            severity: Severity of the conflict
            resolution_strategy: Optional resolution strategy
        """
        self.rules = rules
        self.conflict_type = conflict_type
        self.description = description
        self.severity = severity
        self.resolution_strategy = resolution_strategy
        self.resolution_applied = False
        self.resolution_result = None

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert conflict result to dictionary.

        Returns:
            Dictionary representation
        """
        return {
            "rules": [rule.id for rule in self.rules],
            "conflict_type": self.conflict_type,
            "description": self.description,
            "severity": self.severity,
            "resolution_strategy": (
                self.resolution_strategy.value if self.resolution_strategy else None
            ),
            "resolution_applied": self.resolution_applied,
            "resolution_result": self.resolution_result,
        }


class RuleFactory:
    pass
