"""
Uncertainty Inference Engine for Knowledge Graph System
This module provides enhanced uncertainty handling capabilities for the knowledge graph system.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

import numpy as np


# Inline constant — original ..common.constants module does not exist
DEFAULT_CONFIDENCE_THRESHOLD = 0.5

try:
    from ..common.types import EvidenceType, UncertaintyLevel
except ImportError:
    from enum import Enum, auto

    class EvidenceType(Enum):
        DIRECT = auto()
        INDIRECT = auto()
        INFERRED = auto()

    class UncertaintyLevel(Enum):
        LOW = auto()
        MEDIUM = auto()
        HIGH = auto()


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
class Evidence:
    """Represents a piece of evidence used in uncertainty reasoning."""

    source: str
    confidence: float
    evidence_type: EvidenceType
    timestamp: float
    metadata: Dict[str, Any] = field(default_factory=dict)

    def get_weight(self, context: Optional[Dict[str, Any]] = None) -> float:
        """Calculate the weight of this evidence based on type, confidence and context."""
        base_weight = self.confidence

        # Adjust weight based on evidence type
        type_multiplier = {
            EvidenceType.DIRECT_OBSERVATION: 1.0,
            EvidenceType.INFERENCE: 0.8,
            EvidenceType.EXTERNAL_SOURCE: 0.7,
            EvidenceType.STATISTICAL: 0.6,
            EvidenceType.HEURISTIC: 0.5,
        }.get(self.evidence_type, 0.5)

        # Apply context-specific adjustments if available
        if context:
            if "source_reliability" in context and self.source in context["source_reliability"]:
                base_weight *= context["source_reliability"][self.source]

            if "time_decay" in context and "current_time" in context:
                time_diff = context["current_time"] - self.timestamp
                decay_factor = context["time_decay"]["factor"]
                half_life = context["time_decay"]["half_life"]
                time_multiplier = np.exp(-decay_factor * time_diff / half_life)
                base_weight *= time_multiplier

        return base_weight * type_multiplier


@dataclass
class UncertainFact:
    """Represents a fact with uncertainty information."""

    subject_id: str
    relation: str
    object_id: str
    uncertainty: float  # 0.0 to 1.0, higher means more uncertain
    evidence: List[Evidence] = field(default_factory=list)

    def add_evidence(self, evidence: Evidence) -> None:
        """Add a piece of evidence to this uncertain fact."""
        self.evidence.append(evidence)

    def recalculate_uncertainty(self, context: Optional[Dict[str, Any]] = None) -> float:
        """Recalculate uncertainty based on all available evidence."""
        if not self.evidence:
            return self.uncertainty

        # Calculate weighted sum of evidences
        evidence_weights = [e.get_weight(context) for e in self.evidence]
        total_weight = sum(evidence_weights)

        if total_weight == 0:
            return self.uncertainty

        # Normalized weighted confidence
        weighted_confidence = (
            sum(e.confidence * w for e, w in zip(self.evidence, evidence_weights)) / total_weight
        )

        # Convert confidence to uncertainty
        self.uncertainty = 1.0 - weighted_confidence
        return self.uncertainty


class UncertaintyDSTheory:
    """Implementation of Dempster-Shafer theory for uncertainty reasoning."""

    def combine_belief_functions(
        self, m1: Dict[frozenset, float], m2: Dict[frozenset, float]
    ) -> Dict[frozenset, float]:
        """Combine two belief functions using Dempster's rule of combination."""
        result = {}
        normalization = 0.0

        # Calculate normalization constant
        for k1, v1 in m1.items():
            for k2, v2 in m2.items():
                intersection = k1.intersection(k2)
                if not intersection:
                    normalization += v1 * v2

        # Skip if complete conflict
        if normalization >= 1.0:
            logger.warning("Complete conflict in belief functions, cannot combine")
            return m1

        # Calculate combined belief
        for k1, v1 in m1.items():
            for k2, v2 in m2.items():
                intersection = k1.intersection(k2)
                if intersection:
                    if intersection not in result:
                        result[intersection] = 0
                    result[intersection] += v1 * v2

        # Normalize
        if normalization < 1.0:
            for k in result:
                result[k] /= 1 - normalization

        return result


class UncertaintyBayesianNetwork:
    """Bayesian network implementation for uncertainty reasoning in knowledge graphs."""

    def __init__(self) -> None:
        self.nodes = {}
        self.edges = {}

    def add_node(self, node_id: str, states: List[str], probabilities: Dict[str, float]) -> None:
        """Add a node to the Bayesian network."""
        self.nodes[node_id] = {"states": states, "probabilities": probabilities, "parents": []}

    def add_edge(
        self, parent_id: str, child_id: str, conditional_probabilities: Dict[str, Dict[str, float]]
    ):
        """Add an edge between nodes with conditional probability table."""
        if parent_id not in self.nodes or child_id not in self.nodes:
            raise ValueError(f"Both nodes must exist in the network: {parent_id}, {child_id}")

        self.nodes[child_id]["parents"].append(parent_id)

        if child_id not in self.edges:
            self.edges[child_id] = {}

        self.edges[child_id][parent_id] = conditional_probabilities

    def inference(self, evidence: Dict[str, str]) -> Dict[str, Dict[str, float]]:
        """Perform simple inference on the network given evidence."""
        # This is a simplified implementation
        # A real implementation would use algorithms like variable elimination or belief propagation

        results = {}
        for node_id, node in self.nodes.items():
            if node_id in evidence:
                # If we have evidence, probability is 1 for that state
                state_probs = {
                    state: 1.0 if state == evidence[node_id] else 0.0 for state in node["states"]
                }
            elif not node["parents"]:
                # If it's a root node without evidence, use prior probabilities
                state_probs = node["probabilities"]
            else:
                # For nodes with parents, this would be more complex
                # Simplified approximation for demonstration
                state_probs = {}
                for state in node["states"]:
                    prob = 0.5  # Default probability
                    state_probs[state] = prob

            results[node_id] = state_probs

        return results


class EnhancedUncertaintyHandler:
    """
    Enhanced uncertainty handling system for knowledge graph inference.

    This class provides advanced methods for dealing with uncertain information
    in knowledge graphs, including:

    1. Composite uncertainty models (Bayesian, Dempster-Shafer, Fuzzy Logic)
    2. Sensitivity analysis for uncertainty propagation
    3. Evidence weight evaluation based on source reliability
    4. Uncertainty visualization and explanation generation
    5. Adaptive confidence thresholds based on context
    """

    def __init__(
        self,
        vector_storage: VectorStorageManager,
        default_confidence_threshold: float = DEFAULT_CONFIDENCE_THRESHOLD,
    ):
        self.vector_storage = vector_storage
        self.default_confidence_threshold = default_confidence_threshold
        self.uncertain_facts = {}  # Map of fact IDs to UncertainFact objects
        self.source_reliability = {}  # Map of source IDs to reliability scores
        self.ds_theory = UncertaintyDSTheory()
        self.bayesian_network = UncertaintyBayesianNetwork()
        self.logger = logging.getLogger(__name__)

    def register_uncertain_fact(
        self,
        subject_id: str,
        relation: str,
        object_id: str,
        uncertainty: float,
        evidence: Optional[List[Evidence]] = None,
    ) -> str:
        """Register a new uncertain fact in the system."""
        fact_id = f"{subject_id}_{relation}_{object_id}"

        if fact_id in self.uncertain_facts:
            self.logger.info(f"Updating existing uncertain fact: {fact_id}")
            # Update existing fact with new uncertainty if lower
            if uncertainty < self.uncertain_facts[fact_id].uncertainty:
                self.uncertain_facts[fact_id].uncertainty = uncertainty

            # Add new evidence if provided
            if evidence:
                for e in evidence:
                    self.uncertain_facts[fact_id].add_evidence(e)
        else:
            # Create new uncertain fact
            self.uncertain_facts[fact_id] = UncertainFact(
                subject_id=subject_id,
                relation=relation,
                object_id=object_id,
                uncertainty=uncertainty,
                evidence=evidence or [],
            )

        return fact_id

    def update_source_reliability(self, source_id: str, reliability: float) -> None:
        """Update the reliability score for an evidence source."""
        self.source_reliability[source_id] = max(0.0, min(1.0, reliability))

    def get_context(self, additional_context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Create the context dictionary for uncertainty calculations."""
        context = {
            "source_reliability": self.source_reliability,
            "current_time": np.datetime64("now").astype(float),
            "time_decay": {
                "factor": 0.1,
                "half_life": 86400 * 30,  # 30 days in seconds
            },
        }

        if additional_context:
            context.update(additional_context)

        return context

    def recalculate_all_uncertainties(
        self, additional_context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, float]:
        """Recalculate uncertainty for all registered facts."""
        context = self.get_context(additional_context)
        results = {}

        for fact_id, fact in self.uncertain_facts.items():
            new_uncertainty = fact.recalculate_uncertainty(context)
            results[fact_id] = new_uncertainty

        return results

    def perform_sensitivity_analysis(
        self, fact_id: str, parameter_ranges: Dict[str, Tuple[float, float, int]] = None
    ) -> Dict[str, List[Tuple[float, float]]]:
        """
        Perform sensitivity analysis on an uncertain fact.

        Args:
            fact_id: ID of the fact to analyze
            parameter_ranges: Dict mapping parameter names to (min, max, steps) tuples

        Returns:
            Dict mapping parameter names to lists of (parameter_value, uncertainty) tuples
        """
        if fact_id not in self.uncertain_facts:
            raise ValueError(f"Unknown fact ID: {fact_id}")

        fact = self.uncertain_facts[fact_id]

        # Default parameter ranges if not specified
        if not parameter_ranges:
            parameter_ranges = {
                "source_reliability": (0.1, 1.0, 10),  # Reliability from 0.1 to 1.0 in 10 steps
                "time_decay_factor": (
                    0.01,
                    0.5,
                    10,
                ),  # Time decay factor from 0.01 to 0.5 in 10 steps
            }

        results = {}
        base_context = self.get_context()

        # Analyze source reliability sensitivity
        if "source_reliability" in parameter_ranges:
            min_val, max_val, steps = parameter_ranges["source_reliability"]
            values = np.linspace(min_val, max_val, steps)
            sensitivity_data = []

            for reliability in values:
                # Create a modified context with adjusted reliability for all sources
                modified_context = base_context.copy()
                modified_context["source_reliability"] = {
                    source: reliability for source in self.source_reliability.keys()
                }

                # Calculate uncertainty with modified context
                new_uncertainty = fact.recalculate_uncertainty(modified_context)
                sensitivity_data.append((reliability, new_uncertainty))

            results["source_reliability"] = sensitivity_data

        # Analyze time decay factor sensitivity
        if "time_decay_factor" in parameter_ranges:
            min_val, max_val, steps = parameter_ranges["time_decay_factor"]
            values = np.linspace(min_val, max_val, steps)
            sensitivity_data = []

            for factor in values:
                # Create a modified context with adjusted time decay factor
                modified_context = base_context.copy()
                modified_context["time_decay"] = {
                    "factor": factor,
                    "half_life": base_context["time_decay"]["half_life"],
                }

                # Calculate uncertainty with modified context
                new_uncertainty = fact.recalculate_uncertainty(modified_context)
                sensitivity_data.append((factor, new_uncertainty))

            results["time_decay_factor"] = sensitivity_data

        return results

    def combine_uncertainty_models(
        self, fact_id: str, model_weights: Dict[str, float] = None
    ) -> float:
        """
        Combine multiple uncertainty models for a given fact.

        Args:
            fact_id: ID of the fact to analyze
            model_weights: Dict mapping model names to weights

        Returns:
            Combined uncertainty value
        """
        if fact_id not in self.uncertain_facts:
            raise ValueError(f"Unknown fact ID: {fact_id}")

        fact = self.uncertain_facts[fact_id]

        # Default model weights if not specified
        if not model_weights:
            model_weights = {"evidence_based": 0.6, "bayesian": 0.2, "dempster_shafer": 0.2}

        # Normalize weights
        total_weight = sum(model_weights.values())
        normalized_weights = {k: v / total_weight for k, v in model_weights.items()}

        # Calculate uncertainty using different models
        uncertainties = {}

        # Evidence-based uncertainty (already calculated in fact)
        if "evidence_based" in normalized_weights:
            context = self.get_context()
            uncertainties["evidence_based"] = fact.recalculate_uncertainty(context)

        # Bayesian network based uncertainty (simplified)
        if "bayesian" in normalized_weights:
            # This is a placeholder for actual Bayesian network calculation
            # In a real implementation, would use the Bayesian network to calculate uncertainty
            subject_id, relation, object_id = fact.subject_id, fact.relation, fact.object_id

            # Simulate Bayesian calculation - would be replaced with actual inference
            evidence_count = len(fact.evidence)
            if evidence_count > 5:
                bayes_uncertainty = 0.1
            elif evidence_count > 2:
                bayes_uncertainty = 0.3
            else:
                bayes_uncertainty = 0.5

            uncertainties["bayesian"] = bayes_uncertainty

        # Dempster-Shafer based uncertainty (simplified)
        if "dempster_shafer" in normalized_weights:
            # This is a placeholder for actual DS theory calculation
            # Would convert evidences to mass functions and combine them

            # Simulate DS calculation - would be replaced with actual DS combination
            high_quality_evidence = sum(1 for e in fact.evidence if e.confidence > 0.8)
            if high_quality_evidence > 3:
                ds_uncertainty = 0.15
            elif high_quality_evidence > 1:
                ds_uncertainty = 0.35
            else:
                ds_uncertainty = 0.6

            uncertainties["dempster_shafer"] = ds_uncertainty

        # Combine weighted uncertainties
        combined_uncertainty = sum(
            uncertainties.get(model, 0.5) * weight for model, weight in normalized_weights.items()
        )

        return combined_uncertainty

    def generate_uncertainty_explanation(self, fact_id: str) -> Dict[str, Any]:
        """
        Generate a human-readable explanation of uncertainty for a fact.

        Args:
            fact_id: ID of the fact to explain

        Returns:
            Dictionary with explanation details
        """
        if fact_id not in self.uncertain_facts:
            raise ValueError(f"Unknown fact ID: {fact_id}")

        fact = self.uncertain_facts[fact_id]
        context = self.get_context()

        # Calculate evidence weights
        evidence_details = []
        for evidence in fact.evidence:
            weight = evidence.get_weight(context)
            evidence_details.append(
                {
                    "source": evidence.source,
                    "type": evidence.evidence_type.name,
                    "confidence": evidence.confidence,
                    "weight": weight,
                    "timestamp": evidence.timestamp,
                    "age_days": (context["current_time"] - evidence.timestamp)
                    / 86400,  # Convert to days
                }
            )

        # Sort by weight
        evidence_details.sort(key=lambda x: x["weight"], reverse=True)

        # Determine uncertainty level
        if fact.uncertainty < 0.2:
            level = "Very Low"
        elif fact.uncertainty < 0.4:
            level = "Low"
        elif fact.uncertainty < 0.6:
            level = "Moderate"
        elif fact.uncertainty < 0.8:
            level = "High"
        else:
            level = "Very High"

        # Build explanation
        explanation = {
            "fact": f"{fact.subject_id} -{fact.relation}-> {fact.object_id}",
            "uncertainty_value": fact.uncertainty,
            "uncertainty_level": level,
            "evidence_count": len(fact.evidence),
            "strongest_evidence": evidence_details[0] if evidence_details else None,
            "weakest_evidence": evidence_details[-1] if evidence_details else None,
            "all_evidence": evidence_details,
            "explanation": self._generate_text_explanation(fact, evidence_details, level),
        }

        return explanation

    def _generate_text_explanation(
        self, fact: UncertainFact, evidence_details: List[Dict[str, Any]], level: str
    ) -> str:
        """Generate a textual explanation of uncertainty."""
        if not evidence_details:
            return f"This fact has {level} uncertainty. No supporting evidence is available."

        strongest = evidence_details[0]
        explanation = [
            f"This fact has {level} uncertainty ({fact.uncertainty:.2f}).",
            f"Based on {len(evidence_details)} pieces of evidence.",
        ]

        if len(evidence_details) > 1:
            explanation.append(
                f"The strongest evidence comes from {strongest['source']} "
                f"({strongest['type']}) with confidence {strongest['confidence']:.2f}."
            )

            # Add information about evidence age if relevant
            old_evidence = [e for e in evidence_details if e["age_days"] > 30]
            if old_evidence:
                explanation.append(
                    f"{len(old_evidence)} pieces of evidence are over 30 days old, "
                    f"reducing their influence."
                )

        # Add recommendation based on uncertainty level
        if level in ["Very Low", "Low"]:
            explanation.append("This fact can be considered reliable for most purposes.")
        elif level == "Moderate":
            explanation.append(
                "Consider seeking additional confirmation for critical applications."
            )
        else:
            explanation.append(
                "This fact should be treated as speculative and requires verification."
            )

        return " ".join(explanation)

    def get_adaptive_confidence_threshold(
        self, context_type: str, metadata: Optional[Dict[str, Any]] = None
    ) -> float:
        """
        Get an adaptive confidence threshold based on the context.

        Args:
            context_type: Type of context (e.g., 'security_critical', 'informational')
            metadata: Additional context-specific metadata

        Returns:
            Appropriate confidence threshold for the context
        """
        # Base threshold from configuration
        threshold = self.default_confidence_threshold

        # Adjust based on context type
        context_adjustments = {
            "security_critical": 0.2,  # Higher threshold for security critical contexts
            "experimental": -0.15,  # Lower threshold for experimental contexts
            "informational": -0.1,  # Lower threshold for informational contexts
            "production": 0.1,  # Higher threshold for production contexts
            "research": -0.2,  # Lower threshold for research contexts
        }

        # Apply context type adjustment
        if context_type in context_adjustments:
            threshold += context_adjustments[context_type]

        # Apply metadata-specific adjustments
        if metadata:
            # Adjust for data sensitivity if specified
            if "data_sensitivity" in metadata:
                sensitivity = metadata["data_sensitivity"]
                if sensitivity == "high":
                    threshold += 0.15
                elif sensitivity == "medium":
                    threshold += 0.05
                elif sensitivity == "low":
                    threshold -= 0.05

            # Adjust for user expertise if specified
            if "user_expertise" in metadata:
                expertise = metadata["user_expertise"]
                if expertise == "expert":
                    threshold -= 0.1  # Experts can work with more uncertain data
                elif expertise == "beginner":
                    threshold += 0.1  # Beginners need more certain data

        # Ensure threshold is in valid range
        return max(0.1, min(0.95, threshold))
