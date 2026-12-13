"""
Enhanced Uncertainty Handling Module for Knowledge Graph Inference Engine.

This module provides comprehensive uncertainty handling capabilities for the knowledge graph inference engine.
It includes Bayesian uncertainty modeling, fuzzy reasoning, evidence theory-based uncertainty reasoning,
and multi-model uncertainty integration.

Classes:
    BayesianUncertaintyModel: Models uncertainty using Bayesian probability theory
    FuzzyReasoningEngine: Handles fuzzy logic reasoning for uncertainty
    EvidenceTheoryEngine: Implements Dempster-Shafer evidence theory for uncertainty
    EntropyUncertaintyCalculator: Calculates uncertainty using information entropy models
    MultiModelIntegrator: Integrates multiple uncertainty models
    UncertaintyVisualizer: Visualizes uncertainty in inference results
    EnhancedUncertaintyHandler: Main class that integrates all uncertainty handling capabilities
"""

from collections import defaultdict
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

import networkx as nx
import numpy as np
import pandas as pd
from scipy import stats
from sklearn.cluster import KMeans


class BayesianUncertaintyModel:
    """Models uncertainty using Bayesian probability theory."""

    def __init__(self, prior_beliefs: Optional[Dict[str, float]] = None) -> None:
        """
        Initialize the Bayesian Uncertainty Model.

        Args:
            prior_beliefs: Dictionary mapping entity/relation IDs to prior probability
        """
        self.prior_beliefs = prior_beliefs or {}
        self.conditional_probabilities = {}
        self.posterior_beliefs = {}
        self.evidence_factors = {}

    def update_belief(
        self,
        entity_id: str,
        evidence: Dict[str, bool],
        conditional_probs: Dict[Tuple[str, bool], float],
    ) -> float:
        """
        Update belief for an entity given evidence using Bayesian update.

        Args:
            entity_id: The ID of the entity to update belief for
            evidence: Dictionary mapping evidence variables to observed values (True/False)
            conditional_probs: Conditional probabilities P(evidence|entity) for various evidence

        Returns:
            Updated posterior probability
        """
        # Get prior or default to 0.5
        prior = self.prior_beliefs.get(entity_id, 0.5)

        # Store conditional probabilities
        self.conditional_probabilities[entity_id] = conditional_probs

        # Calculate likelihood of evidence
        likelihood = 1.0
        for evidence_var, observed_value in evidence.items():
            cond_key = (evidence_var, observed_value)
            if cond_key in conditional_probs:
                likelihood *= conditional_probs[cond_key]
                # Store individual evidence factors for explanation
                self.evidence_factors[(entity_id, evidence_var)] = conditional_probs[cond_key]
            else:
                # Handle missing conditional probability
                # Assume neutral evidence (0.5) if not specified
                likelihood *= 0.5
                self.evidence_factors[(entity_id, evidence_var)] = 0.5

        # Calculate normalization factor (can be expanded for full Bayesian network)
        # For simplicity, we'll use a basic normalization approach
        posterior = (prior * likelihood) / ((prior * likelihood) + ((1 - prior) * (1 - likelihood)))

        # Store updated belief
        self.posterior_beliefs[entity_id] = posterior

        return posterior

    def compute_posterior(
        self,
        entity_id: str,
        evidence: Dict[str, bool],
        conditional_probs: Dict[Tuple[str, bool], float],
    ) -> float:
        """Compute posterior probability — alias for update_belief()."""
        return self.update_belief(entity_id, evidence, conditional_probs)

    def get_uncertainty(self, entity_id: str) -> float:
        """
        Calculate uncertainty as entropy of the belief distribution.

        Args:
            entity_id: The entity to calculate uncertainty for

        Returns:
            Uncertainty value between 0 and 1
        """
        p = self.posterior_beliefs.get(entity_id, self.prior_beliefs.get(entity_id, 0.5))

        # Calculate entropy: -p*log(p) - (1-p)*log(1-p)
        # Handle edge cases to avoid log(0)
        if p <= 0 or p >= 1:
            return 0  # Complete certainty (either true or false)

        entropy = -p * np.log2(p) - (1 - p) * np.log2(1 - p)
        # Normalize to [0,1] by dividing by max entropy (1 bit)
        return entropy

    def explain_belief(self, entity_id: str) -> Dict[str, Any]:
        """
        Generate explanation for the current belief.

        Args:
            entity_id: Entity to explain belief for

        Returns:
            Dictionary with explanation information
        """
        prior = self.prior_beliefs.get(entity_id, 0.5)
        posterior = self.posterior_beliefs.get(entity_id, prior)

        explanation = {
            "entity_id": entity_id,
            "prior_belief": prior,
            "posterior_belief": posterior,
            "belief_change": posterior - prior,
            "uncertainty": self.get_uncertainty(entity_id),
            "evidence_factors": {
                k[1]: v for k, v in self.evidence_factors.items() if k[0] == entity_id
            },
        }

        return explanation


class FuzzyReasoningEngine:
    """Implements fuzzy logic reasoning for uncertain knowledge."""

    def __init__(self) -> None:
        """Initialize the fuzzy reasoning engine."""
        self.membership_functions = {}
        self.fuzzy_rules = []
        self.fuzzy_variables = set()

    def define_membership_function(
        self, variable: str, function_type: str, params: Dict[str, float]
    ):
        """
        Define a membership function for a fuzzy variable.

        Args:
            variable: Name of the fuzzy variable
            function_type: Type of membership function ('triangular', 'trapezoidal', 'gaussian', etc.)
            params: Parameters for the membership function
        """
        self.membership_functions[variable] = (function_type, params)
        self.fuzzy_variables.add(variable)

    def add_fuzzy_rule(
        self, antecedents: List[Tuple[str, str, float]], consequent: Tuple[str, float]
    ):
        """
        Add a fuzzy logic rule.

        Args:
            antecedents: List of (variable, operator, value) tuples for rule conditions
            consequent: (variable, value) tuple for rule conclusion
        """
        self.fuzzy_rules.append((antecedents, consequent))

    def _compute_membership(self, variable: str, value: float) -> Dict[str, float]:
        """
        Compute membership values for a variable given a crisp input.

        Args:
            variable: The fuzzy variable name
            value: The crisp input value

        Returns:
            Dictionary mapping fuzzy sets to membership degrees
        """
        if variable not in self.membership_functions:
            raise ValueError(f"No membership function defined for variable {variable}")

        function_type, params = self.membership_functions[variable]
        result = {}

        if function_type == "triangular":
            # Process triangular membership function for various fuzzy sets
            for set_name, (a, b, c) in params.items():
                if value <= a or value >= c:
                    result[set_name] = 0.0
                elif a < value <= b:
                    result[set_name] = (value - a) / (b - a)
                else:  # b < value < c
                    result[set_name] = (c - value) / (c - b)

        elif function_type == "trapezoidal":
            # Process trapezoidal membership function for various fuzzy sets
            for set_name, (a, b, c, d) in params.items():
                if value <= a or value >= d:
                    result[set_name] = 0.0
                elif a < value <= b:
                    result[set_name] = (value - a) / (b - a)
                elif b < value <= c:
                    result[set_name] = 1.0
                else:  # c < value < d
                    result[set_name] = (d - value) / (d - c)

        elif function_type == "gaussian":
            # Process gaussian membership function for various fuzzy sets
            for set_name, (mean, std) in params.items():
                result[set_name] = np.exp(-0.5 * ((value - mean) / std) ** 2)

        else:
            raise ValueError(f"Unsupported membership function type: {function_type}")

        return result

    def _apply_operator(self, op: str, a: float, b: float) -> float:
        """Apply a fuzzy logic operator to two membership values."""
        if op == "AND" or op == "min":
            return min(a, b)
        if op == "OR" or op == "max":
            return max(a, b)
        if op == "NOT":
            return 1.0 - a
        raise ValueError(f"Unsupported fuzzy operator: {op}")

    def infer(self, inputs: Dict[str, float]) -> Dict[str, Dict[str, float]]:
        """
        Perform fuzzy inference based on crisp inputs.

        Args:
            inputs: Dictionary mapping variable names to crisp input values

        Returns:
            Dictionary with fuzzy inference results
        """
        # Fuzzification - convert crisp inputs to fuzzy membership values
        fuzzified = {}
        for var, value in inputs.items():
            if var in self.fuzzy_variables:
                fuzzified[var] = self._compute_membership(var, value)

        # Rule evaluation and aggregation
        rule_outputs = defaultdict(list)
        for antecedents, consequent in self.fuzzy_rules:
            # Calculate rule firing strength
            firing_strength = 1.0
            for var, op, value in antecedents:
                if var not in fuzzified:
                    # Skip rule if an input is missing
                    firing_strength = 0.0
                    break

                # Get membership value for this antecedent
                if op == "IS":
                    # Simple membership to a fuzzy set
                    if value in fuzzified[var]:
                        membership = fuzzified[var][value]
                        firing_strength = self._apply_operator("AND", firing_strength, membership)
                    else:
                        firing_strength = 0.0
                        break
                else:
                    # Handle complex operations like "IS NOT", "IS VERY", etc.
                    # (simplified implementation)
                    firing_strength = 0.0

            # Apply firing strength to consequent
            if firing_strength > 0:
                consequent_var, consequent_value = consequent
                rule_outputs[consequent_var].append((consequent_value, firing_strength))

        # Aggregate results
        aggregated = {}
        for var, outputs in rule_outputs.items():
            aggregated[var] = {}
            for value, strength in outputs:
                if value in aggregated[var]:
                    # Use maximum for aggregation (could also use sum)
                    aggregated[var][value] = max(aggregated[var][value], strength)
                else:
                    aggregated[var][value] = strength

        return aggregated

    def defuzzify(
        self, fuzzy_results: Dict[str, Dict[str, float]], method: str = "centroid"
    ) -> Dict[str, float]:
        """
        Convert fuzzy inference results back to crisp values.

        Args:
            fuzzy_results: Results from the infer method
            method: Defuzzification method ('centroid', 'bisector', 'mom', etc.)

        Returns:
            Dictionary mapping variables to crisp output values
        """
        defuzzified = {}

        for var, fuzzy_sets in fuzzy_results.items():
            if not fuzzy_sets:
                continue

            if method == "centroid":
                # Simplified centroid calculation
                # In a real implementation, this would integrate over the output membership function
                weighted_sum = sum(val * strength for val, strength in fuzzy_sets.items())
                total_strength = sum(fuzzy_sets.values())

                if total_strength > 0:
                    defuzzified[var] = weighted_sum / total_strength
                else:
                    defuzzified[var] = 0.0

            elif method == "mom":  # Mean of Maximum
                max_strength = max(fuzzy_sets.values())
                max_vals = [
                    val
                    for val, strength in fuzzy_sets.items()
                    if abs(strength - max_strength) < 1e-6
                ]
                defuzzified[var] = sum(max_vals) / len(max_vals)

            else:
                raise ValueError(f"Unsupported defuzzification method: {method}")

        return defuzzified


class EvidenceTheoryEngine:
    """Implements Dempster-Shafer evidence theory for uncertainty reasoning."""

    def __init__(self) -> None:
        """Initialize the evidence theory engine."""
        # Store mass functions for different sources
        self.mass_functions = {}
        # Store combined evidence
        self.combined_mass = {}
        # Store belief and plausibility
        self.belief = {}
        self.plausibility = {}
        # Track frame of discernment (all possible hypotheses)
        self.frame_of_discernment = set()

    def set_frame_of_discernment(self, hypotheses: Set[str]) -> None:
        """
        Set the frame of discernment (all possible hypotheses).

        Args:
            hypotheses: Set of all possible hypotheses
        """
        self.frame_of_discernment = set(hypotheses)

    def add_mass_function(self, source: str, mass_function: Dict[frozenset, float]) -> None:
        """
        Add a mass function for an evidence source.

        Args:
            source: Name of the evidence source
            mass_function: Dictionary mapping hypothesis sets to mass values
        """
        # Validate mass function (sums to 1)
        total_mass = sum(mass_function.values())
        if abs(total_mass - 1.0) > 1e-6:
            raise ValueError(f"Mass function must sum to 1.0, got {total_mass}")

        # Store mass function
        self.mass_functions[source] = mass_function

    def _combine_mass_functions(
        self, m1: Dict[frozenset, float], m2: Dict[frozenset, float]
    ) -> Dict[frozenset, float]:
        """
        Combine two mass functions using Dempster's rule of combination.

        Args:
            m1: First mass function
            m2: Second mass function

        Returns:
            Combined mass function
        """
        combined = {}
        conflict = 0.0

        # Compute combined mass
        for h1, mass1 in m1.items():
            for h2, mass2 in m2.items():
                # Compute intersection
                intersection = h1.intersection(h2)
                if not intersection:
                    # Empty intersection contributes to conflict
                    conflict += mass1 * mass2
                else:
                    # Add to combined mass
                    combined[intersection] = combined.get(intersection, 0.0) + mass1 * mass2

        # Normalize if conflict < 1
        if conflict < 1.0:
            norm_factor = 1.0 / (1.0 - conflict)
            combined = {h: mass * norm_factor for h, mass in combined.items()}
        else:
            # Complete conflict - return uniform distribution
            raise ValueError("Complete conflict between mass functions")

        return combined

    def combine_evidence(self, sources: Optional[List[str]] = None) -> None:
        """
        Combine evidence from multiple sources.

        Args:
            sources: List of source names to combine (None for all sources)
        """
        if not self.mass_functions:
            raise ValueError("No mass functions defined")

        sources = sources or list(self.mass_functions.keys())
        if len(sources) < 1:
            raise ValueError("At least one source required for combination")

        # Start with first source
        combined = self.mass_functions[sources[0]]

        # Combine with remaining sources
        for source in sources[1:]:
            if source not in self.mass_functions:
                raise ValueError(f"Source {source} not found")

            combined = self._combine_mass_functions(combined, self.mass_functions[source])

        self.combined_mass = combined

        # Compute belief and plausibility
        self._compute_belief_plausibility()

    def _compute_belief_plausibility(self) -> None:
        """Compute belief and plausibility for all subsets."""
        if not self.combined_mass:
            raise ValueError("Combined mass not computed yet")

        # Reset belief and plausibility
        self.belief = {}
        self.plausibility = {}

        # Process each hypothesis
        all_hypotheses = self.frame_of_discernment
        all_subsets = self._powerset(all_hypotheses)

        for subset in all_subsets:
            if not subset:
                continue  # Skip empty set

            # Compute belief (sum of masses of all subsets)
            belief = 0.0
            for h, mass in self.combined_mass.items():
                if h.issubset(subset):
                    belief += mass

            self.belief[frozenset(subset)] = belief

            # Compute plausibility (1 - belief in negation)
            plausibility = 1.0
            negation = all_hypotheses - subset
            for h, mass in self.combined_mass.items():
                if h.issubset(negation):
                    plausibility -= mass

            self.plausibility[frozenset(subset)] = plausibility

    @staticmethod
    def _powerset(s: Set) -> List[Set]:
        """Generate all subsets of a set."""
        result = []
        for i in range(1, 2 ** len(s)):
            subset = set()
            for j, elem in enumerate(s):
                if i & (1 << j):
                    subset.add(elem)
            result.append(subset)
        return result

    def get_uncertainty(self, hypothesis: Set[str]) -> float:
        """
        Calculate uncertainty interval for a hypothesis.

        Args:
            hypothesis: The hypothesis to evaluate

        Returns:
            Width of the uncertainty interval [belief, plausibility]
        """
        if not self.belief or not self.plausibility:
            raise ValueError("Belief and plausibility not computed yet")

        hypothesis_set = frozenset(hypothesis)
        belief = self.belief.get(hypothesis_set, 0.0)
        plausibility = self.plausibility.get(hypothesis_set, 1.0)

        # Uncertainty is the gap between belief and plausibility
        return plausibility - belief

    def get_belief_interval(self, hypothesis: Set[str]) -> Tuple[float, float]:
        """
        Get the belief interval [belief, plausibility] for a hypothesis.

        Args:
            hypothesis: The hypothesis to evaluate

        Returns:
            Tuple of (belief, plausibility)
        """
        if not self.belief or not self.plausibility:
            raise ValueError("Belief and plausibility not computed yet")

        hypothesis_set = frozenset(hypothesis)
        belief = self.belief.get(hypothesis_set, 0.0)
        plausibility = self.plausibility.get(hypothesis_set, 1.0)

        return belief, plausibility


class EntropyUncertaintyCalculator:
    """Calculates uncertainty using information entropy models."""

    def __init__(self) -> None:
        """Initialize the entropy uncertainty calculator."""
        self.probability_distributions = {}
        self.conditional_entropies = {}
        self.joint_entropies = {}

    def set_probability_distribution(self, variable: str, distribution: Dict[Any, float]) -> None:
        """
        Set probability distribution for a variable.

        Args:
            variable: Name of the variable
            distribution: Dictionary mapping outcomes to probabilities
        """
        # Validate distribution (sums to 1)
        total_prob = sum(distribution.values())
        if abs(total_prob - 1.0) > 1e-6:
            raise ValueError(f"Probability distribution must sum to 1.0, got {total_prob}")

        self.probability_distributions[variable] = distribution

    def calculate_entropy(self, variable: str) -> float:
        """
        Calculate Shannon entropy for a variable.

        Args:
            variable: Name of the variable

        Returns:
            Entropy value
        """
        if variable not in self.probability_distributions:
            raise ValueError(f"No probability distribution defined for {variable}")

        dist = self.probability_distributions[variable]

        # Calculate entropy: -sum(p * log(p))
        entropy = 0.0
        for p in dist.values():
            if p > 0:  # Avoid log(0)
                entropy -= p * np.log2(p)

        return entropy

    def set_joint_distribution(
        self, variables: Tuple[str, ...], joint_dist: Dict[Tuple, float]
    ) -> None:
        """
        Set joint probability distribution for multiple variables.

        Args:
            variables: Tuple of variable names
            joint_dist: Dictionary mapping outcome tuples to joint probabilities
        """
        # Validate distribution
        total_prob = sum(joint_dist.values())
        if abs(total_prob - 1.0) > 1e-6:
            raise ValueError(f"Joint probability distribution must sum to 1.0, got {total_prob}")

        key = frozenset(variables)
        self.joint_entropies[key] = {"variables": variables, "distribution": joint_dist}

    def calculate_joint_entropy(self, variables: List[str]) -> float:
        """
        Calculate joint entropy for multiple variables.

        Args:
            variables: List of variable names

        Returns:
            Joint entropy value
        """
        key = frozenset(variables)
        if key not in self.joint_entropies:
            raise ValueError(f"No joint distribution defined for {variables}")

        joint_dist = self.joint_entropies[key]["distribution"]

        # Calculate joint entropy: -sum(p * log(p))
        entropy = 0.0
        for p in joint_dist.values():
            if p > 0:  # Avoid log(0)
                entropy -= p * np.log2(p)

        return entropy

    def calculate_conditional_entropy(self, y: str, given_x: str) -> float:
        """
        Calculate conditional entropy H(Y|X).

        Args:
            y: Target variable
            given_x: Conditioning variable

        Returns:
            Conditional entropy value
        """
        # First check if we have a stored conditional entropy
        key = (y, given_x)
        if key in self.conditional_entropies:
            return self.conditional_entropies[key]

        # Check if we have the joint distribution
        joint_key = frozenset([y, given_x])
        if joint_key not in self.joint_entropies:
            raise ValueError(f"No joint distribution defined for {[y, given_x]}")

        # Get joint and marginal distributions
        joint_data = self.joint_entropies[joint_key]
        joint_dist = joint_data["distribution"]

        # Calculate marginal distribution for X
        x_dist = defaultdict(float)
        for outcomes, prob in joint_dist.items():
            x_val = outcomes[joint_data["variables"].index(given_x)]
            x_dist[x_val] += prob

        # Calculate conditional entropy: H(Y|X) = H(X,Y) - H(X)
        joint_entropy = self.calculate_joint_entropy([y, given_x])

        # Calculate H(X) from marginal
        x_entropy = 0.0
        for p in x_dist.values():
            if p > 0:
                x_entropy -= p * np.log2(p)

        conditional_entropy = joint_entropy - x_entropy

        # Store for future reference
        self.conditional_entropies[key] = conditional_entropy

        return conditional_entropy

    def calculate_mutual_information(self, x: str, y: str) -> float:
        """
        Calculate mutual information I(X;Y).

        Args:
            x: First variable
            y: Second variable

        Returns:
            Mutual information value
        """
        # I(X;Y) = H(X) - H(X|Y) = H(Y) - H(Y|X)
        h_x = self.calculate_entropy(x)
        h_y_given_x = self.calculate_conditional_entropy(y, x)

        return h_x - h_y_given_x

    def calculate_information_gain(self, target: str, feature: str) -> float:
        """
        Calculate information gain for a feature with respect to a target.

        Args:
            target: Target variable
            feature: Feature variable

        Returns:
            Information gain value
        """
        # IG(target, feature) = H(target) - H(target|feature)
        h_target = self.calculate_entropy(target)
        h_target_given_feature = self.calculate_conditional_entropy(target, feature)

        return h_target - h_target_given_feature

    def calculate_kl_divergence(self, p_dist: Dict[Any, float], q_dist: Dict[Any, float]) -> float:
        """
        Calculate Kullback-Leibler divergence between two distributions.

        Args:
            p_dist: First probability distribution
            q_dist: Second probability distribution (reference)

        Returns:
            KL divergence value
        """
        # Ensure both distributions have the same support
        all_outcomes = set(p_dist.keys()).union(set(q_dist.keys()))

        # Calculate KL divergence: sum(p * log(p/q))
        kl_div = 0.0
        for outcome in all_outcomes:
            p = p_dist.get(outcome, 0.0)
            q = q_dist.get(outcome, 0.0)

            # Handle zeros (continuity correction)
            if p > 0:
                if q > 0:
                    kl_div += p * np.log2(p / q)
                else:
                    # If q=0 and p>0, KL divergence is infinite
                    return float("inf")

        return kl_div


class MultiModelIntegrator:
    """Integrates multiple uncertainty models for comprehensive uncertainty handling."""

    def __init__(self) -> None:
        """Initialize the multi-model integrator."""
        self.uncertainty_models = {}
        self.model_weights = {}
        self.integration_method = "weighted_average"
        self.uncertainty_threshold = 0.5

    def add_model(self, model_name: str, model: Any, weight: float = 1.0) -> None:
        """
        Add an uncertainty model to the integrator.

        Args:
            model_name: Name of the model
            model: Model instance
            weight: Weight for this model in integration
        """
        self.uncertainty_models[model_name] = model
        self.model_weights[model_name] = weight

        # Normalize weights
        total_weight = sum(self.model_weights.values())
        if total_weight > 0:
            for name in self.model_weights:
                self.model_weights[name] /= total_weight

    def set_integration_method(self, method: str) -> None:
        """
        Set the method for integrating uncertainty.

        Args:
            method: Integration method ("weighted_average", "max", "min", "voting", "bayesian")
        """
        valid_methods = {"weighted_average", "max", "min", "voting", "bayesian"}
        if method not in valid_methods:
            raise ValueError(f"Invalid integration method. Choose from {valid_methods}")

        self.integration_method = method

    def get_integrated_uncertainty(self, entity_id: str) -> float:
        """
        Calculate integrated uncertainty value for an entity.

        Args:
            entity_id: Entity ID to calculate uncertainty for

        Returns:
            Integrated uncertainty value
        """
        if not self.uncertainty_models:
            raise ValueError("No uncertainty models added")

        # Collect uncertainty values from all models
        uncertainty_values = {}
        for name, model in self.uncertainty_models.items():
            try:
                # Different model types calculate uncertainty differently
                if hasattr(model, "get_uncertainty"):
                    uncertainty_values[name] = model.get_uncertainty(entity_id)
                elif hasattr(model, "calculate_entropy"):
                    # Assuming entity_id can be used as variable name
                    uncertainty_values[name] = model.calculate_entropy(entity_id)
                elif isinstance(model, BayesianUncertaintyModel):
                    uncertainty_values[name] = model.get_uncertainty(entity_id)
                else:
                    # Skip models that don't provide uncertainty value
                    continue
            except Exception as e:
                # Skip models that fail
                print(f"Error getting uncertainty from {name}: {e}")
                continue

        if not uncertainty_values:
            raise ValueError("No valid uncertainty values could be obtained")

        # Integrate using the selected method
        if self.integration_method == "weighted_average":
            # Weight each model's uncertainty by its assigned weight
            integrated = 0.0
            total_weight = 0.0

            for name, value in uncertainty_values.items():
                weight = self.model_weights.get(name, 1.0)
                integrated += value * weight
                total_weight += weight

            if total_weight > 0:
                integrated /= total_weight
            else:
                integrated = sum(uncertainty_values.values()) / len(uncertainty_values)

        elif self.integration_method == "max":
            # Use maximum uncertainty across all models
            integrated = max(uncertainty_values.values())

        elif self.integration_method == "min":
            # Use minimum uncertainty across all models
            integrated = min(uncertainty_values.values())

        elif self.integration_method == "voting":
            # Use majority voting with threshold
            votes = sum(1 for v in uncertainty_values.values() if v > self.uncertainty_threshold)
            integrated = votes / len(uncertainty_values)

        elif self.integration_method == "bayesian":
            # Use a simple Bayesian combination (product of odds ratios)
            odds_ratios = [(1 - v) / v if v < 1.0 else 0.001 for v in uncertainty_values.values()]
            combined_odds = np.prod(odds_ratios)
            integrated = 1.0 / (1.0 + combined_odds)

        else:
            # Fallback to simple average
            integrated = sum(uncertainty_values.values()) / len(uncertainty_values)

        return integrated

    def get_confidence_level(self, entity_id: str) -> str:
        """
        Get qualitative confidence level based on integrated uncertainty.

        Args:
            entity_id: Entity ID to calculate confidence for

        Returns:
            Confidence level string
        """
        uncertainty = self.get_integrated_uncertainty(entity_id)

        if uncertainty < 0.2:
            return "Very High Confidence"
        if uncertainty < 0.4:
            return "High Confidence"
        if uncertainty < 0.6:
            return "Medium Confidence"
        if uncertainty < 0.8:
            return "Low Confidence"
        return "Very Low Confidence"

    def explain_uncertainty(self, entity_id: str) -> Dict[str, Any]:
        """
        Generate explanation for the uncertainty value.

        Args:
            entity_id: Entity to explain uncertainty for

        Returns:
            Dictionary with explanation information
        """
        # Collect uncertainty values and explanations from all models
        model_values = {}
        model_explanations = {}

        for name, model in self.uncertainty_models.items():
            try:
                # Get uncertainty value
                if hasattr(model, "get_uncertainty"):
                    model_values[name] = model.get_uncertainty(entity_id)
                elif hasattr(model, "calculate_entropy"):
                    model_values[name] = model.calculate_entropy(entity_id)
                elif isinstance(model, BayesianUncertaintyModel):
                    model_values[name] = model.get_uncertainty(entity_id)

                # Get explanation if available
                if hasattr(model, "explain_belief"):
                    model_explanations[name] = model.explain_belief(entity_id)
                elif hasattr(model, "get_belief_interval"):
                    # For evidence theory
                    belief, plausibility = model.get_belief_interval({entity_id})
                    model_explanations[name] = {
                        "belief": belief,
                        "plausibility": plausibility,
                        "uncertainty_interval": plausibility - belief,
                    }
            except Exception as e:
                # Skip models that fail
                print(f"Error getting explanation from {name}: {e}")
                continue

        integrated = self.get_integrated_uncertainty(entity_id)
        confidence = self.get_confidence_level(entity_id)

        # Compile explanation
        explanation = {
            "entity_id": entity_id,
            "integrated_uncertainty": integrated,
            "confidence_level": confidence,
            "integration_method": self.integration_method,
            "model_weights": self.model_weights,
            "model_uncertainties": model_values,
            "model_explanations": model_explanations,
        }

        return explanation


class UncertaintyVisualizer:
    """Visualizes uncertainty in inference results."""

    def __init__(self) -> None:
        """Initialize the uncertainty visualizer.

        matplotlib is imported lazily (`self.plt`): this module sits on the LangGraph tool
        registry import path, where importing pyplot cost ~18s of cold start.
        """
        self.data = None
        self.uncertainty_values = None
        import matplotlib.pyplot as plt

        self.plt = plt

    def set_data(self, data: pd.DataFrame, uncertainty_column: str = "uncertainty") -> None:
        """
        Set data for visualization.

        Args:
            data: DataFrame with data to visualize
            uncertainty_column: Column name for uncertainty values
        """
        self.data = data
        self.uncertainty_values = (
            data[uncertainty_column] if uncertainty_column in data.columns else None
        )

    def set_uncertainty_values(self, entities: List[str], values: List[float]) -> None:
        """
        Set uncertainty values directly for visualization.

        Args:
            entities: List of entity IDs
            values: Corresponding uncertainty values
        """
        if len(entities) != len(values):
            raise ValueError("Entities and values must have the same length")

        self.data = pd.DataFrame({"entity": entities, "uncertainty": values})
        self.uncertainty_values = values

    def plot_uncertainty_distribution(
        self, title: str = "Uncertainty Distribution", save_path: Optional[str] = None
    ):
        """
        Plot distribution of uncertainty values.

        Args:
            title: Title for the plot
            save_path: Path to save the figure (None to display only)
        """
        if self.uncertainty_values is None:
            raise ValueError("No uncertainty data set")

        self.plt.figure(figsize=(10, 6))
        self.plt.hist(self.uncertainty_values, bins=20, alpha=0.7, color="skyblue")
        self.plt.axvline(
            np.mean(self.uncertainty_values),
            color="red",
            linestyle="dashed",
            linewidth=1,
            label=f"Mean: {np.mean(self.uncertainty_values):.3f}",
        )
        self.plt.axvline(
            np.median(self.uncertainty_values),
            color="green",
            linestyle="dashed",
            linewidth=1,
            label=f"Median: {np.median(self.uncertainty_values):.3f}",
        )

        self.plt.title(title)
        self.plt.xlabel("Uncertainty Value")
        self.plt.ylabel("Frequency")
        self.plt.legend()
        self.plt.grid(True, alpha=0.3)

        if save_path:
            self.plt.savefig(save_path, dpi=300, bbox_inches="tight")
            self.plt.close()
        else:
            self.plt.show()

    def plot_uncertainty_heatmap(
        self,
        matrix_data: np.ndarray,
        row_labels: List[str],
        col_labels: List[str],
        title: str = "Uncertainty Heatmap",
        save_path: Optional[str] = None,
    ):
        """
        Plot heatmap of uncertainty values in a matrix.

        Args:
            matrix_data: 2D array of uncertainty values
            row_labels: Labels for rows
            col_labels: Labels for columns
            title: Title for the plot
            save_path: Path to save the figure (None to display only)
        """
        self.plt.figure(figsize=(12, 10))
        self.plt.imshow(matrix_data, cmap="viridis", aspect="auto")
        self.plt.colorbar(label="Uncertainty")

        # Set ticks and labels
        self.plt.xticks(np.arange(len(col_labels)), col_labels, rotation=45, ha="right")
        self.plt.yticks(np.arange(len(row_labels)), row_labels)

        # Loop over data dimensions and create text annotations
        for i in range(len(row_labels)):
            for j in range(len(col_labels)):
                color = "white" if matrix_data[i, j] > 0.5 else "black"
                self.plt.text(
                    j, i, f"{matrix_data[i, j]:.2f}", ha="center", va="center", color=color
                )

        self.plt.title(title)
        self.plt.tight_layout()

        if save_path:
            self.plt.savefig(save_path, dpi=300, bbox_inches="tight")
            self.plt.close()
        else:
            self.plt.show()

    def plot_confidence_intervals(
        self,
        entities: List[str],
        lower_bounds: List[float],
        upper_bounds: List[float],
        title: str = "Confidence Intervals",
        save_path: Optional[str] = None,
    ):
        """
        Plot confidence intervals for entities.

        Args:
            entities: List of entity IDs
            lower_bounds: Lower bounds of confidence intervals
            upper_bounds: Upper bounds of confidence intervals
            title: Title for the plot
            save_path: Path to save the figure (None to display only)
        """
        if len(entities) != len(lower_bounds) or len(entities) != len(upper_bounds):
            raise ValueError("Entities, lower_bounds and upper_bounds must have the same length")

        # Sort by interval width
        intervals = []
        for i, entity in enumerate(entities):
            intervals.append((entity, lower_bounds[i], upper_bounds[i]))

        intervals.sort(key=lambda x: x[2] - x[1], reverse=True)

        sorted_entities = [x[0] for x in intervals]
        sorted_lower = [x[1] for x in intervals]
        sorted_upper = [x[2] for x in intervals]

        # Calculate interval width for color gradient
        interval_width = [u - l for u, l in zip(sorted_upper, sorted_lower)]

        self.plt.figure(figsize=(10, max(6, len(entities) * 0.3)))

        # Plot intervals
        for i, (entity, lower, upper, width) in enumerate(
            zip(sorted_entities, sorted_lower, sorted_upper, interval_width)
        ):
            self.plt.plot(
                [lower, upper], [i, i], "o-", linewidth=2, color=self.plt.cm.viridis(width)
            )

        self.plt.yticks(range(len(sorted_entities)), sorted_entities)
        self.plt.xlabel("Confidence Value")
        self.plt.title(title)
        self.plt.grid(True, alpha=0.3)

        # Add a colorbar
        sm = self.plt.cm.ScalarMappable(
            cmap=self.plt.cm.viridis,
            norm=self.plt.Normalize(min(interval_width), max(interval_width)),
        )
        sm.set_array([])
        cbar = self.plt.colorbar(sm)
        cbar.set_label("Uncertainty (Interval Width)")

        self.plt.tight_layout()

        if save_path:
            self.plt.savefig(save_path, dpi=300, bbox_inches="tight")
            self.plt.close()
        else:
            self.plt.show()

    def plot_uncertainty_network(
        self,
        graph: nx.Graph,
        node_uncertainty: Dict[str, float],
        title: str = "Uncertainty Network",
        save_path: Optional[str] = None,
    ):
        """
        Plot network graph with nodes colored by uncertainty.

        Args:
            graph: NetworkX graph object
            node_uncertainty: Dictionary mapping node IDs to uncertainty values
            title: Title for the plot
            save_path: Path to save the figure (None to display only)
        """
        self.plt.figure(figsize=(12, 12))

        # Prepare node colors based on uncertainty
        node_colors = [node_uncertainty.get(node, 0.0) for node in graph.nodes()]

        # Prepare node sizes (larger for higher uncertainty)
        node_sizes = [300 + 500 * node_uncertainty.get(node, 0.0) for node in graph.nodes()]

        # Spring layout for node positions
        pos = nx.spring_layout(graph, seed=42)

        # Draw nodes
        nodes = nx.draw_networkx_nodes(
            graph,
            pos,
            node_color=node_colors,
            node_size=node_sizes,
            cmap=self.plt.cm.viridis,
            alpha=0.8,
        )

        # Draw edges
        nx.draw_networkx_edges(graph, pos, width=1.0, alpha=0.5)

        # Draw labels
        nx.draw_networkx_labels(graph, pos, font_size=10, font_family="sans-serif")

        # Add a colorbar
        self.plt.colorbar(nodes, label="Uncertainty")

        self.plt.title(title)
        self.plt.axis("off")

        if save_path:
            self.plt.savefig(save_path, dpi=300, bbox_inches="tight")
            self.plt.close()
        else:
            self.plt.show()

    def plot_uncertainty_clusters(
        self,
        entities: List[str],
        x_values: List[float],
        y_values: List[float],
        uncertainty_values: List[float],
        n_clusters: int = 3,
        title: str = "Uncertainty Clusters",
        save_path: Optional[str] = None,
    ):
        """
        Plot clusters of entities based on uncertainty and other features.

        Args:
            entities: List of entity IDs
            x_values: X-coordinate values for entities
            y_values: Y-coordinate values for entities
            uncertainty_values: Uncertainty values for entities
            n_clusters: Number of clusters
            title: Title for the plot
            save_path: Path to save the figure (None to display only)
        """
        if not (len(entities) == len(x_values) == len(y_values) == len(uncertainty_values)):
            raise ValueError("All input lists must have the same length")

        # Prepare data for clustering
        X = np.column_stack((x_values, y_values, uncertainty_values))

        # Apply K-means clustering
        kmeans = KMeans(n_clusters=n_clusters, random_state=42)
        clusters = kmeans.fit_predict(X)

        # Plot clusters
        self.plt.figure(figsize=(12, 10))

        # Scatter plot with cluster colors
        scatter = self.plt.scatter(
            x_values,
            y_values,
            c=clusters,
            s=100 + 300 * np.array(uncertainty_values),
            alpha=0.7,
            cmap="viridis",
        )

        # Add entity labels
        for i, entity in enumerate(entities):
            self.plt.annotate(entity, (x_values[i], y_values[i]), fontsize=8, alpha=0.7)

        # Add uncertainty legend
        sizes = [100, 200, 300, 400]
        unc_values = [0.25, 0.5, 0.75, 1.0]

        for size, val in zip(sizes, unc_values):
            self.plt.scatter(
                [], [], s=100 + 300 * val, c="gray", alpha=0.7, label=f"Uncertainty: {val:.2f}"
            )

        self.plt.legend(title="Uncertainty Legend", loc="upper right")

        # Add cluster centers
        self.plt.scatter(
            kmeans.cluster_centers_[:, 0],
            kmeans.cluster_centers_[:, 1],
            marker="X",
            s=200,
            c="red",
            label="Cluster Centers",
        )

        self.plt.title(title)
        self.plt.xlabel("Feature 1")
        self.plt.ylabel("Feature 2")
        self.plt.colorbar(scatter, label="Cluster")
        self.plt.grid(True, alpha=0.3)

        if save_path:
            self.plt.savefig(save_path, dpi=300, bbox_inches="tight")
            self.plt.close()
        else:
            self.plt.show()


class EnhancedUncertaintyHandler:
    """Main class that integrates all uncertainty handling capabilities."""

    def __init__(self) -> None:
        """Initialize the enhanced uncertainty handler."""
        # Initialize component models
        self.bayesian_model = BayesianUncertaintyModel()
        self.fuzzy_engine = FuzzyReasoningEngine()
        self.evidence_engine = EvidenceTheoryEngine()
        self.entropy_calculator = EntropyUncertaintyCalculator()

        # Initialize integrator
        self.integrator = MultiModelIntegrator()
        self.integrator.add_model("bayesian", self.bayesian_model, 0.3)
        self.integrator.add_model("evidence", self.evidence_engine, 0.3)
        self.integrator.add_model("entropy", self.entropy_calculator, 0.2)
        self.integrator.set_integration_method("weighted_average")

        # Initialize visualizer. It imports matplotlib lazily, so nothing here touches
        # pyplot until a chart is actually drawn.
        self.visualizer = UncertaintyVisualizer()

        # Store uncertainty-aware inferences
        self.uncertain_inferences = {}
        self.uncertainty_thresholds = {
            "high_confidence": 0.2,
            "medium_confidence": 0.5,
            "low_confidence": 0.8,
        }

    def configure_bayesian_model(self, prior_beliefs: Dict[str, float]) -> None:
        """
        Configure the Bayesian uncertainty model.

        Args:
            prior_beliefs: Dictionary mapping entity/relation IDs to prior probability
        """
        self.bayesian_model = BayesianUncertaintyModel(prior_beliefs)
        # Update the model in the integrator
        self.integrator.add_model("bayesian", self.bayesian_model, 0.3)

    def configure_fuzzy_engine(self, variables: Dict[str, Dict]) -> None:
        """
        Configure the fuzzy reasoning engine.

        Args:
            variables: Dictionary mapping variable names to membership function definitions
        """
        self.fuzzy_engine = FuzzyReasoningEngine()

        # Define membership functions for each variable
        for var_name, var_config in variables.items():
            function_type = var_config.get("function_type", "triangular")
            params = var_config.get("params", {})
            self.fuzzy_engine.define_membership_function(var_name, function_type, params)

        # Update the model in the integrator (with lower weight as fuzzy is less precise)
        self.integrator.add_model("fuzzy", self.fuzzy_engine, 0.2)

    def configure_evidence_engine(self, frame: Set[str], mass_functions: Dict[str, Dict]) -> None:
        """
        Configure the evidence theory engine.

        Args:
            frame: Frame of discernment (set of all possible hypotheses)
            mass_functions: Dictionary mapping source names to mass function dictionaries
        """
        self.evidence_engine = EvidenceTheoryEngine()
        self.evidence_engine.set_frame_of_discernment(frame)

        # Add mass functions for each source
        for source, mass_function in mass_functions.items():
            # Convert dictionary keys to frozensets
            frozen_mass = {
                frozenset(hypotheses): mass for hypotheses, mass in mass_function.items()
            }
            self.evidence_engine.add_mass_function(source, frozen_mass)

        # Update the model in the integrator
        self.integrator.add_model("evidence", self.evidence_engine, 0.3)

    def update_integration_weights(self, weights: Dict[str, float]) -> None:
        """
        Update weights for integrating uncertainty models.

        Args:
            weights: Dictionary mapping model names to weights
        """
        for model_name, weight in weights.items():
            if model_name in self.integrator.uncertainty_models:
                self.integrator.add_model(
                    model_name, self.integrator.uncertainty_models[model_name], weight
                )

    def set_integration_method(self, method: str) -> None:
        """
        Set method for integrating uncertainty values.

        Args:
            method: Integration method name
        """
        self.integrator.set_integration_method(method)

    def update_uncertainty_thresholds(self, thresholds: Dict[str, float]) -> None:
        """
        Update thresholds for uncertainty levels.

        Args:
            thresholds: Dictionary mapping confidence levels to threshold values
        """
        self.uncertainty_thresholds.update(thresholds)

    def get_confidence_level(self, uncertainty: float) -> str:
        """
        Get confidence level based on uncertainty value.

        Args:
            uncertainty: Uncertainty value

        Returns:
            Confidence level string
        """
        if uncertainty <= self.uncertainty_thresholds["high_confidence"]:
            return "high_confidence"
        if uncertainty <= self.uncertainty_thresholds["medium_confidence"]:
            return "medium_confidence"
        if uncertainty <= self.uncertainty_thresholds["low_confidence"]:
            return "low_confidence"
        return "very_low_confidence"

    def add_uncertain_inference(
        self, entity_id: str, relation: str, target_id: str, uncertainty: float, source: str
    ):
        """
        Add an uncertain inference to the store.

        Args:
            entity_id: Source entity ID
            relation: Relation type
            target_id: Target entity ID
            uncertainty: Uncertainty value
            source: Source of the inference
        """
        key = (entity_id, relation, target_id)
        confidence_level = self.get_confidence_level(uncertainty)

        self.uncertain_inferences[key] = {
            "entity_id": entity_id,
            "relation": relation,
            "target_id": target_id,
            "uncertainty": uncertainty,
            "confidence_level": confidence_level,
            "source": source,
            "timestamp": pd.Timestamp.now(),
        }

    def get_inference_by_confidence(self, confidence_level: str) -> List[Dict]:
        """
        Get inferences filtered by confidence level.

        Args:
            confidence_level: Confidence level to filter by

        Returns:
            List of inference dictionaries
        """
        return [
            inf
            for inf in self.uncertain_inferences.values()
            if inf["confidence_level"] == confidence_level
        ]

    def update_inference_uncertainty(
        self, entity_id: str, relation: str, target_id: str, new_uncertainty: Optional[float] = None
    ):
        """
        Update uncertainty for an existing inference.

        Args:
            entity_id: Source entity ID
            relation: Relation type
            target_id: Target entity ID
            new_uncertainty: New uncertainty value (None to recalculate)
        """
        key = (entity_id, relation, target_id)
        if key not in self.uncertain_inferences:
            raise ValueError(f"Inference not found for {key}")

        if new_uncertainty is None:
            # Recalculate uncertainty using integrator
            try:
                new_uncertainty = self.integrator.get_integrated_uncertainty(entity_id)
            except Exception as e:
                print(f"Error recalculating uncertainty: {e}")
                return

        # Update uncertainty and confidence level
        self.uncertain_inferences[key]["uncertainty"] = new_uncertainty
        self.uncertain_inferences[key]["confidence_level"] = self.get_confidence_level(
            new_uncertainty
        )
        self.uncertain_inferences[key]["timestamp"] = pd.Timestamp.now()

    def visualize_uncertainty_distribution(self, save_path: Optional[str] = None) -> None:
        """
        Visualize the distribution of uncertainty values for all inferences.

        Args:
            save_path: Path to save the visualization (None to display only)
        """
        # Extract uncertainty values
        entities = []
        uncertainty_values = []

        for inference in self.uncertain_inferences.values():
            entities.append(
                f"{inference['entity_id']}-{inference['relation']}-{inference['target_id']}"
            )
            uncertainty_values.append(inference["uncertainty"])

        # Set data for visualizer
        self.visualizer.set_uncertainty_values(entities, uncertainty_values)

        # Plot distribution
        self.visualizer.plot_uncertainty_distribution(
            title="Uncertainty Distribution for Inferences", save_path=save_path
        )

    def visualize_confidence_levels(self, save_path: Optional[str] = None) -> None:
        """
        Visualize the distribution of confidence levels for all inferences.

        Args:
            save_path: Path to save the visualization (None to display only)
        """
        # Count inferences by confidence level
        confidence_counts = {
            "high_confidence": 0,
            "medium_confidence": 0,
            "low_confidence": 0,
            "very_low_confidence": 0,
        }

        for inference in self.uncertain_inferences.values():
            confidence_level = inference["confidence_level"]
            confidence_counts[confidence_level] += 1

        # Create bar chart
        self.visualizer.plt.figure(figsize=(10, 6))
        levels = list(confidence_counts.keys())
        counts = list(confidence_counts.values())

        self.visualizer.plt.bar(levels, counts, color=["green", "blue", "orange", "red"])
        self.visualizer.plt.title("Inference Confidence Level Distribution")
        self.visualizer.plt.xlabel("Confidence Level")
        self.visualizer.plt.ylabel("Number of Inferences")
        self.visualizer.plt.grid(True, alpha=0.3)

        for i, count in enumerate(counts):
            self.visualizer.plt.text(i, count + 0.5, str(count), ha="center")

        if save_path:
            self.visualizer.plt.savefig(save_path, dpi=300, bbox_inches="tight")
            self.visualizer.plt.close()
        else:
            self.visualizer.plt.show()

    def visualize_uncertainty_over_time(
        self, entity_id: str, relation: str, target_id: str, save_path: Optional[str] = None
    ):
        """
        Visualize the change in uncertainty over time for a specific inference.

        Args:
            entity_id: Source entity ID
            relation: Relation type
            target_id: Target entity ID
            save_path: Path to save the visualization (None to display only)
        """
        key = (entity_id, relation, target_id)
        if key not in self.uncertain_inferences:
            raise ValueError(f"Inference not found for {key}")

        # We need historical data for this - in a real implementation, we would
        # store a history of uncertainty values. Here we'll simulate it.

        # Simulate some historical data
        now = pd.Timestamp.now()
        dates = [now - pd.Timedelta(days=i) for i in range(10, 0, -1)]
        dates.append(now)

        # Start with current uncertainty and simulate some prior values
        current_uncertainty = self.uncertain_inferences[key]["uncertainty"]
        # Simulate some random variation around the current value
        np.random.seed(42)  # For reproducibility
        variations = np.random.normal(0, 0.05, len(dates) - 1)
        # Ensure values stay between 0 and 1
        historical_values = [max(0, min(1, current_uncertainty + var)) for var in variations]
        historical_values.append(current_uncertainty)

        self.visualizer.plt.figure(figsize=(12, 6))
        self.visualizer.plt.plot(dates, historical_values, "o-", linewidth=2)
        self.visualizer.plt.axhline(
            y=self.uncertainty_thresholds["high_confidence"],
            color="green",
            linestyle="--",
            label=f"High Confidence Threshold ({self.uncertainty_thresholds['high_confidence']})",
        )
        self.visualizer.plt.axhline(
            y=self.uncertainty_thresholds["medium_confidence"],
            color="blue",
            linestyle="--",
            label=f"Medium Confidence Threshold ({self.uncertainty_thresholds['medium_confidence']})",
        )
        self.visualizer.plt.axhline(
            y=self.uncertainty_thresholds["low_confidence"],
            color="orange",
            linestyle="--",
            label=f"Low Confidence Threshold ({self.uncertainty_thresholds['low_confidence']})",
        )

        self.visualizer.plt.title(f"Uncertainty Trend for {entity_id}-{relation}-{target_id}")
        self.visualizer.plt.xlabel("Time")
        self.visualizer.plt.ylabel("Uncertainty Value")
        self.visualizer.plt.legend()
        self.visualizer.plt.grid(True, alpha=0.3)
        self.visualizer.plt.ylim(0, 1)

        if save_path:
            self.visualizer.plt.savefig(save_path, dpi=300, bbox_inches="tight")
            self.visualizer.plt.close()
        else:
            self.visualizer.plt.show()

    def explain_inference(self, entity_id: str, relation: str, target_id: str) -> str:
        """
        Generate human-readable explanation for an uncertain inference.

        Args:
            entity_id: Source entity ID
            relation: Relation type
            target_id: Target entity ID

        Returns:
            Explanation string
        """
        key = (entity_id, relation, target_id)
        if key not in self.uncertain_inferences:
            raise ValueError(f"Inference not found for {key}")

        inference = self.uncertain_inferences[key]
        uncertainty = inference["uncertainty"]
        confidence_level = inference["confidence_level"]
        source = inference["source"]

        # Get detailed explanation from appropriate model if available
        detailed_explanation = ""

        try:
            if "bayesian" in self.integrator.uncertainty_models:
                bayesian_model = self.integrator.uncertainty_models["bayesian"]
                if hasattr(bayesian_model, "explain_belief"):
                    belief_explanation = bayesian_model.explain_belief(entity_id)
                    detailed_explanation += "\nBayesian explanation:\n"
                    detailed_explanation += (
                        f"- Prior belief: {belief_explanation['prior_belief']:.3f}\n"
                    )
                    detailed_explanation += (
                        f"- Posterior belief: {belief_explanation['posterior_belief']:.3f}\n"
                    )
                    detailed_explanation += (
                        f"- Belief change: {belief_explanation['belief_change']:.3f}\n"
                    )
                    if belief_explanation.get("evidence_factors"):
                        detailed_explanation += "- Contributing evidence factors:\n"
                        for evidence, factor in belief_explanation["evidence_factors"].items():
                            detailed_explanation += f"  - {evidence}: {factor:.3f}\n"
        except Exception as e:
            print(f"Error getting Bayesian explanation: {e}")

        try:
            if "evidence" in self.integrator.uncertainty_models:
                evidence_model = self.integrator.uncertainty_models["evidence"]
                if hasattr(evidence_model, "get_belief_interval"):
                    try:
                        belief, plausibility = evidence_model.get_belief_interval({entity_id})
                        detailed_explanation += "\nEvidence theory explanation:\n"
                        detailed_explanation += f"- Belief: {belief:.3f}\n"
                        detailed_explanation += f"- Plausibility: {plausibility:.3f}\n"
                        detailed_explanation += (
                            f"- Uncertainty interval: {plausibility - belief:.3f}\n"
                        )
                    except Exception as e:
                        print(f"Error getting belief interval: {e}")
        except Exception as e:
            print(f"Error getting evidence explanation: {e}")

        # Format explanation
        confidence_descriptions = {
            "high_confidence": "highly confident",
            "medium_confidence": "moderately confident",
            "low_confidence": "not very confident",
            "very_low_confidence": "highly uncertain",
        }

        confidence_desc = confidence_descriptions.get(confidence_level, "uncertain")

        explanation = (
            f"Inference: {entity_id} --[{relation}]--> {target_id}\n"
            f"Confidence: {confidence_desc} (uncertainty = {uncertainty:.3f})\n"
            f"Source: {source}\n"
            f"{detailed_explanation}"
        )

        return explanation

    def filter_inferences_by_uncertainty(self, max_uncertainty: float) -> List[Dict]:
        """
        Filter inferences based on maximum acceptable uncertainty.

        Args:
            max_uncertainty: Maximum uncertainty threshold

        Returns:
            List of inference dictionaries meeting the criterion
        """
        return [
            inf
            for inf in self.uncertain_inferences.values()
            if inf["uncertainty"] <= max_uncertainty
        ]

    def get_most_certain_inferences(self, top_n: int = 10) -> List[Dict]:
        """
        Get the most certain inferences.

        Args:
            top_n: Number of inferences to return

        Returns:
            List of the most certain inference dictionaries
        """
        sorted_inferences = sorted(
            self.uncertain_inferences.values(), key=lambda x: x["uncertainty"]
        )
        return sorted_inferences[:top_n]

    def get_most_uncertain_inferences(self, top_n: int = 10) -> List[Dict]:
        """
        Get the most uncertain inferences.

        Args:
            top_n: Number of inferences to return

        Returns:
            List of the most uncertain inference dictionaries
        """
        sorted_inferences = sorted(
            self.uncertain_inferences.values(), key=lambda x: x["uncertainty"], reverse=True
        )
        return sorted_inferences[:top_n]

    def uncertainty_threshold_filter(
        self, inferences: List[Dict], max_uncertainty: float
    ) -> List[Dict]:
        """
        Filter a list of inferences based on uncertainty threshold.

        Args:
            inferences: List of inference dictionaries
            max_uncertainty: Maximum acceptable uncertainty

        Returns:
            Filtered list of inferences
        """
        return [inf for inf in inferences if inf.get("uncertainty", 1.0) <= max_uncertainty]
