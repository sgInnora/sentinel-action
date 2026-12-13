"""
Enhanced Cross-Domain Connector module.

This module integrates all the cross-domain enhancement components to provide a unified
interface for cross-domain reasoning and knowledge transfer. It combines domain ontology
mapping, intelligent domain recognition, enhanced path finding, knowledge transfer patterns,
relation weight learning, and domain-specific inference rules.

Author: Innora Team
Date: 2025-05-08
"""

import json
import logging
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np


try:
    from .cross_domain import DomainInfo
    from .cross_domain_connector import CrossDomainConnector, MetaPath
    from .domain_ontology_mapper import DomainOntology, DomainOntologyMapper, OntologyClass
    from .domain_specific_rules import DomainRuleManager, InferenceRule, RuleScope, RuleType
    from .domain_transfer_patterns import DomainTransferPattern
    from .enhanced_multihop_path_finder import EnhancedMultihopPathFinder, PathExplainer
    from .intelligent_domain_recognizer import IntelligentDomainRecognizer
    from .knowledge_transfer_patterns_enhancement import (
        EnhancedCrossDomainKnowledgeTransfer,
        EnhancedPatternEvaluator,
        EnhancedPatternMiner,
        KnowledgeTransferOptimizer,
    )
except ImportError:
    DomainInfo = CrossDomainConnector = MetaPath = None
    DomainOntology = DomainOntologyMapper = OntologyClass = None
    DomainRuleManager = InferenceRule = RuleScope = RuleType = None
    DomainTransferPattern = EnhancedMultihopPathFinder = PathExplainer = None
    IntelligentDomainRecognizer = None
    EnhancedCrossDomainKnowledgeTransfer = EnhancedPatternEvaluator = None
    EnhancedPatternMiner = KnowledgeTransferOptimizer = None
    CrossDomainRelationWeightLearner = RelationFeatureExtractor = RelationWeightTracker = None

try:
    from .relation_weight_learning import (
        CrossDomainRelationWeightLearner,
        RelationFeatureExtractor,
        RelationWeightTracker,
    )
except ImportError:
    pass


# Configure logger
logger = logging.getLogger(__name__)


class EnhancedCrossDomainConnector:
    """
    Enhanced cross-domain connector that integrates all enhancement components.
    """

    def __init__(self, kg_connector: Any) -> None:
        """
        Initialize the enhanced cross-domain connector.

        Args:
            kg_connector: Knowledge graph connector
        """
        self.kg_connector = kg_connector

        # Initialize base cross-domain connector
        self.base_connector = CrossDomainConnector(kg_connector)

        # Initialize enhancement components
        self.ontology_mapper = DomainOntologyMapper()
        self.domain_recognizer = IntelligentDomainRecognizer(kg_connector)
        self.path_finder = EnhancedMultihopPathFinder(kg_connector)
        self.path_explainer = PathExplainer()

        # Initialize knowledge transfer components
        self.pattern_evaluator = EnhancedPatternEvaluator(kg_connector)
        self.pattern_miner = EnhancedPatternMiner(
            kg_connector=kg_connector, min_support=0.01, min_confidence=0.3, use_ml=True
        )
        self.transfer_optimizer = KnowledgeTransferOptimizer(
            kg_connector=kg_connector,
            pattern_miner=self.pattern_miner,
            pattern_evaluator=self.pattern_evaluator,
        )
        self.knowledge_transfer = EnhancedCrossDomainKnowledgeTransfer(kg_connector)

        # Initialize relation weight components
        self.weight_tracker = RelationWeightTracker()
        self.feature_extractor = RelationFeatureExtractor(kg_connector)
        self.relation_weight_learner = CrossDomainRelationWeightLearner(kg_connector)

        # Initialize rule components
        self.rule_manager = DomainRuleManager(kg_connector)

        # State management
        self.domain_ontologies = {}  # Domain to ontology mapping
        self.domain_mappings = {}  # (source, target) to mapping
        self.initialized_domains = set()  # Set of initialized domains
        self.transfer_patterns = {}  # (source, target) to patterns

    def initialize_domain(self, domain: str) -> bool:
        """
        Initialize a domain with all enhancement components.

        Args:
            domain: Domain name

        Returns:
            True if successful, False otherwise
        """
        if domain in self.initialized_domains:
            return True

        try:
            # Load domain ontology
            ontology = self._load_domain_ontology(domain)
            if ontology:
                self.domain_ontologies[domain] = ontology

            # Train domain recognizer for this domain
            self.domain_recognizer.train_domain_classifier(domain)

            # Initialize relation weights
            self.relation_weight_learner.initialize_weights(source_domain=domain, reload_data=True)

            # Add domain to initialized set
            self.initialized_domains.add(domain)

            logger.info(f"Domain {domain} initialized successfully")
            return True

        except Exception as e:
            logger.error(f"Error initializing domain {domain}: {e}")
            return False

    def initialize_cross_domain_connection(self, source_domain: str, target_domain: str) -> bool:
        """
        Initialize connection between two domains.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name

        Returns:
            True if successful, False otherwise
        """
        # Ensure both domains are initialized
        if source_domain not in self.initialized_domains:
            self.initialize_domain(source_domain)

        if target_domain not in self.initialized_domains:
            self.initialize_domain(target_domain)

        try:
            # Map domain ontologies
            key = (source_domain, target_domain)

            if key not in self.domain_mappings:
                # Get domain ontologies
                source_ontology = self.domain_ontologies.get(source_domain)
                target_ontology = self.domain_ontologies.get(target_domain)

                if source_ontology and target_ontology:
                    # Map ontologies
                    mapping = self.ontology_mapper.map_ontologies(source_ontology, target_ontology)

                    # Store mapping
                    self.domain_mappings[key] = mapping

            # Mine transfer patterns
            if key not in self.transfer_patterns:
                patterns = self.pattern_miner.mine_transfer_patterns(source_domain, target_domain)

                if patterns:
                    self.transfer_patterns[key] = patterns

            # Optimize transfer strategy
            self.transfer_optimizer.optimize_transfer_strategy(source_domain, target_domain)

            # Initialize cross-domain relation weights
            self.relation_weight_learner.initialize_weights(
                source_domain=source_domain, target_domain=target_domain, reload_data=True
            )

            logger.info(f"Cross-domain connection {source_domain} -> {target_domain} initialized")
            return True

        except Exception as e:
            logger.error(
                f"Error initializing cross-domain connection {source_domain} -> {target_domain}: {e}"
            )
            return False

    def _load_domain_ontology(self, domain: str) -> Optional[DomainOntology]:
        """
        Load ontology for a domain.

        Args:
            domain: Domain name

        Returns:
            Domain ontology or None if not available
        """
        # Try to get ontology from KG connector
        ontology_data = self.kg_connector.get_domain_ontology_data(domain)

        if not ontology_data:
            logger.warning(f"No ontology data available for domain {domain}")
            return None

        try:
            # Parse ontology data
            ontology = DomainOntology(name=domain)

            # Add ontology classes
            for class_data in ontology_data.get("classes", []):
                ontology_class = OntologyClass(
                    name=class_data.get("name", ""),
                    description=class_data.get("description", ""),
                    properties=class_data.get("properties", {}),
                    relations=class_data.get("relations", {}),
                )

                ontology.add_class(ontology_class)

            # Add axioms
            for axiom in ontology_data.get("axioms", []):
                ontology.add_axiom(axiom)

            return ontology

        except Exception as e:
            logger.error(f"Error parsing ontology for domain {domain}: {e}")
            return None

    def recognize_entity_domain(self, entity_id: str, use_ml: bool = True) -> Tuple[str, float]:
        """
        Recognize the domain of an entity.

        Args:
            entity_id: Entity ID
            use_ml: Whether to use ML-based recognition

        Returns:
            Tuple of (domain name, confidence)
        """
        # First try to get domain from connector
        domain = self.kg_connector.get_entity_domain(entity_id)

        if domain:
            return domain, 1.0

        # Use intelligent domain recognizer
        result = self.domain_recognizer.recognize_entity_domain(entity_id, use_ml=use_ml)

        return result

    def find_cross_domain_paths(
        self,
        source_id: str,
        target_id: Optional[str] = None,
        target_domain: Optional[str] = None,
        max_length: int = 5,
        algorithm: str = "bidirectional",
        explain: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Find paths between entities across domains.

        Args:
            source_id: Source entity ID
            target_id: Optional target entity ID
            target_domain: Optional target domain (required if target_id not provided)
            max_length: Maximum path length
            algorithm: Path finding algorithm
            explain: Whether to generate explanations

        Returns:
            List of paths with metadata
        """
        # Find paths
        paths = self.path_finder.find_paths(
            source_id=source_id,
            target_id=target_id,
            target_domain=target_domain,
            max_length=max_length,
            algorithm=algorithm,
        )

        # Generate explanations if requested
        if explain and paths:
            for path in paths:
                explanation = self.path_explainer.explain_path(path["path"])
                path["explanation"] = explanation

        return paths

    def get_cross_domain_related_entities(
        self, entity_id: str, target_domain: str, max_results: int = 10, min_confidence: float = 0.5
    ) -> List[Dict[str, Any]]:
        """
        Get related entities in target domain.

        Args:
            entity_id: Source entity ID
            target_domain: Target domain to find related entities in
            max_results: Maximum number of results to return
            min_confidence: Minimum confidence threshold for results

        Returns:
            List of related entities with metadata
        """
        # Get entity domain
        source_domain = self.kg_connector.get_entity_domain(entity_id)

        if not source_domain:
            # Try to recognize domain
            source_domain, confidence = self.recognize_entity_domain(entity_id)

            if not source_domain or confidence < 0.7:
                logger.warning(f"Unable to reliably determine domain for entity {entity_id}")
                return []

        # Ensure cross-domain connection is initialized
        key = (source_domain, target_domain)
        if key not in self.domain_mappings:
            self.initialize_cross_domain_connection(source_domain, target_domain)

        # Get related entities using knowledge transfer
        results = self.knowledge_transfer.get_related_entities(
            entity_id=entity_id,
            target_domain=target_domain,
            max_results=max_results,
            min_confidence=min_confidence,
        )

        # Apply relation weights to adjust confidence
        for result in results:
            if "relation_type" in result:
                # Get relation weight
                weight = self.relation_weight_learner.get_relation_weight(
                    source_domain, target_domain, result["relation_type"]
                )

                # Adjust confidence
                result["confidence"] *= weight

        # Sort by adjusted confidence
        results.sort(key=lambda r: r.get("confidence", 0), reverse=True)

        return results

    def infer_cross_domain_relations(
        self, entity_id: str, target_domain: str, materialize: bool = False
    ) -> List[Dict[str, Any]]:
        """
        Infer relations between entity and target domain using rules.

        Args:
            entity_id: Source entity ID
            target_domain: Target domain
            materialize: Whether to materialize inferred relations

        Returns:
            List of inferred relations
        """
        # Get entity domain
        source_domain = self.kg_connector.get_entity_domain(entity_id)

        if not source_domain:
            # Try to recognize domain
            source_domain, confidence = self.recognize_entity_domain(entity_id)

            if not source_domain or confidence < 0.7:
                logger.warning(f"Unable to reliably determine domain for entity {entity_id}")
                return []

        # Apply domain-specific rules
        inferred_relations = self.rule_manager.infer_relations(
            entity_id=entity_id, target_domain=target_domain, materialize=materialize
        )

        return inferred_relations

    def suggest_cross_domain_connections(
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
        source_domain = self.kg_connector.get_entity_domain(entity_id)

        if not source_domain:
            # Try to recognize domain
            source_domain, confidence = self.recognize_entity_domain(entity_id)

            if not source_domain or confidence < 0.7:
                logger.warning(f"Unable to reliably determine domain for entity {entity_id}")
                return []

        # Ensure cross-domain connection is initialized
        key = (source_domain, target_domain)
        if key not in self.domain_mappings:
            self.initialize_cross_domain_connection(source_domain, target_domain)

        # Get suggested connections
        suggestions = self.knowledge_transfer.suggest_new_connections(
            entity_id=entity_id, target_domain=target_domain, max_suggestions=max_suggestions
        )

        return suggestions

    def transfer_knowledge_between_domains(
        self,
        source_domain: str,
        target_domain: str,
        min_confidence: float = 0.7,
        materialize: bool = False,
    ) -> Dict[str, Any]:
        """
        Transfer knowledge between domains on a larger scale.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            min_confidence: Minimum confidence threshold
            materialize: Whether to materialize inferred relations

        Returns:
            Dictionary with transfer statistics
        """
        # Ensure cross-domain connection is initialized
        key = (source_domain, target_domain)
        if key not in self.domain_mappings:
            self.initialize_cross_domain_connection(source_domain, target_domain)

        # Apply rules between domains
        inferred_relations = self.rule_manager.infer_relations_between_domains(
            source_domain=source_domain,
            target_domain=target_domain,
            materialize=materialize,
            confidence_threshold=min_confidence,
        )

        # Get transfer patterns
        if key not in self.transfer_patterns:
            patterns = self.pattern_miner.mine_transfer_patterns(source_domain, target_domain)
            self.transfer_patterns[key] = patterns
        else:
            patterns = self.transfer_patterns[key]

        # Collect statistics
        stats = {
            "source_domain": source_domain,
            "target_domain": target_domain,
            "inferred_relations_count": len(inferred_relations),
            "transfer_patterns_count": len(patterns),
            "materialized": materialize,
            "confidence_threshold": min_confidence,
        }

        return stats

    def get_domain_ontology_mapping(self, source_domain: str, target_domain: str) -> Dict[str, Any]:
        """
        Get mapping between domain ontologies.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name

        Returns:
            Dictionary with mapping information
        """
        key = (source_domain, target_domain)

        # Initialize if needed
        if key not in self.domain_mappings:
            self.initialize_cross_domain_connection(source_domain, target_domain)

        # Get mapping
        mapping = self.domain_mappings.get(key, {})

        # Convert to dictionary
        result = {
            "source_domain": source_domain,
            "target_domain": target_domain,
            "class_mappings": [],
            "property_mappings": [],
            "relation_mappings": [],
        }

        # Add class mappings
        for source_class, target_classes in mapping.get("class_mappings", {}).items():
            for target_class, confidence in target_classes.items():
                result["class_mappings"].append(
                    {
                        "source_class": source_class,
                        "target_class": target_class,
                        "confidence": confidence,
                    }
                )

        # Add property mappings
        for source_prop, target_props in mapping.get("property_mappings", {}).items():
            for target_prop, confidence in target_props.items():
                result["property_mappings"].append(
                    {
                        "source_property": source_prop,
                        "target_property": target_prop,
                        "confidence": confidence,
                    }
                )

        # Add relation mappings
        for source_rel, target_rels in mapping.get("relation_mappings", {}).items():
            for target_rel, confidence in target_rels.items():
                result["relation_mappings"].append(
                    {
                        "source_relation": source_rel,
                        "target_relation": target_rel,
                        "confidence": confidence,
                    }
                )

        return result

    def get_cross_domain_transfer_patterns(
        self, source_domain: str, target_domain: str, refresh: bool = False
    ) -> List[Dict[str, Any]]:
        """
        Get transfer patterns between domains.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            refresh: Whether to refresh patterns

        Returns:
            List of transfer patterns
        """
        key = (source_domain, target_domain)

        # Mine patterns if needed or refresh requested
        if key not in self.transfer_patterns or refresh:
            patterns = self.pattern_miner.mine_transfer_patterns(source_domain, target_domain)
            self.transfer_patterns[key] = patterns
        else:
            patterns = self.transfer_patterns[key]

        # Convert to dictionaries
        result = []

        for pattern in patterns:
            pattern_dict = {
                "id": pattern.id,
                "meta_path": str(pattern.meta_path),
                "support": pattern.support,
                "confidence": pattern.confidence,
                "usage_count": pattern.usage_count,
                "success_count": getattr(pattern, "success_count", 0),
                "score": self.pattern_evaluator.get_pattern_score(pattern.id),
            }

            result.append(pattern_dict)

        # Sort by score
        result.sort(key=lambda p: p["score"], reverse=True)

        return result

    def learn_relation_weights(
        self,
        source_domain: Optional[str] = None,
        target_domain: Optional[str] = None,
        epochs: int = 100,
    ) -> Dict[str, Any]:
        """
        Train the relation weight learner.

        Args:
            source_domain: Optional source domain to limit training
            target_domain: Optional target domain to limit training
            epochs: Number of training epochs

        Returns:
            Dictionary with training metrics
        """
        # Initialize weights if needed
        if source_domain and target_domain:
            self.relation_weight_learner.initialize_weights(
                source_domain=source_domain, target_domain=target_domain
            )
        else:
            self.relation_weight_learner.initialize_weights()

        # Train model
        metrics = self.relation_weight_learner.train_weight_model(epochs=epochs)

        return metrics

    def get_relation_weights(self, source_domain: str, target_domain: str) -> List[Dict[str, Any]]:
        """
        Get weights for relations between domains.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name

        Returns:
            List of relation weights
        """
        # Get all weights
        all_weights = self.relation_weight_learner.get_all_weights()

        # Filter weights for specified domains
        filtered_weights = []

        for key, weight in all_weights.items():
            parts = key.split(":")

            if len(parts) == 3:
                src, tgt, rel_type = parts

                if src == source_domain and tgt == target_domain:
                    filtered_weights.append(
                        {
                            "source_domain": src,
                            "target_domain": tgt,
                            "relation_type": rel_type,
                            "weight": weight,
                        }
                    )

        # Sort by weight
        filtered_weights.sort(key=lambda r: r["weight"], reverse=True)

        return filtered_weights

    def add_domain_rule(
        self, domain: str, rule_type: str, rule_data: Dict[str, Any]
    ) -> Optional[str]:
        """
        Add a domain-specific rule.

        Args:
            domain: Domain name
            rule_type: Rule type (enum value as string)
            rule_data: Rule parameters

        Returns:
            Rule ID if successful, None otherwise
        """
        try:
            # Convert rule type string to enum
            rule_type_enum = RuleType(rule_type)

            # Create rule
            rule = self.rule_manager.create_rule_for_domain(
                domain=domain, rule_type=rule_type_enum, **rule_data
            )

            return rule.id

        except Exception as e:
            logger.error(f"Error adding domain rule: {e}")
            return None

    def add_cross_domain_rule(
        self, source_domain: str, target_domain: str, rule_type: str, rule_data: Dict[str, Any]
    ) -> Optional[str]:
        """
        Add a cross-domain rule.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            rule_type: Rule type (enum value as string)
            rule_data: Rule parameters

        Returns:
            Rule ID if successful, None otherwise
        """
        try:
            # Convert rule type string to enum
            rule_type_enum = RuleType(rule_type)

            # Create rule
            rule = self.rule_manager.create_rule_for_cross_domain(
                source_domain=source_domain,
                target_domain=target_domain,
                rule_type=rule_type_enum,
                **rule_data,
            )

            return rule.id

        except Exception as e:
            logger.error(f"Error adding cross-domain rule: {e}")
            return None

    def get_domain_rules(self, domain: str) -> List[Dict[str, Any]]:
        """
        Get all rules for a domain.

        Args:
            domain: Domain name

        Returns:
            List of rules
        """
        rules = self.rule_manager.get_rules_for_domain(domain)

        # Convert to dictionaries
        result = []

        for rule in rules:
            rule_dict = rule.to_dict()
            result.append(rule_dict)

        return result

    def get_cross_domain_rules(
        self, source_domain: str, target_domain: str
    ) -> List[Dict[str, Any]]:
        """
        Get all rules for a cross-domain pair.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name

        Returns:
            List of rules
        """
        rules = self.rule_manager.get_rules_for_cross_domain(source_domain, target_domain)

        # Convert to dictionaries
        result = []

        for rule in rules:
            rule_dict = rule.to_dict()
            result.append(rule_dict)

        return result

    def delete_rule(self, rule_id: str) -> bool:
        """
        Delete a rule by ID.

        Args:
            rule_id: Rule ID

        Returns:
            True if successful, False otherwise
        """
        return self.rule_manager.delete_rule(rule_id)

    def get_domain_affinities(self) -> List[Dict[str, Any]]:
        """
        Get affinity scores between all domain pairs.

        Returns:
            List of domain pair affinities
        """
        # Compute affinities
        affinities = self.knowledge_transfer.compute_all_domain_affinities()

        # Convert to list of dictionaries
        result = []

        for (source, target), affinity in affinities.items():
            result.append({"source_domain": source, "target_domain": target, "affinity": affinity})

        # Sort by affinity
        result.sort(key=lambda a: a["affinity"], reverse=True)

        return result

    def save_state(self, file_path: str) -> bool:
        """
        Save connector state to file.

        Args:
            file_path: Path to save to

        Returns:
            True if successful, False otherwise
        """
        try:
            # Create state dictionary
            state = {
                "initialized_domains": list(self.initialized_domains),
                "rules": self.rule_manager.save_rules_to_json(),
                "domain_mappings": {},
                "transfer_patterns": {},
            }

            # Save domain mappings
            for key, mapping in self.domain_mappings.items():
                state["domain_mappings"][f"{key[0]}:{key[1]}"] = mapping

            # Save pattern IDs
            for key, patterns in self.transfer_patterns.items():
                pattern_ids = [p.id for p in patterns]
                state["transfer_patterns"][f"{key[0]}:{key[1]}"] = pattern_ids

            # Save relation weights
            state["relation_weights"] = self.relation_weight_learner.get_all_weights()

            # Save to file
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(state, f, indent=2)

            logger.info(f"Saved connector state to {file_path}")
            return True

        except Exception as e:
            logger.error(f"Error saving connector state: {e}")
            return False

    def load_state(self, file_path: str) -> bool:
        """
        Load connector state from file.

        Args:
            file_path: Path to load from

        Returns:
            True if successful, False otherwise
        """
        try:
            # Load from file
            with open(file_path, encoding="utf-8") as f:
                state = json.load(f)

            # Load rules
            rules_json = state.get("rules", "[]")
            self.rule_manager.load_rules_from_json(rules_json)

            # Load initialized domains
            self.initialized_domains = set(state.get("initialized_domains", []))

            # Load relation weights
            weights = state.get("relation_weights", {})

            for key, weight in weights.items():
                parts = key.split(":")

                if len(parts) == 3:
                    src, tgt, rel_type = parts
                    self.relation_weight_learner.weight_tracker.set_relation_weight(
                        src, tgt, rel_type, weight
                    )

            logger.info(f"Loaded connector state from {file_path}")
            return True

        except Exception as e:
            logger.error(f"Error loading connector state: {e}")
            return False


# Export for easy import
__all__ = ["EnhancedCrossDomainConnector"]
