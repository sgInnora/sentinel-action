"""
Enhanced Inference Engine module.

This module integrates the enhanced cross-domain connector with the main inference
engine to provide comprehensive reasoning capabilities across domains. It serves
as the entry point for all knowledge graph inference operations.

Author: Innora Team
Date: 2025-05-08
"""

import json
import logging
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .inference_engine import InferenceEngine


try:
    from .domain_ontology_mapper import DomainOntologyMapper
    from .domain_specific_rules import DomainRuleManager
    from .enhanced_cross_domain_connector import EnhancedCrossDomainConnector
    from .enhanced_multihop_path_finder import EnhancedMultihopPathFinder
    from .intelligent_domain_recognizer import IntelligentDomainRecognizer
    from .knowledge_transfer_patterns_enhancement import EnhancedCrossDomainKnowledgeTransfer
    from .relation_weight_learning import CrossDomainRelationWeightLearner
except ImportError:
    DomainOntologyMapper = DomainRuleManager = EnhancedCrossDomainConnector = None
    EnhancedMultihopPathFinder = IntelligentDomainRecognizer = None
    EnhancedCrossDomainKnowledgeTransfer = CrossDomainRelationWeightLearner = None


# Configure logger
logger = logging.getLogger(__name__)


class EnhancedInferenceEngine(InferenceEngine):
    """
    Enhanced inference engine with cross-domain reasoning capabilities.
    This class extends the base InferenceEngine with the enhanced cross-domain connector.
    """

    def __init__(self, kg_connector: Any) -> None:
        """
        Initialize the enhanced inference engine.

        Args:
            kg_connector: Knowledge graph connector
        """
        # Initialize base inference engine
        super().__init__(kg_connector)

        # Initialize enhanced cross-domain connector
        self.cross_domain_connector = EnhancedCrossDomainConnector(kg_connector)

        # State for tracking initialized domains
        self.initialized_domains = set()
        self.cross_domain_configs = {}  # Configs for cross-domain connections

        # Performance tracking
        self.performance_metrics = {
            "query_count": 0,
            "avg_query_time": 0.0,
            "cross_domain_queries": 0,
            "intra_domain_queries": 0,
        }

    def initialize(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        Initialize the inference engine with configuration.

        Args:
            config: Optional configuration dictionary
        """
        # Initialize base engine
        super().initialize(config)

        # Extract cross-domain config
        cross_domain_config = config.get("cross_domain", {}) if config else {}

        # Initialize domains from config
        domains_to_initialize = cross_domain_config.get("domains", [])
        for domain in domains_to_initialize:
            self.initialize_domain(domain)

        # Initialize cross-domain connections from config
        connections = cross_domain_config.get("connections", [])
        for conn in connections:
            source = conn.get("source")
            target = conn.get("target")
            if source and target:
                self.initialize_cross_domain_connection(source, target)
                # Store connection config
                self.cross_domain_configs[(source, target)] = conn

    def initialize_domain(
        self, domain: str, domain_config: Optional[Dict[str, Any]] = None
    ) -> bool:
        """
        Initialize a domain for inference.

        Args:
            domain: Domain name
            domain_config: Optional domain configuration

        Returns:
            True if successful, False otherwise
        """
        if domain in self.initialized_domains:
            logger.info(f"Domain {domain} already initialized")
            return True

        try:
            # Initialize domain in cross-domain connector
            success = self.cross_domain_connector.initialize_domain(domain)

            if success:
                self.initialized_domains.add(domain)
                logger.info(f"Domain {domain} initialized successfully")

            return success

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
        # Make sure domains are initialized
        if source_domain not in self.initialized_domains:
            self.initialize_domain(source_domain)

        if target_domain not in self.initialized_domains:
            self.initialize_domain(target_domain)

        # Initialize connection in cross-domain connector
        return self.cross_domain_connector.initialize_cross_domain_connection(
            source_domain, target_domain
        )

    def query(self, query: Dict[str, Any], explain: bool = False) -> Dict[str, Any]:
        """
        Execute a query against the knowledge graph.

        Args:
            query: Query specification
            explain: Whether to generate explanations

        Returns:
            Query results
        """
        # Track query count and time
        self.performance_metrics["query_count"] += 1
        start_time = time.time()

        # Check if this is a cross-domain query
        is_cross_domain = self._is_cross_domain_query(query)

        if is_cross_domain:
            self.performance_metrics["cross_domain_queries"] += 1
            result = self._execute_cross_domain_query(query, explain)
        else:
            self.performance_metrics["intra_domain_queries"] += 1
            # Use base engine for non-cross-domain queries
            result = super().query(query, explain)

        # Update timing metrics
        query_time = time.time() - start_time
        avg_time = self.performance_metrics["avg_query_time"]
        query_count = self.performance_metrics["query_count"]

        # Update average query time using rolling average
        self.performance_metrics["avg_query_time"] = (
            avg_time * (query_count - 1) + query_time
        ) / query_count

        return result

    def _is_cross_domain_query(self, query: Dict[str, Any]) -> bool:
        """
        Determine if a query spans multiple domains.

        Args:
            query: Query specification

        Returns:
            True if query spans domains, False otherwise
        """
        # Check for explicit cross-domain flag
        if query.get("cross_domain", False):
            return True

        # Check for source and target domains
        source_domain = query.get("source_domain")
        target_domain = query.get("target_domain")

        if source_domain and target_domain and source_domain != target_domain:
            return True

        # Check for entities from different domains
        entity_ids = query.get("entities", [])
        if len(entity_ids) > 1:
            domains = []
            for entity_id in entity_ids:
                domain = self.kg_connector.get_entity_domain(entity_id)
                if domain and domain not in domains:
                    domains.append(domain)

            # If entities are from multiple domains, it's cross-domain
            return len(domains) > 1

        return False

    def _execute_cross_domain_query(
        self, query: Dict[str, Any], explain: bool = False
    ) -> Dict[str, Any]:
        """
        Execute a cross-domain query.

        Args:
            query: Query specification
            explain: Whether to generate explanations

        Returns:
            Query results
        """
        query_type = query.get("type", "related")

        if query_type == "path":
            # Path finding query
            result = self._execute_path_query(query, explain)

        elif query_type == "related":
            # Related entities query
            result = self._execute_related_query(query, explain)

        elif query_type == "infer":
            # Inference query
            result = self._execute_inference_query(query, explain)

        elif query_type == "suggest":
            # Suggestion query
            result = self._execute_suggestion_query(query, explain)

        elif query_type == "transfer":
            # Knowledge transfer query
            result = self._execute_transfer_query(query, explain)

        else:
            # Unsupported query type
            result = {
                "status": "error",
                "message": f"Unsupported cross-domain query type: {query_type}",
            }

        return result

    def _execute_path_query(self, query: Dict[str, Any], explain: bool = False) -> Dict[str, Any]:
        """
        Execute a path finding query.

        Args:
            query: Query specification
            explain: Whether to generate explanations

        Returns:
            Query results
        """
        # Extract query parameters
        source_id = query.get("source_id")
        target_id = query.get("target_id")
        target_domain = query.get("target_domain")
        max_length = query.get("max_length", 5)
        algorithm = query.get("algorithm", "bidirectional")

        if not source_id:
            return {"status": "error", "message": "Source entity ID is required for path queries"}

        if not target_id and not target_domain:
            return {
                "status": "error",
                "message": "Either target entity ID or target domain is required for path queries",
            }

        # Execute path finding
        paths = self.cross_domain_connector.find_cross_domain_paths(
            source_id=source_id,
            target_id=target_id,
            target_domain=target_domain,
            max_length=max_length,
            algorithm=algorithm,
            explain=explain,
        )

        return {"status": "success", "query_type": "path", "paths": paths, "count": len(paths)}

    def _execute_related_query(
        self, query: Dict[str, Any], explain: bool = False
    ) -> Dict[str, Any]:
        """
        Execute a related entities query.

        Args:
            query: Query specification
            explain: Whether to generate explanations

        Returns:
            Query results
        """
        # Extract query parameters
        entity_id = query.get("entity_id")
        target_domain = query.get("target_domain")
        max_results = query.get("max_results", 10)
        min_confidence = query.get("min_confidence", 0.5)

        if not entity_id:
            return {
                "status": "error",
                "message": "Entity ID is required for related entities queries",
            }

        if not target_domain:
            return {
                "status": "error",
                "message": "Target domain is required for related entities queries",
            }

        # Execute related entities query
        related = self.cross_domain_connector.get_cross_domain_related_entities(
            entity_id=entity_id,
            target_domain=target_domain,
            max_results=max_results,
            min_confidence=min_confidence,
        )

        return {
            "status": "success",
            "query_type": "related",
            "entities": related,
            "count": len(related),
        }

    def _execute_inference_query(
        self, query: Dict[str, Any], explain: bool = False
    ) -> Dict[str, Any]:
        """
        Execute an inference query.

        Args:
            query: Query specification
            explain: Whether to generate explanations

        Returns:
            Query results
        """
        # Extract query parameters
        entity_id = query.get("entity_id")
        target_domain = query.get("target_domain")
        materialize = query.get("materialize", False)

        if not entity_id:
            return {"status": "error", "message": "Entity ID is required for inference queries"}

        if not target_domain:
            return {"status": "error", "message": "Target domain is required for inference queries"}

        # Execute inference query
        inferred = self.cross_domain_connector.infer_cross_domain_relations(
            entity_id=entity_id, target_domain=target_domain, materialize=materialize
        )

        return {
            "status": "success",
            "query_type": "infer",
            "inferred_relations": inferred,
            "count": len(inferred),
            "materialized": materialize,
        }

    def _execute_suggestion_query(
        self, query: Dict[str, Any], explain: bool = False
    ) -> Dict[str, Any]:
        """
        Execute a suggestion query.

        Args:
            query: Query specification
            explain: Whether to generate explanations

        Returns:
            Query results
        """
        # Extract query parameters
        entity_id = query.get("entity_id")
        target_domain = query.get("target_domain")
        max_suggestions = query.get("max_suggestions", 5)

        if not entity_id:
            return {"status": "error", "message": "Entity ID is required for suggestion queries"}

        if not target_domain:
            return {
                "status": "error",
                "message": "Target domain is required for suggestion queries",
            }

        # Execute suggestion query
        suggestions = self.cross_domain_connector.suggest_cross_domain_connections(
            entity_id=entity_id, target_domain=target_domain, max_suggestions=max_suggestions
        )

        return {
            "status": "success",
            "query_type": "suggest",
            "suggestions": suggestions,
            "count": len(suggestions),
        }

    def _execute_transfer_query(
        self, query: Dict[str, Any], explain: bool = False
    ) -> Dict[str, Any]:
        """
        Execute a knowledge transfer query.

        Args:
            query: Query specification
            explain: Whether to generate explanations

        Returns:
            Query results
        """
        # Extract query parameters
        source_domain = query.get("source_domain")
        target_domain = query.get("target_domain")
        min_confidence = query.get("min_confidence", 0.7)
        materialize = query.get("materialize", False)

        if not source_domain:
            return {
                "status": "error",
                "message": "Source domain is required for knowledge transfer queries",
            }

        if not target_domain:
            return {
                "status": "error",
                "message": "Target domain is required for knowledge transfer queries",
            }

        # Execute knowledge transfer
        stats = self.cross_domain_connector.transfer_knowledge_between_domains(
            source_domain=source_domain,
            target_domain=target_domain,
            min_confidence=min_confidence,
            materialize=materialize,
        )

        return {"status": "success", "query_type": "transfer", "transfer_stats": stats}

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
        return self.cross_domain_connector.learn_relation_weights(
            source_domain=source_domain, target_domain=target_domain, epochs=epochs
        )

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
        return self.cross_domain_connector.add_domain_rule(
            domain=domain, rule_type=rule_type, rule_data=rule_data
        )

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
        return self.cross_domain_connector.add_cross_domain_rule(
            source_domain=source_domain,
            target_domain=target_domain,
            rule_type=rule_type,
            rule_data=rule_data,
        )

    def get_domain_affinities(self) -> List[Dict[str, Any]]:
        """
        Get affinity scores between all domain pairs.

        Returns:
            List of domain pair affinities
        """
        return self.cross_domain_connector.get_domain_affinities()

    def get_domain_ontology_mapping(self, source_domain: str, target_domain: str) -> Dict[str, Any]:
        """
        Get mapping between domain ontologies.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name

        Returns:
            Dictionary with mapping information
        """
        return self.cross_domain_connector.get_domain_ontology_mapping(
            source_domain=source_domain, target_domain=target_domain
        )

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
        return self.cross_domain_connector.get_cross_domain_transfer_patterns(
            source_domain=source_domain, target_domain=target_domain, refresh=refresh
        )

    def save_state(self, file_path: str) -> bool:
        """
        Save engine state to file.

        Args:
            file_path: Path to save to

        Returns:
            True if successful, False otherwise
        """
        try:
            # Create state dictionary
            state = {"base_engine": self._get_base_engine_state(), "cross_domain": {}}

            # Save cross-domain connector state
            cross_domain_file = f"{file_path}.cross_domain"
            cross_domain_saved = self.cross_domain_connector.save_state(cross_domain_file)

            state["cross_domain"] = {
                "state_file": cross_domain_file if cross_domain_saved else None,
                "initialized_domains": list(self.initialized_domains),
                "configurations": self.cross_domain_configs,
                "performance_metrics": self.performance_metrics,
            }

            # Save to file
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(state, f, indent=2)

            logger.info(f"Saved engine state to {file_path}")
            return True

        except Exception as e:
            logger.error(f"Error saving engine state: {e}")
            return False

    def load_state(self, file_path: str) -> bool:
        """
        Load engine state from file.

        Args:
            file_path: Path to load from

        Returns:
            True if successful, False otherwise
        """
        try:
            # Load from file
            with open(file_path, encoding="utf-8") as f:
                state = json.load(f)

            # Load base engine state
            if "base_engine" in state:
                self._load_base_engine_state(state["base_engine"])

            # Load cross-domain state
            if "cross_domain" in state:
                cross_domain_state = state["cross_domain"]

                # Load cross-domain connector state
                if "state_file" in cross_domain_state and cross_domain_state["state_file"]:
                    self.cross_domain_connector.load_state(cross_domain_state["state_file"])

                # Load initialized domains
                self.initialized_domains = set(cross_domain_state.get("initialized_domains", []))

                # Load configurations
                self.cross_domain_configs = cross_domain_state.get("configurations", {})

                # Load performance metrics
                if "performance_metrics" in cross_domain_state:
                    self.performance_metrics = cross_domain_state["performance_metrics"]

            logger.info(f"Loaded engine state from {file_path}")
            return True

        except Exception as e:
            logger.error(f"Error loading engine state: {e}")
            return False

    def _get_base_engine_state(self) -> Dict[str, Any]:
        """
        Get state of the base engine.

        Returns:
            Dictionary with base engine state
        """
        # Implement this method to extract state from base engine
        # This is a placeholder - actual implementation depends on InferenceEngine
        return {}

    def _load_base_engine_state(self, state: Dict[str, Any]) -> None:
        """
        Load state into the base engine.

        Args:
            state: Dictionary with base engine state
        """
        # Implement this method to load state into base engine
        # This is a placeholder - actual implementation depends on InferenceEngine
        pass

    def get_performance_metrics(self) -> Dict[str, Any]:
        """
        Get performance metrics for the engine.

        Returns:
            Dictionary with performance metrics
        """
        return self.performance_metrics


# Export for easy import
__all__ = ["EnhancedInferenceEngine"]
