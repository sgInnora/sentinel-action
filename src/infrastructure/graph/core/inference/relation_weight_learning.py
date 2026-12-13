"""
Cross-Domain Relation Weight Learning module.

This module provides functionality for learning and optimizing weights for relations
between different domains in a knowledge graph. It allows for dynamic adjustments
of relation importance based on usage patterns, success metrics, and feedback data.

Author: Innora Team
Date: 2025-05-08
"""

import logging
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.optim as optim
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler


# Configure logger
logger = logging.getLogger(__name__)


class RelationWeightModel(nn.Module):
    """Neural network model for learning relation weights."""

    def __init__(self, input_dim: int, hidden_dim: int = 64, output_dim: int = 1) -> None:
        """
        Initialize the relation weight model.

        Args:
            input_dim: Number of input features
            hidden_dim: Size of hidden layer
            output_dim: Size of output layer (typically 1 for regression)
        """
        super().__init__()

        self.network = nn.Sequential(
            nn.Linear(input_dim, hidden_dim),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(hidden_dim // 2, output_dim),
            nn.Sigmoid(),  # Ensures weight is between 0 and 1
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        """
        Forward pass through the model.

        Args:
            x: Input tensor of shape (batch_size, input_dim)

        Returns:
            Output tensor of shape (batch_size, output_dim)
        """
        return self.network(x)


class RelationWeightTracker:
    """
    Class for tracking relation usage and effectiveness.
    Collects data for weight learning algorithms.
    """

    def __init__(self) -> None:
        """Initialize the relation weight tracker."""
        self.relation_usage = defaultdict(int)
        self.relation_success = defaultdict(int)
        self.relation_failures = defaultdict(int)
        self.relation_weights = {}
        self.relation_features = {}
        self.domain_pair_relations = defaultdict(set)

    def record_relation_usage(
        self, source_domain: str, target_domain: str, relation_type: str, success: bool = True
    ) -> None:
        """
        Record usage of a relation between domains.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            relation_type: Type of relation or edge
            success: Whether the relation usage was successful
        """
        # Create a unique key for the relation
        key = f"{source_domain}:{target_domain}:{relation_type}"

        # Record usage
        self.relation_usage[key] += 1

        # Record success or failure
        if success:
            self.relation_success[key] += 1
        else:
            self.relation_failures[key] += 1

        # Add to domain pair relations
        domain_pair = (source_domain, target_domain)
        self.domain_pair_relations[domain_pair].add(relation_type)

    def get_relation_success_rate(
        self, source_domain: str, target_domain: str, relation_type: str
    ) -> float:
        """
        Get success rate for a specific relation.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            relation_type: Type of relation or edge

        Returns:
            Success rate between 0 and 1
        """
        key = f"{source_domain}:{target_domain}:{relation_type}"
        total = self.relation_usage.get(key, 0)

        if total == 0:
            return 0.0

        success = self.relation_success.get(key, 0)
        return success / total

    def get_all_relation_metrics(self) -> pd.DataFrame:
        """
        Get metrics for all tracked relations as a DataFrame.

        Returns:
            DataFrame with relation metrics
        """
        data = []

        for key, usage in self.relation_usage.items():
            # Split key into components
            source_domain, target_domain, relation_type = key.split(":")

            # Get metrics
            success = self.relation_success.get(key, 0)
            failure = self.relation_failures.get(key, 0)
            success_rate = success / usage if usage > 0 else 0.0

            # Create row
            row = {
                "source_domain": source_domain,
                "target_domain": target_domain,
                "relation_type": relation_type,
                "usage_count": usage,
                "success_count": success,
                "failure_count": failure,
                "success_rate": success_rate,
                "weight": self.relation_weights.get(key, 0.5),  # Default weight if not set
            }

            data.append(row)

        # Create DataFrame
        df = pd.DataFrame(data)

        return df

    def set_relation_weight(
        self, source_domain: str, target_domain: str, relation_type: str, weight: float
    ) -> None:
        """
        Set weight for a specific relation.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            relation_type: Type of relation or edge
            weight: Weight value between 0 and 1
        """
        key = f"{source_domain}:{target_domain}:{relation_type}"
        self.relation_weights[key] = max(0.0, min(weight, 1.0))  # Ensure weight is between 0 and 1

    def get_relation_weight(
        self, source_domain: str, target_domain: str, relation_type: str
    ) -> float:
        """
        Get weight for a specific relation.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            relation_type: Type of relation or edge

        Returns:
            Weight value between 0 and 1
        """
        key = f"{source_domain}:{target_domain}:{relation_type}"
        return self.relation_weights.get(key, 0.5)  # Default weight if not set

    def add_relation_features(
        self, source_domain: str, target_domain: str, relation_type: str, features: Dict[str, float]
    ) -> None:
        """
        Add features for a relation to be used in weight learning.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            relation_type: Type of relation or edge
            features: Dictionary of feature name to value
        """
        key = f"{source_domain}:{target_domain}:{relation_type}"
        self.relation_features[key] = features

    def get_relation_features(
        self, source_domain: str, target_domain: str, relation_type: str
    ) -> Dict[str, float]:
        """
        Get features for a specific relation.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            relation_type: Type of relation or edge

        Returns:
            Dictionary of feature name to value
        """
        key = f"{source_domain}:{target_domain}:{relation_type}"
        return self.relation_features.get(key, {})

    def get_domain_pair_relations(self, source_domain: str, target_domain: str) -> Set[str]:
        """
        Get all relation types between two domains.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name

        Returns:
            Set of relation types
        """
        domain_pair = (source_domain, target_domain)
        return self.domain_pair_relations.get(domain_pair, set())


class RelationFeatureExtractor:
    """
    Class for extracting features to be used in relation weight learning.
    """

    def __init__(self, kg_connector: Any) -> None:
        """
        Initialize the feature extractor.

        Args:
            kg_connector: Knowledge graph connector
        """
        self.kg_connector = kg_connector

    def extract_relation_features(
        self, source_domain: str, target_domain: str, relation_type: str
    ) -> Dict[str, float]:
        """
        Extract features for a relation between domains.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            relation_type: Type of relation or edge

        Returns:
            Dictionary of feature name to value
        """
        features = {}

        # Get usage statistics
        usage_stats = self.kg_connector.get_relation_usage_stats(
            source_domain, target_domain, relation_type
        )

        if usage_stats:
            features.update(usage_stats)

        # Get structural features
        structural_features = self._extract_structural_features(
            source_domain, target_domain, relation_type
        )

        features.update(structural_features)

        # Get semantic features
        semantic_features = self._extract_semantic_features(
            source_domain, target_domain, relation_type
        )

        features.update(semantic_features)

        return features

    def _extract_structural_features(
        self, source_domain: str, target_domain: str, relation_type: str
    ) -> Dict[str, float]:
        """
        Extract structural features for a relation.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            relation_type: Type of relation or edge

        Returns:
            Dictionary of feature name to value
        """
        features = {}

        # Get domain statistics
        source_size = self.kg_connector.get_domain_size(source_domain)
        target_size = self.kg_connector.get_domain_size(target_domain)

        # Total edges of this type
        edge_count = self.kg_connector.count_edges_by_type(
            source_domain, target_domain, relation_type
        )

        # Coverage ratio: what percentage of source entities have this relation
        coverage = self.kg_connector.get_relation_coverage(
            source_domain, target_domain, relation_type
        )

        # Average number of target entities per source entity for this relation
        fan_out = self.kg_connector.get_relation_fan_out(
            source_domain, target_domain, relation_type
        )

        # Is this relation part of any frequent pattern
        in_pattern = self.kg_connector.is_relation_in_pattern(
            source_domain, target_domain, relation_type
        )

        # Add to features
        features.update(
            {
                "source_domain_size": float(source_size),
                "target_domain_size": float(target_size),
                "edge_count": float(edge_count),
                "coverage_ratio": coverage,
                "fan_out": fan_out,
                "in_pattern": 1.0 if in_pattern else 0.0,
            }
        )

        return features

    def _extract_semantic_features(
        self, source_domain: str, target_domain: str, relation_type: str
    ) -> Dict[str, float]:
        """
        Extract semantic features for a relation.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            relation_type: Type of relation or edge

        Returns:
            Dictionary of feature name to value
        """
        features = {}

        # Get relation embedding if available
        embedding = self.kg_connector.get_relation_embedding(relation_type)

        if embedding is not None:
            # For high dimensional embeddings, we can compute summary statistics
            features.update(
                {
                    "embedding_mean": float(np.mean(embedding)),
                    "embedding_std": float(np.std(embedding)),
                    "embedding_min": float(np.min(embedding)),
                    "embedding_max": float(np.max(embedding)),
                }
            )

        # Relation importance based on domain ontology
        importance = self.kg_connector.get_relation_importance(
            source_domain, target_domain, relation_type
        )

        # Domain similarity
        domain_similarity = self.kg_connector.get_domain_similarity(source_domain, target_domain)

        # Add to features
        features.update({"ontology_importance": importance, "domain_similarity": domain_similarity})

        return features


class CrossDomainRelationWeightLearner:
    """
    Class for learning and optimizing weights for cross-domain relations.
    """

    def __init__(self, kg_connector: Any) -> None:
        """
        Initialize the relation weight learner.

        Args:
            kg_connector: Knowledge graph connector
        """
        self.kg_connector = kg_connector
        self.weight_tracker = RelationWeightTracker()
        self.feature_extractor = RelationFeatureExtractor(kg_connector)
        self.model = None
        self.scaler = StandardScaler()
        self.feature_names = []
        self.is_trained = False

    def initialize_weights(
        self, source_domain: str = None, target_domain: str = None, reload_data: bool = True
    ) -> Dict[str, float]:
        """
        Initialize weights for relations between domains.

        Args:
            source_domain: Source domain to initialize (if None, initialize all)
            target_domain: Target domain to initialize (if None, initialize all)
            reload_data: Whether to reload data from knowledge graph

        Returns:
            Dictionary mapping relation keys to weights
        """
        # Get domains if not specified
        source_domains = [source_domain] if source_domain else self.kg_connector.get_all_domains()
        target_domains = [target_domain] if target_domain else self.kg_connector.get_all_domains()

        for src_domain in source_domains:
            for tgt_domain in target_domains:
                if src_domain == tgt_domain:
                    continue  # Skip same domain relations

                # Get all relation types between these domains
                relation_types = self.kg_connector.get_relation_types(src_domain, tgt_domain)

                for rel_type in relation_types:
                    # Extract features for weight calculation
                    if reload_data:
                        features = self.feature_extractor.extract_relation_features(
                            src_domain, tgt_domain, rel_type
                        )
                        self.weight_tracker.add_relation_features(
                            src_domain, tgt_domain, rel_type, features
                        )

                    # Get existing relation metrics
                    usage_stats = self.kg_connector.get_relation_usage_stats(
                        src_domain, tgt_domain, rel_type
                    )

                    # Calculate initial weight based on heuristics
                    weight = self._calculate_initial_weight(
                        src_domain, tgt_domain, rel_type, usage_stats
                    )

                    # Set weight
                    self.weight_tracker.set_relation_weight(
                        src_domain, tgt_domain, rel_type, weight
                    )

        # Return all weights
        return self.get_all_weights()

    def _calculate_initial_weight(
        self,
        source_domain: str,
        target_domain: str,
        relation_type: str,
        usage_stats: Dict[str, float],
    ) -> float:
        """
        Calculate initial weight for a relation based on heuristics.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            relation_type: Type of relation or edge
            usage_stats: Usage statistics for the relation

        Returns:
            Initial weight between 0 and 1
        """
        # Default weight
        default_weight = 0.5

        # If usage stats exist, use success rate
        if usage_stats and "success_rate" in usage_stats:
            # Base weight on success rate with smoothing factor
            success_rate = usage_stats["success_rate"]
            usage_count = usage_stats.get("usage_count", 0)

            # Apply Bayesian smoothing to avoid overfitting to low sample sizes
            alpha = 1.0  # Prior success count
            beta = 1.0  # Prior failure count

            smoothed_rate = (success_rate * usage_count + alpha) / (usage_count + alpha + beta)

            # Scale by usage count (more usage = more confidence in weight)
            usage_factor = min(usage_count / 100.0, 1.0)  # Cap at 1.0

            # Weighted combination of default and observed success rate
            weight = default_weight * (1 - usage_factor) + smoothed_rate * usage_factor
        else:
            # If no usage data, use relation features if available
            features = self.weight_tracker.get_relation_features(
                source_domain, target_domain, relation_type
            )

            if features:
                # Use coverage and importance as signals
                coverage = features.get("coverage_ratio", 0.0)
                importance = features.get("ontology_importance", 0.5)

                # Weighted average
                weight = 0.4 * default_weight + 0.3 * coverage + 0.3 * importance
            else:
                weight = default_weight

        return max(0.1, min(weight, 1.0))  # Ensure weight is between 0.1 and 1.0

    def collect_training_data(self) -> Tuple[np.ndarray, np.ndarray]:
        """
        Collect training data for weight learning model.

        Returns:
            Tuple of (features, target weights)
        """
        # Get all relation metrics
        metrics_df = self.weight_tracker.get_all_relation_metrics()

        if metrics_df.empty:
            logger.warning("No relation metrics available for training")
            return np.array([]), np.array([])

        # Prepare feature matrix
        feature_data = []
        targets = []

        # Process each relation
        for _, row in metrics_df.iterrows():
            source_domain = row["source_domain"]
            target_domain = row["target_domain"]
            relation_type = row["relation_type"]

            # Get features
            features = self.weight_tracker.get_relation_features(
                source_domain, target_domain, relation_type
            )

            if not features:
                continue

            # Use success rate as target variable
            target = row["success_rate"]

            # Create a consistent feature vector
            feature_vec = []
            feature_names = []

            for name, value in sorted(features.items()):
                feature_vec.append(value)
                feature_names.append(name)

            feature_data.append(feature_vec)
            targets.append(target)

        # Save feature names for later use
        if feature_data:
            self.feature_names = feature_names

        # Convert to numpy arrays
        X = np.array(feature_data, dtype=np.float32)
        y = np.array(targets, dtype=np.float32)

        return X, y

    def train_weight_model(self, epochs: int = 100, batch_size: int = 16) -> Dict[str, float]:
        """
        Train model to learn optimal relation weights.

        Args:
            epochs: Number of training epochs
            batch_size: Batch size for training

        Returns:
            Dictionary with training metrics
        """
        # Collect training data
        X, y = self.collect_training_data()

        if len(X) < 10:  # Need a minimum amount of data
            logger.warning(f"Insufficient training data: {len(X)} samples")
            return {"error": "Insufficient training data"}

        # Standardize features
        X_scaled = self.scaler.fit_transform(X)

        # Split data
        X_train, X_val, y_train, y_val = train_test_split(
            X_scaled, y, test_size=0.2, random_state=42
        )

        # Convert to PyTorch tensors
        X_train_tensor = torch.FloatTensor(X_train)
        y_train_tensor = torch.FloatTensor(y_train).view(-1, 1)
        X_val_tensor = torch.FloatTensor(X_val)
        y_val_tensor = torch.FloatTensor(y_val).view(-1, 1)

        # Initialize model
        input_dim = X.shape[1]
        self.model = RelationWeightModel(input_dim=input_dim, hidden_dim=64)

        # Define loss function and optimizer
        criterion = nn.MSELoss()
        optimizer = optim.Adam(self.model.parameters(), lr=0.01)

        # Training loop
        train_losses = []
        val_losses = []

        for epoch in range(epochs):
            # Training
            self.model.train()
            train_loss = 0.0

            # Process in batches
            for i in range(0, len(X_train_tensor), batch_size):
                # Get batch
                batch_X = X_train_tensor[i : i + batch_size]
                batch_y = y_train_tensor[i : i + batch_size]

                # Zero gradients
                optimizer.zero_grad()

                # Forward pass
                outputs = self.model(batch_X)

                # Calculate loss
                loss = criterion(outputs, batch_y)

                # Backward pass and optimize
                loss.backward()
                optimizer.step()

                train_loss += loss.item() * batch_X.size(0)

            train_loss /= len(X_train_tensor)
            train_losses.append(train_loss)

            # Validation
            self.model.eval()
            val_loss = 0.0

            with torch.no_grad():
                outputs = self.model(X_val_tensor)
                val_loss = criterion(outputs, y_val_tensor).item()

            val_losses.append(val_loss)

            # Log progress
            if (epoch + 1) % 10 == 0:
                logger.info(
                    f"Epoch {epoch + 1}/{epochs}, "
                    f"Train Loss: {train_loss:.4f}, "
                    f"Val Loss: {val_loss:.4f}"
                )

        # Calculate performance metrics
        self.model.eval()

        with torch.no_grad():
            val_preds = self.model(X_val_tensor).numpy().flatten()
            val_true = y_val_tensor.numpy().flatten()

            # Calculate metrics
            mse = np.mean((val_preds - val_true) ** 2)
            mae = np.mean(np.abs(val_preds - val_true))
            r2 = 1 - np.sum((val_true - val_preds) ** 2) / np.sum(
                (val_true - np.mean(val_true)) ** 2
            )

        # Set flag
        self.is_trained = True

        # Update weights based on trained model
        self._update_weights_from_model()

        return {
            "train_loss": train_losses[-1],
            "val_loss": val_losses[-1],
            "mse": mse,
            "mae": mae,
            "r2": r2,
            "epochs": epochs,
            "train_samples": len(X_train),
            "val_samples": len(X_val),
        }

    def _update_weights_from_model(self) -> None:
        """Update relation weights using the trained model."""
        if not self.is_trained or self.model is None:
            logger.warning("Model not trained, cannot update weights")
            return

        # Get all relation metrics
        metrics_df = self.weight_tracker.get_all_relation_metrics()

        if metrics_df.empty:
            return

        # Process each relation
        for _, row in metrics_df.iterrows():
            source_domain = row["source_domain"]
            target_domain = row["target_domain"]
            relation_type = row["relation_type"]

            # Get features
            features = self.weight_tracker.get_relation_features(
                source_domain, target_domain, relation_type
            )

            if not features:
                continue

            # Create feature vector
            feature_vec = []

            for name in self.feature_names:
                feature_vec.append(features.get(name, 0.0))

            # Convert to numpy array and scale
            X = np.array([feature_vec], dtype=np.float32)
            X_scaled = self.scaler.transform(X)

            # Convert to tensor
            X_tensor = torch.FloatTensor(X_scaled)

            # Get prediction
            self.model.eval()
            with torch.no_grad():
                predicted_weight = self.model(X_tensor).item()

            # Update weight
            self.weight_tracker.set_relation_weight(
                source_domain, target_domain, relation_type, predicted_weight
            )

    def predict_relation_weight(
        self, source_domain: str, target_domain: str, relation_type: str
    ) -> float:
        """
        Predict weight for a relation using the trained model.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            relation_type: Type of relation or edge

        Returns:
            Predicted weight between 0 and 1
        """
        # Return cached weight if available
        cached_weight = self.weight_tracker.get_relation_weight(
            source_domain, target_domain, relation_type
        )

        # If model not trained or no features, return cached or default weight
        if not self.is_trained or self.model is None:
            return cached_weight

        # Get features
        features = self.weight_tracker.get_relation_features(
            source_domain, target_domain, relation_type
        )

        if not features:
            return cached_weight

        # Create feature vector
        feature_vec = []

        for name in self.feature_names:
            feature_vec.append(features.get(name, 0.0))

        # Convert to numpy array and scale
        X = np.array([feature_vec], dtype=np.float32)
        X_scaled = self.scaler.transform(X)

        # Convert to tensor
        X_tensor = torch.FloatTensor(X_scaled)

        # Get prediction
        self.model.eval()
        with torch.no_grad():
            predicted_weight = self.model(X_tensor).item()

        return predicted_weight

    def get_all_weights(self) -> Dict[str, float]:
        """
        Get all relation weights.

        Returns:
            Dictionary mapping relation keys to weights
        """
        # Get all relation metrics
        metrics_df = self.weight_tracker.get_all_relation_metrics()

        if metrics_df.empty:
            return {}

        # Extract weights
        weights = {}

        for _, row in metrics_df.iterrows():
            source_domain = row["source_domain"]
            target_domain = row["target_domain"]
            relation_type = row["relation_type"]

            key = f"{source_domain}:{target_domain}:{relation_type}"
            weights[key] = row["weight"]

        return weights

    def update_weights_from_feedback(
        self, feedback_data: List[Dict[str, Any]], learning_rate: float = 0.1
    ) -> int:
        """
        Update weights based on feedback data.

        Args:
            feedback_data: List of feedback dictionaries
            learning_rate: Rate at which to adjust weights

        Returns:
            Number of weights updated
        """
        if not feedback_data:
            return 0

        updates = 0

        for feedback in feedback_data:
            # Extract feedback components
            source_domain = feedback.get("source_domain")
            target_domain = feedback.get("target_domain")
            relation_type = feedback.get("relation_type")
            success = feedback.get("success", False)

            if not all([source_domain, target_domain, relation_type]):
                continue

            # Record usage
            self.weight_tracker.record_relation_usage(
                source_domain, target_domain, relation_type, success
            )

            # Get current weight
            current_weight = self.weight_tracker.get_relation_weight(
                source_domain, target_domain, relation_type
            )

            # Update weight based on feedback
            if success:
                # Increase weight for successful usage
                new_weight = current_weight + learning_rate * (1 - current_weight)
            else:
                # Decrease weight for unsuccessful usage
                new_weight = current_weight - learning_rate * current_weight

            # Set updated weight
            self.weight_tracker.set_relation_weight(
                source_domain, target_domain, relation_type, new_weight
            )

            updates += 1

        return updates

    def get_top_relations(
        self, source_domain: str, target_domain: str, n: int = 5
    ) -> List[Tuple[str, float]]:
        """
        Get top relations between domains by weight.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            n: Number of relations to return

        Returns:
            List of (relation_type, weight) tuples
        """
        # Get all relation types between these domains
        relation_types = self.weight_tracker.get_domain_pair_relations(source_domain, target_domain)

        if not relation_types:
            relation_types = self.kg_connector.get_relation_types(source_domain, target_domain)

        # Get weights for these relations
        relations_with_weights = []

        for rel_type in relation_types:
            weight = self.weight_tracker.get_relation_weight(source_domain, target_domain, rel_type)

            relations_with_weights.append((rel_type, weight))

        # Sort by weight and return top n
        sorted_relations = sorted(relations_with_weights, key=lambda x: x[1], reverse=True)

        return sorted_relations[:n]

    def save_model(self, path: str) -> bool:
        """
        Save the trained model and weights to a file.

        Args:
            path: File path to save to

        Returns:
            True if successful, False otherwise
        """
        if not self.is_trained or self.model is None:
            logger.warning("No trained model to save")
            return False

        try:
            # Save model state
            model_state = {
                "model_state_dict": self.model.state_dict(),
                "scaler_mean": self.scaler.mean_,
                "scaler_scale": self.scaler.scale_,
                "feature_names": self.feature_names,
                "input_dim": next(self.model.parameters()).size(1),
            }

            # Save weights
            weights = self.get_all_weights()

            # Combine in a single dictionary
            save_dict = {
                "model_state": model_state,
                "weights": weights,
                "is_trained": self.is_trained,
            }

            # Save to file
            torch.save(save_dict, path)

            logger.info(f"Model and weights saved to {path}")
            return True

        except Exception as e:
            logger.error(f"Error saving model: {e}")
            return False

    def load_model(self, path: str) -> bool:
        """
        Load a trained model and weights from a file.

        Args:
            path: File path to load from

        Returns:
            True if successful, False otherwise
        """
        try:
            # Load from file
            save_dict = torch.load(path)

            # Extract model state
            model_state = save_dict.get("model_state", {})

            if not model_state:
                logger.error("Invalid model file: missing model state")
                return False

            # Initialize model
            input_dim = model_state.get("input_dim", 10)  # Default to 10 if not found
            self.model = RelationWeightModel(input_dim=input_dim, hidden_dim=64)

            # Load model state
            self.model.load_state_dict(model_state.get("model_state_dict"))

            # Load scaler parameters
            self.scaler = StandardScaler()
            self.scaler.mean_ = model_state.get("scaler_mean")
            self.scaler.scale_ = model_state.get("scaler_scale")

            # Load feature names
            self.feature_names = model_state.get("feature_names", [])

            # Load weights
            weights = save_dict.get("weights", {})

            for key, weight in weights.items():
                # Split key into components
                parts = key.split(":")
                if len(parts) != 3:
                    continue

                source_domain, target_domain, relation_type = parts

                # Set weight
                self.weight_tracker.set_relation_weight(
                    source_domain, target_domain, relation_type, weight
                )

            # Set trained flag
            self.is_trained = save_dict.get("is_trained", False)

            logger.info(f"Model and weights loaded from {path}")
            return True

        except Exception as e:
            logger.error(f"Error loading model: {e}")
            return False


# Export key classes for easy imports
__all__ = [
    "RelationWeightModel",
    "RelationWeightTracker",
    "RelationFeatureExtractor",
    "CrossDomainRelationWeightLearner",
]
