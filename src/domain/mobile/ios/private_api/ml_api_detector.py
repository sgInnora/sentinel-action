"""
Machine Learning-based Private API Detector

This module implements machine learning models to detect private API usage patterns
in iOS applications. It uses both traditional ML and deep learning approaches.
"""

import hashlib
import json
import logging
import pickle
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import joblib
import nltk
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler


# Download required NLTK data
try:
    nltk.download("punkt", quiet=True)
    nltk.download("stopwords", quiet=True)
except Exception:
    pass


@dataclass
class APIFeatures:
    """Features extracted from API calls"""

    # Basic features
    api_name: str
    framework: str
    selector: Optional[str] = None
    class_name: Optional[str] = None

    # String features
    name_length: int = 0
    has_underscore_prefix: bool = False
    has_private_keyword: bool = False
    has_internal_keyword: bool = False
    camel_case_words: int = 0

    # Structural features
    argument_count: int = 0
    return_type: Optional[str] = None
    is_class_method: bool = False
    is_property: bool = False

    # Context features
    caller_framework: Optional[str] = None
    call_frequency: int = 0
    unique_callers: int = 0

    # Pattern features
    matches_private_pattern: bool = False
    in_private_framework: bool = False
    uses_runtime_manipulation: bool = False

    # Computed features
    feature_vector: Optional[np.ndarray] = None
    embeddings: Optional[np.ndarray] = None


class PrivateAPIDetector(nn.Module):
    """Neural network for private API detection"""

    def __init__(self, input_size: int, hidden_sizes: List[int] = None) -> None:
        super().__init__()
        if hidden_sizes is None:
            hidden_sizes = [128, 64, 32]

        layers = []
        prev_size = input_size

        for hidden_size in hidden_sizes:
            layers.extend(
                [
                    nn.Linear(prev_size, hidden_size),
                    nn.ReLU(),
                    nn.BatchNorm1d(hidden_size),
                    nn.Dropout(0.3),
                ]
            )
            prev_size = hidden_size

        layers.append(nn.Linear(prev_size, 2))  # Binary classification

        self.model = nn.Sequential(*layers)

    def forward(self, x: Any) -> Any:
        return self.model(x)


class APIEmbeddingModel(nn.Module):
    """Model for generating API embeddings"""

    def __init__(self, vocab_size: int, embedding_dim: int = 128) -> None:
        super().__init__()

        self.embedding = nn.Embedding(vocab_size, embedding_dim)
        self.lstm = nn.LSTM(embedding_dim, 64, num_layers=2, batch_first=True, bidirectional=True)
        self.fc = nn.Linear(128, 64)

    def forward(self, x: Any) -> Any:
        embedded = self.embedding(x)
        output, (hidden, _) = self.lstm(embedded)

        # Use last hidden state from both directions
        combined = torch.cat([hidden[-2], hidden[-1]], dim=1)
        return self.fc(combined)


class MLPrivateAPIDetector:
    """Machine learning-based private API detector"""

    def __init__(self, model_path: Optional[str] = None) -> None:
        self.logger = logging.getLogger(__name__)
        self.model_path = Path(model_path) if model_path else None

        # Initialize models
        self.rf_classifier = None
        self.gb_classifier = None
        self.nn_detector = None
        self.embedding_model = None

        # Feature engineering
        self.scaler = StandardScaler()
        self.label_encoder = LabelEncoder()
        self.framework_encoder = LabelEncoder()

        # Vocabulary for embeddings
        self.vocabulary = {}
        self.vocab_size = 0

        # Load pre-trained models if available
        if self.model_path and self.model_path.exists():
            self.load_models()

        # Private API patterns
        self.private_patterns = self._load_private_patterns()

    def _load_private_patterns(self) -> Dict[str, List[str]]:
        """Load known private API patterns"""
        return {
            "prefixes": ["_", "__", "private", "internal"],
            "keywords": ["Private", "Internal", "Hidden", "Undocumented"],
            "frameworks": [
                "SpringBoardServices",
                "MobileInstallation",
                "AppSupport",
                "ChatKit",
                "IMCore",
            ],
            "selectors": [
                "_.*Private.*",
                "_.*Internal.*",
                "_.*Hidden.*",
                ".*WithPrivate.*",
                ".*_block_invoke.*",
            ],
        }

    def extract_features(self, api_info: Dict[str, Any]) -> APIFeatures:
        """Extract features from API information"""
        features = APIFeatures(
            api_name=api_info.get("api_name", ""),
            framework=api_info.get("framework", ""),
            selector=api_info.get("selector"),
            class_name=api_info.get("class_name"),
        )

        # String features
        features.name_length = len(features.api_name)
        features.has_underscore_prefix = features.api_name.startswith("_")
        features.has_private_keyword = any(
            keyword.lower() in features.api_name.lower()
            for keyword in self.private_patterns["keywords"]
        )
        features.has_internal_keyword = "internal" in features.api_name.lower()

        # Count camelCase words
        camel_parts = self._split_camel_case(features.api_name)
        features.camel_case_words = len(camel_parts)

        # Structural features
        features.argument_count = api_info.get("argument_count", 0)
        features.return_type = api_info.get("return_type")
        features.is_class_method = api_info.get("is_class_method", False)
        features.is_property = api_info.get("is_property", False)

        # Context features
        features.caller_framework = api_info.get("caller_framework")
        features.call_frequency = api_info.get("call_frequency", 0)
        features.unique_callers = api_info.get("unique_callers", 0)

        # Pattern matching
        features.matches_private_pattern = self._matches_private_pattern(features.api_name)
        features.in_private_framework = features.framework in self.private_patterns["frameworks"]
        features.uses_runtime_manipulation = api_info.get("uses_runtime_manipulation", False)

        # Generate feature vector
        features.feature_vector = self._create_feature_vector(features)

        # Generate embeddings
        features.embeddings = self._generate_embeddings(features.api_name)

        return features

    def _split_camel_case(self, text: str) -> List[str]:
        """Split camelCase text into words"""
        import re

        return re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z])", text)

    def _matches_private_pattern(self, api_name: str) -> bool:
        """Check if API name matches private patterns"""
        import re

        for pattern in self.private_patterns["selectors"]:
            if re.match(pattern, api_name):
                return True

        return any(prefix in api_name for prefix in self.private_patterns["prefixes"])

    def _create_feature_vector(self, features: APIFeatures) -> np.ndarray:
        """Create numerical feature vector"""
        vector = [
            # Numerical features
            features.name_length,
            features.camel_case_words,
            features.argument_count,
            features.call_frequency,
            features.unique_callers,
            # Boolean features (as 0/1)
            int(features.has_underscore_prefix),
            int(features.has_private_keyword),
            int(features.has_internal_keyword),
            int(features.is_class_method),
            int(features.is_property),
            int(features.matches_private_pattern),
            int(features.in_private_framework),
            int(features.uses_runtime_manipulation),
            # Encoded categorical features
            self._encode_framework(features.framework),
            self._encode_return_type(features.return_type),
        ]

        return np.array(vector)

    def _encode_framework(self, framework: str) -> int:
        """Encode framework name to numerical value"""
        if not framework:
            return 0

        try:
            if not hasattr(self.framework_encoder, "classes_"):
                # If encoder not fitted, use hash
                return hash(framework) % 1000
            return self.framework_encoder.transform([framework])[0]
        except Exception:
            return 0

    def _encode_return_type(self, return_type: Optional[str]) -> int:
        """Encode return type to numerical value"""
        if not return_type:
            return 0

        common_types = ["void", "BOOL", "NSString", "id", "NSInteger"]
        if return_type in common_types:
            return common_types.index(return_type) + 1

        return len(common_types) + 1  # Other types

    def _generate_embeddings(self, api_name: str) -> np.ndarray:
        """Generate embeddings for API name"""
        # Tokenize
        tokens = word_tokenize(api_name.lower())

        # Create or update vocabulary
        for token in tokens:
            if token not in self.vocabulary:
                self.vocabulary[token] = len(self.vocabulary)

        # Convert to indices
        indices = [self.vocabulary.get(token, 0) for token in tokens]

        if self.embedding_model and indices:
            # Use trained embedding model
            with torch.no_grad():
                indices_tensor = torch.LongTensor([indices])
                embeddings = self.embedding_model(indices_tensor)
                return embeddings.numpy()[0]
        else:
            # Use simple averaging of one-hot vectors
            vocab_size = max(len(self.vocabulary), 100)
            embeddings = np.zeros(64)  # Default embedding size

            for idx in indices:
                one_hot = np.zeros(vocab_size)
                one_hot[idx % vocab_size] = 1
                embeddings += one_hot[:64]

            return embeddings / len(indices) if indices else embeddings

    def train_models(self, training_data: List[Dict[str, Any]], labels: List[bool]) -> None:
        """Train all models on provided data"""
        self.logger.info("Starting model training...")

        # Extract features
        features_list = []
        for data in training_data:
            features = self.extract_features(data)
            features_list.append(features)

        # Prepare feature matrix
        X = np.array([f.feature_vector for f in features_list])
        y = np.array(labels)

        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )

        # Scale features
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)

        # Train Random Forest
        self.logger.info("Training Random Forest...")
        self.rf_classifier = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
        self.rf_classifier.fit(X_train_scaled, y_train)

        # Train Gradient Boosting
        self.logger.info("Training Gradient Boosting...")
        self.gb_classifier = GradientBoostingClassifier(
            n_estimators=100, learning_rate=0.1, random_state=42
        )
        self.gb_classifier.fit(X_train_scaled, y_train)

        # Train Neural Network
        self.logger.info("Training Neural Network...")
        self._train_neural_network(X_train_scaled, y_train, X_test_scaled, y_test)

        # Train Embedding Model
        self.logger.info("Training Embedding Model...")
        self._train_embedding_model(features_list, labels)

        # Evaluate models
        self._evaluate_models(X_test_scaled, y_test)

        # Save models
        if self.model_path:
            self.save_models()

    def _train_neural_network(
        self, X_train: np.ndarray, y_train: np.ndarray, X_test: np.ndarray, y_test: np.ndarray
    ):
        """Train the neural network detector"""
        input_size = X_train.shape[1]
        self.nn_detector = PrivateAPIDetector(input_size)

        # Convert to PyTorch tensors
        X_train_tensor = torch.FloatTensor(X_train)
        y_train_tensor = torch.LongTensor(y_train)
        X_test_tensor = torch.FloatTensor(X_test)
        y_test_tensor = torch.LongTensor(y_test)

        # Training parameters
        criterion = nn.CrossEntropyLoss()
        optimizer = torch.optim.Adam(self.nn_detector.parameters(), lr=0.001)
        batch_size = 32
        epochs = 50

        # Training loop
        for epoch in range(epochs):
            total_loss = 0

            for i in range(0, len(X_train), batch_size):
                batch_X = X_train_tensor[i : i + batch_size]
                batch_y = y_train_tensor[i : i + batch_size]

                optimizer.zero_grad()
                outputs = self.nn_detector(batch_X)
                loss = criterion(outputs, batch_y)
                loss.backward()
                optimizer.step()

                total_loss += loss.item()

            if epoch % 10 == 0:
                # Validation
                with torch.no_grad():
                    val_outputs = self.nn_detector(X_test_tensor)
                    val_loss = criterion(val_outputs, y_test_tensor)
                    _, val_predicted = torch.max(val_outputs, 1)
                    accuracy = (val_predicted == y_test_tensor).float().mean()

                self.logger.info(
                    f"Epoch {epoch}: Loss={total_loss:.4f}, "
                    f"Val Loss={val_loss:.4f}, Accuracy={accuracy:.4f}"
                )

    def _train_embedding_model(self, features_list: List[APIFeatures], labels: List[bool]) -> None:
        """Train the embedding model"""
        # Build vocabulary
        all_tokens = []
        for features in features_list:
            tokens = word_tokenize(features.api_name.lower())
            all_tokens.extend(tokens)

        # Create vocabulary
        unique_tokens = list(set(all_tokens))
        self.vocabulary = {token: idx for idx, token in enumerate(unique_tokens)}
        self.vocab_size = len(self.vocabulary)

        # Initialize embedding model
        self.embedding_model = APIEmbeddingModel(self.vocab_size)

        # Prepare training data
        sequences = []
        for features in features_list:
            tokens = word_tokenize(features.api_name.lower())
            sequence = [self.vocabulary.get(token, 0) for token in tokens]
            sequences.append(sequence)

        # Pad sequences
        max_length = max(len(seq) for seq in sequences)
        padded_sequences = []
        for seq in sequences:
            padded = seq + [0] * (max_length - len(seq))
            padded_sequences.append(padded[:max_length])

        # Convert to tensors
        X = torch.LongTensor(padded_sequences)
        y = torch.FloatTensor(labels)

        # Simple training loop (could be improved)
        optimizer = torch.optim.Adam(self.embedding_model.parameters())
        criterion = nn.MSELoss()

        for epoch in range(20):
            embeddings = self.embedding_model(X)

            # Simple task: predict if API is private from embeddings
            predictor = nn.Linear(64, 1)
            predictions = torch.sigmoid(predictor(embeddings).squeeze())

            loss = criterion(predictions, y)

            optimizer.zero_grad()
            loss.backward()
            optimizer.step()

    def _evaluate_models(self, X_test: np.ndarray, y_test: np.ndarray) -> None:
        """Evaluate all trained models"""
        models = {"Random Forest": self.rf_classifier, "Gradient Boosting": self.gb_classifier}

        for name, model in models.items():
            if model is None:
                continue

            predictions = model.predict(X_test)

            self.logger.info(f"\n{name} Performance:")
            self.logger.info(classification_report(y_test, predictions))

            # Feature importance for tree-based models
            if hasattr(model, "feature_importances_"):
                importances = model.feature_importances_
                feature_names = [
                    "name_length",
                    "camel_case_words",
                    "argument_count",
                    "call_frequency",
                    "unique_callers",
                    "has_underscore_prefix",
                    "has_private_keyword",
                    "has_internal_keyword",
                    "is_class_method",
                    "is_property",
                    "matches_private_pattern",
                    "in_private_framework",
                    "uses_runtime_manipulation",
                    "framework_encoded",
                    "return_type_encoded",
                ]

                importance_dict = dict(zip(feature_names, importances))
                sorted_features = sorted(importance_dict.items(), key=lambda x: x[1], reverse=True)

                self.logger.info(f"\nTop feature importances for {name}:")
                for feat, imp in sorted_features[:5]:
                    self.logger.info(f"  {feat}: {imp:.4f}")

    def predict(self, api_info: Dict[str, Any]) -> Dict[str, Any]:
        """Predict if an API is private"""
        features = self.extract_features(api_info)

        if features.feature_vector is None:
            return {"is_private": False, "confidence": 0.0, "method": "none"}

        # Scale features
        X = features.feature_vector.reshape(1, -1)
        X_scaled = self.scaler.transform(X)

        predictions = {}

        # Random Forest prediction
        if self.rf_classifier:
            rf_prob = self.rf_classifier.predict_proba(X_scaled)[0]
            predictions["random_forest"] = {
                "is_private": bool(rf_prob[1] > 0.5),
                "confidence": float(rf_prob[1]),
            }

        # Gradient Boosting prediction
        if self.gb_classifier:
            gb_prob = self.gb_classifier.predict_proba(X_scaled)[0]
            predictions["gradient_boosting"] = {
                "is_private": bool(gb_prob[1] > 0.5),
                "confidence": float(gb_prob[1]),
            }

        # Neural Network prediction
        if self.nn_detector:
            with torch.no_grad():
                X_tensor = torch.FloatTensor(X_scaled)
                nn_output = F.softmax(self.nn_detector(X_tensor), dim=1)
                nn_prob = nn_output[0][1].item()

            predictions["neural_network"] = {
                "is_private": bool(nn_prob > 0.5),
                "confidence": float(nn_prob),
            }

        # Ensemble prediction
        if predictions:
            confidences = [p["confidence"] for p in predictions.values()]
            avg_confidence = np.mean(confidences)

            return {
                "is_private": avg_confidence > 0.5,
                "confidence": avg_confidence,
                "method": "ensemble",
                "individual_predictions": predictions,
            }

        # Fallback to pattern matching
        return {
            "is_private": features.matches_private_pattern or features.in_private_framework,
            "confidence": 0.8 if features.matches_private_pattern else 0.6,
            "method": "pattern_matching",
        }

    def analyze_api_similarity(self, api_name: str, known_private_apis: List[str]) -> float:
        """Analyze similarity between an API and known private APIs"""
        # Generate embeddings
        api_embedding = self._generate_embeddings(api_name)

        similarities = []
        for private_api in known_private_apis:
            private_embedding = self._generate_embeddings(private_api)

            # Cosine similarity
            similarity = np.dot(api_embedding, private_embedding) / (
                np.linalg.norm(api_embedding) * np.linalg.norm(private_embedding) + 1e-8
            )
            similarities.append(similarity)

        return max(similarities) if similarities else 0.0

    def save_models(self) -> None:
        """Save trained models to disk"""
        if not self.model_path:
            self.logger.warning("No model path specified, skipping save")
            return

        self.model_path.mkdir(parents=True, exist_ok=True)

        # Save sklearn models
        if self.rf_classifier:
            joblib.dump(self.rf_classifier, self.model_path / "rf_classifier.pkl")

        if self.gb_classifier:
            joblib.dump(self.gb_classifier, self.model_path / "gb_classifier.pkl")

        # Save scaler and encoders
        joblib.dump(self.scaler, self.model_path / "scaler.pkl")
        joblib.dump(self.label_encoder, self.model_path / "label_encoder.pkl")
        joblib.dump(self.framework_encoder, self.model_path / "framework_encoder.pkl")

        # Save PyTorch models
        if self.nn_detector:
            torch.save(self.nn_detector.state_dict(), self.model_path / "nn_detector.pth")

        if self.embedding_model:
            torch.save(self.embedding_model.state_dict(), self.model_path / "embedding_model.pth")

        # Save vocabulary
        with open(self.model_path / "vocabulary.json", "w", encoding="utf-8") as f:
            json.dump(self.vocabulary, f)

        self.logger.info(f"Models saved to {self.model_path}")

    def load_models(self) -> None:
        """Load trained models from disk"""
        if not self.model_path or not self.model_path.exists():
            self.logger.warning("Model path does not exist")
            return

        # Load sklearn models
        rf_path = self.model_path / "rf_classifier.pkl"
        if rf_path.exists():
            self.rf_classifier = joblib.load(rf_path)

        gb_path = self.model_path / "gb_classifier.pkl"
        if gb_path.exists():
            self.gb_classifier = joblib.load(gb_path)

        # Load scaler and encoders
        scaler_path = self.model_path / "scaler.pkl"
        if scaler_path.exists():
            self.scaler = joblib.load(scaler_path)

        label_encoder_path = self.model_path / "label_encoder.pkl"
        if label_encoder_path.exists():
            self.label_encoder = joblib.load(label_encoder_path)

        framework_encoder_path = self.model_path / "framework_encoder.pkl"
        if framework_encoder_path.exists():
            self.framework_encoder = joblib.load(framework_encoder_path)

        # Load vocabulary
        vocab_path = self.model_path / "vocabulary.json"
        if vocab_path.exists():
            with open(vocab_path, encoding="utf-8") as f:
                self.vocabulary = json.load(f)
                self.vocab_size = len(self.vocabulary)

        # Load PyTorch models
        nn_path = self.model_path / "nn_detector.pth"
        if nn_path.exists():
            # Need to initialize model first
            input_size = 15  # Should match feature vector size
            self.nn_detector = PrivateAPIDetector(input_size)
            self.nn_detector.load_state_dict(torch.load(nn_path))
            self.nn_detector.eval()

        embedding_path = self.model_path / "embedding_model.pth"
        if embedding_path.exists() and self.vocab_size > 0:
            self.embedding_model = APIEmbeddingModel(self.vocab_size)
            self.embedding_model.load_state_dict(torch.load(embedding_path))
            self.embedding_model.eval()

        self.logger.info(f"Models loaded from {self.model_path}")


def main() -> None:
    """Main function for testing"""
    # Create sample training data
    training_data = [
        {
            "api_name": "_internalMethod",
            "framework": "UIKit",
            "argument_count": 2,
            "is_class_method": False,
            "call_frequency": 10,
        },
        {
            "api_name": "publicMethod",
            "framework": "Foundation",
            "argument_count": 1,
            "is_class_method": True,
            "call_frequency": 100,
        },
        {
            "api_name": "LSApplicationWorkspace",
            "framework": "MobileCoreServices",
            "argument_count": 0,
            "is_class_method": True,
            "call_frequency": 5,
        },
    ]

    labels = [True, False, True]  # True = private, False = public

    # Initialize detector
    detector = MLPrivateAPIDetector(model_path="./ml_models")

    # Train models
    detector.train_models(training_data, labels)

    # Test prediction
    test_api = {
        "api_name": "_privateHelper",
        "framework": "SpringBoardServices",
        "argument_count": 3,
    }

    result = detector.predict(test_api)
    print(f"Prediction: {result}")


if __name__ == "__main__":
    main()
