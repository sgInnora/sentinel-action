"""
Token-Level Voting for Innora-Sentinel

Features:
- Multi-model weighted voting
- Confidence calibration
- Dynamic threshold adjustment
"""

import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import torch
import torch.nn.functional as F


logger = logging.getLogger(__name__)


@dataclass
class ModelVote:
    """Vote from a single model"""

    model_name: str
    token_logits: torch.Tensor
    confidence: float


class TokenLevelVoting:
    """
    Token-Level Voting Mechanism

    Provides multi-model voting with:
    - Weighted voting based on model confidence
    - Dynamic weight adjustment
    - Uncertainty detection
    """

    def __init__(
        self,
        models: List[Any],
        model_names: List[str],
        initial_weights: Optional[List[float]] = None,
        temperature: float = 0.7,
        uncertainty_threshold: float = 0.3,
    ):
        self.models = models
        self.model_names = model_names

        # Initialize weights
        if initial_weights:
            self.weights = torch.tensor(initial_weights, dtype=torch.float32)
        else:
            # Equal weights
            self.weights = torch.ones(len(models), dtype=torch.float32)

        # Normalize weights
        self.weights = self.weights / self.weights.sum()

        self.temperature = temperature
        self.uncertainty_threshold = uncertainty_threshold

        # Device
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

        # Move weights to device
        self.weights = self.weights.to(self.device)

        # Stats
        self.stats = {
            "total_votes": 0,
            "weighted_votes": 0,
            "best_model_votes": 0,
            "weight_adjustments": 0,
        }

    def _compute_confidence(self, logits: torch.Tensor) -> float:
        """
        Compute confidence from logits

        Args:
            logits: Token logits

        Returns:
            Confidence score (0-1)
        """
        # Apply temperature
        probs = F.softmax(logits / self.temperature, dim=-1)

        # Compute entropy
        entropy = -torch.sum(probs * torch.log(probs + 1e-10), dim=-1)
        max_entropy = torch.log(torch.tensor(probs.size(-1), dtype=torch.float32))

        # Normalize to 0-1 (lower entropy = higher confidence)
        confidence = 1.0 - (entropy / max_entropy)

        return confidence.mean().item()

    def _adaptive_weight_adjust(self, confidences: List[float]) -> None:
        """
        Adjust weights based on confidence

        Args:
            confidences: List of model confidences
        """
        if len(confidences) != len(self.weights):
            return

        # Calculate new weights based on confidence
        conf_tensor = torch.tensor(confidences, dtype=torch.float32, device=self.device)

        # Weighted average with current weights
        new_weights = self.weights * conf_tensor
        new_weights = new_weights / new_weights.sum()

        # Smooth update (avoid drastic changes)
        alpha = 0.2
        self.weights = (1 - alpha) * self.weights + alpha * new_weights

        self.stats["weight_adjustments"] += 1

    def vote(
        self, input_ids: torch.Tensor, max_tokens: int = 50
    ) -> Tuple[torch.Tensor, List[Dict]]:
        """
        Perform token-level voting

        Args:
            input_ids: Input token IDs
            max_tokens: Maximum tokens to generate

        Returns:
            Generated token IDs, Vote details per step
        """
        generated = input_ids.to(self.device)
        vote_details = []

        for step in range(max_tokens):
            # Collect votes from each model
            model_votes: List[ModelVote] = []

            for model, model_name in zip(self.models, self.model_names):
                with torch.no_grad():
                    outputs = model(generated)
                    logits = outputs.logits[:, -1, :]

                    # Compute confidence
                    confidence = self._compute_confidence(logits)

                    model_votes.append(
                        ModelVote(model_name=model_name, token_logits=logits, confidence=confidence)
                    )

            # Extract confidences
            confidences = [v.confidence for v in model_votes]

            # Adaptive weight adjustment
            self._adaptive_weight_adjust(confidences)

            # Check uncertainty
            uncertainties = [1.0 - c for c in confidences]
            avg_uncertainty = sum(uncertainties) / len(uncertainties)

            # Decision: weighted average vs best model
            if avg_uncertainty > self.uncertainty_threshold:
                # High uncertainty: use weighted average
                weighted_logits = sum(w * v.token_logits for w, v in zip(self.weights, model_votes))
                self.stats["weighted_votes"] += 1
                decision_type = "weighted"
            else:
                # Low uncertainty: use best model
                best_idx = confidences.index(max(confidences))
                weighted_logits = model_votes[best_idx].token_logits
                self.stats["best_model_votes"] += 1
                decision_type = "best_model"

            # Sample next token
            probs = F.softmax(weighted_logits / self.temperature, dim=-1)
            next_token = torch.multinomial(probs, num_samples=1)

            # Append to generated sequence
            generated = torch.cat([generated, next_token], dim=-1)

            # Record vote details
            vote_details.append(
                {
                    "step": step,
                    "decision": decision_type,
                    "weights": self.weights.cpu().tolist(),
                    "confidences": confidences,
                    "selected_token": next_token.item(),
                }
            )

            # Check for EOS
            if next_token.item() == model_votes[0].model.config.eos_token_id:
                break

        self.stats["total_votes"] += 1

        return generated, vote_details

    def get_stats(self) -> Dict:
        """Get voting statistics"""
        return {
            "total_votes": self.stats["total_votes"],
            "weighted_votes": self.stats["weighted_votes"],
            "best_model_votes": self.stats["best_model_votes"],
            "weight_adjustments": self.stats["weight_adjustments"],
            "current_weights": self.weights.cpu().tolist(),
        }

    def reset_weights(self) -> None:
        """Reset weights to equal"""
        self.weights = torch.ones(len(self.models), dtype=torch.float32)
        self.weights = self.weights / self.weights.sum()


# Convenience function
def create_voting_system(model_configs: List[Dict], temperature: float = 0.7) -> TokenLevelVoting:
    """
    Create voting system from model configs

    Args:
        model_configs: List of model configurations
        temperature: Sampling temperature

    Returns:
        Configured voting system
    """
    # This is a placeholder - actual implementation would load models
    models = []  # Would load actual models
    names = [c["name"] for c in model_configs]
    weights = [c.get("weight", 1.0) for c in model_configs]

    return TokenLevelVoting(
        models=models, model_names=names, initial_weights=weights, temperature=temperature
    )
