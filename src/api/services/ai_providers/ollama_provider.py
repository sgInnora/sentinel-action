"""Ollama API Provider for local model inference"""

import logging
import os
from typing import Any, Dict, Optional


# Optional import to handle missing package gracefully
try:
    import ollama

    OLLAMA_AVAILABLE = True
except ImportError:
    OLLAMA_AVAILABLE = False

logger = logging.getLogger(__name__)


class OllamaProvider:
    """Ollama API Provider for local LLM inference"""

    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None) -> None:
        """Initialize Ollama provider with specified model

        Args:
            api_key: Not used for Ollama but kept for API consistency
            model: Model name to use (default from OLLAMA_MODEL env var or gemma3:27b)
        """
        if not OLLAMA_AVAILABLE:
            logger.warning("Ollama package not installed. Install with 'pip install ollama'")

        # Get model from parameters, env var, or default to gemma3:27b
        self.model = model or os.getenv("OLLAMA_MODEL", "gemma3:27b")
        self.name = "ollama"
        self.available = OLLAMA_AVAILABLE

    def generate(self, prompt: str) -> str:
        """Generate a response using Ollama model

        Args:
            prompt: The prompt text to send to the model

        Returns:
            Generated text response

        Raises:
            RuntimeError: If Ollama package is not installed or connection failed
        """
        if not OLLAMA_AVAILABLE:
            raise RuntimeError("Ollama package not installed. Install with 'pip install ollama'")

        try:
            response = ollama.generate(model=self.model, prompt=prompt)
            return response["response"]
        except Exception as e:
            logger.error(f"Ollama generation failed: {e!s}")
            raise RuntimeError(f"Failed to generate response with Ollama: {e!s}")

    def check_availability(self) -> bool:
        """Check if Ollama service is available

        Returns:
            True if service is available, False otherwise
        """
        if not OLLAMA_AVAILABLE:
            return False

        try:
            # Simple ping to check if service is running
            models = ollama.list()
            return True
        except Exception as e:
            logger.error(f"Ollama service check failed: {e!s}")
            return False
