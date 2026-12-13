"""OpenAI API Provider for model inference"""

import logging
import os
from typing import Any, Dict, Optional


# Optional import to handle missing package gracefully
try:
    from openai import OpenAI

    OPENAI_AVAILABLE = True
except ImportError:
    OPENAI_AVAILABLE = False

logger = logging.getLogger(__name__)


class OpenAIProvider:
    """OpenAI API Provider for LLM inference"""

    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None) -> None:
        """Initialize OpenAI provider with API key and model

        Args:
            api_key: OpenAI API key
            model: Model name to use (default from OPENAI_MODEL env var or gpt-4-turbo)
        """
        if not OPENAI_AVAILABLE:
            logger.warning("OpenAI package not installed. Install with 'pip install openai'")
            self.available = False
            return

        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        if not self.api_key:
            logger.warning("OpenAI API key not provided or found in environment variables")
            self.available = False
            return

        # Get model from parameters, env var, or default to gpt-4-turbo
        self.model = model or os.getenv("OPENAI_MODEL", "gpt-4-turbo")
        self.name = "openai"
        self.client = OpenAI(api_key=self.api_key)
        self.available = True

    def generate(self, prompt: str) -> str:
        """Generate a response using OpenAI model

        Args:
            prompt: The prompt text to send to the model

        Returns:
            Generated text response

        Raises:
            RuntimeError: If OpenAI package is not installed or API key is invalid
        """
        if not OPENAI_AVAILABLE:
            raise RuntimeError("OpenAI package not installed. Install with 'pip install openai'")

        if not self.api_key:
            raise RuntimeError("OpenAI API key not provided")

        try:
            completion = self.client.chat.completions.create(
                messages=[{"role": "user", "content": prompt}], model=self.model
            )
            return completion.choices[0].message.content
        except Exception as e:
            logger.error(f"OpenAI generation failed: {e!s}")
            raise RuntimeError(f"Failed to generate response with OpenAI: {e!s}")

    def check_availability(self) -> bool:
        """Check if OpenAI service is available with current credentials

        Returns:
            True if service is available, False otherwise
        """
        if not OPENAI_AVAILABLE or not self.api_key:
            return False

        try:
            # Simple test request to check API access
            # 最新版本的OpenAI API不再支持limit参数
            response = self.client.models.list()
            return True
        except Exception as e:
            logger.error(f"OpenAI service check failed: {e!s}")
            return False
