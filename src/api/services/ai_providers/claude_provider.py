"""Claude API Provider for model inference"""

import logging
import os
from typing import Any, Dict, Optional


# Optional import to handle missing package gracefully
try:
    import anthropic

    CLAUDE_AVAILABLE = True
except ImportError:
    CLAUDE_AVAILABLE = False

logger = logging.getLogger(__name__)


class ClaudeProvider:
    """Claude API Provider for LLM inference"""

    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None) -> None:
        """Initialize Claude provider with API key and model

        Args:
            api_key: Claude API key
            model: Model name to use (default from CLAUDE_MODEL env var or claude-3-opus-20240229)
        """
        if not CLAUDE_AVAILABLE:
            logger.warning("Anthropic package not installed. Install with 'pip install anthropic'")
            self.available = False
            return

        self.api_key = api_key or os.getenv("CLAUDE_API_KEY")
        if not self.api_key:
            logger.warning("Claude API key not provided or found in environment variables")
            self.available = False
            return

        # Get model from parameters, env var, or default to claude-3-opus-20240229
        self.model = model or os.getenv("CLAUDE_MODEL", "claude-3-opus-20240229")
        self.name = "claude"
        self.client = anthropic.Anthropic(api_key=self.api_key)
        self.available = True

    def generate(self, prompt: str) -> str:
        """Generate a response using Claude model

        Args:
            prompt: The prompt text to send to the model

        Returns:
            Generated text response

        Raises:
            RuntimeError: If Anthropic package is not installed or API key is invalid
        """
        if not CLAUDE_AVAILABLE:
            raise RuntimeError(
                "Anthropic package not installed. Install with 'pip install anthropic'"
            )

        if not self.api_key:
            raise RuntimeError("Claude API key not provided")

        try:
            message = self.client.messages.create(
                model=self.model, max_tokens=1024, messages=[{"role": "user", "content": prompt}]
            )
            return message.content[0].text
        except Exception as e:
            logger.error(f"Claude generation failed: {e!s}")
            raise RuntimeError(f"Failed to generate response with Claude: {e!s}")

    def check_availability(self) -> bool:
        """Check if Claude service is available with current credentials

        Returns:
            True if service is available, False otherwise
        """
        if not CLAUDE_AVAILABLE or not self.api_key:
            return False

        try:
            # Simple ping to check API access with minimal tokens
            response = self.client.messages.create(
                model=self.model, max_tokens=5, messages=[{"role": "user", "content": "Hello"}]
            )
            return True
        except Exception as e:
            logger.error(f"Claude service check failed: {e!s}")
            return False
