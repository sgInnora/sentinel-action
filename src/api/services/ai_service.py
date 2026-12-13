"""AI Service for APK analysis and response generation"""

import logging
import os
from typing import Any, Dict, List, Optional, Type

from .ai_providers.claude_provider import ClaudeProvider

# Import all providers
from .ai_providers.ollama_provider import OllamaProvider
from .ai_providers.openai_provider import OpenAIProvider


logger = logging.getLogger(__name__)

# Guardrails (OWASP LLM Top 10 defense)
try:
    from src.infrastructure.ai_clients.guardrails import InputSanitizer, OutputValidator

    _input_sanitizer = InputSanitizer()
    _output_validator = OutputValidator() if OutputValidator else None
except Exception:
    _input_sanitizer = None
    _output_validator = None

# Audit logging
try:
    from src.core.audit import audit_log as _audit_log
except ImportError:
    _audit_log = None

# Define the registry of available providers
PROVIDERS = {"ollama": OllamaProvider, "openai": OpenAIProvider, "claude": ClaudeProvider}


class AIService:
    """AI Service for APK analysis that can use different LLM providers"""

    def __init__(
        self,
        provider_name: Optional[str] = None,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
    ):
        """Initialize the AI service with the specified provider

        Args:
            provider_name: Name of the provider to use (ollama, openai, claude)
                If not specified, uses the DEFAULT_AI_PROVIDER env var or falls back to ollama
            api_key: API key for the provider (if needed)
                If not specified, will look for the appropriate environment variable
            model: Specific model to use with the provider
                If not specified, will use provider-specific defaults or environment variables
        """
        # Get provider name from args, env var, or default to ollama
        self.provider_name = provider_name or os.getenv("DEFAULT_AI_PROVIDER", "ollama")

        # Validate provider name
        if self.provider_name not in PROVIDERS:
            logger.warning(f"Unknown provider '{self.provider_name}', falling back to ollama")
            self.provider_name = "ollama"

        # Initialize the provider
        provider_class = PROVIDERS[self.provider_name]
        self.provider = provider_class(api_key, model)

        logger.info(f"Initialized AI service with provider: {self.provider_name}")

        # Try to fallback if the primary provider is not available
        if not getattr(self.provider, "available", True):
            logger.warning(
                f"Primary provider '{self.provider_name}' is not available. Looking for alternatives."
            )
            self._try_alternative_providers()

    def _try_alternative_providers(self) -> None:
        """Try to find an alternative provider if the primary one is not available"""
        # Remember the model we're currently using (if any)
        current_model = getattr(self.provider, "model", None)

        for name, provider_class in PROVIDERS.items():
            if name == self.provider_name:
                continue  # Skip the current provider

            logger.info(f"Trying alternative provider: {name}")
            # Initialize with no specific model - will use defaults or env vars
            provider = provider_class()

            if getattr(provider, "available", False) and provider.check_availability():
                logger.info(
                    f"Using alternative provider: {name} with model {getattr(provider, 'model', 'default')}"
                )
                self.provider_name = name
                self.provider = provider
                return

        logger.warning("No available AI providers found. AI functionality will be limited.")

    def generate_response(self, prompt: str) -> str:
        """Generate a response using the configured AI provider

        Args:
            prompt: The prompt text to send to the model

        Returns:
            Generated text response

        Raises:
            RuntimeError: If no available provider or generation fails
        """
        if not hasattr(self.provider, "generate"):
            raise RuntimeError("No available AI provider to generate response")

        # Guardrail: sanitize input (LLM01 - Prompt Injection)
        effective_prompt = prompt
        if _input_sanitizer:
            result = _input_sanitizer.sanitize(prompt)
            if not result.is_safe:
                logger.warning(
                    f"Guardrail: blocked prompt injection attempt "
                    f"(threat_level={result.threat_level}, "
                    f"matches={len(result.jailbreak_matches)})"
                )
                if _audit_log:
                    _audit_log.ai(
                        "prompt_injection_blocked",
                        threat_level=str(result.threat_level),
                        matches=len(result.jailbreak_matches),
                    )
                raise ValueError(f"Prompt blocked by security guardrails: {result.threat_level}")
            effective_prompt = result.sanitized

        try:
            response = self.provider.generate(effective_prompt)
        except Exception as e:
            logger.error(f"Failed to generate response with {self.provider_name}: {e!s}")
            # Try alternatives on failure
            self._try_alternative_providers()

            # If we have a new provider, try again
            if hasattr(self.provider, "generate") and self.provider_name != getattr(
                self.provider, "name", None
            ):
                try:
                    response = self.provider.generate(effective_prompt)
                except Exception as e2:
                    logger.error(f"Failed to generate response with fallback provider: {e2!s}")
                    raise
            else:
                raise

        # Guardrail: validate output (LLM02 - Insecure Output, LLM09 - Hallucination)
        if _output_validator and response:
            validation = _output_validator.validate(response)
            if not validation.is_valid:
                issues = (
                    [i.get("type", "unknown") for i in validation.issues]
                    if hasattr(validation, "issues")
                    else []
                )
                logger.warning(
                    "Guardrail: output validation failed (issues=%s), returning sanitized", issues
                )
                if hasattr(validation, "sanitized_output") and validation.sanitized_output:
                    return validation.sanitized_output
                return "[AI output blocked by guardrail — validation failed]"

        return response

    def get_available_providers(self) -> List[str]:
        """Get a list of available AI providers

        Returns:
            List of available provider names
        """
        available = []
        for name, provider_class in PROVIDERS.items():
            try:
                provider = provider_class()
                if getattr(provider, "available", False) and provider.check_availability():
                    available.append(name)
            except Exception:
                pass
        return available

    def analyze_code(self, code: str, context: Optional[str] = None) -> Dict[str, Any]:
        """Analyze code using the AI provider

        Args:
            code: The code to analyze
            context: Optional context for the analysis

        Returns:
            Analysis result as a dictionary
        """
        prompt = f"Analyze the following code and identify potential security issues:\n\n{code}"
        if context:
            prompt += f"\n\nContext: {context}"

        response = self.generate_response(prompt)

        # Get the model information
        model = getattr(self.provider, "model", "unknown")

        # Parse the response into a structured format
        # This is a simple example - in practice, you might want to use a more
        # structured approach to ensure reliable parsing
        analysis = {
            "result": response,
            "provider": self.provider_name,
            "model": model,
            "issues": [],
        }

        # In a real implementation, you might use a more structured approach to extract issues
        for line in response.split("\n"):
            if "vulnerability" in line.lower() or "issue" in line.lower() or "risk" in line.lower():
                analysis["issues"].append(line.strip())

        return analysis

    def check_availability(self) -> bool:
        """Check if the current provider is available

        Returns:
            True if the current provider is available, False otherwise
        """
        if not hasattr(self.provider, "check_availability"):
            return False

        return self.provider.check_availability()
