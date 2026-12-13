#!/usr/bin/env python3
"""
Anthropic (Claude) Service Implementation
---------------------------------------

Implements the AIService interface using Anthropic's Claude API.
"""

import json
import logging
import os
import re
from typing import Any, Dict, List, Optional

from src.infrastructure.ai_clients.core.base import AIProvider, AIService, AIServiceError
from src.infrastructure.ai_clients.prompts.security import (
    BINARY_ANALYSIS_PROMPT,
    CODE_ANALYSIS_PROMPT,
    SECURITY_REPORT_PROMPT,
    VERIFICATION_CODE_PROMPT,
)


# Configure logging
logger = logging.getLogger(__name__)


class AnthropicProvider(AIProvider):
    """Anthropic-specific implementation of AIProvider"""

    def __init__(self) -> None:
        """Initialize Anthropic provider"""
        try:
            import anthropic

            self.api_key = os.getenv("ANTHROPIC_API_KEY")

            if not self.api_key:
                raise AIServiceError("Anthropic API key not found in environment variables")

            self.client = anthropic.Anthropic(api_key=self.api_key)
            self.default_model = os.getenv("ANTHROPIC_MODEL", "claude-3-sonnet-20240229")
            logger.info(f"Anthropic provider initialized with model: {self.default_model}")

        except ImportError:
            logger.error("Anthropic Python package not installed")
            raise AIServiceError(
                "Anthropic package not installed. Install with: pip install anthropic"
            )
        except Exception as e:
            logger.error(f"Failed to initialize Anthropic provider: {e!s}")
            raise AIServiceError(f"Anthropic provider initialization failed: {e!s}")

    def generate_text(
        self,
        prompt: str,
        model: Optional[str] = None,
        system_prompt: Optional[str] = None,
        **kwargs: Any,
    ) -> str:
        """Generate text using Anthropic Claude"""
        try:
            # Use specified model or default
            model = model or self.default_model

            # Extract parameters with defaults
            temperature = kwargs.get("temperature", 0.7)
            max_tokens = kwargs.get("max_tokens", 2000)
            stream = kwargs.get("stream", False)

            # Prepare parameters
            params = {
                "model": model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "messages": [{"role": "user", "content": prompt}],
                "stream": stream,
            }

            # Add system prompt if provided
            if system_prompt:
                params["system"] = system_prompt

            # Make API call
            if stream:
                # Return generator for streaming
                return self._stream_response(params)
            # Standard synchronous request
            response = self.client.messages.create(**params)
            return response.content[0].text

        except Exception as e:
            logger.error(f"Anthropic text generation failed: {e!s}")
            raise AIServiceError(f"Failed to generate text with Anthropic: {e!s}")

    def _stream_response(self, params: Dict[str, Any]) -> None:
        """Process streaming response from Anthropic API"""
        try:
            with self.client.messages.stream(**params) as stream:
                for response in stream:
                    if response.type == "content_block_delta":
                        yield response.delta.text
        except Exception as e:
            logger.error(f"Anthropic streaming failed: {e!s}")
            raise AIServiceError(f"Failed to stream response from Anthropic: {e!s}")

    def get_available_models(self) -> List[str]:
        """Get available Anthropic models"""
        return [
            "claude-3-opus-20240229",
            "claude-3-sonnet-20240229",
            "claude-3-haiku-20240307",
            "claude-2.1",
            "claude-2.0",
        ]

    def get_default_model(self) -> str:
        """Get default Anthropic model"""
        return self.default_model


class AnthropicService(AIService):
    """Anthropic implementation of AIService"""

    def __init__(self, **kwargs: Any) -> None:
        """Initialize Anthropic service"""
        self.provider = AnthropicProvider()
        self.model = kwargs.get("model", self.provider.get_default_model())
        logger.info(f"Anthropic service initialized with model: {self.model}")

    def generate_response(self, prompt: str, **kwargs: Any) -> str:
        """Generate a text response to a prompt"""
        return self.provider.generate_text(
            prompt=prompt,
            model=kwargs.get("model", self.model),
            system_prompt=kwargs.get("system_prompt"),
            temperature=kwargs.get("temperature", 0.7),
            max_tokens=kwargs.get("max_tokens", 2000),
        )

    def analyze_code(self, code: str, **kwargs: Any) -> Dict[str, Any]:
        """Analyze code for security issues"""
        language = kwargs.get("language", "unknown")
        file_path = kwargs.get("file_path", "unknown")

        prompt = CODE_ANALYSIS_PROMPT.format(
            language=language,
            file_path=file_path,
            code=code[:10000],  # Limit code size
        )

        try:
            response = self.generate_response(
                prompt=prompt, temperature=kwargs.get("temperature", 0.3)
            )

            # Try to parse JSON response
            try:
                result = json.loads(response)
                return result
            except json.JSONDecodeError:
                logger.warning("Failed to parse Anthropic response as JSON, attempting extraction")

                # Try to extract JSON from markdown code blocks
                json_match = re.search(r"```json\n(.*?)```", response, re.DOTALL)
                if json_match:
                    try:
                        return json.loads(json_match.group(1))
                    except json.JSONDecodeError:
                        pass

                # Return text analysis if JSON parsing fails
                return {
                    "error": "Failed to parse response as JSON",
                    "text_analysis": response,
                    "issues": [],
                }
        except Exception as e:
            logger.error(f"Code analysis failed: {e!s}")
            return {"error": str(e), "issues": [], "summary": "Analysis failed"}

    def analyze_binary(self, binary_info: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
        """Analyze binary data for security issues"""
        binary_type = binary_info.get("type", "unknown")
        summary = binary_info.get("summary", {})

        prompt = BINARY_ANALYSIS_PROMPT.format(
            binary_type=binary_type, binary_summary=json.dumps(summary, indent=2)
        )

        try:
            response = self.generate_response(
                prompt=prompt, temperature=kwargs.get("temperature", 0.3)
            )

            # Try to parse JSON response
            try:
                return json.loads(response)
            except json.JSONDecodeError:
                # Try to extract JSON
                json_match = re.search(r"```json\n(.*?)```", response, re.DOTALL)
                if json_match:
                    try:
                        return json.loads(json_match.group(1))
                    except json.JSONDecodeError:
                        pass

                return {"error": "Failed to parse response as JSON", "text_analysis": response}
        except Exception as e:
            logger.error(f"Binary analysis failed: {e!s}")
            return {"error": str(e), "issues": [], "summary": "Analysis failed"}

    def generate_verification_code(self, issue_info: Dict[str, Any], **kwargs: Any) -> str:
        """Generate verification code for a security issue"""
        prompt = VERIFICATION_CODE_PROMPT.format(
            issue_id=issue_info.get("issue_id", "unknown"),
            category=issue_info.get("category", "unknown"),
            description=issue_info.get("description", "no description"),
            cwe_id=issue_info.get("cwe_id", "unknown"),
            file_path=issue_info.get("file_path", "unknown"),
        )

        try:
            return self.generate_response(prompt=prompt, temperature=kwargs.get("temperature", 0.2))
        except Exception as e:
            logger.error(f"Verification code generation failed: {e!s}")
            return f"# Error generating verification code\n\nError: {e!s}"

    def generate_security_report(self, analysis_results: Dict[str, Any], **kwargs: Any) -> str:
        """Generate a security report from analysis results"""
        app_name = analysis_results.get("app_name", "Unknown application")
        timestamp = analysis_results.get("timestamp", "Unknown time")
        security_issues = analysis_results.get("security_issues", [])

        prompt = SECURITY_REPORT_PROMPT.format(
            app_name=app_name,
            timestamp=timestamp,
            security_issues=json.dumps(security_issues, indent=2),
        )

        try:
            return self.generate_response(
                prompt=prompt,
                temperature=kwargs.get("temperature", 0.5),
                max_tokens=kwargs.get("max_tokens", 4000),
            )
        except Exception as e:
            logger.error(f"Security report generation failed: {e!s}")
            return f"""
            # Security Analysis Report Generation Failed

            **Error**: {e!s}

            Please contact the administrator for more information.
            """

    def get_model_name(self) -> str:
        """Get the name of the currently used model"""
        return self.model
