#!/usr/bin/env python3
"""
OpenAI Service Implementation
----------------------------

Implements the AIService interface using OpenAI's API.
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


class OpenAIProvider(AIProvider):
    """OpenAI-specific implementation of AIProvider"""

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        default_model: Optional[str] = None,
    ):
        """Initialize OpenAI provider.

        base_url/api_key/default_model 可显式覆盖, 用于把 OpenAI 兼容端点复用为其它
        provider(如 ollama-cloud→ollama.com / zai)。均为 None 时回退环境变量,
        保持原有 ai0day 默认行为不变(向后兼容, 零回归)。
        """
        try:
            import openai

            self.api_key = api_key or os.getenv("OPENAI_API_KEY")

            if not self.api_key:
                raise AIServiceError("OpenAI API key not found in environment variables")

            # base_url=None → openai SDK 读取 OPENAI_BASE_URL 环境变量(保持现有 ai0day 指向)
            if base_url:
                self.client = openai.OpenAI(api_key=self.api_key, base_url=base_url)
            else:
                self.client = openai.OpenAI(api_key=self.api_key)
            self.default_model = default_model or os.getenv("OPENAI_MODEL", "gpt-4-turbo")
            logger.info(f"OpenAI provider initialized with model: {self.default_model}")

        except ImportError:
            logger.error("OpenAI Python package not installed")
            raise AIServiceError("OpenAI package not installed. Install with: pip install openai")
        except Exception as e:
            logger.error(f"Failed to initialize OpenAI provider: {e!s}")
            raise AIServiceError(f"OpenAI provider initialization failed: {e!s}")

    def generate_text(
        self,
        prompt: str,
        model: Optional[str] = None,
        system_prompt: Optional[str] = None,
        **kwargs: Any,
    ) -> str:
        """Generate text using OpenAI"""
        try:
            # Use specified model or default
            model = model or self.default_model

            # Extract parameters with defaults
            temperature = kwargs.get("temperature", 0.7)
            max_tokens = kwargs.get("max_tokens", 2000)
            top_p = kwargs.get("top_p", 1.0)
            stream = kwargs.get("stream", False)
            response_format = kwargs.get("response_format", None)

            # Prepare messages
            messages = []
            if system_prompt:
                messages.append({"role": "system", "content": system_prompt})

            messages.append({"role": "user", "content": prompt})

            # Prepare request parameters
            params = {
                "model": model,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
                "top_p": top_p,
                "stream": stream,
            }

            # Add response format if provided
            if response_format:
                params["response_format"] = response_format

            # Make API call
            if stream:
                # Return generator for streaming
                return self._stream_response(params)
            # Standard synchronous request
            response = self.client.chat.completions.create(**params)
            return response.choices[0].message.content

        except Exception as e:
            logger.error(f"OpenAI text generation failed: {e!s}")
            raise AIServiceError(f"Failed to generate text with OpenAI: {e!s}")

    def _stream_response(self, params: Dict[str, Any]) -> None:
        """Process streaming response from OpenAI API"""
        try:
            response = self.client.chat.completions.create(**params)
            for chunk in response:
                content = chunk.choices[0].delta.content
                if content is not None:
                    yield content
        except Exception as e:
            logger.error(f"OpenAI streaming failed: {e!s}")
            raise AIServiceError(f"Failed to stream response from OpenAI: {e!s}")

    def get_available_models(self) -> List[str]:
        """Get available OpenAI models"""
        try:
            # This could be expanded to actually query the API for available models
            return ["gpt-4-turbo", "gpt-4", "gpt-3.5-turbo"]
        except Exception as e:
            logger.error(f"Failed to get available OpenAI models: {e!s}")
            return [self.default_model]

    def get_default_model(self) -> str:
        """Get default OpenAI model"""
        return self.default_model


class OpenAIService(AIService):
    """OpenAI implementation of AIService"""

    def __init__(self, **kwargs: Any) -> None:
        """Initialize OpenAI service.

        支持经 kwargs 传 base_url/api_key 覆盖 → 可把 OpenAI 兼容端点(如 ollama.com)
        复用为 ollama-cloud/zai 等 provider; 不传则保持环境变量默认(ai0day)。
        """
        self.provider = OpenAIProvider(
            base_url=kwargs.get("base_url"),
            api_key=kwargs.get("api_key"),
            default_model=kwargs.get("model"),
        )
        self.model = kwargs.get("model", self.provider.get_default_model())
        logger.info(f"OpenAI service initialized with model: {self.model}")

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
                logger.warning("Failed to parse OpenAI response as JSON, attempting extraction")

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
