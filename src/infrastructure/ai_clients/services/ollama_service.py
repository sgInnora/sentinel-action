#!/usr/bin/env python3
"""
Ollama Service Implementation
---------------------------

Implements the AIService interface using Ollama local models.
"""

import json
import logging
import os
import re
from typing import Any, Dict, List, Optional

import requests

from src.infrastructure.ai_clients.core.base import AIProvider, AIService, AIServiceError
from src.infrastructure.ai_clients.prompts.security import (
    BINARY_ANALYSIS_PROMPT,
    CODE_ANALYSIS_PROMPT,
    SECURITY_REPORT_PROMPT,
    VERIFICATION_CODE_PROMPT,
)


# Configure logging
logger = logging.getLogger(__name__)


class OllamaProvider(AIProvider):
    """Ollama-specific implementation of AIProvider"""

    def __init__(self) -> None:
        """Initialize Ollama provider — routes through AI Gateway by default"""
        try:
            # AI Gateway (OpenAI-compatible /v1/chat/completions) preferred over local Ollama
            self.api_base = os.getenv(
                "OLLAMA_API_BASE",
                os.getenv("AI_GATEWAY_URL", "http://127.0.0.1:8767"),
            )
            self.default_model = os.getenv("OLLAMA_MODEL", "kimi-k2:1t")
            self._use_gateway = "/8767" in self.api_base or "gateway" in self.api_base.lower()

            # Create session for better performance
            self.session = requests.Session()

            # Test connection — try gateway health first, fallback to Ollama /api/version
            _connected = False
            for endpoint in [f"{self.api_base}/health", f"{self.api_base}/api/version"]:
                try:
                    response = self.session.get(endpoint, timeout=5)
                    if response.status_code == 200:
                        _connected = True
                        break
                except Exception:
                    continue
            if not _connected:
                logger.warning("Ollama/Gateway connection failed, will retry on first request")

            logger.info(
                f"Ollama provider initialized with model: {self.default_model} (gateway={self._use_gateway})"
            )

        except Exception as e:
            logger.error(f"Failed to initialize Ollama provider: {e!s}")
            raise AIServiceError(f"Ollama provider initialization failed: {e!s}")

    def generate_text(
        self,
        prompt: str,
        model: Optional[str] = None,
        system_prompt: Optional[str] = None,
        **kwargs: Any,
    ) -> str:
        """Generate text using Ollama or AI Gateway (auto-detected)"""
        try:
            model = model or self.default_model
            temperature = kwargs.get("temperature", 0.7)
            max_tokens = kwargs.get("max_tokens", 2000)
            stream = kwargs.get("stream", False)

            if stream:
                return self._stream_response(
                    {
                        "model": model,
                        "prompt": prompt,
                        "temperature": temperature,
                        "num_predict": max_tokens,
                        "stream": True,
                        **({"system": system_prompt} if system_prompt else {}),
                    }
                )

            # Try OpenAI-compatible gateway first (AI Gateway v5)
            if self._use_gateway:
                return self._generate_via_gateway(
                    prompt, model, system_prompt, temperature, max_tokens
                )

            # Fallback to native Ollama /api/generate
            payload = {
                "model": model,
                "prompt": prompt,
                "temperature": temperature,
                "num_predict": max_tokens,
                "stream": False,
            }
            if system_prompt:
                payload["system"] = system_prompt

            response = self.session.post(f"{self.api_base}/api/generate", json=payload, timeout=120)
            if response.status_code == 200:
                return response.json().get("response", "")
            logger.error(f"Ollama API error: {response.status_code}, {response.text}")
            raise AIServiceError(f"Ollama API error: HTTP {response.status_code}")

        except Exception as e:
            logger.error(f"Ollama text generation failed: {e!s}")
            raise AIServiceError(f"Failed to generate text with Ollama: {e!s}")

    def _generate_via_gateway(
        self,
        prompt: str,
        model: str,
        system_prompt: Optional[str],
        temperature: float,
        max_tokens: int,
    ) -> str:
        """Generate text via AI Gateway (OpenAI-compatible /v1/chat/completions)"""
        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        response = self.session.post(
            f"{self.api_base}/v1/chat/completions",
            json=payload,
            timeout=120,
        )
        if response.status_code == 200:
            data = response.json()
            choices = data.get("choices", [])
            if choices:
                return choices[0].get("message", {}).get("content", "")
            return ""
        logger.error(f"Gateway API error: {response.status_code}, {response.text[:200]}")
        raise AIServiceError(f"Gateway API error: HTTP {response.status_code}")

    def _stream_response(self, payload: Dict[str, Any]) -> None:
        """Process streaming response from Ollama API"""
        try:
            # Set stream to true to ensure we get streaming response
            payload["stream"] = True

            # Make streaming request
            with self.session.post(
                f"{self.api_base}/api/generate", json=payload, stream=True
            ) as response:
                if response.status_code != 200:
                    raise AIServiceError(f"Ollama API error: HTTP {response.status_code}")

                # Process the streaming response
                for line in response.iter_lines():
                    if line:
                        try:
                            data = json.loads(line)
                            if "response" in data:
                                yield data["response"]

                            # Stop if we've reached the end
                            if data.get("done", False):
                                break
                        except json.JSONDecodeError:
                            logger.warning(f"Failed to parse Ollama streaming response: {line}")

        except Exception as e:
            logger.error(f"Ollama streaming failed: {e!s}")
            raise AIServiceError(f"Failed to stream response from Ollama: {e!s}")

    def get_available_models(self) -> List[str]:
        """Get available Ollama models"""
        try:
            response = self.session.get(f"{self.api_base}/api/tags")
            if response.status_code == 200:
                models = response.json().get("models", [])
                return [model.get("name") for model in models]
            logger.warning(f"Failed to get Ollama models: {response.status_code}")
            return [self.default_model]
        except Exception as e:
            logger.error(f"Failed to get available Ollama models: {e!s}")
            return [self.default_model]

    def get_default_model(self) -> str:
        """Get default Ollama model"""
        return self.default_model


class OllamaService(AIService):
    """Ollama implementation of AIService"""

    def __init__(self, **kwargs: Any) -> None:
        """Initialize Ollama service"""
        self.provider = OllamaProvider()
        self.model = kwargs.get("model", self.provider.get_default_model())
        logger.info(f"Ollama service initialized with model: {self.model}")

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
            code=code[:8000],  # Limit code size further for local models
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
                logger.warning("Failed to parse Ollama response as JSON, attempting extraction")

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

        # Create a more condensed prompt for local models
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

        # Create a simplified prompt for local models
        prompt = SECURITY_REPORT_PROMPT.format(
            app_name=app_name,
            timestamp=timestamp,
            security_issues=json.dumps(security_issues, indent=2),
        )

        try:
            return self.generate_response(
                prompt=prompt,
                temperature=kwargs.get("temperature", 0.5),
                max_tokens=kwargs.get("max_tokens", 3000),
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
