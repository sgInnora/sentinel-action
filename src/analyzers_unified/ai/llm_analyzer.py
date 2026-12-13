import json
import logging
import os
from typing import Any, Dict, List, Optional, Union

from pydantic import BaseModel, Field


try:
    from openai import OpenAI
except ImportError:
    OpenAI = None

try:
    import mlx_lm
    from mlx_lm import generate, load
except ImportError:
    mlx_lm = None

# Configure logging
logger = logging.getLogger(__name__)


# Pydantic Schemas for Structured Output
class ThreatInsight(BaseModel):
    type: str = Field(
        description="The category of the threat (e.g., Privacy, Security, Malicious, Compliance)."
    )
    severity: str = Field(description="Severity level: Critical, High, Medium, Low, Info.")
    description: str = Field(description="Detailed explanation of the threat.")
    mitre_technique: Optional[str] = Field(
        None, description="MITRE ATT&CK for Mobile technique ID (e.g., T1405)."
    )
    recommendation: str = Field(description="Actionable remediation step.")


class SecurityAssessment(BaseModel):
    threat_level: str = Field(description="Overall threat level: High, Medium, Low.")
    confidence: float = Field(description="Confidence score (0.0 to 1.0).")
    summary: str = Field(description="Executive summary of the security posture.")
    insights: List[ThreatInsight] = Field(
        default_factory=list, description="List of specific security insights."
    )


class LLMAnalyzer:
    """
    Unified LLM Analyzer for Mobile Security.
    Supports:
    1. MLX (Local Apple Silicon) - Primary Local
    2. Google Gemini (via google-generativeai) - Cloud SOTA
    3. Ollama (Legacy/Fallback)
    """

    # 按优先级搜索本地MLX模型
    MLX_MODEL_SEARCH_PATHS = [
        "~/.models/qwen3-32b-abliterated-mlx-4bit",
        "~/.models/nora-qwen3-14b-v4-fused",
        "~/.models/qwen3-14b-abliterated-mlx-8bit",
    ]

    def __init__(self, provider: str = "mlx", model_name: str = None) -> None:
        self.provider = provider
        if provider == "mlx" and not model_name:
            self.model_name = self._find_local_mlx_model()
        else:
            self.model_name = model_name or "llama3:latest"

        self._setup_client()

    def _find_local_mlx_model(self) -> str:
        """搜索本地可用的MLX模型"""
        for path in self.MLX_MODEL_SEARCH_PATHS:
            expanded = os.path.expanduser(path)
            if os.path.isdir(expanded) and os.path.exists(os.path.join(expanded, "config.json")):
                logger.info(f"Found local MLX model at {expanded}")
                return expanded
        raise FileNotFoundError(
            f"No local MLX model found. Searched: {self.MLX_MODEL_SEARCH_PATHS}"
        )

    def _setup_client(self) -> None:
        """Initialize the appropriate client based on provider."""
        if self.provider == "mlx":
            if mlx_lm is None:
                logger.error("mlx-lm not installed. Please run: uv add mlx-lm mlx huggingface_hub")
                raise ImportError("mlx-lm not installed")

            logger.info(f"Loading MLX model from {self.model_name}...")
            try:
                self.model, self.tokenizer = load(self.model_name)
                logger.info("MLX model loaded successfully.")
            except Exception as e:
                logger.error(f"Failed to load MLX model: {e}")
                raise

        elif self.provider == "gemini":
            try:
                import google.generativeai as genai

                api_key = os.getenv("GEMINI_API_KEY")
                if not api_key:
                    raise ValueError("GEMINI_API_KEY environment variable not set.")
                genai.configure(api_key=api_key)
                self.client = genai
                logger.info(f"Initialized Google GenAI client with model {self.model_name}")
            except ImportError:
                logger.error(
                    "Google GenAI SDK not installed. Please run: uv pip install google-generativeai"
                )
                raise

        elif self.provider == "openai":
            if OpenAI is None:
                raise ImportError("OpenAI SDK not installed. pip install openai")
            api_key = os.getenv("OPENAI_API_KEY")
            if not api_key:
                raise ValueError("OPENAI_API_KEY environment variable not set.")
            self.client = OpenAI(api_key=api_key)
            if not self.model_name or self.model_name == "llama3:latest":
                self.model_name = "gpt-4o-mini"
            logger.info(f"Initialized OpenAI client with model {self.model_name}")

        elif self.provider == "cli":
            import shutil

            cli_tool = self.model_name or "gemini"
            if not shutil.which(cli_tool):
                raise FileNotFoundError(f"CLI tool '{cli_tool}' not found in PATH")
            logger.info(f"Using CLI tool: {cli_tool}")

        elif self.provider == "ollama":
            if OpenAI is None:
                logger.error("OpenAI SDK not installed. Please run: uv pip install openai")
                raise ImportError("OpenAI SDK not installed")

            # Defaults for Ollama
            base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")
            api_key = os.getenv("OLLAMA_API_KEY", "ollama")  # Dummy key
            self.client = OpenAI(base_url=base_url, api_key=api_key)
            logger.info(f"Initialized Ollama client at {base_url} with model {self.model_name}")

        else:
            raise ValueError(f"Unsupported provider: {self.provider}")

    def analyze_context(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze the provided security context (permissions, strings, etc.)
        """
        prompt = self._construct_prompt(context)

        try:
            if self.provider == "mlx":
                return self._query_mlx(prompt)
            if self.provider == "gemini":
                return self._query_gemini(prompt)
            if self.provider == "openai":
                return self._query_openai(prompt)
            if self.provider == "cli":
                return self._query_cli(prompt)
            if self.provider == "ollama":
                return self._query_ollama(prompt)
        except Exception as e:
            logger.error(f"LLM Analysis failed: {e}")
            # Fallback to a safe error structure
            return {
                "threat_level": "Unknown",
                "confidence": 0.0,
                "summary": f"AI Analysis failed: {e!s}",
                "insights": [],
            }
        return {}

    def _construct_prompt(self, context: Dict[str, Any]) -> str:
        """Construct the analysis prompt."""
        permissions = context.get("permissions", {}).get("dangerous_permissions", [])
        api_keys = context.get("strings", {}).get("api_keys", [])
        urls = context.get("strings", {}).get("urls", [])[:10]  # Limit to 10

        prompt = f"""
        You are a Senior Mobile Security Analyst and Expert Penetration Tester.
        Your task is to analyze the following Android APK extraction data and identify potential security threats.

        Context:
        - Dangerous Permissions: {json.dumps(permissions)}
        - Detected Secrets/Keys: {json.dumps(api_keys)}
        - Suspicious URLs: {json.dumps(urls)}

        Task:
        1. Analyze the combination of permissions (e.g., SMS + Internet = Exfiltration risk).
        2. Evaluate the severity of exposed secrets.
        3. Map findings to MITRE ATT&CK for Mobile techniques where possible.
        4. Provide a JSON response complying strictly with the following schema.

        Schema:
        {{
            "threat_level": "High|Medium|Low",
            "confidence": 0.0-1.0,
            "summary": "Executive summary string...",
            "insights": [
                {{
                    "type": "Privacy|Security|Malicious|Compliance",
                    "severity": "Critical|High|Medium|Low|Info",
                    "description": "...",
                    "mitre_technique": "Txxxx (optional)",
                    "recommendation": "..."
                }}
            ]
        }}

        Output valid JSON only. Do not include markdown code blocks.
        """
        return prompt

    def _query_mlx(self, prompt: str) -> Dict[str, Any]:
        """Query MLX model."""
        # Simple instruct formatting for Qwen/Llama
        # This is a basic template, might need adjustment for specific models
        formatted_prompt = f"<|im_start|>system\nYou are a helpful assistant.<|im_end|>\n<|im_start|>user\n{prompt}<|im_end|>\n<|im_start|>assistant\n"

        response_text = generate(
            self.model, self.tokenizer, prompt=formatted_prompt, verbose=False, max_tokens=2048
        )

        try:
            # Clean up potential markdown formatting
            cleaned_text = response_text.strip()
            if cleaned_text.startswith("```json"):
                cleaned_text = cleaned_text[7:]
            if cleaned_text.endswith("```"):
                cleaned_text = cleaned_text[:-3]
            return json.loads(cleaned_text.strip())
        except json.JSONDecodeError:
            logger.warning("MLX returned invalid JSON. Attempting repair...")
            # Simple heuristic repair or return raw text in error
            return {"error": "Invalid JSON response", "raw": response_text}

    def _query_ollama(self, prompt: str) -> Dict[str, Any]:
        """Query Ollama with JSON mode enforcement."""
        try:
            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {
                        "role": "system",
                        "content": "You are a mobile security expert. Output valid JSON only.",
                    },
                    {"role": "user", "content": prompt},
                ],
                response_format={"type": "json_object"},
                temperature=0.3,
            )
            content = response.choices[0].message.content
            return json.loads(content)
        except json.JSONDecodeError:
            logger.warning("Ollama returned invalid JSON. Attempting repair...")
            return {"error": "Invalid JSON response from LLM"}

    def _query_openai(self, prompt: str) -> Dict[str, Any]:
        """Query OpenAI API with JSON mode."""
        try:
            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {
                        "role": "system",
                        "content": "You are a mobile security expert. Output valid JSON only.",
                    },
                    {"role": "user", "content": prompt},
                ],
                response_format={"type": "json_object"},
                temperature=0.3,
            )
            content = response.choices[0].message.content
            return json.loads(content)
        except json.JSONDecodeError:
            logger.warning("OpenAI returned invalid JSON.")
            return {"error": "Invalid JSON response from OpenAI"}

    def _query_gemini(self, prompt: str) -> Dict[str, Any]:
        """Query Gemini with structured output."""
        try:
            model = self.client.GenerativeModel(
                model_name=self.model_name,
                generation_config={
                    "response_mime_type": "application/json",
                    "response_schema": SecurityAssessment,
                },
            )
            response = model.generate_content(prompt)
            return json.loads(response.text)
        except Exception as e:
            logger.error(f"Gemini query failed: {e}")
            raise

    def _query_cli(self, prompt: str) -> Dict[str, Any]:
        """Query via CLI tool (gemini/claude) with subprocess."""
        import subprocess

        try:
            cli_cmd = self.model_name  # e.g. "gemini" or "claude"
            result = subprocess.run(
                [cli_cmd, "-p", prompt], capture_output=True, text=True, timeout=120
            )
            if result.returncode != 0:
                raise RuntimeError(f"CLI {cli_cmd} failed: {result.stderr[:200]}")
            # Try to extract JSON from response
            text = result.stdout.strip()
            # Find JSON block
            import re

            json_match = re.search(r"\{[\s\S]*\}", text)
            if json_match:
                return json.loads(json_match.group())
            return {"summary": text, "threat_level": "Unknown", "confidence": 0.5, "insights": []}
        except Exception as e:
            logger.error(f"CLI query failed: {e}")
            raise


# Singleton or Factory if needed, but direct instantiation is fine for now.
