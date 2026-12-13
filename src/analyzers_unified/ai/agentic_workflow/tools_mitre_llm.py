#!/usr/bin/env python3
"""
MITRE ATT&CK LLM Auto-Mapping Tool (toolchain acceleration v2.0)
=================================================================

1 tool: auto_map_mitre_attack

Design rationale (CIC R1-R6 consensus):
- Manual MITRE mapping: ~10min per function (expert required)
- LLM-assisted: ~30s per function with structured output
- Uses AI Gateway → Ollama Cloud for inference
- Maps binary behaviors to ATT&CK Techniques with confidence scores
- Aggregates findings into Tactic-level summary
"""

import json
import logging
import os
import time
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


try:
    import httpx

    _HAS_HTTPX = True
except ImportError:
    _HAS_HTTPX = False


# --- Configuration ---
_LLM_GATEWAY_URL = os.environ.get("SENTINEL_LLM_GATEWAY", "http://127.0.0.1:8767/v1")
_MITRE_MODEL = os.environ.get("SENTINEL_MITRE_MODEL", "kimi-k2:1t")
_MITRE_TIMEOUT = int(os.environ.get("SENTINEL_MITRE_TIMEOUT", "60"))

# Known ATT&CK Tactics for validation
_ATTACK_TACTICS = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

_MITRE_MAPPING_PROMPT = """You are a MITRE ATT&CK expert analyst. Given the following binary analysis data, identify all applicable ATT&CK techniques.

Binary Analysis Data:
{analysis_data}

For each identified technique, provide:
1. Technique ID (e.g., T1059.001)
2. Technique Name
3. Tactic
4. Confidence (high/medium/low)
5. Evidence (specific indicators from the analysis data)

Output as JSON array:
[
  {{
    "technique_id": "T1059.001",
    "technique_name": "PowerShell",
    "tactic": "Execution",
    "confidence": "high",
    "evidence": "Found PowerShell invocation patterns in imports"
  }}
]

Only include techniques with actual evidence. Do not guess or hallucinate mappings."""


class MitreMapInput(BaseModel):
    analysis_data: str = Field(
        description="Binary analysis data to map (function names, imports, strings, behaviors)"
    )
    binary_name: str = Field(default="unknown", description="Name of the binary being analyzed")
    min_confidence: str = Field(
        default="low", description="Minimum confidence level to include: 'high', 'medium', 'low'"
    )


@tool(args_schema=MitreMapInput)
@standardize_tool_output
def auto_map_mitre_attack(
    analysis_data: str,
    binary_name: str = "unknown",
    min_confidence: str = "low",
) -> Dict[str, Any]:
    """Automated MITRE ATT&CK technique mapping via LLM analysis.

    Analyzes binary behavior data (imports, strings, function names,
    API calls) and maps to ATT&CK techniques with confidence scores.

    30s vs 10min manual mapping per function.
    Uses kimi-k2:1t via AI Gateway for security reasoning.

    Returns technique list grouped by tactic with evidence chains.
    """
    if not _HAS_HTTPX:
        return {"error": "httpx not installed", "status": "backend_missing"}

    if not analysis_data:
        return {"error": "No analysis data provided", "status": "invalid_input"}

    start_time = time.time()

    try:
        prompt = _MITRE_MAPPING_PROMPT.format(analysis_data=analysis_data[:8000])

        with httpx.Client() as client:
            resp = client.post(
                f"{_LLM_GATEWAY_URL}/chat/completions",
                json={
                    "model": _MITRE_MODEL,
                    "messages": [
                        {
                            "role": "system",
                            "content": "You are a MITRE ATT&CK mapping specialist. Output valid JSON only.",
                        },
                        {"role": "user", "content": prompt},
                    ],
                    "temperature": 0.1,
                    "max_tokens": 4096,
                },
                timeout=_MITRE_TIMEOUT,
            )
            resp.raise_for_status()
            data = resp.json()
            content = data["choices"][0]["message"]["content"]

        # Parse JSON response
        techniques = []
        try:
            # Handle markdown code blocks in response
            clean = content.strip()
            if clean.startswith("```"):
                clean = clean.split("\n", 1)[1]
                clean = clean.rsplit("```", 1)[0]
            techniques = json.loads(clean)
            if not isinstance(techniques, list):
                techniques = [techniques]
        except json.JSONDecodeError:
            logger.warning("LLM returned non-JSON, attempting extraction")
            techniques = []

        # Filter by confidence
        confidence_order = {"high": 3, "medium": 2, "low": 1}
        min_level = confidence_order.get(min_confidence, 1)
        filtered = [
            t
            for t in techniques
            if confidence_order.get(t.get("confidence", "low"), 1) >= min_level
        ]

        # Validate tactics
        for tech in filtered:
            tactic = tech.get("tactic", "")
            if tactic not in _ATTACK_TACTICS:
                tech["tactic_validated"] = False
            else:
                tech["tactic_validated"] = True

        # Group by tactic
        tactic_summary = {}
        for tech in filtered:
            tactic = tech.get("tactic", "Unknown")
            if tactic not in tactic_summary:
                tactic_summary[tactic] = []
            tactic_summary[tactic].append(tech.get("technique_id", ""))

        elapsed = time.time() - start_time

        result = {
            "binary": binary_name,
            "total_techniques": len(filtered),
            "raw_techniques": len(techniques),
            "min_confidence": min_confidence,
            "techniques": filtered[:30],
            "tactic_summary": tactic_summary,
            "tactics_covered": len(tactic_summary),
            "model": _MITRE_MODEL,
            "elapsed_seconds": round(elapsed, 3),
        }

        ArtifactRegistry.register("mitre_attack_mapping", result)
        return result

    except Exception as e:
        logger.error(f"MITRE ATT&CK mapping failed: {e}")
        return {
            "error": str(e),
            "status": "mapping_failed",
            "elapsed_seconds": round(time.time() - start_time, 3),
        }
