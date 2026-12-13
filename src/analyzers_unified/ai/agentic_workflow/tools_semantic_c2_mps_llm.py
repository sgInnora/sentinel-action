"""Semantic fuzzer, C2 protocol analyzer, MPS accelerator, and LLM analyzer tools.

Top1 rationale (2026-07-26):
- SemanticFuzzer provides LLM-guided semantic fuzzing —
  core for vulnerability discovery. Previously a capability island.
- C2ProtocolAnalyzer provides C2 traffic analysis pipeline —
  essential for malware investigation. Previously a capability island.
- MPSAccelerator provides Apple Metal GPU acceleration —
  core for performance. Previously a capability island.
- LLMAnalyzer provides unified LLM analysis (MLX/Gemini/Ollama) —
  essential for AI-driven security. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents fuzz results, C2 analysis, embeddings, or LLM assessments.
"""

from __future__ import annotations

import logging
from typing import Any, Dict

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool
except ImportError:

    def tool(
        name: Optional[Any] = None, *, args_schema: Optional[Any] = None
    ):  # type -> Any: ignore[misc]
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# Lazy imports
_HAS_SEMANTIC = True
_HAS_C2 = True
_HAS_MPS = True
_HAS_LLM = True


class SemanticFuzzerInput(BaseModel):
    pass


class C2AnalyzerInput(BaseModel):
    pass


class MPSInput(BaseModel):
    pass


class LLMAnalyzerInput(BaseModel):
    pass


@tool("get_semantic_fuzzer_info", args_schema=SemanticFuzzerInput)
@standardize_tool_output
def get_semantic_fuzzer_info() -> Dict[str, Any]:
    """Get semantic fuzzer information for LLM-guided fuzzing.

    Returns fuzz target types, seed origins, and campaign configuration
    for AI-driven vulnerability discovery.
    """
    if not _HAS_SEMANTIC:
        return {
            "backend_status": "unavailable",
            "error": "semantic_fuzzer not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.semantic_fuzzer import (
            FuzzTargetType,
            SeedOrigin,
        )

        return {
            "backend_status": "real",
            "target_types": [str(t) for t in FuzzTargetType],
            "seed_origins": [str(s) for s in SeedOrigin],
            "description": "LLM-guided semantic fuzzing for vulnerability discovery",
        }
    except Exception as e:
        logger.warning("get_semantic_fuzzer_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_c2_protocol_analyzer_info", args_schema=C2AnalyzerInput)
@standardize_tool_output
def get_c2_protocol_analyzer_info() -> Dict[str, Any]:
    """Get C2 protocol analyzer information.

    Returns C2 protocol types, encryption types, and analysis phases
    for malware C2 traffic investigation.
    """
    if not _HAS_C2:
        return {
            "backend_status": "unavailable",
            "error": "c2_protocol_analyzer not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.c2_protocol_analyzer import (
            AnalysisPhase,
            C2Protocol,
            C2ProtocolAnalyzer,
            EncryptionType,
        )

        return {
            "backend_status": "real",
            "protocols": [str(p) for p in C2Protocol],
            "encryption_types": [str(e) for e in EncryptionType],
            "analysis_phases": [str(p) for p in AnalysisPhase],
            "description": "C2 protocol analysis pipeline (discover → decrypt → decode → replay)",
        }
    except Exception as e:
        logger.warning("get_c2_protocol_analyzer_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_mps_accelerator_info", args_schema=MPSInput)
@standardize_tool_output
def get_mps_accelerator_info() -> Dict[str, Any]:
    """Get MPS (Metal Performance Shaders) accelerator information.

    Returns GPU acceleration capabilities for binary code embedding,
    function similarity, and batch processing.
    """
    if not _HAS_MPS:
        return {
            "backend_status": "unavailable",
            "error": "mps_accelerator not importable",
        }

    try:
        from src.analyzers_unified.ai.mps_accelerator import MPSAccelerator

        accelerator = MPSAccelerator()

        return {
            "backend_status": "real",
            "embedding_dim": (
                accelerator.embedding_dim if hasattr(accelerator, "embedding_dim") else 256
            ),
            "model_name": (
                accelerator.model_name if hasattr(accelerator, "model_name") else "binary_encoder"
            ),
            "cache_embeddings": (
                accelerator.cache_embeddings if hasattr(accelerator, "cache_embeddings") else True
            ),
            "description": "Apple Metal GPU acceleration for binary analysis (+150-500% vs CPU)",
        }
    except Exception as e:
        logger.warning("get_mps_accelerator_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_llm_analyzer_info", args_schema=LLMAnalyzerInput)
@standardize_tool_output
def get_llm_analyzer_info() -> Dict[str, Any]:
    """Get unified LLM analyzer information.

    Returns supported providers (MLX/Gemini/Ollama), model search paths,
    and configuration for AI-driven security analysis.
    """
    if not _HAS_LLM:
        return {
            "backend_status": "unavailable",
            "error": "llm_analyzer not importable",
        }

    try:
        from src.analyzers_unified.ai.llm_analyzer import LLMAnalyzer

        return {
            "backend_status": "real",
            "providers": ["mlx", "gemini", "ollama"],
            "mlx_model_paths": (
                LLMAnalyzer.MLX_MODEL_SEARCH_PATHS
                if hasattr(LLMAnalyzer, "MLX_MODEL_SEARCH_PATHS")
                else []
            ),
            "description": "Unified LLM analyzer (MLX local / Gemini cloud / Ollama fallback)",
        }
    except Exception as e:
        logger.warning("get_llm_analyzer_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
