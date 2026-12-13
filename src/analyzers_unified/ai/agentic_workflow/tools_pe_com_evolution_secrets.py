"""PE COM, malware evolution, AV comparison, and secret scanning tools.

Top1 rationale (2026-07-26):
- PECOMAnalyzer detects COM object exports/imports that may be used for
  persistence or lateral movement — core Windows security. Previously a capability island.
- MalwareEvolutionTracker tracks malware family evolution across samples —
  essential for threat intelligence. Previously a capability island.
- AVEngineComparator compares detection results across AV engines —
  core for malware classification. Previously a capability island.
- SecretScanner detects hardcoded secrets with regex + entropy + context gating —
  essential for supply chain security. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents COM findings, evolution data, AV comparisons, or secret results.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, List, Optional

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
_HAS_COM = True
_HAS_EVOLUTION = True
_HAS_AV_COMP = True
_HAS_SECRET = True


class PeComInput(BaseModel):
    pe_path: str = Field(description="Path to the PE file to analyze")


class ComInterfaceInput(BaseModel):
    strings: List[str] = Field(description="List of strings extracted from binary")
    imports: Optional[Dict[str, List[str]]] = Field(
        default=None, description="Optional imports dict"
    )


class MalwareEvolutionInput(BaseModel):
    sample_paths: List[str] = Field(description="List of binary sample file paths to compare")


class AvCompareInput(BaseModel):
    detection_data: List[Dict[str, Any]] = Field(description="List of AV detection result dicts")


class SecretScanInput(BaseModel):
    text: str = Field(description="Text to scan for secrets")
    source: str = Field(default="", description="Source identifier (e.g. file path)")


class SecretScanStringsInput(BaseModel):
    strings: List[str] = Field(description="List of strings to scan for secrets")


@tool("analyze_pe_com_objects", args_schema=PeComInput)
@standardize_tool_output
def analyze_pe_com_objects(pe_path: str) -> Dict[str, Any]:
    """Analyze COM object exports and imports in a PE file.

    Detects COM registrations that may be used for persistence, lateral movement,
    or DLL hijacking.
    """
    if not _HAS_COM:
        return {
            "backend_status": "unavailable",
            "error": "pe_com_analyzer not importable",
        }

    if not pe_path or not os.path.isfile(pe_path):
        return {
            "backend_status": "unavailable",
            "error": f"PE file not found: {pe_path}",
        }

    try:
        from src.analyzers_unified.formats.pe.pe_com_analyzer import PEComAnalyzer

        analyzer = PEComAnalyzer()
        with open(pe_path, "rb") as f:
            data = f.read()

        result = analyzer.analyze_from_data(data)
        summary = analyzer.get_summary(result) if hasattr(analyzer, "get_summary") else {}

        return {
            "backend_status": "real",
            "pe_path": pe_path,
            "com_summary": summary if summary else {},
        }
    except Exception as e:
        logger.warning("analyze_pe_com_objects failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("track_malware_evolution", args_schema=MalwareEvolutionInput)
@standardize_tool_output
def track_malware_evolution(sample_paths: List[str]) -> Dict[str, Any]:
    """Track malware evolution across multiple binary samples.

    Compares function changes, string changes, and structural modifications
    across samples to identify evolution phases and mutation patterns.
    """
    if not _HAS_EVOLUTION:
        return {
            "backend_status": "unavailable",
            "error": "malware_evolution_tracker not importable",
        }

    if not sample_paths or len(sample_paths) < 2:
        return {
            "backend_status": "unavailable",
            "error": "at least 2 sample paths are required",
        }

    try:
        from src.analyzers_unified.formats.pe.malware_evolution_tracker import (
            MalwareEvolutionTracker,
        )

        tracker = MalwareEvolutionTracker()
        samples = []
        for path in sample_paths:
            if not os.path.isfile(path):
                return {
                    "backend_status": "unavailable",
                    "error": f"sample not found: {path}",
                }
            with open(path, "rb") as f:
                samples.append(f.read())

        result = tracker.analyze(samples)

        return {
            "backend_status": "real",
            "total_samples": len(samples),
            "evolution_result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("track_malware_evolution failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("compare_av_detections", args_schema=AvCompareInput)
@standardize_tool_output
def compare_av_detections(detection_data: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compare detection results across multiple AV engines.

    Analyzes consensus, family classification, and detection gaps across
    different AV engine results.
    """
    if not _HAS_AV_COMP:
        return {
            "backend_status": "unavailable",
            "error": "av_engine_comparator not importable",
        }

    if not detection_data:
        return {
            "backend_status": "unavailable",
            "error": "detection_data is required",
        }

    try:
        from src.analyzers_unified.formats.pe.av_engine_comparator import AVEngineComparator

        comparator = AVEngineComparator()
        result = comparator.analyze(detection_data)

        return {
            "backend_status": "real",
            "total_detections": len(detection_data),
            "comparison_result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("compare_av_detections failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("scan_text_for_secrets", args_schema=SecretScanInput)
@standardize_tool_output
def scan_text_for_secrets(text: str, source: str = "") -> Dict[str, Any]:
    """Scan text for hardcoded secrets (API keys, tokens, passwords).

    Uses regex + context-gated entropy detection to find secrets while
    minimizing false positives. Returns redacted findings.
    """
    if not _HAS_SECRET:
        return {
            "backend_status": "unavailable",
            "error": "secret_scan not importable",
        }

    if not text:
        return {
            "backend_status": "unavailable",
            "error": "text is required",
        }

    try:
        from src.analyzers_unified.pipeline.stages.secret_scan import SecretScanner

        scanner = SecretScanner()
        findings = scanner.scan_text(text, source=source)

        return {
            "backend_status": "real",
            "total_secrets": len(findings),
            "secrets": [f.to_dict() if hasattr(f, "to_dict") else str(f) for f in findings],
        }
    except Exception as e:
        logger.warning("scan_text_for_secrets failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("scan_strings_for_secrets", args_schema=SecretScanStringsInput)
@standardize_tool_output
def scan_strings_for_secrets(strings: List[str]) -> Dict[str, Any]:
    """Scan a list of extracted strings for hardcoded secrets.

    Uses regex + context-gated entropy detection. Returns redacted findings
    suitable for security reports.
    """
    if not _HAS_SECRET:
        return {
            "backend_status": "unavailable",
            "error": "secret_scan not importable",
        }

    if not strings:
        return {
            "backend_status": "unavailable",
            "error": "strings list is required",
        }

    try:
        from src.analyzers_unified.pipeline.stages.secret_scan import SecretScanner

        scanner = SecretScanner()
        findings = scanner.scan_strings(strings)

        return {
            "backend_status": "real",
            "total_strings": len(strings),
            "total_secrets": len(findings),
            "secrets": [f.to_dict() if hasattr(f, "to_dict") else str(f) for f in findings],
        }
    except Exception as e:
        logger.warning("scan_strings_for_secrets failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
