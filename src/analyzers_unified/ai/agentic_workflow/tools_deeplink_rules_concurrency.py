"""DeepLink analysis, custom rule parsing, and concurrent processing tools.

Top1 rationale (2026-07-26):
- DeepLinkAnalyzer analyzes Android deep link security (scheme/host/path validation,
  parameter injection, intent redirection) — core MASVS capability. Previously a capability island.
- YAMLRuleParser parses user-defined detection rules from YAML — enables custom
  security rule creation (Semgrep-like). Previously a capability island.
- ConcurrentProcessor provides priority-based task scheduling with resource
  monitoring — infrastructure for parallel analysis. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents deeplink vulnerabilities, parsed rules, or task results.
"""

from __future__ import annotations

import asyncio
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


# Lazy: don't import at module load (package init triggers transformers chain)
_HAS_DEEPLINK = True

try:
    from src.analyzers_unified.core.custom_rules.rule_parser import YAMLRuleParser

    _HAS_RULE_PARSER = True
except ImportError as e:
    _HAS_RULE_PARSER = False
    logger.debug("rule_parser unavailable: %s", e)

# Lazy: don't import concurrent_processor at module load (triggers multiprocess/transformers chain)
_HAS_CONCURRENT = True


class DeeplinkAnalyzeInput(BaseModel):
    manifest_xml: str = Field(description="AndroidManifest.xml content")
    apk_path: Optional[str] = Field(default=None, description="Optional APK path for code analysis")


class RuleParseInput(BaseModel):
    file_path: str = Field(description="Path to the YAML rule file to parse")


class ConcurrentProcessInput(BaseModel):
    max_thread_workers: Optional[int] = Field(
        default=None, description="Max thread workers (auto if None)"
    )
    max_process_workers: Optional[int] = Field(
        default=None, description="Max process workers (auto if None)"
    )


@tool("analyze_deeplink_security", args_schema=DeeplinkAnalyzeInput)
@standardize_tool_output
def analyze_deeplink_security(
    manifest_xml: str,
    apk_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Analyze Android deep link security from manifest XML.

    Extracts deep links, validates scheme/host/path patterns, detects parameter
    injection, intent redirection, and scheme hijacking vulnerabilities.
    """
    if not _HAS_DEEPLINK:
        return {
            "backend_status": "unavailable",
            "error": "deeplink_analyzer not importable",
        }

    if not manifest_xml:
        return {
            "backend_status": "unavailable",
            "error": "manifest_xml is required",
        }

    try:
        # Use importlib to bypass package __init__ that triggers transformers chain
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "_deeplink_analyzer",
            os.path.join(
                os.path.dirname(__file__),
                "..",
                "..",
                "formats",
                "apk",
                "core",
                "deeplink_analyzer.py",
            ),
        )
        _mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(_mod)
        analyzer = _mod.DeepLinkAnalyzer()
        result = analyzer.analyze_deeplink_security(manifest_xml, apk_path=apk_path)

        return {
            "backend_status": "real",
            "deeplinks_found": result.get("deeplinks_found", []),
            "vulnerabilities": result.get("vulnerabilities", []),
            "security_score": result.get("security_score", 0),
            "risk_assessment": result.get("risk_assessment", {}),
            "recommendations": result.get("recommendations", []),
            "statistics": result.get("statistics", {}),
        }
    except Exception as e:
        logger.warning("analyze_deeplink_security failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("parse_custom_rules", args_schema=RuleParseInput)
@standardize_tool_output
def parse_custom_rules(file_path: str) -> Dict[str, Any]:
    """Parse user-defined security detection rules from a YAML file.

    Supports pattern definitions, rule templates, includes, and severity levels.
    Returns parsed rule definitions ready for use in scanning.
    """
    if not _HAS_RULE_PARSER:
        return {
            "backend_status": "unavailable",
            "error": "rule_parser not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"rule file not found: {file_path}",
        }

    try:
        parser = YAMLRuleParser()
        rules = asyncio.run(parser.parse_file(file_path))

        return {
            "backend_status": "real",
            "file_path": file_path,
            "rules_count": len(rules),
            "rules": [
                {
                    "name": r.name if hasattr(r, "name") else str(r),
                    "description": r.description if hasattr(r, "description") else "",
                    "severity": r.severity if hasattr(r, "severity") else "unknown",
                }
                for r in rules
            ],
        }
    except Exception as e:
        logger.warning("parse_custom_rules failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_concurrent_processor_info", args_schema=ConcurrentProcessInput)
@standardize_tool_output
def get_concurrent_processor_info(
    max_thread_workers: Optional[int] = None,
    max_process_workers: Optional[int] = None,
) -> Dict[str, Any]:
    """Get concurrent processor configuration and resource monitoring info.

    Returns optimal worker counts, current resource usage, and throttling
    recommendations for parallel analysis tasks.
    """
    if not _HAS_CONCURRENT:
        return {
            "backend_status": "unavailable",
            "error": "concurrent_processor not importable",
        }

    try:
        from src.analyzers_unified.core.concurrent_processor import ConcurrentProcessor

        processor = ConcurrentProcessor(
            max_thread_workers=max_thread_workers,
            max_process_workers=max_process_workers,
            enable_monitoring=True,
        )

        info = {
            "max_thread_workers": processor.max_thread_workers,
            "max_process_workers": processor.max_process_workers,
            "should_throttle": processor.resource_monitor.should_throttle(),
            "optimal_workers": processor.resource_monitor.get_optimal_worker_count(),
        }

        processor.resource_monitor.stop_monitoring()

        return {
            "backend_status": "real",
            "processor_info": info,
        }
    except Exception as e:
        logger.warning("get_concurrent_processor_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
