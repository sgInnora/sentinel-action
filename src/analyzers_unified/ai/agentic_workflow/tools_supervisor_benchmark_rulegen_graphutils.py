"""Agent supervisor, accuracy benchmark, detection rule generator, and graph utils tools.

Top1 rationale (2026-07-26):
- AgentSupervisor coordinates 4 specialized agents (Recon/Vuln/Exploit/Compliance) —
  core for multi-agent analysis. Previously a capability island.
- AccuracyBenchmark evaluates tool FPR/FNR against ground truth —
  essential for quality measurement. Previously a capability island.
- DetectionRuleGenerator generates YARA/Suricata/Sigma rules from findings —
  core for threat detection. Previously a capability island.
- graph_utils provides finding extraction and normalization —
  essential for pipeline processing. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents agent results, benchmark metrics, detection rules, or graph data.
"""

from __future__ import annotations

import logging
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
_HAS_SUPERVISOR = True
_HAS_BENCHMARK = True
_HAS_RULEGEN = True
_HAS_GRAPHUTILS = True


class SupervisorInput(BaseModel):
    pass


class BenchmarkInput(BaseModel):
    pass


class RuleGenInput(BaseModel):
    finding: Dict[str, Any] = Field(description="Finding dict to generate rules from")


class GraphUtilsInput(BaseModel):
    pass


@tool("get_agent_supervisor_info", args_schema=SupervisorInput)
@standardize_tool_output
def get_agent_supervisor_info() -> Dict[str, Any]:
    """Get multi-agent supervisor information.

    Returns agent pool configuration, agent types, and task log
    for multi-agent analysis coordination.
    """
    if not _HAS_SUPERVISOR:
        return {
            "backend_status": "unavailable",
            "error": "agent_supervisor not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.agent_supervisor import (
            AgentSupervisor,
            AgentType,
        )

        supervisor = AgentSupervisor()

        return {
            "backend_status": "real",
            "agent_types": [str(t) for t in AgentType],
            "max_concurrent": (
                supervisor._max_concurrent if hasattr(supervisor, "_max_concurrent") else 0
            ),
            "task_log_size": len(supervisor._task_log) if hasattr(supervisor, "_task_log") else 0,
            "description": "Multi-agent supervisor coordinating Recon/Vuln/Exploit/Compliance agents",
        }
    except Exception as e:
        logger.warning("get_agent_supervisor_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_accuracy_benchmark_info", args_schema=BenchmarkInput)
@standardize_tool_output
def get_accuracy_benchmark_info() -> Dict[str, Any]:
    """Get accuracy benchmark engine information.

    Returns benchmark capabilities for FPR/FNR evaluation
    against ground truth datasets.
    """
    if not _HAS_BENCHMARK:
        return {
            "backend_status": "unavailable",
            "error": "accuracy_benchmark not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.accuracy_benchmark import (
            AccuracyBenchmark,
            GroundTruthDataset,
        )

        dataset = GroundTruthDataset()
        benchmark = AccuracyBenchmark(dataset)

        return {
            "backend_status": "real",
            "dataset_samples": len(dataset.samples) if hasattr(dataset, "samples") else 0,
            "cwe_match_strict": (
                benchmark.cwe_match_strict if hasattr(benchmark, "cwe_match_strict") else True
            ),
            "description": "Accuracy benchmark engine for FPR/FNR evaluation",
        }
    except Exception as e:
        logger.warning("get_accuracy_benchmark_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("generate_detection_rules", args_schema=RuleGenInput)
@standardize_tool_output
def generate_detection_rules(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Generate YARA/Suricata/Sigma detection rules from a finding.

    Extracts IOCs from findings and generates industry-standard
    detection rules for threat hunting and SIEM integration.
    """
    if not _HAS_RULEGEN:
        return {
            "backend_status": "unavailable",
            "error": "detection_rule_generator not importable",
        }

    if not finding:
        return {
            "backend_status": "unavailable",
            "error": "finding is required",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.detection_rule_generator import (
            DetectionRuleGenerator,
        )

        generator = DetectionRuleGenerator()
        rule_set = generator.generate(finding)

        return {
            "backend_status": "real",
            "total_rules": len(rule_set.rules) if hasattr(rule_set, "rules") else 0,
            "rule_types": [
                str(r.rule_type) if hasattr(r, "rule_type") else "unknown"
                for r in (rule_set.rules if hasattr(rule_set, "rules") else [])
            ],
            "summary": rule_set.summary() if hasattr(rule_set, "summary") else "",
        }
    except Exception as e:
        logger.warning("generate_detection_rules failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_graph_utils_info", args_schema=GraphUtilsInput)
@standardize_tool_output
def get_graph_utils_info() -> Dict[str, Any]:
    """Get graph utilities information.

    Returns available graph utility functions for finding extraction,
    normalization, and dynamic environment detection.
    """
    if not _HAS_GRAPHUTILS:
        return {
            "backend_status": "unavailable",
            "error": "graph_utils not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow import graph_utils

        env_info = graph_utils._detect_dynamic_environment()

        return {
            "backend_status": "real",
            "environment": env_info,
            "description": "Graph utilities for finding extraction and normalization",
        }
    except Exception as e:
        logger.warning("get_graph_utils_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
