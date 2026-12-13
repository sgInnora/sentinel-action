"""Java and Node.js IAST agent tools.

Top1 rationale (2026-07-26):
- JavaIASTAgent provides static taint analysis for Java/Smali —
  core for Android app security. Previously a capability island.
- NodeIASTAgent provides static taint analysis for JavaScript/TypeScript —
  essential for backend security. Previously a capability island.

Honesty contract:
- backend_status=real only when analysis actually executed on real code
- no fabricated flows; findings require observed source→sink pattern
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
_HAS_JAVA = True
_HAS_NODE = True


class JavaIASTInput(BaseModel):
    code: str = Field(description="Java or Smali source code to analyze")
    file_path: str = Field(default="", description="Source file path")
    is_smali: bool = Field(default=False, description="True if code is Smali bytecode")


class NodeIASTInput(BaseModel):
    code: str = Field(description="JavaScript/TypeScript source code to analyze")
    file_path: str = Field(default="", description="Source file path")


@tool("analyze_java_iast", args_schema=JavaIASTInput)
@standardize_tool_output
def analyze_java_iast(code: str, file_path: str = "", is_smali: bool = False) -> Dict[str, Any]:
    """Analyze Java/Smali source for source→sink taint flows.

    Performs static taint analysis identifying dangerous sinks
    (Runtime.exec, SQL, deserialization, etc.) and tracing taint
    from user-controlled sources (request parameters, intent extras, etc.).
    """
    if not _HAS_JAVA:
        return {
            "backend_status": "unavailable",
            "error": "java_agent not importable",
        }

    if not code:
        return {
            "backend_status": "unavailable",
            "error": "code is required",
        }

    try:
        from src.analyzers_unified.iast.java_agent import JavaIASTAgent

        agent = JavaIASTAgent()
        if is_smali:
            findings = agent.analyze_smali(code, file_path)
        else:
            findings = agent.analyze_java_source(code, file_path)

        return {
            "backend_status": "real",
            "total_findings": len(findings),
            "stats": agent.get_stats(),
            "findings": [f.to_dict() for f in findings],
        }
    except Exception as e:
        logger.warning("analyze_java_iast failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_node_iast", args_schema=NodeIASTInput)
@standardize_tool_output
def analyze_node_iast(code: str, file_path: str = "") -> Dict[str, Any]:
    """Analyze JavaScript/TypeScript source for source→sink taint flows.

    Performs static taint analysis identifying dangerous sinks
    (exec, eval, SQL, SSRF, etc.) and tracing taint from user-controlled
    sources (req.query, req.body, process.env, etc.).
    """
    if not _HAS_NODE:
        return {
            "backend_status": "unavailable",
            "error": "node_agent not importable",
        }

    if not code:
        return {
            "backend_status": "unavailable",
            "error": "code is required",
        }

    try:
        from src.analyzers_unified.iast.node_agent import NodeIASTAgent

        agent = NodeIASTAgent()
        findings = agent.analyze_source(code, file_path)

        return {
            "backend_status": "real",
            "total_findings": len(findings),
            "stats": agent.get_stats(),
            "findings": [f.to_dict() for f in findings],
        }
    except Exception as e:
        logger.warning("analyze_node_iast failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
