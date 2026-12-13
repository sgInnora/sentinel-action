#!/usr/bin/env python3
"""
Cross-Language Bridge Analysis Tool (G28)
=========================================

1 tool: analyze_cross_language_bridge

LangGraph 包装 CrossLanguageBridgeAnalyzer — 分析 React Native / Flutter
hybrid APK 的 JS↔Native 桥 (NativeModules / MethodChannel) 调用点、Java
方法映射、跨边界数据流。Hybrid 框架桥是数据校验缺失高发区 (blue ocean)。
"""

import logging
import os
from typing import Any, Dict, Optional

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
    from src.analyzers_unified.formats.apk.cross_language_bridge_analyzer import (
        CrossLanguageBridgeAnalyzer,
    )

    _HAS_ANALYZER = True
except ImportError:
    _HAS_ANALYZER = False


class CrossLanguageBridgeInput(BaseModel):
    apk_path: str = Field(description="Path to APK/AAB file (React Native or Flutter)")
    max_scan_bytes: Optional[int] = Field(
        None, description="Max bytes to scan per JS bundle / DEX (default 8MB)"
    )


@tool(args_schema=CrossLanguageBridgeInput)
@standardize_tool_output
def analyze_cross_language_bridge(
    apk_path: str,
    max_scan_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """Analyze React Native / Flutter JS<->Native bridge for data-flow gaps.

    Detects NativeModules.X.method() (RN) and MethodChannel/EventChannel
    (Flutter) call sites, maps RN bridge calls to Java @ReactMethod methods
    via DEX string-pool scan, and tracks data flow across the JS->Native
    boundary (flagging sensitive arguments). Standalone — no angr/CPG needed.
    """
    if not _HAS_ANALYZER:
        return {"error": "CrossLanguageBridgeAnalyzer unavailable", "status": "backend_missing"}
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"File not found: {apk_path}", "status": "file_error"}

    analyzer = (
        CrossLanguageBridgeAnalyzer(max_scan_bytes=max_scan_bytes)
        if max_scan_bytes
        else CrossLanguageBridgeAnalyzer()
    )
    result = analyzer.analyze(apk_path)
    data = result.to_dict()
    data["apk"] = os.path.basename(apk_path)
    ArtifactRegistry.register("cross_language_bridge_analysis", data)
    return data
