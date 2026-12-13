#!/usr/bin/env python3
"""DEX/Java-level 污点分析工具 — 接入 full_scan 确定性管线.

将 AdvancedAnalysisEngine._dex_taint_analysis (androguard 调用图 source→sink co-occurrence +
RDA def-use intra-method 精确 dataflow) 暴露为 @tool → full_scan Stage 2 (apk_path 工具) 在
APK 扫描时产出 Java 层污点流 (APK 主攻击面: Intent/Bundle → Runtime.exec/SQL/Log/reflection)。

分层诚实输出: RDA-confirmed (真实 intra-method dataflow, confidence 0.75, dex_rda_dataflow) +
co-occurrence-only (可能 inter-procedural 或 FP, confidence 0.5)。androguard 不可用 → 诚实
backend_status=unavailable, 绝不伪造。
"""

import asyncio
import json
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


class DexTaintInput(BaseModel):
    """Input for DEX/Java-level taint analysis."""

    apk_path: str = Field(description="Path to the APK file")


def _run_async(coro: Any) -> Any:
    """在无运行 loop 的线程 (full_scan ThreadPool) 跑协程; 已有 loop → 新 loop 兜底。"""
    try:
        return asyncio.run(coro)
    except RuntimeError:
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()


@tool(args_schema=DexTaintInput)
@standardize_tool_output
def dex_taint_flows(apk_path: str) -> Dict[str, Any]:
    """Detect Java/DEX-level taint flows (source→sink) in an APK.

    Uses androguard call-graph co-occurrence + intra-method RDA def-use dataflow to find
    Android source (Intent/Bundle/Cursor/ContentResolver...) → sink (Runtime.exec/SQL/Log/
    reflection/WebView...) flows — the primary APK attack surface (Java layer). Findings are
    tiered: RDA-confirmed (real intra-method dataflow, confidence 0.75) vs co-occurrence-only
    (confidence 0.5, may be inter-procedural or FP). CWE-78/89/470/532/927 coverage.

    Real (androguard) only; unavailable → honest backend_status=unavailable (no fabrication).
    """
    import time

    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return json.dumps({"error": f"APK not found: {apk_path}"}, indent=2)

    try:
        from src.analyzers_unified.comprehensive.advanced_analysis_engine import (
            AdvancedAnalysisEngine,
        )
    except Exception as e:
        return json.dumps(
            {
                "backend_status": "unavailable",
                "note": f"engine import failed: {e}",
                "findings": [],
                "count": 0,
            },
            indent=2,
        )

    engine = AdvancedAnalysisEngine()
    try:
        res = _run_async(engine._dex_taint_analysis(apk_path))
    except Exception as e:
        logger.warning("dex_taint_flows failed on %s: %s", apk_path, e)
        return json.dumps(
            {
                "backend_status": "unavailable",
                "note": f"analysis error: {e}",
                "findings": [],
                "count": 0,
            },
            indent=2,
        )

    if res is None:
        # androguard 不可用 / 非 zip / AnalyzeAPK 失败 → 诚实 unavailable
        results = {
            "apk_path": apk_path,
            "backend_status": "unavailable",
            "note": "DEX taint unavailable (androguard missing / not an APK / AnalyzeAPK failed)",
            "findings": [],
            "count": 0,
            "elapsed_seconds": round(time.time() - start, 2),
        }
        ArtifactRegistry.register("dex_taint_flows", results)
        return json.dumps(results, indent=2)

    # I-39a (c45): 框架污点源白名单——Landroid/support/ 与 Landroidx/ 前缀的方法是
    # AndroidX/support 库内部实现（App 开发者无法修复, 修复=升级库版本）。
    # 签名模式（smali 类前缀）非全包名 allowlist——绕过面收窄。
    # 过滤在富化前: 框架流不进 findings 也不进 privacy_leaks/injection_risks（同引用）。
    _FRAMEWORK_PREFIXES = ("Landroid/support/", "Landroidx/")
    _raw_flows = res.get("taint_flows", [])
    _framework_skipped = [
        f
        for f in _raw_flows
        if isinstance(f, dict) and str(f.get("method", "")).startswith(_FRAMEWORK_PREFIXES)
    ]
    if _framework_skipped:
        res["taint_flows"] = [
            f
            for f in _raw_flows
            if not (
                isinstance(f, dict) and str(f.get("method", "")).startswith(_FRAMEWORK_PREFIXES)
            )
        ]
        logger.info(
            "[dex_taint] framework whitelist: skipped %d/%d flows (androidx/support internals)",
            len(_framework_skipped),
            len(_raw_flows),
        )

    # 富化每个 taint flow: location (使不同流得不同 dedup_key, 防同 CWE 不同流塌成 1 条) +
    # 可读 title/description (原 finding 无 description/title → surfacing 后标题空/泛化)。
    # taint_flows 与 privacy_leaks/injection_risks 是同 dict 引用 (engine list-comp 子集) → 富化自动传播。
    # location 编码 method + source→sink, 区分重载方法/同方法多 sink; downstream dedup_key=cwe:file_path:line。
    for _flow in res.get("taint_flows", []):
        if not isinstance(_flow, dict):
            continue
        _method = _flow.get("method", "")
        _src = _flow.get("source_type", "")
        _sink_api = _flow.get("sink_api", "")
        _sink_t = _flow.get("sink_type", "")
        _flow["location"] = (
            f"{_method} [{_src}→{_sink_api}]" if _method else (_sink_api or "unknown")
        )
        _flow.setdefault(
            "description",
            f"DEX/Java 污点流: {_src} → {_sink_t} ({_sink_api}) in {_method or '?'}",
        )
        # c58: detection_method 透明化——rda 确认 vs co-occurrence 猜测是
        # FP 复核的关键信号（c52 抽样: 不确定项缺判定依据）。
        _det = _flow.get("detection_method", "")
        _det_tag = f" [{_det}]" if _det else ""
        _flow.setdefault(
            "title",
            f"{_flow.get('cwe_id', '')} 污点流: {_sink_api} in {_method or '?'}{_det_tag}",
        )

    st = res.get("statistics", {})
    results = {
        "apk_path": apk_path,
        "vuln_type": "dex_taint_flow",
        "cwe_ids": [78, 89, 470, 532, 927],
        "backend_status": res.get("backend_status", "real"),
        "backend": res.get("backend"),
        "findings": res.get("taint_flows", []),
        "privacy_leaks": res.get("privacy_leaks", []),
        "injection_risks": res.get("injection_risks", []),
        "count": len(res.get("taint_flows", [])),
        "rda_confirmed": st.get("rda_confirmed", 0),
        "cooccurrence_only": st.get("cooccurrence_only", 0),
        "framework_whitelist_skipped": len(_framework_skipped),
        "note": res.get("note", ""),
        "elapsed_seconds": round(time.time() - start, 2),
    }
    ArtifactRegistry.register("dex_taint_flows", results)
    return json.dumps(results, indent=2)
