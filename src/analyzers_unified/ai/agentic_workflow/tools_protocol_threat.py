#!/usr/bin/env python3
"""
Protocol Analysis & Threat Intelligence Tools (iter163 Phase 4)
===============================================================

3 new tools:
- analyze_network_protocol: TLS/gRPC/WebSocket/TCP统一协议分析
- correlate_static_dynamic: 静态+动态分析关联
- hunt_advanced_threats: AI威胁猎杀+威胁情报

对接模块:
- src/analyzers_unified/core/protocol/ (11文件, ~9.5K行)
- src/analyzers_unified/correlation/static_dynamic_correlator.py (719行)
- src/analyzers_unified/security/threat_hunting.py (496行)
- src/analyzers_unified/security/threat_intel_platform.py (449行)
"""

import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern) ===
try:
    from src.analyzers_unified.core.protocol.unified_protocol_analyzer import (
        UnifiedProtocolAnalyzer,
    )

    _HAS_UNIFIED_PROTOCOL_ANALYZER = True
except ImportError:
    _HAS_UNIFIED_PROTOCOL_ANALYZER = False

try:
    from src.analyzers_unified.correlation.static_dynamic_correlator import StaticDynamicCorrelator

    _HAS_STATIC_DYNAMIC_CORRELATOR = True
except ImportError:
    _HAS_STATIC_DYNAMIC_CORRELATOR = False

try:
    from langchain_core.tools import tool
except ImportError:

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


def _safe_dict(obj: Any, max_depth: int = 3) -> Any:
    """Safely convert dataclass/object to dict."""
    if max_depth <= 0:
        return str(obj)[:200]
    if isinstance(obj, dict):
        return {k: _safe_dict(v, max_depth - 1) for k, v in list(obj.items())[:50]}
    if isinstance(obj, (list, tuple)):
        return [_safe_dict(v, max_depth - 1) for v in obj[:30]]
    if isinstance(obj, (str, int, float, bool, type(None))):
        return obj
    if hasattr(obj, "__dict__"):
        return {
            k: _safe_dict(v, max_depth - 1)
            for k, v in obj.__dict__.items()
            if not k.startswith("_")
        }
    return str(obj)[:300]


# =============================================================================
# Tool 1: analyze_network_protocol (111th)
# =============================================================================


class AnalyzeNetworkProtocolInput(BaseModel):
    target: str = Field(description="分析目标: pcap文件路径或网络抓包数据路径")
    protocol_hint: Optional[str] = Field(
        default=None,
        description="协议提示: tls/grpc/websocket/tcp/http",
    )


@tool("analyze_network_protocol", args_schema=AnalyzeNetworkProtocolInput)
@standardize_tool_output
def analyze_network_protocol(
    target: str,
    protocol_hint: Optional[str] = None,
) -> Dict[str, Any]:
    """
    统一网络协议分析 (Phase 4)。

    集成UnifiedProtocolAnalyzer + 6子分析器:
    - TCP流重组
    - TLS握手分析(版本/密码套件/证书链)
    - gRPC协议解析
    - 消息关联引擎
    - 加密通道分析
    - 协议适配+发现检测

    输入: pcap文件路径或抓包数据 + 可选协议提示
    输出: 协议分析报告 + 安全发现 + 统计
    """
    try:
        from src.analyzers_unified.core.protocol.unified_protocol_analyzer import (
            UnifiedProtocolAnalyzer,
        )

        analyzer = UnifiedProtocolAnalyzer()

        # 尝试直接分析
        if hasattr(analyzer, "analyze_traffic"):
            # analyze_traffic expects List[Dict], not a file path string
            # Only use it if we have parsed packet data
            if isinstance(target, list):
                result_obj = analyzer.analyze_traffic(target)
                result = _safe_dict(result_obj)
                if isinstance(result, dict):
                    result["success"] = True
                    result["target"] = str(target)[:200]
                else:
                    result = {"success": True, "target": str(target)[:200], "analysis": result}
                return result

        # 使用请求模式
        if hasattr(analyzer, "start"):
            analyzer.start()

        try:
            from src.analyzers_unified.core.protocol.unified_protocol_analyzer import (
                ProtocolAnalysisRequest,
            )

            request = (
                ProtocolAnalysisRequest(
                    target=target,
                    protocol_hint=protocol_hint,
                )
                if protocol_hint
                else ProtocolAnalysisRequest(target=target)
            )
        except (ImportError, TypeError, ValueError):
            request = None

        if request is not None:
            request_id = analyzer.analyze_protocol(request)
        elif hasattr(analyzer, "analyze"):
            request_id = analyzer.analyze(target)
        else:
            request_id = None

        # 获取结果(同步等待)
        import time

        for _ in range(30):
            result_obj = analyzer.get_result(request_id)
            if result_obj is not None:
                break
            time.sleep(0.5)

        if hasattr(analyzer, "stop"):
            analyzer.stop()

        stats = analyzer.get_stats() if hasattr(analyzer, "get_stats") else {}

        result = _safe_dict(result_obj) if result_obj else {}
        if isinstance(result, dict):
            result["success"] = True
            result["target"] = target
            result["stats"] = _safe_dict(stats)
        else:
            result = {"success": True, "target": target, "analysis": result, "stats": stats}

        if _HAS_UNIFIED_PROTOCOL_ANALYZER and isinstance(result, dict):
            result["backend_activated"] = True

        return result

    except ImportError as e:
        return {"success": False, "error": f"UnifiedProtocolAnalyzer不可用: {e}"}
    except Exception as e:
        logger.error(f"Protocol analysis failed: {e}", exc_info=True)
        return {"success": False, "error": f"协议分析失败: {e!s}"}


# =============================================================================
# Tool 2: correlate_static_dynamic (112th)
# =============================================================================


class CorrelateStaticDynamicInput(BaseModel):
    apk_path: Optional[str] = Field(
        default=None, description="APK路径(从ArtifactRegistry自动获取分析结果)"
    )


@tool("correlate_static_dynamic", args_schema=CorrelateStaticDynamicInput)
@standardize_tool_output
def correlate_static_dynamic(
    apk_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    静态+动态分析关联 (Phase 4)。

    集成StaticDynamicCorrelator:
    - 两阶段匹配: 精确匹配(≥0.75) + 模糊匹配(≥0.50)
    - 5种类型关联: API调用/加密/网络/文件/权限
    - 异常检测(低置信/时序/线程/参数异常)
    - 风险链构建(最长5链接)
    - 覆盖率统计

    自动从ArtifactRegistry收集静态+动态分析结果进行关联。

    输入: APK路径(可选,用于定位workspace)
    输出: 关联报告 + 覆盖率 + 风险链 + 异常
    """
    try:
        from src.analyzers_unified.correlation.static_dynamic_correlator import (
            StaticDynamicCorrelator,
        )

        correlator = StaticDynamicCorrelator()

        # 从ArtifactRegistry收集静态和动态分析结果
        static_data = {}
        dynamic_data = {}

        static_tools = [
            "analyze_manifest",
            "analyze_dex",
            "analyze_native_libs",
            "scan_hardcoded_secrets",
            "detect_packer",
            "analyze_smali_bytecode",
            "scan_third_party_cve",
            "detect_data_leakage",
        ]
        dynamic_tools = [
            "execute_frida_dynamic",
            "hook_crypto_runtime",
            "trace_api_calls",
            "intercept_network_traffic",
            "explore_ui_monkey",
        ]

        for tool_name in static_tools:
            data = ArtifactRegistry.get(tool_name)
            if data and isinstance(data, dict):
                static_data[tool_name] = data

        for tool_name in dynamic_tools:
            data = ArtifactRegistry.get(tool_name)
            if data and isinstance(data, dict):
                dynamic_data[tool_name] = data

        # 构建 typed findings（StaticDynamicCorrelator 需要 StaticFinding/DynamicFinding）
        from src.analyzers_unified.correlation.static_dynamic_correlator import (
            DynamicFinding,
            StaticFinding,
        )

        static_findings: list = []
        dynamic_findings: list = []

        def _as_static(tool_name: str, f: dict, idx: int) -> StaticFinding:
            ftype = str(f.get("type") or f.get("finding_type") or "API")
            name = str(
                f.get("name") or f.get("title") or f.get("api") or f.get("rule_id") or tool_name
            )
            loc = f.get("location") or f.get("file") or f.get("class") or ""
            if isinstance(loc, dict):
                loc = f"{loc.get('file', '')}:{loc.get('line', '')}"
            return StaticFinding(
                finding_id=str(f.get("id") or f.get("finding_id") or f"{tool_name}-s-{idx}"),
                finding_type=ftype,
                name=name,
                location=str(loc),
                signature=str(f.get("signature") or f.get("evidence") or name),
                metadata={
                    "source_tool": tool_name,
                    **{k: v for k, v in f.items() if k not in {"id", "name"}},
                },
                severity=str(f.get("severity") or "medium"),
                evidence=str(f.get("evidence") or f.get("description") or "")[:500] or None,
            )

        def _as_dynamic(tool_name: str, e: dict, idx: int) -> DynamicFinding:
            api = str(
                e.get("api_name") or e.get("api") or e.get("name") or e.get("method") or tool_name
            )
            ftype = str(e.get("finding_type") or e.get("type") or "api_call")
            return DynamicFinding(
                finding_id=str(e.get("id") or e.get("finding_id") or f"{tool_name}-d-{idx}"),
                finding_type=ftype,
                api_name=api,
                arguments=e.get("arguments") if isinstance(e.get("arguments"), dict) else {},
                return_value=(
                    str(e.get("return_value")) if e.get("return_value") is not None else None
                ),
                thread_id=e.get("thread_id") if isinstance(e.get("thread_id"), int) else None,
                stack_trace=str(e.get("stack_trace")) if e.get("stack_trace") else None,
                metadata={
                    "source_tool": tool_name,
                    **{k: v for k, v in e.items() if k not in {"id", "api_name"}},
                },
            )

        for tool_name, data in static_data.items():
            findings = data.get("findings", data.get("vulnerabilities", []))
            if isinstance(findings, list):
                for i, f in enumerate(findings[:50]):
                    if isinstance(f, dict):
                        static_findings.append(_as_static(tool_name, f, i))
            elif isinstance(data, dict) and data.get("success") is not False:
                # tool-level summary as a weak static signal
                static_findings.append(
                    _as_static(
                        tool_name, {"name": tool_name, "type": "API", "evidence": tool_name}, 0
                    )
                )

        for tool_name, data in dynamic_data.items():
            events = data.get("hook_output", data.get("events", data.get("findings", [])))
            if isinstance(events, list):
                for i, e in enumerate(events[:50]):
                    if isinstance(e, dict):
                        dynamic_findings.append(_as_dynamic(tool_name, e, i))
            elif isinstance(data, dict) and data.get("success") is not False:
                dynamic_findings.append(
                    _as_dynamic(tool_name, {"api_name": tool_name, "type": "api_call"}, 0)
                )

        report = correlator.correlate(static_findings, dynamic_findings)
        result = (
            correlator.export_to_json(report)
            if hasattr(correlator, "export_to_json")
            else _safe_dict(report)
        )
        result["backend_status"] = "real"
        result["mode"] = "typed_static_dynamic_correlation"

        if isinstance(result, dict):
            result["success"] = True
            result["static_tools_with_data"] = list(static_data.keys())
            result["dynamic_tools_with_data"] = list(dynamic_data.keys())
        else:
            result = {"success": True, "correlation": result}

        # 统计
        try:
            stats = correlator.get_correlation_stats(report)
            result["correlation_stats"] = _safe_dict(stats)
        except Exception:
            pass

        if _HAS_STATIC_DYNAMIC_CORRELATOR and isinstance(result, dict):
            result["backend_activated"] = True

        return result

    except ImportError as e:
        return {"success": False, "error": f"StaticDynamicCorrelator不可用: {e}"}
    except Exception as e:
        logger.error(f"Correlation failed: {e}", exc_info=True)
        return {"success": False, "error": f"关联分析失败: {e!s}"}


# =============================================================================
# Tool 3: hunt_advanced_threats (113th)
# =============================================================================


class HuntAdvancedThreatsInput(BaseModel):
    apk_path: Optional[str] = Field(default=None, description="APK路径(用于提取IOC)")
    ioc_list: Optional[List[str]] = Field(
        default=None, description="IOC列表(IP/域名/哈希/邮箱/URL)"
    )
    include_intel: bool = Field(default=True, description="是否包含威胁情报分析")


@tool("hunt_advanced_threats", args_schema=HuntAdvancedThreatsInput)
@standardize_tool_output
def hunt_advanced_threats(
    apk_path: Optional[str] = None,
    ioc_list: Optional[List[str]] = None,
    include_intel: bool = True,
) -> Dict[str, Any]:
    """
    AI威胁猎杀 + 威胁情报 (Phase 4)。

    集成ThreatHunting + ThreatIntelPlatform:
    - IOC匹配(已知威胁情报库)
    - 行为异常检测(基线+异常)
    - MITRE ATT&CK模式映射(T1110/T1059/T1041等)
    - APT组织识别(APT29/28/41/Lazarus)
    - 威胁趋势分析+预测
    - 风险评分

    输入: APK路径或IOC列表
    输出: 威胁发现 + 攻击模式 + 风险评分 + 建议
    """
    try:
        from src.analyzers_unified.security.threat_hunting import ThreatHunting

        hunter = ThreatHunting()

        # 构建indicators
        indicators = []
        if ioc_list:
            for ioc in ioc_list:
                indicators.append({"value": ioc, "type": "unknown"})

        # 从ArtifactRegistry提取IOC
        context = {"behaviors": []}
        try:
            network = ArtifactRegistry.get("intercept_network_traffic")
            if network and isinstance(network, dict):
                for url in network.get("urls", [])[:20]:
                    indicators.append({"value": url, "type": "url"})
                for domain in network.get("domains", [])[:20]:
                    indicators.append({"value": domain, "type": "domain"})

            malware = ArtifactRegistry.get("detect_malware_behavior")
            if malware and isinstance(malware, dict):
                context["behaviors"] = malware.get("behaviors_detected", {})

            secrets = ArtifactRegistry.get("scan_hardcoded_secrets")
            if secrets and isinstance(secrets, dict):
                for finding in secrets.get("findings", [])[:10]:
                    if isinstance(finding, dict) and finding.get("value"):
                        indicators.append({"value": finding["value"], "type": "hash"})
        except Exception:
            pass

        # 执行威胁猎杀
        hunt_result = hunter.hunt(indicators, context)
        result = _safe_dict(hunt_result) if not isinstance(hunt_result, dict) else hunt_result
        if isinstance(result, dict):
            result["success"] = True
            result["indicators_analyzed"] = len(indicators)
        else:
            result = {
                "success": True,
                "hunt_result": result,
                "indicators_analyzed": len(indicators),
            }

        # 威胁情报分析
        if include_intel:
            try:
                from src.analyzers_unified.security.threat_intel_platform import ThreatIntelPlatform

                intel = ThreatIntelPlatform()
                intel_result = intel.analyze(
                    sources=[{"type": "indicators", "data": indicators}],
                )
                result["threat_intel"] = _safe_dict(intel_result)
            except ImportError:
                result["threat_intel"] = {"error": "ThreatIntelPlatform not available"}
            except Exception as e:
                result["threat_intel"] = {"error": str(e)[:200]}

        if _HAS_UNIFIED_PROTOCOL_ANALYZER and isinstance(result, dict):
            result["backend_activated"] = True

        return result

    except ImportError as e:
        return {"success": False, "error": f"ThreatHunting不可用: {e}"}
    except Exception as e:
        logger.error(f"Threat hunting failed: {e}", exc_info=True)
        return {"success": False, "error": f"威胁猎杀失败: {e!s}"}
