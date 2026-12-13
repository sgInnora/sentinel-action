"""
MOAT验证闭环 — Phase 16 行业唯一差异化

3-LLM CIC共识 (Opus 4.6 + Gemini 3.1 Pro + Sonnet 4.6):
- 独立StateGraph: triage → strategize → generate_poc → execute → analyze
- 4种验证策略: ANDROID_EXPLOIT / SSL_POC / FRIDA_HOOK / STATIC_CONSENSUS
- ToolRetriever动态工具选择 + Semaphore并发控制
- 与主graph集成: post-processing子图, 每个finding独立验证

行业对比:
- MobSF/Appknox/OXO: 止步于报告, 无验证
- Innora-Sentinel: 静态发现 → AI PoC → 沙箱执行 → 确认/误报

用法:
    from src.analyzers_unified.ai.agentic_workflow.verification_graph import (
        verify_finding, verify_findings_batch, build_verification_graph,
    )

    # 单个验证
    result = await verify_finding(unified_finding, task_id="xxx")

    # 批量验证 (并发控制)
    results = await verify_findings_batch(findings, task_id="xxx", max_concurrent=5)
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import tempfile
import time
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, TypedDict

from langgraph.graph import END, START, StateGraph


logger = logging.getLogger(__name__)

# ============================================================
# Phase 17: Lazy imports — SandboxExecutor + FridaPoCGenerator
# ============================================================
_SandboxExecutor = None
_PoCScript = None
_FridaPoCGenerator = None


def _ensure_sandbox_imports() -> None:
    """延迟导入 SandboxExecutor + PoCScript"""
    global _SandboxExecutor, _PoCScript
    if _SandboxExecutor is None:
        try:
            from .sandbox_executor import PoCScript, SandboxExecutor

            _SandboxExecutor = SandboxExecutor
            _PoCScript = PoCScript
        except Exception as e:
            logger.warning("SandboxExecutor unavailable: %s", e)


def _ensure_frida_imports() -> None:
    """延迟导入 FridaPoCGenerator"""
    global _FridaPoCGenerator
    if _FridaPoCGenerator is None:
        try:
            from src.analyzers_unified.formats.apk.frida_scripts.frida_poc_generator import (
                FridaPoCGenerator,
            )

            _FridaPoCGenerator = FridaPoCGenerator
        except Exception as e:
            logger.warning("FridaPoCGenerator unavailable: %s", e)


# ============================================================
# 验证策略枚举
# ============================================================


class VerificationStrategy(StrEnum):
    """验证策略 — 3-LLM CIC共识"""

    ANDROID_EXPLOIT = "android_exploit"  # ADB/Frida自动exploit链
    SSL_POC = "ssl_poc"  # SSL/TLS配置PoC验证
    FRIDA_HOOK = "frida_hook"  # Frida hook动态验证
    STATIC_CONSENSUS = "static_consensus"  # 多源静态分析共识
    SKIP = "skip"  # 不适合自动验证(需人工)


class Verdict(StrEnum):
    """验证裁定"""

    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    INCONCLUSIVE = "inconclusive"


# ============================================================
# 验证状态 (TypedDict for LangGraph)
# ============================================================


class VerificationState(TypedDict):
    """单个Finding的验证状态"""

    # 输入
    finding_id: str
    finding: Dict[str, Any]  # UnifiedFinding.to_dict()
    task_id: str

    # 流程控制
    verification_status: str  # unverified→hypothesis→generating→executing→analyzing
    strategy: str  # VerificationStrategy值
    selected_tools: List[str]  # ToolRetriever选出的工具
    attempt: int  # 当前尝试次数
    max_attempts: int  # 最大尝试次数
    timeout_at: float  # 超时时间戳

    # 产出
    poc_code: str  # 生成的PoC代码
    execution_result: Dict[str, Any]  # 执行结果
    evidence: List[str]  # 证据链
    verdict: str  # 最终裁定
    confidence: float  # 裁定置信度
    error: str  # 错误信息


# ============================================================
# 策略选择引擎
# ============================================================

# 漏洞类型 → 验证策略映射 (Phase 16增强: 空格兼容 + 更多关键词)
_VULN_STRATEGY_MAP = {
    # SSL/TLS类
    "ssl": VerificationStrategy.SSL_POC,
    "tls": VerificationStrategy.SSL_POC,
    "certificate": VerificationStrategy.SSL_POC,
    "pinning": VerificationStrategy.SSL_POC,
    "cleartext": VerificationStrategy.SSL_POC,
    "http traffic": VerificationStrategy.SSL_POC,
    # Android exploit类
    "rce": VerificationStrategy.ANDROID_EXPLOIT,
    "command injection": VerificationStrategy.ANDROID_EXPLOIT,
    "command_injection": VerificationStrategy.ANDROID_EXPLOIT,
    "sql injection": VerificationStrategy.ANDROID_EXPLOIT,
    "sql_injection": VerificationStrategy.ANDROID_EXPLOIT,
    "sqli": VerificationStrategy.ANDROID_EXPLOIT,
    "webview": VerificationStrategy.ANDROID_EXPLOIT,
    "deeplink": VerificationStrategy.ANDROID_EXPLOIT,
    "intent": VerificationStrategy.ANDROID_EXPLOIT,
    "content provider": VerificationStrategy.ANDROID_EXPLOIT,
    "content_provider": VerificationStrategy.ANDROID_EXPLOIT,
    "path traversal": VerificationStrategy.ANDROID_EXPLOIT,
    "arbitrary file": VerificationStrategy.ANDROID_EXPLOIT,
    "code execution": VerificationStrategy.ANDROID_EXPLOIT,
    # Frida Hook类
    "crypto": VerificationStrategy.FRIDA_HOOK,
    "hardcoded": VerificationStrategy.FRIDA_HOOK,
    "aes": VerificationStrategy.FRIDA_HOOK,
    "encryption": VerificationStrategy.FRIDA_HOOK,
    "decryption": VerificationStrategy.FRIDA_HOOK,
    "key": VerificationStrategy.FRIDA_HOOK,
    "obfuscation": VerificationStrategy.FRIDA_HOOK,
    "anti_debug": VerificationStrategy.FRIDA_HOOK,
    "anti-debug": VerificationStrategy.FRIDA_HOOK,
    "root_detection": VerificationStrategy.FRIDA_HOOK,
    "root detection": VerificationStrategy.FRIDA_HOOK,
    "hook": VerificationStrategy.FRIDA_HOOK,
    "tamper": VerificationStrategy.FRIDA_HOOK,
    "integrity": VerificationStrategy.FRIDA_HOOK,
}


def _select_strategy(finding: Dict[str, Any]) -> VerificationStrategy:
    """三维决策: vuln_type × severity × confidence"""
    title = (finding.get("title", "") + " " + finding.get("description", "")).lower()
    cwe = finding.get("cwe_id", "")
    severity = finding.get("severity", "INFO")
    confidence = finding.get("confidence", 0.0)

    # INFO/LOW + 低置信度 → 跳过
    if severity in ("INFO", "LOW") and confidence < 0.5:
        return VerificationStrategy.SKIP

    # 关键词匹配
    for keyword, strategy in _VULN_STRATEGY_MAP.items():
        if keyword in title or keyword in cwe.lower():
            return strategy

    # 高置信度 → 静态共识
    if confidence >= 0.7:
        return VerificationStrategy.STATIC_CONSENSUS

    # 默认静态共识
    return VerificationStrategy.STATIC_CONSENSUS


def _fallback_tools(strategy: VerificationStrategy) -> List[str]:
    """策略 → 默认工具列表 (ToolRetriever失败时的fallback)"""
    return {
        VerificationStrategy.ANDROID_EXPLOIT: [
            "android_auto_exploit",
            "validate_android_poc",
            "poc_execute_verify",
        ],
        VerificationStrategy.SSL_POC: [
            "generate_ssl_poc",
            "hook_frida_ssl_pinning",
            "scan_ssl_tls",
        ],
        VerificationStrategy.FRIDA_HOOK: [
            "generate_frida_hooks_ios",
            "hook_frida_ssl_pinning",
        ],
        VerificationStrategy.STATIC_CONSENSUS: [
            "verify_findings_consensus",
            "predict_exploitability",
        ],
        VerificationStrategy.SKIP: [],
    }.get(strategy, [])


# ============================================================
# StateGraph 节点
# ============================================================


def _check_timeout(state: VerificationState) -> bool:
    return time.time() > state.get("timeout_at", float("inf"))


async def triage_node(state: VerificationState) -> dict:
    """节点1: 分诊 — 评估finding是否适合自动验证"""
    finding = state["finding"]
    severity = finding.get("severity", "INFO")
    confidence = finding.get("confidence", 0.0)

    # 评估可验证性
    verifiable = severity in ("CRITICAL", "HIGH", "MEDIUM") or confidence >= 0.6
    strategy = _select_strategy(finding) if verifiable else VerificationStrategy.SKIP

    evidence = [
        f"triage: severity={severity}, confidence={confidence}, "
        f"verifiable={verifiable}, strategy={strategy.value}",
    ]

    return {
        "verification_status": "hypothesis",
        "strategy": strategy.value,
        "evidence": state.get("evidence", []) + evidence,
    }


async def strategize_node(state: VerificationState) -> dict:
    """节点2: 策略化 — 选择验证工具"""
    strategy = state.get("strategy", "static_consensus")

    if strategy == VerificationStrategy.SKIP.value:
        return {
            "verification_status": "analyzing",
            "verdict": Verdict.INCONCLUSIVE.value,
            "confidence": 0.0,
            "evidence": state.get("evidence", []) + ["strategize: SKIP → inconclusive"],
        }

    # Phase 16: 使用ToolRetriever动态选择工具 (复用tool_filter的singleton)
    tool_names = []
    try:
        from .tool_filter import _RETRIEVER_CACHE

        retriever = _RETRIEVER_CACHE
        if retriever is None:
            from .tool_retriever import ToolRetriever

            retriever = ToolRetriever(use_vector=True)
        # 构建查询
        finding = state["finding"]
        query_parts = [
            finding.get("title", ""),
            finding.get("cwe_id", ""),
            strategy,
            finding.get("description", "")[:100],
        ]
        query = " ".join(p for p in query_parts if p)
        docs = retriever.retrieve(query, top_k=5)
        tool_names = [d.name for d in docs]
    except BaseException as e:
        logger.warning("ToolRetriever failed: %s, using fallback", e)

    if not tool_names:
        tool_names = _fallback_tools(VerificationStrategy(strategy))

    return {
        "verification_status": "generating",
        "selected_tools": tool_names,
        "evidence": state.get("evidence", []) + [f"strategize: tools={tool_names[:5]}"],
    }


async def generate_poc_node(state: VerificationState) -> dict:
    """节点3: PoC生成 — AI生成验证代码"""
    if _check_timeout(state):
        return {
            "verification_status": "analyzing",
            "verdict": Verdict.INCONCLUSIVE.value,
            "evidence": state.get("evidence", []) + ["generate_poc: TIMEOUT"],
        }

    strategy = state.get("strategy", "static_consensus")
    finding = state["finding"]

    # 静态共识不需要PoC
    if strategy == VerificationStrategy.STATIC_CONSENSUS.value:
        return {
            "verification_status": "executing",
            "poc_code": "",
            "evidence": state.get("evidence", [])
            + ["generate_poc: consensus strategy, no PoC needed"],
        }

    # Phase 17: 模板优先 + LLM精炼
    poc_code = ""
    poc_source = "llm_only"

    # Step 1: 尝试FridaPoCGenerator模板 (FRIDA_HOOK/ANDROID_EXPLOIT策略)
    if strategy in (
        VerificationStrategy.FRIDA_HOOK.value,
        VerificationStrategy.ANDROID_EXPLOIT.value,
    ):
        _ensure_frida_imports()
        if _FridaPoCGenerator is not None:
            try:
                generator = _FridaPoCGenerator(use_anti_detection=True)
                vuln_type = _cwe_to_vuln_type(finding)
                target_class = _extract_target_class(finding)
                template_code = generator.generate_poc_hook(
                    vuln_type=vuln_type,
                    target_class=target_class,
                    target_method=finding.get("title", ""),
                    extras={
                        "component_name": target_class,
                        "authority": finding.get("target", {}).get("component", ""),
                    },
                )
                if template_code and len(template_code) > 50:
                    poc_code = template_code
                    poc_source = "frida_template"
            except Exception as e:
                logger.debug("FridaPoCGenerator template failed: %s", e)

    # Step 2: LLM生成 (无模板时) 或 LLM精炼 (有模板时)
    if not poc_code:
        poc_prompt = _build_poc_prompt(finding, strategy)
        poc_code = await _llm_generate_poc(poc_prompt, strategy)
        poc_source = "llm_generated"
    elif poc_source == "frida_template":
        # 有模板时, 可选LLM精炼 (仅首次尝试)
        if state.get("attempt", 0) == 0:
            refine_prompt = (
                f"Refine this Frida PoC script for verifying {finding.get('title', '')}. "
                f"CWE: {finding.get('cwe_id', '')}. "
                f"Keep the anti-detection preamble intact. "
                f"Only adjust hook targets and parameters. "
                f"Return the complete script:\n\n{poc_code[:2000]}"
            )
            refined = await _llm_generate_poc(refine_prompt, strategy)
            if refined and len(refined) > len(poc_code) * 0.5:
                poc_code = refined
                poc_source = "template_llm_refined"

    evidence = state.get("evidence", []) + [
        f"generate_poc: strategy={strategy}, source={poc_source}, "
        f"poc_length={len(poc_code)}, attempt={state.get('attempt', 0) + 1}"
    ]

    return {
        "verification_status": "executing",
        "poc_code": poc_code,
        "evidence": evidence,
    }


async def execute_node(state: VerificationState) -> dict:
    """节点4: 执行 — 在沙箱中执行PoC"""
    if _check_timeout(state):
        return {
            "verification_status": "analyzing",
            "verdict": Verdict.INCONCLUSIVE.value,
            "evidence": state.get("evidence", []) + ["execute: TIMEOUT"],
        }

    strategy = state.get("strategy", "static_consensus")
    poc_code = state.get("poc_code", "")

    # 静态共识: 调用verify_findings_consensus + predict_exploitability
    if strategy == VerificationStrategy.STATIC_CONSENSUS.value:
        result = await _run_consensus_verification(state["finding"])
        return {
            "verification_status": "analyzing",
            "execution_result": result,
            "evidence": state.get("evidence", [])
            + [
                f"execute[consensus]: agreed={result.get('agreed', 0)}, "
                f"exploitability={result.get('exploitability_score', 0)}"
            ],
        }

    # PoC执行: 沙箱隔离
    if poc_code:
        result = await _sandbox_execute_poc(poc_code, timeout_s=30, strategy=strategy)
        return {
            "verification_status": "analyzing",
            "execution_result": result,
            "evidence": state.get("evidence", [])
            + [
                f"execute[sandbox]: success={result.get('success')}, "
                f"exit_code={result.get('exit_code')}, "
                f"duration_ms={result.get('duration_ms', 0)}"
            ],
        }

    # 无PoC → 标记为inconclusive
    return {
        "verification_status": "analyzing",
        "execution_result": {"success": False, "error": "no_poc_code"},
        "evidence": state.get("evidence", []) + ["execute: no PoC code"],
    }


async def analyze_node(state: VerificationState) -> dict:
    """节点5: 分析 — 综合判定"""
    strategy = state.get("strategy", "static_consensus")
    exec_result = state.get("execution_result", {})
    attempt = state.get("attempt", 0)
    max_attempts = state.get("max_attempts", 2)

    evidence = list(state.get("evidence", []))

    # 共识验证结果
    if strategy == VerificationStrategy.STATIC_CONSENSUS.value:
        agreed = exec_result.get("agreed", 0)
        exploit_score = exec_result.get("exploitability_score", 0)
        if agreed >= 2 or exploit_score >= 0.8:
            verdict = Verdict.CONFIRMED
            conf = min(0.7 + exploit_score * 0.3, 1.0)
        elif agreed == 0 and exploit_score < 0.3:
            verdict = Verdict.FALSE_POSITIVE
            conf = 0.8
        else:
            verdict = Verdict.INCONCLUSIVE
            conf = 0.4
        evidence.append(
            f"analyze[consensus]: agreed={agreed}, exploit={exploit_score}, verdict={verdict.value}"
        )
        return {
            "verdict": verdict.value,
            "confidence": conf,
            "verification_status": verdict.value,
            "evidence": evidence,
        }

    # PoC执行结果分析
    if exec_result.get("success"):
        # PoC成功执行(含crash) → 确认漏洞
        verdict = Verdict.CONFIRMED
        conf = 0.95
        if exec_result.get("memory_corruption"):
            conf = 0.98
        if exec_result.get("crash_type"):
            evidence.append(f"analyze[crash]: type={exec_result['crash_type']}")
        evidence.append(f"analyze[poc_success]: verdict=confirmed, confidence={conf}")
    elif exec_result.get("benign"):
        # PoC执行完成但未触发漏洞 → 基于原始confidence判定(不重试,已执行成功)
        orig_conf = state["finding"].get("confidence", 0.0)
        if orig_conf >= 0.8:
            verdict = Verdict.INCONCLUSIVE
            conf = 0.5
        else:
            verdict = Verdict.FALSE_POSITIVE
            conf = 0.65
        evidence.append(
            f"analyze[benign]: poc_executed_ok but no exploit triggered, "
            f"orig_confidence={orig_conf}, verdict={verdict.value}"
        )
    elif attempt < max_attempts:
        # 还可以重试
        evidence.append(
            f"analyze[retry]: attempt={attempt + 1}/{max_attempts}, "
            f"error={exec_result.get('error', '')[:200]}"
        )
        return {
            "attempt": attempt + 1,
            "verification_status": "generating",  # 回到generate重试
            "evidence": evidence,
            "verdict": "",  # 清空verdict触发retry路由
        }
    else:
        # 重试耗尽 → 基于原始confidence判定
        orig_conf = state["finding"].get("confidence", 0.0)
        if orig_conf >= 0.7:
            verdict = Verdict.INCONCLUSIVE
            conf = 0.5
        else:
            verdict = Verdict.FALSE_POSITIVE
            conf = 0.6
        evidence.append(f"analyze[exhausted]: orig_confidence={orig_conf}, verdict={verdict.value}")

    return {
        "verdict": verdict.value,
        "confidence": conf,
        "verification_status": verdict.value,
        "evidence": evidence,
    }


# ============================================================
# 路由函数
# ============================================================


def _should_retry(state: VerificationState) -> str:
    """分析后路由: 重试还是结束"""
    verdict = state.get("verdict", "")
    if not verdict and state.get("attempt", 0) < state.get("max_attempts", 2):
        return "generate_poc"  # 重试
    return END


def _should_skip(state: VerificationState) -> str:
    """策略化后路由: 跳过还是生成PoC"""
    if state.get("strategy") == VerificationStrategy.SKIP.value:
        return END
    return "generate_poc"


# ============================================================
# 图构建
# ============================================================


def build_verification_graph() -> StateGraph:
    """构建MOAT验证闭环StateGraph

    节点流: triage → strategize → generate_poc → execute → analyze
    重试边: analyze → generate_poc (失败重试, max 2次)
    终止: analyze → END (confirmed/false_positive/inconclusive)
    """
    graph = StateGraph(VerificationState)

    # 添加节点
    graph.add_node("triage", triage_node)
    graph.add_node("strategize", strategize_node)
    graph.add_node("generate_poc", generate_poc_node)
    graph.add_node("execute", execute_node)
    graph.add_node("analyze", analyze_node)

    # 边
    graph.add_edge(START, "triage")
    graph.add_edge("triage", "strategize")

    # strategize条件边: SKIP直接结束, 否则生成PoC
    graph.add_conditional_edges(
        "strategize",
        _should_skip,
        {"generate_poc": "generate_poc", END: END},
    )

    graph.add_edge("generate_poc", "execute")
    graph.add_edge("execute", "analyze")

    # analyze条件边: 重试或结束
    graph.add_conditional_edges(
        "analyze",
        _should_retry,
        {"generate_poc": "generate_poc", END: END},
    )

    return graph


# ============================================================
# 辅助函数
# ============================================================

# ============================================================
# Phase 17: Finding → FridaPoCGenerator 参数映射
# ============================================================

_CWE_VULN_MAP = {
    "CWE-926": "intent_injection",
    "CWE-927": "broadcast_injection",
    "CWE-925": "intent_injection",
    "CWE-939": "deeplink_abuse",
    "CWE-749": "exported_activity",
    "CWE-200": "sensitive_data_exposure",
    "CWE-532": "sensitive_data_exposure",
    "CWE-312": "sensitive_data_exposure",
    "CWE-327": "cryptographic_failure",
    "CWE-328": "cryptographic_failure",
    "CWE-330": "cryptographic_failure",
    "CWE-295": "ssl_pinning",
    "CWE-319": "ssl_pinning",
    "CWE-287": "authentication_bypass",
    "CWE-306": "authentication_bypass",
    "CWE-862": "broken_access_control",
    "CWE-863": "broken_access_control",
    "CWE-79": "webview_uxss",
    "CWE-94": "webview_rce",
    "CWE-89": "sql_injection",
    "CWE-250": "root_detection",
}


def _cwe_to_vuln_type(finding: Dict[str, Any]) -> str:
    """从UnifiedFinding提取漏洞类型, 映射到FridaPoCGenerator的vuln_type"""
    cwe = finding.get("cwe_id", "") or ""
    # 直接CWE映射
    if cwe in _CWE_VULN_MAP:
        return _CWE_VULN_MAP[cwe]
    # title关键词匹配
    title = (finding.get("title", "") or "").lower()
    for keyword, vtype in [
        ("intent", "intent_injection"),
        ("broadcast", "broadcast_injection"),
        ("deeplink", "deeplink_abuse"),
        ("crypto", "cryptographic_failure"),
        ("ssl", "ssl_pinning"),
        ("tls", "ssl_pinning"),
        ("auth", "authentication_bypass"),
        ("webview", "webview_uxss"),
        ("provider", "content_provider_leak"),
        ("pending", "pending_intent_mutable"),
        ("root", "root_detection"),
    ]:
        if keyword in title:
            return vtype
    return "sensitive_data_exposure"  # 安全默认


def _extract_target_class(finding: Dict[str, Any]) -> str:
    """从Finding中提取目标Java类名"""
    target = finding.get("target", {})
    if isinstance(target, dict):
        comp = target.get("component", "")
        if comp and "." in comp:
            return comp
        path = target.get("path", "")
        # 从smali/java路径提取类名
        if "/" in path and path.endswith((".smali", ".java", ".kt")):
            parts = (
                path.replace("/", ".").replace(".smali", "").replace(".java", "").replace(".kt", "")
            )
            # 去掉前缀
            for prefix in ("smali.", "sources."):
                if parts.startswith(prefix):
                    parts = parts[len(prefix) :]
            return parts
    return ""


def _build_poc_prompt(finding: Dict[str, Any], strategy: str) -> str:
    """构建PoC生成prompt"""
    title = finding.get("title", "Unknown")
    desc = finding.get("description", "")[:500]
    cwe = finding.get("cwe_id", "")
    target = finding.get("target", {})
    path = target.get("path", "") if isinstance(target, dict) else ""

    templates = {
        VerificationStrategy.ANDROID_EXPLOIT.value: (
            f"Generate an ADB/Frida PoC script to verify this Android vulnerability:\n"
            f"Title: {title}\nCWE: {cwe}\nDescription: {desc}\nTarget: {path}\n"
            f"Requirements: executable via adb shell or frida, output clear success/fail indicator."
        ),
        VerificationStrategy.SSL_POC.value: (
            f"Generate a Python script to verify this SSL/TLS vulnerability:\n"
            f"Title: {title}\nCWE: {cwe}\nDescription: {desc}\n"
            f"Requirements: use ssl/socket modules, output certificate validation results."
        ),
        VerificationStrategy.FRIDA_HOOK.value: (
            f"Generate a Frida JavaScript hook to verify this vulnerability:\n"
            f"Title: {title}\nCWE: {cwe}\nDescription: {desc}\nTarget: {path}\n"
            f"Requirements: hook relevant API, log evidence of vulnerability."
        ),
    }
    return templates.get(strategy, f"Verify vulnerability: {title} ({cwe})")


async def _llm_generate_poc(prompt: str, strategy: str) -> str:
    """调用LLM生成PoC代码 — 使用AI Gateway (OpenAI-compatible)"""
    try:
        import httpx as _httpx
        from langchain_openai import ChatOpenAI

        # 复用graph.py的_PROVIDER_CONFIGS模式
        _base_url = "http://127.0.0.1:8767/v1"
        _model = "deepseek-v3.2"  # 安全分析优先深度推理模型
        _api_key = "sk-sentinel-local"

        # exploit_generation是安全敏感内容, 尝试本地路由
        try:
            from src.infrastructure.ai_clients.core.security_model_router import SecurityModelRouter

            router = SecurityModelRouter()
            decision = router.route_task("exploit_generation")
            if decision and hasattr(decision, "model") and decision.model:
                _model = decision.model
                logger.debug("MOAT PoC: routed to %s", _model)
        except Exception:
            pass  # 路由失败使用默认模型

        _http_client = _httpx.AsyncClient(
            timeout=_httpx.Timeout(45.0, connect=10.0),
            limits=_httpx.Limits(max_keepalive_connections=0, max_connections=5),
        )

        llm = ChatOpenAI(
            base_url=_base_url,
            model=_model,
            api_key=_api_key,
            temperature=0.2,
            max_tokens=2048,
            request_timeout=45,
            http_async_client=_http_client,
        )

        result = await asyncio.wait_for(
            llm.ainvoke(prompt),
            timeout=50.0,
        )
        return result.content if hasattr(result, "content") else str(result)
    except TimeoutError:
        logger.warning("LLM PoC generation timed out")
        return ""
    except Exception as e:
        logger.warning("LLM PoC generation failed: %s", e)
        return ""


async def _sandbox_execute_poc(
    code: str, timeout_s: int = 30, strategy: str = ""
) -> Dict[str, Any]:
    """沙箱执行PoC — Phase 17: SandboxExecutor唯一路径 (fail-closed)

    数据流: str code → PoCScript → SandboxExecutor.execute_poc → SandboxResult → dict
    安全: SandboxExecutor不可用/失败时 fail-closed 返回错误, 禁止无沙箱执行 LLM 生成代码
    (W1-B5: 原始 subprocess 降级路径已删除 — 无沙箱直 exec LLM 代码属注入风险)
    """
    if not code or len(code) < 10:
        return {"success": False, "error": "empty_poc", "exit_code": -1}

    start = time.time()

    # Phase 17: SandboxExecutor 唯一路径 (fail-closed, 无降级)
    _ensure_sandbox_imports()
    if _SandboxExecutor is None or _PoCScript is None:
        return {
            "success": False,
            "error": "sandbox_unavailable",
            "exit_code": -1,
            "duration_ms": int((time.time() - start) * 1000),
            "backend": "none",
        }

    try:
        # 检测PoC语言类型
        poc_language = _detect_poc_language(code, strategy)

        # 构建PoCScript
        poc = _PoCScript(
            code=code,
            language=poc_language,
            description=f"MOAT verification PoC (strategy={strategy})",
        )

        # Frida脚本预处理: 写入临时文件, 包装为shell命令
        if poc_language == "frida":
            poc = _prepare_frida_poc(poc)

        executor = _SandboxExecutor()
        result = await asyncio.wait_for(
            executor.execute_poc(poc),
            timeout=timeout_s + 5,
        )

        duration_ms = int((time.time() - start) * 1000)
        return {
            "success": result.status.value in ("success", "crash"),
            "benign": result.status.value == "benign",
            "exit_code": (
                result.exit_code
                if hasattr(result, "exit_code")
                else (0 if result.status.value in ("success", "benign") else 1)
            ),
            "stdout": (result.stdout[:2000] if hasattr(result, "stdout") and result.stdout else ""),
            "stderr": (result.stderr[:2000] if hasattr(result, "stderr") and result.stderr else ""),
            "duration_ms": duration_ms,
            "backend": result.backend_used.value if hasattr(result, "backend_used") else "sandbox",
            "crash_type": (
                result.crash_type.value
                if hasattr(result, "crash_type") and result.crash_type
                else None
            ),
            "memory_corruption": (
                bool(result.memory_corruption) if hasattr(result, "memory_corruption") else False
            ),
        }
    except TimeoutError:
        return {
            "success": False,
            "error": "timeout",
            "exit_code": -1,
            "duration_ms": int((time.time() - start) * 1000),
        }
    except Exception as e:
        # fail-closed: SandboxExecutor 失败 → 错误结果, 不降级到无沙箱执行
        logger.warning("SandboxExecutor failed (fail-closed, no fallback): %s", e)
        return {
            "success": False,
            "error": "sandbox_execution_failed",
            "exit_code": -1,
            "stderr": str(e)[:500],
            "duration_ms": int((time.time() - start) * 1000),
            "backend": "sandbox",
        }


def _detect_poc_language(code: str, strategy: str) -> str:
    """从PoC代码和策略推断语言类型"""
    if strategy in (
        VerificationStrategy.FRIDA_HOOK.value,
        VerificationStrategy.ANDROID_EXPLOIT.value,
    ):
        # Frida JS特征检测
        if any(kw in code for kw in ("Java.perform", "Interceptor.", "Module.", "NativeFunction")):
            return "frida"
    if code.strip().startswith("#!/"):
        return "shell"
    if any(kw in code for kw in ("import ", "def ", "print(", "from ")):
        return "python"
    return "python"


def _prepare_frida_poc(poc: Any) -> PoCScript:
    """将Frida JS PoC包装为shell可执行格式

    写入临时JS文件, 生成frida CLI命令作为shell脚本
    """
    # 写入临时JS文件
    js_fd, js_path = tempfile.mkstemp(suffix=".js", prefix="moat_poc_")
    try:
        os.write(js_fd, poc.code.encode("utf-8"))
    finally:
        os.close(js_fd)

    # 构建shell包装: 先尝试frida, 回落到node
    shell_code = (
        f"#!/bin/bash\n"
        f"if command -v frida &>/dev/null; then\n"
        f"  frida -U -l {js_path} --no-pause -q 2>&1 || true\n"
        f"elif command -v node &>/dev/null; then\n"
        f"  node {js_path} 2>&1 || true\n"
        f"else\n"
        f'  echo "[MOAT] No frida/node available"\n'
        f"  exit 1\n"
        f"fi\n"
        f"rm -f {js_path}\n"
    )

    return _PoCScript(
        code=shell_code,
        language="shell",
        target_binary=poc.target_binary,
        description=f"Frida PoC wrapper → {js_path}",
    )


async def _run_consensus_verification(finding: Dict[str, Any]) -> Dict[str, Any]:
    """静态共识验证 — 多源分析结果投票"""
    agreed = 0
    total = 0
    exploitability_score = finding.get("confidence", 0.0)

    # 尝试调用predict_exploitability
    try:
        from .tools_ai_code_intelligence import predict_exploitability

        result = await asyncio.to_thread(
            predict_exploitability,
            findings=json.dumps([finding]),
        )
        if isinstance(result, dict):
            exploitability_score = result.get("average_score", exploitability_score)
            # 如果有高可利用性预测 → 算一票
            if exploitability_score >= 0.7:
                agreed += 1
            total += 1
    except Exception as e:
        logger.debug("predict_exploitability failed: %s", e)

    # 尝试调用verify_findings_consensus
    try:
        from .tools_crypto_verify import verify_findings_consensus

        # 需要apk_path，从finding中获取
        apk_path = finding.get("target", {}).get("path", "")
        if apk_path:
            result = await asyncio.to_thread(
                verify_findings_consensus,
                apk_path=apk_path,
            )
            if isinstance(result, dict):
                consensus_agreed = result.get("agreed_count", 0)
                if consensus_agreed >= 2:
                    agreed += 1
                total += 1
    except Exception as e:
        logger.debug("verify_findings_consensus failed: %s", e)

    # severity本身作为一票(CRITICAL/HIGH)
    sev = finding.get("severity", "INFO")
    if sev in ("CRITICAL", "HIGH"):
        agreed += 1
    total += 1

    return {
        "agreed": agreed,
        "total": total,
        "exploitability_score": exploitability_score,
    }


# ============================================================
# 公共API
# ============================================================


def create_initial_verification_state(
    finding_dict: Dict[str, Any],
    task_id: str = "",
    timeout_s: float = 120.0,
) -> VerificationState:
    """创建初始验证状态"""
    return {
        "finding_id": finding_dict.get("id", ""),
        "finding": finding_dict,
        "task_id": task_id,
        "verification_status": "unverified",
        "strategy": "",
        "selected_tools": [],
        "attempt": 0,
        "max_attempts": 2,
        "timeout_at": time.time() + timeout_s,
        "poc_code": "",
        "execution_result": {},
        "evidence": [],
        "verdict": "",
        "confidence": 0.0,
        "error": "",
    }


async def verify_finding(
    finding_dict: Dict[str, Any],
    task_id: str = "",
    timeout_s: float = 120.0,
) -> Dict[str, Any]:
    """验证单个Finding

    Args:
        finding_dict: UnifiedFinding.to_dict()的结果
        task_id: 关联的分析任务ID
        timeout_s: 超时秒数

    Returns:
        验证结果dict，包含verdict/confidence/evidence
    """
    try:
        graph = build_verification_graph()
        compiled = graph.compile()
        initial_state = create_initial_verification_state(finding_dict, task_id, timeout_s)

        result = await asyncio.wait_for(
            compiled.ainvoke(initial_state),
            timeout=timeout_s + 10,
        )
        return {
            "finding_id": result.get("finding_id", ""),
            "verdict": result.get("verdict") or Verdict.INCONCLUSIVE.value,
            "confidence": result.get("confidence", 0.0),
            "verification_status": result.get("verification_status", ""),
            "strategy": result.get("strategy", ""),
            "evidence": result.get("evidence", []),
            "poc_code": result.get("poc_code", ""),
            "selected_tools": result.get("selected_tools", []),
        }
    except TimeoutError:
        return {
            "finding_id": finding_dict.get("id", ""),
            "verdict": Verdict.INCONCLUSIVE.value,
            "confidence": 0.0,
            "verification_status": "timeout",
            "evidence": [f"verify_finding: global timeout ({timeout_s}s)"],
        }
    except Exception as e:
        logger.error("verify_finding failed: %s", e)
        return {
            "finding_id": finding_dict.get("id", ""),
            "verdict": Verdict.INCONCLUSIVE.value,
            "confidence": 0.0,
            "verification_status": "error",
            "error": str(e),
            "evidence": [f"verify_finding: error: {e}"],
        }


async def verify_findings_batch(
    findings: List[Dict[str, Any]],
    task_id: str = "",
    max_concurrent: int = 5,
    timeout_s: float = 120.0,
) -> List[Dict[str, Any]]:
    """批量验证Findings (Semaphore并发控制)

    Args:
        findings: UnifiedFinding.to_dict()列表
        task_id: 关联的分析任务ID
        max_concurrent: 最大并发数 (防止API限流)
        timeout_s: 每个finding的超时秒数

    Returns:
        验证结果列表
    """
    semaphore = asyncio.Semaphore(max_concurrent)

    async def _verify_with_semaphore(f: Dict[str, Any]) -> Dict[str, Any]:
        async with semaphore:
            return await verify_finding(f, task_id, timeout_s)

    tasks = [_verify_with_semaphore(f) for f in findings]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    verified = []
    for i, result in enumerate(results):
        if isinstance(result, Exception):
            verified.append(
                {
                    "finding_id": findings[i].get("id", ""),
                    "verdict": Verdict.INCONCLUSIVE.value,
                    "confidence": 0.0,
                    "error": str(result),
                }
            )
        else:
            verified.append(result)

    return verified
