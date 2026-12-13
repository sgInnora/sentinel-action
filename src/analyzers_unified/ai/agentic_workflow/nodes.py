"""
Agentic Workflow Nodes
======================
Planner, Agent, Reflector 三个核心节点的实现。

iter6 CONVERGED方案:
- Planner: 生成初始 system+human messages (不再调用engine.decompose)
- Agent: 通过 llm_with_tools.invoke(messages) 驱动ReAct循环
- Reflector: 迭代控制 + 最终答案检测 + token估算
"""

import asyncio
import json
import logging
import os
from typing import Any, Dict, List, Optional

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage

from .analysis_state import AnalysisState
from .judge_prompts import JUDGE_SYSTEM_PROMPT, build_judge_prompt
from .strategy_prompts import get_all_strategy_names, get_strategy_prompt, get_system_prompt_base


# Lazy import — guardrails is an infra dependency; avoid hard import at module load
# so the agentic workflow can start even if guardrails' optional deps are absent.
_input_sanitizer_cls = None


def _get_input_sanitizer() -> Any:
    """Return an InputSanitizer instance (lazy, singleton-per-process)."""
    global _input_sanitizer_cls
    if _input_sanitizer_cls is None:
        try:
            from src.infrastructure.ai_clients.guardrails.input_sanitizer import InputSanitizer

            _input_sanitizer_cls = InputSanitizer
        except ImportError:
            logger.warning("InputSanitizer not available; agentic guardrail disabled")
    return _input_sanitizer_cls() if _input_sanitizer_cls is not None else None


logger = logging.getLogger(__name__)

# FULL_PENTEST 全量 mandatory 工具缓存 (延迟初始化, 模块级)
_full_pentest_mandatory: Optional[set] = None
_full_pentest_by_format: Dict[str, set] = {}  # format-filtered cache

# ── Tool Execution State Machine (Fix 9) ──────────────────────────────
# 追踪每个工具的执行状态和重试次数，防止超时工具无限重试
# States: pending → executing → success | partial | error
# Retry: partial/error → retry_1 → retry_2 → permanently_failed
MAX_TOOL_RETRIES = 2  # 最多重试2次(含首次共3次)


def _build_findings_digest(state: dict) -> str:
    """KD-8: 从ArtifactRegistry和state构建findings摘要，补偿pruning丢失的信息。

    返回一段简洁的文本，注入到messages头部，让LLM即使在pruning后也能看到：
    1. 已调用哪些工具（及结果状态）
    2. 已发现的findings数量和严重性分布
    3. MASVS覆盖缺口（引导LLM优先调用缺失维度的工具）
    """
    try:
        from .tool_output import ArtifactRegistry
    except ImportError:
        return ""

    registered = ArtifactRegistry.find_all()
    if not registered:
        return ""

    # 1. 收集已注册的工具列表
    tool_names = sorted(registered.keys())

    # 2. 从ArtifactRegistry中提取findings统计
    sev_dist: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    total_findings = 0
    finding_keys = {"findings", "vulnerabilities", "issues", "security_findings", "security_issues"}

    for name in tool_names:
        data = ArtifactRegistry.find(name)
        if not isinstance(data, dict):
            continue
        for fk in finding_keys:
            items = data.get(fk)
            if not isinstance(items, list):
                continue
            for item in items:
                if isinstance(item, dict):
                    total_findings += 1
                    sev = str(item.get("severity", "info")).lower()
                    if sev in sev_dist:
                        sev_dist[sev] += 1
                    else:
                        sev_dist["info"] += 1

    # 3. 计算MASVS覆盖
    _masvs_tools = {
        "STORAGE": {"scan_hardcoded_secrets", "detect_data_leakage", "trace_sensitive_dataflow"},
        "CRYPTO": {"analyze_encryption", "crypto_protocol_hunter", "hook_crypto_runtime"},
        "AUTH": {"analyze_manifest", "test_known_credentials", "analyze_ipc_attack_surface"},
        "NETWORK": {"verify_cert_pinning", "intercept_mitm", "detect_app_protocol"},
        "PLATFORM": {"audit_webview_security", "analyze_manifest", "detect_privacy_violations"},
        "CODE": {"detect_packer", "scan_third_party_cve", "detect_evasion_techniques"},
        "RESILIENCE": {"detect_packer", "enumerate_protections", "detect_evasion_techniques"},
    }
    tool_set = set(tool_names)
    covered = []
    uncovered = []
    for cat, expected_tools in _masvs_tools.items():
        if tool_set & expected_tools:
            covered.append(cat)
        else:
            uncovered.append(cat)

    # 4. 合并持久化的工具状态（pruning后消息中可能已丢失）
    _meta_dict = state.get("metadata", {})
    _persisted_all = set(_meta_dict.get("_all_called_tools", []))
    _persisted_successful = set(_meta_dict.get("_successful_tools", []))
    _persisted_pf = set(_meta_dict.get("_permanently_failed_tools", []))
    _retry_counts = dict(_meta_dict.get("_tool_retry_count", {}))
    all_done_tools = sorted(set(tool_names) | _persisted_all | _persisted_successful)

    # 5. 构建简洁摘要 — M2 R10: 合并coverage行和snapshot,减少冗余
    _forced_strat = _meta_dict.get("forced_strategy", "")
    _file_fmt = _meta_dict.get("file_format", "all")
    _coverage_line = ""
    if _forced_strat == "FULL_PENTEST":
        _fmt_key = _file_fmt or "all"
        _mandatory = _full_pentest_by_format.get(_fmt_key, set())
        if _mandatory:
            _cov_succ = len(_persisted_successful & _mandatory)
            _cov_total = len(_mandatory)
            _cov_pct = _cov_succ / max(_cov_total, 1)
            _cov_emoji = "🟢" if _cov_pct >= 0.90 else "🟡" if _cov_pct >= 0.75 else "🔴"
            _coverage_line = (
                f" | {_cov_emoji} Coverage: {_cov_succ}/{_cov_total} ({_cov_pct:.0%}) 目标90%"
            )
    lines = [
        f"[分析进展摘要] 已执行{len(all_done_tools)}个工具, "
        f"发现{total_findings}个安全问题{_coverage_line}",
    ]
    sev_parts = []
    for s in ("critical", "high", "medium", "low"):
        if sev_dist[s] > 0:
            sev_parts.append(f"{s}={sev_dist[s]}")
    if sev_parts:
        lines.append(f"严重性分布: {', '.join(sev_parts)}")
    if uncovered:
        lines.append(f"MASVS未覆盖: {', '.join(uncovered)} — 优先调用这些维度的工具")
    if covered:
        lines.append(f"MASVS已覆盖: {', '.join(covered)}")

    # 6. Execution Ledger — 工具执行状态账本（独立于messages，不受pruning影响）
    # 格式极简控制token：每条~15 tokens，总计200-800 tokens
    if all_done_tools:
        ledger_lines = ["[Tool Execution Ledger] DO NOT retry SUCCESS or PERMANENT_FAILED tools."]
        _success_list = []
        _partial_list = []
        _pf_list = []
        for t in all_done_tools:
            if t in _persisted_pf:
                _pf_list.append(t)
            elif t in _persisted_successful or t in tool_set:
                _success_list.append(t)
            else:
                # 在 _all_called 但不在 _successful → partial/timeout
                _rc = _retry_counts.get(t, 0)
                _partial_list.append(f"{t}(retry={_rc}/{MAX_TOOL_RETRIES})")
        if _success_list:
            ledger_lines.append(f"SUCCESS({len(_success_list)}): {', '.join(_success_list[:50])}")
        if _partial_list:
            ledger_lines.append(
                f"PARTIAL/TIMEOUT({len(_partial_list)}): {', '.join(_partial_list[:20])}"
            )
        if _pf_list:
            ledger_lines.append(
                f"PERMANENT_FAILED({len(_pf_list)}): {', '.join(_pf_list)} "
                f"— exceeded {MAX_TOOL_RETRIES} retries, DO NOT call again"
            )
        lines.append("\n" + "\n".join(ledger_lines))

    # 7. 禁止重复调用指令
    _no_retry_set = _persisted_successful | _persisted_pf | tool_set
    if _no_retry_set:
        lines.append(
            f"\n⛔ 以下{len(_no_retry_set)}个工具调用会被系统自动拦截返回缓存，"
            f"请勿重复调用。只调用未出现在上方Ledger中的工具。"
        )

    return "\n".join(lines)


# =============================================================================
# 自适应 System Prompt 模板 (iter9: Triage驱动策略路由)
# iter52 R2-04: 策略prompt已提取到 strategy_prompts.py + YAML覆盖支持
# _SYSTEM_PROMPT_BASE 和 _STRATEGY_PROMPTS 保留为向后兼容别名
# =============================================================================
# 向后兼容别名 — 实际内容在 strategy_prompts.py
from .node_utils import (  # 2026-05-22 (吸自 WSL Ron): 补全 nodes.py 用到但漏导入的 node_utils 模块级常量; 根治 NameError 链: _PRUNE_THRESHOLD/_FORMAT_EXCLUSIONS 等先用即 NameError
    _CTX_TIERS,
    _DEFAULT_TOKEN_LIMIT,
    _DEVICE_REQUIRED_TOOLS,
    _FORMAT_EXCLUSIONS,
    _KEEP_RECENT,
    _MID_TRUNC_LEN,
    _PAYLOAD_SIZE_LIMIT,
    _PRUNE_THRESHOLD,
    _TAIL_TRUNC_LEN,
    _compress_messages_for_budget,
    _estimate_tokens,
    _extract_called_tools,
    _extract_last_agent_output,
    _extract_successful_tools,
    _get_permanently_failed,
    _get_tool_retries,
    _prune_messages_for_context,
    _static_judge_evaluate,
    _update_tool_retries,
)
from .strategy_prompts import _STRATEGY_PROMPTS, _SYSTEM_PROMPT_BASE  # noqa: F811


# 组合完整system prompt
def _build_system_prompt(
    tool_descriptions: str,
    analysis_type: str,
    strategy: str = "STANDARD_STATIC",
    profile_summary: str = "",
) -> str:
    """根据策略构建完整的system prompt。

    iter52 R2-04: 策略prompt从strategy_prompts模块加载(支持YAML覆盖)。
    """
    base = get_system_prompt_base().format(
        tool_descriptions=tool_descriptions,
        analysis_type=analysis_type,
    )
    strategy_ext = get_strategy_prompt(strategy)

    prompt = base + strategy_ext
    if profile_summary:
        prompt += f"\n\n目标画像摘要:\n{profile_summary}\n"
    return prompt


async def planner_node(
    state: AnalysisState,
    tools: List,
) -> Dict[str, Any]:
    """
    Planner (规划器): 自适应初始化ReAct循环。

    iter9增强:
    - 如果state中有apk_profile，根据推荐策略选择对应的system prompt
    - 不同策略注入不同的分析流程指导
    - 金融类App启用全维度深度分析(FINANCIAL_DEEP)
    - 加壳App优先脱壳(DEEP_UNPACK)
    - 高Native比例App侧重二进制审计(NATIVE_AUDIT)
    """
    task_id = state.get("task_id", "unknown")
    input_data = state.get("input_data", "")
    analysis_type = state.get("analysis_type", "security")

    # OWASP LLM01 guardrail: sanitize user-supplied input_data before it enters
    # any LLM message.  Uses InputSanitizer in warn-only mode (strict_mode=False)
    # so legitimate security analysis content (hex, assembly, CVE IDs) is not
    # blocked — only actual prompt-injection patterns are flagged/stripped.
    _sanitizer = _get_input_sanitizer()
    if _sanitizer is not None and input_data:
        _san_result = _sanitizer.sanitize(input_data)
        if not _san_result.is_safe:
            logger.warning(
                "[%s] [Planner] InputSanitizer detected threat_level=%s "
                "in input_data (%d jailbreak matches). "
                "Using sanitized input.",
                task_id,
                _san_result.threat_level,
                len(_san_result.jailbreak_matches),
            )
        elif _san_result.removed_tags:
            logger.debug(
                "[%s] [Planner] InputSanitizer stripped %d special tag(s).",
                task_id,
                len(_san_result.removed_tags),
            )
        input_data = _san_result.sanitized

    logger.info(f"[{task_id}] [Planner] 初始化自适应ReAct循环")

    # 构建工具描述列表 — CIC R4: 截断80字符(原200),节省~15K tokens
    # bind_tools已提供完整schema,system prompt只需工具名+简短描述
    tool_descriptions = []
    for t in tools:
        name = getattr(t, "name", getattr(t, "__name__", str(t)))
        desc = getattr(t, "description", "")
        if len(desc) > 80:
            desc = desc[:80] + "..."
        tool_descriptions.append(f"- {name}: {desc}")
    tool_desc_str = "\n".join(tool_descriptions)

    # 从metadata获取APK画像和策略(如果已有)
    metadata = state.get("metadata", {})
    apk_profile = metadata.get("apk_profile", {})

    # G-65: 优先使用用户强制指定的策略
    forced_strategy = metadata.get("forced_strategy")
    if forced_strategy and forced_strategy in get_all_strategy_names():
        strategy = forced_strategy
        logger.info(f"[{task_id}] [Planner] 使用用户指定策略: {strategy}")
    else:
        strategy = apk_profile.get("recommended_strategy", {}).get("strategy", "STANDARD_STATIC")

    # 构建画像摘要
    profile_summary = ""
    if apk_profile:
        pkg = apk_profile.get("manifest", {}).get("package_name", "unknown")
        size = apk_profile.get("file_size_mb", 0)
        packer = apk_profile.get("packer", {})
        obf = apk_profile.get("obfuscation", {})
        domains = apk_profile.get("domain_tags", [])
        frameworks = apk_profile.get("frameworks", [])
        native_ratio = apk_profile.get("file_stats", {}).get("native_ratio", 0)

        profile_summary = (
            f"- 包名: {pkg}\n"
            f"- 大小: {size}MB\n"
            f"- 加壳: {'是(' + packer.get('name', '') + ')' if packer.get('detected') else '否'}\n"
            f"- 混淆: {obf.get('level', 'unknown')} (score={obf.get('score', 0)})\n"
            f"- Native比例: {native_ratio:.0%}\n"
            f"- 技术栈: {', '.join(frameworks)}\n"
            f"- 领域: {', '.join(domains)}\n"
            f"- 推荐策略: {strategy}"
        )

    # 生成自适应system prompt
    system_content = _build_system_prompt(
        tool_descriptions=tool_desc_str,
        analysis_type=analysis_type,
        strategy=strategy,
        profile_summary=profile_summary,
    )

    # 注入动态分析环境状态 — 让LLM知道设备已连接
    dynamic_env = metadata.get("dynamic_env", {})
    env_notice = ""
    if dynamic_env.get("has_adb_device"):
        _dev = dynamic_env.get("device_id", "unknown")
        _frida = "已运行" if dynamic_env.get("has_frida_server") else "未运行"
        _dbg = dynamic_env.get("debugger", "无")
        env_notice = (
            f"\n\n⚡ 动态分析环境已就绪:\n"
            f"- Android设备: {_dev} (ADB已连接)\n"
            f"- Frida-server: {_frida}\n"
            f"- 调试器: {_dbg}\n"
            f"🔴 MANDATORY: 你必须在前10轮内开始调用以下动态分析工具!\n"
            f"  设备已连接,这些工具会执行真实动态分析(不是离线模式):\n"
            f"  [Frida] execute_frida_dynamic, frida_hook_execute, hook_crypto_runtime,\n"
            f"    orchestrate_frida_hooks, execute_auto_unpack, trace_dynamic_dex_loading,\n"
            f"    unpack_with_memory_dump, generate_frida_script, generate_anti_detection_bypass\n"
            f"  [设备] explore_ui_monkey, connect_device_farm, extract_runtime_data,\n"
            f"    run_full_dynamic_analysis, bypass_vm_detection, detect_tapjacking\n"
            f"  [调试] debug_with_gdb, analyze_runtime_memory, analyze_runtime_behavior\n"
            f"  [沙箱] submit_to_sandbox, manage_emulator_snapshots, run_sandbox_analysis\n"
            f"  [安全] analyze_wallet_runtime, forensic_sqlcipher,\n"
            f"    audit_webview_remote_debugging, detect_app_cloning_risks\n"
            f"  在round 5之前完成静态分析,round 5-10开始并行调用动态工具!"
        )

    # 生成human message
    human_content = f"请分析以下APK的安全性:\n\n目标: {input_data}\n分析类型: {analysis_type}"
    if strategy != "STANDARD_STATIC":
        human_content += f"\n推荐策略: {strategy}"
    human_content += env_notice

    messages = [
        SystemMessage(content=system_content),
        HumanMessage(content=human_content),
    ]

    logger.info(
        f"[{task_id}] [Planner] 自适应初始消息: "
        f"strategy={strategy}, "
        f"system({len(system_content)}chars) + human({len(human_content)}chars), "
        f"{len(tools)}个工具可用"
    )

    return {
        "messages": messages,
        "status": "executing",
        "iteration": 0,
    }


# Agent→Tool最大连续轮次 (超过此值注入停止指令)
_MAX_TOOL_ROUNDS = int(
    os.environ.get("SENTINEL_MAX_TOOL_ROUNDS", "15")
)  # 2026-05-23 (吸 Ron): env 可覆盖
# FULL_PENTEST: 474工具/5并发=95轮最低，加密迭代+脱壳重试需要更多余量
# Dragon-BUG: 原150不够，加密混淆需要无限制迭代直到彻底解密
_MAX_TOOL_ROUNDS_PENTEST = 500
# G-187: 硬截断宽限期 — 软限制注入后LLM仍不服从,额外给N轮后强制截断
_HARD_CUTOFF_GRACE = 10
# Dragon-FIX: FULL_PENTEST覆盖率驱动的动态硬截断
# 覆盖率<75%时不触发硬截断, 改为延伸上限继续分析
# 停滞检测: 连续_STAGNATION_WINDOW轮覆盖率无增长才硬截断
_PENTEST_ABSOLUTE_HARD_LIMIT = 2000  # 绝对硬顶, 防死循环
_STAGNATION_WINDOW = 50  # 覆盖率停滞检测窗口(轮数)
_PENTEST_MIN_COVERAGE_FOR_CUTOFF = 0.75  # 低于此覆盖率不允许硬截断
# G-147: 策略自适应检查点(在此tool_round后检查是否需要切换策略)
_STRATEGY_ADAPT_CHECKPOINT = 3


def _maybe_adapt_strategy(current_strategy: str, metadata: dict) -> Optional[str]:
    """G-147: 基于初始分析结果动态调整策略。

    在tool_round=3(P1/P2工具已执行)后检查ArtifactRegistry,
    如果发现当前策略不匹配实际APK特征,建议切换。

    返回新策略名或None(不切换)。
    """
    from .tool_output import ArtifactRegistry

    # 用户强制指定的策略不自动切换
    if metadata.get("forced_strategy"):
        return None

    # 已经切换过一次则不再切换(防止振荡)
    if metadata.get("strategy_adapted"):
        return None

    signals = []

    # 信号1: 检测到商业壳 → DEEP_UNPACK
    packer = ArtifactRegistry.find("detect_packer")
    if packer and isinstance(packer, dict):
        inner = packer.get("data", packer) if isinstance(packer.get("data"), dict) else packer
        if inner.get("is_packed") or inner.get("commercial_packer"):
            signals.append(("DEEP_UNPACK", "商业壳检测", 90))

    # 信号2: 高Native比例 → NATIVE_AUDIT
    native = ArtifactRegistry.find("analyze_native_libs")
    if native and isinstance(native, dict):
        inner = native.get("data", native) if isinstance(native.get("data"), dict) else native
        so_count = inner.get("total_libs", 0)
        if so_count > 30:
            signals.append(("NATIVE_AUDIT", f"{so_count}个SO库", 80))

    # 信号3: 金融/支付特征 → FINANCIAL_DEEP
    profile = ArtifactRegistry.find("generate_apk_profile")
    if profile and isinstance(profile, dict):
        inner = profile.get("data", profile) if isinstance(profile.get("data"), dict) else profile
        domains = inner.get("domain_tags", [])
        if isinstance(domains, list) and any(
            d in ("finance", "payment", "banking", "crypto", "wallet") for d in domains
        ):
            signals.append(("FINANCIAL_DEEP", "金融领域标签", 85))

    # 信号4: 高度混淆 → DEOBFUSCATE_FIRST
    obf = ArtifactRegistry.find("classify_obfuscation_level")
    if obf and isinstance(obf, dict):
        inner = obf.get("data", obf) if isinstance(obf.get("data"), dict) else obf
        level = inner.get("obfuscation_level", "")
        if level in ("heavy", "extreme"):
            signals.append(("DEOBFUSCATE_FIRST", f"混淆级别={level}", 75))

    # G-153: 信号5: 工具健康度降级 → FAST_LINT
    # 如果benchmark_tool_performance显示多个工具超时/失败, 降级到快速扫描
    bench = ArtifactRegistry.find("benchmark_tool_performance")
    if bench and isinstance(bench, dict):
        inner = bench.get("data", bench) if isinstance(bench.get("data"), dict) else bench
        failed_tools = inner.get("failed_count", 0)
        timeout_tools = inner.get("timeout_count", 0)
        if (failed_tools + timeout_tools) >= 3:
            signals.append(("FAST_LINT", f"{failed_tools}失败+{timeout_tools}超时", 85))

    if not signals:
        return None

    # 选择最高置信度的策略
    signals.sort(key=lambda x: -x[2])
    best_strategy, reason, confidence = signals[0]

    # 只在新策略与当前不同且置信度够高时切换
    if best_strategy != current_strategy and confidence >= 75:
        logger.info(
            "G-147 策略自适应: %s → %s (原因: %s, 置信度: %d%%)",
            current_strategy,
            best_strategy,
            reason,
            confidence,
        )
        return best_strategy

    return None


def _evaluate_strategy_utility(state: dict, current_round: int) -> Dict[str, Any]:
    """G-150: 策略效用评估 — 连续反馈闭环。

    计算当前策略的效用指标: new_findings / elapsed_rounds。
    如果效用持续低迷(连续2轮无新发现),标记需要干预。

    Returns:
        dict with utility_score, new_findings_delta, recommendation
    """
    from .tool_output import ArtifactRegistry

    metadata = state.get("metadata", {})

    # G-179: 统计ArtifactRegistry中所有已注册工具的findings总数
    # (旧版硬编码8个APK Tool导致BINARY_STATIC等策略效用永远=0→过早force_report)
    total_findings = 0
    _FINDING_COUNT_KEYS = (
        "total_findings",
        "secrets_count",
        "leakage_count",
        "vulnerability_count",
        "issue_count",
        "detection_count",
    )
    # find_all()只返回摘要字符串, 需要逐个find()获取实际数据
    for tool_name in list(ArtifactRegistry.find_all().keys()):
        data = ArtifactRegistry.find(tool_name)
        if not isinstance(data, dict):
            continue
        inner = data.get("data", data) if isinstance(data.get("data"), dict) else data
        if not isinstance(inner, dict):
            continue
        # 计数型字段
        for ck in _FINDING_COUNT_KEYS:
            v = inner.get(ck, 0)
            if isinstance(v, int):
                total_findings += v
        # 列表型字段
        for lk in (
            "findings",
            "vulnerabilities",
            "issues",
            "secrets",
            "detections",
            "violations",
            "security_issues",
        ):
            v = inner.get(lk)
            if isinstance(v, list):
                total_findings += len(v)

    # 对比上次评估的findings数
    prev_findings = metadata.get("_strategy_prev_findings", 0)
    delta = total_findings - prev_findings

    # 效用 = 新增发现数 / 轮次 (避免除零)
    utility = delta / max(current_round, 1)

    # 连续低效轮次计数
    stagnant_count = metadata.get("_strategy_stagnant_rounds", 0)
    if delta == 0 and current_round > 3:
        stagnant_count += 1
    else:
        stagnant_count = 0

    recommendation = "continue"
    if stagnant_count >= 2:
        recommendation = "force_report"
        logger.warning(
            "G-150 策略效用: 连续%d轮无新发现(utility=%.2f), 建议强制进入报告阶段",
            stagnant_count,
            utility,
        )
    elif utility < 0.5 and current_round > 5:
        recommendation = "consider_switch"

    return {
        "utility_score": round(utility, 3),
        "total_findings": total_findings,
        "new_findings_delta": delta,
        "stagnant_rounds": stagnant_count,
        "recommendation": recommendation,
        "_update_metadata": {
            "_strategy_prev_findings": total_findings,
            "_strategy_stagnant_rounds": stagnant_count,
        },
    }


async def agent_node(
    state: AnalysisState,
    llm_with_tools: BaseChatModel,
) -> Dict[str, Any]:
    """
    Agent (推理器): ReAct循环核心。

    读取消息历史 → LLM推理 → 返回AI消息 (可能包含tool_calls)。
    tools_condition 会检查返回的AI消息是否有tool_calls:
    - 有 → 路由到ToolNode执行
    - 无 → 路由到Reflector质量门控

    iter17: 添加tool轮次限制,防止Agent无限调用工具不进入Reflector。
    """
    global _full_pentest_mandatory, _full_pentest_by_format

    task_id = state.get("task_id", "unknown")
    messages = list(state.get("messages", []))
    iteration = state.get("iteration", 0)
    tool_rounds = state.get("tool_rounds", 0)

    logger.info(
        f"[{task_id}] [Agent] 推理中... "
        f"iteration={iteration}, tool_rounds={tool_rounds}, messages={len(messages)}"
    )

    # G-147: 策略自适应检查点 — 在第3轮后检查是否需要切换策略
    _r_meta = state.get("metadata", {})
    if tool_rounds == _STRATEGY_ADAPT_CHECKPOINT:
        current_strategy = _r_meta.get("forced_strategy") or _r_meta.get("apk_profile", {}).get(
            "recommended_strategy", {}
        ).get("strategy", "STANDARD_STATIC")
        new_strategy = _maybe_adapt_strategy(current_strategy, _r_meta)
        if new_strategy:
            strategy_prompt = get_strategy_prompt(new_strategy)
            messages = messages + [
                HumanMessage(
                    content=(
                        f"[策略自适应] 基于已收集的分析结果,系统建议切换分析策略:\n"
                        f"  {current_strategy} → {new_strategy}\n"
                        f"请按照新策略调整后续分析重点:\n{strategy_prompt[:500]}"
                    )
                )
            ]
            _r_meta = {**_r_meta, "strategy_adapted": new_strategy}

    # G-150: 策略效用连续评估 — 每2轮检查(round 5,7,9...)
    # G-BUG-P1: FULL_PENTEST跳过效用评估，不应因"无新findings"被提前终止
    # (FULL_PENTEST很多工具只产生data不产生findings，stagnant检测会误杀)
    _forced_strat = _r_meta.get("forced_strategy", "")
    _skip_utility = _forced_strat in ("FULL_PENTEST", "MASSIVE_APP")
    if not _skip_utility and tool_rounds >= 5 and tool_rounds % 2 == 1:
        utility_eval = _evaluate_strategy_utility(state, tool_rounds)
        if utility_eval["recommendation"] == "force_report":
            messages = messages + [
                HumanMessage(
                    content=(
                        f"[策略效用评估] 连续{utility_eval['stagnant_rounds']}轮无新发现"
                        f"(utility={utility_eval['utility_score']})。"
                        f"请立即调用generate_report生成最终报告,不再继续分析。"
                    )
                )
            ]
        elif utility_eval["recommendation"] == "consider_switch":
            messages = messages + [
                HumanMessage(
                    content=(
                        f"[策略效用提醒] 当前效用偏低(utility={utility_eval['utility_score']},"
                        f" delta={utility_eval['new_findings_delta']})。"
                        f"考虑切换到更有针对性的分析维度。"
                    )
                )
            ]
        # 更新metadata中的效用追踪状态
        if utility_eval.get("_update_metadata"):
            _r_meta = {**_r_meta, **utility_eval["_update_metadata"]}

    # iter17+G-70: 达到tool轮次上限时,注入指令强制Agent生成总结
    # FULL_PENTEST策略容许更多连续调用轮次
    _forced_strat = _r_meta.get("forced_strategy", "")
    _effective_max = (
        _MAX_TOOL_ROUNDS_PENTEST
        if _forced_strat in ("FULL_PENTEST", "FINANCIAL_DEEP", "MASSIVE_APP")
        else _MAX_TOOL_ROUNDS
    )
    if tool_rounds >= _effective_max:
        # Dragon-FIX: FULL_PENTEST覆盖率不足时不注入停止指令,而是继续分析
        _sl_coverage_ok = True  # 默认可以停止
        if _forced_strat in ("FULL_PENTEST", "FINANCIAL_DEEP", "MASSIVE_APP"):
            _sl_successful = set(_r_meta.get("_successful_tools", []))
            _sl_total = (
                len(_full_pentest_by_format.get(_r_meta.get("file_format", "all"), set())) or 474
            )
            _sl_coverage = len(_sl_successful) / max(_sl_total, 1)
            if _sl_coverage < _PENTEST_MIN_COVERAGE_FOR_CUTOFF:
                _sl_coverage_ok = False
                logger.info(
                    f"[{task_id}] [Agent] 软限制跳过: coverage={_sl_coverage:.1%} "
                    f"< {_PENTEST_MIN_COVERAGE_FOR_CUTOFF:.0%}, 继续分析"
                )

        if _sl_coverage_ok:
            logger.warning(
                f"[{task_id}] [Agent] tool轮次达上限({tool_rounds}/{_effective_max}), 注入停止指令"
            )
            # 检查是否已调用 generate_report
            called_tools = _extract_called_tools(messages)
            if "generate_report" not in called_tools:
                messages = messages + [
                    HumanMessage(
                        content=(
                            "你已经执行了足够多的分析工具调用。现在请立即调用 generate_report 工具"
                            "生成最终安全报告。调用时需要传入 workspace_id 和 findings_json 参数。"
                            "generate_report 是唯一剩余必须调用的工具，调用它之后再输出你的分析总结。"
                        )
                    )
                ]
            else:
                messages = messages + [
                    HumanMessage(
                        content=(
                            "你已经执行了足够多的工具调用并且已生成报告。现在请停止调用工具，"
                            "基于所有已收集的工具结果，输出你的最终安全分析结论。"
                            "不要再调用任何工具，直接输出分析总结。"
                        )
                    )
                ]

    # G-187: 硬截断 — 覆盖率驱动的智能终止
    # Dragon-FIX: FULL_PENTEST下不再用固定轮数硬截断,改为覆盖率+停滞检测
    _hard_limit = _effective_max + _HARD_CUTOFF_GRACE
    if tool_rounds >= _hard_limit:
        _should_hard_cutoff = True  # 默认截断(非FULL_PENTEST策略)

        if _forced_strat in ("FULL_PENTEST", "FINANCIAL_DEEP", "MASSIVE_APP"):
            # 计算当前覆盖率
            _hc_successful = set(_r_meta.get("_successful_tools", []))
            _hc_total_mandatory = (
                len(_full_pentest_by_format.get(_r_meta.get("file_format", "all"), set())) or 474
            )
            _hc_coverage = len(_hc_successful) / max(_hc_total_mandatory, 1)

            # 条件1: 绝对硬顶
            if tool_rounds >= _PENTEST_ABSOLUTE_HARD_LIMIT:
                logger.error(
                    f"[{task_id}] [Agent] 绝对硬顶触发: "
                    f"tool_rounds={tool_rounds} >= {_PENTEST_ABSOLUTE_HARD_LIMIT}"
                )
            # 条件2: 覆盖率>=75%时才允许截断
            elif _hc_coverage < _PENTEST_MIN_COVERAGE_FOR_CUTOFF:
                # 停滞检测: 查看最近N轮覆盖率是否有增长
                _prev_coverage_count = _r_meta.get("_coverage_at_soft_limit", 0)
                _rounds_since_soft = tool_rounds - _effective_max
                if _prev_coverage_count == 0:
                    # 首次到达软限制,记录当前覆盖率
                    _r_meta["_coverage_at_soft_limit"] = len(_hc_successful)
                    _should_hard_cutoff = False
                elif len(_hc_successful) > _prev_coverage_count:
                    # 覆盖率仍在增长,更新记录,延伸上限
                    _r_meta["_coverage_at_soft_limit"] = len(_hc_successful)
                    _should_hard_cutoff = False
                elif _rounds_since_soft >= _STAGNATION_WINDOW:
                    # 覆盖率停滞超过窗口,允许截断
                    logger.warning(
                        f"[{task_id}] [Agent] 覆盖率停滞截断: "
                        f"coverage={_hc_coverage:.1%} ({len(_hc_successful)}/{_hc_total_mandatory}), "
                        f"停滞{_rounds_since_soft}轮(窗口={_STAGNATION_WINDOW})"
                    )
                else:
                    _should_hard_cutoff = False

                if not _should_hard_cutoff:
                    logger.info(
                        f"[{task_id}] [Agent] 硬截断推迟: coverage={_hc_coverage:.1%} "
                        f"({len(_hc_successful)}/{_hc_total_mandatory}) < {_PENTEST_MIN_COVERAGE_FOR_CUTOFF:.0%}, "
                        f"继续分析 (round={tool_rounds})"
                    )
            else:
                logger.info(
                    f"[{task_id}] [Agent] 覆盖率达标截断: "
                    f"coverage={_hc_coverage:.1%} >= {_PENTEST_MIN_COVERAGE_FOR_CUTOFF:.0%}"
                )

        if _should_hard_cutoff:
            from langchain_core.messages import AIMessage

            logger.error(
                f"[{task_id}] [Agent] 硬截断触发: tool_rounds={tool_rounds} >= "
                f"{_effective_max}+{_HARD_CUTOFF_GRACE}={_hard_limit}, "
                f"强制终止Agent→Tool循环"
            )
            return {
                "messages": [
                    AIMessage(
                        content=(
                            f"[系统硬截断] 连续工具调用已超过安全上限"
                            f"({tool_rounds}轮, 软限制={_effective_max}, "
                            f"硬限制={_hard_limit})。"
                            "基于已收集的全部工具结果进行最终安全评估。"
                        ),
                    )
                ],
                "tool_rounds": 0,
            }

    # ── Context Window Pruning ──────────────────────────────────────────
    # Prune old messages before LLM call to prevent context overflow.
    # Critical for FULL_PENTEST: 496 tools × multi-round = 300+ messages.
    _pre_prune_len = len(messages)
    messages = _prune_messages_for_context(messages)

    # KD-8: 注入findings digest — pruning后补偿丢失的工具结果摘要
    # 仅在pruning实际发生时注入(避免小context时的冗余)
    # P15-fix: 限制digest最大5000字符,防止pruning后digest反而撑爆context
    if _pre_prune_len > _PRUNE_THRESHOLD and tool_rounds >= 5:
        _digest = _build_findings_digest(state)
        if _digest:
            _MAX_DIGEST_CHARS = 5000
            if len(_digest) > _MAX_DIGEST_CHARS:
                _digest = _digest[:_MAX_DIGEST_CHARS] + "\n[...digest truncated]"
            messages = messages[:2] + [HumanMessage(content=_digest)] + messages[2:]

    # CIC v19-Fix: Pruner后注入已完成工具摘要 — 防止LLM重复调用
    # Pruner裁剪middle消息后LLM看不到之前调用了哪些工具,导致重复调用
    if _forced_strat == "FULL_PENTEST" and tool_rounds >= 3:
        _done_set = set(_r_meta.get("_successful_tools", []))
        _pf_set = _get_permanently_failed(_r_meta)
        if _done_set or _pf_set:
            _done_hint = (
                f"[已完成工具状态] 成功:{len(_done_set)} 永久失败:{len(_pf_set)} "
                f"总计:{len(_done_set) + len(_pf_set)}/474\n"
                f"不要调用这些已完成的工具。调用新的未覆盖工具。"
            )
            messages.append(HumanMessage(content=_done_hint))

    # Fix 7: 动态分析工具强制注入 — 设备已连接但动态工具未调用时强制提示
    # round 5起每5轮检查一次，确保动态工具尽早被调用
    _dyn_env = _r_meta.get("dynamic_env", {})
    if (
        _forced_strat == "FULL_PENTEST"
        and _dyn_env.get("has_adb_device")
        and tool_rounds >= 5
        and tool_rounds % 5 == 0
    ):
        _dyn_successful = _extract_successful_tools(messages) | set(
            _r_meta.get("_successful_tools", [])
        )
        _DYNAMIC_MUST_CALL = {
            # Frida/设备工具 — 需要ADB连接+Frida运行
            "execute_frida_dynamic",
            "frida_hook_execute",
            "hook_crypto_runtime",
            "execute_auto_unpack",
            "explore_ui_monkey",
            "trace_dynamic_dex_loading",
            "connect_device_farm",
            "unpack_with_memory_dump",
            "extract_runtime_data",
            "run_full_dynamic_analysis",
            "orchestrate_frida_hooks",
            # 调试/运行时工具 — 需要GDB/LLDB
            "debug_with_gdb",
            "analyze_runtime_memory",
            "analyze_runtime_behavior",
            # 沙箱/模拟器工具
            "submit_to_sandbox",
            "manage_emulator_snapshots",
            "run_sandbox_analysis",
            # 脚本生成 — 无需设备但属于动态分析链
            "generate_frida_script",
            "generate_anti_detection_bypass",
            # 高级动态分析
            "bypass_vm_detection",
            "detect_tapjacking",
            "analyze_wallet_runtime",
            "forensic_sqlcipher",
            "audit_webview_remote_debugging",
            "detect_app_cloning_risks",
        }
        # Fix 9: 排除permanently_failed工具 — 超过MAX_RETRIES后不再强制要求
        _dyn_pf = _get_permanently_failed(_r_meta)
        _dyn_missing = sorted(_DYNAMIC_MUST_CALL - _dyn_successful - _dyn_pf)
        if _dyn_missing:
            _dev = _dyn_env.get("device_id", "emulator-5554")
            _apk = _r_meta.get("apk_path", "")
            _ws = state.get("workspace_id", "")
            _dyn_inject = (
                f"⚠️ 强制动态分析阶段 — Android设备{_dev}已连接,Frida已运行!\n"
                f"你必须立即调用以下{len(_dyn_missing)}个动态分析工具(不是离线模式,是真实执行):\n\n"
            )
            # 每个动态工具的参数提示映射
            _TOOL_HINTS = {
                "execute_frida_dynamic": f'(apk_path="{_apk}") — 自动Frida动态分析',
                "frida_hook_execute": '(target_package=从APK提取的包名, hook_template="crypto_monitor") — Frida加密Hook',
                "hook_crypto_runtime": "(target_package=从APK提取的包名) — 加密API运行时Hook",
                "execute_auto_unpack": f'(apk_path="{_apk}") — 自动脱壳(frida-dexdump)',
                "explore_ui_monkey": "(package_name=从APK提取的包名) — Monkey UI遍历+截图",
                "run_full_dynamic_analysis": f'(apk_path="{_apk}") — 一键动态分析编排',
                "extract_runtime_data": f'(apk_path="{_apk}") — 运行时数据提取',
                "debug_with_gdb": "(binary_path=workspace中的SO文件路径) — GDB/LLDB调试",
                "generate_frida_script": f'(apk_path="{_apk}") — 生成Frida Hook脚本',
                "generate_anti_detection_bypass": f'(apk_path="{_apk}") — 反检测绕过脚本',
                "connect_device_farm": '(device_source="local_usb") — 连接设备',
                "trace_dynamic_dex_loading": f'(apk_path="{_apk}") — 追踪动态DEX加载',
                "unpack_with_memory_dump": f'(apk_path="{_apk}") — 内存Dump脱壳',
                "orchestrate_frida_hooks": f'(apk_path="{_apk}") — 编排多Hook并行执行',
                "analyze_runtime_memory": "(binary_path=workspace中的SO文件路径) — 运行时内存分析",
                "analyze_runtime_behavior": f'(target_path="{_apk}") — 运行时行为分析',
                "submit_to_sandbox": f'(sample_path="{_apk}") — 提交沙箱分析',
                "manage_emulator_snapshots": '(action="list") — 模拟器快照管理',
                "run_sandbox_analysis": f'(binary_path="{_apk}") — 沙箱隔离分析',
                "bypass_vm_detection": f'(apk_path="{_apk}") — 虚拟机检测绕过',
                "detect_tapjacking": f'(apk_path="{_apk}") — Tapjacking攻击检测',
                "analyze_wallet_runtime": f'(apk_path="{_apk}") — 钱包运行时安全',
                "forensic_sqlcipher": f'(apk_path="{_apk}") — SQLCipher取证',
                "audit_webview_remote_debugging": f'(apk_path="{_apk}") — WebView远程调试审计',
                "detect_app_cloning_risks": f'(apk_path="{_apk}") — App克隆风险检测',
            }
            for t in _dyn_missing:
                _hint = _TOOL_HINTS.get(t, "()")
                _dyn_inject += f"- {t}{_hint}\n"
            _dyn_inject += (
                f"\n设备已连接({_dev}), Frida-server PID={_dyn_env.get('frida_pid')}, "
                f"这些工具会执行真实动态分析,不是生成离线计划。立即并行调用!"
            )
            messages.append(HumanMessage(content=_dyn_inject))
            logger.info(
                f"[{task_id}] [DynForce] round={tool_rounds}, "
                f"missing_dynamic={len(_dyn_missing)}: {_dyn_missing[:5]}"
            )

    # Fix 6: Periodic coverage nudge — 每3轮注入未调用工具列表
    # M2 R1: 10轮→5轮 — v11c 73.8%时nudge频率不足
    # Task #19: 5轮→3轮 — 更频繁推送,减少LLM在中间轮次的无约束行为
    # 注入在pruning之后、LLM调用之前，所以在tail中不会被prune掉
    if _forced_strat == "FULL_PENTEST" and tool_rounds > 0 and tool_rounds % 3 == 0:
        _nudge_persisted = set(_r_meta.get("_successful_tools", []))
        _nudge_from_msgs = _extract_successful_tools(messages)
        _nudge_successful = _nudge_persisted | _nudge_from_msgs
        _nudge_format = _r_meta.get("file_format", "all")
        # 确保mandatory缓存已填充 — coverage gate可能尚未触发
        _nudge_cache_key = _nudge_format or "all"
        if _nudge_cache_key not in _full_pentest_by_format:
            try:
                from .tool_registry import get_all_tools as _nudge_get_all

                _nudge_all = _nudge_get_all()
                _nudge_names = {getattr(t, "name", str(t)) for t in _nudge_all}
                _nudge_excl = _FORMAT_EXCLUSIONS.get(_nudge_cache_key, frozenset())
                _full_pentest_by_format[_nudge_cache_key] = _nudge_names - _nudge_excl
                logger.info(
                    f"[{task_id}] [Nudge] 初始化mandatory缓存: "
                    f"{len(_full_pentest_by_format[_nudge_cache_key])} tools"
                )
            except Exception as _nudge_err:
                logger.error(f"[{task_id}] [Nudge] 工具列表加载失败: {_nudge_err}")
                _full_pentest_by_format[_nudge_cache_key] = set()
        _nudge_mandatory = _full_pentest_by_format.get(_nudge_cache_key, set())
        # Task #17: 无设备时从nudge中排除动态工具 — 不推送必然失败的工具
        if not _r_meta.get("dynamic_env", {}).get("has_adb_device", False):
            _nudge_mandatory = _nudge_mandatory - _DEVICE_REQUIRED_TOOLS
        if _nudge_mandatory:
            # Fix 9: 排除permanently_failed工具
            _nudge_pf = _get_permanently_failed(_r_meta)
            _nudge_missing = sorted(_nudge_mandatory - _nudge_successful - _nudge_pf)
            # M2 R1: 分批轮转 — 每次显示不同60个工具,避免重复推送同一批
            _batch_idx = (tool_rounds // 3) % max(1, (len(_nudge_missing) + 59) // 60)
            _batch_start = _batch_idx * 60
            _nudge_show = _nudge_missing[_batch_start : _batch_start + 60]
            # 如果当前batch为空(已覆盖),回退到第一批
            if not _nudge_show and _nudge_missing:
                _nudge_show = _nudge_missing[:60]
            if _nudge_show:
                # 动态工具优先 — 设备已连接时强制排在最前（完整27工具）
                _DYNAMIC_PRIORITY = {
                    # Frida/设备
                    "execute_frida_dynamic",
                    "frida_hook_execute",
                    "hook_crypto_runtime",
                    "execute_auto_unpack",
                    "explore_ui_monkey",
                    "trace_dynamic_dex_loading",
                    "connect_device_farm",
                    "unpack_with_memory_dump",
                    "extract_runtime_data",
                    "run_full_dynamic_analysis",
                    "orchestrate_frida_hooks",
                    # 调试/运行时
                    "debug_with_gdb",
                    "analyze_runtime_memory",
                    "analyze_runtime_behavior",
                    "trace_execution_coverage",
                    # 沙箱/模拟器
                    "submit_to_sandbox",
                    "manage_emulator_snapshots",
                    "run_sandbox_analysis",
                    "run_dynamic_analysis_engine",
                    # 脚本/绕过
                    "generate_frida_script",
                    "generate_anti_detection_bypass",
                    "bypass_vm_detection",
                    "detect_tapjacking",
                    # 高级动态
                    "analyze_wallet_runtime",
                    "forensic_sqlcipher",
                    "audit_webview_remote_debugging",
                    "detect_app_cloning_risks",
                    # 其他
                    "run_afl_fuzzing",
                    "track_hotfix_downloads",
                }
                _dyn_env = _r_meta.get("dynamic_env", {})
                _has_device = _dyn_env.get("has_adb_device", False)
                _ndyn = [t for t in _nudge_show if t in _DYNAMIC_PRIORITY]
                _nd = [
                    t for t in _nudge_show if t.startswith("detect_") and t not in _DYNAMIC_PRIORITY
                ]
                _na = [
                    t for t in _nudge_show if t.startswith("audit_") and t not in _DYNAMIC_PRIORITY
                ]
                _nz = [
                    t
                    for t in _nudge_show
                    if t.startswith("analyze_") and t not in _DYNAMIC_PRIORITY
                ]
                _ns = [
                    t for t in _nudge_show if t.startswith("scan_") and t not in _DYNAMIC_PRIORITY
                ]
                _no = [
                    t
                    for t in _nudge_show
                    if not any(t.startswith(p) for p in ("detect_", "audit_", "analyze_", "scan_"))
                    and t not in _DYNAMIC_PRIORITY
                ]
                _parts = []
                # 动态工具排在最前面,强调设备已连接
                if _ndyn:
                    _dev_note = (
                        f"(设备{_dyn_env.get('device_id', '?')}已连接)" if _has_device else "(离线)"
                    )
                    _parts.append(
                        f"⚡动态分析(MUST CALL){_dev_note}({len(_ndyn)}): {', '.join(_ndyn)}"
                    )
                if _nd:
                    _parts.append(f"detect_*({len(_nd)}): {', '.join(_nd[:20])}")
                if _na:
                    _parts.append(f"audit_*({len(_na)}): {', '.join(_na[:20])}")
                if _nz:
                    _parts.append(f"analyze_*({len(_nz)}): {', '.join(_nz[:20])}")
                if _ns:
                    _parts.append(f"scan_*({len(_ns)}): {', '.join(_ns[:20])}")
                if _no:
                    _parts.append(f"other({len(_no)}): {', '.join(_no[:20])}")
                # M2 R1: 增加批次信息,让LLM知道还有更多工具待覆盖
                _total_batches = max(1, (len(_nudge_missing) + 59) // 60)
                _nudge_text = (
                    f"[Coverage Progress] {len(_nudge_successful)}/{len(_nudge_mandatory)} "
                    f"({len(_nudge_successful) / max(len(_nudge_mandatory), 1):.0%}) "
                    f"[Batch {_batch_idx + 1}/{_total_batches}]\n"
                    f"你必须立即并行调用以下未覆盖工具(每次5-8个):\n"
                    + "\n".join(_parts)
                    + f"\n还需覆盖: {len(_nudge_missing)}个工具。不要重复调用已成功的工具。"
                    + (
                        f"\n下轮将显示第{_batch_idx + 2}批工具。"
                        if _batch_idx + 1 < _total_batches
                        else ""
                    )
                )
                messages.append(HumanMessage(content=_nudge_text))
                logger.info(
                    f"[{task_id}] [Coverage Nudge] round={tool_rounds}, "
                    f"successful={len(_nudge_successful)}/{len(_nudge_mandatory)}, "
                    f"missing={len(_nudge_missing)}"
                )

    # Phase 16: Finding-Aware Tool Recommendation (ToolRetriever per-round)
    # 每6轮从ArtifactRegistry提取HIGH/CRITICAL findings，用ToolRetriever推荐验证工具
    if (
        _forced_strat in ("FULL_PENTEST", "FINANCIAL_DEEP", "IOS_SECURITY")
        and tool_rounds > 0
        and tool_rounds % 6 == 0
    ):
        try:
            from .tool_filter import _RETRIEVER_CACHE
            from .tool_output import ArtifactRegistry as _FAR

            if _FAR and _RETRIEVER_CACHE:
                _fa_successful = set(_r_meta.get("_successful_tools", []))
                _fa_findings = []
                _finding_keys = {"findings", "vulnerabilities", "security_findings"}
                for _fa_name in sorted(_FAR.find_all().keys())[-30:]:
                    _fa_data = _FAR.find(_fa_name)
                    if not isinstance(_fa_data, dict):
                        continue
                    for _fk in _finding_keys:
                        _fa_items = _fa_data.get(_fk)
                        if isinstance(_fa_items, list):
                            for _fi in _fa_items:
                                if isinstance(_fi, dict) and _fi.get("severity", "").upper() in (
                                    "CRITICAL",
                                    "HIGH",
                                ):
                                    _fa_findings.append(_fi)
                if _fa_findings:
                    # 取最近5个HIGH/CRITICAL findings
                    _fa_recent = _fa_findings[-5:]
                    _fa_recommended = set()
                    for _fa_f in _fa_recent:
                        try:
                            _fa_docs = _RETRIEVER_CACHE.retrieve_for_finding(
                                type(
                                    "_F",
                                    (),
                                    {
                                        "title": _fa_f.get("title", ""),
                                        "cwe_id": _fa_f.get("cwe_id") or _fa_f.get("cwe", ""),
                                        "description": _fa_f.get("description", "")[:200],
                                        "mitre_technique": _fa_f.get("mitre_technique"),
                                        "target": type(
                                            "_T", (), {"path": _fa_f.get("target_path", "")}
                                        )(),
                                    },
                                )(),
                                top_k=3,
                            )
                            for _fd in _fa_docs:
                                if _fd.name not in _fa_successful:
                                    _fa_recommended.add(_fd.name)
                        except Exception:
                            pass
                    if _fa_recommended:
                        _fa_rec_list = sorted(_fa_recommended)[:10]
                        _fa_text = (
                            "[Finding-Aware Recommendation] "
                            f"基于{len(_fa_recent)}个HIGH/CRITICAL发现，"
                            "推荐以下验证/深化工具(尚未调用):\n"
                            + ", ".join(_fa_rec_list)
                            + "\n请优先调用这些工具来验证和深化已发现的漏洞。"
                        )
                        messages.append(HumanMessage(content=_fa_text))
                        logger.info(
                            f"[{task_id}] [Finding-Aware] round={tool_rounds}, "
                            f"findings={len(_fa_findings)}, recommended={len(_fa_rec_list)}: "
                            f"{_fa_rec_list[:5]}"
                        )
        except Exception as _fa_err:
            logger.debug(f"[{task_id}] [Finding-Aware] error: {_fa_err}")

    # CIC R29-Fix + R30-Fix 10: Terminal Phase — 聚合工具强制触发
    # 当分析进入后期(round>=40)，每20轮检查fuse_findings/generate_report是否产出有效数据
    # R30-Fix 10: 增加新鲜度检查 — fuse_findings首次运行后收集到更多findings时强制刷新
    if _forced_strat == "FULL_PENTEST" and tool_rounds >= 40 and tool_rounds % 20 == 0:
        try:
            from .tool_output import ArtifactRegistry

            _fuse_data = ArtifactRegistry.find("fuse_findings")
            _fuse_empty = _fuse_data is None or (
                isinstance(_fuse_data, dict) and _fuse_data.get("total_output", 0) == 0
            )
            _report_data = ArtifactRegistry.find("generate_report")
            _report_empty = _report_data is None

            # R30-Fix 10: 数据新鲜度检查 — workspace中findings数量远超fuse_findings已融合数量
            if not _fuse_empty and isinstance(_fuse_data, dict):
                _ws_data = ArtifactRegistry.find("init_workspace")
                _ws_path = _ws_data.get("workspace_path", "") if isinstance(_ws_data, dict) else ""
                if _ws_path:
                    _af_dir = os.path.join(_ws_path, "artifacts")
                    if os.path.isdir(_af_dir):
                        _ws_finding_files = sum(
                            1 for f in os.listdir(_af_dir) if f.endswith("_findings.json")
                        )
                        _fuse_output = _fuse_data.get("total_output", 0)
                        # workspace有更多findings文件 → fuse数据过时 → 强制刷新
                        if _ws_finding_files > _fuse_output + 2:
                            _fuse_empty = True
                            logger.info(
                                f"[{task_id}] [TerminalPhase] fuse_findings数据过时: "
                                f"workspace有{_ws_finding_files}个findings文件, "
                                f"fuse仅输出{_fuse_output}条"
                            )

            if _fuse_empty or _report_empty:
                _terminal_msg = (
                    "[TERMINAL PHASE] 分析已进行足够轮次。"
                    "你必须立即按顺序调用以下聚合工具完成报告生成:\n"
                    "1. fuse_findings — 融合所有已收集的findings\n"
                    "2. generate_report — 生成完整安全报告\n"
                    "3. generate_executive_summary — 生成执行摘要\n"
                    "这些工具即使之前调用过也必须重新调用以获取最新数据。"
                    "workspace_path参数使用init_workspace返回的路径。"
                )
                messages.append(HumanMessage(content=_terminal_msg))
                logger.info(
                    f"[{task_id}] [TerminalPhase] round={tool_rounds}, "
                    f"fuse_empty={_fuse_empty}, report_empty={_report_empty}"
                )
        except ImportError:
            pass

    # 调用LLM (带工具绑定)
    # E2E-fix: 降低到180s — MiniMax正常应60s内响应, Gateway 300s timeout,
    # 600s导致死连接时等10分钟才重试, 大幅延长E2E时间
    _strategy_meta = state.get("metadata", {})
    _forced = _strategy_meta.get("forced_strategy", "")
    _llm_call_timeout = 180 if _forced in ("FULL_PENTEST", "MASSIVE_APP") else 120

    response = None
    _retries = 0
    _max_retries = 3

    # v5-fix: 统一错误分类函数 — 区分可重试错误(server/timeout)和不可重试错误
    def _classify_llm_error(err: Exception) -> str:
        """返回 'context_overflow' | 'server_error' | 'fatal'"""
        err_str = str(err).lower()
        err_type = type(err).__name__.lower()
        # 上下文溢出
        # P10-fix: 精确匹配context overflow特征,避免"2013"等数字误匹配
        _ctx_patterns = (
            "context length",
            "context window",
            "context_length_exceeded",
            "maximum context",
            "too many tokens",
            "token limit",
            "tokens exceed",
            "max_tokens",
            "context overflow",
            "input too long",
            "too long",
            "prompt is too long",
            # CIC R10-Q1: Provider-specific补充
            "exceeds the maximum context",  # Anthropic
            "prompt_too_long",  # Anthropic
            "payload size exceeds",  # Gemini
            "exceeds maximum token",  # Gemini/通用
            "content too large",  # Gemini
            "prompttoolong",  # Qwen/DashScope
            "exceeds limit",  # Qwen
            "exceeds maximum length",  # Zhipu GLM
        )
        if any(p in err_str for p in _ctx_patterns):
            return "context_overflow"
        # MiniMax特有: error code 2013 = context overflow
        if "2013" in err_str and ("error" in err_str or "code" in err_str):
            return "context_overflow"
        # Zhipu GLM特有: error code 1301 = context overflow
        if "1301" in err_str and ("error" in err_str or "code" in err_str):
            return "context_overflow"
        # Gemini: INVALID_ARGUMENT + exceed/size关联
        if "invalid_argument" in err_str and ("exceed" in err_str or "size" in err_str):
            return "context_overflow"
        # Gateway/Provider 服务端错误 (500/502/503/408/timeout)
        # P10-fix: 用status_code/status前缀匹配HTTP码避免数字误匹配
        if any(
            kw in err_str
            for kw in (
                "status 500",
                "status_code 500",
                "status=500",
                "status 502",
                "status_code 502",
                "status=502",
                "status 503",
                "status_code 503",
                "status=503",
                "status 408",
                "status_code 408",
                "status=408",
                " 500 ",
                " 502 ",
                " 503 ",
                " 408 ",
                "timeout",
                "timed out",
                "aborted",
                "internal_error",
                "internal server error",
                "service unavailable",
                "bad gateway",
                "rate limit",
                "overloaded",
            )
        ):
            return "server_error"
        if any(
            kw in err_type
            for kw in (
                "internalservererror",
                "serviceunavailable",
                "apitimeouterror",
                "ratelimit",
                "apiconnection",
            )
        ):
            return "server_error"
        return "fatal"

    # CIC R10-Q3: 追踪emergency_prune删除的消息ID,用于同步到state
    _emergency_removed_ids: list = []

    def _emergency_prune(msgs: list, keep_tail: int = 8) -> list:
        """紧急裁剪: 保留head(2) + 最近N条(内容截断)
        P3-fix: 提升截断上限到2000字符,尝试在JSON闭合符号处截断(非严格JSON保证)
        R10-Q3: 追踪被删除消息的ID到_emergency_removed_ids
        """
        nonlocal _emergency_removed_ids
        head = msgs[:2]
        tail = msgs[-keep_tail:] if len(msgs) > keep_tail + 2 else msgs[2:]

        # CIC R11-Q5: 级联安全删除 — 保持AIMessage↔ToolMessage配对完整性
        # 追踪被裁剪的middle段消息ID,确保不产生孤儿消息
        _middle = msgs[2 : len(msgs) - keep_tail] if len(msgs) > keep_tail + 2 else []
        _tail_ids = {getattr(_m, "id", None) for _m in tail} - {None}
        _candidate_ids = set()
        for _m in _middle:
            _mid = getattr(_m, "id", None)
            if _mid:
                _candidate_ids.add(_mid)

        # 构建AIMessage↔ToolMessage配对映射(同Fix 1逻辑)
        _ai_to_tools: dict = {}
        _tool_to_ai: dict = {}
        _current_ai_id = None
        for _m in msgs:
            if hasattr(_m, "tool_calls") and getattr(_m, "tool_calls", None):
                _current_ai_id = getattr(_m, "id", None)
                if _current_ai_id:
                    _ai_to_tools.setdefault(_current_ai_id, [])
            elif isinstance(_m, ToolMessage) and _current_ai_id:
                _tm_id = getattr(_m, "id", None)
                if _tm_id:
                    _ai_to_tools.setdefault(_current_ai_id, []).append(_tm_id)
                    _tool_to_ai[_tm_id] = _current_ai_id
            else:
                _current_ai_id = None

        # 级联扩散: 确保middle中的AI↔Tool配对完整删除
        # 注意: 只删除middle中的消息,不扩散到tail(tail需要保留)
        # 如果middle的AIMessage的某个ToolMessage在tail中,将该AIMessage从删除列表移除
        _safe_ids = set()
        for _mid in list(_candidate_ids):
            # AIMessage在middle,但它的ToolMessage在tail → 不能删这个AIMessage
            if _mid in _ai_to_tools:
                _has_tail_child = any(_tid in _tail_ids for _tid in _ai_to_tools[_mid])
                if _has_tail_child:
                    _safe_ids.add(_mid)
            # ToolMessage在middle,但它的父AIMessage在tail → 不能删这个ToolMessage
            if _mid in _tool_to_ai:
                _parent = _tool_to_ai[_mid]
                if _parent in _tail_ids:
                    _safe_ids.add(_mid)
        _candidate_ids -= _safe_ids

        # 级联: 如果AIMessage被删,它的所有在middle中的ToolMessage也删
        for _mid in list(_candidate_ids):
            if _mid in _ai_to_tools:
                for _tid in _ai_to_tools[_mid]:
                    if _tid not in _tail_ids:
                        _candidate_ids.add(_tid)
            if _mid in _tool_to_ai:
                _parent = _tool_to_ai[_mid]
                if _parent not in _tail_ids:
                    _candidate_ids.add(_parent)
                    for _sib in _ai_to_tools.get(_parent, []):
                        if _sib not in _tail_ids:
                            _candidate_ids.add(_sib)

        for _rid in _candidate_ids:
            if _rid not in _emergency_removed_ids:
                _emergency_removed_ids.append(_rid)

        pruned = []
        _EMERGENCY_TRUNCATE_LIMIT = 2000  # P3-fix: 从500提升到2000
        for m in tail:
            if isinstance(m, ToolMessage):
                c = m.content or ""
                if len(c) > _EMERGENCY_TRUNCATE_LIMIT:
                    # P3-fix: 尝试在JSON边界截断,保留完整结构
                    _trunc = c[:_EMERGENCY_TRUNCATE_LIMIT]
                    _last_brace = max(_trunc.rfind("}"), _trunc.rfind("]"))
                    if _last_brace > _EMERGENCY_TRUNCATE_LIMIT * 0.5:
                        c = _trunc[: _last_brace + 1] + "\n[TRUNCATED]"
                    else:
                        c = _trunc + "\n[TRUNCATED]"
                pruned.append(
                    ToolMessage(
                        content=c,
                        tool_call_id=getattr(m, "tool_call_id", ""),
                        name=getattr(m, "name", ""),
                    )
                )
            else:
                pruned.append(m)
        return head + pruned

    while response is None and _retries <= _max_retries:
        try:
            # E2E-diag: 详细日志帮助诊断挂起位置
            _msg_chars = sum(len(getattr(m, "content", "") or "") for m in messages)
            logger.info(
                f"[{task_id}] [Agent] LLM调用开始: "
                f"msgs={len(messages)}, total_chars={_msg_chars}, "
                f"timeout={_llm_call_timeout}s, retry={_retries}"
            )
            _t0 = asyncio.get_event_loop().time()
            response = await asyncio.wait_for(
                llm_with_tools.ainvoke(messages),
                timeout=_llm_call_timeout,
            )
            _elapsed = asyncio.get_event_loop().time() - _t0
            logger.info(f"[{task_id}] [Agent] LLM调用完成: {_elapsed:.1f}s")
        except TimeoutError:
            _retries += 1
            _elapsed_t = asyncio.get_event_loop().time() - _t0
            logger.error(
                f"[{task_id}] [Agent] LLM调用超时: {_elapsed_t:.1f}s >= {_llm_call_timeout}s "
                f"(retry {_retries}/{_max_retries}, msgs={len(messages)})"
            )
            if _retries > _max_retries:
                logger.error(
                    f"[{task_id}] [Agent] LLM响应超时({_llm_call_timeout}s), "
                    f"重试{_retries}次均失败, 进入Reflector"
                )
                from langchain_core.messages import AIMessage

                return {
                    "messages": [AIMessage(content="[系统超时] LLM响应超时，进入最终评估。")],
                    "tool_rounds": 0,
                }
            # E2E-fix: 超时后强制关闭httpx连接 — 避免复用死连接
            try:
                _inner_llm = getattr(llm_with_tools, "bound", llm_with_tools)
                _oai_async = getattr(_inner_llm, "async_client", None)
                if _oai_async and hasattr(_oai_async, "_client"):
                    await _oai_async._client.aclose()
                    logger.info(f"[{task_id}] [Agent] httpx async client已关闭, 下次调用将新建连接")
            except Exception as _close_err:
                logger.debug(f"[{task_id}] [Agent] httpx关闭失败(可忽略): {_close_err}")
            # v5-fix: 超时后裁剪消息并退避重试
            _backoff = 5 * (2 ** (_retries - 1))  # 5s, 10s, 20s
            logger.warning(
                f"[{task_id}] [Agent] LLM超时, 裁剪消息并退避{_backoff}s "
                f"(retry {_retries}/{_max_retries})"
            )
            messages = _emergency_prune(messages, keep_tail=max(6, 12 - _retries * 2))
            await asyncio.sleep(_backoff)
            continue

        except Exception as llm_err:
            err_class = _classify_llm_error(llm_err)

            if err_class == "context_overflow":
                _retries += 1
                if _retries > _max_retries:
                    logger.error(
                        f"[{task_id}] [Agent] 上下文溢出修复失败 (重试{_retries}次), 强制终止"
                    )
                    from langchain_core.messages import AIMessage

                    return {
                        "messages": [
                            AIMessage(
                                content=(
                                    "[上下文溢出] LLM上下文窗口已满，无法继续。"
                                    "基于已收集的全部分析结果进行最终评估。"
                                ),
                            )
                        ],
                        "tool_rounds": 0,
                    }
                logger.warning(
                    f"[{task_id}] [Agent] 上下文溢出, "
                    f"紧急裁剪 {len(messages)}→head+8 (retry {_retries})"
                )
                messages = _emergency_prune(messages, keep_tail=max(6, 10 - _retries * 2))
                continue

            elif err_class == "server_error":
                # v5-fix: Gateway/Provider 500/timeout — 裁剪消息 + 指数退避重试
                _retries += 1
                if _retries > _max_retries:
                    logger.error(
                        f"[{task_id}] [Agent] Gateway服务端错误 "
                        f"重试{_retries}次均失败: {type(llm_err).__name__}: {llm_err}. "
                        f"不崩溃, 路由到Reflector进行最终评估"
                    )
                    from langchain_core.messages import AIMessage

                    return {
                        "messages": [
                            AIMessage(
                                content=(
                                    f"[Gateway错误] 服务端在{_retries}次重试后仍不可用 "
                                    f"({type(llm_err).__name__})。"
                                    "基于已收集的全部工具结果进行最终安全评估。"
                                ),
                            )
                        ],
                        "tool_rounds": 0,
                    }
                # E2E-fix: 服务端错误后也关闭httpx连接
                try:
                    _inner_llm = getattr(llm_with_tools, "bound", llm_with_tools)
                    _oai_async = getattr(_inner_llm, "async_client", None)
                    if _oai_async and hasattr(_oai_async, "_client"):
                        await _oai_async._client.aclose()
                except Exception:
                    pass
                _backoff = 5 * (2 ** (_retries - 1))  # 5s, 10s, 20s
                logger.warning(
                    f"[{task_id}] [Agent] Gateway服务端错误: "
                    f"{type(llm_err).__name__}: {str(llm_err)[:200]}. "
                    f"裁剪消息并退避{_backoff}s (retry {_retries}/{_max_retries})"
                )
                # 裁剪消息减少payload — 服务端超时通常因为payload太大
                messages = _emergency_prune(messages, keep_tail=max(6, 12 - _retries * 2))
                await asyncio.sleep(_backoff)
                continue

            else:
                # 不可重试的致命错误 — 但也不crash Graph, 优雅降级
                logger.error(
                    f"[{task_id}] [Agent] LLM调用致命异常: {type(llm_err).__name__}: {llm_err}"
                )
                from langchain_core.messages import AIMessage

                return {
                    "messages": [
                        AIMessage(
                            content=(
                                f"[LLM错误] {type(llm_err).__name__}: {str(llm_err)[:200]}. "
                                "基于已收集的全部工具结果进行最终安全评估。"
                            ),
                        )
                    ],
                    "tool_rounds": 0,
                }

    # 检查是否有tool_calls
    has_tool_calls = bool(getattr(response, "tool_calls", None))
    new_tool_rounds = tool_rounds + 1 if has_tool_calls else 0

    logger.info(
        f"[{task_id}] [Agent] LLM响应: "
        f"tool_calls={has_tool_calls}, "
        f"content_len={len(response.content) if response.content else 0}, "
        f"tool_rounds={new_tool_rounds}"
    )

    # iter17+: 工具覆盖率门控 — LLM想停止时检查是否已调用足够的工具
    # 对于FULL_PENTEST等深度策略, 强制LLM继续执行未完成的分析步骤
    # KD-10: 使用_extract_successful_tools检查成功执行的工具, 失败工具不算覆盖
    if not has_tool_calls and tool_rounds > 0:
        all_msgs = messages + [response]
        called_tools = _extract_called_tools(all_msgs)
        called_set = set(called_tools)
        # KD-10: 成功集 — Coverage Gate用此判断真实覆盖率
        # 持久化：合并历史成功集 + 当前消息成功集，防止Pruner丢失
        _msg_successful = _extract_successful_tools(all_msgs)
        _persisted_successful = set(state.get("metadata", {}).get("_successful_tools", []))
        successful_set = _persisted_successful | _msg_successful
        # P1-fix: 不直接修改state,通过_gate_meta在返回值中传递
        _gate_meta = dict(state.get("metadata", {}))
        _gate_meta["_successful_tools"] = sorted(successful_set)
        # 已调用但失败的工具 — 提示LLM需要重试这些
        failed_set = called_set - successful_set
        report_retry = _gate_meta.get("report_retry", 0)
        coverage_retry = _gate_meta.get("coverage_retry", 0)
        _gate_forced = _gate_meta.get("forced_strategy")
        if _gate_forced and _gate_forced in get_all_strategy_names():
            gate_strategy = _gate_forced
        else:
            gate_strategy = (
                _gate_meta.get("apk_profile", {})
                .get("recommended_strategy", {})
                .get("strategy", "STANDARD_STATIC")
            )

        # 定义各策略的 MANDATORY 工具集(不调用就不能停)
        # FULL_PENTEST: 动态获取全部可用工具 — 一个都不能遗漏
        # 其他策略: 定义核心必须工具子集

        _MANDATORY_BY_STRATEGY = {
            # FULL_PENTEST 动态填充, 见下方
            "FINANCIAL_DEEP": {
                "decompile_apk",
                "analyze_dex",
                "hook_crypto_runtime",
                "analyze_encryption",
                "trace_sensitive_dataflow",
                "analyze_wallet_security",
                "predict_exploitability",
                "detect_privacy_violations",
                "fuse_findings",
                "synthesize_attack_paths",
                "analyze_account_security",
                "discover_api_endpoints",
                "intercept_network_traffic",
                "detect_data_leakage",
                "cross_validate_findings",
                "llm_vulnerability_scan",
                "generate_report",
            },
            "STANDARD_STATIC": {
                "decompile_apk",
                "analyze_dex",
                "analyze_encryption",
                "trace_sensitive_dataflow",
                "discover_api_endpoints",
                "detect_privacy_violations",
                "fuse_findings",
                "synthesize_attack_paths",
                "scan_hardcoded_secrets",
                "analyze_native_libs",
                "generate_report",
            },
            "IOS_SECURITY": {
                "scan_private_apis_static_ios",
                "assess_private_api_risk_ios",
                "generate_frida_hooks_ios",
                "audit_macho_entitlements",
                "detect_gatekeeper_bypass",
                "deep_analyze_native_binary",
                "analyze_encryption",
                "scan_hardcoded_secrets",
                "llm_vulnerability_scan",
                "generate_report",
            },
            "WEB3_AUDIT": {
                "parse_smart_contract",
                "trace_evm_execution",
                "detect_flash_loan_attack",
                "analyze_web3_contract",
                "scan_hardcoded_secrets",
                "detect_malware_behavior",
                "llm_vulnerability_scan",
                "predict_exploitability",
                "synthesize_attack_paths",
                "generate_report",
            },
            "CLOUD_NATIVE": {
                "scan_cloud_native_security",
                "scan_container_dockerfile",
                "scan_cicd_pipeline",
                "detect_cloud_metadata_access",
                "scan_hardcoded_secrets",
                "discover_api_endpoints",
                "llm_vulnerability_scan",
                "synthesize_attack_paths",
                "generate_report",
            },
        }

        # FULL_PENTEST: 动态获取全部可用工具, 按文件格式过滤不相关工具
        _file_format = _gate_meta.get("file_format", "unknown")
        if gate_strategy == "FULL_PENTEST":
            cache_key = _file_format or "all"
            if cache_key not in _full_pentest_by_format:
                try:
                    from .tool_registry import get_all_tools as _reg_get_all

                    _all_reg_tools = _reg_get_all()
                    _all_names = {getattr(t, "name", str(t)) for t in _all_reg_tools}
                    # 过滤掉当前格式不相关的工具
                    _exclusions = _FORMAT_EXCLUSIONS.get(cache_key, frozenset())
                    _filtered = _all_names - _exclusions
                    _full_pentest_by_format[cache_key] = _filtered
                    logger.info(
                        f"[{task_id}] FULL_PENTEST mandatory (format={cache_key}): "
                        f"{len(_filtered)}/{len(_all_names)} 工具 "
                        f"(排除 {len(_exclusions)} 个不相关工具)"
                    )
                except Exception as _reg_err:
                    logger.error(f"动态加载工具列表失败: {_reg_err}")
                    _full_pentest_by_format[cache_key] = set()
            mandatory = _full_pentest_by_format[cache_key]

            # Task #17: 无设备时排除动态分析工具 — 避免必然失败的工具拖低覆盖率
            if not _gate_meta.get("dynamic_env", {}).get("has_adb_device", False):
                _dev_excl = _DEVICE_REQUIRED_TOOLS & mandatory
                if _dev_excl:
                    mandatory = mandatory - _DEVICE_REQUIRED_TOOLS
                    logger.info(
                        f"[{task_id}] FULL_PENTEST: 无设备连接, "
                        f"排除 {len(_dev_excl)} 个动态工具, "
                        f"有效mandatory={len(mandatory)}"
                    )
        else:
            mandatory = _MANDATORY_BY_STRATEGY.get(gate_strategy, {"generate_report"})

        # Fix 9: 排除permanently_failed工具 — 超过MAX_RETRIES的工具不再要求
        _perm_failed = _get_permanently_failed(_gate_meta)
        _effective_mandatory = mandatory - _perm_failed
        if _perm_failed & mandatory:
            logger.info(
                f"[{task_id}] Coverage Gate: 排除 {len(_perm_failed & mandatory)} 个"
                f"permanently_failed工具: {sorted(_perm_failed & mandatory)[:5]}"
            )

        # KD-10: 用successful_set判断真实覆盖率, 失败工具不算已覆盖
        missing_mandatory = _effective_mandatory - successful_set
        # 已调用但失败的mandatory工具 — 需要提示LLM重试(排除permanently_failed)
        failed_mandatory = (_effective_mandatory & failed_set) - {"generate_report"} - _perm_failed
        workspace_id = state.get("workspace_id", "")

        # 门控1: 有大量必须工具未成功执行 → 强制LLM继续
        # FULL_PENTEST: 最多20次(高了会导致无限循环)
        # 其他深度策略最多8次, 普通策略3次
        if gate_strategy == "FULL_PENTEST":
            max_coverage_retry = 50
        elif gate_strategy in (
            "FINANCIAL_DEEP",
            "MASSIVE_APP",
            "IOS_SECURITY",
            "WEB3_AUDIT",
        ):
            max_coverage_retry = 8
        else:
            max_coverage_retry = 3
        # 定义核心工具优先级 — 确保逆向/解密/脱壳工具被优先调用
        _PRIORITY_TOOLS = [
            "deobfuscate_code",
            "decrypt_obfuscated_strings",
            "llm_reverse_engineer",
            "llm_vulnerability_scan",
            "execute_auto_unpack",
            "hook_crypto_runtime",
            "decompile_apk",
            "analyze_dex",
            "analyze_encryption",
            "generate_anti_detection_bypass",
            "detect_packer",
            "classify_obfuscation_level",
            "scan_hardcoded_secrets",
            "trace_sensitive_dataflow",
            "fuse_findings",
            "synthesize_attack_paths",
            "predict_exploitability",
            "generate_report",
        ]

        # Smart soft-stop: 当核心工具已全部成功 + 覆盖率>80% + 足够retries → 停止循环
        # KD-10: 用successful_set检查实际成功率
        # P8-fix: 动态阈值 — 当mandatory工具数<300时使用比例阈值,避免永不满足
        total_mandatory = len(mandatory) if mandatory else 1
        _coverage_pct = (
            len(successful_set & mandatory) / total_mandatory if total_mandatory else 1.0
        )
        # CIC R11-Q2: soft-stop排除permanently_failed工具
        # 如果某个priority工具因环境缺失(如frida未安装)永久失败,不应阻止soft-stop
        # Task #17: 无设备时也排除设备依赖的priority工具
        _priority_covered = all(
            t in successful_set or t in _perm_failed or t in _DEVICE_REQUIRED_TOOLS
            for t in _PRIORITY_TOOLS
            if t != "generate_report" and t in mandatory
        )
        _dynamic_success_threshold = min(300, int(total_mandatory * 0.80))
        _soft_stop = (
            _priority_covered
            and _coverage_pct >= 0.80
            and coverage_retry >= 15
            and len(successful_set) >= _dynamic_success_threshold
        )
        if _soft_stop:
            logger.info(
                f"[{task_id}] [Agent] Smart soft-stop: "
                f"priority_tools=ALL, coverage={_coverage_pct:.1%} "
                f"({len(successful_set & mandatory)}/{total_mandatory}), "
                f"retry={coverage_retry}, successful={len(successful_set)} → 允许停止"
            )
            # Fall through to report gate (门控2) instead of forcing more tool calls
            pass
        elif missing_mandatory - {"generate_report"} and coverage_retry < max_coverage_retry:
            # M2 R3: Gate也使用批次轮转,与Nudge协调避免重复推送
            _show_limit = 60 if gate_strategy == "FULL_PENTEST" else 10
            # 优先推送核心工具
            missing_no_report = missing_mandatory - {"generate_report"}
            priority_missing = [t for t in _PRIORITY_TOOLS if t in missing_no_report]
            other_missing = sorted(missing_no_report - set(_PRIORITY_TOOLS))
            _full_missing = priority_missing + other_missing
            # M2 R3: 批次轮转 — 基于coverage_retry索引不同批次
            _gate_batch_idx = coverage_retry % max(
                1, (len(_full_missing) + _show_limit - 1) // _show_limit
            )
            _gate_batch_start = _gate_batch_idx * _show_limit
            missing_list = _full_missing[_gate_batch_start : _gate_batch_start + _show_limit]
            if not missing_list and _full_missing:
                missing_list = _full_missing[:_show_limit]
            total_mandatory = len(mandatory)
            total_missing = len(missing_mandatory - {"generate_report"})
            # KD-10 + M2 R3: 构建反馈时区分"未调用"和"已调用但失败"
            # M2 R3: 从消息历史提取失败原因,帮助LLM修正参数
            _failed_info = ""
            if failed_mandatory:
                _failed_details = []
                for _ft in sorted(failed_mandatory)[:10]:
                    _reason = ""
                    # 搜索最近的ToolMessage获取失败原因
                    for _m in reversed(all_msgs[-50:]):
                        if isinstance(_m, ToolMessage) and getattr(_m, "name", "") == _ft:
                            _c = getattr(_m, "content", "") or ""
                            if isinstance(_c, str) and len(_c) > 5:
                                try:
                                    _p = json.loads(_c)
                                    _reason = str(_p.get("message", _p.get("error", "")))[:100]
                                except (json.JSONDecodeError, ValueError):
                                    _reason = _c[:100]
                            break
                    _failed_details.append(f"- {_ft}" + (f" (原因: {_reason})" if _reason else ""))
                _failed_info = (
                    f"\n\n⚠️ 以下 {len(failed_mandatory)} 个工具调用失败需重试:\n"
                    + "\n".join(_failed_details)
                    + "\n"
                    "请根据失败原因修正参数后重试。"
                )
            logger.warning(
                f"[{task_id}] [Agent] 工具覆盖率不足! "
                f"策略={gate_strategy}, 成功={len(successful_set)}/{total_mandatory}, "
                f"缺失={total_missing}, 失败={len(failed_mandatory)}: "
                f"{missing_list[:5]}... "
                f"打回Agent继续执行 (retry={coverage_retry}/{max_coverage_retry})"
            )
            # P30-fix: 限制feedback中工具列表最大30个,防止10KB+消息挤占context
            _MAX_FEEDBACK_TOOLS = 30
            _display_list = missing_list[:_MAX_FEEDBACK_TOOLS]
            _hidden = len(missing_list) - _MAX_FEEDBACK_TOOLS
            _hidden_note = (
                f"\n... 还有 {_hidden} 个未列出,完成上述后系统会继续推送。" if _hidden > 0 else ""
            )
            # M2 R3: 增加通用参数来源提示,减少LLM盲猜
            _param_hint = (
                f"📌 参数提示:\n"
                f'- workspace_path/workspace_id = "{workspace_id}"\n'
                f"- 大多数工具只需workspace_path一个参数\n"
                f"- file_path类参数: 使用init_workspace或decompile_apk返回的路径\n"
                f"- 如果参数不确定,先只传workspace_path尝试\n"
            )
            feedback = (
                f"你的分析远未完成！{gate_strategy}策略要求调用全部 {total_mandatory} 个工具。\n"
                f"成功完成: {len(successful_set)} 个，还缺 {total_missing} 个。\n\n"
                f"{_param_hint}\n"
                f"立即调用以下工具(优先处理前面的):\n"
                f"- {chr(10).join(_display_list)}{_hidden_note}\n\n"
                f"不要生成报告！先调用上述全部工具完成分析。每次尽量并行调用5-8个工具。"
                f"{_failed_info}"
            )
            retry_msgs = _prune_messages_for_context(all_msgs + [HumanMessage(content=feedback)])
            # FULL_PENTEST: 600s超时(工具多上下文大), 其他: 300s
            _gate_timeout = 600 if gate_strategy == "FULL_PENTEST" else 300
            try:
                retry_response = await asyncio.wait_for(
                    llm_with_tools.ainvoke(retry_msgs),
                    timeout=_gate_timeout,
                )
            except (TimeoutError, Exception) as retry_err:
                # P13-fix: 不返回无tool_calls的response(会被Reflector认为正常停止)
                # 改为注入错误信息保持should_continue=True,让Reflector知道是异常
                logger.error(f"[{task_id}] [Agent] 覆盖率门控重试失败: {retry_err}")
                from langchain_core.messages import AIMessage

                _err_msg = AIMessage(
                    content=(
                        f"[覆盖率门控重试失败] {type(retry_err).__name__}: {str(retry_err)[:200]}. "
                        f"已完成{len(successful_set)}/{total_mandatory}工具,继续分析。"
                    )
                )
                return {
                    "messages": [_err_msg],
                    "tool_rounds": 0,  # 进入Reflector评估
                    "metadata": {
                        **_gate_meta,
                        "coverage_retry": coverage_retry + 1,
                    },
                }
            retry_has_tools = bool(getattr(retry_response, "tool_calls", None))
            logger.info(f"[{task_id}] [Agent] 覆盖率门控重试响应: tool_calls={retry_has_tools}")
            # P2-fix: 只返回retry_response避免双AIMessage违反API消息格式
            # 原代码返回[response, retry_response]会产生连续两条assistant消息
            return {
                "messages": [retry_response] if retry_has_tools else [response],
                "tool_rounds": tool_rounds + 1 if retry_has_tools else 0,
                "metadata": {
                    **_gate_meta,
                    "coverage_retry": coverage_retry + 1,
                },
            }

        # 门控2: generate_report缺失 → 要求生成报告(最多重试2次)
        if "generate_report" not in called_set and report_retry < 2:
            logger.warning(
                f"[{task_id}] [Agent] generate_report未调用, 注入强制指令 (retry={report_retry})"
            )
            retry_msgs = all_msgs + [
                HumanMessage(
                    content=(
                        f"你必须调用 generate_report 工具生成最终安全报告。\n"
                        f'- workspace_id: "{workspace_id}"\n'
                        f"- findings_json: 将全部安全发现整理成JSON数组\n"
                        f'- analysis_type: "security"\n'
                        f"- include_attack_paths: true\n"
                        f"直接调用 generate_report 工具。"
                    )
                )
            ]
            try:
                retry_response = await asyncio.wait_for(
                    llm_with_tools.ainvoke(retry_msgs),
                    timeout=_gate_timeout if gate_strategy == "FULL_PENTEST" else 300,
                )
            except (TimeoutError, Exception):
                return {
                    "messages": [response],
                    "tool_rounds": 0,
                    "metadata": {**_gate_meta, "report_retry": report_retry + 1},
                }
            retry_has_tools = bool(getattr(retry_response, "tool_calls", None))
            # CIC R11-Q3: 与门控1的P2-fix一致,只返回一个AIMessage
            # 连续两个AIMessage违反API消息交替规则导致400错误
            return {
                "messages": [retry_response] if retry_has_tools else [response],
                "tool_rounds": tool_rounds + 1 if retry_has_tools else 0,
                "metadata": {**_gate_meta, "report_retry": report_retry + 1},
            }

    # Fix 7: FULL_PENTEST每轮持久化successful_tools到metadata
    # 防止pruner丢失工具成功记录 — 覆盖率计算依赖此数据
    # Fix 8: 同时持久化ALL called tools(含partial/timed_out) — 用于ConcurrentToolNode去重
    # Fix 9: 更新per-tool retry count — 超时/失败工具递增，超过MAX_RETRIES标记permanently_failed
    if _forced_strat == "FULL_PENTEST" and has_tool_calls:
        _persist_set = set(_r_meta.get("_successful_tools", []))
        _new_successful = _extract_successful_tools(messages + [response])
        _persist_set |= _new_successful
        _r_meta["_successful_tools"] = sorted(_persist_set)
        # Fix 8: _all_called_tools 包含所有调用过的工具(不论成功/失败/超时)
        _all_called = set(_r_meta.get("_all_called_tools", []))
        _new_called = set(_extract_called_tools(messages + [response]))
        _all_called |= _new_called
        _r_meta["_all_called_tools"] = sorted(_all_called)
        # Fix 9: 已调用但未成功的工具 → 递增retry count
        # CIC v19-Fix: 排除already permanently_failed，避免重复递增+日志噪音
        _existing_pf = _get_permanently_failed(_r_meta)
        _failed_this_round = _new_called - _new_successful - _persist_set - _existing_pf
        for _ft in _failed_this_round:
            _update_tool_retries(_r_meta, _ft)

    # CIC R10-Q3: emergency_prune同步到state
    # 如果agent_node内部进行了紧急裁剪,将删除的消息ID通过RemoveMessage写入state
    # 防止下一轮因state消息未裁剪而再次触发overflow
    _remove_msgs = []
    if _emergency_removed_ids:
        from langchain_core.messages import RemoveMessage as _RemoveMessage

        _remove_msgs = [_RemoveMessage(id=_rid) for _rid in _emergency_removed_ids]
        logger.info(f"[{task_id}] [Agent] emergency_prune同步: 删除{len(_remove_msgs)}条消息")

    result = {
        "messages": _remove_msgs + [response],
        "tool_rounds": new_tool_rounds,
    }
    # G-147: 传递策略自适应metadata + Fix 7-9: 持久化工具状态
    if (
        _r_meta.get("strategy_adapted")
        or _r_meta.get("_successful_tools")
        or _r_meta.get("_permanently_failed_tools")
    ):
        result["metadata"] = _r_meta
    return result


async def reflector_node(
    state: AnalysisState,
    judge_llm: Optional[BaseChatModel] = None,
) -> Dict[str, Any]:
    """
    Reflector (反思器): LLM-as-Judge 质量评估 (iter15 GAP-02)。

    三层防线:
    1. 硬限制: 迭代次数/Token上限 → 强制熔断
    2. LLM-as-Judge: 用小模型评估分析质量 → PASS/NEEDS_MORE/TERMINATE
    3. 静态回退: LLM评估失败时降级到字符串匹配规则

    Judge重试上限: MAX_JUDGE_RETRIES=3，超过后强制PASS避免死循环
    """
    task_id = state.get("task_id", "unknown")
    iteration = state.get("iteration", 0) + 1
    max_iterations = state.get("max_iterations", 10)
    messages = state.get("messages", [])
    judge_retries = state.get("metadata", {}).get("judge_retries", 0)

    # 根据策略动态调整Judge重试上限
    # FULL_PENTEST/FINANCIAL_DEEP需要多轮打回才能覆盖全部工具
    _r_meta = state.get("metadata", {})
    _r_forced_strat = _r_meta.get("forced_strategy", "")
    if _r_forced_strat in ("FULL_PENTEST", "FINANCIAL_DEEP"):
        MAX_JUDGE_RETRIES = 100  # 深度策略：无限制迭代直到全量覆盖
    elif _r_forced_strat == "MASSIVE_APP":
        MAX_JUDGE_RETRIES = 10
    else:
        MAX_JUDGE_RETRIES = 5  # 普通策略也适当提高(原3太低)

    logger.info(
        f"[{task_id}] [Reflector] LLM-as-Judge 评估中... "
        f"iteration={iteration}/{max_iterations}, "
        f"judge_retries={judge_retries}/{MAX_JUDGE_RETRIES}, "
        f"messages={len(messages)}"
    )

    # ===== 防线1: 硬限制 =====

    # 1a. 强制熔断: 超过最大迭代次数
    if iteration >= max_iterations:
        logger.warning(
            f"[{task_id}] [Reflector] 触发强制熔断: iteration={iteration} >= max={max_iterations}"
        )
        return {
            "iteration": iteration,
            "status": "completed",
            "should_continue": False,
            "should_terminate": True,
            "terminate_reason": f"达到最大迭代次数 {max_iterations}",
        }

    # 1b. G-CTX v2: 渐进式上下文管理 — 所有阈值都是"压缩+继续"
    # 终止条件与token完全解耦: 只有 coverage_met AND report_done 才终止
    # 核心策略: 用RemoveMessage通过add_messages reducer删除旧消息
    # (直接返回新消息列表会被append,不会替换!)
    # CIC共识Fix 1: 级联安全删除 — AIMessage↔ToolMessage配对完整性
    from langchain_core.messages import AIMessage as _AIMessage
    from langchain_core.messages import RemoveMessage as _RemoveMessage

    estimated_tokens = _estimate_tokens(messages)

    # 获取per-model token limit (Fix 1注入的metadata)
    _meta_dict = state.get("metadata", {}) if isinstance(state.get("metadata"), dict) else {}
    token_limit = _meta_dict.get("token_limit", _DEFAULT_TOKEN_LIMIT)
    # 深度策略使用完整预算,非深度策略上限100K
    if _r_forced_strat not in ("FULL_PENTEST", "FINANCIAL_DEEP", "MASSIVE_APP"):
        token_limit = min(token_limit, _DEFAULT_TOKEN_LIMIT)

    usage_ratio = estimated_tokens / token_limit if token_limit > 0 else 1.0

    logger.info(
        f"[{task_id}] [Reflector] token budget: "
        f"~{estimated_tokens}/{token_limit} ({usage_ratio:.0%}), "
        f"model={_meta_dict.get('model_name', '?')}"
    )

    # 防重复压缩: high-water mark — 同一tier只压缩一次
    _last_tier = _meta_dict.get("_ctx_last_tier", 0.0)

    # 遍历压缩tier(从最高优先级开始)
    for _tier_threshold, _tier_tail, _tier_label in _CTX_TIERS:
        if usage_ratio >= _tier_threshold > _last_tier:
            # 构建RemoveMessage列表: 保留head(2) + tail(_tier_tail)
            if len(messages) <= 2 + _tier_tail:
                break  # 消息太少,无法压缩

            _middle = messages[2 : len(messages) - _tier_tail]

            # CIC共识Fix 1: 级联安全删除
            # 确保AIMessage和其关联的ToolMessage同生共死,
            # 避免孤儿tool_call_id导致LLM API 400错误
            _candidate_ids = set()
            for _m in _middle:
                _mid = getattr(_m, "id", None)
                if _mid:
                    _candidate_ids.add(_mid)

            # 构建AIMessage→ToolMessage双向映射
            _ai_to_tools: Dict[str, List[str]] = {}
            _tool_to_ai: Dict[str, str] = {}
            _current_ai_id = None
            for _m in messages:
                if isinstance(_m, _AIMessage) and getattr(_m, "tool_calls", None):
                    _current_ai_id = getattr(_m, "id", None)
                    if _current_ai_id:
                        _ai_to_tools.setdefault(_current_ai_id, [])
                elif isinstance(_m, ToolMessage) and _current_ai_id:
                    _tm_id = getattr(_m, "id", None)
                    if _tm_id:
                        _ai_to_tools.setdefault(_current_ai_id, []).append(_tm_id)
                        _tool_to_ai[_tm_id] = _current_ai_id
                else:
                    _current_ai_id = None

            # 级联扩散: 删除集合必须在配对关系上闭合
            _changed = True
            while _changed:
                _changed = False
                for _mid in list(_candidate_ids):
                    # AI被删 → 其所有Tool必须删
                    if _mid in _ai_to_tools:
                        for _tid in _ai_to_tools[_mid]:
                            if _tid not in _candidate_ids:
                                _candidate_ids.add(_tid)
                                _changed = True
                    # Tool被删 → 其父AI及同父兄弟Tool必须删
                    if _mid in _tool_to_ai:
                        _parent = _tool_to_ai[_mid]
                        if _parent not in _candidate_ids:
                            _candidate_ids.add(_parent)
                            _changed = True
                        for _sib in _ai_to_tools.get(_parent, []):
                            if _sib not in _candidate_ids:
                                _candidate_ids.add(_sib)
                                _changed = True

            _removals = [_RemoveMessage(id=_rid) for _rid in _candidate_ids]

            if not _removals:
                break  # 无可删除的消息

            # 压缩后估算
            _kept = messages[:2] + messages[-_tier_tail:]
            _new_est = _estimate_tokens(_kept)

            logger.warning(
                f"[{task_id}] [Reflector] {_tier_label}级压缩({_tier_threshold:.0%}): "
                f"删除{len(_removals)}条, {estimated_tokens}→~{_new_est} tokens, "
                f"保留tail={_tier_tail}, 继续分析"
            )

            # 构建摘要: 已完成工具 + findings数 + 下一步指引
            _called = _extract_called_tools(messages)
            _digest = _build_findings_digest(state)
            # M2 R5: 注入successful_tools(覆盖率关键集合),防止LLM压缩后重复调用
            _ctx_successful = set(_meta_dict.get("_successful_tools", []))
            _ctx_successful |= _extract_successful_tools(messages)
            _ctx_succ_count = len(_ctx_successful)

            # CIC R8-S2: CRITICAL tier强制生成报告
            _is_critical = _tier_label == "CRITICAL"
            if _is_critical:
                _summary = (
                    f"[CONTEXT_COMPRESSED — CRITICAL级, 上下文已达极限]\n"
                    f"已成功工具({_ctx_succ_count}个,不要重复调用): "
                    f"{', '.join(sorted(_ctx_successful)[-50:]) if _ctx_successful else '无'}\n"
                    f"Findings摘要:\n{_digest[:1500]}\n"
                    f"⚠️ 系统指令: 上下文空间已达95%极限。你必须且只能在下一步调用 "
                    f"generate_report 工具生成最终报告。禁止调用任何其他工具。\n"
                    f"重要: 不要传入findings_json参数,系统将自动从持久化存储中读取全部findings。"
                )
            else:
                _summary = (
                    f"[CONTEXT_COMPRESSED — {_tier_label}级, 保留最近{_tier_tail}条]\n"
                    f"已成功工具({_ctx_succ_count}个,不要重复调用): "
                    f"{', '.join(sorted(_ctx_successful)[-50:]) if _ctx_successful else '无'}\n"
                    f"Findings摘要:\n{_digest[:1500]}\n"
                    f"完整数据在ArtifactRegistry中。继续执行未完成的分析工具。"
                )

            _new_meta = dict(_meta_dict)
            _new_meta["_ctx_compressed"] = True
            _new_meta["_ctx_last_tier"] = _tier_threshold
            _new_meta["_ctx_compress_count"] = _meta_dict.get("_ctx_compress_count", 0) + 1
            if _is_critical:
                _new_meta["_ctx_force_report"] = True
                # CIC-M1: CRITICAL时设置路由终止信号,防止agent二次OOM
                _new_meta["_routing_override"] = "END_CRITICAL"
            return {
                "iteration": iteration,
                # CIC-M1: CRITICAL时标记completing,区别于正常executing
                "status": "completing" if _is_critical else "executing",
                "should_continue": True,
                "messages": _removals + [HumanMessage(content=_summary)],
                "metadata": _new_meta,
            }
            # break not needed — return exits

    # 1c. Judge重试上限: 超过3次打回，强制PASS
    if judge_retries >= MAX_JUDGE_RETRIES:
        logger.warning(
            f"[{task_id}] [Reflector] Judge重试上限({MAX_JUDGE_RETRIES})已达, 强制PASS避免死循环"
        )
        new_metadata = dict(state.get("metadata", {}))
        new_metadata["judge_force_passed"] = True
        return {
            "iteration": iteration,
            "status": "completed",
            "should_continue": False,
            "should_terminate": True,
            "terminate_reason": f"Judge重试上限({MAX_JUDGE_RETRIES})已达, 强制完成",
            "metadata": new_metadata,
        }

    # ===== 防线1.5: 脱壳条件分支 (iter16 M1) =====
    called_tools = _extract_called_tools(messages)
    unpack_gate = _check_unpacking_gate(messages, called_tools)
    if unpack_gate is not None:
        # 加壳但未脱壳 → 强制打回Agent执行脱壳
        logger.warning(f"[{task_id}] [Reflector] 脱壳门控触发: {unpack_gate['feedback']}")
        new_metadata = dict(state.get("metadata", {}))
        new_metadata["unpack_gate_triggered"] = True
        return {
            "iteration": iteration,
            "status": "executing",
            "should_continue": True,
            "messages": [HumanMessage(content=unpack_gate["feedback"])],
            "metadata": new_metadata,
        }

    # ===== 防线2: LLM-as-Judge 评估 =====
    verdict = None

    # 提取Agent分析上下文
    findings = state.get("findings", [])
    agent_output = _extract_last_agent_output(messages)
    # G-65: 统一策略获取逻辑 — forced_strategy优先
    _r_metadata = state.get("metadata", {})
    _r_forced = _r_metadata.get("forced_strategy")
    if _r_forced and _r_forced in get_all_strategy_names():
        strategy = _r_forced
    else:
        strategy = (
            _r_metadata.get("apk_profile", {})
            .get("recommended_strategy", {})
            .get("strategy", "STANDARD_STATIC")
        )

    # 如果有judge_llm就使用LLM评估
    if judge_llm is not None:
        try:
            verdict = await _llm_judge_evaluate(
                judge_llm=judge_llm,
                strategy=strategy,
                called_tools=called_tools,
                findings=findings,
                agent_output=agent_output,
                task_id=task_id,
            )
        except Exception as e:
            logger.warning(f"[{task_id}] [Reflector] LLM Judge评估失败: {e}, 降级到静态规则")
            verdict = None

    # ===== 防线3: 静态规则回退 =====
    if verdict is None:
        verdict = _static_judge_evaluate(
            messages=messages,
            called_tools=called_tools,
            findings=findings,
            strategy=strategy,
        )

    # ===== 防线2.5: 覆盖率硬门控 (Dragon-BUG-B3) =====
    # 即使LLM Judge给了PASS，覆盖率不达标也强制打回
    from .judge_prompts import STRATEGY_MIN_TOOLS

    _min_tools_required = STRATEGY_MIN_TOOLS.get(strategy, 20)
    _unique_called = len(set(called_tools))
    _coverage_ratio = _unique_called / _min_tools_required if _min_tools_required > 0 else 1.0

    # M2 R5: 阈值60%→75% — 73%覆盖率时Judge不应PASS
    if verdict and verdict["verdict"] == "PASS" and _coverage_ratio < 0.75:
        logger.warning(
            f"[{task_id}] [Reflector] 覆盖率硬门控触发: "
            f"{_unique_called}/{_min_tools_required} ({_coverage_ratio:.0%}) < 75%, "
            f"覆盖LLM Judge PASS→NEEDS_MORE (threshold=75%)"
        )
        # 计算缺失的mandatory工具
        _static_result = _static_judge_evaluate(
            messages=messages,
            called_tools=called_tools,
            findings=findings,
            strategy=strategy,
        )
        _missing = _static_result.get("missing_tools", [])
        verdict = {
            "verdict": "NEEDS_MORE",
            "score": max(20, int(verdict.get("score", 0) * _coverage_ratio)),
            "missing_tools": _missing[:15],
            "weak_findings": verdict.get("weak_findings", []),
            "feedback": (
                f"覆盖率严重不足({_unique_called}/{_min_tools_required}={_coverage_ratio:.0%})。"
                f"需要调用更多工具: {', '.join(_missing[:5])}"
            ),
        }

    # ===== 防线2.6: 知识图谱交叉验证 (iter16 M3, 防幻觉) =====
    # G-191: 确保KG警告注入metadata并返回
    kg_metadata_patch: Dict[str, Any] = {}
    if verdict and verdict["verdict"] == "PASS":
        kg_warning = _cross_verify_with_knowledge(messages, called_tools, findings)
        if kg_warning:
            logger.info(f"[{task_id}] [Reflector] 知识图谱交叉验证警告: {kg_warning}")
            kg_metadata_patch["kg_cross_verify_warning"] = kg_warning

    # ===== 根据verdict决定流转 =====
    logger.info(
        f"[{task_id}] [Reflector] 评估结果: "
        f"verdict={verdict['verdict']}, score={verdict.get('score', '?')}, "
        f"feedback={verdict.get('feedback', '')}"
    )

    if verdict["verdict"] == "PASS":
        pass_result: Dict[str, Any] = {
            "iteration": iteration,
            "status": "completed",
            "should_continue": False,
            "should_terminate": True,
            "terminate_reason": f"质量达标 (score={verdict.get('score', 'N/A')})",
        }
        # G-191: 将KG交叉验证警告注入metadata(原先计算了但未返回)
        if kg_metadata_patch:
            merged = dict(state.get("metadata", {}))
            merged.update(kg_metadata_patch)
            pass_result["metadata"] = merged
        return pass_result
    if verdict["verdict"] == "TERMINATE":
        return {
            "iteration": iteration,
            "status": "completed",
            "should_continue": False,
            "should_terminate": True,
            "terminate_reason": f"Judge判定终止: {verdict.get('feedback', '')}",
        }
    # NEEDS_MORE
    # 注入反馈给Agent (类型安全)
    raw_missing = verdict.get("missing_tools")
    if not isinstance(raw_missing, list):
        raw_missing = [raw_missing] if isinstance(raw_missing, str) else []
    safe_missing = [str(x) for x in raw_missing if x]

    # iter17: 强制检查 generate_report 是否已调用
    # 如果未调用，覆盖反馈为明确的报告生成指令
    report_not_called = "generate_report" not in called_tools
    if report_not_called:
        # 无论Judge说什么,最关键的缺失是报告生成
        if "generate_report" not in safe_missing:
            safe_missing.insert(0, "generate_report")
        feedback_msg = (
            f"[Quality Judge] 分析质量不足(score={verdict.get('score', '?')})。"
            f"\n**关键缺失**: 你尚未调用 generate_report 生成安全报告！"
            f"\n必须立即调用 generate_report(workspace_id=..., findings_json=...) "
            f"生成最终安全报告。报告工具会聚合所有工具发现、计算风险评分、"
            f"映射MASVS类别。这是分析流程的必要终结步骤。"
            f"\n其他缺失Tool: {', '.join(safe_missing[1:]) if len(safe_missing) > 1 else '(无)'}"
        )
    else:
        # Fix 5: 注入具体未调用工具名，每次最多列出60个，分功能域
        _missing_display = safe_missing[:60] if safe_missing else []
        _detect = [t for t in _missing_display if t.startswith("detect_")]
        _audit = [t for t in _missing_display if t.startswith("audit_")]
        _analyze = [t for t in _missing_display if t.startswith("analyze_")]
        _scan = [t for t in _missing_display if t.startswith("scan_")]
        _other = [
            t
            for t in _missing_display
            if not any(t.startswith(p) for p in ("detect_", "audit_", "analyze_", "scan_"))
        ]
        _domain_hint = ""
        if _detect:
            _domain_hint += f"\n  检测类({len(_detect)}): {', '.join(_detect[:15])}"
        if _audit:
            _domain_hint += f"\n  审计类({len(_audit)}): {', '.join(_audit[:15])}"
        if _analyze:
            _domain_hint += f"\n  分析类({len(_analyze)}): {', '.join(_analyze[:15])}"
        if _scan:
            _domain_hint += f"\n  扫描类({len(_scan)}): {', '.join(_scan[:15])}"
        if _other:
            _domain_hint += f"\n  其他({len(_other)}): {', '.join(_other[:15])}"
        # M2 R5: 注入精确覆盖率数据,激活LLM自我修正
        feedback_msg = (
            f"[Quality Judge] 分析质量不足(score={verdict.get('score', '?')})。"
            f"\n📊 覆盖率: {_unique_called}/{_min_tools_required} ({_coverage_ratio:.0%}), "
            f"目标≥90%, 缺失{len(safe_missing)}个工具。"
            f"\n**立即调用以下未覆盖工具**(按功能域并行批量调用):{_domain_hint}"
            f"\n每次并行调用5-8个工具。workspace_path使用init_workspace返回的路径。"
            f"\n改进建议: {verdict.get('feedback', '请继续深入分析')}"
        )

    new_metadata = dict(state.get("metadata", {}))
    new_metadata["judge_retries"] = judge_retries + 1

    return {
        "iteration": iteration,
        "status": "executing",
        "should_continue": True,
        "messages": [HumanMessage(content=feedback_msg)],
        "metadata": new_metadata,
    }


# =============================================================================
# Reflector 辅助函数
# =============================================================================


def _cross_verify_with_knowledge(
    messages: list,
    called_tools: List[str],
    findings: list,
) -> Optional[str]:
    """
    知识图谱交叉验证 (iter16 M3, 防幻觉)。

    当分析完成(PASS)时,对比知识图谱中同一APK的历史分析记录:
    - 如果历史分析发现了critical漏洞但本次没发现 → 发出警告
    - 不阻塞主流程,仅记录到metadata

    Returns:
        None: 无历史数据或验证通过
        str: 交叉验证警告信息
    """
    import os

    # 获取APK包名(从profile ToolMessage中提取)
    apk_name = None
    for msg in messages:
        if not isinstance(msg, ToolMessage):
            continue
        name = getattr(msg, "name", "")
        if name != "generate_apk_profile":
            continue
        content = getattr(msg, "content", "") or ""
        try:
            data = json.loads(content) if isinstance(content, str) else content
            if isinstance(data, dict) and "data" in data:
                inner = data["data"]
                # data可能是嵌套JSON字符串
                if isinstance(inner, str):
                    try:
                        inner = json.loads(inner)
                    except (json.JSONDecodeError, TypeError):
                        inner = {}
                if isinstance(inner, dict):
                    manifest = inner.get("manifest", {})
                    if isinstance(manifest, str):
                        try:
                            manifest = json.loads(manifest)
                        except (json.JSONDecodeError, TypeError):
                            manifest = {}
                    apk_name = (
                        manifest.get("package_name", "") if isinstance(manifest, dict) else ""
                    )
            elif isinstance(data, dict):
                manifest = data.get("manifest", {})
                if isinstance(manifest, dict):
                    apk_name = manifest.get("package_name", "")
        except (json.JSONDecodeError, TypeError, AttributeError):
            pass
        if apk_name:
            break

    if not apk_name:
        return None

    # 查询知识图谱
    kg_store = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "..",
        "..",
        "..",
        "..",
        "data",
        "knowledge_graph.json",
    )
    if not os.path.exists(kg_store):
        return None

    try:
        from src.knowledge.knowledge_graph.entity_model import (
            EntityType,
            KnowledgeEntityManager,
            RelationshipType,
        )

        manager = KnowledgeEntityManager.load_from_json(kg_store)
    except Exception:
        return None

    # 查找同名APK的历史漏洞
    historical_criticals = []
    for entity in manager.find_entities_by_type(EntityType.BINARY_FILE):
        ename = entity.name.lower()
        if (
            apk_name.lower() in ename
            or apk_name.lower() in str(entity.properties.get("path", "")).lower()
        ):
            vulns = manager.get_related_entities(
                entity.id,
                direction="outgoing",
                rel_types=[RelationshipType.HAS_VULNERABILITY],
            )
            for v in vulns:
                severity = v.get_property("severity", "").lower()
                if severity in ("critical", "high"):
                    historical_criticals.append(v.name[:80])

    if not historical_criticals:
        return None

    # 检查当前分析是否覆盖了历史critical发现
    current_types = set()
    for f in findings:
        if isinstance(f, dict):
            current_types.add(str(f.get("type", "")).lower())
        elif isinstance(f, str):
            current_types.add(f.lower())

    # 对比: 如果历史有但当前没有
    missed = []
    for hc in historical_criticals[:5]:
        hc_lower = hc.lower()
        found = any(ct in hc_lower or hc_lower in ct for ct in current_types)
        if not found:
            missed.append(hc)

    if missed:
        return (
            f"知识图谱交叉验证: 历史分析中发现过以下高危漏洞但本次未检出: "
            f"{'; '.join(missed[:3])}。建议复查。"
        )
    return None


def _check_unpacking_gate(
    messages: list,
    called_tools: List[str],
) -> Optional[Dict[str, Any]]:
    """
    脱壳条件分支 (iter16 M1, R2 Critic强制条件)。

    检查APK画像是否检测到加壳,如果已加壳但尚未调用脱壳工具,
    强制返回NEEDS_MORE阻止流程跳过脱壳步骤。

    Returns:
        None: 未检测到加壳 或 已完成脱壳 → 继续正常流程
        Dict: 检测到加壳但未脱壳 → 强制NEEDS_MORE verdict
    """
    # 1. 在ToolMessage中查找generate_apk_profile的返回结果
    profile_result = None
    for msg in messages:
        if not isinstance(msg, ToolMessage):
            continue
        name = getattr(msg, "name", "")
        if name != "generate_apk_profile":
            continue
        content = getattr(msg, "content", "") or ""
        if not content:
            continue
        # 解析JSON (工具返回StandardToolOutput格式)
        try:
            data = json.loads(content) if isinstance(content, str) else content
            # StandardToolOutput格式: {"status":"success","data":{...}}
            if isinstance(data, dict) and "data" in data:
                profile_result = data["data"]
                # data可能是嵌套JSON字符串
                if isinstance(profile_result, str):
                    try:
                        profile_result = json.loads(profile_result)
                    except (json.JSONDecodeError, TypeError):
                        profile_result = {}
            elif isinstance(data, dict):
                profile_result = data
        except (json.JSONDecodeError, TypeError):
            # 可能是纯文本格式,尝试提取packer信息
            if '"packer"' in content and '"detected"' in content:
                try:
                    import re

                    packer_match = re.search(
                        r'"packer"\s*:\s*\{[^}]*"detected"\s*:\s*(true|false)',
                        content,
                        re.IGNORECASE,
                    )
                    if packer_match:
                        profile_result = {
                            "packer": {"detected": packer_match.group(1).lower() == "true"}
                        }
                except Exception:
                    pass
        if profile_result:
            break

    # 2. 如果没有APK画像,跳过检查(profile还没生成)
    if not profile_result:
        return None

    # 3. 检查是否加壳
    packer_info = profile_result.get("packer", {})
    if not isinstance(packer_info, dict):
        return None

    is_packed = packer_info.get("detected", False)
    if not is_packed:
        return None

    packer_name = packer_info.get("name", "unknown")

    # 4. 检查是否已调用脱壳工具
    unpack_tools = {"execute_auto_unpack", "generate_anti_detection_bypass"}
    called_set = set(called_tools)
    called_unpack = unpack_tools & called_set

    if called_unpack:
        # 已调用至少一个脱壳工具,门控通过
        logger.info(f"[UnpackingGate] 加壳({packer_name})已处理: called={called_unpack}")
        return None

    # 5. 加壳但未脱壳 → 强制NEEDS_MORE
    logger.warning(
        f"[UnpackingGate] 检测到加壳({packer_name})但未调用脱壳工具! 强制要求先脱壳再继续静态分析"
    )
    return {
        "verdict": "NEEDS_MORE",
        "score": 20,
        "missing_tools": [
            "execute_auto_unpack",
            "generate_anti_detection_bypass",
        ],
        "feedback": (
            f"[脱壳条件分支] 检测到APK使用{packer_name}加壳保护,"
            f"必须先调用以下工具完成脱壳再进行深度静态分析:\n"
            f"1. execute_auto_unpack — 自动脱壳(frida-dexdump/ClassLoader/静态DEX)\n"
            f"2. generate_anti_detection_bypass — 生成反检测bypass脚本\n"
            f"跳过脱壳会导致静态分析结果无意义(只能看到壳代码)。"
        ),
    }


async def _llm_judge_evaluate(
    judge_llm: BaseChatModel,
    strategy: str,
    called_tools: List[str],
    findings: list,
    agent_output: str,
    task_id: str,
) -> Dict[str, Any]:
    """使用LLM评估分析质量"""
    human_prompt = build_judge_prompt(
        strategy=strategy,
        called_tools=called_tools,
        findings=findings,
        agent_output=agent_output,
    )

    judge_messages = [
        SystemMessage(content=JUDGE_SYSTEM_PROMPT),
        HumanMessage(content=human_prompt),
    ]

    response = await judge_llm.ainvoke(judge_messages)
    content = response.content or ""

    # 解析JSON (正则提取，兼容大小写和格式变体)
    import re

    try:
        result = json.loads(content)
    except json.JSONDecodeError:
        match = re.search(
            r"```(?:json)?\s*(.*?)\s*```",
            content,
            re.IGNORECASE | re.DOTALL,
        )
        if match:
            json_str = match.group(1).strip()
            result = json.loads(json_str)
        else:
            raise ValueError(f"Judge输出无法解析为JSON: {content[:200]}")

    # G-190: 验证必要字段 — 缺失/无效verdict安全默认为NEEDS_MORE
    # 原先默认"PASS"会导致LLM返回格式不完整时分析被过早终止
    verdict = result.get("verdict", "NEEDS_MORE")
    if verdict not in ("PASS", "NEEDS_MORE", "TERMINATE"):
        logger.warning(f"[{task_id}] [LLM-Judge] 无效verdict '{verdict}', 安全降级为NEEDS_MORE")
        verdict = "NEEDS_MORE"

    logger.info(f"[{task_id}] [LLM-Judge] verdict={verdict}, score={result.get('score', '?')}")

    return {
        "verdict": verdict,
        "score": result.get("score", 0),
        "missing_tools": result.get("missing_tools", []),
        "weak_findings": result.get("weak_findings", []),
        "feedback": result.get("feedback", ""),
    }
