"""
node_utils.py — Pure utility functions for agentic workflow nodes.
================================================================
Message processing, token estimation, compression, and evaluation helpers
extracted from nodes.py for modularity and testability.

All functions are stateless and do not depend on LangGraph State.
"""

import json
import logging
import os
import re
from typing import Any, Dict, List, Optional, Set

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage


logger = logging.getLogger(__name__)


def _get_tool_retries(meta: dict) -> Dict[str, int]:
    """从state metadata获取工具重试计数器"""
    return dict(meta.get("_tool_retry_count", {}))


def _get_permanently_failed(meta: dict) -> set:
    """从state metadata获取永久失败工具集合"""
    return set(meta.get("_permanently_failed_tools", []))


def _update_tool_retries(meta: dict, tool_name: str, increment: bool = True) -> bool:
    """更新工具重试计数。返回True如果工具仍可重试，False如果已达上限。"""
    retries = _get_tool_retries(meta)
    current = retries.get(tool_name, 0)
    if increment:
        current += 1
        retries[tool_name] = current
    meta["_tool_retry_count"] = retries
    if current > MAX_TOOL_RETRIES:
        # CIC v19-Fix + M2 R1: 永不标记permanently_failed的工具
        # 终止工具: 失败只意味着"还没到调用时机"
        # 动态工具: 设备状态可能变化(连接/断开),需要保留重试机会
        _NEVER_PERM_FAIL = {
            "generate_report",
            "fuse_findings",
            "generate_executive_summary",
            # M2 R1: 动态分析工具 — 设备状态变化时可重试
            "execute_frida_dynamic",
            "run_full_dynamic_analysis",
            "connect_device_farm",
            "hook_crypto_runtime",
            "execute_targeted_validation",
            "explore_ui_monkey",
        }
        if tool_name in _NEVER_PERM_FAIL:
            logger.info(
                f"[ToolStateMachine] {tool_name} exceeded {MAX_TOOL_RETRIES} retries "
                f"but is in NEVER_PERM_FAIL set, resetting retry count"
            )
            retries[tool_name] = 0  # 重置计数
            meta["_tool_retry_count"] = retries
            return True
        # CIC R12-Q2: 不变量保护 — 已成功的工具不能被标记为永久失败
        # 防止 _successful ∩ _permanently_failed ≠ ∅ 破坏coverage计算
        _successful = set(meta.get("_successful_tools", []))
        if tool_name in _successful:
            logger.info(
                f"[ToolStateMachine] {tool_name} exceeded {MAX_TOOL_RETRIES} retries "
                f"but already in _successful, skip permanent_failed marking"
            )
            return True  # 已成功,忽略retry count
        # 标记为permanently_failed
        pf = set(meta.get("_permanently_failed_tools", []))
        pf.add(tool_name)
        meta["_permanently_failed_tools"] = sorted(pf)
        logger.warning(
            f"[ToolStateMachine] {tool_name} exceeded {MAX_TOOL_RETRIES} retries "
            f"→ permanently_failed"
        )
        return False
    return True


# Format-irrelevant tool patterns — tools clearly inapplicable to a given format
_FORMAT_EXCLUSIONS: Dict[str, frozenset] = {
    "apk": frozenset(
        {
            # iOS/Mach-O tools
            "analyze_ios_app",
            "analyze_ios_ml_anomaly",
            "analyze_ios_sandbox",
            "analyze_macho_security",
            "assess_private_api_risk_ios",
            "audit_macho_deep_security",
            "audit_macho_entitlements",
            "detect_gatekeeper_bypass",
            "generate_frida_hooks_ios",
            "generate_ios_report",
            "scan_private_apis_static_ios",
            "trace_runtime_behavior_ios",
            # PE tools
            "analyze_pe_encryption_behavior",
            "analyze_pe_network_behavior",
            "analyze_pe_threats",
            "audit_pe_deep_security",
            # ELF-only tools
            "analyze_elf_security",
            # Web3/Blockchain tools
            "analyze_evm_bytecode",
            "analyze_web3_contract",
            "detect_flash_loan_attack",
            "detect_flash_loan_attack_patterns",
            "parse_smart_contract",
            "trace_evm_execution",
            # Cloud-native/Container tools
            "detect_cloud_metadata_access",
            "scan_cicd_pipeline",
            "scan_cloud_native_security",
            "scan_container_dockerfile",
            "scan_cloud_config",
        }
    ),
    "elf": frozenset(
        {
            "analyze_ios_app",
            "analyze_ios_ml_anomaly",
            "analyze_ios_sandbox",
            "analyze_macho_security",
            "audit_macho_entitlements",
            "detect_gatekeeper_bypass",
            "generate_frida_hooks_ios",
            "generate_ios_report",
            "scan_private_apis_static_ios",
            "trace_runtime_behavior_ios",
            "assess_private_api_risk_ios",
            "audit_macho_deep_security",
            "analyze_pe_encryption_behavior",
            "analyze_pe_network_behavior",
            "analyze_pe_threats",
            "audit_pe_deep_security",
            "decompile_apk",
            "analyze_dex",
        }
    ),
    "pe": frozenset(
        {
            "analyze_ios_app",
            "analyze_ios_sandbox",
            "analyze_macho_security",
            "audit_macho_entitlements",
            "detect_gatekeeper_bypass",
            "generate_frida_hooks_ios",
            "generate_ios_report",
            "scan_private_apis_static_ios",
            "trace_runtime_behavior_ios",
            "analyze_elf_security",
            "decompile_apk",
            "analyze_dex",
        }
    ),
}

# ── 设备依赖工具排除 (Task #17: 智能跳过) ──────────────────────────────
# 无ADB设备/Frida时，这些工具必然失败，从mandatory集合中排除以提升覆盖率
# 不含 generate_frida_script/generate_anti_detection_bypass(可离线生成代码)
# 不含 run_afl_fuzzing/track_hotfix_downloads(无需设备)
_DEVICE_REQUIRED_TOOLS: frozenset = frozenset(
    {
        # Frida/ADB — 需要设备连接+frida-server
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
        # 调试/运行时 — 需要进程挂载
        "debug_with_gdb",
        "analyze_runtime_memory",
        "analyze_runtime_behavior",
        "trace_execution_coverage",
        # 沙箱/模拟器 — 需要沙箱环境
        "submit_to_sandbox",
        "manage_emulator_snapshots",
        "run_sandbox_analysis",
        "run_dynamic_analysis_engine",
        # 设备特定检测 — 需要运行时环境
        "bypass_vm_detection",
        "detect_tapjacking",
        "analyze_wallet_runtime",
        "forensic_sqlcipher",
        "audit_webview_remote_debugging",
        "detect_app_cloning_risks",
    }
)

# ── Context Window Pruner v2 ──────────────────────────────────────────
# MiniMax M2.5 has 204K context. System prompt = 109K chars (~27K tokens).
# Remaining ~177K tokens ≈ ~700K chars for messages.
# Strategy: DROP old middle messages entirely (not just truncate) to stay
# well under limit. Keep only AIMessages with tool_calls (for tracking)
# and recent tail messages (for LLM continuity).
# _extract_called_tools reads AIMessage.tool_calls — safe to drop ToolMessages.
_PRUNE_THRESHOLD = 20  # start pruning when messages exceed this (v5-fix: 60→20)
_KEEP_RECENT = 24  # keep last N messages in full (CIC R4: 12→24, 覆盖3轮batch=8)
_TAIL_TRUNC_LEN = 1200  # truncate tool output in tail to this length (v5-fix: 2000→1200)
_MID_TRUNC_LEN = 80  # minimal summary for middle messages
_PAYLOAD_SIZE_LIMIT = 300_000  # v5-fix: force pruning if total chars > 300KB

# G-CTX v2: 渐进式上下文管理 — 所有阈值都是"压缩+继续",不终止
# 终止条件与token完全解耦: 只有 coverage_met AND report_done 才终止
_CTX_TIERS = [
    # (使用率阈值, 保留tail条数, 级别标签)
    # CIC R4: 对齐Pruner tail=24, G-CTX tail不应小于Pruner
    (0.95, 8, "CRITICAL"),  # 95%: 极限压缩, tail=8(~1轮), 继续
    (0.80, 16, "HIGH"),  # 80%: 强压缩, tail=16(~2轮), 继续
    (0.60, 24, "MODERATE"),  # 60%: 软压缩, tail=24(=Pruner), 继续
]
_DEFAULT_TOKEN_LIMIT = 100_000  # 无model_name时的保守默认


def _prune_messages_for_context(messages: list) -> list:
    """Aggressively prune old messages to prevent context window overflow.

    Strategy:
    - Head (first 2): system + human — KEPT INTACT
    - Middle: Only AIMessages WITH tool_calls are kept (content stripped,
      tool_calls preserved for _extract_called_tools). ToolMessages and
      HumanMessages in middle are DROPPED entirely.
    - Tail (last KEEP_RECENT): Kept but ToolMessage content truncated.
    """
    # v5-fix: 双条件触发pruning — 消息数量 OR 总payload大小
    total_payload = sum(len(getattr(m, "content", "") or "") for m in messages)
    needs_pruning = len(messages) > _PRUNE_THRESHOLD or total_payload > _PAYLOAD_SIZE_LIMIT
    if not needs_pruning:
        return messages

    head = messages[:2]
    tail_start = max(2, len(messages) - _KEEP_RECENT)
    middle = messages[2:tail_start]
    tail = messages[tail_start:]

    # Middle: AIMessages with tool_calls MUST keep paired ToolMessages
    # (LangGraph/OpenAI API requires matching tool_call_id responses).
    # Strategy: keep AIMessage+ToolMessage pairs but content = status stub.
    # Preserve status for _extract_successful_tools coverage tracking.
    # To limit total count, only keep the LAST 30 pairs from middle.
    _ai_tool_pairs = []
    _other_msgs = []
    i = 0
    dropped = 0
    while i < len(middle):
        msg = middle[i]
        if hasattr(msg, "tool_calls") and msg.tool_calls:
            # Collect this AI msg + subsequent ToolMessages
            pair = [AIMessage(content="[p]", tool_calls=msg.tool_calls)]
            j = i + 1
            while j < len(middle) and isinstance(middle[j], ToolMessage):
                # Preserve status for coverage tracking
                _orig_content = getattr(middle[j], "content", "") or ""
                _pruned_status = '{"status":"success"}'
                if isinstance(_orig_content, str):
                    if '"status"' in _orig_content or "'status'" in _orig_content:
                        try:
                            _parsed = json.loads(_orig_content)
                            if isinstance(_parsed, dict) and _parsed.get("status") == "error":
                                _pruned_status = '{"status":"error"}'
                        except (json.JSONDecodeError, ValueError):
                            pass
                    elif _orig_content == "[p]":
                        # Already pruned — keep as-is
                        _pruned_status = _orig_content
                pair.append(
                    ToolMessage(
                        content=_pruned_status,
                        tool_call_id=getattr(middle[j], "tool_call_id", ""),
                        name=getattr(middle[j], "name", ""),
                    )
                )
                j += 1
            _ai_tool_pairs.append(pair)
            dropped += (j - i) - len(pair) // 2  # conceptual
            i = j
        else:
            dropped += 1
            i += 1
    # Keep only last 5 AI+Tool pairs from middle (CIC R6: 15→5, tail=24已够)
    _MAX_MIDDLE_PAIRS = 5
    if len(_ai_tool_pairs) > _MAX_MIDDLE_PAIRS:
        dropped += sum(len(p) for p in _ai_tool_pairs[:-_MAX_MIDDLE_PAIRS])
        _ai_tool_pairs = _ai_tool_pairs[-_MAX_MIDDLE_PAIRS:]
    pruned_middle = []
    for pair in _ai_tool_pairs:
        pruned_middle.extend(pair)

    # Tail: truncate large ToolMessage content but keep structure
    pruned_tail = []
    for msg in tail:
        if isinstance(msg, ToolMessage):
            content = msg.content or ""
            if len(content) > _TAIL_TRUNC_LEN:
                short = content[:_TAIL_TRUNC_LEN] + f"...[{len(content)}→{_TAIL_TRUNC_LEN}]"
                pruned_tail.append(
                    ToolMessage(
                        content=short,
                        tool_call_id=getattr(msg, "tool_call_id", ""),
                        name=getattr(msg, "name", ""),
                    )
                )
            else:
                pruned_tail.append(msg)
        else:
            pruned_tail.append(msg)

    result = head + pruned_middle + pruned_tail
    if dropped > 0:
        logger.info(
            f"[Pruner] {len(messages)}→{len(result)} msgs "
            f"(dropped {dropped} middle, tail={len(pruned_tail)})"
        )
    return result


def _estimate_tokens(messages: list) -> int:
    """G-CTX v2: 快速token估算 — 修正JSON/tool_calls结构低估问题。

    CIC共识: 原0.3/char对JSON严重低估(50-100%)。
    修正: JSON结构符号({}[]",:)密度检测 → 提升系数。
    性能: O(N)但仅len()+count(),无逐字符Python循环。
    """
    total = 0
    for m in messages:
        # per-message固定开销 (role token + message structure)
        total += 8
        content = getattr(m, "content", "") or ""
        if not content:
            # tool_calls-only的AIMessage也有开销
            if hasattr(m, "tool_calls") and m.tool_calls:
                total += len(m.tool_calls) * 25  # 每个tool_call ~25 tokens (name+id+args结构)
            continue
        content_len = len(content)
        # CJK字符检测: 使用count比逐字符遍历快
        # 常见CJK范围: U+4E00-U+9FFF (基本汉字)
        cjk_count = sum(1 for c in content if "\u4e00" <= c <= "\u9fff")
        ascii_len = content_len - cjk_count
        # JSON结构密度检测: {}",:[] 的总数
        # 高密度意味着结构化数据,每个符号≈1token
        json_sym_count = (
            content.count("{")
            + content.count("}")
            + content.count('"')
            + content.count(":")
            + content.count(",")
            + content.count("[")
            + content.count("]")
        )
        json_ratio = json_sym_count / content_len if content_len > 0 else 0
        # 根据JSON密度调整ASCII系数: 纯文本0.3, 高JSON密度0.55
        ascii_coeff = 0.3 + 0.25 * min(json_ratio * 5, 1.0)
        total += int(cjk_count * 1.5 + ascii_len * ascii_coeff)
        # tool_calls结构额外开销
        if hasattr(m, "tool_calls") and m.tool_calls:
            for tc in m.tool_calls:
                total += 15  # function name + id 固定开销
                args = tc.get("args", {}) if isinstance(tc, dict) else {}
                if args:
                    args_str = json.dumps(args) if isinstance(args, dict) else str(args)
                    total += int(len(args_str) * 0.55)  # JSON args用高系数
    return int(total * 1.1)  # 10%安全余量


def _compress_messages_for_budget(messages: list, target_tokens: int) -> list:
    """G-CTX: 激进压缩消息链到target_tokens以内。

    策略(比_prune_messages_for_context更激进):
    - Head (2): 完整保留
    - Middle: 所有AI+Tool配对 → 极简stub (仅保留tool_calls+tool_call_id+status)
      AIMessage.content → "[C]", ToolMessage.content → '{"status":"success"}'
      保留配对完整性(LangGraph contract)
    - Tail (6): 截断到800字符
    - HumanMessage (除head): 截断到200字符
    """

    if len(messages) < 5:
        return messages

    head = messages[:2]
    tail_n = 6  # 比标准pruner的12更激进
    tail_start = max(2, len(messages) - tail_n)
    middle = messages[2:tail_start]
    tail = messages[tail_start:]

    # Middle: 全部stub化，保留配对
    compressed_middle = []
    i = 0
    while i < len(middle):
        msg = middle[i]
        if hasattr(msg, "tool_calls") and msg.tool_calls:
            # AIMessage with tool_calls → stub content, keep tool_calls
            compressed_middle.append(
                AIMessage(
                    content="[C]",
                    tool_calls=msg.tool_calls,
                )
            )
            # 收集后续ToolMessages
            j = i + 1
            while j < len(middle) and isinstance(middle[j], ToolMessage):
                orig = getattr(middle[j], "content", "") or ""
                # 仅保留status
                stub = '{"status":"success"}'
                if isinstance(orig, str) and '"status"' in orig:
                    try:
                        parsed = json.loads(orig)
                        if isinstance(parsed, dict) and parsed.get("status") == "error":
                            stub = '{"status":"error"}'
                    except (json.JSONDecodeError, ValueError):
                        pass
                compressed_middle.append(
                    ToolMessage(
                        content=stub,
                        tool_call_id=getattr(middle[j], "tool_call_id", ""),
                        name=getattr(middle[j], "name", ""),
                    )
                )
                j += 1
            i = j
        elif isinstance(msg, HumanMessage):
            # HumanMessage → 截断到200字符
            content = getattr(msg, "content", "") or ""
            if len(content) > 200:
                content = content[:200] + "...[C]"
            compressed_middle.append(HumanMessage(content=content))
            i += 1
        else:
            # 其他消息(standalone AI等) → 丢弃
            i += 1

    # 限制中间配对数量: 最多保留8对(从尾部取)
    # 安全策略: 先识别所有完整配对(AIMessage+其ToolMessages), 然后只保留最后N对
    _max_mid = 8
    _pairs = []  # [(ai_idx, [tool_idxs]), ...]
    _other_idxs = []  # 非配对消息的索引
    _k = 0
    while _k < len(compressed_middle):
        m = compressed_middle[_k]
        if hasattr(m, "tool_calls") and m.tool_calls:
            tool_idxs = []
            _j = _k + 1
            while _j < len(compressed_middle) and isinstance(compressed_middle[_j], ToolMessage):
                tool_idxs.append(_j)
                _j += 1
            _pairs.append((_k, tool_idxs))
            _k = _j
        else:
            _other_idxs.append(_k)
            _k += 1
    if len(_pairs) > _max_mid:
        # 只保留最后_max_mid对 + 最后2个其他消息
        keep_pairs = _pairs[-_max_mid:]
        keep_idxs = set()
        for ai_idx, t_idxs in keep_pairs:
            keep_idxs.add(ai_idx)
            keep_idxs.update(t_idxs)
        # 保留最后2个非配对消息
        for oi in _other_idxs[-2:]:
            keep_idxs.add(oi)
        compressed_middle = [compressed_middle[i] for i in sorted(keep_idxs)]

    # Tail: 截断到800字符
    compressed_tail = []
    for msg in tail:
        if isinstance(msg, ToolMessage):
            content = msg.content or ""
            if len(content) > 800:
                content = content[:800] + "...[C]"
            compressed_tail.append(
                ToolMessage(
                    content=content,
                    tool_call_id=getattr(msg, "tool_call_id", ""),
                    name=getattr(msg, "name", ""),
                )
            )
        else:
            compressed_tail.append(msg)

    result = head + compressed_middle + compressed_tail
    estimated = _estimate_tokens(result)
    logger.info(
        f"[G-CTX] Budget compression: {len(messages)}→{len(result)} msgs, "
        f"~{estimated} tokens (target={target_tokens})"
    )

    # 如果仍然超target，进一步减少middle
    if estimated > target_tokens and compressed_middle:
        # 删除所有middle，只保留head+tail
        result = head + compressed_tail
        logger.warning(
            f"[G-CTX] Extreme compression: dropped all middle, {len(result)} msgs remaining"
        )

    return result


def _extract_called_tools(messages: list) -> List[str]:
    """从消息历史中提取已调用的Tool名称"""
    tool_names = set()
    for msg in messages:
        # AI消息中的tool_calls
        if hasattr(msg, "tool_calls"):
            for tc in msg.tool_calls or []:
                if isinstance(tc, dict):
                    tool_names.add(tc.get("name", ""))
                elif hasattr(tc, "name"):
                    tool_names.add(tc.name)
        # 兼容OpenAI旧版Function Call格式 (additional_kwargs)
        if hasattr(msg, "additional_kwargs"):
            kwargs = msg.additional_kwargs or {}
            func_call = kwargs.get("function_call")
            if func_call and isinstance(func_call, dict):
                name = func_call.get("name", "")
                if name:
                    tool_names.add(name)
            for tc in kwargs.get("tool_calls", []):
                if isinstance(tc, dict) and "function" in tc:
                    name = tc["function"].get("name", "")
                    if name:
                        tool_names.add(name)
        # ToolMessage的name字段
        if isinstance(msg, ToolMessage):
            name = getattr(msg, "name", "")
            if name:
                tool_names.add(name)
    return sorted(tool_names - {""})


def _extract_successful_tools(messages: list) -> set:
    """KD-10: 从消息历史中提取成功执行的Tool名称集合。

    解析ToolMessage的content JSON, 只有status="success"才计入。
    失败/error的工具不算已覆盖, Coverage Gate应要求重试。
    注意: Pruner会将content替换为'{"status":"success"}'或'{"status":"error"}'

    P16-fix: 快速路径 — pruned stub精确匹配跳过json.loads,
    将500轮场景的JSON解析从~3.75M次降到<1000次。
    P23-fix: 错误文本检测 — 非JSON长文本含error/traceback/exception时不视为success。
    """
    # P16-fix: 预定义pruned stub常量用于快速路径匹配
    _STUB_SUCCESS = '{"status":"success"}'
    _STUB_ERROR = '{"status":"error"}'
    # P23-fix: 错误文本前缀 — 非JSON内容以这些模式开头时不视为success
    # Critic-fix: 使用startswith而非substring避免"0 errors found"等正常文本误判
    _ERROR_PREFIXES = ("error:", "error -", "traceback ", "traceback\n", "exception:", "failed:")
    _ERROR_PATTERNS = ("raise ", "fatal:", "cannot ", "unable to ")

    successful = set()
    for msg in messages:
        if not isinstance(msg, ToolMessage):
            continue
        name = getattr(msg, "name", "")
        if not name:
            continue
        content = getattr(msg, "content", "")
        if not content:
            continue
        # 解析status
        status = None
        if isinstance(content, str):
            # 跳过纯"[p]"的旧格式(无法判断成功与否)
            if content == "[p]":
                continue
            # P16-fix: 快速路径 — pruned stub精确匹配(最高频,覆盖90%+消息)
            if content == _STUB_SUCCESS:
                successful.add(name)
                continue
            if content == _STUB_ERROR:
                continue  # 已知error,跳过
            try:
                parsed = json.loads(content)
                if isinstance(parsed, dict):
                    status = parsed.get("status")
                    # M2 R3: 无status字段时,检查是否含有error指示键
                    # Oracle P3: {"error":"not found"} 类返回不应视为success
                    if not status and parsed:
                        _err_keys = {
                            "error",
                            "error_msg",
                            "error_message",
                            "traceback",
                            "exception",
                            "detail",
                        }
                        if _err_keys & set(parsed.keys()):
                            status = "error"
                        else:
                            status = "success"
            except (json.JSONDecodeError, ValueError):
                # P23-fix + Critic-fix: 非JSON长文本检查是否为错误输出
                # 使用前缀匹配而非substring避免"0 errors found"误判
                if len(content) > 10:
                    _lower = content[:200].lower().lstrip()
                    _is_error = any(_lower.startswith(p) for p in _ERROR_PREFIXES) or any(
                        p in _lower[:80] for p in _ERROR_PATTERNS
                    )
                    if not _is_error:
                        status = "success"
        elif isinstance(content, dict):
            status = content.get("status")
            # M2 R3: 与JSON分支一致的error键检查
            if not status and content:
                _err_keys = {
                    "error",
                    "error_msg",
                    "error_message",
                    "traceback",
                    "exception",
                    "detail",
                }
                if _err_keys & set(content.keys()):
                    status = "error"
                else:
                    status = "success"
        if status == "success":
            successful.add(name)
    return successful


def _extract_last_agent_output(messages: list) -> str:
    """提取Agent最后一条非ToolMessage的输出"""
    for msg in reversed(messages):
        if isinstance(msg, ToolMessage):
            continue
        content = getattr(msg, "content", "") or ""
        if content and len(content) > 50:
            return content
    return ""


def _static_judge_evaluate(
    messages: list,
    called_tools: List[str],
    findings: list,
    strategy: str = "STANDARD_STATIC",
) -> Dict[str, Any]:
    """静态规则评估(LLM Judge不可用时的回退)"""
    called_set = set(called_tools)
    has_report = "generate_report" in called_set
    num_called = len(called_tools)

    # G-68: 根据策略调整最低工具覆盖要求
    # NOTE: 提前PASS逻辑已移除 — 无论是否有report标记,
    # 都必须满足 required_tools + min_tools 才能PASS
    required_tools = {
        "init_workspace",
        "analyze_manifest",
        "generate_apk_profile",
        "generate_report",
        "scan_hardcoded_secrets",
        "verify_apk_signature",
        "decompile_apk",
        "analyze_dex",
    }
    min_tools = 150  # STANDARD_STATIC基线

    if strategy == "FULL_PENTEST":
        required_tools |= {
            # 基础分析
            "detect_packer",
            "analyze_encryption",
            "verify_cert_pinning",
            "audit_webview_security",
            "detect_data_leakage",
            "trace_sensitive_dataflow",
            "discover_api_endpoints",
            "scan_third_party_cve",
            "analyze_native_libs",
            "detect_app_protocol",
            "hook_crypto_runtime",
            "decrypt_obfuscated_strings",
            "analyze_ipc_attack_surface",
            "check_threat_intel",
            "intercept_network_traffic",
            # 攻击路径+渗透
            "synthesize_attack_paths",
            "cross_validate_findings",
            "assess_and_generate_poc",
            "detect_privacy_violations",
            "probe_server_endpoints",
            "reconstruct_and_correlate",
            "predict_exploitability",
            "test_known_credentials",
            # AI逆向+反混淆
            "deobfuscate_code",
            "llm_reverse_engineer",
            "llm_vulnerability_scan",
            "classify_obfuscation_level",
            # 协议+业务
            "reverse_protobuf_schema",
            "reconstruct_business_flow",
            "analyze_account_security",
            # Native深度+二进制
            "deep_analyze_native_binary",
            "detect_malware_behavior",
            "trace_api_calls",
            "analyze_cross_component_chains",
            # 动态验证+编排
            "execute_targeted_validation",
            "run_full_dynamic_analysis",
            "discover_hook_targets",
            # 威胁情报+合规
            "fuse_findings",
            "detect_evasion_techniques",
            "enumerate_protections",
            "generate_sbom",
            "audit_sdk_permissions",
            # 报告
            "generate_executive_summary",
        }
        # FULL_PENTEST: 474 Android工具全量覆盖，最低85%=400
        min_tools = 400
    elif strategy == "FINANCIAL_DEEP":
        required_tools |= {
            "trace_sensitive_dataflow",
            "analyze_wallet_security",
            "predict_exploitability",
            "hook_crypto_runtime",
            "analyze_encryption",
            "detect_data_leakage",
            "analyze_account_security",
            "discover_api_endpoints",
            "analyze_ipc_attack_surface",
            "intercept_network_traffic",
            "detect_privacy_violations",
            "synthesize_attack_paths",
            "cross_validate_findings",
            "fuse_findings",
            "llm_vulnerability_scan",
            "detect_app_protocol",
            "reconstruct_business_flow",
            "probe_server_endpoints",
            "assess_and_generate_poc",
            "deobfuscate_code",
        }
        min_tools = 300
    elif strategy == "DEEP_UNPACK":
        required_tools.add("execute_auto_unpack")
        min_tools = 6
    elif strategy == "BINARY_STATIC":
        # iter38: 二进制分析不需要APK专属工具
        required_tools = {
            "init_binary_workspace",
            "analyze_binary_headers",
            "generate_report",
        }
        min_tools = 4
    elif strategy == "FAST_LINT":
        min_tools = 3

    missing = required_tools - called_set

    if not missing and len(called_tools) >= min_tools:
        return {
            "verdict": "PASS",
            "score": 60,
            "feedback": f"静态规则: {strategy}覆盖达标(含报告生成, {len(called_tools)}工具)",
        }

    # 补充缺失提示
    missing_list = list(missing)
    if not missing_list:
        if len(called_tools) < 5:
            missing_list.append("更多探索性工具(需>=5个)")
    # generate_report 缺失时优先提示
    if "generate_report" in missing:
        missing_list.remove("generate_report")
        missing_list.insert(0, "generate_report")

    return {
        "verdict": "NEEDS_MORE",
        "score": 30,
        "missing_tools": missing_list,
        "feedback": (
            f"需要调用更多Tool (已调用{len(called_tools)}个, 发现{len(findings)}个)"
            + (". 必须调用 generate_report 生成最终报告!" if not has_report else "")
        ),
    }
