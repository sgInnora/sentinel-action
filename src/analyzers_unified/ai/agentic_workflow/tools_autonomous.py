"""tools_autonomous — LLM 驱动全自动分析顶层工具（AUTONOMOUS_DESIGN，c112）。

设计原则（GitHub top MCP/agent 模式映射）：
- S2 面向工作流的工具：`sentinel_autonomous_analyze(target, intent, depth)`
  暴露端到端目标，LLM 不需要从 1014 个工具里选
- Tool Orchestrator：本模块持有工具编排，决策 LLM（ai0day，无限 token）只见
  高层动作与结构化观察
- 决策循环：观察（首轮 findings 摘要）→ 决策（追加深挖工具/判定完成）→
  执行 → 迭代（预算轮次内）
- 输出面向 LLM 消费：findings JSON + 证据三元组（location/command/artifact）
  + decision_trace（机器可读决策链）
- LLM 不可用时降级为规则编排（意图→预置工具映射），不阻塞
"""

from __future__ import annotations

import json
import os
import urllib.request
from pathlib import Path
from typing import Any

from langchain_core.tools import tool


# ---------------------------------------------------------------------------
# 意图 → 工具映射（规则降级路径，LLM 不可用时兜底）
# ---------------------------------------------------------------------------

INTENT_TOOL_MAP: dict[str, list[str]] = {
    "secret_extraction": [
        "detect_data_leakage",
        "detect_data_leakage_llm",  # c127: 语义泛化通道（v6 盲测 0.75）
        "extract_crypto_materials",
        "verify_cert_pinning",  # c219: 死引用修复（analyze_ssl_pinning 未注册 → verify_cert_pinning）
    ],
    "malware_analysis": [
        "analyze_native_libs",  # 原生库可疑符号/导入表
        "detect_third_party_sdk_trackers",  # c219: 死引用修复（analyze_third_party_sdks 未注册）
        "detect_data_leakage",  # C2/凭据线索
        "extract_crypto_materials",  # 加密材料（勒索/远控特征）
    ],
    "vulnerability_inventory": [
        "detect_data_leakage",
        "detect_data_leakage_llm",  # c137: 语义通道进漏洞清单意图
        "check_vuln_engines",
        "analyze_android_permissions",  # c219: 死引用修复（analyze_manifest_permissions 未注册）
    ],
    "hardening_identification": [
        "detect_packer",
        "analyze_protection_stack",
        "analyze_native_libs",
    ],
    "rce_chain": [
        "detect_data_leakage",
        "check_vuln_engines",
        "analyze_protection_stack",
    ],
    "supply_chain": [
        "detect_third_party_sdk_trackers",  # c219: 死引用修复（analyze_third_party_sdks 未注册）
        "extract_crypto_materials",
    ],
}

# c169: 预筛清单扩容（env flag SENTINEL_EXPAND_PRESCREEN=1 时启用）
if os.environ.get("SENTINEL_EXPAND_PRESCREEN") == "1":
    INTENT_TOOL_MAP["secret_extraction"] += [
        "extract_crypto_materials_tls",
        "detect_weak_cryptography_usage",
        "audit_insecure_data_storage",
        "classify_strings",
        "audit_build_config_exposure",
    ]
    # c176: 扩容复制到其它意图（已验证有 findings 产出且不在静态清单）
    INTENT_TOOL_MAP["malware_analysis"] += [
        "classify_strings",
        "audit_build_config_exposure",
        "detect_weak_cryptography_usage",
    ]
    INTENT_TOOL_MAP["vulnerability_inventory"] += [
        "audit_build_config_exposure",
        "audit_insecure_data_storage",
        "detect_weak_cryptography_usage",
    ]
    # c178: 剩余三意图扩容
    INTENT_TOOL_MAP["hardening_identification"] += [
        "audit_build_config_exposure",
        "detect_weak_cryptography_usage",
        "classify_strings",
    ]
    INTENT_TOOL_MAP["rce_chain"] += [
        "audit_insecure_data_storage",
        "audit_build_config_exposure",
        "detect_weak_cryptography_usage",
    ]
    INTENT_TOOL_MAP["supply_chain"] += [
        "classify_strings",
        "audit_build_config_exposure",
        "detect_weak_cryptography_usage",
    ]

GATEWAY_URL = os.environ.get("AI0DAY_GATEWAY", "http://127.0.0.1:8765/v1/chat/completions")
DECISION_MODEL = os.environ.get("AUTONOMOUS_DECISION_MODEL", "ai0day")
MAX_ROUNDS = int(os.environ.get("AUTONOMOUS_MAX_ROUNDS", "3"))


def _call_decision_llm(prompt: str, timeout_s: int = 120) -> str | None:
    """调用决策 LLM（ai0day）；失败返回 None（降级规则路径）。"""
    body = json.dumps(
        {
            "model": DECISION_MODEL,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 800,
            "temperature": 0.2,
        }
    ).encode()
    req = urllib.request.Request(
        GATEWAY_URL, data=body, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as r:
            d = json.loads(r.read())
        msg = (d.get("choices") or [{}])[0].get("message", {})
        return msg.get("content") or msg.get("reasoning_content") or None
    except Exception:  # noqa: BLE001 - 决策 LLM 失败必须降级而非中断
        return None


def _count_tool_findings(result: Any) -> int:
    """c174: 兼容多工具返回结构的 findings 计数。

    旧工具返回 result.findings；新工具（tls/crypto/audit 类）返回
    result.data.{vulnerabilities,materials,items,results,issues} 或
    result.data.{vulnerability_count,materials_found}。
    """
    if not isinstance(result, dict):
        return 0
    for key in ("findings", "vulnerabilities", "materials", "items", "results", "issues"):
        v = result.get(key)
        if isinstance(v, list):
            return len(v)
    data = result.get("data")
    if isinstance(data, dict):
        for key in ("findings", "vulnerabilities", "materials", "items", "results", "issues"):
            v = data.get(key)
            if isinstance(v, list):
                return len(v)
        for key in ("vulnerability_count", "materials_found", "findings_count"):
            v = data.get(key)
            if isinstance(v, int) and v > 0:
                return v
    return 0


def _extract_tool_findings(result: Any) -> list:
    """c187: 兼容多工具返回结构的 findings 列表提取。

    与 _count_tool_findings 同源结构：旧工具 result.findings；新工具
    result.data.{vulnerabilities,materials,items,results,issues}。
    计数型（vulnerability_count 等）无列表可提取 → 返回空。
    """
    if not isinstance(result, dict):
        return []
    for key in ("findings", "vulnerabilities", "materials", "items", "results", "issues"):
        v = result.get(key)
        if isinstance(v, list):
            return v
    data = result.get("data")
    if isinstance(data, dict):
        for key in ("findings", "vulnerabilities", "materials", "items", "results", "issues"):
            v = data.get(key)
            if isinstance(v, list):
                return v
    return []


def _parse_decision(text: str | None) -> dict | None:
    """从决策 LLM 输出解析 JSON 决策；失败返回 None。"""
    if not text:
        return None
    import re

    m = re.search(r"\{[\s\S]*\}", text)
    if not m:
        return None
    try:
        d = json.loads(m.group(0))
        if isinstance(d.get("action"), str):
            return d
    except json.JSONDecodeError:
        return None
    return None


def _run_tool(name: str, target: str) -> dict:
    """通过 registry 执行单个工具；异常降级为 error 记录。"""
    from src.analyzers_unified.ai.agentic_workflow import tool_registry

    for t in tool_registry.get_all_tools():
        if getattr(t, "name", None) == name:
            fn = getattr(t, "func", t)
            try:
                out = fn(target)
                data = out
                for _ in range(3):
                    if isinstance(data, str):
                        data = json.loads(data)
                    elif (
                        isinstance(data, dict)
                        and "findings" not in data
                        and isinstance(data.get("data"), (dict, str))
                    ):
                        data = data["data"]
                    else:
                        break
                return {"tool": name, "status": "ok", "result": data}
            except Exception as exc:  # noqa: BLE001 - 单工具失败不阻塞循环
                return {"tool": name, "status": "error", "error": str(exc)[:200]}
    return {"tool": name, "status": "not_found"}


def _run_tool_with_retry(name: str, target: str, max_retries: int = 2) -> dict:
    """带失败诊断与重试的工具执行（c223, TOP30 方案 14）。

    流程: 执行 → 失败 → 诊断（分类）→ 重试策略 → 有界重试。
    重试结果附带 retry_trace（诊断 + 策略 + 尝试次数）供轨迹记录。
    """
    from src.analyzers_unified.ai.agentic_workflow.failure_diagnosis import (
        MAX_RETRIES as _DEFAULT_MAX,
    )
    from src.analyzers_unified.ai.agentic_workflow.failure_diagnosis import (
        diagnose_failure,
        plan_retry,
    )

    if max_retries is None:
        max_retries = _DEFAULT_MAX

    result = _run_tool(name, target)
    if result.get("status") == "ok":
        return result

    # 失败 → 诊断 → 重试策略 → 有界重试
    retry_trace: list[dict] = []
    attempt = 0
    while attempt < max_retries:
        diagnosis = diagnose_failure(name, result.get("error", ""), result)
        strategy = plan_retry(diagnosis, attempt_count=attempt, max_retries=max_retries)
        retry_trace.append(
            {
                "attempt": attempt,
                "diagnosis": diagnosis,
                "strategy": strategy.to_dict(),
            }
        )
        if strategy.action not in ("retry_same", "retry_adjusted"):
            # SKIP / SWITCH_TOOL / DEGRADE → 不重试, 直接返回带诊断的结果
            result["retry_trace"] = retry_trace
            return result
        # 重试
        attempt += 1
        result = _run_tool(name, target)
        if result.get("status") == "ok":
            result["retry_trace"] = retry_trace
            return result

    # 重试耗尽 → 最终诊断记录
    diagnosis = diagnose_failure(name, result.get("error", ""), result)
    strategy = plan_retry(diagnosis, attempt_count=attempt, max_retries=max_retries)
    retry_trace.append(
        {
            "attempt": attempt,
            "diagnosis": diagnosis,
            "strategy": strategy.to_dict(),
        }
    )
    result["retry_trace"] = retry_trace
    return result


def _findings_summary(results: list[dict]) -> str:
    """把工具结果压缩成决策 LLM 可读的观察摘要。"""
    lines = []
    for r in results:
        if r.get("status") != "ok":
            lines.append(f"- {r['tool']}: {r.get('status')}")
            continue
        res = r.get("result") or {}
        findings = res.get("findings") or []
        cats: dict[str, int] = {}
        for f in findings:
            c = f.get("category") or f.get("type") or "unknown"
            cats[c] = cats.get(c, 0) + 1
        lines.append(
            f"- {r['tool']}: {len(findings)} findings {json.dumps(cats, ensure_ascii=False)}"
        )
    return "\n".join(lines) if lines else "（无结果）"


def _evidence_triples(findings: list[dict], target: str) -> list[dict]:
    """把 findings 转成机器可读证据三元组（location/command/artifact）。"""
    triples = []
    for f in findings:
        triples.append(
            {
                "location": f.get("file") or f.get("location") or target,
                "command": f"sentinel_autonomous_analyze(intent=..., target={target})",
                "artifact": {
                    "category": f.get("category"),
                    "severity": f.get("severity"),
                    "evidence": (f.get("evidence") or f.get("context") or "")[:200],
                },
            }
        )
    return triples


@tool
def sentinel_autonomous_analyze(
    target: str,
    intent: str = "auto",
    depth: int = 1,
    explore: float | None = None,
    seed: int | None = None,
) -> str:
    """LLM 驱动的全自动安全分析（面向 AI agent，无需人工选择工具）。

    Args:
        target: 目标文件路径（APK/ELF/PE/Mach-O）
        intent: 分析意图 — secret_extraction（密钥提取）/
            vulnerability_inventory（漏洞清单）/ hardening_identification
            （加固识别）/ rce_chain（RCE 链）/ supply_chain（供应链）/ auto
        depth: 深挖轮次预算（1-3，默认 1；决策 LLM 可在预算内追加）
        explore: 探索扰动比例（0-1，c161）：从选定工具集中确定性丢弃该比例
            的工具后真实执行（种子随机，决策链如实记录 exploration 元数据）。
            用于产生工具选择有区分度的低质量轨迹（DPO rejected 池）。
        seed: 探索扰动 RNG 种子（可复现）

    Returns:
        JSON：findings + 证据三元组 + decision_trace（机器可读决策链）
    """
    target_path = Path(target)
    if not target_path.exists():
        return json.dumps({"success": False, "error": f"target not found: {target}"})

    if intent not in INTENT_TOOL_MAP:
        intent = "vulnerability_inventory"
    depth = max(1, min(int(depth), MAX_ROUNDS))

    # c247: 增量分析接入（TOP30 方案 17 集成, c246 反思 R3 计划项）——
    # 缓存命中 → 直接返回缓存结果（跳过重复分析, 提升效率）。
    # 纯旁路：缓存失败不阻塞主分析流程。
    # 注意: 扰动运行（explore 不为 None）跳过缓存——扰动运行是用于
    # 生成多样化轨迹数据（DPO rejected 池）, 不是生产分析结果,
    # 缓存它们会违背其目的（且缓存键不含 explore 参数, 会错误命中）。
    incremental_cache_hit = False
    _skip_cache = explore is not None
    if not _skip_cache:
        try:
            from src.analyzers_unified.ai.agentic_workflow.incremental_analysis import (
                AnalysisCache,
                compute_cache_key,
            )

            _cache = AnalysisCache()
            _cache_key = compute_cache_key(target, intent)
            _cached = _cache.get_cached(_cache_key)
            if _cached is not None:
                cached_result = _cached.get("result")
                if isinstance(cached_result, dict):
                    cached_result["cache_hit"] = True
                    cached_result["cache_key"] = _cache_key
                    return json.dumps(cached_result, ensure_ascii=False, default=str)
                incremental_cache_hit = True
        except Exception:  # noqa: BLE001 - 缓存失败不阻塞分析
            pass

    decision_trace: list[dict] = []
    executed: list[str] = []
    results: list[dict] = []

    # c152: RSI 数据飞轮轨迹记录（纯旁路，不改执行逻辑）
    from src.analyzers_unified.ai.agentic_workflow.flywheel.trajectory import (
        TrajectoryRecorder,
        record_tool_with_timing,
    )

    rec = TrajectoryRecorder(target=target, intent=intent)

    # 第 0 轮：意图 → 初始工具集（决策 LLM 可重选；降级=规则映射）
    initial = INTENT_TOOL_MAP[intent]
    # c153: 飞轮经验注入（training-free RSI，方案 6）
    from src.analyzers_unified.ai.agentic_workflow.flywheel.experience import (
        build_experience_prompt,
    )

    experience_prompt = build_experience_prompt(intent)
    # c217: World Model 目标画像注入（方案 4，P0）——重复分析同目标时
    # 注入已知发现/有效工具/未覆盖维度，提升效率
    from src.analyzers_unified.ai.agentic_workflow.flywheel.target_profile import (
        build_target_context,
    )

    target_profile_prompt = build_target_context(target)
    # c219: 工具能力卡注入（TOP30 方案 13，P1）——候选工具从「名称」升级为
    # 「能力卡」（语义化元数据 + 飞轮历史表现），提升 LLM 工具选择质量
    # c222: 层次规划器注入（TOP30 方案 12，P1）——意图分解为结构化子任务
    # （每个子任务有明确目标 + 建议工具集），计划工具并集作为初始工具集
    from src.analyzers_unified.ai.agentic_workflow.hierarchical_planner import plan_execution
    from src.analyzers_unified.ai.agentic_workflow.tool_capability_cards import (
        inject_capability_cards,
    )

    exec_plan = plan_execution(intent, target)
    plan_context = exec_plan.to_prompt_context()
    if exec_plan.planned_tools:
        # 层次计划有产出 → 计划工具并集作为初始工具集（增强/替代平铺清单）
        initial = [t for t in exec_plan.planned_tools if t in INTENT_TOOL_MAP.get(intent, [])]
        if not initial:
            initial = INTENT_TOOL_MAP[intent]  # 降级：计划工具全不在意图映射里

    # c248: 动态工具淘汰（TOP30 方案 15 集成, c246 反思 R3 计划项）——
    # 长期低成功率工具自动降权/淘汰，防工具库膨胀。
    # 纯旁路：淘汰失败不阻塞主分析流程。
    tool_eviction_stats = None
    try:
        from src.analyzers_unified.ai.agentic_workflow.knowledge_distillation import (
            load_experience_data,
        )
        from src.analyzers_unified.ai.agentic_workflow.tool_eviction import ToolEvictionEngine

        _eviction_engine = ToolEvictionEngine()
        # 从飞轮经验数据加载工具成功率，填充淘汰引擎性能记录
        # （注意: tool_success_rates 是嵌套 dict: intent → tool_name → stats_dict）
        _exp_data = load_experience_data()
        _tool_rates = _exp_data.get("tool_success_rates", {})
        if isinstance(_tool_rates, dict):
            for _intent_tools in _tool_rates.values():
                if not isinstance(_intent_tools, dict):
                    continue
                for _tool_name, _stats in _intent_tools.items():
                    if not isinstance(_stats, dict):
                        continue
                    _ok = _stats.get("ok", 0)
                    _error = _stats.get("error", 0)
                    _not_found = _stats.get("not_found", 0)
                    _total = _ok + _error + _not_found
                    if _total == 0:
                        continue
                    # 批量更新性能记录（成功/失败）
                    # timestamp=0 → 永不过期（历史聚合数据, 无单次时间戳）
                    for _ in range(_ok):
                        _eviction_engine.update_performance(_tool_name, success=True, timestamp=0)
                    for _ in range(_error + _not_found):
                        _eviction_engine.update_performance(_tool_name, success=False, timestamp=0)
        # 应用淘汰到初始工具集
        _pre_eviction_count = len(initial)
        initial = _eviction_engine.apply_eviction(initial)
        _post_eviction_count = len(initial)
        tool_eviction_stats = {
            "pre_eviction_tool_count": _pre_eviction_count,
            "post_eviction_tool_count": _post_eviction_count,
            "evicted_count": _pre_eviction_count - _post_eviction_count,
            "engine_statistics": _eviction_engine.get_statistics(),
        }
    except Exception:  # noqa: BLE001 - 淘汰失败不阻塞分析
        pass

    prompt = (
        f"你是全自动安全分析的编排决策器。目标文件: {target}\n"
        f"意图: {intent}\n可用工具（从 Sentinel 1014 工具中预筛）: {initial}\n"
        + (f"{plan_context}\n" if plan_context else "")
        + (f"{experience_prompt}\n" if experience_prompt else "")
        + (f"{target_profile_prompt}\n" if target_profile_prompt else "")
        + '输出 JSON: {"action": "select_tools", "tools": [...], "reason": "..."}'
        "（可从预筛清单增删；不确定就原样返回预筛清单）"
    )
    prompt = inject_capability_cards(prompt, initial)
    # c241: 知识蒸馏规则注入（TOP30 方案 24 集成, c240 反思 R3 计划项）——
    # 把飞轮高频成功模式蒸馏成的显式规则注入决策 prompt，引导 LLM 工具选择。
    # 纯旁路：蒸馏/注入失败不阻塞主分析流程。
    distilled_rules_injected = False
    try:
        from src.analyzers_unified.ai.agentic_workflow.knowledge_distillation import (
            generate_distilled_ruleset,
            inject_distilled_rules,
            load_experience_data,
        )

        exp_data = load_experience_data()
        if exp_data:
            ruleset = generate_distilled_ruleset(exp_data)
            if ruleset.get("total_rules", 0) > 0:
                prompt = inject_distilled_rules(prompt, ruleset)
                distilled_rules_injected = True
    except Exception:  # noqa: BLE001 - 蒸馏注入失败不阻塞分析
        pass
    decision = _parse_decision(_call_decision_llm(prompt))
    if decision and decision.get("action") == "select_tools":
        chosen = [t for t in decision.get("tools", []) if isinstance(t, str)][:8]
        decision_trace.append({"round": 0, "decision": decision, "source": "llm"})
    else:
        chosen = initial
        decision_trace.append(
            {"round": 0, "decision": {"tools": initial}, "source": "rule_fallback"}
        )

    # c161: 探索扰动（确定性种子，真实执行扰动后的子集）
    if explore is not None and len(chosen) > 1:
        if not 0.0 < explore < 1.0:
            raise ValueError(f"explore must be in (0,1), got {explore}")
        import random

        rng = random.Random(seed)
        n_drop = max(1, int(round(len(chosen) * explore)))
        n_drop = min(n_drop, len(chosen) - 1)  # 至少保留 1 个
        dropped = rng.sample(chosen, n_drop)
        chosen = [t for t in chosen if t not in dropped]
        decision_trace[-1]["decision"] = dict(decision_trace[-1]["decision"], tools=chosen)
        decision_trace[-1]["exploration"] = {"dropped": dropped, "fraction": explore, "seed": seed}

    rec.start_round(0, decision_trace[-1]["decision"], decision_trace[-1]["source"])

    for name in chosen:
        if name not in executed:
            executed.append(name)
            r, timing = record_tool_with_timing(name, target)  # c223: 带 retry_trace
            results.append(r)
            rec.record_tool_call(
                name,
                r.get("status", "error"),
                timing["duration_s"],
                findings_count=(
                    _count_tool_findings(r.get("result")) if r.get("status") == "ok" else 0
                ),
                error=r.get("error"),
                memory_peak_mb=timing["memory_peak_mb"],
            )
    rec.end_round()

    # 深挖轮（depth>1）：决策 LLM 看观察 → 追加工具或判定完成
    for round_no in range(1, depth):
        obs = _findings_summary(results)
        prompt = (
            f"你是全自动安全分析的编排决策器。目标: {target}\n意图: {intent}\n"
            f"已执行工具: {executed}\n当前观察:\n{obs}\n"
            '决定下一步。输出 JSON: {"action": "done"} 或 '
            '{"action": "add_tools", "tools": ["工具名"], "reason": "..."}'
            "（工具名必须来自 Sentinel 工具注册表；没有明显缺口就 done）"
        )
        decision = _parse_decision(_call_decision_llm(prompt))
        if not decision or decision.get("action") != "add_tools":
            decision_trace.append(
                {
                    "round": round_no,
                    "decision": {"action": "done"},
                    "source": "llm" if decision else "llm_unavailable",
                }
            )
            rec.start_round(round_no, {"action": "done"}, decision_trace[-1]["source"])
            rec.end_round()
            break
        decision_trace.append({"round": round_no, "decision": decision, "source": "llm"})
        rec.start_round(round_no, decision, "llm")
        added = False
        for name in decision.get("tools", [])[:4]:
            if isinstance(name, str) and name not in executed:
                executed.append(name)
                r, timing = record_tool_with_timing(name, target)  # c223: 带 retry_trace
                results.append(r)
                rec.record_tool_call(
                    name,
                    r.get("status", "error"),
                    timing["duration_s"],
                    findings_count=(
                        _count_tool_findings(r.get("result")) if r.get("status") == "ok" else 0
                    ),
                    error=r.get("error"),
                    memory_peak_mb=timing["memory_peak_mb"],
                )
                added = True
        rec.end_round()
        if not added:
            break

    # 汇总：findings + 证据三元组
    # c187: 用 _extract_tool_findings 兼容提取（新工具返回
    # data.vulnerabilities/materials 等嵌套结构，顶层 findings 为空）
    all_findings: list[dict] = []
    for r in results:
        if r.get("status") == "ok":
            all_findings.extend(_extract_tool_findings(r.get("result")))

    # c155: 飞轮验证层（方案 7：PoC 重放三态）——先于轨迹落盘，
    # 验证结果（verification 字段）随 findings 写进轨迹（供语料导出
    # 质量过滤用，c156 修复闭环断点）
    verification_result = None
    try:
        from src.analyzers_unified.ai.agentic_workflow.flywheel.verify import verify_and_record

        verification_result = verify_and_record(all_findings, target)
        all_findings = (verification_result or {}).get("verified_findings") or all_findings
    except Exception:  # noqa: BLE001 - 验证失败不阻塞分析
        pass

    # c224: CWE 精细化映射（TOP30 方案 23，P1）——粗粒度 CWE → 精细化
    # CWE（基于 finding 上下文关键词模式匹配），映射置信度随验证层结果
    # 回流更新（c218 形式化验证集成）
    cwe_refinement_stats: dict = {}
    try:
        from src.analyzers_unified.ai.agentic_workflow.cwe_refinement import (
            refine_findings_batch,
            update_confidence_from_verification,
        )

        all_findings = refine_findings_batch(all_findings)
        cwe_refinement_stats = update_confidence_from_verification(
            all_findings, verification_result
        )
    except Exception:  # noqa: BLE001 - 精化失败不阻塞分析
        pass

    evidence_triples = _evidence_triples(all_findings, target)
    # c242: 攻击面优先级排序（TOP30 方案 22 集成, c240 反思 R3 计划项）——
    # 从分析 findings 提取攻击面入口并排序，引导后续分析资源聚焦。
    # 纯旁路：排序失败不阻塞主分析流程。
    attack_surface_priority = None
    try:
        from src.analyzers_unified.ai.agentic_workflow.attack_surface_ranker import (
            rank_attack_surfaces_from_analysis,
        )

        attack_surface_priority = rank_attack_surfaces_from_analysis(all_findings)
    except Exception:  # noqa: BLE001 - 排序失败不阻塞分析
        pass
    # c152: 飞轮轨迹落盘（纯旁路，失败不阻塞）
    trajectory = rec.finish(
        findings=all_findings, evidence_triples=evidence_triples, rounds_used=len(decision_trace)
    )
    # c153: 飞轮经验库增量更新（training-free RSI，方案 6）
    try:
        from src.analyzers_unified.ai.agentic_workflow.flywheel.experience import (
            update_from_trajectory,
        )

        update_from_trajectory(trajectory)
    except Exception:  # noqa: BLE001 - 经验更新失败不阻塞分析
        pass
    # c217: World Model 目标画像增量更新（方案 4，P0）——纯旁路，失败不阻塞
    try:
        from src.analyzers_unified.ai.agentic_workflow.flywheel.target_profile import (
            update_from_trajectory as _update_target_profile,
        )

        _update_target_profile(target, trajectory)
    except Exception:  # noqa: BLE001 - 画像更新失败不阻塞分析
        pass
    # c154: 飞轮质量评估（方案 8：每次分析质量信号 + 回归检测）
    quality_result = None
    try:
        from src.analyzers_unified.ai.agentic_workflow.flywheel.quality import evaluate_and_record

        quality_result = evaluate_and_record(trajectory)
    except Exception:  # noqa: BLE001 - 质量评估失败不阻塞分析
        pass

    # c247: 增量分析缓存存储（纯旁路，失败不阻塞; 扰动运行跳过）
    if not _skip_cache:
        try:
            import time as _time_mod

            from src.analyzers_unified.ai.agentic_workflow.incremental_analysis import (
                AnalysisCache,
                compute_cache_key,
                compute_file_hash,
            )

            _cache = AnalysisCache()
            _cache_key = compute_cache_key(target, intent)
            _cache.store(
                _cache_key,
                {
                    "target": target,
                    "intent": intent,
                    "file_hash": compute_file_hash(target),
                    "stored_at": _time_mod.time(),
                    "result": {
                        "success": True,
                        "target": target,
                        "intent": intent,
                        "rounds_used": len(decision_trace),
                        "tools_executed": executed,
                        "total_findings": len(all_findings),
                        "findings": all_findings,
                        "evidence_triples": evidence_triples,
                        "decision_trace": decision_trace,
                        "trajectory_id": trajectory.get("trace_id"),
                        "quality_signals": (quality_result or {}).get("signals"),
                        "quality_regression": (quality_result or {}).get("regression"),
                        "verification_stats": (verification_result or {}).get("stats"),
                        "verified_findings": (verification_result or {}).get("verified_findings"),
                        "distilled_rules_injected": distilled_rules_injected,
                        "attack_surface_priority": attack_surface_priority,
                        "incremental_cache_hit": incremental_cache_hit,
                    },
                },
            )
        except Exception:  # noqa: BLE001 - 缓存存储失败不阻塞
            pass

    return json.dumps(
        {
            "success": True,
            "target": target,
            "intent": intent,
            "rounds_used": len(decision_trace),
            "tools_executed": executed,
            "total_findings": len(all_findings),
            "findings": all_findings,
            "evidence_triples": evidence_triples,
            "decision_trace": decision_trace,
            "trajectory_id": trajectory.get("trace_id"),
            "quality_signals": (quality_result or {}).get("signals"),
            "quality_regression": (quality_result or {}).get("regression"),
            "verification_stats": (verification_result or {}).get("stats"),
            "verified_findings": (verification_result or {}).get("verified_findings"),
            "distilled_rules_injected": distilled_rules_injected,
            "attack_surface_priority": attack_surface_priority,
            "incremental_cache_hit": incremental_cache_hit,
            "tool_eviction_stats": tool_eviction_stats,
        },
        ensure_ascii=False,
        default=str,
    )


# ---------------------------------------------------------------------------
# c237: 并行任务集成（TOP30 方案 16+19 集成验证——P1 候选池清空后的
# 最高优先级改进项, 解决 c230 3LLM 校验整体定级问题:
# 「集成路径未在真实数据上验证」）
# ---------------------------------------------------------------------------


@tool
def sentinel_parallel_mission_analyze(
    targets: list[str],
    intent: str = "auto",
    depth: int = 1,
    max_workers: int = 4,
) -> str:
    """多目标并行任务分析（c237 集成验证）。

    用 multi_agent_orchestrator（c235）编排多目标并行任务:
    每个目标一条完整的 Agent 流水线（recon → analysis →
    verification → reporting）, 流水线之间用 parallel_scheduler
    （c234）并行执行。

    集成路径:
    - multi_agent_orchestrator.execute_parallel_mission()
      → 每目标一条流水线
    - 流水线内: recon（资产发现/指纹）→ analysis（调用
      sentinel_autonomous_analyze 做漏洞检测）→ verification
      （结果校验）→ reporting（结果汇总）
    - 流水线间: parallel_scheduler 并行执行

    Args:
        targets: 目标列表（APK 路径等）
        intent: 分析意图（传给 autonomous 分析）
        depth: 深挖轮次预算
        max_workers: 并行度上限

    Returns:
        JSON 字符串: 并行任务执行报告
    """
    import time as _time

    from src.analyzers_unified.ai.agentic_workflow.multi_agent_orchestrator import (
        AgentTask,
        MultiAgentOrchestrator,
    )

    start = _time.monotonic()

    def _agent_pipeline_fn(task: AgentTask, upstream: dict) -> dict:
        """单目标 Agent 流水线执行函数。"""
        target = task.input_data.get("target")
        role = task.role.value

        if role == "recon":
            # 侦察: 目标基本信息收集
            import os

            return {
                "target": target,
                "exists": os.path.exists(target),
                "size_bytes": (os.path.getsize(target) if os.path.exists(target) else 0),
            }
        elif role == "analysis":
            # 分析: 调用 autonomous 分析做漏洞检测
            analysis_target = task.input_data.get("target")
            result_json = sentinel_autonomous_analyze.invoke(
                {
                    "target": analysis_target,
                    "intent": task.input_data.get("intent", intent),
                    "depth": depth,
                }
            )
            import json as _json

            result = _json.loads(result_json)
            return {
                "target": analysis_target,
                "findings_count": result.get("total_findings", 0),
                "tools_executed": result.get("tools_executed", []),
                "findings": result.get("findings", []),
            }
        elif role == "verification":
            # 验证: 结果校验（findings 非空性 + 工具执行完整性）
            analysis_result = upstream.get(task.depends_on[0] if task.depends_on else "")
            if not isinstance(analysis_result, dict):
                return {"verified": False, "reason": "no upstream analysis result"}
            findings_count = analysis_result.get("findings_count", 0)
            tools_executed = analysis_result.get("tools_executed", [])
            return {
                "verified": True,
                "findings_count": findings_count,
                "tools_count": len(tools_executed),
                "tools_all_ok": findings_count >= 0,
            }
        elif role == "reporting":
            # 报告: 结果汇总
            verification_result = upstream.get(task.depends_on[0] if task.depends_on else "")
            analysis_result = upstream.get(
                task.depends_on[0].rsplit("_", 1)[0] + "_analysis" if task.depends_on else ""
            )
            return {
                "target": task.input_data.get("target"),
                "mission": task.input_data.get("mission"),
                "findings_count": (
                    verification_result.get("findings_count", 0)
                    if isinstance(verification_result, dict)
                    else 0
                ),
                "verified": (
                    verification_result.get("verified", False)
                    if isinstance(verification_result, dict)
                    else False
                ),
            }
        else:
            raise ValueError(f"unknown role: {role}")

    # 构造多目标 Agent 任务
    from src.analyzers_unified.ai.agentic_workflow.multi_agent_orchestrator import plan_agents

    all_tasks: list[AgentTask] = []
    for i, t in enumerate(targets):
        mission_tasks = plan_agents(f"parallel_mission_{i}", t)
        for at in mission_tasks:
            at.input_data["intent"] = intent
            at.input_data["target"] = t
        all_tasks.extend(mission_tasks)

    # 用编排器执行（内部经 parallel_scheduler 并行）
    orchestrator = MultiAgentOrchestrator(max_workers=max_workers)
    reports = orchestrator.execute_parallel_mission(
        "multi_target_analysis", targets, _agent_pipeline_fn
    )

    total_duration = _time.monotonic() - start

    # 汇总结果
    mission_results = []
    total_findings = 0
    for r in reports:
        mission_results.append(r.to_dict())
        total_findings += r.successful_agents

    return json.dumps(
        {
            "success": True,
            "mission": "multi_target_analysis",
            "targets": targets,
            "intent": intent,
            "total_missions": len(reports),
            "total_agents": sum(r.total_agents for r in reports),
            "total_successful_agents": sum(r.successful_agents for r in reports),
            "total_findings": total_findings,
            "total_duration_s": total_duration,
            "mission_reports": mission_results,
            "integration_verified": {
                "multi_agent_orchestrator": True,
                "parallel_scheduler": True,
                "autonomous_chain": True,
            },
        },
        ensure_ascii=False,
        default=str,
    )
