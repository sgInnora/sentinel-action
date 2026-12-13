"""工具执行引擎（单工具/批量/阶段排水/串行）（execute 层） — 从 full_scan.py 拆分（T6 续，Cycle 9）。

原文件: full_scan.py（3232 行）→ 拆分为 6 个 ≤1500 行子模块（分层 import，无循环依赖）。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations

from src.analyzers_unified.ai.agentic_workflow.fullscan_pipe_safety import (  # noqa: F401
    _get_child_pids,
    _get_readonly_pipe_identities,
    _reap_orphaned_subprocesses,
)
from src.analyzers_unified.ai.agentic_workflow.fullscan_tool_classify import (  # noqa: F401
    _TOOL_THREAD_POOL,
    FullScanReport,
    ToolResult,
    _calculate_timeout,
    fill_tool_args,
)


"""
Deterministic Full-Scan Engine — 确定性全量工具扫描引擎
========================================================

解决问题: LLM驱动的ReAct循环只能使用~29个工具(656工具schema淹没LLM注意力)
方案: 确定性执行所有适用工具, 不依赖LLM选择

工具参数分布 (从args_schema分析):
- 328 tools: 只需 apk_path
- 104 tools: 无必填参数
- 14 tools: 需要 workspace_path
- 26 tools: 需要 binary_path
- 52 tools: 需要其他参数 (file_path, ipa_path, etc.)

执行阶段:
- Stage 0 (Bootstrap): init_workspace, generate_apk_profile, verify_apk_signature
- Stage 1 (Decompile): decompile_apk, detect_packer
- Stage 2 (Mass Scan): 所有 apk_path-only + no-required-params 工具 (并行)
- Stage 3 (Workspace): workspace_path 依赖工具
- Stage 4 (Binary): binary_path 工具 (用APK内的.so)
- Stage 5 (Reporting): generate_report, generate_executive_summary
"""

import asyncio
import json
import logging
import os
import resource
import threading
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from src.utils.safe_extract import safe_extract_member


logger = logging.getLogger(__name__)

# ============================================================
# 配置常量
# ============================================================

# 并发控制
# NOTE: ThreadPoolExecutor线程不可被asyncio.wait_for真正取消
# 所以并发数不宜过高, 否则长时间运行的线程会饱和CPU
# 2026-11-01 (C2-T5+R2 裁决): 默认 4→8 — 大样本基准 (39MB APK) 实测 -69.4%
# (4并发 median 4535s vs 8并发 1388s, TARGET_MET); 小样本 -2.6% 是串行段占比假象。
# RSS 不随并发恶化 (4/8 并发峰值相同 11530MB)。
# 回滚 = 改回 env var 旧值重启 (stage 边界执行, 非中途)。
MAX_CONCURRENT_TOOLS = int(
    os.environ.get("SENTINEL_MAX_CONCURRENT_TOOLS", "8")
)  # 同时执行的最大工具数
TOOL_TIMEOUT = 60  # 单工具超时(秒)
BATCH_SIZE = 16  # 每批并行工具数(信号量控制实际并发)
# 阶段总超时 (秒) - 防止整个阶段卡死
STAGE_TOTAL_TIMEOUT = 1800  # 30分钟, 超过则中止当前阶段剩余工具
# 单工具强制终止超时 (秒) - 超时后标记failed并继续
FORCE_KILL_TIMEOUT = 120
# Stage 4 二进制阶段最多扫描的 .so 数 (解除单 .so 限制; 上限防 N×工具运行成本失控)
MAX_BINARY_TARGETS = 3

# 重工具列表 — 基于Alipay 220MB APK全量扫描实测数据 (2026-03-18)
# 这些工具需要更长超时, 因为处理大APK时CPU密集
HEAVY_TOOLS: Dict[str, float] = {
    "jadx_decompile_source": 600,  # 反编译(406s@220MB)
    "r2_binary_info_json": 400,  # radare2分析(245s@220MB)
    "r2_native_deep_analyze": 300,  # radare2深度(180s@220MB)
    "esil_explore_paths": 200,  # ESIL符号执行(100s@220MB)
    "analyze_cryptoscope": 120,  # 加密分析(57s@220MB, +6GB RAM)
    "decompile_apk": 600,  # APK反编译(可能很慢)
    # 2026-11-01 (C2-T5 2LLM 核验后补充): 大样本基准实测 120s 截断的工具
    # (F4 证据: 72 次超时, findings 非确定性根因 — 慢 run 384 vs 快 run 815)
    "analyze_native_libs": 300,  # 原生库分析(5次超时@39MB样本)
    "scan_single_apk_batch": 300,  # APK批量扫描(4次超时)
    "angr_vsa_run": 400,  # angr VSA(2次超时)
    "angr_vfg_analyze": 400,  # angr VFG(2次超时)
    "vuln_yara_generate": 240,  # YARA规则生成
    "verify_cert_pinning": 240,  # 证书锁定验证
    "trace_dynamic_dex_loading": 240,  # 动态DEX加载追踪
    "test_ssl_bypass": 240,  # SSL绕过测试
    "symbolic_rule_refine": 300,  # 符号规则精化
    "symbolic_detect_use_after_free": 300,  # UAF符号检测
    "crypto_protocol_hunter": 240,  # 加密协议狩猎
    # 2026-11-28 (cycle 21 F6): scenario ELF 全链路实测 (certus-runtime 51MB
    # aarch64, /tmp/cycle20_elf_scan) 16 工具 60s 超时。init_binary_workspace
    # 实际 275.8s 完成 (+841MB) — 60s 截断丢弃了已完成 90% 的工作。
    # 大 ELF 下 angr/symbolic/反汇编系工具按实测耗时分级:
    "init_binary_workspace": 300,  # 二进制工作区初始化(275.8s@51MB ELF)
    "analyze_elf_security": 240,  # ELF 安全分析
    "analyze_pe_threats": 240,  # PE 威胁分析(跨格式复用路径)
    "analyze_business_logic": 240,  # 业务逻辑分析
    "detect_binary_threats": 240,  # 二进制威胁检测
    "chunked_disassemble": 300,  # 分块反汇编(51MB 全量)
    "emulate_binary": 300,  # 二进制仿真
    "angr_backward_slice": 240,  # angr 反向切片
    "angr_ddg_build": 240,  # angr DDG 构建
    "angr_optimized_analyze": 240,  # angr 优化分析
    "angr_resolve_indirect_calls": 240,  # angr 间接调用解析
    "execute_symbolic_analysis": 240,  # 符号执行
    "symbolic_detect_buffer_overflow": 240,  # 符号缓冲区溢出检测
    "symbolic_detect_format_string": 240,  # 符号格式串检测
    "symbolic_detect_integer_overflow": 240,  # 符号整数溢出检测
    "symbolic_detect_null_pointer": 240,  # 符号空指针检测
}

# 内存告警阈值
MEMORY_WARNING_MB = 4096  # 单工具内存超过4GB时告警

# Bootstrap工具 (Stage 0, 串行执行, 产出上下文)
BOOTSTRAP_TOOLS = [
    "init_workspace",
    "generate_apk_profile",
    "verify_apk_signature",
]

# Decompile工具 (Stage 1, 串行执行, 产出上下文)
DECOMPILE_TOOLS = [
    "decompile_apk",
    "detect_packer",
    "classify_obfuscation_level",
    "enumerate_protections",
]

# 报告工具 (Stage 5, 串行执行, 需要前面所有结果)
REPORTING_TOOLS = [
    "fuse_findings",
    "synthesize_attack_paths",
    "cross_validate_findings",
    "generate_report",
    "generate_executive_summary",
    "generate_pentest_report",
    "generate_sarif_report",
    "generate_forensic_report",
    "persist_to_knowledge_graph",
    # value-chain 修复: 以下 2 工具自采集 ArtifactRegistry (audit_masvs_full: find_all();
    # generate_narrative_report: find('fuse_findings')), 此前误分类到 Stage 2 mass_scan → 在
    # 空 registry 上跑产空报告 (MASVS 8-类合规评分/narrative kill-chain 全空)。移 Stage 5 后读
    # 完整分析数据。(generate_templated_report 靠 findings 参数, 无 context 注入, 不移=避免假修复)
    "audit_masvs_full",
    "generate_narrative_report",
]

# 生产者映射: 工具名 → {输出键: 上下文键}
# 基于实际工具返回值分析 (tools_core_apk.py)
PRODUCER_MAP: Dict[str, Dict[str, str]] = {
    "init_workspace": {
        "workspace_path": "workspace_path",
        "package_name": "package_name",
    },
    "generate_apk_profile": {
        "package_name": "package_name",
        "target_sdk": "target_sdk",
        "min_sdk": "min_sdk",
    },
    "decompile_apk": {
        "output_dir": "decompiled_path",
        "manifest_path": "manifest_path",
        "dex_dir": "dex_path",
    },
    "detect_packer": {
        "packer_name": "packer_name",
        "is_packed": "is_packed",
    },
}


async def _execute_tool(
    tool: Any,
    args: Dict[str, Any],
    stage: int,
    timeout: float = TOOL_TIMEOUT,
    result_suffix: str = "",
) -> ToolResult:
    """执行单个工具并返回结果。

    result_suffix: 非空时结果 tool_name 加 '@<suffix>' (多 .so 二进制阶段区分目标,
    单目标时为空=向后兼容)。HEAVY_TOOLS/tool.invoke 仍用原始工具名/对象。"""
    name = getattr(tool, "name", getattr(tool, "__tool_name__", "?"))
    display_name = f"{name}@{result_suffix}" if result_suffix else name

    # G3-W3: 工具结果缓存 — 命中则跳过执行 (测试模式禁用)
    import os as _os

    _cache_enabled = not (
        _os.environ.get("PYTEST_CURRENT_TEST") or _os.environ.get("SENTINEL_NO_CACHE")
    )
    if _cache_enabled:
        from .tool_result_cache import get_global_cache

        _cache = get_global_cache()
        # C2-W4: 复合版本键 — 工具逻辑变化 → 键变 → 旧缓存不命中 (防漏报)
        try:
            _tool_fn = getattr(tool, "func", tool)
            _tool_version = _cache.compute_tool_version(_tool_fn)
        except Exception:
            _tool_version = ""
        _cached = _cache.get(name, args, tool_version=_tool_version)
        if _cached is not None:
            return ToolResult(
                tool_name=display_name,
                status="success",
                stage=stage,
                duration=0.001,
                data=_cached,
                memory_mb=0,
            )
    else:
        _cache = None

    # 分级超时: 重工具使用更长超时, 但不超过 FORCE_KILL_TIMEOUT
    # 分级超时 (C2-T5 2LLM 核验裁决): HEAVY_TOOLS 内的工具用其名义值
    # (不再被 FORCE_KILL_TIMEOUT=120 掐死 — 大样本基准证实 120s 截断导致
    # findings 非确定性: 慢 run 384 vs 快 run 815, 72 次超时);
    # 非 HEAVY 工具保持 timeout + FORCE_KILL_TIMEOUT 上限。
    # 聚合护栏: STAGE_TOTAL_TIMEOUT=1800s 仍强制 (L880)。
    if name in HEAVY_TOOLS:
        # SYM-42 (c77): HEAVY_TOOLS 名义值也按 binary 大小放大——
        # c42 telegram 实证: 84MB APK 下 symbolic_detect_* 240s 全超时
        # （名义值路径原不走 _calculate_timeout 放大, 大样本下成本超线性）
        _size_path = args.get("apk_path") or args.get("binary_path") or args.get("file_path") or ""
        effective_timeout = _calculate_timeout(_size_path, HEAVY_TOOLS[name])
    else:
        effective_timeout = min(timeout, FORCE_KILL_TIMEOUT)

    start = time.time()
    mem_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    pipes_before = _get_readonly_pipe_identities()
    children_before = await asyncio.to_thread(_get_child_pids)  # 根因修复: 异步记录子进程与管道基线
    try:
        loop = asyncio.get_event_loop()
        raw = await asyncio.wait_for(
            loop.run_in_executor(_TOOL_THREAD_POOL, tool.invoke, args),
            timeout=effective_timeout,
        )
        duration = time.time() - start
        mem_after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # macOS: ru_maxrss in bytes; Linux: in KB
        mem_delta_mb = (mem_after - mem_before) / (1024 * 1024)

        if mem_delta_mb > MEMORY_WARNING_MB:
            logger.warning(
                f"[FullScan] Tool '{name}' memory spike: "
                f"+{mem_delta_mb:.0f}MB (limit={MEMORY_WARNING_MB}MB)"
            )

        data = _unwrap_result(raw)

        # G3-W3: 存入缓存 (C2-W4: 带版本键)
        if data is not None and _cache is not None:
            _cache.put(name, args, data, tool_version=_tool_version)

        return ToolResult(
            tool_name=display_name,
            status="success",
            stage=stage,
            duration=duration,
            data=data,
            memory_mb=mem_delta_mb,
        )
    except TimeoutError:
        logger.warning(
            f"[FullScan] Tool '{name}' timeout after {effective_timeout}s "
            f"(thread may still run, but result is discarded)"
        )
        # 根因修复: 异步收割工具遗留的孤儿子进程及持管道写端的孤儿孙进程 (不阻塞主事件循环)
        reaped = await asyncio.to_thread(
            _reap_orphaned_subprocesses, children_before, 0.0, pipes_before
        )
        if reaped:
            await asyncio.sleep(2.0)
            logger.info(f"[FullScan] Tool '{name}': reaped {reaped} orphaned subprocess(es)")
        return ToolResult(
            tool_name=display_name,
            status="timeout",
            stage=stage,
            duration=time.time() - start,
            error=f"Timeout after {effective_timeout}s",
        )
    except Exception as e:
        return ToolResult(
            tool_name=display_name,
            status="failed",
            stage=stage,
            duration=time.time() - start,
            error=f"{type(e).__name__}: {str(e)[:200]}",
        )


def _load_offloaded_artifact(artifact_refs: Any) -> Optional[Any]:
    """从 @standardize_tool_output 落盘的 artifact 恢复完整结果。

    大载荷工具 (>MAX_PAYLOAD_SIZE_BYTES=4096) 的结果被 offload 到磁盘, 信封 data 仅留占位串
    (如 "Data saved to artifact (len=N)")。findings 全在磁盘文件里 → 不恢复则 _summarize_findings
    / FindingDeduplicator 读到占位串 → findings=0 (surfacing gap)。逐个 ref 尝试加载, JSON 优先。
    失败/文件缺失 → None (调用方降级为占位串, graceful)。
    """
    if not artifact_refs or not isinstance(artifact_refs, (list, tuple)):
        return None
    for ref in artifact_refs:
        if not isinstance(ref, str) or not os.path.isfile(ref):
            continue
        try:
            with open(ref, encoding="utf-8") as f:
                content = f.read()
        except OSError:
            continue
        try:
            return json.loads(content)
        except (json.JSONDecodeError, TypeError):
            # 非 JSON artifact (纯文本) → 原样返回内容 (下游按 raw_output 处理)
            return content
    return None


def _unwrap_result(raw: Any) -> Optional[Dict[str, Any]]:
    """解析STO包装的工具输出。"""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            return {"raw_output": raw}
    if isinstance(raw, dict):
        if "data" in raw and "status" in raw:
            inner = raw["data"]
            # surfacing fix: offload 占位串 → 从 artifact_refs 恢复完整 findings
            # (字符串 payload 与无 summary 的 dict payload 会完全丢 findings)
            if isinstance(inner, str) and "saved to artifact" in inner:
                recovered = _load_offloaded_artifact(raw.get("artifact_refs"))
                if recovered is not None:
                    inner = recovered
            # summary dict (G-165 compact) 携 _full_data_artifact → 恢复完整证据
            elif isinstance(inner, dict) and inner.get("_full_data_artifact"):
                recovered = _load_offloaded_artifact([inner["_full_data_artifact"]])
                if recovered is not None:
                    inner = recovered
            if isinstance(inner, dict) and "data" in inner:
                return inner["data"]
            # surfacing fix: 小 JSON 串 payload (<4KB, 未 offload → 无 "saved to artifact")。
            # 若原样返回 str, 下游 extract_findings_from_results 的 isinstance(data, dict) 会
            # skip → 旗舰工具 (DEX taint / crypto forensics / symbolic vuln) 的 findings 静默丢失。
            # 仅当串能解析为 dict 时解析回 dict (镜像上方 raw 串处理); 非 JSON 串 (artifact 占位/
            # 纯文本 / list/scalar) 保持原样返回, 不改既有降级行为。
            if isinstance(inner, str):
                try:
                    parsed = json.loads(inner)
                except (json.JSONDecodeError, TypeError):
                    parsed = None
                if isinstance(parsed, dict):
                    return parsed["data"] if "data" in parsed else parsed
            return inner
        return raw
    return {"raw_output": str(raw)}


def _chain_finding_to_unified(cf: Dict[str, Any]) -> Any:
    """将 ChainEngine.to_unified_finding_dict() 转成 UnifiedFinding, 使攻击链进入
    md/sarif/html 报告 (而非仅 chain_findings.json)。value-chain 修复: 攻击链是
    差异化卖点, 但检测在报告生成后运行 → 用户在报告里看到 0 攻击链。"""
    from ...reporting.finding_models import Confidence, Severity, UnifiedFinding

    conf_f = cf.get("confidence", 0.5)
    try:
        conf_f = float(conf_f)
    except (TypeError, ValueError):
        conf_f = 0.5
    confidence = (
        Confidence.HIGH if conf_f >= 0.7 else Confidence.MEDIUM if conf_f >= 0.4 else Confidence.LOW
    )
    ev = cf.get("evidence", "")
    if isinstance(ev, list):
        ev = "\n".join(str(x) for x in ev if x)
    cwes = (cf.get("metadata", {}) or {}).get("step_cwes", []) or []
    return UnifiedFinding(
        title=cf.get("title", "Attack Chain"),
        severity=Severity.from_str(str(cf.get("severity", "medium"))),
        confidence=confidence,
        cwe_id=",".join(c for c in cwes if c) if cwes else "",
        description=cf.get("description", ""),
        evidence=str(ev),
        source_tools=["chain_engine"],
        raw_data=cf,
    )


async def _execute_batch(
    tools: list,
    context: Dict[str, Any],
    stage: int,
    report: FullScanReport,
    progress_callback: Optional[Callable] = None,
    timeout: float = TOOL_TIMEOUT,
    result_suffix: str = "",
) -> List[ToolResult]:
    """并行执行工具,使用信号量控制并发+流式处理完成结果。

    相比原来的asyncio.gather整批等待,这个实现:
    1. 用Semaphore限制同时运行的工具数(避免CPU饱和)
    2. 用asyncio.wait(FIRST_COMPLETED)流式收集结果
    3. 已完成的工具立即报告进度,不等待整批
    """
    results = []
    fillable_tasks = []

    for tool in tools:
        name = getattr(tool, "name", getattr(tool, "__tool_name__", ""))
        display_name = f"{name}@{result_suffix}" if result_suffix else name
        args, skip_reason = fill_tool_args(tool, context)
        if skip_reason:
            # F5 (cycle 23): 内容型参数（attestation/vulnerabilities/rules 等
            # 需上游产物而非文件路径）无法从 stage 上下文填充 — 与
            # "参数缺失"区分标注, 下游统计可分辨"设计性不适用"与"配置遗漏"。
            if any(
                kw in skip_reason for kw in ("attestation", "vulnerabilities", "rules", "content")
            ):
                skip_reason = f"content-param tool (upstream artifact required): {skip_reason}"
            result = ToolResult(
                tool_name=display_name,
                status="skipped",
                stage=stage,
                skip_reason=skip_reason,
            )
            report.add_result(result)
            results.append(result)
            if progress_callback:
                progress_callback(report.executed, report.total_tools, display_name)
            continue
        fillable_tasks.append((tool, args))

    if not fillable_tasks:
        return results

    # 用信号量控制并发数
    sem = asyncio.Semaphore(MAX_CONCURRENT_TOOLS)
    # c128: native 互斥组——z3/angr（native GC）与 jpype（JVM）同进程
    # 并发会触发原生崩溃（复现实验 Abort trap: 6，c106 定性 × c128 证实）。
    # 两族共享一把互斥锁：任一时刻同进程内只有一族 native 工具在跑。
    native_mutex = asyncio.Lock()

    # 阶段总超时追踪
    stage_start = time.time()
    stage_timeout = STAGE_TOTAL_TIMEOUT

    # c128: native 依赖族标记（z3/angr 系 vs jpype 系）
    _Z3_FAMILY = ("angr_", "z3_", "symbolic_", "claripy")
    _JPTYPE_FAMILY = ("jpype", "java_", "apk_", "dex_", "smali_", "mcp_")

    def _native_family(tool_name: str) -> str | None:
        n = tool_name.lower()
        if any(k in n for k in _Z3_FAMILY):
            return "z3"
        if any(k in n for k in _JPTYPE_FAMILY):
            return "jpype"
        return None

    async def _run_with_sem(tool: Any, args: Any) -> Any:
        fam = _native_family(getattr(tool, "name", "") or "")
        async with sem:
            if fam is None:
                return await _execute_tool(tool, args, stage, timeout, result_suffix=result_suffix)
            # native 族互斥：z3 族与 jpype 族不同时跑（同族可并发）
            async with native_mutex:
                return await _execute_tool(tool, args, stage, timeout, result_suffix=result_suffix)

    # 创建所有任务(由信号量控制实际并发)
    pending = set()
    for tool, args in fillable_tasks:
        task = asyncio.create_task(_run_with_sem(tool, args))
        pending.add(task)

    # 流式处理完成的任务
    # 阶段名进指标标签，必须是代码里的固定值（不是外部输入），且与日志里的 Stage 名称一致。
    _STAGE_LABELS = {0: "bootstrap", 1: "decompile", 2: "mass_scan", 3: "workspace"}
    stage_beat = f"stage{stage}:{_STAGE_LABELS.get(stage, 'other')}"
    from src.core.stage_heartbeat import PIPELINE as _HEARTBEAT

    _HEARTBEAT.beat(stage_beat)
    try:
        return await _drain_stage(
            pending=pending,
            stage=stage,
            stage_beat=stage_beat,
            stage_start=stage_start,
            stage_timeout=stage_timeout,
            wait_timeout=min(60, max(timeout, 30)),
            report=report,
            results=results,
            progress_callback=progress_callback,
            heartbeat=_HEARTBEAT,
        )
    finally:
        _HEARTBEAT.finish(stage_beat)


async def _drain_stage(
    *,
    pending: set,
    stage: int,
    stage_beat: str,
    stage_start: float,
    stage_timeout: float,
    wait_timeout: float,
    report: FullScanReport,
    results: list,
    progress_callback: Any,
    heartbeat: Any,
) -> list:
    """Wait for a stage's tools, recording progress and stalls as they happen."""

    # 卡住判定阈值：比一次等待更长，否则每个正常等待窗口都会被记成停滞
    stall_after = wait_timeout * 2

    while pending:
        # 检查阶段总超时
        elapsed = time.time() - stage_start
        if elapsed > stage_timeout:
            logger.warning(
                f"[FullScan] Stage {stage} 总超时 ({elapsed:.0f}s > {stage_timeout}s), "
                f"中止剩余 {len(pending)} 个工具"
            )
            for task in pending:
                task.cancel()
                result = ToolResult(
                    tool_name="?",
                    status="timeout",
                    stage=stage,
                    error=f"Stage total timeout after {elapsed:.0f}s",
                )
                report.add_result(result)
                results.append(result)
            break

        # 单次等待超时来自调用方（已按工具超时算好），这里不再重算
        done, pending = await asyncio.wait(
            pending,
            timeout=wait_timeout,
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in done:
            try:
                result = task.result()
            except Exception as e:
                result = ToolResult(
                    tool_name="?",
                    status="failed",
                    stage=stage,
                    error=str(e),
                )
            report.add_result(result)
            results.append(result)
            heartbeat.beat(stage_beat)
            if progress_callback:
                progress_callback(report.executed, report.total_tools, result.tool_name)

        # 如果没有任何完成且还有pending,说明全部超时
        if not done and pending:
            # 不立即break,继续等待(阶段总超时会最终中止)
            # 但记录警告
            stalled = heartbeat.check(stall_after)
            logger.warning(
                f"[FullScan] Stage {stage}: {len(pending)} 个工具仍在运行, "
                f"已等待 {wait_timeout}s, 继续等待..."
                + (f" 停滞阶段: {stalled}" if stage_beat in stalled else "")
            )

    return results


async def _execute_serial(
    tools: list,
    context: Dict[str, Any],
    stage: int,
    report: FullScanReport,
    progress_callback: Optional[Callable] = None,
    timeout: float = TOOL_TIMEOUT,
    result_suffix: str = "",
) -> List[ToolResult]:
    """串行执行工具列表(用于Bootstrap/Decompile/Reporting)。"""
    results = []
    for tool in tools:
        name = getattr(tool, "name", getattr(tool, "__tool_name__", ""))
        display_name = f"{name}@{result_suffix}" if result_suffix else name
        args, skip_reason = fill_tool_args(tool, context)
        if skip_reason:
            # F5 (cycle 23): 内容型参数（attestation/vulnerabilities/rules 等
            # 需上游产物而非文件路径）无法从 stage 上下文填充 — 与
            # "参数缺失"区分标注, 下游统计可分辨"设计性不适用"与"配置遗漏"。
            if any(
                kw in skip_reason for kw in ("attestation", "vulnerabilities", "rules", "content")
            ):
                skip_reason = f"content-param tool (upstream artifact required): {skip_reason}"
            result = ToolResult(
                tool_name=display_name,
                status="skipped",
                stage=stage,
                skip_reason=skip_reason,
            )
            report.add_result(result)
            results.append(result)
            continue

        result = await _execute_tool(tool, args, stage, timeout, result_suffix=result_suffix)
        report.add_result(result)
        results.append(result)

        # 生产者输出 → 更新上下文
        if result.status == "success" and result.data:
            # 检测工具内部失败 (STO包装后tool.invoke不抛异常但success=False)
            inner_success = (
                result.data.get("success", True) if isinstance(result.data, dict) else True
            )
            if inner_success is False:
                logger.warning(
                    f"[FullScan] Tool '{name}' returned success=False: "
                    f"{result.data.get('error', 'unknown')}"
                )
                # 不更新context，但不改变status (引擎层面仍是success)
            else:
                if isinstance(result.data, dict) and name in PRODUCER_MAP:
                    for out_key, ctx_key in PRODUCER_MAP[name].items():
                        val = result.data.get(out_key)
                        if val:
                            context[ctx_key] = val
                            logger.info(f"[FullScan] Context update: {ctx_key}={val}")
                # CIC T5: 额外合并所有已知上下文键
                for auto_key in (
                    "workspace_path",
                    "package_name",
                    "packer_name",
                    "manifest_path",
                    "dex_path",
                ):
                    if auto_key not in context and auto_key in result.data:
                        context[auto_key] = result.data[auto_key]

        if progress_callback:
            progress_callback(report.executed, report.total_tools, display_name)

        # 内存优化: 大data工具释放内存 (保留findings, 释放原始data)
        if result.data and isinstance(result.data, dict):
            data_size = len(str(result.data))
            if data_size > 100000:  # >100KB的工具结果释放原始data
                logger.info(f"[FullScan] Tool '{name}' data size={data_size}, releasing memory")
                result.data = {"_released": True, "findings": result.data.get("findings", [])}

    return results


# ============================================================
# 辅助: 从APK提取binary_path
# ============================================================
