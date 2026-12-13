"""全量扫描实现 + 入口（scan impl 层——含 _ad_reject/_summarize_findings/入口函数） — 从 full_scan.py 拆分（T6 续，Cycle 9）。

原文件: full_scan.py（3232 行）→ 拆分为 6 个 ≤1500 行子模块（分层 import，无循环依赖）。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations

from src.analyzers_unified.ai.agentic_workflow.fullscan_binary_stage import (  # noqa: F401
    _execute_binary_stage,
    _maybe_exploit_verify,
)
from src.analyzers_unified.ai.agentic_workflow.fullscan_execute import (  # noqa: F401
    _chain_finding_to_unified,
    _execute_batch,
    _execute_serial,
)
from src.analyzers_unified.ai.agentic_workflow.fullscan_tool_classify import (  # noqa: F401
    _INFLIGHT_SCANS,
    SAFE_SCAN_CONTEXT_KEYS,
    FullScanReport,
    _calculate_timeout,
    classify_tools,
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


async def _scan_impl(
    apk_path: str,
    output_dir: Optional[str] = None,
    progress_callback: Optional[Callable[[int, int, str], None]] = None,
    include_device_tools: Optional[bool] = None,
    tool_timeout: float = TOOL_TIMEOUT,
    file_format: str = "apk",
    serial_mode: bool = False,
    **kwargs: Any,
) -> FullScanReport:
    """确定性全量工具扫描。

    执行所有适用工具, 不依赖LLM选择。按6个阶段执行:
    0. Bootstrap: 初始化+画像+签名验证
    1. Decompile: 反编译+脱壳检测
    2. Mass Scan: 所有apk_path工具并行
    3. Workspace: workspace_path依赖工具
    4. Binary: binary_path工具
    5. Reporting: 报告生成

    Args:
        apk_path: APK文件路径
        output_dir: 结果输出目录 (默认: apk同级目录/fullscan_results/)
        progress_callback: 进度回调 (executed, total, current_tool)
        include_device_tools: True/False 强制; None=自动（活 certus+adb 时开）
        tool_timeout: 单工具超时秒数
        file_format: 文件格式 ("apk"/"elf"/"pe"/"macho")
        serial_mode: 强制所有阶段串行执行 (调试/内存受限场景)

    Returns:
        FullScanReport: 完整扫描报告
    """
    # 验证输入
    if not os.path.isfile(apk_path):
        raise FileNotFoundError(f"APK not found: {apk_path}")

    if output_dir is None:
        output_dir = os.path.join(os.path.dirname(apk_path), "fullscan_results")
    os.makedirs(output_dir, exist_ok=True)

    report = FullScanReport(apk_path=apk_path)
    report.start_time = time.time()

    # Spec Kit pattern (Phase 1 MVP, borrowing_optimization_plan.md):
    # 生成分析规格 — 非阻塞, A/B 框架 (SENTINEL_SPEC=1 启用对账)
    analysis_spec = None
    try:
        from .analysis_spec import generate_spec as _gen_spec

        analysis_spec = _gen_spec(apk_path, file_format)
        logger.info(
            f"[FullScan] SpecKit: spec={analysis_spec.spec_id} "
            f"hypotheses={len(analysis_spec.hypotheses)} "
            f"evidence_reqs={len(analysis_spec.evidence_requirements)}"
        )
    except Exception as e:
        logger.debug(f"[FullScan] SpecKit generation skipped: {e}")

    from src.infrastructure.frida.stnel_global import resolve_include_device_tools

    include_device_tools = resolve_include_device_tools(include_device_tools)
    logger.info(f"[FullScan] 启动全量扫描: {apk_path} device_tools={include_device_tools}")

    # 1. 加载所有工具
    from .tool_registry import get_all_tools

    all_tools = get_all_tools()
    logger.info(f"[FullScan] 工具注册表: {len(all_tools)} 个工具")

    # 2. 分类工具
    stages = classify_tools(all_tools, file_format=file_format)

    # 统计
    applicable_count = sum(
        len(stages[s])
        for s in ["bootstrap", "decompile", "mass_scan", "workspace", "binary", "reporting"]
    )
    if include_device_tools:
        applicable_count += len(stages["device_skip"])
    report.total_tools = applicable_count

    logger.info(
        f"[FullScan] 工具分类: "
        f"bootstrap={len(stages['bootstrap'])}, "
        f"decompile={len(stages['decompile'])}, "
        f"mass_scan={len(stages['mass_scan'])}, "
        f"workspace={len(stages['workspace'])}, "
        f"binary={len(stages['binary'])}, "
        f"reporting={len(stages['reporting'])}, "
        f"excluded={len(stages['excluded'])}, "
        f"device_skip={len(stages['device_skip'])}, "
        f"unfillable={len(stages['unfillable'])}, "
        f"applicable={applicable_count}"
    )

    # 工具预过滤 (CIC R50共识: 基于APK特征跳过不适用工具)
    try:
        from .apk_prefilter import ToolPrefilter, get_apk_parse_cache

        _temp_cache = get_apk_parse_cache(apk_path)
        prefilter = ToolPrefilter()
        mass_names = {getattr(t, "name", "") for t in stages["mass_scan"]}
        skip_set = prefilter.get_skip_set(_temp_cache, mass_names)
        if skip_set:
            original_count = len(stages["mass_scan"])
            stages["mass_scan"] = [
                t for t in stages["mass_scan"] if getattr(t, "name", "") not in skip_set
            ]
            report.total_tools -= len(skip_set)
            logger.info(
                f"[FullScan] Prefilter: {original_count} → {len(stages['mass_scan'])} "
                f"mass_scan tools (skipped {len(skip_set)})"
            )
    except Exception as e:
        logger.warning(f"[FullScan] Prefilter failed (non-fatal): {e}")

    # 3. 初始化上下文 + 动态超时
    context: Dict[str, Any] = {
        "apk_path": apk_path,
        "output_dir": output_dir,
        "file_format": file_format,
        "include_device_tools": include_device_tools,
        "fullscan_device_runtime": bool(
            kwargs.get("fullscan_device_runtime", include_device_tools)
        ),
    }
    for key in SAFE_SCAN_CONTEXT_KEYS:
        if key in kwargs and kwargs[key] is not None:
            context[key] = kwargs[key]
    if "device_serial" not in context:
        for serial_key in ("adb_serial", "serial"):
            serial = kwargs.get(serial_key)
            if serial:
                context["device_serial"] = serial
                break

    # APK解析缓存 (CIC R50共识: 减少重复解析; C2-W6: 与 prefilter 共享单例)
    try:
        from .apk_prefilter import get_apk_parse_cache

        context["apk_cache"] = get_apk_parse_cache(apk_path)
        pkg = getattr(context["apk_cache"], "package_name", None)
        if pkg and "package_name" not in context:
            context["package_name"] = pkg
            context["target_package"] = pkg
        elif context.get("package_name"):
            context.setdefault("target_package", context["package_name"])
        elif context.get("target_package"):
            context.setdefault("package_name", context["target_package"])
        logger.info(
            f"[FullScan] APK cache: pkg={context['apk_cache'].package_name}, "
            f"perms={len(context['apk_cache'].permissions)}, "
            f"native={context['apk_cache'].has_native_libs}"
        )
    except Exception as e:
        logger.warning(f"[FullScan] APK cache init failed (non-fatal): {e}")

    effective_timeout = _calculate_timeout(apk_path, tool_timeout)

    # 4. 执行各阶段
    stage_names = [
        ("bootstrap", 0, True),  # (stage_key, stage_num, serial)
        ("decompile", 1, True),
        ("mass_scan", 2, False),
        ("workspace", 3, False),
        ("binary", 4, False),
        ("reporting", 5, True),
    ]

    for stage_key, stage_num, serial in stage_names:
        tools = stages[stage_key]
        if not tools:
            logger.info(f"[FullScan] Stage {stage_num} ({stage_key}): 无工具, 跳过")
            continue

        stage_start = time.time()
        logger.info(f"[FullScan] === Stage {stage_num} ({stage_key}): {len(tools)} 工具 ===")

        if stage_key == "binary":
            # 多 .so 扫描 (解除单 .so 限制): 每个 .so 注入 binary_path 跑全部 binary 工具
            await _execute_binary_stage(
                tools,
                context,
                apk_path,
                report,
                progress_callback,
                effective_timeout,
                serial or serial_mode,
            )
        elif serial or serial_mode:
            await _execute_serial(
                tools,
                context,
                stage_num,
                report,
                progress_callback,
                effective_timeout,
            )
        else:
            await _execute_batch(
                tools,
                context,
                stage_num,
                report,
                progress_callback,
                effective_timeout,
            )

        # After bootstrap: recover workspace_path if init_workspace failed but cache exists
        if stage_num == 0 and "workspace_path" not in context:
            try:
                from .tools_shared import SharedWorkspace

                ws = SharedWorkspace.get_workspace(context.get("apk_path", ""))
                if ws:
                    context["workspace_path"] = ws
                    logger.info(f"[FullScan] Workspace recovered from cache: {ws}")
                    # Also inject package_name from APK cache
                    if "package_name" not in context and "apk_cache" in context:
                        pkg = getattr(context["apk_cache"], "package_name", None)
                        if pkg:
                            context["package_name"] = pkg
                            context["target_package"] = pkg
            except Exception:
                pass

        report.stage_durations[stage_num] = time.time() - stage_start
        logger.info(
            f"[FullScan] Stage {stage_num} 完成: "
            f"{report.stage_durations[stage_num]:.1f}s, "
            f"累计 {report.executed}/{report.total_tools}"
        )

    # 5. 包含设备工具 (如果启用且有设备)
    if include_device_tools and stages["device_skip"]:
        logger.info(f"[FullScan] === Stage 6 (device): {len(stages['device_skip'])} 工具 ===")
        stage_start = time.time()
        await _execute_batch(
            stages["device_skip"],
            context,
            6,
            report,
            progress_callback,
            effective_timeout,
        )
        report.stage_durations[6] = time.time() - stage_start

    # 6. 汇总findings
    report.end_time = time.time()
    report.findings_summary = _summarize_findings(report)

    # Spec Kit 对账 (Phase 1: 仅记录, 不阻塞 — A/B 框架)
    if analysis_spec is not None:
        try:
            spec_report = analysis_spec.reconcile(report.results)
            logger.info(
                f"[FullScan] SpecKit reconcile: gate={spec_report.gate} "
                f"satisfied={len(spec_report.satisfied)} "
                f"gaps={len(spec_report.gaps)} "
                f"gap_rate={spec_report.gap_rate:.1%}"
            )
            report.context["spec_kit"] = spec_report.to_dict()
        except Exception as e:
            logger.debug(f"[FullScan] SpecKit reconcile skipped: {e}")

    # 6b. Findings去重 + Markdown报告 (CIC R31-R50 共识)
    try:
        from ...reporting.finding_models import (
            FalsePositiveFilter,
            FindingDeduplicator,
            ReportGenerator,
            cwe_to_masvs,
        )

        dedup = FindingDeduplicator()
        # anti-deception gate: 过滤 simulated/unavailable 后端工具, 与 LangGraph 路径一致
        _ad_filtered = {n: r for n, r in report.results.items() if not _ad_reject(n, r.data)}
        _ad_dropped = len(report.results) - len(_ad_filtered)
        if _ad_dropped:
            logger.info(
                f"[FullScan][ANTI-DECEPTION] 拒绝 {_ad_dropped} 个 simulated/unavailable 工具结果"
            )
        unified_findings = dedup.deduplicate(_ad_filtered)

        # F9: 对象模型与磁盘报告同源 — 调用方可直接 report.findings
        def _finding_to_dict(finding: Any) -> Any:
            if isinstance(finding, dict):
                return finding
            to_dict = getattr(finding, "to_dict", None)
            return to_dict() if callable(to_dict) else finding

        report.findings = [_finding_to_dict(f) for f in unified_findings]
        logger.info(
            f"[FullScan] Findings去重: {sum(report.findings_summary.values())} raw "
            f"→ {len(unified_findings)} unified"
        )

        scan_meta = {
            "apk_path": apk_path,
            "duration": round(report.end_time - report.start_time, 1),
            "executed": report.executed,
            "succeeded": report.succeeded,
            "failed": report.failed,
            "tools_total": report.total_tools,
        }

        # 误报过滤 (CIC R50共识)
        try:
            fp_filter = FalsePositiveFilter()
            before_fp = len(unified_findings)
            # I-39e (c44): filter_with_audit 拦截清单落盘（可观测性）
            unified_findings, fp_audit = fp_filter.filter_with_audit(unified_findings)
            if fp_audit:
                scan_meta["fp_filtered"] = fp_audit
                logger.info(
                    f"[FullScan] FP filter: {before_fp} → {len(unified_findings)} findings "
                    f"({len(fp_audit)} intercepted, audit in scan_meta.fp_filtered)"
                )
            else:
                logger.info(f"[FullScan] FP filter: {before_fp} → {len(unified_findings)} findings")
        except Exception as e:
            logger.warning(f"[FullScan] FP filter failed (non-fatal): {e}")

        # NEW-9 (10轮 R2 架构发现修复): fp_suppression 接线 — 主扫描引擎与抑制引擎
        # 架构断开导致 6 FP 从未经过 suppression。默认关 (向后兼容);
        # SENTINEL_FP_SUPPRESSION=shadow → 标记不删除; =enforce → 移除被抑制项。
        _fp_supp_mode = os.environ.get("SENTINEL_FP_SUPPRESSION", "").strip().lower()
        if _fp_supp_mode in ("shadow", "enforce"):
            try:
                from ...formats.apk.fp_suppression import FPSuppressionEngine

                _engine = FPSuppressionEngine()
                _suppressed, _verify, _capped = [], [], []
                _kept = []
                for _uf in unified_findings:
                    _fd = {
                        "finding_type": getattr(_uf, "title", "") or "",
                        "type": getattr(_uf, "vuln_type", "") or "",
                        "title": getattr(_uf, "title", "") or "",
                        "value": getattr(_uf, "evidence", "") or "",
                        "description": getattr(_uf, "description", "") or "",
                        "evidence": getattr(_uf, "evidence", "") or "",
                        "cwe_id": getattr(_uf, "cwe_id", "") or "",
                    }
                    _v = _engine.evaluate_finding(_fd)
                    if _v.action == "suppress":
                        _suppressed.append((_uf, _v))
                    elif _v.action == "require_verification":
                        _verify.append((_uf, _v))
                        _kept.append(_uf)
                    elif _v.action == "cap_severity":
                        _capped.append((_uf, _v))
                        _kept.append(_uf)
                    else:
                        _kept.append(_uf)
                if _fp_supp_mode == "shadow":
                    # 影子模式: 标记不删除 — 调用方可感知抑制候选
                    for _uf, _v in _suppressed:
                        _uf.suppressed_by = _v.rule_id
                        _uf.suppression_justification = _v.justification
                    logger.info(
                        f"[FullScan] FP suppression (shadow): {_suppressed and len(_suppressed) or 0} "
                        f"suppress-candidates marked, {_verify and len(_verify) or 0} verify, "
                        f"{_capped and len(_capped) or 0} capped — findings unchanged"
                    )
                else:  # enforce
                    unified_findings = _kept
                    logger.info(
                        f"[FullScan] FP suppression (enforce): removed "
                        f"{len(_suppressed)} findings "
                        f"(rules: {sorted({v.rule_id for _, v in _suppressed})})"
                    )
            except Exception as e:
                # fail-open: suppressor 异常时返回未抑制结果
                logger.warning(f"[FullScan] FP suppression failed (fail-open): {e}")

        # CVSS enrichment
        try:
            from ...reporting.cvss_estimator import enrich_findings_with_cvss

            enriched_json = [{"cwe_id": f.cwe_id, "title": f.title} for f in unified_findings]
            enrich_findings_with_cvss(enriched_json)
            for uf, ej in zip(unified_findings, enriched_json):
                if "cvss_score" in ej:
                    uf.cvss_score = float(ej["cvss_score"])
            logger.info(
                f"[FullScan] CVSS enrichment: {sum(1 for e in enriched_json if 'cvss_score' in e)}/{len(enriched_json)} scored"
            )
        except Exception as e:
            logger.warning(f"[FullScan] CVSS enrichment failed (non-fatal): {e}")

        # P3 (2026-05-23 吸自 WSL Ron): 确定性工具(SAST) + 多模型异构共识(LLM) 反幻觉核准.
        # 默认开 (SENTINEL_CONSENSUS_PANEL!=0); 无 ollama key 则跳过; grounding 用反编译产物.
        _consensus_section = ""
        if (
            os.environ.get("SENTINEL_CONSENSUS_PANEL", "1") != "0"
            and os.environ.get("OLLAMA_CLOUD_API_KEY")
            and unified_findings
        ):
            try:
                from ..consensus_panel import enrich_findings_with_evidence as _cp_enrich
                from ..consensus_panel import render_consensus_section as _cp_render
                from ..consensus_panel import verify_findings as _cp_verify

                def _sev(_f: Any) -> Any:
                    _s = getattr(_f, "severity", "")
                    return str(getattr(_s, "value", _s)).upper()

                _hi = [f for f in unified_findings if _sev(f) in ("CRITICAL", "HIGH")][:20]
                if _hi:
                    _dec = report.context.get("decompiled_path") or report.context.get(
                        "workspace_path"
                    )
                    _src = [p for p in [_dec] if p and os.path.exists(p)]
                    _cp_in = [
                        {
                            "finding_type": getattr(f, "title", "") or "",
                            "type": getattr(f, "title", "") or "",
                            "severity": _sev(f),
                            "description": (getattr(f, "description", "") or "")[:600],
                            "file_path": getattr(f, "file_path", "") or "",
                            "cwe_id": getattr(f, "cwe_id", "") or "",
                        }
                        for f in _hi
                    ]
                    if _src:
                        _cp_enrich(_cp_in, _src)
                    _cp_res = await _cp_verify(_cp_in, source_paths=_src or None)
                    for f, r in zip(_hi, _cp_res):
                        _lbl = str(r.get("consensus_label", ""))
                        if hasattr(f, "verification_status"):
                            if _lbl.startswith("CONFIRMED"):
                                f.verification_status = "confirmed"
                            elif "FALSE_POSITIVE" in _lbl or _lbl == "LIKELY_HALLUCINATION":
                                f.verification_status = "false_positive"
                    _consensus_section = "\n" + _cp_render(_cp_res) + "\n"
                    _conf = sum(
                        1
                        for r in _cp_res
                        if str(r.get("consensus_label", "")).startswith("CONFIRMED")
                    )
                    logger.info(
                        f"[FullScan] 多模型共识核准: {len(_cp_res)} HIGH/CRITICAL -> {_conf} confirmed"
                    )
            except Exception as e:
                logger.warning(f"[FullScan] 多模型共识核准失败(非致命): {e}")

        # 8b.5 (exploit verification, gated + 非致命): 对 HIGH/CRITICAL findings 做 angr 符号
        # 可达性验证 (native .so), 真实(angr/esil/frida)可达 → verification_status=confirmed。
        # value-chain: 使 exploit_verifier.py (949L) 从孤儿能力接入报告。默认 OFF (SENTINEL_EXPLOIT_VERIFY=1)。
        await _maybe_exploit_verify(unified_findings, report, include_device_tools)

        # 8b+8d (attack chains): 在报告生成前从 base findings 构建 evidence → ChainEngine →
        # 攻击链 findings 合入 unified_findings, 使 md/sarif/html 报告包含攻击链 (value-chain 修复:
        # 原 chain 检测在报告写出后运行 → 报告里 0 攻击链)。全程 try/except 非致命 (失败=base 报告)。
        try:
            from ...pentest.chain_engine import ChainEngine
            from ...pentest.evidence import EvidenceBundle

            _base_findings = json.loads(ReportGenerator().to_json(unified_findings, scan_meta)).get(
                "findings", []
            )
            _bundle = EvidenceBundle.from_findings(_base_findings, apk_path=apk_path)
            _bundle.save(os.path.join(output_dir, "evidence_bundle.json"))
            # Coverage is not decoration: a report whose findings were never executed must say so,
            # otherwise an unverified scan renders exactly like a fully verified one.
            _coverage = {
                "bundle_coverage": str(_bundle.coverage),
                "schema_version": _bundle.schema_version,
                "verified_items": _bundle.verified_count,
                "pending_items": _bundle.pending_count,
                "unknowns": _bundle.unknowns,
                "unverified_high_severity": [
                    {
                        "title": item.title,
                        "severity": item.severity,
                        "file_path": item.file_path,
                        "coverage": str(item.coverage),
                    }
                    for item in _bundle.evidence_items
                    if item.severity.lower() in {"critical", "high"} and item.coverage != "complete"
                ],
            }
            scan_meta["evidence_coverage"] = _coverage
            with open(os.path.join(output_dir, "evidence_coverage.json"), "w") as _cf:
                json.dump(_coverage, _cf, indent=2, ensure_ascii=False)
            if _coverage["unverified_high_severity"]:
                logger.warning(
                    "[FullScan] %d HIGH/CRITICAL finding(s) carry no execution proof; report marks them unverified",
                    len(_coverage["unverified_high_severity"]),
                )
            _chains = ChainEngine().detect(_bundle)
            if _chains:
                with open(os.path.join(output_dir, "attack_chains.json"), "w") as _cf:
                    json.dump([c.to_dict() for c in _chains], _cf, indent=2, ensure_ascii=False)
                _chain_findings = [c.to_unified_finding_dict() for c in _chains]
                with open(os.path.join(output_dir, "chain_findings.json"), "w") as _cf:
                    json.dump(_chain_findings, _cf, indent=2, ensure_ascii=False)
                # 合入统一 findings → 进入下方 md/sarif/html 报告
                unified_findings.extend(_chain_finding_to_unified(cf) for cf in _chain_findings)
                logger.info(
                    f"[FullScan] Attack chains: {len(_chains)} detected & merged into reports, "
                    f"critical: {sum(1 for c in _chains if c.combined_severity in ('critical', 'high'))}"
                )
            else:
                logger.info("[FullScan] Attack chains: 0 detected")
        except Exception as e:
            logger.warning(f"[FullScan] Attack chain detection failed (non-fatal): {e}")

        # H1 pipeline (全 findings 接入): FQS 质量打分 + (gated) 3-LLM 交叉验证。
        # 接在此处(consensus + exploit_verify + attack chains 之后, 报告生成之前): unified_findings
        # 含 base + 攻击链且 verification_status 已由前序 enrichment 填充 → FQS validity 能读到 confirmed。
        # FQS 确定性便宜 → 总是跑; CrossValidator 3-LLM 昂贵 → gated SENTINEL_H1_CROSS_VALIDATION。全程非致命。
        try:
            from ...formats.apk.finding_quality_scorer import (
                FindingQualityScorer,
                apply_quality_scores_to_unified,
            )

            _fqs_stats = apply_quality_scores_to_unified(unified_findings, FindingQualityScorer())
            logger.info(
                f"[FullScan] H1 FQS: {_fqs_stats['scored']} findings 打分, "
                f"{_fqs_stats['submit_worthy']} submit-worthy"
            )
            if os.environ.get("SENTINEL_H1_CROSS_VALIDATION", "").lower() in ("1", "true", "yes"):
                from ...formats.apk.h1_cross_validator import (
                    H1CrossValidator,
                    apply_cross_validation_to_unified,
                )

                _cv_stats = await apply_cross_validation_to_unified(
                    unified_findings, H1CrossValidator()
                )
                logger.info(
                    f"[FullScan] H1 CrossValidation: {_cv_stats['validated']} validated, "
                    f"{_cv_stats['fast_track']} fast-track, {_cv_stats['rejected']} rejected"
                )
        except Exception as e:
            logger.warning(f"[FullScan] H1 pipeline failed (non-fatal): {e}")

        # Markdown报告
        gen = ReportGenerator()
        md_report = gen.to_markdown(unified_findings, scan_meta) + _consensus_section
        md_path = os.path.join(output_dir, "security_report.md")
        with open(md_path, "w") as f:
            f.write(md_report)
        logger.info(f"[FullScan] Markdown报告: {md_path}")

        # 去重后JSON
        dedup_json = gen.to_json(unified_findings, scan_meta)
        dedup_path = os.path.join(output_dir, "findings_unified.json")
        with open(dedup_path, "w") as f:
            f.write(dedup_json)

        # SARIF 2.1.0 output
        try:
            from ...reporting.sarif_renderer import findings_to_sarif, render_sarif_to_file

            sarif_findings = [
                {
                    "title": f.title,
                    "severity": f.severity.value,
                    "description": f.description,
                    "cwe_id": f.cwe_id,
                    "location": f"{f.file_path}:{f.line_number}" if f.file_path else "",
                    "remediation": f.remediation,
                    "evidence": f.evidence,
                    "confidence": f.confidence.value,
                    "masvs_category": cwe_to_masvs(f.cwe_id),
                    "verification_status": getattr(f, "verification_status", "unverified"),
                    "cvss_score": getattr(f, "cvss_score", None),
                    "quality_score": getattr(f, "quality_score", None),
                    "submit_decision": getattr(f, "submit_decision", "") or "",
                    "cross_validation_verdict": getattr(f, "cross_validation_verdict", "") or "",
                }
                for f in unified_findings
            ]
            target_name = os.path.basename(apk_path)
            sarif_doc = findings_to_sarif(sarif_findings, target_name=target_name)
            sarif_path = os.path.join(output_dir, "findings.sarif")
            render_sarif_to_file(sarif_doc, sarif_path)
            logger.info(f"[FullScan] SARIF report: {sarif_path}")
        except Exception as e:
            logger.warning(f"[FullScan] SARIF export failed (non-fatal): {e}")

        # NVD CVE enrichment (non-blocking, cache-only on first run)
        try:
            from ...external.nvd_cve_client import NVDClient

            nvd = NVDClient()
            enriched_dicts = [{"cwe_id": f.cwe_id, "title": f.title} for f in unified_findings]
            nvd.enrich_findings(enriched_dicts)
            cve_count = sum(1 for e in enriched_dicts if e.get("related_cves"))
            logger.info(
                f"[FullScan] NVD enrichment: {cve_count}/{len(enriched_dicts)} findings have related CVEs"
            )
        except Exception as e:
            logger.warning(f"[FullScan] NVD enrichment failed (non-fatal): {e}")

        # HTML report
        try:
            from ...reporting.html_report import findings_to_html, render_html_to_file

            html_findings = [
                {
                    "title": f.title,
                    "severity": f.severity.value,
                    "cwe_id": f.cwe_id,
                    "description": f.description,
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "source_tools": f.source_tools,
                    "cvss_score": getattr(f, "cvss_score", None),
                    "verification_status": getattr(f, "verification_status", "unverified"),
                    "quality_score": getattr(f, "quality_score", None),
                    "submit_decision": getattr(f, "submit_decision", "") or "",
                    "cross_validation_verdict": getattr(f, "cross_validation_verdict", "") or "",
                }
                for f in unified_findings
            ]
            html_content = findings_to_html(html_findings, scan_meta)
            html_path = os.path.join(output_dir, "security_report.html")
            render_html_to_file(html_content, html_path)
            logger.info(f"[FullScan] HTML report: {html_path}")
        except Exception as e:
            logger.warning(f"[FullScan] HTML export failed (non-fatal): {e}")

        # Vuln lifecycle (Top1 ASPM): unified findings → tracked vulns with SLA.
        # Default ON (SENTINEL_VULN_LIFECYCLE!=0). Fail-closed non-fatal: scan reports
        # still succeed if lifecycle export fails. False-positive findings skipped.
        if os.environ.get("SENTINEL_VULN_LIFECYCLE", "1") != "0" and unified_findings:
            try:
                from .vuln_lifecycle import ingest_unified_findings

                _lc = ingest_unified_findings(
                    unified_findings,
                    source="full_scan",
                    auto_confirm_submit_worthy=True,
                    max_records=int(os.environ.get("SENTINEL_VULN_LIFECYCLE_MAX", "200")),
                )
                # do not persist manager object
                _lc_out = {
                    "success": _lc.get("success"),
                    "backend_status": _lc.get("backend_status"),
                    "created_count": _lc.get("created_count"),
                    "skipped_false_positive": _lc.get("skipped_false_positive"),
                    "auto_confirmed": _lc.get("auto_confirmed"),
                    "statistics": _lc.get("statistics"),
                    "vulns": _lc.get("vulns"),
                }
                _lc_path = os.path.join(output_dir, "vuln_lifecycle.json")
                with open(_lc_path, "w", encoding="utf-8") as _lf:
                    json.dump(_lc_out, _lf, indent=2, ensure_ascii=False, default=str)
                logger.info(
                    f"[FullScan] Vuln lifecycle: {_lc_out.get('created_count', 0)} records "
                    f"(auto_confirmed={_lc_out.get('auto_confirmed', 0)}, "
                    f"skipped_fp={_lc_out.get('skipped_false_positive', 0)}) → {_lc_path}"
                )
            except Exception as e:
                logger.warning(f"[FullScan] Vuln lifecycle ingest failed (non-fatal): {e}")

        # H1 提交草稿 (rank-20): 为 SUBMIT-decision finding 起草 HackerOne markdown 草稿。
        # 仅填机器可 derive 字段 (severity/CVSS/CWE/remediation) + FQS 质量门; 叙述字段
        # (summary/steps/impact) 为显式 placeholder — 绝不臆造 (anti-deception rule #9)。
        # 输出 h1_report_drafts.md 明确标注 DRAFT / NOT submission-ready → 人工补全叙述后方可提交。
        try:
            from ...formats.apk.h1_report_renderer import H1ReportData, H1ReportRenderer

            _submit_decisions = ("SUBMIT_IMMEDIATELY", "SUBMIT_WITH_CAUTION")
            _draft_findings = [
                f
                for f in unified_findings
                if (getattr(f, "submit_decision", "") or "") in _submit_decisions
            ]
            if _draft_findings:
                _renderer = H1ReportRenderer()
                _drafts = [
                    _renderer.render_draft(H1ReportData.from_unified_finding(f))
                    for f in _draft_findings
                ]
                h1_draft_doc = (
                    f"# H1 Submission Drafts — {len(_drafts)} SUBMIT-decision finding(s)\n\n"
                    "> ⚠️ Auto-generated DRAFTS. Each requires a human to write the narrative\n"
                    "> (Summary / Steps to Reproduce / Impact) before submission to HackerOne.\n\n"
                    + "\n\n---\n\n".join(_drafts)
                )
                h1_draft_path = os.path.join(output_dir, "h1_report_drafts.md")
                with open(h1_draft_path, "w") as f:
                    f.write(h1_draft_doc)
                logger.info(
                    f"[FullScan] H1 submission drafts: {h1_draft_path} ({len(_drafts)} finding(s))"
                )
        except Exception as e:
            logger.warning(f"[FullScan] H1 draft generation failed (non-fatal): {e}")
    except Exception as e:
        logger.warning(f"[FullScan] Findings去重/报告生成失败(非致命): {e}")

    # 7. 保存结果
    result_path = os.path.join(output_dir, "fullscan_report.json")
    with open(result_path, "w") as f:
        json.dump(report.to_dict(), f, indent=2, ensure_ascii=False, default=str)

    # 保存详细结果 (流式写入, 避免内存膨胀)
    # F3 (cycle 19 scenario): 单工具结果无上限 → 751 工具产出 110MB details 文件
    # (其余产物合计 <600KB)。加 per-tool 截断: 超大结果只保留摘要 + 截断标记,
    # 完整数据仍在内存管线中流转 (details 文件只是落盘快照, 不是唯一消费入口)。
    _DETAILS_MAX_TOOL_BYTES = int(os.environ.get("SENTINEL_DETAILS_MAX_TOOL_KB", "256")) * 1024
    details_path = os.path.join(output_dir, "fullscan_details.json")
    _details_truncated = 0
    with open(details_path, "w") as f:
        f.write("{")  # 开始JSON对象
        first = True
        for name, result in report.results.items():
            if not first:
                f.write(",")
            first = False
            # 序列化单个工具结果
            # F8 (cycle 21): 超时≠后端不可用 — timeout 的 backend_status 标
            # "timeout_discarded"(线程仍在跑但结果被丢弃), 与"环境缺依赖"的
            # unavailable 区分, 下游可据此判断重试是否有意义。
            if not result.data:
                tool_data = {
                    "backend_status": (
                        "timeout_discarded" if result.status == "timeout" else "unavailable"
                    ),
                    "status": result.status,
                }
                # c32 可观测性: error/message 随 details 落盘——修复前
                # error-status 工具在 details.json 里 error 字段为空
                # （c24 归因 12 工具空 error 的落盘侧根因）。
                if result.error:
                    tool_data["error"] = result.error
                if result.status == "skipped" and result.skip_reason:
                    tool_data["skip_reason"] = result.skip_reason
            else:
                tool_data = result.data
                if isinstance(tool_data, dict) and "backend_status" not in tool_data:
                    if result.status == "success":
                        tool_data["backend_status"] = "real" if tool_data else "unavailable"
                    elif result.status == "timeout":
                        tool_data["backend_status"] = "timeout_discarded"
                    else:
                        tool_data["backend_status"] = "unavailable"
                # c32 可观测性: data 非空但 status=error 时, ToolResult.error
                # （异常文本）也随 details 落盘——修复前 error-status 工具
                # 的异常文本只在内存, details.json 查不到。
                if result.error and isinstance(tool_data, dict) and "error" not in tool_data:
                    tool_data["error"] = result.error
                # c32 兜底: 工具正常返回（未抛异常）时 ToolResult.status
                # 恒 "success"（引擎层只看调用是否抛异常）——内层
                # {"status": "error", "message": ...} 在 data dict 里。
                # data 内层 status=error 且无 error 键时, 从 message 提取
                # （_process_result 5a4829bef2 已把内层 error JSON 的
                # message 提升到外层 data dict）。
                if (
                    isinstance(tool_data, dict)
                    and tool_data.get("status") in ("error", "failed")
                    and not tool_data.get("error")
                    and tool_data.get("message")
                ):
                    tool_data["error"] = tool_data["message"]
            _payload = json.dumps(tool_data, ensure_ascii=False, default=str)
            if len(_payload.encode("utf-8", errors="replace")) > _DETAILS_MAX_TOOL_BYTES:
                _details_truncated += 1
                _payload = json.dumps(
                    {
                        "backend_status": (
                            tool_data.get("backend_status", "unavailable")
                            if isinstance(tool_data, dict)
                            else "unavailable"
                        ),
                        "status": result.status,
                        "details_truncated": True,
                        "original_bytes": len(_payload.encode("utf-8", errors="replace")),
                        "summary_keys": (
                            list(tool_data.keys())[:30] if isinstance(tool_data, dict) else None
                        ),
                    },
                    ensure_ascii=False,
                )
            f.write(json.dumps(name, ensure_ascii=False))
            f.write(": ")
            f.write(_payload)
            # 释放内存
            result.data = None
        f.write("}")  # 结束JSON对象

    # 8.5 检查级账本: 每个检查究竟是 executed / skipped / crashed / unavailable / timeout。
    #     汇总计数分不清「本机没这个后端」和「工具崩了」，账本把它们分开记录。
    try:
        from .check_ledger import LEDGER_NAME, build_ledger

        _tool_results = {
            name: {
                "status": r.status,
                "error": r.error,
                "skip_reason": r.skip_reason,
            }
            for name, r in report.results.items()
        }
        _ledger = build_ledger(_tool_results)
        with open(os.path.join(output_dir, LEDGER_NAME), "w", encoding="utf-8") as _lf:
            json.dump(_ledger, _lf, indent=2, ensure_ascii=False)
        # F3: details 截断统计（哪些工具的落盘快照被截断, 完整数据仍在内存管线）
        scan_meta["details_truncation"] = {
            "truncated_tools": _details_truncated,
            "max_tool_bytes": _DETAILS_MAX_TOOL_BYTES,
        }
        scan_meta["check_ledger"] = {
            "counts": _ledger["counts"],
            "coverage_pct": _ledger["coverage_pct"],
            "checks_total": _ledger["checks_total"],
        }
        # 动态能力是否真的答过。与「动态跑过但没发现」在 findings 里无法区分，所以单独记账，
        # 由报告裁决（_report_verdict）决定要不要把结论降成 INCONCLUSIVE。
        # skip_reason 在账本里优先于 unavailable（「故意没跑」不等于「后端不存在」），所以动态
        # 后端缺失多数落在 skipped 而不是 unavailable——两处都要看。
        _dyn_markers = ("dynamic", "frida", "certus", "stnel", "emulator", "adb")
        _not_run = {**_ledger["not_run_here"]["unavailable"], **_ledger["not_run_here"]["skipped"]}
        _dyn_missing = [
            name
            for name, reason in _not_run.items()
            if any(marker in f"{name} {reason}".lower() for marker in _dyn_markers)
        ]
        scan_meta["dynamic_capability"] = {
            "required": True,
            "available": not _dyn_missing,
            "reason": (
                ("dynamic backend never answered: " + ", ".join(sorted(_dyn_missing)[:5]))
                if _dyn_missing
                else ""
            ),
        }
        # Metrics file: the ledger is only read by humans unless something scrapes it.
        from .check_ledger_metrics import export_ledger_metrics

        _metrics_text = export_ledger_metrics(_ledger)
        if _metrics_text:
            with open(
                os.path.join(output_dir, "check_ledger_metrics.prom"), "w", encoding="utf-8"
            ) as _mf:
                _mf.write(_metrics_text)
        if _ledger["attention_required"]["crashed"]:
            logger.warning(
                "[FullScan] %d check(s) crashed (see %s); they are not evidence of a clean target",
                len(_ledger["attention_required"]["crashed"]),
                LEDGER_NAME,
            )
    except Exception as exc:  # pragma: no cover - ledger must never abort a scan
        logger.warning("[FullScan] check ledger skipped: %s", exc)

    # 9. Run manifest: 让第三方能核对「这份输出是哪个代码版本、哪个目标、哪些产物」。
    #    报告本身不是证据, 可核验才是; 缺 target_sha256 时 manifest 会显式写入 limitations。
    try:
        from .run_manifest import build_run_manifest, write_run_manifest

        # `_bundle` is created in the earlier evidence step, which is allowed to fail; without it
        # the manifest records the target as unidentified instead of guessing.
        _bundle_obj = locals().get("_bundle")
        _manifest = build_run_manifest(
            output_dir,
            scan_meta=scan_meta,
            target_sha256=getattr(_bundle_obj, "target_sha256", ""),
            target_size=getattr(_bundle_obj, "target_size", 0),
        )
        write_run_manifest(output_dir, _manifest)
        logger.info(
            "[FullScan] run manifest: %s (%d artifacts)",
            _manifest.get("schema"),
            len(_manifest.get("artifacts", [])),
        )
    except Exception as e:  # noqa: BLE001 - manifest 失败不应吞掉一次真实扫描
        logger.warning(f"[FullScan] run manifest 写入失败(非致命): {e}")

    logger.info(
        f"[FullScan] 完成! "
        f"总耗时: {report.end_time - report.start_time:.1f}s, "
        f"执行: {report.executed}/{report.total_tools}, "
        f"成功: {report.succeeded}, 失败: {report.failed}, "
        f"跳过: {report.skipped}, 超时: {report.timed_out}"
    )
    logger.info(f"[FullScan] 报告: {result_path}")

    # 8b (evidence bundle) + 8d (attack chains) 已上移到报告生成前 (unified_findings 合入攻击链
    # → md/sarif/html 报告包含攻击链)。evidence_bundle.json 亦在上方写出, 供下方 8c 验证读取。

    # 8c. 自动验证 (--verify模式, 使用SDK Orchestrator)
    if kwargs.get("verify_mode", False):
        try:
            from ...pentest.adapters import register_all_adapters
            from ...pentest.evidence import EvidenceBundle
            from ...pentest.exploit_sdk import ExploitOrchestrator, ExploitToolRegistry

            evidence_path = os.path.join(output_dir, "evidence_bundle.json")
            if os.path.exists(evidence_path):
                bundle = EvidenceBundle.load(evidence_path)
                registry = ExploitToolRegistry()
                register_all_adapters(registry)
                orchestrator = ExploitOrchestrator(registry)
                top = bundle.get_top_priority(kwargs.get("verify_top", 5))
                results = orchestrator.verify_batch(top)
                bundle.exploit_results.extend(results)
                for e, r in zip(top, results):
                    if r.success:
                        from ...pentest.evidence import VerifyStatus

                        e.verify_status = VerifyStatus.VERIFIED
                bundle.save(evidence_path)
                verified = sum(1 for r in results if r.success)
                logger.info(
                    f"[FullScan] Verify (SDK): {verified}/{len(results)} "
                    f"findings confirmed ({registry.enabled_count} tools)"
                )
        except Exception as e:
            logger.warning(f"[FullScan] Verify failed (non-fatal): {e}")

    # 9. 保存扫描历史
    try:
        from ...reporting.finding_models import generate_executive_summary
        from ...reporting.scan_history import ScanHistoryStore, ScanRecord

        history = ScanHistoryStore()
        # Build executive summary for risk_score
        raw_findings = [
            {"severity": s, "cwe": ""} for s, c in report.findings_summary.items() for _ in range(c)
        ]
        summary = generate_executive_summary(raw_findings)
        history.save(
            ScanRecord(
                apk_name=os.path.basename(apk_path),
                findings_count=sum(report.findings_summary.values()),
                critical_count=report.findings_summary.get("critical", 0),
                high_count=report.findings_summary.get("high", 0),
                medium_count=report.findings_summary.get("medium", 0),
                low_count=report.findings_summary.get("low", 0),
                tool_success_rate=report.succeeded / max(report.executed, 1),
                duration_seconds=report.end_time - report.start_time,
                risk_score=summary.get("risk_score", 0),
                report_path=result_path,
            )
        )
        logger.info(f"[FullScan] Scan history saved ({history.count()} total records)")
    except Exception as e:
        logger.warning(f"[FullScan] History save failed (non-fatal): {e}")

    # 10. Webhook通知
    try:
        import os as _os

        webhook_url = _os.environ.get("SENTINEL_WEBHOOK_URL", "")
        if webhook_url:
            from ...reporting.webhook_notifier import WebhookNotifier, WebhookPayload

            notifier = WebhookNotifier(urls=[webhook_url])
            notifier.send(
                WebhookPayload.scan_complete(
                    apk_path=apk_path,
                    findings_count=sum(report.findings_summary.values()),
                    critical_count=report.findings_summary.get("critical", 0),
                    high_count=report.findings_summary.get("high", 0),
                    duration_seconds=report.end_time - report.start_time,
                    success_rate=report.succeeded / max(report.executed, 1),
                    report_path=result_path,
                )
            )
            logger.info(f"[FullScan] Webhook notified: {webhook_url}")
    except Exception as e:
        logger.warning(f"[FullScan] Webhook failed (non-fatal): {e}")

    # 10. 触发告警 (findings数量告警)
    try:
        from .alerting_engine import AlertingEngine

        alerting = AlertingEngine()
        critical_count = report.findings_summary.get("critical", 0)
        high_count = report.findings_summary.get("high", 0)
        if critical_count > 0:
            alerting.evaluate("critical_findings", float(critical_count))
        if high_count > 0:
            alerting.evaluate("high_findings", float(high_count))
        alerting.evaluate("scan_failure_rate", float(report.failed) / max(report.executed, 1) * 100)
        logger.info(f"[FullScan] Alerting: {len(alerting.get_active_alerts())} active alerts")
    except Exception as e:
        logger.warning(f"[FullScan] Alerting failed (non-fatal): {e}")

    # 8. 自动构建知识图谱 (VT Graph style)
    try:
        from src.knowledge.scan_to_graph import ScanToGraphEngine

        stg = ScanToGraphEngine()
        graph_stats = stg.ingest(result_path)
        logger.info(f"[FullScan] 图谱构建: {graph_stats}")
        d3_path = os.path.join(output_dir, "threat_graph.json")
        stg.export_d3(d3_path)
        logger.info(f"[FullScan] 图谱导出: {d3_path}")
    except Exception as e:
        logger.warning(f"[FullScan] 图谱构建失败(非致命): {e}")

    return report


def _ad_reject(tool_name: str, data: Any) -> bool:
    """Anti-deception gate (与 LangGraph 路径 graph_utils.py:220 一致): 拒绝 simulated/后端
    unavailable 工具的 findings。返回 True=拒绝 (不计入 findings)。确定性 full_scan 主路径此前
    绕过此 gate → backend unavailable/simulated 工具的 findings 会混入报告, 违反反欺骗铁律 #9。"""
    if not isinstance(data, dict):
        return False
    try:
        from ...formats.apk.apk_analysis_defaults import validate_anti_deception
    except ImportError:
        return False
    try:
        return not validate_anti_deception(tool_name, data).get("valid", True)
    except Exception:
        return False


def _summarize_findings(report: FullScanReport) -> Dict[str, int]:
    """汇总所有工具的findings严重程度。"""
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for name, result in report.results.items():
        if result.status != "success" or not result.data:
            continue
        data = result.data
        if not isinstance(data, dict):
            continue
        if _ad_reject(name, data):  # anti-deception: 拒绝 simulated/unavailable 后端 findings
            continue
        # 不同工具返回findings的方式不同, 尝试多种模式
        findings = data.get("findings", data.get("vulnerabilities", []))
        if isinstance(findings, list):
            for f in findings:
                sev = "info"
                if isinstance(f, dict):
                    sev = f.get("severity", f.get("risk_level", "info")).lower()
                if sev in severity_counts:
                    severity_counts[sev] += 1
        # 检查risk_level字段
        risk = data.get("risk_level", data.get("severity", ""))
        if isinstance(risk, str) and risk.lower() in severity_counts:
            severity_counts[risk.lower()] += 1
    return severity_counts


# ============================================================
# 同步包装器
# ============================================================


def sentinel_full_scan_sync(
    apk_path: str,
    output_dir: Optional[str] = None,
    progress_callback: Optional[Callable] = None,
    include_device_tools: Optional[bool] = None,
    tool_timeout: float = TOOL_TIMEOUT,
    file_format: str = "apk",
    serial_mode: bool = False,
    **kwargs: Any,
) -> FullScanReport:
    """同步版本的全量扫描。"""
    return asyncio.run(
        sentinel_full_scan(
            apk_path,
            output_dir,
            progress_callback,
            include_device_tools,
            tool_timeout,
            file_format,
            serial_mode,
            **kwargs,
        )
    )


async def sentinel_full_scan(
    apk_path: str,
    output_dir: Optional[str] = None,
    progress_callback: Optional[Callable[[int, int, str], None]] = None,
    include_device_tools: Optional[bool] = None,
    tool_timeout: float = TOOL_TIMEOUT,
    file_format: str = "apk",
    serial_mode: bool = False,
    **kwargs: Any,
) -> FullScanReport:
    """公开入口：同一线程对同一文件的嵌套扫描直接拒绝，不再静默递归。

    护栏放在入口而不是调用点，因为重入是从一个**工具**进来的（`scan_single_apk_batch`），
    任何未来的包装层都会忘记检查。
    """
    key = (threading.get_ident(), os.path.abspath(apk_path))
    depth = _INFLIGHT_SCANS.get(key, 0)
    if depth:
        logger.warning(f"[FullScan] 拒绝重入: {apk_path} 已在本线程的扫描中 (depth={depth})")
        return FullScanReport(
            apk_path=apk_path,
            start_time=time.time(),
            end_time=time.time(),
            error="pipeline_reentry_refused: this file is already being scanned by this thread",
        )
    _INFLIGHT_SCANS[key] = depth + 1
    try:
        return await _scan_impl(
            apk_path,
            output_dir=output_dir,
            progress_callback=progress_callback,
            include_device_tools=include_device_tools,
            tool_timeout=tool_timeout,
            file_format=file_format,
            serial_mode=serial_mode,
            **kwargs,
        )
    finally:
        if _INFLIGHT_SCANS.get(key, 0) <= 1:
            _INFLIGHT_SCANS.pop(key, None)
        else:
            _INFLIGHT_SCANS[key] -= 1
