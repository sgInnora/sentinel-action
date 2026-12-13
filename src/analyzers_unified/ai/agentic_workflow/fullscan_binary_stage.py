"""二进制阶段执行 + exploit 验证（binary stage 层） — 从 full_scan.py 拆分（T6 续，Cycle 9）。

原文件: full_scan.py（3232 行）→ 拆分为 6 个 ≤1500 行子模块（分层 import，无循环依赖）。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations

from src.analyzers_unified.ai.agentic_workflow.fullscan_execute import (  # noqa: F401
    _execute_batch,
    _execute_serial,
)
from src.analyzers_unified.ai.agentic_workflow.fullscan_tool_classify import (  # noqa: F401
    FullScanReport,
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


def _find_native_libs(apk_path: str) -> List[str]:
    """从APK中找到arm64 .so文件路径列表用于binary_path参数 (优先arm64, 最多5个)。"""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            so_files = [n for n in zf.namelist() if n.endswith(".so") and "arm64" in n]
            if not so_files:
                so_files = [n for n in zf.namelist() if n.endswith(".so")]
            return so_files[:5]  # 最多5个
    except Exception:
        return []


async def _execute_binary_stage(
    tools: list,
    context: Dict[str, Any],
    apk_path: str,
    report: FullScanReport,
    progress_callback: Optional[Callable],
    timeout: float,
    serial: bool,
) -> None:
    """Stage 4: 对 APK 内多个 .so 分别注入 binary_path 运行全部 binary 工具 (解除单 .so 限制)。

    原逻辑仅提取第一个 arm64 .so → 多 .so APK 漏检 (影响全部 26 个 binary 工具)。现扫描
    top-N (MAX_BINARY_TARGETS), 每个 .so 的结果以 tool_name@<so basename> 区分 (单 .so 时
    不加后缀, 完全向后兼容)。多目标的额外运行计入 total_tools (coverage_pct 准确)。
    无 .so / 无 workspace / 解压全失败 → fallback binary_path=apk_path 运行一次 (工具自行诚实处理)。
    """
    runner = _execute_serial if serial else _execute_batch
    native_libs = _find_native_libs(apk_path)[:MAX_BINARY_TARGETS]

    if not native_libs or "workspace_path" not in context:
        context["binary_path"] = apk_path
        context["file_path"] = apk_path
        report.context["binary_path"] = (
            apk_path  # surface to report-time consumers (exploit_verify)
        )
        await runner(tools, context, 4, report, progress_callback, timeout)
        return

    ws = context["workspace_path"]
    extracted_targets: List[Tuple[str, str]] = []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for so_name in native_libs:
                try:
                    safe_extract_member(zf, so_name, ws)
                    extracted_targets.append((so_name, os.path.join(ws, so_name)))
                except Exception as e:
                    logger.warning(f"[FullScan] .so解压失败 {so_name}: {e}")
    except Exception as e:
        logger.warning(f"[FullScan] .so解压失败: {e}")

    if not extracted_targets:
        context["binary_path"] = apk_path
        context["file_path"] = apk_path
        report.context["binary_path"] = (
            apk_path  # surface to report-time consumers (exploit_verify)
        )
        await runner(tools, context, 4, report, progress_callback, timeout)
        return

    multi = len(extracted_targets) > 1
    if multi:
        # 多目标: 额外 (N-1) 轮工具运行计入总数, 保持 coverage_pct 准确
        report.total_tools += len(tools) * (len(extracted_targets) - 1)
    report.context["binary_targets"] = [so for so, _ in extracted_targets]
    # 主 .so 绝对路径 surface 到 report.context, 供报告期消费者 (exploit_verify) 触发 angr。
    # 局部 context["binary_path"] 仅供工具阶段, 不进 report → 修隐藏 no-op (0 confirmed)。
    report.context["binary_path"] = extracted_targets[0][1]
    # basename → 绝对路径映射, 供 exploit_verify 按 finding 的 source .so 精确路由 (多 .so 防漏报)。
    report.context["binary_target_paths"] = {
        os.path.basename(so): abspath for so, abspath in extracted_targets
    }

    for so_name, extracted in extracted_targets:
        context["binary_path"] = extracted
        context["file_path"] = extracted
        suffix = os.path.basename(so_name) if multi else ""
        logger.info(f"[FullScan] binary target: {so_name} → {extracted}")
        await runner(
            tools,
            context,
            4,
            report,
            progress_callback,
            timeout,
            result_suffix=suffix,
        )


# ============================================================
# Exploit verification 接线 (gated, value-chain): 使 exploit_verifier.py 的
# ExploitVerificationPipeline (949L 孤儿能力, 原仅 __main__ 可及) 的符号可达性判定
# 进入报告 — 真实可达则标 verification_status=confirmed (auditable/verified MOAT 信号)。
# ============================================================

# 仅这些 method 算"真实验证" — pattern 是纯 CWE 查分无后端, 绝不产 confirmed (防假信号)
_EXPLOIT_REAL_SYMBOLIC_METHODS = frozenset({"angr", "esil"})


def _is_real_runtime(rr: Any) -> bool:
    """True only after a real Frida/certus inject reports crash_triggered.

    method=unavailable / heuristic / script_only must never confirm.
    Missing method defaults to empty string, never 'frida'.
    """
    return bool(
        rr and getattr(rr, "crash_triggered", False) and getattr(rr, "method", "") == "frida"
    )


def _apply_exploit_verification(
    unified_findings: List[Any],
    binary_path: str = "",
    enable_runtime: bool = False,
    cap: int = 5,
    binary_targets: Optional[Dict[str, str]] = None,
) -> int:
    """对 HIGH/CRITICAL findings 做符号可达性验证 (angr on native .so), 原地富化:
    真实符号(angr/esil)可达 或 frida runtime crash → verification_status=confirmed +
    可利用性证据追加进 evidence。additive/无 schema 变更。返回 confirmed 数量。

    正确性铁律: PATTERN 方法(无后端, 纯 CWE 启发式)即使 reachable=True 也**不**标 confirmed —
    否则报告出现无实证支撑的 "confirmed", 破坏 auditable MOAT。
    """
    from .exploit_verifier import ExploitVerificationPipeline

    def _sev(_f: Any) -> str:
        _s = getattr(_f, "severity", "")
        return str(getattr(_s, "value", _s)).upper()

    targets = [
        f
        for f in unified_findings
        if _sev(f) in ("CRITICAL", "HIGH")
        and getattr(f, "verification_status", "unverified") != "false_positive"
    ][:cap]
    if not targets:
        return 0

    binary_targets = binary_targets or {}
    dicts = []
    for f in targets:
        _fp = getattr(f, "file_path", "") or ""
        # 多 .so 路由: 按 finding 的 source .so basename 匹配对应 binary; 无匹配 → 主 binary_path。
        # 避免用错 .so 验证 (finding 来自 libB 却跑 libA → unreachable → confirmed 漏报)。
        _so = binary_targets.get(os.path.basename(_fp), "") or binary_path
        dicts.append(
            {
                "finding_id": str(id(f)),
                "cwe_id": getattr(f, "cwe_id", "") or "",
                "severity": _sev(f),
                "description": getattr(f, "description", "") or "",
                "function": (
                    (f.raw_data or {}).get("function_name")
                    or (f.raw_data or {}).get("symbol")
                    or _fp
                ),
                "target": {"path": _so},
            }
        )

    pipeline = ExploitVerificationPipeline(enable_symbolic=True, enable_runtime=enable_runtime)
    # 全局 binary_path 传空 → per-finding target.path 生效 (verify_findings: binary_path or target.path)
    reports = pipeline.verify_findings(dicts, binary_path="")

    confirmed = 0
    for f, vr in zip(targets, reports):
        pr = getattr(vr, "path_result", None)
        rr = getattr(vr, "runtime_result", None)
        real_symbolic = bool(
            pr
            and getattr(pr, "reachable", False)
            and getattr(pr, "method", "") in _EXPLOIT_REAL_SYMBOLIC_METHODS
        )
        # 反欺骗 #11: heuristic/unavailable 不是真实执行证据。
        # 只有真实 Frida 注入(method=frida 且 crash_triggered)
        # 或真实符号执行(real_symbolic)才能标 confirmed。
        real_runtime = _is_real_runtime(rr)
        if not (real_symbolic or real_runtime):
            continue
        if getattr(f, "verification_status", "unverified") == "false_positive":
            continue
        f.verification_status = "confirmed"
        uf = vr.to_unified_finding()
        _method = getattr(pr, "method", "") if real_symbolic else "runtime"
        note = (
            f"[exploit_verifier] {uf.get('description', '')} "
            f"(method={_method}, score={float(uf.get('exploitability_score', 0) or 0):.0f}/100, "
            f"difficulty={uf.get('exploitability_difficulty', 'unknown')})"
        )
        f.evidence = f"{f.evidence}\n{note}".strip() if getattr(f, "evidence", "") else note
        confirmed += 1
    return confirmed


async def _maybe_exploit_verify(
    unified_findings: List[Any],
    report: Any,
    include_device_tools: bool,
) -> int:
    """Gated + 非致命 exploit verification 入口。默认 OFF (SENTINEL_EXPLOIT_VERIFY=1 开)。
    因 angr 慢/重 (cap × ~30s), 用 asyncio.to_thread 桥接避免阻塞事件循环。返回 confirmed 数。"""
    if os.environ.get("SENTINEL_EXPLOIT_VERIFY", "0") != "1" or not unified_findings:
        return 0
    try:
        cap = int(os.environ.get("SENTINEL_EXPLOIT_VERIFY_CAP", "5"))
        _ctx = getattr(report, "context", None) or {}
        binary_path = _ctx.get("binary_path", "")
        binary_targets = _ctx.get("binary_target_paths", {})
        confirmed = await asyncio.to_thread(
            _apply_exploit_verification,
            unified_findings,
            binary_path,
            include_device_tools,
            cap,
            binary_targets,
        )
        logger.info(
            f"[FullScan] Exploit verify (SENTINEL_EXPLOIT_VERIFY): {confirmed} confirmed "
            f"(binary={bool(binary_path)}, frida={include_device_tools})"
        )
        return confirmed
    except Exception as e:
        logger.warning(f"[FullScan] Exploit verify failed (non-fatal): {e}")
        return 0


# ============================================================
# 主入口: sentinel_full_scan
# ============================================================
