"""
高级分析引擎
===========

执行深度分析功能，包括数据流分析、控制流分析、污点分析和符号执行。

主要功能:
- 数据流分析: 追踪数据在程序中的流动
- 控制流分析: 分析程序执行路径
- 污点分析: 追踪敏感数据传播
- 符号执行: 探索程序执行路径
"""

import asyncio
import json
import logging
import os
import re
import zipfile
from collections import defaultdict
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Type

import networkx as nx


logger = logging.getLogger(__name__)


class TaintLevel(Enum):
    """污点级别"""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DataFlowType(Enum):
    """数据流类型"""

    SOURCE = "source"  # 数据源
    SINK = "sink"  # 数据汇
    PROPAGATOR = "propagator"  # 传播点
    SANITIZER = "sanitizer"  # 清理点


class AdvancedAnalysisEngine:
    """高级分析引擎"""

    def __init__(self) -> None:
        """初始化高级分析引擎"""
        # 数据流图
        self.data_flow_graph = nx.DiGraph()

        # 控制流图
        self.control_flow_graph = nx.DiGraph()

        # 污点源和汇定义
        self.taint_sources = self._define_taint_sources()
        self.taint_sinks = self._define_taint_sinks()

        # 分析缓存
        self.cache = {}

    async def initialize(self) -> None:
        """初始化引擎"""
        logger.info("Initializing Advanced Analysis Engine")

    def _define_taint_sources(self) -> Dict[str, TaintLevel]:
        """定义污点源"""
        return {
            # 用户输入
            "getIntent": TaintLevel.HIGH,
            "getExtras": TaintLevel.HIGH,
            "getText": TaintLevel.MEDIUM,
            "getQueryParameter": TaintLevel.HIGH,
            # 网络输入
            "getInputStream": TaintLevel.HIGH,
            "getResponseBody": TaintLevel.HIGH,
            "receive": TaintLevel.HIGH,
            # 文件输入
            "readFile": TaintLevel.MEDIUM,
            "readLine": TaintLevel.MEDIUM,
            "openFileInput": TaintLevel.MEDIUM,
            # 数据库
            "query": TaintLevel.MEDIUM,
            "rawQuery": TaintLevel.HIGH,
            # 系统信息
            "getDeviceId": TaintLevel.CRITICAL,
            "getLine1Number": TaintLevel.CRITICAL,
            "getSubscriberId": TaintLevel.CRITICAL,
            "getSimSerialNumber": TaintLevel.CRITICAL,
            # 位置信息
            "getLatitude": TaintLevel.HIGH,
            "getLongitude": TaintLevel.HIGH,
            "getLastKnownLocation": TaintLevel.HIGH,
            # 传感器
            "onSensorChanged": TaintLevel.LOW,
            "getPrimaryClip": TaintLevel.MEDIUM,
        }

    def _define_taint_sinks(self) -> Dict[str, TaintLevel]:
        """定义污点汇"""
        return {
            # 网络输出
            "openConnection": TaintLevel.HIGH,
            "execute": TaintLevel.HIGH,
            "sendMessage": TaintLevel.HIGH,
            "post": TaintLevel.HIGH,
            # 文件输出
            "writeFile": TaintLevel.MEDIUM,
            "openFileOutput": TaintLevel.MEDIUM,
            "write": TaintLevel.MEDIUM,
            # 数据库
            "execSQL": TaintLevel.HIGH,
            "insert": TaintLevel.MEDIUM,
            "update": TaintLevel.MEDIUM,
            # 日志
            "Log.d": TaintLevel.LOW,
            "Log.i": TaintLevel.LOW,
            "Log.e": TaintLevel.MEDIUM,
            "Log.w": TaintLevel.MEDIUM,
            # SMS/电话
            "sendTextMessage": TaintLevel.CRITICAL,
            "call": TaintLevel.CRITICAL,
            # 系统命令
            "Runtime.exec": TaintLevel.CRITICAL,
            "ProcessBuilder": TaintLevel.CRITICAL,
            # Web视图
            "loadUrl": TaintLevel.HIGH,
            "evaluateJavascript": TaintLevel.HIGH,
            # Intent
            "startActivity": TaintLevel.MEDIUM,
            "startService": TaintLevel.MEDIUM,
            "sendBroadcast": TaintLevel.MEDIUM,
        }

    async def analyze_data_flow(self, apk_path: str, work_dir: Path) -> Dict[str, Any]:
        """
        执行数据流分析

        Args:
            apk_path: APK文件路径
            work_dir: 工作目录

        Returns:
            数据流分析结果
        """
        logger.info("Performing data flow analysis")

        # T2-1 M-fix: wire 真实 angr ReachingDefinitions (RDA, 替代原硬编码 3 节点 stub)。
        # 从 APK 抽 native .so → CFGFast → 每函数 per-function RDA (可 scale, 限 subject=f,
        # 实测 ~0.05s/函数) → 真实 reaching-definition 数据流 metrics (def-use 计数)。
        # backend_status=real 仅当 angr 可用且 ≥1 .so 成功分析; 否则诚实 unavailable。
        # 保守反 FP: sensitive_flows/data_leaks 诚实留空 (source→sink 由 analyze_taint 覆盖,
        # 避 FP/重复); 仅报 rock-solid 的 reaching-def metrics。
        # bounded: cap MAX_RDA_FUNCS (优先大函数) 防大 .so 函数爆炸, 不静默截断 (note 标 capped)。
        # (上轮误判: 仅考虑全程序 DDG/CFGEmulated 不 scale 而 defer; per-function RDA 可 scale。)
        return await self._real_data_flow_analysis(apk_path, work_dir)

    _MAX_RDA_FUNCS: int = 400  # bounded: per-function RDA 函数数上限 (防大 .so 爆炸)

    @staticmethod
    def _data_flow_unavailable(note: str) -> Dict[str, Any]:
        """诚实的 data-flow unavailable 返回 (无伪造)。"""
        return {
            "data_flows": [],
            "sensitive_flows": [],
            "data_leaks": [],
            "flow_graph": None,
            "statistics": {
                "total_flows": 0,
                "sensitive_flows": 0,
                "potential_leaks": 0,
                "node_count": 0,
                "edge_count": 0,
                "functions_analyzed": 0,
                "total_definitions": 0,
                "total_memory_defs": 0,
                "backend_errors": 0,
                "capped": False,
            },
            "backend_status": "unavailable",
            "note": note,
        }

    @staticmethod
    def _rda_functions(so_path: str, max_funcs: int) -> Tuple[List[Dict[str, Any]], bool]:
        """angr CFGFast + per-function RDA → 每函数 reaching-definition metrics。

        返回 (per-function metrics 列表, 是否触发函数数 cap)。
        """
        import logging as _logging

        import angr
        from angr.knowledge_plugins.key_definitions.atoms import MemoryLocation, Register

        _logging.getLogger("angr").setLevel(_logging.ERROR)
        _logging.getLogger("cle").setLevel(_logging.ERROR)
        proj = angr.Project(so_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast()
        funcs = [
            f
            for f in cfg.kb.functions.values()
            if not f.is_plt and not f.is_simprocedure and (f.size or 0) > 0
        ]
        funcs.sort(key=lambda f: f.size or 0, reverse=True)  # 优先大函数
        capped = len(funcs) > max_funcs
        out: List[Dict[str, Any]] = []
        for f in funcs[:max_funcs]:
            try:
                rda = proj.analyses.ReachingDefinitions(subject=f, observe_all=True)
                defs = list(rda.all_definitions)
            except Exception:
                continue
            reg = sum(1 for d in defs if isinstance(d.atom, Register))
            mem = sum(1 for d in defs if isinstance(d.atom, MemoryLocation))
            out.append(
                {
                    "function": f.name,
                    "address": hex(f.addr),
                    "total_defs": len(defs),
                    "register_defs": reg,
                    "memory_defs": mem,
                }
            )
        return out, capped

    async def _real_data_flow_analysis(self, apk_path: str, work_dir: Path) -> Dict[str, Any]:
        """真实 native data-flow 分析 (angr per-function ReachingDefinitions)。"""
        try:
            import angr  # noqa: F401
        except Exception as e:  # pragma: no cover - 依赖缺失诚实降级
            return self._data_flow_unavailable(f"angr unavailable: {e}")

        so_paths = self._extract_native_libs(apk_path, work_dir)
        if not so_paths:
            return self._data_flow_unavailable(
                "no native .so libraries in APK; native data-flow N/A "
                "(DEX/Java-level data-flow not yet wired)"
            )

        data_flows: List[Dict[str, Any]] = []
        analyzed = 0
        backend_errors = 0
        any_capped = False
        for so in so_paths:
            try:
                funcs, capped = await asyncio.to_thread(
                    self._rda_functions, str(so), self._MAX_RDA_FUNCS
                )
            except Exception as e:
                backend_errors += 1
                logger.warning("data-flow analysis failed for %s: %s", so, e)
                continue
            analyzed += 1
            any_capped = any_capped or capped
            for fn in funcs:
                if fn["memory_defs"] > 0:  # 仅报有数据移动 (内存写) 的函数
                    data_flows.append({**fn, "native_lib": so.name})

        if analyzed == 0:
            return self._data_flow_unavailable(
                f"all native libs failed data-flow analysis ({backend_errors} errors)"
            )

        total_defs = sum(f["total_defs"] for f in data_flows)
        total_mem = sum(f["memory_defs"] for f in data_flows)
        note = (
            "native .so data-flow via angr per-function ReachingDefinitions (def-use metrics); "
            "sensitive_flows/data_leaks deferred to analyze_taint (source→sink, avoids FP overlap); "
            "DEX/Java-level data-flow not yet wired"
        )
        if any_capped:
            note += f"; NOTE: function count capped at {self._MAX_RDA_FUNCS} (largest first)"

        return {
            "data_flows": data_flows,
            "sensitive_flows": [],
            "data_leaks": [],
            "flow_graph": None,
            "statistics": {
                "total_flows": len(data_flows),
                "sensitive_flows": 0,
                "potential_leaks": 0,
                "node_count": 0,
                "edge_count": 0,
                "functions_analyzed": len(data_flows),
                "total_definitions": total_defs,
                "total_memory_defs": total_mem,
                "native_libs_analyzed": analyzed,
                "backend_errors": backend_errors,
                "capped": any_capped,
            },
            "backend_status": "real",
            "backend": "angr:reaching_definitions",
            "note": note,
        }

    async def analyze_control_flow(self, apk_path: str, work_dir: Path) -> Dict[str, Any]:
        """
        执行控制流分析

        Args:
            apk_path: APK文件路径
            work_dir: 工作目录

        Returns:
            控制流分析结果
        """
        logger.info("Performing control flow analysis")

        # T2-1 M-fix: wire 真实 angr CFGFast (替代原硬编码 5 节点 stub)。
        # 从 APK 抽 native .so → CFGFast 解析 → 每函数 McCabe 圈复杂度 (E-N+2)。
        # backend_status=real 仅当 angr 可用且 ≥1 .so 成功分析; 否则诚实 unavailable。
        # 保守反 FP: 仅报 rock-solid 的圈复杂度 + 结构; dead-code/unreachable/infinite-loop
        # 检测需 entry-point 可达性分析 (启发式 FP 风险高), 暂诚实留空 + note。
        # data_flow 同引擎但需 DDG/CFGEmulated, 在真实 .so 上不 scale → 仍诚实 unavailable。
        return await self._real_control_flow_analysis(apk_path, work_dir)

    _HIGH_COMPLEXITY_THRESHOLD: int = 10  # McCabe: >10 复杂, >20 高风险

    @staticmethod
    def _control_flow_unavailable(note: str) -> Dict[str, Any]:
        """诚实的 control-flow unavailable 返回 (无伪造)。"""
        return {
            "control_flows": [],
            "cyclomatic_complexity": {},
            "dead_code": [],
            "infinite_loops": [],
            "unreachable_code": [],
            "statistics": {
                "total_methods": 0,
                "avg_complexity": 0,
                "max_complexity": 0,
                "dead_code_blocks": 0,
                "infinite_loops": 0,
                "unreachable_blocks": 0,
                "native_libs_analyzed": 0,
                "high_complexity_count": 0,
                "backend_errors": 0,
            },
            "backend_status": "unavailable",
            "note": note,
        }

    @staticmethod
    def _cfg_functions(so_path: str) -> List[Dict[str, Any]]:
        """angr CFGFast 解析 .so → 每函数圈复杂度 (McCabe M=E-N+2, 单连通分量)。"""
        import logging as _logging

        import angr

        _logging.getLogger("angr").setLevel(_logging.ERROR)
        _logging.getLogger("cle").setLevel(_logging.ERROR)
        proj = angr.Project(so_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast()
        out: List[Dict[str, Any]] = []
        for f in cfg.kb.functions.values():
            tg = f.transition_graph
            nodes = tg.number_of_nodes()
            edges = tg.number_of_edges()
            if nodes == 0:
                continue
            cc = max(1, edges - nodes + 2)
            out.append(
                {
                    "function": f.name,
                    "address": hex(f.addr),
                    "blocks": nodes,
                    "edges": edges,
                    "cyclomatic_complexity": cc,
                }
            )
        return out

    async def _real_control_flow_analysis(self, apk_path: str, work_dir: Path) -> Dict[str, Any]:
        """真实 native control-flow 分析 (angr CFGFast 圈复杂度)。"""
        try:
            import angr  # noqa: F401
        except Exception as e:  # pragma: no cover - 依赖缺失诚实降级
            return self._control_flow_unavailable(f"angr unavailable: {e}")

        so_paths = self._extract_native_libs(apk_path, work_dir)
        if not so_paths:
            return self._control_flow_unavailable(
                "no native .so libraries in APK; native control-flow N/A "
                "(DEX/Java-level CFG not yet wired)"
            )

        complexity_map: Dict[str, int] = {}
        control_flows: List[Dict[str, Any]] = []
        analyzed = 0
        backend_errors = 0
        for so in so_paths:
            try:
                funcs = await asyncio.to_thread(self._cfg_functions, str(so))
            except Exception as e:
                backend_errors += 1
                logger.warning("control-flow analysis failed for %s: %s", so, e)
                continue
            analyzed += 1
            for fn in funcs:
                key = f"{so.name}:{fn['function']}"
                complexity_map[key] = fn["cyclomatic_complexity"]
                if fn["cyclomatic_complexity"] >= self._HIGH_COMPLEXITY_THRESHOLD:
                    control_flows.append({**fn, "native_lib": so.name})

        if analyzed == 0:
            return self._control_flow_unavailable(
                f"all native libs failed control-flow analysis ({backend_errors} errors)"
            )

        ccs = list(complexity_map.values())
        return {
            "control_flows": control_flows,  # 仅 flag 高复杂度 (CC>=10) 函数, 避数据爆炸
            "cyclomatic_complexity": complexity_map,
            "dead_code": [],
            "infinite_loops": [],
            "unreachable_code": [],
            "statistics": {
                "total_methods": len(complexity_map),
                "avg_complexity": round(sum(ccs) / len(ccs), 2) if ccs else 0,
                "max_complexity": max(ccs) if ccs else 0,
                "dead_code_blocks": 0,
                "infinite_loops": 0,
                "unreachable_blocks": 0,
                "native_libs_analyzed": analyzed,
                "high_complexity_count": len(control_flows),
                "backend_errors": backend_errors,
            },
            "backend_status": "real",
            "backend": "angr:cfgfast",
            "note": (
                "native .so control-flow via angr CFGFast (McCabe cyclomatic complexity); "
                f"high-complexity functions (CC>={self._HIGH_COMPLEXITY_THRESHOLD}) flagged; "
                "dead-code/unreachable/infinite-loop detection not wired (avoids FP); "
                "DEX/Java-level CFG not yet wired"
            ),
        }

    async def analyze_taint(self, apk_path: str, work_dir: Path) -> Dict[str, Any]:
        """
        执行污点分析

        Args:
            apk_path: APK文件路径
            work_dir: 工作目录

        Returns:
            污点分析结果
        """
        logger.info("Performing taint analysis")

        # native .so taint (angr/r2) + DEX/Java taint (androguard co-occurrence) 合并。
        # native: NATIVE_SOURCES read/recv → NATIVE_SINKS system/strcpy (真 source→sink 可达)
        # DEX: Android Intent/Bundle/Cursor source → Runtime.exec/SQL/Log sink (APK 主攻击面, 闭 gap)
        # backend_status=real 当任一层产真结果; 均不可用 → 诚实 unavailable, 绝不伪造。
        native = await self._real_taint_analysis(apk_path, work_dir)
        dex = await self._dex_taint_analysis(apk_path)
        return self._merge_taint(native, dex)

    @staticmethod
    def _merge_taint(native: Dict[str, Any], dex: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """合并 native + DEX taint 结果 (任一 real → real; findings/statistics 累加)。

        DEX 仅在有 findings 时合并 (real 但 0 flows = clean, 不覆盖 native 语义/backend 串)。"""
        if not dex or dex.get("backend_status") != "real" or not dex.get("taint_flows"):
            return native  # DEX 不可用 / 0 findings → 仅 native (保留其 real|unavailable 语义)
        nflows = native.get("taint_flows", []) if native.get("backend_status") == "real" else []
        nstats = native.get("statistics", {}) if native.get("backend_status") == "real" else {}
        ns = native.get("statistics", {})
        ds = dex["statistics"]
        backends = ["androguard:dex_cooccurrence"]
        if native.get("backend_status") == "real":
            backends.insert(0, native.get("backend", "dynamic_taint_tracker:angr/r2"))
        merged_flows = nflows + dex["taint_flows"]
        return {
            "taint_flows": merged_flows,
            "privacy_leaks": (
                native.get("privacy_leaks", []) if native.get("backend_status") == "real" else []
            )
            + dex["privacy_leaks"],
            "injection_risks": (
                native.get("injection_risks", []) if native.get("backend_status") == "real" else []
            )
            + dex["injection_risks"],
            "taint_graph": None,
            "statistics": {
                "total_sources": ns.get("total_sources", 0) + ds["total_sources"],
                "total_sinks": ns.get("total_sinks", 0) + ds["total_sinks"],
                "taint_flows": len(merged_flows),
                "privacy_leaks": (nstats.get("privacy_leaks", 0)) + ds["privacy_leaks"],
                "injection_risks": (nstats.get("injection_risks", 0)) + ds["injection_risks"],
                "critical_flows": (nstats.get("critical_flows", 0)) + ds["critical_flows"],
                "native_libs_analyzed": ns.get("native_libs_analyzed", 0),
                "dex_cooccurrence_candidates": ds["taint_flows"],
                "backend_errors": ns.get("backend_errors", 0),
            },
            "backend_status": "real",
            "backend": "+".join(backends),
            "note": (
                "native .so taint (angr/r2) + DEX/Java taint (androguard co-occurrence) 合并; "
                "DEX co-occurrence 非证明 dataflow (RDA def-use follow-up)"
            ),
        }

    @staticmethod
    def _taint_unavailable(note: str) -> Dict[str, Any]:
        """诚实的 unavailable 返回 (无伪造 findings)。"""
        return {
            "taint_flows": [],
            "privacy_leaks": [],
            "injection_risks": [],
            "taint_graph": None,
            "statistics": {
                "total_sources": 0,
                "total_sinks": 0,
                "taint_flows": 0,
                "privacy_leaks": 0,
                "injection_risks": 0,
                "critical_flows": 0,
                "native_libs_analyzed": 0,
                "backend_errors": 0,
            },
            "backend_status": "unavailable",
            "note": note,
        }

    # 首选 ABI (避免对同一 .so 跨 4 个架构重复分析)
    _ABI_PREFERENCE: Tuple[str, ...] = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
    _INJECTION_CWE: Set[str] = {"CWE-89", "CWE-78", "CWE-79", "CWE-470", "CWE-73"}
    _PRIVACY_CWE: Set[str] = {"CWE-532", "CWE-319", "CWE-321", "CWE-927"}

    def _extract_native_libs(self, apk_path: str, work_dir: Path) -> List[Path]:
        """从 APK 抽取 native .so (单一首选 ABI)。返回真实文件路径列表 (失败返回空)。"""
        if not zipfile.is_zipfile(apk_path):
            return []
        out_dir = work_dir / "native_libs_taint"
        extracted: List[Path] = []
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(apk_path) as zf:
                so_members = [
                    n
                    for n in zf.namelist()
                    if n.startswith("lib/") and n.endswith(".so") and not n.endswith("/")
                ]
                if not so_members:
                    return []
                abis = {p[1] for n in so_members if len(p := n.split("/")) >= 3}
                chosen = next(
                    (a for a in self._ABI_PREFERENCE if a in abis), next(iter(abis), None)
                )
                for n in so_members:
                    parts = n.split("/")
                    if len(parts) >= 3 and chosen and parts[1] != chosen:
                        continue
                    dest = out_dir / Path(n).name  # basename only → 防 zip-slip
                    with zf.open(n) as src, open(dest, "wb") as dst:
                        dst.write(src.read())
                    extracted.append(dest)
        except Exception as e:
            logger.warning("native lib extraction failed: %s", e)
            return []
        return extracted

    async def _real_taint_analysis(self, apk_path: str, work_dir: Path) -> Dict[str, Any]:
        """真实 native taint 分析 (DynamicTaintTracker + angr/r2)。"""
        try:
            from src.analyzers_unified.ai.agentic_workflow.dynamic_taint_tracker import (
                DynamicTaintTracker,
                TaintAnalysisConfig,
                TaintBackend,
            )
        except Exception as e:  # pragma: no cover - 依赖缺失诚实降级
            return self._taint_unavailable(f"taint tracker import failed: {e}")

        so_paths = self._extract_native_libs(apk_path, work_dir)
        if not so_paths:
            return self._taint_unavailable(
                "no native .so libraries in APK; native taint N/A "
                "(DEX/Java-level taint not yet wired)"
            )

        cfg = TaintAnalysisConfig(backends_priority=[TaintBackend.ANGR, TaintBackend.R2_XREF])
        tracker = DynamicTaintTracker(cfg)
        if not tracker.available_backends:
            return self._taint_unavailable(
                "no static taint backend available (angr/r2 not installed)"
            )

        raw_findings: List[Dict[str, Any]] = []
        analyzed = 0
        backend_errors = 0
        total_sources = 0
        total_sinks = 0
        for so in so_paths:
            try:
                # angr CFGFast 阻塞/CPU 密集 → offload 到线程池
                res = await asyncio.to_thread(tracker.analyze, str(so))
            except Exception as e:
                backend_errors += 1
                logger.warning("taint analyze failed for %s: %s", so, e)
                continue
            analyzed += 1
            total_sources += len(res.sources_found)
            total_sinks += len(res.sinks_found)
            if res.errors:
                backend_errors += 1
            for f in res.to_findings():
                f["native_lib"] = so.name
                raw_findings.append(f)

        if analyzed == 0:
            return self._taint_unavailable(
                f"all native libs failed taint analysis ({backend_errors} errors)"
            )

        injection_risks = [f for f in raw_findings if f.get("cwe_id") in self._INJECTION_CWE]
        privacy_leaks = [f for f in raw_findings if f.get("cwe_id") in self._PRIVACY_CWE]
        critical = [f for f in raw_findings if f.get("severity") == "critical"]

        return {
            "taint_flows": raw_findings,
            "privacy_leaks": privacy_leaks,
            "injection_risks": injection_risks,
            "taint_graph": None,
            "statistics": {
                "total_sources": total_sources,
                "total_sinks": total_sinks,
                "taint_flows": len(raw_findings),
                "privacy_leaks": len(privacy_leaks),
                "injection_risks": len(injection_risks),
                "critical_flows": len(critical),
                "native_libs_analyzed": analyzed,
                "backend_errors": backend_errors,
            },
            "backend_status": "real",
            "backend": "dynamic_taint_tracker:angr/r2",
            "note": (f"native .so taint via DynamicTaintTracker ({analyzed} libs analyzed)"),
        }

    # DEX/Java 汇 → CWE + 风险 (privacy/injection 分类对齐 _PRIVACY_CWE/_INJECTION_CWE)
    _DEX_SINK_CWE: Dict[str, Tuple[str, str]] = {
        "code_exec": ("CWE-78", "critical"),
        "sql_query": ("CWE-89", "high"),
        "reflection": ("CWE-470", "high"),
        "webview_load": ("CWE-79", "high"),
        "file_write": ("CWE-73", "medium"),
        "network_send": ("CWE-319", "medium"),
        "log_output": ("CWE-532", "medium"),
        "intent_send": ("CWE-927", "medium"),
        "crypto_key": ("CWE-321", "medium"),
    }

    @staticmethod
    def _to_smali(api_signature: str) -> Tuple[str, str]:
        """'android.content.Intent.getStringExtra' → ('Landroid/content/Intent;', 'getStringExtra')。"""
        cls, _, meth = api_signature.rpartition(".")
        return "L" + cls.replace(".", "/") + ";", meth

    async def _dex_taint_analysis(self, apk_path: str) -> Optional[Dict[str, Any]]:
        """DEX/Java-level taint (androguard 调用图 source→sink 方法内 co-occurrence)。

        闭 gap: 原 analyze_taint 仅 native .so, Java 层 (APK 主攻击面: Intent→Runtime.exec/
        SQL/Log) 未 wire。androguard AnalyzeAPK → 找调用 Android source 的方法 + 调用 sink 的方法
        → 同一方法既调 source 又调 sink = taint 候选; RDA def-use (intra-method 前向污点: source
        结果寄存器经 move + 变换传播是否流入 sink 参数) 确认真实 dataflow → 升级 confidence 0.75
        (dex_rda_dataflow), 无流则 co-occurrence-only 候选 0.5 (可能 inter-procedural 或 FP)。
        d8 fixture 验证 RDA: vuln(直接)/vulnT(StringBuilder 变换) confirmed, clean(未用) 不 (0 FP);
        实测 U-VIP 58 co-occur → 44 RDA-confirmed。androguard 不可用/非 zip → None (native 仍可能 real)。"""
        try:
            from androguard.core.dex import Operand
            from androguard.misc import AnalyzeAPK

            from src.analyzers_unified.ai.agentic_workflow.dynamic_taint_tracker import (
                ANDROID_SINKS,
                ANDROID_SOURCES,
            )
        except Exception as e:  # pragma: no cover - 依赖缺失诚实降级
            logger.info("DEX taint 跳过 (androguard/tracker 不可用: %s)", e)
            return None
        if not zipfile.is_zipfile(apk_path):
            return None
        try:
            import logging as _lg

            _lg.getLogger("androguard").setLevel(_lg.CRITICAL)
            _a, _d, dx = await asyncio.wait_for(
                asyncio.to_thread(AnalyzeAPK, apk_path),
                timeout=180,
            )
        except Exception as e:
            logger.warning("DEX taint AnalyzeAPK 失败: %s", e)
            return None

        def _callers(api_sig: str) -> Set[Any]:
            cls, meth = self._to_smali(api_sig)
            res: Set[Any] = set()
            try:
                for mca in dx.find_methods(classname=re.escape(cls), methodname=re.escape(meth)):
                    for _c, caller, _o in mca.get_xref_from():
                        res.add(caller)
            except Exception:
                pass
            return res

        # source-caller 方法 → 源类型; sink-caller 方法 → (sink 类型, api)
        src_methods: Dict[Any, str] = {}
        total_sources = 0
        for src_type, apis in ANDROID_SOURCES.items():
            for api in apis:
                cs = _callers(api)
                total_sources += len(cs)
                for m in cs:
                    src_methods.setdefault(m, src_type.value)
        sink_methods: Dict[Any, Tuple[str, str]] = {}
        total_sinks = 0
        for sink_type, apis in ANDROID_SINKS.items():
            for api in apis:
                cs = _callers(api)
                total_sinks += len(cs)
                for m in cs:
                    sink_methods.setdefault(m, (sink_type.value, api))

        # RDA def-use: 精确 intra-method dataflow (source 结果寄存器 → sink 参数, 经 move + 变换传播)
        # → 升级 co-occurrence 候选为 confirmed (降 FP)。实测 U-VIP 58 co-occur → 44 confirmed +
        # 14 无流 FP; d8 fixture 验证 vuln/vulnT confirmed, clean 不 (0 FP)。
        _src_smali = {self._to_smali(s) for apis in ANDROID_SOURCES.values() for s in apis}
        _sink_smali = {self._to_smali(s) for apis in ANDROID_SINKS.values() for s in apis}

        def _parse(
            ins: Any,
        ):  # noqa -> Any: ANN001 → (name, method_ref|None, [reg...], field_key|None)
            mref = None
            fref = None
            rs = []
            for op in ins.get_operands():
                if isinstance(op, tuple):
                    if op[0] == Operand.REGISTER:
                        rs.append(op[1])
                    elif isinstance(op[-1], str) and "->" in op[-1]:
                        ref = op[-1]
                        if "(" in ref:  # method ref: Lcls;->meth(args)ret
                            c, _, rest = ref.partition("->")
                            mref = (c, rest.split("(")[0])
                        else:  # field ref: Lcls;->name:Type (无参数括号)
                            fref = ref
            return ins.get_name(), mref, rs, fref

        # 定义寄存器为(通常)非污点新值的指令 → kill 该寄存器污点 (reaching-def 的 kill)
        _kill_defs = ("const", "new-instance", "new-array", "aget")  # sget/iget 改条件 field-gen

        def _resolve_internal(mref: Any):  # noqa -> None: ANN001 → 内部 EncodedMethod|None
            c, meth = mref
            try:
                for mca in dx.find_methods(
                    classname="^" + re.escape(c) + "$",
                    methodname="^" + re.escape(meth) + "$",
                ):
                    e = mca.get_method()
                    if hasattr(e, "get_code") and e.get_code():
                        return e
            except Exception:
                pass
            return None

        def _collect_tainted_fields() -> Set[str]:
            """Pass 1: 扫 src_methods 前向传播, 收集被污点值写入 (iput/sput) 的 field key。
            污点必源于 source, 故只需扫含 source 的方法 (recall-favoring: 只 gen 不跨方法 kill,
            寄存器级 _kill_defs 已保证仅真污点寄存器写入才标记 field)。"""
            tf: Set[str] = set()
            for sm in src_methods:
                try:
                    inss = list(sm.get_method().get_instructions())
                except Exception:
                    continue
                tainted: Set[int] = set()
                pend = False
                for ins in inss:
                    nm, mref, rs, fref = _parse(ins)
                    if nm.startswith("invoke") and mref:
                        if mref in _src_smali:
                            pend = True
                            continue
                        pend = any(r in tainted for r in rs)
                        continue
                    if nm.startswith(("iput", "sput")) and rs and fref:
                        if rs[0] in tainted:
                            tf.add(fref)  # 污点值写入 field → 标记 (跨方法字段流的 gen)
                    elif nm.startswith("move-result"):
                        if rs:
                            (tainted.add if pend else tainted.discard)(rs[0])
                        pend = False
                    elif nm.startswith("move") and len(rs) >= 2:
                        (tainted.add if rs[1] in tainted else tainted.discard)(rs[0])
                    elif nm.startswith(_kill_defs) and rs:
                        tainted.discard(rs[0])
            return tf

        def _rda_confirms(em: Any, init_tainted: Set[int], depth: int) -> bool:  # noqa: ANN001
            """前向 taint (reaching-def, gen+kill): source→move-result 污点, 经 move + tainted-arg
            →result 变换传播; **kill: 寄存器被 const/new/*get/非污点 move 重定义 → 清污点** (防
            register-reuse FP); sink 参数含污点 → confirmed。depth>0 时 tainted arg 传入内部 callee
            的对应 param 寄存器 (arg 位置 → callee register_size-ins_size+i) 递归 (1-hop inter-proc)。"""
            try:
                inss = list(em.get_instructions())
            except Exception:
                return False
            tainted: Set[int] = set(init_tainted)
            pend = False
            for ins in inss:
                nm, mref, rs, fref = _parse(ins)
                if nm.startswith("invoke") and mref:
                    if mref in _src_smali:
                        pend = True
                        continue
                    if mref in _sink_smali and any(r in tainted for r in rs):
                        return True
                    ta = [(i, r) for i, r in enumerate(rs) if r in tainted]
                    if ta:
                        if depth > 0:  # 1-hop inter-procedural: 污点 arg → callee param 递归
                            callee = _resolve_internal(mref)
                            if callee and callee.get_code():
                                cd = callee.get_code()
                                rsz, isz = cd.get_registers_size(), cd.get_ins_size()
                                cp = {rsz - isz + i for i, _ in ta if 0 <= rsz - isz + i < rsz}
                                if cp and _rda_confirms(callee, cp, depth - 1):
                                    return True
                        pend = True  # 变换传播 fallback (结果污点)
                        continue
                    pend = False
                elif nm.startswith("move-result"):
                    if rs:
                        (tainted.add if pend else tainted.discard)(rs[0])  # gen 或 kill
                    pend = False
                elif nm.startswith("move") and len(rs) >= 2:
                    (tainted.add if rs[1] in tainted else tainted.discard)(rs[0])  # gen 或 kill
                elif nm.startswith(("iget", "sget")):
                    if rs:  # 读 field: tainted field → gen, 否则 kill (Pass1 收集的字段污点)
                        (tainted.add if fref and fref in _tfields else tainted.discard)(rs[0])
                elif nm.startswith(("iput", "sput")):
                    pass  # 写 field 已由 Pass1 收集; 不改寄存器污点
                elif nm.startswith(_kill_defs) and rs:
                    tainted.discard(rs[0])  # 非污点定义 → kill
            return False

        _tfields = _collect_tainted_fields()
        raw_findings: List[Dict[str, Any]] = []
        for m, src_t in src_methods.items():
            # co-occurrence 候选 (source+sink 同方法) 或 inter 候选 (source-method 1-hop 调 sink-method)
            is_cooccur = m in sink_methods
            if is_cooccur:
                sink_t, sink_api = sink_methods[m]
            else:
                sink_info = None
                try:
                    for _c, callee, _o in m.get_xref_to():
                        if callee in sink_methods:
                            sink_info = sink_methods[callee]
                            break
                except Exception:
                    pass
                if sink_info is None:
                    continue
                sink_t, sink_api = sink_info
            cwe, sev = self._DEX_SINK_CWE.get(sink_t, ("CWE-20", "medium"))
            try:
                where = f"{m.get_class_name()}->{m.name}"
            except Exception:
                where = str(m)
            # RDA 分层: intra-method dataflow (depth 0) → dex_rda_dataflow 0.75; 否则 1-hop
            # inter-procedural (depth 1) → dex_rda_interproc 0.7; 均无流 → co-occurrence-only 0.5
            # C-Q7 (c46, 对标 Quark DexTrace): SENTINEL_DEX_TAINT_DEPTH=2 时对 co-occurrence
            # 候选追加 2-hop 验证 → dex_rda_interproc2 0.65（默认关——2-hop 递归成本高,
            # 只在需要压 co-occurrence FP 率时开启）
            # SENTINEL_DEX_TAINT_DEPTH（c46 C-Q7, 默认 1）:
            #   1 = intra-method + 1-hop inter-proc + field-mediated（默认, 性能安全）
            #   2 = 追加 2-hop inter-proc（dex_rda_interproc2, 置信 0.65）
            # 已知边界（c50 文档化）: 2-hop 递归成本非线性——大型 APK 上耗时显著
            # 增加; lingqing 实测 2-hop 内无流（诚实空结果）。开启场景: 目标
            # App 存在跨 2 层调用的数据流传递（如 SDK 回调链）且 1-hop 层
            # 已无新增 flow 时。回归评估: depth=2 不改变 depth=1 的既有 flow
            # 集合（只追加 interproc2 层）。
            _max_depth = int(os.environ.get("SENTINEL_DEX_TAINT_DEPTH", "1"))
            kind = None
            try:
                em = m.get_method()
                if hasattr(em, "get_instructions"):
                    if _rda_confirms(em, set(), 0):
                        kind = "intra"
                    elif _rda_confirms(em, set(), 1):
                        kind = "inter"
                    elif _max_depth >= 2 and _rda_confirms(em, set(), 2):
                        kind = "inter2"
            except Exception:
                kind = None
            # inter 候选 (非同方法) 仅在 ≤1-hop RDA 确认时 emit; 否则纯 reachability 噪声 → 跳过
            if kind is None and not is_cooccur:
                continue
            if kind == "intra":
                detection, conf = "dex_rda_dataflow", 0.75
                note = "intra-method def-use 确认 source→sink dataflow (真实污点流)"
            elif kind == "inter":
                detection, conf = "dex_rda_interproc", 0.7
                note = "1-hop inter-procedural def-use 确认 source→callee→sink dataflow"
            elif kind == "inter2":
                detection, conf = "dex_rda_interproc2", 0.65
                note = "2-hop inter-procedural def-use 确认 (SENTINEL_DEX_TAINT_DEPTH=2)"
            else:
                detection, conf = "dex_cooccurrence", 0.5
                note = "方法内 source+sink co-occurrence (无 def-use 流; 可能 >1-hop 或 FP)"
            raw_findings.append(
                {
                    "type": "taint_flow",
                    "source_type": src_t,
                    "sink_type": sink_t,
                    "sink_api": sink_api,
                    "method": where,
                    "cwe_id": cwe,
                    "severity": sev,
                    "confidence": conf,
                    "detection_method": detection,
                    "note": note,
                }
            )

        # Pass 2: field-mediated 候选 — 纯 sink-method 读 tainted field → sink (source 在别方法,
        # 现有 src_methods 循环看不到)。_rda_confirms 空初始 + iget/sget field-gen → 自动确认跨方法字段流。
        _seen = {f["method"] for f in raw_findings}
        for sm, (fsink_t, fsink_api) in sink_methods.items():
            try:
                fwhere = f"{sm.get_class_name()}->{sm.name}"
            except Exception:
                fwhere = str(sm)
            if fwhere in _seen:
                continue
            try:
                fem = sm.get_method()
                if not hasattr(fem, "get_instructions") or not _rda_confirms(fem, set(), 0):
                    continue
            except Exception:
                continue
            fcwe, fsev = self._DEX_SINK_CWE.get(fsink_t, ("CWE-20", "medium"))
            raw_findings.append(
                {
                    "type": "taint_flow",
                    "source_type": "field_mediated",
                    "sink_type": fsink_t,
                    "sink_api": fsink_api,
                    "method": fwhere,
                    "cwe_id": fcwe,
                    "severity": fsev,
                    "confidence": 0.6,
                    "detection_method": "dex_field_taint",
                    "note": "字段中介污点流 (iput/sput→iget/sget 跨方法; 近似 alias, 精度低于直接 def-use)",
                }
            )
            _seen.add(fwhere)

        rda_confirmed = len(
            [
                f
                for f in raw_findings
                if f["detection_method"]
                in ("dex_rda_dataflow", "dex_rda_interproc", "dex_rda_interproc2")
            ]
        )
        field_mediated = len(
            [f for f in raw_findings if f["detection_method"] == "dex_field_taint"]
        )
        cooccur_only = len([f for f in raw_findings if f["detection_method"] == "dex_cooccurrence"])
        injection = [f for f in raw_findings if f["cwe_id"] in self._INJECTION_CWE]
        privacy = [f for f in raw_findings if f["cwe_id"] in self._PRIVACY_CWE]
        return {
            "taint_flows": raw_findings,
            "privacy_leaks": privacy,
            "injection_risks": injection,
            "statistics": {
                "total_sources": total_sources,
                "total_sinks": total_sinks,
                "taint_flows": len(raw_findings),
                "privacy_leaks": len(privacy),
                "injection_risks": len(injection),
                "critical_flows": len([f for f in raw_findings if f["severity"] == "critical"]),
                "rda_confirmed": rda_confirmed,
                "field_mediated": field_mediated,
                "cooccurrence_only": cooccur_only,
            },
            "backend_status": "real",
            "backend": "androguard:dex_rda_dataflow",
            "note": (
                f"DEX/Java taint via androguard 调用图 ({len(raw_findings)} 候选: "
                f"{rda_confirmed} RDA-confirmed 真实 dataflow + {field_mediated} 字段中介 + "
                f"{cooccur_only} co-occurrence-only)"
            ),
        }

    async def analyze_symbolic(self, apk_path: str, work_dir: Path) -> Dict[str, Any]:
        """
        执行符号执行分析

        Args:
            apk_path: APK文件路径
            work_dir: 工作目录

        Returns:
            符号执行分析结果
        """
        logger.info("Performing symbolic execution analysis")

        # T2-1 M-fix (2026-07-26): wire 真实 AngrCombinedDetector 到 native .so。
        # 反欺骗: 原 stub 已禁用; 无 .so / 无 angr / 加载失败 → 诚实 unavailable。
        # 有 .so 且 angr 真跑 → backend_status=real (0 findings 也合法, 不是伪造)。
        # bounded: 每 .so max_steps/timeout 受限; 过大 binary detector 内部 hard-skip。
        return await self._real_symbolic_analysis(apk_path, work_dir)

    def _symbolic_unavailable(self, note: str) -> Dict[str, Any]:
        return {
            "execution_paths": [],
            "constraints": [],
            "vulnerabilities": [],
            "coverage": {},
            "statistics": {
                "analyzed_functions": 0,
                "total_paths": 0,
                "feasible_paths": 0,
                "vulnerabilities_found": 0,
                "path_coverage": 0,
                "native_libs_analyzed": 0,
                "backend_errors": 0,
            },
            "backend_status": "unavailable",
            "note": note,
        }

    def _symbolic_vuln_to_dict(self, vuln: Any) -> Dict[str, Any]:
        """Normalize SymbolicVulnerability / duck-typed objects to report dict."""
        vtype = getattr(vuln, "vulnerability_type", None)
        if hasattr(vtype, "value"):
            vtype = vtype.value
        sev = getattr(vuln, "severity", None)
        if hasattr(sev, "value"):
            sev = sev.value
        addr = getattr(vuln, "address", 0) or 0
        try:
            addr_hex = hex(int(addr))
        except Exception:
            addr_hex = str(addr)
        cwe = getattr(vuln, "cwe_id", None)
        cwe_str = f"CWE-{cwe}" if isinstance(cwe, int) else (str(cwe) if cwe else "")
        return {
            "type": str(vtype or "unknown"),
            "title": str(vtype or "symbolic_vuln"),
            "severity": str(sev or "medium").lower(),
            "address": addr_hex,
            "function_name": getattr(vuln, "function_name", None) or "",
            "description": getattr(vuln, "description", "") or "",
            "confidence": float(getattr(vuln, "confidence", 0.0) or 0.0),
            "cwe": cwe_str,
            "cwe_id": cwe_str,
            "constraints": list(getattr(vuln, "constraints", []) or [])[:8],
            "mitigation_suggestions": list(getattr(vuln, "mitigation_suggestions", []) or [])[:8],
            "engine": "angr_combined_detector",
        }

    async def _real_symbolic_analysis(self, apk_path: str, work_dir: Path) -> Dict[str, Any]:
        """Real native symbolic analysis via AngrCombinedDetector (bounded)."""
        try:
            import angr  # noqa: F401
        except Exception as e:
            return self._symbolic_unavailable(f"angr_unavailable: {e}")

        try:
            from src.analyzers_unified.core.symbolic_execution.vulnerability_finder import (
                AngrCombinedDetector,
            )
        except Exception as e:
            return self._symbolic_unavailable(f"AngrCombinedDetector_import_failed: {e}")

        so_paths = self._extract_native_libs(apk_path, work_dir)
        if not so_paths:
            return self._symbolic_unavailable(
                "no_native_libs_or_not_apk; symbolic analysis requires extractable .so"
            )

        # Bounded: prefer fewer/smaller libs first to keep pipeline responsive.
        ranked = sorted(
            so_paths,
            key=lambda p: p.stat().st_size if p.exists() else 0,
        )
        max_libs = 3
        chosen = ranked[:max_libs]

        vulns: list[Dict[str, Any]] = []
        modes: list[Dict[str, Any]] = []
        backend_errors = 0
        analyzed = 0

        # Conservative budgets for APK full-scan path (detector has its own caps too).
        detector = AngrCombinedDetector(max_steps=400, timeout_seconds=45)

        for so in chosen:
            try:
                found = detector.detect_in_binary(str(so)) or []
                meta = dict(getattr(detector, "last_scan_meta", {}) or {})
                meta["lib"] = so.name
                modes.append(meta)
                analyzed += 1
                for v in found:
                    item = self._symbolic_vuln_to_dict(v)
                    item["file_path"] = so.name
                    item["evidence"] = f"{so.name}:{item.get('address')}"
                    vulns.append(item)
            except Exception as e:
                backend_errors += 1
                logger.warning("symbolic scan failed on %s: %s", so, e)
                modes.append({"lib": so.name, "symbolic_mode": "error", "error": str(e)[:200]})

        if analyzed == 0:
            return self._symbolic_unavailable(
                f"all_native_lib_scans_failed errors={backend_errors}"
            )

        # Dedup by type+address+lib
        seen = set()
        unique = []
        for v in vulns:
            key = (v.get("type"), v.get("address"), v.get("file_path"))
            if key in seen:
                continue
            seen.add(key)
            unique.append(v)

        real_modes = {
            m.get("symbolic_mode")
            for m in modes
            if m.get("symbolic_mode")
            not in {None, "unavailable", "load_failed", "binary_too_large", "error"}
        }
        # backend real if at least one lib was analyzed by detector without hard failure-before-run.
        # 0 vulns with executable_entry/shared_lib modes still counts as real.
        any_attempted = any(m.get("symbolic_mode") not in {None, "error"} for m in modes)
        if not any_attempted:
            return self._symbolic_unavailable("symbolic_modes_all_unavailable")

        return {
            "execution_paths": [],  # combined detector returns vulns not full path objects
            "constraints": [],
            "vulnerabilities": unique,
            "coverage": {"libs_scanned": [m.get("lib") for m in modes]},
            "statistics": {
                "analyzed_functions": 0,
                "total_paths": 0,
                "feasible_paths": 0,
                "vulnerabilities_found": len(unique),
                "path_coverage": 0,
                "native_libs_analyzed": analyzed,
                "native_libs_selected": len(chosen),
                "native_libs_total": len(so_paths),
                "backend_errors": backend_errors,
                "capped_libs": len(so_paths) > max_libs,
            },
            "backend_status": "real",
            "backend": "angr_combined_detector",
            "scan_meta": modes,
            "note": (
                "real AngrCombinedDetector on extracted native libs; "
                f"modes={sorted(str(x) for x in real_modes) if real_modes else 'degraded_or_skip'}"
            ),
        }

    async def _build_data_flow_graph(self, work_dir: Path) -> nx.DiGraph:
        """构建数据流图"""
        graph = nx.DiGraph()

        # 简化实现：从反编译代码中提取数据流信息
        # 实际实现应该解析字节码或使用专门的数据流分析工具

        # 添加示例节点和边
        graph.add_node("input_1", type=DataFlowType.SOURCE, method="getIntent")
        graph.add_node("process_1", type=DataFlowType.PROPAGATOR, method="processData")
        graph.add_node("output_1", type=DataFlowType.SINK, method="sendMessage")

        graph.add_edge("input_1", "process_1", data_type="user_input")
        graph.add_edge("process_1", "output_1", data_type="processed_data")

        return graph

    async def _identify_data_flows(self, flow_graph: nx.DiGraph) -> List[Dict[str, Any]]:
        """识别数据流"""
        flows = []

        # 查找从源到汇的所有路径
        sources = [
            n for n, d in flow_graph.nodes(data=True) if d.get("type") == DataFlowType.SOURCE
        ]
        sinks = [n for n, d in flow_graph.nodes(data=True) if d.get("type") == DataFlowType.SINK]

        for source in sources:
            for sink in sinks:
                try:
                    paths = list(nx.all_simple_paths(flow_graph, source, sink))
                    for path in paths:
                        flow = {
                            "source": source,
                            "sink": sink,
                            "path": path,
                            "length": len(path),
                            "data_types": self._get_path_data_types(flow_graph, path),
                        }
                        flows.append(flow)
                except nx.NetworkXNoPath:
                    continue

        return flows

    async def _detect_sensitive_flows(
        self, data_flows: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """检测敏感数据流"""
        sensitive_flows = []

        sensitive_patterns = [
            "password",
            "token",
            "key",
            "secret",
            "credential",
            "auth",
            "private",
            "deviceId",
            "imei",
            "location",
        ]

        for flow in data_flows:
            # 检查数据类型是否包含敏感信息
            is_sensitive = False
            for data_type in flow.get("data_types", []):
                if any(pattern in data_type.lower() for pattern in sensitive_patterns):
                    is_sensitive = True
                    break

            if is_sensitive:
                flow["sensitivity"] = "high"
                flow["reason"] = "Contains sensitive data"
                sensitive_flows.append(flow)

        return sensitive_flows

    async def _detect_data_leaks(
        self, sensitive_flows: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """检测数据泄露"""
        leaks = []

        unsafe_sinks = ["Log.", "println", "writeFile", "sendBroadcast", "openConnection"]

        for flow in sensitive_flows:
            sink = flow.get("sink", "")

            # 检查是否流向不安全的汇
            for unsafe in unsafe_sinks:
                if unsafe in sink:
                    leak = {
                        "type": "data_leak",
                        "severity": "high",
                        "source": flow["source"],
                        "sink": flow["sink"],
                        "path": flow["path"],
                        "description": f"Sensitive data flows to unsafe sink: {sink}",
                    }
                    leaks.append(leak)
                    break

        return leaks

    async def _build_control_flow_graph(self, work_dir: Path) -> nx.DiGraph:
        """构建控制流图"""
        cfg = nx.DiGraph()

        # 简化实现
        # 实际应该解析字节码构建真实的CFG

        # 添加基本块
        cfg.add_node("entry", type="entry_point")
        cfg.add_node("block_1", type="basic_block")
        cfg.add_node("block_2", type="basic_block")
        cfg.add_node("block_3", type="basic_block")
        cfg.add_node("exit", type="exit_point")

        # 添加控制流边
        cfg.add_edge("entry", "block_1")
        cfg.add_edge("block_1", "block_2", condition="true")
        cfg.add_edge("block_1", "block_3", condition="false")
        cfg.add_edge("block_2", "exit")
        cfg.add_edge("block_3", "exit")

        return cfg

    async def _analyze_basic_blocks(self, cfg: nx.DiGraph) -> List[Dict[str, Any]]:
        """分析基本块"""
        basic_blocks = []

        for node, data in cfg.nodes(data=True):
            if data.get("type") == "basic_block":
                block = {
                    "id": node,
                    "predecessors": list(cfg.predecessors(node)),
                    "successors": list(cfg.successors(node)),
                    "is_loop_header": self._is_loop_header(cfg, node),
                    "dominators": self._find_dominators(cfg, node),
                }
                basic_blocks.append(block)

        return basic_blocks

    async def _calculate_cyclomatic_complexity(self, cfg: nx.DiGraph) -> Dict[str, int]:
        """计算圈复杂度"""
        # 圈复杂度 = E - N + 2P
        # E = 边数, N = 节点数, P = 连通分量数

        complexity = {}

        # 对每个方法计算复杂度
        # 这里简化为整个图的复杂度
        edges = cfg.number_of_edges()
        nodes = cfg.number_of_nodes()
        components = nx.number_strongly_connected_components(cfg)

        complexity["main"] = edges - nodes + 2 * components

        return complexity

    async def _detect_dead_code(
        self, cfg: nx.DiGraph, basic_blocks: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """检测死代码"""
        dead_code = []

        # 查找没有前驱的基本块（除了入口点）
        entry_nodes = [n for n, d in cfg.nodes(data=True) if d.get("type") == "entry_point"]

        for block in basic_blocks:
            if not block["predecessors"] and block["id"] not in entry_nodes:
                dead_code.append(
                    {"block_id": block["id"], "type": "unreachable", "reason": "No predecessors"}
                )

        return dead_code

    async def _detect_infinite_loops(self, cfg: nx.DiGraph) -> List[Dict[str, Any]]:
        """检测无限循环"""
        loops = []

        # 检测强连通分量（可能的循环）
        sccs = list(nx.strongly_connected_components(cfg))

        for scc in sccs:
            if len(scc) > 1:  # 多个节点的强连通分量
                # 检查是否有退出条件
                has_exit = False
                for node in scc:
                    # 检查是否有指向SCC外部的边
                    for successor in cfg.successors(node):
                        if successor not in scc:
                            has_exit = True
                            break

                if not has_exit:
                    loops.append(
                        {"nodes": list(scc), "type": "potential_infinite_loop", "severity": "high"}
                    )

        return loops

    async def _detect_unreachable_code(self, cfg: nx.DiGraph) -> List[Dict[str, Any]]:
        """检测不可达代码"""
        unreachable = []

        # 从入口点开始进行可达性分析
        entry_nodes = [n for n, d in cfg.nodes(data=True) if d.get("type") == "entry_point"]

        reachable = set()
        for entry in entry_nodes:
            reachable.update(nx.descendants(cfg, entry))
            reachable.add(entry)

        # 所有节点 - 可达节点 = 不可达节点
        all_nodes = set(cfg.nodes())
        unreachable_nodes = all_nodes - reachable

        for node in unreachable_nodes:
            unreachable.append(
                {
                    "node": node,
                    "type": cfg.nodes[node].get("type", "unknown"),
                    "reason": "Not reachable from entry points",
                }
            )

        return unreachable

    async def _identify_taint_sources(self, work_dir: Path) -> List[Dict[str, Any]]:
        """识别污点源"""
        sources = []

        # 扫描代码查找污点源
        for source_method, taint_level in self.taint_sources.items():
            # 简化实现，实际应该解析字节码
            sources.append(
                {
                    "method": source_method,
                    "taint_level": taint_level.value,
                    "location": f"com.example.app.{source_method}",
                    "data_type": self._infer_data_type(source_method),
                }
            )

        return sources

    async def _identify_taint_sinks(self, work_dir: Path) -> List[Dict[str, Any]]:
        """识别污点汇"""
        sinks = []

        # 扫描代码查找污点汇
        for sink_method, taint_level in self.taint_sinks.items():
            sinks.append(
                {
                    "method": sink_method,
                    "taint_level": taint_level.value,
                    "location": f"com.example.app.{sink_method}",
                    "sink_type": self._infer_sink_type(sink_method),
                }
            )

        return sinks

    async def _trace_taint_propagation(
        self, sources: List[Dict[str, Any]], sinks: List[Dict[str, Any]], work_dir: Path
    ) -> List[Dict[str, Any]]:
        """追踪污点传播"""
        taint_flows = []

        # 简化实现：匹配源和汇
        for source in sources[:5]:  # 限制数量
            for sink in sinks[:5]:
                # 检查是否存在可能的传播路径
                if self._is_taint_propagation_possible(source, sink):
                    flow = {
                        "source": source,
                        "sink": sink,
                        "path": [source["location"], "propagator", sink["location"]],
                        "severity": self._calculate_flow_severity(source, sink),
                        "confidence": 0.8,
                    }
                    taint_flows.append(flow)

        return taint_flows

    async def _detect_privacy_leaks(
        self, taint_flows: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """检测隐私泄露"""
        privacy_leaks = []

        privacy_sources = ["getDeviceId", "getLine1Number", "getLatitude", "getLongitude"]
        network_sinks = ["openConnection", "post", "sendMessage"]

        for flow in taint_flows:
            source_method = flow["source"]["method"]
            sink_method = flow["sink"]["method"]

            if source_method in privacy_sources and sink_method in network_sinks:
                privacy_leaks.append(
                    {
                        "type": "privacy_leak",
                        "severity": "critical",
                        "source": source_method,
                        "sink": sink_method,
                        "leaked_data": self._infer_data_type(source_method),
                        "description": f"Private data from {source_method} flows to network via {sink_method}",
                    }
                )

        return privacy_leaks

    async def _detect_injection_risks(
        self, taint_flows: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """检测注入风险"""
        injection_risks = []

        user_inputs = ["getIntent", "getText", "getQueryParameter"]
        dangerous_sinks = ["execSQL", "Runtime.exec", "loadUrl", "evaluateJavascript"]

        for flow in taint_flows:
            source_method = flow["source"]["method"]
            sink_method = flow["sink"]["method"]

            if source_method in user_inputs and sink_method in dangerous_sinks:
                injection_type = self._determine_injection_type(sink_method)
                injection_risks.append(
                    {
                        "type": injection_type,
                        "severity": "high",
                        "source": source_method,
                        "sink": sink_method,
                        "description": f"User input from {source_method} flows to {sink_method} without sanitization",
                    }
                )

        return injection_risks

    async def _select_target_functions(self, work_dir: Path) -> List[Dict[str, Any]]:
        """选择目标函数进行符号执行"""
        # 优先选择安全相关的函数
        target_functions = [
            {
                "name": "validateInput",
                "signature": "(Ljava/lang/String;)Z",
                "complexity": 10,
                "priority": "high",
            },
            {"name": "encryptData", "signature": "([B)[B", "complexity": 15, "priority": "high"},
            {
                "name": "authenticateUser",
                "signature": "(Ljava/lang/String;Ljava/lang/String;)Z",
                "complexity": 20,
                "priority": "critical",
            },
        ]

        return target_functions

    async def _symbolic_execute_function(
        self, function: Dict[str, Any], work_dir: Path
    ) -> List[Dict[str, Any]]:
        """对函数执行符号执行"""
        paths = []

        # 简化的符号执行
        # 实际实现需要使用专门的符号执行引擎

        # 生成示例路径
        paths.append(
            {
                "function": function["name"],
                "path_id": "path_1",
                "constraints": ["input != null", "input.length() > 0"],
                "return_value": "true",
                "feasible": True,
            }
        )

        paths.append(
            {
                "function": function["name"],
                "path_id": "path_2",
                "constraints": ["input == null"],
                "return_value": "false",
                "feasible": True,
            }
        )

        return paths

    async def _check_path_constraints(self, path: Dict[str, Any]) -> List[Dict[str, Any]]:
        """检查路径约束发现漏洞"""
        vulnerabilities = []

        constraints = path.get("constraints", [])

        # 检查空指针解引用
        if "null" in str(constraints) and path.get("feasible", False):
            vulnerabilities.append(
                {
                    "type": "null_pointer_dereference",
                    "severity": "medium",
                    "path": path["path_id"],
                    "constraints": constraints,
                    "description": "Possible null pointer dereference",
                }
            )

        # 检查数组越界
        if any("length" in c and "<" not in c for c in constraints):
            vulnerabilities.append(
                {
                    "type": "array_out_of_bounds",
                    "severity": "high",
                    "path": path["path_id"],
                    "constraints": constraints,
                    "description": "Possible array out of bounds access",
                }
            )

        return vulnerabilities

    async def _calculate_symbolic_coverage(
        self, paths: List[Dict[str, Any]], functions: List[Dict[str, Any]]
    ) -> Dict[str, float]:
        """计算符号执行覆盖率"""
        total_possible_paths = sum(2 ** f.get("complexity", 1) for f in functions)
        explored_paths = len(paths)

        coverage = {
            "path_coverage": (
                min(explored_paths / total_possible_paths * 100, 100)
                if total_possible_paths > 0
                else 0
            ),
            "function_coverage": (
                len(set(p["function"] for p in paths)) / len(functions) * 100 if functions else 0
            ),
            "explored_paths": explored_paths,
            "total_possible_paths": total_possible_paths,
        }

        return coverage

    def _serialize_graph(self, graph: nx.DiGraph) -> Dict[str, Any]:
        """序列化图结构"""
        return {
            "nodes": [{"id": n, **graph.nodes[n]} for n in graph.nodes()],
            "edges": [{"source": u, "target": v, **graph.edges[u, v]} for u, v in graph.edges()],
            "metrics": {
                "node_count": graph.number_of_nodes(),
                "edge_count": graph.number_of_edges(),
                "density": nx.density(graph),
            },
        }

    def _get_path_data_types(self, graph: nx.DiGraph, path: List[str]) -> List[str]:
        """获取路径上的数据类型"""
        data_types = []

        for i in range(len(path) - 1):
            edge_data = graph.get_edge_data(path[i], path[i + 1], {})
            data_type = edge_data.get("data_type", "unknown")
            if data_type not in data_types:
                data_types.append(data_type)

        return data_types

    def _is_loop_header(self, cfg: nx.DiGraph, node: str) -> bool:
        """判断节点是否是循环头"""
        # 如果节点有来自其支配节点的回边，则是循环头
        successors = set(cfg.successors(node))
        predecessors = set(cfg.predecessors(node))

        # 简化判断：如果有后继节点也是前驱节点
        return bool(successors & predecessors)

    def _find_dominators(self, cfg: nx.DiGraph, node: str) -> List[str]:
        """查找支配节点"""
        # 简化实现
        dominators = []

        # 查找所有必经节点
        entry_nodes = [n for n, d in cfg.nodes(data=True) if d.get("type") == "entry_point"]

        for entry in entry_nodes:
            try:
                # 从入口到目标节点的所有路径
                paths = list(nx.all_simple_paths(cfg, entry, node))

                # 找出所有路径的公共节点
                if paths:
                    common_nodes = set(paths[0])
                    for path in paths[1:]:
                        common_nodes &= set(path)
                    dominators.extend(common_nodes)
            except nx.NetworkXNoPath:
                continue

        return list(set(dominators) - {node})

    def _infer_data_type(self, method_name: str) -> str:
        """推断数据类型"""
        data_type_mapping = {
            "getDeviceId": "device_identifier",
            "getLine1Number": "phone_number",
            "getLatitude": "location_coordinate",
            "getLongitude": "location_coordinate",
            "getText": "user_input",
            "getIntent": "intent_data",
            "getQueryParameter": "url_parameter",
        }

        return data_type_mapping.get(method_name, "unknown")

    def _infer_sink_type(self, method_name: str) -> str:
        """推断汇类型"""
        sink_type_mapping = {
            "openConnection": "network",
            "writeFile": "file_system",
            "execSQL": "database",
            "Log.": "logging",
            "sendTextMessage": "sms",
            "Runtime.exec": "command_execution",
            "loadUrl": "web_view",
        }

        for key, sink_type in sink_type_mapping.items():
            if key in method_name:
                return sink_type

        return "unknown"

    def _is_taint_propagation_possible(self, source: Dict[str, Any], sink: Dict[str, Any]) -> bool:
        """判断污点传播是否可能"""
        # 简化判断逻辑
        # 实际应该基于真实的数据流分析

        # 某些组合更有可能
        likely_combinations = [
            ("user_input", "network"),
            ("device_identifier", "network"),
            ("location_coordinate", "file_system"),
            ("intent_data", "database"),
        ]

        source_type = self._infer_data_type(source["method"])
        sink_type = self._infer_sink_type(sink["method"])

        return (source_type, sink_type) in likely_combinations

    def _calculate_flow_severity(self, source: Dict[str, Any], sink: Dict[str, Any]) -> str:
        """计算流的严重性"""
        source_level = source.get("taint_level", "low")
        sink_level = sink.get("taint_level", "low")

        # 取最高级别
        levels = ["low", "medium", "high", "critical"]
        source_idx = levels.index(source_level) if source_level in levels else 0
        sink_idx = levels.index(sink_level) if sink_level in levels else 0

        max_idx = max(source_idx, sink_idx)
        return levels[max_idx]

    def _determine_injection_type(self, sink_method: str) -> str:
        """确定注入类型"""
        if "SQL" in sink_method or "query" in sink_method.lower():
            return "sql_injection"
        if "exec" in sink_method:
            return "command_injection"
        if "javascript" in sink_method.lower() or "loadUrl" in sink_method:
            return "javascript_injection"
        return "generic_injection"

    def _add_taint_flow_to_graph(self, graph: nx.DiGraph, flow: Dict[str, Any]) -> None:
        """将污点流添加到图中"""
        source = flow["source"]["location"]
        sink = flow["sink"]["location"]

        graph.add_node(source, **flow["source"])
        graph.add_node(sink, **flow["sink"])

        # 添加路径上的所有边
        path = flow.get("path", [source, sink])
        for i in range(len(path) - 1):
            graph.add_edge(
                path[i],
                path[i + 1],
                severity=flow.get("severity", "unknown"),
                confidence=flow.get("confidence", 0),
            )
