"""
子图架构路由器 (iter66 R2-14)
==============================

将线性工作流分解为3种子图:
1. dynamic_analysis: 动态分析子图(Frida/Monkey/Device Farm)
2. ai_analysis: AI深度分析子图(LLM路由/反混淆/语义分析)
3. compliance_check: 合规检查子图(隐私/SBOM/MASVS)

子图路由器根据策略和工具类型自动分配工具到子图,
支持子图级别的并发执行和结果聚合。

用法:
    from .subgraph_router import SubgraphRouter, SubgraphType
    router = SubgraphRouter()
    plan = router.route_tools(tool_names, strategy)
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


class SubgraphType(StrEnum):
    """子图类型"""

    DYNAMIC = "dynamic_analysis"
    AI = "ai_analysis"
    COMPLIANCE = "compliance_check"
    CORE = "core"  # 不属于任何子图的核心工具
    VERIFICATION = "verification"  # MOAT验证闭环子图 (Phase 16)


# 工具名 → 子图类型映射 (显式)
_TOOL_SUBGRAPH_MAP: Dict[str, SubgraphType] = {
    # === dynamic_analysis 子图 ===
    "explore_ui_monkey": SubgraphType.DYNAMIC,
    "generate_anti_detection_bypass": SubgraphType.DYNAMIC,
    "hook_crypto_runtime": SubgraphType.DYNAMIC,
    "monitor_business_flow": SubgraphType.DYNAMIC,
    "execute_dynamic_analysis": SubgraphType.DYNAMIC,
    "auto_unpack_dex": SubgraphType.DYNAMIC,
    "detect_mitm_endpoints": SubgraphType.DYNAMIC,
    "bypass_ssl_pinning": SubgraphType.DYNAMIC,
    "connect_device_farm": SubgraphType.DYNAMIC,
    "selftest_tools": SubgraphType.DYNAMIC,
    # Task #20 v2: 动态执行/运行时工具
    "execute_frida_dynamic": SubgraphType.DYNAMIC,
    "execute_auto_unpack": SubgraphType.DYNAMIC,
    "run_full_dynamic_analysis": SubgraphType.DYNAMIC,
    "run_dynamic_analysis_engine": SubgraphType.DYNAMIC,
    "run_sandbox_analysis": SubgraphType.DYNAMIC,
    "run_detection_bypass": SubgraphType.DYNAMIC,
    "run_pentest_framework": SubgraphType.DYNAMIC,
    "trace_dynamic_dex_loading": SubgraphType.DYNAMIC,
    "trace_execution_coverage": SubgraphType.DYNAMIC,
    "trace_runtime_behavior_ios": SubgraphType.DYNAMIC,
    "extract_runtime_data": SubgraphType.DYNAMIC,
    "unpack_with_memory_dump": SubgraphType.DYNAMIC,
    "orchestrate_frida_hooks": SubgraphType.DYNAMIC,
    "frida_hook_execute": SubgraphType.DYNAMIC,
    "debug_with_gdb": SubgraphType.DYNAMIC,
    "submit_to_sandbox": SubgraphType.DYNAMIC,
    "manage_emulator_snapshots": SubgraphType.DYNAMIC,
    "generate_frida_script": SubgraphType.DYNAMIC,
    "run_afl_fuzzing": SubgraphType.DYNAMIC,
    # === ai_analysis 子图 ===
    "deobfuscate_strings": SubgraphType.AI,
    "detect_protocol": SubgraphType.AI,
    "trace_data_flow": SubgraphType.AI,
    "analyze_cross_component_chains": SubgraphType.AI,
    "crypto_protocol_hunter": SubgraphType.AI,
    "reverse_protobuf_schema": SubgraphType.AI,
    "classify_obfuscation": SubgraphType.AI,
    "generate_executable_patch": SubgraphType.AI,
    "deep_binary_analysis": SubgraphType.AI,
    "source_code_audit": SubgraphType.AI,
    # Task #20 v2: LLM/AI驱动工具
    "llm_reverse_engineer": SubgraphType.AI,
    "llm_vulnerability_scan": SubgraphType.AI,
    "llm_batch_analyze": SubgraphType.AI,
    "llm_batch_decompile": SubgraphType.AI,
    "llm_decompile_function": SubgraphType.AI,
    "llm_deobfuscate_names": SubgraphType.AI,
    "llm_cached_query": SubgraphType.AI,
    "deobfuscate_code": SubgraphType.AI,
    "deobfuscate_dexguard": SubgraphType.AI,
    "decrypt_obfuscated_strings": SubgraphType.AI,
    "decrypt_with_ai": SubgraphType.AI,
    "predict_exploitability": SubgraphType.AI,
    "fuse_findings": SubgraphType.AI,
    "fuse_binary_analysis": SubgraphType.AI,
    "synthesize_attack_paths": SubgraphType.AI,
    "discover_multi_hop_exploits": SubgraphType.AI,
    "assess_finding_confidence": SubgraphType.AI,
    "orchestrate_ai_analysis": SubgraphType.AI,
    # Task #20 v2: R2/二进制深度分析
    "r2_binary_info_json": SubgraphType.AI,
    "r2_decompile_function": SubgraphType.AI,
    "r2_decompile_with_llm": SubgraphType.AI,
    "r2_function_analysis": SubgraphType.AI,
    "r2_native_deep_analyze": SubgraphType.AI,
    "r2_vulnerability_patterns": SubgraphType.AI,
    # Task #20 v2: 符号/高级分析
    "smda_analyze_binary": SubgraphType.AI,
    "angr_optimized_analyze": SubgraphType.AI,
    "esil_explore_paths": SubgraphType.AI,
    "chunked_disassemble": SubgraphType.AI,
    "execute_symbolic_analysis": SubgraphType.AI,
    "yara_x_scan": SubgraphType.AI,
    "auto_map_mitre_attack": SubgraphType.AI,
    "build_dex_method_index": SubgraphType.AI,
    "deep_analyze_native_binary": SubgraphType.AI,
    # === compliance_check 子图 ===
    "detect_privacy_violations": SubgraphType.COMPLIANCE,
    "map_privacy_compliance": SubgraphType.COMPLIANCE,
    "audit_sdk_permissions": SubgraphType.COMPLIANCE,
    "generate_sbom": SubgraphType.COMPLIANCE,
    "generate_compliance_report": SubgraphType.COMPLIANCE,
    "diff_apk_versions": SubgraphType.COMPLIANCE,
    "enumerate_protections": SubgraphType.COMPLIANCE,
    "recall_historical_findings": SubgraphType.COMPLIANCE,
    "generate_adaptive_rasp": SubgraphType.COMPLIANCE,
    # Task #20 v2: 合规/MASVS/NIST工具
    "map_nist_csf_compliance": SubgraphType.COMPLIANCE,
    "check_license_compatibility": SubgraphType.COMPLIANCE,
    "verify_supply_chain_provenance": SubgraphType.COMPLIANCE,
    "compare_supply_chain_signatures": SubgraphType.COMPLIANCE,
    "generate_forensic_report": SubgraphType.COMPLIANCE,
    # === core (不分配到子图) ===
    "init_workspace": SubgraphType.CORE,
    "analyze_manifest": SubgraphType.CORE,
    "decompile_dex": SubgraphType.CORE,
    "profile_apk": SubgraphType.CORE,
    "detect_packer": SubgraphType.CORE,
    "verify_apk_signature": SubgraphType.CORE,
    "scan_secrets": SubgraphType.CORE,
    "scan_third_party_cve": SubgraphType.CORE,
    "analyze_ipc_surface": SubgraphType.CORE,
    "audit_webview_security": SubgraphType.CORE,
    "detect_data_leakage": SubgraphType.CORE,
    "generate_report": SubgraphType.CORE,
    "persist_to_knowledge_graph": SubgraphType.CORE,
    "query_knowledge_graph": SubgraphType.CORE,
    # Task #20 v2: 核心基础工具
    "decompile_apk": SubgraphType.CORE,
    "analyze_dex": SubgraphType.CORE,
    "analyze_native_libs": SubgraphType.CORE,
    "generate_apk_profile": SubgraphType.CORE,
    "scan_hardcoded_secrets": SubgraphType.CORE,
    "discover_api_endpoints": SubgraphType.CORE,
    "intercept_network_traffic": SubgraphType.CORE,
    "extract_apk_strings_deep": SubgraphType.CORE,
    "trace_sensitive_dataflow": SubgraphType.CORE,
    "trace_api_calls": SubgraphType.CORE,
    "analyze_encryption": SubgraphType.CORE,
    "query_knowledge_graph_api": SubgraphType.CORE,
    "query_apk_knowledge_base": SubgraphType.CORE,
    "query_threat_intelligence": SubgraphType.CORE,
    "extract_graph_knowledge": SubgraphType.CORE,
    "extract_security_knowledge": SubgraphType.CORE,
    # === verification 子图 (Phase 16 MOAT) ===
    "android_auto_exploit": SubgraphType.VERIFICATION,
    "validate_android_poc": SubgraphType.VERIFICATION,
    "poc_execute_verify": SubgraphType.VERIFICATION,
    "generate_ssl_poc": SubgraphType.VERIFICATION,
    "verify_findings_consensus": SubgraphType.VERIFICATION,
    "predict_exploitability": SubgraphType.VERIFICATION,
    "generate_frida_hooks_ios": SubgraphType.VERIFICATION,
}

# Task #20: 前缀路由表 — 未在显式映射中的工具通过前缀匹配子图
# 覆盖audit_*(176), detect_*(95)等大类工具, 避免手动维护500+条目
_PREFIX_SUBGRAPH_MAP: List[tuple] = [
    # (前缀, 子图类型)
    ("audit_", SubgraphType.COMPLIANCE),  # 178个审计工具 → 合规子图
    ("detect_", SubgraphType.AI),  # 95个检测工具 → AI子图(模式识别)
    ("analyze_", SubgraphType.AI),  # 51个分析工具 → AI子图
    ("scan_", SubgraphType.CORE),  # 11个扫描工具 → 核心子图
    ("llm_", SubgraphType.AI),  # 7个LLM工具 → AI子图
    ("r2_", SubgraphType.AI),  # 6个R2工具 → AI子图
    ("execute_", SubgraphType.DYNAMIC),  # 5个执行工具 → 动态子图
    ("run_", SubgraphType.DYNAMIC),  # 7个运行工具 → 动态子图
    ("trace_", SubgraphType.DYNAMIC),  # 6个追踪工具 → 动态子图
    ("fuzz_", SubgraphType.DYNAMIC),  # 3个模糊测试 → 动态子图
    ("generate_", SubgraphType.CORE),  # 16个生成工具 → 核心子图
    ("verify_", SubgraphType.CORE),  # 6个验证工具 → 核心子图
    ("extract_", SubgraphType.CORE),  # 6个提取工具 → 核心子图
    ("query_", SubgraphType.CORE),  # 4个查询工具 → 核心子图
    ("discover_", SubgraphType.AI),  # 4个发现工具 → AI子图
    ("predict_", SubgraphType.AI),  # 预测工具 → AI子图
    ("fuse_", SubgraphType.AI),  # 融合工具 → AI子图
    ("assess_", SubgraphType.AI),  # 评估工具 → AI子图
    ("decrypt_", SubgraphType.AI),  # 解密工具 → AI子图
    ("deobfuscate_", SubgraphType.AI),  # 反混淆 → AI子图
    ("orchestrate_", SubgraphType.AI),  # 编排 → AI子图
    ("map_", SubgraphType.COMPLIANCE),  # 映射/合规 → 合规子图
    ("compare_", SubgraphType.COMPLIANCE),  # 比较 → 合规子图
    ("diff_", SubgraphType.COMPLIANCE),  # 差异分析 → 合规子图
    ("collect_", SubgraphType.CORE),  # 数据收集 → 核心子图
    ("manage_", SubgraphType.CORE),  # 管理工具 → 核心子图
    ("android_", SubgraphType.AI),  # Android专用分析 → AI子图
    ("deep_", SubgraphType.AI),  # 深度分析 → AI子图
]


def _resolve_subgraph(tool_name: str) -> SubgraphType:
    """解析工具所属子图。优先级: 显式映射 > 前缀匹配 > 默认CORE"""
    if tool_name in _TOOL_SUBGRAPH_MAP:
        return _TOOL_SUBGRAPH_MAP[tool_name]
    for prefix, sg_type in _PREFIX_SUBGRAPH_MAP:
        if tool_name.startswith(prefix):
            return sg_type
    return SubgraphType.CORE


@dataclass
class SubgraphPlan:
    """子图执行计划"""

    subgraph: SubgraphType
    tools: List[str] = field(default_factory=list)
    priority: int = 0  # 0=最高
    depends_on: List[SubgraphType] = field(default_factory=list)
    parallel_ok: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "subgraph": self.subgraph.value,
            "tools": self.tools,
            "tool_count": len(self.tools),
            "priority": self.priority,
            "depends_on": [d.value for d in self.depends_on],
            "parallel_ok": self.parallel_ok,
        }


@dataclass
class RoutingResult:
    """路由结果"""

    subgraphs: List[SubgraphPlan] = field(default_factory=list)
    unrouted_tools: List[str] = field(default_factory=list)
    strategy: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "strategy": self.strategy,
            "subgraph_count": len(self.subgraphs),
            "subgraphs": [sg.to_dict() for sg in self.subgraphs],
            "unrouted_tools": self.unrouted_tools,
            "execution_order": self._compute_execution_order(),
        }

    def _compute_execution_order(self) -> List[List[str]]:
        """计算子图执行顺序(考虑依赖)"""
        # 按priority排序,同priority可并行
        sorted_sgs = sorted(self.subgraphs, key=lambda x: x.priority)
        order: List[List[str]] = []
        current_priority = -1
        current_batch: List[str] = []

        for sg in sorted_sgs:
            if sg.priority != current_priority:
                if current_batch:
                    order.append(current_batch)
                current_batch = [sg.subgraph.value]
                current_priority = sg.priority
            else:
                current_batch.append(sg.subgraph.value)

        if current_batch:
            order.append(current_batch)
        return order


# 策略 → 子图优先级/依赖关系
_STRATEGY_SUBGRAPH_RULES: Dict[str, Dict[str, Any]] = {
    "STANDARD_STATIC": {
        SubgraphType.CORE: {"priority": 0, "depends_on": []},
        SubgraphType.AI: {"priority": 1, "depends_on": [SubgraphType.CORE]},
        SubgraphType.COMPLIANCE: {"priority": 2, "depends_on": [SubgraphType.CORE]},
        # STANDARD_STATIC不使用动态分析
    },
    "DEEP_UNPACK": {
        SubgraphType.CORE: {"priority": 0, "depends_on": []},
        SubgraphType.DYNAMIC: {"priority": 1, "depends_on": [SubgraphType.CORE]},
        SubgraphType.AI: {"priority": 2, "depends_on": [SubgraphType.DYNAMIC]},
        SubgraphType.COMPLIANCE: {"priority": 3, "depends_on": [SubgraphType.AI]},
    },
    "NATIVE_AUDIT": {
        SubgraphType.CORE: {"priority": 0, "depends_on": []},
        SubgraphType.AI: {"priority": 1, "depends_on": [SubgraphType.CORE]},
        SubgraphType.DYNAMIC: {"priority": 1, "depends_on": [SubgraphType.CORE]},
        SubgraphType.COMPLIANCE: {"priority": 2, "depends_on": [SubgraphType.AI]},
    },
    "FINANCIAL_DEEP": {
        SubgraphType.CORE: {"priority": 0, "depends_on": []},
        SubgraphType.DYNAMIC: {"priority": 1, "depends_on": [SubgraphType.CORE]},
        SubgraphType.AI: {"priority": 1, "depends_on": [SubgraphType.CORE]},
        SubgraphType.COMPLIANCE: {
            "priority": 2,
            "depends_on": [SubgraphType.DYNAMIC, SubgraphType.AI],
        },
    },
    "FULL_PENTEST": {
        SubgraphType.CORE: {"priority": 0, "depends_on": []},
        SubgraphType.DYNAMIC: {"priority": 1, "depends_on": [SubgraphType.CORE]},
        SubgraphType.AI: {"priority": 1, "depends_on": [SubgraphType.CORE]},
        SubgraphType.COMPLIANCE: {
            "priority": 2,
            "depends_on": [SubgraphType.DYNAMIC, SubgraphType.AI],
        },
        SubgraphType.VERIFICATION: {
            "priority": 3,
            "depends_on": [SubgraphType.AI, SubgraphType.COMPLIANCE],
        },
    },
    "MASSIVE_APP": {
        SubgraphType.CORE: {"priority": 0, "depends_on": []},
        SubgraphType.AI: {"priority": 1, "depends_on": [SubgraphType.CORE]},
        SubgraphType.COMPLIANCE: {"priority": 1, "depends_on": [SubgraphType.CORE]},
        SubgraphType.DYNAMIC: {"priority": 2, "depends_on": [SubgraphType.AI]},
    },
    "FAST_LINT": {
        SubgraphType.CORE: {"priority": 0, "depends_on": []},
        SubgraphType.COMPLIANCE: {"priority": 1, "depends_on": [SubgraphType.CORE]},
        # FAST_LINT不使用AI/动态分析
    },
    "IOS_SECURITY": {
        SubgraphType.CORE: {"priority": 0, "depends_on": []},
        SubgraphType.DYNAMIC: {"priority": 1, "depends_on": [SubgraphType.CORE]},
        SubgraphType.AI: {"priority": 1, "depends_on": [SubgraphType.CORE]},
        SubgraphType.COMPLIANCE: {"priority": 2, "depends_on": [SubgraphType.AI]},
        SubgraphType.VERIFICATION: {
            "priority": 3,
            "depends_on": [SubgraphType.AI, SubgraphType.COMPLIANCE],
        },
    },
    "WEB3_AUDIT": {
        SubgraphType.CORE: {"priority": 0, "depends_on": []},
        SubgraphType.AI: {"priority": 1, "depends_on": [SubgraphType.CORE]},
        SubgraphType.COMPLIANCE: {"priority": 2, "depends_on": [SubgraphType.AI]},
    },
    "CLOUD_NATIVE": {
        SubgraphType.CORE: {"priority": 0, "depends_on": []},
        SubgraphType.AI: {"priority": 1, "depends_on": [SubgraphType.CORE]},
        SubgraphType.COMPLIANCE: {"priority": 2, "depends_on": [SubgraphType.CORE]},
    },
}


class SubgraphRouter:
    """子图路由器 — 将工具列表分配到子图并生成执行计划"""

    def __init__(self) -> None:
        self._tool_map = dict(_TOOL_SUBGRAPH_MAP)

    def get_subgraph(self, tool_name: str) -> SubgraphType:
        """获取工具所属子图 (显式映射 > 前缀匹配 > 默认CORE)"""
        return _resolve_subgraph(tool_name)

    def classify_tools(self, tool_names: List[str]) -> Dict[SubgraphType, List[str]]:
        """将工具列表分类到子图"""
        result: Dict[SubgraphType, List[str]] = {
            SubgraphType.CORE: [],
            SubgraphType.DYNAMIC: [],
            SubgraphType.AI: [],
            SubgraphType.COMPLIANCE: [],
            SubgraphType.VERIFICATION: {
                "priority": 3,
                "depends_on": [SubgraphType.AI, SubgraphType.COMPLIANCE],
            },
            SubgraphType.VERIFICATION: [],
        }
        for name in tool_names:
            sg = self.get_subgraph(name)
            result[sg].append(name)
        return result

    def route_tools(
        self,
        tool_names: List[str],
        strategy: str = "STANDARD_STATIC",
    ) -> RoutingResult:
        """根据策略路由工具到子图并生成执行计划"""
        classified = self.classify_tools(tool_names)
        rules = _STRATEGY_SUBGRAPH_RULES.get(strategy, _STRATEGY_SUBGRAPH_RULES["STANDARD_STATIC"])

        result = RoutingResult(strategy=strategy)

        for sg_type, tools in classified.items():
            if not tools:
                continue
            rule = rules.get(sg_type)
            if rule is None:
                # 策略不使用此子图,工具归入unrouted
                result.unrouted_tools.extend(tools)
                continue

            plan = SubgraphPlan(
                subgraph=sg_type,
                tools=tools,
                priority=rule.get("priority", 99),
                depends_on=rule.get("depends_on", []),
                parallel_ok=sg_type != SubgraphType.CORE,  # core串行
            )
            result.subgraphs.append(plan)

        return result

    def get_strategy_subgraphs(self, strategy: str) -> List[str]:
        """获取策略使用的子图列表"""
        rules = _STRATEGY_SUBGRAPH_RULES.get(strategy, {})
        return [sg.value for sg in rules.keys()]

    @staticmethod
    def get_all_subgraph_types() -> List[str]:
        """获取所有子图类型"""
        return [t.value for t in SubgraphType]

    @staticmethod
    def get_tool_count_by_subgraph() -> Dict[str, int]:
        """统计每个子图的工具数"""
        counts: Dict[str, int] = {}
        for tool_name, sg in _TOOL_SUBGRAPH_MAP.items():
            key = sg.value
            counts[key] = counts.get(key, 0) + 1
        return counts

    def route_with_retriever(
        self,
        query: str,
        strategy: str = "STANDARD_STATIC",
        top_k: int = 30,
        required_tools: Optional[Set[str]] = None,
        _retriever: Optional[Any] = None,
    ) -> RoutingResult:
        """ToolRetriever动态选择 + SubgraphRouter路由

        Phase 16集成: 替代硬编码STRATEGY_TOOL_SETS,根据分析目标动态选择工具。

        Args:
            query: 分析查询 (如"APK SSL证书验证漏洞")
            strategy: 策略名
            top_k: 返回工具数
            required_tools: 必须包含的工具名集合
            _retriever: 可选的ToolRetriever实例(测试用DI)

        Returns:
            RoutingResult (包含子图分配和执行顺序)
        """
        try:
            if _retriever is None:
                from .tool_retriever import ToolRetriever

                _retriever = ToolRetriever(use_vector=False)
            docs = _retriever.retrieve(query, top_k=top_k, required_tools=required_tools)
            tool_names = [d.name for d in docs]
        except BaseException as e:
            logger.warning("ToolRetriever failed: %s, using empty tool list", e)
            tool_names = list(required_tools) if required_tools else []

        return self.route_tools(tool_names, strategy)

    def route_findings_for_verification(
        self,
        findings: List[Dict[str, Any]],
        strategy: str = "FULL_PENTEST",
        top_k_per_finding: int = 5,
        _retriever: Optional[Any] = None,
    ) -> RoutingResult:
        """根据findings动态选择验证工具并路由

        Phase 16 MOAT集成: 分析发现的漏洞，选择最合适的验证工具集。

        Args:
            findings: UnifiedFinding.to_dict()列表
            strategy: 策略名
            top_k_per_finding: 每个finding选择的工具数

        Returns:
            RoutingResult (包含VERIFICATION子图)
        """
        all_tool_names: List[str] = []
        seen: Set[str] = set()

        try:
            if _retriever is None:
                from .tool_retriever import ToolRetriever

                _retriever = ToolRetriever(use_vector=False)

            for finding in findings:
                query_parts = [
                    finding.get("title", ""),
                    finding.get("cwe_id", ""),
                    finding.get("description", "")[:100],
                ]
                query = " ".join(p for p in query_parts if p)
                if not query:
                    continue
                docs = _retriever.retrieve(query, top_k=top_k_per_finding)
                for doc in docs:
                    if doc.name not in seen:
                        all_tool_names.append(doc.name)
                        seen.add(doc.name)
        except BaseException as e:
            logger.warning("ToolRetriever failed for findings: %s", e)

        return self.route_tools(all_tool_names, strategy)
