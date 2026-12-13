"""agentic_workflow.hierarchical_planner — 层次规划器（TOP30 方案 12，P1）。

设计（BINREX 思路）：
- 意图分解为可执行子任务（intent → subtasks），层次规划替代单步决策
- 每个子任务有明确目标（goal）+ 建议工具集（suggested_tools）
- 目标画像 context 增强（c217 World Model）：未覆盖区域 → 追加子任务

与现有层的关系：
- INTENT_TOOL_MAP（tools_autonomous.py）: 意图 → 平铺工具清单（现有基础层）
- target_profile（flywheel/c217）: 目标画像 context（增强层）
- hierarchical_planner.py（本模块）: 层次规划层 — 把意图分解为结构化子任务

集成方式（保守，非破坏性）：
- 层次规划生成的执行计划注入 round 0 决策 prompt（结构化 context）
- 计划的工具并集作为初始工具集（增强/替代平铺 INTENT_TOOL_MAP 查找）
- 执行循环结构不变（round 0 + 深挖轮）
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


# 惰性导入避免循环依赖
_INTENT_TOOL_MAP: dict[str, list[str]] | None = None


def _get_intent_tool_map() -> dict[str, list[str]]:
    """惰性加载 INTENT_TOOL_MAP。"""
    global _INTENT_TOOL_MAP
    if _INTENT_TOOL_MAP is None:
        try:
            from src.analyzers_unified.ai.agentic_workflow.tools_autonomous import INTENT_TOOL_MAP

            _INTENT_TOOL_MAP = INTENT_TOOL_MAP
        except ImportError:
            _INTENT_TOOL_MAP = {}
    return _INTENT_TOOL_MAP


# ---------------------------------------------------------------------------
# 意图 → 子任务分解规则（rule-based）
# ---------------------------------------------------------------------------

# 每个意图分解为 2-4 个子任务，每个子任务有明确目标 + 工具子集
INTENT_SUBTASK_MAP: dict[str, list[dict[str, Any]]] = {
    "secret_extraction": [
        {
            "subtask_id": "se-1-credential-scan",
            "name": "凭据扫描",
            "goal": "检测硬编码凭据（API key/密码/token）",
            "tool_filter": ["detect_data_leakage", "detect_data_leakage_llm"],
        },
        {
            "subtask_id": "se-2-crypto-material",
            "name": "加密材料提取",
            "goal": "提取硬编码密钥/证书/加密材料",
            "tool_filter": ["extract_crypto_materials"],
        },
        {
            "subtask_id": "se-3-ssl-pinning",
            "name": "SSL Pinning 分析",
            "goal": "检测 SSL 证书固定配置（MITM 防护强度）",
            "tool_filter": ["verify_cert_pinning"],
        },
    ],
    "malware_analysis": [
        {
            "subtask_id": "ma-1-native-libs",
            "name": "原生库分析",
            "goal": "分析原生库可疑符号/导入表（恶意行为特征）",
            "tool_filter": ["analyze_native_libs"],
        },
        {
            "subtask_id": "ma-2-sdk-inventory",
            "name": "SDK 清单",
            "goal": "枚举第三方 SDK（供应链风险/已知恶意 SDK）",
            "tool_filter": ["detect_third_party_sdk_trackers"],
        },
        {
            "subtask_id": "ma-3-c2-credentials",
            "name": "C2/凭据线索",
            "goal": "检测 C2 通信线索与凭据泄露",
            "tool_filter": ["detect_data_leakage"],
        },
    ],
    "vulnerability_inventory": [
        {
            "subtask_id": "vi-1-data-leakage",
            "name": "数据泄露检测",
            "goal": "检测敏感数据泄露风险",
            "tool_filter": ["detect_data_leakage", "detect_data_leakage_llm"],
        },
        {
            "subtask_id": "vi-2-vuln-engines",
            "name": "漏洞引擎检查",
            "goal": "运行漏洞检测引擎（已知漏洞模式匹配）",
            "tool_filter": ["check_vuln_engines"],
        },
        {
            "subtask_id": "vi-3-permissions",
            "name": "权限分析",
            "goal": "分析 Android 权限配置（过度权限/危险权限）",
            "tool_filter": ["analyze_android_permissions"],
        },
    ],
    "hardening_identification": [
        {
            "subtask_id": "hi-1-packer-detection",
            "name": "壳检测",
            "goal": "检测加壳/混淆（packer/proguard/dexguard）",
            "tool_filter": ["detect_packer"],
        },
        {
            "subtask_id": "hi-2-protection-stack",
            "name": "保护栈分析",
            "goal": "分析保护栈层次（root 检测/反调试/反注入）",
            "tool_filter": ["analyze_protection_stack"],
        },
        {
            "subtask_id": "hi-3-native-libs",
            "name": "原生库加固",
            "goal": "分析原生库加固特征",
            "tool_filter": ["analyze_native_libs"],
        },
    ],
    "rce_chain": [
        {
            "subtask_id": "rc-1-entry-surface",
            "name": "入口面检测",
            "goal": "检测可利用的入口面（导出组件/深链接/WebView）",
            "tool_filter": ["detect_data_leakage"],
        },
        {
            "subtask_id": "rc-2-vuln-engines",
            "name": "漏洞引擎检查",
            "goal": "运行漏洞检测引擎（找可利用漏洞）",
            "tool_filter": ["check_vuln_engines"],
        },
        {
            "subtask_id": "rc-3-protection-bypass",
            "name": "保护绕过评估",
            "goal": "评估保护栈绕过难度（RCE 链可行性）",
            "tool_filter": ["analyze_protection_stack"],
        },
    ],
    "supply_chain": [
        {
            "subtask_id": "sc-1-sdk-inventory",
            "name": "SDK 清单",
            "goal": "枚举第三方 SDK（供应链依赖面）",
            "tool_filter": ["detect_third_party_sdk_trackers"],
        },
        {
            "subtask_id": "sc-2-crypto-material",
            "name": "加密材料提取",
            "goal": "提取加密材料（签名验证/完整性校验强度）",
            "tool_filter": ["extract_crypto_materials"],
        },
    ],
}


@dataclass
class SubTask:
    """单个可执行子任务。"""

    subtask_id: str
    name: str
    goal: str
    suggested_tools: list[str] = field(default_factory=list)
    source: str = "rule"  # rule | target_profile_expansion

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ExecutionPlan:
    """层次化执行计划。"""

    intent: str
    subtasks: list[SubTask] = field(default_factory=list)
    planned_tools: list[str] = field(default_factory=list)  # 全部子任务工具并集
    expansion_notes: list[str] = field(default_factory=list)  # 画像扩展说明

    def to_dict(self) -> dict:
        return {
            "intent": self.intent,
            "subtasks": [s.to_dict() for s in self.subtasks],
            "planned_tools": self.planned_tools,
            "expansion_notes": self.expansion_notes,
        }

    def to_prompt_context(self) -> str:
        """生成注入决策 prompt 的结构化 context。"""
        if not self.subtasks:
            return ""
        lines = [f"层次化执行计划（意图: {self.intent}, {len(self.subtasks)} 个子任务）:"]
        for st in self.subtasks:
            lines.append(
                f"  [{st.subtask_id}] {st.name}: {st.goal} "
                f"(建议工具: {', '.join(st.suggested_tools)})"
            )
        if self.expansion_notes:
            lines.append("  画像扩展: " + "; ".join(self.expansion_notes))
        return "\n".join(lines)


def decompose_intent(intent: str) -> list[SubTask]:
    """意图 → 子任务分解（rule-based）。

    Args:
        intent: 分析意图（INTENT_SUBTASK_MAP 的 key）

    Returns:
        子任务列表（未匹配的意图返回空列表——调用方降级到平铺清单）
    """
    subtask_defs = INTENT_SUBTASK_MAP.get(intent, [])
    intent_map = _get_intent_tool_map()
    available = set(intent_map.get(intent, []))

    subtasks = []
    for sd in subtask_defs:
        # 工具过滤：只保留 registry 中实际注册的工具
        tools = [t for t in sd.get("tool_filter", []) if t in available]
        if not tools:
            continue  # 该子任务无可用工具 → 跳过（不产生空子任务）
        subtasks.append(
            SubTask(
                subtask_id=sd["subtask_id"],
                name=sd["name"],
                goal=sd["goal"],
                suggested_tools=tools,
                source="rule",
            )
        )
    return subtasks


def expand_with_target_profile(
    subtasks: list[SubTask], intent: str, target: str
) -> tuple[list[SubTask], list[str]]:
    """目标画像扩展（c217 World Model 集成）。

    根据目标画像的未覆盖区域，追加探索子任务：
    - 画像显示有有效工具（该目标上产出过 findings）但不在当前子任务
      工具集里 → 追加子任务
    - 画像显示有未覆盖意图 → 不追加（意图由调用方决定，不越权）

    Returns:
        (扩展后的子任务列表, 扩展说明列表)
    """
    try:
        from src.analyzers_unified.ai.agentic_workflow.flywheel.target_profile import load_profile

        profile = load_profile(target)
    except Exception:  # noqa: BLE001
        return subtasks, []

    if not profile or profile.analysis_count == 0:
        return subtasks, []

    notes: list[str] = []
    # 拷贝输入（不原地修改调用方的列表）
    result = list(subtasks)
    # 该目标上有效但未被当前计划覆盖的工具
    effective_tools = {t for t, s in profile.tool_history.items() if s.get("findings", 0) > 0}
    planned = {t for st in subtasks for t in st.suggested_tools}
    uncovered_effective = sorted(effective_tools - planned)
    if uncovered_effective:
        result.append(
            SubTask(
                subtask_id="tp-exp-1-effective-tools",
                name="目标画像有效工具扩展",
                goal="执行该目标历史上产出过 findings 的工具（画像驱动）",
                suggested_tools=uncovered_effective[:4],
                source="target_profile_expansion",
            )
        )
        notes.append(f"画像扩展: 追加该目标有效工具 {uncovered_effective[:4]}")

    return result, notes


def plan_execution(intent: str, target: str) -> ExecutionPlan:
    """生成层次化执行计划。

    流程：
    1. rule-based 意图分解（INTENT_SUBTASK_MAP）
    2. 目标画像扩展（有效工具追加）
    3. 工具并集计算

    Returns:
        ExecutionPlan（空 subtasks = 降级信号，调用方回退平铺清单）
    """
    subtasks = decompose_intent(intent)
    subtasks, notes = expand_with_target_profile(subtasks, intent, target)

    planned_tools: list[str] = []
    for st in subtasks:
        for t in st.suggested_tools:
            if t not in planned_tools:
                planned_tools.append(t)

    return ExecutionPlan(
        intent=intent, subtasks=subtasks, planned_tools=planned_tools, expansion_notes=notes
    )
