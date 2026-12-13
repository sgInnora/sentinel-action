"""
Multi-LLM Collaborative Analysis Engine
=========================================

分层协同分析引擎：利用 30+ LLM 对逆向分析任务进行多模型并行处理，
每个分析步骤强制 ≥3 LLM 交叉验证，自动升级、矛盾解决和详细报告。

架构设计:
- **任务分解**: 将复杂分析拆分为原子子任务，每个子任务独立验证
- **分层模型面板**: T0 快筛 → T1 标准 → T2 深度 → T3 专家仲裁
- **共识引擎**: 加权投票 + 矛盾检测 + 自动升级
- **结果合并器**: 跨子任务去重、合并、置信度校准
- **详细报告**: 每模型分析 + 共识分歧 + 证据链

LLM池 (ai-cli-server v0.2.0):
- Ollama Cloud: 30引擎 (deepseek-v3.1:671b, kimi-k2:1t, qwen3-coder:480b, ...)
- Z.AI: GLM-5旗舰(744B) + GLM-4-Flash(免费∞)
- MLX Local: qwen3-32b-abliterated (无内容过滤, 45tok/s)
- Gemini: gemini-2.0-flash (联网搜索)
- Anthropic: claude-sonnet-4-5 (最终仲裁)
- OpenAI: gpt-4o (代码理解)
"""

from __future__ import annotations

import asyncio
import hashlib
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class AnalysisTier(Enum):
    """分析层级，决定使用哪组模型。"""

    SCREENING = "screening"  # T0: 3 fast models, <3s/model
    STANDARD = "standard"  # T1: 3 mid models, ~10s/model
    DEEP = "deep"  # T2: 5 heavy models, ~15s/model
    EXPERT = "expert"  # T3: 专家仲裁 (Claude/GPT/Gemini)


class ConsensusStrength(Enum):
    """共识强度等级。"""

    STRONG = "strong"  # ≥80% agreement
    MODERATE = "moderate"  # 60-80%
    WEAK = "weak"  # 40-60%
    NO_CONSENSUS = "none"  # <40%


class EscalationAction(Enum):
    """升级动作。"""

    ACCEPT = "accept"  # 共识已达成，接受
    ADD_MODELS = "add_models"  # 当前层级增加模型
    ESCALATE_TIER = "escalate_tier"  # 升级到更高层级
    ARBITRATE = "arbitrate"  # 启用专家仲裁


class DecompositionMode(Enum):
    """任务分解模式。"""

    ATOMIC = "atomic"  # 单任务，不分解
    SEQUENTIAL = "sequential"  # 顺序执行，前一步输出喂给下一步
    PARALLEL = "parallel"  # 并行执行，合并结果
    HIERARCHICAL = "hierarchical"  # 树形结构


class BinaryTarget(Enum):
    """分析目标二进制类型。"""

    APK = "apk"
    ELF = "elf"
    PE = "pe"
    MACHO = "macho"
    GENERIC = "generic"


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class LLMPanelMember:
    """LLM面板成员配置。"""

    provider: str  # "ollama-cloud", "zai", "mlx-local", ...
    model: str  # "deepseek-v3.1:671b", "glm-5", ...
    role: str  # "primary", "validator", "specialist", "arbitrator"
    weight: float  # 置信度权重 (0.0-1.0)
    expected_latency_ms: int  # 预期延迟


@dataclass
class SubTaskDef:
    """子任务定义（模板）。"""

    subtask_id: str
    description: str
    task_type: str
    tier: AnalysisTier
    depends_on: List[str] = field(default_factory=list)


@dataclass
class ModelOutput:
    """单个模型的分析输出。"""

    model: str
    provider: str
    findings: List[Dict[str, Any]]
    key_facts: List[str]
    confidence: float
    latency_ms: float
    token_count: int = 0
    error: Optional[str] = None


@dataclass
class ConsensusResult:
    """共识结果。"""

    strength: ConsensusStrength
    agreement_rate: float
    agreed_findings: List[Dict[str, Any]]
    disputed_findings: List[Dict[str, Any]]
    hallucination_candidates: List[Dict[str, Any]]
    escalation_action: EscalationAction
    model_agreement_matrix: Dict[str, int] = field(default_factory=dict)


@dataclass
class SubTaskResult:
    """子任务执行结果。"""

    subtask_id: str
    description: str
    consensus: ConsensusResult
    model_outputs: List[ModelOutput]
    tier_used: AnalysisTier
    escalated: bool
    elapsed_ms: float
    context_output: str = ""  # 传递给下游子任务的摘要


@dataclass
class MultiLLMAnalysisResult:
    """最终分析结果。"""

    task_id: str
    target_type: BinaryTarget
    subtask_results: List[SubTaskResult]
    merged_findings: List[Dict[str, Any]]
    overall_confidence: float
    total_models_used: int
    total_llm_calls: int
    agreement_summary: Dict[str, float]
    detailed_report: Dict[str, Any]
    elapsed_ms: float

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "task_id": self.task_id,
            "target_type": self.target_type.value,
            "overall_confidence": round(self.overall_confidence, 3),
            "total_models_used": self.total_models_used,
            "total_llm_calls": self.total_llm_calls,
            "agreement_summary": {k: round(v, 3) for k, v in self.agreement_summary.items()},
            "merged_findings_count": len(self.merged_findings),
            "merged_findings": self.merged_findings,
            "subtasks": [
                {
                    "id": sr.subtask_id,
                    "description": sr.description,
                    "tier": sr.tier_used.value,
                    "escalated": sr.escalated,
                    "consensus_strength": sr.consensus.strength.value,
                    "agreement_rate": round(sr.consensus.agreement_rate, 3),
                    "agreed_count": len(sr.consensus.agreed_findings),
                    "disputed_count": len(sr.consensus.disputed_findings),
                    "models_used": len(sr.model_outputs),
                    "elapsed_ms": round(sr.elapsed_ms, 1),
                }
                for sr in self.subtask_results
            ],
            "detailed_report": self.detailed_report,
            "elapsed_ms": round(self.elapsed_ms, 1),
        }


# ---------------------------------------------------------------------------
# Constants: Model Panels per Tier
# ---------------------------------------------------------------------------

TIER_PANELS: Dict[AnalysisTier, List[LLMPanelMember]] = {
    AnalysisTier.SCREENING: [
        LLMPanelMember("zai", "glm-4-flash", "primary", 0.30, 2200),
        LLMPanelMember("ollama-cloud", "ministral-3:3b", "validator", 0.25, 500),
        LLMPanelMember("ollama-cloud", "devstral-small-2:24b", "validator", 0.25, 1800),
        LLMPanelMember("ollama-cloud", "rnj-1:8b", "validator", 0.20, 800),
    ],
    AnalysisTier.STANDARD: [
        LLMPanelMember("ollama-cloud", "deepseek-v3.1:671b", "primary", 0.30, 9800),
        LLMPanelMember("ollama-cloud", "qwen3-coder:480b", "specialist", 0.25, 6100),
        LLMPanelMember("zai", "glm-5", "validator", 0.25, 8700),
        LLMPanelMember("ollama-cloud", "mistral-large-3:675b", "validator", 0.20, 4400),
    ],
    AnalysisTier.DEEP: [
        LLMPanelMember("minimax", "MiniMax-M2.5-highspeed", "primary", 0.22, 5000),
        LLMPanelMember("ollama-cloud", "deepseek-v3.1:671b", "primary", 0.18, 9800),
        LLMPanelMember("ollama-cloud", "kimi-k2:1t", "primary", 0.16, 8200),
        LLMPanelMember("ollama-cloud", "qwen3-coder:480b", "specialist", 0.15, 6100),
        LLMPanelMember("zai", "glm-5", "validator", 0.15, 8700),
        LLMPanelMember("ollama-cloud", "cogito-2.1:671b", "validator", 0.14, 7500),
    ],
    AnalysisTier.EXPERT: [
        LLMPanelMember("anthropic", "claude-sonnet-4-5-20250929", "arbitrator", 0.40, 15000),
        LLMPanelMember("openai", "gpt-4o", "arbitrator", 0.30, 12000),
        LLMPanelMember("gemini", "gemini-3-pro-preview", "arbitrator", 0.30, 8000),
    ],
}

# Minimum panel size per tier for cross-validation
MIN_PANEL_SIZE: Dict[AnalysisTier, int] = {
    AnalysisTier.SCREENING: 3,
    AnalysisTier.STANDARD: 3,
    AnalysisTier.DEEP: 5,
    AnalysisTier.EXPERT: 3,
}

# Consensus threshold per tier
CONSENSUS_THRESHOLDS: Dict[AnalysisTier, float] = {
    AnalysisTier.SCREENING: 0.60,
    AnalysisTier.STANDARD: 0.55,
    AnalysisTier.DEEP: 0.50,
    AnalysisTier.EXPERT: 0.45,
}


# ---------------------------------------------------------------------------
# Constants: Analysis Templates
# ---------------------------------------------------------------------------

ANALYSIS_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "apk_analysis": {
        "mode": DecompositionMode.SEQUENTIAL,
        "target": BinaryTarget.APK,
        "subtasks": [
            SubTaskDef(
                "manifest",
                "AndroidManifest.xml权限和组件分析",
                "code_analysis",
                AnalysisTier.SCREENING,
            ),
            SubTaskDef(
                "permissions",
                "权限风险评估与隐私影响",
                "vulnerability_scan",
                AnalysisTier.STANDARD,
                ["manifest"],
            ),
            SubTaskDef(
                "components",
                "四大组件安全(Activity/Service/Receiver/Provider)",
                "code_analysis",
                AnalysisTier.STANDARD,
                ["manifest"],
            ),
            SubTaskDef("crypto", "加密方案与密钥管理分析", "crypto_analysis", AnalysisTier.DEEP),
            SubTaskDef("native", "Native .so库逆向分析", "reverse_engineering", AnalysisTier.DEEP),
            SubTaskDef(
                "behavior",
                "行为模式识别(网络/文件/进程)",
                "behavior_analysis",
                AnalysisTier.DEEP,
                ["components"],
            ),
            SubTaskDef(
                "report",
                "综合安全报告生成",
                "report_generation",
                AnalysisTier.STANDARD,
                ["permissions", "components", "crypto", "native", "behavior"],
            ),
        ],
    },
    "elf_analysis": {
        "mode": DecompositionMode.SEQUENTIAL,
        "target": BinaryTarget.ELF,
        "subtasks": [
            SubTaskDef("headers", "ELF文件头/节区头分析", "code_analysis", AnalysisTier.SCREENING),
            SubTaskDef(
                "symbols",
                "符号表与动态链接分析",
                "reverse_engineering",
                AnalysisTier.STANDARD,
                ["headers"],
            ),
            SubTaskDef(
                "functions",
                "函数识别与反编译分析",
                "reverse_engineering",
                AnalysisTier.STANDARD,
                ["headers"],
            ),
            SubTaskDef(
                "vulns",
                "内存安全与漏洞扫描",
                "vulnerability_scan",
                AnalysisTier.DEEP,
                ["functions"],
            ),
            SubTaskDef(
                "behavior",
                "系统调用与行为分析",
                "behavior_analysis",
                AnalysisTier.DEEP,
                ["symbols"],
            ),
            SubTaskDef(
                "report",
                "综合安全报告",
                "report_generation",
                AnalysisTier.STANDARD,
                ["symbols", "functions", "vulns", "behavior"],
            ),
        ],
    },
    "pe_analysis": {
        "mode": DecompositionMode.SEQUENTIAL,
        "target": BinaryTarget.PE,
        "subtasks": [
            SubTaskDef(
                "headers",
                "PE头部/DOS/NT/Optional Header分析",
                "code_analysis",
                AnalysisTier.SCREENING,
            ),
            SubTaskDef(
                "imports", "导入表/IAT分析", "code_analysis", AnalysisTier.STANDARD, ["headers"]
            ),
            SubTaskDef(
                "sections",
                "节区熵值/权限/异常检测",
                "reverse_engineering",
                AnalysisTier.STANDARD,
                ["headers"],
            ),
            SubTaskDef(
                "packer",
                "加壳/保护检测(UPX/VMProtect/Themida)",
                "obfuscation_analysis",
                AnalysisTier.DEEP,
            ),
            SubTaskDef(
                "vulns",
                "漏洞扫描(SEH/DEP/ASLR)",
                "vulnerability_scan",
                AnalysisTier.DEEP,
                ["imports", "sections"],
            ),
            SubTaskDef(
                "report",
                "综合安全报告",
                "report_generation",
                AnalysisTier.STANDARD,
                ["imports", "sections", "packer", "vulns"],
            ),
        ],
    },
    "macho_analysis": {
        "mode": DecompositionMode.SEQUENTIAL,
        "target": BinaryTarget.MACHO,
        "subtasks": [
            SubTaskDef(
                "headers",
                "Mach-O Header/Load Commands分析",
                "code_analysis",
                AnalysisTier.SCREENING,
            ),
            SubTaskDef(
                "objc",
                "Objective-C类/方法/协议分析",
                "reverse_engineering",
                AnalysisTier.STANDARD,
                ["headers"],
            ),
            SubTaskDef(
                "swift",
                "Swift元数据与协议分析",
                "code_analysis",
                AnalysisTier.STANDARD,
                ["headers"],
            ),
            SubTaskDef(
                "entitlements",
                "Entitlements/Codesign安全审计",
                "vulnerability_scan",
                AnalysisTier.DEEP,
                ["headers"],
            ),
            SubTaskDef("jailbreak", "越狱检测与反调试分析", "behavior_analysis", AnalysisTier.DEEP),
            SubTaskDef(
                "report",
                "综合安全报告",
                "report_generation",
                AnalysisTier.STANDARD,
                ["objc", "swift", "entitlements", "jailbreak"],
            ),
        ],
    },
    "generic": {
        "mode": DecompositionMode.SEQUENTIAL,
        "target": BinaryTarget.GENERIC,
        "subtasks": [
            SubTaskDef("overview", "文件概览与格式识别", "code_analysis", AnalysisTier.SCREENING),
            SubTaskDef(
                "deep", "深度安全分析", "vulnerability_scan", AnalysisTier.STANDARD, ["overview"]
            ),
            SubTaskDef("report", "报告生成", "report_generation", AnalysisTier.STANDARD, ["deep"]),
        ],
    },
}


# ---------------------------------------------------------------------------
# Consensus Engine
# ---------------------------------------------------------------------------


class ConsensusEngine:
    """共识引擎：从多个模型输出中构建可靠共识。

    核心算法:
    1. 提取每个模型的 key_facts 和 findings
    2. 构建事实同意矩阵 (fact → 提及该事实的模型数)
    3. ≥⌈N*threshold⌉ 模型同意的事实 → agreed
    4. 仅1个模型提出的事实 → hallucination candidate
    5. 根据同意率确定共识强度和升级动作
    """

    def __init__(self, min_agreement: float = 0.5) -> None:
        self._min_agreement = min_agreement

    def build_consensus(
        self,
        outputs: List[ModelOutput],
        tier: AnalysisTier,
    ) -> ConsensusResult:
        """Build consensus from multiple model outputs."""
        valid = [o for o in outputs if o.error is None]
        if not valid:
            return ConsensusResult(
                strength=ConsensusStrength.NO_CONSENSUS,
                agreement_rate=0.0,
                agreed_findings=[],
                disputed_findings=[],
                hallucination_candidates=[],
                escalation_action=EscalationAction.ESCALATE_TIER,
            )

        total = len(valid)
        threshold = CONSENSUS_THRESHOLDS.get(tier, 0.55)

        # --- Build fact agreement matrix ---
        fact_models: Dict[str, List[str]] = {}
        for out in valid:
            for fact in out.key_facts:
                norm = self._normalize_fact(fact)
                if norm not in fact_models:
                    fact_models[norm] = []
                if out.model not in fact_models[norm]:
                    fact_models[norm].append(out.model)

        min_agree = max(2, int(total * threshold))
        agreed_facts = {f for f, ms in fact_models.items() if len(ms) >= min_agree}
        disputed_facts = {f for f, ms in fact_models.items() if 1 < len(ms) < min_agree}
        hallucination_facts = {f for f, ms in fact_models.items() if len(ms) == 1}

        # --- Build finding agreement ---
        finding_sigs: Dict[str, Dict[str, Any]] = {}
        finding_models: Dict[str, List[str]] = {}
        for out in valid:
            for finding in out.findings:
                sig = self._finding_signature(finding)
                if sig not in finding_sigs:
                    finding_sigs[sig] = finding
                    finding_models[sig] = []
                if out.model not in finding_models[sig]:
                    finding_models[sig].append(out.model)

        agreed_findings = []
        disputed_findings = []
        hallucination_findings = []

        for sig, finding in finding_sigs.items():
            models = finding_models[sig]
            count = len(models)
            enriched = {
                **finding,
                "confirmed_by": count,
                "confirmed_models": models,
                "agreement_ratio": round(count / total, 3),
            }
            if count >= min_agree:
                agreed_findings.append(enriched)
            elif count == 1:
                hallucination_findings.append(enriched)
            else:
                disputed_findings.append(enriched)

        # --- Calculate agreement rate ---
        total_items = len(finding_sigs) + len(fact_models)
        agreed_items = len(agreed_findings) + len(agreed_facts)
        agreement_rate = agreed_items / total_items if total_items > 0 else 1.0

        # --- Determine strength & action ---
        strength, action = self._classify(agreement_rate, tier)

        # Model agreement matrix
        matrix = {}
        for f, ms in fact_models.items():
            matrix[f] = len(ms)

        return ConsensusResult(
            strength=strength,
            agreement_rate=agreement_rate,
            agreed_findings=agreed_findings,
            disputed_findings=disputed_findings,
            hallucination_candidates=hallucination_findings,
            escalation_action=action,
            model_agreement_matrix=matrix,
        )

    def _classify(
        self, rate: float, tier: AnalysisTier
    ) -> Tuple[ConsensusStrength, EscalationAction]:
        """Classify consensus strength and determine action."""
        if rate >= 0.80:
            return ConsensusStrength.STRONG, EscalationAction.ACCEPT
        if rate >= 0.60:
            return ConsensusStrength.MODERATE, EscalationAction.ACCEPT
        if rate >= 0.40:
            if tier.value in ("screening", "standard"):
                return ConsensusStrength.WEAK, EscalationAction.ESCALATE_TIER
            return ConsensusStrength.WEAK, EscalationAction.ADD_MODELS
        if tier == AnalysisTier.EXPERT:
            return ConsensusStrength.NO_CONSENSUS, EscalationAction.ACCEPT
        return ConsensusStrength.NO_CONSENSUS, EscalationAction.ARBITRATE

    @staticmethod
    def _normalize_fact(fact: str) -> str:
        """Normalize fact for dedup comparison."""
        return fact.strip().lower().rstrip(".")

    @staticmethod
    def _finding_signature(finding: Dict[str, Any]) -> str:
        """Generate dedup signature for a finding."""
        ftype = finding.get("type", "unknown")
        loc = finding.get("location", "")
        sev = finding.get("severity", "")
        cwe = finding.get("cwe_id", "")
        raw = f"{ftype}|{loc}|{sev}|{cwe}"
        return hashlib.md5(raw.encode()).hexdigest()[:12]  # nosec B324


# ---------------------------------------------------------------------------
# Result Merger
# ---------------------------------------------------------------------------


class ResultMerger:
    """跨子任务结果合并器。

    处理:
    - 相同 finding 去重（基于 signature）
    - 置信度校准（多子任务确认 → 置信度提升）
    - 严重性提升（多阶段发现同一问题 → 提升优先级）
    """

    SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

    def merge(self, subtask_results: List[SubTaskResult]) -> List[Dict[str, Any]]:
        """Merge findings across all subtasks."""
        seen: Dict[str, Dict[str, Any]] = {}
        for sr in subtask_results:
            for finding in sr.consensus.agreed_findings:
                sig = self._dedup_key(finding)
                if sig in seen:
                    existing = seen[sig]
                    # Boost confidence for cross-stage confirmation
                    existing["confidence"] = min(
                        1.0,
                        existing["confidence"] + 0.1,
                    )
                    existing["confirmed_stages"] = existing.get("confirmed_stages", 1) + 1
                    # Upgrade severity if found in deeper tier
                    self._upgrade_severity(existing, finding)
                else:
                    seen[sig] = {
                        **finding,
                        "source_subtask": sr.subtask_id,
                        "confirmed_stages": 1,
                    }

        merged = sorted(
            seen.values(),
            key=lambda f: (
                self.SEVERITY_ORDER.get(f.get("severity", "info"), 0),
                f.get("confidence", 0),
            ),
            reverse=True,
        )
        return merged

    def _upgrade_severity(
        self,
        existing: Dict[str, Any],
        new: Dict[str, Any],
    ) -> None:
        """Upgrade severity if new finding has higher severity."""
        e_sev = self.SEVERITY_ORDER.get(existing.get("severity", "info"), 0)
        n_sev = self.SEVERITY_ORDER.get(new.get("severity", "info"), 0)
        if n_sev > e_sev:
            existing["severity"] = new.get("severity", existing.get("severity"))

    @staticmethod
    def _dedup_key(finding: Dict[str, Any]) -> str:
        ftype = finding.get("type", "unknown")
        cwe = finding.get("cwe_id", "")
        loc = finding.get("location", "")
        return f"{ftype}:{cwe}:{loc}"


# ---------------------------------------------------------------------------
# Multi-LLM Engine
# ---------------------------------------------------------------------------


class MultiLLMEngine:
    """多LLM协同分析引擎。

    核心能力:
    1. 任务分解: 将复杂分析按模板拆分为原子子任务
    2. 分层面板: 每个子任务根据层级选择 3-6 个 LLM 并行分析
    3. 共识验证: 每步 ≥3 LLM 交叉验证，自动检测幻觉
    4. 升级协议: 弱共识 → 增加模型 → 升级层级 → 专家仲裁
    5. 结果合并: 跨子任务去重、置信度校准、严重性提升
    6. 详细报告: 每模型分析 + 共识详情 + 证据链

    用法::

        engine = MultiLLMEngine()
        result = await engine.analyze(
            content="<APK disassembly data>",
            task_template="apk_analysis",
            metadata={"package": "com.example.app", "version": "1.0"},
        )
        print(result.to_dict())
    """

    MAX_ESCALATION_ROUNDS = 2

    def __init__(
        self,
        orchestrator: Any = None,
        consensus_engine: Optional[ConsensusEngine] = None,
        result_merger: Optional[ResultMerger] = None,
        allow_static_dispatch: bool = False,
    ):
        self._orchestrator = orchestrator
        self._consensus = consensus_engine or ConsensusEngine()
        self._merger = result_merger or ResultMerger()
        self._call_count = 0
        self._models_used: set = set()
        # W1-B7 fail-closed: 无 orchestrator 时禁止伪造空结果 (反欺骗铁律)
        # allow_static_dispatch=True 仅限测试/dry-run 显式开启
        self._allow_static_dispatch = allow_static_dispatch

    # -----------------------------------------------------------------------
    # Public API
    # -----------------------------------------------------------------------

    async def analyze(
        self,
        content: str,
        task_template: str = "generic",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MultiLLMAnalysisResult:
        """Execute full multi-LLM collaborative analysis.

        Args:
            content: Binary analysis data (disassembly, decompiled code, etc.)
            task_template: Template name from ANALYSIS_TEMPLATES
            metadata: Additional context (package name, architecture, etc.)
        """
        start = time.monotonic()
        task_id = uuid.uuid4().hex[:12]
        meta = metadata or {}

        # 1. Get template
        template = ANALYSIS_TEMPLATES.get(task_template, ANALYSIS_TEMPLATES["generic"])
        target = template["target"]
        subtask_defs: List[SubTaskDef] = template["subtasks"]

        # 2. Execute subtasks in dependency order
        completed: Dict[str, SubTaskResult] = {}
        context_chain: Dict[str, str] = {}

        for stdef in self._topo_sort(subtask_defs):
            # Gather upstream context
            upstream_ctx = ""
            for dep_id in stdef.depends_on:
                if dep_id in context_chain:
                    upstream_ctx += f"\n[{dep_id}]: {context_chain[dep_id]}"

            full_content = content
            if upstream_ctx:
                full_content = f"## 上游分析结果\n{upstream_ctx}\n\n## 当前分析内容\n{content}"
            if meta:
                meta_str = ", ".join(f"{k}={v}" for k, v in meta.items())
                full_content = f"## 元数据: {meta_str}\n\n{full_content}"

            result = await self._execute_subtask(stdef, full_content)
            completed[stdef.subtask_id] = result
            context_chain[stdef.subtask_id] = result.context_output

        subtask_results = [
            completed[sd.subtask_id] for sd in subtask_defs if sd.subtask_id in completed
        ]

        # 3. Merge findings
        merged = self._merger.merge(subtask_results)

        # 4. Compute overall metrics
        overall_confidence = self._compute_overall_confidence(subtask_results)
        agreement_summary = {sr.subtask_id: sr.consensus.agreement_rate for sr in subtask_results}

        # 5. Generate report
        report = self._generate_report(subtask_results, merged, meta)

        elapsed = (time.monotonic() - start) * 1000

        return MultiLLMAnalysisResult(
            task_id=task_id,
            target_type=target,
            subtask_results=subtask_results,
            merged_findings=merged,
            overall_confidence=overall_confidence,
            total_models_used=len(self._models_used),
            total_llm_calls=self._call_count,
            agreement_summary=agreement_summary,
            detailed_report=report,
            elapsed_ms=elapsed,
        )

    def decompose(self, task_template: str) -> List[SubTaskDef]:
        """Return the subtask decomposition for a template."""
        template = ANALYSIS_TEMPLATES.get(task_template, ANALYSIS_TEMPLATES["generic"])
        return list(template["subtasks"])

    def get_panel(self, tier: AnalysisTier) -> List[LLMPanelMember]:
        """Return the LLM panel for a given tier.

        CIC R6 Critic: 集成hot_failover健康检查, 过滤UNHEALTHY模型,
        防止静态配置覆盖运行时健康状态(架构盲区修复)。
        """
        panel = list(TIER_PANELS.get(tier, TIER_PANELS[AnalysisTier.STANDARD]))
        try:
            from src.infrastructure.ai_clients.core.hot_failover import create_hot_failover

            hfm = create_hot_failover()
            # 过滤不健康模型, 保留至少MIN_PANEL_SIZE个
            healthy = [m for m in panel if hfm.health_checker.is_healthy(m.model)]
            min_size = MIN_PANEL_SIZE.get(tier, 3)
            if len(healthy) >= min_size:
                return healthy
        except Exception:
            pass  # failover不可用时退回全量panel
        return panel

    def get_stats(self) -> Dict[str, Any]:
        """Engine statistics."""
        return {
            "templates": list(ANALYSIS_TEMPLATES.keys()),
            "tiers": [t.value for t in AnalysisTier],
            "tier_panel_sizes": {t.value: len(members) for t, members in TIER_PANELS.items()},
            "total_models_available": sum(len(m) for m in TIER_PANELS.values()),
            "min_panel_sizes": {t.value: v for t, v in MIN_PANEL_SIZE.items()},
            "consensus_thresholds": {t.value: v for t, v in CONSENSUS_THRESHOLDS.items()},
            "has_orchestrator": self._orchestrator is not None,
            "calls_made": self._call_count,
            "unique_models_used": len(self._models_used),
        }

    # -----------------------------------------------------------------------
    # Internal: Task Execution
    # -----------------------------------------------------------------------

    async def _execute_subtask(self, stdef: SubTaskDef, content: str) -> SubTaskResult:
        """Execute a subtask with its LLM panel."""
        start = time.monotonic()
        tier = stdef.tier
        escalated = False

        # Dispatch to panel
        outputs = await self._dispatch_panel(stdef, content, tier)

        # Build consensus
        consensus = self._consensus.build_consensus(outputs, tier)

        # Escalation loop
        rounds = 0
        while (
            consensus.escalation_action != EscalationAction.ACCEPT
            and rounds < self.MAX_ESCALATION_ROUNDS
        ):
            rounds += 1
            escalated = True
            if consensus.escalation_action == EscalationAction.ADD_MODELS:
                extra = await self._add_extra_models(stdef, content, tier, outputs)
                outputs.extend(extra)
                consensus = self._consensus.build_consensus(outputs, tier)
            elif consensus.escalation_action in (
                EscalationAction.ESCALATE_TIER,
                EscalationAction.ARBITRATE,
            ):
                tier = self._next_tier(tier)
                new_outputs = await self._dispatch_panel(stdef, content, tier)
                outputs.extend(new_outputs)
                consensus = self._consensus.build_consensus(outputs, tier)

        # Build context summary for downstream
        ctx = self._summarize_for_downstream(consensus)

        elapsed = (time.monotonic() - start) * 1000

        return SubTaskResult(
            subtask_id=stdef.subtask_id,
            description=stdef.description,
            consensus=consensus,
            model_outputs=outputs,
            tier_used=tier,
            escalated=escalated,
            elapsed_ms=elapsed,
            context_output=ctx,
        )

    async def _dispatch_panel(
        self,
        stdef: SubTaskDef,
        content: str,
        tier: AnalysisTier,
    ) -> List[ModelOutput]:
        """Dispatch analysis to all panel members in parallel."""
        panel = TIER_PANELS.get(tier, TIER_PANELS[AnalysisTier.STANDARD])
        min_size = MIN_PANEL_SIZE.get(tier, 3)
        members = panel[: max(min_size, len(panel))]

        if self._orchestrator is not None:
            return await self._dispatch_via_orchestrator(members, stdef, content)
        return self._dispatch_static(members, stdef, content)

    async def _dispatch_via_orchestrator(
        self,
        members: List[LLMPanelMember],
        stdef: SubTaskDef,
        content: str,
    ) -> List[ModelOutput]:
        """Dispatch via real orchestrator (production path)."""
        prompt = self._build_prompt(stdef, content)

        async def query_one(member: LLMPanelMember) -> ModelOutput:
            self._call_count += 1
            self._models_used.add(f"{member.provider}:{member.model}")
            t0 = time.monotonic()
            try:
                result = await self._orchestrator.query(
                    prompt=prompt,
                    provider=member.provider,
                    model=member.model,
                )
                elapsed = (time.monotonic() - t0) * 1000
                return ModelOutput(
                    model=member.model,
                    provider=member.provider,
                    findings=result.get("findings", []),
                    key_facts=result.get("key_facts", []),
                    confidence=result.get("confidence", 0.5),
                    latency_ms=elapsed,
                    token_count=result.get("token_count", 0),
                )
            except Exception as exc:
                elapsed = (time.monotonic() - t0) * 1000
                return ModelOutput(
                    model=member.model,
                    provider=member.provider,
                    findings=[],
                    key_facts=[],
                    confidence=0.0,
                    latency_ms=elapsed,
                    error=str(exc),
                )

        tasks = [query_one(m) for m in members]
        return list(await asyncio.gather(*tasks))

    def _dispatch_static(
        self,
        members: List[LLMPanelMember],
        stdef: SubTaskDef,
        content: str,
    ) -> List[ModelOutput]:
        """Static dispatch (no orchestrator) — fail-closed by default (W1-B7).

        无 orchestrator 时拒绝伪造空 ModelOutput (反欺骗铁律: 空假结果
        会污染共识投票与下游 confidence)。仅当 allow_static_dispatch=True
        (测试/dry-run 显式开启) 时返回占位输出。
        """
        if not self._allow_static_dispatch:
            from src.core.exceptions import ModelNotAvailableError

            raise ModelNotAvailableError(
                "MultiLLMEngine: no orchestrator configured — refusing to "
                "fabricate empty model outputs (fail-closed, W1-B7). "
                "Pass orchestrator= or allow_static_dispatch=True (tests only)."
            )
        outputs = []
        for member in members:
            self._call_count += 1
            self._models_used.add(f"{member.provider}:{member.model}")
            outputs.append(
                ModelOutput(
                    model=member.model,
                    provider=member.provider,
                    findings=[],
                    key_facts=[],
                    confidence=member.weight,
                    latency_ms=0.0,
                )
            )
        return outputs

    async def _add_extra_models(
        self,
        stdef: SubTaskDef,
        content: str,
        tier: AnalysisTier,
        existing: List[ModelOutput],
    ) -> List[ModelOutput]:
        """Add 2 extra models from the same tier's panel."""
        panel = TIER_PANELS.get(tier, [])
        used = {o.model for o in existing}
        extra_members = [m for m in panel if m.model not in used][:2]
        if not extra_members:
            # Fallback: pick from next tier
            next_tier = self._next_tier(tier)
            next_panel = TIER_PANELS.get(next_tier, [])
            extra_members = [m for m in next_panel if m.model not in used][:2]

        if self._orchestrator is not None:
            return await self._dispatch_via_orchestrator(extra_members, stdef, content)
        return self._dispatch_static(extra_members, stdef, content)

    # -----------------------------------------------------------------------
    # Internal: Helpers
    # -----------------------------------------------------------------------

    def _build_prompt(self, stdef: SubTaskDef, content: str) -> str:
        """Build structured analysis prompt."""
        return (
            f"## 分析任务: {stdef.description}\n"
            f"## 任务类型: {stdef.task_type}\n"
            f"## 层级: {stdef.tier.value}\n\n"
            f"请以结构化JSON格式输出分析结果:\n"
            f'{{"findings": [{{"type": "...", "severity": "...", '
            f'"confidence": 0.0-1.0, "description": "...", '
            f'"location": "...", "cwe_id": "..."}}], '
            f'"key_facts": ["..."], "summary": "..."}}\n\n'
            f"## 分析内容:\n{content[:8000]}"
        )

    @staticmethod
    def _next_tier(current: AnalysisTier) -> AnalysisTier:
        """Get next higher tier."""
        order = [
            AnalysisTier.SCREENING,
            AnalysisTier.STANDARD,
            AnalysisTier.DEEP,
            AnalysisTier.EXPERT,
        ]
        idx = order.index(current) if current in order else 0
        return order[min(idx + 1, len(order) - 1)]

    @staticmethod
    def _topo_sort(subtasks: List[SubTaskDef]) -> List[SubTaskDef]:
        """Topological sort for dependency ordering."""
        by_id = {s.subtask_id: s for s in subtasks}
        visited: set = set()
        result: List[SubTaskDef] = []

        def visit(sid: str) -> None:
            if sid in visited:
                return
            visited.add(sid)
            st = by_id.get(sid)
            if st is None:
                return
            for dep in st.depends_on:
                visit(dep)
            result.append(st)

        for s in subtasks:
            visit(s.subtask_id)
        return result

    @staticmethod
    def _summarize_for_downstream(consensus: ConsensusResult) -> str:
        """Create brief summary from consensus for downstream subtasks."""
        parts = []
        for f in consensus.agreed_findings[:5]:
            desc = f.get("description", f.get("type", "finding"))
            sev = f.get("severity", "info")
            parts.append(f"[{sev}] {desc}")
        if not parts:
            return "无显著发现"
        return "; ".join(parts)

    def _compute_overall_confidence(self, results: List[SubTaskResult]) -> float:
        """Weighted average confidence across subtasks."""
        if not results:
            return 0.0
        tier_weights = {
            AnalysisTier.SCREENING: 0.5,
            AnalysisTier.STANDARD: 1.0,
            AnalysisTier.DEEP: 1.5,
            AnalysisTier.EXPERT: 2.0,
        }
        total_weight = 0.0
        weighted_sum = 0.0
        for sr in results:
            w = tier_weights.get(sr.tier_used, 1.0)
            avg_conf = sum(o.confidence for o in sr.model_outputs if o.error is None) / max(
                1, len([o for o in sr.model_outputs if o.error is None])
            )
            weighted_sum += w * avg_conf
            total_weight += w
        return weighted_sum / total_weight if total_weight > 0 else 0.0

    def _generate_report(
        self,
        subtask_results: List[SubTaskResult],
        merged_findings: List[Dict[str, Any]],
        metadata: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Generate detailed analysis report."""
        severity_counts: Dict[str, int] = {}
        for f in merged_findings:
            sev = f.get("severity", "info")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        escalated_subtasks = [sr for sr in subtask_results if sr.escalated]
        weak_subtasks = [
            sr
            for sr in subtask_results
            if sr.consensus.strength
            in (
                ConsensusStrength.WEAK,
                ConsensusStrength.NO_CONSENSUS,
            )
        ]

        model_participation: Dict[str, int] = {}
        for sr in subtask_results:
            for mo in sr.model_outputs:
                key = f"{mo.provider}:{mo.model}"
                model_participation[key] = model_participation.get(key, 0) + 1

        return {
            "metadata": metadata,
            "summary": {
                "total_findings": len(merged_findings),
                "severity_distribution": severity_counts,
                "subtasks_completed": len(subtask_results),
                "subtasks_escalated": len(escalated_subtasks),
                "subtasks_weak_consensus": len(weak_subtasks),
            },
            "model_participation": model_participation,
            "escalation_details": [
                {
                    "subtask": sr.subtask_id,
                    "final_tier": sr.tier_used.value,
                    "consensus_strength": sr.consensus.strength.value,
                }
                for sr in escalated_subtasks
            ],
            "disputed_findings": [
                f for sr in subtask_results for f in sr.consensus.disputed_findings
            ],
            "hallucination_candidates": [
                f for sr in subtask_results for f in sr.consensus.hallucination_candidates
            ],
        }
