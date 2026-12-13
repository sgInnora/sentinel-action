"""
DeterministicValidationLayer — Phase 28.3
确定性验证层: 非AI方法验证每个finding, 拦截LLM幻觉

CIC共识(5-LLM Phase 28, R13 Sonnet详细设计):
- AI幻觉是最大风险 → 确定性验证拦截100%幻觉
- 5种验证方法: AST/SAST/沙箱/签名/交叉工具
- 每种CWE类别有适用的验证计划
- Fast-reject first → 主要验证 → 可选次要验证
- 性能约束: 验证不应增加>20%分析时间
"""

from __future__ import annotations

import ast
import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)

# 可选后端检测
_HAS_YARA = False
try:
    import yara  # noqa: F401

    _HAS_YARA = True
except ImportError:
    pass

_HAS_CAPSTONE = False
try:
    import capstone  # noqa: F401

    _HAS_CAPSTONE = True
except ImportError:
    pass


# ============================================================
# 枚举
# ============================================================


class ValidationMethod(StrEnum):
    """验证方法类型"""

    AST_SYNTAX_CHECK = "ast_syntax_check"
    AST_DATA_FLOW = "ast_data_flow"
    AST_CONTROL_FLOW = "ast_control_flow"
    AST_SYMBOLIC_EXEC = "ast_symbolic_exec"
    SIG_YARA_RULE = "sig_yara_rule"
    SIG_PATTERN_MATCH = "sig_pattern_match"
    SAST_SEMGREP_RULE = "sast_semgrep_rule"
    SAST_CAPSTONE_DISASM = "sast_capstone_disasm"
    SANDBOX_TRIGGER = "sandbox_trigger"
    SANDBOX_BEHAVIOR = "sandbox_behavior"
    CROSS_TOOL_CONFIRM = "cross_tool_confirm"


class ValidationVerdict(StrEnum):
    """验证裁定"""

    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    LIKELY_TRUE = "likely_true"
    LIKELY_FALSE = "likely_false"
    INCONCLUSIVE = "inconclusive"
    SKIPPED = "skipped"


class RecommendedAction(StrEnum):
    """推荐动作"""

    KEEP = "keep"
    DOWNGRADE = "downgrade"
    REMOVE = "remove"
    NEEDS_REVIEW = "needs_review"


# ============================================================
# 数据模型
# ============================================================


@dataclass
class CWEValidationPlan:
    """CWE验证计划"""

    cwe_id: str
    cwe_name: str = ""
    fast_reject_method: Optional[ValidationMethod] = None
    primary_methods: List[ValidationMethod] = field(default_factory=list)
    secondary_methods: List[ValidationMethod] = field(default_factory=list)
    verdict_logic: str = "primary_ALL_PASS"

    def all_methods(self) -> List[ValidationMethod]:
        methods = list(self.primary_methods)
        if self.fast_reject_method and self.fast_reject_method not in methods:
            methods.insert(0, self.fast_reject_method)
        methods.extend(m for m in self.secondary_methods if m not in methods)
        return methods


@dataclass
class ValidationResult:
    """单次验证结果"""

    finding_id: str = ""
    method: ValidationMethod = ValidationMethod.SIG_PATTERN_MATCH
    verdict: ValidationVerdict = ValidationVerdict.INCONCLUSIVE
    confidence: float = 0.5
    evidence: Dict[str, Any] = field(default_factory=dict)
    execution_time_ms: float = 0.0
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "method": self.method.value,
            "verdict": self.verdict.value,
            "confidence": round(self.confidence, 3),
            "evidence": self.evidence,
            "execution_time_ms": round(self.execution_time_ms, 2),
            "error": self.error,
        }


@dataclass
class FindingValidationReport:
    """Finding验证报告"""

    finding_id: str = ""
    original_severity: str = ""
    original_cwe: str = ""
    validation_results: List[ValidationResult] = field(default_factory=list)
    final_verdict: ValidationVerdict = ValidationVerdict.INCONCLUSIVE
    adjusted_confidence: float = 0.5
    recommended_action: RecommendedAction = RecommendedAction.NEEDS_REVIEW
    total_validation_time_ms: float = 0.0
    validated_at: str = ""

    def __post_init__(self) -> None:
        if not self.validated_at:
            self.validated_at = datetime.now(UTC).isoformat(timespec="seconds")

    @property
    def is_confirmed(self) -> bool:
        return self.final_verdict in (
            ValidationVerdict.CONFIRMED,
            ValidationVerdict.LIKELY_TRUE,
        )

    @property
    def is_rejected(self) -> bool:
        return self.final_verdict in (
            ValidationVerdict.FALSE_POSITIVE,
            ValidationVerdict.LIKELY_FALSE,
        )

    @property
    def methods_passed(self) -> int:
        return sum(
            1
            for r in self.validation_results
            if r.verdict
            in (
                ValidationVerdict.CONFIRMED,
                ValidationVerdict.LIKELY_TRUE,
            )
        )

    @property
    def methods_failed(self) -> int:
        return sum(
            1
            for r in self.validation_results
            if r.verdict
            in (
                ValidationVerdict.FALSE_POSITIVE,
                ValidationVerdict.LIKELY_FALSE,
            )
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "original_severity": self.original_severity,
            "original_cwe": self.original_cwe,
            "validation_results": [r.to_dict() for r in self.validation_results],
            "final_verdict": self.final_verdict.value,
            "adjusted_confidence": round(self.adjusted_confidence, 3),
            "recommended_action": self.recommended_action.value,
            "total_validation_time_ms": round(self.total_validation_time_ms, 2),
            "is_confirmed": self.is_confirmed,
            "is_rejected": self.is_rejected,
        }


# ============================================================
# 签名/模式库
# ============================================================

# CWE → 验证正则模式
CWE_PATTERNS: Dict[str, List[str]] = {
    "CWE-78": [
        r"(?:system|exec|popen|subprocess\.(?:call|run|Popen))\s*\(",
        r"os\.(?:system|popen|exec\w*)\s*\(",
    ],
    "CWE-79": [
        r"(?:innerHTML|outerHTML|document\.write)\s*[=\(]",
        r"dangerouslySetInnerHTML",
        r"v-html\s*=",
    ],
    "CWE-89": [
        r'(?:execute|cursor\.execute)\s*\(\s*["\'].*%[sd]',
        r'f["\'].*(?:SELECT|INSERT|UPDATE|DELETE).*\{',
        r"\.format\(.*\).*(?:SELECT|INSERT|UPDATE|DELETE)",
    ],
    "CWE-119": [
        r"(?:memcpy|strcpy|strcat|gets|sprintf)\s*\(",
        r"buffer\s*\[.*\]\s*=",
    ],
    "CWE-120": [
        r"(?:strcpy|strcat|sprintf|gets)\s*\(",
    ],
    "CWE-125": [
        r"\[.*\]\s*(?://.*bounds|/\*.*bounds)",
        r"(?:memcpy|memmove)\s*\(.*,.*,.*\)",
    ],
    "CWE-327": [
        r"(?:MD5|SHA1|DES|RC4|Blowfish)\s*[\(.]",
        r"hashlib\.(?:md5|sha1)\s*\(",
    ],
    "CWE-338": [
        r"(?:rand|srand|random\.random)\s*\(",
        r"Math\.random\s*\(",
    ],
    "CWE-798": [
        r'(?:password|secret|api_key|token)\s*=\s*["\'][^"\']{4,}["\']',
        r'(?:PASSWORD|SECRET|API_KEY)\s*=\s*["\'][^"\']{4,}["\']',
    ],
    "CWE-259": [
        r'(?:password|passwd)\s*=\s*["\'][^"\']+["\']',
    ],
    "CWE-22": [
        r"\.\./",
        r"os\.path\.join\(.*(?:request|input|param)",
        r"Path\(.*(?:request|input|param)",
    ],
    "CWE-787": [
        r"(?:memcpy|memmove|memset)\s*\(",
        r"(?:malloc|calloc|realloc)\s*\(",
    ],
    "CWE-362": [
        r"(?:threading\.Thread|multiprocessing\.Process)\s*\(",
        r"(?:Lock|Mutex|Semaphore)\s*\(",
    ],
    "CWE-506": [
        r"(?:eval|exec)\s*\(",
        r"__import__\s*\(",
        r"base64\.b64decode",
    ],
}


# ============================================================
# 默认CWE验证计划
# ============================================================

DEFAULT_CWE_PLANS: Dict[str, CWEValidationPlan] = {
    # 内存安全
    "CWE-119": CWEValidationPlan(
        cwe_id="CWE-119",
        cwe_name="Buffer Overflow",
        fast_reject_method=ValidationMethod.SIG_PATTERN_MATCH,
        primary_methods=[
            ValidationMethod.SIG_PATTERN_MATCH,
            ValidationMethod.SAST_CAPSTONE_DISASM,
        ],
        verdict_logic="primary_ALL_PASS",
    ),
    "CWE-120": CWEValidationPlan(
        cwe_id="CWE-120",
        cwe_name="Classic Buffer Overflow",
        fast_reject_method=ValidationMethod.SIG_PATTERN_MATCH,
        primary_methods=[
            ValidationMethod.SIG_PATTERN_MATCH,
            ValidationMethod.SAST_CAPSTONE_DISASM,
        ],
        verdict_logic="primary_ALL_PASS",
    ),
    "CWE-125": CWEValidationPlan(
        cwe_id="CWE-125",
        cwe_name="Out-of-bounds Read",
        fast_reject_method=ValidationMethod.SIG_PATTERN_MATCH,
        primary_methods=[
            ValidationMethod.SIG_PATTERN_MATCH,
            ValidationMethod.AST_SYMBOLIC_EXEC,
        ],
        verdict_logic="primary_ALL_PASS",
    ),
    "CWE-787": CWEValidationPlan(
        cwe_id="CWE-787",
        cwe_name="Out-of-bounds Write",
        fast_reject_method=ValidationMethod.SIG_PATTERN_MATCH,
        primary_methods=[
            ValidationMethod.SIG_PATTERN_MATCH,
            ValidationMethod.SAST_CAPSTONE_DISASM,
        ],
        verdict_logic="primary_ALL_PASS",
    ),
    # 注入
    "CWE-78": CWEValidationPlan(
        cwe_id="CWE-78",
        cwe_name="OS Command Injection",
        fast_reject_method=ValidationMethod.SIG_YARA_RULE,
        primary_methods=[
            ValidationMethod.SIG_PATTERN_MATCH,
            ValidationMethod.AST_DATA_FLOW,
        ],
        secondary_methods=[ValidationMethod.SANDBOX_TRIGGER],
        verdict_logic="primary_ALL_PASS",
    ),
    "CWE-89": CWEValidationPlan(
        cwe_id="CWE-89",
        cwe_name="SQL Injection",
        fast_reject_method=ValidationMethod.SIG_YARA_RULE,
        primary_methods=[
            ValidationMethod.SIG_PATTERN_MATCH,
            ValidationMethod.AST_DATA_FLOW,
        ],
        secondary_methods=[ValidationMethod.SAST_SEMGREP_RULE],
        verdict_logic="primary_ALL_PASS",
    ),
    "CWE-79": CWEValidationPlan(
        cwe_id="CWE-79",
        cwe_name="Cross-site Scripting",
        fast_reject_method=ValidationMethod.SIG_PATTERN_MATCH,
        primary_methods=[
            ValidationMethod.SIG_PATTERN_MATCH,
            ValidationMethod.AST_DATA_FLOW,
        ],
        verdict_logic="primary_ALL_PASS",
    ),
    # 加密/随机
    "CWE-327": CWEValidationPlan(
        cwe_id="CWE-327",
        cwe_name="Broken Crypto Algorithm",
        fast_reject_method=ValidationMethod.SIG_PATTERN_MATCH,
        primary_methods=[
            ValidationMethod.SIG_PATTERN_MATCH,
        ],
        verdict_logic="primary_ANY_PASS",
    ),
    "CWE-338": CWEValidationPlan(
        cwe_id="CWE-338",
        cwe_name="Weak PRNG",
        fast_reject_method=ValidationMethod.SIG_PATTERN_MATCH,
        primary_methods=[
            ValidationMethod.SIG_PATTERN_MATCH,
            ValidationMethod.SAST_CAPSTONE_DISASM,
        ],
        verdict_logic="primary_ANY_PASS",
    ),
    # 认证/凭证
    "CWE-798": CWEValidationPlan(
        cwe_id="CWE-798",
        cwe_name="Hardcoded Credentials",
        fast_reject_method=ValidationMethod.SIG_PATTERN_MATCH,
        primary_methods=[
            ValidationMethod.SIG_PATTERN_MATCH,
        ],
        verdict_logic="primary_ANY_PASS",
    ),
    "CWE-259": CWEValidationPlan(
        cwe_id="CWE-259",
        cwe_name="Hardcoded Password",
        fast_reject_method=ValidationMethod.SIG_PATTERN_MATCH,
        primary_methods=[
            ValidationMethod.SIG_PATTERN_MATCH,
        ],
        verdict_logic="primary_ANY_PASS",
    ),
    # 路径穿越
    "CWE-22": CWEValidationPlan(
        cwe_id="CWE-22",
        cwe_name="Path Traversal",
        fast_reject_method=ValidationMethod.SIG_PATTERN_MATCH,
        primary_methods=[
            ValidationMethod.SIG_PATTERN_MATCH,
            ValidationMethod.AST_DATA_FLOW,
        ],
        verdict_logic="primary_ALL_PASS",
    ),
    # 竞态
    "CWE-362": CWEValidationPlan(
        cwe_id="CWE-362",
        cwe_name="Race Condition",
        fast_reject_method=ValidationMethod.AST_CONTROL_FLOW,
        primary_methods=[
            ValidationMethod.AST_CONTROL_FLOW,
            ValidationMethod.SANDBOX_TRIGGER,
        ],
        secondary_methods=[ValidationMethod.AST_SYMBOLIC_EXEC],
        verdict_logic="primary_ALL_PASS",
    ),
    # 恶意代码
    "CWE-506": CWEValidationPlan(
        cwe_id="CWE-506",
        cwe_name="Embedded Malicious Code",
        fast_reject_method=ValidationMethod.SIG_YARA_RULE,
        primary_methods=[
            ValidationMethod.SIG_PATTERN_MATCH,
            ValidationMethod.SANDBOX_BEHAVIOR,
        ],
        verdict_logic="primary_ANY_PASS",
    ),
}

# 未知CWE的默认计划
_FALLBACK_PLAN = CWEValidationPlan(
    cwe_id="UNKNOWN",
    cwe_name="Unknown CWE",
    fast_reject_method=ValidationMethod.SIG_PATTERN_MATCH,
    primary_methods=[
        ValidationMethod.SIG_PATTERN_MATCH,
        ValidationMethod.CROSS_TOOL_CONFIRM,
    ],
    verdict_logic="primary_ANY_PASS",
)


# ============================================================
# 核心: DeterministicValidator
# ============================================================


class DeterministicValidator:
    """
    确定性验证层

    在AI输出前用非LLM方法验证每个finding,
    拦截幻觉并降低FPR。
    """

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        time_budget_ms: float = 5000.0,
        cross_tool_threshold: int = 2,
    ):
        self.config = config or {}
        self.time_budget_ms = time_budget_ms
        self.cross_tool_threshold = cross_tool_threshold
        self._artifact_cache: Dict[str, Any] = {}

    def validate_finding(
        self,
        finding: Dict[str, Any],
        binary_path: Optional[str] = None,
        code_snippet: Optional[str] = None,
    ) -> FindingValidationReport:
        """
        验证单个finding

        Args:
            finding: {cwe_id, severity, evidence, tool_name, file_path, ...}
            binary_path: 可选的二进制路径(用于反汇编验证)
            code_snippet: 可选的代码片段(用于AST验证)

        Returns:
            FindingValidationReport
        """
        start_time = time.monotonic()
        finding_id = finding.get("id", f"F-{uuid.uuid4().hex[:8]}")
        cwe_id = finding.get("cwe_id", "UNKNOWN")
        severity = finding.get("severity", "MEDIUM")

        plan = self.get_validation_plan(cwe_id)
        results: List[ValidationResult] = []
        budget_remaining = self.time_budget_ms

        # 1. Fast-reject
        if plan.fast_reject_method and budget_remaining > 0:
            result = self._execute_validation(
                plan.fast_reject_method, finding, binary_path, code_snippet
            )
            result.finding_id = finding_id
            results.append(result)
            budget_remaining -= result.execution_time_ms

            if result.verdict == ValidationVerdict.FALSE_POSITIVE:
                elapsed = (time.monotonic() - start_time) * 1000
                return FindingValidationReport(
                    finding_id=finding_id,
                    original_severity=severity,
                    original_cwe=cwe_id,
                    validation_results=results,
                    final_verdict=ValidationVerdict.FALSE_POSITIVE,
                    adjusted_confidence=1.0 - result.confidence,
                    recommended_action=RecommendedAction.REMOVE,
                    total_validation_time_ms=elapsed,
                )

        # 2. Primary methods
        for method in plan.primary_methods:
            if budget_remaining <= 0:
                break
            if method == plan.fast_reject_method:
                continue  # 已经执行过
            result = self._execute_validation(method, finding, binary_path, code_snippet)
            result.finding_id = finding_id
            results.append(result)
            budget_remaining -= result.execution_time_ms

        # 3. Compute verdict from primary
        primary_results = [
            r
            for r in results
            if r.method in plan.primary_methods or r.method == plan.fast_reject_method
        ]
        verdict, confidence = self._compute_verdict(primary_results, plan)

        # 4. If inconclusive and budget remains, try secondary
        if verdict == ValidationVerdict.INCONCLUSIVE and budget_remaining > 0:
            for method in plan.secondary_methods:
                if budget_remaining <= 0:
                    break
                result = self._execute_validation(method, finding, binary_path, code_snippet)
                result.finding_id = finding_id
                results.append(result)
                budget_remaining -= result.execution_time_ms

            all_results = results
            verdict, confidence = self._compute_verdict(all_results, plan)

        # 5. Determine action
        action = self._determine_action(verdict, confidence, severity)

        elapsed = (time.monotonic() - start_time) * 1000
        return FindingValidationReport(
            finding_id=finding_id,
            original_severity=severity,
            original_cwe=cwe_id,
            validation_results=results,
            final_verdict=verdict,
            adjusted_confidence=confidence,
            recommended_action=action,
            total_validation_time_ms=elapsed,
        )

    def validate_batch(
        self,
        findings: List[Dict[str, Any]],
        binary_path: Optional[str] = None,
        code_snippet: Optional[str] = None,
    ) -> List[FindingValidationReport]:
        """批量验证"""
        reports = []
        for finding in findings:
            report = self.validate_finding(finding, binary_path, code_snippet)
            reports.append(report)
        return reports

    def get_validation_plan(self, cwe_id: str) -> CWEValidationPlan:
        """获取CWE验证计划"""
        plan = DEFAULT_CWE_PLANS.get(cwe_id)
        if plan:
            return plan

        # CWE族匹配: CWE-119家族
        cwe_families = {
            "CWE-119": ["CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-787", "CWE-788"],
            "CWE-74": ["CWE-78", "CWE-79", "CWE-89", "CWE-94"],
            "CWE-693": ["CWE-327", "CWE-338", "CWE-798"],
        }
        for family_root, members in cwe_families.items():
            if cwe_id in members:
                parent_plan = DEFAULT_CWE_PLANS.get(family_root)
                if parent_plan:
                    return CWEValidationPlan(
                        cwe_id=cwe_id,
                        cwe_name=f"Family of {family_root}",
                        fast_reject_method=parent_plan.fast_reject_method,
                        primary_methods=parent_plan.primary_methods,
                        secondary_methods=parent_plan.secondary_methods,
                        verdict_logic=parent_plan.verdict_logic,
                    )

        return CWEValidationPlan(
            cwe_id=cwe_id,
            cwe_name="Unknown",
            fast_reject_method=_FALLBACK_PLAN.fast_reject_method,
            primary_methods=list(_FALLBACK_PLAN.primary_methods),
            secondary_methods=list(_FALLBACK_PLAN.secondary_methods),
            verdict_logic=_FALLBACK_PLAN.verdict_logic,
        )

    # ============================================================
    # 验证方法实现
    # ============================================================

    def _execute_validation(
        self,
        method: ValidationMethod,
        finding: Dict[str, Any],
        binary_path: Optional[str],
        code_snippet: Optional[str],
    ) -> ValidationResult:
        """执行单个验证方法"""
        start = time.monotonic()
        try:
            if method == ValidationMethod.AST_SYNTAX_CHECK:
                result = self._validate_ast_syntax(finding, code_snippet)
            elif method == ValidationMethod.AST_DATA_FLOW:
                result = self._validate_data_flow(finding, code_snippet)
            elif method == ValidationMethod.AST_CONTROL_FLOW:
                result = self._validate_control_flow(finding, code_snippet)
            elif method == ValidationMethod.SIG_PATTERN_MATCH:
                result = self._validate_pattern_match(finding, code_snippet)
            elif method == ValidationMethod.SIG_YARA_RULE:
                result = self._validate_yara_signature(finding, binary_path, code_snippet)
            elif method == ValidationMethod.SAST_CAPSTONE_DISASM:
                result = self._validate_capstone_disasm(finding, binary_path)
            elif method == ValidationMethod.CROSS_TOOL_CONFIRM:
                result = self._validate_cross_tool(finding)
            elif method in (
                ValidationMethod.SANDBOX_TRIGGER,
                ValidationMethod.SANDBOX_BEHAVIOR,
            ):
                result = self._validate_sandbox(finding, binary_path)
            elif method == ValidationMethod.AST_SYMBOLIC_EXEC:
                result = self._validate_symbolic_exec(finding, binary_path)
            elif method == ValidationMethod.SAST_SEMGREP_RULE:
                result = self._validate_semgrep(finding, code_snippet)
            else:
                result = ValidationResult(
                    method=method,
                    verdict=ValidationVerdict.SKIPPED,
                    confidence=0.0,
                    error=f"Unknown method: {method.value}",
                )
        except Exception as e:
            elapsed = (time.monotonic() - start) * 1000
            result = ValidationResult(
                method=method,
                verdict=ValidationVerdict.SKIPPED,
                confidence=0.0,
                error=str(e),
                execution_time_ms=elapsed,
            )
            logger.warning("Validation method %s failed: %s", method.value, e)

        result.execution_time_ms = (time.monotonic() - start) * 1000
        result.method = method
        return result

    def _validate_ast_syntax(
        self,
        finding: Dict[str, Any],
        code_snippet: Optional[str],
    ) -> ValidationResult:
        """AST语法验证: 检查代码片段是否可解析"""
        evidence_code = (
            code_snippet
            or finding.get("evidence", {}).get("code", "")
            or finding.get("poc_code", "")
        )
        if not evidence_code:
            return ValidationResult(
                verdict=ValidationVerdict.SKIPPED,
                evidence={"reason": "no_code_evidence"},
            )

        try:
            ast.parse(evidence_code)
            return ValidationResult(
                verdict=ValidationVerdict.LIKELY_TRUE,
                confidence=0.6,
                evidence={"parseable": True, "code_length": len(evidence_code)},
            )
        except SyntaxError as e:
            return ValidationResult(
                verdict=ValidationVerdict.LIKELY_FALSE,
                confidence=0.7,
                evidence={"parseable": False, "syntax_error": str(e)},
            )

    def _validate_pattern_match(
        self,
        finding: Dict[str, Any],
        code_snippet: Optional[str],
    ) -> ValidationResult:
        """签名/模式匹配验证"""
        cwe_id = finding.get("cwe_id", "")
        patterns = CWE_PATTERNS.get(cwe_id, [])

        if not patterns:
            return ValidationResult(
                verdict=ValidationVerdict.SKIPPED,
                evidence={"reason": f"no_patterns_for_{cwe_id}"},
            )

        # 搜索代码证据
        search_text = (
            code_snippet
            or finding.get("evidence", {}).get("code", "")
            or finding.get("description", "")
            or ""
        )
        if not search_text:
            return ValidationResult(
                verdict=ValidationVerdict.INCONCLUSIVE,
                confidence=0.3,
                evidence={"reason": "no_text_to_search"},
            )

        matches = []
        for pattern in patterns:
            found = re.findall(pattern, search_text, re.IGNORECASE)
            if found:
                matches.extend(found[:3])  # 最多3个匹配

        if matches:
            return ValidationResult(
                verdict=ValidationVerdict.CONFIRMED,
                confidence=0.85,
                evidence={
                    "matches": matches,
                    "pattern_count": len(patterns),
                    "match_count": len(matches),
                },
            )

        return ValidationResult(
            verdict=ValidationVerdict.LIKELY_FALSE,
            confidence=0.6,
            evidence={
                "patterns_checked": len(patterns),
                "matches_found": 0,
            },
        )

    def _validate_data_flow(
        self,
        finding: Dict[str, Any],
        code_snippet: Optional[str],
    ) -> ValidationResult:
        """数据流分析: 检查用户输入→危险函数的污点链"""
        code = code_snippet or finding.get("evidence", {}).get("code", "")
        if not code:
            return ValidationResult(
                verdict=ValidationVerdict.SKIPPED,
                evidence={"reason": "no_code_for_dataflow"},
            )

        # 简化的污点分析: 检查输入源和危险汇
        sources = [
            r"request\.",
            r"input\(",
            r"sys\.argv",
            r"os\.environ",
            r"getattr\(.*request",
            r"params\[",
        ]
        sinks = [
            r"exec\(",
            r"eval\(",
            r"system\(",
            r"subprocess\.",
            r"cursor\.execute\(",
            r"os\.popen\(",
        ]

        has_source = any(re.search(p, code, re.IGNORECASE) for p in sources)
        has_sink = any(re.search(p, code, re.IGNORECASE) for p in sinks)

        if has_source and has_sink:
            return ValidationResult(
                verdict=ValidationVerdict.LIKELY_TRUE,
                confidence=0.75,
                evidence={
                    "has_source": True,
                    "has_sink": True,
                    "taint_chain": "source_to_sink_detected",
                },
            )
        if has_sink:
            return ValidationResult(
                verdict=ValidationVerdict.INCONCLUSIVE,
                confidence=0.4,
                evidence={
                    "has_source": False,
                    "has_sink": True,
                    "note": "sink_without_tainted_source",
                },
            )

        return ValidationResult(
            verdict=ValidationVerdict.LIKELY_FALSE,
            confidence=0.5,
            evidence={"has_source": has_source, "has_sink": has_sink},
        )

    def _validate_control_flow(
        self,
        finding: Dict[str, Any],
        code_snippet: Optional[str],
    ) -> ValidationResult:
        """控制流分析"""
        code = code_snippet or finding.get("evidence", {}).get("code", "")
        if not code:
            return ValidationResult(
                verdict=ValidationVerdict.SKIPPED,
                evidence={"reason": "no_code_for_controlflow"},
            )

        try:
            tree = ast.parse(code)
            # 检查是否有共享资源访问(竞态条件相关)
            has_lock = bool(re.search(r"(?:Lock|Mutex|Semaphore|RLock)\s*\(", code))
            has_threading = bool(re.search(r"(?:Thread|Process)\s*\(", code))

            branches = sum(
                1 for node in ast.walk(tree) if isinstance(node, (ast.If, ast.For, ast.While))
            )

            if has_threading and not has_lock:
                return ValidationResult(
                    verdict=ValidationVerdict.LIKELY_TRUE,
                    confidence=0.7,
                    evidence={
                        "has_threading": True,
                        "has_lock": False,
                        "branches": branches,
                    },
                )
            if has_threading and has_lock:
                return ValidationResult(
                    verdict=ValidationVerdict.INCONCLUSIVE,
                    confidence=0.5,
                    evidence={
                        "has_threading": True,
                        "has_lock": True,
                        "note": "lock_present_but_may_be_insufficient",
                    },
                )
        except SyntaxError:
            pass

        return ValidationResult(
            verdict=ValidationVerdict.INCONCLUSIVE,
            confidence=0.3,
            evidence={"reason": "insufficient_control_flow_info"},
        )

    def _validate_yara_signature(
        self,
        finding: Dict[str, Any],
        binary_path: Optional[str],
        code_snippet: Optional[str],
    ) -> ValidationResult:
        """YARA签名匹配"""
        if not _HAS_YARA:
            return ValidationResult(
                verdict=ValidationVerdict.SKIPPED,
                confidence=0.0,
                evidence={"reason": "yara_not_available"},
            )

        # YARA需要文件或数据
        if not binary_path and not code_snippet:
            return ValidationResult(
                verdict=ValidationVerdict.SKIPPED,
                evidence={"reason": "no_data_for_yara"},
            )

        # 简化: 标记为可用但跳过实际规则编译
        return ValidationResult(
            verdict=ValidationVerdict.INCONCLUSIVE,
            confidence=0.5,
            evidence={"yara_available": True, "rules_loaded": 0},
        )

    def _validate_capstone_disasm(
        self,
        finding: Dict[str, Any],
        binary_path: Optional[str],
    ) -> ValidationResult:
        """Capstone反汇编验证"""
        if not _HAS_CAPSTONE:
            return ValidationResult(
                verdict=ValidationVerdict.SKIPPED,
                confidence=0.0,
                evidence={"reason": "capstone_not_available"},
            )
        if not binary_path:
            return ValidationResult(
                verdict=ValidationVerdict.SKIPPED,
                evidence={"reason": "no_binary_path"},
            )

        return ValidationResult(
            verdict=ValidationVerdict.INCONCLUSIVE,
            confidence=0.5,
            evidence={
                "capstone_available": True,
                "binary_path": binary_path,
            },
        )

    def _validate_cross_tool(
        self,
        finding: Dict[str, Any],
    ) -> ValidationResult:
        """交叉工具确认: >=2个工具报告相同问题"""
        tool_name = finding.get("tool_name", "")
        cwe_id = finding.get("cwe_id", "")
        confirming_tools = finding.get("confirming_tools", [])

        if not confirming_tools:
            # 尝试从artifact cache检查
            cache_key = f"{cwe_id}:{finding.get('file_path', '')}"
            cached = self._artifact_cache.get(cache_key, [])
            if cached:
                confirming_tools = cached

        if len(confirming_tools) >= self.cross_tool_threshold:
            return ValidationResult(
                verdict=ValidationVerdict.CONFIRMED,
                confidence=0.90,
                evidence={
                    "confirming_tools": confirming_tools,
                    "threshold": self.cross_tool_threshold,
                },
            )
        if len(confirming_tools) == 1:
            return ValidationResult(
                verdict=ValidationVerdict.LIKELY_TRUE,
                confidence=0.65,
                evidence={
                    "confirming_tools": confirming_tools,
                    "threshold": self.cross_tool_threshold,
                    "note": "below_threshold",
                },
            )

        return ValidationResult(
            verdict=ValidationVerdict.INCONCLUSIVE,
            confidence=0.3,
            evidence={"confirming_tools": [], "tool_name": tool_name},
        )

    def _validate_sandbox(
        self,
        finding: Dict[str, Any],
        binary_path: Optional[str],
    ) -> ValidationResult:
        """沙箱验证(需要SandboxExecutor集成)"""
        return ValidationResult(
            verdict=ValidationVerdict.SKIPPED,
            confidence=0.0,
            evidence={"reason": "sandbox_not_configured"},
        )

    def _validate_symbolic_exec(
        self,
        finding: Dict[str, Any],
        binary_path: Optional[str],
    ) -> ValidationResult:
        """符号执行验证(需要angr集成)"""
        return ValidationResult(
            verdict=ValidationVerdict.SKIPPED,
            confidence=0.0,
            evidence={"reason": "symbolic_exec_not_configured"},
        )

    def _validate_semgrep(
        self,
        finding: Dict[str, Any],
        code_snippet: Optional[str],
    ) -> ValidationResult:
        """Semgrep规则验证 — 调用本机真实 semgrep (hermetic baseline rules).

        历史实现恒 SKIPPED (semgrep_not_configured), 即使 host 已装 semgrep。
        现在: 对 code_snippet 写临时文件跑 scan; 无 binary / 无 snippet → 诚实 SKIPPED。
        """
        if not code_snippet or not str(code_snippet).strip():
            return ValidationResult(
                verdict=ValidationVerdict.SKIPPED,
                confidence=0.0,
                evidence={"reason": "semgrep_no_code_snippet"},
            )
        try:
            import shutil
            import tempfile
            from pathlib import Path as _Path

            if not shutil.which("semgrep"):
                return ValidationResult(
                    verdict=ValidationVerdict.SKIPPED,
                    confidence=0.0,
                    evidence={"reason": "semgrep_not_installed"},
                )
            from src.analyzers_unified.ai.agentic_workflow.tools_external_engines import (
                run_semgrep_on_path,
            )
        except Exception as e:
            return ValidationResult(
                verdict=ValidationVerdict.SKIPPED,
                confidence=0.0,
                evidence={"reason": f"semgrep_import_failed:{e}"},
            )

        # Infer language from finding metadata for file suffix (semgrep needs extension)
        lang = str(finding.get("language") or finding.get("lang") or "python").lower()
        suffix = {
            "python": ".py",
            "java": ".java",
            "javascript": ".js",
            "typescript": ".ts",
            "go": ".go",
        }.get(lang, ".py")

        try:
            with tempfile.TemporaryDirectory(prefix="sentinel_semgrep_val_") as tmp:
                src = _Path(tmp) / f"snippet{suffix}"
                src.write_text(str(code_snippet), encoding="utf-8")
                out = run_semgrep_on_path(str(src))
        except Exception as e:
            return ValidationResult(
                verdict=ValidationVerdict.SKIPPED,
                confidence=0.0,
                evidence={"reason": f"semgrep_exec_failed:{e}"},
            )

        if out.get("backend_status") != "real":
            return ValidationResult(
                verdict=ValidationVerdict.SKIPPED,
                confidence=0.0,
                evidence={
                    "reason": out.get("error") or "semgrep_unavailable",
                    "backend_status": out.get("backend_status"),
                },
            )

        hits = out.get("findings") or []
        if hits:
            return ValidationResult(
                verdict=ValidationVerdict.CONFIRMED,
                confidence=0.85,
                evidence={
                    "reason": "semgrep_rule_matched",
                    "match_count": len(hits),
                    "rules": [h.get("rule_id") for h in hits[:5]],
                    "backend_status": "real",
                },
            )
        return ValidationResult(
            verdict=ValidationVerdict.INCONCLUSIVE,
            confidence=0.4,
            evidence={
                "reason": "semgrep_no_match",
                "backend_status": "real",
                "findings_count": 0,
            },
        )

    # ============================================================
    # 裁定计算
    # ============================================================

    def _compute_verdict(
        self,
        results: List[ValidationResult],
        plan: CWEValidationPlan,
    ) -> Tuple[ValidationVerdict, float]:
        """根据验证结果计算最终裁定"""
        if not results:
            return ValidationVerdict.INCONCLUSIVE, 0.5

        # 过滤掉SKIPPED的结果
        active_results = [r for r in results if r.verdict != ValidationVerdict.SKIPPED]
        if not active_results:
            return ValidationVerdict.INCONCLUSIVE, 0.5

        # 检查是否有确定性FALSE_POSITIVE
        fp_results = [r for r in active_results if r.verdict == ValidationVerdict.FALSE_POSITIVE]
        if fp_results:
            max_conf = max(r.confidence for r in fp_results)
            return ValidationVerdict.FALSE_POSITIVE, max_conf

        # 确认性结果
        confirmed = [
            r
            for r in active_results
            if r.verdict
            in (
                ValidationVerdict.CONFIRMED,
                ValidationVerdict.LIKELY_TRUE,
            )
        ]
        rejected = [
            r
            for r in active_results
            if r.verdict
            in (
                ValidationVerdict.FALSE_POSITIVE,
                ValidationVerdict.LIKELY_FALSE,
            )
        ]
        inconclusive = [r for r in active_results if r.verdict == ValidationVerdict.INCONCLUSIVE]

        if plan.verdict_logic == "primary_ALL_PASS":
            # 所有主要方法都通过才确认
            if len(confirmed) == len(active_results):
                avg_conf = sum(r.confidence for r in confirmed) / len(confirmed)
                return ValidationVerdict.CONFIRMED, avg_conf
            if rejected:
                avg_conf = sum(r.confidence for r in rejected) / len(rejected)
                return ValidationVerdict.LIKELY_FALSE, avg_conf
            if confirmed:
                return ValidationVerdict.LIKELY_TRUE, min(r.confidence for r in confirmed)
        else:  # primary_ANY_PASS
            if confirmed:
                max_conf = max(r.confidence for r in confirmed)
                if max_conf >= 0.8:
                    return ValidationVerdict.CONFIRMED, max_conf
                return ValidationVerdict.LIKELY_TRUE, max_conf
            if rejected and not inconclusive:
                avg_conf = sum(r.confidence for r in rejected) / len(rejected)
                return ValidationVerdict.LIKELY_FALSE, avg_conf

        # 默认
        avg_conf = sum(r.confidence for r in active_results) / len(active_results)
        return ValidationVerdict.INCONCLUSIVE, avg_conf

    def _determine_action(
        self,
        verdict: ValidationVerdict,
        confidence: float,
        severity: str,
    ) -> RecommendedAction:
        """确定推荐动作"""
        if verdict == ValidationVerdict.CONFIRMED:
            return RecommendedAction.KEEP
        if verdict == ValidationVerdict.FALSE_POSITIVE:
            return RecommendedAction.REMOVE
        if verdict == ValidationVerdict.LIKELY_TRUE:
            return RecommendedAction.KEEP
        if verdict == ValidationVerdict.LIKELY_FALSE:
            if severity in ("CRITICAL", "HIGH"):
                return RecommendedAction.NEEDS_REVIEW
            return RecommendedAction.DOWNGRADE
        return RecommendedAction.NEEDS_REVIEW

    def register_artifact(self, key: str, tool_names: List[str]) -> None:
        """注册交叉工具确认数据"""
        existing = self._artifact_cache.get(key, [])
        existing.extend(t for t in tool_names if t not in existing)
        self._artifact_cache[key] = existing

    def get_stats(self) -> Dict[str, Any]:
        """获取验证统计"""
        return {
            "plans_count": len(DEFAULT_CWE_PLANS),
            "supported_cwes": sorted(DEFAULT_CWE_PLANS.keys()),
            "has_yara": _HAS_YARA,
            "has_capstone": _HAS_CAPSTONE,
            "time_budget_ms": self.time_budget_ms,
            "cross_tool_threshold": self.cross_tool_threshold,
            "artifact_cache_size": len(self._artifact_cache),
        }
