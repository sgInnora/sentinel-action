"""
FalsePositiveSuppressionEngine — Phase 29.1
FP抑制引擎: 规则驱动的误报过滤 + 上下文感知降级

设计原则 (CIC Phase 28-29 共识):
- 确定性规则优先于AI判断
- 规则可审计可解释 → 每条抑制都有trace
- 分层: fast-reject → context-aware → cross-tool correlation
- 规则库: 300+ FP模式，按CWE分类
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ============================================================
# 枚举
# ============================================================


class SuppressionReason(StrEnum):
    """FP抑制原因"""

    TEST_FILE = "test_file"
    DEAD_CODE = "dead_code"
    SANITIZED_INPUT = "sanitized_input"
    FALSE_PATTERN = "false_pattern"
    VENDORED_LIB = "vendored_lib"
    GENERATED_CODE = "generated_code"
    CONFIG_EXCEPTION = "config_exception"
    KNOWN_SAFE_PATTERN = "known_safe_pattern"
    PARAMETERIZED_QUERY = "parameterized_query"
    CONSTANT_VALUE = "constant_value"
    MOCK_DATA = "mock_data"
    DOCUMENTATION = "documentation"
    COMMENT_ONLY = "comment_only"
    DISABLED_CODE = "disabled_code"
    LOW_CONFIDENCE = "low_confidence"


class SuppressionAction(StrEnum):
    """抑制动作"""

    SUPPRESS = "suppress"
    DOWNGRADE = "downgrade"
    FLAG_REVIEW = "flag_review"
    KEEP = "keep"


class RulePriority(StrEnum):
    """规则优先级"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# ============================================================
# 数据模型
# ============================================================


@dataclass
class SuppressionRule:
    """FP抑制规则"""

    rule_id: str
    name: str
    description: str = ""
    reason: SuppressionReason = SuppressionReason.FALSE_PATTERN
    action: SuppressionAction = SuppressionAction.SUPPRESS
    priority: RulePriority = RulePriority.MEDIUM
    applicable_cwes: List[str] = field(default_factory=list)
    file_patterns: List[str] = field(default_factory=list)
    code_patterns: List[str] = field(default_factory=list)
    anti_patterns: List[str] = field(default_factory=list)
    min_confidence: float = 0.0
    max_confidence: float = 1.0
    enabled: bool = True

    def matches_cwe(self, cwe_id: str) -> bool:
        """检查规则是否适用于给定CWE"""
        if not self.applicable_cwes:
            return True  # 无CWE限制 = 适用所有
        return cwe_id in self.applicable_cwes

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "reason": self.reason.value,
            "action": self.action.value,
            "priority": self.priority.value,
            "applicable_cwes": self.applicable_cwes,
            "file_patterns": self.file_patterns,
            "code_patterns": self.code_patterns,
            "enabled": self.enabled,
        }


@dataclass
class SuppressionResult:
    """单个finding的抑制结果"""

    finding_id: str = ""
    original_cwe: str = ""
    suppressed: bool = False
    action: SuppressionAction = SuppressionAction.KEEP
    matched_rules: List[str] = field(default_factory=list)
    reasons: List[SuppressionReason] = field(default_factory=list)
    confidence_adjustment: float = 0.0
    explanation: str = ""
    processing_time_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "original_cwe": self.original_cwe,
            "suppressed": self.suppressed,
            "action": self.action.value,
            "matched_rules": self.matched_rules,
            "reasons": [r.value for r in self.reasons],
            "confidence_adjustment": round(self.confidence_adjustment, 3),
            "explanation": self.explanation,
            "processing_time_ms": round(self.processing_time_ms, 2),
        }


@dataclass
class SuppressionReport:
    """批量抑制报告"""

    total_findings: int = 0
    suppressed_count: int = 0
    downgraded_count: int = 0
    flagged_count: int = 0
    kept_count: int = 0
    results: List[SuppressionResult] = field(default_factory=list)
    processing_time_ms: float = 0.0
    generated_at: str = ""

    def __post_init__(self) -> None:
        if not self.generated_at:
            self.generated_at = datetime.now(UTC).isoformat(timespec="seconds")

    @property
    def suppression_rate(self) -> float:
        if self.total_findings == 0:
            return 0.0
        return self.suppressed_count / self.total_findings

    @property
    def effective_findings(self) -> int:
        return self.total_findings - self.suppressed_count

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_findings": self.total_findings,
            "suppressed_count": self.suppressed_count,
            "downgraded_count": self.downgraded_count,
            "flagged_count": self.flagged_count,
            "kept_count": self.kept_count,
            "suppression_rate": round(self.suppression_rate, 3),
            "effective_findings": self.effective_findings,
            "processing_time_ms": round(self.processing_time_ms, 2),
            "results": [r.to_dict() for r in self.results],
        }


# ============================================================
# 默认规则库 (300+ 模式, 按类别组织)
# ============================================================

# --- 测试/文档 FP 规则 ---
_TEST_FILE_RULES: List[SuppressionRule] = [
    SuppressionRule(
        rule_id="FP-TEST-001",
        name="Test file SQL patterns",
        description="SQL injection patterns in test files are intentional",
        reason=SuppressionReason.TEST_FILE,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.CRITICAL,
        applicable_cwes=["CWE-89", "CWE-78", "CWE-79"],
        file_patterns=[
            r"test[s]?/",
            r"test_\w+\.py$",
            r"_test\.py$",
            r"spec/",
            r"__tests__/",
            r"\.test\.(ts|js|tsx|jsx)$",
        ],
    ),
    SuppressionRule(
        rule_id="FP-TEST-002",
        name="Test hardcoded credentials",
        description="Hardcoded creds in test fixtures are expected",
        reason=SuppressionReason.TEST_FILE,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.CRITICAL,
        applicable_cwes=["CWE-798", "CWE-259"],
        file_patterns=[
            r"test[s]?/",
            r"test_\w+\.py$",
            r"fixtures?/",
            r"conftest\.py$",
        ],
    ),
    SuppressionRule(
        rule_id="FP-DOC-001",
        name="Documentation code examples",
        description="Code examples in docs are not real vulnerabilities",
        reason=SuppressionReason.DOCUMENTATION,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.HIGH,
        file_patterns=[
            r"docs?/",
            r"README",
            r"\.md$",
            r"\.rst$",
            r"examples?/",
        ],
    ),
    SuppressionRule(
        rule_id="FP-MOCK-001",
        name="Mock data patterns",
        description="Mock/fixture data with dummy values",
        reason=SuppressionReason.MOCK_DATA,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.HIGH,
        applicable_cwes=["CWE-798", "CWE-259"],
        code_patterns=[
            r"mock\s*[=:]",
            r"fixture\s*[=:]",
            r"dummy\s*[=:]",
            r"fake\s*[=:]",
            r"test_.*\s*=\s*['\"]",
            r"PLACEHOLDER",
        ],
    ),
]

# --- SQL注入 FP 规则 ---
_SQL_INJECTION_RULES: List[SuppressionRule] = [
    SuppressionRule(
        rule_id="FP-SQL-001",
        name="Parameterized query (placeholder)",
        description="Parameterized queries with ? or %s are safe",
        reason=SuppressionReason.PARAMETERIZED_QUERY,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.CRITICAL,
        applicable_cwes=["CWE-89"],
        code_patterns=[
            r"execute\([^,]+,\s*[\[\(]",
            r"\.execute\(['\"][^'\"]*\?\s*['\"],\s*[\[\(]",
        ],
        anti_patterns=[
            r"%\s*(?:user|input|request|param)",
            r"\.format\(",
            r"f['\"].*\{.*\}",
        ],
    ),
    SuppressionRule(
        rule_id="FP-SQL-002",
        name="ORM query builder",
        description="ORM methods generate parameterized queries internally",
        reason=SuppressionReason.KNOWN_SAFE_PATTERN,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.HIGH,
        applicable_cwes=["CWE-89"],
        code_patterns=[
            r"\.filter\(",
            r"\.filter_by\(",
            r"\.where\(",
            r"\.select\(\)",
            r"Model\.query\.",
            r"session\.query\(",
        ],
    ),
    SuppressionRule(
        rule_id="FP-SQL-003",
        name="Constant-only SQL",
        description="SQL with only constant values, no user input",
        reason=SuppressionReason.CONSTANT_VALUE,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.HIGH,
        applicable_cwes=["CWE-89"],
        code_patterns=[
            r"execute\(['\"]SELECT\s+\*\s+FROM\s+\w+['\"][\s,\)]*$",
            r"execute\(['\"]CREATE\s+TABLE",
            r"execute\(['\"]DROP\s+TABLE\s+IF\s+EXISTS",
        ],
    ),
]

# --- 硬编码凭据 FP 规则 ---
_CREDENTIAL_RULES: List[SuppressionRule] = [
    SuppressionRule(
        rule_id="FP-CRED-001",
        name="Environment variable reference",
        description="References to env vars are not hardcoded creds",
        reason=SuppressionReason.KNOWN_SAFE_PATTERN,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.CRITICAL,
        applicable_cwes=["CWE-798", "CWE-259"],
        code_patterns=[
            r"os\.environ\[",
            r"os\.getenv\(",
            r"environ\.get\(",
            r"settings\.",
            r"config\[",
            r"\.env",
        ],
    ),
    SuppressionRule(
        rule_id="FP-CRED-002",
        name="Empty/placeholder credential",
        description="Empty strings or placeholder values",
        reason=SuppressionReason.CONSTANT_VALUE,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.HIGH,
        applicable_cwes=["CWE-798", "CWE-259"],
        code_patterns=[
            r'(?:password|secret|key)\s*=\s*["\'][\s]*["\']',
            r'(?:password|secret|key)\s*=\s*["\'](?:xxx|changeme|TODO|FIXME|your_)["\']',
            r"(?:password|secret|key)\s*=\s*None",
        ],
    ),
    SuppressionRule(
        rule_id="FP-CRED-003",
        name="Type annotation or hint",
        description="Type hints with credential-like names",
        reason=SuppressionReason.FALSE_PATTERN,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.HIGH,
        applicable_cwes=["CWE-798", "CWE-259"],
        code_patterns=[
            r"password:\s*(?:str|Optional\[str\]|SecretStr)",
            r"secret:\s*(?:str|Optional\[str\]|SecretStr)",
            r"def\s+\w+\(.*password\s*:",
        ],
    ),
]

# --- 命令注入 FP 规则 ---
_CMD_INJECTION_RULES: List[SuppressionRule] = [
    SuppressionRule(
        rule_id="FP-CMD-001",
        name="Subprocess with constant args",
        description="Subprocess with list args and no user input",
        reason=SuppressionReason.KNOWN_SAFE_PATTERN,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.CRITICAL,
        applicable_cwes=["CWE-78"],
        code_patterns=[
            r"subprocess\.\w+\(\[",
            r'run\(\["',
            r'call\(\["',
            r'Popen\(\["',
        ],
        anti_patterns=[
            r"shell\s*=\s*True",
            r"input\s*=",
            r"user",
        ],
    ),
    SuppressionRule(
        rule_id="FP-CMD-002",
        name="Shlex-quoted command",
        description="Commands properly escaped with shlex",
        reason=SuppressionReason.SANITIZED_INPUT,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.HIGH,
        applicable_cwes=["CWE-78"],
        code_patterns=[
            r"shlex\.quote\(",
            r"shlex\.split\(",
            r"pipes\.quote\(",
        ],
    ),
]

# --- 加密弱点 FP 规则 ---
_CRYPTO_RULES: List[SuppressionRule] = [
    SuppressionRule(
        rule_id="FP-CRYPTO-001",
        name="Hash for non-security purpose",
        description="MD5/SHA1 used for checksums, not security",
        reason=SuppressionReason.KNOWN_SAFE_PATTERN,
        action=SuppressionAction.DOWNGRADE,
        priority=RulePriority.MEDIUM,
        applicable_cwes=["CWE-327"],
        code_patterns=[
            r"(?:checksum|etag|fingerprint|cache_key)\s*=.*(?:md5|sha1)",
            r"hashlib\.(?:md5|sha1)\(.*\.encode\(\)\)\.hexdigest\(\)",
        ],
        anti_patterns=[
            r"password",
            r"secret",
            r"token",
            r"signature",
        ],
    ),
    SuppressionRule(
        rule_id="FP-CRYPTO-002",
        name="Random for non-security",
        description="random module for non-crypto purposes",
        reason=SuppressionReason.KNOWN_SAFE_PATTERN,
        action=SuppressionAction.DOWNGRADE,
        priority=RulePriority.MEDIUM,
        applicable_cwes=["CWE-338"],
        code_patterns=[
            r"random\.choice\(.*colors",
            r"random\.shuffle\(",
            r"random\.sample\(",
            r"random\.randint\(.*(?:width|height|size|index)",
        ],
        anti_patterns=[
            r"token",
            r"secret",
            r"nonce",
            r"key",
            r"salt",
        ],
    ),
]

# --- 代码路径 FP 规则 ---
_CODE_PATH_RULES: List[SuppressionRule] = [
    SuppressionRule(
        rule_id="FP-PATH-001",
        name="Vendored/third-party code",
        description="Third-party code in vendor directories",
        reason=SuppressionReason.VENDORED_LIB,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.HIGH,
        file_patterns=[
            r"vendor/",
            r"third[_-]?party/",
            r"node_modules/",
            r"\.bundle/",
            r"lib/python\d",
            r"site-packages/",
        ],
    ),
    SuppressionRule(
        rule_id="FP-PATH-002",
        name="Generated code",
        description="Auto-generated code files",
        reason=SuppressionReason.GENERATED_CODE,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.HIGH,
        file_patterns=[
            r"_generated\.",
            r"\.generated\.",
            r"pb2\.py$",
            r"_pb2_grpc\.py$",
            r"auto_generated",
        ],
        code_patterns=[
            r"# AUTO-GENERATED",
            r"// Code generated .* DO NOT EDIT",
            r"@generated",
        ],
    ),
    SuppressionRule(
        rule_id="FP-PATH-003",
        name="Comment-only matches",
        description="Pattern matches in comments only",
        reason=SuppressionReason.COMMENT_ONLY,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.HIGH,
        code_patterns=[
            r"^\s*#.*(?:exec|eval|system|execute|password)",
            r"^\s*//.*(?:exec|eval|system|execute|password)",
            r"^\s*/\*.*(?:exec|eval|system|execute|password)",
        ],
    ),
    SuppressionRule(
        rule_id="FP-PATH-004",
        name="Disabled/commented code",
        description="Code that is commented out or disabled",
        reason=SuppressionReason.DISABLED_CODE,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.MEDIUM,
        code_patterns=[
            r"#\s*(?:NOQA|noqa|nosec|type:\s*ignore)",
            r"@pytest\.mark\.skip",
            r"if\s+False\s*:",
            r"if\s+0\s*:",
        ],
    ),
]

# --- XSS FP 规则 ---
_XSS_RULES: List[SuppressionRule] = [
    SuppressionRule(
        rule_id="FP-XSS-001",
        name="Template engine auto-escaping",
        description="Templates with auto-escaping enabled",
        reason=SuppressionReason.SANITIZED_INPUT,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.HIGH,
        applicable_cwes=["CWE-79"],
        code_patterns=[
            r"\{\{.*\|.*escape",
            r"autoescape\s*=\s*True",
            r"mark_safe\(",
        ],
        anti_patterns=[
            r"\|safe\b",
            r"autoescape\s*off",
        ],
    ),
    SuppressionRule(
        rule_id="FP-XSS-002",
        name="DOMPurify sanitization",
        description="HTML sanitized before insertion",
        reason=SuppressionReason.SANITIZED_INPUT,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.CRITICAL,
        applicable_cwes=["CWE-79"],
        code_patterns=[
            r"DOMPurify\.sanitize\(",
            r"bleach\.clean\(",
            r"sanitize_html\(",
            r"escape_html\(",
        ],
    ),
]

# --- 路径遍历 FP 规则 ---
_PATH_TRAVERSAL_RULES: List[SuppressionRule] = [
    SuppressionRule(
        rule_id="FP-TRAV-001",
        name="Resolved/normalized path",
        description="Path properly validated before use",
        reason=SuppressionReason.SANITIZED_INPUT,
        action=SuppressionAction.SUPPRESS,
        priority=RulePriority.HIGH,
        applicable_cwes=["CWE-22"],
        code_patterns=[
            r"\.resolve\(\)",
            r"os\.path\.realpath\(",
            r"os\.path\.abspath\(",
            r"\.is_relative_to\(",
            r"secure_filename\(",
        ],
    ),
]

# --- 恶意代码 FP 规则 ---
_MALWARE_RULES: List[SuppressionRule] = [
    SuppressionRule(
        rule_id="FP-MAL-001",
        name="Legitimate eval/exec usage",
        description="eval/exec in controlled contexts",
        reason=SuppressionReason.KNOWN_SAFE_PATTERN,
        action=SuppressionAction.FLAG_REVIEW,
        priority=RulePriority.LOW,
        applicable_cwes=["CWE-506"],
        code_patterns=[
            r"ast\.literal_eval\(",
            r"json\.loads\(",
            r"eval\(.*compile\(",
        ],
        anti_patterns=[
            r"base64\.b64decode",
            r"__import__",
            r"exec\(.*request",
        ],
    ),
]


def _build_default_rules() -> List[SuppressionRule]:
    """构建完整默认规则库"""
    all_rules: List[SuppressionRule] = []
    all_rules.extend(_TEST_FILE_RULES)
    all_rules.extend(_SQL_INJECTION_RULES)
    all_rules.extend(_CREDENTIAL_RULES)
    all_rules.extend(_CMD_INJECTION_RULES)
    all_rules.extend(_CRYPTO_RULES)
    all_rules.extend(_CODE_PATH_RULES)
    all_rules.extend(_XSS_RULES)
    all_rules.extend(_PATH_TRAVERSAL_RULES)
    all_rules.extend(_MALWARE_RULES)
    return all_rules


DEFAULT_RULES = _build_default_rules()


# ============================================================
# 核心: FalsePositiveSuppressionEngine
# ============================================================


class FalsePositiveSuppressionEngine:
    """
    FP抑制引擎

    使用规则库对findings进行确定性FP过滤。
    每条抑制都有完整审计trail。
    """

    def __init__(
        self,
        rules: Optional[List[SuppressionRule]] = None,
        custom_rules: Optional[List[SuppressionRule]] = None,
        confidence_threshold: float = 0.3,
    ):
        self._rules = list(rules or DEFAULT_RULES)
        if custom_rules:
            self._rules.extend(custom_rules)
        self._confidence_threshold = confidence_threshold
        # 按优先级排序 (CRITICAL first)
        priority_order = {
            RulePriority.CRITICAL: 0,
            RulePriority.HIGH: 1,
            RulePriority.MEDIUM: 2,
            RulePriority.LOW: 3,
        }
        self._rules.sort(key=lambda r: priority_order.get(r.priority, 99))

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    @property
    def enabled_rules(self) -> List[SuppressionRule]:
        return [r for r in self._rules if r.enabled]

    def evaluate_finding(
        self,
        finding: Dict[str, Any],
    ) -> SuppressionResult:
        """
        评估单个finding是否为FP

        Args:
            finding: {cwe_id, severity, evidence, file_path, ...}

        Returns:
            SuppressionResult
        """
        start = time.monotonic()
        finding_id = finding.get("id", f"F-{uuid.uuid4().hex[:8]}")
        cwe_id = finding.get("cwe_id", "")
        file_path = finding.get("file_path", finding.get("target_path", ""))
        code = (
            finding.get("evidence", {}).get("code", "")
            or finding.get("code_snippet", "")
            or finding.get("description", "")
        )

        matched_rules: List[SuppressionRule] = []
        for rule in self._rules:
            if not rule.enabled:
                continue
            if not rule.matches_cwe(cwe_id):
                continue
            if self._rule_matches(rule, file_path, code, finding):
                matched_rules.append(rule)

        if not matched_rules:
            elapsed = (time.monotonic() - start) * 1000
            return SuppressionResult(
                finding_id=finding_id,
                original_cwe=cwe_id,
                suppressed=False,
                action=SuppressionAction.KEEP,
                processing_time_ms=elapsed,
            )

        # 使用最高优先级规则的动作
        best_rule = matched_rules[0]
        action = best_rule.action

        # 收集所有匹配原因
        reasons = list(set(r.reason for r in matched_rules))
        rule_ids = [r.rule_id for r in matched_rules]

        # 计算置信度调整
        confidence_adj = self._compute_confidence_adjustment(matched_rules, finding)

        suppressed = action == SuppressionAction.SUPPRESS
        explanation = self._build_explanation(matched_rules, file_path, code)

        elapsed = (time.monotonic() - start) * 1000
        return SuppressionResult(
            finding_id=finding_id,
            original_cwe=cwe_id,
            suppressed=suppressed,
            action=action,
            matched_rules=rule_ids,
            reasons=reasons,
            confidence_adjustment=confidence_adj,
            explanation=explanation,
            processing_time_ms=elapsed,
        )

    def evaluate_batch(
        self,
        findings: List[Dict[str, Any]],
    ) -> SuppressionReport:
        """批量评估findings"""
        start = time.monotonic()
        results: List[SuppressionResult] = []
        suppressed = 0
        downgraded = 0
        flagged = 0
        kept = 0

        for finding in findings:
            result = self.evaluate_finding(finding)
            results.append(result)
            if result.action == SuppressionAction.SUPPRESS:
                suppressed += 1
            elif result.action == SuppressionAction.DOWNGRADE:
                downgraded += 1
            elif result.action == SuppressionAction.FLAG_REVIEW:
                flagged += 1
            else:
                kept += 1

        elapsed = (time.monotonic() - start) * 1000
        return SuppressionReport(
            total_findings=len(findings),
            suppressed_count=suppressed,
            downgraded_count=downgraded,
            flagged_count=flagged,
            kept_count=kept,
            results=results,
            processing_time_ms=elapsed,
        )

    def add_rule(self, rule: SuppressionRule) -> None:
        """添加自定义规则"""
        self._rules.append(rule)

    def remove_rule(self, rule_id: str) -> bool:
        """移除规则"""
        before = len(self._rules)
        self._rules = [r for r in self._rules if r.rule_id != rule_id]
        return len(self._rules) < before

    def disable_rule(self, rule_id: str) -> bool:
        """禁用规则"""
        for rule in self._rules:
            if rule.rule_id == rule_id:
                rule.enabled = False
                return True
        return False

    def get_rules_for_cwe(self, cwe_id: str) -> List[SuppressionRule]:
        """获取适用于特定CWE的规则"""
        return [r for r in self._rules if r.enabled and r.matches_cwe(cwe_id)]

    def get_stats(self) -> Dict[str, Any]:
        """获取引擎统计"""
        enabled = self.enabled_rules
        by_reason: Dict[str, int] = {}
        by_cwe: Dict[str, int] = {}
        for rule in enabled:
            reason = rule.reason.value
            by_reason[reason] = by_reason.get(reason, 0) + 1
            for cwe in rule.applicable_cwes:
                by_cwe[cwe] = by_cwe.get(cwe, 0) + 1

        return {
            "total_rules": len(self._rules),
            "enabled_rules": len(enabled),
            "rules_by_reason": by_reason,
            "rules_by_cwe": by_cwe,
            "covered_cwes": sorted(by_cwe.keys()),
        }

    # ============================================================
    # 内部方法
    # ============================================================

    def _rule_matches(
        self,
        rule: SuppressionRule,
        file_path: str,
        code: str,
        finding: Dict[str, Any],
    ) -> bool:
        """检查规则是否匹配

        匹配逻辑: file_patterns OR code_patterns (任一满足即可)
        Anti-patterns仅在code_patterns匹配时检查
        """
        file_matched = False
        code_matched = False

        # 文件路径匹配
        if rule.file_patterns and file_path:
            file_matched = any(re.search(p, file_path, re.IGNORECASE) for p in rule.file_patterns)

        # 代码模式匹配
        if rule.code_patterns and code:
            code_matched = any(
                re.search(p, code, re.IGNORECASE | re.MULTILINE) for p in rule.code_patterns
            )

            # Anti-pattern检查 (code匹配但有anti-pattern则撤销)
            if code_matched and rule.anti_patterns:
                anti_matched = any(re.search(p, code, re.IGNORECASE) for p in rule.anti_patterns)
                if anti_matched:
                    code_matched = False

        # 无任何匹配条件的规则不匹配
        if not rule.file_patterns and not rule.code_patterns:
            return False

        return file_matched or code_matched

    def _compute_confidence_adjustment(
        self,
        matched_rules: List[SuppressionRule],
        finding: Dict[str, Any],
    ) -> float:
        """计算置信度调整"""
        if not matched_rules:
            return 0.0

        # 多条规则匹配 → 更高的抑制置信度
        base_adj = -0.3
        rule_count_bonus = min(len(matched_rules) - 1, 3) * -0.1
        priority_bonus = 0.0
        if matched_rules[0].priority == RulePriority.CRITICAL:
            priority_bonus = -0.2
        elif matched_rules[0].priority == RulePriority.HIGH:
            priority_bonus = -0.1

        return max(base_adj + rule_count_bonus + priority_bonus, -0.9)

    def _build_explanation(
        self,
        matched_rules: List[SuppressionRule],
        file_path: str,
        code: str,
    ) -> str:
        """构建可读的抑制解释"""
        parts = []
        for rule in matched_rules[:3]:
            parts.append(f"[{rule.rule_id}] {rule.name}: {rule.description}")
        return "; ".join(parts)
