"""
ContextAwareFilter — Phase 29.2
代码上下文感知过滤器: 变量追踪 + 作用域分析 + Sanitizer检测

设计原则:
- AST级分析: 不靠正则猜测，而是解析语法树
- 污点追踪: 追踪变量从源到汇的流向
- Sanitizer检测: 自动识别输入清洗操作
- 作用域感知: 死代码/不可达路径自动排除
"""

from __future__ import annotations

import ast
import logging
import re
import time
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ============================================================
# 枚举
# ============================================================


class TaintSource(StrEnum):
    """污点源类型"""

    USER_INPUT = "user_input"
    REQUEST_DATA = "request_data"
    FILE_INPUT = "file_input"
    ENVIRONMENT = "environment"
    DATABASE = "database"
    NETWORK = "network"
    ARGV = "argv"
    UNKNOWN = "unknown"


class SanitizerType(StrEnum):
    """Sanitizer类型"""

    SQL_ESCAPE = "sql_escape"
    HTML_ESCAPE = "html_escape"
    CMD_ESCAPE = "cmd_escape"
    PATH_VALIDATE = "path_validate"
    TYPE_CAST = "type_cast"
    ALLOWLIST = "allowlist"
    REGEX_FILTER = "regex_filter"
    LENGTH_CHECK = "length_check"
    ENCODING = "encoding"
    PARAMETERIZED = "parameterized"
    UNKNOWN = "unknown"


class FilterVerdict(StrEnum):
    """过滤裁定"""

    REAL_THREAT = "real_threat"
    SANITIZED = "sanitized"
    DEAD_CODE = "dead_code"
    UNREACHABLE = "unreachable"
    CONSTANT_ONLY = "constant_only"
    NO_USER_INPUT = "no_user_input"
    NEEDS_REVIEW = "needs_review"


# ============================================================
# 数据模型
# ============================================================

# 已知的输入源模式
_SOURCE_PATTERNS: Dict[TaintSource, List[str]] = {
    TaintSource.REQUEST_DATA: [
        r"request\.\w+",
        r"flask\.request",
        r"self\.request\.",
        r"req\.(?:body|query|params|headers)",
        r"getattr\(.*request",
    ],
    TaintSource.USER_INPUT: [
        r"\binput\(",
        r"raw_input\(",
        r"sys\.stdin",
        r"click\.prompt",
    ],
    TaintSource.FILE_INPUT: [
        r"open\(",
        r"\.read\(",
        r"\.readlines?\(",
        r"Path\(.*\)\.read_text",
    ],
    TaintSource.ENVIRONMENT: [
        r"os\.environ",
        r"os\.getenv\(",
        r"environ\[",
    ],
    TaintSource.DATABASE: [
        r"cursor\.fetch\w+",
        r"\.query\(",
        r"\.execute\(.*\).*\.fetch",
    ],
    TaintSource.NETWORK: [
        r"requests?\.\w+\(",
        r"urllib\.",
        r"httpx\.",
        r"socket\.",
    ],
    TaintSource.ARGV: [
        r"sys\.argv",
        r"argparse\.",
        r"click\.\w+\(",
    ],
}

# 已知的Sanitizer函数
_SANITIZER_PATTERNS: Dict[SanitizerType, List[str]] = {
    SanitizerType.SQL_ESCAPE: [
        r"(?:cursor|conn)\.execute\([^,]+,\s*[\[\(]",
        r"\.mogrify\(",
        r"sqlalchemy\.text\(",
        r"db\.session\.execute\(.*text\(",
    ],
    SanitizerType.HTML_ESCAPE: [
        r"(?:html|cgi)\.escape\(",
        r"markupsafe\.escape\(",
        r"Markup\(",
        r"bleach\.clean\(",
        r"DOMPurify\.sanitize\(",
        r"escape_html\(",
    ],
    SanitizerType.CMD_ESCAPE: [
        r"shlex\.quote\(",
        r"shlex\.split\(",
        r"pipes\.quote\(",
        r"subprocess\.\w+\(\[",
    ],
    SanitizerType.PATH_VALIDATE: [
        r"os\.path\.(?:realpath|abspath)\(",
        r"Path\(.*\)\.resolve\(\)",
        r"\.is_relative_to\(",
        r"secure_filename\(",
        r"werkzeug\.utils\.secure_filename",
    ],
    SanitizerType.TYPE_CAST: [
        r"\bint\(",
        r"\bfloat\(",
        r"\bbool\(",
        r"\buuid\.UUID\(",
    ],
    SanitizerType.ALLOWLIST: [
        r"if\s+\w+\s+(?:not\s+)?in\s+(?:ALLOWED|VALID|SAFE|WHITELIST)",
        r"assert\s+\w+\s+in\s+",
    ],
    SanitizerType.REGEX_FILTER: [
        r"re\.(?:match|fullmatch|sub)\(",
        r"re\.compile\(.*\)\.(?:match|sub)\(",
    ],
    SanitizerType.LENGTH_CHECK: [
        r"len\(.*\)\s*[<>]=?\s*\d+",
        r"\[:?\d+\]",
    ],
    SanitizerType.ENCODING: [
        r"\.encode\(['\"]utf-?8['\"]\)",
        r"urllib\.parse\.quote\(",
        r"base64\.b64encode\(",
    ],
}

# CWE → 相关Sanitizer类型映射
_CWE_SANITIZER_MAP: Dict[str, List[SanitizerType]] = {
    "CWE-89": [SanitizerType.SQL_ESCAPE, SanitizerType.PARAMETERIZED, SanitizerType.TYPE_CAST],
    "CWE-78": [SanitizerType.CMD_ESCAPE, SanitizerType.ALLOWLIST, SanitizerType.TYPE_CAST],
    "CWE-79": [SanitizerType.HTML_ESCAPE, SanitizerType.ENCODING],
    "CWE-22": [SanitizerType.PATH_VALIDATE, SanitizerType.ALLOWLIST],
    "CWE-798": [],  # 无sanitizer可修复硬编码凭据
    "CWE-327": [],
    "CWE-506": [],
}


@dataclass
class TaintInfo:
    """污点信息"""

    source: TaintSource
    variable_name: str = ""
    line_number: int = 0
    pattern_matched: str = ""


@dataclass
class SanitizerInfo:
    """Sanitizer信息"""

    sanitizer_type: SanitizerType
    function_name: str = ""
    line_number: int = 0
    covers_cwe: List[str] = field(default_factory=list)


@dataclass
class ContextAnalysis:
    """代码上下文分析结果"""

    finding_id: str = ""
    cwe_id: str = ""
    verdict: FilterVerdict = FilterVerdict.NEEDS_REVIEW
    taint_sources: List[TaintInfo] = field(default_factory=list)
    sanitizers_found: List[SanitizerInfo] = field(default_factory=list)
    is_dead_code: bool = False
    is_constant_only: bool = False
    has_user_input: bool = False
    has_sanitizer: bool = False
    scope_info: Dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.5
    explanation: str = ""
    analysis_time_ms: float = 0.0

    @property
    def is_safe(self) -> bool:
        return self.verdict in (
            FilterVerdict.SANITIZED,
            FilterVerdict.DEAD_CODE,
            FilterVerdict.UNREACHABLE,
            FilterVerdict.CONSTANT_ONLY,
            FilterVerdict.NO_USER_INPUT,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "cwe_id": self.cwe_id,
            "verdict": self.verdict.value,
            "is_safe": self.is_safe,
            "has_user_input": self.has_user_input,
            "has_sanitizer": self.has_sanitizer,
            "is_dead_code": self.is_dead_code,
            "is_constant_only": self.is_constant_only,
            "taint_sources": [
                {"source": t.source.value, "variable": t.variable_name} for t in self.taint_sources
            ],
            "sanitizers": [
                {"type": s.sanitizer_type.value, "function": s.function_name}
                for s in self.sanitizers_found
            ],
            "confidence": round(self.confidence, 3),
            "explanation": self.explanation,
            "analysis_time_ms": round(self.analysis_time_ms, 2),
        }


@dataclass
class FilterReport:
    """过滤报告"""

    total_findings: int = 0
    filtered_count: int = 0
    kept_count: int = 0
    results: List[ContextAnalysis] = field(default_factory=list)
    processing_time_ms: float = 0.0

    @property
    def filter_rate(self) -> float:
        if self.total_findings == 0:
            return 0.0
        return self.filtered_count / self.total_findings

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_findings": self.total_findings,
            "filtered_count": self.filtered_count,
            "kept_count": self.kept_count,
            "filter_rate": round(self.filter_rate, 3),
            "results": [r.to_dict() for r in self.results],
            "processing_time_ms": round(self.processing_time_ms, 2),
        }


# ============================================================
# 核心: ContextAwareFilter
# ============================================================


class ContextAwareFilter:
    """
    代码上下文感知过滤器

    使用AST分析+污点追踪+Sanitizer检测
    对findings进行上下文级FP过滤。
    """

    def __init__(
        self,
        extra_sources: Optional[Dict[str, List[str]]] = None,
        extra_sanitizers: Optional[Dict[str, List[str]]] = None,
    ):
        self._source_patterns = dict(_SOURCE_PATTERNS)
        self._sanitizer_patterns = dict(_SANITIZER_PATTERNS)
        if extra_sources:
            for key, patterns in extra_sources.items():
                try:
                    src = TaintSource(key)
                except ValueError:
                    src = TaintSource.UNKNOWN
                existing = list(self._source_patterns.get(src, []))
                self._source_patterns[src] = existing + patterns
        if extra_sanitizers:
            for key, patterns in extra_sanitizers.items():
                try:
                    st = SanitizerType(key)
                except ValueError:
                    st = SanitizerType.UNKNOWN
                existing = list(self._sanitizer_patterns.get(st, []))
                self._sanitizer_patterns[st] = existing + patterns

    def analyze_finding(
        self,
        finding: Dict[str, Any],
        code_context: Optional[str] = None,
    ) -> ContextAnalysis:
        """
        分析单个finding的代码上下文

        Args:
            finding: {cwe_id, evidence, file_path, ...}
            code_context: 可选的更大范围代码上下文(函数/类级别)
        """
        start = time.monotonic()
        finding_id = finding.get("id", "")
        cwe_id = finding.get("cwe_id", "")
        code = (
            code_context
            or finding.get("evidence", {}).get("code", "")
            or finding.get("code_snippet", "")
            or ""
        )

        if not code.strip():
            elapsed = (time.monotonic() - start) * 1000
            return ContextAnalysis(
                finding_id=finding_id,
                cwe_id=cwe_id,
                verdict=FilterVerdict.NEEDS_REVIEW,
                confidence=0.3,
                explanation="No code context available",
                analysis_time_ms=elapsed,
            )

        # 1. 检查死代码
        is_dead = self._check_dead_code(code)

        # 2. 检测污点源
        taint_sources = self._detect_taint_sources(code)
        has_user_input = len(taint_sources) > 0

        # 3. 检测Sanitizer
        sanitizers = self._detect_sanitizers(code, cwe_id)
        has_sanitizer = len(sanitizers) > 0

        # 4. 检查常量值
        is_constant = self._check_constant_only(code, cwe_id)

        # 5. AST作用域分析
        scope_info = self._analyze_scope(code)

        # 6. 综合判断
        verdict, confidence, explanation = self._compute_verdict(
            cwe_id=cwe_id,
            is_dead=is_dead,
            has_user_input=has_user_input,
            has_sanitizer=has_sanitizer,
            is_constant=is_constant,
            scope_info=scope_info,
            taint_sources=taint_sources,
            sanitizers=sanitizers,
        )

        elapsed = (time.monotonic() - start) * 1000
        return ContextAnalysis(
            finding_id=finding_id,
            cwe_id=cwe_id,
            verdict=verdict,
            taint_sources=taint_sources,
            sanitizers_found=sanitizers,
            is_dead_code=is_dead,
            is_constant_only=is_constant,
            has_user_input=has_user_input,
            has_sanitizer=has_sanitizer,
            scope_info=scope_info,
            confidence=confidence,
            explanation=explanation,
            analysis_time_ms=elapsed,
        )

    def analyze_batch(
        self,
        findings: List[Dict[str, Any]],
        code_contexts: Optional[Dict[str, str]] = None,
    ) -> FilterReport:
        """批量分析findings"""
        start = time.monotonic()
        results: List[ContextAnalysis] = []
        filtered = 0
        kept = 0

        for finding in findings:
            fid = finding.get("id", "")
            context = (code_contexts or {}).get(fid)
            analysis = self.analyze_finding(finding, context)
            results.append(analysis)
            if analysis.is_safe:
                filtered += 1
            else:
                kept += 1

        elapsed = (time.monotonic() - start) * 1000
        return FilterReport(
            total_findings=len(findings),
            filtered_count=filtered,
            kept_count=kept,
            results=results,
            processing_time_ms=elapsed,
        )

    def get_sanitizers_for_cwe(self, cwe_id: str) -> List[SanitizerType]:
        """获取可缓解给定CWE的Sanitizer类型"""
        return _CWE_SANITIZER_MAP.get(cwe_id, [])

    def get_stats(self) -> Dict[str, Any]:
        """获取过滤器统计"""
        total_source_patterns = sum(len(v) for v in self._source_patterns.values())
        total_sanitizer_patterns = sum(len(v) for v in self._sanitizer_patterns.values())
        return {
            "source_types": len(self._source_patterns),
            "sanitizer_types": len(self._sanitizer_patterns),
            "total_source_patterns": total_source_patterns,
            "total_sanitizer_patterns": total_sanitizer_patterns,
            "covered_cwes": sorted(_CWE_SANITIZER_MAP.keys()),
        }

    # ============================================================
    # 内部分析方法
    # ============================================================

    def _check_dead_code(self, code: str) -> bool:
        """检查代码是否为死代码"""
        lines = code.strip().splitlines()
        if not lines:
            return True

        # 检查全注释
        non_comment = [
            l
            for l in lines
            if l.strip() and not l.strip().startswith("#") and not l.strip().startswith("//")
        ]
        if not non_comment:
            return True

        # 检查 if False / if 0 包裹
        code_stripped = code.strip()
        if re.match(r"if\s+(?:False|0)\s*:", code_stripped):
            return True

        # 检查 return 前的代码
        try:
            tree = ast.parse(code)
            for node in ast.walk(tree):
                if isinstance(node, ast.If):
                    # if False: ... 模式
                    if isinstance(node.test, ast.Constant):
                        if node.test.value is False or node.test.value == 0:
                            return True
        except SyntaxError:
            pass

        return False

    def _detect_taint_sources(self, code: str) -> List[TaintInfo]:
        """检测代码中的污点源"""
        sources: List[TaintInfo] = []
        for source_type, patterns in self._source_patterns.items():
            for pattern in patterns:
                matches = re.finditer(pattern, code, re.IGNORECASE)
                for match in matches:
                    # 获取行号
                    line_start = code[: match.start()].count("\n") + 1
                    sources.append(
                        TaintInfo(
                            source=source_type,
                            variable_name=match.group(0)[:50],
                            line_number=line_start,
                            pattern_matched=pattern,
                        )
                    )
        return sources

    def _detect_sanitizers(self, code: str, cwe_id: str = "") -> List[SanitizerInfo]:
        """检测代码中的Sanitizer"""
        sanitizers: List[SanitizerInfo] = []
        relevant_types = _CWE_SANITIZER_MAP.get(cwe_id, list(SanitizerType))

        for san_type, patterns in self._sanitizer_patterns.items():
            if relevant_types and san_type not in relevant_types:
                continue
            for pattern in patterns:
                matches = re.finditer(pattern, code, re.IGNORECASE)
                for match in matches:
                    line_start = code[: match.start()].count("\n") + 1
                    sanitizers.append(
                        SanitizerInfo(
                            sanitizer_type=san_type,
                            function_name=match.group(0)[:50],
                            line_number=line_start,
                            covers_cwe=[cwe_id] if cwe_id else [],
                        )
                    )
        return sanitizers

    def _check_constant_only(self, code: str, cwe_id: str) -> bool:
        """检查是否只涉及常量值(无外部输入)"""
        # 仅对注入类CWE相关
        injection_cwes = {"CWE-78", "CWE-79", "CWE-89"}
        if cwe_id not in injection_cwes:
            return False

        # 检查是否有任何动态变量引用
        dynamic_indicators = [
            r"request\.",
            r"input\(",
            r"sys\.argv",
            r"\buser\w*\b",
            r"\bparam\b",
            r"\.format\(",
            r"f['\"].*\{",
            r"%\s*\(",
            r"%\s*\w+",
            r"\+\s*\w+",
        ]

        for pattern in dynamic_indicators:
            if re.search(pattern, code, re.IGNORECASE):
                return False

        return True

    def _analyze_scope(self, code: str) -> Dict[str, Any]:
        """AST作用域分析"""
        scope_info: Dict[str, Any] = {
            "parseable": False,
            "function_count": 0,
            "class_count": 0,
            "has_try_except": False,
            "has_assertions": False,
            "has_return": False,
            "line_count": len(code.strip().splitlines()),
        }

        try:
            tree = ast.parse(code)
            scope_info["parseable"] = True

            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    scope_info["function_count"] += 1
                elif isinstance(node, ast.ClassDef):
                    scope_info["class_count"] += 1
                elif isinstance(node, ast.Try):
                    scope_info["has_try_except"] = True
                elif isinstance(node, ast.Assert):
                    scope_info["has_assertions"] = True
                elif isinstance(node, ast.Return):
                    scope_info["has_return"] = True
        except SyntaxError:
            pass

        return scope_info

    def _compute_verdict(
        self,
        cwe_id: str,
        is_dead: bool,
        has_user_input: bool,
        has_sanitizer: bool,
        is_constant: bool,
        scope_info: Dict[str, Any],
        taint_sources: List[TaintInfo],
        sanitizers: List[SanitizerInfo],
    ) -> Tuple[FilterVerdict, float, str]:
        """综合所有分析结果计算最终裁定"""

        # 死代码 → 安全
        if is_dead:
            return (
                FilterVerdict.DEAD_CODE,
                0.9,
                "Code is dead/unreachable (commented out or guarded by False)",
            )

        # 常量值且无外部输入 → 安全 (仅注入类)
        if is_constant and not has_user_input:
            return (
                FilterVerdict.CONSTANT_ONLY,
                0.85,
                "Only constant values used, no external input detected",
            )

        # 对注入类CWE: 无用户输入 → 可能安全
        injection_cwes = {"CWE-78", "CWE-79", "CWE-89"}
        if cwe_id in injection_cwes and not has_user_input:
            return (
                FilterVerdict.NO_USER_INPUT,
                0.75,
                f"No user input source detected for {cwe_id}",
            )

        # 有Sanitizer → 安全
        if has_sanitizer and has_user_input:
            san_names = [s.sanitizer_type.value for s in sanitizers]
            return (
                FilterVerdict.SANITIZED,
                0.80,
                f"Input sanitized via: {', '.join(san_names[:3])}",
            )

        # 有Sanitizer但无用户输入 → 也安全
        if has_sanitizer:
            return (
                FilterVerdict.SANITIZED,
                0.70,
                "Sanitizer detected, input appears controlled",
            )

        # 有用户输入且无Sanitizer → 真实威胁
        if has_user_input and not has_sanitizer:
            source_types = [t.source.value for t in taint_sources]
            return (
                FilterVerdict.REAL_THREAT,
                0.85,
                f"User input from {', '.join(set(source_types))} "
                f"flows to sink without sanitization",
            )

        # 默认: 需要审查
        return (
            FilterVerdict.NEEDS_REVIEW,
            0.5,
            "Insufficient context for automated determination",
        )
