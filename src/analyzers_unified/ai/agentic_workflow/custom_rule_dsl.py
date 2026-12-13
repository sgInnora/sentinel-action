#!/usr/bin/env python3
r"""
Custom Rule DSL Engine — Phase 20.1
=====================================

自定义安全规则DSL引擎 (5-LLM CIC共识: 3/4 P0)

核心能力:
1. RuleParser — YAML/dict规则解析+验证
2. PatternMatcher — 多模式匹配(regex/keyword/semantic)
3. RuleEngine — 规则执行引擎(批量匹配+优先级+去重)
4. RuleRegistry — 规则注册表(内置+自定义+版本管理)
5. RuleGenerator — LLM辅助规则生成(CWE→规则草稿)

差异化(vs竞品):
- Semgrep: 仅源码AST匹配,无二进制支持
- SonarQube: 规则硬编码,无YAML DSL
- 我们: YAML规则→多模式匹配→合规标签→IDE实时推送→LLM规则生成

规则DSL格式:
```yaml
id: RULE-001
name: Hardcoded API Key Detection
severity: critical
cwe: [798, 312]
compliance: [MASVS-CRYPTO-2, ASVS-V6.4, PCI-DSS-3.1]
languages: [python, java, javascript]
patterns:
  - type: regex
    value: '(?i)(api[_-]?key|secret[_-]?key)\s*[=:]\s*["\'][A-Za-z0-9]{20,}'
    description: API key assignment pattern
  - type: keyword
    value: ['AKIA', 'sk-', 'ghp_', 'glpat-']
    description: Known API key prefixes
conditions:
  - not_in: [test, mock, example, fixture]
  - min_confidence: 0.7
fix:
  suggestion: "Use environment variables or a secrets manager"
  template: 'os.environ.get("{key_name}")'
metadata:
  author: sentinel
  version: 1.0
  tags: [secrets, credentials]
```

集成点:
- ide_sentinel_lsp.py — 实时推送规则匹配结果
- compliance_mapper.py — 规则内置合规标签
- threat_model_engine.py — STRIDE威胁→规则映射
"""

from __future__ import annotations

import hashlib
import logging
import re
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ============================================================
# Section 1: 数据模型
# ============================================================


class PatternType(StrEnum):
    """匹配模式类型"""

    REGEX = "regex"
    KEYWORD = "keyword"
    SEMANTIC = "semantic"
    AST_PATTERN = "ast_pattern"


class RuleSeverity(StrEnum):
    """规则严重性"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class MatchConfidence(StrEnum):
    """匹配置信度"""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class Pattern:
    """匹配模式"""

    type: PatternType
    value: Any  # str(regex), List[str](keyword), str(semantic)
    description: str = ""
    _compiled_regex: Any = field(default=None, repr=False)

    def compile(self) -> None:
        """预编译正则"""
        if self.type == PatternType.REGEX and isinstance(self.value, str):
            try:
                self._compiled_regex = re.compile(self.value, re.MULTILINE)
            except re.error as e:
                logger.warning(f"Invalid regex pattern: {self.value} — {e}")
                self._compiled_regex = None


@dataclass
class Condition:
    """匹配条件"""

    not_in: List[str] = field(default_factory=list)
    must_contain: List[str] = field(default_factory=list)
    min_confidence: float = 0.5
    max_line_length: int = 500
    context_lines: int = 3


@dataclass
class Fix:
    """修复建议"""

    suggestion: str = ""
    template: str = ""
    reference: str = ""


@dataclass
class Rule:
    """安全规则定义"""

    id: str
    name: str
    severity: RuleSeverity = RuleSeverity.MEDIUM
    cwe: List[int] = field(default_factory=list)
    compliance: List[str] = field(default_factory=list)
    languages: List[str] = field(default_factory=lambda: ["*"])
    patterns: List[Pattern] = field(default_factory=list)
    conditions: Condition = field(default_factory=Condition)
    fix: Fix = field(default_factory=Fix)
    enabled: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for p in self.patterns:
            p.compile()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "severity": self.severity.value,
            "cwe": self.cwe,
            "compliance": self.compliance,
            "languages": self.languages,
            "pattern_count": len(self.patterns),
            "enabled": self.enabled,
            "fix_available": bool(self.fix.suggestion),
            "metadata": self.metadata,
        }


@dataclass
class Match:
    """匹配结果"""

    rule_id: str
    rule_name: str
    severity: RuleSeverity
    line_number: int
    column: int = 0
    matched_text: str = ""
    context: str = ""
    pattern_type: PatternType = PatternType.REGEX
    confidence: float = 0.0
    cwe: List[int] = field(default_factory=list)
    compliance: List[str] = field(default_factory=list)
    fix_suggestion: str = ""
    file_path: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity.value,
            "line_number": self.line_number,
            "column": self.column,
            "matched_text": self.matched_text[:200],
            "context": self.context[:500],
            "pattern_type": self.pattern_type.value,
            "confidence": round(self.confidence, 3),
            "cwe": self.cwe,
            "compliance": self.compliance,
            "fix_suggestion": self.fix_suggestion,
            "file_path": self.file_path,
        }


@dataclass
class ScanResult:
    """扫描结果"""

    total_lines: int = 0
    total_matches: int = 0
    rules_applied: int = 0
    matches: List[Match] = field(default_factory=list)
    severity_counts: Dict[str, int] = field(
        default_factory=lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    )
    cwe_counts: Dict[int, int] = field(default_factory=lambda: defaultdict(int))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_lines": self.total_lines,
            "total_matches": self.total_matches,
            "rules_applied": self.rules_applied,
            "severity_counts": dict(self.severity_counts),
            "cwe_counts": dict(self.cwe_counts),
            "matches": [m.to_dict() for m in self.matches],
        }


# ============================================================
# Section 2: RuleParser — 规则解析
# ============================================================


class RuleParser:
    """解析YAML/dict格式的规则定义"""

    REQUIRED_FIELDS = {"id", "name"}
    VALID_SEVERITIES = {s.value for s in RuleSeverity}
    VALID_PATTERN_TYPES = {p.value for p in PatternType}

    def parse(self, rule_dict: Dict[str, Any]) -> Rule:
        """解析规则字典"""
        # 验证必填字段
        missing = self.REQUIRED_FIELDS - set(rule_dict.keys())
        if missing:
            raise ValueError(f"Missing required fields: {missing}")

        # 解析severity
        sev_str = rule_dict.get("severity", "medium")
        if sev_str not in self.VALID_SEVERITIES:
            raise ValueError(f"Invalid severity: {sev_str}")
        severity = RuleSeverity(sev_str)

        # 解析patterns
        patterns = []
        for p_dict in rule_dict.get("patterns", []):
            ptype_str = p_dict.get("type", "regex")
            if ptype_str not in self.VALID_PATTERN_TYPES:
                raise ValueError(f"Invalid pattern type: {ptype_str}")
            pattern = Pattern(
                type=PatternType(ptype_str),
                value=p_dict.get("value", ""),
                description=p_dict.get("description", ""),
            )
            patterns.append(pattern)

        # 解析conditions
        cond_dict = rule_dict.get("conditions", {})
        if isinstance(cond_dict, list):
            # 兼容列表格式
            merged = {}
            for item in cond_dict:
                if isinstance(item, dict):
                    merged.update(item)
            cond_dict = merged

        conditions = Condition(
            not_in=cond_dict.get("not_in", []),
            must_contain=cond_dict.get("must_contain", []),
            min_confidence=cond_dict.get("min_confidence", 0.5),
            max_line_length=cond_dict.get("max_line_length", 500),
            context_lines=cond_dict.get("context_lines", 3),
        )

        # 解析fix
        fix_dict = rule_dict.get("fix", {})
        fix = Fix(
            suggestion=fix_dict.get("suggestion", ""),
            template=fix_dict.get("template", ""),
            reference=fix_dict.get("reference", ""),
        )

        rule = Rule(
            id=rule_dict["id"],
            name=rule_dict["name"],
            severity=severity,
            cwe=rule_dict.get("cwe", []),
            compliance=rule_dict.get("compliance", []),
            languages=rule_dict.get("languages", ["*"]),
            patterns=patterns,
            conditions=conditions,
            fix=fix,
            enabled=rule_dict.get("enabled", True),
            metadata=rule_dict.get("metadata", {}),
        )
        return rule

    def parse_many(self, rule_dicts: List[Dict[str, Any]]) -> List[Rule]:
        """批量解析"""
        rules = []
        for rd in rule_dicts:
            try:
                rules.append(self.parse(rd))
            except (ValueError, KeyError) as e:
                logger.warning(f"Skipping invalid rule: {e}")
        return rules

    def validate(self, rule_dict: Dict[str, Any]) -> List[str]:
        """验证规则,返回错误列表"""
        errors = []
        missing = self.REQUIRED_FIELDS - set(rule_dict.keys())
        if missing:
            errors.append(f"Missing required fields: {missing}")

        sev = rule_dict.get("severity", "medium")
        if sev not in self.VALID_SEVERITIES:
            errors.append(f"Invalid severity: {sev}")

        for i, p in enumerate(rule_dict.get("patterns", [])):
            ptype = p.get("type", "regex")
            if ptype not in self.VALID_PATTERN_TYPES:
                errors.append(f"Pattern[{i}]: invalid type '{ptype}'")
            if ptype == "regex" and isinstance(p.get("value"), str):
                try:
                    re.compile(p["value"])
                except re.error as e:
                    errors.append(f"Pattern[{i}]: invalid regex — {e}")

        return errors


# ============================================================
# Section 3: PatternMatcher — 模式匹配引擎
# ============================================================


class PatternMatcher:
    """多模式匹配引擎"""

    # 置信度权重
    CONFIDENCE_WEIGHTS = {
        PatternType.REGEX: 0.8,
        PatternType.KEYWORD: 0.6,
        PatternType.SEMANTIC: 0.9,
        PatternType.AST_PATTERN: 0.95,
    }

    def match_pattern(
        self, pattern: Pattern, code: str, lines: List[str]
    ) -> List[Tuple[int, int, str, float]]:
        """匹配单个模式

        Returns:
            List of (line_number, column, matched_text, confidence)
        """
        if pattern.type == PatternType.REGEX:
            return self._match_regex(pattern, code, lines)
        if pattern.type == PatternType.KEYWORD:
            return self._match_keyword(pattern, lines)
        if pattern.type == PatternType.SEMANTIC:
            return self._match_semantic(pattern, lines)
        return []

    def _match_regex(
        self, pattern: Pattern, code: str, lines: List[str]
    ) -> List[Tuple[int, int, str, float]]:
        """正则匹配"""
        regex = pattern._compiled_regex
        if regex is None:
            try:
                regex = re.compile(pattern.value, re.MULTILINE)
            except re.error:
                return []

        results = []
        base_conf = self.CONFIDENCE_WEIGHTS[PatternType.REGEX]

        for m in regex.finditer(code):
            start = m.start()
            line_num = code[:start].count("\n") + 1
            line_start = code.rfind("\n", 0, start) + 1
            col = start - line_start
            matched = m.group()[:200]

            # 置信度: 基础 + 匹配长度加成
            conf = base_conf + min(len(matched) / 100.0, 0.15)
            results.append((line_num, col, matched, min(conf, 1.0)))

        return results

    def _match_keyword(
        self, pattern: Pattern, lines: List[str]
    ) -> List[Tuple[int, int, str, float]]:
        """关键字匹配"""
        keywords = pattern.value if isinstance(pattern.value, list) else [pattern.value]
        results = []
        base_conf = self.CONFIDENCE_WEIGHTS[PatternType.KEYWORD]

        for line_num, line in enumerate(lines, 1):
            for kw in keywords:
                idx = 0
                while True:
                    pos = line.find(kw, idx)
                    if pos == -1:
                        break
                    results.append((line_num, pos, kw, base_conf))
                    idx = pos + 1

        return results

    def _match_semantic(
        self, pattern: Pattern, lines: List[str]
    ) -> List[Tuple[int, int, str, float]]:
        """语义匹配 — 基于描述的模糊匹配"""
        # 简化实现: 将semantic value拆分为关键词组合匹配
        if not isinstance(pattern.value, str):
            return []

        terms = [t.strip().lower() for t in pattern.value.split() if len(t.strip()) > 2]
        if not terms:
            return []

        results = []
        base_conf = self.CONFIDENCE_WEIGHTS[PatternType.SEMANTIC]

        for line_num, line in enumerate(lines, 1):
            line_lower = line.lower()
            matched_terms = [t for t in terms if t in line_lower]
            if len(matched_terms) >= max(1, len(terms) // 2):
                ratio = len(matched_terms) / len(terms)
                conf = base_conf * ratio
                results.append((line_num, 0, line.strip()[:200], conf))

        return results


# ============================================================
# Section 4: RuleEngine — 规则执行引擎
# ============================================================


class RuleEngine:
    """规则执行引擎"""

    def __init__(self) -> None:
        self.matcher = PatternMatcher()

    def execute_rule(
        self, rule: Rule, code: str, file_path: str = "", language: str = "*"
    ) -> List[Match]:
        """执行单条规则"""
        if not rule.enabled:
            return []

        # 语言过滤
        if "*" not in rule.languages and language != "*":
            if language not in rule.languages:
                return []

        lines = code.split("\n")
        all_raw_matches: List[Tuple[int, int, str, float, PatternType]] = []

        for pattern in rule.patterns:
            raw = self.matcher.match_pattern(pattern, code, lines)
            for line_num, col, text, conf in raw:
                all_raw_matches.append((line_num, col, text, conf, pattern.type))

        # 应用conditions过滤
        matches = []
        for line_num, col, text, conf, ptype in all_raw_matches:
            if conf < rule.conditions.min_confidence:
                continue

            # not_in过滤
            if rule.conditions.not_in:
                context_line = lines[line_num - 1] if line_num <= len(lines) else ""
                if any(excl.lower() in context_line.lower() for excl in rule.conditions.not_in):
                    continue

            # must_contain过滤
            if rule.conditions.must_contain:
                context_line = lines[line_num - 1] if line_num <= len(lines) else ""
                if not all(
                    req.lower() in context_line.lower() for req in rule.conditions.must_contain
                ):
                    continue

            # 行长度过滤
            if line_num <= len(lines):
                if len(lines[line_num - 1]) > rule.conditions.max_line_length:
                    continue

            # 获取上下文
            ctx_start = max(0, line_num - 1 - rule.conditions.context_lines)
            ctx_end = min(len(lines), line_num + rule.conditions.context_lines)
            context = "\n".join(lines[ctx_start:ctx_end])

            match = Match(
                rule_id=rule.id,
                rule_name=rule.name,
                severity=rule.severity,
                line_number=line_num,
                column=col,
                matched_text=text,
                context=context,
                pattern_type=ptype,
                confidence=conf,
                cwe=rule.cwe,
                compliance=rule.compliance,
                fix_suggestion=rule.fix.suggestion,
                file_path=file_path,
            )
            matches.append(match)

        # 去重: 同一行同一规则只保留置信度最高的
        return self._deduplicate(matches)

    def execute_rules(
        self, rules: List[Rule], code: str, file_path: str = "", language: str = "*"
    ) -> ScanResult:
        """批量执行规则"""
        lines = code.split("\n")
        result = ScanResult(
            total_lines=len(lines),
            rules_applied=sum(1 for r in rules if r.enabled),
        )

        for rule in rules:
            matches = self.execute_rule(rule, code, file_path, language)
            for m in matches:
                result.matches.append(m)
                result.severity_counts[m.severity.value] = (
                    result.severity_counts.get(m.severity.value, 0) + 1
                )
                for cwe_id in m.cwe:
                    result.cwe_counts[cwe_id] = result.cwe_counts.get(cwe_id, 0) + 1

        result.total_matches = len(result.matches)

        # 按severity+confidence排序
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        result.matches.sort(key=lambda m: (severity_order.get(m.severity.value, 5), -m.confidence))

        return result

    def _deduplicate(self, matches: List[Match]) -> List[Match]:
        """去重: 同行同规则保留最高置信度"""
        seen: Dict[Tuple[str, int], Match] = {}
        for m in matches:
            key = (m.rule_id, m.line_number)
            if key not in seen or m.confidence > seen[key].confidence:
                seen[key] = m
        return list(seen.values())


# ============================================================
# Section 5: RuleRegistry — 规则注册表
# ============================================================


class RuleRegistry:
    """规则注册表 — 内置规则 + 自定义规则管理"""

    def __init__(self) -> None:
        self.rules: Dict[str, Rule] = {}
        self.parser = RuleParser()
        self._load_builtin_rules()

    def register(self, rule: Rule) -> None:
        """注册规则"""
        self.rules[rule.id] = rule

    def unregister(self, rule_id: str) -> bool:
        """注销规则"""
        if rule_id in self.rules:
            del self.rules[rule_id]
            return True
        return False

    def get(self, rule_id: str) -> Optional[Rule]:
        """获取规则"""
        return self.rules.get(rule_id)

    def get_by_severity(self, severity: RuleSeverity) -> List[Rule]:
        """按严重性获取"""
        return [r for r in self.rules.values() if r.severity == severity and r.enabled]

    def get_by_cwe(self, cwe_id: int) -> List[Rule]:
        """按CWE获取"""
        return [r for r in self.rules.values() if cwe_id in r.cwe and r.enabled]

    def get_by_language(self, language: str) -> List[Rule]:
        """按语言获取"""
        return [
            r
            for r in self.rules.values()
            if ("*" in r.languages or language in r.languages) and r.enabled
        ]

    def get_by_compliance(self, tag: str) -> List[Rule]:
        """按合规标签获取"""
        return [
            r
            for r in self.rules.values()
            if any(tag.lower() in c.lower() for c in r.compliance) and r.enabled
        ]

    def get_all_enabled(self) -> List[Rule]:
        """获取所有启用规则"""
        return [r for r in self.rules.values() if r.enabled]

    def load_from_dicts(self, rule_dicts: List[Dict[str, Any]]) -> int:
        """从字典列表加载规则"""
        rules = self.parser.parse_many(rule_dicts)
        for r in rules:
            self.register(r)
        return len(rules)

    def get_stats(self) -> Dict[str, Any]:
        """获取注册表统计"""
        enabled = [r for r in self.rules.values() if r.enabled]
        sev_counts = defaultdict(int)
        for r in enabled:
            sev_counts[r.severity.value] += 1

        return {
            "total_rules": len(self.rules),
            "enabled_rules": len(enabled),
            "severity_distribution": dict(sev_counts),
            "unique_cwes": len({c for r in enabled for c in r.cwe}),
            "languages_covered": sorted({l for r in enabled for l in r.languages}),
        }

    def _load_builtin_rules(self) -> None:
        """加载内置安全规则"""
        builtin = self._get_builtin_rules()
        for rd in builtin:
            try:
                rule = self.parser.parse(rd)
                self.rules[rule.id] = rule
            except (ValueError, KeyError) as e:
                logger.warning(f"Failed to load builtin rule: {e}")

    def _get_builtin_rules(self) -> List[Dict[str, Any]]:
        """内置规则库"""
        return [
            # --- Secrets / Credentials ---
            {
                "id": "SEC-001",
                "name": "Hardcoded API Key",
                "severity": "critical",
                "cwe": [798, 312],
                "compliance": ["MASVS-CRYPTO-2", "ASVS-V6.4", "PCI-DSS-3.1"],
                "languages": ["*"],
                "patterns": [
                    {
                        "type": "regex",
                        "value": r'(?i)(api[_\-]?key|secret[_\-]?key|access[_\-]?token)\s*[=:]\s*["\'][A-Za-z0-9+/=]{16,}',
                        "description": "API key/secret assignment",
                    },
                    {
                        "type": "keyword",
                        "value": ["AKIA", "sk-", "ghp_", "glpat-", "xoxb-", "xoxp-"],
                        "description": "Known API key prefixes",
                    },
                ],
                "conditions": {
                    "not_in": ["test", "mock", "example", "fixture", "placeholder"],
                    "min_confidence": 0.5,
                },
                "fix": {
                    "suggestion": "Use environment variables or a secrets manager",
                    "reference": "https://cwe.mitre.org/data/definitions/798.html",
                },
            },
            {
                "id": "SEC-002",
                "name": "Hardcoded Password",
                "severity": "critical",
                "cwe": [798, 259],
                "compliance": ["MASVS-AUTH-1", "ASVS-V2.1", "PCI-DSS-8.2"],
                "languages": ["*"],
                "patterns": [
                    {
                        "type": "regex",
                        "value": r'(?i)(password|passwd|pwd)\s*[=:]\s*["\'][^"\']{4,}["\']',
                        "description": "Hardcoded password",
                    },
                ],
                "conditions": {
                    "not_in": [
                        "test",
                        "mock",
                        "example",
                        "fixture",
                        "placeholder",
                        "change_me",
                        "xxx",
                    ],
                    "min_confidence": 0.5,
                },
                "fix": {"suggestion": "Use environment variables or a secure vault"},
            },
            # --- Injection ---
            {
                "id": "SEC-003",
                "name": "SQL Injection Risk",
                "severity": "critical",
                "cwe": [89],
                "compliance": ["ASVS-V5.1", "PCI-DSS-6.2", "NIST-SI-10"],
                "languages": ["python", "java", "javascript", "php"],
                "patterns": [
                    {
                        "type": "regex",
                        "value": r'(?i)(execute|query|cursor\.execute)\s*\(\s*["\']?\s*(%s|{|\+\s*\w)',
                        "description": "String concatenation in SQL",
                    },
                    {
                        "type": "regex",
                        "value": r'(?i)f["\'].*?(SELECT|INSERT|UPDATE|DELETE|DROP)\s',
                        "description": "F-string SQL query",
                    },
                ],
                "conditions": {"min_confidence": 0.6},
                "fix": {"suggestion": "Use parameterized queries or an ORM"},
            },
            {
                "id": "SEC-004",
                "name": "Command Injection Risk",
                "severity": "critical",
                "cwe": [78],
                "compliance": ["ASVS-V5.1", "PCI-DSS-6.2", "NIST-SI-10"],
                "languages": ["python", "java", "javascript", "ruby"],
                "patterns": [
                    {
                        "type": "regex",
                        "value": r"(?i)(os\.system|subprocess\.call|subprocess\.Popen|exec|eval)\s*\(",
                        "description": "Dangerous command execution",
                    },
                    {
                        "type": "regex",
                        "value": r"(?i)shell\s*=\s*True",
                        "description": "Shell=True in subprocess",
                    },
                ],
                "conditions": {"min_confidence": 0.6},
                "fix": {"suggestion": "Use subprocess with shell=False and argument lists"},
            },
            # --- Cryptography ---
            {
                "id": "SEC-005",
                "name": "Weak Cryptographic Algorithm",
                "severity": "high",
                "cwe": [327, 326],
                "compliance": ["MASVS-CRYPTO-1", "ASVS-V6.2", "PCI-DSS-4.1"],
                "languages": ["*"],
                "patterns": [
                    {
                        "type": "keyword",
                        "value": ["MD5", "SHA1", "DES", "RC4", "ECB"],
                        "description": "Weak crypto algorithms",
                    },
                    {
                        "type": "regex",
                        "value": r"(?i)(hashlib\.md5|hashlib\.sha1|DES\.new|ARC4\.new)",
                        "description": "Weak crypto API calls",
                    },
                ],
                "conditions": {
                    "not_in": ["test", "fingerprint", "checksum", "etag"],
                    "min_confidence": 0.5,
                },
                "fix": {"suggestion": "Use SHA-256/SHA-3 for hashing, AES-GCM for encryption"},
            },
            # --- Data Exposure ---
            {
                "id": "SEC-006",
                "name": "Sensitive Data in Logs",
                "severity": "high",
                "cwe": [532, 200],
                "compliance": ["MASVS-STORAGE-2", "ASVS-V7.1", "PCI-DSS-10.1"],
                "languages": ["*"],
                "patterns": [
                    {
                        "type": "regex",
                        "value": r"(?i)(log|print|console\.log|logger)\s*[\.(]\s*.*?(password|token|secret|credit.?card|ssn)",
                        "description": "Sensitive data in log/print",
                    },
                ],
                "conditions": {"not_in": ["test", "mock", "redact", "mask"], "min_confidence": 0.5},
                "fix": {"suggestion": "Redact sensitive data before logging"},
            },
            # --- Network ---
            {
                "id": "SEC-007",
                "name": "Insecure SSL/TLS Configuration",
                "severity": "high",
                "cwe": [295, 319],
                "compliance": ["MASVS-NETWORK-2", "ASVS-V9.1", "PCI-DSS-4.1"],
                "languages": ["*"],
                "patterns": [
                    {
                        "type": "regex",
                        "value": r"(?i)(verify\s*=\s*False|ssl[_.]?verify\s*=\s*False|CERT_NONE)",
                        "description": "Disabled SSL verification",
                    },
                    {
                        "type": "keyword",
                        "value": ["http://", "TLSv1.0", "SSLv3"],
                        "description": "Insecure protocols",
                    },
                ],
                "conditions": {"not_in": ["test", "localhost", "127.0.0.1"], "min_confidence": 0.5},
                "fix": {"suggestion": "Enable SSL verification, use TLS 1.2+"},
            },
            # --- Deserialization ---
            {
                "id": "SEC-008",
                "name": "Unsafe Deserialization",
                "severity": "critical",
                "cwe": [502],
                "compliance": ["ASVS-V5.3", "PCI-DSS-6.2"],
                "languages": ["python", "java", "php"],
                "patterns": [
                    {
                        "type": "regex",
                        "value": r"(?i)(pickle\.loads?|yaml\.load\s*\((?!.*Loader)|marshal\.loads?|shelve\.open)",
                        "description": "Unsafe deserialization",
                    },
                    {
                        "type": "regex",
                        "value": r"(?i)(ObjectInputStream|readObject\(\)|unserialize\()",
                        "description": "Java/PHP unsafe deserialization",
                    },
                ],
                "conditions": {"min_confidence": 0.7},
                "fix": {"suggestion": "Use safe alternatives: json.loads, yaml.safe_load"},
            },
            # --- XSS ---
            {
                "id": "SEC-009",
                "name": "Cross-Site Scripting Risk",
                "severity": "high",
                "cwe": [79],
                "compliance": ["ASVS-V5.2", "PCI-DSS-6.2"],
                "languages": ["python", "javascript", "java", "php"],
                "patterns": [
                    {
                        "type": "regex",
                        "value": r"(?i)(innerHTML|outerHTML|document\.write|\.html\()",
                        "description": "Unescaped HTML output",
                    },
                    {
                        "type": "regex",
                        "value": r"(?i)\|\s*safe\b",
                        "description": "Django/Jinja safe filter",
                    },
                ],
                "conditions": {"min_confidence": 0.6},
                "fix": {"suggestion": "Use template auto-escaping, sanitize user input"},
            },
            # --- Path Traversal ---
            {
                "id": "SEC-010",
                "name": "Path Traversal Risk",
                "severity": "high",
                "cwe": [22],
                "compliance": ["MASVS-STORAGE-1", "ASVS-V5.1", "PCI-DSS-6.2"],
                "languages": ["*"],
                "patterns": [
                    {
                        "type": "regex",
                        "value": r"(?i)(open|read|write)\s*\(.*?\+.*?(request|input|param|user)",
                        "description": "User input in file operations",
                    },
                    {
                        "type": "keyword",
                        "value": ["../", "..\\"],
                        "description": "Path traversal sequences",
                    },
                ],
                "conditions": {"not_in": ["test", "mock"], "min_confidence": 0.5},
                "fix": {"suggestion": "Validate and sanitize file paths, use os.path.realpath"},
            },
            # --- CSRF ---
            {
                "id": "SEC-011",
                "name": "Missing CSRF Protection",
                "severity": "medium",
                "cwe": [352],
                "compliance": ["ASVS-V5.1", "PCI-DSS-6.2"],
                "languages": ["python", "java", "javascript"],
                "patterns": [
                    {
                        "type": "regex",
                        "value": r"(?i)(csrf_exempt|@csrf_exempt|disable.*csrf)",
                        "description": "Disabled CSRF protection",
                    },
                ],
                "conditions": {"min_confidence": 0.7},
                "fix": {"suggestion": "Enable CSRF protection for state-changing operations"},
            },
            # --- Race Condition ---
            {
                "id": "SEC-012",
                "name": "Potential Race Condition",
                "severity": "medium",
                "cwe": [362],
                "compliance": ["ASVS-V11.1", "PCI-DSS-6.2"],
                "languages": ["python", "java", "go"],
                "patterns": [
                    {
                        "type": "regex",
                        "value": r"(?i)(check.*then.*act|toctou|time.*of.*check)",
                        "description": "TOCTOU pattern",
                    },
                ],
                "conditions": {"min_confidence": 0.6},
                "fix": {"suggestion": "Use atomic operations or proper locking"},
            },
        ]


# ============================================================
# Section 6: RuleGenerator — LLM辅助规则生成
# ============================================================


class RuleGenerator:
    """根据CWE/漏洞描述生成规则草稿"""

    # CWE → 常见模式模板
    CWE_TEMPLATES: Dict[int, Dict[str, Any]] = {
        89: {
            "name_prefix": "SQL Injection",
            "patterns": [{"type": "regex", "value": r"(?i)(execute|query)\s*\(.*?[\+%]"}],
            "severity": "critical",
        },
        78: {
            "name_prefix": "Command Injection",
            "patterns": [{"type": "regex", "value": r"(?i)(os\.system|subprocess|exec)\s*\("}],
            "severity": "critical",
        },
        79: {
            "name_prefix": "Cross-Site Scripting",
            "patterns": [{"type": "regex", "value": r"(?i)(innerHTML|document\.write)"}],
            "severity": "high",
        },
        798: {
            "name_prefix": "Hardcoded Credential",
            "patterns": [{"type": "regex", "value": r'(?i)(password|secret|key)\s*=\s*["\']'}],
            "severity": "critical",
        },
        502: {
            "name_prefix": "Unsafe Deserialization",
            "patterns": [{"type": "regex", "value": r"(?i)(pickle\.load|yaml\.load|unserialize)"}],
            "severity": "critical",
        },
        327: {
            "name_prefix": "Weak Cryptography",
            "patterns": [{"type": "keyword", "value": ["MD5", "SHA1", "DES", "RC4"]}],
            "severity": "high",
        },
        22: {
            "name_prefix": "Path Traversal",
            "patterns": [{"type": "keyword", "value": ["../", "..\\"]}],
            "severity": "high",
        },
        200: {
            "name_prefix": "Information Disclosure",
            "patterns": [
                {"type": "regex", "value": r"(?i)(stack.?trace|traceback|debug\s*=\s*True)"}
            ],
            "severity": "medium",
        },
    }

    def generate_from_cwe(self, cwe_id: int, custom_name: str = "") -> Optional[Dict[str, Any]]:
        """从CWE生成规则草稿"""
        template = self.CWE_TEMPLATES.get(cwe_id)
        if not template:
            return None

        rule_id = f"GEN-CWE{cwe_id}-{uuid.uuid4().hex[:6]}"
        name = custom_name or f"{template['name_prefix']} Detection (CWE-{cwe_id})"

        return {
            "id": rule_id,
            "name": name,
            "severity": template["severity"],
            "cwe": [cwe_id],
            "compliance": [],
            "languages": ["*"],
            "patterns": template["patterns"],
            "conditions": {"min_confidence": 0.5, "not_in": ["test", "mock", "example"]},
            "fix": {"suggestion": f"Review and fix CWE-{cwe_id} vulnerability"},
            "metadata": {"generated": True, "source": "cwe_template"},
        }

    def generate_from_description(
        self, description: str, severity: str = "medium"
    ) -> Dict[str, Any]:
        """从漏洞描述生成规则草稿"""
        # 提取关键词作为keyword模式
        words = re.findall(r"\b[a-zA-Z_]{4,}\b", description)
        significant = [
            w
            for w in words
            if w.lower()
            not in {
                "this",
                "that",
                "with",
                "from",
                "have",
                "been",
                "were",
                "should",
                "could",
                "would",
                "function",
                "method",
                "class",
                "when",
                "where",
                "which",
                "while",
                "their",
                "there",
            }
        ][:5]

        # 尝试提取CWE
        cwe_match = re.search(r"CWE-?(\d+)", description, re.IGNORECASE)
        cwe_ids = [int(cwe_match.group(1))] if cwe_match else []

        rule_id = f"GEN-DESC-{uuid.uuid4().hex[:6]}"
        return {
            "id": rule_id,
            "name": f"Custom: {description[:60]}",
            "severity": severity,
            "cwe": cwe_ids,
            "compliance": [],
            "languages": ["*"],
            "patterns": [
                {"type": "keyword", "value": significant, "description": "Auto-extracted keywords"},
            ],
            "conditions": {"min_confidence": 0.5},
            "fix": {"suggestion": description[:200]},
            "metadata": {"generated": True, "source": "description"},
        }


# ============================================================
# Section 7: CustomRuleDSLEngine — 主引擎
# ============================================================


class CustomRuleDSLEngine:
    """自定义规则DSL主引擎

    端到端: 规则加载 → 代码扫描 → 匹配 → 过滤 → 报告
    """

    def __init__(self, load_builtins: bool = True) -> None:
        self.registry = RuleRegistry() if load_builtins else self._empty_registry()
        self.engine = RuleEngine()
        self.generator = RuleGenerator()

    def _empty_registry(self) -> RuleRegistry:
        """创建空注册表"""
        reg = RuleRegistry.__new__(RuleRegistry)
        reg.rules = {}
        reg.parser = RuleParser()
        return reg

    def scan(
        self,
        code: str,
        file_path: str = "",
        language: str = "*",
        severity_filter: Optional[RuleSeverity] = None,
        cwe_filter: Optional[List[int]] = None,
    ) -> ScanResult:
        """扫描代码"""
        rules = self.registry.get_all_enabled()

        if severity_filter:
            rules = [r for r in rules if r.severity == severity_filter]
        if cwe_filter:
            cwe_set = set(cwe_filter)
            rules = [r for r in rules if cwe_set.intersection(r.cwe)]

        return self.engine.execute_rules(rules, code, file_path, language)

    def add_rules(self, rule_dicts: List[Dict[str, Any]]) -> int:
        """添加自定义规则"""
        return self.registry.load_from_dicts(rule_dicts)

    def generate_rule(
        self,
        cwe_id: Optional[int] = None,
        description: Optional[str] = None,
        severity: str = "medium",
    ) -> Optional[Dict[str, Any]]:
        """生成规则草稿"""
        if cwe_id:
            return self.generator.generate_from_cwe(cwe_id)
        if description:
            return self.generator.generate_from_description(description, severity)
        return None


# ============================================================
# Section 8: LangGraph @tool入口 + 便捷函数
# ============================================================


def scan_code_with_rules(
    code: str,
    file_path: str = "",
    language: str = "*",
    custom_rules: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """使用DSL规则扫描代码

    Args:
        code: 待扫描代码
        file_path: 文件路径(用于报告)
        language: 编程语言
        custom_rules: 额外自定义规则

    Returns:
        扫描结果
    """
    engine = CustomRuleDSLEngine()
    if custom_rules:
        engine.add_rules(custom_rules)
    result = engine.scan(code, file_path, language)
    return result.to_dict()


def generate_security_rule(
    cwe_id: Optional[int] = None, description: Optional[str] = None
) -> Dict[str, Any]:
    """生成安全规则草稿

    Args:
        cwe_id: CWE编号
        description: 漏洞描述

    Returns:
        规则草稿(dict格式)
    """
    gen = RuleGenerator()
    if cwe_id:
        result = gen.generate_from_cwe(cwe_id)
        return result or {"error": f"No template for CWE-{cwe_id}"}
    if description:
        return gen.generate_from_description(description)
    return {"error": "Provide cwe_id or description"}


def validate_rule(rule_dict: Dict[str, Any]) -> Dict[str, Any]:
    """验证规则定义

    Args:
        rule_dict: 规则字典

    Returns:
        {"valid": bool, "errors": []}
    """
    parser = RuleParser()
    errors = parser.validate(rule_dict)
    return {"valid": len(errors) == 0, "errors": errors}


def get_builtin_rule_stats() -> Dict[str, Any]:
    """获取内置规则统计

    Returns:
        规则数量、CWE覆盖、语言支持等
    """
    registry = RuleRegistry()
    return registry.get_stats()
