#!/usr/bin/env python3
"""
SAST Engine — 静态应用安全测试引擎

Phase 24.1: 5-LLM CIC共识P0 (SAST = Top1关键差距)

核心架构:
1. SASTRule — 基于AST的安全规则(比CustomRuleDSL的regex更深层)
2. ASTPattern — AST模式匹配(函数调用/赋值/数据流)
3. SASTEngine — 引擎核心(解析→匹配→报告)
4. DataFlowAnalyzer — 过程内数据流分析(def-use链)
5. TaintPropagator — AST级污点传播(比DynamicTaintTracker轻量)

集成点:
- multi_lang_parser.py (Phase 24.2) — 提供Tree-sitter AST
- custom_rule_dsl.py (Phase 20) — 规则DSL兼容层
- unified_finding.py (Phase 21) — 输出UnifiedFinding
- vuln_prioritizer.py (Phase 23) — 优先级排序

技术选型(CIC共识):
- 解析: Tree-sitter (多语言统一AST)
- 规则: YAML (Semgrep格式兼容)
- 匹配: AST visitor + 数据流分析
- 输出: SARIF 2.1.0
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any, Optional


# ---- 后端检测 ----
try:
    import tree_sitter

    _HAS_TREE_SITTER = True
except ImportError:
    _HAS_TREE_SITTER = False

# ---- 常量 ----


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class PatternKind(StrEnum):
    """AST模式类型"""

    FUNCTION_CALL = "function_call"  # 危险函数调用
    ASSIGNMENT = "assignment"  # 危险赋值
    STRING_LITERAL = "string_literal"  # 硬编码敏感值
    IMPORT = "import"  # 危险导入
    COMPARISON = "comparison"  # 危险比较
    BINARY_OP = "binary_operation"  # 危险运算
    DATA_FLOW = "data_flow"  # 数据流模式
    CUSTOM = "custom"  # 自定义AST查询


class Language(StrEnum):
    PYTHON = "python"
    JAVA = "java"
    JAVASCRIPT = "javascript"
    GO = "go"
    UNKNOWN = "unknown"


# ---- 数据模型 ----


@dataclass
class SourceLocation:
    """源代码位置"""

    file: str = ""
    line: int = 0
    column: int = 0
    end_line: int = 0
    end_column: int = 0
    snippet: str = ""

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "end_line": self.end_line,
            "end_column": self.end_column,
            "snippet": self.snippet,
        }


@dataclass
class ASTPattern:
    """AST匹配模式"""

    kind: PatternKind = PatternKind.FUNCTION_CALL
    # Tree-sitter S-expression query
    query: str = ""
    # 简化模式: 函数名/变量名
    target: str = ""
    # 参数约束
    arg_constraints: dict[str, Any] = field(default_factory=dict)
    # 节点类型过滤
    node_types: list[str] = field(default_factory=list)
    # 描述
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind.value,
            "query": self.query,
            "target": self.target,
            "description": self.description,
        }


@dataclass
class SASTRule:
    """SAST安全规则"""

    id: str = ""
    name: str = ""
    severity: Severity = Severity.MEDIUM
    cwe: list[str] = field(default_factory=list)
    description: str = ""
    languages: list[Language] = field(default_factory=list)
    patterns: list[ASTPattern] = field(default_factory=list)
    # 排除条件
    exclude_paths: list[str] = field(default_factory=list)
    exclude_functions: list[str] = field(default_factory=list)
    # 修复建议
    fix_suggestion: str = ""
    # 合规标签
    compliance: list[str] = field(default_factory=list)
    # 误报过滤
    false_positive_filters: list[str] = field(default_factory=list)
    # 元数据
    metadata: dict[str, Any] = field(default_factory=dict)
    # 是否启用
    enabled: bool = True

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "severity": self.severity.value,
            "cwe": self.cwe,
            "description": self.description,
            "languages": [l.value for l in self.languages],
            "patterns": [p.to_dict() for p in self.patterns],
            "fix_suggestion": self.fix_suggestion,
            "compliance": self.compliance,
            "enabled": self.enabled,
        }


@dataclass
class SASTFinding:
    """SAST发现"""

    rule_id: str = ""
    rule_name: str = ""
    severity: Severity = Severity.MEDIUM
    location: SourceLocation = field(default_factory=SourceLocation)
    message: str = ""
    cwe: list[str] = field(default_factory=list)
    confidence: float = 0.8
    fix_suggestion: str = ""
    data_flow: list[SourceLocation] = field(default_factory=list)
    # 去重fingerprint
    fingerprint: str = ""
    language: Language = Language.UNKNOWN
    compliance: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.fingerprint:
            raw = f"{self.rule_id}:{self.location.file}:{self.location.line}:{self.message}"
            self.fingerprint = hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity.value,
            "location": self.location.to_dict(),
            "message": self.message,
            "cwe": self.cwe,
            "confidence": self.confidence,
            "fix_suggestion": self.fix_suggestion,
            "fingerprint": self.fingerprint,
            "language": self.language.value,
            "data_flow": [loc.to_dict() for loc in self.data_flow],
        }

    def to_sarif(self) -> dict:
        """输出SARIF 2.1.0格式"""
        return {
            "ruleId": self.rule_id,
            "level": _severity_to_sarif(self.severity),
            "message": {"text": self.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": self.location.file},
                        "region": {
                            "startLine": self.location.line,
                            "startColumn": self.location.column,
                            "endLine": self.location.end_line,
                            "endColumn": self.location.end_column,
                            "snippet": {"text": self.location.snippet},
                        },
                    }
                }
            ],
            "fingerprints": {"sentinel/v1": self.fingerprint},
            "fixes": (
                [{"description": {"text": self.fix_suggestion}}] if self.fix_suggestion else []
            ),
        }


@dataclass
class ScanResult:
    """扫描结果"""

    findings: list[SASTFinding] = field(default_factory=list)
    files_scanned: int = 0
    rules_applied: int = 0
    scan_time_ms: float = 0.0
    language: Language = Language.UNKNOWN
    errors: list[str] = field(default_factory=list)

    @property
    def stats(self) -> dict:
        sev_counts = {}
        for f in self.findings:
            sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
        return {
            "total_findings": len(self.findings),
            "by_severity": sev_counts,
            "files_scanned": self.files_scanned,
            "rules_applied": self.rules_applied,
            "scan_time_ms": round(self.scan_time_ms, 2),
        }

    def to_sarif(self) -> dict:
        """SARIF 2.1.0完整报告"""
        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Innora-Sentinel-SAST",
                            "version": "0.4.0",
                            "rules": [],
                        }
                    },
                    "results": [f.to_sarif() for f in self.findings],
                }
            ],
        }


def _severity_to_sarif(sev: Severity) -> str:
    return {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "none",
    }.get(sev.value, "warning")


# ---- AST分析器 ----


class ASTAnalyzer:
    """基于Tree-sitter的AST分析器"""

    def __init__(self) -> None:
        self._parsers: dict[Language, Any] = {}
        self._languages: dict[Language, Any] = {}
        self._init_languages()

    def _init_languages(self) -> None:
        """初始化语言支持"""
        if not _HAS_TREE_SITTER:
            return

        lang_modules = {
            Language.PYTHON: "tree_sitter_python",
            Language.JAVA: "tree_sitter_java",
            Language.JAVASCRIPT: "tree_sitter_javascript",
            Language.GO: "tree_sitter_go",
        }

        for lang, module_name in lang_modules.items():
            try:
                mod = __import__(module_name)
                ts_lang = tree_sitter.Language(mod.language())
                self._languages[lang] = ts_lang
                parser = tree_sitter.Parser(ts_lang)
                self._parsers[lang] = parser
            except (ImportError, Exception):
                pass

    @property
    def supported_languages(self) -> list[Language]:
        return list(self._parsers.keys())

    def parse(self, source: str | bytes, language: Language) -> Optional[Any]:
        """解析源代码为AST"""
        parser = self._parsers.get(language)
        if not parser:
            return None
        if isinstance(source, str):
            source = source.encode("utf-8")
        return parser.parse(source)

    def find_nodes(self, tree: Any, node_type: str) -> list:
        """在AST中查找特定类型的节点"""
        results = []
        self._walk(tree.root_node, node_type, results)
        return results

    def _walk(self, node: Any, node_type: str, results: list) -> None:
        if node.type == node_type:
            results.append(node)
        for child in node.children:
            self._walk(child, node_type, results)

    def find_function_calls(self, tree: Any, func_name: str = "") -> list[dict]:
        """查找函数调用"""
        call_type = "call"  # Python/JS/Go
        calls = self.find_nodes(tree, call_type)
        results = []
        for call_node in calls:
            name = self._extract_call_name(call_node)
            if func_name and func_name not in name:
                continue
            results.append(
                {
                    "name": name,
                    "line": call_node.start_point[0] + 1,
                    "column": call_node.start_point[1],
                    "end_line": call_node.end_point[0] + 1,
                    "end_column": call_node.end_point[1],
                    "text": (
                        call_node.text.decode("utf-8", errors="replace") if call_node.text else ""
                    ),
                    "node": call_node,
                }
            )
        return results

    def find_string_literals(self, tree: Any) -> list[dict]:
        """查找字符串字面量"""
        results = []
        for ntype in ("string", "string_literal"):
            for node in self.find_nodes(tree, ntype):
                text = node.text.decode("utf-8", errors="replace") if node.text else ""
                results.append(
                    {
                        "value": text,
                        "line": node.start_point[0] + 1,
                        "column": node.start_point[1],
                        "node": node,
                    }
                )
        return results

    def find_assignments(self, tree: Any) -> list[dict]:
        """查找赋值语句"""
        results = []
        for ntype in ("assignment", "variable_declaration", "local_variable_declaration"):
            for node in self.find_nodes(tree, ntype):
                results.append(
                    {
                        "line": node.start_point[0] + 1,
                        "column": node.start_point[1],
                        "text": node.text.decode("utf-8", errors="replace") if node.text else "",
                        "node": node,
                    }
                )
        return results

    def find_imports(self, tree: Any) -> list[dict]:
        """查找导入语句"""
        results = []
        for ntype in (
            "import_statement",
            "import_from_statement",
            "import_declaration",
            "package_clause",
        ):
            for node in self.find_nodes(tree, ntype):
                text = node.text.decode("utf-8", errors="replace") if node.text else ""
                results.append(
                    {
                        "module": text,
                        "line": node.start_point[0] + 1,
                        "node": node,
                    }
                )
        return results

    def _extract_call_name(self, call_node: Any) -> str:
        """从调用节点提取函数名"""
        if not call_node.children:
            return ""
        func_node = call_node.children[0]
        if func_node.text:
            return func_node.text.decode("utf-8", errors="replace")
        return func_node.type


# ---- 数据流分析 ----


@dataclass
class DefUseChain:
    """定义-使用链"""

    var_name: str = ""
    def_line: int = 0
    def_location: SourceLocation = field(default_factory=SourceLocation)
    use_locations: list[SourceLocation] = field(default_factory=list)
    is_tainted: bool = False
    taint_source: str = ""


class DataFlowAnalyzer:
    """过程内数据流分析"""

    # 污点源函数
    TAINT_SOURCES = {
        "python": {
            "input",
            "raw_input",
            "request.get",
            "request.form",
            "request.args",
            "request.json",
            "request.data",
            "os.environ.get",
            "sys.argv",
            "open",
            "read",
        },
        "java": {
            "getParameter",
            "getHeader",
            "getCookies",
            "getInputStream",
            "readLine",
            "Scanner.next",
            "BufferedReader.readLine",
        },
        "javascript": {
            "req.body",
            "req.query",
            "req.params",
            "req.headers",
            "process.argv",
            "readline",
            "prompt",
        },
        "go": {
            "r.FormValue",
            "r.URL.Query",
            "r.Body",
            "os.Args",
            "bufio.NewScanner",
            "ioutil.ReadAll",
        },
    }

    # 污点汇函数(危险操作)
    TAINT_SINKS = {
        "python": {
            "exec",
            "eval",
            "os.system",
            "subprocess.call",
            "subprocess.Popen",
            "cursor.execute",
            "render_template_string",
            "pickle.loads",
            "yaml.load",
            "marshal.loads",
        },
        "java": {
            "Runtime.exec",
            "ProcessBuilder",
            "Statement.execute",
            "PreparedStatement.execute",
            "ObjectInputStream.readObject",
            "ScriptEngine.eval",
        },
        "javascript": {
            "eval",
            "Function",
            "child_process.exec",
            "child_process.spawn",
            "innerHTML",
            "document.write",
            "setTimeout",
            "setInterval",
        },
        "go": {"exec.Command", "os.Exec", "sql.Query", "template.HTML", "http.Redirect"},
    }

    def __init__(self) -> None:
        self._ast_analyzer = ASTAnalyzer()

    def analyze(self, source: str, language: Language, file_path: str = "") -> list[DefUseChain]:
        """分析源代码的数据流"""
        tree = self._ast_analyzer.parse(source, language)
        if not tree:
            return []

        chains: list[DefUseChain] = []
        assignments = self._ast_analyzer.find_assignments(tree)
        calls = self._ast_analyzer.find_function_calls(tree)

        source_funcs = self.TAINT_SOURCES.get(language.value, set())
        sink_funcs = self.TAINT_SINKS.get(language.value, set())

        # 构建简单的定义-使用链
        for assign in assignments:
            text = assign.get("text", "")
            line = assign.get("line", 0)

            # 检查赋值右侧是否包含污点源
            is_tainted = any(src in text for src in source_funcs)

            if is_tainted:
                # 提取变量名(简化: 取=号左侧)
                var_name = (
                    text.split("=")[0].strip()
                    if "=" in text
                    else text.split()[0]
                    if text.split()
                    else ""
                )
                var_name = var_name.strip()

                chain = DefUseChain(
                    var_name=var_name,
                    def_line=line,
                    def_location=SourceLocation(
                        file=file_path,
                        line=line,
                        snippet=text[:100],
                    ),
                    is_tainted=True,
                    taint_source=text[:80],
                )

                # 查找该变量在sink中的使用
                for call in calls:
                    call_text = call.get("text", "")
                    call_name = call.get("name", "")
                    if var_name and var_name in call_text:
                        if any(s in call_name for s in sink_funcs):
                            chain.use_locations.append(
                                SourceLocation(
                                    file=file_path,
                                    line=call.get("line", 0),
                                    snippet=call_text[:100],
                                )
                            )

                if chain.use_locations:
                    chains.append(chain)

        return chains


# ---- 内置规则库 ----

# CWE覆盖: Top 25 + OWASP Top 10 2021
BUILTIN_RULES: list[SASTRule] = [
    # CWE-78: OS Command Injection
    SASTRule(
        id="SAST-001",
        name="OS Command Injection",
        severity=Severity.CRITICAL,
        cwe=["CWE-78"],
        description="Dangerous OS command execution function detected",
        languages=[Language.PYTHON, Language.JAVA, Language.JAVASCRIPT, Language.GO],
        patterns=[
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL, target="os.system", description="os.system call"
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL,
                target="subprocess.call",
                description="subprocess with shell",
            ),
            ASTPattern(kind=PatternKind.FUNCTION_CALL, target="exec", description="exec call"),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL,
                target="Runtime.exec",
                description="Java Runtime.exec",
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL, target="child_process.exec", description="Node exec"
            ),
        ],
        fix_suggestion="Use subprocess.run with shell=False and argument list",
        compliance=["OWASP-A03", "MASVS-CODE-4", "CIS-8.3"],
    ),
    # CWE-89: SQL Injection
    SASTRule(
        id="SAST-002",
        name="SQL Injection",
        severity=Severity.CRITICAL,
        cwe=["CWE-89"],
        description="SQL query built with string concatenation or formatting",
        languages=[Language.PYTHON, Language.JAVA, Language.JAVASCRIPT, Language.GO],
        patterns=[
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL, target="execute", description="Raw SQL execute"
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL,
                target="cursor.execute",
                description="DB cursor execute",
            ),
            ASTPattern(kind=PatternKind.FUNCTION_CALL, target="query", description="SQL query"),
        ],
        fix_suggestion="Use parameterized queries with placeholders",
        compliance=["OWASP-A03", "ASVS-V5.3"],
    ),
    # CWE-79: XSS
    SASTRule(
        id="SAST-003",
        name="Cross-Site Scripting (XSS)",
        severity=Severity.HIGH,
        cwe=["CWE-79"],
        description="User input rendered without proper escaping",
        languages=[Language.PYTHON, Language.JAVASCRIPT],
        patterns=[
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL,
                target="render_template_string",
                description="Flask template string",
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL,
                target="innerHTML",
                description="innerHTML assignment",
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL,
                target="document.write",
                description="document.write",
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL, target="Markup", description="Jinja2 Markup unsafe"
            ),
        ],
        fix_suggestion="Use proper HTML escaping (markupsafe.escape or textContent)",
        compliance=["OWASP-A03", "ASVS-V5.3"],
    ),
    # CWE-798: Hardcoded Credentials
    SASTRule(
        id="SAST-004",
        name="Hardcoded Credentials",
        severity=Severity.HIGH,
        cwe=["CWE-798", "CWE-312"],
        description="Passwords, API keys, or secrets hardcoded in source",
        languages=[Language.PYTHON, Language.JAVA, Language.JAVASCRIPT, Language.GO],
        patterns=[
            ASTPattern(
                kind=PatternKind.STRING_LITERAL,
                target=r"(?i)(password|passwd|pwd|secret|api[_-]?key|token|auth)",
                description="Credential-like string assignment",
            ),
        ],
        exclude_functions=["test_", "mock_", "example_", "fixture_"],
        fix_suggestion="Use environment variables or a secrets manager",
        compliance=["OWASP-A07", "MASVS-CRYPTO-2", "PCI-DSS-3.1"],
    ),
    # CWE-502: Deserialization
    SASTRule(
        id="SAST-005",
        name="Insecure Deserialization",
        severity=Severity.CRITICAL,
        cwe=["CWE-502"],
        description="Unsafe deserialization of untrusted data",
        languages=[Language.PYTHON, Language.JAVA],
        patterns=[
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL,
                target="pickle.loads",
                description="Pickle deserialization",
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL, target="pickle.load", description="Pickle file load"
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL, target="yaml.load", description="YAML unsafe load"
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL, target="marshal.loads", description="Marshal loads"
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL,
                target="ObjectInputStream",
                description="Java deserialization",
            ),
        ],
        fix_suggestion="Use yaml.safe_load, json.loads, or validate before deserializing",
        compliance=["OWASP-A08"],
    ),
    # CWE-22: Path Traversal
    SASTRule(
        id="SAST-006",
        name="Path Traversal",
        severity=Severity.HIGH,
        cwe=["CWE-22"],
        description="File path construction from user input without validation",
        languages=[Language.PYTHON, Language.JAVA, Language.JAVASCRIPT, Language.GO],
        patterns=[
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL,
                target="open",
                description="File open with user input",
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL,
                target="os.path.join",
                description="Path join without validation",
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL, target="send_file", description="Flask send_file"
            ),
        ],
        fix_suggestion="Validate and canonicalize file paths, use os.path.realpath",
        compliance=["OWASP-A01", "ASVS-V12.3"],
    ),
    # CWE-327: Broken Crypto
    SASTRule(
        id="SAST-007",
        name="Weak Cryptography",
        severity=Severity.MEDIUM,
        cwe=["CWE-327", "CWE-328"],
        description="Use of weak or deprecated cryptographic algorithms",
        languages=[Language.PYTHON, Language.JAVA, Language.JAVASCRIPT],
        patterns=[
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL, target="hashlib.md5", description="MD5 hash"
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL, target="hashlib.sha1", description="SHA1 hash"
            ),
            ASTPattern(kind=PatternKind.FUNCTION_CALL, target="DES", description="DES encryption"),
            ASTPattern(kind=PatternKind.FUNCTION_CALL, target="RC4", description="RC4 cipher"),
        ],
        fix_suggestion="Use SHA-256+ for hashing, AES-256 for encryption",
        compliance=["MASVS-CRYPTO-1", "ASVS-V6.2"],
    ),
    # CWE-200: Information Exposure
    SASTRule(
        id="SAST-008",
        name="Information Exposure",
        severity=Severity.MEDIUM,
        cwe=["CWE-200", "CWE-209"],
        description="Sensitive information exposed in error messages or logs",
        languages=[Language.PYTHON, Language.JAVA, Language.JAVASCRIPT],
        patterns=[
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL,
                target="traceback.print_exc",
                description="Full traceback exposed",
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL,
                target="e.printStackTrace",
                description="Java stack trace",
            ),
        ],
        fix_suggestion="Log errors internally, return generic messages to users",
        compliance=["OWASP-A04"],
    ),
    # CWE-611: XXE
    SASTRule(
        id="SAST-009",
        name="XML External Entity (XXE)",
        severity=Severity.HIGH,
        cwe=["CWE-611"],
        description="XML parsing without disabling external entities",
        languages=[Language.PYTHON, Language.JAVA],
        patterns=[
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL,
                target="etree.parse",
                description="lxml parse without defuse",
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL, target="XMLParser", description="XML parser"
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL, target="SAXParser", description="SAX parser"
            ),
        ],
        fix_suggestion="Use defusedxml library or disable external entities",
        compliance=["OWASP-A05"],
    ),
    # CWE-918: SSRF
    SASTRule(
        id="SAST-010",
        name="Server-Side Request Forgery (SSRF)",
        severity=Severity.HIGH,
        cwe=["CWE-918"],
        description="HTTP request with user-controlled URL",
        languages=[Language.PYTHON, Language.JAVA, Language.JAVASCRIPT, Language.GO],
        patterns=[
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL,
                target="requests.get",
                description="requests.get with variable URL",
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL,
                target="urllib.request.urlopen",
                description="urllib open",
            ),
            ASTPattern(
                kind=PatternKind.FUNCTION_CALL, target="http.get", description="Node http.get"
            ),
            ASTPattern(kind=PatternKind.FUNCTION_CALL, target="fetch", description="fetch API"),
        ],
        fix_suggestion="Validate and allowlist URLs before making requests",
        compliance=["OWASP-A10"],
    ),
]


# ---- SAST引擎核心 ----


class RuleRegistry:
    """规则注册表"""

    def __init__(self) -> None:
        self._rules: dict[str, SASTRule] = {}
        # 加载内置规则
        for rule in BUILTIN_RULES:
            self.register(rule)

    def register(self, rule: SASTRule) -> None:
        self._rules[rule.id] = rule

    def get(self, rule_id: str) -> Optional[SASTRule]:
        return self._rules.get(rule_id)

    def get_rules_for_language(self, language: Language) -> list[SASTRule]:
        return [
            r
            for r in self._rules.values()
            if r.enabled and (not r.languages or language in r.languages)
        ]

    @property
    def all_rules(self) -> list[SASTRule]:
        return list(self._rules.values())

    @property
    def count(self) -> int:
        return len(self._rules)

    def load_from_yaml(self, yaml_content: dict) -> SASTRule:
        """从YAML(Semgrep格式兼容)加载规则"""
        patterns = []
        for p in yaml_content.get("patterns", []):
            patterns.append(
                ASTPattern(
                    kind=PatternKind(p.get("kind", "function_call")),
                    target=p.get("target", p.get("pattern", "")),
                    query=p.get("query", ""),
                    description=p.get("description", ""),
                )
            )

        langs = []
        for l in yaml_content.get("languages", []):
            try:
                langs.append(Language(l))
            except ValueError:
                pass

        rule = SASTRule(
            id=yaml_content.get("id", f"CUSTOM-{len(self._rules)}"),
            name=yaml_content.get("name", ""),
            severity=Severity(yaml_content.get("severity", "medium")),
            cwe=yaml_content.get("cwe", []),
            description=yaml_content.get("description", ""),
            languages=langs,
            patterns=patterns,
            fix_suggestion=yaml_content.get("fix_suggestion", yaml_content.get("fix", "")),
            compliance=yaml_content.get("compliance", []),
            exclude_paths=yaml_content.get("exclude_paths", []),
            metadata=yaml_content.get("metadata", {}),
        )
        self.register(rule)
        return rule


class SASTEngine:
    """SAST引擎核心"""

    def __init__(self, rule_registry: Optional[RuleRegistry] = None) -> None:
        self._registry = rule_registry or RuleRegistry()
        self._ast_analyzer = ASTAnalyzer()
        self._data_flow = DataFlowAnalyzer()

    @property
    def registry(self) -> RuleRegistry:
        return self._registry

    @property
    def supported_languages(self) -> list[Language]:
        return self._ast_analyzer.supported_languages

    def scan_source(
        self,
        source: str,
        language: Language,
        file_path: str = "<stdin>",
        rule_ids: Optional[list[str]] = None,
    ) -> ScanResult:
        """扫描单个源文件"""
        start = time.time()
        result = ScanResult(language=language, files_scanned=1)

        # 获取适用规则
        if rule_ids:
            rules = [r for rid in rule_ids if (r := self._registry.get(rid))]
        else:
            rules = self._registry.get_rules_for_language(language)

        result.rules_applied = len(rules)

        # 解析AST
        tree = self._ast_analyzer.parse(source, language)
        if not tree:
            # tree-sitter core may be installed without language packs. Old path
            # returned 0 findings after a parse error, which is a silent capability
            # hole. Fail-closed honesty: deterministic regex fallback still reports
            # high-confidence dangerous patterns and labels the degraded mode.
            result.errors.append(
                f"tree_sitter_language_unavailable:{language.value}; using_regex_fallback"
            )
            source_text = (
                source if isinstance(source, str) else source.decode("utf-8", errors="replace")
            )
            result.findings.extend(
                self._regex_fallback_scan(source_text, language, file_path, rules)
            )
            result.scan_time_ms = (time.time() - start) * 1000
            return result

        source_lines = (
            source.split("\n")
            if isinstance(source, str)
            else source.decode("utf-8", errors="replace").split("\n")
        )

        # 应用规则
        for rule in rules:
            findings = self._apply_rule(rule, tree, source_lines, file_path, language)
            result.findings.extend(findings)

        # 数据流分析 (查找 taint source → sink)
        df_findings = self._check_data_flow(source, language, file_path)
        result.findings.extend(df_findings)

        # 去重
        seen = set()
        unique = []
        for f in result.findings:
            if f.fingerprint not in seen:
                seen.add(f.fingerprint)
                unique.append(f)
        result.findings = unique

        result.scan_time_ms = (time.time() - start) * 1000
        return result

    def _regex_fallback_scan(
        self,
        source: str,
        language: Language,
        file_path: str,
        rules: list[SASTRule],
    ) -> list[SASTFinding]:
        """Deterministic high-confidence fallback when AST language packs are absent.

        Matches rule pattern targets as text only, with reduced confidence.
        Does not fabricate AST evidence.
        """
        findings: list[SASTFinding] = []
        lines = source.splitlines()
        for rule in rules:
            for pattern in rule.patterns:
                target = (pattern.target or "").strip()
                if not target:
                    continue
                if pattern.kind == PatternKind.STRING_LITERAL:
                    try:
                        regex = re.compile(target, re.IGNORECASE)
                    except re.error:
                        continue
                    for lineno, line in enumerate(lines, 1):
                        if regex.search(line) and len(line.strip()) > 8:
                            if self._should_exclude(
                                rule,
                                {"text": line, "line": lineno},
                                file_path,
                            ):
                                continue
                            findings.append(
                                self._fallback_finding(
                                    rule, pattern, file_path, language, lineno, line
                                )
                            )
                    continue

                for lineno, line in enumerate(lines, 1):
                    if target in line:
                        if self._should_exclude(
                            rule,
                            {"text": line, "line": lineno},
                            file_path,
                        ):
                            continue
                        findings.append(
                            self._fallback_finding(rule, pattern, file_path, language, lineno, line)
                        )
        seen: set[str] = set()
        unique: list[SASTFinding] = []
        for f in findings:
            if f.fingerprint not in seen:
                seen.add(f.fingerprint)
                unique.append(f)
        return unique

    @staticmethod
    def _fallback_finding(
        rule: SASTRule,
        pattern: ASTPattern,
        file_path: str,
        language: Language,
        line: int,
        snippet: str,
    ) -> SASTFinding:
        return SASTFinding(
            rule_id=rule.id,
            rule_name=rule.name,
            severity=rule.severity,
            location=SourceLocation(
                file=file_path,
                line=line,
                column=0,
                end_line=line,
                end_column=0,
                snippet=snippet.strip()[:200],
            ),
            message=(
                f"{rule.name}: {pattern.description or pattern.target} "
                f"at line {line} [regex_fallback]"
            ),
            cwe=list(rule.cwe),
            confidence=0.55,
            fix_suggestion=rule.fix_suggestion,
            language=language,
            compliance=list(rule.compliance),
        )

    def scan_file(self, file_path: str | Path, language: Optional[Language] = None) -> ScanResult:
        """扫描文件"""
        path = Path(file_path)
        if not path.exists():
            return ScanResult(errors=[f"File not found: {file_path}"])

        if language is None:
            language = detect_language(path)

        source = path.read_text(encoding="utf-8", errors="replace")
        return self.scan_source(source, language, str(path))

    def scan_directory(
        self,
        dir_path: str | Path,
        language: Optional[Language] = None,
        exclude_patterns: Optional[list[str]] = None,
    ) -> ScanResult:
        """扫描目录"""
        path = Path(dir_path)
        if not path.is_dir():
            return ScanResult(errors=[f"Not a directory: {dir_path}"])

        exclude = set(exclude_patterns or [])
        exclude.update(
            {"__pycache__", "node_modules", ".git", "venv", ".venv", "build", "dist", ".eggs"}
        )

        combined = ScanResult()
        start = time.time()

        extensions = _lang_extensions(language) if language else _all_extensions()

        for ext in extensions:
            for fpath in path.rglob(f"*{ext}"):
                # 排除路径
                if any(ex in str(fpath) for ex in exclude):
                    continue
                file_lang = language or detect_language(fpath)
                result = self.scan_source(
                    fpath.read_text(encoding="utf-8", errors="replace"), file_lang, str(fpath)
                )
                combined.findings.extend(result.findings)
                combined.files_scanned += 1
                combined.rules_applied = max(combined.rules_applied, result.rules_applied)
                combined.errors.extend(result.errors)

        combined.scan_time_ms = (time.time() - start) * 1000
        return combined

    def _apply_rule(
        self, rule: SASTRule, tree: Any, source_lines: list[str], file_path: str, language: Language
    ) -> list[SASTFinding]:
        """应用单条规则"""
        findings = []

        for pattern in rule.patterns:
            matches = self._match_pattern(pattern, tree, source_lines, language)
            for match in matches:
                # 排除过滤
                if self._should_exclude(rule, match, file_path):
                    continue

                line = match.get("line", 0)
                snippet = source_lines[line - 1].strip() if 0 < line <= len(source_lines) else ""

                finding = SASTFinding(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    location=SourceLocation(
                        file=file_path,
                        line=line,
                        column=match.get("column", 0),
                        end_line=match.get("end_line", line),
                        end_column=match.get("end_column", 0),
                        snippet=snippet,
                    ),
                    message=f"{rule.name}: {pattern.description} at line {line}",
                    cwe=rule.cwe,
                    fix_suggestion=rule.fix_suggestion,
                    language=language,
                    compliance=rule.compliance,
                )
                findings.append(finding)

        return findings

    def _match_pattern(
        self, pattern: ASTPattern, tree: Any, source_lines: list[str], language: Language
    ) -> list[dict]:
        """匹配AST模式"""
        matches = []

        if pattern.kind == PatternKind.FUNCTION_CALL:
            calls = self._ast_analyzer.find_function_calls(tree, pattern.target)
            matches.extend(calls)

        elif pattern.kind == PatternKind.STRING_LITERAL:
            strings = self._ast_analyzer.find_string_literals(tree)
            regex = re.compile(pattern.target, re.IGNORECASE) if pattern.target else None
            for s in strings:
                if regex and regex.search(s.get("value", "")):
                    # 排除短字符串和测试文件
                    val = s.get("value", "")
                    if len(val) > 8:  # 短字符串不太可能是真正的密钥
                        matches.append(s)

        elif pattern.kind == PatternKind.ASSIGNMENT:
            assigns = self._ast_analyzer.find_assignments(tree)
            for a in assigns:
                if pattern.target and pattern.target in a.get("text", ""):
                    matches.append(a)

        elif pattern.kind == PatternKind.IMPORT:
            imports = self._ast_analyzer.find_imports(tree)
            for imp in imports:
                if pattern.target and pattern.target in imp.get("module", ""):
                    matches.append(imp)

        return matches

    def _check_data_flow(
        self, source: str, language: Language, file_path: str
    ) -> list[SASTFinding]:
        """数据流分析: source→sink检测"""
        findings = []
        chains = self._data_flow.analyze(source, language, file_path)

        for chain in chains:
            for use_loc in chain.use_locations:
                finding = SASTFinding(
                    rule_id="SAST-DF-001",
                    rule_name="Tainted Data Flow to Sink",
                    severity=Severity.HIGH,
                    location=use_loc,
                    message=(
                        f"Tainted data from '{chain.var_name}' "
                        f"(defined at line {chain.def_line}) "
                        f"flows to dangerous sink"
                    ),
                    cwe=["CWE-20", "CWE-74"],
                    data_flow=[chain.def_location, use_loc],
                    language=language,
                )
                findings.append(finding)

        return findings

    def _should_exclude(self, rule: SASTRule, match: dict, file_path: str) -> bool:
        """检查是否应排除匹配"""
        # 路径排除
        for ep in rule.exclude_paths:
            if ep in file_path:
                return True
        # 函数名排除
        for ef in rule.exclude_functions:
            text = match.get("text", "")
            if ef in text:
                return True
        return False


# ---- 辅助函数 ----


def detect_language(path: Path) -> Language:
    """根据文件扩展名检测语言"""
    ext_map = {
        ".py": Language.PYTHON,
        ".pyw": Language.PYTHON,
        ".java": Language.JAVA,
        ".js": Language.JAVASCRIPT,
        ".jsx": Language.JAVASCRIPT,
        ".mjs": Language.JAVASCRIPT,
        ".ts": Language.JAVASCRIPT,
        ".tsx": Language.JAVASCRIPT,
        ".go": Language.GO,
    }
    return ext_map.get(path.suffix.lower(), Language.UNKNOWN)


def _lang_extensions(language: Optional[Language]) -> list[str]:
    if not language:
        return _all_extensions()
    return {
        Language.PYTHON: [".py"],
        Language.JAVA: [".java"],
        Language.JAVASCRIPT: [".js", ".jsx", ".mjs", ".ts", ".tsx"],
        Language.GO: [".go"],
    }.get(language, [])


def _all_extensions() -> list[str]:
    return [".py", ".java", ".js", ".jsx", ".mjs", ".ts", ".tsx", ".go"]


# ---- 便捷函数 ----


def create_engine(custom_rules: Optional[list[dict]] = None) -> SASTEngine:
    """创建SAST引擎实例"""
    registry = RuleRegistry()
    if custom_rules:
        for rule_dict in custom_rules:
            registry.load_from_yaml(rule_dict)
    return SASTEngine(registry)


def quick_scan(source: str, language: str = "python") -> ScanResult:
    """快速扫描源代码"""
    engine = create_engine()
    lang = Language(language) if language in [l.value for l in Language] else Language.PYTHON
    return engine.scan_source(source, lang)


def scan_file(file_path: str) -> ScanResult:
    """扫描单个文件"""
    engine = create_engine()
    return engine.scan_file(file_path)


def scan_directory(dir_path: str, language: Optional[str] = None) -> ScanResult:
    """扫描目录"""
    engine = create_engine()
    lang = Language(language) if language else None
    return engine.scan_directory(dir_path, lang)
