"""
Rule DSL — 专用规则语言
========================

对标: Semgrep规则语言, CodeQL查询语言
目标: 提供专用规则描述语言，降低规则编写门槛
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum


logger = logging.getLogger(__name__)


class DSLTokenType(StrEnum):
    KEYWORD = "keyword"
    IDENTIFIER = "identifier"
    STRING = "string"
    NUMBER = "number"
    PUNCTUATION = "punctuation"
    COMMENT = "comment"
    EOF = "eof"


class DSLKeyword(StrEnum):
    RULE = "rule"
    MATCH = "match"
    SEVERITY = "severity"
    CWE = "cwe"
    LANGUAGE = "language"
    MESSAGE = "message"
    REMEDIATION = "remediation"
    PATTERNS = "patterns"
    EXCLUDE = "exclude"
    METADATA = "metadata"
    TAGS = "tags"
    ENABLE = "enable"


@dataclass
class DSLToken:
    token_type: DSLTokenType
    value: str
    line: int = 0
    column: int = 0


@dataclass
class DSLError:
    message: str
    line: int = 0
    column: int = 0


@dataclass
class ParsedRule:
    rule_id: str = ""
    name: str = ""
    severity: str = "medium"
    cwe_id: str = ""
    language: str = ""
    message: str = ""
    remediation: str = ""
    patterns: list[str] = field(default_factory=list)
    excludes: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, str] = field(default_factory=dict)
    enabled: bool = True
    errors: list[DSLError] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        return len(self.errors) == 0 and bool(self.rule_id) and bool(self.patterns)


class RuleDSLLexer:
    """规则DSL词法分析器"""

    KEYWORDS = {k.value for k in DSLKeyword}

    def __init__(self) -> None:
        self.tokens: list[DSLToken] = []
        self.errors: list[DSLError] = []

    def tokenize(self, source: str) -> list[DSLToken]:
        self.tokens = []
        self.errors = []
        line = 1
        column = 1
        i = 0

        while i < len(source):
            char = source[i]

            if char == "\n":
                line += 1
                column = 1
                i += 1
                continue

            if char in " \t\r":
                column += 1
                i += 1
                continue

            if char == "#":
                while i < len(source) and source[i] != "\n":
                    i += 1
                continue

            if char == '"':
                start_col = column
                i += 1
                value = ""
                while i < len(source) and source[i] != '"':
                    if source[i] == "\\" and i + 1 < len(source):
                        value += source[i + 1]
                        i += 2
                    else:
                        value += source[i]
                        i += 1
                i += 1
                self.tokens.append(DSLToken(DSLTokenType.STRING, value, line, start_col))
                column += len(value) + 2
                continue

            if char.isdigit():
                start_col = column
                value = ""
                while i < len(source) and source[i].isdigit():
                    value += source[i]
                    i += 1
                self.tokens.append(DSLToken(DSLTokenType.NUMBER, value, line, start_col))
                column += len(value)
                continue

            if char.isalpha() or char == "_":
                start_col = column
                value = ""
                while i < len(source) and (source[i].isalnum() or source[i] == "_"):
                    value += source[i]
                    i += 1
                if value in self.KEYWORDS:
                    self.tokens.append(DSLToken(DSLTokenType.KEYWORD, value, line, start_col))
                else:
                    self.tokens.append(DSLToken(DSLTokenType.IDENTIFIER, value, line, start_col))
                column += len(value)
                continue

            if char in "{}[]:,=<>!&|.":
                self.tokens.append(DSLToken(DSLTokenType.PUNCTUATION, char, line, column))
                i += 1
                column += 1
                continue

            self.errors.append(DSLError(f"Unexpected character: {char}", line, column))
            i += 1
            column += 1

        self.tokens.append(DSLToken(DSLTokenType.EOF, "", line, column))
        return self.tokens


class RuleDSLParser:
    """规则DSL语法分析器"""

    def __init__(self) -> None:
        self.tokens: list[DSLToken] = []
        self.pos = 0
        self.errors: list[DSLError] = []

    def parse(self, source: str) -> ParsedRule:
        lexer = RuleDSLLexer()
        self.tokens = lexer.tokenize(source)
        self.errors = list(lexer.errors)
        self.pos = 0

        rule = ParsedRule()

        if self._peek() and self._peek().value == DSLKeyword.RULE.value:
            self._advance()
            if self._peek() and self._peek().token_type == DSLTokenType.IDENTIFIER:
                rule.rule_id = self._advance().value

            if self._peek() and self._peek().value == "{":
                self._advance()
                self._parse_rule_body(rule)

        rule.errors = self.errors + lexer.errors
        return rule

    def _peek(self) -> DSLToken | None:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def _advance(self) -> DSLToken:
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def _parse_rule_body(self, rule: ParsedRule) -> None:
        while (
            self._peek()
            and self._peek().value != "}"
            and self._peek().token_type != DSLTokenType.EOF
        ):
            token = self._peek()

            if token.value == DSLKeyword.SEVERITY.value:
                self._advance()
                if self._peek() and self._peek().value == ":":
                    self._advance()
                    if self._peek():
                        rule.severity = self._advance().value
            elif token.value == DSLKeyword.CWE.value:
                self._advance()
                if self._peek() and self._peek().value == ":":
                    self._advance()
                    if self._peek() and self._peek().token_type == DSLTokenType.STRING:
                        rule.cwe_id = self._advance().value
            elif token.value == DSLKeyword.LANGUAGE.value:
                self._advance()
                if self._peek() and self._peek().value == ":":
                    self._advance()
                    if self._peek() and self._peek().token_type == DSLTokenType.STRING:
                        rule.language = self._advance().value
            elif token.value == DSLKeyword.MESSAGE.value:
                self._advance()
                if self._peek() and self._peek().value == ":":
                    self._advance()
                    if self._peek() and self._peek().token_type == DSLTokenType.STRING:
                        rule.message = self._advance().value
            elif token.value == DSLKeyword.REMEDIATION.value:
                self._advance()
                if self._peek() and self._peek().value == ":":
                    self._advance()
                    if self._peek() and self._peek().token_type == DSLTokenType.STRING:
                        rule.remediation = self._advance().value
            elif token.value == DSLKeyword.PATTERNS.value:
                self._advance()
                if self._peek() and self._peek().value == ":":
                    self._advance()
                    if self._peek() and self._peek().value == "[":
                        self._advance()
                        while self._peek() and self._peek().value != "]":
                            if self._peek().token_type == DSLTokenType.STRING:
                                rule.patterns.append(self._advance().value)
                            else:
                                self._advance()
                        if self._peek() and self._peek().value == "]":
                            self._advance()
            elif token.value == DSLKeyword.EXCLUDE.value:
                self._advance()
                if self._peek() and self._peek().value == ":":
                    self._advance()
                    if self._peek() and self._peek().value == "[":
                        self._advance()
                        while self._peek() and self._peek().value != "]":
                            if self._peek().token_type == DSLTokenType.STRING:
                                rule.excludes.append(self._advance().value)
                            else:
                                self._advance()
                        if self._peek() and self._peek().value == "]":
                            self._advance()
            elif token.value == DSLKeyword.TAGS.value:
                self._advance()
                if self._peek() and self._peek().value == ":":
                    self._advance()
                    if self._peek() and self._peek().value == "[":
                        self._advance()
                        while self._peek() and self._peek().value != "]":
                            if self._peek().token_type == DSLTokenType.STRING:
                                rule.tags.append(self._advance().value)
                            else:
                                self._advance()
                        if self._peek() and self._peek().value == "]":
                            self._advance()
            elif token.value == DSLKeyword.ENABLE.value:
                self._advance()
                if self._peek() and self._peek().value == ":":
                    self._advance()
                    if self._peek():
                        val = self._advance().value
                        rule.enabled = val.lower() in ("true", "1", "yes")
            else:
                self._advance()

        if self._peek() and self._peek().value == "}":
            self._advance()


class RuleDSLCompiler:
    """规则DSL编译器"""

    def compile(self, parsed: ParsedRule) -> dict:
        if not parsed.is_valid:
            return {"valid": False, "errors": [e.message for e in parsed.errors]}

        compiled_patterns = []
        for pattern in parsed.patterns:
            try:
                compiled_patterns.append(
                    {"pattern": pattern, "regex": re.compile(pattern, re.MULTILINE)}
                )
            except re.error as e:
                parsed.errors.append(DSLError(f"Invalid regex '{pattern}': {e}"))

        return {
            "valid": len(parsed.errors) == 0,
            "rule_id": parsed.rule_id,
            "severity": parsed.severity,
            "cwe_id": parsed.cwe_id,
            "language": parsed.language,
            "message": parsed.message,
            "remediation": parsed.remediation,
            "patterns": compiled_patterns,
            "excludes": parsed.excludes,
            "tags": parsed.tags,
            "enabled": parsed.enabled,
            "errors": [e.message for e in parsed.errors],
        }

    def compile_to_python(self, parsed: ParsedRule) -> str:
        if not parsed.is_valid:
            return f"# Invalid rule: {parsed.errors}"
        patterns_repr = repr(parsed.patterns)
        return f'''def rule_{parsed.rule_id}(content: str) -> list[dict]:
    """{parsed.message}"""
    import re
    findings = []
    patterns = {patterns_repr}
    for pattern in patterns:
        for match in re.finditer(pattern, content, re.MULTILINE):
            line = content[:match.start()].count("\\n") + 1
            findings.append({{
                "rule_id": "{parsed.rule_id}",
                "cwe_id": "{parsed.cwe_id}",
                "severity": "{parsed.severity}",
                "line": line,
                "match": match.group(),
                "message": "{parsed.message}",
                "remediation": "{parsed.remediation}",
            }})
    return findings
'''


class RuleDSL:
    """规则DSL主入口"""

    def __init__(self) -> None:
        self.parser = RuleDSLParser()
        self.compiler = RuleDSLCompiler()

    def parse(self, source: str) -> ParsedRule:
        return self.parser.parse(source)

    def compile(self, source: str) -> dict:
        parsed = self.parse(source)
        return self.compiler.compile(parsed)

    def compile_to_python(self, source: str) -> str:
        parsed = self.parse(source)
        return self.compiler.compile_to_python(parsed)

    def validate(self, source: str) -> tuple[bool, list[str]]:
        compiled = self.compile(source)
        return compiled["valid"], compiled.get("errors", [])

    @classmethod
    def example_rule(cls) -> str:
        """示例规则"""
        return (
            "rule sql_injection {\n"
            "    severity: high\n"
            '    cwe: "CWE-89"\n'
            '    language: "python"\n'
            '    message: "SQL injection vulnerability"\n'
            '    remediation: "Use parameterized queries"\n'
            "    patterns: [\n"
            '        "execute_query_with_input"\n'
            "    ]\n"
            "    exclude: [\n"
            '        "test_file"\n'
            "    ]\n"
            '    tags: ["sast", "injection"]\n'
            "    enable: true\n"
            "}\n"
        )
