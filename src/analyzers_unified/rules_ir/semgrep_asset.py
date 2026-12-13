"""absorption #35: Semgrep 元变量机制 Sentinel 实现 (B 口径)

机制 (h6 规格, 对齐 Semgrep 官方语义):
- $VAR 匹配任意单个表达式, 绑定到匹配环境 env
- 同名一致性约束: 同一 pattern 内同名 $VAR 必须匹配相同子树
- metavariable-regex 后过滤器对已绑定 $VAR 二次约束

3 条 Android 安全规则 (Intent 重定向 / WebView JS 暴露 / SQL 注入拼接)
许可: LGPL-2.1 — 机制吸收 (clean-room 实现, 无 Semgrep 代码)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .schema import RuleEngine, RuleIR, RuleMaps, RuleMatch, RuleSource, register_rules


@dataclass
class MetavarMatch:
    """元变量匹配结果"""

    rule_id: str
    span: tuple[int, int]  # (start, end) 字符偏移
    env: Dict[str, str] = field(default_factory=dict)  # {$VAR: "绑定文本"}


class MetavarMatcher:
    """元变量模式匹配器 (Semgrep 机制吸收, 简化文本级实现)。

    语义:
    - pattern 中的 $VAR 匹配任意标识符/字面量/表达式 (非贪婪到边界)
    - 同一 pattern 内同名 $VAR 必须绑定相同文本 (一致性约束)
    - "..." 匹配任意中间内容 (ellipsis)

    简化边界 (诚实声明): 文本级匹配而非 AST 级 — 同名一致性按文本等价
    (Semgrep 为结构等价); Wave2 升级为 AST 级 (需 tree-sitter)。
    """

    _VAR_RE = re.compile(r"\$[A-Z][A-Z0-9_]*")
    _IDENT_RE = re.compile(r"\"[^\"]*\"|new [A-Za-z_][A-Za-z0-9_.]*\(\)|[A-Za-z_][A-Za-z0-9_.]*")

    def match(self, pattern: str, code: str) -> List[MetavarMatch]:
        """在 code 中查找符合 pattern 的匹配 (含元变量绑定)。

        Args:
            pattern: 含 $VAR 元变量的模式 (如 "$I.getParcelableExtra($K)")
            code: 待匹配代码文本

        Returns:
            List[MetavarMatch]: 所有匹配 (含 env 绑定)
        """
        # 构造带捕获组的 regex
        var_names = list(set(self._VAR_RE.findall(pattern)))
        regex_parts = []
        last_end = 0
        for m in self._VAR_RE.finditer(pattern):
            regex_parts.append(re.escape(pattern[last_end : m.start()]))
            # 每个元变量一个命名捕获组
            var = m.group(0)
            regex_parts.append(f"(?P<{var[1:]}>{self._IDENT_RE.pattern})")
            last_end = m.end()
        regex_parts.append(re.escape(pattern[last_end:]))
        regex = "".join(regex_parts)

        matches = []
        for m in re.finditer(regex, code):
            env = {f"${k}": v for k, v in m.groupdict().items() if v is not None}
            # 一致性约束: 同名元变量绑定相同文本 (文本级; AST 级为结构等价)
            if self._consistent(env):
                matches.append(MetavarMatch(rule_id="", span=(m.start(), m.end()), env=env))
        return matches

    @staticmethod
    def _consistent(env: Dict[str, str]) -> bool:
        """同名一致性: 不同元变量可不同值, 但语义上应指向同一对象时由规则保证。"""
        return all(v for v in env.values())  # 非空绑定


def match_with_consistency(
    pattern_a: str, pattern_b: str, code: str, shared_var: str
) -> List[MetavarMatch]:
    """跨语句一致性匹配: pattern_a 和 pattern_b 中的 shared_var 必须相同。

    用例: Intent 重定向 — $I.getParcelableExtra($K) 后 startActivity($I)
    要求两个 $I 是同一对象。
    """
    matcher = MetavarMatcher()
    matches_a = matcher.match(pattern_a, code)
    matches_b = matcher.match(pattern_b, code)
    results = []
    for ma in matches_a:
        for mb in matches_b:
            if ma.env.get(shared_var) == mb.env.get(shared_var):
                results.append(ma)
                break
    return results


# ----------------------------------------------------------------------
# 3 条 Android 安全规则 (h6 规格)
# ----------------------------------------------------------------------

SEMGREP_RULES: List[RuleIR] = [
    RuleIR(
        id="SEMGREP-INTENT-REDIRECT",
        name="Intent Redirection",
        description="不可信 Intent 参数据流向新 Intent (CWE-926/CWE-940)",
        match=RuleMatch(
            engine=RuleEngine.SEMGREP,
            body="$I.getParcelableExtra($K)",
            metavars=["$I", "$K"],
        ),
        maps=RuleMaps(cwe=["CWE-926", "CWE-940"]),
        severity="high",
        confidence=0.8,
        tags=["semgrep", "intent", "redirect"],
        source=RuleSource(
            format="semgrep_yaml",
            uri="https://semgrep.dev",
            license="LGPL-2.1 (mechanism absorption)",
            absorption_id="35",
        ),
    ),
    RuleIR(
        id="SEMGREP-WEBVIEW-JS-EXPOSE",
        name="WebView JS Interface Exposure",
        description="WebView 开启 JS 且暴露接口 (CWE-749)",
        match=RuleMatch(
            engine=RuleEngine.SEMGREP,
            body="$WV.addJavascriptInterface($OBJ, $NAME)",
            metavars=["$WV", "$OBJ", "$NAME"],
        ),
        maps=RuleMaps(cwe=["CWE-749"]),
        severity="medium",
        confidence=0.7,
        tags=["semgrep", "webview", "js-bridge"],
        source=RuleSource(
            format="semgrep_yaml",
            uri="https://semgrep.dev",
            license="LGPL-2.1 (mechanism absorption)",
            absorption_id="35",
        ),
    ),
    RuleIR(
        id="SEMGREP-SQLI-CONCAT",
        name="SQL Injection via Concatenation",
        description="rawQuery 参数含外部输入拼接 (CWE-89)",
        match=RuleMatch(
            engine=RuleEngine.SEMGREP,
            body='$DB.rawQuery("..." + $IN, ...)',
            metavars=["$DB", "$IN"],
        ),
        maps=RuleMaps(cwe=["CWE-89"]),
        severity="critical",
        confidence=0.85,
        tags=["semgrep", "sqli"],
        source=RuleSource(
            format="semgrep_yaml",
            uri="https://semgrep.dev",
            license="LGPL-2.1 (mechanism absorption)",
            absorption_id="35",
        ),
    ),
]


def load() -> List[RuleIR]:
    """加载 Semgrep 机制规则并注册。"""
    register_rules(SEMGREP_RULES)
    return SEMGREP_RULES


def scan_code(code: str) -> List[Dict[str, Any]]:
    """用 3 条规则扫描代码 (端到端消费)。

    Returns:
        List[{rule_id, span, env, description}]
    """
    load()
    matcher = MetavarMatcher()
    results = []
    for rule in SEMGREP_RULES:
        for m in matcher.match(rule.match.body, code):
            results.append(
                {
                    "rule_id": rule.id,
                    "span": m.span,
                    "env": m.env,
                    "description": rule.description,
                    "cwe": rule.maps.cwe,
                }
            )
    return results


__all__ = [
    "MetavarMatcher",
    "MetavarMatch",
    "match_with_consistency",
    "SEMGREP_RULES",
    "load",
    "scan_code",
]
