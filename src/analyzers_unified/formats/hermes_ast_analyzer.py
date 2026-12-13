"""Hermes 字符串表安全 AST 分析 — C-M13 残余（c75）。

对 analyze_hermes_deep（C-M14-FULL）的字符串表产物做安全模式分析,
形成「样本→反编译→AST」闭环（c73 think_round3 设计）:

- secret 候选分级: 排除 React/Expo 框架噪声（错误消息/文档 URL/
  开发者提示）, 保留真实凭证形态（长随机串/已知 key 前缀）
- URL 风险分类: cleartext http / localhost 调试 / 通配符模式
- 模块供应链指纹: react-native-* 模块名提取

反欺骗铁律: 输入为空或解析失败时 backend_status=unavailable。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List

from src.analyzers_unified.formats.hermes_deep_analyzer import HermesDeepResult


# 框架噪声模式（React/Expo 运行时错误消息与开发者提示, 非凭证）
_FRAMEWORK_NOISE_RE = re.compile(
    r"(Expected a JSON|Error encountered|doesn't seem to be linked|"
    r"Make sure|See https?://|Read more|documentation|troubleshooting|"
    r"not supported|Falling back|received body|received:|"
    r"SECRET_DO_NOT_PASS_THIS_OR_YOU_WILL_BE_FIRED|Secret value|"
    r"need a physical device|simulator)",
    re.I,
)
# 真实凭证形态: 已知 key 前缀或 ≥20 字符的高熵串
_KEY_PREFIX_RE = re.compile(r"^(AKIA|AIza|ghp_|gho_|sk-|xoxb-|xoxp-|eyJ)")
_HIGH_ENTROPY_RE = re.compile(r"^[A-Za-z0-9_\-+/=]{20,}$")
# 模块名（从模块描述串提取 react-native-xxx）
_MODULE_NAME_RE = re.compile(r"(react-native-[a-z0-9\-]+)")


@dataclass
class HermesAstResult:
    """HBC 字符串表安全分析结果。"""

    backend_status: str = "unavailable"
    secret_findings: List[Dict[str, str]] = field(default_factory=list)
    url_risks: List[Dict[str, str]] = field(default_factory=list)
    module_fingerprints: List[str] = field(default_factory=list)
    noise_filtered: int = 0
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "backend_status": self.backend_status,
            "secret_findings": self.secret_findings,
            "url_risks": self.url_risks,
            "module_fingerprints": self.module_fingerprints,
            "noise_filtered": self.noise_filtered,
            "error": self.error,
        }


def _classify_secret(s: str) -> str | None:
    """分级单个 secret 候选; 返回 None 表示框架噪声。"""
    if _FRAMEWORK_NOISE_RE.search(s):
        return None
    if _KEY_PREFIX_RE.match(s):
        return "known_key_format"
    if _HIGH_ENTROPY_RE.match(s) and not s.isalpha():
        return "high_entropy_string"
    if re.search(r"(password|api[_-]?key|token)\s*[:=]", s, re.I):
        return "assignment_pattern"
    return None


def _classify_url(u: str) -> str | None:
    """分级单个 URL; 返回 None 表示无风险。debug 判定优先于 cleartext。"""
    if "localhost" in u or "127.0.0.1" in u or "10.0.2.2" in u:
        return "debug_endpoint"
    if u.startswith("http://") and u not in ("http://", "http://*", "http://hostname/"):
        return "cleartext_http"
    return None


def analyze_hermes_strings(deep: HermesDeepResult) -> HermesAstResult:
    """对 C-M14-FULL 产出做安全模式分析（AST 层）。"""
    result = HermesAstResult()
    if deep.backend_status != "real":
        result.error = f"upstream unavailable: {deep.error or 'not parsed'}"
        return result

    result.backend_status = "real"

    # secret 分级（从 secret_candidates + 全字符串表扫凭证形态）
    seen: set[str] = set()
    for s in deep.secret_candidates:
        cls = _classify_secret(s)
        if cls is None:
            result.noise_filtered += 1
            continue
        if s not in seen:
            seen.add(s)
            result.secret_findings.append({"value_head": s[:40], "class": cls})
    # 全字符串表补扫（secret_candidates 只是关键词命中）
    for s in getattr(deep, "_all_strings", []) or []:
        if _KEY_PREFIX_RE.match(s) and s not in seen:
            seen.add(s)
            result.secret_findings.append({"value_head": s[:40], "class": "known_key_format"})

    # URL 风险
    for u in deep.urls:
        risk = _classify_url(u)
        if risk:
            result.url_risks.append({"url": u[:100], "risk": risk})

    # 模块指纹
    mods: set[str] = set()
    for m in deep.modules:
        for name in _MODULE_NAME_RE.findall(m):
            mods.add(name)
    result.module_fingerprints = sorted(mods)[:50]

    return result
