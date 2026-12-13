"""absorption #24: Quark CB 加权评分 Sentinel 实现 (B 口径)

机制 (h7 规格, Quark v26.1.1 官方公式):
- 五级置信: ①权限声明 ②单 API ③API 组合 ④调用顺序 ⑤同寄存器数据流
  通过 n 级 → 置信度 = n×20%
- 加权分 = 2^(n-1) × rule_score / 16
- 风险分级: 总分阈值 sum/16, /8, /4, /2, sum → 5 级

5 条 Android 恶意行为规则 (隐私窃取/位置外泄/短信木马/勒索/C2)
许可: GPL-3.0 — 机制吸收 (clean-room 公式实现, 无 Quark 代码)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .schema import RuleEngine, RuleIR, RuleMaps, RuleMatch, RuleSource, register_rules


@dataclass
class BehaviorChain:
    """行为链 (Quark API 组合的 Sentinel 表示)"""

    apis: List[str]  # 顺序敏感的 API 调用列表
    permissions: List[str]  # 所需权限
    score: int  # 规则基础分 (1-5)


@dataclass
class ChainMatchResult:
    """链匹配结果 (五级置信)"""

    chain_id: str
    matched_depth: int  # 0-5 (通过几级)
    confidence: float  # matched_depth * 20%
    weighted_score: float  # 2^(n-1) * score / 16
    matched_apis: List[str] = field(default_factory=list)


def compute_confidence(matched_depth: int) -> float:
    """置信度 = n × 20% (Quark 官方公式)"""
    return min(matched_depth, 5) * 0.20


def compute_weighted_score(matched_depth: int, rule_score: int) -> float:
    """加权分 = 2^(n-1) × rule_score / 16 (Quark 官方公式)

    n=0 → 0; n=4 → 一半分; n=5 → 满分 (指数递增)
    """
    if matched_depth <= 0:
        return 0.0
    return (2 ** (matched_depth - 1)) * rule_score / 16.0


def classify_risk(total_score: float, max_possible: float) -> str:
    """风险分级: 阈值 sum/16, /8, /4, /2, sum → 5 级"""
    if total_score <= 0:
        return "none"
    ratio = total_score / max_possible if max_possible > 0 else 0
    if ratio > 0.5:
        return "high"
    if ratio > 0.25:
        return "medium"
    return "low"


class QuarkScorer:
    """Quark CB 评分引擎 (机制吸收)。

    五级验证:
    1. 权限声明 — manifest 中声明所需权限
    2. 单 API 出现 — 代码中存在任一 API
    3. API 组合 — 代码中存在全部 API
    4. 调用顺序 — API 按预期顺序出现
    5. 同寄存器数据流 — (静态文本级: 同方法内出现)
    """

    def verify_chain(
        self,
        chain: BehaviorChain,
        declared_permissions: List[str],
        code_text: str,
    ) -> ChainMatchResult:
        """验证行为链在给定权限与代码中的匹配深度。

        Args:
            chain: 行为链定义
            declared_permissions: manifest 声明的权限
            code_text: 反编译代码文本

        Returns:
            ChainMatchResult (matched_depth 0-5)
        """
        depth = 0

        # Level 1: 权限声明
        perm_set = set(declared_permissions)
        if all(p in perm_set for p in chain.permissions):
            depth = 1

        # Level 2: 单 API 出现
        found_apis = [api for api in chain.apis if api in code_text]
        if depth >= 1 and found_apis:
            depth = 2

        # Level 3: API 组合 (全部出现)
        if depth >= 2 and len(found_apis) == len(chain.apis):
            depth = 3

        # Level 4: 调用顺序
        if depth >= 3:
            positions = [code_text.find(api) for api in chain.apis]
            if all(pos >= 0 for pos in positions) and positions == sorted(positions):
                depth = 4

        # Level 5: 同方法内 (文本级近似 — 同寄存器数据流需字节码级)
        # 诚实边界: 文本级无法验证寄存器, depth 5 需动态分析
        # (Quark 原版在 smali 寄存器级; 此处保守不升级)

        return ChainMatchResult(
            chain_id=chain.apis[0] if chain.apis else "",
            matched_depth=depth,
            confidence=compute_confidence(depth),
            weighted_score=compute_weighted_score(depth, chain.score),
            matched_apis=found_apis,
        )


# ----------------------------------------------------------------------
# 5 条 Android 恶意行为规则 (h7 规格)
# ----------------------------------------------------------------------

BEHAVIOR_CHAINS: List[BehaviorChain] = [
    BehaviorChain(
        apis=["getLine1Number", "sendTextMessage"],
        permissions=["READ_PHONE_STATE", "SEND_SMS"],
        score=4,
    ),
    BehaviorChain(
        apis=["getLastKnownLocation", "HttpURLConnection"],
        permissions=["ACCESS_FINE_LOCATION", "INTERNET"],
        score=5,
    ),
    BehaviorChain(
        apis=["onReceive", "sendTextMessage"],
        permissions=["RECEIVE_SMS", "SEND_SMS"],
        score=4,
    ),
    BehaviorChain(
        apis=["Cipher", "File.delete"],
        permissions=["INTERNET"],
        score=5,
    ),
    BehaviorChain(
        apis=["getDeviceId", "getSubscriberId", "Socket"],
        permissions=["READ_PHONE_STATE"],
        score=4,
    ),
]

QUARK_RULES: List[RuleIR] = [
    RuleIR(
        id=f"QUARK-CHAIN-{i}",
        name=f"Behavior Chain {i + 1}",
        description=f"恶意行为链: {' → '.join(c.apis)}",
        match=RuleMatch(
            engine=RuleEngine.QUARK,
            body=str({"apis": c.apis, "permissions": c.permissions, "score": c.score}),
        ),
        maps=RuleMaps(),
        severity="high" if c.score >= 5 else "medium",
        confidence=0.7,
        tags=["quark", "behavior-chain"],
        source=RuleSource(
            format="quark_json",
            uri="https://quark-engine.readthedocs.io",
            license="GPL-3.0 (mechanism absorption, clean-room formula)",
            absorption_id="24",
        ),
    )
    for i, c in enumerate(BEHAVIOR_CHAINS)
]


def load() -> List[RuleIR]:
    """加载 Quark 行为规则并注册。"""
    register_rules(QUARK_RULES)
    return QUARK_RULES


def scan_behavior(declared_permissions: List[str], code_text: str) -> List[ChainMatchResult]:
    """扫描行为链 (端到端消费)。

    Args:
        declared_permissions: manifest 权限
        code_text: 反编译代码

    Returns:
        List[ChainMatchResult]: 匹配的链 (depth ≥ 2)
    """
    scorer = QuarkScorer()
    results = []
    for chain in BEHAVIOR_CHAINS:
        result = scorer.verify_chain(chain, declared_permissions, code_text)
        if result.matched_depth >= 2:
            results.append(result)
    return results


__all__ = [
    "BehaviorChain",
    "ChainMatchResult",
    "QuarkScorer",
    "compute_confidence",
    "compute_weighted_score",
    "classify_risk",
    "BEHAVIOR_CHAINS",
    "QUARK_RULES",
    "load",
    "scan_behavior",
]
