"""
CVSSScorer - CVSS v3.1 自动评分引擎
======================================

根据漏洞特征自动计算 CVSS v3.1 基本分数。
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from .context import VulnerabilityInfo


logger = logging.getLogger(__name__)


class AttackVector(Enum):
    NETWORK = "N"
    ADJACENT = "A"
    LOCAL = "L"
    PHYSICAL = "P"


class AttackComplexity(Enum):
    LOW = "L"
    HIGH = "H"


class PrivilegesRequired(Enum):
    NONE = "N"
    LOW = "L"
    HIGH = "H"


class UserInteraction(Enum):
    NONE = "N"
    REQUIRED = "R"


class Scope(Enum):
    UNCHANGED = "U"
    CHANGED = "C"


class ImpactMetric(Enum):
    NONE = "N"
    LOW = "L"
    HIGH = "H"


@dataclass
class CVSSVector:
    """CVSS v3.1 向量。"""

    attack_vector: AttackVector = AttackVector.NETWORK
    attack_complexity: AttackComplexity = AttackComplexity.LOW
    privileges_required: PrivilegesRequired = PrivilegesRequired.NONE
    user_interaction: UserInteraction = UserInteraction.NONE
    scope: Scope = Scope.UNCHANGED
    confidentiality: ImpactMetric = ImpactMetric.NONE
    integrity: ImpactMetric = ImpactMetric.NONE
    availability: ImpactMetric = ImpactMetric.NONE

    def to_string(self) -> str:
        return (
            f"CVSS:3.1/AV:{self.attack_vector.value}"
            f"/AC:{self.attack_complexity.value}"
            f"/PR:{self.privileges_required.value}"
            f"/UI:{self.user_interaction.value}"
            f"/S:{self.scope.value}"
            f"/C:{self.confidentiality.value}"
            f"/I:{self.integrity.value}"
            f"/A:{self.availability.value}"
        )

    def calculate_score(self) -> float:
        """计算 CVSS v3.1 基本分数。"""
        # 可利用性子分数
        av_weights = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
        ac_weights = {"L": 0.77, "H": 0.44}
        pr_weights_unchanged = {"N": 0.85, "L": 0.62, "H": 0.27}
        pr_weights_changed = {"N": 0.85, "L": 0.68, "H": 0.50}
        ui_weights = {"N": 0.85, "R": 0.62}

        pr_weights = pr_weights_changed if self.scope == Scope.CHANGED else pr_weights_unchanged

        exploitability = (
            8.22
            * av_weights[self.attack_vector.value]
            * ac_weights[self.attack_complexity.value]
            * pr_weights[self.privileges_required.value]
            * ui_weights[self.user_interaction.value]
        )

        # 影响子分数
        impact_weights = {"N": 0, "L": 0.22, "H": 0.56}

        isc_base = 1 - (
            (1 - impact_weights[self.confidentiality.value])
            * (1 - impact_weights[self.integrity.value])
            * (1 - impact_weights[self.availability.value])
        )

        if self.scope == Scope.UNCHANGED:
            impact = 6.42 * isc_base
        else:
            impact = 7.52 * (isc_base - 0.029) - 3.25 * (isc_base - 0.02) ** 15

        if impact <= 0:
            return 0.0

        if self.scope == Scope.UNCHANGED:
            score = min(impact + exploitability, 10)
        else:
            score = min(1.08 * (impact + exploitability), 10)

        return math.ceil(score * 10) / 10


# CWE 到 CVSS 向量的映射规则
CWE_CVSS_MAP = {
    "CWE-78": CVSSVector(  # Command Injection
        attack_vector=AttackVector.NETWORK,
        attack_complexity=AttackComplexity.LOW,
        privileges_required=PrivilegesRequired.NONE,
        user_interaction=UserInteraction.NONE,
        scope=Scope.UNCHANGED,
        confidentiality=ImpactMetric.HIGH,
        integrity=ImpactMetric.HIGH,
        availability=ImpactMetric.HIGH,
    ),
    "CWE-119": CVSSVector(  # Buffer Overflow
        attack_vector=AttackVector.NETWORK,
        attack_complexity=AttackComplexity.HIGH,
        privileges_required=PrivilegesRequired.NONE,
        user_interaction=UserInteraction.NONE,
        scope=Scope.UNCHANGED,
        confidentiality=ImpactMetric.HIGH,
        integrity=ImpactMetric.HIGH,
        availability=ImpactMetric.HIGH,
    ),
    "CWE-120": CVSSVector(  # Classic Buffer Overflow
        attack_vector=AttackVector.LOCAL,
        attack_complexity=AttackComplexity.LOW,
        privileges_required=PrivilegesRequired.NONE,
        user_interaction=UserInteraction.NONE,
        scope=Scope.UNCHANGED,
        confidentiality=ImpactMetric.HIGH,
        integrity=ImpactMetric.HIGH,
        availability=ImpactMetric.HIGH,
    ),
    "CWE-121": CVSSVector(  # Stack Buffer Overflow
        attack_vector=AttackVector.LOCAL,
        attack_complexity=AttackComplexity.LOW,
        privileges_required=PrivilegesRequired.NONE,
        user_interaction=UserInteraction.NONE,
        scope=Scope.UNCHANGED,
        confidentiality=ImpactMetric.HIGH,
        integrity=ImpactMetric.HIGH,
        availability=ImpactMetric.HIGH,
    ),
    "CWE-134": CVSSVector(  # Format String
        attack_vector=AttackVector.LOCAL,
        attack_complexity=AttackComplexity.LOW,
        privileges_required=PrivilegesRequired.LOW,
        user_interaction=UserInteraction.NONE,
        scope=Scope.UNCHANGED,
        confidentiality=ImpactMetric.HIGH,
        integrity=ImpactMetric.HIGH,
        availability=ImpactMetric.HIGH,
    ),
    "CWE-327": CVSSVector(  # Weak Crypto
        attack_vector=AttackVector.NETWORK,
        attack_complexity=AttackComplexity.HIGH,
        privileges_required=PrivilegesRequired.NONE,
        user_interaction=UserInteraction.NONE,
        scope=Scope.UNCHANGED,
        confidentiality=ImpactMetric.HIGH,
        integrity=ImpactMetric.LOW,
        availability=ImpactMetric.NONE,
    ),
}


class CVSSScorer:
    """CVSS v3.1 自动评分引擎。"""

    def score(self, vuln: VulnerabilityInfo) -> float:
        """根据漏洞信息自动计算 CVSS 分数。"""
        vector = self._get_vector(vuln)
        score = vector.calculate_score()
        vuln.cvss_score = score
        return score

    def score_with_vector(self, vuln: VulnerabilityInfo) -> tuple[float, str]:
        """返回分数和向量字符串。"""
        vector = self._get_vector(vuln)
        score = vector.calculate_score()
        vuln.cvss_score = score
        return score, vector.to_string()

    def _get_vector(self, vuln: VulnerabilityInfo) -> CVSSVector:
        """根据漏洞特征确定 CVSS 向量。"""
        # 优先使用 CWE 映射
        if vuln.cwe_id and vuln.cwe_id in CWE_CVSS_MAP:
            return CWE_CVSS_MAP[vuln.cwe_id]

        # 基于严重度的默认向量
        severity_defaults = {
            "CRITICAL": CVSSVector(
                confidentiality=ImpactMetric.HIGH,
                integrity=ImpactMetric.HIGH,
                availability=ImpactMetric.HIGH,
            ),
            "HIGH": CVSSVector(
                confidentiality=ImpactMetric.HIGH,
                integrity=ImpactMetric.LOW,
                availability=ImpactMetric.NONE,
            ),
            "MEDIUM": CVSSVector(
                attack_complexity=AttackComplexity.HIGH,
                confidentiality=ImpactMetric.LOW,
                integrity=ImpactMetric.LOW,
                availability=ImpactMetric.NONE,
            ),
            "LOW": CVSSVector(
                attack_vector=AttackVector.LOCAL,
                attack_complexity=AttackComplexity.HIGH,
                privileges_required=PrivilegesRequired.LOW,
                confidentiality=ImpactMetric.LOW,
                integrity=ImpactMetric.NONE,
                availability=ImpactMetric.NONE,
            ),
        }

        return severity_defaults.get(vuln.severity, CVSSVector())

    def score_all(self, vulns: list[VulnerabilityInfo]) -> list[tuple[float, str]]:
        """批量评分。"""
        results = []
        for vuln in vulns:
            score, vector = self.score_with_vector(vuln)
            results.append((score, vector))
        return results


# ─── CVSS v4.0 ────────────────────────────────────────────────────
#
# CVSS v4.0 采用 MacroVector 等价类查表 + 插值, 非闭式公式 (FIRST 官方规范)。
# 手写 ~270 条查找表有臆造风险, 故用官方维护的 `cvss` 库 (RedHat skontar, PyPI)
# 计算分数 —— 已对官方测试向量 (9.3/0.0) 校验。库缺失则优雅降级 (available=False)。

try:
    from cvss import CVSS4 as _CVSS4
except ImportError:  # pragma: no cover - 可选依赖
    _CVSS4 = None


def v31_to_v4_vector(v: CVSSVector) -> str:
    """把 v3.1 向量翻译为 v4.0 向量字符串 (文档化映射, 复用现有 CWE 推导)。

    映射规则:
      AV/AC/PR 直接同名; AT=N (v3.1 无 Attack Requirements);
      UI: NONE→N, REQUIRED→A (v4 拆 N/P/A, Required 保守映射为 Active);
      VC/VI/VA = v3.1 C/I/A (脆弱系统影响);
      SC/SI/SA: v3.1 Scope=CHANGED → 后继系统继承影响, 否则 N。
    """
    av = v.attack_vector.value
    ac = v.attack_complexity.value
    pr = v.privileges_required.value
    ui = "N" if v.user_interaction == UserInteraction.NONE else "A"
    vc, vi, va = (
        v.confidentiality.value,
        v.integrity.value,
        v.availability.value,
    )
    if v.scope == Scope.CHANGED:
        sc, si, sa = vc, vi, va
    else:
        sc = si = sa = "N"
    return (
        f"CVSS:4.0/AV:{av}/AC:{ac}/AT:N/PR:{pr}/UI:{ui}"
        f"/VC:{vc}/VI:{vi}/VA:{va}/SC:{sc}/SI:{si}/SA:{sa}"
    )


class CVSSv4Scorer:
    """CVSS v4.0 评分引擎 (官方 cvss 库; 复用 v3.1 向量推导)。"""

    def __init__(self) -> None:
        self._v31 = CVSSScorer()
        self._available = _CVSS4 is not None

    @property
    def available(self) -> bool:
        """官方 cvss 库是否可用。"""
        return self._available

    def vector_for(self, vuln: VulnerabilityInfo) -> str:
        """返回该漏洞的 CVSS v4.0 向量字符串 (不依赖库)。"""
        return v31_to_v4_vector(self._v31._get_vector(vuln))

    def score_with_vector(self, vuln: VulnerabilityInfo) -> Optional[tuple[float, str, str]]:
        """返回 (分数, 向量, 严重度); 库不可用返回 None (诚实降级, 不伪造)。"""
        vec = self.vector_for(vuln)
        if not self._available:
            return None
        try:
            c = _CVSS4(vec)
            return float(c.base_score), vec, c.severities()[0]
        except Exception as e:  # pragma: no cover
            logger.warning(f"CVSS v4.0 评分失败 ({vec}): {e}")
            return None
