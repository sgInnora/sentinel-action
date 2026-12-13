"""
VulnPrioritizer — 漏洞智能排序+上下文感知优先级 (Phase 23.1)
===============================================================

整合多维度信号对漏洞发现进行智能排序:
- CVSS 3.1 Base Score (来自UnifiedFinding)
- EPSS概率 (来自NVD/FIRST)
- 环境因子 (Android API level, SELinux, 网络暴露面)
- 资产暴露面 (组件类型, 权限, 数据敏感度)
- 可利用性 (PoC可用, 漏洞年龄, CISA KEV)

闭环集成:
  UnifiedFinding(输入) → VulnPrioritizer(排序) → AutoPatch(优先修复)

5-LLM CIC共识 (Phase 23 Round 1-2): 5/5投票P0
  差异化: Snyk/Checkmarx的优先级是静态CVSS排序，无环境感知

用法:
    from .vuln_prioritizer import VulnPrioritizer, EnvironmentContext
    prioritizer = VulnPrioritizer()
    ranked = prioritizer.prioritize(findings, env_context)
"""

from __future__ import annotations

import logging
import math
import time
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ============================================================
# Enums
# ============================================================


class RiskLevel(StrEnum):
    """风险等级"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ExposureType(StrEnum):
    """暴露面类型"""

    INTERNET_FACING = "internet_facing"
    INTERNAL_NETWORK = "internal_network"
    LOCAL_ONLY = "local_only"
    SANDBOXED = "sandboxed"


class ComponentType(StrEnum):
    """组件类型"""

    ACTIVITY = "activity"
    SERVICE = "service"
    RECEIVER = "receiver"
    PROVIDER = "provider"
    NATIVE_LIB = "native_lib"
    WEBVIEW = "webview"
    CRYPTO = "crypto"
    NETWORK = "network"
    STORAGE = "storage"
    IPC = "ipc"


# ============================================================
# Data Classes
# ============================================================


@dataclass
class EnvironmentContext:
    """环境上下文 — 描述目标运行环境"""

    platform: str = "android"  # android|ios|linux|windows
    api_level: int = 33  # Android API level (33=Android 13)
    selinux_enforcing: bool = True
    root_detected: bool = False
    network_exposure: ExposureType = ExposureType.INTERNET_FACING
    has_sensitive_data: bool = True  # PII/金融数据
    is_production: bool = True
    custom_weights: Optional[Dict[str, float]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "platform": self.platform,
            "api_level": self.api_level,
            "selinux_enforcing": self.selinux_enforcing,
            "root_detected": self.root_detected,
            "network_exposure": self.network_exposure.value,
            "has_sensitive_data": self.has_sensitive_data,
            "is_production": self.is_production,
        }


@dataclass
class ExploitabilityFactors:
    """可利用性因子"""

    poc_available: bool = False
    exploit_in_wild: bool = False
    cisa_kev: bool = False  # CISA Known Exploited Vulnerabilities
    vuln_age_days: int = 0  # CVE公开天数
    patch_available: bool = False
    epss_score: float = 0.0  # 0.0-1.0 EPSS概率

    @property
    def exploitability_score(self) -> float:
        """计算可利用性分数 (0-10)"""
        score = 0.0
        if self.exploit_in_wild:
            score += 4.0
        elif self.poc_available:
            score += 2.5
        if self.cisa_kev:
            score += 3.0
        # EPSS贡献
        score += self.epss_score * 2.0
        # 时效性: 新漏洞更危险
        if self.vuln_age_days < 30:
            score += 1.0
        elif self.vuln_age_days < 90:
            score += 0.5
        # 有补丁但未打 → 加分(说明可修复但未修)
        if self.patch_available:
            score += 0.5
        return min(score, 10.0)


@dataclass
class AssetExposure:
    """资产暴露面评估"""

    component_type: ComponentType = ComponentType.ACTIVITY
    is_exported: bool = False
    permissions_required: List[str] = field(default_factory=list)
    handles_sensitive_data: bool = False
    attack_surface_score: float = 0.0  # 0-10, 手动或自动计算

    @property
    def exposure_score(self) -> float:
        """计算暴露面分数 (0-10)"""
        if self.attack_surface_score > 0:
            return self.attack_surface_score

        score = 0.0
        # 组件类型权重
        type_weights = {
            ComponentType.PROVIDER: 3.0,
            ComponentType.WEBVIEW: 2.5,
            ComponentType.SERVICE: 2.0,
            ComponentType.RECEIVER: 2.0,
            ComponentType.NETWORK: 2.5,
            ComponentType.CRYPTO: 2.0,
            ComponentType.NATIVE_LIB: 1.5,
            ComponentType.ACTIVITY: 1.0,
            ComponentType.STORAGE: 1.5,
            ComponentType.IPC: 2.0,
        }
        score += type_weights.get(self.component_type, 1.0)

        if self.is_exported:
            score += 3.0
        if self.handles_sensitive_data:
            score += 2.0
        if not self.permissions_required:
            score += 1.5  # 无权限限制
        elif len(self.permissions_required) == 1:
            score += 0.5

        return min(score, 10.0)


@dataclass
class PrioritizedFinding:
    """排序后的发现"""

    finding_id: str = ""
    title: str = ""
    cwe_id: str = ""
    cve_id: str = ""
    original_severity: str = ""
    cvss_score: float = 0.0
    priority_score: float = 0.0  # 最终综合分数 (0-100)
    risk_level: RiskLevel = RiskLevel.MEDIUM
    exploitability: ExploitabilityFactors = field(default_factory=ExploitabilityFactors)
    asset_exposure: AssetExposure = field(default_factory=AssetExposure)
    env_adjustment: float = 0.0  # 环境调整系数
    ranking: int = 0  # 排名 (1=最高优先)
    reasoning: str = ""  # 排序理由

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "cwe_id": self.cwe_id,
            "cve_id": self.cve_id,
            "original_severity": self.original_severity,
            "cvss_score": self.cvss_score,
            "priority_score": round(self.priority_score, 2),
            "risk_level": self.risk_level.value,
            "ranking": self.ranking,
            "exploitability_score": round(self.exploitability.exploitability_score, 2),
            "asset_exposure_score": round(self.asset_exposure.exposure_score, 2),
            "env_adjustment": round(self.env_adjustment, 2),
            "reasoning": self.reasoning,
        }


# ============================================================
# Weight Configuration
# ============================================================


@dataclass
class PrioritizationWeights:
    """权重配置"""

    cvss: float = 0.30  # CVSS Base Score
    exploitability: float = 0.30  # 可利用性
    exposure: float = 0.20  # 资产暴露面
    environment: float = 0.20  # 环境因子

    def validate(self) -> bool:
        total = self.cvss + self.exploitability + self.exposure + self.environment
        return abs(total - 1.0) < 0.01

    def normalize(self) -> PrioritizationWeights:
        total = self.cvss + self.exploitability + self.exposure + self.environment
        if total == 0:
            return PrioritizationWeights()
        return PrioritizationWeights(
            cvss=self.cvss / total,
            exploitability=self.exploitability / total,
            exposure=self.exposure / total,
            environment=self.environment / total,
        )


# ============================================================
# Environment Scorer
# ============================================================


class EnvironmentScorer:
    """环境因子评分器"""

    # 高风险CWE在特定环境下的加权
    _HIGH_RISK_CWES_MOBILE: Set[str] = {
        "CWE-312",  # Cleartext Storage
        "CWE-319",  # Cleartext Transmission
        "CWE-502",  # Deserialization
        "CWE-89",  # SQL Injection
        "CWE-79",  # XSS (WebView)
        "CWE-295",  # Improper Cert Validation
        "CWE-749",  # Exposed Dangerous Method
        "CWE-926",  # Improper Export of Android Components
        "CWE-927",  # Use of Implicit Intent
    }

    @classmethod
    def score(
        cls,
        finding: Dict[str, Any],
        env: EnvironmentContext,
    ) -> float:
        """计算环境调整分数 (0-10)

        高分 = 环境使漏洞更危险
        低分 = 环境缓解了漏洞
        """
        score = 5.0  # 基线

        cwe = finding.get("cwe_id", "")

        # === 平台特定调整 ===
        if env.platform == "android":
            # 旧Android版本CVE可利用性指数级增长
            if env.api_level < 28:  # Android 9以下
                score += 2.0
            elif env.api_level < 31:  # Android 12以下
                score += 1.0

            # SELinux关闭 = 高风险
            if not env.selinux_enforcing:
                score += 1.5

            # Root设备
            if env.root_detected:
                score += 1.0

            # 移动端高风险CWE
            if cwe in cls._HIGH_RISK_CWES_MOBILE:
                score += 1.0

        # === 网络暴露面 ===
        exposure_adj = {
            ExposureType.INTERNET_FACING: 2.0,
            ExposureType.INTERNAL_NETWORK: 1.0,
            ExposureType.LOCAL_ONLY: -0.5,
            ExposureType.SANDBOXED: -1.5,
        }
        score += exposure_adj.get(env.network_exposure, 0.0)

        # === 数据敏感度 ===
        if env.has_sensitive_data:
            score += 1.0

        # === 生产环境 ===
        if env.is_production:
            score += 0.5

        return max(0.0, min(score, 10.0))


# ============================================================
# VulnPrioritizer — 核心排序引擎
# ============================================================


class VulnPrioritizer:
    """漏洞智能排序引擎

    将多维度信号加权合成为一个0-100的优先级分数，
    然后按分数降序排列。

    公式:
      priority = (cvss/10 * w1 + exploit/10 * w2 + exposure/10 * w3 + env/10 * w4) * 100

    用法:
        prioritizer = VulnPrioritizer()
        ranked = prioritizer.prioritize(findings, env_context)
    """

    def __init__(
        self,
        weights: Optional[PrioritizationWeights] = None,
        env_scorer: Optional[EnvironmentScorer] = None,
    ):
        self._weights = (weights or PrioritizationWeights()).normalize()
        self._env_scorer = env_scorer or EnvironmentScorer()

    def prioritize(
        self,
        findings: List[Dict[str, Any]],
        env: Optional[EnvironmentContext] = None,
        exploitability_data: Optional[Dict[str, ExploitabilityFactors]] = None,
        asset_data: Optional[Dict[str, AssetExposure]] = None,
    ) -> List[PrioritizedFinding]:
        """对发现列表进行智能排序

        Args:
            findings: UnifiedFinding.to_dict()列表
            env: 环境上下文
            exploitability_data: finding_id → ExploitabilityFactors映射
            asset_data: finding_id → AssetExposure映射

        Returns:
            按priority_score降序排列的PrioritizedFinding列表
        """
        if env is None:
            env = EnvironmentContext()
        if exploitability_data is None:
            exploitability_data = {}
        if asset_data is None:
            asset_data = {}

        results: List[PrioritizedFinding] = []

        for finding in findings:
            pf = self._score_finding(finding, env, exploitability_data, asset_data)
            results.append(pf)

        # 按分数降序排列
        results.sort(key=lambda x: x.priority_score, reverse=True)

        # 设置排名
        for i, pf in enumerate(results, 1):
            pf.ranking = i
            pf.risk_level = self._score_to_risk(pf.priority_score)

        return results

    def _score_finding(
        self,
        finding: Dict[str, Any],
        env: EnvironmentContext,
        exploitability_data: Dict[str, ExploitabilityFactors],
        asset_data: Dict[str, AssetExposure],
    ) -> PrioritizedFinding:
        """为单个发现计算优先级分数"""
        finding_id = finding.get("finding_id", finding.get("id", ""))

        # 1. CVSS分数 (0-10)
        cvss = self._extract_cvss(finding)

        # 2. 可利用性 (0-10)
        exploit = exploitability_data.get(finding_id, ExploitabilityFactors())
        # 从finding中推断EPSS
        if exploit.epss_score == 0.0:
            exploit.epss_score = self._estimate_epss(finding)

        # 3. 资产暴露面 (0-10)
        if finding_id in asset_data:
            asset = asset_data[finding_id]
        else:
            asset = self._infer_asset_exposure(finding)

        # 4. 环境调整 (0-10)
        env_score = self._env_scorer.score(finding, env)

        # 加权计算
        w = self._weights
        priority = (
            (cvss / 10.0) * w.cvss
            + (exploit.exploitability_score / 10.0) * w.exploitability
            + (asset.exposure_score / 10.0) * w.exposure
            + (env_score / 10.0) * w.environment
        ) * 100.0

        # 生成理由
        reasoning = self._build_reasoning(cvss, exploit, asset, env_score, env)

        return PrioritizedFinding(
            finding_id=finding_id,
            title=finding.get("title", ""),
            cwe_id=finding.get("cwe_id", ""),
            cve_id=finding.get("cve_id", ""),
            original_severity=finding.get("severity", ""),
            cvss_score=cvss,
            priority_score=priority,
            exploitability=exploit,
            asset_exposure=asset,
            env_adjustment=env_score,
            reasoning=reasoning,
        )

    def _extract_cvss(self, finding: Dict[str, Any]) -> float:
        """提取CVSS分数"""
        # 直接字段
        for key in ("cvss_score", "cvss", "cvss_base_score"):
            val = finding.get(key)
            if isinstance(val, (int, float)) and 0 <= val <= 10:
                return float(val)

        # 从severity推断
        severity = finding.get("severity", "").lower()
        severity_map = {
            "critical": 9.5,
            "high": 7.5,
            "medium": 5.0,
            "low": 2.5,
            "info": 0.5,
            "informational": 0.5,
        }
        return severity_map.get(severity, 5.0)

    def _estimate_epss(self, finding: Dict[str, Any]) -> float:
        """估算EPSS分数（无API时的启发式方法）"""
        cve = finding.get("cve_id", "")
        severity = finding.get("severity", "").lower()

        # 有CVE的通常有更高的EPSS
        base = 0.05
        if cve and cve.startswith("CVE-"):
            base = 0.15

        # severity调整
        if severity == "critical":
            base *= 3.0
        elif severity == "high":
            base *= 2.0
        elif severity == "low":
            base *= 0.3

        return min(base, 1.0)

    def _infer_asset_exposure(self, finding: Dict[str, Any]) -> AssetExposure:
        """从finding中推断资产暴露面"""
        target = finding.get("target", {})
        if isinstance(target, dict):
            component = target.get("component", "")
            is_exported = target.get("exported", False)
        else:
            component = str(target)
            is_exported = False

        # 推断组件类型
        comp_lower = component.lower() if component else ""
        component_type = ComponentType.ACTIVITY

        if "provider" in comp_lower or "content://" in comp_lower:
            component_type = ComponentType.PROVIDER
        elif "service" in comp_lower:
            component_type = ComponentType.SERVICE
        elif "receiver" in comp_lower or "broadcast" in comp_lower:
            component_type = ComponentType.RECEIVER
        elif "webview" in comp_lower or "web" in comp_lower:
            component_type = ComponentType.WEBVIEW
        elif ".so" in comp_lower or "native" in comp_lower or "jni" in comp_lower:
            component_type = ComponentType.NATIVE_LIB
        elif "crypto" in comp_lower or "cipher" in comp_lower or "key" in comp_lower:
            component_type = ComponentType.CRYPTO
        elif "http" in comp_lower or "socket" in comp_lower or "network" in comp_lower:
            component_type = ComponentType.NETWORK

        # 敏感数据
        cwe = finding.get("cwe_id", "")
        data_cwes = {"CWE-312", "CWE-319", "CWE-200", "CWE-532", "CWE-359"}
        handles_sensitive = cwe in data_cwes

        return AssetExposure(
            component_type=component_type,
            is_exported=is_exported,
            handles_sensitive_data=handles_sensitive,
        )

    def _build_reasoning(
        self,
        cvss: float,
        exploit: ExploitabilityFactors,
        asset: AssetExposure,
        env_score: float,
        env: EnvironmentContext,
    ) -> str:
        """生成排序理由"""
        parts: List[str] = []

        if cvss >= 9.0:
            parts.append(f"CVSS {cvss:.1f} (Critical)")
        elif cvss >= 7.0:
            parts.append(f"CVSS {cvss:.1f} (High)")

        if exploit.exploit_in_wild:
            parts.append("exploit in the wild")
        elif exploit.poc_available:
            parts.append("PoC available")
        if exploit.cisa_kev:
            parts.append("CISA KEV listed")

        if asset.is_exported:
            parts.append(f"exported {asset.component_type.value}")

        if env_score >= 8.0:
            parts.append("high-risk environment")
        elif env_score <= 3.0:
            parts.append("mitigated by environment")

        return "; ".join(parts) if parts else "standard priority"

    @staticmethod
    def _score_to_risk(score: float) -> RiskLevel:
        """分数转风险等级"""
        if score >= 80:
            return RiskLevel.CRITICAL
        if score >= 60:
            return RiskLevel.HIGH
        if score >= 40:
            return RiskLevel.MEDIUM
        if score >= 20:
            return RiskLevel.LOW
        return RiskLevel.INFO

    def get_top_n(
        self,
        findings: List[Dict[str, Any]],
        n: int = 10,
        env: Optional[EnvironmentContext] = None,
    ) -> List[PrioritizedFinding]:
        """获取Top-N高优先级发现"""
        ranked = self.prioritize(findings, env)
        return ranked[:n]

    def get_actionable(
        self,
        findings: List[Dict[str, Any]],
        env: Optional[EnvironmentContext] = None,
        min_score: float = 50.0,
    ) -> List[PrioritizedFinding]:
        """获取需要立即处理的发现(分数≥阈值)"""
        ranked = self.prioritize(findings, env)
        return [pf for pf in ranked if pf.priority_score >= min_score]

    def compare_environments(
        self,
        findings: List[Dict[str, Any]],
        env_a: EnvironmentContext,
        env_b: EnvironmentContext,
    ) -> Dict[str, Any]:
        """比较两个环境下的优先级差异"""
        ranked_a = self.prioritize(findings, env_a)
        ranked_b = self.prioritize(findings, env_b)

        diff: List[Dict[str, Any]] = []
        map_a = {pf.finding_id: pf for pf in ranked_a}
        map_b = {pf.finding_id: pf for pf in ranked_b}

        for fid in map_a:
            if fid in map_b:
                score_diff = map_a[fid].priority_score - map_b[fid].priority_score
                if abs(score_diff) > 5.0:
                    diff.append(
                        {
                            "finding_id": fid,
                            "title": map_a[fid].title,
                            "score_a": round(map_a[fid].priority_score, 2),
                            "score_b": round(map_b[fid].priority_score, 2),
                            "delta": round(score_diff, 2),
                            "rank_a": map_a[fid].ranking,
                            "rank_b": map_b[fid].ranking,
                        }
                    )

        diff.sort(key=lambda x: abs(x["delta"]), reverse=True)

        return {
            "env_a": env_a.to_dict(),
            "env_b": env_b.to_dict(),
            "significant_changes": diff,
            "total_findings": len(findings),
        }

    @property
    def weights(self) -> Dict[str, float]:
        return {
            "cvss": round(self._weights.cvss, 2),
            "exploitability": round(self._weights.exploitability, 2),
            "exposure": round(self._weights.exposure, 2),
            "environment": round(self._weights.environment, 2),
        }


# ============================================================
# Convenience Functions
# ============================================================


def prioritize_findings(
    findings: List[Dict[str, Any]],
    env: Optional[EnvironmentContext] = None,
    weights: Optional[PrioritizationWeights] = None,
) -> List[PrioritizedFinding]:
    """便捷函数: 一键排序发现"""
    prioritizer = VulnPrioritizer(weights=weights)
    return prioritizer.prioritize(findings, env)


def get_top_critical(
    findings: List[Dict[str, Any]],
    n: int = 5,
) -> List[Dict[str, Any]]:
    """获取Top-N Critical发现(字典格式)"""
    ranked = prioritize_findings(findings)
    return [pf.to_dict() for pf in ranked[:n]]
