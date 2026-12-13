#!/usr/bin/env python3

"""
EPM-Sentinel: 漏洞可利用性预测模型

基于多维特征预测漏洞的可利用性，类似于 Microsoft Defender 的 Exploit Prediction Model (EPM)。
支持 CVSS 特征、NVD 文本特征、GitHub 事件特征、威胁情报特征的融合预测。

作者: Claude + Gemini
日期: 2026-02-18
版本: 0.1.0-beta
"""

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger("sentinel.epm")


class ExploitabilityLevel(Enum):
    """可利用性等级"""

    CRITICAL = "critical"  # 高危利用
    HIGH = "high"  # 高可利用
    MEDIUM = "medium"  # 中等可利用
    LOW = "low"  # 低可利用
    NONE = "none"  # 不可利用


class AttackComplexity(Enum):
    """攻击复杂度"""

    LOW = "low"  # 容易利用
    HIGH = "high"  # 难以利用


@dataclass
class EPMFeatures:
    """EPM 特征向量"""

    # CVSS 特征
    cvss_base_score: float = 0.0
    cvss_impact_score: float = 0.0
    cvss_exploitability_score: float = 0.0
    attack_vector: str = "NETWORK"
    attack_complexity: str = "LOW"
    privileges_required: str = "NONE"
    user_interaction: str = "NONE"

    # NVD 文本特征
    nvd_description_length: int = 0
    has_poc_keyword: bool = False
    has_exploit_keyword: bool = False
    has_malware_keyword: bool = False
    has_0day_keyword: bool = False

    # GitHub 特征
    github_mentions: int = 0
    github_stars: int = 0
    github_forks: int = 0
    recent_commits: int = 0
    has_pull_requests: bool = False

    # 威胁情报特征
    vt_positive_ratio: float = 0.0
    malware_family_count: int = 0
    recent_threat_reports: int = 0
    apt_related: bool = False


@dataclass
class EPMPrediction:
    """EPM 预测结果"""

    vulnerability_id: str
    exploitability_score: float  # 0-1, 可利用性得分
    exploitability_level: ExploitabilityLevel
    confidence: float  # 预测置信度 0-1
    attack_complexity: AttackComplexity
    primary_factors: List[str]  # 主要影响因素
    prediction_timestamp: str
    model_version: str = "epm-sentinel-v1"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vulnerability_id": self.vulnerability_id,
            "exploitability_score": self.exploitability_score,
            "exploitability_level": self.exploitability_level.value,
            "confidence": self.confidence,
            "attack_complexity": self.attack_complexity.value,
            "primary_factors": self.primary_factors,
            "prediction_timestamp": self.prediction_timestamp,
            "model_version": self.model_version,
        }


class EPMWeights:
    """EPM 特征权重配置"""

    # CVSS 权重
    CVSS_BASE_WEIGHT = 0.25
    CVSS_IMPACT_WEIGHT = 0.15
    CVSS_EXPLOITABILITY_WEIGHT = 0.20

    # NVD 文本权重
    NVD_KEYWORD_WEIGHT = 0.10
    NVD_LENGTH_WEIGHT = 0.05

    # GitHub 权重
    GITHUB_ENGAGEMENT_WEIGHT = 0.10
    GITHUB_RECENT_ACTIVITY_WEIGHT = 0.05

    # 威胁情报权重
    THREAT_INTEL_WEIGHT = 0.10


class EPMIcd:
    """CVE 关键词检测器"""

    POC_KEYWORDS = [
        "proof of concept",
        "poc",
        "exploit",
        "poc",
        "sample",
        "exploit code",
        "attack code",
        "malicious",
        "payload",
    ]

    EXPLOIT_KEYWORDS = [
        "exploit",
        "attack",
        "vulnerability",
        "cve-",
        "in-the-wild",
        "active exploitation",
        "weaponized",
        "public exploit",
    ]

    MALWARE_KEYWORDS = [
        "malware",
        "ransomware",
        "trojan",
        "backdoor",
        "spyware",
        "botnet",
        "cryptominer",
        "dropper",
    ]

    ZERO_DAY_KEYWORDS = [
        "0-day",
        "0day",
        "zero-day",
        "zeroday",
        "unpatched",
        "no available patch",
        "no fix",
    ]

    @classmethod
    def has_keyword(cls, text: str, keywords: List[str]) -> bool:
        """检查文本是否包含关键词"""
        text_lower = text.lower()
        return any(kw.lower() in text_lower for kw in keywords)


class EPMScorer:
    """EPM 评分引擎"""

    # CVSS 向量正则
    CVSS_VECTOR_RE = re.compile(
        r"AV:([NALP])/AC:([LH])/PR:([NLH])/UI:([NR])/S:([UC])/" r"C:([NLC])/I:([NLC])/A:([NLC])"
    )

    # 攻击向量分数
    ATTACK_VECTOR_SCORES = {
        "N": 1.0,  # Network
        "A": 0.85,  # Adjacent
        "L": 0.55,  # Local
        "P": 0.2,  # Physical
    }

    # 攻击复杂度分数
    ATTACK_COMPLEXITY_SCORES = {
        "L": 1.0,  # Low
        "H": 0.44,  # High
    }

    # 所需权限分数
    PRIVILEGES_SCORES = {
        "N": 1.0,  # None
        "L": 0.62,  # Low
        "H": 0.27,  # High
    }

    # 用户交互分数
    USER_INTERACTION_SCORES = {
        "N": 1.0,  # None
        "R": 0.85,  # Required
    }

    @classmethod
    def parse_cvss_vector(cls, vector: str) -> Dict[str, str]:
        """解析 CVSS 向量字符串"""
        match = cls.CVSS_VECTOR_RE.search(vector)
        if not match:
            return {}

        return {
            "AV": match.group(1),
            "AC": match.group(2),
            "PR": match.group(3),
            "UI": match.group(4),
            "S": match.group(5),
            "C": match.group(6),
            "I": match.group(7),
            "A": match.group(8),
        }

    @classmethod
    def compute_cvss_features(cls, cvss_vector: str, base_score: float) -> Dict[str, float]:
        """计算 CVSS 特征得分"""
        parsed = cls.parse_cvss_vector(cvss_vector)
        if not parsed:
            return {"exploitability": base_score / 10.0}

        # 计算可利用性得分
        av_score = cls.ATTACK_VECTOR_SCORES.get(parsed.get("AV", "N"), 0.5)
        ac_score = cls.ATTACK_COMPLEXITY_SCORES.get(parsed.get("AC", "L"), 0.5)
        pr_score = cls.PRIVILEGES_SCORES.get(parsed.get("PR", "N"), 0.5)
        ui_score = cls.USER_INTERACTION_SCORES.get(parsed.get("UI", "N"), 0.5)

        exploitability = av_score * ac_score * pr_score * ui_score * 8.22

        # 计算影响得分
        c_score = {"N": 0, "L": 0.22, "H": 0.56}.get(parsed.get("C", "N"), 0)
        i_score = {"N": 0, "L": 0.22, "H": 0.56}.get(parsed.get("I", "N"), 0)
        a_score = {"N": 0, "L": 0.22, "H": 0.56}.get(parsed.get("A", "N"), 0)

        if parsed.get("S", "U") == "U":
            impact = 1 - (1 - c_score) * (1 - i_score) * (1 - a_score)
        else:
            impact = min(1.08 * (1 - (1 - c_score) * (1 - i_score) * (1 - a_score)), 1.0)

        return {
            "exploitability": min(exploitability, 1.0),
            "impact": impact,
            "base_score": base_score / 10.0,
        }

    @classmethod
    def compute_keyword_score(cls, features: EPMFeatures) -> float:
        """计算关键词得分"""
        score = 0.0

        if features.has_poc_keyword:
            score += 0.4
        if features.has_exploit_keyword:
            score += 0.5
        if features.has_malware_keyword:
            score += 0.6
        if features.has_0day_keyword:
            score += 0.7

        return min(score, 1.0)

    @classmethod
    def compute_github_score(cls, features: EPMFeatures) -> float:
        """计算 GitHub 活跃度得分"""
        # 标准化各项指标
        mentions_score = min(features.github_mentions / 100.0, 1.0) * 0.3
        stars_score = min(features.github_stars / 1000.0, 1.0) * 0.3
        forks_score = min(features.github_forks / 500.0, 1.0) * 0.2
        activity_score = min(features.recent_commits / 20.0, 1.0) * 0.2

        base_score = mentions_score + stars_score + forks_score + activity_score

        # PR 存在增加风险
        if features.has_pull_requests:
            base_score *= 1.2

        return min(base_score, 1.0)

    @classmethod
    def compute_threat_intel_score(cls, features: EPMFeatures) -> float:
        """计算威胁情报得分"""
        vt_score = features.vt_positive_ratio * 0.4
        family_score = min(features.malware_family_count / 5.0, 1.0) * 0.3
        reports_score = min(features.recent_threat_reports / 10.0, 1.0) * 0.3

        base_score = vt_score + family_score + reports_score

        if features.apt_related:
            base_score += 0.3

        return min(base_score, 1.0)


class EPMSentinel:
    """
    EPM-Sentinel 漏洞可利用性预测器

    融合 CVSS、NVD 文本、GitHub 事件、威胁情报等多维特征，
    预测漏洞的可利用性等级。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化 EPM-Sentinel

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self.scorer = EPMScorer()
        self.weights = EPMWeights()

        # 置信度阈值
        self.min_confidence = self.config.get("min_confidence", 0.5)

        logger.info("EPM-Sentinel initialized")

    def extract_features(
        self,
        cve_id: str,
        cvss_vector: Optional[str] = None,
        cvss_base_score: float = 0.0,
        nvd_description: Optional[str] = None,
        github_data: Optional[Dict[str, Any]] = None,
        threat_intel: Optional[Dict[str, Any]] = None,
    ) -> EPMFeatures:
        """
        提取 EPM 特征

        Args:
            cve_id: CVE ID
            cvss_vector: CVSS 向量字符串
            cvss_base_score: CVSS 基础分数
            nvd_description: NVD 描述文本
            github_data: GitHub 数据
            threat_intel: 威胁情报数据

        Returns:
            EPMFeatures 特征对象
        """
        features = EPMFeatures()

        # CVSS 特征
        if cvss_vector or cvss_base_score > 0:
            cvss_features = self.scorer.compute_cvss_features(cvss_vector or "", cvss_base_score)
            features.cvss_exploitability_score = cvss_features.get(
                "exploitability", cvss_base_score / 10.0
            )
            features.cvss_impact_score = cvss_features.get("impact", 0.0)
            features.cvss_base_score = cvss_features.get("base_score", cvss_base_score / 10.0)

            if cvss_vector:
                parsed = self.scorer.parse_cvss_vector(cvss_vector)
                features.attack_vector = {
                    "N": "NETWORK",
                    "A": "ADJACENT",
                    "L": "LOCAL",
                    "P": "PHYSICAL",
                }.get(parsed.get("AV", "N"), "NETWORK")
                features.attack_complexity = {"L": "LOW", "H": "HIGH"}.get(
                    parsed.get("AC", "L"), "LOW"
                )
                features.privileges_required = {"N": "NONE", "L": "LOW", "H": "HIGH"}.get(
                    parsed.get("PR", "N"), "NONE"
                )
                features.user_interaction = {"N": "NONE", "R": "REQUIRED"}.get(
                    parsed.get("UI", "N"), "NONE"
                )

        # NVD 文本特征
        if nvd_description:
            features.nvd_description_length = len(nvd_description)
            desc_lower = nvd_description.lower()
            features.has_poc_keyword = EPMIcd.has_keyword(desc_lower, EPMIcd.POC_KEYWORDS)
            features.has_exploit_keyword = EPMIcd.has_keyword(desc_lower, EPMIcd.EXPLOIT_KEYWORDS)
            features.has_malware_keyword = EPMIcd.has_keyword(desc_lower, EPMIcd.MALWARE_KEYWORDS)
            features.has_0day_keyword = EPMIcd.has_keyword(desc_lower, EPMIcd.ZERO_DAY_KEYWORDS)

        # GitHub 特征
        if github_data:
            features.github_mentions = github_data.get("mentions", 0)
            features.github_stars = github_data.get("stars", 0)
            features.github_forks = github_data.get("forks", 0)
            features.recent_commits = github_data.get("recent_commits", 0)
            features.has_pull_requests = github_data.get("has_pull_requests", False)

        # 威胁情报特征
        if threat_intel:
            features.vt_positive_ratio = threat_intel.get("vt_positive_ratio", 0.0)
            features.malware_family_count = threat_intel.get("malware_family_count", 0)
            features.recent_threat_reports = threat_intel.get("recent_threat_reports", 0)
            features.apt_related = threat_intel.get("apt_related", False)

        return features

    def predict(self, features: EPMFeatures) -> Tuple[float, List[str]]:
        """
        预测可利用性得分

        Args:
            features: EPM 特征

        Returns:
            (exploitability_score, primary_factors)
        """
        factors = []

        # CVSS 得分
        cvss_score = features.cvss_exploitability_score * self.weights.CVSS_EXPLOITABILITY_WEIGHT
        if features.cvss_base_score > 0.7:
            factors.append("high_cvss_score")

        # 关键词得分
        keyword_score = self.scorer.compute_keyword_score(features)
        keyword_weighted = keyword_score * self.weights.NVD_KEYWORD_WEIGHT
        if features.has_exploit_keyword or features.has_0day_keyword:
            factors.append("exploit_keyword_detected")

        # GitHub 得分
        github_score = self.scorer.compute_github_score(features)
        github_weighted = github_score * (
            self.weights.GITHUB_ENGAGEMENT_WEIGHT + self.weights.GITHUB_RECENT_ACTIVITY_WEIGHT
        )
        if features.github_mentions > 50 or features.github_stars > 100:
            factors.append("high_github_engagement")

        # 威胁情报得分
        threat_score = self.scorer.compute_threat_intel_score(features)
        threat_weighted = threat_score * self.weights.THREAT_INTEL_WEIGHT
        if features.apt_related or features.vt_positive_ratio > 0.5:
            factors.append("active_threat_intel")

        # 综合得分
        exploitability_score = (
            cvss_score
            + keyword_weighted
            + github_weighted
            + threat_weighted
            + features.cvss_base_score * self.weights.CVSS_BASE_WEIGHT
            + features.cvss_impact_score * self.weights.CVSS_IMPACT_WEIGHT
        )

        # 归一化到 0-1
        exploitability_score = min(max(exploitability_score, 0.0), 1.0)

        # 计算置信度
        confidence = 0.5
        signal_count = sum(
            [
                features.cvss_base_score > 0,
                features.has_exploit_keyword,
                features.has_0day_keyword,
                features.github_mentions > 10,
                features.vt_positive_ratio > 0.1,
                features.apt_related,
            ]
        )
        confidence = min(0.5 + signal_count * 0.1, 0.95)

        return exploitability_score, factors

    def predict_cve(
        self,
        cve_id: str,
        cvss_vector: Optional[str] = None,
        cvss_base_score: float = 0.0,
        nvd_description: Optional[str] = None,
        github_data: Optional[Dict[str, Any]] = None,
        threat_intel: Optional[Dict[str, Any]] = None,
    ) -> EPMPrediction:
        """
        预测单个 CVE 的可利用性

        Args:
            cve_id: CVE ID (如 CVE-2024-1234)
            cvss_vector: CVSS 向量
            cvss_base_score: CVSS 基础分数
            nvd_description: NVD 描述
            github_data: GitHub 数据
            threat_intel: 威胁情报

        Returns:
            EPMPrediction 预测结果
        """
        # 提取特征
        features = self.extract_features(
            cve_id=cve_id,
            cvss_vector=cvss_vector,
            cvss_base_score=cvss_base_score,
            nvd_description=nvd_description,
            github_data=github_data,
            threat_intel=threat_intel,
        )

        # 预测
        exploitability_score, primary_factors = self.predict(features)

        # 确定可利用性等级
        if exploitability_score >= 0.8:
            level = ExploitabilityLevel.CRITICAL
        elif exploitability_score >= 0.6:
            level = ExploitabilityLevel.HIGH
        elif exploitability_score >= 0.4:
            level = ExploitabilityLevel.MEDIUM
        elif exploitability_score >= 0.2:
            level = ExploitabilityLevel.LOW
        else:
            level = ExploitabilityLevel.NONE

        # 确定攻击复杂度
        if features.attack_complexity == "LOW":
            complexity = AttackComplexity.LOW
        else:
            complexity = AttackComplexity.HIGH

        # 计算置信度
        confidence = 0.5
        signal_count = sum(
            [cvss_base_score > 0, bool(nvd_description), bool(github_data), bool(threat_intel)]
        )
        confidence = min(0.4 + signal_count * 0.15, 0.95)

        return EPMPrediction(
            vulnerability_id=cve_id,
            exploitability_score=exploitability_score,
            exploitability_level=level,
            confidence=confidence,
            attack_complexity=complexity,
            primary_factors=primary_factors,
            prediction_timestamp=datetime.now(UTC).isoformat() + "Z",
        )

    def batch_predict(self, cves: List[Dict[str, Any]]) -> List[EPMPrediction]:
        """
        批量预测多个 CVE

        Args:
            cves: CVE 列表，每项包含 cve_id, cvss_vector, cvss_base_score 等

        Returns:
            EPMPrediction 列表
        """
        results = []
        for cve in cves:
            try:
                prediction = self.predict_cve(
                    cve_id=cve.get("cve_id", ""),
                    cvss_vector=cve.get("cvss_vector"),
                    cvss_base_score=cve.get("cvss_base_score", 0.0),
                    nvd_description=cve.get("nvd_description"),
                    github_data=cve.get("github_data"),
                    threat_intel=cve.get("threat_intel"),
                )
                results.append(prediction)
            except Exception as e:
                logger.error(f"Failed to predict {cve.get('cve_id')}: {e}")

        return results


# 便捷函数
def predict_exploitability(cve_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    便捷函数：预测 CVE 可利用性

    Args:
        cve_data: CVE 数据字典

    Returns:
        预测结果字典
    """
    epm = EPMSentinel()
    prediction = epm.predict_cve(
        cve_id=cve_data.get("cve_id", ""),
        cvss_vector=cve_data.get("cvss_vector"),
        cvss_base_score=cve_data.get("cvss_base_score", 0.0),
        nvd_description=cve_data.get("description"),
        github_data=cve_data.get("github"),
        threat_intel=cve_data.get("threat_intel"),
    )
    return prediction.to_dict()


if __name__ == "__main__":
    # 示例使用
    epm = EPMSentinel()

    # 测试 CVE
    test_cve = {
        "cve_id": "CVE-2024-1234",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_base_score": 9.8,
        "description": "A critical vulnerability in Apache allows remote attackers to execute arbitrary code via a crafted request. Public exploits available.",
        "github": {
            "mentions": 150,
            "stars": 500,
            "forks": 100,
            "recent_commits": 15,
            "has_pull_requests": True,
        },
        "threat_intel": {
            "vt_positive_ratio": 0.6,
            "malware_family_count": 3,
            "recent_threat_reports": 5,
            "apt_related": True,
        },
    }

    result = predict_exploitability(test_cve)
    print(json.dumps(result, indent=2))
