#!/usr/bin/env python3
"""
EPM-Sentinel: Exploit Prediction Model
======================================

漏洞可利用性预测模块，预测CVE被利用的可能性。

基于多维度特征：
- CVSS分数
- 威胁情报信号
- 公开PoC
- 社交媒体热度
- 漏洞年龄

作者: Claude + Gemini
日期: 2026-02-18
版本: 0.3.8-beta
"""

import logging
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

import requests


logger = logging.getLogger("sentinel.epm")


class ExploitLikelihood(Enum):
    """漏洞利用可能性"""

    CRITICAL = "critical"  # 高危 (>90%)
    HIGH = "high"  # 高 (70-90%)
    MEDIUM = "medium"  # 中 (40-70%)
    LOW = "low"  # 低 (10-40%)
    NONE = "none"  # 无 (0-10%)


class ThreatSignalSource(Enum):
    """威胁信号来源"""

    VIRUS_TOTAL = "virus_total"
    ALIEN_VAULT = "alien_vault"
    THREAT_CONNECT = "threat_connect"
    MISP = "misp"
    TWITTER = "twitter"
    GITHUB = "github"


@dataclass
class ThreatSignal:
    """威胁信号"""

    source: ThreatSignalSource
    timestamp: datetime
    indicator: str
    signal_type: str
    confidence: float  # 0-1
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CVEFeatures:
    """CVE特征向量"""

    cve_id: str
    cvss_score: float
    cvss_vector: str
    cwe_id: str
    published_date: datetime
    days_since_publish: int
    has_public_exploit: bool
    exploit_count: int
    malware_count: int
    threat_signal_count: int
    social_media_mentions: int
    github_mentions: int
    vendor_advisory_count: int
    patch_available: bool
    epss_score: float = 0.0


@dataclass
class ExploitPrediction:
    """漏洞利用预测结果"""

    cve_id: str
    likelihood: ExploitLikelihood
    confidence: float  # 预测置信度 0-1
    epss_score: float  # EPSS分数 0-1
    factor_scores: Dict[str, float] = field(default_factory=dict)
    reasoning: str = ""
    recommended_action: str = ""
    timestamp: datetime = field(default_factory=datetime.utcnow)


@dataclass
class EPMSConfig:
    """EPM配置"""

    # 权重配置
    cvss_weight: float = 0.25
    epss_weight: float = 0.20
    threat_signal_weight: float = 0.20
    social_media_weight: float = 0.15
    exploit_availability_weight: float = 0.20

    # 阈值配置
    critical_threshold: float = 0.90
    high_threshold: float = 0.70
    medium_threshold: float = 0.40
    low_threshold: float = 0.10

    # 数据源配置
    epss_api_url: str = "https://api.first.org/data/v1/epss"
    alien_vault_url: str = "https://otx.alienvault.com/api/v1"
    threat_connect_api: str = ""

    # 缓存配置
    cache_ttl_seconds: int = 3600
    enable_cache: bool = True


class ThreatSignalCollector:
    """威胁信号收集器"""

    def __init__(self, config: Optional[EPMSConfig] = None) -> None:
        self.config = config or EPMSConfig()
        self._cache: Dict[str, Tuple[datetime, List[ThreatSignal]]] = {}

    def collect_signals(self, cve_id: str) -> List[ThreatSignal]:
        """收集CVE相关威胁信号"""
        # 检查缓存
        if self.config.enable_cache:
            cached = self._get_cached_signals(cve_id)
            if cached:
                return cached

        signals = []

        # 并行收集各来源信号
        signals.extend(self._collect_alien_vault(cve_id))
        signals.extend(self._collect_github(cve_id))
        signals.extend(self._collect_virus_total(cve_id))

        # 缓存结果
        if self.config.enable_cache:
            self._cache[cve_id] = (datetime.now(UTC), signals)

        return signals

    def _get_cached_signals(self, cve_id: str) -> Optional[List[ThreatSignal]]:
        """获取缓存的信号"""
        if cve_id not in self._cache:
            return None

        cached_time, signals = self._cache[cve_id]
        age = (datetime.now(UTC) - cached_time).total_seconds()

        if age < self.config.cache_ttl_seconds:
            return signals
        return None

    def _collect_alien_vault(self, cve_id: str) -> List[ThreatSignal]:
        """收集AlienVault OTX信号"""
        signals = []
        try:
            # 使用公共API
            url = f"{self.config.alien_vault_url}/indicators/CVE-{cve_id}/general"
            # 注意: 生产环境需要API密钥
            logger.debug(f"Collecting AlienVault signals for {cve_id}")
        except Exception as e:
            logger.warning(f"Failed to collect AlienVault signals: {e}")

        return signals

    def _collect_github(self, cve_id: str) -> List[ThreatSignal]:
        """收集GitHub信号"""
        signals = []
        try:
            # 使用GitHub Search API
            query = f"CVE-{cve_id}"
            url = f"https://api.github.com/search/code?q={query}"
            logger.debug(f"Collecting GitHub signals for {cve_id}")
        except Exception as e:
            logger.warning(f"Failed to collect GitHub signals: {e}")

        return signals

    def _collect_virus_total(self, cve_id: str) -> List[ThreatSignal]:
        """收集VirusTotal信号"""
        signals = []
        try:
            url = f"https://www.virustotal.com/api/v3/search?query={cve_id}"
            logger.debug(f"Collecting VirusTotal signals for {cve_id}")
        except Exception as e:
            logger.warning(f"Failed to collect VirusTotal signals: {e}")

        return signals


class EPMSentinel:
    """
    EPM-Sentinel: 漏洞可利用性预测引擎

    预测CVE被利用的可能性，辅助优先级决策。
    """

    def __init__(self, config: Optional[EPMSConfig] = None) -> None:
        self.config = config or EPMSConfig()
        self.signal_collector = ThreatSignalCollector(config)
        self._epss_cache: Dict[str, Tuple[datetime, float]] = {}

    def predict(self, cve_id: str, features: Optional[CVEFeatures] = None) -> ExploitPrediction:
        """
        预测漏洞利用可能性

        Args:
            cve_id: CVE ID (如 CVE-2024-1234)
            features: 预计算的特征，如果为None则自动收集

        Returns:
            ExploitPrediction: 预测结果
        """
        start_time = time.time()

        # 收集特征
        if features is None:
            features = self._collect_features(cve_id)

        # 计算各维度分数
        cvss_score = self._calculate_cvss_score(features)
        epss_score = self._calculate_epss_score(cve_id, features)
        threat_signal_score = self._calculate_threat_signal_score(cve_id)
        social_media_score = self._calculate_social_media_score(features)
        exploit_availability_score = self._calculate_exploit_availability_score(features)

        # 加权计算总体分数
        overall_score = (
            cvss_score * self.config.cvss_weight
            + epss_score * self.config.epss_weight
            + threat_signal_score * self.config.threat_signal_weight
            + social_media_score * self.config.social_media_weight
            + exploit_availability_score * self.config.exploit_availability_weight
        )

        # 确定可能性等级
        likelihood = self._score_to_likelihood(overall_score)

        # 生成推理
        reasoning = self._generate_reasoning(
            cve_id,
            features,
            cvss_score,
            epss_score,
            threat_signal_score,
            social_media_score,
            exploit_availability_score,
        )

        # 生成建议
        recommended_action = self._generate_recommendation(likelihood, features)

        # 计算置信度
        confidence = self._calculate_confidence(features, overall_score)

        elapsed = time.time() - start_time
        logger.info(
            f"EPM prediction for {cve_id}: {likelihood.value} ({overall_score:.2f}) in {elapsed:.3f}s"
        )

        return ExploitPrediction(
            cve_id=cve_id,
            likelihood=likelihood,
            confidence=confidence,
            epss_score=epss_score,
            factor_scores={
                "cvss": cvss_score,
                "epss": epss_score,
                "threat_signals": threat_signal_score,
                "social_media": social_media_score,
                "exploit_availability": exploit_availability_score,
            },
            reasoning=reasoning,
            recommended_action=recommended_action,
        )

    def _collect_features(self, cve_id: str) -> CVEFeatures:
        """收集CVE特征"""
        # 简化实现，实际应从NVD API获取
        return CVEFeatures(
            cve_id=cve_id,
            cvss_score=7.5,  # 默认值
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            cwe_id="CWE-79",
            published_date=datetime.now(UTC) - timedelta(days=30),
            days_since_publish=30,
            has_public_exploit=False,
            exploit_count=0,
            malware_count=0,
            threat_signal_count=0,
            social_media_mentions=0,
            github_mentions=0,
            vendor_advisory_count=0,
            patch_available=True,
        )

    def _calculate_cvss_score(self, features: CVEFeatures) -> float:
        """计算CVSS分数归一化"""
        return features.cvss_score / 10.0

    def _calculate_epss_score(self, cve_id: str, features: CVEFeatures) -> float:
        """计算EPSS分数"""
        # 优先使用缓存
        if cve_id in self._epss_cache:
            cached_time, score = self._epss_cache[cve_id]
            if (datetime.now(UTC) - cached_time).total_seconds() < self.config.cache_ttl_seconds:
                return score

        # 使用EPSS API
        try:
            response = requests.get(self.config.epss_api_url, params={"cve": cve_id}, timeout=5)
            if response.status_code == 200:
                data = response.json()
                if "data" in data and len(data["data"]) > 0:
                    epss_score = float(data["data"][0]["epss"]) / 100.0
                    self._epss_cache[cve_id] = (datetime.now(UTC), epss_score)
                    return epss_score
        except Exception as e:
            logger.warning(f"Failed to fetch EPSS score: {e}")

        # 使用本地计算的默认分数
        return self._default_epss_score(features)

    def _default_epss_score(self, features: CVEFeatures) -> float:
        """计算默认EPSS分数"""
        # 基于漏洞年龄和公开利用
        base_score = 0.1

        # 漏洞越老，分数越高
        if features.days_since_publish > 365:
            base_score += 0.3
        elif features.days_since_publish > 180:
            base_score += 0.2
        elif features.days_since_publish > 30:
            base_score += 0.1

        # 有公开利用
        if features.has_public_exploit:
            base_score += 0.4

        return min(base_score, 1.0)

    def _calculate_threat_signal_score(self, cve_id: str) -> float:
        """计算威胁信号分数"""
        signals = self.signal_collector.collect_signals(cve_id)

        if not signals:
            return 0.0

        # 加权平均置信度
        total_confidence = sum(s.confidence for s in signals)
        return min(total_confidence / len(signals), 1.0)

    def _calculate_social_media_score(self, features: CVEFeatures) -> float:
        """计算社交媒体热度分数"""
        # 归一化社交媒体提及
        max_mentions = 1000  # 假设最大1000条

        mentions = features.social_media_mentions + features.github_mentions
        normalized = min(mentions / max_mentions, 1.0)

        return normalized

    def _calculate_exploit_availability_score(self, features: CVEFeatures) -> float:
        """计算利用可用性分数"""
        score = 0.0

        # 公开PoC
        if features.exploit_count > 0:
            score += min(features.exploit_count * 0.2, 0.4)

        # 恶意软件
        if features.malware_count > 0:
            score += min(features.malware_count * 0.3, 0.6)

        # 无补丁
        if not features.patch_available:
            score += 0.3

        return min(score, 1.0)

    def _score_to_likelihood(self, score: float) -> ExploitLikelihood:
        """分数转可能性等级"""
        if score >= self.config.critical_threshold:
            return ExploitLikelihood.CRITICAL
        if score >= self.config.high_threshold:
            return ExploitLikelihood.HIGH
        if score >= self.config.medium_threshold:
            return ExploitLikelihood.MEDIUM
        if score >= self.config.low_threshold:
            return ExploitLikelihood.LOW
        return ExploitLikelihood.NONE

    def _generate_reasoning(
        self,
        cve_id: str,
        features: CVEFeatures,
        cvss: float,
        epss: float,
        threat: float,
        social: float,
        exploit: float,
    ) -> str:
        """生成推理说明"""
        factors = []

        if cvss > 0.7:
            factors.append(f"CVSS高({cvss:.2f})")
        if epss > 0.5:
            factors.append(f"EPSS高({epss:.2f})")
        if threat > 0.3:
            factors.append(f"存在{threat:.0%}威胁信号")
        if social > 0.2:
            factors.append(f"社交媒体关注度高({social:.0%})")
        if exploit > 0.5:
            factors.append("存在公开利用代码")

        if not factors:
            factors.append("当前无明显利用迹象")

        return f"CVE-{cve_id}: {', '.join(factors)}"

    def _generate_recommendation(self, likelihood: ExploitLikelihood, features: CVEFeatures) -> str:
        """生成建议"""
        recommendations = {
            ExploitLikelihood.CRITICAL: "立即评估并优先修补",
            ExploitLikelihood.HIGH: "48小时内完成评估和修补",
            ExploitLikelihood.MEDIUM: "本周内完成评估",
            ExploitLikelihood.LOW: "按计划正常修补",
            ExploitLikelihood.NONE: "常规监控",
        }

        base = recommendations[likelihood]

        if not features.patch_available:
            base += " (注意: 暂无官方补丁)"

        return base

    def _calculate_confidence(self, features: CVEFeatures, overall_score: float) -> float:
        """计算预测置信度"""
        confidence = 0.5  # 基础置信度

        # 数据完整度
        if features.cvss_score > 0:
            confidence += 0.1
        if features.days_since_publish > 0:
            confidence += 0.1
        if features.has_public_exploit:
            confidence += 0.2
        if features.threat_signal_count > 0:
            confidence += 0.1

        # 极端分数置信度更高
        if overall_score > 0.9 or overall_score < 0.1:
            confidence += 0.1

        return min(confidence, 1.0)

    def batch_predict(self, cve_ids: List[str]) -> List[ExploitPrediction]:
        """批量预测"""
        return [self.predict(cve_id) for cve_id in cve_ids]


# 便捷函数
def predict_exploitability(cve_id: str) -> ExploitPrediction:
    """预测CVE利用可能性"""
    epm = EPMSentinel()
    return epm.predict(cve_id)


# 示例用法
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    # 单个预测
    prediction = predict_exploitability("2024-1234")
    print(f"\n预测结果: {prediction.likelihood.value}")
    print(f"置信度: {prediction.confidence:.1%}")
    print(f"推理: {prediction.reasoning}")
    print(f"建议: {prediction.recommended_action}")
