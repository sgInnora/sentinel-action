"""
External Threat Intelligence Integrations
外部威胁情报集成模块

包含：
- VirusTotal API v3集成 (P0-T1.1 ✅)
- GitHub Security Advisory集成 (P0-T1.2 ✅)
- MITRE ATT&CK框架集成 (P0-T1.3 ✅)
- NVD CVE API v2.0集成 (W1-4 ✅)
- CISA KEV 已知被利用漏洞检查 (W3-1 ✅)

使用 lazy import 避免导入链断裂
"""

from typing import Any


# 使用 lazy imports 支持独立的模块测试和 circular dependency 避免
def __getattr__(name: Any) -> Any:
    """Lazy import support for external modules"""
    if name in (
        "BuildProvenanceVerifier",
        "TrustedBuildLedger",
        "ProvenanceRecord",
        "VerificationResult",
        "LedgerEntry",
        "SourceRef",
    ):
        from . import build_provenance

        return getattr(build_provenance, name)
    if name == "VirusTotalAnalyzer":
        from .virustotal_analyzer import VirusTotalAnalyzer

        return VirusTotalAnalyzer
    if name == "VirusTotalFinding":
        from .virustotal_analyzer import VirusTotalFinding

        return VirusTotalFinding
    if name == "GitHubAdvisoryAnalyzer":
        from .github_advisory_analyzer import GitHubAdvisoryAnalyzer

        return GitHubAdvisoryAnalyzer
    if name == "GitHubAdvisory":
        from .github_advisory_analyzer import GitHubAdvisory

        return GitHubAdvisory
    if name == "MitreAttackAnalyzer":
        from .mitre_attack_analyzer import MitreAttackAnalyzer

        return MitreAttackAnalyzer
    if name == "MitreTechnique":
        from .mitre_attack_analyzer import MitreTechnique

        return MitreTechnique
    if name == "TechniqueMapping":
        from .mitre_attack_analyzer import TechniqueMapping

        return TechniqueMapping
    if name == "Platform":
        from .mitre_attack_analyzer import Platform

        return Platform
    if name == "TacticType":
        from .mitre_attack_analyzer import TacticType

        return TacticType
    if name == "NVDCVEAnalyzer":
        from .nvd_cve_analyzer import NVDCVEAnalyzer

        return NVDCVEAnalyzer
    if name == "CVEEntry":
        from .nvd_cve_analyzer import CVEEntry

        return CVEEntry
    if name == "RiskAssessment":
        from .nvd_cve_analyzer import RiskAssessment

        return RiskAssessment
    if name == "SeverityLevel":
        from .nvd_cve_analyzer import SeverityLevel

        return SeverityLevel
    if name == "ThreatIntelManager":
        from .threat_intel_manager import ThreatIntelManager

        return ThreatIntelManager
    if name == "ThreatIntelReport":
        from .threat_intel_manager import ThreatIntelReport

        return ThreatIntelReport
    if name == "OSINTAggregator":
        from .osint_aggregator import OSINTAggregator

        return OSINTAggregator
    if name == "AggregatedThreatReport":
        from .osint_aggregator import AggregatedThreatReport

        return AggregatedThreatReport
    if name == "SourceResult":
        from .osint_aggregator import SourceResult

        return SourceResult
    if name == "ThreatCorrelator":
        from .threat_correlator import ThreatCorrelator

        return ThreatCorrelator
    if name == "ThreatProfile":
        from .threat_correlator import ThreatProfile

        return ThreatProfile
    if name == "KillChain":
        from .threat_correlator import KillChain

        return KillChain
    if name == "KillChainPhase":
        from .threat_correlator import KillChainPhase

        return KillChainPhase
    if name == "ThreatCluster":
        from .threat_correlator import ThreatCluster

        return ThreatCluster
    if name == "ThreatActor":
        from .threat_correlator import ThreatActor

        return ThreatActor
    if name == "CorrelationLink":
        from .threat_correlator import CorrelationLink

        return CorrelationLink
    if name == "CorrelationType":
        from .threat_correlator import CorrelationType

        return CorrelationType
    if name == "KillChasePhase":
        from .threat_correlator import KillChasePhase

        return KillChasePhase
    if name == "CISAKEVChecker":
        from .cisa_kev_checker import CISAKEVChecker

        return CISAKEVChecker
    if name == "KEVEntry":
        from .cisa_kev_checker import KEVEntry

        return KEVEntry
    if name == "KEVCheckResult":
        from .cisa_kev_checker import KEVCheckResult

        return KEVCheckResult
    if name == "KEVStats":
        from .cisa_kev_checker import KEVStats

        return KEVStats
    if name == "KEVStatus":
        from .cisa_kev_checker import KEVStatus

        return KEVStatus
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    # VirusTotal (P0-T1.1)
    "VirusTotalAnalyzer",
    "VirusTotalFinding",
    # GitHub Advisory (P0-T1.2)
    "GitHubAdvisoryAnalyzer",
    "GitHubAdvisory",
    # MITRE ATT&CK (P0-T1.3)
    "MitreAttackAnalyzer",
    "MitreTechnique",
    "TechniqueMapping",
    "Platform",
    "TacticType",
    # NVD CVE (W1-4)
    "NVDCVEAnalyzer",
    "CVEEntry",
    "RiskAssessment",
    "SeverityLevel",
    # 统一管理器
    "ThreatIntelManager",
    "ThreatIntelReport",
    # OSINT聚合器 (Wave 2)
    "OSINTAggregator",
    "AggregatedThreatReport",
    "SourceResult",
    # 威胁关联引擎 (Wave 3)
    "ThreatCorrelator",
    "ThreatProfile",
    "KillChain",
    "KillChainPhase",
    "ThreatCluster",
    "ThreatActor",
    "CorrelationLink",
    "CorrelationType",
    "KillChasePhase",
    # CISA KEV (W3-1)
    "CISAKEVChecker",
    "KEVEntry",
    "KEVCheckResult",
    "KEVStats",
    "KEVStatus",
]
