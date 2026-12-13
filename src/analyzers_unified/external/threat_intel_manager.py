"""
威胁情报统一管理器
Innora-Sentinel OSINT情报集成 - P0-T1

统一管理：
- VirusTotal API
- GitHub Security Advisory
- MITRE ATT&CK
"""

import asyncio
import logging
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


try:
    from .github_advisory_analyzer import GitHubAdvisory, GitHubAdvisoryAnalyzer
    from .mitre_attack_analyzer import MitreAttackAnalyzer, MitreTechnique, TechniqueMapping
    from .virustotal_analyzer import VirusTotalAnalyzer, VirusTotalFinding
except ImportError:
    from github_advisory_analyzer import GitHubAdvisory, GitHubAdvisoryAnalyzer
    from mitre_attack_analyzer import MitreAttackAnalyzer, MitreTechnique, TechniqueMapping
    from virustotal_analyzer import VirusTotalAnalyzer, VirusTotalFinding

logger = logging.getLogger(__name__)


@dataclass
class ThreatIntelReport:
    """威胁情报综合报告"""

    file_hash: str
    file_path: Optional[str] = None

    # VirusTotal结果
    virustotal: Optional[VirusTotalFinding] = None

    # GitHub Advisory结果（P0-T1.2）
    github_advisories: List[Dict[str, Any]] = field(default_factory=list)

    # MITRE ATT&CK映射（P0-T1.3）
    mitre_techniques: List[Dict[str, Any]] = field(default_factory=list)

    # 综合评估
    overall_risk_score: float = 0.0
    risk_level: str = "unknown"
    confidence: float = 0.0

    def calculate_risk(self) -> None:
        """计算综合风险评分"""
        scores = []
        weights = []

        # VirusTotal评分
        if self.virustotal and self.virustotal.total_engines > 0:
            vt_score = (self.virustotal.malicious_count / self.virustotal.total_engines) * 100
            scores.append(vt_score)
            weights.append(0.6)  # VT权重60%

        # GitHub Advisory评分
        if self.github_advisories:
            severity_scores = {"critical": 100, "high": 80, "medium": 50, "low": 20}
            gh_scores = [
                severity_scores.get(adv.get("severity", "").lower(), 0)
                for adv in self.github_advisories
            ]
            if gh_scores:
                scores.append(max(gh_scores))
                weights.append(0.25)  # GitHub权重25%

        # MITRE评分
        if self.mitre_techniques:
            scores.append(min(len(self.mitre_techniques) * 10, 100))
            weights.append(0.15)  # MITRE权重15%

        if scores and weights:
            total_weight = sum(weights)
            self.overall_risk_score = sum(s * w / total_weight for s, w in zip(scores, weights))

            if self.overall_risk_score >= 80:
                self.risk_level = "critical"
            elif self.overall_risk_score >= 60:
                self.risk_level = "high"
            elif self.overall_risk_score >= 40:
                self.risk_level = "medium"
            elif self.overall_risk_score >= 20:
                self.risk_level = "low"
            else:
                self.risk_level = "clean"

            self.confidence = min(len(scores) / 3, 1.0)  # 最多3个来源

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "file_hash": self.file_hash,
            "file_path": self.file_path,
            "virustotal": self.virustotal.to_dict() if self.virustotal else None,
            "github_advisories": self.github_advisories,
            "mitre_techniques": self.mitre_techniques,
            "overall_risk_score": self.overall_risk_score,
            "risk_level": self.risk_level,
            "confidence": self.confidence,
        }


class ThreatIntelManager:
    """
    威胁情报统一管理器

    使用示例：
        manager = ThreatIntelManager()

        # 综合分析
        report = await manager.analyze_file("sample.apk")
        print(f"风险等级: {report.risk_level}")
        print(f"风险评分: {report.overall_risk_score:.1f}/100")

        # 仅VirusTotal
        vt_result = await manager.analyze_virustotal("sample.apk")
    """

    def __init__(
        self,
        virustotal_api_key: Optional[str] = None,
        github_token: Optional[str] = None,
        enable_cache: bool = True,
    ):
        """
        初始化威胁情报管理器

        Args:
            virustotal_api_key: VT API密钥
            github_token: GitHub访问令牌
            enable_cache: 是否启用缓存
        """
        self.enable_cache = enable_cache

        # 初始化VirusTotal
        self.vt_analyzer = VirusTotalAnalyzer(api_key=virustotal_api_key)

        # 初始化GitHub Advisory (P0-T1.2)
        self.github_token = github_token or os.getenv("GITHUB_TOKEN")
        self.gh_analyzer = GitHubAdvisoryAnalyzer(
            github_token=self.github_token, enable_cache=enable_cache
        )

        # 初始化MITRE ATT&CK (P0-T1.3)
        self.mitre_analyzer = MitreAttackAnalyzer(enable_cache=enable_cache)

        # 统计
        self.stats = {"total_analyses": 0, "vt_queries": 0, "gh_queries": 0, "mitre_mappings": 0}

    async def analyze_file(
        self,
        file_path: str,
        include_vt: bool = True,
        include_github: bool = True,
        include_mitre: bool = True,
    ) -> ThreatIntelReport:
        """
        综合威胁情报分析

        Args:
            file_path: 文件路径
            include_vt: 是否包含VirusTotal
            include_github: 是否包含GitHub Advisory
            include_mitre: 是否包含MITRE ATT&CK

        Returns:
            ThreatIntelReport综合报告
        """
        self.stats["total_analyses"] += 1

        # 计算文件哈希
        file_hash = self.vt_analyzer._compute_hash(file_path)

        report = ThreatIntelReport(file_hash=file_hash, file_path=file_path)

        # 并行执行各情报源查询
        tasks = []

        if include_vt:
            tasks.append(self._query_virustotal(file_path))

        if include_github:
            tasks.append(self._query_github_advisories(file_hash))

        if include_mitre:
            tasks.append(self._map_mitre_techniques(file_hash))

        results = await asyncio.gather(*tasks, return_exceptions=True)

        # 处理结果
        idx = 0
        if include_vt:
            if not isinstance(results[idx], Exception):
                report.virustotal = results[idx]
            idx += 1

        if include_github:
            if not isinstance(results[idx], Exception):
                report.github_advisories = results[idx]
            idx += 1

        if include_mitre:
            if not isinstance(results[idx], Exception):
                report.mitre_techniques = results[idx]

        # 计算综合风险
        report.calculate_risk()

        return report

    async def _query_virustotal(self, file_path: str) -> VirusTotalFinding:
        """查询VirusTotal"""
        self.stats["vt_queries"] += 1

        if file_path.endswith(".apk"):
            return await self.vt_analyzer.analyze_apk_async(file_path)
        return await self.vt_analyzer.analyze_file_async(file_path)

    async def _query_github_advisories(
        self, file_hash: str, dependencies: Optional[List[str]] = None, ecosystem: str = "MAVEN"
    ) -> List[Dict]:
        """
        查询GitHub Security Advisory

        Args:
            file_hash: 文件哈希（用于缓存键）
            dependencies: 依赖列表（从APK提取）
            ecosystem: 生态系统（默认MAVEN用于Android）

        Returns:
            相关安全公告列表
        """
        self.stats["gh_queries"] += 1

        advisories = []

        try:
            if dependencies:
                # 如果提供了依赖列表，扫描依赖漏洞
                results = await self.gh_analyzer.scan_dependencies(dependencies, ecosystem)
                for pkg, pkg_advisories in results.items():
                    for adv in pkg_advisories:
                        advisories.append(
                            {
                                "ghsa_id": adv.ghsa_id,
                                "cve_id": adv.cve_id,
                                "severity": adv.severity,
                                "summary": adv.summary,
                                "cvss_score": adv.cvss_score,
                                "affected_package": pkg,
                                "affected_versions": adv.affected_packages,
                                "references": adv.references[:3],  # 限制引用数量
                                "cwes": adv.cwes,
                            }
                        )
            else:
                # 获取最近的严重漏洞作为参考
                recent = await self.gh_analyzer.get_recent_critical(
                    ecosystem=ecosystem, days=90, limit=10
                )
                for adv in recent:
                    advisories.append(
                        {
                            "ghsa_id": adv.ghsa_id,
                            "cve_id": adv.cve_id,
                            "severity": adv.severity,
                            "summary": adv.summary,
                            "cvss_score": adv.cvss_score,
                            "type": "recent_critical",
                        }
                    )

        except Exception as e:
            logger.error(f"GitHub Advisory查询失败: {e}")

        return advisories

    async def _map_mitre_techniques(
        self,
        file_hash: str,
        behaviors: Optional[List[str]] = None,
        permissions: Optional[List[str]] = None,
        platform: str = "Android",
    ) -> List[Dict]:
        """
        映射MITRE ATT&CK技术 (P0-T1.3)

        Args:
            file_hash: 文件哈希（用于缓存键）
            behaviors: 检测到的行为列表（从APK分析提取）
            permissions: 请求的权限列表
            platform: 目标平台（默认Android）

        Returns:
            MITRE ATT&CK技术映射列表
        """
        self.stats["mitre_mappings"] += 1

        techniques = []

        try:
            if behaviors or permissions:
                # 如果提供了行为或权限，进行综合分析
                result = await self.mitre_analyzer.analyze_apk_behaviors(
                    behaviors=behaviors or [], permissions=permissions or []
                )

                # 提取映射结果
                for mapping in result.get("mappings", []):
                    techniques.append(
                        {
                            "technique_id": mapping["technique"]["technique_id"],
                            "name": mapping["technique"]["name"],
                            "tactics": mapping["technique"]["tactics"],
                            "confidence": mapping["confidence"],
                            "severity_score": mapping["technique"]["severity_score"],
                            "evidence": mapping["evidence"],
                            "url": mapping["technique"]["url"],
                            "source": "behavior_mapping",
                        }
                    )

                # 添加分析摘要
                if techniques:
                    techniques.insert(
                        0,
                        {
                            "type": "summary",
                            "techniques_mapped": result["techniques_mapped"],
                            "tactics_covered": result["tactics_covered"],
                            "risk_score": result["risk_score"],
                            "high_confidence_techniques": result["high_confidence_techniques"],
                            "tactics_summary": result["tactics_summary"],
                        },
                    )
            else:
                # 无行为数据时，返回基于平台的常见威胁技术
                common_techniques = await self._get_common_threat_techniques(platform)
                for tech in common_techniques:
                    techniques.append(
                        {
                            "technique_id": tech.technique_id,
                            "name": tech.name,
                            "tactics": tech.tactics,
                            "confidence": 0.5,  # 基础置信度
                            "severity_score": tech.severity_score,
                            "url": tech.url,
                            "source": "common_threats",
                        }
                    )

        except Exception as e:
            logger.error(f"MITRE ATT&CK映射失败: {e}")

        return techniques

    async def _get_common_threat_techniques(
        self, platform: str = "Android", limit: int = 10
    ) -> List[MitreTechnique]:
        """
        获取平台常见威胁技术

        Args:
            platform: 目标平台
            limit: 返回数量限制

        Returns:
            常见威胁技术列表
        """
        # 获取高危战术的技术
        high_risk_tactics = ["credential-access", "exfiltration", "impact", "defense-evasion"]

        techniques = []
        seen_ids = set()

        for tactic in high_risk_tactics:
            tactic_techniques = await self.mitre_analyzer.get_techniques_by_tactic(tactic, platform)
            for tech in tactic_techniques:
                if tech.technique_id not in seen_ids:
                    techniques.append(tech)
                    seen_ids.add(tech.technique_id)
                    if len(techniques) >= limit:
                        return techniques

        return techniques

    async def analyze_apk_with_mitre(
        self, file_path: str, behaviors: List[str], permissions: List[str]
    ) -> ThreatIntelReport:
        """
        APK深度分析（包含MITRE ATT&CK映射）

        Args:
            file_path: APK文件路径
            behaviors: 检测到的行为
            permissions: 请求的权限

        Returns:
            包含完整MITRE映射的威胁情报报告
        """
        self.stats["total_analyses"] += 1

        # 计算文件哈希
        file_hash = self.vt_analyzer._compute_hash(file_path)

        report = ThreatIntelReport(file_hash=file_hash, file_path=file_path)

        # 并行执行各情报源查询
        tasks = [
            self._query_virustotal(file_path),
            self._query_github_advisories(file_hash),
            self._map_mitre_techniques(file_hash, behaviors=behaviors, permissions=permissions),
        ]

        results = await asyncio.gather(*tasks, return_exceptions=True)

        # 处理结果
        if not isinstance(results[0], Exception):
            report.virustotal = results[0]

        if not isinstance(results[1], Exception):
            report.github_advisories = results[1]

        if not isinstance(results[2], Exception):
            report.mitre_techniques = results[2]

        # 计算综合风险
        report.calculate_risk()

        return report

    async def analyze_virustotal(self, file_path: str) -> VirusTotalFinding:
        """仅VirusTotal分析"""
        return await self._query_virustotal(file_path)

    def analyze_virustotal_sync(self, file_path: str) -> VirusTotalFinding:
        """同步VirusTotal分析"""
        self.stats["vt_queries"] += 1

        if file_path.endswith(".apk"):
            return self.vt_analyzer.analyze_apk(file_path)
        return self.vt_analyzer.analyze_file(file_path)

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        return {**self.stats, "virustotal_stats": self.vt_analyzer.get_stats()}


# 便捷函数
def create_threat_intel_manager(**kwargs: Any) -> ThreatIntelManager:
    """创建威胁情报管理器实例"""
    return ThreatIntelManager(**kwargs)


# 测试入口
if __name__ == "__main__":
    import sys

    logging.basicConfig(level=logging.INFO)

    async def main() -> None:
        manager = ThreatIntelManager()

        if len(sys.argv) > 1:
            file_path = sys.argv[1]

            print(f"\n=== 威胁情报分析: {file_path} ===\n")

            report = await manager.analyze_file(file_path)

            print(f"文件哈希: {report.file_hash}")
            print(f"综合风险评分: {report.overall_risk_score:.1f}/100")
            print(f"风险等级: {report.risk_level}")
            print(f"置信度: {report.confidence:.2%}")

            if report.virustotal:
                print("\n--- VirusTotal ---")
                print(f"检测率: {report.virustotal.detection_ratio}")
                print(f"威胁等级: {report.virustotal.threat_level.value}")

            print(f"\n统计: {manager.get_stats()}")
        else:
            print("用法: python threat_intel_manager.py <file_path>")

    asyncio.run(main())
