"""
VulnChainBuilder - 漏洞利用链自动构建
========================================

从独立漏洞列表中分析依赖关系，构建链式利用路径。

链构建策略:
1. 信息泄露 → 密钥获取 → 解密通信 → 数据窃取
2. 注入 → 代码执行 → 提权 → 持久化
3. 认证绕过 → 越权访问 → 数据泄露
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .context import VulnerabilityInfo


logger = logging.getLogger(__name__)


@dataclass
class ChainLink:
    """攻击链中的单个环节。"""

    vulnerability: VulnerabilityInfo
    step_number: int
    purpose: str  # 在链中的作用
    prerequisites: List[str] = field(default_factory=list)
    provides: List[str] = field(default_factory=list)  # 为后续步骤提供什么

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step": self.step_number,
            "vuln_id": self.vulnerability.vuln_id,
            "title": self.vulnerability.title,
            "severity": self.vulnerability.severity,
            "purpose": self.purpose,
            "prerequisites": self.prerequisites,
            "provides": self.provides,
        }


@dataclass
class AttackChain:
    """完整的攻击链。"""

    chain_id: str = ""
    name: str = ""
    description: str = ""
    impact: str = ""
    overall_severity: str = "HIGH"
    overall_cvss: float = 0.0
    links: List[ChainLink] = field(default_factory=list)
    feasibility: float = 0.0  # 0-1 可行性评分

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "name": self.name,
            "description": self.description,
            "impact": self.impact,
            "overall_severity": self.overall_severity,
            "overall_cvss": self.overall_cvss,
            "feasibility": round(self.feasibility, 2),
            "steps_count": len(self.links),
            "steps": [link.to_dict() for link in self.links],
        }


# 漏洞分类
VULN_CATEGORIES = {
    "info_disclosure": {
        "keywords": ["information", "leak", "disclosure", "expose", "debug"],
        "provides": ["information", "keys", "credentials"],
    },
    "crypto_weakness": {
        "keywords": ["crypto", "weak", "cipher", "rsa", "aes", "des", "key"],
        "provides": ["decryption", "keys", "plaintext"],
    },
    "injection": {
        "keywords": ["injection", "command", "sql", "xss", "rce"],
        "provides": ["code_execution", "data_access"],
    },
    "auth_bypass": {
        "keywords": ["auth", "bypass", "session", "token", "login"],
        "provides": ["access", "privileges"],
    },
    "memory_corruption": {
        "keywords": ["buffer", "overflow", "heap", "stack", "use-after-free", "oob"],
        "provides": ["code_execution", "memory_read"],
    },
    "config_weakness": {
        "keywords": ["config", "hardcoded", "default", "insecure"],
        "provides": ["credentials", "access"],
    },
}

# 常见攻击链模板
CHAIN_TEMPLATES = [
    {
        "name": "Data Exfiltration Chain",
        "pattern": ["info_disclosure", "crypto_weakness"],
        "impact": "Decrypt and exfiltrate sensitive communications",
    },
    {
        "name": "Remote Code Execution Chain",
        "pattern": ["injection", "memory_corruption"],
        "impact": "Achieve arbitrary code execution on target",
    },
    {
        "name": "Account Takeover Chain",
        "pattern": ["auth_bypass", "info_disclosure"],
        "impact": "Gain unauthorized access to user accounts",
    },
    {
        "name": "Privilege Escalation Chain",
        "pattern": ["config_weakness", "auth_bypass"],
        "impact": "Escalate from normal to admin privileges",
    },
    {
        "name": "Full Compromise Chain",
        "pattern": ["info_disclosure", "crypto_weakness", "injection"],
        "impact": "Complete compromise of application security",
    },
]


class VulnChainBuilder:
    """漏洞利用链自动构建器。"""

    def __init__(self) -> None:
        self.logger = logging.getLogger("vuln_chain_builder")

    def build_chains(self, vulnerabilities: List[VulnerabilityInfo]) -> List[AttackChain]:
        """从漏洞列表构建所有可能的攻击链。"""
        if not vulnerabilities:
            return []

        # 分类漏洞
        categorized = self._categorize_vulnerabilities(vulnerabilities)

        # 基于模板匹配攻击链
        chains = []
        for template in CHAIN_TEMPLATES:
            chain = self._try_build_chain(template, categorized, vulnerabilities)
            if chain:
                chains.append(chain)

        # 按可行性排序
        chains.sort(key=lambda c: c.feasibility, reverse=True)

        self.logger.info(
            f"Built {len(chains)} attack chains from {len(vulnerabilities)} vulnerabilities"
        )
        return chains

    def _categorize_vulnerabilities(
        self, vulns: List[VulnerabilityInfo]
    ) -> Dict[str, List[VulnerabilityInfo]]:
        """将漏洞分类。"""
        categorized: Dict[str, List[VulnerabilityInfo]] = {cat: [] for cat in VULN_CATEGORIES}

        for vuln in vulns:
            text = f"{vuln.title} {vuln.description} {vuln.cwe_id}".lower()
            for cat, info in VULN_CATEGORIES.items():
                if any(kw in text for kw in info["keywords"]):
                    categorized[cat].append(vuln)

        return categorized

    def _try_build_chain(
        self,
        template: Dict[str, Any],
        categorized: Dict[str, List[VulnerabilityInfo]],
        all_vulns: List[VulnerabilityInfo],
    ) -> Optional[AttackChain]:
        """尝试根据模板构建攻击链。"""
        pattern = template["pattern"]

        # 检查所有必需类别是否有漏洞
        links = []
        for i, category in enumerate(pattern):
            vulns_in_category = categorized.get(category, [])
            if not vulns_in_category:
                return None  # 缺少必要环节

            # 选择最高严重度的漏洞
            best_vuln = max(
                vulns_in_category,
                key=lambda v: {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}.get(
                    v.severity, 0
                ),
            )

            cat_info = VULN_CATEGORIES[category]
            link = ChainLink(
                vulnerability=best_vuln,
                step_number=i + 1,
                purpose=f"Stage {i + 1}: {category.replace('_', ' ').title()}",
                provides=cat_info["provides"],
            )
            if i > 0:
                prev_cat = pattern[i - 1]
                link.prerequisites = VULN_CATEGORIES[prev_cat]["provides"]

            links.append(link)

        # 计算链的可行性
        feasibility = self._calculate_feasibility(links)

        # 计算整体严重度
        severity_scores = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
        max_sev_score = max(severity_scores.get(link.vulnerability.severity, 0) for link in links)
        overall_severity = {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW", 0: "INFO"}[
            max_sev_score
        ]

        # 计算整体 CVSS
        cvss_scores = [
            link.vulnerability.cvss_score for link in links if link.vulnerability.cvss_score > 0
        ]
        overall_cvss = max(cvss_scores) if cvss_scores else 0.0

        chain = AttackChain(
            chain_id=f"CHAIN-{template['name'].replace(' ', '-').upper()[:20]}",
            name=template["name"],
            description=template.get("impact", ""),
            impact=template.get("impact", ""),
            overall_severity=overall_severity,
            overall_cvss=overall_cvss,
            links=links,
            feasibility=feasibility,
        )
        return chain

    def _calculate_feasibility(self, links: List[ChainLink]) -> float:
        """计算攻击链可行性。"""
        if not links:
            return 0.0

        # 基于每个环节的置信度
        confidences = [link.vulnerability.confidence for link in links]
        avg_confidence = sum(confidences) / len(confidences) if confidences else 0

        # 链越长越难（衰减因子）
        length_factor = 0.9 ** (len(links) - 1)

        # 已验证的环节更可靠
        verified_ratio = sum(1 for l in links if l.vulnerability.verified) / len(links)
        verification_bonus = 1.0 + 0.2 * verified_ratio

        return min(avg_confidence * length_factor * verification_bonus, 1.0)
