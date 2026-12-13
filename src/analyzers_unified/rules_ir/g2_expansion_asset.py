"""absorption #53-#58: G2 扩展批次 — 6 项模式吸收 (B 口径)

#53 CodeQL: 变体分析 (种子漏洞→全库变体)
#54 Bearer: 敏感数据分类 (YAML 规则+数据流降噪)
#55 Syft: SBOM cataloger (per-ecosystem+双格式)
#56 SpotBugs: detector 注册 (metadata 驱动+多 pass+置信度)
#57 SonarQube: Quality Gate (门禁+技术债+Hotspot)
#58 Subfinder: 源插件 (子域枚举+限速)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple


# ======================================================================
# #53 CodeQL — 变体分析
# ======================================================================


@dataclass
class SeedVulnerability:
    """种子漏洞 (变体分析的起点)"""

    vuln_id: str
    pattern: re.Pattern  # 漏洞代码模式
    description: str
    cwe: str = ""


class VariantAnalyzer:
    """CodeQL 变体分析器 (模式吸收)。

    模式: 种子漏洞 → 全库扫描 → 变体发现
    """

    def __init__(self) -> None:
        self._seeds: List[SeedVulnerability] = []

    def add_seed(self, seed: SeedVulnerability) -> None:
        self._seeds.append(seed)

    def find_variants(self, codebase: Dict[str, str]) -> List[Dict[str, Any]]:
        """在代码库中查找种子漏洞的变体。

        Args:
            codebase: {file_path: file_content}
        """
        variants = []
        for file_path, content in codebase.items():
            for seed in self._seeds:
                for match in seed.pattern.finditer(content):
                    variants.append(
                        {
                            "file": file_path,
                            "vuln_id": seed.vuln_id,
                            "cwe": seed.cwe,
                            "description": seed.description,
                            "match": match.group(0)[:100],
                            "position": match.start(),
                            "variant_of": seed.vuln_id,
                        }
                    )
        return variants


# ======================================================================
# #54 Bearer — 敏感数据分类
# ======================================================================


@dataclass
class DataRule:
    """敏感数据规则 (Bearer YAML 规则模式)"""

    rule_id: str
    data_type: str  # 密码/令牌/信用卡/SSN 等
    pattern: re.Pattern
    severity: str  # critical | high | medium | low
    description: str


BEARER_RULES: List[DataRule] = [
    DataRule(
        "bearer-001",
        "api_key",
        re.compile(r'(?:api[_-]?key|apikey)\s*[=:]\s*["\'][\w\-]{20,}["\']', re.I),
        "critical",
        "API key exposure",
    ),
    DataRule(
        "bearer-002",
        "password",
        re.compile(r'(?:password|passwd|pwd)\s*[=:]\s*["\'][^"\']{8,}["\']', re.I),
        "critical",
        "Password in code",
    ),
    DataRule(
        "bearer-003", "aws_key", re.compile(r"AKIA[0-9A-Z]{16}"), "critical", "AWS access key"
    ),
    DataRule(
        "bearer-004",
        "private_key",
        re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
        "critical",
        "Private key material",
    ),
    DataRule(
        "bearer-005",
        "jwt",
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."),
        "high",
        "JWT token",
    ),
    DataRule(
        "bearer-006",
        "credit_card",
        re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14})\b"),
        "high",
        "Credit card number",
    ),
    DataRule(
        "bearer-007", "ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "high", "Social security number"
    ),
    DataRule(
        "bearer-008",
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"),
        "low",
        "Email address",
    ),
]


class SensitiveDataClassifier:
    """Bearer 敏感数据分类器 (模式吸收)。"""

    def __init__(self, rules: Optional[List[DataRule]] = None) -> None:
        self.rules = rules or BEARER_RULES

    def classify(self, content: str) -> List[Dict[str, Any]]:
        """分类内容中的敏感数据。"""
        findings = []
        for rule in self.rules:
            for match in rule.pattern.finditer(content):
                findings.append(
                    {
                        "rule_id": rule.rule_id,
                        "data_type": rule.data_type,
                        "severity": rule.severity,
                        "description": rule.description,
                        "match": match.group(0)[:50],  # 截断避免泄露
                        "position": match.start(),
                    }
                )
        # 按严重度排序
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        findings.sort(key=lambda f: severity_order.get(f["severity"], 4))
        return findings


# ======================================================================
# #55 Syft — SBOM cataloger
# ======================================================================


@dataclass
class Package:
    """SBOM 包条目"""

    name: str
    version: str
    ecosystem: str  # npm | pypi | maven | gem | cargo
    license: str = ""
    source_file: str = ""


class SBOMCataloger:
    """Syft SBOM cataloger (模式吸收)。

    模式: per-ecosystem cataloger + 双格式输出
    """

    # per-ecosystem 解析器
    ECOSYSTEM_PARSERS: Dict[str, str] = {
        "requirements.txt": "pypi",
        "pyproject.toml": "pypi",
        "package.json": "npm",
        "pom.xml": "maven",
        "Gemfile": "gem",
        "Cargo.toml": "cargo",
        "go.mod": "go",
    }

    def catalog(self, file_path: str, content: str) -> List[Package]:
        """解析依赖文件 → 包列表。"""
        ecosystem = self._detect_ecosystem(file_path)
        if ecosystem == "pypi":
            return self._parse_requirements(content, file_path)
        elif ecosystem == "npm":
            return self._parse_package_json(content, file_path)
        return []

    def _detect_ecosystem(self, file_path: str) -> str:
        """检测生态系统。"""
        filename = file_path.split("/")[-1] if "/" in file_path else file_path
        return self.ECOSYSTEM_PARSERS.get(filename, "unknown")

    def _parse_requirements(self, content: str, source: str) -> List[Package]:
        """解析 requirements.txt。"""
        packages = []
        for line in content.split("\n"):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # package==version 或 package>=version
            m = re.match(r"([a-zA-Z0-9_.-]+)\s*[=><]+\s*([\d.]+)", line)
            if m:
                packages.append(
                    Package(
                        name=m.group(1), version=m.group(2), ecosystem="pypi", source_file=source
                    )
                )
            else:
                # 无版本
                m2 = re.match(r"([a-zA-Z0-9_.-]+)", line)
                if m2:
                    packages.append(
                        Package(
                            name=m2.group(1),
                            version="unknown",
                            ecosystem="pypi",
                            source_file=source,
                        )
                    )
        return packages

    def _parse_package_json(self, content: str, source: str) -> List[Package]:
        """解析 package.json。"""
        import json

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return []

        packages = []
        for section in ("dependencies", "devDependencies"):
            for name, version in data.get(section, {}).items():
                packages.append(
                    Package(
                        name=name,
                        version=str(version).lstrip("^~"),
                        ecosystem="npm",
                        source_file=source,
                    )
                )
        return packages

    def to_cyclonedx(self, packages: List[Package]) -> Dict[str, Any]:
        """输出 CycloneDX 格式。"""
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {
                    "type": "library",
                    "name": p.name,
                    "version": p.version,
                    "purl": f"pkg:{p.ecosystem}/{p.name}@{p.version}",
                }
                for p in packages
            ],
        }

    def to_spdx(self, packages: List[Package]) -> Dict[str, Any]:
        """输出 SPDX 格式。"""
        return {
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {
                    "name": p.name,
                    "versionInfo": p.version,
                    "externalRefs": [
                        {
                            "referenceCategory": "PACKAGE-MANAGER",
                            "referenceLocator": f"pkg:{p.ecosystem}/{p.name}@{p.version}",
                        }
                    ],
                }
                for p in packages
            ],
        }


# ======================================================================
# #56 SpotBugs — detector 注册
# ======================================================================


@dataclass
class DetectorMeta:
    """detector 元数据 (SpotBugs 模式)"""

    detector_id: str
    category: str  # correctness | performance | security | style
    confidence: str  # high | medium | low
    description: str
    check_func: Callable[[str], List[Dict[str, Any]]]


class DetectorRegistry:
    """SpotBugs detector 注册表 (模式吸收)。

    模式: metadata 驱动注册 + 多 pass 调度 + 置信度分级
    """

    def __init__(self) -> None:
        self._detectors: List[DetectorMeta] = []

    def register(self, meta: DetectorMeta) -> None:
        self._detectors.append(meta)

    def run_pass(self, content: str, category: Optional[str] = None) -> List[Dict[str, Any]]:
        """运行一轮检测 (可按类别过滤)。"""
        results = []
        for det in self._detectors:
            if category and det.category != category:
                continue
            findings = det.check_func(content)
            for f in findings:
                f["detector"] = det.detector_id
                f["confidence"] = det.confidence
                f["category"] = det.category
            results.extend(findings)
        return results

    def run_all_passes(self, content: str) -> List[Dict[str, Any]]:
        """多 pass: 按类别顺序执行。"""
        all_results = []
        for category in ("security", "correctness", "performance", "style"):
            all_results.extend(self.run_pass(content, category))
        return all_results


# ======================================================================
# #57 SonarQube — Quality Gate
# ======================================================================


@dataclass
class QualityGateCondition:
    """门禁条件"""

    metric: str  # new_issues | coverage | duplicated_lines
    operator: str  # > | <
    threshold: float
    error_value: float


@dataclass
class QualityGateResult:
    """门禁结果"""

    passed: bool
    conditions: List[Dict[str, Any]]
    failed_conditions: List[str]


class QualityGate:
    """SonarQube Quality Gate (模式吸收)。

    模式: 多条件门禁 + 技术债量化 + Hotspot 复核
    """

    DEFAULT_CONDITIONS = [
        QualityGateCondition("new_issues", ">", 0, 0),
        QualityGateCondition("security_hotspots", ">", 0, 0),
        QualityGateCondition("coverage", "<", 80.0, 80.0),
    ]

    def __init__(self, conditions: Optional[List[QualityGateCondition]] = None) -> None:
        self.conditions = conditions or self.DEFAULT_CONDITIONS

    def evaluate(self, metrics: Dict[str, float]) -> QualityGateResult:
        """评估门禁。"""
        condition_results = []
        failed = []

        for cond in self.conditions:
            value = metrics.get(cond.metric, cond.error_value)
            if cond.operator == ">":
                passed = value <= cond.threshold
            else:  # <
                passed = value >= cond.threshold

            condition_results.append(
                {
                    "metric": cond.metric,
                    "operator": cond.operator,
                    "threshold": cond.threshold,
                    "value": value,
                    "passed": passed,
                }
            )
            if not passed:
                failed.append(f"{cond.metric} {cond.operator} {cond.threshold} (got {value})")

        return QualityGateResult(
            passed=len(failed) == 0,
            conditions=condition_results,
            failed_conditions=failed,
        )

    @staticmethod
    def calculate_tech_debt(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """技术债量化 (SonarQube 模式)。"""
        # 估算: 每个 finding 修复时间 (按严重度)
        effort_map = {"critical": 60, "high": 30, "medium": 15, "low": 5}  # 分钟
        total_minutes = sum(effort_map.get(f.get("severity", "low"), 5) for f in findings)
        return {
            "total_findings": len(findings),
            "effort_minutes": total_minutes,
            "effort_hours": round(total_minutes / 60, 1),
            "effort_days": round(total_minutes / 480, 1),  # 8h/day
        }


# ======================================================================
# #58 Subfinder — 源插件
# ======================================================================


@dataclass
class SourcePlugin:
    """数据源插件 (Subfinder 模式)"""

    name: str
    source_type: str  # passive | active
    rate_limit: float  # 每秒最大请求数
    enabled: bool = True


class SourcePluginManager:
    """Subfinder 源插件管理器 (模式吸收)。

    模式: 多源插件 + 限速 + 被动枚举
    """

    BUILTIN_SOURCES = [
        SourcePlugin("crtsh", "passive", 1.0),
        SourcePlugin("virustotal", "passive", 4.0),
        SourcePlugin("shodan", "passive", 2.0),
        SourcePlugin("censys", "passive", 2.0),
        SourcePlugin("dnsdumpster", "passive", 0.5),
        SourcePlugin("github", "passive", 10.0),
    ]

    def __init__(self, sources: Optional[List[SourcePlugin]] = None) -> None:
        self.sources = sources or self.BUILTIN_SOURCES
        self._request_counts: Dict[str, int] = {}

    def get_enabled(self) -> List[SourcePlugin]:
        """获取已启用源。"""
        return [s for s in self.sources if s.enabled]

    def get_passive_sources(self) -> List[SourcePlugin]:
        """获取被动源。"""
        return [s for s in self.sources if s.enabled and s.source_type == "passive"]

    def check_rate_limit(self, source_name: str, current_rate: float) -> bool:
        """检查限速。"""
        for source in self.sources:
            if source.name == source_name:
                return current_rate <= source.rate_limit
        return False

    def enumerate_subdomains(
        self, domain: str, mock_results: Optional[Dict[str, List[str]]] = None
    ) -> Dict[str, List[str]]:
        """枚举子域 (被动源聚合)。

        Args:
            domain: 目标域名
            mock_results: 模拟结果 (测试用) {source_name: [subdomains]}
        """
        results: Dict[str, List[str]] = {}
        for source in self.get_passive_sources():
            if mock_results and source.name in mock_results:
                results[source.name] = mock_results[source.name]
            else:
                results[source.name] = []  # 无数据
        return results

    def merge_results(self, results: Dict[str, List[str]]) -> List[str]:
        """合并去重。"""
        all_subs = set()
        for subs in results.values():
            all_subs.update(subs)
        return sorted(all_subs)


__all__ = [
    # #53
    "SeedVulnerability",
    "VariantAnalyzer",
    # #54
    "DataRule",
    "BEARER_RULES",
    "SensitiveDataClassifier",
    # #55
    "Package",
    "SBOMCataloger",
    # #56
    "DetectorMeta",
    "DetectorRegistry",
    # #57
    "QualityGateCondition",
    "QualityGateResult",
    "QualityGate",
    # #58
    "SourcePlugin",
    "SourcePluginManager",
]
