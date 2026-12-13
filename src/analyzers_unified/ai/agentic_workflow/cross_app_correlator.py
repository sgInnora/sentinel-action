"""
Cross-App/Cross-Version Vulnerability Correlator — Phase 17

跨应用/跨版本漏洞关联引擎:
1. SDK传播追踪 — 同一SDK漏洞在多个应用中的传播
2. 版本回归检测 — 同一应用不同版本的漏洞引入/修复追踪
3. 共享库指纹 — 基于库特征码识别共享组件
4. 漏洞传播图 — 构建跨应用漏洞传播知识图谱

差异化:
- MobSF: 单应用分析,无跨应用关联
- Semgrep: 单仓库,无版本追踪
- Innora: 525工具+关联引擎→跨应用漏洞传播图

用法:
    from src.analyzers_unified.ai.agentic_workflow.cross_app_correlator import (
        CrossAppCorrelator, SDKFingerprint, VersionDiff,
    )

    correlator = CrossAppCorrelator()
    correlator.add_analysis("app_v1.apk", findings_v1)
    correlator.add_analysis("app_v2.apk", findings_v2)
    propagation = correlator.detect_sdk_propagation()
    regression = correlator.detect_version_regression("app_v1.apk", "app_v2.apk")
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ============================================================================
# 1. Data Structures
# ============================================================================


@dataclass
class SDKFingerprint:
    """共享库/SDK指纹"""

    name: str  # "okhttp" / "retrofit" / "gson"
    version: str = ""  # "4.9.3"
    package_prefix: str = ""  # "com.squareup.okhttp3"
    hash: str = ""  # 库内容hash
    known_cves: List[str] = field(default_factory=list)
    # 已知CVE: ["CVE-2023-0001"]

    @property
    def fingerprint_key(self) -> str:
        return f"{self.name}:{self.version}" if self.version else self.name

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "package_prefix": self.package_prefix,
            "known_cves": self.known_cves,
        }


@dataclass
class AppAnalysis:
    """单个应用的分析结果摘要"""

    app_id: str  # "com.example.app"
    app_path: str  # "samples/app.apk"
    version: str = ""  # "1.2.3"
    version_code: int = 0
    findings: List[Dict[str, Any]] = field(default_factory=list)
    # UnifiedFinding.to_dict() 格式
    sdks: List[SDKFingerprint] = field(default_factory=list)
    permissions: List[str] = field(default_factory=list)
    components: List[str] = field(default_factory=list)
    timestamp: str = ""

    @property
    def cwe_set(self) -> Set[str]:
        cwes = set()
        for f in self.findings:
            cwe = f.get("cwe_id", "") or f.get("cwe", "")
            if cwe:
                cwes.add(cwe)
        return cwes

    @property
    def sdk_names(self) -> Set[str]:
        return {sdk.name for sdk in self.sdks}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "app_id": self.app_id,
            "app_path": self.app_path,
            "version": self.version,
            "findings_count": len(self.findings),
            "cwes": sorted(self.cwe_set),
            "sdks": [s.to_dict() for s in self.sdks],
        }


@dataclass
class SDKPropagation:
    """SDK漏洞传播记录"""

    sdk: SDKFingerprint
    affected_apps: List[str] = field(default_factory=list)
    # app_id列表
    common_cwes: Set[str] = field(default_factory=set)
    # 这些app共有的CWE(来自同一SDK)
    propagation_score: float = 0.0
    # 传播严重度 (0-1)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sdk": self.sdk.to_dict(),
            "affected_apps": self.affected_apps,
            "common_cwes": sorted(self.common_cwes),
            "propagation_score": round(self.propagation_score, 3),
            "affected_count": len(self.affected_apps),
        }


@dataclass
class VersionDiff:
    """版本间漏洞差异"""

    app_id: str
    old_version: str
    new_version: str
    introduced: List[str] = field(default_factory=list)
    # 新引入的CWE
    fixed: List[str] = field(default_factory=list)
    # 已修复的CWE
    persistent: List[str] = field(default_factory=list)
    # 持续存在的CWE
    sdk_changes: List[Dict[str, str]] = field(default_factory=list)
    # [{"sdk": "okhttp", "old": "4.9.3", "new": "4.10.0"}]
    regression_score: float = 0.0
    # 回归严重度 (0=改善, 1=严重退步)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "app_id": self.app_id,
            "old_version": self.old_version,
            "new_version": self.new_version,
            "introduced": self.introduced,
            "fixed": self.fixed,
            "persistent": self.persistent,
            "sdk_changes": self.sdk_changes,
            "regression_score": round(self.regression_score, 3),
        }


@dataclass
class CorrelationGraph:
    """跨应用漏洞关联图"""

    nodes: List[Dict[str, Any]] = field(default_factory=list)
    # 应用节点
    edges: List[Dict[str, Any]] = field(default_factory=list)
    # 关联边(共享SDK/共享漏洞)
    propagations: List[SDKPropagation] = field(default_factory=list)
    regressions: List[VersionDiff] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nodes": self.nodes,
            "edges": self.edges,
            "propagations": [p.to_dict() for p in self.propagations],
            "regressions": [r.to_dict() for r in self.regressions],
            "summary": {
                "total_apps": len(self.nodes),
                "total_edges": len(self.edges),
                "sdk_propagations": len(self.propagations),
                "version_regressions": len(self.regressions),
            },
        }


# ============================================================================
# 2. Known SDK Vulnerability Database
# ============================================================================

# 常见Android SDK已知漏洞
KNOWN_SDK_VULNS: Dict[str, Dict[str, Any]] = {
    "okhttp": {
        "affected_versions": [
            "3.*",
            "4.0.*",
            "4.1.*",
            "4.2.*",
            "4.3.*",
            "4.4.*",
            "4.5.*",
            "4.6.*",
            "4.7.*",
            "4.8.*",
        ],
        "cves": ["CVE-2023-0833"],
        "cwes": ["CWE-295"],
        "description": "Certificate validation bypass",
    },
    "gson": {
        "affected_versions": ["2.8.*"],
        "cves": ["CVE-2022-25647"],
        "cwes": ["CWE-502"],
        "description": "Deserialization of untrusted data",
    },
    "log4j": {
        "affected_versions": [
            "2.0.*",
            "2.1.*",
            "2.2.*",
            "2.3.*",
            "2.4.*",
            "2.5.*",
            "2.6.*",
            "2.7.*",
            "2.8.*",
            "2.9.*",
            "2.10.*",
            "2.11.*",
            "2.12.*",
            "2.13.*",
            "2.14.*",
        ],
        "cves": ["CVE-2021-44228"],
        "cwes": ["CWE-502", "CWE-400"],
        "description": "Log4Shell RCE",
    },
    "jackson-databind": {
        "affected_versions": ["2.9.*", "2.10.*", "2.11.*", "2.12.*"],
        "cves": ["CVE-2020-36518"],
        "cwes": ["CWE-787"],
        "description": "DoS via deeply nested JSON",
    },
    "commons-collections": {
        "affected_versions": ["3.*", "4.0"],
        "cves": ["CVE-2015-6420"],
        "cwes": ["CWE-502"],
        "description": "Java deserialization RCE",
    },
    "bouncy-castle": {
        "affected_versions": ["1.5*", "1.6*"],
        "cves": ["CVE-2020-28052"],
        "cwes": ["CWE-327"],
        "description": "Weak OpenBSDBcrypt password hashing",
    },
    "retrofit": {
        "affected_versions": ["1.*"],
        "cves": [],
        "cwes": ["CWE-319"],
        "description": "Default HTTP (no HTTPS enforcement)",
    },
    "webview": {
        "affected_versions": ["*"],
        "cves": [],
        "cwes": ["CWE-749", "CWE-79"],
        "description": "JavaScript bridge and XSS risks",
    },
}

# Severity权重
SEVERITY_WEIGHT = {
    "CRITICAL": 1.0,
    "HIGH": 0.7,
    "MEDIUM": 0.4,
    "LOW": 0.1,
    "INFO": 0.0,
}


# ============================================================================
# 3. CrossAppCorrelator — 核心关联引擎
# ============================================================================


class CrossAppCorrelator:
    """跨应用/跨版本漏洞关联引擎"""

    def __init__(self) -> None:
        self._analyses: Dict[str, AppAnalysis] = {}
        # key = app_path

    def add_analysis(
        self,
        app_path: str,
        findings: List[Dict[str, Any]],
        app_id: str = "",
        version: str = "",
        sdks: Optional[List[SDKFingerprint]] = None,
    ) -> None:
        """添加一个应用的分析结果"""
        if not app_id:
            app_id = self._infer_app_id(app_path, findings)

        analysis = AppAnalysis(
            app_id=app_id,
            app_path=app_path,
            version=version,
            findings=findings,
            sdks=sdks or self._detect_sdks(findings),
        )
        self._analyses[app_path] = analysis

    def detect_sdk_propagation(self) -> List[SDKPropagation]:
        """检测SDK漏洞在多个应用中的传播"""
        # 按SDK分组
        sdk_apps: Dict[str, List[Tuple[str, AppAnalysis]]] = defaultdict(list)
        for path, analysis in self._analyses.items():
            for sdk in analysis.sdks:
                sdk_apps[sdk.name].append((path, analysis))

        propagations = []
        for sdk_name, app_list in sdk_apps.items():
            if len(app_list) < 2:
                continue  # 至少2个应用才算传播

            # 查找共有CWE
            cwe_sets = [a.cwe_set for _, a in app_list]
            if not cwe_sets:
                continue
            common_cwes = cwe_sets[0]
            for s in cwe_sets[1:]:
                common_cwes = common_cwes & s

            # SDK已知漏洞CWE
            known = KNOWN_SDK_VULNS.get(sdk_name, {})
            known_cwes = set(known.get("cwes", []))
            # 交集: 多个app共有且属于SDK已知漏洞
            sdk_cwes = common_cwes & known_cwes if known_cwes else common_cwes

            if not sdk_cwes and not known_cwes:
                # 如果没有已知CWE,看共有CWE是否有意义
                if not common_cwes:
                    continue

            # 构建传播记录
            sdk_fp = (
                app_list[0][1].sdks[0] if app_list[0][1].sdks else SDKFingerprint(name=sdk_name)
            )
            for s in app_list[0][1].sdks:
                if s.name == sdk_name:
                    sdk_fp = s
                    break

            propagation = SDKPropagation(
                sdk=sdk_fp,
                affected_apps=[a.app_id for _, a in app_list],
                common_cwes=sdk_cwes or common_cwes,
                propagation_score=self._calc_propagation_score(
                    len(app_list), sdk_cwes or common_cwes
                ),
            )
            propagations.append(propagation)

        return sorted(propagations, key=lambda p: p.propagation_score, reverse=True)

    def detect_version_regression(self, old_path: str, new_path: str) -> VersionDiff:
        """检测版本间漏洞回归"""
        old = self._analyses.get(old_path)
        new = self._analyses.get(new_path)

        if not old or not new:
            raise ValueError(f"Analysis not found: {old_path} or {new_path}")

        old_cwes = old.cwe_set
        new_cwes = new.cwe_set

        introduced = sorted(new_cwes - old_cwes)
        fixed = sorted(old_cwes - new_cwes)
        persistent = sorted(old_cwes & new_cwes)

        # SDK变更
        sdk_changes = self._diff_sdks(old.sdks, new.sdks)

        # 回归分数
        regression_score = self._calc_regression_score(introduced, fixed, persistent, new.findings)

        return VersionDiff(
            app_id=old.app_id,
            old_version=old.version,
            new_version=new.version,
            introduced=introduced,
            fixed=fixed,
            persistent=persistent,
            sdk_changes=sdk_changes,
            regression_score=regression_score,
        )

    def build_correlation_graph(self) -> CorrelationGraph:
        """构建跨应用关联图"""
        graph = CorrelationGraph()

        # 节点
        for path, analysis in self._analyses.items():
            graph.nodes.append(analysis.to_dict())

        # 边: 共享SDK
        paths = list(self._analyses.keys())
        for i in range(len(paths)):
            for j in range(i + 1, len(paths)):
                a1 = self._analyses[paths[i]]
                a2 = self._analyses[paths[j]]
                shared_sdks = a1.sdk_names & a2.sdk_names
                if shared_sdks:
                    graph.edges.append(
                        {
                            "source": a1.app_id,
                            "target": a2.app_id,
                            "type": "shared_sdk",
                            "shared_sdks": sorted(shared_sdks),
                        }
                    )
                # 边: 共享CWE
                shared_cwes = a1.cwe_set & a2.cwe_set
                if shared_cwes:
                    graph.edges.append(
                        {
                            "source": a1.app_id,
                            "target": a2.app_id,
                            "type": "shared_cwe",
                            "shared_cwes": sorted(shared_cwes),
                        }
                    )

        # 传播
        graph.propagations = self.detect_sdk_propagation()

        # 版本回归(自动检测同app_id不同版本)
        app_versions: Dict[str, List[str]] = defaultdict(list)
        for path, analysis in self._analyses.items():
            app_versions[analysis.app_id].append(path)
        for app_id, app_paths in app_versions.items():
            if len(app_paths) >= 2:
                # 按版本排序
                sorted_paths = sorted(
                    app_paths,
                    key=lambda p: self._analyses[p].version_code or 0,
                )
                for k in range(len(sorted_paths) - 1):
                    try:
                        diff = self.detect_version_regression(sorted_paths[k], sorted_paths[k + 1])
                        graph.regressions.append(diff)
                    except Exception:
                        pass

        return graph

    def get_sdk_risk_report(self) -> Dict[str, Any]:
        """SDK风险报告"""
        all_sdks: Dict[str, Dict] = {}
        for _, analysis in self._analyses.items():
            for sdk in analysis.sdks:
                key = sdk.fingerprint_key
                if key not in all_sdks:
                    all_sdks[key] = {
                        "sdk": sdk.to_dict(),
                        "apps": [],
                        "known_vulns": KNOWN_SDK_VULNS.get(sdk.name, {}),
                    }
                all_sdks[key]["apps"].append(analysis.app_id)

        # 排序: 有已知CVE的优先
        risky = sorted(
            all_sdks.values(),
            key=lambda x: len(x["known_vulns"].get("cves", [])),
            reverse=True,
        )
        return {
            "total_unique_sdks": len(all_sdks),
            "sdks_with_known_vulns": sum(
                1 for s in all_sdks.values() if s["known_vulns"].get("cves")
            ),
            "sdk_details": risky[:50],
        }

    # --- Private helpers ---

    @staticmethod
    def _infer_app_id(app_path: str, findings: List[Dict]) -> str:
        """从findings推断app_id"""
        for f in findings:
            target = f.get("target", {})
            if isinstance(target, dict):
                path = target.get("path", "")
                if path and "." in path:
                    parts = path.split("/")
                    if len(parts) >= 2:
                        return ".".join(parts[:3])
        # fallback: 文件名
        import os

        return os.path.splitext(os.path.basename(app_path))[0]

    @staticmethod
    def _detect_sdks(findings: List[Dict]) -> List[SDKFingerprint]:
        """从findings中检测SDK"""
        sdk_patterns = {
            "okhttp": r"okhttp|OkHttp",
            "retrofit": r"retrofit|Retrofit",
            "gson": r"com\.google\.gson",
            "jackson": r"jackson|fasterxml",
            "log4j": r"log4j|Log4j",
            "bouncy-castle": r"bouncycastle|BouncyCastle",
            "commons-collections": r"commons\.collections",
            "webview": r"WebView|webview",
        }
        detected = set()
        for f in findings:
            text = json.dumps(f, default=str)
            for sdk_name, pattern in sdk_patterns.items():
                if re.search(pattern, text, re.IGNORECASE):
                    detected.add(sdk_name)

        return [SDKFingerprint(name=n) for n in sorted(detected)]

    @staticmethod
    def _calc_propagation_score(app_count: int, cwes: Set[str]) -> float:
        """传播严重度: app数量×CWE严重性"""
        base = min(app_count / 10, 1.0)  # 10+应用 = 1.0
        cwe_weight = 0.0
        for cwe in cwes:
            # 高危CWE加权
            if cwe in ("CWE-502", "CWE-78", "CWE-89"):
                cwe_weight += 0.3
            elif cwe in ("CWE-295", "CWE-327", "CWE-798"):
                cwe_weight += 0.2
            else:
                cwe_weight += 0.1
        return min(base + min(cwe_weight, 0.5), 1.0)

    @staticmethod
    def _diff_sdks(
        old_sdks: List[SDKFingerprint],
        new_sdks: List[SDKFingerprint],
    ) -> List[Dict[str, str]]:
        """SDK版本差异"""
        old_map = {s.name: s for s in old_sdks}
        new_map = {s.name: s for s in new_sdks}
        changes = []

        all_names = set(old_map.keys()) | set(new_map.keys())
        for name in sorted(all_names):
            old_v = old_map.get(name)
            new_v = new_map.get(name)
            if old_v and new_v:
                if old_v.version != new_v.version:
                    changes.append(
                        {
                            "sdk": name,
                            "old_version": old_v.version,
                            "new_version": new_v.version,
                            "change": "updated",
                        }
                    )
            elif old_v and not new_v:
                changes.append(
                    {
                        "sdk": name,
                        "old_version": old_v.version,
                        "new_version": "",
                        "change": "removed",
                    }
                )
            elif new_v and not old_v:
                changes.append(
                    {
                        "sdk": name,
                        "old_version": "",
                        "new_version": new_v.version,
                        "change": "added",
                    }
                )

        return changes

    @staticmethod
    def _calc_regression_score(
        introduced: List[str],
        fixed: List[str],
        persistent: List[str],
        new_findings: List[Dict],
    ) -> float:
        """回归严重度 (0=大幅改善, 1=严重退步)"""
        if not introduced and not persistent:
            return 0.0

        # 新引入的漏洞权重高
        intro_score = 0.0
        for cwe in introduced:
            # 找对应severity
            for f in new_findings:
                if (f.get("cwe_id") or f.get("cwe", "")) == cwe:
                    sev = (f.get("severity", "") or "").upper()
                    intro_score += SEVERITY_WEIGHT.get(sev, 0.2)
                    break
            else:
                intro_score += 0.3

        # 修复的减分
        fix_score = len(fixed) * 0.2

        raw = intro_score - fix_score
        return max(0.0, min(raw / max(len(introduced) + len(persistent), 1), 1.0))

    @property
    def analysis_count(self) -> int:
        return len(self._analyses)

    def get_analysis(self, app_path: str) -> Optional[AppAnalysis]:
        return self._analyses.get(app_path)
