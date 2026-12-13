"""
SBOMGenerator — Phase 25.1
SBOM生成 + 依赖扫描 + 容器扫描 + 漏洞匹配

CIC共识(4-LLM 15轮):
- CycloneDX 1.5 / SPDX 2.3 双格式输出
- 4语言依赖解析 (Python/Node/Java/Go)
- PURL标准包标识
- OSV API漏洞匹配
- 与UnifiedFinding/VulnPrioritizer集成
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


try:
    import tomllib
except ImportError:
    try:
        import tomli as tomllib  # type: ignore
    except ImportError:
        tomllib = None  # type: ignore

try:
    import httpx

    _HAS_HTTPX = True
except ImportError:
    _HAS_HTTPX = False

try:
    from defusedxml import ElementTree as ET
except ImportError:
    from xml.etree import ElementTree as ET


# ============================================================
# 枚举
# ============================================================


class ComponentType(StrEnum):
    LIBRARY = "library"
    FRAMEWORK = "framework"
    APPLICATION = "application"
    CONTAINER = "container"
    OS = "operating-system"
    FIRMWARE = "firmware"
    DEVICE = "device"
    FILE = "file"


class SBOMFormat(StrEnum):
    CYCLONEDX_1_5 = "cyclonedx-1.5"
    SPDX_2_3 = "spdx-2.3"


class ComponentScope(StrEnum):
    REQUIRED = "required"
    OPTIONAL = "optional"
    EXCLUDED = "excluded"


# ============================================================
# 数据模型
# ============================================================


@dataclass
class Component:
    name: str = ""
    version: str = ""
    purl: str = ""
    component_type: ComponentType = ComponentType.LIBRARY
    licenses: List[str] = field(default_factory=list)
    hashes: Dict[str, str] = field(default_factory=dict)
    supplier: str = ""
    scope: ComponentScope = ComponentScope.REQUIRED
    ecosystem: str = ""
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "purl": self.purl,
            "type": self.component_type.value,
            "licenses": self.licenses,
            "hashes": self.hashes,
            "supplier": self.supplier,
            "scope": self.scope.value,
            "ecosystem": self.ecosystem,
        }

    def to_cyclonedx(self) -> Dict[str, Any]:
        comp: Dict[str, Any] = {
            "type": self.component_type.value,
            "name": self.name,
            "version": self.version,
        }
        if self.purl:
            comp["purl"] = self.purl
            comp["bom-ref"] = self.purl
        if self.licenses:
            comp["licenses"] = [
                {"license": {"id": lic}} if self._is_spdx_id(lic) else {"license": {"name": lic}}
                for lic in self.licenses
            ]
        if self.hashes:
            comp["hashes"] = [
                {"alg": alg.upper().replace("_", "-"), "content": val}
                for alg, val in self.hashes.items()
            ]
        if self.scope != ComponentScope.EXCLUDED:
            comp["scope"] = self.scope.value
        return comp

    @staticmethod
    def _is_spdx_id(lic: str) -> bool:
        return bool(re.match(r"^[A-Za-z0-9\-\.]+$", lic)) and len(lic) < 40


@dataclass
class Dependency:
    component_ref: str = ""
    depends_on: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ref": self.component_ref,
            "dependsOn": self.depends_on,
        }


@dataclass
class VulnMatch:
    cve_id: str = ""
    severity: str = "MEDIUM"
    cvss_score: float = 0.0
    affected_versions: str = ""
    fix_version: str = ""
    source: str = "OSV"
    summary: str = ""
    component_name: str = ""
    component_version: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "affected_versions": self.affected_versions,
            "fix_version": self.fix_version,
            "source": self.source,
            "summary": self.summary,
            "component": f"{self.component_name}@{self.component_version}",
        }


@dataclass
class SBOMDocument:
    format: SBOMFormat = SBOMFormat.CYCLONEDX_1_5
    spec_version: str = "1.5"
    serial_number: str = ""
    components: List[Component] = field(default_factory=list)
    dependencies: List[Dependency] = field(default_factory=list)
    vulnerabilities: List[VulnMatch] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    parse_errors: List[str] = field(default_factory=list)
    tool_name: str = "innora-sentinel"
    tool_version: str = "0.3.8"

    def __post_init__(self) -> None:
        if not self.serial_number:
            self.serial_number = f"urn:uuid:{uuid.uuid4()}"
        if not self.created_at:
            self.created_at = datetime.now(UTC).isoformat(timespec="seconds")

    def to_cyclonedx(self) -> Dict[str, Any]:
        doc: Dict[str, Any] = {
            "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": self.serial_number,
            "version": 1,
            "metadata": {
                "timestamp": self.created_at,
                "tools": [
                    {
                        "vendor": "Innora",
                        "name": self.tool_name,
                        "version": self.tool_version,
                    }
                ],
                **self.metadata,
            },
            "components": [c.to_cyclonedx() for c in self.components],
        }
        if self.dependencies:
            doc["dependencies"] = [d.to_dict() for d in self.dependencies]
        if self.vulnerabilities:
            doc["vulnerabilities"] = [
                {
                    "id": v.cve_id,
                    "source": {"name": v.source},
                    "ratings": [
                        {
                            "score": v.cvss_score,
                            "severity": v.severity.lower(),
                        }
                    ],
                    "description": v.summary,
                    "affects": [{"ref": f"{v.component_name}@{v.component_version}"}],
                }
                for v in self.vulnerabilities
            ]
        return doc

    def to_spdx(self) -> Dict[str, Any]:
        doc: Dict[str, Any] = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": self.metadata.get("name", "innora-sbom"),
            "documentNamespace": f"https://innora.ai/spdx/{self.serial_number}",
            "creationInfo": {
                "created": self.created_at,
                "creators": [f"Tool: {self.tool_name}-{self.tool_version}"],
            },
            "packages": [
                {
                    "SPDXID": f"SPDXRef-Package-{i}",
                    "name": c.name,
                    "versionInfo": c.version,
                    "downloadLocation": "NOASSERTION",
                    "supplier": f"Organization: {c.supplier}" if c.supplier else "NOASSERTION",
                    "externalRefs": (
                        [
                            {
                                "referenceCategory": "PACKAGE-MANAGER",
                                "referenceType": "purl",
                                "referenceLocator": c.purl,
                            }
                        ]
                        if c.purl
                        else []
                    ),
                    "licenseDeclared": c.licenses[0] if c.licenses else "NOASSERTION",
                }
                for i, c in enumerate(self.components)
            ],
        }
        if self.dependencies:
            doc["relationships"] = [
                {
                    "spdxElementId": f"SPDXRef-Package-{self._find_index(d.component_ref)}",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": f"SPDXRef-Package-{self._find_index(dep_ref)}",
                }
                for d in self.dependencies
                for dep_ref in d.depends_on
                if self._find_index(d.component_ref) >= 0 and self._find_index(dep_ref) >= 0
            ]
        return doc

    def _find_index(self, ref: str) -> int:
        for i, c in enumerate(self.components):
            if c.purl == ref or c.name == ref:
                return i
        return -1

    def to_dict(self) -> Dict[str, Any]:
        if self.format == SBOMFormat.CYCLONEDX_1_5:
            return self.to_cyclonedx()
        return self.to_spdx()

    @property
    def summary(self) -> str:
        return (
            f"SBOM ({self.format.value}): "
            f"{len(self.components)} components, "
            f"{len(self.vulnerabilities)} vulnerabilities, "
            f"{len(self.parse_errors)} errors"
        )


# ============================================================
# DependencyScanner
# ============================================================


class DependencyScanner:
    """4语言依赖扫描器: Python/Node/Java/Go"""

    ECOSYSTEM_MAP = {
        "requirements.txt": "pypi",
        "pyproject.toml": "pypi",
        "Pipfile.lock": "pypi",
        "setup.py": "pypi",
        "package.json": "npm",
        "package-lock.json": "npm",
        "yarn.lock": "npm",
        "pom.xml": "maven",
        "build.gradle": "maven",
        "go.mod": "golang",
        "go.sum": "golang",
    }

    def scan(self, project_path: str) -> List[Component]:
        """自动检测语言并扫描依赖"""
        project = Path(project_path)
        if not project.exists():
            return []

        components: List[Component] = []
        if (project / "requirements.txt").exists() or (project / "pyproject.toml").exists():
            components.extend(self.scan_python(project_path))
        if (project / "package.json").exists():
            components.extend(self.scan_node(project_path))
        if (project / "pom.xml").exists():
            components.extend(self.scan_java(project_path))
        if (project / "go.mod").exists():
            components.extend(self.scan_go(project_path))
        return components

    def scan_python(self, project_path: str) -> List[Component]:
        """解析Python依赖: requirements.txt, pyproject.toml"""
        components: List[Component] = []
        project = Path(project_path)

        req_file = project / "requirements.txt"
        if req_file.exists():
            components.extend(self._parse_requirements_txt(str(req_file)))

        pyproject = project / "pyproject.toml"
        if pyproject.exists():
            components.extend(self._parse_pyproject_toml(str(pyproject)))

        return self._deduplicate(components)

    def scan_node(self, project_path: str) -> List[Component]:
        """解析Node.js依赖: package.json"""
        components: List[Component] = []
        project = Path(project_path)

        pkg_json = project / "package.json"
        if pkg_json.exists():
            components.extend(self._parse_package_json(str(pkg_json)))
        return components

    def scan_java(self, project_path: str) -> List[Component]:
        """解析Java依赖: pom.xml"""
        components: List[Component] = []
        project = Path(project_path)

        pom = project / "pom.xml"
        if pom.exists():
            components.extend(self._parse_pom_xml(str(pom)))
        return components

    def scan_go(self, project_path: str) -> List[Component]:
        """解析Go依赖: go.mod"""
        components: List[Component] = []
        project = Path(project_path)

        gomod = project / "go.mod"
        if gomod.exists():
            components.extend(self._parse_go_mod(str(gomod)))
        return components

    # ---- 解析器 ----

    def _parse_requirements_txt(self, path: str) -> List[Component]:
        components: List[Component] = []
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("-"):
                    continue
                # name==version or name>=version or name
                match = re.match(
                    r"^([A-Za-z0-9_\-\.]+)\s*(?:[=!<>~]=*\s*([A-Za-z0-9_\.\-\*]+))?", line
                )
                if match:
                    name = match.group(1)
                    version = match.group(2) or ""
                    components.append(
                        Component(
                            name=name,
                            version=version,
                            purl=self._build_purl("pypi", name, version),
                            ecosystem="pypi",
                        )
                    )
        return components

    def _parse_pyproject_toml(self, path: str) -> List[Component]:
        if tomllib is None:
            return []
        components: List[Component] = []
        with open(path, "rb") as f:
            data = tomllib.load(f)

        deps = data.get("project", {}).get("dependencies", [])
        if isinstance(deps, list):
            for dep in deps:
                match = re.match(
                    r"^([A-Za-z0-9_\-\.]+)\s*(?:[=!<>~]=*\s*([A-Za-z0-9_\.\-\*]+))?", str(dep)
                )
                if match:
                    name = match.group(1)
                    version = match.group(2) or ""
                    components.append(
                        Component(
                            name=name,
                            version=version,
                            purl=self._build_purl("pypi", name, version),
                            ecosystem="pypi",
                        )
                    )
        return components

    def _parse_package_json(self, path: str) -> List[Component]:
        components: List[Component] = []
        with open(path, encoding="utf-8") as f:
            data = json.load(f)

        for dep_type in ("dependencies", "devDependencies"):
            deps = data.get(dep_type, {})
            if isinstance(deps, dict):
                for name, version_spec in deps.items():
                    version = re.sub(r"^[\^~>=<\s]+", "", str(version_spec))
                    scope = (
                        ComponentScope.OPTIONAL
                        if dep_type == "devDependencies"
                        else ComponentScope.REQUIRED
                    )
                    components.append(
                        Component(
                            name=name,
                            version=version,
                            purl=self._build_purl("npm", name, version),
                            ecosystem="npm",
                            scope=scope,
                        )
                    )
        return components

    def _parse_pom_xml(self, path: str) -> List[Component]:
        components: List[Component] = []
        try:
            tree = ET.parse(path)  # nosec B314 — defusedxml 优先导入 (L43-45), 此行为 fallback 路径
            root = tree.getroot()
            ns = ""
            if root.tag.startswith("{"):
                ns = root.tag.split("}")[0] + "}"

            for dep in root.iter(f"{ns}dependency"):
                group_id = dep.findtext(f"{ns}groupId", "")
                artifact_id = dep.findtext(f"{ns}artifactId", "")
                version = dep.findtext(f"{ns}version", "")
                if artifact_id:
                    purl = self._build_purl("maven", f"{group_id}/{artifact_id}", version)
                    components.append(
                        Component(
                            name=f"{group_id}:{artifact_id}" if group_id else artifact_id,
                            version=version,
                            purl=purl,
                            ecosystem="maven",
                        )
                    )
        except ET.ParseError:
            pass
        return components

    def _parse_go_mod(self, path: str) -> List[Component]:
        components: List[Component] = []
        in_require = False
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line.startswith("require ("):
                    in_require = True
                    continue
                if line == ")" and in_require:
                    in_require = False
                    continue
                if in_require or line.startswith("require "):
                    clean = line.replace("require ", "").strip()
                    parts = clean.split()
                    if len(parts) >= 2:
                        module = parts[0]
                        version = parts[1].lstrip("v")
                        components.append(
                            Component(
                                name=module,
                                version=version,
                                purl=self._build_purl("golang", module, version),
                                ecosystem="golang",
                            )
                        )
        return components

    @staticmethod
    def _build_purl(ecosystem: str, name: str, version: str) -> str:
        """构建Package URL (PURL)"""
        if not name:
            return ""
        purl = f"pkg:{ecosystem}/{name}"
        if version:
            purl += f"@{version}"
        return purl

    @staticmethod
    def _deduplicate(components: List[Component]) -> List[Component]:
        seen: Set[str] = set()
        unique: List[Component] = []
        for c in components:
            key = f"{c.name}@{c.version}"
            if key not in seen:
                seen.add(key)
                unique.append(c)
        return unique


# ============================================================
# ContainerScanner
# ============================================================


class ContainerScanner:
    """容器镜像扫描器(封装Trivy)"""

    def scan_image(self, image_ref: str) -> SBOMDocument:
        """扫描容器镜像生成SBOM"""
        doc = SBOMDocument(metadata={"image": image_ref})
        trivy_result = self._run_trivy(image_ref)
        if trivy_result is None:
            doc.parse_errors.append("trivy not available or scan failed")
            return doc

        components_data = trivy_result.get("components", [])
        for c in components_data:
            doc.components.append(
                Component(
                    name=c.get("name", ""),
                    version=c.get("version", ""),
                    purl=c.get("purl", ""),
                    component_type=ComponentType.LIBRARY,
                    ecosystem=c.get("type", ""),
                )
            )
        return doc

    def scan_dockerfile(self, dockerfile_path: str) -> List[str]:
        """提取Dockerfile中的base images"""
        base_images: List[str] = []
        path = Path(dockerfile_path)
        if not path.exists():
            return base_images

        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                match = re.match(r"^FROM\s+([^\s]+)", line, re.IGNORECASE)
                if match:
                    image = match.group(1)
                    if image.lower() != "scratch":
                        base_images.append(image)
        return base_images

    def compare_images(self, img1_doc: SBOMDocument, img2_doc: SBOMDocument) -> Dict[str, Any]:
        """比较两个镜像的组件差异"""
        set1 = {f"{c.name}@{c.version}" for c in img1_doc.components}
        set2 = {f"{c.name}@{c.version}" for c in img2_doc.components}

        return {
            "added": sorted(set2 - set1),
            "removed": sorted(set1 - set2),
            "unchanged": sorted(set1 & set2),
            "total_img1": len(set1),
            "total_img2": len(set2),
        }

    def _run_trivy(self, image_ref: str) -> Optional[Dict]:
        """调用trivy扫描镜像"""
        try:
            result = subprocess.run(
                ["trivy", "image", "--format", "cyclonedx", "--quiet", image_ref],
                capture_output=True,
                text=True,
                timeout=300,
            )
            if result.returncode == 0 and result.stdout:
                return json.loads(result.stdout)
        except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError):
            pass
        return None


# ============================================================
# VulnMatcher
# ============================================================


class VulnMatcher:
    """漏洞匹配器: 查询OSV/NVD匹配组件CVE"""

    OSV_API_URL = "https://api.osv.dev/v1/query"

    def match_cves(self, components: List[Component]) -> List[VulnMatch]:
        """批量匹配组件漏洞"""
        matches: List[VulnMatch] = []
        for comp in components:
            if comp.purl:
                comp_matches = self.match_osv(comp.purl)
                for m in comp_matches:
                    m.component_name = comp.name
                    m.component_version = comp.version
                matches.extend(comp_matches)
        return matches

    def match_osv(self, purl: str) -> List[VulnMatch]:
        """查询OSV API"""
        if not _HAS_HTTPX:
            return []

        try:
            response = httpx.post(
                self.OSV_API_URL,
                json={"package": {"purl": purl}},
                timeout=30.0,
            )
            if response.status_code != 200:
                return []

            data = response.json()
            return self._parse_osv_response(data)
        except Exception:
            return []

    def _parse_osv_response(self, data: Dict) -> List[VulnMatch]:
        """解析OSV响应"""
        matches: List[VulnMatch] = []
        for vuln in data.get("vulns", []):
            cve_id = ""
            for alias in vuln.get("aliases", []):
                if alias.startswith("CVE-"):
                    cve_id = alias
                    break
            if not cve_id:
                cve_id = vuln.get("id", "")

            severity = "MEDIUM"
            cvss_score = 0.0
            for sev in vuln.get("severity", []):
                score_str = sev.get("score", "")
                if score_str:
                    try:
                        cvss_score = float(
                            score_str.split("/")[0] if "/" in score_str else score_str
                        )
                    except (ValueError, IndexError):
                        pass
            if cvss_score >= 9.0:
                severity = "CRITICAL"
            elif cvss_score >= 7.0:
                severity = "HIGH"
            elif cvss_score >= 4.0:
                severity = "MEDIUM"
            elif cvss_score > 0:
                severity = "LOW"

            matches.append(
                VulnMatch(
                    cve_id=cve_id,
                    severity=severity,
                    cvss_score=cvss_score,
                    summary=vuln.get("summary", ""),
                    source="OSV",
                )
            )
        return matches

    def to_unified_findings(self, matches: List[VulnMatch]) -> List[Dict[str, Any]]:
        """转换为UnifiedFinding兼容格式"""
        findings: List[Dict[str, Any]] = []
        for m in matches:
            findings.append(
                {
                    "title": f"{m.cve_id}: {m.component_name}@{m.component_version}",
                    "severity": m.severity,
                    "cve_id": m.cve_id,
                    "cvss_score": m.cvss_score,
                    "description": m.summary or f"Vulnerability in {m.component_name}",
                    "category": "dependency",
                    "source": m.source,
                    "remediation": (
                        f"Upgrade to {m.fix_version}" if m.fix_version else "Check vendor advisory"
                    ),
                }
            )
        return findings


# ============================================================
# SBOMGenerator (编排器)
# ============================================================


class SBOMGenerator:
    """SBOM生成器: 编排扫描→生成→导出"""

    def __init__(self) -> None:
        self.scanner = DependencyScanner()
        self.container_scanner = ContainerScanner()
        self.vuln_matcher = VulnMatcher()

    def generate(
        self,
        project_path: str,
        sbom_format: SBOMFormat = SBOMFormat.CYCLONEDX_1_5,
        match_vulns: bool = False,
    ) -> SBOMDocument:
        """扫描项目并生成SBOM"""
        components = self.scanner.scan(project_path)
        doc = self.generate_from_components(components, sbom_format)
        doc.metadata["project_path"] = project_path

        if match_vulns and components:
            doc.vulnerabilities = self.vuln_matcher.match_cves(components)
        return doc

    def generate_from_components(
        self,
        components: List[Component],
        sbom_format: SBOMFormat = SBOMFormat.CYCLONEDX_1_5,
    ) -> SBOMDocument:
        """从组件列表生成SBOM"""
        spec = "1.5" if sbom_format == SBOMFormat.CYCLONEDX_1_5 else "2.3"
        return SBOMDocument(
            format=sbom_format,
            spec_version=spec,
            components=components,
        )

    def export_json(self, doc: SBOMDocument, output_path: str) -> str:
        """导出SBOM为JSON文件"""
        data = doc.to_dict()
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        return output_path

    def merge(self, docs: List[SBOMDocument]) -> SBOMDocument:
        """合并多个SBOM文档"""
        if not docs:
            return SBOMDocument()

        merged = SBOMDocument(format=docs[0].format)
        seen_purls: Set[str] = set()

        for doc in docs:
            for comp in doc.components:
                key = comp.purl or f"{comp.name}@{comp.version}"
                if key not in seen_purls:
                    seen_purls.add(key)
                    merged.components.append(comp)
            merged.dependencies.extend(doc.dependencies)
            merged.vulnerabilities.extend(doc.vulnerabilities)
            merged.parse_errors.extend(doc.parse_errors)

        merged.metadata["merged_from"] = len(docs)
        return merged


# ============================================================
# 便捷函数
# ============================================================


def generate_sbom(
    project_path: str,
    sbom_format: str = "cyclonedx",
    match_vulns: bool = False,
) -> SBOMDocument:
    """生成项目SBOM"""
    fmt = SBOMFormat.SPDX_2_3 if "spdx" in sbom_format.lower() else SBOMFormat.CYCLONEDX_1_5
    gen = SBOMGenerator()
    return gen.generate(project_path, fmt, match_vulns)


def scan_dependencies(project_path: str) -> List[Component]:
    """扫描项目依赖"""
    return DependencyScanner().scan(project_path)


def scan_container(image_ref: str) -> SBOMDocument:
    """扫描容器镜像"""
    return ContainerScanner().scan_image(image_ref)


def match_vulnerabilities(components: List[Component]) -> List[VulnMatch]:
    """匹配组件漏洞"""
    return VulnMatcher().match_cves(components)
