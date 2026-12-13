"""
SBOM Generator - Software Bill of Materials
==========================================

SBOM (Software Bill of Materials) 生成器，支持：
- SPDX 2.3 (Linux Foundation)
- CycloneDX 1.5 (OWASP)
- SWID Tag-Values

2026年合规要求：
- US Executive Order 14028 (EO)
- EU NIS2 Directive
- SBOM作为安全供应链的强制要求

设计原则：
- 组合式设计，不继承
- 支持APK/ELF/PE等多格式
- 漏洞关联 (VEX)
"""

from __future__ import annotations

import hashlib
import json
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


class SBOMFormat(StrEnum):
    """SBOM格式枚举"""

    SPDX = "spdx"
    CYCLONEDX = "cyclonedx"
    SWID = "swid"


class SBOMMediaType(StrEnum):
    """SBOM媒体类型"""

    SPDX_JSON = "application/spdx+json"
    SPDX_TAGVALUE = "text/spdx"
    CYCLONEDX_JSON = "application/vnd.cyclonedx+json"
    CYCLONEDX_XML = "application/vnd.cyclonedx+xml"
    SWID_TAGVALUE = "application/xml"


@dataclass
class PackageInfo:
    """软件包信息"""

    name: str
    version: str
    purl: str = ""  # Package URL
    supplier: str = ""
    download_url: str = ""
    license_concluded: str = "NOASSERTION"
    license_declared: str = "NOASSERTION"
    copyright_text: str = ""
    comment: str = ""
    external_refs: List[Dict[str, str]] = field(default_factory=list)

    # 哈希
    sha256: str = ""
    sha1: str = ""
    md5: str = ""

    # 依赖
    depends_on: List[str] = field(default_factory=list)

    # 漏洞信息
    vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)

    # 元数据
    primary_purpose: str = ""
    release_date: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "purl": self.purl,
            "supplier": self.supplier,
            "download_url": self.download_url,
            "license_concluded": self.license_concluded,
            "license_declared": self.license_declared,
            "copyright_text": self.copyright_text,
            "external_refs": self.external_refs,
            "hashes": {
                "sha256": self.sha256,
                "sha1": self.sha1,
                "md5": self.md5,
            },
            "depends_on": self.depends_on,
            "vulnerabilities": self.vulnerabilities,
            "primary_purpose": self.primary_purpose,
            "release_date": self.release_date,
        }


@dataclass
class SBOMDocument:
    """SBOM文档"""

    # 文档元数据
    sbom_version: str = "1.5"
    sbom_format: SBOMFormat = SBOMFormat.CYCLONEDX
    spec_version: str = "1.5"

    # 组件信息
    component_name: str = ""
    component_version: str = ""
    component_type: str = "application"  # application, framework, library

    # 分析信息
    analyzer_name: str = "Innora-Sentinel"
    analyzer_version: str = "0.3.8-beta"
    analysis_license: str = "Proprietary"

    # 时间
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat() + "Z")

    # 包列表
    packages: List[PackageInfo] = field(default_factory=list)

    # 文档描述
    description: str = ""
    document_namespace: str = ""

    # 工具配置
    serial_number: str = field(default_factory=lambda: f"urn:uuid:{uuid.uuid4()}")

    def __post_init__(self) -> None:
        if not self.document_namespace:
            self.document_namespace = (
                f"https://innora.dev/sbom/{self.component_name}/{self.component_version}"
            )

    def add_package(self, package: PackageInfo) -> None:
        """添加软件包"""
        self.packages.append(package)

    def compute_hashes(self, file_path: str) -> Dict[str, str]:
        """计算文件哈希"""
        hashes = {"sha256": "", "sha1": "", "md5": ""}
        try:
            with open(file_path, "rb") as f:
                data = f.read()
                hashes["sha256"] = hashlib.sha256(data).hexdigest()
                hashes["sha1"] = hashlib.sha1(data, usedforsecurity=False).hexdigest()
                hashes["md5"] = hashlib.md5(data, usedforsecurity=False).hexdigest()
        except Exception:
            pass
        return hashes

    def generate_purl(self, name: str, version: str, ecosystem: str = "apk") -> str:
        """生成Package URL"""
        # 格式: pkg:<ecosystem>/<name>@<version>
        return f"pkg:{ecosystem}/{name}@{version}"

    def _collect_vex_entries(self) -> List[Dict[str, Any]]:
        """收集所有VEX漏洞条目 (iter58 R2-07, CycloneDX vulnerabilities节点)"""
        _SEVERITY_MAP = {
            "critical": "critical",
            "high": "high",
            "medium": "medium",
            "low": "low",
            "unknown": "unknown",
        }
        entries = []
        for pkg in self.packages:
            for vuln in pkg.vulnerabilities:
                bom_ref = self.generate_purl(pkg.name, pkg.version)
                entry = {
                    "id": vuln.get("id", "UNKNOWN"),
                    "source": {"name": "Innora-Sentinel", "url": "https://innora.ai"},
                    "ratings": [
                        {
                            "severity": _SEVERITY_MAP.get(
                                vuln.get("severity", "unknown"), "unknown"
                            ),
                            "method": "other",
                        }
                    ],
                    "description": vuln.get("description", ""),
                    "affects": [{"ref": bom_ref}],
                    "analysis": {
                        "state": vuln.get("vex_status", "in_triage"),
                    },
                }
                if vuln.get("justification"):
                    entry["analysis"]["justification"] = vuln["justification"]
                if vuln.get("action_statement"):
                    entry["analysis"]["response"] = [vuln["action_statement"]]
                entries.append(entry)
        return entries

    def to_cyclonedx_json(self) -> Dict[str, Any]:
        """生成CycloneDX JSON格式"""
        components = []
        for pkg in self.packages:
            comp = {
                "type": "library",
                "name": pkg.name,
                "version": pkg.version,
                "purl": pkg.purl or self.generate_purl(pkg.name, pkg.version),
                "hashes": [],
                "licenses": [],
                "externalReferences": [],
            }

            # 添加哈希
            if pkg.sha256:
                comp["hashes"].append({"alg": "SHA-256", "content": pkg.sha256})
            if pkg.sha1:
                comp["hashes"].append({"alg": "SHA-1", "content": pkg.sha1})

            # 添加许可证
            if pkg.license_declared and pkg.license_declared != "NOASSERTION":
                comp["licenses"] = [{"license": {"id": pkg.license_declared}}]

            # 添加外部引用
            for ref in pkg.external_refs:
                comp["externalReferences"].append(
                    {
                        "type": ref.get("type", "other"),
                        "url": ref.get("url", ""),
                    }
                )

            components.append(comp)

        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": self.serial_number,
            "version": 1,
            "metadata": {
                "timestamp": self.timestamp,
                "tools": [
                    {
                        "name": self.analyzer_name,
                        "version": self.analyzer_version,
                    }
                ],
                "component": {
                    "type": self.component_type,
                    "name": self.component_name,
                    "version": self.component_version,
                },
            },
            "components": components,
            "vulnerabilities": self._collect_vex_entries(),
        }

    def to_spdx_json(self) -> Dict[str, Any]:
        """生成SPDX JSON格式"""
        packages = []
        for i, pkg in enumerate(self.packages):
            spdx_id = f"SPDXRef-Package-{i + 1}"
            packages.append(
                {
                    "SPDXID": spdx_id,
                    "name": pkg.name,
                    "versionInfo": pkg.version,
                    "packageFileName": pkg.name,
                    "downloadLocation": pkg.download_url or "NOASSERTION",
                    "filesAnalyzed": False,
                    "licenseConcluded": pkg.license_concluded,
                    "licenseDeclared": pkg.license_declared,
                    "copyrightText": pkg.copyright_text or "NOASSERTION",
                    "externalRefs": (
                        [{"refType": "PURL", "reference": pkg.purl}] if pkg.purl else []
                    ),
                    "checksums": (
                        [{"algorithm": "SHA256", "checksumValue": pkg.sha256}] if pkg.sha256 else []
                    ),
                }
            )

        return {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"{self.component_name} SBOM",
            "documentNamespace": self.document_namespace,
            "creationInfo": {
                "created": self.timestamp,
                "creators": [f"{self.analyzer_name} {self.analyzer_version}"],
            },
            "packages": packages,
        }

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "sbom_version": self.sbom_version,
            "format": self.sbom_format.value,
            "component": {
                "name": self.component_name,
                "version": self.component_version,
                "type": self.component_type,
            },
            "metadata": {
                "analyzer": self.analyzer_name,
                "analyzer_version": self.analyzer_version,
                "timestamp": self.timestamp,
            },
            "packages": [p.to_dict() for p in self.packages],
        }


class SBOMGenerator:
    """SBOM生成器主类"""

    SUPPORTED_FORMATS = {
        "cyclonedx_json": SBOMFormat.CYCLONEDX,
        "cyclonedx_xml": SBOMFormat.CYCLONEDX,
        "spdx_json": SBOMFormat.SPDX,
        "spdx_tagvalue": SBOMFormat.SPDX,
        "swid": SBOMFormat.SWID,
    }

    def __init__(
        self,
        format: SBOMFormat = SBOMFormat.CYCLONEDX,
        output_path: Optional[str] = None,
    ):
        self.format = format
        self.output_path = output_path
        self.document = SBOMDocument(sbom_format=format)
        self._orphan_vulnerabilities: List[Dict[str, Any]] = []

    def set_component(
        self,
        name: str,
        version: str,
        component_type: str = "application",
    ) -> None:
        """设置主组件信息"""
        self.document.component_name = name
        self.document.component_version = version
        self.document.component_type = component_type

    def add_dependency(
        self,
        name: str,
        version: str,
        ecosystem: str = "apk",
        **kwargs: Any,
    ) -> PackageInfo:
        """添加依赖项"""
        pkg = PackageInfo(
            name=name,
            version=version,
            purl=self.document.generate_purl(name, version, ecosystem),
            **kwargs,
        )
        self.document.add_package(pkg)
        return pkg

    def add_apk_dependencies(
        self,
        apk_info: Dict[str, Any],
    ) -> None:
        """从APK分析结果添加依赖"""
        # 从APK信息提取依赖
        permissions = apk_info.get("permissions", [])
        activities = apk_info.get("activities", [])
        services = apk_info.get("services", [])
        libraries = apk_info.get("libraries", [])

        # 添加Native库
        for lib in libraries:
            self.add_dependency(
                name=lib.get("name", "unknown"),
                version=lib.get("version", "unknown"),
                ecosystem="apk",
                primary_purpose="native",
            )

        # 添加关键权限作为组件标记
        for perm in permissions:
            if perm.startswith("android.permission."):
                self.add_dependency(
                    name=perm.replace("android.permission.", ""),
                    version="1.0",
                    ecosystem="android-permission",
                    primary_purpose="permission",
                )

    def add_elf_dependencies(
        self,
        elf_info: Dict[str, Any],
    ) -> None:
        """从ELF分析结果添加依赖"""
        imports = elf_info.get("imports", [])
        shared_libs = elf_info.get("shared_libraries", [])

        for lib in shared_libs:
            lib_name = lib.get("name", "unknown")
            self.add_dependency(
                name=lib_name,
                version=lib.get("version", "unknown"),
                ecosystem="linux",
                primary_purpose="shared-library",
            )

        for imp in imports[:50]:  # 限制数量
            self.add_dependency(
                name=imp.get("name", "unknown"),
                version="unknown",
                ecosystem="linux",
                primary_purpose="import",
            )

    def generate(self) -> str:
        """生成SBOM"""
        if self.format == SBOMFormat.CYCLONEDX:
            data = self.document.to_cyclonedx_json()
            return json.dumps(data, indent=2, ensure_ascii=False)
        if self.format == SBOMFormat.SPDX:
            data = self.document.to_spdx_json()
            return json.dumps(data, indent=2, ensure_ascii=False)
        # 默认返回dict形式
        return json.dumps(self.document.to_dict(), indent=2, ensure_ascii=False)

    def save(self, output_path: Optional[str] = None) -> str:
        """保存SBOM到文件"""
        path = output_path or self.output_path
        if not path:
            raise ValueError("Output path not specified")

        content = self.generate()

        # 根据格式确定扩展名
        if self.format == SBOMFormat.CYCLONEDX:
            path = str(Path(path).with_suffix(".cdx.json"))
        elif self.format == SBOMFormat.SPDX:
            path = str(Path(path).with_suffix(".spdx.json"))

        Path(path).write_text(content, encoding="utf-8")
        return path

    def add_vulnerability(
        self,
        package_name: str,
        vulnerability_id: str,
        severity: str = "unknown",
        description: str = "",
        status: str = "affected",
        justification: str = "",
        action_statement: str = "",
    ) -> None:
        """添加漏洞信息 (OpenVEX兼容, iter58 R2-07增强)

        Args:
            package_name: 受影响的包名
            vulnerability_id: CVE/GHSA编号
            severity: critical/high/medium/low/unknown
            description: 漏洞描述
            status: OpenVEX状态 — affected/not_affected/fixed/under_investigation
            justification: 当status=not_affected时的理由
                (component_not_present/vulnerable_code_not_present/
                 vulnerable_code_cannot_be_controlled_by_adversary/
                 inline_mitigations_already_exist)
            action_statement: 修复建议
        """
        _VALID_VEX_STATUS = {"affected", "not_affected", "fixed", "under_investigation"}
        if status not in _VALID_VEX_STATUS:
            status = "affected"

        vuln_entry = {
            "id": vulnerability_id,
            "severity": severity,
            "description": description,
            "vex_status": status,
        }
        if justification:
            vuln_entry["justification"] = justification
        if action_statement:
            vuln_entry["action_statement"] = action_statement

        for pkg in self.document.packages:
            if pkg.name == package_name:
                pkg.vulnerabilities.append(vuln_entry)
                return

        # 包不在列表中 — 创建轻量级条目记录漏洞
        self._orphan_vulnerabilities.append(vuln_entry | {"package": package_name})

    def compute_integrity(self) -> Dict[str, str]:
        """计算SBOM文档完整性哈希 (iter58 R2-07)

        Returns:
            {"sha256": "...", "content_length": N}
        """
        content = self.generate()
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return {"sha256": digest, "content_length": len(content)}

    def generate_with_envelope(self) -> Dict[str, Any]:
        """生成带完整性信封的SBOM (iter58 R2-07)

        Returns:
            {"sbom": <原始SBOM>, "integrity": {"sha256": ..., "algorithm": "sha256"},
             "signed_by": "innora-sentinel", "signature": null}
        """
        content = self.generate()
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return {
            "sbom": json.loads(content),
            "integrity": {
                "algorithm": "sha256",
                "digest": digest,
                "content_length": len(content),
            },
            "signed_by": "innora-sentinel",
            "signature": None,  # 预留: cosign/sigstore签名
        }

    @staticmethod
    def verify_integrity(envelope: Dict[str, Any]) -> bool:
        """验证SBOM完整性信封 (iter58 R2-07)

        Args:
            envelope: generate_with_envelope()的输出

        Returns:
            True if integrity hash matches
        """
        sbom_data = envelope.get("sbom", {})
        expected = envelope.get("integrity", {})
        content = json.dumps(sbom_data, indent=2, ensure_ascii=False)
        actual_digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return actual_digest == expected.get("digest", "")


def generate_sbom_from_analysis(
    analysis_result: Dict[str, Any],
    target_type: str = "apk",
    output_path: Optional[str] = None,
    format: SBOMFormat = SBOMFormat.CYCLONEDX,
) -> str:
    """
    从分析结果生成SBOM的便捷函数

    Args:
        analysis_result: 分析结果字典
        target_type: 目标类型 (apk, elf, pe)
        output_path: 输出路径
        format: SBOM格式

    Returns:
        SBOM内容字符串
    """
    # 获取组件信息
    component_name = analysis_result.get("app_name", "Unknown")
    component_version = analysis_result.get("version_name", "1.0.0")

    generator = SBOMGenerator(format=format, output_path=output_path)
    generator.set_component(
        name=component_name,
        version=component_version,
        component_type="application",
    )

    # 根据类型添加依赖
    if target_type == "apk":
        generator.add_apk_dependencies(analysis_result)
    elif target_type == "elf":
        generator.add_elf_dependencies(analysis_result)

    # 添加漏洞信息
    vulnerabilities = analysis_result.get("vulnerabilities", [])
    for vuln in vulnerabilities:
        if "package" in vuln:
            generator.add_vulnerability(
                package_name=vuln["package"],
                vulnerability_id=vuln.get("id", "UNKNOWN"),
                severity=vuln.get("severity", "MEDIUM"),
                description=vuln.get("description", ""),
            )

    # 生成
    return generator.generate()
