#!/usr/bin/env python3
"""
PE Manifest 嵌入分析器（P14）
Innora-Sentinel Windows PE Application Manifest 安全分析

功能特性：
- Application Manifest XML 解析
- 请求执行级别分析
- UI Access 权限分析
- Auto-Elevate 滥用检测
- DPI 感知检测
- 支持的操作系统兼容性
- COM 注册配置分析
- UAC 绕过风险检测

说明：
- 分析嵌入的 manifest 资源
- 检测权限提升风险
- 识别兼容性问题
"""

import logging
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from src.core.logging import get_logger
from src.domain.types import RiskLevel


logger = get_logger(__name__)


class ExecutionLevel(Enum):
    """执行级别"""

    AS_INVOKER = "asInvoker"
    HIGHEST_AVAILABLE = "highestAvailable"
    REQUIRE_ADMIN = "requireAdministrator"
    UNKNOWN = "unknown"


class UIAccess(Enum):
    """UI 访问权限"""

    FALSE = "false"
    TRUE = "true"
    UNKNOWN = "unknown"


@dataclass
class ManifestInfo:
    """Manifest 信息"""

    requested_execution_level: ExecutionLevel = ExecutionLevel.UNKNOWN
    ui_access: UIAccess = UIAccess.FALSE
    auto_elevate: bool = False
    dpi_awareness: str = "unknown"
    supported_os: List[str] = field(default_factory=list)
    com_registration: List[str] = field(default_factory=list)
    assembly_version: str = ""
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "requested_execution_level": self.requested_execution_level.value,
            "ui_access": self.ui_access.value,
            "auto_elevate": self.auto_elevate,
            "dpi_awareness": self.dpi_awareness,
            "supported_os": self.supported_os,
            "com_registration": self.com_registration,
            "assembly_version": self.assembly_version,
            "description": self.description,
        }


@dataclass
class ManifestResult:
    """Manifest 分析结果"""

    manifest_info: ManifestInfo = field(default_factory=ManifestInfo)
    uac_bypass_risk: bool = False
    elevation_risks: List[str] = field(default_factory=list)
    compatibility_issues: List[str] = field(default_factory=list)
    missing_configs: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    total_risk_score: float = 0.0
    risk_level: str = "low"
    warnings: List[str] = field(default_factory=list)
    mitre_techniques: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "manifest_info": self.manifest_info.to_dict(),
            "uac_bypass_risk": self.uac_bypass_risk,
            "elevation_risks": self.elevation_risks,
            "compatibility_issues": self.compatibility_issues,
            "missing_configs": self.missing_configs,
            "recommendations": self.recommendations,
            "total_risk_score": self.total_risk_score,
            "risk_level": self.risk_level,
            "warnings": self.warnings,
            "mitre_techniques": self.mitre_techniques,
        }


# 危险的 Manifest 模式
DANGEROUS_MANIFEST_PATTERNS = [
    r"admin",
    r"elevation",
    r"uac",
    r"privilege",
]

# 支持的操作系统 GUID
SUPPORTED_OS_GUIDS = {
    "{35138b9a-5d96-4fbd-8e2d-a2440225f93a}": "Windows 7",
    "{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}": "Windows 8",
    "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}": "Windows 8.1",
    "{1f676c76-80e1-4239-95bb-83d0f6d0da78}": "Windows 10",
    "{8972f7cb-fc04-4f60-8f91-a3d78e16ca6e}": "Windows 11",
}

# DPI 感知选项
DPI_AWARENESS_VALUES = {
    "true",
    "false",
    "per-monitor",
    "per-monitor-v2",
    "unaware",
    "system",
}


class ManifestAnalyzer:
    """PE Manifest 分析器"""

    def __init__(self) -> None:
        """初始化分析器"""
        self.logger = logger

    def analyze(self, binary_content: bytes, manifest_xml: Optional[str] = None) -> ManifestResult:
        """
        执行 Manifest 分析

        Args:
            binary_content: PE 文件内容
            manifest_xml: 可选的 manifest XML 内容

        Returns:
            ManifestResult: 分析结果
        """
        result = ManifestResult()

        # 如果没有提供 manifest_xml，尝试从二进制内容提取
        if manifest_xml is None:
            manifest_xml = self._extract_manifest_from_binary(binary_content)

        if manifest_xml:
            # 解析 manifest
            self._parse_manifest_xml(manifest_xml, result)
        else:
            # 记录缺少 manifest 的警告
            result.missing_configs.append("No manifest found in PE file")

        # 检测 UAC 绕过风险
        result.uac_bypass_risk = self._detect_uac_bypass_risk(result.manifest_info)

        # 分析提升风险
        result.elevation_risks = self._analyze_elevation_risks(result.manifest_info)

        # 检查兼容性问题
        result.compatibility_issues = self._check_compatibility_issues(result.manifest_info)

        # 生成建议
        result.recommendations = self._generate_recommendations(result)

        # 生成警告
        self._generate_warnings(result)

        # 计算风险评分
        result.total_risk_score = self._calculate_risk_score(result)

        # 设置风险等级
        if result.total_risk_score >= 70:
            result.risk_level = "critical"
        elif result.total_risk_score >= 50:
            result.risk_level = "high"
        elif result.total_risk_score >= 30:
            result.risk_level = "medium"
        elif result.total_risk_score > 0:
            result.risk_level = "low"
        else:
            result.risk_level = "info"

        # 添加 MITRE 技术
        if result.uac_bypass_risk:
            result.mitre_techniques["T1548.002"] = "Abuse Elevation Control Mechanism"

        if result.manifest_info.requested_execution_level == ExecutionLevel.REQUIRE_ADMIN:
            result.mitre_techniques["T1548"] = "Abuse Elevation Control Mechanism"

        return result

    def _extract_manifest_from_binary(self, binary_content: bytes) -> Optional[str]:
        """
        从 PE 二进制内容提取 manifest

        Args:
            binary_content: PE 二进制内容

        Returns:
            Optional[str]: 提取的 manifest XML 或 None
        """
        # 寻找 manifest 标签
        manifest_start = binary_content.find(b"<?xml")
        if manifest_start == -1:
            manifest_start = binary_content.find(b"<assembly")
        else:
            # 从 XML 声明开始查找
            pass

        if manifest_start == -1:
            return None

        manifest_end = binary_content.find(b"</assembly>", manifest_start)
        if manifest_end == -1:
            return None

        manifest_end += len(b"</assembly>")

        try:
            manifest_bytes = binary_content[manifest_start:manifest_end]
            # 移除可能的空字节
            manifest_str = manifest_bytes.decode("utf-8", errors="ignore").strip()
            return (
                manifest_str
                if manifest_str.startswith("<?xml") or manifest_str.startswith("<assembly")
                else None
            )
        except Exception as e:
            self.logger.warning(f"Failed to extract manifest: {e}")
            return None

    def _parse_manifest_xml(self, manifest_xml: str, result: ManifestResult) -> None:
        """
        解析 manifest XML

        Args:
            manifest_xml: Manifest XML 字符串
            result: 分析结果对象
        """
        try:
            root = ET.fromstring(manifest_xml)

            # 命名空间
            ns = {
                "asmv1": "urn:schemas-microsoft-com:asm.v1",
                "asmv2": "urn:schemas-microsoft-com:asm.v2",
                "asmv3": "urn:schemas-microsoft-com:asm.v3",
                "xsi": "http://www.w3.org/2001/XMLSchema-instance",
            }

            # 查找 requestedExecutionLevel
            for elem in root.iter():
                if elem.tag.endswith("requestedExecutionLevel"):
                    level = elem.get("level", "asInvoker").lower()
                    if "admin" in level:
                        result.manifest_info.requested_execution_level = (
                            ExecutionLevel.REQUIRE_ADMIN
                        )
                    elif "highest" in level:
                        result.manifest_info.requested_execution_level = (
                            ExecutionLevel.HIGHEST_AVAILABLE
                        )
                    else:
                        result.manifest_info.requested_execution_level = ExecutionLevel.AS_INVOKER
                    break

            # 查找 uiAccess
            for elem in root.iter():
                if elem.tag.endswith("requestedExecutionLevel"):
                    ui_access = elem.get("uiAccess", "false").lower()
                    result.manifest_info.ui_access = (
                        UIAccess.TRUE if ui_access == "true" else UIAccess.FALSE
                    )
                    break

            # 查找 dpiAware
            for elem in root.iter():
                if "dpiaware" in elem.tag.lower():
                    text = elem.text or "unknown"
                    result.manifest_info.dpi_awareness = text.lower()

            # 查找 asmv3:application
            for elem in root.iter():
                if elem.tag.endswith("application"):
                    for child in elem:
                        if "autoElevate" in child.tag:
                            auto_elevate = child.text or "false"
                            result.manifest_info.auto_elevate = auto_elevate.lower() == "true"

            # 查找支持的操作系统
            for elem in root.iter():
                if "supportedOS" in elem.tag:
                    guid = elem.get("Id", "").lower()
                    if guid in SUPPORTED_OS_GUIDS:
                        result.manifest_info.supported_os.append(SUPPORTED_OS_GUIDS[guid])

            # 查找版本信息
            for elem in root.iter():
                if elem.tag.endswith("assemblyIdentity"):
                    version = elem.get("version", "")
                    if version:
                        result.manifest_info.assembly_version = version

        except ET.ParseError as e:
            self.logger.warning(f"Failed to parse manifest XML: {e}")
        except Exception as e:
            self.logger.warning(f"Error while processing manifest: {e}")

    def _detect_uac_bypass_risk(self, manifest_info: ManifestInfo) -> bool:
        """
        检测 UAC 绕过风险

        Args:
            manifest_info: Manifest 信息

        Returns:
            bool: 是否存在 UAC 绕过风险
        """
        # 危险组合：requireAdministrator + uiAccess = true
        if (
            manifest_info.requested_execution_level == ExecutionLevel.REQUIRE_ADMIN
            and manifest_info.ui_access == UIAccess.TRUE
        ):
            return True

        # 高可用性权限
        if manifest_info.requested_execution_level == ExecutionLevel.HIGHEST_AVAILABLE:
            return True

        # auto-elevate 标志
        if manifest_info.auto_elevate:
            return True

        return False

    def _analyze_elevation_risks(self, manifest_info: ManifestInfo) -> List[str]:
        """
        分析提升风险

        Args:
            manifest_info: Manifest 信息

        Returns:
            List[str]: 提升风险列表
        """
        risks = []

        if manifest_info.requested_execution_level == ExecutionLevel.REQUIRE_ADMIN:
            risks.append("Application requires administrator privileges on startup")

        if manifest_info.requested_execution_level == ExecutionLevel.HIGHEST_AVAILABLE:
            risks.append("Application requests highest available privilege level")

        if manifest_info.ui_access == UIAccess.TRUE:
            risks.append("UIAccess enabled - can interact with elevated windows")

        if manifest_info.auto_elevate:
            risks.append("Auto-elevate feature enabled")

        return risks

    def _check_compatibility_issues(self, manifest_info: ManifestInfo) -> List[str]:
        """
        检查兼容性问题

        Args:
            manifest_info: Manifest 信息

        Returns:
            List[str]: 兼容性问题列表
        """
        issues = []

        if not manifest_info.supported_os:
            issues.append("No supported OS versions specified")

        if manifest_info.dpi_awareness == "unknown" or not manifest_info.dpi_awareness:
            issues.append("DPI awareness setting not configured")

        if manifest_info.dpi_awareness == "false" or manifest_info.dpi_awareness == "unaware":
            issues.append(
                "Application is DPI-unaware - may display incorrectly on high-DPI screens"
            )

        return issues

    def _generate_recommendations(self, result: ManifestResult) -> List[str]:
        """
        生成安全建议

        Args:
            result: 分析结果

        Returns:
            List[str]: 建议列表
        """
        recommendations = []

        if result.uac_bypass_risk:
            recommendations.append("Use asInvoker execution level to avoid UAC bypasses")

        if result.manifest_info.ui_access == UIAccess.TRUE:
            recommendations.append("Disable UIAccess unless absolutely necessary")

        if result.manifest_info.auto_elevate:
            recommendations.append("Review necessity of auto-elevate feature")

        if result.compatibility_issues:
            recommendations.append("Configure proper DPI awareness for modern displays")

        if not result.manifest_info.supported_os:
            recommendations.append("Explicitly specify supported OS versions in manifest")

        return recommendations

    def _generate_warnings(self, result: ManifestResult) -> None:
        """
        生成警告信息

        Args:
            result: 分析结果
        """
        if result.uac_bypass_risk:
            result.warnings.append("UAC bypass risk detected in manifest configuration")

        if result.elevation_risks:
            for risk in result.elevation_risks:
                result.warnings.append(f"Elevation risk: {risk}")

        if not result.manifest_info.supported_os:
            result.warnings.append("Manifest does not specify supported OS versions")

    def _calculate_risk_score(self, result: ManifestResult) -> float:
        """
        计算总体风险评分

        Args:
            result: 分析结果

        Returns:
            float: 风险评分 (0-100)
        """
        score = 0.0

        # UAC 绕过风险加分
        if result.uac_bypass_risk:
            score += 40

        # 提升风险加分
        score += len(result.elevation_risks) * 15

        # requireAdministrator 加分
        if result.manifest_info.requested_execution_level == ExecutionLevel.REQUIRE_ADMIN:
            score += 20

        # highestAvailable 加分
        if result.manifest_info.requested_execution_level == ExecutionLevel.HIGHEST_AVAILABLE:
            score += 15

        # UIAccess 加分
        if result.manifest_info.ui_access == UIAccess.TRUE:
            score += 15

        # auto-elevate 加分
        if result.manifest_info.auto_elevate:
            score += 20

        # 兼容性问题加分
        score += len(result.compatibility_issues) * 5

        # 缺少配置加分
        score += len(result.missing_configs) * 3

        return min(score, 100.0)

    def get_summary(self, result: ManifestResult) -> Dict[str, Any]:
        """
        获取分析摘要

        Args:
            result: 分析结果

        Returns:
            Dict[str, Any]: 摘要字典
        """
        return {
            "execution_level": result.manifest_info.requested_execution_level.value,
            "ui_access": result.manifest_info.ui_access.value,
            "auto_elevate": result.manifest_info.auto_elevate,
            "uac_bypass_risk": result.uac_bypass_risk,
            "elevation_risks_count": len(result.elevation_risks),
            "compatibility_issues_count": len(result.compatibility_issues),
            "supported_os": result.manifest_info.supported_os,
            "dpi_awareness": result.manifest_info.dpi_awareness,
            "risk_score": round(result.total_risk_score, 1),
            "risk_level": result.risk_level,
            "recommendations": result.recommendations,
        }
