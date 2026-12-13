#!/usr/bin/env python3
"""
APK分析专用数据模型

基于OWASP MSTG标准和Pydantic最佳实践设计的APK分析结果模型。

权威来源:
- OWASP Mobile Security Testing Guide (MSTG) v1.6
- Pydantic V2 Field Specification Best Practices
- Android Developer Documentation - Manifest Elements
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from .base_models import AnalysisResult, AnalysisStatus, Finding, SeverityLevel


class PermissionProtectionLevel(Enum):
    """Android权限保护级别（基于Android文档）"""

    NORMAL = "normal"
    DANGEROUS = "dangerous"
    SIGNATURE = "signature"
    SIGNATURE_OR_SYSTEM = "signatureOrSystem"
    PRIVILEGED = "privileged"
    INTERNAL = "internal"
    UNKNOWN = "unknown"


class ComponentExportStatus(Enum):
    """组件导出状态"""

    EXPORTED = "exported"
    NOT_EXPORTED = "not_exported"
    IMPLICIT = "implicit"  # 隐式导出（有intent-filter但无explicit属性）


class RiskLevel(Enum):
    """风险等级（OWASP MSTG对齐）"""

    CRITICAL = "critical"  # CVSS 9.0-10.0
    HIGH = "high"  # CVSS 7.0-8.9
    MEDIUM = "medium"  # CVSS 4.0-6.9
    LOW = "low"  # CVSS 0.1-3.9
    NONE = "none"  # 无风险


@dataclass
class PermissionInfo:
    """
    Android权限详细信息

    基于OWASP MSTG-STORAGE和MSTG-PLATFORM标准
    """

    name: str  # 权限全名，如 android.permission.READ_CONTACTS
    protection_level: PermissionProtectionLevel = PermissionProtectionLevel.UNKNOWN
    is_dangerous: bool = False
    is_custom: bool = False  # 应用自定义权限
    description: Optional[str] = None
    group: Optional[str] = None  # 权限组，如 android.permission-group.CONTACTS
    risk_assessment: Optional[str] = None  # 风险评估说明

    # MSTG相关标记
    mstg_category: Optional[str] = None  # 如 MSTG-STORAGE, MSTG-NETWORK

    def __post_init__(self) -> None:
        """自动判断危险权限"""
        dangerous_permissions = {
            "android.permission.READ_CALENDAR",
            "android.permission.WRITE_CALENDAR",
            "android.permission.CAMERA",
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
            "android.permission.GET_ACCOUNTS",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_PHONE_STATE",
            "android.permission.READ_PHONE_NUMBERS",
            "android.permission.CALL_PHONE",
            "android.permission.READ_CALL_LOG",
            "android.permission.WRITE_CALL_LOG",
            "android.permission.ADD_VOICEMAIL",
            "android.permission.USE_SIP",
            "android.permission.PROCESS_OUTGOING_CALLS",
            "android.permission.BODY_SENSORS",
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_WAP_PUSH",
            "android.permission.RECEIVE_MMS",
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.READ_MEDIA_IMAGES",
            "android.permission.READ_MEDIA_VIDEO",
            "android.permission.READ_MEDIA_AUDIO",
        }
        if self.name in dangerous_permissions:
            self.is_dangerous = True
            self.protection_level = PermissionProtectionLevel.DANGEROUS

        # 判断自定义权限
        if not self.name.startswith("android.permission."):
            self.is_custom = True

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "name": self.name,
            "protection_level": self.protection_level.value,
            "is_dangerous": self.is_dangerous,
            "is_custom": self.is_custom,
            "description": self.description,
            "group": self.group,
            "risk_assessment": self.risk_assessment,
            "mstg_category": self.mstg_category,
        }


@dataclass
class IntentFilterInfo:
    """Intent Filter信息"""

    actions: List[str] = field(default_factory=list)
    categories: List[str] = field(default_factory=list)
    data_schemes: List[str] = field(default_factory=list)  # http, https, custom-scheme
    data_hosts: List[str] = field(default_factory=list)
    data_paths: List[str] = field(default_factory=list)

    @property
    def is_browsable(self) -> bool:
        """是否可被浏览器调用（Deeplink）"""
        return "android.intent.category.BROWSABLE" in self.categories

    @property
    def is_launcher(self) -> bool:
        """是否为启动器Activity"""
        return (
            "android.intent.action.MAIN" in self.actions
            and "android.intent.category.LAUNCHER" in self.categories
        )

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "actions": self.actions,
            "categories": self.categories,
            "data_schemes": self.data_schemes,
            "data_hosts": self.data_hosts,
            "data_paths": self.data_paths,
            "is_browsable": self.is_browsable,
            "is_launcher": self.is_launcher,
        }


@dataclass
class ComponentInfo:
    """
    Android组件信息（Activity/Service/Receiver/Provider）

    基于OWASP MSTG-PLATFORM标准
    """

    name: str  # 组件类名
    component_type: str  # activity, service, receiver, provider
    exported: ComponentExportStatus = ComponentExportStatus.NOT_EXPORTED
    permission: Optional[str] = None  # 访问所需权限
    intent_filters: List[IntentFilterInfo] = field(default_factory=list)

    # 安全属性
    is_vulnerable: bool = False
    vulnerability_reason: Optional[str] = None

    # Provider专用属性
    read_permission: Optional[str] = None
    write_permission: Optional[str] = None
    grant_uri_permissions: bool = False

    # Service专用属性
    is_bound_service: bool = False
    is_foreground_service: bool = False

    # Receiver专用属性
    is_protected_broadcast: bool = False

    # 元数据
    enabled: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        result = {
            "name": self.name,
            "component_type": self.component_type,
            "exported": self.exported.value,
            "permission": self.permission,
            "intent_filters": [f.to_dict() for f in self.intent_filters],
            "is_vulnerable": self.is_vulnerable,
            "vulnerability_reason": self.vulnerability_reason,
            "enabled": self.enabled,
            "metadata": self.metadata,
        }

        # 添加类型专用属性
        if self.component_type == "provider":
            result.update(
                {
                    "read_permission": self.read_permission,
                    "write_permission": self.write_permission,
                    "grant_uri_permissions": self.grant_uri_permissions,
                }
            )
        elif self.component_type == "service":
            result.update(
                {
                    "is_bound_service": self.is_bound_service,
                    "is_foreground_service": self.is_foreground_service,
                }
            )
        elif self.component_type == "receiver":
            result.update(
                {
                    "is_protected_broadcast": self.is_protected_broadcast,
                }
            )

        return result


@dataclass
class CertificateInfo:
    """APK签名证书信息"""

    issuer: Optional[str] = None
    subject: Optional[str] = None
    serial_number: Optional[str] = None
    valid_from: Optional[datetime] = None
    valid_until: Optional[datetime] = None
    signature_algorithm: Optional[str] = None
    fingerprint_sha1: Optional[str] = None
    fingerprint_sha256: Optional[str] = None
    is_debug_signed: bool = False
    v1_signed: bool = False  # JAR签名
    v2_signed: bool = False  # APK签名方案v2
    v3_signed: bool = False  # APK签名方案v3

    @property
    def is_expired(self) -> bool:
        """证书是否过期"""
        if self.valid_until:
            return datetime.now() > self.valid_until
        return False

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "issuer": self.issuer,
            "subject": self.subject,
            "serial_number": self.serial_number,
            "valid_from": self.valid_from.isoformat() if self.valid_from else None,
            "valid_until": self.valid_until.isoformat() if self.valid_until else None,
            "signature_algorithm": self.signature_algorithm,
            "fingerprint_sha1": self.fingerprint_sha1,
            "fingerprint_sha256": self.fingerprint_sha256,
            "is_debug_signed": self.is_debug_signed,
            "is_expired": self.is_expired,
            "v1_signed": self.v1_signed,
            "v2_signed": self.v2_signed,
            "v3_signed": self.v3_signed,
        }


@dataclass
class DeeplinkInfo:
    """Deeplink/App Link信息"""

    scheme: str  # http, https, custom-scheme
    host: Optional[str] = None
    path: Optional[str] = None
    path_prefix: Optional[str] = None
    path_pattern: Optional[str] = None
    component_name: Optional[str] = None  # 处理此deeplink的组件
    is_verified: bool = False  # 是否为已验证的App Link

    @property
    def full_url(self) -> str:
        """完整URL模式"""
        url = f"{self.scheme}://"
        if self.host:
            url += self.host
        if self.path:
            url += self.path
        elif self.path_prefix:
            url += f"{self.path_prefix}*"
        elif self.path_pattern:
            url += f"[pattern:{self.path_pattern}]"
        return url

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "scheme": self.scheme,
            "host": self.host,
            "path": self.path,
            "path_prefix": self.path_prefix,
            "path_pattern": self.path_pattern,
            "component_name": self.component_name,
            "is_verified": self.is_verified,
            "full_url": self.full_url,
        }


@dataclass
class APKBasicInfo:
    """APK基础信息"""

    package_name: str
    version_name: Optional[str] = None
    version_code: Optional[int] = None
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    compile_sdk: Optional[int] = None
    application_name: Optional[str] = None
    application_class: Optional[str] = None
    debuggable: bool = False
    allow_backup: bool = True  # Android默认允许备份
    uses_cleartext_traffic: bool = True  # Android 9之前默认允许
    network_security_config: Optional[str] = None

    # 文件信息
    file_size: int = 0
    md5: Optional[str] = None
    sha1: Optional[str] = None
    sha256: Optional[str] = None

    # DEX信息
    dex_count: int = 0
    total_classes: int = 0
    total_methods: int = 0

    # Native库信息
    native_libs: List[str] = field(default_factory=list)  # .so文件列表
    supported_abis: List[str] = field(default_factory=list)  # armeabi-v7a, arm64-v8a等

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "package_name": self.package_name,
            "version_name": self.version_name,
            "version_code": self.version_code,
            "min_sdk": self.min_sdk,
            "target_sdk": self.target_sdk,
            "compile_sdk": self.compile_sdk,
            "application_name": self.application_name,
            "application_class": self.application_class,
            "debuggable": self.debuggable,
            "allow_backup": self.allow_backup,
            "uses_cleartext_traffic": self.uses_cleartext_traffic,
            "network_security_config": self.network_security_config,
            "file_size": self.file_size,
            "md5": self.md5,
            "sha1": self.sha1,
            "sha256": self.sha256,
            "dex_count": self.dex_count,
            "total_classes": self.total_classes,
            "total_methods": self.total_methods,
            "native_libs": self.native_libs,
            "supported_abis": self.supported_abis,
        }


@dataclass
class APKAnalysisResult(AnalysisResult):
    """
    APK分析结果（扩展自基础AnalysisResult）

    基于OWASP MSTG标准设计，包含完整的APK安全分析结果。

    MSTG覆盖范围:
    - MSTG-STORAGE: 数据存储安全
    - MSTG-CRYPTO: 加密实现
    - MSTG-AUTH: 认证和会话管理
    - MSTG-NETWORK: 网络通信安全
    - MSTG-PLATFORM: 平台交互安全
    - MSTG-CODE: 代码质量
    - MSTG-RESILIENCE: 逆向工程防护
    """

    # APK基础信息
    basic_info: Optional[APKBasicInfo] = None

    # 权限分析（MSTG-PLATFORM）
    permissions: List[PermissionInfo] = field(default_factory=list)
    permissions_count: int = 0
    dangerous_permissions_count: int = 0
    custom_permissions_count: int = 0

    # 组件分析（MSTG-PLATFORM）
    activities: List[ComponentInfo] = field(default_factory=list)
    services: List[ComponentInfo] = field(default_factory=list)
    receivers: List[ComponentInfo] = field(default_factory=list)
    providers: List[ComponentInfo] = field(default_factory=list)
    activities_count: int = 0
    services_count: int = 0
    receivers_count: int = 0
    providers_count: int = 0
    exported_components_count: int = 0

    # 证书信息
    certificates: List[CertificateInfo] = field(default_factory=list)

    # Deeplink分析
    deeplinks: List[DeeplinkInfo] = field(default_factory=list)
    deeplinks_count: int = 0

    # 字符串分析结果
    strings_found: int = 0
    sensitive_strings: List[Dict[str, Any]] = field(default_factory=list)

    # 风险评估
    overall_risk: RiskLevel = RiskLevel.NONE
    risk_score: float = 0.0  # 0-100评分

    # MSTG合规检查结果
    mstg_findings: Dict[str, List[Finding]] = field(default_factory=dict)
    mstg_compliance_score: float = 0.0  # 0-100%

    # 已识别的安全问题摘要
    vulnerability_summary: Dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """计算派生字段"""
        # 统计权限
        self.permissions_count = len(self.permissions)
        self.dangerous_permissions_count = sum(1 for p in self.permissions if p.is_dangerous)
        self.custom_permissions_count = sum(1 for p in self.permissions if p.is_custom)

        # 统计组件
        self.activities_count = len(self.activities)
        self.services_count = len(self.services)
        self.receivers_count = len(self.receivers)
        self.providers_count = len(self.providers)

        # 统计导出组件
        all_components = self.activities + self.services + self.receivers + self.providers
        self.exported_components_count = sum(
            1 for c in all_components if c.exported == ComponentExportStatus.EXPORTED
        )

        # 统计deeplinks
        self.deeplinks_count = len(self.deeplinks)

        # 计算漏洞摘要
        self._calculate_vulnerability_summary()

    def _calculate_vulnerability_summary(self) -> None:
        """计算漏洞摘要统计"""
        summary = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        for finding in self.findings:
            level = finding.severity.value.lower()
            if level in summary:
                summary[level] += 1
        self.vulnerability_summary = summary

    def get_dangerous_permissions(self) -> List[PermissionInfo]:
        """获取所有危险权限"""
        return [p for p in self.permissions if p.is_dangerous]

    def get_exported_activities(self) -> List[ComponentInfo]:
        """获取所有导出的Activity"""
        return [a for a in self.activities if a.exported == ComponentExportStatus.EXPORTED]

    def get_vulnerable_components(self) -> List[ComponentInfo]:
        """获取所有存在漏洞的组件"""
        all_components = self.activities + self.services + self.receivers + self.providers
        return [c for c in all_components if c.is_vulnerable]

    def get_mstg_findings(self, category: str) -> List[Finding]:
        """获取特定MSTG类别的发现"""
        return self.mstg_findings.get(category, [])

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式（包含完整APK分析结果）"""
        # 基础结果
        result = {
            "analyzer_id": self.analyzer_id,
            "analyzer_name": self.analyzer_name,
            "file_path": self.file_path,
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "status": self.status.value,
            "error": self.error,
            "duration": self.duration,
            "is_success": self.is_success,
            # APK基础信息
            "basic_info": self.basic_info.to_dict() if self.basic_info else {},
            # 权限分析
            "permissions": [p.to_dict() for p in self.permissions],
            "permissions_count": self.permissions_count,
            "dangerous_permissions_count": self.dangerous_permissions_count,
            "custom_permissions_count": self.custom_permissions_count,
            # 组件分析
            "activities": [a.to_dict() for a in self.activities],
            "services": [s.to_dict() for s in self.services],
            "receivers": [r.to_dict() for r in self.receivers],
            "providers": [p.to_dict() for p in self.providers],
            "activities_count": self.activities_count,
            "services_count": self.services_count,
            "receivers_count": self.receivers_count,
            "providers_count": self.providers_count,
            "exported_components_count": self.exported_components_count,
            # 证书信息
            "certificates": [c.to_dict() for c in self.certificates],
            # Deeplinks
            "deeplinks": [d.to_dict() for d in self.deeplinks],
            "deeplinks_count": self.deeplinks_count,
            # 字符串分析
            "strings_found": self.strings_found,
            "sensitive_strings": self.sensitive_strings,
            # 风险评估
            "overall_risk": self.overall_risk.value,
            "risk_score": self.risk_score,
            # MSTG合规
            "mstg_findings": {
                cat: [self._finding_to_dict(f) for f in findings]
                for cat, findings in self.mstg_findings.items()
            },
            "mstg_compliance_score": self.mstg_compliance_score,
            # 漏洞摘要
            "vulnerability_summary": self.vulnerability_summary,
            # 原始findings
            "findings": [self._finding_to_dict(f) for f in self.findings],
            # 元数据
            "metadata": self.metadata,
        }

        return result

    def _finding_to_dict(self, finding: Finding) -> Dict[str, Any]:
        """将Finding转换为字典"""
        return {
            "id": finding.id,
            "title": finding.title,
            "description": finding.description,
            "severity": finding.severity.value,
            "category": finding.category,
            "file_path": finding.file_path,
            "line_number": finding.line_number,
            "evidence": finding.evidence,
            "metadata": finding.metadata,
        }


# 向后兼容别名
APKResult = APKAnalysisResult
Permission = PermissionInfo
Component = ComponentInfo
Certificate = CertificateInfo
Deeplink = DeeplinkInfo


# 工厂函数
def create_apk_analysis_result(
    analyzer_id: str,
    analyzer_name: str,
    file_path: str,
    package_name: str = "",
) -> APKAnalysisResult:
    """
    创建APK分析结果的工厂函数

    Args:
        analyzer_id: 分析器ID
        analyzer_name: 分析器名称
        file_path: APK文件路径
        package_name: 包名

    Returns:
        APKAnalysisResult实例
    """
    return APKAnalysisResult(
        analyzer_id=analyzer_id,
        analyzer_name=analyzer_name,
        file_path=file_path,
        start_time=datetime.now(),
        status=AnalysisStatus.PENDING,
        basic_info=APKBasicInfo(package_name=package_name) if package_name else None,
    )


def create_permission_info(name: str, **kwargs: Any) -> PermissionInfo:
    """
    创建权限信息的工厂函数

    Args:
        name: 权限名称
        **kwargs: 其他属性

    Returns:
        PermissionInfo实例
    """
    return PermissionInfo(name=name, **kwargs)


def create_component_info(
    name: str, component_type: str, exported: bool = False, **kwargs: Any
) -> ComponentInfo:
    """
    创建组件信息的工厂函数

    Args:
        name: 组件类名
        component_type: 组件类型 (activity, service, receiver, provider)
        exported: 是否导出
        **kwargs: 其他属性

    Returns:
        ComponentInfo实例
    """
    export_status = (
        ComponentExportStatus.EXPORTED if exported else ComponentExportStatus.NOT_EXPORTED
    )
    return ComponentInfo(name=name, component_type=component_type, exported=export_status, **kwargs)
