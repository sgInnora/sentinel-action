"""
端口层: 移动应用安全分析器接口定义

定义 MobileAnalyzerPort 抽象接口，实现依赖倒置原则。
领域层通过此接口调用移动应用安全分析能力，无需关心具体实现（MobSF/Frida/r2 等）。

作者: Antigravity (Innora.ai CTO)
创建: 2026-02-08
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class MobilePlatform(Enum):
    """移动平台"""

    ANDROID = "android"
    IOS = "ios"


class ComplianceFramework(Enum):
    """合规框架"""

    MASVS = "masvs"  # Mobile Application Security Verification Standard
    OWASP_MSTG = "owasp_mstg"  # Mobile Security Testing Guide
    PCI_DSS = "pci_dss"  # Payment Card Industry Data Security Standard
    GDPR = "gdpr"  # General Data Protection Regulation


class VulnerabilitySeverity(Enum):
    """漏洞严重性"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class AppMetadata:
    """应用元数据"""

    package_name: str
    app_name: str
    version: str
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    permissions: List[str] = field(default_factory=list)
    activities: List[str] = field(default_factory=list)
    services: List[str] = field(default_factory=list)
    receivers: List[str] = field(default_factory=list)
    providers: List[str] = field(default_factory=list)


@dataclass
class SecurityVulnerability:
    """安全漏洞"""

    id: str
    title: str
    description: str
    severity: VulnerabilitySeverity
    category: str
    affected_component: Optional[str] = None
    remediation: Optional[str] = None
    cwe_id: Optional[str] = None
    references: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ComplianceCheckResult:
    """合规性检查结果"""

    framework: ComplianceFramework
    passed: int
    failed: int
    warnings: int
    compliance_score: float  # 0-100
    details: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class MobileAnalysisResult:
    """移动应用分析结果容器"""

    success: bool
    platform: MobilePlatform
    app_metadata: Optional[AppMetadata] = None
    vulnerabilities: List[SecurityVulnerability] = field(default_factory=list)
    compliance_results: List[ComplianceCheckResult] = field(default_factory=list)
    static_analysis: Dict[str, Any] = field(default_factory=dict)
    dynamic_analysis: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class MobileAnalyzerPort(ABC):
    """
    移动应用安全分析器端口接口

    遵循六边形架构原则，将移动应用安全分析能力抽象为端口，
    允许不同实现（MobSF、Frida、r2、objection）无缝切换。
    """

    @abstractmethod
    async def is_available(self) -> bool:
        """
        检查分析器是否可用（依赖工具已安装且可执行）

        Returns:
            bool: 可用返回 True
        """
        ...

    @abstractmethod
    async def analyze_app(
        self, app_path: str, platform: MobilePlatform, options: Optional[Dict[str, Any]] = None
    ) -> MobileAnalysisResult:
        """
        分析移动应用

        执行静态和动态分析，检测安全漏洞。

        Args:
            app_path: 应用文件路径 (.apk/.ipa)
            platform: 移动平台
            options: 分析选项 (例如: {"deep_scan": True, "timeout": 300})

        Returns:
            MobileAnalysisResult: 包含漏洞发现和元数据
        """
        ...

    @abstractmethod
    async def detect_vulnerabilities(
        self,
        app_path: str,
        platform: MobilePlatform,
        vuln_types: Optional[List[str]] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> List[SecurityVulnerability]:
        """
        检测特定类型的安全漏洞

        Args:
            app_path: 应用文件路径
            platform: 移动平台
            vuln_types: 漏洞类型列表 (例如: ["root_detection", "ssl_pinning"])
            options: 检测选项

        Returns:
            List[SecurityVulnerability]: 发现的漏洞列表
        """
        ...

    @abstractmethod
    async def check_compliance(
        self,
        app_path: str,
        platform: MobilePlatform,
        frameworks: List[ComplianceFramework],
        options: Optional[Dict[str, Any]] = None,
    ) -> List[ComplianceCheckResult]:
        """
        检查合规性

        验证应用是否符合指定的安全标准（MASVS、OWASP MSTG 等）。

        Args:
            app_path: 应用文件路径
            platform: 移动平台
            frameworks: 合规框架列表
            options: 检查选项

        Returns:
            List[ComplianceCheckResult]: 合规性检查结果
        """
        ...

    @abstractmethod
    async def extract_metadata(
        self, app_path: str, platform: MobilePlatform, options: Optional[Dict[str, Any]] = None
    ) -> AppMetadata:
        """
        提取应用元数据

        解析应用清单文件，提取包名、版本、权限、组件等信息。

        Args:
            app_path: 应用文件路径
            platform: 移动平台
            options: 提取选项

        Returns:
            AppMetadata: 应用元数据
        """
        ...

    @abstractmethod
    async def static_analysis(
        self, app_path: str, platform: MobilePlatform, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        执行静态分析

        反编译应用，分析代码、资源、权限等。

        Args:
            app_path: 应用文件路径
            platform: 移动平台
            options: 静态分析选项 (例如: {"decompile": True, "extract_strings": True})

        Returns:
            Dict[str, Any]: 静态分析结果
        """
        ...

    @abstractmethod
    async def dynamic_analysis(
        self, app_path: str, platform: MobilePlatform, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        执行动态分析

        在运行时监控应用行为，Hook API调用，分析网络流量等。

        Args:
            app_path: 应用文件路径
            platform: 移动平台
            options: 动态分析选项 (例如: {"frida_scripts": ["ssl_bypass.js"]})

        Returns:
            Dict[str, Any]: 动态分析结果
        """
        ...

    @abstractmethod
    async def get_supported_platforms(self) -> List[MobilePlatform]:
        """
        获取支持的移动平台列表

        Returns:
            List[MobilePlatform]: 支持的平台
        """
        ...

    @abstractmethod
    async def get_supported_detectors(self) -> Dict[str, str]:
        """
        获取支持的漏洞检测器列表

        Returns:
            Dict[str, str]: 检测器名称到描述的映射
        """
        ...


class MobileAnalyzerNotAvailableError(Exception):
    """移动应用分析器不可用异常"""

    pass


class MobileAnalysisError(Exception):
    """移动应用分析过程异常"""

    pass


class PlatformNotSupportedError(Exception):
    """平台不支持异常"""

    pass
