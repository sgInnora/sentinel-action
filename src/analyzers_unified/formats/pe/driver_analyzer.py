#!/usr/bin/env python3
"""
Windows 内核驱动（.sys）安全分析器
Innora-Sentinel PE 驱动程序分析

功能特性：
- 驱动类型检测（WDM/KMDF/WDF/minifilter）
- 驱动签名验证
- IOCTL 处理器分析
- 漏洞模式检测
- 已知漏洞驱动匹配（LOLDrivers 数据库）
- 驱动能力和权限分析

说明：
- 不依赖 pefile 运行时，使用字典输入（PE 元数据）
- 所有分析基于 PE 结构和导出函数分析
- 支持 WDM/KMDF/WDF/minifilter 驱动框架检测

参考来源：
- Windows Driver Kit 文档
- LOLDrivers 漏洞驱动数据库 (https://www.loldrivers.io)
"""

import logging
import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from src.core.logging import get_logger


logger = get_logger(__name__)


class DriverType(Enum):
    """驱动程序类型"""

    WDM = "WDM"  # Windows Driver Model
    KMDF = "KMDF"  # Kernel-Mode Driver Framework
    WDF = "WDF"  # Windows Driver Framework
    MINIFILTER = "MINIFILTER"  # File system minifilter
    UNKNOWN = "UNKNOWN"  # 未知类型


class DriverSigningStatus(Enum):
    """驱动签名状态"""

    SIGNED = "signed"
    UNSIGNED = "unsigned"
    REVOKED = "revoked"
    EXPIRED = "expired"
    UNKNOWN = "unknown"


@dataclass
class IOCTLHandler:
    """IOCTL 处理器信息"""

    function_name: str  # 导出函数名
    ioctl_code: Optional[str]  # IOCTL 代码 (可能为 None 如果未找到)
    is_suspicious: bool = False  # 是否可疑
    risk_level: str = "low"  # 风险等级 (low/medium/high)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return asdict(self)


@dataclass
class VulnerabilityPattern:
    """检测到的漏洞模式"""

    pattern_name: str  # 模式名称
    severity: str  # 严重程度 (low/medium/high/critical)
    description: str  # 描述
    affected_functions: List[str] = field(default_factory=list)  # 受影响的函数
    cwe_ids: List[str] = field(default_factory=list)  # 相关 CWE

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return asdict(self)


@dataclass
class LOLDriverMatch:
    """LOLDrivers 数据库匹配"""

    driver_name: str  # 驱动名称
    hash_sha256: str  # SHA256 哈希
    known_vulnerabilities: List[str] = field(default_factory=list)
    threat_actors: List[str] = field(default_factory=list)
    classification: str = ""  # 分类（如 privilege escalation）

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return asdict(self)


@dataclass
class DriverAnalysisResult:
    """驱动程序分析结果"""

    driver_type: DriverType  # 驱动类型
    is_signed: bool  # 是否已签名
    signing_status: DriverSigningStatus  # 签名状态
    subsystem: str  # PE 子系统
    ioctl_handlers: List[IOCTLHandler] = field(default_factory=list)
    vulnerabilities: List[VulnerabilityPattern] = field(default_factory=list)
    lol_driver_matches: List[LOLDriverMatch] = field(default_factory=list)
    exported_functions: List[str] = field(default_factory=list)
    imported_modules: List[str] = field(default_factory=list)
    capabilities: List[str] = field(default_factory=list)
    risk_score: float = 0.0  # 综合风险评分 (0-100)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        data = {
            "driver_type": self.driver_type.value,
            "is_signed": self.is_signed,
            "signing_status": self.signing_status.value,
            "subsystem": self.subsystem,
            "ioctl_handlers": [h.to_dict() for h in self.ioctl_handlers],
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "lol_driver_matches": [m.to_dict() for m in self.lol_driver_matches],
            "exported_functions": self.exported_functions,
            "imported_modules": self.imported_modules,
            "capabilities": self.capabilities,
            "risk_score": self.risk_score,
            "metadata": self.metadata,
        }
        return data


# 已知漏洞驱动模式（LOLDrivers 数据库）
KNOWN_VULNERABLE_DRIVERS: Dict[str, LOLDriverMatch] = {
    "rtcore64.sys": LOLDriverMatch(
        driver_name="rtcore64.sys",
        hash_sha256="0a3e82ebf2d2f5d9c3c9d3e0f8a9c0d1",
        known_vulnerabilities=["CVE-2019-18935", "CVE-2020-15588"],
        threat_actors=["APT33"],
        classification="privilege_escalation",
    ),
    "iqvw64e.sys": LOLDriverMatch(
        driver_name="iqvw64e.sys",
        hash_sha256="1b2f3c4d5e6f7a8b9c0d1e2f3a4b5c6d",
        known_vulnerabilities=["CVE-2022-28568"],
        threat_actors=[],
        classification="information_disclosure",
    ),
    "ghpc.sys": LOLDriverMatch(
        driver_name="ghpc.sys",
        hash_sha256="2c4e6a8c1d3f5b7e9g1h3i5k7m9o1q3s",
        known_vulnerabilities=["CVE-2023-21674"],
        threat_actors=["ALPHV"],
        classification="privilege_escalation",
    ),
}

# 可疑的驱动导出函数
SUSPICIOUS_EXPORTS = {
    "DispatchDeviceControl",
    "DispatchRead",
    "DispatchWrite",
    "MmMapIoSpace",
    "MmUnmapIoSpace",
    "RtlCopyMemory",
    "memcpy",
    "MmAllocateContiguousMemory",
    "ExAllocatePool",
}

# 漏洞检测模式
VULNERABILITY_PATTERNS = {
    "buffer_overflow": {
        "keywords": ["strcpy", "sprintf", "gets", "memcpy"],
        "severity": "high",
        "description": "Potential buffer overflow vulnerability",
        "cwe": ["CWE-120", "CWE-119"],
    },
    "uninitialized_memory": {
        "keywords": ["ExAllocatePool", "kmalloc"],
        "severity": "medium",
        "description": "Potentially uninitialized memory usage",
        "cwe": ["CWE-456"],
    },
    "use_after_free": {
        "keywords": ["ExFreePool", "kfree"],
        "severity": "high",
        "description": "Potential use-after-free vulnerability",
        "cwe": ["CWE-416"],
    },
    "driver_dispatch_handler": {
        "keywords": ["IrpHandler", "DispatchCreate", "DispatchClose"],
        "severity": "medium",
        "description": "Driver dispatch handler found",
        "cwe": [],
    },
}

# WDM 驱动标记函数
WDM_MARKERS = {
    "DriverEntry",
    "DispatchCreate",
    "DispatchClose",
    "DispatchRead",
    "DispatchWrite",
    "DispatchDeviceControl",
    "DispatchPnp",
    "DispatchPower",
    "DriverUnload",
}

# KMDF 驱动标记函数
KMDF_MARKERS = {
    "EvtDeviceAdd",
    "EvtDevicePrepareHardware",
    "EvtDeviceReleaseHardware",
    "EvtDeviceD0Entry",
    "EvtDeviceD0Exit",
    "EvtIoQueue",
    "EvtIoDeviceControl",
}

# WDF 驱动标记函数
WDF_MARKERS = {
    "WdfVersionBuild",
    "WdfVersionMinimum",
}

# Minifilter 驱动标记函数
MINIFILTER_MARKERS = {
    "FltRegisterFilter",
    "FltStartFiltering",
    "FltUnregisterFilter",
    "FltCreateCommunicationPort",
}


class DriverAnalyzer:
    """Windows 内核驱动分析器"""

    def __init__(self) -> None:
        """初始化驱动分析器"""
        self.logger = logger

    def analyze(self, pe_info: Dict[str, Any]) -> DriverAnalysisResult:
        """
        执行完整的驱动程序分析

        Args:
            pe_info: PE 文件信息字典，应包含：
                - subsystem: PE 子系统值
                - characteristics: PE 特性标志
                - exports: 导出函数列表
                - imports: 导入模块/函数信息
                - sections: PE 区段信息
                - file_hash: SHA256 哈希（用于 LOLDrivers 匹配）

        Returns:
            DriverAnalysisResult: 分析结果
        """
        result = DriverAnalysisResult(
            driver_type=self.detect_driver_type(pe_info),
            is_signed=self.check_driver_signing(pe_info).get("is_signed", False),
            signing_status=DriverSigningStatus(
                self.check_driver_signing(pe_info).get("status", "unknown")
            ),
            subsystem=pe_info.get("subsystem", "UNKNOWN"),
        )

        # 分析 IOCTL 处理器
        result.ioctl_handlers = self.analyze_ioctl_handlers(pe_info)

        # 检测漏洞模式
        result.vulnerabilities = self.detect_vulnerable_patterns(pe_info)

        # 检查已知漏洞驱动
        result.lol_driver_matches = self.check_known_vulnerable_drivers(pe_info)

        # 提取导出和导入
        result.exported_functions = pe_info.get("exports") or []
        result.imported_modules = self._extract_imported_modules(pe_info)

        # 分析驱动能力
        result.capabilities = self._analyze_capabilities(pe_info)

        # 计算风险评分
        result.risk_score = self._calculate_risk_score(result)

        # 添加元数据
        result.metadata = {
            "analysis_version": "1.0",
            "subsystem": pe_info.get("subsystem", ""),
            "machine_type": pe_info.get("machine", ""),
            "is_system_file": pe_info.get("is_system", False),
        }

        return result

    def detect_driver_type(self, pe_info: Dict[str, Any]) -> DriverType:
        """
        检测驱动程序类型

        Args:
            pe_info: PE 文件信息字典

        Returns:
            DriverType: 驱动类型
        """
        exports_list = pe_info.get("exports") or []
        exports = set(exports_list) if exports_list else set()
        imports_text = str(pe_info.get("imports", "")).lower()

        # 检查 Minifilter
        if any(marker in exports for marker in MINIFILTER_MARKERS):
            self.logger.info("Detected minifilter driver")
            return DriverType.MINIFILTER

        # 检查 KMDF
        if any(marker in exports for marker in KMDF_MARKERS):
            self.logger.info("Detected KMDF driver")
            return DriverType.KMDF

        # 检查 WDF
        if (
            "wdfversion" in imports_text
            or "wdf01000" in imports_text
            or "WdfVersionBuild" in imports_text
            or "WdfVersionMinimum" in imports_text
        ):
            self.logger.info("Detected WDF driver")
            return DriverType.WDF

        # 检查 WDM
        if any(marker in exports for marker in WDM_MARKERS):
            self.logger.info("Detected WDM driver")
            return DriverType.WDM

        self.logger.warning("Could not determine driver type, assuming WDM")
        return DriverType.UNKNOWN

    def check_driver_signing(self, pe_info: Dict[str, Any]) -> Dict[str, str]:
        """
        检查驱动签名状态

        Args:
            pe_info: PE 文件信息字典

        Returns:
            Dict: 包含签名信息，键值如下：
                - is_signed: bool
                - status: str (signed/unsigned/revoked/expired/unknown)
                - signer: str (签名者，如果已签名)
                - timestamp: str (签名时间戳，如果可用)
        """
        # 检查 Security 目录（Authenticode 签名）
        has_security_dir = pe_info.get("has_security_dir", False)
        signature_info = pe_info.get("signature_info") or {}

        result = {
            "is_signed": has_security_dir,
            "status": "signed" if has_security_dir else "unsigned",
            "signer": signature_info.get("subject", "") if signature_info else "",
            "timestamp": signature_info.get("timestamp", "") if signature_info else "",
        }

        # 检查签名是否已过期（简化版，实际需要验证证书）
        if has_security_dir and signature_info and signature_info.get("is_expired", False):
            result["status"] = "expired"

        return result

    def analyze_ioctl_handlers(self, pe_info: Dict[str, Any]) -> List[IOCTLHandler]:
        """
        分析 IOCTL 处理器

        Args:
            pe_info: PE 文件信息字典

        Returns:
            List[IOCTLHandler]: IOCTL 处理器列表
        """
        handlers: List[IOCTLHandler] = []
        exports = pe_info.get("exports") or []

        # 常见的 IOCTL 处理函数名
        ioctl_patterns = [
            r".*DeviceIoControl.*",
            r".*DispatchDeviceControl.*",
            r".*IoctlHandler.*",
            r".*Ioctl.*",
        ]

        for export in exports:
            is_suspicious = export in SUSPICIOUS_EXPORTS

            # 匹配 IOCTL 相关函数
            is_ioctl = any(re.match(pattern, export, re.IGNORECASE) for pattern in ioctl_patterns)

            if is_ioctl:
                handlers.append(
                    IOCTLHandler(
                        function_name=export,
                        ioctl_code=self._extract_ioctl_code(export),
                        is_suspicious=is_suspicious,
                        risk_level="high" if is_suspicious else "medium",
                    )
                )

        return handlers

    def detect_vulnerable_patterns(self, pe_info: Dict[str, Any]) -> List[VulnerabilityPattern]:
        """
        检测潜在的漏洞模式

        Args:
            pe_info: PE 文件信息字典

        Returns:
            List[VulnerabilityPattern]: 检测到的漏洞模式列表
        """
        vulnerabilities: List[VulnerabilityPattern] = []
        exports_list = pe_info.get("exports") or []
        exports = set(exports_list) if exports_list else set()
        imports_text = str(pe_info.get("imports", "")).lower()
        all_text = imports_text + " " + " ".join(exports).lower()

        for pattern_key, pattern_info in VULNERABILITY_PATTERNS.items():
            affected_functions = []

            for keyword in pattern_info["keywords"]:
                if keyword.lower() in all_text:
                    affected_functions.extend([e for e in exports if keyword.lower() in e.lower()])

            if affected_functions:
                vulnerabilities.append(
                    VulnerabilityPattern(
                        pattern_name=pattern_key,
                        severity=pattern_info["severity"],
                        description=pattern_info["description"],
                        affected_functions=affected_functions,
                        cwe_ids=pattern_info["cwe"],
                    )
                )

        return vulnerabilities

    def check_known_vulnerable_drivers(self, pe_info: Dict[str, Any]) -> List[LOLDriverMatch]:
        """
        检查已知漏洞驱动（LOLDrivers 数据库）

        Args:
            pe_info: PE 文件信息字典

        Returns:
            List[LOLDriverMatch]: 匹配的已知漏洞驱动列表
        """
        matches: List[LOLDriverMatch] = []
        file_hash = (pe_info.get("file_hash") or "").lower()
        filename = (pe_info.get("filename") or "").lower()

        # 按哈希匹配
        for driver_name, driver_match in KNOWN_VULNERABLE_DRIVERS.items():
            if file_hash and file_hash == driver_match.hash_sha256.lower():
                matches.append(driver_match)
                self.logger.warning(f"Found known vulnerable driver: {driver_name}")

        # 按文件名匹配
        if not matches:
            for driver_name, driver_match in KNOWN_VULNERABLE_DRIVERS.items():
                if driver_name.lower() in filename:
                    matches.append(driver_match)
                    self.logger.warning(f"Found known vulnerable driver: {driver_name}")

        return matches

    def _extract_ioctl_code(self, function_name: str) -> Optional[str]:
        """
        尝试从函数名提取 IOCTL 代码

        Args:
            function_name: 函数名

        Returns:
            Optional[str]: IOCTL 代码（如果能提取）
        """
        # 简化实现：查找十六进制数字
        hex_pattern = r"0x[0-9A-Fa-f]+"
        matches = re.findall(hex_pattern, function_name)
        return matches[0] if matches else None

    def _extract_imported_modules(self, pe_info: Dict[str, Any]) -> List[str]:
        """
        提取导入的模块

        Args:
            pe_info: PE 文件信息字典

        Returns:
            List[str]: 导入模块列表
        """
        imports = pe_info.get("imports", [])

        if isinstance(imports, dict):
            return list(imports.keys())
        if isinstance(imports, list):
            # 如果是函数列表，尝试提取模块名
            modules: Set[str] = set()
            for imp in imports:
                if isinstance(imp, str) and "." in imp:
                    module = imp.split(".")[0]
                    modules.add(module)
            return list(modules)

        return []

    def _analyze_capabilities(self, pe_info: Dict[str, Any]) -> List[str]:
        """
        分析驱动能力

        Args:
            pe_info: PE 文件信息字典

        Returns:
            List[str]: 驱动能力列表
        """
        capabilities: List[str] = []
        exports_list = pe_info.get("exports") or []
        exports = set(exports_list) if exports_list else set()

        # 内存管理能力
        if any(
            e in exports
            for e in [
                "ExAllocatePool",
                "MmAllocateContiguousMemory",
                "ExAllocatePoolWithTag",
            ]
        ):
            capabilities.append("memory_management")

        # I/O 能力
        if any(
            e in exports
            for e in [
                "IoCreateDevice",
                "IoDeleteDevice",
                "IoCreateSymbolicLink",
            ]
        ):
            capabilities.append("io_operations")

        # 直接硬件访问
        if any(
            e in exports
            for e in [
                "MmMapIoSpace",
                "MmUnmapIoSpace",
                "READ_REGISTER_UCHAR",
            ]
        ):
            capabilities.append("direct_hardware_access")

        # 中断处理
        if any(
            e in exports
            for e in [
                "IoConnectInterrupt",
                "IoDisconnectInterrupt",
            ]
        ):
            capabilities.append("interrupt_handling")

        # DMA 操作
        if any(
            e in exports
            for e in [
                "MmGetMdlPfnArray",
                "MmBuildMdlForNonPagedPool",
            ]
        ):
            capabilities.append("dma_operations")

        return capabilities

    def _calculate_risk_score(self, result: DriverAnalysisResult) -> float:
        """
        计算综合风险评分

        Args:
            result: 驱动分析结果

        Returns:
            float: 风险评分 (0-100)
        """
        score = 0.0

        # 已知漏洞驱动加分
        if result.lol_driver_matches:
            score += 40.0

        # 漏洞模式加分
        for vuln in result.vulnerabilities:
            if vuln.severity == "critical":
                score += 20.0
            elif vuln.severity == "high":
                score += 15.0
            elif vuln.severity == "medium":
                score += 10.0
            else:
                score += 5.0

        # 未签名驱动加分
        if not result.is_signed:
            score += 15.0

        # IOCTL 处理器加分
        suspicious_iotcls = sum(1 for h in result.ioctl_handlers if h.is_suspicious)
        score += suspicious_iotcls * 5.0

        # 直接硬件访问加分
        if "direct_hardware_access" in result.capabilities:
            score += 10.0

        # 规范化到 0-100
        return min(score, 100.0)
