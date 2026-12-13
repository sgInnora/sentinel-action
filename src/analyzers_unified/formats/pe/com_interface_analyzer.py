#!/usr/bin/env python3
"""
COM/DCOM Interface Analyzer (P10: C14 COM/DCOM接口分析)

纯Python实现的COM/DCOM安全审计引擎。
分析PE文件中的COM/DCOM接口:
- 注册的COM类/接口检测(CLSID/IID)
- TypeLib解析(TLB)
- 不安全的COM方法调用检测
- DCOM远程激活风险
- COM劫持检测(DLL搜索顺序)
- 权限提升风险(COM Elevation Moniker)
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class InterfaceRisk(Enum):
    """COM接口风险等级。"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class InterfaceType(Enum):
    """COM接口类型。"""

    CLSID = "clsid"
    IID = "iid"
    PROGID = "progid"
    TYPELIB = "typelib"
    INTERFACE = "interface"


class MethodRisk(Enum):
    """COM方法风险类型。"""

    UNSAFE_VTABLE = "unsafe_vtable"
    DUAL_INTERFACE = "dual_interface"
    AUTOMATION = "automation"
    UNSAFE_METHOD = "unsafe_method"
    REMOTE_CAPABLE = "remote_capable"


class ElevationMoniker(Enum):
    """COM提升Moniker类型。"""

    CMSTPLUA = "CMSTPLUA"
    ELEVATION_ADMIN = "Elevation:Administrator"
    RUNAS = "RunAs"
    SHELLEXECUTE = "ShellExecute"


# ---------------------------------------------------------------------------
# Known Dangerous CLSIDs
# ---------------------------------------------------------------------------

DANGEROUS_CLSIDS = {
    "{49B2791A-B1AE-4C90-9B8E-E860BA07F889}": ("CMSTPLUA", InterfaceRisk.CRITICAL, "T1548.002"),
    "{D2E7025F-B7E1-4C5E-B1F8-4E0F0B7A1B1E}": (
        "Elevation:Administrator",
        InterfaceRisk.CRITICAL,
        "T1548.002",
    ),
    "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}": (
        "MMC20.Application",
        InterfaceRisk.HIGH,
        "T1218.014",
    ),
    "{9BA05972-F6A8-11CF-A442-00A0C90A8F39}": ("ShellWindows", InterfaceRisk.HIGH, "T1559.001"),
    "{C08AFD90-F2A1-11D1-8455-00A0C91F3880}": (
        "ShellBrowserWindow",
        InterfaceRisk.HIGH,
        "T1559.001",
    ),
    "{0A29FF9E-7F9C-4437-8B11-F424491E3931}": (
        "ConnectionCommonUi",
        InterfaceRisk.HIGH,
        "T1548.002",
    ),
    "{DC0D8A0B-B127-4DA6-AE5F-34FE7DC41628}": (
        "AppNotificationManager",
        InterfaceRisk.MEDIUM,
        "T1559.001",
    ),
}

# ---------------------------------------------------------------------------
# Known Unsafe COM Methods
# ---------------------------------------------------------------------------

UNSAFE_COM_METHODS = {
    "CreateObject": InterfaceRisk.HIGH,
    "GetObject": InterfaceRisk.HIGH,
    "Execute": InterfaceRisk.HIGH,
    "Run": InterfaceRisk.MEDIUM,
    "CreateProcess": InterfaceRisk.CRITICAL,
    "ShellExecute": InterfaceRisk.HIGH,
    "Eval": InterfaceRisk.HIGH,
    "WriteFile": InterfaceRisk.MEDIUM,
    "DeleteFile": InterfaceRisk.MEDIUM,
    "CopyFile": InterfaceRisk.MEDIUM,
    "MoveFile": InterfaceRisk.MEDIUM,
    "RegOpenKey": InterfaceRisk.MEDIUM,
    "RegSetValue": InterfaceRisk.MEDIUM,
}

# ---------------------------------------------------------------------------
# COM DLL Search Order Hijack Patterns
# ---------------------------------------------------------------------------

COM_HIJACK_PATTERNS = [
    r".*\\.dll",
    r"InprocServer32",
    r"LocalServer32",
    r"InprocHandler32",
    r"ProgID",
    r"TypeLib",
    r"Interface\\{",
    r"CLSID\\{",
]

# ---------------------------------------------------------------------------
# TypeLib Signatures
# ---------------------------------------------------------------------------

TYPELIB_SIGNATURES = {
    b"\xfe\xca\xfe\xba": "Visual Basic TypeLib",
    b"\x00\x00\x00\x00": "Empty TypeLib",
    b"\xff\xff": "TypeLib Header",
}

# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class COMInterface:
    """COM接口定义。"""

    iid: str
    name: str = ""
    interface_type: InterfaceType = InterfaceType.INTERFACE
    method_count: int = 0
    is_dual: bool = False
    is_automation: bool = False
    risk: InterfaceRisk = InterfaceRisk.INFO
    methods: List[str] = field(default_factory=list)


@dataclass
class COMClass:
    """COM类定义。"""

    clsid: str
    progid: str = ""
    name: str = ""
    inprocserver32: str = ""
    localserver32: str = ""
    risk: InterfaceRisk = InterfaceRisk.INFO
    is_elevated: bool = False
    interfaces: List[str] = field(default_factory=list)
    mitre_id: str = ""


@dataclass
class TypeLibInfo:
    """TypeLib信息。"""

    name: str
    version: str = ""
    libid: str = ""
    lcid: int = 0
    platform: str = "Unknown"
    classes: List[str] = field(default_factory=list)
    interfaces: List[str] = field(default_factory=list)


@dataclass
class COMHijackRisk:
    """COM劫持风险。"""

    dll_path: str
    search_path: str = ""
    risk: InterfaceRisk = InterfaceRisk.MEDIUM
    description: str = ""


@dataclass
class DCOMActivationRisk:
    """DCOM激活风险。"""

    clsid: str
    class_name: str = ""
    remote_activation_capable: bool = False
    auth_level: str = "default"
    risk: InterfaceRisk = InterfaceRisk.MEDIUM
    mitre_id: str = "T1021.003"


@dataclass
class ComInterfaceAnalysisResult:
    """COM/DCOM接口分析结果。"""

    interfaces: List[COMInterface] = field(default_factory=list)
    classes: List[COMClass] = field(default_factory=list)
    typelibs: List[TypeLibInfo] = field(default_factory=list)
    hijack_risks: List[COMHijackRisk] = field(default_factory=list)
    dcom_risks: List[DCOMActivationRisk] = field(default_factory=list)
    elevation_monikers: List[ElevationMoniker] = field(default_factory=list)
    unsafe_methods: List[str] = field(default_factory=list)
    remote_capable_classes: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    risk_level: str = "low"
    warnings: List[str] = field(default_factory=list)
    mitre_techniques: Dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# GUID Regex
# ---------------------------------------------------------------------------

GUID_PATTERN = re.compile(
    r"\{?([0-9A-Fa-f]{8})-([0-9A-Fa-f]{4})-([0-9A-Fa-f]{4})-"
    r"([0-9A-Fa-f]{4})-([0-9A-Fa-f]{12})\}?",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# COM Interface Analyzer
# ---------------------------------------------------------------------------


class COMInterfaceAnalyzer:
    """COM/DCOM接口安全审计引擎。"""

    def analyze(
        self,
        strings: Optional[List[str]] = None,
        sections: Optional[List[str]] = None,
        exports: Optional[List[str]] = None,
        imports: Optional[Dict[str, List[str]]] = None,
    ) -> ComInterfaceAnalysisResult:
        """分析PE文件的COM/DCOM接口。

        Args:
            strings: 字符串列表
            sections: 节名列表
            exports: 导出函数名列表
            imports: 导入表 {dll_name: [func_names]}

        Returns:
            分析结果
        """
        result = ComInterfaceAnalysisResult()

        # 1. Parse strings for COM/DCOM references
        if strings:
            self._analyze_strings(strings, result)

        # 2. Detect dangerous CLSIDs
        if strings:
            self._detect_dangerous_clsids(strings, result)

        # 3. Check for COM hijack risks
        if strings:
            self._check_hijack_risks(strings, result)

        # 4. Detect elevation monikers
        if strings:
            self._detect_elevation_monikers(strings, result)

        # 5. Analyze COM methods
        if strings:
            self._analyze_unsafe_methods(strings, result)

        # 6. Check for DCOM activation
        if imports:
            self._check_dcom_activation(imports, result)

        # 7. Parse TypeLib information
        if strings:
            self._parse_typelib_info(strings, result)

        # 8. Calculate risk score
        self._calculate_risk(result)

        return result

    def analyze_from_data(
        self,
        data: bytes,
    ) -> ComInterfaceAnalysisResult:
        """从PE二进制数据分析COM接口。"""
        strings = self._extract_strings(data)
        return self.analyze(strings=strings)

    def get_summary(self, result: ComInterfaceAnalysisResult) -> Dict[str, Any]:
        """获取分析摘要。"""
        return {
            "interfaces_found": len(result.interfaces),
            "classes_found": len(result.classes),
            "typelibs_found": len(result.typelibs),
            "hijack_risks": len(result.hijack_risks),
            "dcom_risks": len(result.dcom_risks),
            "elevation_monikers": len(result.elevation_monikers),
            "unsafe_methods": result.unsafe_methods,
            "remote_capable_classes": result.remote_capable_classes,
            "risk_score": round(result.risk_score, 1),
            "risk_level": result.risk_level,
            "mitre_techniques": dict(result.mitre_techniques),
            "warnings": result.warnings,
        }

    # -----------------------------------------------------------------------
    # Internal: String analysis
    # -----------------------------------------------------------------------

    def _analyze_strings(self, strings: List[str], result: ComInterfaceAnalysisResult) -> None:
        """从字符串中分析COM/DCOM引用。"""
        seen_guids: Set[str] = set()

        for s in strings:
            # Find GUIDs
            for match in GUID_PATTERN.finditer(s):
                guid = match.group(0).upper()
                guid_normalized = self._normalize_guid(guid)

                if guid_normalized in seen_guids:
                    continue
                seen_guids.add(guid_normalized)

                # Determine GUID type from context
                context_lower = s.lower()
                if "interface" in context_lower or "iid" in context_lower:
                    iface = COMInterface(iid=guid_normalized, interface_type=InterfaceType.IID)
                    result.interfaces.append(iface)
                elif "clsid" in context_lower or "class" in context_lower:
                    cls = COMClass(clsid=guid_normalized)
                    result.classes.append(cls)
                else:
                    # Assume CLSID by default
                    cls = COMClass(clsid=guid_normalized)
                    result.classes.append(cls)

    def _detect_dangerous_clsids(
        self, strings: List[str], result: ComInterfaceAnalysisResult
    ) -> None:
        """检测已知危险的CLSIDs。"""
        combined = " ".join(strings)

        for clsid, (name, risk, mitre_id) in DANGEROUS_CLSIDS.items():
            if clsid in combined or clsid.lower() in combined.lower():
                cls = COMClass(clsid=clsid, name=name, risk=risk)
                result.classes.append(cls)
                result.warnings.append(f"Dangerous CLSID detected: {clsid} ({name})")
                result.mitre_techniques[mitre_id] = f"Dangerous CLSID: {name}"

                if risk == InterfaceRisk.CRITICAL:
                    result.dcom_risks.append(
                        DCOMActivationRisk(
                            clsid=clsid, class_name=name, risk=risk, mitre_id=mitre_id
                        )
                    )

    def _check_hijack_risks(self, strings: List[str], result: ComInterfaceAnalysisResult) -> None:
        """检测COM劫持风险（DLL搜索顺序）。"""
        for s in strings:
            s_lower = s.lower()
            for pattern in COM_HIJACK_PATTERNS:
                if re.search(pattern, s, re.IGNORECASE):
                    if ".dll" in s_lower or "server32" in s_lower:
                        hijack = COMHijackRisk(
                            dll_path=s[:200],
                            search_path=s,
                            risk=(
                                InterfaceRisk.HIGH
                                if "inprocserver32" in s_lower
                                else InterfaceRisk.MEDIUM
                            ),
                            description=f"COM hijack pattern: {pattern}",
                        )
                        result.hijack_risks.append(hijack)
                        result.mitre_techniques["T1546.015"] = "COM hijacking"
                        break

    def _detect_elevation_monikers(
        self, strings: List[str], result: ComInterfaceAnalysisResult
    ) -> None:
        """检测COM提升Moniker。"""
        elevation_patterns = {
            "Elevation:Administrator": ElevationMoniker.ELEVATION_ADMIN,
            "CMSTPLUA": ElevationMoniker.CMSTPLUA,
            "RunAs": ElevationMoniker.RUNAS,
            "ShellExecute": ElevationMoniker.SHELLEXECUTE,
        }

        for s in strings:
            for pattern, moniker_type in elevation_patterns.items():
                if pattern in s:
                    result.elevation_monikers.append(moniker_type)
                    result.warnings.append(f"COM elevation moniker detected: {pattern}")
                    result.mitre_techniques["T1548.002"] = "COM elevation moniker"

    def _analyze_unsafe_methods(
        self, strings: List[str], result: ComInterfaceAnalysisResult
    ) -> None:
        """分析不安全的COM方法。"""
        combined = " ".join(strings)

        for method, risk in UNSAFE_COM_METHODS.items():
            # Simple string matching
            if method in combined:
                result.unsafe_methods.append(method)
                if risk == InterfaceRisk.CRITICAL:
                    result.mitre_techniques["T1559.001"] = "COM object instantiation"

    def _check_dcom_activation(
        self, imports: Dict[str, List[str]], result: ComInterfaceAnalysisResult
    ) -> None:
        """检查DCOM远程激活能力。"""
        dcom_apis = {
            "CoCreateInstanceEx",
            "CoGetObject",
            "CoInitializeSecurity",
            "CoSetProxyBlanket",
            "IRemoteDispatch",
            "IServiceProvider",
        }

        for dll_name, funcs in imports.items():
            for func_name in funcs:
                if func_name in dcom_apis:
                    # Mark all classes as remote-capable
                    for cls in result.classes:
                        if cls not in result.remote_capable_classes:
                            result.remote_capable_classes.append(cls.clsid)

                    result.mitre_techniques["T1021.003"] = "Remote COM instantiation (DCOM)"

    def _parse_typelib_info(self, strings: List[str], result: ComInterfaceAnalysisResult) -> None:
        """解析TypeLib信息。"""
        # Simple pattern matching for TypeLib references
        for s in strings:
            if "TypeLib" in s or "TYPELIB" in s:
                tlib = TypeLibInfo(name=s[:100])
                result.typelibs.append(tlib)

    # -----------------------------------------------------------------------
    # Internal: Risk calculation
    # -----------------------------------------------------------------------

    def _calculate_risk(self, result: ComInterfaceAnalysisResult) -> None:
        """计算总体风险分数。"""
        score = 0.0

        # Class risks
        for cls in result.classes:
            if cls.risk == InterfaceRisk.CRITICAL:
                score += 3.0
            elif cls.risk == InterfaceRisk.HIGH:
                score += 2.0
            elif cls.risk == InterfaceRisk.MEDIUM:
                score += 1.0

        # DCOM risks
        score += len(result.dcom_risks) * 2.0

        # Elevation monikers
        score += len(result.elevation_monikers) * 2.5

        # Hijack risks
        score += len(result.hijack_risks) * 1.5

        # Unsafe methods
        score += len(result.unsafe_methods) * 1.0

        # Remote-capable classes
        score += len(result.remote_capable_classes) * 1.5

        result.risk_score = min(score, 10.0)

        if result.risk_score >= 7.0:
            result.risk_level = "critical"
        elif result.risk_score >= 5.0:
            result.risk_level = "high"
        elif result.risk_score >= 3.0:
            result.risk_level = "medium"
        elif result.risk_score >= 1.0:
            result.risk_level = "low"
        else:
            result.risk_level = "info"

    # -----------------------------------------------------------------------
    # Internal: Utilities
    # -----------------------------------------------------------------------

    def _normalize_guid(self, guid: str) -> str:
        """标准化GUID格式。"""
        guid = guid.upper().strip()
        if not guid.startswith("{"):
            guid = "{" + guid
        if not guid.endswith("}"):
            guid = guid + "}"
        return guid

    def _extract_strings(self, data: bytes, min_length: int = 6) -> List[str]:
        """从二进制数据提取字符串。"""
        strings = []

        # ASCII strings
        current = []
        for byte in data:
            if 0x20 <= byte < 0x7F:
                current.append(chr(byte))
            else:
                if len(current) >= min_length:
                    strings.append("".join(current))
                current = []
        if len(current) >= min_length:
            strings.append("".join(current))

        # UTF-16LE strings
        i = 0
        current_chars = []
        while i + 1 < len(data):
            lo, hi = data[i], data[i + 1]
            if hi == 0 and 0x20 <= lo < 0x7F:
                current_chars.append(chr(lo))
            else:
                if len(current_chars) >= min_length:
                    strings.append("".join(current_chars))
                current_chars = []
            i += 2
        if len(current_chars) >= min_length:
            strings.append("".join(current_chars))

        return strings
