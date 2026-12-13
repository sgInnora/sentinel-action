#!/usr/bin/env python3
"""
PE COM Object Analyzer (S10: C14 COM对象分析)

纯Python实现的COM/DCOM组件安全审计引擎。
分析PE文件中的COM相关特征:
- COM注册信息 (DllRegisterServer/DllGetClassObject 导出)
- CLSID/IID/TypeLib GUID检测
- COM接口使用模式
- .NET ComVisible特征
- COM劫持风险评估
- DCOM远程调用风险
- MITRE ATT&CK映射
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


class COMRisk(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class COMCategory(Enum):
    REGISTRATION = "registration"
    INTERFACE = "interface"
    HIJACK = "hijack"
    DCOM = "dcom"
    DOTNET = "dotnet"
    PERSISTENCE = "persistence"
    ELEVATION = "elevation"


# ---------------------------------------------------------------------------
# COM-related export functions
# ---------------------------------------------------------------------------

COM_EXPORT_FUNCTIONS = {
    "DllRegisterServer": (COMRisk.MEDIUM, "Self-registration capability"),
    "DllUnregisterServer": (COMRisk.LOW, "Self-unregistration capability"),
    "DllGetClassObject": (COMRisk.MEDIUM, "COM class factory export"),
    "DllCanUnloadNow": (COMRisk.INFO, "COM lifecycle management"),
    "DllInstall": (COMRisk.MEDIUM, "Installation export"),
}

# ---------------------------------------------------------------------------
# COM-related imports (Windows API)
# ---------------------------------------------------------------------------

COM_IMPORT_APIS = {
    # COM creation
    "CoCreateInstance": (
        COMRisk.MEDIUM,
        COMCategory.INTERFACE,
        "T1559.001",
        "COM object instantiation",
    ),
    "CoCreateInstanceEx": (
        COMRisk.HIGH,
        COMCategory.DCOM,
        "T1021.003",
        "Remote COM instantiation (DCOM)",
    ),
    "CoGetClassObject": (
        COMRisk.MEDIUM,
        COMCategory.INTERFACE,
        "T1559.001",
        "Class factory retrieval",
    ),
    "CoRegisterClassObject": (
        COMRisk.MEDIUM,
        COMCategory.REGISTRATION,
        "T1559.001",
        "Runtime class registration",
    ),
    "CoRevokeClassObject": (COMRisk.LOW, COMCategory.REGISTRATION, "", "Class unregistration"),
    # COM initialization
    "CoInitialize": (COMRisk.INFO, COMCategory.INTERFACE, "", "COM initialization (STA)"),
    "CoInitializeEx": (COMRisk.INFO, COMCategory.INTERFACE, "", "COM initialization (STA/MTA)"),
    "CoInitializeSecurity": (
        COMRisk.MEDIUM,
        COMCategory.DCOM,
        "T1021.003",
        "DCOM security configuration",
    ),
    "CoUninitialize": (COMRisk.INFO, COMCategory.INTERFACE, "", "COM cleanup"),
    # OLE Automation
    "OleInitialize": (COMRisk.INFO, COMCategory.INTERFACE, "", "OLE initialization"),
    "OleRun": (COMRisk.MEDIUM, COMCategory.INTERFACE, "T1559.002", "OLE activation"),
    # Moniker/ROT
    "CreateFileMoniker": (
        COMRisk.MEDIUM,
        COMCategory.INTERFACE,
        "T1559.001",
        "File moniker creation",
    ),
    "MkParseDisplayName": (COMRisk.MEDIUM, COMCategory.INTERFACE, "T1559.001", "Moniker parsing"),
    "GetRunningObjectTable": (COMRisk.MEDIUM, COMCategory.INTERFACE, "T1559.001", "ROT access"),
    "CoGetObject": (
        COMRisk.HIGH,
        COMCategory.DCOM,
        "T1021.003",
        "Object retrieval by moniker (DCOM)",
    ),
    # Registry COM
    "RegCreateKeyExW": (COMRisk.MEDIUM, COMCategory.REGISTRATION, "T1112", "Registry key creation"),
    "RegSetValueExW": (COMRisk.MEDIUM, COMCategory.REGISTRATION, "T1112", "Registry value write"),
    "RegOpenKeyExW": (COMRisk.LOW, COMCategory.REGISTRATION, "", "Registry key access"),
    # TypeLib
    "LoadTypeLib": (COMRisk.LOW, COMCategory.INTERFACE, "", "Type library loading"),
    "RegisterTypeLib": (
        COMRisk.MEDIUM,
        COMCategory.REGISTRATION,
        "T1559.001",
        "Type library registration",
    ),
    # COM elevation
    "CoGetObject": (COMRisk.HIGH, COMCategory.ELEVATION, "T1548.002", "COM elevation moniker"),
}

# ---------------------------------------------------------------------------
# COM hijacking registry paths
# ---------------------------------------------------------------------------

COM_HIJACK_PATHS = [
    r"CLSID\{",
    r"InprocServer32",
    r"LocalServer32",
    r"InprocHandler32",
    r"TreatAs",
    r"ProgID",
    r"AppID",
    r"TypeLib",
    r"Interface\{",
]

# ---------------------------------------------------------------------------
# Known dangerous CLSIDs
# ---------------------------------------------------------------------------

DANGEROUS_CLSIDS = {
    "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}": ("MMC20.Application", COMRisk.HIGH, "T1218.014"),
    "{9BA05972-F6A8-11CF-A442-00A0C90A8F39}": ("ShellWindows", COMRisk.HIGH, "T1559.001"),
    "{C08AFD90-F2A1-11D1-8455-00A0C91F3880}": ("ShellBrowserWindow", COMRisk.HIGH, "T1559.001"),
    "{49B2791A-B1AE-4C90-9B8E-E860BA07F889}": ("CMSTPLUA", COMRisk.CRITICAL, "T1548.002"),
    "{D2E7025F-B7E1-4C5E-B1F8-4E0F0B7A1B1E}": (
        "Elevation:Administrator!new:",
        COMRisk.CRITICAL,
        "T1548.002",
    ),
    "{0A29FF9E-7F9C-4437-8B11-F424491E3931}": ("ConnectionCommonUi", COMRisk.HIGH, "T1548.002"),
}

# ---------------------------------------------------------------------------
# .NET COM patterns
# ---------------------------------------------------------------------------

DOTNET_COM_STRINGS = [
    "ComVisible",
    "Guid",
    "ClassInterface",
    "ProgId",
    "ComRegisterFunction",
    "ComUnregisterFunction",
    "ComImport",
    "MarshalAs",
    "DispId",
    "InterfaceType",
    "ComSourceInterfaces",
]


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class COMExport:
    """COM导出函数。"""

    name: str
    risk: COMRisk
    description: str


@dataclass
class COMImport:
    """COM相关API导入。"""

    name: str
    dll: str
    risk: COMRisk
    category: COMCategory
    mitre_id: str
    description: str


@dataclass
class GUIDReference:
    """GUID引用 (CLSID/IID/TypeLib)。"""

    guid: str
    context: str = ""
    known_name: str = ""
    risk: COMRisk = COMRisk.INFO


@dataclass
class COMHijackRisk:
    """COM劫持风险。"""

    registry_path: str
    risk: COMRisk
    description: str
    mitre_id: str = "T1546.015"


@dataclass
class COMAnalysisResult:
    """COM分析结果。"""

    is_com_server: bool = False
    is_com_client: bool = False
    has_dcom_capability: bool = False
    has_dotnet_com: bool = False
    exports: List[COMExport] = field(default_factory=list)
    imports: List[COMImport] = field(default_factory=list)
    guids: List[GUIDReference] = field(default_factory=list)
    hijack_risks: List[COMHijackRisk] = field(default_factory=list)
    dotnet_com_indicators: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    risk_level: str = "low"
    warnings: List[str] = field(default_factory=list)
    mitre_techniques: Dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# GUID regex
# ---------------------------------------------------------------------------

GUID_PATTERN = re.compile(
    r"\{?([0-9A-Fa-f]{8})-([0-9A-Fa-f]{4})-([0-9A-Fa-f]{4})-"
    r"([0-9A-Fa-f]{4})-([0-9A-Fa-f]{12})\}?"
)

# Binary GUID (16 bytes LE format) signature detection not practical without context,
# so we focus on string-form GUIDs.


# ---------------------------------------------------------------------------
# COM Analyzer
# ---------------------------------------------------------------------------


class PECOMAnalyzer:
    """PE COM/DCOM组件安全审计引擎。"""

    def analyze(
        self,
        exports: Optional[List[str]] = None,
        imports: Optional[Dict[str, List[str]]] = None,
        strings: Optional[List[str]] = None,
        sections: Optional[List[str]] = None,
    ) -> COMAnalysisResult:
        """分析PE文件的COM特征。

        Args:
            exports: 导出函数名列表
            imports: 导入表 {dll_name: [func_names]}
            strings: 字符串列表
            sections: 节名列表
        """
        result = COMAnalysisResult()

        # 1. Analyze exports
        if exports:
            self._analyze_exports(exports, result)

        # 2. Analyze imports
        if imports:
            self._analyze_imports(imports, result)

        # 3. Analyze strings for GUIDs and COM patterns
        if strings:
            self._analyze_strings(strings, result)

        # 4. Check .NET COM indicators
        if strings:
            self._check_dotnet_com(strings, result)

        # 5. Check COM hijack risks
        if strings:
            self._check_hijack_risks(strings, result)

        # 6. Calculate risk score
        self._calculate_risk(result)

        return result

    def analyze_from_data(
        self,
        data: bytes,
        exports: Optional[List[str]] = None,
        imports: Optional[Dict[str, List[str]]] = None,
    ) -> COMAnalysisResult:
        """从PE二进制数据分析COM特征。"""
        # Extract strings from binary data
        strings = self._extract_strings(data)
        return self.analyze(exports=exports, imports=imports, strings=strings)

    def get_summary(self, result: COMAnalysisResult) -> Dict[str, Any]:
        """获取分析摘要。"""
        return {
            "is_com_server": result.is_com_server,
            "is_com_client": result.is_com_client,
            "has_dcom_capability": result.has_dcom_capability,
            "has_dotnet_com": result.has_dotnet_com,
            "com_exports": len(result.exports),
            "com_imports": len(result.imports),
            "guids_found": len(result.guids),
            "hijack_risks": len(result.hijack_risks),
            "risk_score": round(result.risk_score, 1),
            "risk_level": result.risk_level,
            "mitre_techniques": dict(result.mitre_techniques),
            "warnings": result.warnings,
        }

    # -----------------------------------------------------------------------
    # Internal: Export analysis
    # -----------------------------------------------------------------------

    def _analyze_exports(self, exports: List[str], result: COMAnalysisResult) -> None:
        """Analyze exported functions for COM server indicators."""
        for func_name in exports:
            if func_name in COM_EXPORT_FUNCTIONS:
                risk, desc = COM_EXPORT_FUNCTIONS[func_name]
                result.exports.append(COMExport(name=func_name, risk=risk, description=desc))

        # DllGetClassObject + DllRegisterServer = COM server
        export_names = {e.name for e in result.exports}
        if "DllGetClassObject" in export_names:
            result.is_com_server = True
        if "DllRegisterServer" in export_names:
            result.is_com_server = True

    # -----------------------------------------------------------------------
    # Internal: Import analysis
    # -----------------------------------------------------------------------

    def _analyze_imports(self, imports: Dict[str, List[str]], result: COMAnalysisResult) -> None:
        """Analyze imported APIs for COM usage patterns."""
        for dll_name, funcs in imports.items():
            for func_name in funcs:
                # Strip 'A'/'W' suffix for matching
                base_name = func_name
                if len(func_name) > 1 and func_name[-1] in ("A", "W"):
                    base_name = func_name[:-1]

                match = COM_IMPORT_APIS.get(func_name) or COM_IMPORT_APIS.get(base_name)
                if match:
                    risk, category, mitre_id, desc = match
                    result.imports.append(
                        COMImport(
                            name=func_name,
                            dll=dll_name,
                            risk=risk,
                            category=category,
                            mitre_id=mitre_id,
                            description=desc,
                        )
                    )
                    if mitre_id:
                        result.mitre_techniques[mitre_id] = desc

                    if category == COMCategory.DCOM:
                        result.has_dcom_capability = True
                    if category in (COMCategory.INTERFACE, COMCategory.DCOM):
                        result.is_com_client = True

    # -----------------------------------------------------------------------
    # Internal: String analysis
    # -----------------------------------------------------------------------

    def _analyze_strings(self, strings: List[str], result: COMAnalysisResult) -> None:
        """Analyze strings for GUID references and COM patterns."""
        seen_guids: Set[str] = set()

        for s in strings:
            # Find GUIDs
            for match in GUID_PATTERN.finditer(s):
                guid = match.group(0).upper()
                if guid.startswith("{"):
                    guid_normalized = guid
                else:
                    guid_normalized = "{" + guid + "}"

                if guid_normalized in seen_guids:
                    continue
                seen_guids.add(guid_normalized)

                # Check against known dangerous CLSIDs
                known = DANGEROUS_CLSIDS.get(guid_normalized)
                if known:
                    name, risk, mitre_id = known
                    result.guids.append(
                        GUIDReference(
                            guid=guid_normalized,
                            context=s[:100],
                            known_name=name,
                            risk=risk,
                        )
                    )
                    result.mitre_techniques[mitre_id] = f"Known dangerous CLSID: {name}"
                    result.warnings.append(f"Dangerous CLSID {guid_normalized} ({name})")
                else:
                    result.guids.append(
                        GUIDReference(
                            guid=guid_normalized,
                            context=s[:100],
                        )
                    )

    # -----------------------------------------------------------------------
    # Internal: .NET COM detection
    # -----------------------------------------------------------------------

    def _check_dotnet_com(self, strings: List[str], result: COMAnalysisResult) -> None:
        """Detect .NET COM interop indicators."""
        combined = " ".join(strings)
        for indicator in DOTNET_COM_STRINGS:
            if indicator in combined:
                result.dotnet_com_indicators.append(indicator)

        if len(result.dotnet_com_indicators) >= 2:
            result.has_dotnet_com = True

    # -----------------------------------------------------------------------
    # Internal: COM hijack risk detection
    # -----------------------------------------------------------------------

    def _check_hijack_risks(self, strings: List[str], result: COMAnalysisResult) -> None:
        """Detect COM hijacking risk indicators."""
        for s in strings:
            for path_pattern in COM_HIJACK_PATHS:
                if path_pattern in s:
                    risk = (
                        COMRisk.HIGH
                        if "InprocServer32" in s or "LocalServer32" in s
                        else COMRisk.MEDIUM
                    )
                    result.hijack_risks.append(
                        COMHijackRisk(
                            registry_path=s[:200],
                            risk=risk,
                            description=f"COM registry reference: {path_pattern}",
                        )
                    )
                    if "T1546.015" not in result.mitre_techniques:
                        result.mitre_techniques["T1546.015"] = (
                            "COM hijacking via registry manipulation"
                        )
                    break  # one match per string

    # -----------------------------------------------------------------------
    # Internal: Risk calculation
    # -----------------------------------------------------------------------

    def _calculate_risk(self, result: COMAnalysisResult) -> None:
        """Calculate overall COM risk score."""
        score = 0.0

        # Export risk
        for export in result.exports:
            if export.risk == COMRisk.MEDIUM:
                score += 0.5
            elif export.risk == COMRisk.HIGH:
                score += 1.0

        # Import risk
        for imp in result.imports:
            if imp.risk == COMRisk.CRITICAL:
                score += 2.0
            elif imp.risk == COMRisk.HIGH:
                score += 1.5
            elif imp.risk == COMRisk.MEDIUM:
                score += 0.5

        # Dangerous GUIDs
        for guid in result.guids:
            if guid.risk == COMRisk.CRITICAL:
                score += 3.0
            elif guid.risk == COMRisk.HIGH:
                score += 2.0

        # DCOM capability
        if result.has_dcom_capability:
            score += 1.5

        # Hijack risks
        for hijack in result.hijack_risks:
            if hijack.risk == COMRisk.HIGH:
                score += 1.0
            else:
                score += 0.5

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
    # Internal: String extraction
    # -----------------------------------------------------------------------

    def _extract_strings(self, data: bytes, min_length: int = 6) -> List[str]:
        """Extract printable ASCII and UTF-16LE strings from binary data."""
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

        # UTF-16LE strings (simplified: look for printable pairs)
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
