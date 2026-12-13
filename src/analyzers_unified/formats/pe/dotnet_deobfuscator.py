#!/usr/bin/env python3
"""
.NET Deobfuscation Analysis Engine (S11: C18 .NET自动反混淆)

.NET 程序集混淆检测与分析引擎。
静态分析混淆特征，识别已知混淆器，评估混淆强度。

支持检测:
- ConfuserEx (Control flow, Constants, Anti-debug, Resources)
- Dotfuscator (Name obfuscation, String encryption, Control flow)
- SmartAssembly (String encoding, Tamper protection, Memory protection)
- Crypto Obfuscator (Resource encryption, Anti-decompile)
- Babel Obfuscator (Code merge, Method encryption)
- Eazfuscator.NET (String encryption, Code virtualization)
- .NET Reactor (Native code generation, Anti-debug)
- Agile.NET / CliSecure
- 自定义混淆模式
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class ObfuscatorType(Enum):
    CONFUSEREX = "ConfuserEx"
    DOTFUSCATOR = "Dotfuscator"
    SMART_ASSEMBLY = "SmartAssembly"
    CRYPTO_OBFUSCATOR = "CryptoObfuscator"
    BABEL = "Babel"
    EAZFUSCATOR = "Eazfuscator.NET"
    DOTNET_REACTOR = ".NET Reactor"
    AGILE_NET = "Agile.NET"
    UNKNOWN = "Unknown"


class ObfuscationTechnique(Enum):
    NAME_OBFUSCATION = "name_obfuscation"
    STRING_ENCRYPTION = "string_encryption"
    CONTROL_FLOW = "control_flow"
    ANTI_DEBUG = "anti_debug"
    ANTI_TAMPER = "anti_tamper"
    ANTI_DECOMPILE = "anti_decompile"
    RESOURCE_ENCRYPTION = "resource_encryption"
    CODE_VIRTUALIZATION = "code_virtualization"
    METHOD_ENCRYPTION = "method_encryption"
    CONSTANT_ENCRYPTION = "constant_encryption"
    REF_PROXY = "reference_proxy"
    NATIVE_CODE = "native_code"


class ObfuscationStrength(Enum):
    NONE = "none"
    LIGHT = "light"
    MODERATE = "moderate"
    HEAVY = "heavy"
    EXTREME = "extreme"


# ---------------------------------------------------------------------------
# Obfuscator signatures
# ---------------------------------------------------------------------------

OBFUSCATOR_SIGNATURES: Dict[ObfuscatorType, Dict[str, Any]] = {
    ObfuscatorType.CONFUSEREX: {
        "strings": ["ConfuserEx", "Confuser.Core", "ConfusedByAttribute"],
        "attributes": ["ConfusedByAttribute", "Confuser"],
        "namespace_patterns": [r"^[a-zA-Z0-9]{1,2}$"],
        "type_patterns": ["<Module>", r"^\u200b"],  # Zero-width space
    },
    ObfuscatorType.DOTFUSCATOR: {
        "strings": ["Dotfuscator", "DotfuscatorAttribute", "PreEmptive"],
        "attributes": ["DotfuscatedAttribute", "DotfuscatorAttribute"],
    },
    ObfuscatorType.SMART_ASSEMBLY: {
        "strings": ["SmartAssembly", "Powered by SmartAssembly", "{SmartAssembly}"],
        "attributes": ["PoweredByAttribute"],
        "type_names": ["SmartAssembly.Attributes"],
    },
    ObfuscatorType.CRYPTO_OBFUSCATOR: {
        "strings": ["CryptoObfuscator", "Crypto Obfuscator"],
        "attributes": ["CryptoObfuscator.ProtectedAttribute"],
    },
    ObfuscatorType.BABEL: {
        "strings": ["Babel Obfuscator", "babelfor.net"],
        "attributes": ["BabelAttribute", "Babel.ObfuscatedAttribute"],
    },
    ObfuscatorType.EAZFUSCATOR: {
        "strings": ["Eazfuscator.NET", "eazfuscator"],
        "type_names": ["\u0001", "\u0002", "\u0003"],  # Common Eaz naming
    },
    ObfuscatorType.DOTNET_REACTOR: {
        "strings": [".NET Reactor", "ReactorAttribute", "Eziriz"],
        "attributes": ["ReactorAttribute"],
        "section_names": [".reactor"],
    },
    ObfuscatorType.AGILE_NET: {
        "strings": ["Agile.NET", "CliSecure", "SecureTeam"],
        "attributes": ["ObfuscatedByAgileAttribute"],
    },
}

# ---------------------------------------------------------------------------
# Name obfuscation patterns
# ---------------------------------------------------------------------------

NAME_OBFUSCATION_PATTERNS = [
    (r"^[a-f0-9]{32}$", "MD5-like name"),
    (r"^[\u0001-\u001f]+$", "Control character name"),
    (r"^\u200b+$", "Zero-width space name"),
    (r"^[A-Za-z]$", "Single character name"),
    (r"^[a-z]{1,2}[0-9]+$", "Short prefix + number"),
    (r"^\w{40,}$", "Extremely long identifier"),
    (r"^[^\x00-\x7F]+$", "Non-ASCII name"),
    (r"^_+[0-9]+$", "Underscore + number"),
]

# ---------------------------------------------------------------------------
# Anti-debug IL patterns
# ---------------------------------------------------------------------------

ANTI_DEBUG_PATTERNS = [
    ("System.Diagnostics.Debugger::get_IsAttached", "Debugger.IsAttached check"),
    ("System.Diagnostics.Debugger::IsLogging", "Debugger.IsLogging check"),
    ("System.Diagnostics.Process::GetCurrentProcess", "Process enumeration"),
    ("IsDebuggerPresent", "Native IsDebuggerPresent P/Invoke"),
    ("CheckRemoteDebuggerPresent", "Remote debugger check"),
    ("NtQueryInformationProcess", "Native debug query"),
    ("OutputDebugString", "Debug output timing"),
]

# ---------------------------------------------------------------------------
# String encryption patterns
# ---------------------------------------------------------------------------

STRING_ENCRYPTION_PATTERNS = [
    (r"ldtoken.*\[mscorlib\]System\.Byte", "Byte array token loading"),
    (r"call.*string.*::.*\(int32\)", "String decryption call pattern"),
    (r"call.*\[mscorlib\]System\.Convert::FromBase64String", "Base64 decoding"),
    (r"Encoding::GetString\(.*byte\[\]\)", "Byte-to-string conversion"),
    (r"ldfld.*byte\[\].*static", "Static encrypted byte array"),
]

# ---------------------------------------------------------------------------
# Control flow obfuscation patterns
# ---------------------------------------------------------------------------

CONTROL_FLOW_PATTERNS = [
    (r"switch\s*\(", "Switch-based control flow flattening"),
    (r"br\.s\s+IL_[0-9a-fA-F]+.*\n.*br\.s\s+IL_[0-9a-fA-F]+", "Sequential branch chains"),
    (r"brtrue.*\n.*brfalse", "Branch pair confusion"),
]


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class ObfuscatorDetection:
    """检测到的混淆器。"""

    obfuscator: ObfuscatorType
    confidence: float  # 0.0-1.0
    evidence: List[str] = field(default_factory=list)
    version_hint: str = ""


@dataclass
class TechniqueDetection:
    """检测到的混淆技术。"""

    technique: ObfuscationTechnique
    count: int = 0
    examples: List[str] = field(default_factory=list)
    severity: str = "medium"


@dataclass
class DotNetDeobfuscationResult:
    """反混淆分析结果。"""

    is_obfuscated: bool = False
    strength: ObfuscationStrength = ObfuscationStrength.NONE
    detected_obfuscators: List[ObfuscatorDetection] = field(default_factory=list)
    techniques: List[TechniqueDetection] = field(default_factory=list)
    obfuscated_names_count: int = 0
    total_names_analyzed: int = 0
    obfuscation_ratio: float = 0.0
    anti_analysis_score: float = 0.0
    deobfuscation_difficulty: str = "trivial"
    recommended_tools: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    risk_score: float = 0.0


# ---------------------------------------------------------------------------
# .NET Deobfuscation Analyzer
# ---------------------------------------------------------------------------


class DotNetDeobfuscationAnalyzer:
    """
    .NET程序集混淆检测与分析引擎。

    分析源: IL反编译输出(dnSpy/ILSpy/monodis), 程序集元数据, 字符串列表
    """

    def analyze(
        self,
        il_code: Optional[str] = None,
        type_names: Optional[List[str]] = None,
        method_names: Optional[List[str]] = None,
        strings: Optional[List[str]] = None,
        attributes: Optional[List[str]] = None,
        section_names: Optional[List[str]] = None,
        namespace_names: Optional[List[str]] = None,
    ) -> DotNetDeobfuscationResult:
        """分析.NET程序集的混淆特征。"""
        result = DotNetDeobfuscationResult()

        all_names = []
        if type_names:
            all_names.extend(type_names)
        if method_names:
            all_names.extend(method_names)
        if namespace_names:
            all_names.extend(namespace_names)

        # 1. Detect known obfuscators
        self._detect_obfuscators(
            strings, attributes, type_names, section_names, namespace_names, result
        )

        # 2. Detect name obfuscation
        self._detect_name_obfuscation(all_names, result)

        # 3. Detect string encryption
        if il_code:
            self._detect_string_encryption(il_code, result)

        # 4. Detect control flow obfuscation
        if il_code:
            self._detect_control_flow(il_code, result)

        # 5. Detect anti-debug/anti-analysis
        if il_code:
            self._detect_anti_debug(il_code, result)
        if strings:
            self._detect_anti_debug_strings(strings, result)

        # 6. Detect resource encryption
        if strings:
            self._detect_resource_encryption(strings, result)

        # 7. Calculate overall assessment
        self._assess_obfuscation(result)

        return result

    def get_summary(self, result: DotNetDeobfuscationResult) -> Dict[str, Any]:
        """获取分析摘要。"""
        return {
            "is_obfuscated": result.is_obfuscated,
            "strength": result.strength.value,
            "detected_obfuscators": [
                {"name": d.obfuscator.value, "confidence": round(d.confidence, 2)}
                for d in result.detected_obfuscators
            ],
            "techniques": [t.technique.value for t in result.techniques],
            "obfuscation_ratio": round(result.obfuscation_ratio, 3),
            "anti_analysis_score": round(result.anti_analysis_score, 1),
            "deobfuscation_difficulty": result.deobfuscation_difficulty,
            "recommended_tools": result.recommended_tools,
            "risk_score": round(result.risk_score, 1),
            "warnings": result.warnings,
        }

    # -----------------------------------------------------------------------
    # Internal: Obfuscator detection
    # -----------------------------------------------------------------------

    def _detect_obfuscators(
        self,
        strings: Optional[List[str]],
        attributes: Optional[List[str]],
        type_names: Optional[List[str]],
        section_names: Optional[List[str]],
        namespace_names: Optional[List[str]],
        result: DotNetDeobfuscationResult,
    ) -> None:
        """Detect known obfuscators by signatures."""
        all_strings = " ".join(strings or [])
        all_attrs = " ".join(attributes or [])
        all_types = " ".join(type_names or [])
        all_sections = " ".join(section_names or [])
        all_ns = " ".join(namespace_names or [])

        for obf_type, sigs in OBFUSCATOR_SIGNATURES.items():
            evidence = []
            score = 0.0

            # Check string signatures
            for sig_str in sigs.get("strings", []):
                if sig_str in all_strings:
                    evidence.append(f"String: '{sig_str}'")
                    score += 0.4

            # Check attribute signatures
            for attr in sigs.get("attributes", []):
                if attr in all_attrs:
                    evidence.append(f"Attribute: [{attr}]")
                    score += 0.5

            # Check type names
            for tn in sigs.get("type_names", []):
                if tn in all_types:
                    evidence.append(f"Type: {tn}")
                    score += 0.3

            # Check section names
            for sn in sigs.get("section_names", []):
                if sn in all_sections:
                    evidence.append(f"Section: {sn}")
                    score += 0.4

            # Check namespace patterns
            for pat in sigs.get("namespace_patterns", []):
                if namespace_names:
                    for ns in namespace_names:
                        if re.match(pat, ns):
                            evidence.append(f"Namespace pattern: {ns}")
                            score += 0.2
                            break

            if score >= 0.3:
                confidence = min(score, 1.0)
                result.detected_obfuscators.append(
                    ObfuscatorDetection(
                        obfuscator=obf_type,
                        confidence=confidence,
                        evidence=evidence,
                    )
                )

    # -----------------------------------------------------------------------
    # Internal: Name obfuscation
    # -----------------------------------------------------------------------

    def _detect_name_obfuscation(
        self,
        names: List[str],
        result: DotNetDeobfuscationResult,
    ) -> None:
        """Detect name obfuscation patterns."""
        if not names:
            return

        obfuscated_count = 0
        examples = []

        for name in names:
            if not name:
                continue
            for pattern, desc in NAME_OBFUSCATION_PATTERNS:
                if re.match(pattern, name):
                    obfuscated_count += 1
                    if len(examples) < 5:
                        examples.append(f"{name} ({desc})")
                    break

        result.total_names_analyzed = len(names)
        result.obfuscated_names_count = obfuscated_count

        if names:
            result.obfuscation_ratio = obfuscated_count / len(names)

        if obfuscated_count > 0:
            result.techniques.append(
                TechniqueDetection(
                    technique=ObfuscationTechnique.NAME_OBFUSCATION,
                    count=obfuscated_count,
                    examples=examples,
                    severity="medium" if result.obfuscation_ratio < 0.5 else "high",
                )
            )

    # -----------------------------------------------------------------------
    # Internal: String encryption
    # -----------------------------------------------------------------------

    def _detect_string_encryption(self, il_code: str, result: DotNetDeobfuscationResult) -> None:
        """Detect string encryption patterns in IL code."""
        matches = []
        for pattern, desc in STRING_ENCRYPTION_PATTERNS:
            found = re.findall(pattern, il_code)
            if found:
                matches.append(desc)

        if matches:
            result.techniques.append(
                TechniqueDetection(
                    technique=ObfuscationTechnique.STRING_ENCRYPTION,
                    count=len(matches),
                    examples=matches[:5],
                    severity="high",
                )
            )

    # -----------------------------------------------------------------------
    # Internal: Control flow
    # -----------------------------------------------------------------------

    def _detect_control_flow(self, il_code: str, result: DotNetDeobfuscationResult) -> None:
        """Detect control flow obfuscation."""
        matches = []
        for pattern, desc in CONTROL_FLOW_PATTERNS:
            found = re.findall(pattern, il_code)
            if found:
                matches.append(f"{desc} ({len(found)}x)")

        # Heuristic: high branch density
        branch_count = len(re.findall(r"\b(br|brtrue|brfalse|switch)\b", il_code))
        lines = il_code.count("\n") + 1
        if lines > 10:
            branch_ratio = branch_count / lines
            if branch_ratio > 0.3:
                matches.append(f"High branch density: {branch_ratio:.1%}")

        if matches:
            result.techniques.append(
                TechniqueDetection(
                    technique=ObfuscationTechnique.CONTROL_FLOW,
                    count=len(matches),
                    examples=matches[:5],
                    severity="high",
                )
            )

    # -----------------------------------------------------------------------
    # Internal: Anti-debug
    # -----------------------------------------------------------------------

    def _detect_anti_debug(self, il_code: str, result: DotNetDeobfuscationResult) -> None:
        """Detect anti-debug patterns in IL."""
        matches = []
        for pattern, desc in ANTI_DEBUG_PATTERNS:
            if pattern in il_code:
                matches.append(desc)

        if matches:
            result.techniques.append(
                TechniqueDetection(
                    technique=ObfuscationTechnique.ANTI_DEBUG,
                    count=len(matches),
                    examples=matches,
                    severity="high",
                )
            )

    def _detect_anti_debug_strings(
        self, strings: List[str], result: DotNetDeobfuscationResult
    ) -> None:
        """Detect anti-debug indicators in strings."""
        suspicious = [
            "dnSpy",
            "ILSpy",
            "de4dot",
            "Reflector",
            "Wireshark",
            "Fiddler",
            "ProcessMonitor",
            "ollydbg",
            "x64dbg",
            "windbg",
        ]
        found = []
        combined = " ".join(strings).lower()
        for tool in suspicious:
            if tool.lower() in combined:
                found.append(f"Anti-analysis tool reference: {tool}")

        if found:
            # Check if anti_debug technique already exists
            existing = [
                t for t in result.techniques if t.technique == ObfuscationTechnique.ANTI_DEBUG
            ]
            if existing:
                existing[0].examples.extend(found)
                existing[0].count += len(found)
            else:
                result.techniques.append(
                    TechniqueDetection(
                        technique=ObfuscationTechnique.ANTI_DEBUG,
                        count=len(found),
                        examples=found,
                        severity="medium",
                    )
                )

    # -----------------------------------------------------------------------
    # Internal: Resource encryption
    # -----------------------------------------------------------------------

    def _detect_resource_encryption(
        self, strings: List[str], result: DotNetDeobfuscationResult
    ) -> None:
        """Detect resource encryption indicators."""
        indicators = [
            "CryptoStream",
            "RijndaelManaged",
            "AesManaged",
            "DESCryptoServiceProvider",
            "GetManifestResourceStream",
            "ResourceManager",
            "Assembly.GetExecutingAssembly",
        ]
        found = []
        combined = " ".join(strings)
        for ind in indicators:
            if ind in combined:
                found.append(ind)

        if len(found) >= 2:
            result.techniques.append(
                TechniqueDetection(
                    technique=ObfuscationTechnique.RESOURCE_ENCRYPTION,
                    count=len(found),
                    examples=found,
                    severity="medium",
                )
            )

    # -----------------------------------------------------------------------
    # Internal: Overall assessment
    # -----------------------------------------------------------------------

    def _assess_obfuscation(self, result: DotNetDeobfuscationResult) -> None:
        """Calculate overall obfuscation assessment."""
        technique_count = len(result.techniques)
        has_obfuscator = len(result.detected_obfuscators) > 0

        # Is obfuscated?
        result.is_obfuscated = (
            technique_count > 0 or has_obfuscator or result.obfuscation_ratio > 0.3
        )

        # Strength
        score = 0
        score += technique_count * 1.5
        score += result.obfuscation_ratio * 5
        if has_obfuscator:
            max_confidence = max(d.confidence for d in result.detected_obfuscators)
            score += max_confidence * 3

        # Anti-analysis techniques add extra
        for t in result.techniques:
            if t.technique in (
                ObfuscationTechnique.ANTI_DEBUG,
                ObfuscationTechnique.ANTI_TAMPER,
                ObfuscationTechnique.CODE_VIRTUALIZATION,
            ):
                score += 2

        if score <= 0:
            result.strength = ObfuscationStrength.NONE
        elif score <= 3:
            result.strength = ObfuscationStrength.LIGHT
        elif score <= 6:
            result.strength = ObfuscationStrength.MODERATE
        elif score <= 10:
            result.strength = ObfuscationStrength.HEAVY
        else:
            result.strength = ObfuscationStrength.EXTREME

        # Anti-analysis score
        anti_score = 0.0
        for t in result.techniques:
            if t.technique == ObfuscationTechnique.ANTI_DEBUG:
                anti_score += t.count * 1.0
            if t.technique == ObfuscationTechnique.ANTI_TAMPER:
                anti_score += 2.0
        result.anti_analysis_score = min(anti_score, 10.0)

        # Difficulty and tool recommendations
        self._recommend_tools(result)

        # Risk score
        result.risk_score = min(score, 10.0)

    def _recommend_tools(self, result: DotNetDeobfuscationResult) -> None:
        """Recommend deobfuscation tools based on detected obfuscators."""
        tools: List[str] = []
        difficulty = "trivial"

        for det in result.detected_obfuscators:
            if det.obfuscator == ObfuscatorType.CONFUSEREX:
                tools.extend(["de4dot-cex", "ConfuserExSwitchDeobfuscator"])
                difficulty = "moderate"
            elif det.obfuscator == ObfuscatorType.DOTFUSCATOR:
                tools.append("de4dot --type df")
                difficulty = "easy"
            elif det.obfuscator == ObfuscatorType.SMART_ASSEMBLY:
                tools.append("de4dot --type sa")
                difficulty = "easy"
            elif det.obfuscator == ObfuscatorType.DOTNET_REACTOR:
                tools.extend(["de4dot --type dr", "ReactorDecryptor"])
                difficulty = "hard"
            elif det.obfuscator == ObfuscatorType.EAZFUSCATOR:
                tools.extend(["EazDevirt", "de4dot"])
                difficulty = "hard"
            elif det.obfuscator == ObfuscatorType.AGILE_NET:
                tools.append("de4dot --type cs")
                difficulty = "moderate"
            else:
                tools.append("de4dot")

        # Generic tools
        has_techniques = {t.technique for t in result.techniques}
        if ObfuscationTechnique.NAME_OBFUSCATION in has_techniques:
            if "de4dot" not in " ".join(tools):
                tools.append("de4dot")
        if ObfuscationTechnique.STRING_ENCRYPTION in has_techniques:
            tools.append("StringDecryptor (custom)")
        if ObfuscationTechnique.CONTROL_FLOW in has_techniques:
            tools.append("de4dot --strtyp delegate")
        if ObfuscationTechnique.CODE_VIRTUALIZATION in has_techniques:
            difficulty = "extreme"
            tools.append("devirtualize (manual)")

        if not tools and result.is_obfuscated:
            tools.append("de4dot (generic)")
            difficulty = "easy"

        # Deduplicate
        seen: Set[str] = set()
        unique_tools = []
        for t in tools:
            if t not in seen:
                seen.add(t)
                unique_tools.append(t)

        result.recommended_tools = unique_tools
        result.deobfuscation_difficulty = difficulty
