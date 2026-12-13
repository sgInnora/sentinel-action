"""
AI-Assisted Reverse Engineering Engine
========================================

纯Python的AI辅助逆向工程分析引擎。基于规则和模式的智能分析框架：
- 函数语义推断（根据API调用模式推断函数用途）
- 控制流模式识别（循环加密、状态机、回调链）
- 数据流分析（敏感数据传播路径）
- 代码模式分类（已知恶意模式、加壳特征、混淆模式）
- 符号恢复建议（根据函数行为推荐符号名）
- 安全相关代码区域标记
- 分析置信度评估
- 风险评估 (0-10)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from src.domain.types import Severity


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class FunctionCategory(Enum):
    """函数类别。"""

    CRYPTO = "crypto"
    NETWORK = "network"
    FILE_IO = "file_io"
    PROCESS = "process"
    REGISTRY = "registry"
    ANTI_ANALYSIS = "anti_analysis"
    C2_COMMUNICATION = "c2_communication"
    DATA_EXFIL = "data_exfil"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    UNKNOWN = "unknown"


class PatternType(Enum):
    """代码模式类型。"""

    ENCRYPTION_LOOP = "encryption_loop"
    STATE_MACHINE = "state_machine"
    CALLBACK_CHAIN = "callback_chain"
    ANTI_DEBUG = "anti_debug"
    PACKER_STUB = "packer_stub"
    SHELLCODE = "shellcode"
    STRING_DECODE = "string_decode"
    CONFIG_PARSE = "config_parse"
    XREF_BOMB = "xref_bomb"
    VIRTUAL_MACHINE = "virtual_machine"


class Confidence(Enum):
    """置信度等级。"""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# API到函数类别的映射
API_TO_CATEGORY = {
    # 加密相关
    "AES_Encrypt": FunctionCategory.CRYPTO,
    "RSA_Encrypt": FunctionCategory.CRYPTO,
    "MD5": FunctionCategory.CRYPTO,
    "SHA1": FunctionCategory.CRYPTO,
    "SHA256": FunctionCategory.CRYPTO,
    "DES_Encrypt": FunctionCategory.CRYPTO,
    "CryptoAPI": FunctionCategory.CRYPTO,
    "EVP_Encrypt": FunctionCategory.CRYPTO,
    "bcrypt": FunctionCategory.CRYPTO,
    "hash": FunctionCategory.CRYPTO,
    "cipher": FunctionCategory.CRYPTO,
    "encrypt": FunctionCategory.CRYPTO,
    "decrypt": FunctionCategory.CRYPTO,
    "rand": FunctionCategory.CRYPTO,
    # 网络相关
    "socket": FunctionCategory.NETWORK,
    "connect": FunctionCategory.NETWORK,
    "send": FunctionCategory.NETWORK,
    "recv": FunctionCategory.NETWORK,
    "WSASocket": FunctionCategory.NETWORK,
    "WSAConnect": FunctionCategory.NETWORK,
    "http": FunctionCategory.NETWORK,
    "request": FunctionCategory.NETWORK,
    "inet_addr": FunctionCategory.NETWORK,
    "gethostbyname": FunctionCategory.NETWORK,
    "DNS": FunctionCategory.NETWORK,
    "curl": FunctionCategory.NETWORK,
    # 文件操作
    "open": FunctionCategory.FILE_IO,
    "read": FunctionCategory.FILE_IO,
    "write": FunctionCategory.FILE_IO,
    "close": FunctionCategory.FILE_IO,
    "fopen": FunctionCategory.FILE_IO,
    "fread": FunctionCategory.FILE_IO,
    "fwrite": FunctionCategory.FILE_IO,
    "unlink": FunctionCategory.FILE_IO,
    "rename": FunctionCategory.FILE_IO,
    "stat": FunctionCategory.FILE_IO,
    "mkdir": FunctionCategory.FILE_IO,
    # 进程相关
    "CreateProcess": FunctionCategory.PROCESS,
    "fork": FunctionCategory.PROCESS,
    "execve": FunctionCategory.PROCESS,
    "system": FunctionCategory.PROCESS,
    "ShellExecute": FunctionCategory.PROCESS,
    "spawn": FunctionCategory.PROCESS,
    "exec": FunctionCategory.PROCESS,
    "WinExec": FunctionCategory.PROCESS,
    "CreateRemoteThread": FunctionCategory.PROCESS,
    # 注册表相关
    "RegOpenKeyEx": FunctionCategory.REGISTRY,
    "RegSetValueEx": FunctionCategory.REGISTRY,
    "RegGetValue": FunctionCategory.REGISTRY,
    "RegDeleteKey": FunctionCategory.REGISTRY,
    "RegCreateKeyEx": FunctionCategory.REGISTRY,
    # 反分析相关
    "IsDebuggerPresent": FunctionCategory.ANTI_ANALYSIS,
    "ptrace": FunctionCategory.ANTI_ANALYSIS,
    "GetProcAddress": FunctionCategory.ANTI_ANALYSIS,
    "VirtualProtect": FunctionCategory.ANTI_ANALYSIS,
    "mprotect": FunctionCategory.ANTI_ANALYSIS,
    "mmap": FunctionCategory.ANTI_ANALYSIS,
    "CheckRemoteDebuggerPresent": FunctionCategory.ANTI_ANALYSIS,
    # C2通信
    "beacon": FunctionCategory.C2_COMMUNICATION,
    "command_and_control": FunctionCategory.C2_COMMUNICATION,
    "c2": FunctionCategory.C2_COMMUNICATION,
    "callback": FunctionCategory.C2_COMMUNICATION,
    # 数据外泄
    "exfiltrate": FunctionCategory.DATA_EXFIL,
    "upload": FunctionCategory.DATA_EXFIL,
    "transmit": FunctionCategory.DATA_EXFIL,
    "steal": FunctionCategory.DATA_EXFIL,
    # 持久化
    "SetStartupFolder": FunctionCategory.PERSISTENCE,
    "RegSetValueEx": FunctionCategory.PERSISTENCE,
    "CreateService": FunctionCategory.PERSISTENCE,
    "Install": FunctionCategory.PERSISTENCE,
    # 权限提升
    "SetPrivilege": FunctionCategory.PRIVILEGE_ESCALATION,
    "GetToken": FunctionCategory.PRIVILEGE_ESCALATION,
    "ImpersonateLoggedOnUser": FunctionCategory.PRIVILEGE_ESCALATION,
}

# 函数名称建议模板
FUNCTION_NAME_TEMPLATES = {
    FunctionCategory.CRYPTO: [
        "crypto_{algorithm}",
        "encrypt_{data}",
        "decrypt_{data}",
        "{algorithm}_cipher",
        "hash_{type}",
        "key_derivation",
    ],
    FunctionCategory.NETWORK: [
        "connect_{host}",
        "send_{command}",
        "receive_{data}",
        "http_{method}",
        "dns_{lookup}",
        "network_{operation}",
    ],
    FunctionCategory.FILE_IO: [
        "file_{operation}",
        "read_{config}",
        "write_{log}",
        "directory_{operation}",
        "archive_{data}",
    ],
    FunctionCategory.PROCESS: [
        "execute_{command}",
        "spawn_{process}",
        "inject_{code}",
        "fork_{child}",
        "load_{executable}",
    ],
    FunctionCategory.REGISTRY: [
        "reg_{operation}",
        "read_registry",
        "write_registry",
        "modify_{setting}",
    ],
    FunctionCategory.ANTI_ANALYSIS: [
        "check_debugger",
        "detect_{analysis}",
        "anti_dynamic",
        "obfuscate_{code}",
        "protect_{memory}",
    ],
    FunctionCategory.C2_COMMUNICATION: [
        "c2_beacon",
        "command_handler",
        "control_loop",
        "receive_{command}",
        "send_{status}",
    ],
    FunctionCategory.DATA_EXFIL: [
        "exfiltrate_{data}",
        "upload_{info}",
        "steal_{secret}",
        "transmit_{payload}",
    ],
    FunctionCategory.PERSISTENCE: [
        "install_{malware}",
        "setup_{autorun}",
        "register_{service}",
        "hide_{process}",
    ],
    FunctionCategory.PRIVILEGE_ESCALATION: [
        "escalate_{privilege}",
        "get_{token}",
        "elevate_{process}",
        "bypass_{protection}",
    ],
}

# 模式特征签名
PATTERN_SIGNATURES = {
    PatternType.ENCRYPTION_LOOP: [
        (r"xor.*loop", "XOR encryption loop"),
        (r"aes.*ecb|cbc|ctr", "AES mode operation"),
        (r"shl.*rol|ror", "Bit rotation in loop"),
        (r"add.*imm.*loop", "Addition-based cipher loop"),
    ],
    PatternType.STATE_MACHINE: [
        (r"switch.*case", "Switch-case state dispatch"),
        (r"jump.*table", "Computed goto/jump table"),
        (r"state.*enum|state.*int", "State variable"),
        (r"if.*else.*if.*else", "Multi-branch state handler"),
    ],
    PatternType.CALLBACK_CHAIN: [
        (r"callback.*function\*", "Function pointer callback"),
        (r"register.*callback", "Callback registration"),
        (r"invoke.*callback|call.*fn", "Callback invocation"),
        (r"signal.*handler", "Signal handler callback"),
    ],
    PatternType.ANTI_DEBUG: [
        (r"ptrace|IsDebuggerPresent", "Anti-debug check"),
        (r"check.*parent|parent.*process", "Parent process check"),
        (r"vm.*detect|hypervisor", "VM detection"),
        (r"time.*check|timing.*analysis", "Timing-based anti-analysis"),
    ],
    PatternType.PACKER_STUB: [
        (r"VirtualAlloc.*WriteProcessMemory", "Memory allocation for injection"),
        (r"CreateRemoteThread.*WaitForSingleObject", "Remote code execution"),
        (r"SetProcessDEPPolicy|VirtualProtect", "Memory protection changes"),
        (r"GetProcAddress.*GetModuleHandle", "Dynamic function resolution"),
    ],
    PatternType.SHELLCODE: [
        (r"call.*\$\+5", "Position-independent code"),
        (r"pop.*ebp|pop.*rsp", "Stack manipulation"),
        (r"xor.*register", "Register zeroing in shellcode"),
        (r"syscall|int.*0x80", "Raw system calls"),
    ],
    PatternType.STRING_DECODE: [
        (r"xor.*string|loop.*xor", "String XOR decoding"),
        (r"rol.*ror.*string", "String rotation decoding"),
        (r"add.*string|sub.*string", "String arithmetic decoding"),
        (r"base64.*decode|b64.*decode", "Base64 decoding"),
    ],
    PatternType.CONFIG_PARSE: [
        (r"parse.*config|read.*ini", "Configuration parsing"),
        (r"json.*parse|xml.*parse", "Structured config parsing"),
        (r"ini.*section|key.*value", "INI file parsing"),
        (r"registry.*key|registry.*value", "Registry config reading"),
    ],
    PatternType.XREF_BOMB: [
        (r"nop.*nop.*nop", "Large NOP sequences"),
        (r"int3.*int3", "Junk breakpoints"),
        (r"unreachable|dead.*code", "Dead code blocks"),
    ],
    PatternType.VIRTUAL_MACHINE: [
        (r"vm.*instruction|bytecode", "VM instruction dispatch"),
        (r"interpreter.*loop|execute.*instruction", "Bytecode interpreter"),
        (r"opcode.*handler|case.*0x", "Opcode handlers"),
    ],
}

# 高风险API组合
HIGH_RISK_COMBINATIONS = [
    (["socket", "connect"], FunctionCategory.NETWORK),
    (["execve", "fork"], FunctionCategory.PROCESS),
    (["ptrace", "IsDebuggerPresent"], FunctionCategory.ANTI_ANALYSIS),
    (["CreateProcess", "WriteProcessMemory"], FunctionCategory.PROCESS),
    (["AES_Encrypt", "send"], FunctionCategory.C2_COMMUNICATION),
]


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class FunctionAnalysis:
    """函数分析结果。"""

    address: str
    category: FunctionCategory
    confidence: Confidence
    suggested_name: str
    api_calls: List[str]
    description: str
    security_relevant: bool
    severity: Severity = Severity.INFO
    cwe_id: str = ""


@dataclass
class PatternMatch:
    """代码模式匹配。"""

    pattern_type: PatternType
    confidence: Confidence
    severity: Severity
    description: str
    evidence: List[str]
    location: Optional[str] = None
    cwe_id: str = ""


@dataclass
class AIReverseResult:
    """AI逆向分析完整结果。"""

    function_analyses: List[FunctionAnalysis]
    pattern_matches: List[PatternMatch]
    security_hotspots: List[Dict[str, Any]]
    category_stats: Dict[str, int]
    confidence_stats: Dict[str, int]
    risk_score: float  # 0-10
    risk_summary: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "risk_score": round(self.risk_score, 1),
            "risk_summary": self.risk_summary,
            "total_functions": len(self.function_analyses),
            "total_patterns": len(self.pattern_matches),
            "security_hotspots": self.security_hotspots,
            "function_analyses": [
                {
                    "address": f.address,
                    "category": f.category.value,
                    "confidence": f.confidence.value,
                    "severity": f.severity.value,
                    "suggested_name": f.suggested_name,
                    "api_calls": f.api_calls,
                    "security_relevant": f.security_relevant,
                }
                for f in self.function_analyses
            ],
            "pattern_matches": [
                {
                    "pattern_type": p.pattern_type.value,
                    "confidence": p.confidence.value,
                    "severity": p.severity.value,
                    "description": p.description,
                    "evidence": p.evidence,
                }
                for p in self.pattern_matches
            ],
            "category_stats": self.category_stats,
            "confidence_stats": self.confidence_stats,
        }


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------


class AIReverseEngine:
    """AI辅助逆向工程引擎。"""

    def analyze(
        self,
        functions: Optional[List[Dict]] = None,
        imports: Optional[List[str]] = None,
        strings: Optional[List[str]] = None,
        call_graph: Optional[Dict] = None,
    ) -> AIReverseResult:
        """
        执行AI辅助逆向分析。

        Args:
            functions: 函数列表 [{"address": "0x1000", "api_calls": [...], "disasm": "..."}]
            imports: 导入列表 ["socket", "connect", "AES_Encrypt", ...]
            strings: 字符串列表
            call_graph: 调用图 {"0x1000": ["0x2000", "0x3000"], ...}

        Returns:
            AIReverseResult对象
        """
        functions = functions or []
        imports = imports or []
        strings = strings or []
        call_graph = call_graph or {}

        function_analyses: List[FunctionAnalysis] = []
        pattern_matches: List[PatternMatch] = []
        security_hotspots: List[Dict[str, Any]] = []

        # 1. 分析每个函数
        for func in functions:
            analysis = self._analyze_function(
                func.get("address", "unknown"),
                func.get("api_calls", []),
                func.get("disasm", ""),
                imports,
            )
            function_analyses.append(analysis)

            # 检查是否是安全热点
            if analysis.security_relevant:
                security_hotspots.append(
                    {
                        "address": analysis.address,
                        "category": analysis.category.value,
                        "suggested_name": analysis.suggested_name,
                        "severity": analysis.severity.value,
                    }
                )

        # 2. 识别代码模式
        all_text = " ".join(strings + imports + [f.get("disasm", "") for f in functions])
        pattern_matches = self._recognize_patterns(all_text)

        # 3. 数据流分析
        dataflow_findings = self._analyze_dataflow(functions, call_graph, strings)
        security_hotspots.extend(dataflow_findings)

        # 4. 检测高风险API组合
        api_combination_findings = self._detect_high_risk_combinations(imports)
        security_hotspots.extend(api_combination_findings)

        # 计算统计信息
        category_stats = self._calculate_category_stats(function_analyses)
        confidence_stats = self._calculate_confidence_stats(function_analyses)

        # 计算风险评分
        risk_score = self._calculate_risk_score(function_analyses, pattern_matches)
        risk_summary = self._generate_risk_summary(function_analyses, pattern_matches, risk_score)

        return AIReverseResult(
            function_analyses=function_analyses,
            pattern_matches=pattern_matches,
            security_hotspots=security_hotspots,
            category_stats=category_stats,
            confidence_stats=confidence_stats,
            risk_score=risk_score,
            risk_summary=risk_summary,
        )

    def _analyze_function(
        self,
        address: str,
        api_calls: List[str],
        disasm: str,
        imports: List[str],
    ) -> FunctionAnalysis:
        """分析单个函数。"""
        # 确定函数类别
        category, confidence = self._classify_function(api_calls, imports, disasm)

        # 生成建议的符号名
        suggested_name = self._suggest_symbol_name(category, api_calls)

        # 确定是否与安全相关
        security_relevant = category not in [FunctionCategory.UNKNOWN]

        # 确定严重性
        severity = self._determine_severity(category, api_calls)

        # 获取CWE信息
        cwe_id = self._get_cwe_for_category(category)

        return FunctionAnalysis(
            address=address,
            category=category,
            confidence=confidence,
            suggested_name=suggested_name,
            api_calls=api_calls,
            description=f"{category.value} function with {len(api_calls)} API calls",
            security_relevant=security_relevant,
            severity=severity,
            cwe_id=cwe_id,
        )

    def _classify_function(
        self,
        api_calls: List[str],
        imports: List[str],
        disasm: str,
    ) -> tuple[FunctionCategory, Confidence]:
        """根据API调用分类函数。"""
        # 合并API调用和导入
        all_apis = api_calls + imports

        # 计算每个类别的匹配得分
        category_scores = {}
        for api in all_apis:
            for api_name, category in API_TO_CATEGORY.items():
                if api_name.lower() in api.lower():
                    category_scores[category] = category_scores.get(category, 0) + 1

        if not category_scores:
            return FunctionCategory.UNKNOWN, Confidence.LOW

        # 获得最高得分的类别
        best_category = max(category_scores, key=category_scores.get)
        score = category_scores[best_category]
        total_apis = len(all_apis)

        # 根据匹配度确定置信度
        if score / max(1, total_apis) > 0.7:
            confidence = Confidence.HIGH
        elif score / max(1, total_apis) > 0.4:
            confidence = Confidence.MEDIUM
        else:
            confidence = Confidence.LOW

        return best_category, confidence

    def _suggest_symbol_name(self, category: FunctionCategory, api_calls: List[str]) -> str:
        """根据函数类别和API调用建议符号名。"""
        if category == FunctionCategory.UNKNOWN:
            return f"sub_{hash(''.join(api_calls)) % 0xFFFFFFFF:08x}"

        templates = FUNCTION_NAME_TEMPLATES.get(category, [])
        if not templates:
            return f"func_{category.value}"

        # 选择第一个模板并替换占位符
        template = templates[0]

        # 尝试从API调用中提取关键词
        for api in api_calls:
            api_lower = api.lower()
            if "algorithm" in template and any(
                alg in api_lower for alg in ["aes", "des", "rsa", "md5", "sha"]
            ):
                return template.replace("{algorithm}", api.split("_")[0].lower())
            if "data" in template:
                return template.replace("{data}", "blob")
            if "host" in template and "connect" in api_lower:
                return template.replace("{host}", "remote")

        return template.split("_")[0] + f"_{category.value}"

    def _determine_severity(self, category: FunctionCategory, api_calls: List[str]) -> Severity:
        """确定函数的严重性。"""
        severity_mapping = {
            FunctionCategory.C2_COMMUNICATION: Severity.CRITICAL,
            FunctionCategory.DATA_EXFIL: Severity.CRITICAL,
            FunctionCategory.PRIVILEGE_ESCALATION: Severity.CRITICAL,
            FunctionCategory.ANTI_ANALYSIS: Severity.HIGH,
            FunctionCategory.PROCESS: Severity.HIGH,
            FunctionCategory.PERSISTENCE: Severity.HIGH,
            FunctionCategory.NETWORK: Severity.MEDIUM,
            FunctionCategory.REGISTRY: Severity.MEDIUM,
            FunctionCategory.FILE_IO: Severity.LOW,
            FunctionCategory.CRYPTO: Severity.INFO,
            FunctionCategory.UNKNOWN: Severity.INFO,
        }
        return severity_mapping.get(category, Severity.INFO)

    def _get_cwe_for_category(self, category: FunctionCategory) -> str:
        """获取函数类别对应的CWE。"""
        cwe_mapping = {
            FunctionCategory.CRYPTO: "CWE-327",
            FunctionCategory.NETWORK: "CWE-923",
            FunctionCategory.FILE_IO: "CWE-434",
            FunctionCategory.PROCESS: "CWE-426",
            FunctionCategory.ANTI_ANALYSIS: "CWE-656",
            FunctionCategory.C2_COMMUNICATION: "CWE-782",
            FunctionCategory.DATA_EXFIL: "CWE-20",
            FunctionCategory.PERSISTENCE: "CWE-426",
            FunctionCategory.PRIVILEGE_ESCALATION: "CWE-269",
        }
        return cwe_mapping.get(category, "")

    def _recognize_patterns(self, text: str) -> List[PatternMatch]:
        """识别代码中的模式。"""
        matches = []

        for pattern_type, signatures in PATTERN_SIGNATURES.items():
            for regex, description in signatures:
                if re.search(regex, text, re.IGNORECASE):
                    severity = self._get_severity_for_pattern(pattern_type)
                    matches.append(
                        PatternMatch(
                            pattern_type=pattern_type,
                            confidence=Confidence.MEDIUM,
                            severity=severity,
                            description=description,
                            evidence=[
                                m for m in text.split() if re.search(regex, m, re.IGNORECASE)
                            ][:3],
                        )
                    )
                    break  # 每个pattern_type只报告一次

        return matches

    def _get_severity_for_pattern(self, pattern_type: PatternType) -> Severity:
        """获取模式的严重性。"""
        critical_patterns = [
            PatternType.ANTI_DEBUG,
            PatternType.SHELLCODE,
            PatternType.VIRTUAL_MACHINE,
        ]
        high_patterns = [
            PatternType.PACKER_STUB,
            PatternType.XREF_BOMB,
        ]

        if pattern_type in critical_patterns:
            return Severity.CRITICAL
        if pattern_type in high_patterns:
            return Severity.HIGH
        return Severity.MEDIUM

    def _analyze_dataflow(
        self,
        functions: List[Dict],
        call_graph: Dict,
        strings: List[str],
    ) -> List[Dict[str, Any]]:
        """数据流分析。"""
        findings = []

        # 检查敏感数据的传播路径
        sensitive_keywords = ["password", "api_key", "token", "secret", "credential", "private"]
        suspicious_strings = [
            s for s in strings if any(kw in s.lower() for kw in sensitive_keywords)
        ]

        if suspicious_strings:
            findings.append(
                {
                    "type": "sensitive_data_detected",
                    "description": "Sensitive data references detected in strings",
                    "evidence": suspicious_strings[:5],
                    "severity": Severity.MEDIUM.value,
                }
            )

        # 检查long call chains（可能指示代码混淆）
        for address, callees in call_graph.items():
            if len(callees) > 10:
                findings.append(
                    {
                        "type": "long_call_chain",
                        "description": f"Function at {address} has unusually long call chain ({len(callees)} calls)",
                        "evidence": [address],
                        "severity": Severity.MEDIUM.value,
                    }
                )

        return findings

    def _detect_high_risk_combinations(self, imports: List[str]) -> List[Dict[str, Any]]:
        """检测高风险API组合。"""
        findings = []

        for api_combo, expected_category in HIGH_RISK_COMBINATIONS:
            matched_apis = [
                api for api in api_combo if any(a in imp.lower() for a in api for imp in imports)
            ]
            if len(matched_apis) == len(api_combo):
                findings.append(
                    {
                        "type": "high_risk_api_combination",
                        "description": f"High-risk API combination detected: {', '.join(api_combo)}",
                        "evidence": matched_apis,
                        "severity": Severity.HIGH.value,
                    }
                )

        return findings

    def _calculate_category_stats(self, analyses: List[FunctionAnalysis]) -> Dict[str, int]:
        """计算函数类别统计。"""
        stats = {}
        for analysis in analyses:
            category = analysis.category.value
            stats[category] = stats.get(category, 0) + 1
        return stats

    def _calculate_confidence_stats(self, analyses: List[FunctionAnalysis]) -> Dict[str, int]:
        """计算置信度统计。"""
        stats = {}
        for analysis in analyses:
            confidence = analysis.confidence.value
            stats[confidence] = stats.get(confidence, 0) + 1
        return stats

    def _calculate_risk_score(
        self,
        analyses: List[FunctionAnalysis],
        patterns: List[PatternMatch],
    ) -> float:
        """计算0-10的风险评分。"""
        if not analyses and not patterns:
            return 0.0

        score = 0.0

        # 根据函数严重性计分
        severity_weights = {
            Severity.CRITICAL: 3.0,
            Severity.HIGH: 2.0,
            Severity.MEDIUM: 1.0,
            Severity.LOW: 0.3,
            Severity.INFO: 0.1,
        }

        for analysis in analyses:
            weight = severity_weights.get(analysis.severity, 1.0)
            score += weight

        # 根据模式计分
        for pattern in patterns:
            weight = severity_weights.get(pattern.severity, 1.0)
            score += weight * 0.5

        # 归一化到0-10
        max_possible = len(analyses) * 3.0 + len(patterns) * 1.5
        if max_possible > 0:
            score = (score / max_possible) * 10.0
        else:
            score = 0.0

        return min(10.0, max(0.0, score))

    def _generate_risk_summary(
        self,
        analyses: List[FunctionAnalysis],
        patterns: List[PatternMatch],
        risk_score: float,
    ) -> str:
        """生成风险摘要。"""
        critical_count = sum(1 for a in analyses if a.severity == Severity.CRITICAL)
        critical_patterns = sum(1 for p in patterns if p.severity == Severity.CRITICAL)

        if critical_count > 0 or critical_patterns > 0:
            return f"CRITICAL: {critical_count + critical_patterns} critical findings detected. Immediate analysis required."

        high_count = sum(1 for a in analyses if a.severity == Severity.HIGH)
        high_patterns = sum(1 for p in patterns if p.severity == Severity.HIGH)

        if high_count > 0 or high_patterns > 0:
            return f"HIGH: {high_count + high_patterns} high-severity findings detected."

        if risk_score > 5.0:
            return f"MEDIUM: Multiple suspicious patterns detected (risk score: {risk_score:.1f})."

        return f"LOW: Minimal risk indicators detected (risk score: {risk_score:.1f})."

    def get_summary(self, result: AIReverseResult) -> Dict[str, Any]:
        """获取结果摘要。"""
        return {
            "risk_score": result.risk_score,
            "risk_summary": result.risk_summary,
            "total_functions": len(result.function_analyses),
            "total_patterns": len(result.pattern_matches),
            "security_hotspots_count": len(result.security_hotspots),
            "top_categories": sorted(
                result.category_stats.items(), key=lambda x: x[1], reverse=True
            )[:3],
        }
