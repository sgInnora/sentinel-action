"""
Analysis Bridge - Multi-LLM Binary Analysis Bridge Layer
=========================================================

二进制分析与Multi-LLM引擎之间的桥接层，负责：

1. 将静态/动态分析结果转换为LLM可理解的Prompt
2. 根据binary_type和analysis_depth自动规划分析步骤
3. 执行分析步骤序列，每步调用≥3个LLM进行交叉验证
4. 解析LLM响应为结构化发现
5. 合并多步骤结果，去重与置信度校准

设计模式：
- 支持standalone（orchestrator=None）运行用于测试
- 支持with orchestrator（生产）运行用于真实分析
- 支持多种binary类型的分析管道
"""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class PromptTemplate(StrEnum):
    """分析子任务的Prompt模板"""

    THREAT_ASSESSMENT = "threat_assessment"
    VULNERABILITY_SCAN = "vulnerability_scan"
    BEHAVIOR_ANALYSIS = "behavior_analysis"
    CODE_REVIEW = "code_review"
    CRYPTO_ANALYSIS = "crypto_analysis"
    NETWORK_ANALYSIS = "network_analysis"
    PERMISSION_ANALYSIS = "permission_analysis"
    OBFUSCATION_ANALYSIS = "obfuscation_analysis"


class AnalysisDepth(StrEnum):
    """分析深度"""

    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"


class BinaryType(StrEnum):
    """二进制文件类型"""

    APK = "apk"
    ELF = "elf"
    PE = "pe"
    MACHO = "macho"
    DOTNET = "dotnet"


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class AnalysisContext:
    """分析上下文 - 传递给LLM的结构化信息"""

    binary_type: str  # "apk", "elf", "pe", "macho", "dotnet"
    file_info: Dict[str, Any]  # 基本文件信息(大小, hash, 格式)
    static_results: Dict[str, Any]  # 静态分析结果
    dynamic_results: Optional[Dict[str, Any]] = None  # 动态分析结果(可选)
    previous_findings: List[Dict[str, Any]] = field(default_factory=list)  # 之前步骤的发现
    analysis_depth: str = "standard"  # "quick", "standard", "deep"

    def to_dict(self) -> Dict[str, Any]:
        """序列化为字典"""
        return {
            "binary_type": self.binary_type,
            "file_info": self.file_info,
            "static_results": self.static_results,
            "dynamic_results": self.dynamic_results,
            "previous_findings_count": len(self.previous_findings),
            "analysis_depth": self.analysis_depth,
        }


@dataclass
class ParsedFinding:
    """LLM解析出的结构化发现"""

    category: str
    severity: str  # critical/high/medium/low/info
    description: str
    evidence: str
    mitre_id: str
    confidence: float  # 0.0-1.0
    cwe_id: Optional[str] = None


@dataclass
class AnalysisStep:
    """分析步骤定义"""

    name: str
    template: PromptTemplate
    dependencies: List[str] = field(default_factory=list)  # 依赖的步骤名
    tier: str = "standard"  # "screening", "standard", "deep"


@dataclass
class StepResult:
    """单个分析步骤的结果"""

    step_name: str
    findings: List[ParsedFinding] = field(default_factory=list)
    risk_score: float = 0.0
    summary: str = ""
    model_responses: List[Dict[str, Any]] = field(default_factory=list)  # 各LLM原始响应
    consensus_strength: str = "weak"  # "strong", "moderate", "weak"


@dataclass
class BridgeAnalysisResult:
    """最终分析结果"""

    binary_type: str
    total_steps: int
    completed_steps: int
    findings: List[ParsedFinding] = field(default_factory=list)
    risk_score: float = 0.0
    mitre_techniques: List[str] = field(default_factory=list)
    summary: str = ""
    step_results: List[StepResult] = field(default_factory=list)
    analysis_plan: List[AnalysisStep] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """序列化为字典"""
        return {
            "binary_type": self.binary_type,
            "total_steps": self.total_steps,
            "completed_steps": self.completed_steps,
            "findings_count": len(self.findings),
            "findings": [
                {
                    "category": f.category,
                    "severity": f.severity,
                    "description": f.description,
                    "evidence": f.evidence,
                    "mitre_id": f.mitre_id,
                    "confidence": round(f.confidence, 3),
                    "cwe_id": f.cwe_id,
                }
                for f in self.findings
            ],
            "risk_score": round(self.risk_score, 1),
            "mitre_techniques": self.mitre_techniques,
            "summary": self.summary,
            "step_results_count": len(self.step_results),
            "analysis_plan_count": len(self.analysis_plan),
        }


# ---------------------------------------------------------------------------
# Prompt Templates
# ---------------------------------------------------------------------------

PROMPT_TEMPLATES: Dict[PromptTemplate, str] = {
    PromptTemplate.THREAT_ASSESSMENT: """You are an expert binary threat analyst. Analyze the following {binary_type} binary for threat indicators and security risks.

== File Information ==
{file_info}

== Static Analysis Results ==
{static_results}

== Previous Findings ==
{previous_findings}

Instructions:
1. Identify all threat indicators with MITRE ATT&CK mapping
2. Assess risk level (0-10) with detailed justification
3. Flag any anti-analysis techniques (code obfuscation, packing, anti-debugging)
4. Identify C2 communication patterns and network indicators
5. Detect privilege escalation attempts and capability differences
6. Assess data exfiltration risks

Output MUST be valid JSON in this exact format:
{{
  "findings": [
    {{
      "category": "threat_indicator|anti_analysis|network|privilege_escalation|persistence",
      "severity": "critical|high|medium|low|info",
      "description": "detailed finding description",
      "evidence": "specific evidence from analysis",
      "mitre_id": "T1234 or T1234.001",
      "confidence": 0.75,
      "cwe_id": "CWE-123 (if applicable)"
    }}
  ],
  "risk_score": 7.5,
  "summary": "concise risk assessment summary",
  "mitre_techniques": ["T1234", "T1234.001"]
}}

Guidelines:
- Only include findings you are confident about
- MITRE ID must be valid (T + digits, optionally followed by .digits)
- confidence 0.0-1.0 reflects your certainty
- CWE ID optional, only if certain
- Risk score should be 0-10
- Evidence must be specific and traceable""",
    PromptTemplate.VULNERABILITY_SCAN: """You are an expert in binary vulnerability analysis and exploitation. Scan the following {binary_type} binary for security vulnerabilities.

== File Information ==
{file_info}

== Static Analysis Results ==
{static_results}

== Previous Findings ==
{previous_findings}

Instructions:
1. Identify memory safety vulnerabilities (buffer overflow, use-after-free, heap corruption)
2. Detect format string vulnerabilities and off-by-one errors
3. Find integer overflow/underflow conditions
4. Analyze array bounds checking and pointer operations
5. Identify SQL/command injection vectors
6. Check for insecure deserialization patterns
7. Assess cryptographic implementation flaws
8. Map findings to CWE and CVE when applicable

Output MUST be valid JSON in this exact format:
{{
  "findings": [
    {{
      "category": "memory_safety|integer_overflow|injection|crypto_flaw|deserialization",
      "severity": "critical|high|medium|low|info",
      "description": "vulnerability description with exploitation potential",
      "evidence": "code snippet or behavior demonstrating the vulnerability",
      "mitre_id": "T1234.001 (if applicable)",
      "confidence": 0.85,
      "cwe_id": "CWE-120"
    }}
  ],
  "risk_score": 8.2,
  "summary": "vulnerability risk assessment and remediation priorities",
  "mitre_techniques": ["T1234.001"]
}}

Guidelines:
- Focus on exploitability and impact
- Provide root cause analysis
- confidence reflects likelihood of actual vulnerability
- CWE ID should be specific and justified
- Risk score 0-10 indicates maximum impact severity""",
    PromptTemplate.BEHAVIOR_ANALYSIS: """You are an expert in binary behavior analysis and program flow understanding. Analyze the execution behavior of the following {binary_type} binary.

== File Information ==
{file_info}

== Static Analysis Results ==
{static_results}

== Previous Findings ==
{previous_findings}

Instructions:
1. Identify abnormal execution flows and code paths
2. Detect file system operations (creation, modification, deletion patterns)
3. Analyze registry/configuration modifications (Windows)
4. Identify process creation and inter-process communication
5. Detect timing-dependent behaviors and race conditions
6. Analyze state machine transitions and error handling
7. Identify resource consumption patterns and potential DoS vectors
8. Map behaviors to MITRE ATT&CK tactics

Output MUST be valid JSON in this exact format:
{{
  "findings": [
    {{
      "category": "file_operation|process_creation|ipc|resource_consumption|timing_dependent",
      "severity": "critical|high|medium|low|info",
      "description": "behavioral characteristic and security implications",
      "evidence": "specific API calls, syscalls, or patterns observed",
      "mitre_id": "T1082 or T1083",
      "confidence": 0.80,
      "cwe_id": null
    }}
  ],
  "risk_score": 6.5,
  "summary": "overall behavioral threat assessment",
  "mitre_techniques": ["T1082", "T1083"]
}}

Guidelines:
- Focus on behavioral patterns and implications
- Include both benign and malicious behaviors
- confidence reflects clarity of behavioral evidence
- MITRE mapping should align with ATT&CK tactics and techniques
- Risk score based on behavioral threat level""",
    PromptTemplate.CODE_REVIEW: """You are an expert code reviewer and security analyst. Perform a detailed security review of the following {binary_type} code.

== File Information ==
{file_info}

== Static Analysis Results ==
{static_results}

== Previous Findings ==
{previous_findings}

Instructions:
1. Review code quality and secure coding practices
2. Identify logic errors and control flow issues
3. Check input validation and sanitization
4. Analyze error handling and exception handling paths
5. Review resource management (memory, file handles, locks)
6. Identify hard-coded credentials, secrets, or sensitive data
7. Check compliance with security standards (OWASP, CERT)
8. Assess architectural security patterns

Output MUST be valid JSON in this exact format:
{{
  "findings": [
    {{
      "category": "code_quality|logic_error|input_validation|error_handling|secrets|architectural",
      "severity": "critical|high|medium|low|info",
      "description": "code issue and security impact",
      "evidence": "relevant code snippet or location",
      "mitre_id": "T1027.002 (if applicable)",
      "confidence": 0.85,
      "cwe_id": "CWE-78"
    }}
  ],
  "risk_score": 5.3,
  "summary": "code security posture assessment",
  "mitre_techniques": ["T1027.002"]
}}

Guidelines:
- Be specific about code locations
- Explain security implications clearly
- confidence reflects code clarity and evidence certainty
- CWE should map to actual code issues
- Risk score based on code quality and vulnerability potential""",
    PromptTemplate.CRYPTO_ANALYSIS: """You are an expert in cryptography and secure cryptographic implementation. Analyze the cryptographic implementations in the following {binary_type} binary.

== File Information ==
{file_info}

== Static Analysis Results ==
{static_results}

== Previous Findings ==
{previous_findings}

Instructions:
1. Identify cryptographic algorithms and their implementations
2. Detect weak algorithms (DES, MD5, RC4, SHA1)
3. Analyze key derivation functions and entropy sources
4. Check for proper key management and storage
5. Identify improper use of cryptographic primitives
6. Detect custom/proprietary crypto implementations (major red flag)
7. Analyze random number generation quality
8. Check for side-channel vulnerability risks

Output MUST be valid JSON in this exact format:
{{
  "findings": [
    {{
      "category": "weak_algorithm|weak_kdf|poor_key_management|custom_crypto|rng_quality",
      "severity": "critical|high|medium|low|info",
      "description": "cryptographic implementation issue",
      "evidence": "algorithm name, key size, or implementation detail",
      "mitre_id": "T1027.001 or T1040",
      "confidence": 0.88,
      "cwe_id": "CWE-326"
    }}
  ],
  "risk_score": 7.8,
  "summary": "cryptographic security assessment",
  "mitre_techniques": ["T1027.001", "T1040"]
}}

Guidelines:
- Focus on cryptographic standard compliance
- Explain why algorithms/implementations are problematic
- confidence reflects crypto expertise certainty
- CWE should relate to cryptographic weaknesses
- Risk score based on cryptographic attack potential""",
    PromptTemplate.NETWORK_ANALYSIS: """You are an expert in network security and protocol analysis. Analyze network communication patterns in the following {binary_type} binary.

== File Information ==
{file_info}

== Static Analysis Results ==
{static_results}

== Previous Findings ==
{previous_findings}

Instructions:
1. Identify all network protocols and communication endpoints
2. Detect C2 (Command and Control) communication patterns
3. Analyze data exfiltration vectors and channels
4. Check for insecure protocol usage (HTTP vs HTTPS, unencrypted)
5. Identify DNS resolution patterns and domain generation algorithms (DGA)
6. Detect proxy/tunneling/redirection mechanisms
7. Analyze port usage and service identification
8. Identify network reconnaissance activities

Output MUST be valid JSON in this exact format:
{{
  "findings": [
    {{
      "category": "c2_communication|data_exfiltration|insecure_protocol|dga|reconnaissance",
      "severity": "critical|high|medium|low|info",
      "description": "network communication pattern and security implication",
      "evidence": "specific endpoints, protocols, ports, or patterns",
      "mitre_id": "T1071 or T1071.001",
      "confidence": 0.80,
      "cwe_id": null
    }}
  ],
  "risk_score": 8.1,
  "summary": "network threat assessment and exfiltration risk",
  "mitre_techniques": ["T1071", "T1071.001"]
}}

Guidelines:
- Focus on malicious communication patterns
- Be specific about endpoints and protocols
- confidence reflects evidence of network communication
- Map to MITRE ATT&CK communication techniques
- Risk score based on data exfiltration potential""",
    PromptTemplate.PERMISSION_ANALYSIS: """You are an expert in mobile security and permission systems. Analyze permission usage in the following {binary_type} binary (typically APK/mobile).

== File Information ==
{file_info}

== Static Analysis Results ==
{static_results}

== Previous Findings ==
{previous_findings}

Instructions:
1. Identify all declared and requested permissions
2. Assess permission justification and necessity
3. Detect over-privileged requests (permissions not needed for functionality)
4. Identify dangerous permissions (CAMERA, LOCATION, CONTACTS, etc.)
5. Analyze permission escalation patterns
6. Check for permission-based privilege escalation
7. Identify exposed content providers and URI permissions
8. Assess privacy implications of permission combinations

Output MUST be valid JSON in this exact format:
{{
  "findings": [
    {{
      "category": "dangerous_permission|permission_escalation|over_privileged|privacy_risk",
      "severity": "critical|high|medium|low|info",
      "description": "permission risk and privacy implication",
      "evidence": "specific permission names or combinations",
      "mitre_id": "T1633 or T1636",
      "confidence": 0.90,
      "cwe_id": null
    }}
  ],
  "risk_score": 6.2,
  "summary": "permission and privacy risk assessment",
  "mitre_techniques": ["T1633", "T1636"]
}}

Guidelines:
- Focus on privacy and security implications
- Consider permission combinations, not just individual permissions
- confidence reflects permission analysis certainty
- Map to mobile threat MITRE techniques
- Risk score based on privacy exposure""",
    PromptTemplate.OBFUSCATION_ANALYSIS: """You are an expert in obfuscation, code packing, and anti-analysis techniques. Analyze obfuscation in the following {binary_type} binary.

== File Information ==
{file_info}

== Static Analysis Results ==
{static_results}

== Previous Findings ==
{previous_findings}

Instructions:
1. Identify obfuscation/packing techniques (UPX, Themida, VMProtect, etc.)
2. Detect control flow obfuscation and junk code
3. Identify string encryption and encoding
4. Analyze anti-debugging and anti-analysis techniques
5. Detect code virtualization or custom VM implementations
6. Identify anti-emulation/anti-sandbox checks
7. Analyze code signature/integrity verification
8. Assess deobfuscation complexity and tools needed

Output MUST be valid JSON in this exact format:
{{
  "findings": [
    {{
      "category": "packing|control_flow_obfuscation|string_encryption|anti_debug|code_virtualization|anti_analysis",
      "severity": "critical|high|medium|low|info",
      "description": "obfuscation technique and analysis complexity impact",
      "evidence": "specific obfuscation markers, entropy measurements, or signatures",
      "mitre_id": "T1027.002 or T1027.010",
      "confidence": 0.85,
      "cwe_id": "CWE-656"
    }}
  ],
  "risk_score": 7.0,
  "summary": "obfuscation threat assessment and deobfuscation requirements",
  "mitre_techniques": ["T1027.002", "T1027.010"]
}}

Guidelines:
- Focus on obfuscation impact and intent
- Explain deobfuscation feasibility and complexity
- confidence reflects obfuscation signature certainty
- CWE should relate to code obfuscation
- Risk score based on anti-analysis threat level""",
}


# ---------------------------------------------------------------------------
# LLM Response Parser
# ---------------------------------------------------------------------------


class LLMResponseParser:
    """解析LLM文本响应为结构化发现"""

    @staticmethod
    def parse_findings(response: str, template: PromptTemplate) -> List[ParsedFinding]:
        """从LLM响应中提取结构化发现"""
        findings: List[ParsedFinding] = []

        # 1. 尝试JSON解析
        json_data = LLMResponseParser.extract_json_block(response)
        if json_data and "findings" in json_data:
            for item in json_data.get("findings", []):
                try:
                    finding = ParsedFinding(
                        category=item.get("category", "unknown"),
                        severity=LLMResponseParser.normalize_severity(item.get("severity", "info")),
                        description=item.get("description", ""),
                        evidence=item.get("evidence", ""),
                        mitre_id=item.get("mitre_id", ""),
                        confidence=float(item.get("confidence", 0.5)),
                        cwe_id=item.get("cwe_id"),
                    )
                    if LLMResponseParser.validate_mitre_id(finding.mitre_id):
                        findings.append(finding)
                except (ValueError, KeyError, TypeError):
                    continue

        # 2. 如果JSON解析无结果，尝试正则提取
        if not findings:
            findings.extend(LLMResponseParser._extract_via_regex(response))

        # 3. 关键字匹配兜底
        if not findings:
            findings.extend(LLMResponseParser._extract_via_keywords(response))

        return findings

    @staticmethod
    def extract_json_block(text: str) -> Optional[Dict[str, Any]]:
        """从混合文本中提取JSON块"""
        if not text:
            return None

        # 尝试从代码块中提取
        if "```json" in text:
            try:
                start = text.find("```json") + 7
                end = text.find("```", start)
                if end > start:
                    json_str = text[start:end].strip()
                    return json.loads(json_str)
            except (json.JSONDecodeError, ValueError):
                pass

        if "```" in text:
            try:
                start = text.find("```") + 3
                end = text.find("```", start)
                if end > start:
                    json_str = text[start:end].strip()
                    return json.loads(json_str)
            except (json.JSONDecodeError, ValueError):
                pass

        # 直接查找JSON对象
        start_idx = text.find("{")
        if start_idx >= 0:
            end_idx = text.rfind("}")
            if end_idx > start_idx:
                try:
                    json_str = text[start_idx : end_idx + 1]
                    return json.loads(json_str)
                except (json.JSONDecodeError, ValueError):
                    pass

        return None

    @staticmethod
    def normalize_severity(severity: str) -> str:
        """标准化severity到 critical/high/medium/low/info"""
        severity_lower = severity.lower().strip()
        mapping = {
            "critical": "critical",
            "critical/high": "critical",
            "high": "high",
            "medium": "medium",
            "low": "low",
            "info": "info",
            "information": "info",
            "warning": "medium",
            "error": "high",
            "severe": "critical",
        }
        return mapping.get(severity_lower, "medium")

    @staticmethod
    def validate_mitre_id(mitre_id: str) -> bool:
        """验证MITRE ATT&CK ID格式"""
        if not mitre_id or not isinstance(mitre_id, str):
            return False
        # Pattern: T1234 or T1234.001
        pattern = r"^T\d{4}(\.\d{3})?$"
        return bool(re.match(pattern, mitre_id.strip()))

    @staticmethod
    def _extract_via_regex(text: str) -> List[ParsedFinding]:
        """通过正则表达式提取发现（回退方案）"""
        findings: List[ParsedFinding] = []
        # 查找severity关键字模式
        severity_pattern = (
            r"(critical|high|medium|low|info).*?(?:description|finding|issue).*?[:.]\s*([^.\n]+)"
        )
        for match in re.finditer(severity_pattern, text, re.IGNORECASE):
            severity = LLMResponseParser.normalize_severity(match.group(1))
            description = match.group(2)[:200]
            finding = ParsedFinding(
                category="unknown",
                severity=severity,
                description=description,
                evidence=description,
                mitre_id="",
                confidence=0.5,
            )
            findings.append(finding)
        return findings

    @staticmethod
    def _extract_via_keywords(text: str) -> List[ParsedFinding]:
        """通过关键字匹配提取（最后手段）"""
        findings: List[ParsedFinding] = []
        keywords_severity = {
            "critical": ["critical", "severe", "catastrophic", "immediate"],
            "high": ["high", "important", "dangerous", "exploit"],
            "medium": ["medium", "moderate", "significant", "issue"],
            "low": ["low", "minor", "trivial"],
            "info": ["info", "note", "finding"],
        }

        text_lower = text.lower()
        for severity, keywords in keywords_severity.items():
            for keyword in keywords:
                if keyword in text_lower:
                    # 提取该关键字周围的上下文
                    idx = text_lower.find(keyword)
                    start = max(0, idx - 100)
                    end = min(len(text), idx + 200)
                    evidence = text[start:end].strip()
                    finding = ParsedFinding(
                        category="unknown",
                        severity=severity,
                        description=evidence[:100],
                        evidence=evidence,
                        mitre_id="",
                        confidence=0.3,
                    )
                    findings.append(finding)
                    break

        return findings[:5]  # 限制数量


# ---------------------------------------------------------------------------
# Analysis Bridge
# ---------------------------------------------------------------------------


class AnalysisBridge:
    """Multi-LLM分析桥接器 - 连接分析器和LLM引擎"""

    # 分析步骤规划
    ANALYSIS_PLANS: Dict[str, List[AnalysisStep]] = {
        BinaryType.APK.value: [
            AnalysisStep(
                name="permission_analysis",
                template=PromptTemplate.PERMISSION_ANALYSIS,
                tier="screening",
            ),
            AnalysisStep(
                name="code_review",
                template=PromptTemplate.CODE_REVIEW,
                dependencies=["permission_analysis"],
                tier="standard",
            ),
            AnalysisStep(
                name="crypto_analysis",
                template=PromptTemplate.CRYPTO_ANALYSIS,
                tier="standard",
            ),
            AnalysisStep(
                name="network_analysis",
                template=PromptTemplate.NETWORK_ANALYSIS,
                tier="standard",
            ),
            AnalysisStep(
                name="behavior_analysis",
                template=PromptTemplate.BEHAVIOR_ANALYSIS,
                dependencies=["code_review"],
                tier="deep",
            ),
            AnalysisStep(
                name="obfuscation_analysis",
                template=PromptTemplate.OBFUSCATION_ANALYSIS,
                tier="standard",
            ),
            AnalysisStep(
                name="threat_assessment",
                template=PromptTemplate.THREAT_ASSESSMENT,
                dependencies=[
                    "permission_analysis",
                    "code_review",
                    "crypto_analysis",
                    "network_analysis",
                ],
                tier="standard",
            ),
        ],
        BinaryType.ELF.value: [
            AnalysisStep(
                name="threat_assessment",
                template=PromptTemplate.THREAT_ASSESSMENT,
                tier="screening",
            ),
            AnalysisStep(
                name="vulnerability_scan",
                template=PromptTemplate.VULNERABILITY_SCAN,
                dependencies=["threat_assessment"],
                tier="standard",
            ),
            AnalysisStep(
                name="behavior_analysis",
                template=PromptTemplate.BEHAVIOR_ANALYSIS,
                tier="standard",
            ),
            AnalysisStep(
                name="code_review",
                template=PromptTemplate.CODE_REVIEW,
                dependencies=["threat_assessment"],
                tier="standard",
            ),
            AnalysisStep(
                name="crypto_analysis",
                template=PromptTemplate.CRYPTO_ANALYSIS,
                tier="deep",
            ),
        ],
        BinaryType.PE.value: [
            AnalysisStep(
                name="threat_assessment",
                template=PromptTemplate.THREAT_ASSESSMENT,
                tier="screening",
            ),
            AnalysisStep(
                name="obfuscation_analysis",
                template=PromptTemplate.OBFUSCATION_ANALYSIS,
                tier="standard",
            ),
            AnalysisStep(
                name="vulnerability_scan",
                template=PromptTemplate.VULNERABILITY_SCAN,
                dependencies=["obfuscation_analysis"],
                tier="standard",
            ),
            AnalysisStep(
                name="behavior_analysis",
                template=PromptTemplate.BEHAVIOR_ANALYSIS,
                tier="standard",
            ),
            AnalysisStep(
                name="network_analysis",
                template=PromptTemplate.NETWORK_ANALYSIS,
                tier="deep",
            ),
        ],
        BinaryType.MACHO.value: [
            AnalysisStep(
                name="threat_assessment",
                template=PromptTemplate.THREAT_ASSESSMENT,
                tier="screening",
            ),
            AnalysisStep(
                name="code_review",
                template=PromptTemplate.CODE_REVIEW,
                dependencies=["threat_assessment"],
                tier="standard",
            ),
            AnalysisStep(
                name="permission_analysis",
                template=PromptTemplate.PERMISSION_ANALYSIS,
                tier="standard",
            ),
            AnalysisStep(
                name="vulnerability_scan",
                template=PromptTemplate.VULNERABILITY_SCAN,
                dependencies=["code_review"],
                tier="standard",
            ),
            AnalysisStep(
                name="behavior_analysis",
                template=PromptTemplate.BEHAVIOR_ANALYSIS,
                tier="deep",
            ),
        ],
        BinaryType.DOTNET.value: [
            AnalysisStep(
                name="obfuscation_analysis",
                template=PromptTemplate.OBFUSCATION_ANALYSIS,
                tier="screening",
            ),
            AnalysisStep(
                name="code_review",
                template=PromptTemplate.CODE_REVIEW,
                dependencies=["obfuscation_analysis"],
                tier="standard",
            ),
            AnalysisStep(
                name="vulnerability_scan",
                template=PromptTemplate.VULNERABILITY_SCAN,
                tier="standard",
            ),
            AnalysisStep(
                name="behavior_analysis",
                template=PromptTemplate.BEHAVIOR_ANALYSIS,
                tier="standard",
            ),
            AnalysisStep(
                name="crypto_analysis",
                template=PromptTemplate.CRYPTO_ANALYSIS,
                tier="deep",
            ),
        ],
    }

    def __init__(self, orchestrator: Any = None) -> None:
        """
        Args:
            orchestrator: AnalysisOrchestrator实例(可选，None用于测试)
        """
        self.orchestrator = orchestrator
        self.parser = LLMResponseParser()
        self._stats = {
            "total_steps": 0,
            "completed_steps": 0,
            "total_findings": 0,
            "orchestrator_calls": 0,
        }

    def build_prompt(self, template: PromptTemplate, context: AnalysisContext) -> str:
        """构建分析prompt"""
        prompt_template = PROMPT_TEMPLATES.get(template, "")
        if not prompt_template:
            return ""

        file_info_str = "\n".join(f"  {k}: {v}" for k, v in (context.file_info or {}).items())

        static_results_str = json.dumps(context.static_results or {}, indent=2)[:2000]

        previous_str = "\n".join(
            f"  - {f.get('description', 'finding')}" for f in context.previous_findings[:5]
        )
        if not previous_str:
            previous_str = "  (none)"

        prompt = prompt_template.format(
            binary_type=context.binary_type,
            file_info=file_info_str or "(none)",
            static_results=static_results_str or "(none)",
            previous_findings=previous_str,
        )

        return prompt

    def build_analysis_plan(self, context: AnalysisContext) -> List[AnalysisStep]:
        """根据binary_type和analysis_depth自动规划分析步骤"""
        plans = self.ANALYSIS_PLANS.get(context.binary_type, [])

        # 按照analysis_depth过滤
        if context.analysis_depth == AnalysisDepth.QUICK.value:
            # 只执行screening和第一个standard
            filtered = []
            standard_seen = False
            for step in plans:
                if step.tier == "screening":
                    filtered.append(step)
                elif step.tier == "standard" and not standard_seen:
                    filtered.append(step)
                    standard_seen = True
            return filtered if filtered else plans[:1]

        if context.analysis_depth == AnalysisDepth.DEEP.value:
            # 执行所有步骤
            return plans

        # standard: 执行screening + standard
        return [s for s in plans if s.tier in ("screening", "standard")]

    async def execute_step(self, step: AnalysisStep, context: AnalysisContext) -> StepResult:
        """执行单个分析步骤"""
        result = StepResult(
            step_name=step.name,
            findings=[],
            risk_score=0.0,
            summary="",
            model_responses=[],
            consensus_strength="weak",
        )

        # 构建prompt
        prompt = self.build_prompt(step.template, context)
        if not prompt:
            return result

        # 调用orchestrator或返回空结果
        if self.orchestrator is None:
            # 测试模式：返回空结果
            return result

        try:
            self._stats["orchestrator_calls"] += 1
            # 调用orchestrator执行分析（≥3个LLM交叉验证）
            triplecheck_result = await self.orchestrator.triplecheck(
                prompt=prompt,
                task_type=step.name,
                content=json.dumps(context.static_results or {}),
            )

            # 解析findings
            findings: List[ParsedFinding] = []
            if triplecheck_result.consensus_findings:
                for f in triplecheck_result.consensus_findings:
                    finding = ParsedFinding(
                        category=f.finding_type,
                        severity=f.severity.lower(),
                        description=f.description,
                        evidence=", ".join(f.evidence) if f.evidence else "",
                        mitre_id="",
                        confidence=f.confidence,
                        cwe_id=f.cwe_id,
                    )
                    findings.append(finding)

            # 提取summary和risk_score
            summary = triplecheck_result.consensus_output
            risk_score = (
                sum(f.confidence for f in findings) / len(findings) if findings else 0.0
            ) * 10.0

            result.findings = findings
            result.summary = summary
            result.risk_score = min(10.0, risk_score)
            result.consensus_strength = (
                "strong"
                if triplecheck_result.consensus_confidence > 0.8
                else ("moderate" if triplecheck_result.consensus_confidence > 0.6 else "weak")
            )
            result.model_responses = [
                {
                    "model": r.model_name,
                    "provider": r.provider,
                    "confidence": r.confidence,
                }
                for r in triplecheck_result.individual_results
            ]

        except Exception as e:
            logger.warning(f"Step {step.name} execution failed: {e}")

        return result

    async def run_analysis(self, context: AnalysisContext) -> BridgeAnalysisResult:
        """执行完整分析流水线"""
        start_time = time.monotonic()

        # 1. 规划分析步骤
        plan = self.build_analysis_plan(context)
        self._stats["total_steps"] = len(plan)

        # 2. 按依赖顺序执行
        completed: Dict[str, StepResult] = {}
        current_findings: List[Dict[str, Any]] = []

        for step in plan:
            # 检查依赖
            if step.dependencies and not all(dep in completed for dep in step.dependencies):
                # 依赖未完成，跳过
                continue

            # 更新context with previous findings
            context.previous_findings = current_findings

            # 执行步骤
            step_result = await self.execute_step(step, context)
            completed[step.name] = step_result
            self._stats["completed_steps"] += 1

            # 累积findings
            for f in step_result.findings:
                current_findings.append(
                    {
                        "description": f.description,
                        "severity": f.severity,
                        "step": step.name,
                    }
                )

        # 3. 合并结果
        merged_findings = self._merge_findings(completed)
        mitre_techniques = self._extract_mitre_techniques(merged_findings)
        risk_score = self._compute_risk_score(merged_findings)

        # 4. 生成摘要
        summary = self._generate_summary(merged_findings, len(plan))

        elapsed = (time.monotonic() - start_time) * 1000

        result = BridgeAnalysisResult(
            binary_type=context.binary_type,
            total_steps=len(plan),
            completed_steps=self._stats["completed_steps"],
            findings=merged_findings,
            risk_score=risk_score,
            mitre_techniques=mitre_techniques,
            summary=summary,
            step_results=list(completed.values()),
            analysis_plan=plan,
        )

        self._stats["total_findings"] = len(merged_findings)
        logger.info(
            f"Analysis complete: binary_type={context.binary_type} "
            f"steps={self._stats['completed_steps']}/{len(plan)} "
            f"findings={len(merged_findings)} "
            f"risk_score={risk_score:.1f} "
            f"time={elapsed:.0f}ms"
        )

        return result

    def merge_step_results(self, results: List[StepResult]) -> BridgeAnalysisResult:
        """合并多步骤结果"""
        all_findings = self._merge_findings({f"step_{i}": r for i, r in enumerate(results)})
        mitre_techniques = self._extract_mitre_techniques(all_findings)
        risk_score = self._compute_risk_score(all_findings)
        summary = self._generate_summary(all_findings, len(results))

        return BridgeAnalysisResult(
            binary_type="unknown",
            total_steps=len(results),
            completed_steps=len(results),
            findings=all_findings,
            risk_score=risk_score,
            mitre_techniques=mitre_techniques,
            summary=summary,
            step_results=results,
        )

    def get_stats(self) -> Dict[str, Any]:
        """返回桥接器统计"""
        return {
            "total_steps_planned": self._stats["total_steps"],
            "completed_steps": self._stats["completed_steps"],
            "total_findings": self._stats["total_findings"],
            "orchestrator_calls": self._stats["orchestrator_calls"],
            "parser_available": self.parser is not None,
            "has_orchestrator": self.orchestrator is not None,
        }

    # --- Internal helpers ---

    def _merge_findings(self, completed: Dict[str, StepResult]) -> List[ParsedFinding]:
        """合并多步骤findings，去重并校准置信度"""
        seen: Dict[str, ParsedFinding] = {}

        for step_result in completed.values():
            for finding in step_result.findings:
                key = f"{finding.category}:{finding.severity}:{finding.description[:50]}"

                if key in seen:
                    # 提升置信度
                    seen[key].confidence = min(1.0, seen[key].confidence + 0.1)
                else:
                    seen[key] = finding

        return sorted(
            seen.values(),
            key=lambda f: (
                {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(f.severity, 0),
                f.confidence,
            ),
            reverse=True,
        )

    def _extract_mitre_techniques(self, findings: List[ParsedFinding]) -> List[str]:
        """从findings中提取MITRE技术"""
        techniques = set()
        for f in findings:
            if f.mitre_id and LLMResponseParser.validate_mitre_id(f.mitre_id):
                techniques.add(f.mitre_id)
        return sorted(techniques)

    def _compute_risk_score(self, findings: List[ParsedFinding]) -> float:
        """计算整体风险分数(0-10)"""
        if not findings:
            return 0.0

        severity_weights = {
            "critical": 10,
            "high": 7,
            "medium": 4,
            "low": 2,
            "info": 0,
        }

        total_weight = sum(severity_weights.get(f.severity, 0) * f.confidence for f in findings)

        # 归一化到0-10
        avg_weight = total_weight / len(findings) if findings else 0.0
        return min(10.0, avg_weight)

    def _generate_summary(self, findings: List[ParsedFinding], total_steps: int) -> str:
        """生成分析摘要"""
        if not findings:
            return f"Analysis completed: {total_steps} steps executed, no security findings."

        critical_count = sum(1 for f in findings if f.severity == "critical")
        high_count = sum(1 for f in findings if f.severity == "high")
        medium_count = sum(1 for f in findings if f.severity == "medium")

        parts = [
            f"Analysis completed: {total_steps} steps executed.",
            f"Found {len(findings)} findings:",
        ]

        if critical_count > 0:
            parts.append(f"  - {critical_count} CRITICAL")
        if high_count > 0:
            parts.append(f"  - {high_count} HIGH")
        if medium_count > 0:
            parts.append(f"  - {medium_count} MEDIUM")

        if findings:
            top_findings = [f.description for f in findings[:3]]
            parts.append("Top findings:")
            for desc in top_findings:
                parts.append(f"  • {desc[:100]}")

        return "\n".join(parts)
