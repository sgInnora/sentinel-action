"""
AI增强漏洞发现系统
==================

基于AI的二进制漏洞自动发现和验证系统。

功能:
- 语义漏洞分析
- 深度学习漏洞检测
- 自动化PoC生成
- 漏洞可利用性评估
- 攻击链构建
"""

import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


class VulnSeverity(Enum):
    """漏洞严重性"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "info"


class VulnStage(Enum):
    """漏洞阶段"""

    DETECTION = "detection"
    VERIFICATION = "verification"
    EXPLOITATION = "exploitation"
    EXPLORED = "explored"


@dataclass
class VulnFinding:
    """漏洞发现"""

    id: str
    name: str
    description: str
    severity: VulnSeverity
    cwe_id: str
    location: Dict[str, Any]
    stage: VulnStage
    confidence: float  # 0.0 - 1.0
    evidence: List[str] = field(default_factory=list)
    remediation: str = ""
    exploitability: float = 0.0
    discovered_at: datetime = field(default_factory=datetime.now)


@dataclass
class ExploitPath:
    """攻击路径"""

    vuln_id: str
    steps: List[str]
    prerequisites: List[str]
    impact: str
    difficulty: str  # easy/medium/hard/expert


class AIVulnDiscovery:
    """
    AI驱动的漏洞发现系统

    使用AI模型分析二进制代码，识别潜在漏洞。
    """

    # 漏洞特征模式
    VULN_FEATURES = {
        "buffer_overflow": {
            "indicators": ["unbounded_copy", "missing_bounds", "unsafe_sprintf"],
            "assembly_hints": ["rep movs", "mov [", "loop without check"],
        },
        "integer_overflow": {
            "indicators": ["unchecked_arithmetic", "signed_unsigned", "size_calculation"],
            "assembly_hints": ["add", "mul", "sub without check"],
        },
        "use_after_free": {
            "indicators": ["dangling_pointer", "late_free", "async_free"],
            "assembly_hints": ["call free", "later mov from same address"],
        },
        "race_condition": {
            "indicators": ["toctou", "check_then_use", "concurrent_access"],
            "assembly_hints": ["access", "stat", "open in sequence"],
        },
        "command_injection": {
            "indicators": ["system_call", "exec_family", "shell_escape"],
            "assembly_hints": ["call system", "call exec", "popen"],
        },
        "path_traversal": {
            "indicators": ["file_path_concat", "unsanitized_path", "dotdot"],
            "assembly_hints": ["fopen", "open with user path"],
        },
        "format_string": {
            "indicators": ["printf_user_input", "user_format", "printf_no_format"],
            "assembly_hints": ["call printf", "call sprintf"],
        },
        "crypto_weak": {
            "indicators": ["hardcoded_key", "weak_cipher", "ecb_mode"],
            "assembly_hints": ["AES", "DES", "MD5 constants"],
        },
    }

    def __init__(self, llm_client: Optional[Any] = None) -> None:
        self.llm = llm_client

    async def discover(
        self, binary_data: bytes, disassembly: List[Dict], decompiled_code: str = ""
    ) -> List[VulnFinding]:
        """
        发现漏洞

        Args:
            binary_data: 二进制数据
            disassembly: 反汇编结果
            decompiled_code: 反编译代码

        Returns:
            发现的漏洞列表
        """
        findings = []

        # 1. 模式匹配发现
        pattern_findings = await self._pattern_matching(disassembly)
        findings.extend(pattern_findings)

        # 2. AI语义分析
        ai_findings = await self._ai_semantic_analysis(disassembly, decompiled_code)
        findings.extend(ai_findings)

        # 3. 数据流分析
        dataflow_findings = await self._dataflow_analysis(disassembly)
        findings.extend(dataflow_findings)

        # 4. 控制流分析
        controlflow_findings = await self._controlflow_analysis(disassembly)
        findings.extend(controlflow_findings)

        # 去重和排序
        findings = self._deduplicate_and_rank(findings)

        return findings

    async def _pattern_matching(self, disassembly: List[Dict]) -> List[VulnFinding]:
        """基于模式的漏洞发现"""
        findings = []

        for vuln_type, features in self.VULN_FEATURES.items():
            # 检查汇编特征
            for hint in features["assembly_hints"]:
                for inst in disassembly:
                    mnemonic = inst.get("mnemonic", "").lower()
                    op_str = inst.get("op_str", "").lower()

                    if hint.lower() in mnemonic or hint.lower() in op_str:
                        finding = VulnFinding(
                            id=hashlib.md5(  # nosec B324
                                f"{vuln_type}_{inst.get('address', 0)}".encode()
                            ).hexdigest()[:12],
                            name=vuln_type.replace("_", " ").title(),
                            description=f"Potential {vuln_type} detected",
                            severity=self._assess_severity(vuln_type),
                            cwe_id=self._get_cwe(vuln_type),
                            location={
                                "address": inst.get("address"),
                                "function": inst.get("function", "unknown"),
                            },
                            stage=VulnStage.DETECTION,
                            confidence=0.7,
                            evidence=[f"Assembly pattern: {hint}"],
                        )
                        findings.append(finding)

        return findings

    async def _ai_semantic_analysis(
        self, disassembly: List[Dict], decompiled_code: str
    ) -> List[VulnFinding]:
        """AI语义分析"""
        if not self.llm:
            return []

        # 构建分析prompt
        prompt = self._build_semantic_prompt(disassembly, decompiled_code)

        try:
            # 调用LLM分析
            result = await self.llm.generate(prompt)
            return self._parse_ai_findings(result)
        except Exception as e:
            logger.warning(f"AI analysis failed: {e}")
            return []

    def _build_semantic_prompt(self, disassembly: List[Dict], decompiled_code: str) -> str:
        """构建语义分析prompt"""
        # 取关键函数
        key_funcs = [inst for inst in disassembly[:100]]

        return f"""
分析以下二进制代码中的安全漏洞：

反汇编关键片段:
{
            chr(10).join(
                [
                    f"{inst.get('address', 0):#x}: {inst.get('mnemonic', '')} {inst.get('op_str', '')}"
                    for inst in key_funcs
                ]
            )
        }

反编译代码:
{decompiled_code[:2000]}

请识别:
1. 潜在的安全漏洞类型
2. 漏洞位置(地址/函数)
3. 漏洞原理
4. 严重性评估

以JSON数组格式输出:
[
  {{
    "type": "漏洞类型",
    "address": 0x地址,
    "function": "函数名",
    "severity": "critical/high/medium/low",
    "description": "描述",
    "confidence": 0.0-1.0
  }}
]
"""

    def _parse_ai_findings(self, result: str) -> List[VulnFinding]:
        """解析AI分析结果"""
        findings = []
        try:
            # 提取JSON
            data = json.loads(result)
            for item in data:
                finding = VulnFinding(
                    id=hashlib.md5(  # nosec B324
                        f"{item.get('type', 'unknown')}_{item.get('address', 0)}".encode()
                    ).hexdigest()[:12],
                    name=item.get("type", "Unknown"),
                    description=item.get("description", ""),
                    severity=VulnSeverity(item.get("severity", "medium")),
                    cwe_id=self._get_cwe(item.get("type", "")),
                    location={
                        "address": item.get("address"),
                        "function": item.get("function", "unknown"),
                    },
                    stage=VulnStage.DETECTION,
                    confidence=item.get("confidence", 0.5),
                )
                findings.append(finding)
        except Exception as e:
            logger.warning(f"Parse AI findings failed: {e}")

        return findings

    async def _dataflow_analysis(self, disassembly: List[Dict]) -> List[VulnFinding]:
        """数据流分析"""
        # 简化: 追踪危险函数调用
        dangerous_funcs = {
            "strcpy": "buffer_overflow",
            "strcat": "buffer_overflow",
            "sprintf": "buffer_overflow",
            "system": "command_injection",
            "exec": "command_injection",
            "popen": "command_injection",
            "printf": "format_string",
        }

        findings = []
        for inst in disassembly:
            mnemonic = inst.get("mnemonic", "").lower()
            op_str = inst.get("op_str", "").lower()

            for func, vuln_type in dangerous_funcs.items():
                if func in op_str:
                    finding = VulnFinding(
                        id=hashlib.md5(  # nosec B324
                            f"{vuln_type}_{inst.get('address', 0)}".encode()
                        ).hexdigest()[:12],
                        name=vuln_type.replace("_", " ").title(),
                        description=f"Dangerous function call: {func}",
                        severity=self._assess_severity(vuln_type),
                        cwe_id=self._get_cwe(vuln_type),
                        location={
                            "address": inst.get("address"),
                            "function": inst.get("function", "unknown"),
                        },
                        stage=VulnStage.DETECTION,
                        confidence=0.6,
                        evidence=[f"Call to dangerous function: {func}"],
                    )
                    findings.append(finding)

        return findings

    async def _controlflow_analysis(self, disassembly: List[Dict]) -> List[VulnFinding]:
        """控制流分析"""
        # 简化: 检测危险的跳转模式
        findings = []

        # 检测无界循环可能导致DoS
        loop_count = 0
        for inst in disassembly:
            mnemonic = inst.get("mnemonic", "").lower()
            if mnemonic in ["loop", "jmp"]:
                loop_count += 1
                if loop_count > 1000:
                    findings.append(
                        VulnFinding(
                            id=hashlib.md5(
                                f"infinite_loop_{inst.get('address')}".encode()
                            ).hexdigest()[:12],  # nosec B324
                            name="Potential Infinite Loop",
                            description="Detected potential infinite loop",
                            severity=VulnSeverity.MEDIUM,
                            cwe_id="CWE-835",
                            location={"address": inst.get("address")},
                            stage=VulnStage.DETECTION,
                            confidence=0.5,
                        )
                    )
                    break

        return findings

    def _deduplicate_and_rank(self, findings: List[VulnFinding]) -> List[VulnFinding]:
        """去重和排序"""
        seen = set()
        unique = []

        for f in findings:
            key = f"{f.name}_{f.location.get('address')}"
            if key not in seen:
                seen.add(key)
                unique.append(f)

        # 按严重性和置信度排序
        severity_order = {
            VulnSeverity.CRITICAL: 0,
            VulnSeverity.HIGH: 1,
            VulnSeverity.MEDIUM: 2,
            VulnSeverity.LOW: 3,
        }

        return sorted(unique, key=lambda x: (severity_order[x.severity], -x.confidence))

    def _assess_severity(self, vuln_type: str) -> VulnSeverity:
        """评估严重性"""
        critical = {"buffer_overflow", "command_injection", "format_string"}
        high = {"integer_overflow", "use_after_free", "race_condition", "path_traversal"}
        medium = {"weak_crypto", "double_free", "null_pointer"}
        low = {"info_disclosure", "timing"}

        if vuln_type in critical:
            return VulnSeverity.CRITICAL
        if vuln_type in high:
            return VulnSeverity.HIGH
        if vuln_type in medium:
            return VulnSeverity.MEDIUM
        return VulnSeverity.LOW

    def _get_cwe(self, vuln_type: str) -> str:
        """获取CWE ID"""
        cwe_map = {
            "buffer_overflow": "CWE-121",
            "integer_overflow": "CWE-190",
            "use_after_free": "CWE-416",
            "command_injection": "CWE-78",
            "format_string": "CWE-134",
            "path_traversal": "CWE-22",
            "race_condition": "CWE-367",
            "weak_crypto": "CWE-327",
        }
        return cwe_map.get(vuln_type, "CWE-000")


class ExploitChainBuilder:
    """
    攻击链构建器

    将多个漏洞组合成可利用的攻击链。
    """

    def __init__(self) -> None:
        self.chains: List[ExploitPath] = []

    def build_chain(self, vulnerabilities: List[VulnFinding]) -> List[ExploitPath]:
        """构建攻击链"""
        chains = []

        # 按阶段排序
        for vuln in vulnerabilities:
            if vuln.confidence < 0.5:
                continue

            # 为每个漏洞构建攻击路径
            chain = ExploitPath(
                vuln_id=vuln.id,
                steps=self._generate_steps(vuln),
                prerequisites=self._get_prerequisites(vuln),
                impact=self._assess_impact(vuln),
                difficulty=self._assess_difficulty(vuln),
            )
            chains.append(chain)

        return chains

    def _generate_steps(self, vuln: VulnFinding) -> List[str]:
        """生成攻击步骤"""
        steps_map = {
            "buffer_overflow": [
                "1. 溢出缓冲区覆盖返回地址",
                "2. 跳转到ROP链",
                '3. 调用system("/bin/sh")',
            ],
            "command_injection": ["1. 构造恶意命令参数", "2. 触发system/exec调用", "3. 获取shell"],
            "use_after_free": ["1. 分配对象A", "2. 释放对象A", "3. 使用对象A触发代码执行"],
        }
        return steps_map.get(vuln.name.lower(), ["Generic exploitation steps"])

    def _get_prerequisites(self, vuln: VulnFinding) -> List[str]:
        """获取前置条件"""
        prereqs = {
            "buffer_overflow": ["知道偏移量", "绕过canary(如果存在)"],
            "command_injection": ["可控输入点"],
            "use_after_free": ["喷射技术", "内存布局控制"],
        }
        return prereqs.get(vuln.name.lower(), [])

    def _assess_impact(self, vuln: VulnFinding) -> str:
        """评估影响"""
        if vuln.severity == VulnSeverity.CRITICAL:
            return "完全控制 - 获取shell权限"
        if vuln.severity == VulnSeverity.HIGH:
            return "代码执行 - 敏感数据访问"
        if vuln.severity == VulnSeverity.MEDIUM:
            return "有限权限 - DoS或信息泄露"
        return "低影响 - 信息收集"

    def _assess_difficulty(self, vuln: VulnFinding) -> str:
        """评估难度"""
        if vuln.severity == VulnSeverity.CRITICAL:
            return "medium" if vuln.confidence > 0.7 else "hard"
        return "easy"


# 便捷函数
async def discover_vulnerabilities(
    binary_data: bytes,
    disassembly: List[Dict],
    decompiled_code: str = "",
    llm_client: Optional[Any] = None,
) -> Tuple[List[VulnFinding], List[ExploitPath]]:
    """
    便捷函数: 发现漏洞并构建攻击链

    Args:
        binary_data: 二进制数据
        disassembly: 反汇编
        decompiled_code: 反编译代码
        llm_client: LLM客户端

    Returns:
        (漏洞列表, 攻击链列表)
    """
    discoverer = AIVulnDiscovery(llm_client)

    # 发现漏洞
    vulnerabilities = await discoverer.discover(binary_data, disassembly, decompiled_code)

    # 构建攻击链
    builder = ExploitChainBuilder()
    chains = builder.build_chain(vulnerabilities)

    return vulnerabilities, chains


__all__ = [
    "VulnSeverity",
    "VulnStage",
    "VulnFinding",
    "ExploitPath",
    "AIVulnDiscovery",
    "ExploitChainBuilder",
    "discover_vulnerabilities",
]
