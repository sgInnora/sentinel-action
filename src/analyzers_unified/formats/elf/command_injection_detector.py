#!/usr/bin/env python3
"""
命令注入检测器
==============

检测二进制中的命令注入漏洞，包括shell命令执行、
环境变量注入和不安全的函数调用。

支持检测：
- system()、popen()、exec*()调用
- 用户输入拼接命令字符串
- Shell元字符的使用（;, |, &, >, <等）
- 环境变量注入（PATH、LD_PRELOAD等）
- 动态链接库加载风险（dlopen）
- 不安全的参数传递

参考标准：
- CWE-78: Improper Neutralization of Special Elements used in an OS Command
- CWE-88: Argument Injection or Modification
- CWE-94: Improper Control of Generation of Code ('Code Injection')
- OWASP: Command Injection
- MITRE ATT&CK: Command and Scripting Interpreter
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from src.domain.types import Severity


logger = logging.getLogger(__name__)


# ─── Enums ────────────────────────────────────────────────────────────


class CommandInjectionType(Enum):
    """命令注入类型"""

    SYSTEM_CALL = "system_call"
    POPEN = "popen"
    EXEC = "exec"
    DLOPEN = "dlopen"
    SHELL_INVOCATION = "shell_invocation"
    ENV_INJECTION = "env_injection"


class InputSource(Enum):
    """输入来源"""

    ARGV = "argv"
    STDIN = "stdin"
    ENV = "env"
    FILE = "file"
    NETWORK = "network"
    UNKNOWN = "unknown"


class MitreTechnique(Enum):
    """MITRE ATT&CK技术"""

    T1059 = "T1059"  # Command and Scripting Interpreter
    T1547 = "T1547"  # Boot or Logon Initialization Scripts
    T1609 = "T1609"  # Container Administration Command
    T1651 = "T1651"  # Cloud Administration Command


# ─── Data Classes ────────────────────────────────────────────────────


@dataclass
class CommandInjection:
    """命令注入漏洞"""

    function_name: str
    location: int  # 二进制偏移
    input_source: InputSource
    severity: Severity
    cwe_id: str = "CWE-78"
    mitre_technique: MitreTechnique = MitreTechnique.T1059
    description: str = ""
    evidence: str = ""


@dataclass
class CmdInjectionResult:
    """命令注入分析结果"""

    injections: List[CommandInjection] = field(default_factory=list)
    dangerous_functions: Dict[str, int] = field(default_factory=dict)
    shell_invocations: List[Dict[str, Any]] = field(default_factory=list)
    environment_risks: List[Dict[str, Any]] = field(default_factory=list)
    total_risk_score: float = 0.0
    is_vulnerable: bool = False


# ─── Detection Patterns ────────────────────────────────────────────────

# 危险的命令执行函数
DANGEROUS_FUNCTIONS = {
    "system": {
        "signature": rb"system\s*\(",
        "args": 1,
        "severity": Severity.CRITICAL,
    },
    "popen": {
        "signature": rb"popen\s*\(",
        "args": 2,
        "severity": Severity.CRITICAL,
    },
    "execl": {
        "signature": rb"execl\s*\(",
        "args": -1,  # 可变参数
        "severity": Severity.HIGH,
    },
    "execle": {
        "signature": rb"execle\s*\(",
        "args": -1,
        "severity": Severity.HIGH,
    },
    "execlp": {
        "signature": rb"execlp\s*\(",
        "args": -1,
        "severity": Severity.HIGH,
    },
    "execv": {
        "signature": rb"execv\s*\(",
        "args": 2,
        "severity": Severity.MEDIUM,
    },
    "execve": {
        "signature": rb"execve\s*\(",
        "args": 3,
        "severity": Severity.MEDIUM,
    },
    "execvp": {
        "signature": rb"execvp\s*\(",
        "args": 2,
        "severity": Severity.MEDIUM,
    },
    "execvpe": {
        "signature": rb"execvpe\s*\(",
        "args": 3,
        "severity": Severity.MEDIUM,
    },
    "dlopen": {
        "signature": rb"dlopen\s*\(",
        "args": 2,
        "severity": Severity.HIGH,
    },
    "system_v": {
        "signature": rb"system\s*\(\s*.*%s",  # system with format string
        "args": 1,
        "severity": Severity.CRITICAL,
    },
}

# Shell元字符
SHELL_METACHARACTERS = {
    ";": "command_separator",
    "|": "pipe",
    "&": "background_execution",
    ">": "output_redirection",
    "<": "input_redirection",
    "`": "command_substitution",
    "$": "variable_expansion",
    "$(": "command_substitution_modern",
    "||": "logical_or",
    "&&": "logical_and",
    "\n": "newline_execution",
}

# 危险的环境变量
DANGEROUS_ENVIRONMENT_VARS = {
    "LD_PRELOAD": "Library preloading",
    "LD_LIBRARY_PATH": "Library path injection",
    "PATH": "Executable path injection",
    "PYTHONPATH": "Python path injection",
    "IFS": "Internal Field Separator",
    "SHELL": "Shell selection",
    "HOME": "Home directory manipulation",
}

# 输入来源标记
INPUT_SOURCE_MARKERS = {
    InputSource.ARGV: [
        rb"argv\[",
        rb"argc",
        rb"\*argv",
    ],
    InputSource.STDIN: [
        rb"stdin",
        rb"fgets",
        rb"scanf",
        rb"gets",
        rb"read",
    ],
    InputSource.ENV: [
        rb"getenv",
        rb"environ",
        rb"putenv",
    ],
    InputSource.NETWORK: [
        rb"recv",
        rb"recvfrom",
        rb"socket",
        rb"connect",
    ],
    InputSource.FILE: [
        rb"fopen",
        rb"open",
        rb"read\(",
    ],
}


# ─── Command Injection Detector ────────────────────────────────────────


class CommandInjectionDetector:
    """命令注入检测器"""

    def __init__(self) -> None:
        """初始化检测器"""
        self.dangerous_patterns = {
            func: re.compile(info["signature"]) for func, info in DANGEROUS_FUNCTIONS.items()
        }

    def analyze(
        self,
        disasm_content: str,
        strings: Optional[List[str]] = None,
    ) -> CmdInjectionResult:
        """
        完整的命令注入分析

        Args:
            disasm_content: 反汇编内容或二进制数据
            strings: 提取的字符串

        Returns:
            CmdInjectionResult: 分析结果
        """
        result = CmdInjectionResult()

        try:
            # 转换内容
            if isinstance(disasm_content, bytes):
                binary_content = disasm_content
                disasm_str = disasm_content.decode("latin1", errors="ignore")
            else:
                binary_content = disasm_content.encode("latin1", errors="ignore")
                disasm_str = disasm_content

            # 检测危险函数
            injections = self.detect_command_injections(binary_content, disasm_str)
            result.injections = injections

            # 统计危险函数使用
            result.dangerous_functions = self.count_dangerous_functions(binary_content)

            # 检测Shell调用
            shells = self.detect_shell_invocations(disasm_str, strings or [])
            result.shell_invocations = shells

            # 检测环境变量风险
            env_risks = self.detect_environment_risks(binary_content, disasm_str)
            result.environment_risks = env_risks

            # 计算总体风险评分
            result.total_risk_score = self.calculate_risk_score(
                injections,
                shells,
                env_risks,
            )

            # 判断是否易受攻击
            result.is_vulnerable = result.total_risk_score >= 50.0

        except Exception as e:
            logger.error(f"命令注入检测失败: {e}")

        return result

    def detect_command_injections(
        self,
        binary_content: bytes,
        disasm_str: str,
    ) -> List[CommandInjection]:
        """
        检测命令注入漏洞

        Args:
            binary_content: 二进制数据
            disasm_str: 反汇编字符串

        Returns:
            命令注入列表
        """
        injections = []

        try:
            # 查找输入来源
            input_sources = self._find_input_sources(binary_content)

            # 检测每个危险函数
            for func_name, pattern in self.dangerous_patterns.items():
                matches = list(pattern.finditer(binary_content))

                for i, match in enumerate(matches):
                    # 检查是否有用户输入在附近
                    input_source = InputSource.UNKNOWN
                    for source, locations in input_sources.items():
                        for loc in locations:
                            if abs(match.start() - loc) < 1000:
                                input_source = source
                                break

                    severity = DANGEROUS_FUNCTIONS[func_name].get("severity", Severity.MEDIUM)

                    injections.append(
                        CommandInjection(
                            function_name=func_name,
                            location=match.start(),
                            input_source=input_source,
                            severity=severity,
                            description=f"{func_name}函数调用可能存在命令注入风险",
                            evidence=disasm_str[max(0, match.start() - 50) : match.start() + 100],
                        )
                    )

            # 限制结果
            injections = injections[:50]

        except Exception as e:
            logger.warning(f"命令注入检测失败: {e}")

        return injections

    def count_dangerous_functions(self, binary_content: bytes) -> Dict[str, int]:
        """
        统计危险函数使用次数

        Args:
            binary_content: 二进制数据

        Returns:
            函数使用统计
        """
        counts = {}

        for func_name, pattern in self.dangerous_patterns.items():
            matches = list(pattern.finditer(binary_content))
            if matches:
                counts[func_name] = len(matches)

        return counts

    def detect_shell_invocations(
        self,
        disasm_str: str,
        strings: List[str],
    ) -> List[Dict[str, Any]]:
        """
        检测Shell调用

        Args:
            disasm_str: 反汇编字符串
            strings: 提取的字符串

        Returns:
            Shell调用列表
        """
        invocations = []

        try:
            # 检查字符串中的Shell命令
            shell_indicators = ["/bin/sh", "/bin/bash", "sh", "bash", "cmd.exe", "powershell"]

            for string in strings:
                if any(indicator in string for indicator in shell_indicators):
                    invocations.append(
                        {
                            "type": "shell_path",
                            "value": string,
                            "severity": Severity.MEDIUM,
                            "description": f"检测到Shell路径: {string}",
                        }
                    )

            # 检查Shell元字符的使用
            for string in strings:
                for metachar, char_type in SHELL_METACHARACTERS.items():
                    if metachar in string and len(string) > 3:
                        # 避免过多的false positive
                        if not string.startswith("http"):
                            invocations.append(
                                {
                                    "type": "shell_metachar",
                                    "metachar": metachar,
                                    "string": string[:50],
                                    "severity": Severity.LOW,
                                    "description": f'检测到Shell元字符 "{metachar}" 在字符串中',
                                }
                            )

            # 检查system()调用带参数
            if "system" in disasm_str:
                invocations.append(
                    {
                        "type": "system_call",
                        "severity": Severity.HIGH,
                        "description": "检测到system()函数调用",
                    }
                )

            # 限制结果
            invocations = invocations[:30]

        except Exception as e:
            logger.warning(f"Shell调用检测失败: {e}")

        return invocations

    def detect_environment_risks(
        self,
        binary_content: bytes,
        disasm_str: str,
    ) -> List[Dict[str, Any]]:
        """
        检测环境变量风险

        Args:
            binary_content: 二进制数据
            disasm_str: 反汇编字符串

        Returns:
            环境风险列表
        """
        risks = []

        try:
            # 检查危险的环境变量
            for env_var, description in DANGEROUS_ENVIRONMENT_VARS.items():
                env_pattern = env_var.encode("latin1", errors="ignore")
                if env_pattern in binary_content:
                    risks.append(
                        {
                            "type": "environment_variable",
                            "variable": env_var,
                            "severity": Severity.HIGH,
                            "description": f"检测到环境变量 {env_var} 的使用: {description}",
                        }
                    )

            # 检查getenv()调用
            if b"getenv" in binary_content:
                risks.append(
                    {
                        "type": "getenv_call",
                        "severity": Severity.MEDIUM,
                        "description": "检测到getenv()调用，需要验证使用的环境变量",
                    }
                )

            # 检查putenv()调用
            if b"putenv" in binary_content:
                risks.append(
                    {
                        "type": "putenv_call",
                        "severity": Severity.MEDIUM,
                        "description": "检测到putenv()调用，可能存在环境变量操纵",
                    }
                )

            # 检查dlopen()调用（可能的库注入）
            if b"dlopen" in binary_content:
                risks.append(
                    {
                        "type": "dlopen_call",
                        "severity": Severity.CRITICAL,
                        "description": "检测到dlopen()调用，存在动态库注入风险",
                    }
                )

        except Exception as e:
            logger.warning(f"环境风险检测失败: {e}")

        return risks

    def _find_input_sources(self, binary_content: bytes) -> Dict[InputSource, List[int]]:
        """
        查找输入来源位置

        Args:
            binary_content: 二进制数据

        Returns:
            输入来源映射到位置列表
        """
        sources = {}

        for input_type, markers in INPUT_SOURCE_MARKERS.items():
            locations = []
            for marker in markers:
                matches = re.finditer(marker, binary_content)
                for match in matches:
                    locations.append(match.start())

            if locations:
                sources[input_type] = sorted(locations)

        return sources

    def calculate_risk_score(
        self,
        injections: List[CommandInjection],
        shells: List[Dict[str, Any]],
        env_risks: List[Dict[str, Any]],
    ) -> float:
        """
        计算总体风险评分 (0-100)

        Args:
            injections: 命令注入列表
            shells: Shell调用列表
            env_risks: 环境风险列表

        Returns:
            风险评分
        """
        score = 0.0

        # 命令注入计分
        critical_count = len([i for i in injections if i.severity == Severity.CRITICAL])
        high_count = len([i for i in injections if i.severity == Severity.HIGH])

        score += critical_count * 30
        score += high_count * 15

        # Shell调用计分
        system_calls = len([s for s in shells if s.get("type") == "system_call"])
        score += system_calls * 10

        # 环境风险计分
        env_critical = len([e for e in env_risks if e.get("severity") == Severity.CRITICAL])
        env_high = len([e for e in env_risks if e.get("severity") == Severity.HIGH])

        score += env_critical * 25
        score += env_high * 10

        return min(100.0, score)

    def get_summary(self, result: CmdInjectionResult) -> Dict[str, Any]:
        """
        获取分析摘要

        Args:
            result: 分析结果

        Returns:
            摘要字典
        """
        critical_count = len([i for i in result.injections if i.severity == Severity.CRITICAL])

        return {
            "total_injections": len(result.injections),
            "critical_count": critical_count,
            "dangerous_functions": result.dangerous_functions,
            "shell_invocations": len(result.shell_invocations),
            "environment_risks": len(result.environment_risks),
            "risk_score": round(result.total_risk_score, 2),
            "is_vulnerable": result.is_vulnerable,
            "has_system_calls": "system" in result.dangerous_functions,
            "has_dlopen": "dlopen" in result.dangerous_functions,
        }
