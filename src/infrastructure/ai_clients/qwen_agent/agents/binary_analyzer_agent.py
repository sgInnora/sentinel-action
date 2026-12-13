#!/usr/bin/env python3
"""
二进制分析专家Agent
----------------

基于Qwen-Agent框架的专业二进制安全分析智能体，集成Radare2、Ghidra、GDB等工具。

作者: Claude
日期: 2025-05-29
"""

import asyncio
import json
import logging
import os
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Union


try:
    from qwen_agent import Agent
    from qwen_agent.tools import BaseTool

    QWEN_AGENT_AVAILABLE = True
except ImportError:
    QWEN_AGENT_AVAILABLE = False
    BaseTool = object  # 占位符

from ..config import QwenAgentConfig, QwenAgentType, QwenModelConfig
from ..manager import AnalysisTask, TaskResult


# 配置日志
logger = logging.getLogger(__name__)


class BinaryAnalyzerTool(BaseTool):
    """二进制分析工具"""

    name = "binary_analyzer"
    description = "对二进制文件进行深度安全分析，包括格式分析、反汇编、漏洞检测、恶意代码分析等"

    def __init__(self) -> None:
        super().__init__()
        self.analysis_count = 0

    def call(self, binary_path: str, analysis_level: str = "comprehensive") -> Dict[str, Any]:
        """qwen-agent框架要求的call方法"""
        return self.run(binary_path, analysis_level)

    def run(self, binary_path: str, analysis_level: str = "comprehensive") -> Dict[str, Any]:
        """
        执行二进制分析

        Args:
            binary_path: 二进制文件路径
            analysis_level: 分析级别 (basic, standard, deep, comprehensive)

        Returns:
            分析结果字典
        """
        self.analysis_count += 1

        try:
            # 执行多层次分析
            results = {
                "basic_info": {},
                "file_format": {},
                "disassembly": {},
                "vulnerability_analysis": {},
                "malware_detection": {},
                "radare2_analysis": {},
                "ghidra_analysis": {},
                "gdb_analysis": {},
                "security_assessment": {},
            }

            # 基础信息分析
            if analysis_level in ["basic", "standard", "deep", "comprehensive"]:
                results["basic_info"] = self._analyze_basic_info(binary_path)
                results["file_format"] = self._analyze_file_format(binary_path)

            # 反汇编分析
            if analysis_level in ["standard", "deep", "comprehensive"]:
                results["disassembly"] = self._analyze_disassembly(binary_path)

            # 深度分析
            if analysis_level in ["deep", "comprehensive"]:
                results["vulnerability_analysis"] = self._analyze_vulnerabilities(binary_path)
                results["malware_detection"] = self._detect_malware(binary_path)

            # 工具集成分析
            if analysis_level == "comprehensive":
                results["radare2_analysis"] = self._run_radare2_analysis(binary_path)
                results["ghidra_analysis"] = self._run_ghidra_analysis(binary_path)
                results["gdb_analysis"] = self._run_gdb_analysis(binary_path)

            # 安全评估汇总
            results["security_assessment"] = self._generate_security_assessment(results)

            return results

        except Exception as e:
            logger.error(f"二进制分析失败: {e}")
            return {
                "error": str(e),
                "error_type": type(e).__name__,
                "analysis_level": analysis_level,
                "binary_path": binary_path,
            }

    def _analyze_basic_info(self, binary_path: str) -> Dict[str, Any]:
        """分析基础信息"""
        try:
            # 文件基础信息
            stat = os.stat(binary_path)
            basic_info = {
                "file_path": binary_path,
                "file_size": stat.st_size,
                "file_size_mb": round(stat.st_size / (1024 * 1024), 2),
                "modification_time": stat.st_mtime,
                "permissions": oct(stat.st_mode)[-3:],
                "executable": bool(stat.st_mode & 0o111),
            }

            # 使用file命令获取文件类型
            try:
                result = subprocess.run(
                    ["file", "-b", binary_path], capture_output=True, text=True, timeout=10
                )
                if result.returncode == 0:
                    basic_info["file_type"] = result.stdout.strip()
            except Exception as e:
                basic_info["file_type_error"] = str(e)

            # 计算文件哈希
            try:
                import hashlib

                with open(binary_path, "rb") as f:
                    data = f.read()
                    basic_info["md5"] = hashlib.md5(data, usedforsecurity=False).hexdigest()
                    basic_info["sha1"] = hashlib.sha1(data, usedforsecurity=False).hexdigest()
                    basic_info["sha256"] = hashlib.sha256(data).hexdigest()
            except Exception as e:
                basic_info["hash_error"] = str(e)

            return basic_info

        except Exception as e:
            return {"error": f"基础信息分析失败: {e}"}

    def _analyze_file_format(self, binary_path: str) -> Dict[str, Any]:
        """分析文件格式"""
        try:
            format_info = {
                "format_type": "unknown",
                "architecture": "unknown",
                "endianness": "unknown",
                "entry_point": None,
                "sections": [],
                "imports": [],
                "exports": [],
            }

            # 使用readelf分析ELF文件
            if self._is_elf_file(binary_path):
                format_info.update(self._analyze_elf_format(binary_path))

            # 使用objdump分析
            try:
                result = subprocess.run(
                    ["objdump", "-f", binary_path], capture_output=True, text=True, timeout=30
                )
                if result.returncode == 0:
                    format_info["objdump_info"] = result.stdout
            except Exception as e:
                format_info["objdump_error"] = str(e)

            return format_info

        except Exception as e:
            return {"error": f"文件格式分析失败: {e}"}

    def _is_elf_file(self, binary_path: str) -> bool:
        """检查是否为ELF文件"""
        try:
            with open(binary_path, "rb") as f:
                magic = f.read(4)
                return magic == b"\x7fELF"
        except Exception:
            return False

    def _analyze_elf_format(self, binary_path: str) -> Dict[str, Any]:
        """分析ELF格式"""
        elf_info = {}

        try:
            # 使用readelf获取ELF信息
            commands = {
                "header": ["readelf", "-h", binary_path],
                "sections": ["readelf", "-S", binary_path],
                "symbols": ["readelf", "-s", binary_path],
                "dynamic": ["readelf", "-d", binary_path],
            }

            for info_type, cmd in commands.items():
                try:
                    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                    if result.returncode == 0:
                        elf_info[f"{info_type}_info"] = result.stdout
                except Exception as e:
                    elf_info[f"{info_type}_error"] = str(e)

            # 解析架构信息
            if "header_info" in elf_info:
                header = elf_info["header_info"]
                if "x86-64" in header:
                    elf_info["architecture"] = "x86-64"
                elif "i386" in header:
                    elf_info["architecture"] = "i386"
                elif "ARM" in header:
                    elf_info["architecture"] = "ARM"

                if "little endian" in header:
                    elf_info["endianness"] = "little"
                elif "big endian" in header:
                    elf_info["endianness"] = "big"

            elf_info["format_type"] = "ELF"

        except Exception as e:
            elf_info["error"] = str(e)

        return elf_info

    def _analyze_disassembly(self, binary_path: str) -> Dict[str, Any]:
        """分析反汇编"""
        try:
            disasm_info = {
                "entry_point_disasm": "",
                "function_count": 0,
                "suspicious_patterns": [],
                "strings": [],
            }

            # 使用objdump进行反汇编
            try:
                result = subprocess.run(
                    [
                        "objdump",
                        "-d",
                        "--start-address=0x1000",
                        "--stop-address=0x2000",
                        binary_path,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                if result.returncode == 0:
                    disasm_info["entry_point_disasm"] = result.stdout[:5000]  # 限制输出大小
            except Exception as e:
                disasm_info["objdump_error"] = str(e)

            # 提取字符串
            try:
                result = subprocess.run(
                    ["strings", binary_path], capture_output=True, text=True, timeout=30
                )
                if result.returncode == 0:
                    strings = result.stdout.split("\n")
                    disasm_info["strings"] = [s for s in strings if len(s) > 3][:100]  # 限制数量
            except Exception as e:
                disasm_info["strings_error"] = str(e)

            # 检测可疑模式
            if disasm_info["strings"]:
                suspicious_keywords = [
                    "backdoor",
                    "keylog",
                    "password",
                    "secret",
                    "exploit",
                    "shellcode",
                    "payload",
                    "inject",
                    "hook",
                    "bypass",
                ]
                for string in disasm_info["strings"]:
                    for keyword in suspicious_keywords:
                        if keyword.lower() in string.lower():
                            disasm_info["suspicious_patterns"].append(
                                {"pattern": keyword, "string": string}
                            )

            return disasm_info

        except Exception as e:
            return {"error": f"反汇编分析失败: {e}"}

    def _analyze_vulnerabilities(self, binary_path: str) -> Dict[str, Any]:
        """分析漏洞"""
        try:
            vuln_info = {
                "stack_protection": False,
                "aslr_support": False,
                "nx_bit": False,
                "potential_vulnerabilities": [],
                "security_features": {},
            }

            # 检查安全特性
            try:
                # 使用checksec检查安全特性（如果可用）
                result = subprocess.run(
                    ["checksec", "--file", binary_path], capture_output=True, text=True, timeout=30
                )
                if result.returncode == 0:
                    vuln_info["checksec_output"] = result.stdout

                    # 解析checksec输出
                    output = result.stdout.lower()
                    vuln_info["stack_protection"] = "canary" in output and "enabled" in output
                    vuln_info["aslr_support"] = "pie" in output and "enabled" in output
                    vuln_info["nx_bit"] = "nx" in output and "enabled" in output
            except Exception as e:
                vuln_info["checksec_error"] = str(e)

            # 使用readelf检查安全特性
            try:
                result = subprocess.run(
                    ["readelf", "-l", binary_path], capture_output=True, text=True, timeout=30
                )
                if result.returncode == 0:
                    output = result.stdout
                    if "GNU_STACK" in output:
                        vuln_info["nx_bit"] = "RWE" not in output
                    if "GNU_RELRO" in output:
                        vuln_info["relro"] = True
            except Exception as e:
                vuln_info["readelf_error"] = str(e)

            # 基于字符串检测潜在漏洞
            strings = self._get_binary_strings(binary_path)
            dangerous_functions = [
                "strcpy",
                "strcat",
                "sprintf",
                "gets",
                "scanf",
                "system",
                "exec",
                "popen",
                "malloc",
                "free",
            ]

            for func in dangerous_functions:
                if any(func in s for s in strings):
                    vuln_info["potential_vulnerabilities"].append(
                        {
                            "type": "危险函数使用",
                            "function": func,
                            "description": f"检测到危险函数 {func} 的使用",
                        }
                    )

            return vuln_info

        except Exception as e:
            return {"error": f"漏洞分析失败: {e}"}

    def _detect_malware(self, binary_path: str) -> Dict[str, Any]:
        """检测恶意代码"""
        try:
            malware_info = {
                "is_suspicious": False,
                "indicators": [],
                "entropy": 0.0,
                "packed": False,
                "yara_matches": [],
            }

            # 计算文件熵
            try:
                entropy = self._calculate_entropy(binary_path)
                malware_info["entropy"] = entropy

                # 高熵可能表示加壳或加密
                if entropy > 7.5:
                    malware_info["packed"] = True
                    malware_info["indicators"].append("高文件熵值，可能加壳")
            except Exception as e:
                malware_info["entropy_error"] = str(e)

            # 检测可疑字符串
            strings = self._get_binary_strings(binary_path)
            suspicious_patterns = [
                "rat",
                "trojan",
                "virus",
                "worm",
                "backdoor",
                "keylogger",
                "stealer",
                "ransomware",
                "crypter",
                "inject",
                "shellcode",
                "exploit",
                "payload",
            ]

            for pattern in suspicious_patterns:
                if any(pattern.lower() in s.lower() for s in strings):
                    malware_info["indicators"].append(f"检测到可疑字符串: {pattern}")
                    malware_info["is_suspicious"] = True

            # 检测网络活动相关字符串
            network_indicators = ["http://", "https://", "ftp://", "tcp://", "socket", "connect"]
            network_count = sum(
                1 for pattern in network_indicators if any(pattern in s for s in strings)
            )

            if network_count > 3:
                malware_info["indicators"].append("检测到大量网络活动相关字符串")

            # 如果有指标，标记为可疑
            if malware_info["indicators"]:
                malware_info["is_suspicious"] = True

            return malware_info

        except Exception as e:
            return {"error": f"恶意代码检测失败: {e}"}

    def _run_radare2_analysis(self, binary_path: str) -> Dict[str, Any]:
        """运行Radare2分析"""
        try:
            r2_info = {
                "analysis_available": False,
                "functions": [],
                "imports": [],
                "strings": [],
                "analysis_summary": {},
            }

            # 检查radare2是否可用
            try:
                result = subprocess.run(["r2", "-v"], capture_output=True, text=True, timeout=10)
                if result.returncode == 0:
                    r2_info["radare2_version"] = result.stdout.strip()
                    r2_info["analysis_available"] = True
            except Exception:
                r2_info["error"] = "Radare2不可用"
                return r2_info

            # 运行基础分析
            try:
                # 创建r2 commands
                r2_commands = [
                    "aaa",  # 自动分析
                    "afl",  # 列出函数
                    "ii",  # 列出导入
                    "iz",  # 列出字符串
                    "q",  # 退出
                ]

                # 执行r2分析
                cmd = ["r2", "-q", "-c", ";".join(r2_commands), binary_path]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

                if result.returncode == 0:
                    r2_info["raw_output"] = result.stdout
                    # 这里可以解析r2输出，提取函数、导入等信息
                else:
                    r2_info["error"] = result.stderr

            except Exception as e:
                r2_info["execution_error"] = str(e)

            return r2_info

        except Exception as e:
            return {"error": f"Radare2分析失败: {e}"}

    def _run_ghidra_analysis(self, binary_path: str) -> Dict[str, Any]:
        """运行Ghidra分析"""
        try:
            ghidra_info = {
                "analysis_available": False,
                "decompilation": "",
                "functions": [],
                "analysis_summary": {},
            }

            # 集成现有的Ghidra分析器
            try:
                from src.analyzers_unified.core.ghidra_native.native_ghidra_analyzer import (
                    NativeGhidraAnalyzer,
                )

                analyzer = NativeGhidraAnalyzer()
                result = analyzer.analyze_file(binary_path)

                ghidra_info.update(
                    {
                        "analysis_available": True,
                        "functions": result.get("functions", []),
                        "decompilation": result.get("decompilation", ""),
                        "analysis_summary": result.get("summary", {}),
                        "ghidra_results": result,
                    }
                )

            except Exception as e:
                ghidra_info["error"] = f"Ghidra分析失败: {e}"

            return ghidra_info

        except Exception as e:
            return {"error": f"Ghidra分析失败: {e}"}

    def _run_gdb_analysis(self, binary_path: str) -> Dict[str, Any]:
        """运行GDB分析"""
        try:
            gdb_info = {
                "analysis_available": False,
                "debugging_info": {},
                "crash_analysis": {},
                "memory_analysis": {},
            }

            # 集成现有的GDB增强分析器
            try:
                from src.analyzers_unified.core.gdb_enhanced.enhanced_gdb_manager import (
                    EnhancedGDBManager,
                )

                gdb_manager = EnhancedGDBManager()

                # 启动GDB会话
                session_id = gdb_manager.start_session(binary_path)

                # 进行基础分析
                result = gdb_manager.analyze_binary(session_id)

                gdb_info.update(
                    {
                        "analysis_available": True,
                        "debugging_info": result.get("debugging_info", {}),
                        "memory_analysis": result.get("memory_analysis", {}),
                        "gdb_results": result,
                    }
                )

                # 清理会话
                gdb_manager.cleanup_session(session_id)

            except Exception as e:
                gdb_info["error"] = f"GDB分析失败: {e}"

            return gdb_info

        except Exception as e:
            return {"error": f"GDB分析失败: {e}"}

    def _get_binary_strings(self, binary_path: str) -> List[str]:
        """获取二进制文件中的字符串"""
        try:
            result = subprocess.run(
                ["strings", binary_path], capture_output=True, text=True, timeout=30
            )
            if result.returncode == 0:
                return [s.strip() for s in result.stdout.split("\n") if len(s.strip()) > 3]
            return []
        except Exception:
            return []

    def _calculate_entropy(self, binary_path: str) -> float:
        """计算文件熵"""
        try:
            import math
            from collections import Counter

            with open(binary_path, "rb") as f:
                data = f.read()

            if not data:
                return 0.0

            # 计算字节频率
            byte_counts = Counter(data)
            total_bytes = len(data)

            # 计算熵
            entropy = 0.0
            for count in byte_counts.values():
                probability = count / total_bytes
                if probability > 0:
                    entropy -= probability * math.log2(probability)

            return entropy

        except Exception:
            return 0.0

    def _generate_security_assessment(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """生成安全评估汇总"""
        assessment = {
            "overall_risk": "低",
            "risk_score": 0,
            "critical_issues": [],
            "recommendations": [],
            "tool_summary": {},
        }

        try:
            risk_factors = []

            # 漏洞分析风险
            vuln_analysis = results.get("vulnerability_analysis", {})
            if vuln_analysis and not vuln_analysis.get("error"):
                vuln_count = len(vuln_analysis.get("potential_vulnerabilities", []))
                risk_factors.append(vuln_count * 20)

                # 安全特性缺失
                if not vuln_analysis.get("stack_protection", True):
                    risk_factors.append(15)
                if not vuln_analysis.get("aslr_support", True):
                    risk_factors.append(15)
                if not vuln_analysis.get("nx_bit", True):
                    risk_factors.append(20)

            # 恶意代码检测风险
            malware_detection = results.get("malware_detection", {})
            if malware_detection and not malware_detection.get("error"):
                if malware_detection.get("is_suspicious", False):
                    risk_factors.append(40)
                if malware_detection.get("packed", False):
                    risk_factors.append(25)

                indicator_count = len(malware_detection.get("indicators", []))
                risk_factors.append(indicator_count * 10)

            # 反汇编分析风险
            disasm_analysis = results.get("disassembly", {})
            if disasm_analysis and not disasm_analysis.get("error"):
                suspicious_count = len(disasm_analysis.get("suspicious_patterns", []))
                risk_factors.append(suspicious_count * 15)

            # 计算总风险评分
            total_risk = sum(risk_factors)
            assessment["risk_score"] = min(total_risk, 100)

            # 风险等级
            if total_risk >= 70:
                assessment["overall_risk"] = "高"
            elif total_risk >= 40:
                assessment["overall_risk"] = "中"
            else:
                assessment["overall_risk"] = "低"

            # 收集关键问题
            critical_issues = []

            if malware_detection.get("is_suspicious"):
                critical_issues.append(
                    {
                        "type": "恶意代码指标",
                        "details": f"检测到 {len(malware_detection.get('indicators', []))} 个可疑指标",
                    }
                )

            if vuln_analysis.get("potential_vulnerabilities"):
                critical_issues.append(
                    {
                        "type": "潜在漏洞",
                        "details": f"发现 {len(vuln_analysis['potential_vulnerabilities'])} 个潜在漏洞",
                    }
                )

            if not vuln_analysis.get("stack_protection", True):
                critical_issues.append({"type": "安全特性缺失", "details": "缺少栈保护机制"})

            assessment["critical_issues"] = critical_issues

            # 生成建议
            recommendations = []
            if total_risk >= 40:
                recommendations.append("建议进行详细的安全审查")
            if malware_detection.get("is_suspicious"):
                recommendations.append("疑似恶意代码，建议隔离分析")
            if not vuln_analysis.get("stack_protection", True):
                recommendations.append("建议启用栈保护编译选项")

            assessment["recommendations"] = recommendations

            # 工具汇总
            assessment["tool_summary"] = {
                "radare2": (
                    "可用"
                    if results.get("radare2_analysis", {}).get("analysis_available")
                    else "不可用"
                ),
                "ghidra": (
                    "可用"
                    if results.get("ghidra_analysis", {}).get("analysis_available")
                    else "不可用"
                ),
                "gdb": (
                    "可用"
                    if results.get("gdb_analysis", {}).get("analysis_available")
                    else "不可用"
                ),
            }

        except Exception as e:
            assessment["error"] = f"安全评估生成失败: {e}"

        return assessment


class VulnerabilityDetectorTool(BaseTool):
    """漏洞检测工具"""

    name = "vulnerability_detector"
    description = "专门检测二进制文件中的安全漏洞"

    def call(self, binary_path: str) -> Dict[str, Any]:
        """qwen-agent框架要求的call方法"""
        return self.run(binary_path)

    def run(self, binary_path: str) -> Dict[str, Any]:
        """执行漏洞检测"""
        try:
            from src.analyzers_unified.core.security_rules import SecurityRulesEngine

            engine = SecurityRulesEngine()
            results = engine.scan_binary(binary_path)

            return {
                "vulnerabilities": results.get("vulnerabilities", []),
                "severity_distribution": self._count_by_severity(
                    results.get("vulnerabilities", [])
                ),
                "total_vulnerabilities": len(results.get("vulnerabilities", [])),
            }

        except Exception as e:
            return {"error": f"漏洞检测失败: {e}"}

    def _count_by_severity(self, vulnerabilities: List[Dict]) -> Dict[str, int]:
        """按严重程度统计漏洞"""
        severity_count = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        for vuln in vulnerabilities:
            severity = vuln.get("severity", "low").lower()
            if severity in severity_count:
                severity_count[severity] += 1

        return severity_count


class MalwareDetectorTool(BaseTool):
    """恶意代码检测工具"""

    name = "malware_detector"
    description = "检测二进制文件中的恶意代码特征"

    def call(self, binary_path: str) -> Dict[str, Any]:
        """qwen-agent框架要求的call方法"""
        return self.run(binary_path)

    def run(self, binary_path: str) -> Dict[str, Any]:
        """执行恶意代码检测"""
        try:
            detection_result = {
                "is_malicious": False,
                "confidence": 0.0,
                "indicators": [],
                "malware_type": "unknown",
                "family": "unknown",
            }

            # 基础恶意代码检测逻辑
            # 这里可以集成YARA规则、机器学习模型等

            # 简单的基于字符串的检测
            strings = self._get_strings(binary_path)
            malicious_indicators = [
                "backdoor",
                "trojan",
                "virus",
                "worm",
                "ransomware",
                "keylogger",
                "stealer",
                "crypter",
                "dropper",
                "loader",
            ]

            found_indicators = []
            for indicator in malicious_indicators:
                if any(indicator.lower() in s.lower() for s in strings):
                    found_indicators.append(indicator)

            if found_indicators:
                detection_result["is_malicious"] = True
                detection_result["confidence"] = min(len(found_indicators) * 0.2, 1.0)
                detection_result["indicators"] = found_indicators

            return detection_result

        except Exception as e:
            return {"error": f"恶意代码检测失败: {e}"}

    def _get_strings(self, binary_path: str) -> List[str]:
        """获取文件字符串"""
        try:
            import subprocess

            result = subprocess.run(
                ["strings", binary_path], capture_output=True, text=True, timeout=30
            )
            if result.returncode == 0:
                return result.stdout.split("\n")
            return []
        except Exception:
            return []


@dataclass
class BinaryAnalysisResult:
    """二进制分析结果"""

    success: bool
    binary_path: str
    analysis_level: str
    results: Dict[str, Any]
    execution_time: float
    agent_name: str = "二进制分析专家"


class BinaryAnalyzerAgent:
    """二进制分析专家Agent"""

    def __init__(self, config: Optional[QwenAgentConfig] = None) -> None:
        """
        初始化二进制分析Agent

        Args:
            config: Agent配置
        """
        self.config = config or self._get_default_config()
        self.tools = self._initialize_tools()
        self.agent = None

        # 统计信息
        self.stats = {
            "total_analyses": 0,
            "successful_analyses": 0,
            "failed_analyses": 0,
            "avg_execution_time": 0.0,
        }

        # 初始化Agent
        # 暂时禁用qwen-agent直接创建，使用自实现
        # if QWEN_AGENT_AVAILABLE:
        #     self._initialize_qwen_agent()

    def _get_default_config(self) -> QwenAgentConfig:
        """获取默认配置"""
        return QwenAgentConfig(
            agent_name="二进制分析专家",
            agent_type=QwenAgentType.BINARY_ANALYZER,
            model=QwenModelConfig.QWEN_MAX,
            temperature=0.2,
            max_tokens=8000,
            system_prompt="""你是一位专业的二进制安全分析专家。你的任务是对各种二进制文件进行深度安全分析和逆向工程。

你具备以下专业能力：
1. 文件格式分析：ELF、PE、Mach-O等格式的深度理解
2. 反汇编分析：汇编代码解读、控制流分析、数据流分析
3. 漏洞挖掘：缓冲区溢出、整数溢出、格式化字符串、UAF等漏洞检测
4. 恶意代码分析：病毒、木马、后门、Rootkit的识别和分析
5. 逆向工程：加壳脱壳、反混淆、算法还原
6. 动态分析：调试技术、内存分析、行为监控
7. 工具集成：熟练使用Radare2、Ghidra、GDB、IDA等工具

分析方法：
- 静态分析：文件结构、汇编代码、字符串分析
- 动态分析：运行时行为、内存状态、系统调用
- 混合分析：结合静态和动态分析的优势

输出要求：
- 提供详细的技术分析报告
- 准确识别安全漏洞并评估风险
- 给出具体的利用场景和防护建议
- 遵循CVE/CWE标准进行漏洞分类

请始终保持技术的准确性和分析的深度。""",
            tools=["binary_analyzer", "vulnerability_detector", "malware_detector"],
            capabilities=[
                "binary_analysis",
                "reverse_engineering",
                "vulnerability_detection",
                "malware_analysis",
            ],
        )

    def _initialize_tools(self) -> Dict[str, BaseTool]:
        """初始化工具"""
        return {
            "binary_analyzer": BinaryAnalyzerTool(),
            "vulnerability_detector": VulnerabilityDetectorTool(),
            "malware_detector": MalwareDetectorTool(),
        }

    def _initialize_qwen_agent(self) -> None:
        """初始化Qwen Agent"""
        try:
            from qwen_agent import Agent
            from qwen_agent.llm import get_chat_model

            # 模型配置
            model_config = {
                "model": self.config.model.value,
                "api_key": self.config.api_key,
                "base_url": self.config.api_base,
                "model_kwargs": {
                    "temperature": self.config.temperature,
                    "max_tokens": self.config.max_tokens,
                },
            }

            # 创建LLM
            llm = get_chat_model(model_config)

            # 创建Agent
            self.agent = Agent(
                llm=llm,
                name=self.config.agent_name,
                description=self.config.system_prompt,
                tools=list(self.tools.values()),
            )

            logger.info("二进制分析Agent初始化成功")

        except Exception as e:
            logger.error(f"二进制分析Agent初始化失败: {e}")

    async def analyze_binary(
        self, binary_path: str, analysis_level: str = "comprehensive", use_ai: bool = True
    ) -> BinaryAnalysisResult:
        """
        分析二进制文件

        Args:
            binary_path: 二进制文件路径
            analysis_level: 分析级别 (basic, standard, deep, comprehensive)
            use_ai: 是否使用AI增强分析

        Returns:
            二进制分析结果
        """
        start_time = time.time()
        self.stats["total_analyses"] += 1

        try:
            # 验证二进制文件
            if not os.path.exists(binary_path):
                raise FileNotFoundError(f"二进制文件不存在: {binary_path}")

            # 使用二进制分析工具
            binary_tool = self.tools["binary_analyzer"]
            analysis_results = binary_tool.run(binary_path, analysis_level)

            # 如果启用AI且Agent可用，进行AI增强分析
            if use_ai and self.agent:
                ai_prompt = self._build_ai_analysis_prompt(binary_path, analysis_results)
                ai_response = await self.agent.run(ai_prompt)
                analysis_results["ai_enhanced_analysis"] = ai_response

            execution_time = time.time() - start_time
            self.stats["successful_analyses"] += 1
            self._update_avg_execution_time(execution_time)

            return BinaryAnalysisResult(
                success=True,
                binary_path=binary_path,
                analysis_level=analysis_level,
                results=analysis_results,
                execution_time=execution_time,
                agent_name=self.config.agent_name,
            )

        except Exception as e:
            execution_time = time.time() - start_time
            self.stats["failed_analyses"] += 1
            self._update_avg_execution_time(execution_time)

            logger.error(f"二进制分析失败: {e}")

            return BinaryAnalysisResult(
                success=False,
                binary_path=binary_path,
                analysis_level=analysis_level,
                results={"error": str(e)},
                execution_time=execution_time,
                agent_name=self.config.agent_name,
            )

    def _build_ai_analysis_prompt(self, binary_path: str, analysis_results: Dict[str, Any]) -> str:
        """构建AI分析提示"""
        prompt = f"""
请对以下二进制文件分析结果进行专业的安全评估和解读：

二进制文件: {binary_path}

分析结果：
{json.dumps(analysis_results, indent=2, ensure_ascii=False)}

请提供：
1. 二进制文件类型和架构分析
2. 安全漏洞详细评估
3. 恶意代码风险分析
4. 逆向工程难度评估
5. 攻击向量和利用场景分析
6. 具体的安全加固建议
7. 工具分析结果的综合解读
8. 总体安全等级评定

请保持分析的技术深度和准确性，重点关注实际的安全威胁和利用可能性。
"""
        return prompt

    def _update_avg_execution_time(self, execution_time: float) -> None:
        """更新平均执行时间"""
        if self.stats["total_analyses"] == 1:
            self.stats["avg_execution_time"] = execution_time
        else:
            alpha = 0.1
            self.stats["avg_execution_time"] = (1 - alpha) * self.stats[
                "avg_execution_time"
            ] + alpha * execution_time

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        return {
            "agent_name": self.config.agent_name,
            "agent_type": self.config.agent_type.value,
            "statistics": self.stats,
            "success_rate": (
                self.stats["successful_analyses"] / max(self.stats["total_analyses"], 1)
            ),
            "tools": list(self.tools.keys()),
        }


# 创建全局二进制分析Agent实例
binary_analyzer_agent = BinaryAnalyzerAgent()
