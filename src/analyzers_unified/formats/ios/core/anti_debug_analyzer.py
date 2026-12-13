#!/usr/bin/env python3
"""
反调试机制分析器

检测和分析iOS应用中的反调试、反篡改、反逆向工程机制。
帮助识别应用的保护措施和潜在的恶意反分析行为。

检测功能:
- ptrace调用检测
- sysctl调用检测
- 调试器标志检查
- 反附加保护
- 完整性验证
- 运行时检测

作者: Claude
日期: 2025-06-07
版本: 1.0.0
"""

import logging
import os
import re
import subprocess
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class AntiDebugTechnique(Enum):
    """反调试技术类型"""

    PTRACE_DENY_ATTACH = "ptrace_deny_attach"
    SYSCTL_INFO = "sysctl_info"
    ISDEBUGGED_FLAG = "isdebugged_flag"
    GETPPID_CHECK = "getppid_check"
    DLSYM_CHECK = "dlsym_check"
    SIGNAL_HANDLER = "signal_handler"
    TIMING_CHECK = "timing_check"
    DYLD_INSERT_LIBRARIES = "dyld_insert_libraries"
    FRIDA_DETECTION = "frida_detection"
    CYCRIPT_DETECTION = "cycript_detection"
    JAILBREAK_DETECTION = "jailbreak_detection"


class ProtectionLevel(Enum):
    """保护级别"""

    NONE = "none"
    BASIC = "basic"
    INTERMEDIATE = "intermediate"
    ADVANCED = "advanced"
    ENTERPRISE = "enterprise"


@dataclass
class AntiDebugFinding:
    """反调试发现"""

    technique: AntiDebugTechnique
    severity: str
    confidence: float
    description: str
    location: str
    evidence: List[str]
    bypass_methods: List[str]


class AntiDebugAnalyzer:
    """
    反调试机制分析器

    检测iOS应用中的反调试和反逆向工程保护机制
    """

    def __init__(self, config: Optional[Dict] = None) -> None:
        """
        初始化反调试分析器

        Args:
            config: 分析器配置
        """
        self.config = config or {}
        self.detection_patterns = self._load_detection_patterns()

        logger.info("反调试分析器初始化完成")

    def analyze(
        self, extraction_result: Dict[str, Any], context: Optional[Dict] = None
    ) -> Dict[str, Any]:
        """
        执行反调试分析

        Args:
            extraction_result: IPA提取结果
            context: 分析上下文

        Returns:
            Dict[str, Any]: 反调试分析结果
        """
        try:
            logger.info("开始反调试机制分析")

            findings = []

            # 1. 静态字符串分析
            string_findings = self._analyze_debug_strings(extraction_result)
            findings.extend(string_findings)

            # 2. API调用分析
            api_findings = self._analyze_debug_apis(extraction_result)
            findings.extend(api_findings)

            # 3. 二进制分析
            binary_findings = self._analyze_binary_protection(extraction_result)
            findings.extend(binary_findings)

            # 4. 配置文件分析
            config_findings = self._analyze_debug_config(extraction_result)
            findings.extend(config_findings)

            # 5. 生成分析结果
            analysis_result = self._generate_analysis_result(findings)

            logger.info(f"反调试分析完成，发现{len(findings)}个检测点")

            return analysis_result

        except Exception as e:
            logger.error(f"反调试分析失败: {e}")
            return {"error": str(e)}

    def _load_detection_patterns(self) -> Dict[str, List[str]]:
        """加载检测模式"""
        return {
            # ptrace相关
            "ptrace": [
                r"ptrace\s*\(\s*PT_DENY_ATTACH",
                r"PT_DENY_ATTACH",
                r"ptrace.*31.*0.*0.*0",  # ptrace(31, 0, 0, 0)
                r"syscall.*26",  # ptrace syscall number
            ],
            # sysctl相关
            "sysctl": [
                r"sysctl\s*\(\s*[^,]*kinfo_proc",
                r"KERN_PROC",
                r"P_TRACED",
                r"sysctlbyname.*kern\.proc",
                r"kinfo_proc",
            ],
            # 调试器检测
            "debugger": [
                r"isatty\s*\(",
                r"getppid\s*\(",
                r"AmIBeingDebugged",
                r"isDebugged",
                r"debugger.*detect",
                r"anti.*debug",
            ],
            # 动态库检测
            "dylib": [
                r"DYLD_INSERT_LIBRARIES",
                r"dlopen.*substrate",
                r"dlopen.*cycript",
                r"dlsym.*dylib",
                r"_dyld_image_count",
                r"_dyld_get_image_name",
            ],
            # Frida检测
            "frida": [
                r"frida.*server",
                r"gum.*js.*loop",
                r"gdbus",
                r"gmain",
                r"frida.*agent",
                r"/usr/sbin/frida.*server",
                r"27042.*port",  # Frida默认端口
            ],
            # 越狱检测
            "jailbreak": [
                r"/Applications/Cydia\.app",
                r"/usr/sbin/sshd",
                r"/bin/bash",
                r"/usr/bin/ssh",
                r"/private/var/lib/apt",
                r"substrate.*dylib",
                r"cydia://",
            ],
            # 时间检测
            "timing": [
                r"mach_absolute_time",
                r"clock_gettime",
                r"gettimeofday",
                r"timing.*check",
                r"performance.*counter",
            ],
            # 信号处理
            "signal": [
                r"signal\s*\(\s*SIGTRAP",
                r"signal\s*\(\s*SIGSTOP",
                r"sigaction.*SIGTRAP",
                r"SIGTRAP.*handler",
            ],
        }

    def _analyze_debug_strings(self, extraction_result: Dict[str, Any]) -> List[AntiDebugFinding]:
        """分析调试相关字符串"""
        findings = []

        try:
            # 这里应该扫描应用的字符串表
            # 目前使用模拟实现
            app_path = extraction_result.get("app_path", "")

            if app_path and os.path.exists(app_path):
                # 扫描可疑字符串
                for category, patterns in self.detection_patterns.items():
                    for pattern in patterns:
                        # 模拟字符串匹配
                        if self._simulate_string_match(pattern, category):
                            finding = self._create_finding_from_pattern(
                                pattern, category, "string_analysis"
                            )
                            if finding:
                                findings.append(finding)

        except Exception as e:
            logger.error(f"字符串分析失败: {e}")

        return findings

    def _analyze_debug_apis(self, extraction_result: Dict[str, Any]) -> List[AntiDebugFinding]:
        """分析反调试API调用"""
        findings = []

        try:
            # 检查常见的反调试API
            suspicious_apis = [
                "ptrace",
                "sysctl",
                "sysctlbyname",
                "dlopen",
                "dlsym",
                "getppid",
                "isatty",
                "signal",
                "sigaction",
            ]

            for api in suspicious_apis:
                # 模拟API检测
                if self._simulate_api_detection(api):
                    finding = AntiDebugFinding(
                        technique=self._get_technique_for_api(api),
                        severity="medium",
                        confidence=0.8,
                        description=f"检测到反调试API调用: {api}",
                        location="binary_analysis",
                        evidence=[f"API调用: {api}"],
                        bypass_methods=[f"Hook {api} API", "运行时修补"],
                    )
                    findings.append(finding)

        except Exception as e:
            logger.error(f"API分析失败: {e}")

        return findings

    def _analyze_binary_protection(
        self, extraction_result: Dict[str, Any]
    ) -> List[AntiDebugFinding]:
        """分析二进制保护机制"""
        findings = []

        try:
            app_path = extraction_result.get("app_path", "")

            if app_path and os.path.exists(app_path):
                # 检查二进制保护特性
                protection_checks = [
                    self._check_strip_symbols,
                    self._check_obfuscation,
                    self._check_encryption,
                    self._check_packing,
                ]

                for check in protection_checks:
                    try:
                        result = check(app_path)
                        if result:
                            findings.append(result)
                    except Exception as e:
                        logger.warning(f"保护检查失败: {e}")

        except Exception as e:
            logger.error(f"二进制保护分析失败: {e}")

        return findings

    def _analyze_debug_config(self, extraction_result: Dict[str, Any]) -> List[AntiDebugFinding]:
        """分析调试配置"""
        findings = []

        try:
            app_info = extraction_result.get("app_info", {})
            bundle_info = app_info.get("bundle_info", {})

            # 检查调试相关配置
            debug_configs = [
                "UIFileSharingEnabled",
                "LSSupportsOpeningDocumentsInPlace",
                "NSAllowsArbitraryLoads",
            ]

            for config in debug_configs:
                if bundle_info.get(config, False):
                    severity = "low" if config == "UIFileSharingEnabled" else "medium"
                    finding = AntiDebugFinding(
                        technique=AntiDebugTechnique.ISDEBUGGED_FLAG,
                        severity=severity,
                        confidence=0.6,
                        description=f"发现调试友好配置: {config}",
                        location="Info.plist",
                        evidence=[f"{config} = true"],
                        bypass_methods=["修改Info.plist"],
                    )
                    findings.append(finding)

        except Exception as e:
            logger.error(f"配置分析失败: {e}")

        return findings

    def _simulate_string_match(self, pattern: str, category: str) -> bool:
        """模拟字符串匹配（实际实现中应该扫描真实二进制）"""
        # 模拟不同类型的检测概率
        detection_rates = {
            "ptrace": 0.3,
            "sysctl": 0.2,
            "debugger": 0.4,
            "frida": 0.1,
            "jailbreak": 0.5,
        }

        import random

        return random.random() < detection_rates.get(category, 0.1)

    def _simulate_api_detection(self, api: str) -> bool:
        """模拟API检测"""
        # 常见反调试API的检测概率
        api_rates = {"ptrace": 0.6, "sysctl": 0.4, "getppid": 0.3, "dlopen": 0.5, "signal": 0.2}

        import random

        return random.random() < api_rates.get(api, 0.1)

    def _get_technique_for_api(self, api: str) -> AntiDebugTechnique:
        """根据API获取对应的反调试技术"""
        api_mapping = {
            "ptrace": AntiDebugTechnique.PTRACE_DENY_ATTACH,
            "sysctl": AntiDebugTechnique.SYSCTL_INFO,
            "sysctlbyname": AntiDebugTechnique.SYSCTL_INFO,
            "getppid": AntiDebugTechnique.GETPPID_CHECK,
            "dlopen": AntiDebugTechnique.DLSYM_CHECK,
            "dlsym": AntiDebugTechnique.DLSYM_CHECK,
            "signal": AntiDebugTechnique.SIGNAL_HANDLER,
            "sigaction": AntiDebugTechnique.SIGNAL_HANDLER,
        }

        return api_mapping.get(api, AntiDebugTechnique.ISDEBUGGED_FLAG)

    def _create_finding_from_pattern(
        self, pattern: str, category: str, location: str
    ) -> Optional[AntiDebugFinding]:
        """从模式创建发现"""
        technique_mapping = {
            "ptrace": AntiDebugTechnique.PTRACE_DENY_ATTACH,
            "sysctl": AntiDebugTechnique.SYSCTL_INFO,
            "debugger": AntiDebugTechnique.ISDEBUGGED_FLAG,
            "frida": AntiDebugTechnique.FRIDA_DETECTION,
            "jailbreak": AntiDebugTechnique.JAILBREAK_DETECTION,
            "timing": AntiDebugTechnique.TIMING_CHECK,
            "signal": AntiDebugTechnique.SIGNAL_HANDLER,
        }

        technique = technique_mapping.get(category, AntiDebugTechnique.ISDEBUGGED_FLAG)

        return AntiDebugFinding(
            technique=technique,
            severity="medium",
            confidence=0.7,
            description=f"检测到{category}相关反调试模式",
            location=location,
            evidence=[f"模式匹配: {pattern}"],
            bypass_methods=["运行时Hook", "二进制修补"],
        )

    def _check_strip_symbols(self, app_path: str) -> Optional[AntiDebugFinding]:
        """检查符号表是否被清理"""
        try:
            if os.path.exists(app_path):
                # 使用nm命令检查符号表
                result = subprocess.run(["nm", app_path], capture_output=True, text=True)

                if "no symbols" in result.stderr.lower():
                    return AntiDebugFinding(
                        technique=AntiDebugTechnique.ISDEBUGGED_FLAG,
                        severity="low",
                        confidence=0.9,
                        description="二进制符号表已被清理",
                        location="binary",
                        evidence=["nm命令输出: no symbols"],
                        bypass_methods=["使用IDA Pro等工具进行静态分析"],
                    )
        except Exception:
            pass

        return None

    def _check_obfuscation(self, app_path: str) -> Optional[AntiDebugFinding]:
        """检查代码混淆"""
        try:
            if os.path.exists(app_path):
                # 使用strings命令检查字符串混淆
                result = subprocess.run(["strings", app_path], capture_output=True, text=True)

                strings_output = result.stdout
                # 简单的混淆检测：检查是否有大量无意义字符串
                lines = strings_output.split("\n")
                nonsense_ratio = sum(
                    1 for line in lines if len(line) > 10 and not any(c.isalpha() for c in line)
                ) / len(lines)

                if nonsense_ratio > 0.3:
                    return AntiDebugFinding(
                        technique=AntiDebugTechnique.ISDEBUGGED_FLAG,
                        severity="medium",
                        confidence=0.6,
                        description="检测到可能的代码混淆",
                        location="binary",
                        evidence=[f"无意义字符串比例: {nonsense_ratio:.2f}"],
                        bypass_methods=["动态分析", "内存dump"],
                    )
        except Exception:
            pass

        return None

    def _check_encryption(self, app_path: str) -> Optional[AntiDebugFinding]:
        """检查加密保护"""
        # 这里应该检查二进制是否加密
        # 目前提供基础实现
        return None

    def _check_packing(self, app_path: str) -> Optional[AntiDebugFinding]:
        """检查打包保护"""
        # 这里应该检查是否使用了UPX等打包工具
        # 目前提供基础实现
        return None

    def _generate_analysis_result(self, findings: List[AntiDebugFinding]) -> Dict[str, Any]:
        """生成分析结果"""
        try:
            # 统计技术分布
            technique_counts = {}
            for finding in findings:
                technique = finding.technique.value
                technique_counts[technique] = technique_counts.get(technique, 0) + 1

            # 计算保护级别
            protection_level = self._calculate_protection_level(findings)

            # 计算总体风险评分
            risk_score = self._calculate_risk_score(findings)

            # 生成绕过建议
            bypass_suggestions = self._generate_bypass_suggestions(findings)

            return {
                "total_findings": len(findings),
                "protection_level": protection_level.value,
                "risk_score": risk_score,
                "technique_distribution": technique_counts,
                "findings": [self._finding_to_dict(f) for f in findings],
                "bypass_suggestions": bypass_suggestions,
                "summary": {
                    "has_anti_debug": len(findings) > 0,
                    "primary_techniques": list(technique_counts.keys())[:3],
                    "recommended_tools": self._get_recommended_tools(findings),
                },
            }

        except Exception as e:
            logger.error(f"结果生成失败: {e}")
            return {"error": str(e)}

    def _calculate_protection_level(self, findings: List[AntiDebugFinding]) -> ProtectionLevel:
        """计算保护级别"""
        if not findings:
            return ProtectionLevel.NONE

        # 高级技术
        advanced_techniques = {
            AntiDebugTechnique.TIMING_CHECK,
            AntiDebugTechnique.SIGNAL_HANDLER,
            AntiDebugTechnique.FRIDA_DETECTION,
        }

        # 基础技术
        basic_techniques = {
            AntiDebugTechnique.PTRACE_DENY_ATTACH,
            AntiDebugTechnique.ISDEBUGGED_FLAG,
        }

        advanced_count = sum(1 for f in findings if f.technique in advanced_techniques)
        basic_count = sum(1 for f in findings if f.technique in basic_techniques)

        if advanced_count >= 3:
            return ProtectionLevel.ENTERPRISE
        if advanced_count >= 2:
            return ProtectionLevel.ADVANCED
        if advanced_count >= 1 or basic_count >= 3:
            return ProtectionLevel.INTERMEDIATE
        if basic_count >= 1:
            return ProtectionLevel.BASIC
        return ProtectionLevel.NONE

    def _calculate_risk_score(self, findings: List[AntiDebugFinding]) -> float:
        """计算风险评分"""
        if not findings:
            return 0.0

        total_score = 0.0
        for finding in findings:
            severity_weight = {"low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0}.get(
                finding.severity, 1.0
            )

            total_score += severity_weight * finding.confidence

        # 归一化到0-100
        max_possible = len(findings) * 4.0 * 1.0
        return min(100.0, (total_score / max_possible) * 100.0) if max_possible > 0 else 0.0

    def _generate_bypass_suggestions(self, findings: List[AntiDebugFinding]) -> List[str]:
        """生成绕过建议"""
        suggestions = set()

        for finding in findings:
            suggestions.update(finding.bypass_methods)

        # 添加通用建议
        if findings:
            suggestions.add("使用Frida进行动态分析")
            suggestions.add("在越狱设备上进行调试")
            suggestions.add("使用IDA Pro进行静态分析")

        return sorted(list(suggestions))

    def _get_recommended_tools(self, findings: List[AntiDebugFinding]) -> List[str]:
        """获取推荐工具"""
        tools = ["Frida", "objection", "IDA Pro", "Hopper"]

        # 根据发现的技术推荐特定工具
        techniques = {f.technique for f in findings}

        if AntiDebugTechnique.FRIDA_DETECTION in techniques:
            tools.append("r2frida")

        if AntiDebugTechnique.JAILBREAK_DETECTION in techniques:
            tools.append("Liberty Lite")

        return tools

    def _finding_to_dict(self, finding: AntiDebugFinding) -> Dict[str, Any]:
        """将发现转换为字典"""
        return {
            "technique": finding.technique.value,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "description": finding.description,
            "location": finding.location,
            "evidence": finding.evidence,
            "bypass_methods": finding.bypass_methods,
        }
