#!/usr/bin/env python3
"""
越狱检测分析器

分析iOS应用越狱检测实现的强度与方法。

作者: Claude
日期: 2025年4月20日
版本: 0.1.0
"""

import logging
import os
import re
from pathlib import Path
from typing import Any, Optional


# 配置日志
logger = logging.getLogger(__name__)


class JailbreakDetectionAnalyzer:
    """越狱检测分析器类"""

    def __init__(self) -> None:
        """初始化分析器"""
        # 常见的越狱检测路径检查
        self.jailbreak_file_paths = [
            "/Applications/Cydia.app",
            "/Library/MobileSubstrate",
            "/bin/bash",
            "/bin/sh",
            "/usr/sbin/sshd",
            "/etc/apt",
            "/usr/bin/ssh",
            "/private/var/lib/apt",
            "/private/var/lib/cydia",
            "/private/var/stash",
            "/private/var/mobile/Library/SBSettings",
            "/var/cache/apt",
            "/var/lib/apt",
            "/var/lib/cydia",
            "/var/log/syslog",
            "/var/tmp/cydia.log",
            "/bin/su",
        ]

        # 常见越狱检测URL方案
        self.jailbreak_url_schemes = [
            "cydia://",
            "sileo://",
            "zbra://",
            "undecimus://",
            "installer://",
            "taurine://",
        ]

        # 常见越狱环境变量检测
        self.jailbreak_env_vars = [
            "DYLD_INSERT_LIBRARIES",
            "DYLD_PRELOAD",
            "DYLD_INTERPOSE",
            "DYLD_FORCE_FLAT_NAMESPACE",
            "DYLD_PRINT_TO_FILE",
        ]

        # 常见越狱检测框架检测
        self.jailbreak_framework_checks = [
            "MobileSubstrate",
            "SSLKillSwitch",
            "SubstrateLoader",
            "SSLBypass",
            "Substrate",
            "FridaGadget",
            "Frida",
        ]

        # 常见越狱检测API和函数调用
        self.jailbreak_api_calls = [
            "fork",
            "system",
            "exec",
            "posix_spawn",
            "dlopen",
            "dlsym",
            "canOpenURL",
            "fopen",
            "access",
            "stat",
            "lstat",
            "getenv",
            "statfs",
            "NSFileManager",
            "UIApplication openURL",
            "LSCanOpenURL",
        ]

    def analyze(self, binary_data: Any, source_files: Optional[Any] = None) -> Any:
        """
        分析应用中的越狱检测实现

        参数:
            binary_data (dict): 二进制分析数据
            source_files (dict, optional): 可选的源代码文件数据

        返回:
            dict: 越狱检测分析结果
        """
        results = {
            "has_jailbreak_detection": False,
            "detection_methods": {
                "file_path_checks": [],
                "url_scheme_checks": [],
                "environment_checks": [],
                "framework_checks": [],
                "api_call_checks": [],
            },
            "detection_score": 0,  # 0-100的评分
            "implementation_quality": "none",  # none, weak, moderate, strong
            "bypass_difficulty": "easy",  # easy, moderate, hard, very_hard
            "recommendations": [],
        }

        strings = binary_data.get("strings", "")
        symbols = binary_data.get("symbols", {}).get("symbols", {}).get("external", [])
        symbols_str = " ".join(symbols) if symbols else ""

        # 分析文件路径检查
        file_path_checks = self._analyze_file_path_checks(strings)
        results["detection_methods"]["file_path_checks"] = file_path_checks

        # 分析URL方案检查
        url_scheme_checks = self._analyze_url_scheme_checks(strings)
        results["detection_methods"]["url_scheme_checks"] = url_scheme_checks

        # 分析环境变量检查
        env_checks = self._analyze_environment_checks(strings, symbols_str)
        results["detection_methods"]["environment_checks"] = env_checks

        # 分析框架检查
        framework_checks = self._analyze_framework_checks(strings)
        results["detection_methods"]["framework_checks"] = framework_checks

        # 分析API调用检查
        api_call_checks = self._analyze_api_call_checks(strings, symbols_str)
        results["detection_methods"]["api_call_checks"] = api_call_checks

        # 计算检测方法的总数量
        detection_methods_count = (
            len(file_path_checks)
            + len(url_scheme_checks)
            + len(env_checks)
            + len(framework_checks)
            + len(api_call_checks)
        )

        # 更新检测结果
        results["has_jailbreak_detection"] = detection_methods_count > 0

        # 计算越狱检测分数和质量
        if detection_methods_count == 0:
            results["detection_score"] = 0
            results["implementation_quality"] = "none"
            results["bypass_difficulty"] = "easy"
            results["recommendations"].append("实现基本的越狱检测，防止应用在越狱环境中运行")
        elif detection_methods_count <= 2:
            results["detection_score"] = 25
            results["implementation_quality"] = "weak"
            results["bypass_difficulty"] = "easy"
            results["recommendations"].append("加强越狱检测，使用多种检测方法")
        elif detection_methods_count <= 5:
            results["detection_score"] = 50
            results["implementation_quality"] = "moderate"
            results["bypass_difficulty"] = "moderate"
            results["recommendations"].append("增加更多检测方法并加强现有方法的实现")
        elif detection_methods_count <= 10:
            results["detection_score"] = 75
            results["implementation_quality"] = "strong"
            results["bypass_difficulty"] = "hard"
            results["recommendations"].append("考虑增加额外的检测方法和代码混淆")
        else:
            results["detection_score"] = 90
            results["implementation_quality"] = "very_strong"
            results["bypass_difficulty"] = "very_hard"
            results["recommendations"].append("保持当前实现，考虑添加动态检测和代码混淆")

        # 对源代码进行额外分析（如果有）
        if source_files:
            source_analysis = self._analyze_source_code(source_files)
            results.update(source_analysis)

        # 添加特定建议
        if not results["detection_methods"]["environment_checks"]:
            results["recommendations"].append("添加环境变量检测，尤其是检查DYLD_INSERT_LIBRARIES")

        if not results["detection_methods"]["file_path_checks"]:
            results["recommendations"].append("添加文件路径检测，检查常见越狱工具的存在")

        if not results["detection_methods"]["api_call_checks"]:
            results["recommendations"].append("使用底层API（如stat、fopen）检测越狱环境")

        # 添加一般建议
        if results["implementation_quality"] != "very_strong":
            results["recommendations"].append(
                "考虑实现多层次检测，包括文件检测、URL方案检测、环境变量检测和运行时检测"
            )
            results["recommendations"].append("在整个应用生命周期内定期执行越狱检测")
            results["recommendations"].append("考虑使用商业越狱检测库提供更强大的保护")

        return results

    def _analyze_file_path_checks(self, strings: Any) -> Any:
        """分析文件路径检查"""
        detected_paths = []

        for path in self.jailbreak_file_paths:
            if path in strings:
                detected_paths.append(path)

        # 尝试匹配可能以字符串形式存在但没有直接匹配的路径
        paths_pattern = r"(?:check|verify|detect).*?(?:/[a-zA-Z0-9._/-]+)"
        file_check_matches = re.findall(paths_pattern, strings, re.IGNORECASE)

        for match in file_check_matches:
            for path in self.jailbreak_file_paths:
                if path in match and path not in detected_paths:
                    detected_paths.append(path)

        return detected_paths

    def _analyze_url_scheme_checks(self, strings: Any) -> Any:
        """分析URL方案检查"""
        detected_schemes = []

        for scheme in self.jailbreak_url_schemes:
            if scheme in strings:
                detected_schemes.append(scheme)

        # 检查canOpenURL和LSCanOpenURL的使用，这常用于URL方案检测
        url_check_patterns = [
            r"canOpenURL.*?(?:cydia|sileo|zbra|undecimus|installer|taurine)",
            r"LSCanOpenURL.*?(?:cydia|sileo|zbra|undecimus|installer|taurine)",
        ]

        for pattern in url_check_patterns:
            matches = re.findall(pattern, strings, re.IGNORECASE)
            if matches:
                for match in matches:
                    for scheme in self.jailbreak_url_schemes:
                        scheme_name = scheme.split("://")[0]
                        if scheme_name in match and scheme not in detected_schemes:
                            detected_schemes.append(scheme)

        return detected_schemes

    def _analyze_environment_checks(self, strings: Any, symbols_str: Any) -> Any:
        """分析环境变量检查"""
        detected_env_vars = []

        for env_var in self.jailbreak_env_vars:
            if env_var in strings or env_var in symbols_str:
                detected_env_vars.append(env_var)

        # 检查getenv的使用
        if "getenv" in strings or "getenv" in symbols_str:
            env_check_patterns = [r'getenv\s*\(\s*["\']DYLD', r'getenv\s*\(\s*["\'](.*?)["\']']

            for pattern in env_check_patterns:
                matches = re.findall(pattern, strings)
                if matches:
                    for match in matches:
                        if match and match not in detected_env_vars:
                            if "DYLD" in match or "PATH" in match:
                                detected_env_vars.append(match)

        return detected_env_vars

    def _analyze_framework_checks(self, strings: Any) -> Any:
        """分析框架检查"""
        detected_frameworks = []

        for framework in self.jailbreak_framework_checks:
            if framework in strings:
                detected_frameworks.append(framework)

        # 检查dlopen的使用，这常用于检测越狱框架
        if "dlopen" in strings:
            framework_check_patterns = [
                r'dlopen\s*\(\s*["\'](.*?)["\']',
                r"dlopen\s*\(\s*[^,]+,\s*[^)]+\)",
            ]

            for pattern in framework_check_patterns:
                matches = re.findall(pattern, strings)
                if matches:
                    for match in matches:
                        for framework in self.jailbreak_framework_checks:
                            if framework in match and framework not in detected_frameworks:
                                detected_frameworks.append(framework)

        return detected_frameworks

    def _analyze_api_call_checks(self, strings: Any, symbols_str: Any) -> Any:
        """分析API调用检查"""
        detected_apis = []

        for api in self.jailbreak_api_calls:
            if api in strings or api in symbols_str:
                detected_apis.append(api)

        # 检查特殊的API使用模式
        api_check_patterns = [
            r"(?:check|verify|detect).*?(?:jailbreak|jailbroken|jb)",
            r"NSFileManager.*?(?:fileExistsAtPath|checkResourceIsReachableAndReturnError)",
            r'stat\s*\(\s*["\']/.*?["\']',
            r'access\s*\(\s*["\']/.*?["\']',
            r'fopen\s*\(\s*["\']/.*?["\']',
        ]

        for pattern in api_check_patterns:
            if re.search(pattern, strings, re.IGNORECASE):
                api = pattern.split(".*?")[0].replace(r"(?:", "")
                if api not in detected_apis:
                    detected_apis.append(api)

        return detected_apis

    def _analyze_source_code(self, source_files: Any) -> Any:
        """
        分析源代码中的越狱检测实现（如果有）

        参数:
            source_files (dict): 源代码文件数据

        返回:
            dict: 源代码分析结果
        """
        results = {
            "source_code_analysis": {
                "has_jailbreak_detection": False,
                "detection_files": [],
                "detection_methods": [],
                "is_obfuscated": False,
                "is_dispersed": False,  # 检测代码是否分散在多个文件中
            }
        }

        # 检测模式
        jailbreak_patterns = [
            r"(?:check|detect|is)(?:Jailbreak|JailBroken|DeviceJailbroken|JailBreak)",
            r"(?:jailbreak|jailbroken|jail\s*break|jail\s*broken).*?(?:detection|detect|check)",
            r"(?:checkJail|jbCheck|detectTamper|checkTamper|checkRoot)",
        ]

        detection_files = []
        detection_methods = []

        # 遍历源代码文件
        for file_path, content in source_files.items():
            for pattern in jailbreak_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    if file_path not in detection_files:
                        detection_files.append(file_path)

                    # 提取检测方法名称
                    method_matches = re.findall(
                        r"(?:func|function|method)\s+([a-zA-Z0-9_]+Jail[a-zA-Z0-9_]*|[a-zA-Z0-9_]*Jailbreak[a-zA-Z0-9_]*|[a-zA-Z0-9_]*JailBreak[a-zA-Z0-9_]*|[a-zA-Z0-9_]*Jailbroken[a-zA-Z0-9_]*)",
                        content,
                    )
                    for method in method_matches:
                        if method not in detection_methods:
                            detection_methods.append(method)

        # 检查是否存在混淆
        obfuscation_patterns = [
            r"(?:obfuscate|obscure|hide).*?(?:jailbreak|detection)",
            r"(?:jailbreak|jailbroken).*?(?:obfuscate|obscure|hide)",
            r"(?:0x[0-9a-fA-F]+\s*\^\s*0x[0-9a-fA-F]+)",  # XOR混淆
            r"(?:rot13|base64|b64|encode|decode|cipher|decrypt|encrypt).*?(?:jailbreak|detection)",
        ]

        is_obfuscated = False
        for file_path, content in source_files.items():
            for pattern in obfuscation_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    is_obfuscated = True
                    break
            if is_obfuscated:
                break

        # 更新结果
        results["source_code_analysis"]["has_jailbreak_detection"] = len(detection_files) > 0
        results["source_code_analysis"]["detection_files"] = detection_files
        results["source_code_analysis"]["detection_methods"] = detection_methods
        results["source_code_analysis"]["is_obfuscated"] = is_obfuscated
        results["source_code_analysis"]["is_dispersed"] = len(detection_files) > 1

        return results
