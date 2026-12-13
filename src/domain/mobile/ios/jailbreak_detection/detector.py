#!/usr/bin/env python3

"""
iOS越狱检测分析器

分析iOS应用是否实现了越狱检测，以及检测机制的强度和有效性。
提供静态和动态分析功能，支持检测常见绕过方法的有效性。

作者: Claude
日期: 2025-04-30
"""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Set, Tuple


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ios_jailbreak_detector")


class JailbreakDetectionAnalyzer:
    """
    iOS越狱检测分析器

    分析iOS应用中实现的越狱检测机制，评估检测强度和可靠性。
    支持静态分析和动态测试，检查常见绕过方法的有效性。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化越狱检测分析器

        Args:
            config: 配置字典，支持以下选项:
                - deep_analysis: 是否执行深度分析
                - dynamic_analysis: 是否执行动态分析
                - search_patterns_path: 自定义搜索模式路径
                - output_dir: 分析输出目录
        """
        self.config = config or {}
        self.initialized = False

        # 分析选项
        self.deep_analysis = self.config.get("deep_analysis", False)
        self.dynamic_analysis = self.config.get("dynamic_analysis", False)
        self.output_dir = self.config.get("output_dir", "jailbreak_detection_results")

        # 绕过技术库
        self.bypass_techniques = []

        # 常见越狱检测函数和API
        self.detection_methods = {
            "file_existence": {
                "description": "检测越狱设备上存在的文件",
                "strength": "中",
                "bypass_difficulty": "低",
                "patterns": [
                    r"(?i)/Applications/Cydia\.app",
                    r"(?i)/Library/MobileSubstrate",
                    r"(?i)/bin/bash",
                    r"(?i)/usr/sbin/sshd",
                    r"(?i)/etc/apt",
                    r"(?i)/private/var/lib/apt",
                    r"(?i)/private/var/lib/cydia",
                    r"(?i)/private/var/stash",
                    r"(?i)/private/var/mobile/Library/SBSettings",
                    r"(?i)/var/cache/apt",
                    r"(?i)/var/lib/apt",
                    r"(?i)/var/lib/cydia",
                    r"(?i)/var/log/syslog",
                    r"(?i)/var/tmp/cydia.log",
                    r"(?i)/bin/su",
                    r"(?i)/usr/bin/cycript",
                    r"(?i)/usr/local/bin/cycript",
                    r"(?i)/usr/lib/libcycript",
                    r"(?i)/usr/local/lib/libcycript",
                    r"(?i)cydia://package",
                ],
            },
            "directory_access": {
                "description": "尝试访问越狱设备才能访问的目录",
                "strength": "中",
                "bypass_difficulty": "中",
                "patterns": [
                    r"(?i)\[\s*NSFileManager\s+defaultManager\s*\]\s*fileExistsAtPath:",
                    r"(?i)access\s*\(",
                    r"(?i)stat\s*\(",
                    r"(?i)statfs\s*\(",
                    r"(?i)getfsstat\s*\(",
                ],
            },
            "symbolic_link": {
                "description": "检测越狱设备特有的符号链接",
                "strength": "中",
                "bypass_difficulty": "中",
                "patterns": [
                    r"(?i)/var/lib/undecimus/apt",
                    r"(?i)/Applications/Sileo\.app",
                    r"(?i)/var/lib/dpkg/info",
                    r"(?i)readlink\s*\(",
                ],
            },
            "fork_check": {
                "description": "检测是否可以fork进程(沙盒应用无法fork)",
                "strength": "高",
                "bypass_difficulty": "高",
                "patterns": [
                    r"(?i)fork\s*\(",
                    r"(?i)vfork\s*\(",
                    r"(?i)system\s*\(",
                    r"(?i)posix_spawn\s*\(",
                ],
            },
            "sandbox_integrity": {
                "description": "检测沙盒完整性",
                "strength": "高",
                "bypass_difficulty": "高",
                "patterns": [
                    r"(?i)sysctl\s*\(",
                    r"(?i)syscall\s*\(",
                    r"(?i)DYLD_INSERT_LIBRARIES",
                    r'(?i)getenv\s*\(\s*["\']DYLD',
                    r"(?i)dlsym\s*\(\s*RTLD_DEFAULT",
                ],
            },
            "dylib_check": {
                "description": "检测已加载的动态库",
                "strength": "高",
                "bypass_difficulty": "高",
                "patterns": [
                    r"(?i)_dyld_image_count",
                    r"(?i)_dyld_get_image_name",
                    r"(?i)dladdr\s*\(",
                    r"(?i)dlopen\s*\(",
                    r"(?i)dlsym\s*\(",
                    r"(?i)mobilesubstrate",
                    r"(?i)substrate",
                    r"(?i)cycript",
                    r"(?i)cynject",
                    r"(?i)frida",
                    r"(?i)libFridaGadget",
                ],
            },
            "url_scheme": {
                "description": "尝试打开越狱特有的URL schemes",
                "strength": "低",
                "bypass_difficulty": "低",
                "patterns": [
                    r"(?i)cydia://",
                    r"(?i)sileo://",
                    r"(?i)zbra://",
                    r'(?i)canOpenURL\s*\(\s*\[NSURL\s+URLWithString:\s*@[\'"]cydia:',
                    r'(?i)canOpenURL\s*\(\s*\[NSURL\s+URLWithString:\s*@[\'"]sileo:',
                ],
            },
            "binary_integrity": {
                "description": "检查二进制完整性",
                "strength": "高",
                "bypass_difficulty": "高",
                "patterns": [
                    r"(?i)ptrace\s*\(",
                    r"(?i)PT_DENY_ATTACH",
                    r"(?i)sysctl\s*\(\s*[^,]+,\s*\s*KERN_PROC",
                    r"(?i)exit\s*\(\s*0\s*\)",
                    r"(?i)getppid\s*\(",
                ],
            },
            "library_validation": {
                "description": "检查库验证是否启用",
                "strength": "中",
                "bypass_difficulty": "中",
                "patterns": [
                    r"(?i)objc_copyImageNames",
                    r"(?i)class_getImageName",
                    r"(?i)objc_getClassList",
                ],
            },
        }

        # 自定义搜索模式
        self.search_patterns_path = self.config.get("search_patterns_path")
        if self.search_patterns_path and os.path.exists(self.search_patterns_path):
            self._load_custom_patterns(self.search_patterns_path)

        # 绕过技术
        self._load_bypass_techniques()

        # 创建输出目录
        os.makedirs(self.output_dir, exist_ok=True)

    def initialize(self) -> bool:
        """
        初始化越狱检测分析器

        Returns:
            初始化是否成功
        """
        # 检查工具依赖
        if self.dynamic_analysis and not self._check_dynamic_tools():
            logger.warning("缺少动态分析工具，只能执行静态分析")
            self.dynamic_analysis = False

        self.initialized = True
        logger.info("越狱检测分析器初始化完成")
        return True

    def _check_dynamic_tools(self) -> bool:
        """
        检查动态分析工具

        Returns:
            是否所有工具都可用
        """
        tools = ["frida", "idevice_id", "iproxy"]
        missing = []

        for tool in tools:
            try:
                result = subprocess.run(["which", tool], capture_output=True, text=True)
                if result.returncode != 0:
                    missing.append(tool)
            except Exception:
                missing.append(tool)

        if missing:
            logger.warning(f"缺少动态分析工具: {', '.join(missing)}")
            return False

        return True

    def _load_custom_patterns(self, patterns_path: str) -> None:
        """
        加载自定义搜索模式

        Args:
            patterns_path: 搜索模式文件路径
        """
        try:
            with open(patterns_path, encoding="utf-8") as f:
                custom_patterns = json.load(f)

            # 合并自定义模式
            for category, info in custom_patterns.items():
                if category in self.detection_methods:
                    if "patterns" in info:
                        self.detection_methods[category]["patterns"].extend(info["patterns"])

                    # 更新其他信息
                    for key in ["description", "strength", "bypass_difficulty"]:
                        if key in info:
                            self.detection_methods[category][key] = info[key]
                else:
                    self.detection_methods[category] = info

            logger.info(f"从 {patterns_path} 加载了自定义搜索模式")
        except Exception as e:
            logger.error(f"加载自定义搜索模式失败: {e}")

    def _load_bypass_techniques(self) -> None:
        """加载越狱检测绕过技术"""
        self.bypass_techniques = [
            {
                "id": "BYPASS-001",
                "name": "文件存在检测绕过",
                "description": "通过hook文件存在检测函数绕过",
                "target_methods": ["fileExistsAtPath", "stat", "access", "statfs"],
                "effectiveness": "高",
                "implementation": "Frida hook函数返回false",
                "code_snippet": """
                    Interceptor.attach(ObjC.classes.NSFileManager["- fileExistsAtPath:"].implementation, {
                        onEnter: function(args) {
                            var path = ObjC.Object(args[2]).toString();
                            if (path.indexOf('/Applications/Cydia.app') >= 0 ||
                                path.indexOf('/Library/MobileSubstrate') >= 0) {
                                args[2] = ObjC.classes.NSString.stringWithString_("/path/does/not/exist");
                            }
                        }
                    });
                """,
            },
            {
                "id": "BYPASS-002",
                "name": "URL Scheme检测绕过",
                "description": "通过hook canOpenURL函数绕过",
                "target_methods": ["canOpenURL:"],
                "effectiveness": "高",
                "implementation": "Frida hook函数返回false",
                "code_snippet": """
                    Interceptor.attach(ObjC.classes.UIApplication["- canOpenURL:"].implementation, {
                        onEnter: function(args) {
                            var url = ObjC.Object(args[2]).toString();
                            if (url.indexOf('cydia:') >= 0 ||
                                url.indexOf('sileo:') >= 0) {
                                this.returnFalse = true;
                            }
                        },
                        onLeave: function(retval) {
                            if (this.returnFalse) {
                                retval.replace(0x0);
                            }
                        }
                    });
                """,
            },
            {
                "id": "BYPASS-003",
                "name": "环境变量检测绕过",
                "description": "通过hook getenv函数绕过",
                "target_methods": ["getenv"],
                "effectiveness": "高",
                "implementation": "Frida hook函数返回null",
                "code_snippet": """
                    Interceptor.attach(Module.findExportByName(null, "getenv"), {
                        onEnter: function(args) {
                            var envName = Memory.readUtf8String(args[0]);
                            if (envName.indexOf('DYLD_') >= 0 ||
                                envName.indexOf('LD_PRELOAD') >= 0) {
                                this.returnNull = true;
                            }
                        },
                        onLeave: function(retval) {
                            if (this.returnNull) {
                                retval.replace(0x0);
                            }
                        }
                    });
                """,
            },
            {
                "id": "BYPASS-004",
                "name": "动态库检测绕过",
                "description": "通过hook dyld相关函数绕过",
                "target_methods": ["_dyld_image_count", "_dyld_get_image_name"],
                "effectiveness": "中",
                "implementation": "Frida修改dyld函数返回值",
                "code_snippet": """
                    Interceptor.attach(Module.findExportByName(null, "_dyld_get_image_name"), {
                        onEnter: function(args) {
                            this.imageIndex = args[0].toInt32();
                        },
                        onLeave: function(retval) {
                            var imageName = Memory.readUtf8String(retval);
                            if (imageName.indexOf('MobileSubstrate') >= 0 ||
                                imageName.indexOf('substrate') >= 0 ||
                                imageName.indexOf('Frida') >= 0) {
                                var fakePath = Memory.allocUtf8String("/System/Library/Frameworks/UIKit.framework/UIKit");
                                retval.replace(fakePath);
                            }
                        }
                    });
                """,
            },
            {
                "id": "BYPASS-005",
                "name": "fork/系统调用检测绕过",
                "description": "通过hook系统调用函数绕过",
                "target_methods": ["fork", "vfork", "system", "posix_spawn"],
                "effectiveness": "中",
                "implementation": "Frida hook函数返回错误",
                "code_snippet": """
                    Interceptor.attach(Module.findExportByName(null, "fork"), {
                        onLeave: function(retval) {
                            retval.replace(-1); // 返回错误
                        }
                    });
                """,
            },
            {
                "id": "BYPASS-006",
                "name": "ptrace反调试绕过",
                "description": "通过hook ptrace函数绕过反调试",
                "target_methods": ["ptrace"],
                "effectiveness": "高",
                "implementation": "Frida hook函数修改参数",
                "code_snippet": """
                    Interceptor.attach(Module.findExportByName(null, "ptrace"), {
                        onEnter: function(args) {
                            if (args[0].toInt32() == 31) { // PT_DENY_ATTACH
                                args[0] = ptr(0); // 修改为PT_TRACE_ME
                            }
                        }
                    });
                """,
            },
        ]

    def analyze_app(
        self, app_dir: str, executable_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析应用中的越狱检测实现

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            options: 分析选项

        Returns:
            分析结果
        """
        if not self.initialized:
            self.initialize()

        logger.info("开始分析越狱检测实现")
        options = options or {}

        # 获取分析深度
        analysis_depth = options.get("depth", "standard")

        # 基本分析结果结构
        result = {
            "detected_methods": [],
            "implementation_strength": "无",
            "missing_detection_types": [],
            "bypass_difficulty": "低",
            "recommendations": [],
            "static_analysis": {},
            "dynamic_analysis": None,
            "has_jailbreak_detection": False,
            "detection_count": 0,
        }

        # 执行静态分析
        static_results = self._perform_static_analysis(app_dir, executable_path)
        result["static_analysis"] = static_results

        # 处理检测到的方法
        detected_methods = []
        for method_type, method_result in static_results.items():
            if method_result["detected"]:
                detected_methods.append(
                    {
                        "type": method_type,
                        "description": self.detection_methods[method_type]["description"],
                        "strength": self.detection_methods[method_type]["strength"],
                        "bypass_difficulty": self.detection_methods[method_type][
                            "bypass_difficulty"
                        ],
                        "matches": method_result["matches"][:5],  # 限制显示的匹配数
                    }
                )

        result["detected_methods"] = detected_methods
        result["detection_count"] = len(detected_methods)
        result["has_jailbreak_detection"] = len(detected_methods) > 0

        # 确定缺失的检测类型
        implemented_types = [method["type"] for method in detected_methods]
        recommended_types = ["file_existence", "fork_check", "binary_integrity", "dylib_check"]

        missing_types = [
            method_type for method_type in recommended_types if method_type not in implemented_types
        ]
        result["missing_detection_types"] = missing_types

        # 确定实现强度
        strength_scores = {"高": 3, "中": 2, "低": 1, "无": 0}

        if len(detected_methods) == 0:
            result["implementation_strength"] = "无"
        else:
            # 计算得分
            total_score = 0
            for method in detected_methods:
                total_score += strength_scores.get(method["strength"], 0)

            avg_score = total_score / len(detected_methods)

            # 根据得分判断强度
            if avg_score >= 2.5:
                result["implementation_strength"] = "高"
            elif avg_score >= 1.5:
                result["implementation_strength"] = "中"
            else:
                result["implementation_strength"] = "低"

            # 如果检测到的类型不足一半的推荐类型，降低一个等级
            if len(detected_methods) < len(recommended_types) / 2:
                current_strength = result["implementation_strength"]
                strength_levels = ["无", "低", "中", "高"]
                current_idx = strength_levels.index(current_strength)
                if current_idx > 0:
                    result["implementation_strength"] = strength_levels[current_idx - 1]

        # 确定绕过难度
        if len(detected_methods) == 0:
            result["bypass_difficulty"] = "低"
        else:
            bypass_scores = {"高": 3, "中": 2, "低": 1}

            total_bypass_score = 0
            for method in detected_methods:
                total_bypass_score += bypass_scores.get(method["bypass_difficulty"], 0)

            avg_bypass_score = total_bypass_score / len(detected_methods)

            if avg_bypass_score >= 2.5:
                result["bypass_difficulty"] = "高"
            elif avg_bypass_score >= 1.5:
                result["bypass_difficulty"] = "中"
            else:
                result["bypass_difficulty"] = "低"

        # 生成建议
        recommendations = []

        if len(detected_methods) == 0:
            recommendations.append(
                {
                    "id": "JB_REC_001",
                    "title": "实现基本越狱检测",
                    "description": "应用当前未实现任何越狱检测机制，建议至少实现文件存在检测、动态库检测和进程完整性检测。",
                    "priority": "高",
                }
            )
        else:
            # 根据缺失的检测类型生成建议
            for missing_type in missing_types:
                if missing_type == "file_existence":
                    recommendations.append(
                        {
                            "id": "JB_REC_002",
                            "title": "实现文件存在检测",
                            "description": "检测越狱设备常见文件路径，如Cydia应用、MobileSubstrate库等。",
                            "priority": "高",
                        }
                    )
                elif missing_type == "fork_check":
                    recommendations.append(
                        {
                            "id": "JB_REC_003",
                            "title": "实现进程fork检测",
                            "description": "检测应用是否能fork进程，正常沙盒应用不能执行此操作。",
                            "priority": "中",
                        }
                    )
                elif missing_type == "binary_integrity":
                    recommendations.append(
                        {
                            "id": "JB_REC_004",
                            "title": "实现二进制完整性检测",
                            "description": "使用ptrace和sysctl等机制检测进程完整性，防止调试和注入。",
                            "priority": "高",
                        }
                    )
                elif missing_type == "dylib_check":
                    recommendations.append(
                        {
                            "id": "JB_REC_005",
                            "title": "实现动态库检测",
                            "description": "检测越狱相关的动态库，如MobileSubstrate、Frida等。",
                            "priority": "中",
                        }
                    )

            # 是否增加多方面检测建议
            if len(detected_methods) < 3:
                recommendations.append(
                    {
                        "id": "JB_REC_006",
                        "title": "增加多方面检测",
                        "description": "实现至少3种不同类型的越狱检测方法，以提高检测可靠性。",
                        "priority": "中",
                    }
                )

            # 是否增加多层次检测建议
            if "binary_integrity" not in implemented_types:
                recommendations.append(
                    {
                        "id": "JB_REC_007",
                        "title": "增加二进制层面保护",
                        "description": "添加二进制层面的保护措施，如反调试和反注入机制。",
                        "priority": "高",
                    }
                )

        result["recommendations"] = recommendations

        # 执行动态分析(如果启用)
        if self.dynamic_analysis and analysis_depth in ["standard", "deep"]:
            try:
                dynamic_results = self._perform_dynamic_analysis(app_dir, executable_path)
                result["dynamic_analysis"] = dynamic_results

                # 更新绕过难度(如果有动态分析结果)
                if dynamic_results:
                    bypass_count = len(dynamic_results.get("bypassed_checks", []))
                    total_checks = len(detected_methods)

                    if total_checks > 0:
                        bypass_ratio = bypass_count / total_checks

                        if bypass_ratio > 0.7:
                            result["bypass_difficulty"] = "低"
                        elif bypass_ratio > 0.3:
                            result["bypass_difficulty"] = "中"
                        else:
                            result["bypass_difficulty"] = "高"

                    # 添加动态分析建议
                    for weakness in dynamic_results.get("weaknesses", []):
                        recommendations.append(
                            {
                                "id": weakness["id"],
                                "title": weakness["title"],
                                "description": weakness["description"],
                                "priority": weakness["priority"],
                            }
                        )
            except Exception as e:
                logger.error(f"执行动态分析时出错: {e}")

        return result

    def _perform_static_analysis(self, app_dir: str, executable_path: str) -> Dict[str, Any]:
        """
        执行静态分析

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径

        Returns:
            静态分析结果
        """
        logger.info("执行越狱检测静态分析")

        results = {}

        # 分析每种检测方法
        for method_type, method_info in self.detection_methods.items():
            method_result = {"detected": False, "matches": [], "match_count": 0}

            # 获取搜索模式
            patterns = method_info["patterns"]

            # 在可执行文件中搜索
            if executable_path and os.path.exists(executable_path):
                binary_matches = self._search_in_binary(executable_path, patterns)
                if binary_matches:
                    method_result["detected"] = True
                    method_result["matches"].extend(binary_matches)

            # 在源代码文件中搜索(如果有)
            source_extensions = [".h", ".m", ".mm", ".swift", ".c", ".cpp"]
            source_matches = self._search_in_directory(app_dir, patterns, source_extensions)
            if source_matches:
                method_result["detected"] = True
                method_result["matches"].extend(source_matches)

            # 更新匹配计数
            method_result["match_count"] = len(method_result["matches"])

            # 保存结果
            results[method_type] = method_result

        return results

    def _perform_dynamic_analysis(
        self, app_dir: str, executable_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        执行动态分析

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径

        Returns:
            动态分析结果或None
        """
        # 注意: 此函数需要连接到真实设备执行，这里只是示例结构
        # 实际实现中需要连接设备，安装应用并使用Frida等工具执行动态分析

        logger.info("执行越狱检测动态分析")

        # 创建结果字典
        result = {"bypassed_checks": [], "strong_checks": [], "weaknesses": [], "summary": {}}

        # 反欺骗止血: 原此处硬编码 bypassed_checks/strong_checks/weaknesses 示例数据 (注释自承
        # "模拟一些结果(实际开发中移除)/这些只是示例数据") → 不论真实设备/app 恒返同合成结果,
        # 经动态分析报告冒充真实越狱检测绕过结论, 违反"禁止伪造结果"铁律。真实动态分析需:
        # 连接越狱设备 → 安装应用 → Frida 注入绕过脚本 → 监控被绕过/阻止的检测。实现前诚实返回
        # 空 + backend_status=unavailable, 不伪造 (bypassed_checks/strong_checks/weaknesses 保持空)。
        result["backend_status"] = "unavailable"
        result["note"] = (
            "jailbreak dynamic analysis unimplemented (stub); requires jailbroken device + "
            "Frida injection; synthetic example results removed (anti-deception)"
        )
        result["summary"] = {
            "bypassed_count": 0,
            "strong_checks_count": 0,
            "weaknesses_count": 0,
            "overall_strength": None,
            "bypass_difficulty": None,
        }

        return result

    def _search_in_binary(self, binary_path: str, patterns: List[str]) -> List[Dict[str, Any]]:
        """
        在二进制文件中搜索模式

        Args:
            binary_path: 二进制文件路径
            patterns: 正则表达式模式列表

        Returns:
            匹配结果列表
        """
        matches = []

        try:
            # 使用binary_strings提取字符串（无subprocess）
            from src.utils.binary_strings import extract_strings_from_file

            strings = extract_strings_from_file(binary_path)

            if strings:
                # 搜索模式
                for pattern in patterns:
                    pattern_regex = re.compile(pattern)

                    for string in strings:
                        if pattern_regex.search(string):
                            matches.append(
                                {
                                    "file": os.path.basename(binary_path),
                                    "pattern": pattern,
                                    "match": string,
                                    "type": "binary",
                                }
                            )
        except Exception as e:
            logger.error(f"搜索二进制文件时出错: {e}")

        return matches

    def _search_in_directory(
        self, dir_path: str, patterns: List[str], extensions: Optional[List[str]] = None
    ) -> List[Dict[str, Any]]:
        """
        在目录中搜索模式

        Args:
            dir_path: 目录路径
            patterns: 正则表达式模式列表
            extensions: 文件扩展名过滤器

        Returns:
            匹配结果列表
        """
        matches = []

        try:
            for root, _, files in os.walk(dir_path):
                for file in files:
                    # 如果指定了扩展名过滤器，检查文件扩展名
                    if extensions and not any(file.lower().endswith(ext) for ext in extensions):
                        continue

                    file_path = os.path.join(root, file)

                    # 对于文本文件，执行内容搜索
                    try:
                        with open(file_path, errors="ignore", encoding="utf-8") as f:
                            content = f.read()

                            # 按行处理，以获取行号
                            lines = content.splitlines()

                            for pattern in patterns:
                                pattern_regex = re.compile(pattern)

                                for line_num, line in enumerate(lines, 1):
                                    if pattern_regex.search(line):
                                        rel_path = os.path.relpath(file_path, dir_path)
                                        matches.append(
                                            {
                                                "file": rel_path,
                                                "line": line_num,
                                                "pattern": pattern,
                                                "match": line.strip(),
                                                "type": "source",
                                            }
                                        )
                    except (OSError, UnicodeDecodeError):
                        # 非文本文件或无法读取，跳过
                        pass
        except Exception as e:
            logger.error(f"搜索目录时出错: {e}")

        return matches

    def generate_report(self, analysis_result: Dict[str, Any], format: str = "json") -> str:
        """
        生成分析报告

        Args:
            analysis_result: 分析结果
            format: 报告格式 (json/text)

        Returns:
            报告内容
        """
        if format == "json":
            return json.dumps(analysis_result, indent=2, ensure_ascii=False)
        if format == "text":
            # 创建文本报告
            report = []

            # 添加标题
            report.append("iOS越狱检测分析报告")
            report.append("=" * 50)
            report.append("")

            # 添加摘要
            report.append("摘要:")
            report.append("-" * 20)
            report.append(
                f"越狱检测实现: {'是' if analysis_result['has_jailbreak_detection'] else '否'}"
            )
            report.append(f"检测方法数量: {analysis_result['detection_count']}")
            report.append(f"实现强度: {analysis_result['implementation_strength']}")
            report.append(f"绕过难度: {analysis_result['bypass_difficulty']}")
            report.append("")

            # 添加检测方法详情
            if analysis_result["detected_methods"]:
                report.append("检测方法详情:")
                report.append("-" * 20)
                for method in analysis_result["detected_methods"]:
                    report.append(f"* {method['type']} - {method['description']}")
                    report.append(f"  强度: {method['strength']}")
                    report.append(f"  绕过难度: {method['bypass_difficulty']}")
                    report.append(f"  匹配数量: {len(method['matches'])}")
                    report.append("")
            else:
                report.append("未检测到越狱检测实现")
                report.append("")

            # 添加缺失检测类型
            if analysis_result["missing_detection_types"]:
                report.append("缺失的检测类型:")
                report.append("-" * 20)
                for missing_type in analysis_result["missing_detection_types"]:
                    report.append(f"* {missing_type}")
                report.append("")

            # 添加建议
            if analysis_result["recommendations"]:
                report.append("安全建议:")
                report.append("-" * 20)
                for rec in analysis_result["recommendations"]:
                    report.append(f"* {rec['title']} (优先级: {rec['priority']})")
                    report.append(f"  {rec['description']}")
                    report.append("")

            # 如果有动态分析结果
            if analysis_result.get("dynamic_analysis"):
                dyn = analysis_result["dynamic_analysis"]
                report.append("动态分析结果:")
                report.append("-" * 20)

                if dyn.get("bypassed_checks"):
                    report.append("已绕过的检测:")
                    for check in dyn["bypassed_checks"]:
                        report.append(f"* {check['type']} - {check['method']}")
                        report.append(f"  绕过技术: {check['bypass_technique']}")
                        report.append(f"  成功率: {check['success_rate']}")
                        report.append("")

                if dyn.get("strong_checks"):
                    report.append("较强的检测:")
                    for check in dyn["strong_checks"]:
                        report.append(f"* {check['type']} - {check['method']}")
                        report.append(f"  抵抗力: {check['resistance']}")
                        report.append("")

            return "\n".join(report)
        raise ValueError(f"不支持的报告格式: {format}")
