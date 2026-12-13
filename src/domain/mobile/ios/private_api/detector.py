#!/usr/bin/env python3

"""
iOS私有API检测器

分析iOS应用是否使用了私有API，识别和分类这些API的使用，
评估相关风险，并提供建议。支持静态分析和动态检查。

作者: Claude
日期: 2025-05-01
"""

import json
import logging
import os
import plistlib
import re
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Set, Tuple


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ios_private_api_detector")


class PrivateAPIDetector:
    """
    iOS私有API检测器

    分析iOS应用对私有API的使用，识别和分类这些API，
    评估App Store审核风险和安全风险，提供优化建议。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化私有API检测器

        Args:
            config: 配置字典，支持以下选项:
                - api_database_path: 私有API数据库路径
                - use_dynamic_analysis: 是否使用动态分析
                - output_dir: 输出目录
                - severity_threshold: 严重性阈值
        """
        self.config = config or {}
        self.initialized = False

        # 加载配置
        self.api_database_path = self.config.get("api_database_path")
        self.use_dynamic_analysis = self.config.get("use_dynamic_analysis", False)
        self.output_dir = self.config.get("output_dir", "private_api_results")
        self.severity_threshold = self.config.get("severity_threshold", "low")

        # 私有API数据库
        self.api_database = {}

        # 内置的已知私有API
        self.known_private_apis = {
            # UIKit私有API
            "UIKit": [
                "_accessibilityUserTestingChildren",
                "_accessibilityUserTestingVoiceOverRunning",
                "_addBoundingPathAnimationForView",
                "_addItemProvider",
                "_addShortcut",
                "_adjustForAutomaticKeyboardBottomOffset",
                "_allSystemCursors",
                "_alternateIconName",
                "_alternateIconURL",
                "_animator",
                "_animatorForUse",
                "_appearanceContainer",
                "_applicationDidEnterBackgroundNotification",
                "_applicationWillEnterForegroundNotification",
                "_backgroundStyle",
                "_badgeColor",
                "_badgeCount",
                "_badgeValue",
                "_buttonBarItems",
                "_canAffectStatusBar",
                "_canBeFirstResponder",
                "_canBecomeFirstResponder",
                "_canChangeFirstResponder",
                "_center",
                "_centerOffset",
                "_chainInfo",
            ],
            # Foundation私有API
            "Foundation": [
                "_CFDictionaryGetGarbageCollectionAllocator",
                "_CFGetTSD",
                "_CFProcessPath",
                "_CFRunLoopGet2",
                "_CFTemporaryDirectory",
                "_NSAllowConcurrentAccessDuringCallback",
                "_NSClrMetaContent",
                "_NSConcreteStack",
                "_NSContainsRect",
                "_NSDeallocateObject",
                "_NSDivideRect",
                "_NSExtraRefCount",
                "_NSFullUserName",
                "_NSGetBaseClass",
                "_NSGetNextMapEnumeratorPair",
                "_NSGetObjCEnv",
                "_NSGetSizeAndAlignment",
                "_NSIsFreedObject",
                "_NSLogPageSize",
                "_NSMessageBuilder",
                "_NSNextMapEnumeratorPair",
                "_NSQueryDatabaseArrayUsingPredicate",
            ],
            # Security私有API
            "Security": [
                "SecItemAdd",
                "SecItemCopyMatching",
                "SecItemDelete",
                "SecItemUpdate",
                "_SecKeychainItemSetLocalUserPassphraseWithLibContext",
                "_SecKeyGetCSP",
                "_SecKeyGetCSSMKey",
                "_SecKeyGetStrongRefKey",
                "_SecKeychainCheckUserPassword",
                "_SecTrustEvaluateIfNecessary",
                "_SecTrustGetActivity",
                "_SecTrustSetActivity",
                "_SecTrustSetOptions",
            ],
            # Core Graphics私有API
            "CoreGraphics": [
                "CGFontCreateWithPlatformFont",
                "CGFontGetFontBBox",
                "CGFontGetFontName",
                "CGFontGetGlyphAdvances",
                "CGFontGetGlyphPath",
                "CGFontGetHMetrics",
                "CGFontGetItalicAngle",
                "CGFontGetNumberOfGlyphs",
                "CGFontGetStemV",
                "CGFontGetUnitsPerEm",
                "CGFontGetVMetrics",
                "CGGetDisplaysWithPoint",
                "_CGBitmapContextGetAlphaInfo",
                "_CGContextAddPathAndCurveToPoint",
                "_CGContextCopyPath",
                "_CGContextDrawGlyphs",
                "_CGContextGetGState",
                "_CGDataConsumerCreateWithURL",
                "_CGImageSourceGetType",
                "_CGImageSourceInitAtIndex",
                "_CGImageSourceInitWithData",
                "_CGWindowListCopyWindowInfo",
                "_CGWindowListCreateDescriptionFromArray",
                "_CGWindowListCreateImage",
                "_CGWindowListCreateImageFromArray",
            ],
            # IOKit私有API
            "IOKit": [
                "IOHIDGetTypeID",
                "IOHIDManagerClose",
                "IOHIDManagerCreate",
                "IOHIDManagerGetDevices",
                "IOHIDManagerOpen",
                "IOHIDManagerRegisterDeviceMatchingCallback",
                "IOHIDManagerRegisterDeviceRemovalCallback",
                "IOHIDManagerScheduleWithRunLoop",
                "IOHIDManagerSetDeviceMatching",
                "IOHIDManagerUnscheduleFromRunLoop",
                "IOHIDValueGetIntegerValue",
                "IOHIDValueGetLength",
                "IOHIDValueGetTimeStamp",
                "IOIteratorNext",
                "IOObjectRelease",
                "IORegistryEntryCreateCFProperty",
                "IORegistryEntryFromPath",
                "IORegistryEntryGetChildIterator",
                "IORegistryEntryGetParentIterator",
                "IORegistryEntryGetPath",
                "IORegistryEntryGetRegistryEntryID",
                "IOServiceGetMatchingService",
                "IOServiceGetMatchingServices",
                "IOServiceMatching",
            ],
            # 其他常见私有API
            "Other": [
                "_LSBundlePathForMainAppBundle",
                "_LSCopySensitiveURLSchemes",
                "_LSGetApplicationBundleID",
                "_LSGetApplicationBundleURL",
                "_LSGetInstalledMobileApps",
                "_LSGetMainAppInstalledVersionNumber",
                "_LSInstallApplication",
                "_LSInstalledMobileApps",
                "_ZN6remote9to_stringEP7objcabc",
                "_dyld_get_all_image_infos",
                "_dyld_get_image_header",
                "_dyld_get_image_name",
                "_dyld_get_image_vmaddr_slide",
                "_dyld_image_count",
                "_dyld_launch_mode",
                "_dyld_present",
                "_dyld_register_func_for_add_image",
                "_dyld_register_func_for_remove_image",
                "kCFCoreFoundationVersionNumber",
                "ptrace",
                "syscall",
                "sysctl",
                "sysctlbyname",
                "uname",
                "mach_ports_register",
                "mach_task_self",
                "mach_vm_allocate",
                "mach_vm_deallocate",
                "mach_vm_protect",
                "mach_vm_read",
                "mach_vm_region",
                "mach_vm_write",
                "task_for_pid",
                "task_name_for_pid",
                "task_threads",
                "thread_info",
                "proc_info",
                "fork",
                "vfork",
                "execve",
                "proc_listpids",
                "proc_pidinfo",
                "proc_pidpath",
            ],
        }

        # API风险分类
        self.api_risk_categories = {
            "REJECTION_RISK": {
                "description": "可能导致App Store审核拒绝的API",
                "severity": "high",
                "apis": [
                    "_dyld_get_image_name",
                    "_dyld_get_all_image_infos",
                    "ptrace",
                    "task_for_pid",
                    "proc_info",
                    "_LSCopySensitiveURLSchemes",
                    "_LSGetInstalledMobileApps",
                    "sysctl",
                    "sysctlbyname",
                    "_dyld_image_count",
                    "task_threads",
                    "thread_info",
                    "proc_pidinfo",
                    "mach_vm_read",
                    "mach_vm_write",
                ],
            },
            "PRIVACY_RISK": {
                "description": "可能访问用户隐私数据的API",
                "severity": "high",
                "apis": [
                    "_LSGetInstalledMobileApps",
                    "_LSInstalledMobileApps",
                    "proc_pidpath",
                    "_LSGetApplicationBundleID",
                    "_LSGetApplicationBundleURL",
                    "_accessibilityUserTestingVoiceOverRunning",
                ],
            },
            "STABILITY_RISK": {
                "description": "可能影响应用稳定性的API",
                "severity": "medium",
                "apis": [
                    "_dyld_register_func_for_add_image",
                    "_dyld_register_func_for_remove_image",
                    "mach_vm_allocate",
                    "mach_vm_deallocate",
                    "mach_vm_protect",
                    "mach_task_self",
                ],
            },
            "SECURITY_RISK": {
                "description": "可能引入安全风险的API",
                "severity": "high",
                "apis": [
                    "execve",
                    "fork",
                    "vfork",
                    "syscall",
                    "_SecKeychainCheckUserPassword",
                    "_SecTrustSetOptions",
                ],
            },
            "COMPATIBILITY_RISK": {
                "description": "可能导致不同iOS版本兼容性问题的API",
                "severity": "medium",
                "apis": [
                    "kCFCoreFoundationVersionNumber",
                    "_CGBitmapContextGetAlphaInfo",
                    "_CGContextGetGState",
                    "_CGImageSourceGetType",
                ],
            },
            "UI_RISK": {
                "description": "可能导致UI问题的API",
                "severity": "low",
                "apis": [
                    "_addBoundingPathAnimationForView",
                    "_animatorForUse",
                    "_appearanceContainer",
                    "_badgeColor",
                    "_badgeValue",
                    "_canAffectStatusBar",
                ],
            },
        }

        # 创建输出目录
        os.makedirs(self.output_dir, exist_ok=True)

    def initialize(self) -> bool:
        """
        初始化私有API检测器

        Returns:
            初始化是否成功
        """
        # 加载API数据库
        self._load_api_database()

        self.initialized = True
        logger.info("私有API检测器初始化完成")
        return True

    def _load_api_database(self) -> None:
        """加载API数据库"""
        if self.api_database_path and os.path.exists(self.api_database_path):
            try:
                with open(self.api_database_path, encoding="utf-8") as f:
                    self.api_database = json.load(f)
                logger.info(f"从 {self.api_database_path} 加载API数据库")
            except Exception as e:
                logger.error(f"加载API数据库失败: {e}")
                # 使用内置API数据库作为备份
                logger.info("由于加载失败，使用内置API数据库")
                self.api_database = self.known_private_apis
        else:
            # 使用内置的API数据库
            logger.info("使用内置API数据库")
            self.api_database = self.known_private_apis

            # 尝试自动构建更完整的API数据库
            try:
                self._build_extended_api_database()
            except Exception as e:
                logger.error(f"构建扩展API数据库失败: {e}")

        # 计算总API数
        total_apis = sum(len(apis) for apis in self.api_database.values())
        logger.info(f"API数据库加载完成，包含 {total_apis} 个私有API")

    def _build_extended_api_database(self) -> None:
        """
        构建扩展的API数据库
        尝试通过分析系统框架头文件和符号来扩展API数据库
        """
        logger.info("开始构建扩展API数据库")

        # 尝试从SDK头文件获取更多私有API（如果可用）
        sdk_path = self.config.get("sdk_path")
        if sdk_path and os.path.exists(sdk_path):
            frameworks_path = os.path.join(sdk_path, "System/Library/Frameworks")
            if os.path.exists(frameworks_path):
                for framework in os.listdir(frameworks_path):
                    if framework.endswith(".framework"):
                        # 处理每个框架
                        framework_name = framework.replace(".framework", "")
                        headers_path = os.path.join(frameworks_path, framework, "Headers")
                        private_headers_path = os.path.join(
                            frameworks_path, framework, "PrivateHeaders"
                        )

                        # 处理私有头文件
                        if os.path.exists(private_headers_path):
                            apis = self._extract_apis_from_headers(private_headers_path)
                            if framework_name not in self.api_database:
                                self.api_database[framework_name] = []
                            self.api_database[framework_name].extend(apis)
                            logger.info(f"从框架 {framework_name} 提取了 {len(apis)} 个私有API")

        # 去重
        for framework, apis in self.api_database.items():
            self.api_database[framework] = list(set(apis))

        logger.info("扩展API数据库构建完成")

    def _extract_apis_from_headers(self, headers_path: str) -> List[str]:
        """
        从头文件中提取API

        Args:
            headers_path: 头文件目录

        Returns:
            API列表
        """
        apis = []

        # 查找所有头文件
        for root, _, files in os.walk(headers_path):
            for file in files:
                if file.endswith(".h"):
                    file_path = os.path.join(root, file)
                    try:
                        with open(file_path, errors="ignore", encoding="utf-8") as f:
                            content = f.read()

                            # 找出函数声明、属性和方法
                            # 函数声明模式
                            func_pattern = r"extern\s+\w+\s+\*?([A-Za-z0-9_]+)\s*\("
                            for match in re.finditer(func_pattern, content):
                                apis.append(match.group(1))

                            # 属性模式
                            prop_pattern = r"@property\s+.*?\s+([A-Za-z0-9_]+)\s*;"
                            for match in re.finditer(prop_pattern, content):
                                apis.append(match.group(1))

                            # 方法模式
                            method_pattern = r"[-+]\s*\(.*?\)\s*([A-Za-z0-9_:]+)"
                            for match in re.finditer(method_pattern, content):
                                # 移除参数冒号
                                method = match.group(1).replace(":", "")
                                if method:
                                    apis.append(method)

                    except Exception as e:
                        logger.debug(f"解析头文件 {file_path} 时出错: {e}")

        return apis

    def analyze_app(
        self, app_dir: str, executable_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析应用是否使用私有API

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            options: 分析选项

        Returns:
            分析结果
        """
        if not self.initialized:
            self.initialize()

        logger.info("开始分析私有API使用")
        options = options or {}

        # 获取分析深度
        analysis_depth = options.get("depth", "standard")

        # 基本分析结果结构
        result = {
            "detected_apis": [],
            "risk_categories": {},
            "total_private_apis": 0,
            "binary_frameworks": {},
            "has_private_api_usage": False,
            "recommendations": [],
            "api_usage_summary": {},
        }

        # 执行静态分析
        static_results = self._perform_static_analysis(app_dir, executable_path)
        result.update(static_results)

        # 统计风险类别
        self._categorize_api_risks(result)

        # 生成建议
        result["recommendations"] = self._generate_recommendations(result)

        # 执行动态分析(如果启用)
        if self.use_dynamic_analysis and analysis_depth in ["standard", "deep"]:
            try:
                dynamic_results = self._perform_dynamic_analysis(app_dir, executable_path)
                result["dynamic_analysis"] = dynamic_results

                # 合并动态发现的API
                if "detected_apis" in dynamic_results:
                    for api in dynamic_results["detected_apis"]:
                        if api not in result["detected_apis"]:
                            result["detected_apis"].append(api)

                    # 更新统计
                    result["total_private_apis"] = len(result["detected_apis"])
                    result["has_private_api_usage"] = result["total_private_apis"] > 0

                    # 重新分类风险
                    self._categorize_api_risks(result)

                    # 更新建议
                    result["recommendations"] = self._generate_recommendations(result)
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
        logger.info("执行私有API静态分析")

        detected_apis = []
        binary_frameworks = {}

        # 检查可执行文件
        if executable_path and os.path.exists(executable_path):
            # 获取链接的框架
            linked_frameworks = self._get_linked_frameworks(executable_path)
            binary_frameworks["main_executable"] = linked_frameworks

            # 检查二进制文件中的符号
            apis_in_binary = self._check_binary_symbols(executable_path)

            # 添加发现的API
            for api in apis_in_binary:
                if api not in detected_apis:
                    framework = self._get_api_framework(api)
                    detected_apis.append(
                        {
                            "api": api,
                            "framework": framework,
                            "location": "main_executable",
                            "type": "import",
                            "risk_category": self._get_api_risk_category(api),
                        }
                    )

        # 检查嵌入式框架
        frameworks_dir = os.path.join(app_dir, "Frameworks")
        if os.path.exists(frameworks_dir):
            for item in os.listdir(frameworks_dir):
                if item.endswith(".framework"):
                    framework_path = os.path.join(frameworks_dir, item)
                    framework_binary = self._find_framework_binary(framework_path, item)

                    if framework_binary:
                        # 获取链接的框架
                        linked_frameworks = self._get_linked_frameworks(framework_binary)
                        binary_frameworks[item] = linked_frameworks

                        # 检查二进制文件中的符号
                        apis_in_framework = self._check_binary_symbols(framework_binary)

                        # 添加发现的API
                        for api in apis_in_framework:
                            if not any(d["api"] == api for d in detected_apis):
                                framework = self._get_api_framework(api)
                                detected_apis.append(
                                    {
                                        "api": api,
                                        "framework": framework,
                                        "location": item,
                                        "type": "import",
                                        "risk_category": self._get_api_risk_category(api),
                                    }
                                )

        # 检查Objective-C源代码中的使用(如果有)
        objc_apis = self._check_source_code(app_dir)
        for api, info in objc_apis.items():
            if not any(d["api"] == api for d in detected_apis):
                framework = self._get_api_framework(api)
                detected_apis.append(
                    {
                        "api": api,
                        "framework": framework,
                        "location": info["file"],
                        "line": info.get("line", 0),
                        "type": "source",
                        "risk_category": self._get_api_risk_category(api),
                    }
                )

        # 生成API使用摘要
        api_usage_summary = self._generate_api_usage_summary(detected_apis)

        return {
            "detected_apis": detected_apis,
            "binary_frameworks": binary_frameworks,
            "total_private_apis": len(detected_apis),
            "has_private_api_usage": len(detected_apis) > 0,
            "api_usage_summary": api_usage_summary,
            "analysis_timestamp": self._get_timestamp(),
            "analysis_version": "1.2.0",
        }

    def _get_timestamp(self) -> str:
        """获取当前时间戳"""
        from datetime import datetime

        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _perform_dynamic_analysis(self, app_dir: str, executable_path: str) -> Dict[str, Any]:
        """
        执行动态分析

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径

        Returns:
            动态分析结果
        """
        # 注意: 此函数需要连接到真实设备执行，这里只是示例结构
        # 实际实现需要连接设备，安装应用并使用Frida等工具执行动态分析

        logger.info("执行私有API动态分析")

        # 创建结果字典
        result = {
            "detected_apis": [],
            "api_call_traces": [],
            "runtime_symbols": [],
            "analysis_timestamp": self._get_timestamp(),
        }

        # 检查是否有配置的Frida脚本路径
        frida_script_path = self.config.get("frida_script_path")
        device_id = self.config.get("device_id")
        bundle_id = self.config.get("bundle_id")

        if frida_script_path and os.path.exists(frida_script_path) and bundle_id:
            try:
                # 这里添加与设备交互的代码
                logger.info(
                    f"准备在设备{device_id or '默认设备'}上启动应用{bundle_id}并执行Frida脚本"
                )

                # 设置Frida监控会话
                # 注意: 这里只是代码结构，实际需要根据环境安装和配置Frida
                try:
                    from src.infrastructure.frida.stnel_global import get_frida_module

                    frida = get_frida_module()
                    if frida is None:
                        raise RuntimeError("stnel (certus) not available")

                    # 连接设备
                    if device_id:
                        device = frida.get_device(device_id)
                    else:
                        device = frida.get_usb_device()

                    # 读取Frida脚本
                    with open(frida_script_path, encoding="utf-8") as f:
                        frida_script_content = f.read()

                    # 定义消息回调
                    def on_message(message: Any, data: Any) -> None:
                        if message["type"] == "send":
                            payload = message["payload"]
                            if isinstance(payload, dict):
                                if payload.get("type") == "api_call":
                                    api = payload.get("api")
                                    if api and api not in [
                                        a["api"] for a in result["detected_apis"]
                                    ]:
                                        framework = self._get_api_framework(api)
                                        result["detected_apis"].append(
                                            {
                                                "api": api,
                                                "framework": framework,
                                                "location": "runtime",
                                                "type": "dynamic",
                                                "risk_category": self._get_api_risk_category(api),
                                                "timestamp": payload.get("timestamp"),
                                            }
                                        )

                                if payload.get("type") == "api_trace":
                                    result["api_call_traces"].append(payload)

                                if payload.get("type") == "runtime_symbol":
                                    result["runtime_symbols"].append(payload.get("symbol"))

                    # 启动会话
                    pid = device.spawn([bundle_id])
                    session = device.attach(pid)
                    script = session.create_script(frida_script_content)
                    script.on("message", on_message)
                    script.load()
                    device.resume(pid)

                    # 等待一段时间
                    import time

                    monitoring_time = self.config.get("dynamic_monitoring_time", 60)
                    logger.info(f"动态监控会话开始，将持续{monitoring_time}秒")
                    time.sleep(monitoring_time)

                    # 清理会话
                    script.unload()
                    session.detach()
                    logger.info("动态监控会话结束")

                except ImportError:
                    logger.error("未找到Frida库，无法执行动态分析")
                except Exception as e:
                    logger.error(f"执行Frida动态分析时出错: {e}")

            except Exception as e:
                logger.error(f"执行动态分析时出错: {e}")
        else:
            logger.warning("未配置Frida脚本路径或应用Bundle ID，跳过动态分析")

        return result

    def _get_linked_frameworks(self, binary_path: str) -> List[str]:
        """
        获取二进制文件链接的框架

        Args:
            binary_path: 二进制文件路径

        Returns:
            链接的框架列表
        """
        frameworks = []

        try:
            # 使用otool获取链接的框架
            result = subprocess.run(["otool", "-L", binary_path], capture_output=True, text=True)

            if result.returncode == 0:
                lines = result.stdout.splitlines()

                # 跳过第一行(表示二进制文件本身)
                for line in lines[1:]:
                    # 提取框架路径
                    match = re.search(r"^\s+([^\s]+)", line)
                    if match:
                        framework_path = match.group(1)
                        # 提取框架名称
                        framework_name = os.path.basename(framework_path)
                        # 移除版本信息
                        framework_name = re.sub(r"\.framework/.*$", ".framework", framework_name)
                        frameworks.append(framework_name)
        except Exception as e:
            logger.error(f"获取链接框架失败: {e}")

        return frameworks

    def _check_binary_symbols(self, binary_path: str) -> List[str]:
        """
        检查二进制文件中的符号

        Args:
            binary_path: 二进制文件路径

        Returns:
            私有API列表
        """
        private_apis = []

        try:
            # 使用nm获取符号
            result = subprocess.run(["nm", "-u", binary_path], capture_output=True, text=True)

            if result.returncode == 0:
                lines = result.stdout.splitlines()

                # 生成所有私有API的集合，用于快速查找
                all_private_apis = set()
                for framework_apis in self.api_database.values():
                    all_private_apis.update(framework_apis)

                # 检查每一行是否包含私有API
                for line in lines:
                    # 尝试提取符号名称
                    match = re.search(r"^\s*\w+\s+\w+\s+_?([^\s]+)$", line)
                    if match:
                        symbol = match.group(1)
                        # 检查是否以下划线开头，如果是，去掉下划线再检查
                        if symbol.startswith("_"):
                            plain_symbol = symbol[1:]
                            if plain_symbol in all_private_apis:
                                private_apis.append(plain_symbol)
                        # 直接检查符号
                        elif symbol in all_private_apis:
                            private_apis.append(symbol)
        except Exception as e:
            logger.error(f"检查二进制符号失败: {e}")

        return private_apis

    def _find_framework_binary(self, framework_path: str, framework_name: str) -> Optional[str]:
        """
        找到框架中的二进制文件

        Args:
            framework_path: 框架目录路径
            framework_name: 框架名称

        Returns:
            二进制文件路径或None
        """
        # 移除.framework后缀
        binary_name = framework_name.replace(".framework", "")
        binary_path = os.path.join(framework_path, binary_name)

        if os.path.exists(binary_path) and os.path.isfile(binary_path):
            return binary_path

        return None

    def _check_source_code(self, app_dir: str) -> Dict[str, Dict[str, Any]]:
        """
        检查源代码中的私有API使用

        Args:
            app_dir: 应用目录

        Returns:
            私有API使用字典
        """
        # 注意: 这个函数假设我们有访问源代码的权限
        # 但在实际情况下，我们通常只有已编译的应用
        # 所以这主要用于内部开发阶段检查

        api_usage = {}

        # 定义要搜索的文件扩展名
        extensions = [".h", ".m", ".mm", ".swift"]

        # 生成所有私有API的集合，用于快速查找
        all_private_apis = set()
        for framework_apis in self.api_database.values():
            all_private_apis.update(framework_apis)

        # 遍历目录查找文件
        for root, _, files in os.walk(app_dir):
            for file in files:
                if any(file.endswith(ext) for ext in extensions):
                    file_path = os.path.join(root, file)
                    try:
                        with open(file_path, errors="ignore", encoding="utf-8") as f:
                            content = f.read()
                            lines = content.splitlines()

                            for line_num, line in enumerate(lines, 1):
                                # 检查行中是否含有私有API调用
                                for api in all_private_apis:
                                    pattern = rf"\b{re.escape(api)}\b"
                                    if re.search(pattern, line):
                                        # 相对路径
                                        rel_path = os.path.relpath(file_path, app_dir)
                                        api_usage[api] = {
                                            "file": rel_path,
                                            "line": line_num,
                                            "content": line.strip(),
                                        }
                    except (OSError, UnicodeDecodeError):
                        # 跳过无法读取的文件
                        pass

        return api_usage

    def _get_api_framework(self, api: str) -> str:
        """
        获取API所属的框架

        Args:
            api: API名称

        Returns:
            框架名称
        """
        for framework, apis in self.api_database.items():
            if api in apis:
                return framework

        return "Unknown"

    def _get_api_risk_category(self, api: str) -> str:
        """
        获取API的风险类别

        Args:
            api: API名称

        Returns:
            风险类别
        """
        for category, info in self.api_risk_categories.items():
            if api in info["apis"]:
                return category

        return "GENERAL_PRIVATE_API"

    def _categorize_api_risks(self, result: Dict[str, Any]) -> None:
        """
        对API进行风险分类

        Args:
            result: 分析结果
        """
        risk_categories = {}

        # 初始化风险类别
        for category, info in self.api_risk_categories.items():
            risk_categories[category] = {
                "description": info["description"],
                "severity": info["severity"],
                "count": 0,
                "apis": [],
            }

        # 添加一般私有API类别
        risk_categories["GENERAL_PRIVATE_API"] = {
            "description": "一般私有API",
            "severity": "low",
            "count": 0,
            "apis": [],
        }

        # 分类API
        for api_info in result["detected_apis"]:
            category = api_info.get("risk_category", "GENERAL_PRIVATE_API")
            api = api_info["api"]

            if category in risk_categories:
                risk_categories[category]["count"] += 1
                risk_categories[category]["apis"].append(api)

        # 只保留有API的类别
        result["risk_categories"] = {k: v for k, v in risk_categories.items() if v["count"] > 0}

    def _generate_api_usage_summary(self, detected_apis: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        生成API使用摘要

        Args:
            detected_apis: 检测到的API列表

        Returns:
            API使用摘要
        """
        summary = {"by_framework": {}, "by_risk_category": {}, "by_location": {}}

        # 按框架统计
        for api_info in detected_apis:
            framework = api_info["framework"]
            if framework not in summary["by_framework"]:
                summary["by_framework"][framework] = 0
            summary["by_framework"][framework] += 1

        # 按风险类别统计
        for api_info in detected_apis:
            category = api_info.get("risk_category", "GENERAL_PRIVATE_API")
            if category not in summary["by_risk_category"]:
                summary["by_risk_category"][category] = 0
            summary["by_risk_category"][category] += 1

        # 按位置统计
        for api_info in detected_apis:
            location = api_info["location"]
            if location not in summary["by_location"]:
                summary["by_location"][location] = 0
            summary["by_location"][location] += 1

        return summary

    def _generate_recommendations(self, result: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        生成建议

        Args:
            result: 分析结果

        Returns:
            建议列表
        """
        recommendations = []

        # 如果没有私有API使用，返回空建议
        if not result["has_private_api_usage"]:
            return []

        # 检查是否有高风险API
        high_risk_categories = []
        for category, info in result["risk_categories"].items():
            if info["severity"] == "high":
                high_risk_categories.append(category)

        if high_risk_categories:
            # 添加高风险API移除建议
            recommendations.append(
                {
                    "id": "PRIVATE_API_REC_001",
                    "title": "移除高风险私有API",
                    "description": f"应用使用了高风险私有API，可能导致App Store审核拒绝。建议移除以下类别的私有API: {', '.join(high_risk_categories)}。",
                    "priority": "high",
                }
            )

            # 对特定风险类别添加具体建议
            if "REJECTION_RISK" in high_risk_categories:
                recommendations.append(
                    {
                        "id": "PRIVATE_API_REC_002",
                        "title": "更换可能导致审核拒绝的API",
                        "description": "应用使用了可能导致App Store审核自动拒绝的私有API，建议使用公开API替代。特别是与进程信息、动态库加载和系统信息相关的API。",
                        "priority": "high",
                    }
                )

            if "PRIVACY_RISK" in high_risk_categories:
                recommendations.append(
                    {
                        "id": "PRIVATE_API_REC_003",
                        "title": "处理隐私敏感API",
                        "description": "应用使用了可能访问用户隐私数据的私有API，这违反了App Store隐私政策。建议实现替代方案或确保明确获得用户同意。",
                        "priority": "high",
                    }
                )

            if "SECURITY_RISK" in high_risk_categories:
                recommendations.append(
                    {
                        "id": "PRIVATE_API_REC_004",
                        "title": "处理安全风险API",
                        "description": "应用使用了可能引入安全风险的私有API，如执行命令或访问进程内存。建议使用更安全的替代方案。",
                        "priority": "high",
                    }
                )

        # 检查是否有中等风险API
        medium_risk_categories = []
        for category, info in result["risk_categories"].items():
            if info["severity"] == "medium":
                medium_risk_categories.append(category)

        if medium_risk_categories:
            # 添加中等风险API评估建议
            recommendations.append(
                {
                    "id": "PRIVATE_API_REC_005",
                    "title": "评估中等风险私有API",
                    "description": f"应用使用了中等风险私有API，可能导致兼容性或稳定性问题。建议评估以下类别的私有API使用: {', '.join(medium_risk_categories)}。",
                    "priority": "medium",
                }
            )

            # 对特定风险类别添加具体建议
            if "STABILITY_RISK" in medium_risk_categories:
                recommendations.append(
                    {
                        "id": "PRIVATE_API_REC_006",
                        "title": "处理稳定性风险API",
                        "description": "应用使用了可能影响稳定性的私有API，如动态库注册和内存管理相关API。建议评估其必要性，并考虑使用公开API替代。",
                        "priority": "medium",
                    }
                )

            if "COMPATIBILITY_RISK" in medium_risk_categories:
                recommendations.append(
                    {
                        "id": "PRIVATE_API_REC_007",
                        "title": "处理兼容性风险API",
                        "description": "应用使用了可能导致iOS版本兼容性问题的私有API。建议增加版本检查，或使用公开API替代。",
                        "priority": "medium",
                    }
                )

        # 通用建议
        if len(result["detected_apis"]) > 0:
            recommendations.append(
                {
                    "id": "PRIVATE_API_REC_008",
                    "title": "实施私有API使用政策",
                    "description": f"应用总共使用了{len(result['detected_apis'])}个私有API。建议制定明确的私有API使用政策，并在团队内部加强代码审查。",
                    "priority": "medium",
                }
            )

            recommendations.append(
                {
                    "id": "PRIVATE_API_REC_009",
                    "title": "使用方法替换或Hook",
                    "description": "如果某些私有API是必须的，考虑使用方法替换或Hook机制在运行时应对不同iOS版本。注意这种方法仍有App Store审核风险。",
                    "priority": "low",
                }
            )

        return recommendations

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
            report.append("iOS私有API使用分析报告")
            report.append("=" * 50)
            report.append("")

            # 添加摘要
            report.append("摘要:")
            report.append("-" * 20)
            report.append(
                f"私有API使用: {'是' if analysis_result['has_private_api_usage'] else '否'}"
            )
            report.append(f"检测到的私有API数量: {analysis_result['total_private_apis']}")
            report.append("")

            # 添加风险类别
            if analysis_result["risk_categories"]:
                report.append("风险类别:")
                report.append("-" * 20)
                for category, info in analysis_result["risk_categories"].items():
                    report.append(f"* {category} - {info['description']}")
                    report.append(f"  严重性: {info['severity']}")
                    report.append(f"  API数量: {info['count']}")
                    if len(info["apis"]) <= 5:
                        report.append(f"  API: {', '.join(info['apis'])}")
                    else:
                        report.append(f"  API示例: {', '.join(info['apis'][:5])}...")
                    report.append("")

            # 添加API使用摘要
            if "api_usage_summary" in analysis_result:
                summary = analysis_result["api_usage_summary"]
                report.append("API使用摘要:")
                report.append("-" * 20)

                if "by_framework" in summary:
                    report.append("按框架统计:")
                    for framework, count in summary["by_framework"].items():
                        report.append(f"  {framework}: {count}个API")
                    report.append("")

                if "by_risk_category" in summary:
                    report.append("按风险类别统计:")
                    for category, count in summary["by_risk_category"].items():
                        report.append(f"  {category}: {count}个API")
                    report.append("")

                if "by_location" in summary:
                    report.append("按位置统计:")
                    for location, count in summary["by_location"].items():
                        report.append(f"  {location}: {count}个API")
                    report.append("")

            # 添加建议
            if analysis_result["recommendations"]:
                report.append("改进建议:")
                report.append("-" * 20)
                for rec in analysis_result["recommendations"]:
                    report.append(f"* {rec['title']} (优先级: {rec['priority']})")
                    report.append(f"  {rec['description']}")
                    report.append("")

            # 添加API详情
            if analysis_result["detected_apis"] and len(analysis_result["detected_apis"]) <= 20:
                report.append("私有API详情:")
                report.append("-" * 20)
                for api_info in analysis_result["detected_apis"]:
                    report.append(f"* {api_info['api']}")
                    report.append(f"  框架: {api_info['framework']}")
                    report.append(f"  位置: {api_info['location']}")
                    if "line" in api_info:
                        report.append(f"  行号: {api_info['line']}")
                    report.append(
                        f"  风险类别: {api_info.get('risk_category', 'GENERAL_PRIVATE_API')}"
                    )
                    report.append("")
            elif analysis_result["detected_apis"]:
                report.append("私有API详情:")
                report.append("-" * 20)
                report.append(
                    f"发现{len(analysis_result['detected_apis'])}个私有API，太多无法完全显示，请查看JSON报告。"
                )
                report.append("")

            return "\n".join(report)
        raise ValueError(f"不支持的报告格式: {format}")


if __name__ == "__main__":
    # 简单命令行接口
    import argparse

    parser = argparse.ArgumentParser(description="iOS私有API检测器")
    parser.add_argument("app_dir", help="应用目录路径")
    parser.add_argument("--executable", help="可执行文件路径")
    parser.add_argument("--database", help="私有API数据库路径")
    parser.add_argument("--output", help="输出文件路径")
    parser.add_argument("--format", choices=["json", "text"], default="text", help="输出格式")
    parser.add_argument("--dynamic", action="store_true", help="启用动态分析")

    args = parser.parse_args()

    # 查找可执行文件(如果未指定)
    executable_path = args.executable
    if not executable_path:
        app_name = os.path.basename(args.app_dir)
        if app_name.endswith(".app"):
            app_name = app_name[:-4]
        executable_path = os.path.join(args.app_dir, app_name)
        if not os.path.exists(executable_path):
            print(f"警告: 未找到可执行文件: {executable_path}")
            print("尝试在应用目录中搜索...")

            # 搜索可执行文件
            found = False
            for file in os.listdir(args.app_dir):
                file_path = os.path.join(args.app_dir, file)
                if os.path.isfile(file_path) and os.access(file_path, os.X_OK):
                    try:
                        from src.utils.binary_strings import is_macho_executable

                        if is_macho_executable(file_path):
                            executable_path = file_path
                            found = True
                            print(f"找到可执行文件: {executable_path}")
                            break
                    except Exception:
                        continue

            if not found:
                print("未找到可执行文件，将尝试只分析应用目录")
                executable_path = None

    # 创建检测器
    detector = PrivateAPIDetector(
        {"api_database_path": args.database, "use_dynamic_analysis": args.dynamic}
    )

    try:
        # 初始化检测器
        if not detector.initialize():
            print("初始化私有API检测器失败")
            sys.exit(1)

        # 分析应用
        result = detector.analyze_app(args.app_dir, executable_path)

        # 生成报告
        report = detector.generate_report(result, args.format)

        # 输出报告
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(report)
            print(f"报告已保存到: {args.output}")
        else:
            print(report)

    except Exception as e:
        print(f"分析失败: {e}")
        sys.exit(1)
