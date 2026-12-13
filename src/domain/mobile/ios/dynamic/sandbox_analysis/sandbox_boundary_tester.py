#!/usr/bin/env python3
"""
动态沙盒边界测试模块

提供对iOS应用沙盒边界的动态测试功能，包括沙盒绕过分析和iOS 16+新引入的沙盒权限检查。

作者: Claude
日期: 2025年4月20日
版本: 0.2.0
"""

import json
import logging
import os
import plistlib
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Optional

from src.domain.mobile.dynamic.frida_cli import frida_ps


# 配置日志
logger = logging.getLogger(__name__)


class SandboxBoundaryTester:
    """沙盒边界测试类"""

    def __init__(
        self, runtime_monitor: Optional[Any] = None, simulator_integrator: Optional[Any] = None
    ) -> None:
        """
        初始化沙盒边界测试器

        参数:
            runtime_monitor: 运行时监控器实例
            simulator_integrator: 模拟器集成器实例
        """
        self.runtime_monitor = runtime_monitor
        self.simulator_integrator = simulator_integrator
        self.temp_dir = tempfile.mkdtemp(prefix="sandbox_test_")

        # 沙盒关键路径
        self.sandbox_paths = {
            "app_bundle": "",  # 应用包路径，将在测试时设置
            "documents": "Documents",
            "library": "Library",
            "tmp": "tmp",
            "caches": "Library/Caches",
            "preferences": "Library/Preferences",
        }

        # iOS 16+新增沙盒权限
        self.ios16_permissions = [
            "com.apple.security.temporary-exception.shared-preference",
            "com.apple.security.temporary-exception.files.home-relative-path",
            "com.apple.security.temporary-exception.mach-lookup.global-name",
            "com.apple.security.temporary-exception.iokit-user-client-class",
            "com.apple.developer.icloud-services",
            "com.apple.developer.icloud-container-environment",
            "com.apple.developer.applesignin",
            "com.apple.developer.associated-domains",
            "com.apple.developer.authentication-services.autofill-credential-provider",
            "com.apple.developer.game-center",
            "com.apple.developer.networking.wifi-info",
            "com.apple.developer.networking.HotspotConfiguration",
            "com.apple.developer.networking.multipath",
            "com.apple.developer.networking.networkextension",
            "com.apple.developer.nfc.readersession.formats",
            "com.apple.developer.usernotifications.filtering",
            "com.apple.developer.usernotifications.critical-alerts",
            "com.apple.developer.homekit",
            "com.apple.developer.healthkit",
            "com.apple.developer.healthkit.access",
            "com.apple.developer.siri",
            "com.apple.developer.classroom.student-app",
            "com.apple.developer.exposure-notification",
            "com.apple.developer.driverkit.transport.usb",
            "com.apple.developer.system-extension.install",
            "com.apple.developer.security.vpn-provider",  # 新增VPN权限
        ]

        # iOS 16+ 默认禁止访问的API
        self.ios16_restricted_apis = [
            "NSFileManager fileExistsAtPath:/private/var/mobile",
            "NSFileManager fileExistsAtPath:/var/mobile",
            "access() for /private/var/mobile",
            "opendir() for /private/var/mobile",
            "stat() for /private/var/mobile",
            "canOpenURL:tel:",
            "canOpenURL:facetime:",
            "mediaServicesWereReset",
            "locationManagerDidPauseLocationUpdates",
            "MPNowPlayingInfoCenter.defaultCenter",
            "UIDevice.currentDevice.identifierForVendor",
            # 新增iOS 16+ API限制
            "ICScannerDevice",
            "AVCaptureDeviceDiscoverySession",
            "CBCentralManager bluetoothState",
            "CNContact.descriptorForAllComparatorKeys",
            "EKEventStore.authorizationStatusForEntityType",
        ]

        # iOS 16+ 容器化访问
        self.ios16_containerized_access = [
            "/private/var/mobile/Containers/Data/Application/",
            "/private/var/mobile/Containers/Bundle/Application/",
            "/private/var/mobile/Containers/Shared/AppGroup/",
            "/private/var/mobile/Library/Caches/com.apple.containermanagerd/",
            # 新增iOS 16+ 容器化路径
            "/private/var/mobile/Containers/Shared/SystemGroup/",
            "/private/var/mobile/Containers/Shared/AppGroup/",
            "/private/var/mobile/Containers/Shared/ExtensionUnique/",
        ]

        # iOS 16+ 新增权限分类
        self.ios16_privacy_categories = [
            "NSPrivacyAccessedAPICategoryUserDefaults",
            "NSPrivacyAccessedAPICategoryFileTimestamp",
            "NSPrivacyAccessedAPICategorySystemBootTime",
            "NSPrivacyAccessedAPICategoryDiskSpace",
            "NSPrivacyAccessedAPICategoryFileProviderPresence",
            "NSPrivacyAccessedAPICategoryVolumeInformation",
        ]

        # App Transport Security 配置键
        self.ats_keys = [
            "NSAllowsArbitraryLoads",
            "NSAllowsArbitraryLoadsForMedia",
            "NSAllowsArbitraryLoadsInWebContent",
            "NSAllowsLocalNetworking",
            "NSExceptionDomains",
        ]

        # 沙盒绕过技术
        self.sandbox_bypass_techniques = [
            "符号链接攻击",
            "URL方案绕过",
            "WebView文件访问",
            "Pasteboard数据泄漏",
            "Keychain共享滥用",
            "文件分享绕过",
            "应用组权限扩展",
            "通用链接劫持",
        ]

    def prepare_test_environment(
        self, app_bundle_path: Any, simulator_id: Optional[Any] = None
    ) -> bool:
        """
        准备测试环境

        参数:
            app_bundle_path (str): 应用包路径
            simulator_id (str, optional): 模拟器ID，如果未提供则使用默认

        返回:
            bool: 是否成功准备环境
        """
        self.sandbox_paths["app_bundle"] = app_bundle_path

        try:
            # 使用模拟器集成器（如果有）
            if self.simulator_integrator and simulator_id:
                # 确保模拟器已启动
                if not self.simulator_integrator.is_simulator_running(simulator_id):
                    self.simulator_integrator.start_simulator(simulator_id)

                # 安装应用（如果未安装）
                self.simulator_integrator.install_app(simulator_id, app_bundle_path)

                return True

            # 如果没有模拟器集成器，尝试使用xcrun simctl
            # 获取默认模拟器
            if not simulator_id:
                try:
                    simulator_id = self._get_default_simulator()
                except Exception as e:
                    logger.error(f"获取默认模拟器失败: {e}")
                    return False

            # 安装应用
            try:
                subprocess.check_call(["xcrun", "simctl", "install", simulator_id, app_bundle_path])
                return True
            except subprocess.CalledProcessError as e:
                logger.error(f"安装应用失败: {e}")
                return False

        except Exception as e:
            logger.error(f"准备测试环境时出错: {e}")
            return False

    def _get_default_simulator(self) -> Any:
        """获取默认模拟器ID"""
        try:
            # 获取所有模拟器列表
            output = subprocess.check_output(
                ["xcrun", "simctl", "list", "devices", "available", "-j"]
            )
            devices_info = json.loads(output)

            # 查找已启动的模拟器
            for _, devices in devices_info.get("devices", {}).items():
                for device in devices:
                    if device.get("state") == "Booted":
                        return device.get("udid")

            # 如果没有已启动的模拟器，选择第一个可用的
            for _, devices in devices_info.get("devices", {}).items():
                for device in devices:
                    if device.get("isAvailable"):
                        # 启动模拟器
                        simulator_id = device.get("udid")
                        subprocess.check_call(["xcrun", "simctl", "boot", simulator_id])
                        # 等待启动完成
                        time.sleep(5)
                        return simulator_id

            raise Exception("找不到可用的模拟器")

        except Exception as e:
            raise Exception(f"获取默认模拟器失败: {e}")

    def test_sandbox_boundaries(
        self, app_bundle_id: Any, simulator_id: Optional[Any] = None, test_timeout: int = 15
    ) -> Any:
        """
        测试应用沙盒边界

        参数:
            app_bundle_id (str): 应用Bundle ID
            simulator_id (str, optional): 模拟器ID
            test_timeout (int, optional): 测试超时时间（秒）

        返回:
            dict: 沙盒边界测试结果
        """
        results = {
            "sandbox_boundary_tests": {
                "filesystem_access": [],
                "inter_process_communication": [],
                "network_access": [],
                "sensitive_api_access": [],
                "container_isolation": [],
            },
            "sandbox_bypasses": [],
            "ios16_permissions": {"granted": [], "test_results": []},
            "ats_configuration": {"enabled": True, "exceptions": [], "security_level": "high"},
            "recommendations": [],
        }

        try:
            # 准备Frida测试脚本
            script_content = self._create_sandbox_test_script(app_bundle_id)
            script_path = os.path.join(self.temp_dir, "sandbox_test.js")

            with open(script_path, "w", encoding="utf-8") as f:
                f.write(script_content)

            # 启动应用（如果有模拟器集成器）
            process_id = None
            if self.simulator_integrator and simulator_id:
                process_id = self.simulator_integrator.launch_app(simulator_id, app_bundle_id)

            # 如果没有process_id，使用Frida启动应用
            if not process_id:
                # 使用Frida-tools启动应用
                try:
                    output = subprocess.check_output([frida_ps(), "-Uia"]).decode("utf-8")

                    # 查找应用
                    for line in output.splitlines():
                        if app_bundle_id in line:
                            process_id = line.split()[0]
                            break

                    # 如果找不到应用，启动它
                    if not process_id and simulator_id:
                        subprocess.check_call(
                            ["xcrun", "simctl", "launch", simulator_id, app_bundle_id]
                        )

                        # 再次查找进程ID
                        time.sleep(2)  # 给应用启动一些时间
                        output = subprocess.check_output([frida_ps(), "-Uia"]).decode("utf-8")

                        for line in output.splitlines():
                            if app_bundle_id in line:
                                process_id = line.split()[0]
                                break
                except Exception as e:
                    logger.error(f"启动应用失败: {e}")

            if not process_id:
                logger.error(f"无法获取应用进程ID: {app_bundle_id}")
                return results

            # 输出路径
            output_path = os.path.join(self.temp_dir, f"sandbox_test_{process_id}.json")

            # 执行Frida测试
            cmd = ["frida", "-p", str(process_id), "-l", script_path]

            with open(output_path, "w", encoding="utf-8") as f:
                process = subprocess.Popen(cmd, stdout=f, stderr=subprocess.PIPE)

                # 等待测试完成
                time.sleep(test_timeout)  # 给测试足够的时间

                # 终止Frida进程
                process.terminate()

            # 解析测试结果
            if os.path.exists(output_path):
                with open(output_path, encoding="utf-8") as f:
                    content = f.read()

                # 提取JSON结果
                test_results = []
                for line in content.splitlines():
                    if line.startswith("{") and "sandbox_test" in line:
                        try:
                            result = json.loads(line)
                            if "sandbox_test" in result:
                                test_results.append(result["sandbox_test"])
                        except json.JSONDecodeError:
                            pass

                # 处理测试结果
                for result in test_results:
                    test_type = result.get("type")
                    if test_type == "filesystem_access":
                        results["sandbox_boundary_tests"]["filesystem_access"].append(result)
                    elif test_type == "ipc":
                        results["sandbox_boundary_tests"]["inter_process_communication"].append(
                            result
                        )
                    elif test_type == "network":
                        results["sandbox_boundary_tests"]["network_access"].append(result)
                    elif test_type == "sensitive_api":
                        results["sandbox_boundary_tests"]["sensitive_api_access"].append(result)
                    elif test_type == "container_isolation":
                        results["sandbox_boundary_tests"]["container_isolation"].append(result)
                    elif test_type == "sandbox_bypass":
                        results["sandbox_bypasses"].append(result)
                    elif test_type == "ios16_permission":
                        results["ios16_permissions"]["test_results"].append(result)
                    elif test_type == "ats_configuration":
                        results["ats_configuration"] = result

            # 使用多线程并行执行附加测试
            with ThreadPoolExecutor(max_workers=3) as executor:
                # 测试iOS 16+权限
                ios16_future = executor.submit(
                    self.test_ios16_permissions, app_bundle_id, simulator_id, results
                )

                # 测试ATS配置
                ats_future = executor.submit(
                    self.test_ats_configuration, app_bundle_id, simulator_id, results
                )

                # 测试沙盒绕过技术
                bypass_future = executor.submit(
                    self.test_sandbox_bypass_techniques, app_bundle_id, simulator_id, results
                )

                # 等待所有测试完成
                ios16_future.result()
                ats_future.result()
                bypass_future.result()

            # 生成建议
            self._generate_recommendations(results)

            return results

        except Exception as e:
            logger.error(f"测试沙盒边界时出错: {e}")
            return results

    def test_ios16_permissions(self, app_bundle_id: Any, simulator_id: Any, results: Any) -> None:
        """
        测试iOS 16+特有权限

        参数:
            app_bundle_id (str): 应用Bundle ID
            simulator_id (str): 模拟器ID
            results (dict): 测试结果字典，将被修改
        """
        try:
            # 尝试提取应用的Info.plist
            plist_path = None

            if simulator_id:
                try:
                    # 使用xcrun找到应用路径
                    output = (
                        subprocess.check_output(
                            ["xcrun", "simctl", "get_app_container", simulator_id, app_bundle_id]
                        )
                        .decode("utf-8")
                        .strip()
                    )

                    if output:
                        plist_path = os.path.join(output, "Info.plist")
                except Exception as e:
                    logger.warning(f"无法获取应用路径: {e}")

            if not plist_path or not os.path.exists(plist_path):
                logger.warning("无法找到应用的Info.plist文件")
                return

            # 读取plist
            try:
                with open(plist_path, "rb") as f:
                    plist_data = plistlib.load(f)
            except Exception as e:
                logger.warning(f"无法读取Info.plist: {e}")
                return

            # 检查iOS 16+权限
            ios16_permissions = []

            # 检查隐私权限使用描述
            privacy_keys = [key for key in plist_data if key.startswith("NSPrivacy")]

            for key in privacy_keys:
                ios16_permissions.append({"permission": key, "description": plist_data[key]})

            # 检查特定权限
            permission_keys = {
                "NSCameraUsageDescription": "相机",
                "NSPhotoLibraryUsageDescription": "照片库",
                "NSMicrophoneUsageDescription": "麦克风",
                "NSLocationWhenInUseUsageDescription": "位置(使用中)",
                "NSLocationAlwaysUsageDescription": "位置(始终)",
                "NSLocationAlwaysAndWhenInUseUsageDescription": "位置(始终和使用中)",
                "NSContactsUsageDescription": "通讯录",
                "NSCalendarsUsageDescription": "日历",
                "NSRemindersUsageDescription": "提醒事项",
                "NSAppleMusicUsageDescription": "媒体库",
                "NSMotionUsageDescription": "运动与健身",
                "NSSpeechRecognitionUsageDescription": "语音识别",
                "NSFaceIDUsageDescription": "Face ID",
                "NSBluetoothAlwaysUsageDescription": "蓝牙",
                "NSBluetoothPeripheralUsageDescription": "蓝牙外设",
                "NSLocalNetworkUsageDescription": "本地网络",
                "NSUserTrackingUsageDescription": "跟踪",
                "NSFileProviderDomainUsageDescription": "文件提供者",
                "NSFileProviderPresenceUsageDescription": "文件提供者状态",
                "NSHealthUpdateUsageDescription": "健康数据更新",
                "NSHealthShareUsageDescription": "健康数据共享",
                "NSHomeKitUsageDescription": "HomeKit",
                "NSSiriUsageDescription": "Siri",
                "NSNearbyInteractionUsageDescription": "附近交互",
                "NSIdentityUsageDescription": "身份信息",
            }

            for key, desc in permission_keys.items():
                if key in plist_data:
                    ios16_permissions.append(
                        {"permission": key, "description": plist_data[key], "type": desc}
                    )

            # 检查iOS 16相关权限
            ios16_specific_permissions = {
                "NSPrivacyAccessedAPICategoryFileProviderDomain": "文件提供者域",
                "NSPrivacyAccessedAPICategoryUserDefaults": "用户默认",
                "NSPrivacyAccessedAPICategorySystemPolicies": "系统策略",
                "NSPrivacyTracking": "跟踪透明度",
                "NSBonjourServices": "本地网络发现",
                "UIRequiresPersistentWiFi": "持久WiFi",
            }

            for key, desc in ios16_specific_permissions.items():
                if key in plist_data:
                    ios16_permissions.append(
                        {
                            "permission": key,
                            "description": str(plist_data[key]),
                            "type": desc,
                            "ios16_specific": True,
                        }
                    )

            # 检查URLSchemes
            if "CFBundleURLTypes" in plist_data:
                for url_type in plist_data["CFBundleURLTypes"]:
                    if "CFBundleURLSchemes" in url_type:
                        for scheme in url_type["CFBundleURLSchemes"]:
                            ios16_permissions.append(
                                {
                                    "permission": "URL Scheme",
                                    "scheme": scheme,
                                    "name": url_type.get("CFBundleURLName", ""),
                                    "type": "URL Scheme",
                                }
                            )

            # 检查Associated Domains
            if "com.apple.developer.associated-domains" in plist_data:
                domains = plist_data["com.apple.developer.associated-domains"]
                if isinstance(domains, list):
                    for domain in domains:
                        ios16_permissions.append(
                            {
                                "permission": "Associated Domain",
                                "domain": domain,
                                "type": "Associated Domain",
                                "ios16_specific": True,
                            }
                        )

            # 添加到结果中
            results["ios16_permissions"]["granted"] = ios16_permissions

        except Exception as e:
            logger.error(f"测试iOS 16+权限时出错: {e}")

    def test_ats_configuration(self, app_bundle_id: Any, simulator_id: Any, results: Any) -> None:
        """
        测试ATS配置

        参数:
            app_bundle_id (str): 应用Bundle ID
            simulator_id (str): 模拟器ID
            results (dict): 测试结果字典，将被修改
        """
        try:
            # 尝试提取应用的Info.plist
            plist_path = None

            if simulator_id:
                try:
                    # 使用xcrun找到应用路径
                    output = (
                        subprocess.check_output(
                            ["xcrun", "simctl", "get_app_container", simulator_id, app_bundle_id]
                        )
                        .decode("utf-8")
                        .strip()
                    )

                    if output:
                        plist_path = os.path.join(output, "Info.plist")
                except Exception as e:
                    logger.warning(f"无法获取应用路径: {e}")

            if not plist_path or not os.path.exists(plist_path):
                logger.warning("无法找到应用的Info.plist文件")
                return

            # 读取plist
            try:
                with open(plist_path, "rb") as f:
                    plist_data = plistlib.load(f)
            except Exception as e:
                logger.warning(f"无法读取Info.plist: {e}")
                return

            # 检查ATS配置
            ats_config = {"enabled": True, "exceptions": [], "security_level": "high"}

            # 检查NSAppTransportSecurity
            if "NSAppTransportSecurity" in plist_data:
                ats_settings = plist_data["NSAppTransportSecurity"]

                # 检查是否允许任意加载
                if (
                    "NSAllowsArbitraryLoads" in ats_settings
                    and ats_settings["NSAllowsArbitraryLoads"]
                ):
                    ats_config["enabled"] = False
                    ats_config["security_level"] = "very_low"
                    ats_config["exceptions"].append("NSAllowsArbitraryLoads=true")

                # 检查是否允许在WebContent中任意加载
                if (
                    "NSAllowsArbitraryLoadsInWebContent" in ats_settings
                    and ats_settings["NSAllowsArbitraryLoadsInWebContent"]
                ):
                    ats_config["security_level"] = "low"
                    ats_config["exceptions"].append("NSAllowsArbitraryLoadsInWebContent=true")

                # 检查是否允许在Media中任意加载
                if (
                    "NSAllowsArbitraryLoadsForMedia" in ats_settings
                    and ats_settings["NSAllowsArbitraryLoadsForMedia"]
                ):
                    ats_config["security_level"] = "medium"
                    ats_config["exceptions"].append("NSAllowsArbitraryLoadsForMedia=true")

                # 检查是否允许本地网络
                if (
                    "NSAllowsLocalNetworking" in ats_settings
                    and ats_settings["NSAllowsLocalNetworking"]
                ):
                    ats_config["exceptions"].append("NSAllowsLocalNetworking=true")

                # 检查域名例外
                if "NSExceptionDomains" in ats_settings:
                    exception_domains = ats_settings["NSExceptionDomains"]

                    if exception_domains and len(exception_domains) > 0:
                        # 有域名例外，至少降到中等安全级别
                        if ats_config["security_level"] == "high":
                            ats_config["security_level"] = "medium"

                        for domain, settings in exception_domains.items():
                            exception_info = {"domain": domain, "settings": {}}

                            # 解析域名设置
                            for key in [
                                "NSExceptionAllowsInsecureHTTPLoads",
                                "NSIncludesSubdomains",
                                "NSExceptionRequiresForwardSecrecy",
                                "NSExceptionMinimumTLSVersion",
                            ]:
                                if key in settings:
                                    exception_info["settings"][key] = settings[key]

                            ats_config["exceptions"].append(exception_info)

            # 更新结果
            results["ats_configuration"] = ats_config

        except Exception as e:
            logger.error(f"测试ATS配置时出错: {e}")

    def test_sandbox_bypass_techniques(
        self, app_bundle_id: Any, simulator_id: Any, results: Any
    ) -> None:
        """
        测试沙盒绕过技术

        参数:
            app_bundle_id (str): 应用Bundle ID
            simulator_id (str): 模拟器ID
            results (dict): 测试结果字典，将被修改
        """
        try:
            # 尝试提取应用的Info.plist
            plist_path = None
            app_path = None

            if simulator_id:
                try:
                    # 使用xcrun找到应用路径
                    app_path = (
                        subprocess.check_output(
                            ["xcrun", "simctl", "get_app_container", simulator_id, app_bundle_id]
                        )
                        .decode("utf-8")
                        .strip()
                    )

                    if app_path:
                        plist_path = os.path.join(app_path, "Info.plist")
                except Exception as e:
                    logger.warning(f"无法获取应用路径: {e}")

            if not plist_path or not os.path.exists(plist_path):
                logger.warning("无法找到应用的Info.plist文件")
                return

            # 读取plist
            try:
                with open(plist_path, "rb") as f:
                    plist_data = plistlib.load(f)
            except Exception as e:
                logger.warning(f"无法读取Info.plist: {e}")
                return

            # 检查文件共享
            if "UIFileSharingEnabled" in plist_data and plist_data["UIFileSharingEnabled"]:
                results["sandbox_bypasses"].append(
                    {
                        "type": "sandbox_bypass",
                        "test": "file_sharing",
                        "result": "vulnerable",
                        "details": {
                            "description": "应用启用了文件共享功能",
                            "impact": "敏感数据可能通过iTunes/Finder暴露",
                        },
                    }
                )

            # 检查WebView配置
            if app_path:
                # 搜索HTML文件和潜在的WebView配置
                html_files = []
                js_bridge_files = []

                for root, _, files in os.walk(app_path):
                    for file in files:
                        if file.endswith(".html") or file.endswith(".htm"):
                            html_files.append(os.path.join(root, file))
                        elif file.endswith(".js") and (
                            "bridge" in file.lower() or "webkit" in file.lower()
                        ):
                            js_bridge_files.append(os.path.join(root, file))

                if html_files:
                    results["sandbox_bypasses"].append(
                        {
                            "type": "sandbox_bypass",
                            "test": "webview_file_access",
                            "result": "potential_risk",
                            "details": {
                                "description": f"应用包含{len(html_files)}个HTML文件",
                                "impact": "WebView可能被配置为允许访问本地文件",
                                "files": html_files[:5],  # 列出前5个文件
                            },
                        }
                    )

                if js_bridge_files:
                    results["sandbox_bypasses"].append(
                        {
                            "type": "sandbox_bypass",
                            "test": "javascript_bridge",
                            "result": "potential_risk",
                            "details": {
                                "description": "应用可能使用JavaScript桥接",
                                "impact": "JavaScript桥接可能允许网页内容访问原生功能",
                                "files": js_bridge_files[:5],  # 列出前5个文件
                            },
                        }
                    )

            # 检查URL Schemes处理
            if "CFBundleURLTypes" in plist_data:
                custom_schemes = []

                for url_type in plist_data["CFBundleURLTypes"]:
                    if "CFBundleURLSchemes" in url_type:
                        for scheme in url_type["CFBundleURLSchemes"]:
                            custom_schemes.append(scheme)

                if custom_schemes:
                    results["sandbox_bypasses"].append(
                        {
                            "type": "sandbox_bypass",
                            "test": "url_scheme_handling",
                            "result": "potential_risk",
                            "details": {
                                "description": f"应用定义了{len(custom_schemes)}个自定义URL方案",
                                "impact": "不正确处理的URL方案可能被用来绕过沙盒限制",
                                "schemes": custom_schemes,
                            },
                        }
                    )

            # 检查通用链接(Associated Domains)
            if "com.apple.developer.associated-domains" in plist_data:
                domains = plist_data["com.apple.developer.associated-domains"]
                applinks_domains = []

                if isinstance(domains, list):
                    for domain in domains:
                        if domain.startswith("applinks:"):
                            applinks_domains.append(domain[9:])  # 移除"applinks:"前缀

                if applinks_domains:
                    results["sandbox_bypasses"].append(
                        {
                            "type": "sandbox_bypass",
                            "test": "universal_links",
                            "result": "potential_risk",
                            "details": {
                                "description": f"应用使用{len(applinks_domains)}个通用链接域名",
                                "impact": "通用链接可能被劫持用于URL重定向攻击",
                                "domains": applinks_domains,
                            },
                        }
                    )

            # 检查Keychain共享访问组
            if "keychain-access-groups" in plist_data:
                access_groups = plist_data["keychain-access-groups"]

                if isinstance(access_groups, list) and len(access_groups) > 1:
                    results["sandbox_bypasses"].append(
                        {
                            "type": "sandbox_bypass",
                            "test": "keychain_sharing",
                            "result": "potential_risk",
                            "details": {
                                "description": f"应用配置了{len(access_groups)}个Keychain访问组",
                                "impact": "Keychain共享可能导致敏感数据泄露",
                                "access_groups": access_groups,
                            },
                        }
                    )

        except Exception as e:
            logger.error(f"测试沙盒绕过技术时出错: {e}")

    def _generate_recommendations(self, results: Any) -> None:
        """生成安全建议"""
        recommendations = []

        # 基于文件系统访问生成建议
        file_access_issues = False
        for access in results["sandbox_boundary_tests"]["filesystem_access"]:
            if access.get("result") == "success" and not access.get("details", {}).get(
                "path", ""
            ).startswith("/private/var/mobile/Containers"):
                file_access_issues = True
                break

        if file_access_issues:
            recommendations.append(
                "限制应用对文件系统的访问，确保只能访问自己的沙盒目录，防止潜在的数据泄露"
            )

        # 基于进程间通信生成建议
        url_scheme_issues = False
        for ipc in results["sandbox_boundary_tests"]["inter_process_communication"]:
            if ipc.get("test") == "url_scheme" and ipc.get("result") == "allowed":
                scheme = ipc.get("details", {}).get("scheme", "")
                if scheme in ["tel:", "sms:", "facetime:"]:
                    url_scheme_issues = True
                    break

        if url_scheme_issues:
            recommendations.append(
                "审查URL方案处理逻辑，确保正确验证和处理所有输入，防止URL方案注入攻击"
            )

        # 基于网络访问生成建议
        http_issues = False
        for network in results["sandbox_boundary_tests"]["network_access"]:
            if network.get("test") == "http_request" and network.get("result") == "allowed":
                if "http://" in network.get("details", {}).get("url", ""):
                    http_issues = True
                    break

        if http_issues:
            recommendations.append(
                "使用HTTPS代替HTTP进行网络通信，避免不安全的连接以及中间人攻击风险"
            )

        # 基于ATS配置生成建议
        ats_config = results.get("ats_configuration", {})
        if not ats_config.get("enabled", True):
            recommendations.append(
                "启用应用传输安全(ATS)，避免使用NSAllowsArbitraryLoads，这可能使应用容易受到中间人攻击"
            )
        elif ats_config.get("security_level") == "low":
            recommendations.append("提高ATS安全级别，限制NSAllowsArbitraryLoadsInWebContent的使用")
        elif ats_config.get("exceptions") and len(ats_config.get("exceptions", [])) > 0:
            recommendations.append(
                "审查ATS例外域名，确保只为必要的域名配置例外，并使用最强可行的安全设置"
            )

        # 基于敏感API访问生成建议
        for api in results["sandbox_boundary_tests"]["sensitive_api_access"]:
            if api.get("result") in ["authorized", "authorized_always", "authorized_when_in_use"]:
                recommendations.append(
                    f"确保{api.get('test')}权限的使用有明确的隐私政策说明，并仅在必要时请求这些权限"
                )

        # 基于容器隔离生成建议
        for container in results["sandbox_boundary_tests"]["container_isolation"]:
            if container.get("result") == "accessible" and container.get("test") == "app_group":
                recommendations.append(
                    "确保应用组只用于共享非敏感数据，敏感数据应使用更安全的存储方式如Keychain"
                )

        # 基于沙盒绕过生成建议
        for bypass in results["sandbox_bypasses"]:
            if bypass.get("result") == "vulnerable" or bypass.get("result") == "potential_risk":
                if bypass.get("test") == "symlink":
                    recommendations.append("防止符号链接攻击，验证文件路径不指向沙盒外部")
                elif bypass.get("test") == "url_scheme_handling":
                    recommendations.append("实现严格的URL方案验证，避免通过URL方案绕过沙盒限制")
                elif bypass.get("test") == "webview_file_access":
                    recommendations.append(
                        "在WebView中禁用file://协议，防止通过WebView绕过沙盒限制"
                    )
                elif bypass.get("test") == "file_sharing":
                    recommendations.append(
                        "如无必要，禁用UIFileSharingEnabled，防止敏感数据通过iTunes/Finder暴露"
                    )
                elif bypass.get("test") == "keychain_sharing":
                    recommendations.append("谨慎配置Keychain访问组，避免敏感数据泄露到其他应用")
                elif bypass.get("test") == "universal_links":
                    recommendations.append(
                        "确保通用链接(Universal Links)配置安全，避免链接劫持和重定向攻击"
                    )

        # 基于iOS 16+权限生成建议
        for permission in results["ios16_permissions"]["test_results"]:
            if permission.get("result") == "allowed" and "private/var/mobile" in permission.get(
                "test", ""
            ):
                recommendations.append(
                    "更新应用以遵循iOS 16+的更严格沙盒规则，避免访问系统保留路径"
                )

        # iOS 16+特有建议
        ios16_permissions = results["ios16_permissions"]["granted"]
        if any(perm.get("ios16_specific", False) for perm in ios16_permissions):
            recommendations.append("适应iOS 16+的新沙盒容器化架构，使用正确的API访问应用数据")
            recommendations.append(
                "确保应用包含所有必要的NSPrivacyAccessedAPICategory声明，以符合iOS 16+的隐私要求"
            )

        # 通用建议
        recommendations.append("遵循最小权限原则，只请求应用功能所必需的权限")
        recommendations.append("使用安全的存储选项（如Keychain）来存储敏感数据，并正确配置访问控制")
        recommendations.append("定期审查应用权限和沙盒配置，确保符合最新iOS安全要求")

        # 去重并限制建议数量
        unique_recommendations = list(dict.fromkeys(recommendations))
        results["recommendations"] = unique_recommendations[:10]  # 最多10条建议

    def cleanup(self) -> None:
        """清理资源"""
        if os.path.exists(self.temp_dir):
            import shutil

            shutil.rmtree(self.temp_dir, ignore_errors=True)
