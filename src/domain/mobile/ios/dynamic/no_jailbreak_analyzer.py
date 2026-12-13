#!/usr/bin/env python3

"""
免越狱深度动态分析器

此模块实现了无需越狱即可进行iOS应用动态分析的核心功能。
通过应用重打包、Frida脚本注入和行为监控，实现对iOS应用运行时行为的深入分析。

作者: Innora安全研究团队
日期: 2025-04-12
"""

import json
import logging
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from src.utils.safe_extract import ZipBombError, safe_extract_zip


# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("NoJailbreakAnalyzer")

# 定义常量
FRIDA_GADGET_PATH = os.path.expanduser(
    "~/Documents/code/Innora-Sentinel/lib/frida/FridaGadget.dylib"
)
SCRIPTS_DIR = os.path.join(os.path.dirname(__file__), "frida_scripts")
OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "output")


class NoJailbreakAnalyzer:
    """免越狱深度动态分析器核心类"""

    def __init__(
        self,
        ipa_path: str,
        output_dir: Optional[str] = None,
        dev_cert: Optional[str] = None,
        prov_profile: Optional[str] = None,
        monitor_scripts: List[str] = None,
        timeout: int = 300,
    ):
        """
        初始化分析器

        参数:
            ipa_path: IPA文件路径
            output_dir: 输出目录，默认为临时目录
            dev_cert: 开发者证书标识，用于重签名
            prov_profile: 开发者描述文件路径
            monitor_scripts: 要注入的监控脚本列表
            timeout: 分析超时时间(秒)
        """
        self.ipa_path = os.path.abspath(ipa_path)
        self.output_dir = output_dir or os.path.join(OUTPUT_DIR, f"analysis_{int(time.time())}")
        self.dev_cert = dev_cert
        self.prov_profile = prov_profile
        self.monitor_scripts = monitor_scripts or [
            "network_monitor.js",
            "privacy_monitor.js",
            "crypto_monitor.js",
        ]
        self.timeout = timeout

        # 工作目录
        self.work_dir = None
        self.app_dir = None
        self.payload_dir = None
        self.orig_binary = None
        self.binary_path = None
        self.bundle_id = None
        self.app_name = None
        self.repackaged_ipa = None

        # 监控数据
        self.behavior_data = {}

        # 确保输出目录存在
        os.makedirs(self.output_dir, exist_ok=True)

    def analyze(self) -> Dict[str, Any]:
        """
        执行完整的动态分析流程

        返回:
            包含分析结果的字典
        """
        try:
            logger.info(f"开始分析IPA: {self.ipa_path}")

            # 准备工作目录
            self._prepare_workspace()

            # 解包IPA
            self._unpack_ipa()

            # 获取应用信息
            self._extract_app_info()

            # 注入监控代码
            self._inject_monitoring_code()

            # 重签名应用
            self._resign_app()

            # 重新打包IPA
            self._repackage_ipa()

            # 安装应用到设备
            installed = self._install_app()
            if not installed:
                raise RuntimeError("无法安装应用到设备")

            # 运行应用并监控
            self._run_and_monitor()

            # 分析收集的数据
            results = self._analyze_behavior()

            # 清理临时文件
            self._cleanup()

            logger.info(f"分析完成，结果保存到: {self.output_dir}")
            return results

        except Exception as e:
            logger.error(f"分析过程中出错: {e!s}")
            self._cleanup()
            raise

    def _prepare_workspace(self) -> None:
        """准备工作目录"""
        self.work_dir = tempfile.mkdtemp(prefix="ios_analysis_")
        logger.info(f"创建工作目录: {self.work_dir}")

    def _unpack_ipa(self) -> None:
        """解包IPA文件"""
        logger.info(f"解包IPA: {self.ipa_path}")

        # 确保IPA文件存在
        if not os.path.isfile(self.ipa_path):
            raise FileNotFoundError(f"IPA文件不存在: {self.ipa_path}")

        # 解压IPA
        safe_extract_zip(str(self.ipa_path), str(self.work_dir))

        # 查找Payload目录
        self.payload_dir = os.path.join(self.work_dir, "Payload")
        if not os.path.isdir(self.payload_dir):
            raise ValueError("无效的IPA文件结构: 未找到Payload目录")

        # 查找.app目录
        app_dirs = [
            d
            for d in os.listdir(self.payload_dir)
            if d.endswith(".app") and os.path.isdir(os.path.join(self.payload_dir, d))
        ]

        if not app_dirs:
            raise ValueError("无效的IPA文件结构: Payload目录中未找到.app目录")

        # 取第一个.app目录
        self.app_name = app_dirs[0]
        self.app_dir = os.path.join(self.payload_dir, self.app_name)
        logger.info(f"找到应用目录: {self.app_dir}")

    def _extract_app_info(self) -> None:
        """提取应用信息"""
        logger.info("提取应用信息")

        # 读取Info.plist
        info_plist_path = os.path.join(self.app_dir, "Info.plist")
        if not os.path.isfile(info_plist_path):
            raise ValueError(f"未找到Info.plist: {info_plist_path}")

        with open(info_plist_path, "rb") as f:
            info_plist = plistlib.load(f)

        # 提取Bundle ID
        self.bundle_id = info_plist.get("CFBundleIdentifier")
        if not self.bundle_id:
            raise ValueError("无法从Info.plist获取Bundle ID")

        # 获取可执行文件路径
        executable_name = info_plist.get("CFBundleExecutable")
        if not executable_name:
            raise ValueError("无法从Info.plist获取可执行文件名")

        self.binary_path = os.path.join(self.app_dir, executable_name)
        if not os.path.isfile(self.binary_path):
            raise ValueError(f"未找到可执行文件: {self.binary_path}")

        # 备份原始二进制文件
        self.orig_binary = self.binary_path + ".orig"
        shutil.copy2(self.binary_path, self.orig_binary)

        logger.info(f"应用信息: Bundle ID={self.bundle_id}, Binary={self.binary_path}")

    def _inject_monitoring_code(self) -> None:
        """注入监控代码"""
        logger.info("注入监控代码")

        # 检查Frida Gadget是否存在
        if not os.path.isfile(FRIDA_GADGET_PATH):
            raise FileNotFoundError(f"未找到Frida Gadget: {FRIDA_GADGET_PATH}")

        # 创建Frameworks目录
        frameworks_dir = os.path.join(self.app_dir, "Frameworks")
        os.makedirs(frameworks_dir, exist_ok=True)

        # 复制Frida Gadget
        gadget_dest = os.path.join(frameworks_dir, "FridaGadget.dylib")
        shutil.copy2(FRIDA_GADGET_PATH, gadget_dest)

        # 修改二进制文件加载FridaGadget
        self._patch_binary_for_gadget(self.binary_path, "FridaGadget.dylib")

        # 创建config.json - Frida配置
        # TODO(Phase2): port=27042 是 iOS frida-server 默认端口 (无 stnel iOS build).
        # 若启用 stnel iOS 应改 STNEL_CONFIG["port"] (Android 用 43829).
        # 见 memory/certus_frida_integration.md
        frida_config = {
            "interaction": {
                "type": "script",
                "address": "127.0.0.1",
                "port": 27042,
                "path": os.path.join(self.app_dir, "frida-scripts"),
            }
        }

        # 创建脚本目录
        scripts_dir = os.path.join(self.app_dir, "frida-scripts")
        os.makedirs(scripts_dir, exist_ok=True)

        # 复制监控脚本
        for script_name in self.monitor_scripts:
            script_path = os.path.join(SCRIPTS_DIR, script_name)
            if os.path.isfile(script_path):
                shutil.copy2(script_path, os.path.join(scripts_dir, script_name))
            else:
                logger.warning(f"未找到脚本: {script_path}")

        # 写入Frida配置
        with open(os.path.join(self.app_dir, "frida-config.json"), "w") as f:
            json.dump(frida_config, f, indent=2)

        logger.info("监控代码注入完成")

    def _patch_binary_for_gadget(self, binary_path: str, gadget_name: str) -> None:
        """
        修补二进制文件以加载Frida Gadget

        参数:
            binary_path: 二进制文件路径
            gadget_name: Gadget库名称
        """
        logger.info(f"修补二进制文件以加载: {gadget_name}")

        # 使用optool或insert_dylib添加加载命令
        try:
            # 尝试使用insert_dylib
            cmd = [
                "insert_dylib",
                "--strip-codesig",
                "--all-yes",
                f"@executable_path/Frameworks/{gadget_name}",
                binary_path,
                binary_path + ".modified",
            ]

            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode != 0:
                raise RuntimeError(f"insert_dylib失败: {result.stderr}")

            # 备份并替换
            if os.path.exists(binary_path + ".modified"):
                os.rename(binary_path, binary_path + ".bak")
                os.rename(binary_path + ".modified", binary_path)
                os.chmod(binary_path, 0o755)  # 确保可执行
            else:
                raise RuntimeError("修补后的二进制文件未生成")

        except FileNotFoundError:
            logger.warning("未找到insert_dylib，尝试使用optool")

            # 尝试使用optool
            cmd = [
                "optool",
                "install",
                "-c",
                "load",
                "-p",
                f"@executable_path/Frameworks/{gadget_name}",
                "-t",
                binary_path,
            ]

            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode != 0:
                raise RuntimeError(f"optool失败: {result.stderr}")

    def _resign_app(self) -> None:
        """重签名应用"""
        logger.info("重签名应用")

        if not self.dev_cert:
            logger.warning("未提供开发者证书，跳过重签名")
            return

        # 先删除原有签名
        cmd_remove_sig = ["codesign", "--remove-signature", self.app_dir]
        subprocess.run(cmd_remove_sig, check=True)

        # 如果提供了描述文件，复制到应用中
        if self.prov_profile and os.path.isfile(self.prov_profile):
            embedded_profile = os.path.join(self.app_dir, "embedded.mobileprovision")
            shutil.copy2(self.prov_profile, embedded_profile)

        # 签名所有动态库
        frameworks_dir = os.path.join(self.app_dir, "Frameworks")
        if os.path.isdir(frameworks_dir):
            for dylib in os.listdir(frameworks_dir):
                if dylib.endswith(".dylib"):
                    dylib_path = os.path.join(frameworks_dir, dylib)
                    cmd_sign_dylib = ["codesign", "-f", "-s", self.dev_cert, dylib_path]
                    subprocess.run(cmd_sign_dylib, check=True)

        # 签名主应用
        cmd_sign_app = [
            "codesign",
            "-f",
            "-s",
            self.dev_cert,
            "--entitlements",
            self._generate_entitlements(),
            self.app_dir,
        ]

        result = subprocess.run(cmd_sign_app, capture_output=True, text=True)
        if result.returncode != 0:
            raise RuntimeError(f"应用重签名失败: {result.stderr}")

        logger.info("应用重签名完成")

    def _generate_entitlements(self) -> str:
        """
        生成entitlements文件

        返回:
            entitlements文件路径
        """
        entitlements_path = os.path.join(self.work_dir, "entitlements.plist")

        # 基本权限
        entitlements = {
            "application-identifier": f"{self.bundle_id}",
            "com.apple.developer.team-identifier": "TEAMID",
            "get-task-allow": True,
            "keychain-access-groups": [f"TEAMID.{self.bundle_id}"],
            "com.apple.security.network.client": True,
        }

        with open(entitlements_path, "wb") as f:
            plistlib.dump(entitlements, f)

        return entitlements_path

    def _repackage_ipa(self) -> None:
        """重新打包IPA"""
        logger.info("重新打包IPA")

        # 目标IPA路径
        self.repackaged_ipa = os.path.join(
            self.output_dir, os.path.basename(self.ipa_path).replace(".ipa", "-repackaged.ipa")
        )

        # 当前工作目录
        current_dir = os.getcwd()

        try:
            # 切换到工作目录
            os.chdir(self.work_dir)

            # 创建zip文件
            with zipfile.ZipFile(self.repackaged_ipa, "w", zipfile.ZIP_DEFLATED) as zipf:
                # 添加Payload目录
                for root, _, files in os.walk("Payload"):
                    for file in files:
                        file_path = os.path.join(root, file)
                        zipf.write(file_path)

            logger.info(f"重打包的IPA保存到: {self.repackaged_ipa}")

        finally:
            # 恢复工作目录
            os.chdir(current_dir)

    def _install_app(self) -> bool:
        """
        安装应用到设备

        返回:
            安装是否成功
        """
        logger.info("安装应用到设备")

        # 检查是否连接了设备
        result = subprocess.run(["idevice_id", "-l"], capture_output=True, text=True)
        device_ids = result.stdout.strip().split("\n")

        if not device_ids or not device_ids[0]:
            logger.error("未找到连接的iOS设备")
            return False

        device_id = device_ids[0]
        logger.info(f"找到设备: {device_id}")

        # 安装应用
        cmd = ["ideviceinstaller", "-u", device_id, "-i", self.repackaged_ipa]
        result = subprocess.run(cmd, capture_output=True, text=True)

        if result.returncode != 0:
            logger.error(f"应用安装失败: {result.stderr}")
            return False

        logger.info("应用安装成功")
        return True

    def _run_and_monitor(self) -> None:
        """运行应用并监控行为"""
        logger.info(f"运行应用并监控行为: {self.bundle_id}")

        # 启动应用
        cmd_launch = ["idevicedebug", "run", self.bundle_id]

        try:
            # 非阻塞启动
            app_process = subprocess.Popen(
                cmd_launch, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )

            # 等待应用启动
            time.sleep(5)

            # 连接到Frida服务器
            frida_script_path = os.path.join(SCRIPTS_DIR, "main_monitor.js")
            if not os.path.exists(frida_script_path):
                logger.error(f"未找到Frida主脚本: {frida_script_path}")
                return

            # 使用frida-cli收集数据
            cmd_frida = [
                "frida",
                "-U",
                "-l",
                frida_script_path,
                "-o",
                os.path.join(self.output_dir, "frida_output.json"),
                self.bundle_id,
            ]

            frida_process = subprocess.Popen(
                cmd_frida, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )

            # 监控一段时间
            start_time = time.time()
            logger.info(f"开始监控应用行为，持续{self.timeout}秒")

            while time.time() - start_time < self.timeout:
                # 检查frida进程是否在运行
                if frida_process.poll() is not None:
                    logger.warning("Frida进程已退出")
                    break

                # 检查应用进程是否在运行
                if app_process.poll() is not None:
                    logger.warning("应用进程已退出")
                    break

                time.sleep(1)

            # 收集输出数据
            if os.path.exists(os.path.join(self.output_dir, "frida_output.json")):
                with open(os.path.join(self.output_dir, "frida_output.json")) as f:
                    self.behavior_data = json.load(f)
            else:
                logger.warning("未找到Frida输出数据")

        except Exception as e:
            logger.error(f"监控过程中出错: {e!s}")
        finally:
            # 终止进程
            if "app_process" in locals():
                app_process.terminate()

            if "frida_process" in locals():
                frida_process.terminate()

            # 卸载应用
            self._uninstall_app()

    def _uninstall_app(self) -> None:
        """卸载应用"""
        try:
            cmd = ["ideviceinstaller", "-U", self.bundle_id]
            subprocess.run(cmd, capture_output=True, text=True, check=False)
            logger.info(f"应用卸载成功: {self.bundle_id}")
        except Exception as e:
            logger.error(f"应用卸载失败: {e!s}")

    def _analyze_behavior(self) -> Dict[str, Any]:
        """
        分析收集的行为数据

        返回:
            包含分析结果的字典
        """
        logger.info("分析收集的行为数据")

        results = {
            "app_info": {
                "bundle_id": self.bundle_id,
                "app_name": self.app_name,
                "binary_path": os.path.basename(self.binary_path),
            },
            "analysis_time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "behavior": {
                "network": self._analyze_network_behavior(),
                "privacy": self._analyze_privacy_behavior(),
                "crypto": self._analyze_crypto_behavior(),
                "filesystem": self._analyze_filesystem_behavior(),
                "dynamic_code": self._analyze_dynamic_code_behavior(),
            },
            "risk_assessment": self._assess_risks(),
            "recommendations": self._generate_recommendations(),
        }

        # 保存结果
        result_path = os.path.join(self.output_dir, "analysis_results.json")
        with open(result_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)

        logger.info(f"分析结果保存到: {result_path}")
        return results

    def _analyze_network_behavior(self) -> Dict[str, Any]:
        """分析网络行为"""
        network_data = self.behavior_data.get("network", {})

        # 提取域名和URL
        domains = set()
        urls = []
        http_requests = network_data.get("http_requests", [])

        for request in http_requests:
            url = request.get("url", "")
            if url:
                urls.append(url)
                try:
                    from urllib.parse import urlparse

                    domain = urlparse(url).netloc
                    if domain:
                        domains.add(domain)
                except Exception:
                    pass

        # 识别SSL pinning
        ssl_pinning_detected = network_data.get("ssl_pinning_detected", False)

        # 检测非SSL通信
        non_secure_comms = []
        for url in urls:
            if url.startswith("http://"):
                non_secure_comms.append(url)

        return {
            "domains": list(domains),
            "urls": urls,
            "ssl_pinning_detected": ssl_pinning_detected,
            "non_secure_communications": non_secure_comms,
            "api_endpoints": network_data.get("api_endpoints", []),
            "data_sent": network_data.get("data_sent", []),
            "data_received": network_data.get("data_received", []),
        }

    def _analyze_privacy_behavior(self) -> Dict[str, Any]:
        """分析隐私相关行为"""
        privacy_data = self.behavior_data.get("privacy", {})

        # 访问的敏感API和权限
        sensitive_apis = privacy_data.get("sensitive_apis", [])
        accessed_permissions = privacy_data.get("accessed_permissions", [])

        # 访问的敏感数据
        sensitive_data_access = privacy_data.get("sensitive_data_access", {})

        # 数据跨境传输检测
        cross_border_data = []
        network_data = self.behavior_data.get("network", {})
        for request in network_data.get("http_requests", []):
            url = request.get("url", "")
            data = request.get("data", "")
            if any(term in data for term in ["phone", "location", "contact", "photo", "id"]):
                try:
                    from urllib.parse import urlparse

                    domain = urlparse(url).netloc
                    cross_border_data.append(
                        {"domain": domain, "data_type": "sensitive", "url": url}
                    )
                except Exception:
                    pass

        return {
            "sensitive_apis_accessed": sensitive_apis,
            "permissions_accessed": accessed_permissions,
            "sensitive_data_access": sensitive_data_access,
            "possible_cross_border_data": cross_border_data,
            "clipboard_access": privacy_data.get("clipboard_access", False),
            "keychain_access": privacy_data.get("keychain_access", []),
            "device_identifiers_accessed": privacy_data.get("device_identifiers", []),
        }

    def _analyze_crypto_behavior(self) -> Dict[str, Any]:
        """分析加密相关行为"""
        crypto_data = self.behavior_data.get("crypto", {})

        # 检测弱加密算法
        weak_crypto = []
        for algo in crypto_data.get("algorithms_used", []):
            if algo in ["DES", "RC4", "MD5", "SHA1"]:
                weak_crypto.append(algo)

        # 硬编码密钥检测
        hardcoded_keys = crypto_data.get("possible_hardcoded_keys", [])

        return {
            "algorithms_used": crypto_data.get("algorithms_used", []),
            "weak_crypto_detected": weak_crypto,
            "hardcoded_keys_detected": hardcoded_keys,
            "key_derivation_methods": crypto_data.get("key_derivation", []),
            "random_number_generation": crypto_data.get("random_generation", []),
            "certificate_operations": crypto_data.get("certificate_operations", []),
        }

    def _analyze_filesystem_behavior(self) -> Dict[str, Any]:
        """分析文件系统访问行为"""
        filesystem_data = self.behavior_data.get("filesystem", {})

        # 检测敏感数据存储
        sensitive_storage = []
        for path, data in filesystem_data.get("written_files", {}).items():
            if any(
                term in data.lower()
                for term in ["password", "token", "key", "secret", "credential"]
            ):
                sensitive_storage.append({"path": path, "data_type": "credentials"})

        return {
            "files_accessed": filesystem_data.get("accessed_files", []),
            "files_written": list(filesystem_data.get("written_files", {}).keys()),
            "sensitive_data_storage": sensitive_storage,
            "directories_created": filesystem_data.get("created_directories", []),
            "database_operations": filesystem_data.get("database_operations", []),
        }

    def _analyze_dynamic_code_behavior(self) -> Dict[str, Any]:
        """分析动态代码执行行为"""
        dynamic_code = self.behavior_data.get("dynamic_code", {})

        return {
            "dynamic_library_loading": dynamic_code.get("dynamic_libraries", []),
            "javascript_execution": dynamic_code.get("javascript_execution", []),
            "jailbreak_detection": dynamic_code.get("jailbreak_detection", False),
            "method_swizzling": dynamic_code.get("method_swizzling", []),
            "runtime_class_modifications": dynamic_code.get("runtime_modifications", []),
        }

    def _assess_risks(self) -> Dict[str, Any]:
        """
        评估安全风险

        返回:
            风险评估结果
        """
        risks = {"high": [], "medium": [], "low": []}

        # 网络风险
        network = self._analyze_network_behavior()
        if network["non_secure_communications"]:
            risks["medium"].append(
                {
                    "type": "network",
                    "description": "应用使用非安全HTTP通信",
                    "details": network["non_secure_communications"],
                }
            )

        # 隐私风险
        privacy = self._analyze_privacy_behavior()
        if privacy["possible_cross_border_data"]:
            risks["high"].append(
                {
                    "type": "privacy",
                    "description": "检测到可能的敏感数据跨境传输",
                    "details": privacy["possible_cross_border_data"],
                }
            )

        if "location" in privacy["permissions_accessed"]:
            risks["medium"].append(
                {
                    "type": "privacy",
                    "description": "应用访问位置信息",
                    "details": {"permission": "location"},
                }
            )

        # 加密风险
        crypto = self._analyze_crypto_behavior()
        if crypto["weak_crypto_detected"]:
            risks["high"].append(
                {
                    "type": "crypto",
                    "description": "使用弱加密算法",
                    "details": crypto["weak_crypto_detected"],
                }
            )

        if crypto["hardcoded_keys_detected"]:
            risks["high"].append(
                {
                    "type": "crypto",
                    "description": "检测到可能的硬编码密钥",
                    "details": crypto["hardcoded_keys_detected"],
                }
            )

        # 文件系统风险
        filesystem = self._analyze_filesystem_behavior()
        if filesystem["sensitive_data_storage"]:
            risks["high"].append(
                {
                    "type": "storage",
                    "description": "检测到敏感数据未加密存储",
                    "details": filesystem["sensitive_data_storage"],
                }
            )

        # 动态代码风险
        dynamic_code = self._analyze_dynamic_code_behavior()
        if dynamic_code["jailbreak_detection"]:
            risks["low"].append(
                {
                    "type": "security",
                    "description": "应用实现了越狱检测",
                    "details": {"implemented": True},
                }
            )

        if dynamic_code["method_swizzling"]:
            risks["medium"].append(
                {
                    "type": "code",
                    "description": "检测到方法swizzling，可能用于hook或绕过安全控制",
                    "details": dynamic_code["method_swizzling"],
                }
            )

        return risks

    def _generate_recommendations(self) -> List[Dict[str, str]]:
        """
        生成安全建议

        返回:
            安全建议列表
        """
        recommendations = []
        risks = self._assess_risks()

        # 针对高风险问题的建议
        for risk in risks["high"]:
            if risk["type"] == "network":
                recommendations.append(
                    {
                        "priority": "high",
                        "description": "实现安全的网络通信",
                        "details": "所有网络通信应使用HTTPS，并正确验证证书。考虑实现证书透明度检查。",
                    }
                )
            elif risk["type"] == "privacy":
                recommendations.append(
                    {
                        "priority": "high",
                        "description": "审核跨境数据传输",
                        "details": "确保遵守数据本地化要求，明确告知用户数据传输目的地，并获得用户明确同意。",
                    }
                )
            elif risk["type"] == "crypto":
                recommendations.append(
                    {
                        "priority": "high",
                        "description": "更新加密算法和密钥管理",
                        "details": "使用强加密算法(如AES-256)，避免硬编码密钥，考虑使用Apple的Keychain或安全飞地存储密钥。",
                    }
                )
            elif risk["type"] == "storage":
                recommendations.append(
                    {
                        "priority": "high",
                        "description": "加密敏感数据存储",
                        "details": "所有敏感数据应使用强加密算法加密存储，密钥应安全管理。考虑使用Apple的Data Protection API。",
                    }
                )

        # 针对中等风险问题的建议
        for risk in risks["medium"]:
            if risk["type"] == "privacy" and "location" in str(risk["details"]):
                recommendations.append(
                    {
                        "priority": "medium",
                        "description": "优化位置信息访问",
                        "details": "仅在必要时访问位置信息，考虑使用粗略位置而非精确位置，并明确说明用途。",
                    }
                )
            elif risk["type"] == "code":
                recommendations.append(
                    {
                        "priority": "medium",
                        "description": "审核动态代码修改",
                        "details": "审查方法swizzling的使用，确保不会导致安全问题或不稳定性。",
                    }
                )

        # 通用建议
        recommendations.append(
            {
                "priority": "medium",
                "description": "实现完整的应用安全控制",
                "details": "考虑实现防止应用逆向工程的保护措施，包括代码混淆、完整性校验和反调试技术。",
            }
        )

        recommendations.append(
            {
                "priority": "medium",
                "description": "隐私政策合规性",
                "details": "确保应用的隐私政策准确反映实际数据收集和使用情况，符合GDPR、CCPA等法规要求。",
            }
        )

        return recommendations

    def _cleanup(self) -> None:
        """清理临时文件"""
        if self.work_dir and os.path.exists(self.work_dir):
            try:
                shutil.rmtree(self.work_dir)
                logger.info(f"已清理工作目录: {self.work_dir}")
            except Exception as e:
                logger.error(f"清理工作目录失败: {e!s}")


def create_frida_script(
    script_path: str, template_name: str, replacements: Dict[str, str] = None
) -> None:
    """
    创建Frida监控脚本

    参数:
        script_path: 脚本保存路径
        template_name: 模板名称
        replacements: 替换内容
    """
    # 模板目录
    template_dir = os.path.join(os.path.dirname(__file__), "templates")
    template_path = os.path.join(template_dir, template_name)

    if not os.path.isfile(template_path):
        logger.error(f"未找到脚本模板: {template_path}")
        return

    # 读取模板
    with open(template_path, encoding="utf-8") as f:
        content = f.read()

    # 替换内容
    if replacements:
        for key, value in replacements.items():
            content = content.replace(f"{{{{${key}$}}}}", value)

    # 确保目录存在
    os.makedirs(os.path.dirname(script_path), exist_ok=True)

    # 保存脚本
    with open(script_path, "w", encoding="utf-8") as f:
        f.write(content)

    logger.info(f"创建脚本: {script_path}")


def main() -> None:
    """主函数"""
    import argparse

    parser = argparse.ArgumentParser(description="iOS免越狱深度动态分析工具")
    parser.add_argument("--ipa", "-i", required=True, help="IPA文件路径")
    parser.add_argument("--output", "-o", help="输出目录")
    parser.add_argument("--cert", "-c", help="开发者证书标识")
    parser.add_argument("--profile", "-p", help="开发者描述文件路径")
    parser.add_argument("--timeout", "-t", type=int, default=300, help="分析超时时间(秒)")
    parser.add_argument("--scripts", "-s", nargs="+", help="要注入的监控脚本")

    args = parser.parse_args()

    try:
        analyzer = NoJailbreakAnalyzer(
            ipa_path=args.ipa,
            output_dir=args.output,
            dev_cert=args.cert,
            prov_profile=args.profile,
            monitor_scripts=args.scripts,
            timeout=args.timeout,
        )

        results = analyzer.analyze()
        print(f"分析完成，结果保存到: {analyzer.output_dir}")

    except Exception as e:
        logger.error(f"分析失败: {e!s}")
        sys.exit(1)


if __name__ == "__main__":
    main()
