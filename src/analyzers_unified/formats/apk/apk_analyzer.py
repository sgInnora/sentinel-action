#!/usr/bin/env python3
"""
APK分析器（已弃用）

⚠️ DEPRECATED: 此模块已被 EnhancedAPKAnalyzer 取代

EnhancedAPKAnalyzer 是 APKAnalyzer 的完整超集，提供了所有原有功能并增加了：
- AI驱动的深度分析
- Frida动态插桩
- 网络流量分析
- 加密算法检测
- 完整的MASVS合规性检测

建议迁移方式：
  旧代码: from ...formats.apk import APKAnalyzer
  新代码: from ...formats.apk import EnhancedAPKAnalyzer as APKAnalyzer

  或者直接使用：
  from ...formats.apk import APKAnalyzer  # 自动使用 EnhancedAPKAnalyzer

此文件保留仅为参考和回退目的。所有新代码应使用 EnhancedAPKAnalyzer。
"""

import logging
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from typing import Any, Dict, List, Optional, Set, Tuple

from src.utils.safe_extract import safe_extract_apk, safe_extract_zip

from ...core.base_analyzer import BaseAnalyzer
from ...models.base_models import AnalysisResult, AnalysisStatus, AnalysisType, SeverityLevel


# 设置日志
logger = logging.getLogger("analyzer_engine.apk_analyzer")


class APKAnalyzer(BaseAnalyzer):
    """APK分析器类"""

    # 类变量
    analyzer_id = "apk_analyzer"
    analyzer_name = "APK Analyzer"
    analyzer_version = "1.0.0"
    supported_file_types = ["apk"]
    supported_analysis_types = [AnalysisType.STATIC]
    description = "Android应用包(APK)分析器"

    # 敏感权限列表
    SENSITIVE_PERMISSIONS = {
        "android.permission.READ_CONTACTS": "读取联系人",
        "android.permission.WRITE_CONTACTS": "写入联系人",
        "android.permission.READ_CALL_LOG": "读取通话记录",
        "android.permission.WRITE_CALL_LOG": "写入通话记录",
        "android.permission.PROCESS_OUTGOING_CALLS": "处理拨出电话",
        "android.permission.READ_CALENDAR": "读取日历",
        "android.permission.WRITE_CALENDAR": "写入日历",
        "android.permission.READ_SMS": "读取短信",
        "android.permission.SEND_SMS": "发送短信",
        "android.permission.RECEIVE_SMS": "接收短信",
        "android.permission.READ_EXTERNAL_STORAGE": "读取外部存储",
        "android.permission.WRITE_EXTERNAL_STORAGE": "写入外部存储",
        "android.permission.CAMERA": "使用相机",
        "android.permission.RECORD_AUDIO": "录音",
        "android.permission.ACCESS_FINE_LOCATION": "精确定位",
        "android.permission.ACCESS_COARSE_LOCATION": "粗略定位",
        "android.permission.READ_PHONE_STATE": "读取手机状态",
        "android.permission.CALL_PHONE": "拨打电话",
        "android.permission.ACCESS_BACKGROUND_LOCATION": "后台访问位置",
        "android.permission.SYSTEM_ALERT_WINDOW": "显示系统警告窗口",
        "android.permission.INSTALL_PACKAGES": "安装应用",
        "android.permission.READ_LOGS": "读取日志",
        "android.permission.WRITE_SECURE_SETTINGS": "写入安全设置",
        "android.permission.GET_ACCOUNTS": "获取账户信息",
    }

    # 敏感API列表
    SENSITIVE_APIS = [
        r"javax\.crypto",
        r"java\.security\.KeyStore",
        r"java\.security\.MessageDigest",
        r"java\.net\.HttpURLConnection",
        r"android\.location\.LocationManager",
        r"android\.telephony\.SmsManager",
        r"android\.telephony\.TelephonyManager",
        r"android\.content\.ContentResolver",
        r"android\.accounts\.AccountManager",
        r"android\.app\.admin\.DevicePolicyManager",
        r"android\.app\.ActivityManager",
        r"java\.lang\.Runtime\.exec",
        r"java\.lang\.ProcessBuilder",
        r"dalvik\.system\.DexClassLoader",
        r"dalvik\.system\.PathClassLoader",
    ]

    def _do_analyze(
        self, file_path: str, options: Dict[str, Any], result: AnalysisResult
    ) -> AnalysisResult:
        """执行APK分析

        Args:
            file_path: APK文件路径
            options: 分析选项
            result: 当前结果对象

        Returns:
            AnalysisResult: 更新后的分析结果
        """
        logger.info(f"开始分析APK: {file_path}")

        # 检查是否为有效的APK文件
        if not self._is_valid_apk(file_path):
            raise ValueError(f"无效的APK文件: {file_path}")

        # 创建临时目录
        temp_dir = tempfile.mkdtemp(prefix="apk_analysis_")
        try:
            # 提取APK内容
            extracted_dir = os.path.join(temp_dir, "extracted")
            os.makedirs(extracted_dir, exist_ok=True)

            with zipfile.ZipFile(file_path, "r") as zip_ref:
                safe_extract_apk(str(file_path), str(extracted_dir))

            # 分析AndroidManifest.xml
            manifest_findings = self._analyze_manifest(extracted_dir)
            result.findings.extend(manifest_findings)

            # 分析DEX文件
            dex_findings = self._analyze_dex_files(extracted_dir)
            result.findings.extend(dex_findings)

            # 检查证书
            cert_findings = self._analyze_certificates(extracted_dir)
            result.findings.extend(cert_findings)

            # 分析资源文件
            resource_findings = self._analyze_resources(extracted_dir)
            result.findings.extend(resource_findings)

            # 检查第三方库
            library_findings = self._analyze_libraries(extracted_dir)
            result.findings.extend(library_findings)

            # 检查安全配置
            security_findings = self._analyze_security_config(extracted_dir)
            result.findings.extend(security_findings)

            # 静态代码分析
            # 注意：这里只是一个简单示例，实际的静态代码分析会更复杂
            code_findings = self._simple_code_analysis(extracted_dir)
            result.findings.extend(code_findings)

            logger.info(f"APK分析完成，共发现 {len(result.findings)} 个问题")

        finally:
            # 清理临时文件
            try:
                shutil.rmtree(temp_dir)
            except Exception as e:
                logger.warning(f"清理临时目录失败: {str(e)}")

        return result

    def _is_valid_apk(self, file_path: str) -> bool:
        """检查是否为有效的APK文件

        Args:
            file_path: 文件路径

        Returns:
            bool: 是否为有效的APK文件
        """
        try:
            with zipfile.ZipFile(file_path, "r") as zip_ref:
                return "AndroidManifest.xml" in zip_ref.namelist()
        except zipfile.BadZipFile:
            return False

    def _analyze_manifest(self, extracted_dir: str) -> List[Dict[str, Any]]:
        """分析AndroidManifest.xml

        Args:
            extracted_dir: APK提取目录

        Returns:
            List[Dict[str, Any]]: 发现的问题列表
        """
        findings = []
        manifest_path = os.path.join(extracted_dir, "AndroidManifest.xml")

        if not os.path.exists(manifest_path):
            logger.warning("未找到AndroidManifest.xml")
            return findings

        try:
            # AndroidManifest.xml in APK is in binary format, need to use AAPT to convert
            # First try to find the original APK file to use NativeAAPT
            apk_file = None
            parent_dir = os.path.dirname(extracted_dir)
            for file in os.listdir(parent_dir):
                if file.endswith(".apk"):
                    apk_file = os.path.join(parent_dir, file)
                    break

            root = None
            if apk_file and os.path.exists(apk_file):
                try:
                    # Use NativeAAPT to get readable manifest XML
                    from ...core.native_aapt import NativeAAPT

                    aapt = NativeAAPT(apk_file)
                    manifest_xml = aapt.get_manifest_xml()

                    if manifest_xml:
                        # Parse the readable XML output from AAPT
                        root = ET.fromstring(manifest_xml)
                        logger.debug("Successfully parsed manifest using NativeAAPT")
                    else:
                        logger.warning("NativeAAPT failed to extract manifest XML")

                except Exception as e:
                    logger.warning(f"NativeAAPT manifest parsing failed: {e}")

            # Fallback: try direct parsing (may fail for binary format)
            if root is None:
                try:
                    tree = ET.parse(manifest_path)
                    root = tree.getroot()
                    logger.debug("Successfully parsed manifest directly")
                except ET.ParseError as e:
                    logger.error(
                        f"AndroidManifest.xml is in binary format and AAPT parsing failed: {e}"
                    )
                    # Add a finding about the parsing issue
                    findings.append(
                        {
                            "title": "无法解析AndroidManifest.xml",
                            "description": "AndroidManifest.xml文件为二进制格式，且AAPT解析失败",
                            "severity": "medium",
                            "category": "parsing_error",
                            "details": f"AndroidManifest.xml解析错误: {e}。需要AAPT工具来转换二进制格式的Manifest文件。",
                        }
                    )
                    return findings

            if root is None:
                logger.error("无法解析AndroidManifest.xml - 所有方法都失败了")
                findings.append(
                    {
                        "title": "AndroidManifest.xml解析失败",
                        "description": "无法解析AndroidManifest.xml文件",
                        "severity": "high",
                        "category": "parsing_error",
                        "details": "无法使用任何方法解析AndroidManifest.xml文件，这可能会影响安全分析的完整性。",
                    }
                )
                return findings

            # 获取包名
            package_name = root.get("package", "unknown")

            # 检查应用信息
            app_info = {
                "package": package_name,
                "version_code": None,
                "version_name": None,
                "min_sdk": None,
                "target_sdk": None,
            }

            # 检查权限
            permissions = []
            for perm_elem in root.findall(".//uses-permission"):
                perm_name = perm_elem.get("{http://schemas.android.com/apk/res/android}name")
                if perm_name:
                    permissions.append(perm_name)

                    # 检查敏感权限
                    if perm_name in self.SENSITIVE_PERMISSIONS:
                        findings.append(
                            {
                                "title": f"敏感权限: {self.SENSITIVE_PERMISSIONS.get(perm_name, perm_name)}",
                                "description": f"应用请求了敏感权限: {perm_name}",
                                "severity": "medium",
                                "category": "permissions",
                                "details": "敏感权限可能导致隐私问题。请确保此权限是必要的，并且在使用前向用户说明用途。",
                            }
                        )

            # 检查组件导出
            for component_type in ["activity", "service", "receiver", "provider"]:
                for component in root.findall(f".//{component_type}"):
                    exported = component.get("{http://schemas.android.com/apk/res/android}exported")
                    name = component.get("{http://schemas.android.com/apk/res/android}name")

                    if exported == "true" and name:
                        findings.append(
                            {
                                "title": f"导出的组件: {name}",
                                "description": f"应用包含一个导出的{component_type}: {name}",
                                "severity": (
                                    "medium"
                                    if component_type in ["service", "receiver", "provider"]
                                    else "low"
                                ),
                                "category": "exported_components",
                                "details": "导出的组件可能被其他应用访问，导致潜在的安全风险。请确保该组件有适当的权限保护。",
                            }
                        )

            # 检查调试标志
            for application in root.findall(".//application"):
                debuggable = application.get(
                    "{http://schemas.android.com/apk/res/android}debuggable"
                )
                if debuggable == "true":
                    findings.append(
                        {
                            "title": "应用可调试",
                            "description": "应用启用了调试标志",
                            "severity": "high",
                            "category": "security_config",
                            "details": "在发布版本中启用调试标志是不安全的，可能允许攻击者附加调试器并获取敏感信息。",
                        }
                    )

                # 检查备份标志
                allowBackup = application.get(
                    "{http://schemas.android.com/apk/res/android}allowBackup"
                )
                if allowBackup != "false":
                    findings.append(
                        {
                            "title": "允许应用备份",
                            "description": "应用未禁用备份功能",
                            "severity": "medium",
                            "category": "security_config",
                            "details": '允许应用备份可能导致敏感数据通过备份泄露。对处理敏感数据的应用，建议设置 android:allowBackup="false"。',
                        }
                    )

            # 保存应用信息到结果元数据
            result.metadata["app_info"] = app_info

            # 保存权限列表到结果元数据
            result.metadata["permissions"] = permissions

        except Exception as e:
            logger.error(f"分析AndroidManifest.xml出错: {str(e)}")

        return findings

    def _analyze_dex_files(self, extracted_dir: str) -> List[Dict[str, Any]]:
        """分析DEX文件

        Args:
            extracted_dir: APK提取目录

        Returns:
            List[Dict[str, Any]]: 发现的问题列表
        """
        findings = []

        # 查找所有DEX文件
        dex_files = []
        for root, _, files in os.walk(extracted_dir):
            for file in files:
                if file.endswith(".dex"):
                    dex_files.append(os.path.join(root, file))

        if not dex_files:
            logger.warning("未找到DEX文件")
            return findings

        logger.info(f"发现 {len(dex_files)} 个DEX文件")

        # 在实际应用中，这里应该使用适当的工具（如androguard）进行DEX分析
        # 这里仅作为简单示例

        # 假设我们能提取DEX文件中的字符串
        for dex_file in dex_files:
            try:
                # 提取字符串（示例）
                # 实际需要使用专用工具
                strings = self._extract_strings_from_file(dex_file)

                # 检查敏感API使用
                api_findings = self._check_sensitive_apis(strings)
                findings.extend(api_findings)

                # 检查硬编码密钥、URL等
                hardcoded_findings = self._check_hardcoded_secrets(strings)
                findings.extend(hardcoded_findings)

            except Exception as e:
                logger.error(f"分析DEX文件 {dex_file} 出错: {str(e)}")

        return findings

    def _analyze_certificates(self, extracted_dir: str) -> List[Dict[str, Any]]:
        """分析证书

        Args:
            extracted_dir: APK提取目录

        Returns:
            List[Dict[str, Any]]: 发现的问题列表
        """
        findings = []

        # 查找签名文件
        meta_inf_dir = os.path.join(extracted_dir, "META-INF")
        if not os.path.exists(meta_inf_dir):
            logger.warning("未找到META-INF目录")
            return findings

        cert_files = []
        for file in os.listdir(meta_inf_dir):
            if file.endswith(".RSA") or file.endswith(".DSA") or file.endswith(".EC"):
                cert_files.append(os.path.join(meta_inf_dir, file))

        if not cert_files:
            findings.append(
                {
                    "title": "未找到签名文件",
                    "description": "应用可能未签名",
                    "severity": "critical",
                    "category": "certificate",
                    "details": "未签名的应用无法在Android系统上正常安装，这可能表明应用被篡改或者是开发中的版本。",
                }
            )
            return findings

        # 在实际应用中，这里应该使用适当的工具提取和分析证书信息
        # 例如使用keytool命令

        return findings

    def _analyze_resources(self, extracted_dir: str) -> List[Dict[str, Any]]:
        """分析资源文件

        Args:
            extracted_dir: APK提取目录

        Returns:
            List[Dict[str, Any]]: 发现的问题列表
        """
        findings = []

        # 检查资源目录
        res_dir = os.path.join(extracted_dir, "res")
        if not os.path.exists(res_dir):
            logger.warning("未找到资源目录")
            return findings

        # 检查有敏感词的文件名
        sensitive_keywords = ["password", "secret", "key", "token", "credential", "auth"]
        for root, _, files in os.walk(res_dir):
            for file in files:
                lower_file = file.lower()
                for keyword in sensitive_keywords:
                    if keyword in lower_file:
                        findings.append(
                            {
                                "title": f"可疑资源文件: {file}",
                                "description": "发现可能包含敏感信息的资源文件",
                                "severity": "medium",
                                "category": "sensitive_data",
                                "details": f"文件名 '{file}' 包含关键词 '{keyword}'，该文件可能存储敏感信息。资源文件中的敏感数据容易被提取。",
                            }
                        )

        # 检查XML资源文件中的硬编码数据
        xml_findings = []
        for root, _, files in os.walk(res_dir):
            for file in files:
                if file.endswith(".xml"):
                    file_path = os.path.join(root, file)
                    try:
                        tree = ET.parse(file_path)
                        xml_root = tree.getroot()

                        # 查找字符串资源中的敏感数据
                        for string_elem in xml_root.findall(".//string"):
                            string_name = string_elem.get("name", "")
                            string_value = string_elem.text or ""

                            # 检查名称是否敏感
                            for keyword in sensitive_keywords:
                                if keyword in string_name.lower():
                                    xml_findings.append(
                                        {
                                            "title": f"敏感字符串资源: {string_name}",
                                            "description": "资源文件中包含可能敏感的字符串定义",
                                            "severity": "medium",
                                            "category": "sensitive_data",
                                            "details": f"在 {os.path.relpath(file_path, extracted_dir)} 中找到名称包含 '{keyword}' 的字符串资源。",
                                        }
                                    )

                            # 检查值是否看起来像URL、IP、密钥等
                            if re.search(r"https?://", string_value) or re.search(
                                r"\d+\.\d+\.\d+\.\d+", string_value
                            ):
                                xml_findings.append(
                                    {
                                        "title": f"硬编码URL或IP: {string_name}",
                                        "description": "资源文件中包含硬编码的URL或IP地址",
                                        "severity": "low",
                                        "category": "hardcoded_values",
                                        "details": f"在 {os.path.relpath(file_path, extracted_dir)} 中找到硬编码的URL或IP。考虑将此类值配置化，便于更新和维护。",
                                    }
                                )
                    except Exception as e:
                        logger.debug(f"解析XML资源文件 {file_path} 失败: {str(e)}")

        # 合并XML发现结果，去重
        existing_titles = {f["title"] for f in findings}
        for finding in xml_findings:
            if finding["title"] not in existing_titles:
                findings.append(finding)
                existing_titles.add(finding["title"])

        return findings

    def _analyze_libraries(self, extracted_dir: str) -> List[Dict[str, Any]]:
        """分析第三方库

        Args:
            extracted_dir: APK提取目录

        Returns:
            List[Dict[str, Any]]: 发现的问题列表
        """
        findings = []

        # 常见库路径特征
        common_libraries = {
            "okhttp": {
                "path_patterns": ["com/squareup/okhttp"],
                "name": "OkHttp",
                "category": "network",
            },
            "retrofit": {
                "path_patterns": ["retrofit2/"],
                "name": "Retrofit",
                "category": "network",
            },
            "firebase": {
                "path_patterns": ["com/google/firebase"],
                "name": "Firebase",
                "category": "analytics",
            },
            "facebook": {
                "path_patterns": ["com/facebook/"],
                "name": "Facebook SDK",
                "category": "social",
            },
            "realm": {
                "path_patterns": ["io/realm/"],
                "name": "Realm Database",
                "category": "database",
            },
        }

        # 检测库
        detected_libraries = set()
        lib_dir = os.path.join(extracted_dir, "lib")
        classes_dex = os.path.join(extracted_dir, "classes.dex")

        # 在实际应用中，应该分析DEX文件提取包名
        # 这里简化为仅检查文件路径

        for lib_name, lib_info in common_libraries.items():
            for pattern in lib_info["path_patterns"]:
                # 简单检查文件路径是否包含库特征
                pattern_found = False
                for root, dirs, files in os.walk(extracted_dir):
                    if pattern in root:
                        pattern_found = True
                        detected_libraries.add(lib_name)
                        break

                if pattern_found:
                    break

        # 记录检测到的库
        if detected_libraries:
            lib_list = [common_libraries[lib]["name"] for lib in detected_libraries]
            # 将库信息添加到元数据
            result.metadata["libraries"] = lib_list

            # 检查已知有漏洞的旧版本库（示例）
            # 实际应用中需要更准确地检测库版本
            vulnerable_libs = {
                "okhttp": "OkHttp < 3.14.0 存在证书验证绕过漏洞",
                "facebook": "Facebook SDK < 5.15.0 存在多个安全漏洞",
            }

            for lib in detected_libraries:
                if lib in vulnerable_libs:
                    findings.append(
                        {
                            "title": f"潜在的有漏洞库: {common_libraries[lib]['name']}",
                            "description": "应用可能使用了有已知漏洞的库版本",
                            "severity": "medium",
                            "category": "third_party_libraries",
                            "details": vulnerable_libs[lib] + "。请检查并更新到最新版本。",
                        }
                    )

        return findings

    def _analyze_security_config(self, extracted_dir: str) -> List[Dict[str, Any]]:
        """分析安全配置

        Args:
            extracted_dir: APK提取目录

        Returns:
            List[Dict[str, Any]]: 发现的问题列表
        """
        findings = []

        # 检查网络安全配置
        network_config_path = os.path.join(
            extracted_dir, "res", "xml", "network_security_config.xml"
        )
        if os.path.exists(network_config_path):
            try:
                tree = ET.parse(network_config_path)
                root = tree.getroot()

                # 检查明文通信
                clear_traffic_allowed = False
                for base_config in root.findall(".//base-config"):
                    if base_config.get("cleartextTrafficPermitted") == "true":
                        clear_traffic_allowed = True

                if clear_traffic_allowed:
                    findings.append(
                        {
                            "title": "允许明文通信",
                            "description": "应用配置允许使用明文HTTP通信",
                            "severity": "high",
                            "category": "network_security",
                            "details": "允许明文通信会导致数据传输过程中的信息可能被窃听或篡改。建议使用HTTPS加密通信，并禁用明文流量。",
                        }
                    )

                # 检查自定义信任锚
                custom_trust = False
                for trust_anchors in root.findall(".//trust-anchors"):
                    if len(trust_anchors) > 0:
                        custom_trust = True

                if custom_trust:
                    findings.append(
                        {
                            "title": "自定义证书信任锚",
                            "description": "应用配置了自定义证书信任锚",
                            "severity": "medium",
                            "category": "network_security",
                            "details": "自定义证书信任锚可能会绕过系统证书验证，增加中间人攻击的风险。请确保这是必要的，并且使用了安全的证书管理措施。",
                        }
                    )

            except Exception as e:
                logger.error(f"分析网络安全配置出错: {str(e)}")
        else:
            # 未找到网络安全配置文件
            findings.append(
                {
                    "title": "缺少网络安全配置",
                    "description": "应用未定义网络安全配置",
                    "severity": "low",
                    "category": "network_security",
                    "details": "Android 7.0及以上版本建议使用网络安全配置(network_security_config.xml)来增强网络通信安全性。",
                }
            )

        return findings

    def _simple_code_analysis(self, extracted_dir: str) -> List[Dict[str, Any]]:
        """简单的代码分析

        Args:
            extracted_dir: APK提取目录

        Returns:
            List[Dict[str, Any]]: 发现的问题列表
        """
        findings = []

        # 查找所有DEX文件
        dex_files = []
        for root, _, files in os.walk(extracted_dir):
            for file in files:
                if file.endswith(".dex"):
                    dex_files.append(os.path.join(root, file))

        if not dex_files:
            return findings

        # 在实际应用中，这里应该使用专用工具进行深入分析
        # 例如使用androguard、JADX等

        # 这里我们只做简单的字符串分析作为示例
        all_strings = []
        for dex_file in dex_files:
            try:
                strings = self._extract_strings_from_file(dex_file)
                all_strings.extend(strings)
            except Exception as e:
                logger.error(f"从 {dex_file} 提取字符串失败: {str(e)}")

        # 检查WebView不安全配置
        webview_patterns = [
            (r"setJavaScriptEnabled\(true\)", "启用了JavaScript", "high"),
            (r"addJavascriptInterface", "使用了JavaScript接口", "high"),
            (r"setAllowFileAccess\(true\)", "允许WebView访问文件", "medium"),
            (r"setAllowContentAccess\(true\)", "允许WebView访问内容", "medium"),
            (r"setAllowFileAccessFromFileURLs\(true\)", "允许WebView从文件URL访问文件", "high"),
            (
                r"setAllowUniversalAccessFromFileURLs\(true\)",
                "允许WebView从文件URL进行通用访问",
                "high",
            ),
        ]

        for pattern, desc, severity in webview_patterns:
            if any(re.search(pattern, s) for s in all_strings):
                findings.append(
                    {
                        "title": f"WebView不安全配置: {desc}",
                        "description": "应用的WebView配置可能存在安全风险",
                        "severity": severity,
                        "category": "webview_security",
                        "details": f"发现WebView的不安全配置: {desc}。这可能导致跨站脚本攻击或其他安全问题。请确保只在必要时启用这些功能，并实施适当的安全检查。",
                    }
                )

        # 检查SQL注入风险
        sql_injection_patterns = [
            r"rawQuery\(.*\+.*\,",
            r"execSQL\(.*\+.*\)",
            r"SELECT.*FROM.*WHERE.*\+",
        ]

        for pattern in sql_injection_patterns:
            for s in all_strings:
                if re.search(pattern, s):
                    findings.append(
                        {
                            "title": "潜在的SQL注入风险",
                            "description": "应用代码中可能存在SQL注入漏洞",
                            "severity": "high",
                            "category": "code_security",
                            "details": "发现使用字符串拼接构建SQL查询的模式，这可能导致SQL注入漏洞。建议使用参数化查询或ORM框架。",
                        }
                    )
                    break

        # 检查内部存储
        storage_patterns = [
            (r"MODE_PRIVATE", "使用私有模式存储", "info"),
            (r"MODE_WORLD_READABLE", "使用全局可读模式存储", "high"),
            (r"MODE_WORLD_WRITEABLE", "使用全局可写模式存储", "high"),
        ]

        for pattern, desc, severity in storage_patterns:
            if any(re.search(pattern, s) for s in all_strings):
                if severity != "info":  # 只报告不安全的存储模式
                    findings.append(
                        {
                            "title": f"不安全的存储模式: {desc}",
                            "description": "应用使用了不安全的存储模式",
                            "severity": severity,
                            "category": "data_storage",
                            "details": f"应用使用了{desc}。MODE_WORLD_READABLE和MODE_WORLD_WRITEABLE存储模式已在API 17中被弃用，因其允许其他应用访问您的应用数据，存在安全风险。",
                        }
                    )

        return findings

    def _extract_strings_from_file(self, file_path: str) -> List[str]:
        """从文件中提取字符串

        Args:
            file_path: 文件路径

        Returns:
            List[str]: 提取的字符串列表
        """
        # 这里使用简单的strings命令示例
        # 在实际应用中，对于DEX文件应该使用专用工具
        try:
            result = subprocess.run(
                ["strings", file_path],
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )

            if result.returncode == 0:
                return result.stdout.strip().split("\n")
            else:
                logger.warning(f"从 {file_path} 提取字符串失败: {result.stderr}")
                return []
        except Exception as e:
            logger.error(f"执行strings命令失败: {str(e)}")

            # 备选方案：使用Python读取文件并查找可打印字符
            strings = []
            try:
                with open(file_path, "rb") as f:
                    content = f.read()

                    # 简单的字符串提取
                    result = b""
                    for byte in content:
                        if 32 <= byte <= 126:  # 可打印ASCII字符
                            result += bytes([byte])
                        else:
                            if len(result) >= 4:  # 仅保留长度>=4的字符串
                                strings.append(result.decode("ascii", errors="ignore"))
                            result = b""

                    # 添加最后一个字符串
                    if len(result) >= 4:
                        strings.append(result.decode("ascii", errors="ignore"))
            except Exception as e:
                logger.error(f"备选字符串提取失败: {str(e)}")

            return strings

    def _check_sensitive_apis(self, strings: List[str]) -> List[Dict[str, Any]]:
        """检查敏感API使用

        Args:
            strings: 提取的字符串列表

        Returns:
            List[Dict[str, Any]]: 发现的问题列表
        """
        findings = []

        # 检查敏感API
        for api_pattern in self.SENSITIVE_APIS:
            matches = []
            for s in strings:
                if re.search(api_pattern, s):
                    matches.append(s)

            if matches:
                api_name = api_pattern.replace(r"\.", ".").replace(r"\(", "(").replace(r"\)", ")")
                findings.append(
                    {
                        "title": f"使用敏感API: {api_name}",
                        "description": "应用使用了可能敏感的API",
                        "severity": "medium",
                        "category": "sensitive_api",
                        "details": f"检测到使用了敏感API: {api_name}。请确保正确实现和处理这些API，以避免安全问题。",
                    }
                )

        return findings

    def _check_hardcoded_secrets(self, strings: List[str]) -> List[Dict[str, Any]]:
        """检查硬编码密钥、凭证等

        Args:
            strings: 提取的字符串列表

        Returns:
            List[Dict[str, Any]]: 发现的问题列表
        """
        findings = []

        # 常见模式
        patterns = [
            # API密钥
            (r"api[_-]?key.*[=:][\"']?[A-Za-z0-9]{16,}[\"']?", "API密钥"),
            (r"token.*[=:][\"']?[A-Za-z0-9]{16,}[\"']?", "访问令牌"),
            # AWS相关
            (r"AKIA[0-9A-Z]{16}", "AWS访问密钥"),
            # Google相关
            (r"AIza[0-9A-Za-z-_]{35}", "Google API密钥"),
            # Firebase
            (r"AAAA[a-zA-Z0-9_-]{7}:[a-zA-Z0-9_-]{140}", "Firebase密钥"),
            # Base64编码的证书/密钥
            (r"LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t", "Base64编码的私钥"),
            (r"LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t", "Base64编码的证书"),
            # 其他密钥格式
            (r"sk_live_[0-9a-zA-Z]{24}", "Stripe API密钥"),
            (r"basic [a-zA-Z0-9+/=]{30,}", "Base64编码的基本认证"),
        ]

        # 检查所有字符串
        for s in strings:
            for pattern, secret_type in patterns:
                if re.search(pattern, s):
                    # 避免报告代码中的变量名或注释
                    if not (
                        "import" in s.lower()
                        or "package" in s.lower()
                        or "//example" in s.lower()
                        or "/*example" in s.lower()
                        or "test" in s.lower()
                    ):
                        findings.append(
                            {
                                "title": f"潜在的硬编码 {secret_type}",
                                "description": f"代码中可能包含硬编码的{secret_type}",
                                "severity": "high",
                                "category": "hardcoded_secrets",
                                "details": f"应用代码中发现了可能的硬编码{secret_type}。这可能导致凭证泄露和安全风险。请考虑使用安全存储机制来保护敏感凭证。",
                            }
                        )
                        break  # 避免同一个字符串多次匹配

        # 检查特殊URL模式
        url_patterns = [
            (r"https?://[^/\s]+\.amazonaws\.com", "AWS端点"),
            (r"https?://api\.stripe\.com", "Stripe API"),
            (r"https?://[^/\s]+\.firebaseio\.com", "Firebase数据库"),
            (r"https?://[^/\s]*cloudfront\.net", "CloudFront CDN"),
        ]

        for s in strings:
            for pattern, url_type in url_patterns:
                if re.search(pattern, s):
                    findings.append(
                        {
                            "title": f"硬编码 {url_type} URL",
                            "description": f"代码中包含硬编码的{url_type} URL",
                            "severity": "medium",
                            "category": "hardcoded_values",
                            "details": f"应用中发现硬编码的{url_type} URL。考虑将此类配置外部化，避免在代码中硬编码这些值。",
                        }
                    )
                    break

        return findings


# 注册到工厂 - 暂时移除，统一分析器中不需要
# from ..core.analyzer_factory import AnalyzerFactory
# AnalyzerFactory.register_analyzer(APKAnalyzer, "apk")
