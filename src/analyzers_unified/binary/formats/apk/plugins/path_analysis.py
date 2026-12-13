#!/usr/bin/env python3
"""
APK文件路径分析插件

该插件用于分析APK文件中的各种路径、URL和网络资源，检测可能的下载行为、
保存路径、安装位置和内嵌资源，以及运行后可能下载的内容。
"""

import logging
import os
import re
import zipfile
from typing import Any, Dict, List

from src.analyzers_unified.binary.plugins import BinaryAnalysisPlugin


# 设置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("apk_path_analysis")

# Android路径相关的正则表达式模式
ANDROID_PATH_PATTERNS = {
    "download_paths": [
        r"/sdcard/Download",
        r"/storage/emulated/0/Download",
        r"Environment\.DIRECTORY_DOWNLOADS",
        r"\.setDestinationInExternalPublicDir\(\s*Environment.DIRECTORY_DOWNLOADS",
        r"DownloadManager\.Request",
    ],
    "save_paths": [
        r"/sdcard/",
        r"/storage/emulated/0/",
        r"context\.getExternalFilesDir",
        r"Environment\.getExternalStorageDirectory",
        r"Environment\.getExternalStoragePublicDirectory",
        r"getExternalFilesDir",
    ],
    "install_paths": [
        r"PackageInstaller",
        r"getPackageManager\(\)\.installPackage",
        r"Intent\.ACTION_INSTALL_PACKAGE",
        r"android\.intent\.action\.INSTALL_PACKAGE",
        r"requestInstallPackages",
    ],
    "temp_paths": [
        r"getCacheDir",
        r"context\.getCacheDir",
        r"context\.getCodeCacheDir",
        r"createTempFile",
    ],
    "resource_paths": [
        r"res/raw/",
        r"assets/",
        r"resources/",
        r"META-INF/",
    ],
}

# URL和IP地址模式
NETWORK_PATTERNS = {
    "urls": [
        r"https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\\s\"']*)?",
        r"ftp://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\\s\"']*)?",
        r"ws://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\\s\"']*)?",
        r"wss://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\\s\"']*)?",
    ],
    "ip_addresses": [
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",  # IPv4
        r"\b([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}\b",  # IPv6完整格式
        r"\b([0-9a-fA-F]{1,4}:){1,7}:\b",  # IPv6压缩格式
    ],
    "domains": [
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b",
    ],
}

# 可疑的Android API
SUSPICIOUS_APIS = {
    "download": [
        "DownloadManager",
        "HttpURLConnection",
        "OkHttpClient",
        "Retrofit",
        "URL.openConnection",
        "DefaultHttpClient",
    ],
    "execution": [
        "Runtime.exec",
        "ProcessBuilder",
        "DexClassLoader",
        "PathClassLoader",
        "loadDex",
        "registerReceiver",
    ],
    "file_operations": [
        "FileOutputStream",
        "FileWriter",
        "getExternalFilesDir",
        "MediaStore.Downloads",
        "ContentResolver.openOutputStream",
    ],
    "device_info": [
        "getDeviceId",
        "getSubscriberId",
        "getSimSerialNumber",
        "getLine1Number",
        "getMacAddress",
        "getNetworkOperator",
    ],
    "permissions": [
        "READ_EXTERNAL_STORAGE",
        "WRITE_EXTERNAL_STORAGE",
        "INTERNET",
        "ACCESS_NETWORK_STATE",
        "RECEIVE_BOOT_COMPLETED",
        "REQUEST_INSTALL_PACKAGES",
    ],
}

# 敏感文件类型
SENSITIVE_FILE_TYPES = [
    r"\.apk$",
    r"\.dex$",
    r"\.jar$",
    r"\.so$",
    r"\.zip$",
    r"\.json$",
    r"\.xml$",
    r"\.db$",
    r"\.sqlite$",
    r"\.key$",
    r"\.pem$",
    r"\.crt$",
    r"\.der$",
]


class APKPathAnalysisPlugin(BinaryAnalysisPlugin):
    """APK文件路径和资源分析插件"""

    def __init__(self) -> None:
        """初始化插件"""
        super().__init__()
        self.name = "APK Path Analysis Plugin"
        self.description = "分析APK文件中的路径、URL、网络资源和敏感API调用"
        self.version = "1.0.0"
        self.supported_formats = [".apk"]

    def analyze(self, file_path: str) -> List[Dict[str, Any]]:
        """
        分析APK文件中的路径和资源信息

        Args:
            file_path: APK文件路径

        Returns:
            分析结果列表
        """
        findings = []

        try:
            # 检查文件是否是有效的ZIP/APK文件
            if not zipfile.is_zipfile(file_path):
                findings.append(
                    {
                        "type": "error",
                        "severity": "info",
                        "description": "提供的文件不是有效的APK文件（ZIP格式）",
                    }
                )
                return findings

            # 打开APK文件（实际上是ZIP文件）
            with zipfile.ZipFile(file_path, "r") as apk_zip:
                # 获取文件列表
                file_list = apk_zip.namelist()

                # 分析AndroidManifest.xml
                if "AndroidManifest.xml" in file_list:
                    manifest_findings = self._analyze_manifest(apk_zip)
                    findings.extend(manifest_findings)

                # 分析APK中的资源文件
                resource_findings = self._analyze_resources(apk_zip, file_list)
                findings.extend(resource_findings)

                # 分析DEX文件中的字符串
                dex_findings = self._analyze_dex_files(apk_zip, file_list)
                findings.extend(dex_findings)

                # 分析smali文件（如果有）
                smali_findings = self._analyze_smali_files(apk_zip, file_list)
                findings.extend(smali_findings)

                # 查找可疑文件
                suspicious_file_findings = self._find_suspicious_files(file_list)
                findings.extend(suspicious_file_findings)

        except Exception as e:
            logger.error(f"分析APK文件时出错: {str(e)}")
            findings.append(
                {"type": "error", "severity": "info", "description": f"分析APK文件时出错: {str(e)}"}
            )

        return findings

    def _analyze_manifest(self, apk_zip: zipfile.ZipFile) -> List[Dict[str, Any]]:
        """
        分析AndroidManifest.xml文件

        Args:
            apk_zip: APK文件的ZipFile对象

        Returns:
            分析结果列表
        """
        findings = []

        try:
            # 读取AndroidManifest.xml内容
            manifest_data = apk_zip.read("AndroidManifest.xml")

            # AndroidManifest.xml是二进制格式，需要使用专门的解析库
            # 在这里使用简单的字符串匹配作为基本检测
            manifest_text = manifest_data.decode("utf-8", errors="ignore")

            # 检查敏感权限
            permission_patterns = [
                (r"android\.permission\.INTERNET", "网络访问权限", "low"),
                (r"android\.permission\.READ_EXTERNAL_STORAGE", "读取外部存储权限", "medium"),
                (r"android\.permission\.WRITE_EXTERNAL_STORAGE", "写入外部存储权限", "medium"),
                (r"android\.permission\.REQUEST_INSTALL_PACKAGES", "安装应用权限", "high"),
                (r"android\.permission\.RECEIVE_BOOT_COMPLETED", "开机自启动权限", "medium"),
                (r"android\.permission\.READ_PHONE_STATE", "读取手机状态权限", "medium"),
                (r"android\.permission\.ACCESS_FINE_LOCATION", "精确定位权限", "medium"),
                (r"android\.permission\.ACCESS_COARSE_LOCATION", "粗略定位权限", "medium"),
                (r"android\.permission\.CAMERA", "相机权限", "medium"),
                (r"android\.permission\.RECORD_AUDIO", "录音权限", "medium"),
                (r"android\.permission\.READ_CONTACTS", "读取联系人权限", "high"),
                (r"android\.permission\.READ_SMS", "读取短信权限", "high"),
                (r"android\.permission\.SEND_SMS", "发送短信权限", "high"),
                (r"android\.permission\.CALL_PHONE", "拨打电话权限", "medium"),
            ]

            for pattern, desc, severity in permission_patterns:
                if re.search(pattern, manifest_text):
                    findings.append(
                        {
                            "type": "permission",
                            "severity": severity,
                            "description": f"APK请求{desc}",
                            "details": f"AndroidManifest.xml中声明了{pattern}",
                        }
                    )

            # 检查intent-filter
            intent_patterns = [
                (r"android\.intent\.action\.BOOT_COMPLETED", "开机自启动行为", "medium"),
                (r"android\.intent\.action\.PACKAGE_ADDED", "应用安装监听", "medium"),
                (r"android\.intent\.action\.PACKAGE_REPLACED", "应用更新监听", "medium"),
                (r"android\.intent\.action\.PACKAGE_REMOVED", "应用卸载监听", "medium"),
                (r"android\.intent\.action\.INSTALL_PACKAGE", "应用安装行为", "high"),
                (r"android\.intent\.action\.DOWNLOAD_COMPLETE", "下载完成行为", "medium"),
            ]

            for pattern, desc, severity in intent_patterns:
                if re.search(pattern, manifest_text):
                    findings.append(
                        {
                            "type": "intent",
                            "severity": severity,
                            "description": f"APK注册了{desc}",
                            "details": f"AndroidManifest.xml中声明了{pattern}的intent-filter",
                        }
                    )

        except Exception as e:
            logger.error(f"分析AndroidManifest.xml时出错: {str(e)}")
            findings.append(
                {
                    "type": "error",
                    "severity": "info",
                    "description": f"分析AndroidManifest.xml时出错: {str(e)}",
                }
            )

        return findings

    def _analyze_resources(
        self, apk_zip: zipfile.ZipFile, file_list: List[str]
    ) -> List[Dict[str, Any]]:
        """
        分析APK中的资源文件

        Args:
            apk_zip: APK文件的ZipFile对象
            file_list: APK中的文件列表

        Returns:
            分析结果列表
        """
        findings = []

        try:
            # 检查资源文件
            for file_path in file_list:
                # 检查assets和res/raw目录中的敏感文件
                if file_path.startswith("assets/") or file_path.startswith("res/raw/"):
                    for pattern in SENSITIVE_FILE_TYPES:
                        if re.search(pattern, file_path, re.IGNORECASE):
                            severity = "medium"
                            if pattern in [r"\.apk$", r"\.dex$", r"\.jar$", r"\.so$"]:
                                severity = "high"
                                description = f"APK中包含可执行文件: {file_path}"
                            elif pattern in [r"\.key$", r"\.pem$", r"\.crt$", r"\.der$"]:
                                severity = "high"
                                description = f"APK中包含加密密钥或证书: {file_path}"
                            else:
                                description = f"APK中包含敏感资源文件: {file_path}"

                            findings.append(
                                {
                                    "type": "sensitive_resource",
                                    "severity": severity,
                                    "description": description,
                                    "details": f"文件路径: {file_path}",
                                }
                            )
                            break

                    # 分析资源文件内容，查找URL、IP等
                    try:
                        # 检查文件大小，避免读取过大的文件
                        file_info = apk_zip.getinfo(file_path)
                        if file_info.file_size < 1024 * 1024:  # 限制在1MB以内
                            file_content = apk_zip.read(file_path)
                            text_content = file_content.decode("utf-8", errors="ignore")

                            # 查找URL和IP
                            for network_type, patterns in NETWORK_PATTERNS.items():
                                for pattern in patterns:
                                    matches = re.findall(pattern, text_content)
                                    for match in matches:
                                        if isinstance(match, tuple) and len(match) > 0:
                                            match = match[0]

                                        severity = "medium"
                                        if network_type == "ip_addresses":
                                            severity = "high"

                                        findings.append(
                                            {
                                                "type": f"resource_{network_type}",
                                                "severity": severity,
                                                "description": f"在资源文件中发现{network_type}: {match}",
                                                "details": f"资源文件: {file_path}",
                                            }
                                        )
                    except Exception as e:
                        logger.debug(f"读取资源文件{file_path}时出错: {str(e)}")

        except Exception as e:
            logger.error(f"分析APK资源文件时出错: {str(e)}")

        return findings

    def _analyze_dex_files(
        self, apk_zip: zipfile.ZipFile, file_list: List[str]
    ) -> List[Dict[str, Any]]:
        """
        分析DEX文件中的字符串

        Args:
            apk_zip: APK文件的ZipFile对象
            file_list: APK中的文件列表

        Returns:
            分析结果列表
        """
        findings = []

        try:
            # 查找所有DEX文件
            dex_files = [f for f in file_list if f.endswith(".dex")]

            for dex_file in dex_files:
                try:
                    # 读取DEX文件内容
                    dex_content = apk_zip.read(dex_file)

                    # 将DEX文件内容转换为文本进行简单搜索
                    # 注意：这只是一个简单的字符串匹配，不是真正的DEX分析
                    text_content = dex_content.decode("utf-8", errors="ignore")

                    # 检查可疑的API调用
                    for api_category, api_list in SUSPICIOUS_APIS.items():
                        for api in api_list:
                            if api in text_content:
                                severity = "medium"
                                if api_category in ["download", "execution"]:
                                    severity = "high"

                                findings.append(
                                    {
                                        "type": f"suspicious_api_{api_category}",
                                        "severity": severity,
                                        "description": f"在DEX文件中发现可疑API: {api}",
                                        "details": f"DEX文件: {dex_file}, 类别: {api_category}",
                                    }
                                )

                    # 检查Android路径模式
                    for path_type, patterns in ANDROID_PATH_PATTERNS.items():
                        for pattern in patterns:
                            if pattern in text_content:
                                severity = "low"
                                if path_type in ["download_paths", "install_paths"]:
                                    severity = "medium"

                                findings.append(
                                    {
                                        "type": f"dex_{path_type}",
                                        "severity": severity,
                                        "description": f"在DEX文件中发现{path_type}相关代码",
                                        "details": f"DEX文件: {dex_file}, 模式: {pattern}",
                                    }
                                )

                    # 检查网络相关模式
                    for network_type, patterns in NETWORK_PATTERNS.items():
                        for pattern in patterns:
                            matches = re.findall(pattern, text_content)
                            for match in matches:
                                if isinstance(match, tuple) and len(match) > 0:
                                    match = match[0]

                                severity = "medium"
                                if network_type == "ip_addresses":
                                    severity = "high"

                                findings.append(
                                    {
                                        "type": f"dex_{network_type}",
                                        "severity": severity,
                                        "description": f"在DEX文件中发现{network_type}: {match}",
                                        "details": f"DEX文件: {dex_file}",
                                    }
                                )

                except Exception as e:
                    logger.error(f"分析DEX文件{dex_file}时出错: {str(e)}")

        except Exception as e:
            logger.error(f"分析APK的DEX文件时出错: {str(e)}")

        return findings

    def _analyze_smali_files(
        self, apk_zip: zipfile.ZipFile, file_list: List[str]
    ) -> List[Dict[str, Any]]:
        """
        分析smali文件（如果有）

        Args:
            apk_zip: APK文件的ZipFile对象
            file_list: APK中的文件列表

        Returns:
            分析结果列表
        """
        findings = []

        try:
            # 查找所有smali文件
            smali_files = [f for f in file_list if f.endswith(".smali") or "/smali/" in f]

            # 如果没有smali文件，可能是尚未反编译的APK
            if not smali_files:
                return findings

            # 由于smali文件可能很多，限制分析数量
            smali_files = smali_files[:100]  # 最多分析100个smali文件

            for smali_file in smali_files:
                try:
                    # 读取smali文件内容
                    smali_content = apk_zip.read(smali_file)
                    text_content = smali_content.decode("utf-8", errors="ignore")

                    # 检查可疑的API调用（smali格式）
                    suspicious_smali_apis = [
                        ("Landroid/app/DownloadManager", "下载管理器", "high"),
                        ("Ljava/net/HttpURLConnection", "HTTP连接", "medium"),
                        ("Landroid/webkit/WebView", "WebView", "low"),
                        ("Ljava/lang/Runtime;->exec", "命令执行", "high"),
                        ("Landroid/content/pm/PackageManager;->installPackage", "应用安装", "high"),
                        (
                            "Landroid/telephony/TelephonyManager;->getDeviceId",
                            "获取设备ID",
                            "medium",
                        ),
                        (
                            "Landroid/telephony/TelephonyManager;->getSubscriberId",
                            "获取IMSI",
                            "medium",
                        ),
                        ("Landroid/location/LocationManager", "位置管理器", "medium"),
                        ("Landroid/hardware/Camera", "相机操作", "medium"),
                        ("Landroid/media/AudioRecord", "音频录制", "medium"),
                    ]

                    for api, desc, severity in suspicious_smali_apis:
                        if api in text_content:
                            findings.append(
                                {
                                    "type": "suspicious_smali_api",
                                    "severity": severity,
                                    "description": f"在smali代码中发现{desc}API",
                                    "details": f"Smali文件: {smali_file}, API: {api}",
                                }
                            )

                    # 检查网络请求（smali格式）
                    if "https://" in text_content or "http://" in text_content:
                        # 提取URL
                        urls = re.findall(r'"(https?://[^"]+)"', text_content)
                        for url in urls:
                            findings.append(
                                {
                                    "type": "smali_url",
                                    "severity": "medium",
                                    "description": f"在smali代码中发现URL: {url}",
                                    "details": f"Smali文件: {smali_file}",
                                }
                            )

                except Exception as e:
                    logger.error(f"分析smali文件{smali_file}时出错: {str(e)}")

        except Exception as e:
            logger.error(f"分析APK的smali文件时出错: {str(e)}")

        return findings

    def _find_suspicious_files(self, file_list: List[str]) -> List[Dict[str, Any]]:
        """
        查找APK中的可疑文件

        Args:
            file_list: APK中的文件列表

        Returns:
            分析结果列表
        """
        findings = []

        try:
            # 检查可疑的隐藏文件
            for file_path in file_list:
                # 检查隐藏的可执行文件
                if ("/." in file_path or file_path.startswith(".")) and any(
                    re.search(pattern, file_path, re.IGNORECASE)
                    for pattern in [r"\.apk$", r"\.dex$", r"\.jar$", r"\.so$", r"\.sh$", r"\.exe$"]
                ):
                    findings.append(
                        {
                            "type": "hidden_executable",
                            "severity": "high",
                            "description": "APK中包含隐藏的可执行文件",
                            "details": f"文件路径: {file_path}",
                        }
                    )

                # 检查异常位置的可执行文件
                normal_locations = ["lib/", "jniLibs/", "classes.dex"]
                if any(
                    file_path.endswith(ext) for ext in [".so", ".apk", ".jar", ".dex"]
                ) and not any(loc in file_path for loc in normal_locations):
                    findings.append(
                        {
                            "type": "unusual_executable",
                            "severity": "medium",
                            "description": "APK中包含位于异常位置的可执行文件",
                            "details": f"文件路径: {file_path}",
                        }
                    )

                # 检查可疑的特定文件名
                suspicious_files = [
                    "su",
                    "superuser.apk",
                    "Superuser.apk",
                    "rootcloak",
                    "xposed",
                    "frida",
                    "magisk",
                ]
                if any(susp_file in file_path.lower() for susp_file in suspicious_files):
                    findings.append(
                        {
                            "type": "suspicious_filename",
                            "severity": "high",
                            "description": "APK中包含可疑的特定文件名",
                            "details": f"文件路径: {file_path}",
                        }
                    )

        except Exception as e:
            logger.error(f"查找APK中的可疑文件时出错: {str(e)}")

        return findings
