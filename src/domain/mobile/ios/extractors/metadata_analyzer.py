#!/usr/bin/env python3
"""
iOS元数据分析器

负责分析Info.plist和其他元数据文件，提取应用属性和配置信息。

作者: Claude
日期: 2025年4月19日
版本: 0.1.0
"""

import logging
import os
import plistlib
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any


# 配置日志
logger = logging.getLogger(__name__)


class MetadataAnalyzer:
    """元数据分析器，分析应用的配置和属性信息"""

    def __init__(self) -> None:
        """初始化元数据分析器"""
        # iOS权限键与对应描述的映射
        self.permission_keys = {
            "NSCameraUsageDescription": "相机",
            "NSPhotoLibraryUsageDescription": "照片库",
            "NSLocationWhenInUseUsageDescription": "位置(使用中)",
            "NSLocationAlwaysUsageDescription": "位置(始终)",
            "NSLocationAlwaysAndWhenInUseUsageDescription": "位置(始终和使用中)",
            "NSContactsUsageDescription": "通讯录",
            "NSCalendarsUsageDescription": "日历",
            "NSRemindersUsageDescription": "提醒事项",
            "NSMicrophoneUsageDescription": "麦克风",
            "NSSpeechRecognitionUsageDescription": "语音识别",
            "NSFaceIDUsageDescription": "Face ID",
            "NSBluetoothAlwaysUsageDescription": "蓝牙",
            "NSMotionUsageDescription": "运动与健身",
            "NSHealthShareUsageDescription": "健康数据共享",
            "NSHealthUpdateUsageDescription": "健康数据更新",
            "NSAppleMusicUsageDescription": "Apple Music",
            "NSHomeKitUsageDescription": "HomeKit",
            "NSSiriUsageDescription": "Siri",
            "NSUserTrackingUsageDescription": "用户跟踪",
            "NSLocalNetworkUsageDescription": "本地网络",
            "NSPhotoLibraryAddUsageDescription": "添加照片",
        }

    def analyze_info_plist(self, plist_path: Any) -> Any:
        """
        分析Info.plist文件

        参数:
            plist_path (str): Info.plist文件路径

        返回:
            dict: 分析结果
        """
        if not os.path.exists(plist_path):
            logger.warning(f"Info.plist文件不存在: {plist_path}")
            return {}

        logger.info(f"分析Info.plist文件: {plist_path}")

        try:
            # 尝试使用plistlib直接读取
            try:
                with open(plist_path, "rb") as f:
                    plist_data = plistlib.load(f)
            except Exception as e:
                logger.debug(f"使用plistlib读取失败: {e}，尝试XML格式重读")

                # plistlib支持binary和XML格式，尝试以文本模式重新解析
                import xml.etree.ElementTree as _ET

                try:
                    tree = _ET.parse(plist_path)
                    # 如果是XML plist，用plistlib的loads重试
                    with open(plist_path, "rb") as f:
                        raw = f.read()
                    plist_data = plistlib.loads(raw)
                except Exception:
                    # 最终回退：返回空字典
                    logger.warning(f"无法解析plist文件: {plist_path}")
                    plist_data = {}

            # 提取重要信息
            result = {
                "CFBundleIdentifier": plist_data.get("CFBundleIdentifier", ""),
                "CFBundleName": plist_data.get("CFBundleName", ""),
                "CFBundleDisplayName": plist_data.get("CFBundleDisplayName", ""),
                "CFBundleVersion": plist_data.get("CFBundleVersion", ""),
                "CFBundleShortVersionString": plist_data.get("CFBundleShortVersionString", ""),
                "MinimumOSVersion": plist_data.get("MinimumOSVersion", ""),
                "DTPlatformVersion": plist_data.get("DTPlatformVersion", ""),
                "DTSDKName": plist_data.get("DTSDKName", ""),
            }

            # 添加完整的plist数据供后续分析
            result["raw_data"] = plist_data

            # 检查是否启用ATS
            if "NSAppTransportSecurity" in plist_data:
                ats_data = plist_data["NSAppTransportSecurity"]
                result["AppTransportSecurity"] = {
                    "NSAllowsArbitraryLoads": ats_data.get("NSAllowsArbitraryLoads", False),
                    "NSAllowsArbitraryLoadsInWebContent": ats_data.get(
                        "NSAllowsArbitraryLoadsInWebContent", False
                    ),
                    "NSExceptionDomains": ats_data.get("NSExceptionDomains", {}),
                }

            return result

        except Exception as e:
            logger.error(f"分析Info.plist时出错: {e}")
            return {"error": str(e)}

    def analyze_entitlements(self, entitlements_path: Any) -> Any:
        """
        分析应用授权文件

        参数:
            entitlements_path (str): 授权文件路径

        返回:
            dict: 分析结果
        """
        if not os.path.exists(entitlements_path):
            logger.warning(f"授权文件不存在: {entitlements_path}")
            return {}

        logger.info(f"分析授权文件: {entitlements_path}")

        try:
            # 判断文件类型
            is_mobileprovision = entitlements_path.endswith(".mobileprovision")

            if is_mobileprovision:
                # 处理mobileprovision文件
                # 提取embedded.mobileprovision中的plist数据
                cmd = ["security", "cms", "-D", "-i", entitlements_path]
                output = subprocess.check_output(cmd)

                # 将输出写入临时文件
                with tempfile.NamedTemporaryFile(suffix=".plist", delete=False) as temp_file:
                    temp_file.write(output)
                    temp_plist = temp_file.name

                # 读取plist文件
                with open(temp_plist, "rb") as f:
                    provision_data = plistlib.load(f)

                # 提取Entitlements
                entitlements = provision_data.get("Entitlements", {})

                # 清理临时文件
                os.remove(temp_plist)
            else:
                # 处理entitlements.plist文件
                with open(entitlements_path, "rb") as f:
                    entitlements = plistlib.load(f)

            # 提取重要信息
            result = {
                "application-identifier": entitlements.get("application-identifier", ""),
                "com.apple.developer.team-identifier": entitlements.get(
                    "com.apple.developer.team-identifier", ""
                ),
                "keychain-access-groups": entitlements.get("keychain-access-groups", []),
                "get-task-allow": entitlements.get("get-task-allow", False),
                "com.apple.security.application-groups": entitlements.get(
                    "com.apple.security.application-groups", []
                ),
                "com.apple.developer.associated-domains": entitlements.get(
                    "com.apple.developer.associated-domains", []
                ),
            }

            # 检查特殊权限
            result["has_push_notifications"] = "aps-environment" in entitlements
            result["has_icloud"] = (
                "com.apple.developer.icloud-container-identifiers" in entitlements
            )
            result["has_apple_pay"] = "com.apple.developer.in-app-payments" in entitlements
            result["has_homekit"] = "com.apple.developer.homekit" in entitlements
            result["has_healthkit"] = "com.apple.developer.healthkit" in entitlements

            # 添加完整的entitlements数据供后续分析
            result["raw_data"] = entitlements

            return result

        except Exception as e:
            logger.error(f"分析授权文件时出错: {e}")
            return {"error": str(e)}

    def extract_app_permissions(self, info_plist: Any) -> Any:
        """
        从Info.plist提取应用权限

        参数:
            info_plist (dict): Info.plist内容

        返回:
            dict: 权限信息
        """
        if not info_plist or not isinstance(info_plist, dict):
            logger.warning("无效的Info.plist数据")
            return {}

        logger.info("提取应用权限信息")

        permissions = {}
        raw_data = info_plist.get("raw_data", {})

        # 遍历可能的权限键
        for key, description in self.permission_keys.items():
            if key in raw_data:
                usage_description = raw_data[key]
                permissions[key] = {"name": description, "description": usage_description}

        # 检查后台模式
        if "UIBackgroundModes" in raw_data:
            background_modes = raw_data["UIBackgroundModes"]
            permissions["UIBackgroundModes"] = {"name": "后台运行模式", "modes": background_modes}

        return permissions

    def analyze_url_schemes(self, info_plist: Any) -> Any:
        """
        分析URL Schemes

        参数:
            info_plist (dict): Info.plist内容

        返回:
            dict: URL Schemes分析结果
        """
        if not info_plist or not isinstance(info_plist, dict):
            logger.warning("无效的Info.plist数据")
            return {}

        logger.info("分析URL Schemes")

        result = {"schemes": [], "associated_domains": [], "universal_links": []}

        raw_data = info_plist.get("raw_data", {})

        # 提取URL types
        if "CFBundleURLTypes" in raw_data:
            url_types = raw_data["CFBundleURLTypes"]
            for url_type in url_types:
                schemes = url_type.get("CFBundleURLSchemes", [])
                name = url_type.get("CFBundleURLName", "")

                for scheme in schemes:
                    result["schemes"].append({"scheme": scheme, "name": name})

        # 分析Universal Links
        entitlements = raw_data.get("EntitlementsRaw", {})
        if isinstance(entitlements, dict):
            associated_domains = entitlements.get("com.apple.developer.associated-domains", [])
            for domain in associated_domains:
                if domain.startswith("applinks:"):
                    # 提取域名
                    domain_name = domain[9:]
                    result["universal_links"].append(domain_name)

                result["associated_domains"].append(domain)

        return result
