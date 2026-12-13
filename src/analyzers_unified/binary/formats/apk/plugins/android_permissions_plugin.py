#!/usr/bin/env python3

"""
Android权限分析插件

此插件分析APK文件中声明的权限，检测危险和高风险权限组合，
提供权限使用的安全评估和风险级别分析。

作者: Claude
日期: 2025-04-05
"""

import logging
import os
import xml.etree.ElementTree as ET
import zipfile
from typing import Any, Dict, List, Optional, Set

from src.analyzers_unified.binary.plugins import BinaryAnalysisPlugin


# 设置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("android_permissions")


class AndroidPermissionsAnalyzer(BinaryAnalysisPlugin):
    """Android应用权限分析器"""

    def __init__(self) -> None:
        """初始化权限分析器"""
        super().__init__()
        self.name = "AndroidPermissionsAnalyzer"
        self.description = "分析APK文件中声明的权限，检测高风险权限组合"
        self.version = "1.0.0"
        self.supported_formats = [".apk"]
        self.findings = []

        # 定义危险权限列表
        self.DANGEROUS_PERMISSIONS = {
            # 位置权限
            "android.permission.ACCESS_FINE_LOCATION": "精确位置信息",
            "android.permission.ACCESS_COARSE_LOCATION": "大致位置信息",
            "android.permission.ACCESS_BACKGROUND_LOCATION": "后台访问位置信息",
            # 相机和麦克风
            "android.permission.CAMERA": "相机访问",
            "android.permission.RECORD_AUDIO": "录音",
            # 联系人
            "android.permission.READ_CONTACTS": "读取联系人",
            "android.permission.WRITE_CONTACTS": "修改联系人",
            "android.permission.GET_ACCOUNTS": "获取账户列表",
            # 通话
            "android.permission.READ_PHONE_STATE": "读取手机状态",
            "android.permission.READ_PHONE_NUMBERS": "读取电话号码",
            "android.permission.CALL_PHONE": "拨打电话",
            "android.permission.ANSWER_PHONE_CALLS": "接听电话",
            "android.permission.READ_CALL_LOG": "读取通话记录",
            "android.permission.WRITE_CALL_LOG": "修改通话记录",
            "android.permission.ADD_VOICEMAIL": "添加语音邮件",
            "android.permission.USE_SIP": "使用SIP协议",
            "android.permission.PROCESS_OUTGOING_CALLS": "处理拨出电话",
            # 日历和短信
            "android.permission.READ_CALENDAR": "读取日历",
            "android.permission.WRITE_CALENDAR": "修改日历",
            "android.permission.READ_SMS": "读取短信",
            "android.permission.RECEIVE_SMS": "接收短信",
            "android.permission.SEND_SMS": "发送短信",
            "android.permission.RECEIVE_WAP_PUSH": "接收WAP推送",
            "android.permission.RECEIVE_MMS": "接收彩信",
            # 存储
            "android.permission.READ_EXTERNAL_STORAGE": "读取外部存储",
            "android.permission.WRITE_EXTERNAL_STORAGE": "写入外部存储",
            "android.permission.MANAGE_EXTERNAL_STORAGE": "管理所有文件",
            # 生物识别
            "android.permission.USE_BIOMETRIC": "使用生物识别",
            "android.permission.USE_FINGERPRINT": "使用指纹识别",
            # 身体传感器
            "android.permission.BODY_SENSORS": "身体传感器",
            "android.permission.ACTIVITY_RECOGNITION": "活动识别",
        }

        # 定义高危组合权限
        self.DANGEROUS_COMBINATIONS = [
            {
                "permissions": ["android.permission.READ_SMS", "android.permission.INTERNET"],
                "risk": "high",
                "description": "应用可以读取短信并联网发送数据，可能窃取验证码或个人信息",
            },
            {
                "permissions": [
                    "android.permission.ACCESS_FINE_LOCATION",
                    "android.permission.INTERNET",
                ],
                "risk": "high",
                "description": "应用可以获取精确位置并联网发送，可能进行位置跟踪",
            },
            {
                "permissions": ["android.permission.RECORD_AUDIO", "android.permission.INTERNET"],
                "risk": "high",
                "description": "应用可以录音并联网发送数据，可能进行窃听",
            },
            {
                "permissions": ["android.permission.CAMERA", "android.permission.INTERNET"],
                "risk": "high",
                "description": "应用可以访问相机并联网发送数据，可能进行偷拍",
            },
            {
                "permissions": ["android.permission.READ_CONTACTS", "android.permission.INTERNET"],
                "risk": "medium",
                "description": "应用可以读取联系人并联网发送数据，可能泄露通讯录",
            },
        ]

    def analyze(self, file_path: str) -> List[Dict[str, Any]]:
        """分析APK文件中的权限使用

        Args:
            file_path: APK文件路径

        Returns:
            发现的权限问题列表
        """
        self.findings = []  # 清空之前的结果

        try:
            if not os.path.exists(file_path):
                logger.error(f"文件不存在: {file_path}")
                return [{"type": "error", "severity": "info", "description": "文件不存在"}]

            # 检查文件格式
            if not self._is_apk_file(file_path):
                logger.error(f"不是有效的APK文件: {file_path}")
                return [{"type": "error", "severity": "info", "description": "不是有效的APK文件"}]

            # 提取并分析AndroidManifest.xml
            manifest_xml = self._extract_manifest(file_path)
            if not manifest_xml:
                return [
                    {
                        "type": "error",
                        "severity": "info",
                        "description": "无法提取AndroidManifest.xml",
                    }
                ]

            # 解析清单文件获取权限
            permissions = self._extract_permissions(manifest_xml)
            if not permissions:
                self.findings.append(
                    {
                        "type": "permission_info",
                        "severity": "info",
                        "description": "未声明任何权限",
                        "details": "应用未声明任何特殊权限，这可能表明它只使用基本功能",
                    }
                )
                return self.findings

            # 分析危险权限
            self._analyze_dangerous_permissions(permissions)

            # 分析权限组合
            self._analyze_permission_combinations(permissions)

            # 统计结果
            self._summarize_permissions(permissions)

            # 返回分析结果
            return self.findings

        except Exception as e:
            logger.error(f"分析出错: {str(e)}")
            return [{"type": "error", "severity": "info", "description": f"分析时出错: {str(e)}"}]

    def _is_apk_file(self, file_path: str) -> bool:
        """检查文件是否为有效的APK文件"""
        if not file_path.lower().endswith(".apk"):
            return False

        try:
            with zipfile.ZipFile(file_path, "r") as z:
                return "AndroidManifest.xml" in z.namelist()
        except zipfile.BadZipFile:
            return False
        except Exception:
            return False

    def _extract_manifest(self, apk_path: str) -> Optional[str]:
        """从APK文件提取AndroidManifest.xml

        Args:
            apk_path: APK文件路径

        Returns:
            AndroidManifest.xml内容，如果提取失败则返回None
        """
        try:
            # 使用 androguard 解析二进制清单文件
            # （c231 修复: 原代码 z.open(..., encoding="utf-8") 有两个缺陷——
            # ① zipfile.ZipFile.open() 不接受 encoding 参数（TypeError）;
            # ② 打开的 manifest 文件对象从未被读取（块内直接用 androguard）,
            # 该调用是纯死代码; 根因修复 = 删除无用文件打开）
            from androguard.core.bytecodes.apk import APK

            apk = APK(apk_path)
            return apk.get_android_manifest_xml().decode("utf-8")
        except Exception as e:
            logger.warning(f"提取清单文件失败: {e}")
            try:
                # 备用方案：如果是已解包的APK，尝试直接读取文本格式的清单文件
                if os.path.exists(os.path.join(apk_path, "AndroidManifest.xml")):
                    with open(os.path.join(apk_path, "AndroidManifest.xml")) as f:
                        return f.read()
            except Exception:
                pass
        return None

    def _extract_permissions(self, manifest_xml: str) -> Set[str]:
        """从AndroidManifest.xml提取权限列表

        Args:
            manifest_xml: AndroidManifest.xml内容

        Returns:
            权限名称集合
        """
        permissions = set()
        try:
            # 解析XML
            root = ET.fromstring(manifest_xml)

            # 查找命名空间
            ns = {"android": "http://schemas.android.com/apk/res/android"}

            # 提取权限
            for perm in root.findall(".//uses-permission", ns):
                perm_name = perm.get("{http://schemas.android.com/apk/res/android}name")
                if perm_name:
                    permissions.add(perm_name)

        except Exception as e:
            logger.warning(f"解析权限时出错: {e}")

        return permissions

    def _analyze_dangerous_permissions(self, permissions: Set[str]) -> None:
        """分析危险权限

        Args:
            permissions: 权限名称集合
        """
        dangerous_perms = []

        for perm in permissions:
            if perm in self.DANGEROUS_PERMISSIONS:
                dangerous_perms.append(
                    {"name": perm, "description": self.DANGEROUS_PERMISSIONS[perm]}
                )

        if dangerous_perms:
            self.findings.append(
                {
                    "type": "dangerous_permissions",
                    "severity": "high" if len(dangerous_perms) > 3 else "medium",
                    "description": f"检测到{len(dangerous_perms)}个危险权限",
                    "details": "应用请求了多个需要用户显式授权的危险权限",
                    "permissions": dangerous_perms,
                }
            )

    def _analyze_permission_combinations(self, permissions: Set[str]) -> None:
        """分析危险的权限组合

        Args:
            permissions: 权限名称集合
        """
        for combo in self.DANGEROUS_COMBINATIONS:
            # 检查组合中的所有权限是否都被请求
            if all(perm in permissions for perm in combo["permissions"]):
                self.findings.append(
                    {
                        "type": "permission_combination",
                        "severity": combo["risk"],
                        "description": "检测到高风险权限组合",
                        "details": combo["description"],
                        "permissions": combo["permissions"],
                    }
                )

    def _summarize_permissions(self, permissions: Set[str]) -> None:
        """总结权限使用情况

        Args:
            permissions: 权限名称集合
        """
        # 计算危险权限数量
        dangerous_count = sum(1 for perm in permissions if perm in self.DANGEROUS_PERMISSIONS)

        # 计算总体风险级别
        risk_level = "low"
        if dangerous_count > 5:
            risk_level = "high"
        elif dangerous_count > 2:
            risk_level = "medium"

        self.findings.append(
            {
                "type": "permission_summary",
                "severity": "info",
                "description": "权限使用总结",
                "details": f"应用共声明了{len(permissions)}个权限，其中{dangerous_count}个为危险权限",
                "total_permissions": len(permissions),
                "dangerous_permissions": dangerous_count,
                "risk_level": risk_level,
            }
        )


# 导出插件
plugin = AndroidPermissionsAnalyzer()


# 便捷函数，用于从外部调用
def analyze_apk_permissions(file_path: str) -> List[Dict[str, Any]]:
    """分析APK文件的权限使用情况"""
    return plugin.analyze(file_path)
