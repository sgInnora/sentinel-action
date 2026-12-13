#!/usr/bin/env python3

"""
统一行为模式检测引擎 - 勒索软件和银行木马行为分析

此模块实现了针对两类高危恶意软件的专业行为检测：
1. 勒索软件(Ransomware): 检测文件加密、反恢复、赎金通知等行为
2. 银行木马(Banking Trojan): 检测凭证窃取、浏览器注入、2FA拦截等行为

作者: Claude
日期: 2025-04-15
版本: 0.3.6-beta
"""

import logging
import re
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple

# 导入威胁类型
from .threat_types import ThreatSeverity, ThreatType


logger = logging.getLogger("binary_analysis.threat_detection.behavior_pattern_engine")


# ==================== 枚举定义 ====================


class RansomwareBehaviorType(Enum):
    """勒索软件行为类型"""

    FILE_ENCRYPTION = auto()  # 文件加密
    RECOVERY_DISRUPTION = auto()  # 反恢复
    RANSOM_NOTE = auto()  # 赎金通知
    NETWORK_COMMUNICATION = auto()  # 网络通信
    PROPAGATION = auto()  # 传播机制
    PRIVILEGE_ESCALATION = auto()  # 权限提升
    KEY_MANAGEMENT = auto()  # 密钥管理


class BankerBehaviorType(Enum):
    """银行木马行为类型"""

    CREDENTIAL_THEFT = auto()  # 凭证窃取
    BROWSER_INJECTION = auto()  # 浏览器注入
    BANK_TARGETING = auto()  # 目标银行识别
    MFA_INTERCEPTION = auto()  # 2FA拦截
    REMOTE_CONTROL = auto()  # 远程控制
    DATA_EXFILTRATION = auto()  # 数据外泄
    PERSISTENCE = auto()  # 持久化


# ==================== 数据类定义 ====================


@dataclass
class BehaviorIndicator:
    """行为指标"""

    name: str  # 指标名称
    api_calls: List[str]  # API调用序列
    files: List[str] = field(default_factory=list)  # 涉及文件
    registry_keys: List[str] = field(default_factory=list)  # 注册表项
    parameters: Dict[str, Any] = field(default_factory=dict)  # 参数特征
    severity: ThreatSeverity = ThreatSeverity.MEDIUM  # 严重性
    confidence: float = 0.8  # 置信度


@dataclass
class BehaviorDetectionResult:
    """行为检测结果"""

    binary_info: Dict[str, Any]  # 二进制文件信息
    detected_behaviors: List[Dict[str, Any]] = field(default_factory=list)  # 检测到的行为
    risk_score: float = 0.0  # 风险评分(0-100)
    threat_family: Optional[str] = None  # 威胁家族分类
    indicators_of_compromise: Dict[str, Any] = field(default_factory=dict)  # 入侵指标
    detection_confidence: float = 0.0  # 检测置信度
    timestamp: float = field(default_factory=time.time)  # 检测时间


@dataclass
class ThreatFamilySignature:
    """威胁家族特征"""

    family_name: str  # 家族名称
    required_behaviors: List[str]  # 必需行为
    optional_behaviors: List[str] = field(default_factory=list)  # 可选行为
    confidence_threshold: float = 0.7  # 置信度阈值
    mitre_techniques: List[str] = field(default_factory=list)  # MITRE技术


# ==================== 勒索软件模式 ====================

RANSOMWARE_PATTERNS = {
    # 文件加密行为 (15种)
    "file_encryption_api_sequence": BehaviorIndicator(
        name="文件加密API序列",
        api_calls=["CreateFileW", "ReadFile", "CryptEncrypt", "WriteFile"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.95,
    ),
    "bulk_file_traversal": BehaviorIndicator(
        name="大量文件遍历",
        api_calls=["FindFirstFileW", "FindNextFileW", "GetFileAttributesW"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.92,
    ),
    "extension_modification": BehaviorIndicator(
        name="文件扩展名修改",
        api_calls=["CreateFileW", "RenameFileW"],
        parameters={"extension": [".locked", ".encrypted", ".cipher", ".crypted"]},
        severity=ThreatSeverity.CRITICAL,
        confidence=0.93,
    ),
    "crypto_api_abuse": BehaviorIndicator(
        name="加密API滥用",
        api_calls=["CryptGenKey", "CryptEncrypt", "BCryptEncrypt"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.94,
    ),
    "key_generation_export": BehaviorIndicator(
        name="密钥生成与导出",
        api_calls=["CryptGenKey", "CryptExportKey", "CryptEncrypt"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.95,
    ),
    "rsa_key_generation": BehaviorIndicator(
        name="RSA密钥生成",
        api_calls=["CryptGenKey", "CryptExportKey"],
        parameters={"algorithm": ["RSA", "PROV_RSA"]},
        severity=ThreatSeverity.CRITICAL,
        confidence=0.96,
    ),
    "aes_encryption": BehaviorIndicator(
        name="AES加密实现",
        api_calls=["CryptGenKey", "CryptEncrypt", "BCryptEncrypt"],
        parameters={"algorithm": ["AES", "CALG_AES"]},
        severity=ThreatSeverity.CRITICAL,
        confidence=0.95,
    ),
    "recursive_directory_encryption": BehaviorIndicator(
        name="递归目录加密",
        api_calls=["FindFirstFileW", "FindNextFileW", "CreateFileW", "CryptEncrypt"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.93,
    ),
    "network_file_encryption": BehaviorIndicator(
        name="网络文件加密",
        api_calls=["WNetEnumResourceW", "CreateFileW", "CryptEncrypt"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.91,
    ),
    "system_file_targeting": BehaviorIndicator(
        name="系统文件针对性加密",
        api_calls=["FindFirstFileW", "CreateFileW", "CryptEncrypt"],
        files=["System32", "Program Files", "AppData"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.90,
    ),
    "bulk_rename_operation": BehaviorIndicator(
        name="批量文件重命名",
        api_calls=["FindFirstFileW", "RenameFileW"],
        severity=ThreatSeverity.HIGH,
        confidence=0.88,
    ),
    "target_extension_filtering": BehaviorIndicator(
        name="目标扩展名过滤",
        api_calls=["FindFirstFileW", "GetFileAttributesW"],
        parameters={"extensions": [".doc", ".xls", ".pdf", ".jpg", ".zip"]},
        severity=ThreatSeverity.HIGH,
        confidence=0.87,
    ),
    "unicode_filename_handling": BehaviorIndicator(
        name="Unicode文件名处理",
        api_calls=["CreateFileW", "WriteFileW"],
        severity=ThreatSeverity.MEDIUM,
        confidence=0.75,
    ),
    "file_attribute_modification": BehaviorIndicator(
        name="文件属性修改",
        api_calls=["SetFileAttributesW", "CreateFileW"],
        parameters={"attributes": ["FILE_ATTRIBUTE_HIDDEN", "FILE_ATTRIBUTE_SYSTEM"]},
        severity=ThreatSeverity.MEDIUM,
        confidence=0.80,
    ),
    "sparse_file_creation": BehaviorIndicator(
        name="稀疏文件创建",
        api_calls=["CreateFileW", "DeviceIoControl"],
        parameters={"ioctl": ["FSCTL_SET_SPARSE"]},
        severity=ThreatSeverity.MEDIUM,
        confidence=0.78,
    ),
    # 反恢复行为 (8种)
    "shadow_copy_deletion": BehaviorIndicator(
        name="卷影副本删除",
        api_calls=["CreateProcessW", "WaitForSingleObject"],
        parameters={"command": ["vssadmin delete shadows", "diskshadow"]},
        severity=ThreatSeverity.CRITICAL,
        confidence=0.97,
    ),
    "backup_service_disruption": BehaviorIndicator(
        name="备份服务中断",
        api_calls=["OpenServiceW", "ControlService"],
        parameters={"service": ["VSS", "BEDBG", "BackupExec"]},
        severity=ThreatSeverity.CRITICAL,
        confidence=0.96,
    ),
    "system_restore_disable": BehaviorIndicator(
        name="系统还原禁用",
        api_calls=["RegSetValueExW", "CreateProcessW"],
        registry_keys=["HKLM\\Software\\Policies\\Microsoft\\Windows NT\\SystemRestore"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.95,
    ),
    "wbadmin_command_execution": BehaviorIndicator(
        name="Wbadmin命令执行",
        api_calls=["CreateProcessW"],
        parameters={"command": ["wbadmin delete catalog", "wbadmin delete systemstatebackup"]},
        severity=ThreatSeverity.CRITICAL,
        confidence=0.96,
    ),
    "event_log_clearing": BehaviorIndicator(
        name="事件日志清除",
        api_calls=["CreateProcessW"],
        parameters={"command": ["wevtutil cl", "Get-EventLog"]},
        severity=ThreatSeverity.HIGH,
        confidence=0.92,
    ),
    "boot_config_modification": BehaviorIndicator(
        name="启动配置修改",
        api_calls=["CreateProcessW"],
        parameters={"command": ["bcdedit", "bootcfg"]},
        severity=ThreatSeverity.HIGH,
        confidence=0.91,
    ),
    "recovery_partition_access": BehaviorIndicator(
        name="恢复分区访问",
        api_calls=["CreateFileW"],
        files=["\\\\?\\Volume", "\\\\?\\globalroot"],
        severity=ThreatSeverity.HIGH,
        confidence=0.89,
    ),
    "database_service_termination": BehaviorIndicator(
        name="数据库服务终止",
        api_calls=["CreateProcessW", "TerminateProcess"],
        parameters={"service": ["MSSQLSERVER", "MySQL", "PostgreSQL"]},
        severity=ThreatSeverity.HIGH,
        confidence=0.88,
    ),
    # 赎金通知 (6种)
    "ransom_note_creation": BehaviorIndicator(
        name="赎金通知文件创建",
        api_calls=["CreateFileW", "WriteFile"],
        files=["README.txt", "DECRYPT.txt", "HOW_TO_DECRYPT.html"],
        severity=ThreatSeverity.HIGH,
        confidence=0.93,
    ),
    "desktop_wallpaper_modification": BehaviorIndicator(
        name="桌面壁纸修改",
        api_calls=["RegSetValueExW", "SystemParametersInfoW"],
        registry_keys=["HKEY_CURRENT_USER\\Control Panel\\Desktop\\Wallpaper"],
        severity=ThreatSeverity.MEDIUM,
        confidence=0.88,
    ),
    "html_ransom_page": BehaviorIndicator(
        name="HTML赎金页面创建",
        api_calls=["CreateFileW", "WriteFile"],
        files=["index.html", "INSTRUCTION.html", "DECRYPT_INSTRUCTION.html"],
        severity=ThreatSeverity.HIGH,
        confidence=0.91,
    ),
    "startup_folder_modification": BehaviorIndicator(
        name="启动文件夹修改",
        api_calls=["CreateFileW"],
        files=["Startup", "Start Menu\\Programs"],
        severity=ThreatSeverity.MEDIUM,
        confidence=0.85,
    ),
    "message_box_display": BehaviorIndicator(
        name="消息框显示",
        api_calls=["MessageBoxW", "CreateWindowW"],
        severity=ThreatSeverity.MEDIUM,
        confidence=0.82,
    ),
    "email_ransom_instruction": BehaviorIndicator(
        name="电子邮件赎金指令",
        api_calls=["CreateFileW", "WriteFile"],
        files=["contact.txt", "CONTACT.txt", "email.txt"],
        severity=ThreatSeverity.MEDIUM,
        confidence=0.80,
    ),
    # 网络通信 (8种)
    "c2_communication": BehaviorIndicator(
        name="C2服务器通信",
        api_calls=["socket", "connect", "send"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.94,
    ),
    "key_exfiltration": BehaviorIndicator(
        name="加密密钥窃取",
        api_calls=["CryptExportKey", "socket", "send"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.96,
    ),
    "https_encrypted_communication": BehaviorIndicator(
        name="HTTPS加密通信",
        api_calls=["InternetOpenW", "HttpOpenRequestW", "HttpSendRequestW"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.90,
    ),
    "dns_resolution": BehaviorIndicator(
        name="DNS域名解析",
        api_calls=["getaddrinfo", "gethostbyname"],
        severity=ThreatSeverity.MEDIUM,
        confidence=0.75,
    ),
    "tor_connectivity": BehaviorIndicator(
        name="Tor网络连接",
        api_calls=["socket", "connect"],
        parameters={"port": [9050, 9051, 6667]},
        severity=ThreatSeverity.HIGH,
        confidence=0.92,
    ),
    "proxy_configuration": BehaviorIndicator(
        name="代理配置",
        api_calls=["RegSetValueExW"],
        registry_keys=[
            "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
        ],
        severity=ThreatSeverity.MEDIUM,
        confidence=0.83,
    ),
    "fast_flux_communication": BehaviorIndicator(
        name="快速通量通信",
        api_calls=["getaddrinfo", "socket"],
        severity=ThreatSeverity.HIGH,
        confidence=0.78,
    ),
    "bitcoin_address_configuration": BehaviorIndicator(
        name="比特币地址配置",
        api_calls=["CreateFileW", "WriteFile"],
        files=["README.txt", "INSTRUCTION.html"],
        parameters={"pattern": ["1[a-zA-Z0-9]{25,34}", "3[a-zA-Z0-9]{25,34}"]},
        severity=ThreatSeverity.HIGH,
        confidence=0.85,
    ),
    # 权限提升 (5种)
    "uac_bypass": BehaviorIndicator(
        name="UAC绕过",
        api_calls=["ShellExecuteW", "CreateProcessW"],
        parameters={"method": ["DLL Hijacking", "COM Elevation"]},
        severity=ThreatSeverity.HIGH,
        confidence=0.91,
    ),
    "service_creation": BehaviorIndicator(
        name="服务创建",
        api_calls=["OpenSCManagerW", "CreateServiceW"],
        severity=ThreatSeverity.HIGH,
        confidence=0.92,
    ),
    "driver_installation": BehaviorIndicator(
        name="驱动程序安装",
        api_calls=["CreateFileW", "WriteFile"],
        files=[".sys", "driver"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.93,
    ),
    "scheduled_task_creation": BehaviorIndicator(
        name="计划任务创建",
        api_calls=["CoCreateInstance", "CreateFolder"],
        parameters={"object": ["TaskScheduler.TaskScheduler"]},
        severity=ThreatSeverity.HIGH,
        confidence=0.88,
    ),
    "admin_command_execution": BehaviorIndicator(
        name="管理员命令执行",
        api_calls=["CreateProcessW"],
        parameters={"command": ["powershell", "cmd", "wmic"]},
        severity=ThreatSeverity.HIGH,
        confidence=0.86,
    ),
    # 传播机制 (5种)
    "smb_propagation": BehaviorIndicator(
        name="SMB网络传播",
        api_calls=["WNetAddConnectionW", "CreateFileW"],
        severity=ThreatSeverity.HIGH,
        confidence=0.89,
    ),
    "removable_media_spread": BehaviorIndicator(
        name="可移动媒体传播",
        api_calls=["FindFirstVolumeW", "CreateFileW"],
        severity=ThreatSeverity.MEDIUM,
        confidence=0.82,
    ),
    "email_worm_propagation": BehaviorIndicator(
        name="电子邮件蠕虫传播",
        api_calls=["CreateFileW", "MAPI"],
        severity=ThreatSeverity.HIGH,
        confidence=0.85,
    ),
    "unc_path_enumeration": BehaviorIndicator(
        name="UNC路径枚举",
        api_calls=["WNetEnumResourceW"],
        severity=ThreatSeverity.MEDIUM,
        confidence=0.79,
    ),
    "lateral_movement": BehaviorIndicator(
        name="横向移动",
        api_calls=["WNetAddConnectionW", "CreateProcessW"],
        severity=ThreatSeverity.HIGH,
        confidence=0.87,
    ),
}

# ==================== 银行木马模式 ====================

BANKER_PATTERNS = {
    # 凭证窃取 (10种)
    "keyboard_hooking": BehaviorIndicator(
        name="键盘Hook",
        api_calls=["SetWindowsHookExW", "CallNextHookEx"],
        parameters={"hook_type": ["WH_KEYBOARD_LL", "WH_KEYBOARD"]},
        severity=ThreatSeverity.CRITICAL,
        confidence=0.96,
    ),
    "form_grabbing": BehaviorIndicator(
        name="表单数据抓取",
        api_calls=["FindWindowW", "ReadProcessMemory", "GetWindowTextW"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.94,
    ),
    "credential_store_access": BehaviorIndicator(
        name="凭证存储访问",
        api_calls=["CredReadW", "CryptUnprotectData"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.95,
    ),
    "password_field_monitoring": BehaviorIndicator(
        name="密码字段监控",
        api_calls=["FindWindowW", "GetWindowClassNameW"],
        parameters={"window_class": ["Edit", "PasswordEdit"]},
        severity=ThreatSeverity.CRITICAL,
        confidence=0.93,
    ),
    "clipboard_monitoring": BehaviorIndicator(
        name="剪贴板监控",
        api_calls=["GetClipboardData", "SetWindowsHookExW"],
        severity=ThreatSeverity.HIGH,
        confidence=0.90,
    ),
    "screen_capture": BehaviorIndicator(
        name="屏幕截图",
        api_calls=["CreateCompatibleDC", "BitBlt", "CreateDIBSection"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.92,
    ),
    "authentication_token_theft": BehaviorIndicator(
        name="认证令牌窃取",
        api_calls=["CredReadW", "ReadProcessMemory"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.93,
    ),
    "input_method_hook": BehaviorIndicator(
        name="输入法Hook",
        api_calls=["SetWindowsHookExW"],
        parameters={"hook_type": ["WH_GETMESSAGE", "WH_CALLWNDPROC"]},
        severity=ThreatSeverity.CRITICAL,
        confidence=0.91,
    ),
    "clipboard_encryption_bypass": BehaviorIndicator(
        name="剪贴板加密绕过",
        api_calls=["GetClipboardData", "WriteFile"],
        severity=ThreatSeverity.HIGH,
        confidence=0.86,
    ),
    "browser_password_extraction": BehaviorIndicator(
        name="浏览器密码提取",
        api_calls=["FindFileW", "ReadFile", "CryptUnprotectData"],
        files=["Login Data", "passwords.txt", "key3.db"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.91,
    ),
    # 浏览器注入 (8种)
    "browser_process_injection": BehaviorIndicator(
        name="浏览器进程注入",
        api_calls=["CreateProcessW", "WriteProcessMemory", "CreateRemoteThread"],
        parameters={"target": ["chrome.exe", "firefox.exe", "iexplore.exe"]},
        severity=ThreatSeverity.CRITICAL,
        confidence=0.95,
    ),
    "man_in_the_browser": BehaviorIndicator(
        name="中间人浏览器攻击",
        api_calls=["SetWindowsHookExW", "HttpSendRequestW"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.94,
    ),
    "dom_manipulation": BehaviorIndicator(
        name="DOM操纵",
        api_calls=["FindWindowW", "WriteProcessMemory"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.92,
    ),
    "javascript_injection": BehaviorIndicator(
        name="JavaScript注入",
        api_calls=["WriteProcessMemory", "CreateRemoteThread"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.90,
    ),
    "ssl_certificate_interception": BehaviorIndicator(
        name="SSL证书拦截",
        api_calls=["CreateFileW", "WriteFile"],
        files=["cert.pem", "cacert.pem"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.93,
    ),
    "http_proxy_injection": BehaviorIndicator(
        name="HTTP代理注入",
        api_calls=["RegSetValueExW"],
        registry_keys=[
            "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
        ],
        severity=ThreatSeverity.HIGH,
        confidence=0.89,
    ),
    "browser_extension_installation": BehaviorIndicator(
        name="浏览器扩展安装",
        api_calls=["CreateFileW", "WriteFile"],
        files=["extensions", "plugins", "manifest.json"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.91,
    ),
    "credential_inpage_detection": BehaviorIndicator(
        name="页面内凭证检测",
        api_calls=["FindWindowW", "GetWindowTextW"],
        severity=ThreatSeverity.HIGH,
        confidence=0.85,
    ),
    # 目标银行识别 (6种)
    "bank_url_matching": BehaviorIndicator(
        name="银行URL匹配",
        api_calls=["HttpOpenRequestW", "InternetOpenW"],
        parameters={"url_pattern": ["paypal", "chase", "wells fargo", "bofa"]},
        severity=ThreatSeverity.CRITICAL,
        confidence=0.95,
    ),
    "banking_website_detection": BehaviorIndicator(
        name="银行网站检测",
        api_calls=["FindWindowW", "GetWindowTextW"],
        parameters={"title": ["Bank", "Internet Banking", "Online Banking"]},
        severity=ThreatSeverity.CRITICAL,
        confidence=0.93,
    ),
    "ssl_certificate_validation_bypass": BehaviorIndicator(
        name="SSL证书验证绕过",
        api_calls=["CertVerifyCertificateChainPolicy"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.92,
    ),
    "http_header_inspection": BehaviorIndicator(
        name="HTTP头部检查",
        api_calls=["HttpQueryInfoW"],
        severity=ThreatSeverity.MEDIUM,
        confidence=0.77,
    ),
    "javascript_context_detection": BehaviorIndicator(
        name="JavaScript上下文检测",
        api_calls=["FindWindowW", "WriteProcessMemory"],
        severity=ThreatSeverity.MEDIUM,
        confidence=0.76,
    ),
    "banking_keyword_search": BehaviorIndicator(
        name="银行关键字搜索",
        api_calls=["GetWindowTextW", "ReadProcessMemory"],
        parameters={"keywords": ["username", "password", "PIN", "account"]},
        severity=ThreatSeverity.HIGH,
        confidence=0.84,
    ),
    # 2FA拦截 (5种)
    "sms_interception": BehaviorIndicator(
        name="短信拦截",
        api_calls=["RegisterServiceProcessW", "ReadFile"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.94,
    ),
    "otp_token_theft": BehaviorIndicator(
        name="OTP令牌窃取",
        api_calls=["FindWindowW", "GetWindowTextW"],
        parameters={"app": ["Google Authenticator", "Microsoft Authenticator"]},
        severity=ThreatSeverity.CRITICAL,
        confidence=0.92,
    ),
    "email_interception": BehaviorIndicator(
        name="电子邮件拦截",
        api_calls=["InternetOpenW", "HttpOpenRequestW"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.90,
    ),
    "authenticator_application_targeting": BehaviorIndicator(
        name="认证器应用目标",
        api_calls=["FindWindowW", "WriteProcessMemory"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.91,
    ),
    "session_token_capture": BehaviorIndicator(
        name="会话令牌捕获",
        api_calls=["SetWindowsHookExW", "HttpSendRequestW"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.89,
    ),
    # 远程控制 (5种)
    "vnc_injection": BehaviorIndicator(
        name="VNC注入",
        api_calls=["WriteProcessMemory", "CreateRemoteThread"],
        parameters={"protocol": ["VNC", "RFB"]},
        severity=ThreatSeverity.CRITICAL,
        confidence=0.93,
    ),
    "rdp_hijacking": BehaviorIndicator(
        name="RDP劫持",
        api_calls=["CreateFileW"],
        files=["mstsc.exe"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.92,
    ),
    "remote_screen_capture": BehaviorIndicator(
        name="远程屏幕捕获",
        api_calls=["BitBlt", "socket", "send"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.91,
    ),
    "keystroke_transmission": BehaviorIndicator(
        name="击键传输",
        api_calls=["SetWindowsHookExW", "socket", "send"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.90,
    ),
    "mouse_control_hijacking": BehaviorIndicator(
        name="鼠标控制劫持",
        api_calls=["SetWindowsHookExW", "mouse_event"],
        severity=ThreatSeverity.HIGH,
        confidence=0.87,
    ),
    # 数据外泄 (5种)
    "encrypted_transmission": BehaviorIndicator(
        name="加密传输",
        api_calls=["CryptEncrypt", "socket", "send"],
        severity=ThreatSeverity.HIGH,
        confidence=0.88,
    ),
    "base64_encoding": BehaviorIndicator(
        name="Base64编码",
        api_calls=["CreateFileW", "WriteFile"],
        severity=ThreatSeverity.MEDIUM,
        confidence=0.72,
    ),
    "zlib_compression": BehaviorIndicator(
        name="Zlib压缩",
        api_calls=["socket", "send"],
        severity=ThreatSeverity.MEDIUM,
        confidence=0.70,
    ),
    "ssl_exfiltration": BehaviorIndicator(
        name="SSL数据外泄",
        api_calls=["HttpOpenRequestW", "HttpSendRequestW"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.91,
    ),
    "covert_channel_communication": BehaviorIndicator(
        name="隐蔽通道通信",
        api_calls=["socket", "send"],
        severity=ThreatSeverity.HIGH,
        confidence=0.82,
    ),
    # 持久化 (5种)
    "registry_persistence": BehaviorIndicator(
        name="注册表持久化",
        api_calls=["RegSetValueExW"],
        registry_keys=["HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"],
        severity=ThreatSeverity.HIGH,
        confidence=0.91,
    ),
    "startup_folder_persistence": BehaviorIndicator(
        name="启动文件夹持久化",
        api_calls=["CreateFileW"],
        files=["Startup", "Start Menu\\Programs"],
        severity=ThreatSeverity.HIGH,
        confidence=0.88,
    ),
    "scheduled_task_persistence": BehaviorIndicator(
        name="计划任务持久化",
        api_calls=["CoCreateInstance"],
        parameters={"object": ["TaskScheduler.TaskScheduler"]},
        severity=ThreatSeverity.HIGH,
        confidence=0.87,
    ),
    "service_installation": BehaviorIndicator(
        name="服务安装",
        api_calls=["OpenSCManagerW", "CreateServiceW"],
        severity=ThreatSeverity.HIGH,
        confidence=0.89,
    ),
    "driver_based_persistence": BehaviorIndicator(
        name="驱动程序持久化",
        api_calls=["CreateFileW", "WriteFile"],
        files=[".sys", "driver"],
        severity=ThreatSeverity.CRITICAL,
        confidence=0.92,
    ),
}

# ==================== 主类定义 ====================


class BehaviorPatternEngine:
    """统一行为模式检测引擎 - 检测勒索软件和银行木马行为模式"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化行为模式检测引擎

        Args:
            config: 配置字典，可选
        """
        self.config = config or {}
        self._ransomware_patterns = self._load_ransomware_patterns()
        self._banker_patterns = self._load_banker_patterns()
        self._threat_family_signatures = self._load_threat_family_signatures()

        logger.info("行为模式检测引擎已初始化")

    def _load_ransomware_patterns(self) -> Dict[str, BehaviorIndicator]:
        """加载勒索软件行为模式

        Returns:
            勒索软件行为模式字典
        """
        return RANSOMWARE_PATTERNS.copy()

    def _load_banker_patterns(self) -> Dict[str, BehaviorIndicator]:
        """加载银行木马行为模式

        Returns:
            银行木马行为模式字典
        """
        return BANKER_PATTERNS.copy()

    def _load_threat_family_signatures(self) -> Dict[str, ThreatFamilySignature]:
        """加载威胁家族特征签名

        Returns:
            威胁家族特征签名字典
        """
        return {
            "WannaCry": ThreatFamilySignature(
                family_name="WannaCry",
                required_behaviors=[
                    "file_encryption_api_sequence",
                    "shadow_copy_deletion",
                    "ransom_note_creation",
                    "smb_propagation",
                ],
                optional_behaviors=["c2_communication", "key_exfiltration"],
                confidence_threshold=0.85,
                mitre_techniques=["T1486", "T1083", "T1204"],
            ),
            "Emotet": ThreatFamilySignature(
                family_name="Emotet",
                required_behaviors=[
                    "keyboard_hooking",
                    "form_grabbing",
                    "browser_process_injection",
                    "c2_communication",
                ],
                optional_behaviors=["credential_store_access", "sms_interception"],
                confidence_threshold=0.80,
                mitre_techniques=["T1056", "T1111", "T1055"],
            ),
            "Zeus": ThreatFamilySignature(
                family_name="Zeus",
                required_behaviors=[
                    "keyboard_hooking",
                    "form_grabbing",
                    "bank_url_matching",
                    "ssl_certificate_interception",
                ],
                optional_behaviors=["remote_screen_capture", "credential_store_access"],
                confidence_threshold=0.82,
                mitre_techniques=["T1056", "T1557", "T1111"],
            ),
        }

    def detect_ransomware_behavior(self, binary_info: Dict[str, Any]) -> Dict[str, Any]:
        """检测勒索软件行为特征

        Args:
            binary_info: 二进制文件信息字典，应包含API调用、文件操作等

        Returns:
            检测结果字典，包含检测到的行为和详细信息
        """
        if not binary_info:
            return {"detected": False, "behaviors": []}

        detected_behaviors = []
        api_calls = binary_info.get("api_calls", [])
        file_operations = binary_info.get("file_operations", [])
        registry_operations = binary_info.get("registry_operations", [])

        # 检查每个勒索软件模式
        for pattern_name, pattern in self._ransomware_patterns.items():
            if self._match_pattern(pattern, api_calls, file_operations, registry_operations):
                detected_behaviors.append(
                    {
                        "pattern": pattern_name,
                        "name": pattern.name,
                        "severity": pattern.severity.name,
                        "confidence": pattern.confidence,
                        "description": f"检测到勒索软件行为: {pattern.name}",
                    }
                )

        return {
            "detected": len(detected_behaviors) > 0,
            "behaviors": detected_behaviors,
            "behavior_count": len(detected_behaviors),
            "primary_threat_type": ThreatType.RANSOMWARE.name,
        }

    def detect_banker_behavior(self, binary_info: Dict[str, Any]) -> Dict[str, Any]:
        """检测银行木马行为特征

        Args:
            binary_info: 二进制文件信息字典

        Returns:
            检测结果字典，包含检测到的行为和详细信息
        """
        if not binary_info:
            return {"detected": False, "behaviors": []}

        detected_behaviors = []
        api_calls = binary_info.get("api_calls", [])
        window_operations = binary_info.get("window_operations", [])
        network_operations = binary_info.get("network_operations", [])

        # 检查每个银行木马模式
        for pattern_name, pattern in self._banker_patterns.items():
            if self._match_pattern(pattern, api_calls, window_operations, network_operations):
                detected_behaviors.append(
                    {
                        "pattern": pattern_name,
                        "name": pattern.name,
                        "severity": pattern.severity.name,
                        "confidence": pattern.confidence,
                        "description": f"检测到银行木马行为: {pattern.name}",
                    }
                )

        return {
            "detected": len(detected_behaviors) > 0,
            "behaviors": detected_behaviors,
            "behavior_count": len(detected_behaviors),
            "primary_threat_type": ThreatType.CREDENTIAL_THEFT.name,
        }

    def detect_all_behaviors(self, binary_info: Dict[str, Any]) -> BehaviorDetectionResult:
        """综合检测所有行为模式（勒索软件和银行木马）

        Args:
            binary_info: 二进制文件信息字典

        Returns:
            综合检测结果
        """
        ransomware_result = self.detect_ransomware_behavior(binary_info)
        banker_result = self.detect_banker_behavior(binary_info)

        all_behaviors = ransomware_result.get("behaviors", []) + banker_result.get("behaviors", [])

        # 计算综合风险评分
        risk_score = self._calculate_composite_risk_score(all_behaviors)

        # 合并结果
        detected_behaviors = []
        for behavior in all_behaviors:
            detected_behaviors.append(
                {
                    "pattern": behavior["pattern"],
                    "name": behavior["name"],
                    "severity": behavior["severity"],
                    "confidence": behavior["confidence"],
                    "description": behavior["description"],
                }
            )

        return BehaviorDetectionResult(
            binary_info=binary_info,
            detected_behaviors=detected_behaviors,
            risk_score=risk_score,
            detection_confidence=self._calculate_detection_confidence(all_behaviors),
        )

    def classify_threat_family(self, behaviors: Dict[str, Any]) -> Dict[str, Any]:
        """基于行为特征分类恶意软件家族

        Args:
            behaviors: 检测到的行为字典

        Returns:
            家族分类结果字典
        """
        behavior_patterns = [b["pattern"] for b in behaviors.get("behaviors", [])]
        best_match = None
        best_score = 0.0

        for family_name, signature in self._threat_family_signatures.items():
            # 计算必需行为匹配数
            required_matches = sum(
                1 for behavior in signature.required_behaviors if behavior in behavior_patterns
            )
            required_count = len(signature.required_behaviors)

            # 计算可选行为匹配数
            optional_matches = sum(
                1 for behavior in signature.optional_behaviors if behavior in behavior_patterns
            )
            optional_count = (
                len(signature.optional_behaviors) if signature.optional_behaviors else 1
            )

            # 计算得分：必需行为权重更高
            if required_count > 0:
                required_score = required_matches / required_count
                optional_score = optional_matches / optional_count if optional_count > 0 else 0
                total_score = (required_score * 0.7) + (optional_score * 0.3)

                if total_score >= signature.confidence_threshold and total_score > best_score:
                    best_match = family_name
                    best_score = total_score

        return {
            "classified": best_match is not None,
            "family_name": best_match,
            "confidence": best_score,
            "matched_behaviors": behavior_patterns,
        }

    def generate_ioc(self, behaviors: Dict[str, Any]) -> Dict[str, Any]:
        """从行为分析结果生成入侵指标(IoC)

        Args:
            behaviors: 行为检测结果字典

        Returns:
            入侵指标字典
        """
        ioc = {
            "file_indicators": set(),
            "registry_indicators": set(),
            "network_indicators": set(),
            "api_indicators": set(),
            "process_indicators": set(),
        }

        # 从检测到的行为提取IoC
        for behavior in behaviors.get("behaviors", []):
            pattern_name = behavior.get("pattern")
            if pattern_name in self._ransomware_patterns:
                pattern = self._ransomware_patterns[pattern_name]
                ioc["api_indicators"].update(pattern.api_calls)
                ioc["file_indicators"].update(pattern.files)
                ioc["registry_indicators"].update(pattern.registry_keys)
            elif pattern_name in self._banker_patterns:
                pattern = self._banker_patterns[pattern_name]
                ioc["api_indicators"].update(pattern.api_calls)
                ioc["file_indicators"].update(pattern.files)
                ioc["registry_indicators"].update(pattern.registry_keys)

        # 转换为列表并去重
        return {
            "file_indicators": list(ioc["file_indicators"]),
            "registry_indicators": list(ioc["registry_indicators"]),
            "network_indicators": list(ioc["network_indicators"]),
            "api_indicators": list(ioc["api_indicators"]),
            "process_indicators": list(ioc["process_indicators"]),
            "total_iocs": sum(len(v) for v in ioc.values() if isinstance(v, (list, set))),
        }

    def calculate_risk_score(self, behaviors: Dict[str, Any]) -> float:
        """计算综合风险评分 0-100

        Args:
            behaviors: 行为检测结果字典

        Returns:
            风险评分，范围0-100
        """
        return self._calculate_composite_risk_score(behaviors.get("behaviors", []))

    # ==================== 私有方法 ====================

    def _match_pattern(self, pattern: BehaviorIndicator, *operation_lists: List[str]) -> bool:
        """检查是否匹配行为模式

        Args:
            pattern: 行为模式
            *operation_lists: 操作列表（API调用、文件操作等）

        Returns:
            如果匹配则返回True
        """
        # 合并所有操作列表
        all_operations = []
        for ops in operation_lists:
            if isinstance(ops, list):
                all_operations.extend(ops)

        if not all_operations:
            return False

        # 检查API调用
        api_calls = pattern.api_calls
        matched_apis = sum(1 for api in api_calls if any(api in op for op in all_operations))

        # 如果大多数API调用被找到，则视为匹配
        if api_calls:
            match_ratio = matched_apis / len(api_calls)
            return match_ratio >= 0.6  # 至少60%的API匹配

        return False

    def _calculate_composite_risk_score(self, behaviors: List[Dict[str, Any]]) -> float:
        """计算综合风险评分

        Args:
            behaviors: 检测到的行为列表

        Returns:
            风险评分，范围0-100
        """
        if not behaviors:
            return 0.0

        # 威胁严重性权重
        severity_weights = {
            "CRITICAL": 25,
            "HIGH": 15,
            "MEDIUM": 8,
            "LOW": 3,
            "INFO": 1,
        }

        total_score = 0.0
        max_possible_score = 0.0

        for behavior in behaviors:
            severity = behavior.get("severity", "MEDIUM")
            confidence = behavior.get("confidence", 0.5)
            weight = severity_weights.get(severity, 5)

            # 根据置信度调整得分
            behavior_score = weight * confidence
            total_score += behavior_score
            max_possible_score += weight

        # 归一化到0-100
        if max_possible_score > 0:
            risk_score = min(100.0, (total_score / max_possible_score) * 100)
        else:
            risk_score = 0.0

        return risk_score

    def _calculate_detection_confidence(self, behaviors: List[Dict[str, Any]]) -> float:
        """计算检测置信度

        Args:
            behaviors: 检测到的行为列表

        Returns:
            置信度，范围0-1
        """
        if not behaviors:
            return 0.0

        # 计算平均置信度并应用行为数量权重
        avg_confidence = sum(b.get("confidence", 0.5) for b in behaviors) / len(behaviors)
        behavior_count = len(behaviors)

        # 更多行为检测提高置信度（但不超过1.0）
        confidence_boost = min(0.3, behavior_count * 0.05)
        final_confidence = min(1.0, avg_confidence + confidence_boost)

        return final_confidence
