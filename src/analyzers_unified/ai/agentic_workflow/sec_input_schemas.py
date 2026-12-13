"""安全扫描输入 schema（共享）— 从 tools_security_scan.py 拆分（T5，Cycle 5）。"""

from __future__ import annotations


#!/usr/bin/env python3
"""
Security Scanning Tools (iter68 R2-01)\n=====================================\n\n11 tools: detect_malware_behavior, trace_api_calls,\nanalyze_encryption, detect_wechat_protocol,\nanalyze_account_security, analyze_decryption_protocol,\ndiscover_api_endpoints, check_threat_intel,\nscan_third_party_cve, audit_webview_security, detect_data_leakage
"""

import hashlib
import json
import logging
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


from .tools_shared import SharedWorkspace


# Import block for BehaviorPatternEngine
try:
    from src.analyzers_unified.binary.threat_detection.behavior_pattern_engine import (
        BehaviorPatternEngine,
    )

    _HAS_BEHAVIOR_PATTERN_ENGINE = True
except ImportError:
    _HAS_BEHAVIOR_PATTERN_ENGINE = False

# Import block for ApiTracer
try:
    from src.analyzers_unified.binary.dynamic.api_tracer import ApiCategory as ATCategory
    from src.analyzers_unified.binary.dynamic.api_tracer import ApiTracer
    from src.analyzers_unified.binary.dynamic.api_tracer import RiskLevel as ATRiskLevel

    _HAS_API_TRACER = True
except ImportError:
    _HAS_API_TRACER = False

# Import block for LibraryLoader
try:
    from src.analyzers_unified.binary.dynamic.library_loader import DynamicLinker, LibraryManager

    _HAS_LIBRARY_LOADER = True
except ImportError:
    _HAS_LIBRARY_LOADER = False

# Import block for NativeCodeAnalyzer
try:
    from src.analyzers_unified.formats.apk.native_code_analyzer import NativeCodeAnalyzer

    _HAS_NATIVE_CODE_ANALYZER = True
except ImportError:
    _HAS_NATIVE_CODE_ANALYZER = False


class EncryptionAnalysisInput(BaseModel):
    """加密分析输入参数"""

    apk_path: str = Field(description="APK文件路径")
    target_classes: Optional[List[str]] = Field(default=None, description="目标类列表")
    detect_hardcoded_keys: bool = Field(default=True, description="是否检测硬编码密钥")
    analyze_ssl: bool = Field(default=True, description="是否分析SSL/TLS配置")


class WeChatProtocolInput(BaseModel):
    """微信协议检测输入参数"""

    apk_path: str = Field(description="APK文件路径")
    analyze_mmtls: bool = Field(default=True, description="是否分析MMTLS协议")
    detect_protobuf: bool = Field(default=True, description="是否检测Protobuf使用")


class AccountSecurityInput(BaseModel):
    """账户安全分析输入参数"""

    apk_path: str = Field(description="APK文件路径")
    detect_device_fingerprint: bool = Field(default=True, description="是否检测设备指纹")
    detect_behavior_analysis: bool = Field(default=True, description="是否检测行为分析")
    analyze_oauth: bool = Field(default=True, description="是否分析OAuth实现")


class DecryptionProtocolInput(BaseModel):
    """解密协议分析输入参数"""

    apk_path: str = Field(description="APK文件路径")
    detect_aes: bool = Field(default=True, description="是否检测AES加密")
    detect_rsa: bool = Field(default=True, description="是否检测RSA加密")
    detect_rc4: bool = Field(default=True, description="是否检测RC4加密")
    analyze_key_derivation: bool = Field(default=True, description="是否分析密钥派生")


class APIEndpointInput(BaseModel):
    """API端点发现输入参数"""

    apk_path: str = Field(description="APK文件路径")
    detect_retrofit: bool = Field(default=True, description="是否检测Retrofit")
    detect_okhttp: bool = Field(default=True, description="是否检测OkHttp")
    detect_volley: bool = Field(default=True, description="是否检测Volley")
    analyze_auth: bool = Field(default=True, description="是否分析认证机制")


# === G-1 Fix: Android RAT 行为风险评分 ===

_RAT_PERMISSION_GROUPS = {
    "data_theft": {
        "READ_SMS",
        "RECEIVE_SMS",
        "SEND_SMS",
        "READ_CONTACTS",
        "WRITE_CONTACTS",
        "GET_ACCOUNTS",
        "READ_CALL_LOG",
        "WRITE_CALL_LOG",
        "READ_CALENDAR",
        "WRITE_CALENDAR",
    },
    "surveillance": {
        "RECORD_AUDIO",
        "CAMERA",
        "ACCESS_FINE_LOCATION",
        "ACCESS_COARSE_LOCATION",
        "READ_PHONE_STATE",
        "READ_PHONE_NUMBERS",
    },
    "persistence": {
        "RECEIVE_BOOT_COMPLETED",
        "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
        "WAKE_LOCK",
        "FOREGROUND_SERVICE",
        "INSTALL_PACKAGES",
        "REQUEST_INSTALL_PACKAGES",
    },
    "exfiltration": {
        "INTERNET",
        "ACCESS_NETWORK_STATE",
        "ACCESS_WIFI_STATE",
        "READ_EXTERNAL_STORAGE",
        "WRITE_EXTERNAL_STORAGE",
        "MANAGE_EXTERNAL_STORAGE",
    },
}

_RAT_DEX_PATTERNS = [
    (b"Landroid/telephony/SmsManager", "sms_control", 12),
    (b"sendTextMessage", "sms_send", 10),
    (b"createFromPdu", "sms_intercept", 15),
    (b"abortBroadcast", "sms_intercept", 12),
    (b"Landroid/provider/ContactsContract", "contact_theft", 10),
    (b"Landroid/provider/CallLog", "calllog_theft", 10),
    (b"Landroid/content/ContentResolver", "content_access", 8),
    (b"Landroid/media/AudioRecord", "audio_record", 15),
    (b"Landroid/media/MediaRecorder", "media_record", 12),
    (b"Landroid/hardware/Camera", "camera_access", 12),
    (b"Landroid/hardware/camera2", "camera2_access", 12),
    (b"Landroid/location/LocationManager", "gps_track", 12),
    (b"requestLocationUpdates", "gps_track", 10),
    (b"getLastKnownLocation", "gps_track", 8),
    (b"getDeviceId", "device_info", 8),
    (b"getSubscriberId", "device_info", 10),
    (b"getSimSerialNumber", "device_info", 8),
    (b"getLine1Number", "phone_number", 10),
    (b"Landroid/os/Build", "device_fingerprint", 5),
    (b"Ljavax/crypto/Cipher", "crypto", 5),
    (b"Ljavax/crypto/spec/SecretKeySpec", "crypto_key", 8),
    (b"Ljavax/crypto/spec/IvParameterSpec", "crypto_iv", 8),
    (b"DexClassLoader", "dex_loading", 15),
    (b"PathClassLoader", "class_loading", 8),
    (b"Ljava/lang/reflect/Method", "reflection", 8),
    (b"Class.forName", "dynamic_class", 8),
    (b"Ljava/net/URL", "network", 3),
    (b"Ljava/net/Socket", "socket", 8),
    (b"HttpURLConnection", "http_conn", 5),
    (b"RECEIVE_BOOT_COMPLETED", "boot_persist", 10),
    (b"Landroid/app/AlarmManager", "alarm_persist", 8),
    (b"Landroid/os/FileObserver", "file_monitor", 10),
    (b"Landroid/app/admin/DevicePolicyManager", "device_admin", 12),
    (b"Landroid/accessibilityservice", "accessibility", 10),
    (b"BIND_DEVICE_ADMIN", "device_admin", 12),
    (b"BIND_ACCESSIBILITY_SERVICE", "accessibility", 10),
    (b"SYSTEM_ALERT_WINDOW", "overlay", 8),
    (b"Runtime.getRuntime", "cmd_exec", 15),
    (b"ProcessBuilder", "process_spawn", 12),
    (b"Landroid/os/Environment", "external_storage", 3),
    (b"getExternalStorageDirectory", "storage_access", 5),
    (b"READ_SMS", "sms_perm", 5),
    (b"RECEIVE_SMS", "sms_perm", 5),
    (b"SEND_SMS", "sms_perm", 5),
    (b"READ_CONTACTS", "contact_perm", 5),
    (b"READ_CALL_LOG", "calllog_perm", 5),
    (b"RECORD_AUDIO", "audio_perm", 5),
    (b"ACCESS_FINE_LOCATION", "location_perm", 5),
]
