"""
MITRE ATT&CK框架集成分析器
Innora-Sentinel OSINT情报集成 - P0-T1.3

功能特性:
- MITRE ATT&CK Mobile矩阵集成
- Android/iOS平台技术映射
- 行为到TTP的智能映射
- 战术/技术/子技术查询
- 缓解措施建议
- STIX 2.1数据格式支持

参考来源:
- https://attack.mitre.org/matrices/mobile/
- https://github.com/mitre-attack/mitreattack-python
- https://github.com/swimlane/pyattck
"""

import asyncio
import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

import aiohttp


logger = logging.getLogger(__name__)


class Platform(Enum):
    """支持的平台"""

    ANDROID = "Android"
    IOS = "iOS"
    ALL = "all"


class TacticType(Enum):
    """MITRE ATT&CK Mobile战术"""

    INITIAL_ACCESS = "initial-access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege-escalation"
    DEFENSE_EVASION = "defense-evasion"
    CREDENTIAL_ACCESS = "credential-access"
    DISCOVERY = "discovery"
    LATERAL_MOVEMENT = "lateral-movement"
    COLLECTION = "collection"
    COMMAND_AND_CONTROL = "command-and-control"
    EXFILTRATION = "exfiltration"
    IMPACT = "impact"


@dataclass
class MitreTechnique:
    """MITRE ATT&CK技术数据模型"""

    technique_id: str  # e.g., T1437, T1437.001
    name: str
    description: str = ""
    tactics: List[str] = field(default_factory=list)
    platforms: List[str] = field(default_factory=list)
    mitigations: List[Dict[str, str]] = field(default_factory=list)
    detection: str = ""
    url: str = ""
    sub_techniques: List[str] = field(default_factory=list)
    is_subtechnique: bool = False
    parent_technique: Optional[str] = None
    data_sources: List[str] = field(default_factory=list)

    @property
    def severity_score(self) -> int:
        """基于战术计算严重程度评分"""
        high_severity_tactics = {
            "credential-access",
            "exfiltration",
            "impact",
            "privilege-escalation",
            "defense-evasion",
        }
        medium_severity_tactics = {
            "persistence",
            "command-and-control",
            "collection",
            "lateral-movement",
        }

        score = 50  # 基础分
        for tactic in self.tactics:
            if tactic in high_severity_tactics:
                score = max(score, 80)
            elif tactic in medium_severity_tactics:
                score = max(score, 60)

        return score

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "technique_id": self.technique_id,
            "name": self.name,
            "description": self.description,
            "tactics": self.tactics,
            "platforms": self.platforms,
            "mitigations": self.mitigations,
            "detection": self.detection,
            "url": self.url,
            "sub_techniques": self.sub_techniques,
            "is_subtechnique": self.is_subtechnique,
            "parent_technique": self.parent_technique,
            "data_sources": self.data_sources,
            "severity_score": self.severity_score,
        }


@dataclass
class TechniqueMapping:
    """行为到技术的映射结果"""

    behavior: str
    technique: MitreTechnique
    confidence: float  # 0.0 - 1.0
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "behavior": self.behavior,
            "technique": self.technique.to_dict(),
            "confidence": self.confidence,
            "evidence": self.evidence,
        }


class MemoryCache:
    """简单内存缓存"""

    def __init__(self, ttl: int = 86400) -> None:  # 默认24小时
        self.cache: Dict[str, Tuple[Any, float]] = {}
        self.ttl = ttl

    def get(self, key: str) -> Optional[Any]:
        if key in self.cache:
            value, timestamp = self.cache[key]
            if time.time() - timestamp < self.ttl:
                return value
            del self.cache[key]
        return None

    def set(self, key: str, value: Any) -> None:
        self.cache[key] = (value, time.time())

    def delete(self, key: str) -> None:
        self.cache.pop(key, None)

    def clear(self) -> None:
        self.cache.clear()


class MitreAttackAnalyzer:
    """
    MITRE ATT&CK框架集成分析器

    使用示例：
        analyzer = MitreAttackAnalyzer()

        # 查询特定技术
        technique = await analyzer.get_technique("T1437")

        # 映射行为到技术
        mappings = await analyzer.map_behaviors([
            "app requests root access",
            "app accesses SMS messages",
            "app uses obfuscated code"
        ])

        # 获取战术下所有技术
        techniques = await analyzer.get_techniques_by_tactic("credential-access")

        # 获取Android平台技术
        android_techniques = await analyzer.get_techniques_by_platform("Android")
    """

    # MITRE ATT&CK数据API
    STIX_MOBILE_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json"
    ATTACK_BASE_URL = "https://attack.mitre.org"

    # Android行为到技术的映射规则
    # 基于MITRE ATT&CK Mobile矩阵和DroidTTP研究
    ANDROID_BEHAVIOR_MAPPINGS = {
        # ===== 初始访问 =====
        "repackaged_app": ("T1476", "Deliver Malicious App via Authorized App Store", 0.9),
        "sideloading": ("T1476", "Deliver Malicious App via Authorized App Store", 0.85),
        "phishing_link": ("T1660", "Phishing", 0.9),
        "drive_by_download": ("T1456", "Drive-by Compromise", 0.85),
        # ===== 执行 =====
        "native_code": ("T1575", "Native Code", 0.8),
        "scheduled_task": ("T1603", "Scheduled Task/Job", 0.85),
        "broadcast_receiver": ("T1624", "Event Triggered Execution", 0.8),
        # ===== 持久化 =====
        "boot_receiver": ("T1624.001", "Broadcast Receivers", 0.9),
        "device_admin": ("T1401", "Device Administrator Permissions", 0.95),
        "foreground_service": ("T1625", "Hijack Execution Flow", 0.7),
        # ===== 权限提升 =====
        "root_access": ("T1404", "Exploitation for Privilege Escalation", 0.95),
        "root_exploit": ("T1404", "Exploitation for Privilege Escalation", 0.95),
        "su_binary": ("T1404", "Exploitation for Privilege Escalation", 0.9),
        "accessibility_abuse": ("T1453", "Abuse Accessibility Features", 0.9),
        # ===== 防御规避 =====
        "code_obfuscation": ("T1406", "Obfuscated Files or Information", 0.85),
        "packing": ("T1406", "Obfuscated Files or Information", 0.9),
        "string_encryption": ("T1406.002", "Software Packing", 0.85),
        "anti_debug": ("T1622", "Debugger Evasion", 0.9),
        "anti_emulator": ("T1633", "Virtualization/Sandbox Evasion", 0.9),
        "root_detection": ("T1633", "Virtualization/Sandbox Evasion", 0.85),
        "dynamic_loading": ("T1407", "Download New Code at Runtime", 0.85),
        "reflection": ("T1407", "Download New Code at Runtime", 0.75),
        "hide_app_icon": ("T1628", "Hide Artifacts", 0.9),
        "masquerading": ("T1655", "Masquerading", 0.85),
        # ===== 凭据访问 =====
        "keylogger": ("T1417", "Input Capture", 0.95),
        "input_capture": ("T1417", "Input Capture", 0.9),
        "clipboard_access": ("T1414", "Clipboard Data", 0.85),
        "credential_theft": ("T1634", "Credentials from Password Store", 0.9),
        "webview_credential": ("T1411", "Input Prompt", 0.8),
        # ===== 发现 =====
        "location_tracking": ("T1430", "Location Tracking", 0.9),
        "device_info": ("T1426", "System Information Discovery", 0.8),
        "app_discovery": ("T1418", "Application Discovery", 0.85),
        "file_discovery": ("T1420", "File and Directory Discovery", 0.8),
        "network_discovery": ("T1422", "System Network Configuration Discovery", 0.85),
        "process_discovery": ("T1424", "Process Discovery", 0.8),
        "contact_access": ("T1432", "Access Contact List", 0.9),
        # ===== 数据收集 =====
        "sms_access": ("T1636.004", "SMS Messages", 0.95),
        "call_log_access": ("T1636.002", "Call Log", 0.9),
        "camera_access": ("T1512", "Video Capture", 0.85),
        "microphone_access": ("T1429", "Audio Capture", 0.9),
        "screen_capture": ("T1513", "Screen Capture", 0.9),
        "calendar_access": ("T1636.001", "Calendar Entries", 0.85),
        "email_access": ("T1636.003", "Contact List", 0.85),
        "storage_access": ("T1533", "Data from Local System", 0.75),
        # ===== C2通信 =====
        "http_communication": ("T1437", "Application Layer Protocol", 0.7),
        "https_communication": ("T1437.001", "Web Protocols", 0.75),
        "custom_protocol": ("T1437", "Application Layer Protocol", 0.8),
        "domain_generation": ("T1520", "Domain Generation Algorithms", 0.95),
        "encrypted_channel": ("T1573", "Encrypted Channel", 0.85),
        "proxy_usage": ("T1090", "Proxy", 0.8),
        # ===== 数据渗出 =====
        "data_exfiltration": ("T1646", "Exfiltration Over C2 Channel", 0.9),
        "sms_exfiltration": ("T1639.001", "SMS", 0.9),
        "cloud_upload": ("T1567", "Exfiltration Over Web Service", 0.85),
        # ===== 影响 =====
        "data_encryption": ("T1471", "Data Encrypted for Impact", 0.95),
        "ransomware": ("T1471", "Data Encrypted for Impact", 0.98),
        "device_wipe": ("T1661", "Data Destruction", 0.95),
        "denial_of_service": ("T1464", "Network Denial of Service", 0.85),
        "premium_sms": ("T1448", "Carrier Billing Fraud", 0.9),
        "ad_fraud": ("T1472", "Generate Fraudulent Advertising Revenue", 0.85),
    }

    # 敏感权限到技术的映射
    PERMISSION_MAPPINGS = {
        "android.permission.READ_SMS": ("T1636.004", "SMS Messages", 0.9),
        "android.permission.RECEIVE_SMS": ("T1636.004", "SMS Messages", 0.9),
        "android.permission.SEND_SMS": ("T1639.001", "SMS", 0.85),
        "android.permission.READ_CONTACTS": ("T1432", "Access Contact List", 0.9),
        "android.permission.READ_CALL_LOG": ("T1636.002", "Call Log", 0.9),
        "android.permission.RECORD_AUDIO": ("T1429", "Audio Capture", 0.9),
        "android.permission.CAMERA": ("T1512", "Video Capture", 0.85),
        "android.permission.ACCESS_FINE_LOCATION": ("T1430", "Location Tracking", 0.9),
        "android.permission.ACCESS_COARSE_LOCATION": ("T1430", "Location Tracking", 0.8),
        "android.permission.READ_EXTERNAL_STORAGE": ("T1533", "Data from Local System", 0.7),
        "android.permission.WRITE_EXTERNAL_STORAGE": ("T1533", "Data from Local System", 0.7),
        "android.permission.SYSTEM_ALERT_WINDOW": ("T1411", "Input Prompt", 0.8),
        "android.permission.RECEIVE_BOOT_COMPLETED": ("T1624.001", "Broadcast Receivers", 0.85),
        "android.permission.BIND_ACCESSIBILITY_SERVICE": (
            "T1453",
            "Abuse Accessibility Features",
            0.95,
        ),
        "android.permission.BIND_DEVICE_ADMIN": ("T1401", "Device Administrator Permissions", 0.95),
        "android.permission.REQUEST_INSTALL_PACKAGES": (
            "T1407",
            "Download New Code at Runtime",
            0.8,
        ),
        "android.permission.INTERNET": ("T1437", "Application Layer Protocol", 0.5),
        "android.permission.READ_PHONE_STATE": ("T1426", "System Information Discovery", 0.7),
        "android.permission.GET_ACCOUNTS": ("T1634", "Credentials from Password Store", 0.75),
    }

    def __init__(
        self,
        enable_cache: bool = True,
        cache_ttl: int = 86400,  # 24小时
        offline_mode: bool = False,
    ):
        """
        初始化MITRE ATT&CK分析器

        Args:
            enable_cache: 是否启用缓存
            cache_ttl: 缓存TTL（秒）
            offline_mode: 离线模式（使用内置数据）
        """
        self.enable_cache = enable_cache
        self.offline_mode = offline_mode
        self.cache = MemoryCache(ttl=cache_ttl) if enable_cache else None

        # 技术数据库（从STIX数据加载或使用内置数据）
        self.techniques_db: Dict[str, MitreTechnique] = {}
        self.tactics_db: Dict[str, List[str]] = {}  # tactic -> [technique_ids]
        self.platforms_db: Dict[str, List[str]] = {}  # platform -> [technique_ids]

        # 加载内置基础技术数据
        self._load_builtin_techniques()

        # 统计
        self.stats = {
            "total_queries": 0,
            "cache_hits": 0,
            "api_calls": 0,
            "mappings_performed": 0,
        }

    def _load_builtin_techniques(self) -> None:
        """加载内置的MITRE ATT&CK Mobile技术数据"""
        # 基于MITRE ATT&CK Mobile矩阵的核心技术
        builtin_techniques = [
            # 初始访问
            MitreTechnique(
                technique_id="T1476",
                name="Deliver Malicious App via Authorized App Store",
                description="Adversaries may use an authorized app store to install a malicious application",
                tactics=["initial-access"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1476",
            ),
            MitreTechnique(
                technique_id="T1660",
                name="Phishing",
                description="Adversaries may send phishing messages to gain access to victim mobile devices",
                tactics=["initial-access"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1660",
            ),
            MitreTechnique(
                technique_id="T1456",
                name="Drive-by Compromise",
                description="A drive-by attack is launched from a malicious website",
                tactics=["initial-access"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1456",
            ),
            # 执行
            MitreTechnique(
                technique_id="T1575",
                name="Native Code",
                description="Adversaries may use native code to execute malicious functionality",
                tactics=["execution"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1575",
            ),
            MitreTechnique(
                technique_id="T1603",
                name="Scheduled Task/Job",
                description="Adversaries may abuse task scheduling functionality",
                tactics=["execution", "persistence"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1603",
            ),
            MitreTechnique(
                technique_id="T1624",
                name="Event Triggered Execution",
                description="Adversaries may establish persistence using system mechanisms",
                tactics=["execution", "persistence"],
                platforms=["Android"],
                url="https://attack.mitre.org/techniques/T1624",
            ),
            MitreTechnique(
                technique_id="T1624.001",
                name="Broadcast Receivers",
                description="Adversaries may use broadcast receivers to establish persistence",
                tactics=["execution", "persistence"],
                platforms=["Android"],
                is_subtechnique=True,
                parent_technique="T1624",
                url="https://attack.mitre.org/techniques/T1624/001",
            ),
            # 持久化
            MitreTechnique(
                technique_id="T1401",
                name="Device Administrator Permissions",
                description="Adversaries may abuse device administrator permissions",
                tactics=["persistence", "privilege-escalation"],
                platforms=["Android"],
                url="https://attack.mitre.org/techniques/T1401",
            ),
            MitreTechnique(
                technique_id="T1625",
                name="Hijack Execution Flow",
                description="Adversaries may execute their own malicious payloads by hijacking execution flow",
                tactics=["persistence", "privilege-escalation", "defense-evasion"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1625",
            ),
            # 权限提升
            MitreTechnique(
                technique_id="T1404",
                name="Exploitation for Privilege Escalation",
                description="Adversaries may exploit a software vulnerability to escalate privileges",
                tactics=["privilege-escalation"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1404",
            ),
            MitreTechnique(
                technique_id="T1453",
                name="Abuse Accessibility Features",
                description="Adversaries may abuse accessibility features to perform malicious actions",
                tactics=["privilege-escalation", "credential-access"],
                platforms=["Android"],
                url="https://attack.mitre.org/techniques/T1453",
            ),
            # 防御规避
            MitreTechnique(
                technique_id="T1406",
                name="Obfuscated Files or Information",
                description="Adversaries may make files or information difficult to discover",
                tactics=["defense-evasion"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1406",
            ),
            MitreTechnique(
                technique_id="T1406.002",
                name="Software Packing",
                description="Adversaries may use software packing or protection",
                tactics=["defense-evasion"],
                platforms=["Android", "iOS"],
                is_subtechnique=True,
                parent_technique="T1406",
                url="https://attack.mitre.org/techniques/T1406/002",
            ),
            MitreTechnique(
                technique_id="T1622",
                name="Debugger Evasion",
                description="Adversaries may detect and avoid debugger environments",
                tactics=["defense-evasion"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1622",
            ),
            MitreTechnique(
                technique_id="T1633",
                name="Virtualization/Sandbox Evasion",
                description="Adversaries may detect virtualization or sandbox environments",
                tactics=["defense-evasion"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1633",
            ),
            MitreTechnique(
                technique_id="T1407",
                name="Download New Code at Runtime",
                description="Adversaries may download and execute code at runtime",
                tactics=["defense-evasion"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1407",
            ),
            MitreTechnique(
                technique_id="T1628",
                name="Hide Artifacts",
                description="Adversaries may hide artifacts to evade detection",
                tactics=["defense-evasion"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1628",
            ),
            MitreTechnique(
                technique_id="T1655",
                name="Masquerading",
                description="Adversaries may masquerade as legitimate apps or processes",
                tactics=["defense-evasion"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1655",
            ),
            # 凭据访问
            MitreTechnique(
                technique_id="T1417",
                name="Input Capture",
                description="Adversaries may capture user input to collect credentials",
                tactics=["credential-access", "collection"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1417",
            ),
            MitreTechnique(
                technique_id="T1414",
                name="Clipboard Data",
                description="Adversaries may collect data from the clipboard",
                tactics=["credential-access", "collection"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1414",
            ),
            MitreTechnique(
                technique_id="T1634",
                name="Credentials from Password Store",
                description="Adversaries may acquire credentials from password stores",
                tactics=["credential-access"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1634",
            ),
            MitreTechnique(
                technique_id="T1411",
                name="Input Prompt",
                description="Adversaries may prompt users to provide credentials",
                tactics=["credential-access"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1411",
            ),
            # 发现
            MitreTechnique(
                technique_id="T1430",
                name="Location Tracking",
                description="Adversaries may track device location",
                tactics=["discovery", "collection"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1430",
            ),
            MitreTechnique(
                technique_id="T1426",
                name="System Information Discovery",
                description="Adversaries may attempt to get detailed information about the device",
                tactics=["discovery"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1426",
            ),
            MitreTechnique(
                technique_id="T1418",
                name="Application Discovery",
                description="Adversaries may attempt to discover installed applications",
                tactics=["discovery"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1418",
            ),
            MitreTechnique(
                technique_id="T1420",
                name="File and Directory Discovery",
                description="Adversaries may enumerate files and directories",
                tactics=["discovery"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1420",
            ),
            MitreTechnique(
                technique_id="T1422",
                name="System Network Configuration Discovery",
                description="Adversaries may look for details about the network configuration",
                tactics=["discovery"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1422",
            ),
            MitreTechnique(
                technique_id="T1424",
                name="Process Discovery",
                description="Adversaries may attempt to get information about running processes",
                tactics=["discovery"],
                platforms=["Android"],
                url="https://attack.mitre.org/techniques/T1424",
            ),
            MitreTechnique(
                technique_id="T1432",
                name="Access Contact List",
                description="Adversaries may access the contact list on the device",
                tactics=["discovery", "collection"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1432",
            ),
            # 数据收集
            MitreTechnique(
                technique_id="T1636",
                name="Protected User Data",
                description="Adversaries may utilize system APIs to collect protected user data",
                tactics=["collection"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1636",
            ),
            MitreTechnique(
                technique_id="T1636.001",
                name="Calendar Entries",
                description="Adversaries may collect calendar entries",
                tactics=["collection"],
                platforms=["Android", "iOS"],
                is_subtechnique=True,
                parent_technique="T1636",
                url="https://attack.mitre.org/techniques/T1636/001",
            ),
            MitreTechnique(
                technique_id="T1636.002",
                name="Call Log",
                description="Adversaries may collect call log data",
                tactics=["collection"],
                platforms=["Android"],
                is_subtechnique=True,
                parent_technique="T1636",
                url="https://attack.mitre.org/techniques/T1636/002",
            ),
            MitreTechnique(
                technique_id="T1636.003",
                name="Contact List",
                description="Adversaries may collect contact list data",
                tactics=["collection"],
                platforms=["Android", "iOS"],
                is_subtechnique=True,
                parent_technique="T1636",
                url="https://attack.mitre.org/techniques/T1636/003",
            ),
            MitreTechnique(
                technique_id="T1636.004",
                name="SMS Messages",
                description="Adversaries may collect SMS messages",
                tactics=["collection"],
                platforms=["Android"],
                is_subtechnique=True,
                parent_technique="T1636",
                url="https://attack.mitre.org/techniques/T1636/004",
            ),
            MitreTechnique(
                technique_id="T1512",
                name="Video Capture",
                description="Adversaries may capture video from device cameras",
                tactics=["collection"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1512",
            ),
            MitreTechnique(
                technique_id="T1429",
                name="Audio Capture",
                description="Adversaries may capture audio recordings",
                tactics=["collection"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1429",
            ),
            MitreTechnique(
                technique_id="T1513",
                name="Screen Capture",
                description="Adversaries may capture screen contents",
                tactics=["collection"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1513",
            ),
            MitreTechnique(
                technique_id="T1533",
                name="Data from Local System",
                description="Adversaries may search local system sources for data",
                tactics=["collection"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1533",
            ),
            # C2通信
            MitreTechnique(
                technique_id="T1437",
                name="Application Layer Protocol",
                description="Adversaries may communicate using application layer protocols",
                tactics=["command-and-control"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1437",
            ),
            MitreTechnique(
                technique_id="T1437.001",
                name="Web Protocols",
                description="Adversaries may communicate using web protocols",
                tactics=["command-and-control"],
                platforms=["Android", "iOS"],
                is_subtechnique=True,
                parent_technique="T1437",
                url="https://attack.mitre.org/techniques/T1437/001",
            ),
            MitreTechnique(
                technique_id="T1520",
                name="Domain Generation Algorithms",
                description="Adversaries may use DGA to generate C2 domains",
                tactics=["command-and-control"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1520",
            ),
            MitreTechnique(
                technique_id="T1573",
                name="Encrypted Channel",
                description="Adversaries may use encrypted channels for C2",
                tactics=["command-and-control"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1573",
            ),
            MitreTechnique(
                technique_id="T1090",
                name="Proxy",
                description="Adversaries may use a proxy to route network traffic",
                tactics=["command-and-control"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1090",
            ),
            # 数据渗出
            MitreTechnique(
                technique_id="T1646",
                name="Exfiltration Over C2 Channel",
                description="Adversaries may exfiltrate data over C2 channel",
                tactics=["exfiltration"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1646",
            ),
            MitreTechnique(
                technique_id="T1639",
                name="Exfiltration Over Alternative Protocol",
                description="Adversaries may use alternative protocols to exfiltrate data",
                tactics=["exfiltration"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1639",
            ),
            MitreTechnique(
                technique_id="T1639.001",
                name="SMS",
                description="Adversaries may exfiltrate data over SMS",
                tactics=["exfiltration"],
                platforms=["Android"],
                is_subtechnique=True,
                parent_technique="T1639",
                url="https://attack.mitre.org/techniques/T1639/001",
            ),
            MitreTechnique(
                technique_id="T1567",
                name="Exfiltration Over Web Service",
                description="Adversaries may use web services to exfiltrate data",
                tactics=["exfiltration"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1567",
            ),
            # 影响
            MitreTechnique(
                technique_id="T1471",
                name="Data Encrypted for Impact",
                description="Adversaries may encrypt data on target devices",
                tactics=["impact"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1471",
            ),
            MitreTechnique(
                technique_id="T1661",
                name="Data Destruction",
                description="Adversaries may destroy data and files on devices",
                tactics=["impact"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1661",
            ),
            MitreTechnique(
                technique_id="T1464",
                name="Network Denial of Service",
                description="Adversaries may perform network denial of service",
                tactics=["impact"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1464",
            ),
            MitreTechnique(
                technique_id="T1448",
                name="Carrier Billing Fraud",
                description="Adversaries may charge victims by sending premium SMS",
                tactics=["impact"],
                platforms=["Android"],
                url="https://attack.mitre.org/techniques/T1448",
            ),
            MitreTechnique(
                technique_id="T1472",
                name="Generate Fraudulent Advertising Revenue",
                description="Adversaries may generate fraudulent advertising revenue",
                tactics=["impact"],
                platforms=["Android", "iOS"],
                url="https://attack.mitre.org/techniques/T1472",
            ),
        ]

        # 构建数据库索引
        for tech in builtin_techniques:
            self.techniques_db[tech.technique_id] = tech

            # 战术索引
            for tactic in tech.tactics:
                if tactic not in self.tactics_db:
                    self.tactics_db[tactic] = []
                self.tactics_db[tactic].append(tech.technique_id)

            # 平台索引
            for platform in tech.platforms:
                if platform not in self.platforms_db:
                    self.platforms_db[platform] = []
                self.platforms_db[platform].append(tech.technique_id)

    def _cache_key(self, *args: Any) -> str:
        """生成缓存键"""
        key_str = ":".join(str(arg) for arg in args if arg is not None)
        return hashlib.md5(key_str.encode()).hexdigest()  # nosec B324

    def _get_cached(self, key: str) -> Optional[Any]:
        """获取缓存"""
        if self.cache:
            result = self.cache.get(key)
            if result is not None:
                self.stats["cache_hits"] += 1
            return result
        return None

    def _set_cache(self, key: str, value: Any) -> None:
        """设置缓存"""
        if self.cache:
            self.cache.set(key, value)

    async def get_technique(self, technique_id: str) -> Optional[MitreTechnique]:
        """
        获取特定技术详情

        Args:
            technique_id: 技术ID（如T1437, T1437.001）

        Returns:
            MitreTechnique对象或None
        """
        self.stats["total_queries"] += 1

        # 检查缓存
        cache_key = self._cache_key("technique", technique_id)
        cached = self._get_cached(cache_key)
        if cached:
            return cached

        # 从内置数据库查找
        technique = self.techniques_db.get(technique_id)

        if technique:
            self._set_cache(cache_key, technique)

        return technique

    async def get_techniques_by_tactic(
        self, tactic: str, platform: Optional[str] = None
    ) -> List[MitreTechnique]:
        """
        获取特定战术下的所有技术

        Args:
            tactic: 战术名称（如"credential-access"）
            platform: 可选平台过滤（"Android", "iOS"）

        Returns:
            技术列表
        """
        self.stats["total_queries"] += 1

        technique_ids = self.tactics_db.get(tactic, [])
        techniques = []

        for tid in technique_ids:
            tech = self.techniques_db.get(tid)
            if tech:
                if platform is None or platform in tech.platforms:
                    techniques.append(tech)

        return techniques

    async def get_techniques_by_platform(self, platform: str) -> List[MitreTechnique]:
        """
        获取特定平台的所有技术

        Args:
            platform: 平台名称（"Android", "iOS"）

        Returns:
            技术列表
        """
        self.stats["total_queries"] += 1

        technique_ids = self.platforms_db.get(platform, [])
        return [self.techniques_db[tid] for tid in technique_ids if tid in self.techniques_db]

    async def map_behavior(
        self, behavior: str, platform: str = "Android"
    ) -> Optional[TechniqueMapping]:
        """
        将单个行为映射到MITRE ATT&CK技术

        Args:
            behavior: 行为描述或关键词
            platform: 目标平台

        Returns:
            TechniqueMapping对象或None
        """
        self.stats["mappings_performed"] += 1

        # 规范化行为字符串
        behavior_normalized = behavior.lower().strip()
        behavior_key = behavior_normalized.replace(" ", "_").replace("-", "_")

        # 直接匹配
        if behavior_key in self.ANDROID_BEHAVIOR_MAPPINGS:
            tech_id, name, confidence = self.ANDROID_BEHAVIOR_MAPPINGS[behavior_key]
            technique = await self.get_technique(tech_id)
            if technique:
                return TechniqueMapping(
                    behavior=behavior,
                    technique=technique,
                    confidence=confidence,
                    evidence=[f"Direct behavior mapping: {behavior_key}"],
                )

        # 关键词匹配
        for key, (tech_id, name, base_confidence) in self.ANDROID_BEHAVIOR_MAPPINGS.items():
            key_words = key.split("_")
            matches = sum(1 for word in key_words if word in behavior_normalized)
            if matches > 0 and matches / len(key_words) >= 0.5:
                technique = await self.get_technique(tech_id)
                if technique:
                    confidence = base_confidence * (matches / len(key_words))
                    return TechniqueMapping(
                        behavior=behavior,
                        technique=technique,
                        confidence=confidence,
                        evidence=[f"Keyword match: {key} ({matches}/{len(key_words)} words)"],
                    )

        return None

    async def map_behaviors(
        self, behaviors: List[str], platform: str = "Android"
    ) -> List[TechniqueMapping]:
        """
        将多个行为批量映射到MITRE ATT&CK技术

        Args:
            behaviors: 行为列表
            platform: 目标平台

        Returns:
            映射结果列表
        """
        mappings = []
        seen_techniques: Set[str] = set()

        for behavior in behaviors:
            mapping = await self.map_behavior(behavior, platform)
            if mapping and mapping.technique.technique_id not in seen_techniques:
                mappings.append(mapping)
                seen_techniques.add(mapping.technique.technique_id)

        # 按置信度排序
        mappings.sort(key=lambda m: m.confidence, reverse=True)

        return mappings

    async def map_permissions(self, permissions: List[str]) -> List[TechniqueMapping]:
        """
        将Android权限映射到MITRE ATT&CK技术

        Args:
            permissions: 权限列表

        Returns:
            映射结果列表
        """
        mappings = []
        seen_techniques: Set[str] = set()

        for perm in permissions:
            if perm in self.PERMISSION_MAPPINGS:
                tech_id, name, confidence = self.PERMISSION_MAPPINGS[perm]
                if tech_id not in seen_techniques:
                    technique = await self.get_technique(tech_id)
                    if technique:
                        mappings.append(
                            TechniqueMapping(
                                behavior=perm,
                                technique=technique,
                                confidence=confidence,
                                evidence=[f"Permission mapping: {perm}"],
                            )
                        )
                        seen_techniques.add(tech_id)

        # 按置信度排序
        mappings.sort(key=lambda m: m.confidence, reverse=True)

        return mappings

    async def analyze_apk_behaviors(
        self,
        behaviors: List[str],
        permissions: List[str],
        features: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        综合分析APK行为，映射到MITRE ATT&CK

        Args:
            behaviors: 检测到的行为列表
            permissions: 请求的权限列表
            features: 可选的附加特征

        Returns:
            综合分析结果
        """
        # 映射行为
        behavior_mappings = await self.map_behaviors(behaviors)

        # 映射权限
        permission_mappings = await self.map_permissions(permissions)

        # 合并去重
        all_mappings: Dict[str, TechniqueMapping] = {}

        for mapping in behavior_mappings:
            tid = mapping.technique.technique_id
            if tid not in all_mappings or mapping.confidence > all_mappings[tid].confidence:
                all_mappings[tid] = mapping

        for mapping in permission_mappings:
            tid = mapping.technique.technique_id
            if tid not in all_mappings:
                all_mappings[tid] = mapping
            else:
                # 合并证据
                all_mappings[tid].evidence.extend(mapping.evidence)
                # 提高置信度（两个来源都检测到）
                all_mappings[tid].confidence = min(all_mappings[tid].confidence * 1.1, 1.0)

        # 统计战术覆盖
        tactics_covered: Dict[str, List[str]] = {}
        for mapping in all_mappings.values():
            for tactic in mapping.technique.tactics:
                if tactic not in tactics_covered:
                    tactics_covered[tactic] = []
                tactics_covered[tactic].append(mapping.technique.technique_id)

        # 计算风险评分
        total_severity = sum(
            m.technique.severity_score * m.confidence for m in all_mappings.values()
        )
        risk_score = min(total_severity / max(len(all_mappings), 1), 100)

        return {
            "techniques_mapped": len(all_mappings),
            "tactics_covered": len(tactics_covered),
            "risk_score": round(risk_score, 2),
            "mappings": [m.to_dict() for m in all_mappings.values()],
            "tactics_summary": {
                tactic: len(techniques) for tactic, techniques in tactics_covered.items()
            },
            "high_confidence_techniques": [
                m.technique.technique_id for m in all_mappings.values() if m.confidence >= 0.8
            ],
        }

    async def get_mitigations(self, technique_id: str) -> List[Dict[str, str]]:
        """
        获取技术的缓解措施

        Args:
            technique_id: 技术ID

        Returns:
            缓解措施列表
        """
        technique = await self.get_technique(technique_id)
        if technique:
            return technique.mitigations
        return []

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        return {
            **self.stats,
            "techniques_loaded": len(self.techniques_db),
            "tactics_indexed": len(self.tactics_db),
            "platforms_indexed": len(self.platforms_db),
            "behavior_mappings_defined": len(self.ANDROID_BEHAVIOR_MAPPINGS),
            "permission_mappings_defined": len(self.PERMISSION_MAPPINGS),
        }

    async def get_all_tactics(self) -> List[Dict[str, Any]]:
        """获取所有战术列表"""
        return [
            {
                "id": tactic.value,
                "name": tactic.name.replace("_", " ").title(),
                "technique_count": len(self.tactics_db.get(tactic.value, [])),
            }
            for tactic in TacticType
        ]

    async def search_techniques(self, query: str, limit: int = 10) -> List[MitreTechnique]:
        """
        搜索技术

        Args:
            query: 搜索关键词
            limit: 返回数量限制

        Returns:
            匹配的技术列表
        """
        query_lower = query.lower()
        results = []

        for tech in self.techniques_db.values():
            score = 0
            # ID匹配
            if query_lower in tech.technique_id.lower():
                score += 10
            # 名称匹配
            if query_lower in tech.name.lower():
                score += 5
            # 描述匹配
            if query_lower in tech.description.lower():
                score += 2

            if score > 0:
                results.append((score, tech))

        # 按分数排序
        results.sort(key=lambda x: x[0], reverse=True)

        return [tech for _, tech in results[:limit]]


# 便捷函数
def create_mitre_analyzer(**kwargs: Any) -> MitreAttackAnalyzer:
    """创建MITRE ATT&CK分析器实例"""
    return MitreAttackAnalyzer(**kwargs)


# ===========================================================================
# MITRE ATT&CK Auto-Attribution (G25) — findings -> TTP labels + STIX output
# ===========================================================================

import uuid as _uuid  # noqa: E402


# Deterministic namespace for STIX id generation (uuid5 -> reproducible bundles)
_STIX_NS = _uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")


@dataclass
class TTPSignature:
    """A behavioural signature that maps indicators to one ATT&CK technique."""

    technique_id: str
    name: str
    tactic: str
    indicators: List[str]  # case-insensitive substrings in findings text


# Real ATT&CK techniques + documented behavioural indicators (Enterprise/Mobile).
_TTP_SIGNATURES: List[TTPSignature] = [
    TTPSignature(
        "T1055",
        "Process Injection",
        "defense-evasion",
        [
            "virtualallocex",
            "writeprocessmemory",
            "createremotethread",
            "ntmapviewofsection",
            "queueuserapc",
            "ptrace_poketext",
            "process_inject",
        ],
    ),
    TTPSignature(
        "T1059",
        "Command and Scripting Interpreter",
        "execution",
        [
            "cmd.exe",
            "powershell",
            "/bin/sh",
            "/bin/bash",
            "system(",
            "runtime.exec",
            "popen(",
            "exec(",
            "wscript",
            "cscript",
        ],
    ),
    TTPSignature(
        "T1071",
        "Application Layer Protocol",
        "command-and-control",
        [
            "http post",
            "user-agent",
            "c2 server",
            "beacon",
            "command and control",
            "https://",
            "socket connect",
            "wininet",
        ],
    ),
    TTPSignature(
        "T1486",
        "Data Encrypted for Impact",
        "impact",
        [
            "ransom",
            "encrypt files",
            ".locked",
            "aes encrypt",
            "decryption key",
            "bitcoin",
            "your files have been encrypted",
        ],
    ),
    TTPSignature(
        "T1140",
        "Deobfuscate/Decode Files or Information",
        "defense-evasion",
        ["base64 decode", "b64decode", "xor decode", "rc4", "decrypt string", "string deobfusc"],
    ),
    TTPSignature(
        "T1547",
        "Boot or Logon Autostart Execution",
        "persistence",
        [
            "currentversion\\run",
            "hkcu\\software\\microsoft\\windows",
            "launchagent",
            "launchdaemon",
            "autostart",
            "registry run key",
        ],
    ),
    TTPSignature(
        "T1053",
        "Scheduled Task/Job",
        "execution",
        ["schtasks", "crontab", "cron job", "at.exe", "scheduled task"],
    ),
    TTPSignature(
        "T1003",
        "OS Credential Dumping",
        "credential-access",
        [
            "lsass",
            "mimikatz",
            "/etc/shadow",
            "sam database",
            "credential dump",
            "lsa secrets",
            "ntds.dit",
        ],
    ),
    TTPSignature(
        "T1056",
        "Input Capture",
        "collection",
        ["getasynckeystate", "keylogger", "setwindowshookex", "keystroke", "gettkeyboardstate"],
    ),
    TTPSignature(
        "T1082",
        "System Information Discovery",
        "discovery",
        [
            "systeminfo",
            "uname",
            "getsysteminfo",
            "whoami",
            "getcomputername",
            "build.version",
            "os fingerprint",
        ],
    ),
    TTPSignature(
        "T1622",
        "Debugger Evasion",
        "defense-evasion",
        [
            "isdebuggerpresent",
            "checkremotedebuggerpresent",
            "anti-debug",
            "ptrace(ptrace_traceme",
            "antidebug",
        ],
    ),
    TTPSignature(
        "T1027",
        "Obfuscated Files or Information",
        "defense-evasion",
        [
            "upx",
            "packed",
            "high entropy",
            "getprocaddress",
            "dynamic resolution",
            "string encryption",
            "obfuscated",
        ],
    ),
    TTPSignature(
        "T1057",
        "Process Discovery",
        "discovery",
        [
            "enumprocesses",
            "tasklist",
            "/proc enumeration",
            "createtoolhelp32snapshot",
            "process list",
        ],
    ),
    TTPSignature(
        "T1041",
        "Exfiltration Over C2 Channel",
        "exfiltration",
        ["exfiltrate", "upload data", "send to server", "data exfiltration", "leak data"],
    ),
    TTPSignature(
        "T1112",
        "Modify Registry",
        "defense-evasion",
        ["regsetvalue", "reg add", "regcreatekey", "modify registry"],
    ),
]


@dataclass
class AttributedTechnique:
    """One technique attributed to the analysed sample."""

    technique_id: str
    name: str
    tactic: str
    confidence: float  # 0.0-1.0 based on indicator hits
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "name": self.name,
            "tactic": self.tactic,
            "confidence": round(self.confidence, 3),
            "evidence": self.evidence,
        }


@dataclass
class AttributionResult:
    """Result of auto-attributing ATT&CK TTPs to a sample's findings."""

    techniques: List[AttributedTechnique] = field(default_factory=list)
    sample_id: str = ""

    def technique_ids(self) -> Set[str]:
        return {t.technique_id for t in self.techniques}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sample_id": self.sample_id,
            "technique_ids": sorted(self.technique_ids()),
            "techniques": [t.to_dict() for t in self.techniques],
        }

    def to_stix_bundle(self) -> Dict[str, Any]:
        """Emit a STIX 2.1 bundle of attack-pattern objects (+ kill-chain phases)."""
        objects: List[Dict[str, Any]] = []
        for t in self.techniques:
            ap_id = "attack-pattern--" + str(_uuid.uuid5(_STIX_NS, t.technique_id))
            objects.append(
                {
                    "type": "attack-pattern",
                    "spec_version": "2.1",
                    "id": ap_id,
                    "name": t.name,
                    "external_references": [
                        {
                            "source_name": "mitre-attack",
                            "external_id": t.technique_id,
                            "url": f"https://attack.mitre.org/techniques/{t.technique_id.replace('.', '/')}",
                        }
                    ],
                    "kill_chain_phases": [
                        {
                            "kill_chain_name": "mitre-attack",
                            "phase_name": t.tactic,
                        }
                    ],
                    "x_confidence": round(t.confidence, 3),
                }
            )
        bundle_id = "bundle--" + str(
            _uuid.uuid5(_STIX_NS, self.sample_id + ",".join(sorted(self.technique_ids())))
        )
        return {"type": "bundle", "id": bundle_id, "objects": objects}


class TTPAttributor:
    """Auto-label analysis findings with MITRE ATT&CK technique IDs.

    A deterministic, signature-based core (documented behavioural indicators ->
    technique) provides verifiable attribution; an optional ``llm_hook`` can
    refine/extend the labels (e.g. via ai0day) without being required.
    """

    def __init__(self, llm_hook: Optional[Any] = None, min_confidence: float = 0.0) -> None:
        self.llm_hook = llm_hook
        self.min_confidence = min_confidence
        self.signatures = _TTP_SIGNATURES

    @staticmethod
    def _findings_text(findings: Any) -> str:
        """Flatten heterogeneous findings into one lower-cased text blob."""
        parts: List[str] = []

        def _walk(obj: Any) -> None:
            if isinstance(obj, str):
                parts.append(obj)
            elif isinstance(obj, dict):
                for v in obj.values():
                    _walk(v)
            elif isinstance(obj, (list, tuple, set)):
                for v in obj:
                    _walk(v)
            elif obj is not None:
                parts.append(str(obj))

        _walk(findings)
        return " ".join(parts).lower()

    def attribute(self, findings: Any, sample_id: str = "") -> AttributionResult:
        """Map findings (dicts/strings/lists) to ATT&CK techniques."""
        text = self._findings_text(findings)
        result = AttributionResult(sample_id=sample_id)

        for sig in self.signatures:
            hits = [ind for ind in sig.indicators if ind in text]
            if not hits:
                continue
            # confidence grows with the number of distinct indicators matched
            confidence = min(1.0, 0.5 + 0.15 * len(hits))
            if confidence < self.min_confidence:
                continue
            result.techniques.append(
                AttributedTechnique(
                    technique_id=sig.technique_id,
                    name=sig.name,
                    tactic=sig.tactic,
                    confidence=confidence,
                    evidence=hits[:8],
                )
            )

        # optional LLM refinement (pluggable; never required for the core result)
        if self.llm_hook is not None:
            try:
                self.llm_hook(findings, result)
            except Exception:
                pass

        result.techniques.sort(key=lambda t: t.confidence, reverse=True)
        return result


# 测试入口
if __name__ == "__main__":
    import sys

    logging.basicConfig(level=logging.INFO)

    async def main() -> None:
        analyzer = MitreAttackAnalyzer()

        print("\n=== MITRE ATT&CK Mobile分析器 ===")
        print(f"已加载技术: {len(analyzer.techniques_db)}")
        print(f"已索引战术: {len(analyzer.tactics_db)}")

        # 测试行为映射
        test_behaviors = [
            "root_access",
            "sms_access",
            "code_obfuscation",
            "keylogger",
            "anti_emulator",
        ]

        print("\n--- 行为映射测试 ---")
        mappings = await analyzer.map_behaviors(test_behaviors)
        for mapping in mappings:
            print(
                f"  {mapping.behavior} → {mapping.technique.technique_id} "
                f"({mapping.technique.name}) [{mapping.confidence:.2f}]"
            )

        # 测试权限映射
        test_permissions = [
            "android.permission.READ_SMS",
            "android.permission.CAMERA",
            "android.permission.ACCESS_FINE_LOCATION",
        ]

        print("\n--- 权限映射测试 ---")
        perm_mappings = await analyzer.map_permissions(test_permissions)
        for mapping in perm_mappings:
            print(
                f"  {mapping.behavior} → {mapping.technique.technique_id} "
                f"[{mapping.confidence:.2f}]"
            )

        # 综合分析
        print("\n--- 综合分析 ---")
        result = await analyzer.analyze_apk_behaviors(
            behaviors=test_behaviors, permissions=test_permissions
        )
        print(f"  映射技术数: {result['techniques_mapped']}")
        print(f"  覆盖战术数: {result['tactics_covered']}")
        print(f"  风险评分: {result['risk_score']}/100")
        print(f"  高置信度技术: {result['high_confidence_techniques']}")

        print(f"\n统计: {analyzer.get_stats()}")

    asyncio.run(main())
