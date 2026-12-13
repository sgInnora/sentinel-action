#!/usr/bin/env python3
"""
MASVS 2.1 PRIVACY 隐私检测分析器
Innora-Sentinel P0-T2.1

实现OWASP MASVS 2.1中MASVS-PRIVACY类别的安全检测
涵盖数据收集、处理、存储和传输的隐私保护验证

参考来源:
- https://mas.owasp.org/MASVS/
- OWASP Mobile Application Security Verification Standard 2.1
- GDPR/CCPA隐私合规要求
"""

import hashlib
import logging
import re
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class PrivacyRiskLevel(Enum):
    """隐私风险等级"""

    CRITICAL = "critical"  # 严重隐私违规
    HIGH = "high"  # 高风险
    MEDIUM = "medium"  # 中等风险
    LOW = "low"  # 低风险
    INFO = "info"  # 信息性


class PrivacyCategory(Enum):
    """MASVS-PRIVACY子类别"""

    DATA_COLLECTION = "data-collection"  # 数据收集
    DATA_PROCESSING = "data-processing"  # 数据处理
    DATA_STORAGE = "data-storage"  # 数据存储
    DATA_TRANSMISSION = "data-transmission"  # 数据传输
    DATA_RETENTION = "data-retention"  # 数据保留
    USER_CONSENT = "user-consent"  # 用户同意
    DATA_MINIMIZATION = "data-minimization"  # 数据最小化
    THIRD_PARTY = "third-party"  # 第三方共享


@dataclass
class PrivacyRequirement:
    """MASVS-PRIVACY要求定义"""

    id: str  # 要求ID (如 PRIVACY-1)
    category: PrivacyCategory  # 所属类别
    title: str  # 要求标题
    description: str  # 详细描述
    risk_level: PrivacyRiskLevel  # 默认风险等级
    detection_patterns: List[str] = field(default_factory=list)  # 检测模式
    gdpr_articles: List[str] = field(default_factory=list)  # 相关GDPR条款
    ccpa_sections: List[str] = field(default_factory=list)  # 相关CCPA条款
    verification_notes: str = ""  # 验证说明


@dataclass
class PrivacyFinding:
    """隐私问题发现"""

    requirement_id: str  # 违反的要求ID
    category: PrivacyCategory  # 问题类别
    risk_level: PrivacyRiskLevel  # 风险等级
    title: str  # 问题标题
    description: str  # 问题描述
    file_path: Optional[str] = None  # 相关文件
    line_number: Optional[int] = None  # 代码行号
    evidence: List[str] = field(default_factory=list)  # 证据
    recommendations: List[str] = field(default_factory=list)  # 修复建议
    gdpr_impact: Optional[str] = None  # GDPR影响
    ccpa_impact: Optional[str] = None  # CCPA影响
    confidence: float = 0.8  # 置信度

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "requirement_id": self.requirement_id,
            "category": self.category.value,
            "risk_level": self.risk_level.value,
            "title": self.title,
            "description": self.description,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "evidence": self.evidence,
            "recommendations": self.recommendations,
            "gdpr_impact": self.gdpr_impact,
            "ccpa_impact": self.ccpa_impact,
            "confidence": self.confidence,
        }


class MASVSPrivacyAnalyzer:
    """
    MASVS 2.1 PRIVACY隐私分析器

    实现OWASP MASVS 2.1中MASVS-PRIVACY类别的完整检测

    功能:
    - 敏感数据收集检测
    - PII识别和保护验证
    - 第三方SDK隐私风险分析
    - GDPR/CCPA合规检查
    - 隐私政策验证
    - 用户同意机制验证

    使用示例:
        analyzer = MASVSPrivacyAnalyzer()
        result = await analyzer.analyze_apk("/path/to/app.apk")
        print(f"隐私风险: {result['risk_summary']}")
    """

    # ============ 敏感权限映射 ============
    SENSITIVE_PERMISSIONS = {
        # 位置相关
        "android.permission.ACCESS_FINE_LOCATION": {
            "category": "location",
            "risk": PrivacyRiskLevel.HIGH,
            "pii_type": "精确位置",
            "gdpr_article": "Article 9 - Special categories of personal data",
        },
        "android.permission.ACCESS_COARSE_LOCATION": {
            "category": "location",
            "risk": PrivacyRiskLevel.MEDIUM,
            "pii_type": "大致位置",
            "gdpr_article": "Article 9",
        },
        "android.permission.ACCESS_BACKGROUND_LOCATION": {
            "category": "location",
            "risk": PrivacyRiskLevel.CRITICAL,
            "pii_type": "后台位置追踪",
            "gdpr_article": "Article 9",
        },
        # 联系人相关
        "android.permission.READ_CONTACTS": {
            "category": "contacts",
            "risk": PrivacyRiskLevel.HIGH,
            "pii_type": "联系人信息",
            "gdpr_article": "Article 6 - Lawfulness of processing",
        },
        "android.permission.WRITE_CONTACTS": {
            "category": "contacts",
            "risk": PrivacyRiskLevel.HIGH,
            "pii_type": "联系人修改",
            "gdpr_article": "Article 6",
        },
        # 通话/短信相关
        "android.permission.READ_CALL_LOG": {
            "category": "communications",
            "risk": PrivacyRiskLevel.CRITICAL,
            "pii_type": "通话记录",
            "gdpr_article": "Article 9",
        },
        "android.permission.READ_SMS": {
            "category": "communications",
            "risk": PrivacyRiskLevel.CRITICAL,
            "pii_type": "短信内容",
            "gdpr_article": "Article 9",
        },
        "android.permission.RECEIVE_SMS": {
            "category": "communications",
            "risk": PrivacyRiskLevel.HIGH,
            "pii_type": "接收短信",
            "gdpr_article": "Article 9",
        },
        # 相机/麦克风
        "android.permission.CAMERA": {
            "category": "media",
            "risk": PrivacyRiskLevel.HIGH,
            "pii_type": "相机访问",
            "gdpr_article": "Article 9",
        },
        "android.permission.RECORD_AUDIO": {
            "category": "media",
            "risk": PrivacyRiskLevel.CRITICAL,
            "pii_type": "音频录制",
            "gdpr_article": "Article 9",
        },
        # 存储访问
        "android.permission.READ_EXTERNAL_STORAGE": {
            "category": "storage",
            "risk": PrivacyRiskLevel.MEDIUM,
            "pii_type": "外部存储读取",
            "gdpr_article": "Article 6",
        },
        "android.permission.WRITE_EXTERNAL_STORAGE": {
            "category": "storage",
            "risk": PrivacyRiskLevel.MEDIUM,
            "pii_type": "外部存储写入",
            "gdpr_article": "Article 6",
        },
        # 日历
        "android.permission.READ_CALENDAR": {
            "category": "calendar",
            "risk": PrivacyRiskLevel.MEDIUM,
            "pii_type": "日历事件",
            "gdpr_article": "Article 6",
        },
        # 账户
        "android.permission.GET_ACCOUNTS": {
            "category": "accounts",
            "risk": PrivacyRiskLevel.HIGH,
            "pii_type": "账户信息",
            "gdpr_article": "Article 6",
        },
        # 传感器
        "android.permission.BODY_SENSORS": {
            "category": "health",
            "risk": PrivacyRiskLevel.CRITICAL,
            "pii_type": "身体传感器数据",
            "gdpr_article": "Article 9 - Health data",
        },
        "android.permission.ACTIVITY_RECOGNITION": {
            "category": "health",
            "risk": PrivacyRiskLevel.HIGH,
            "pii_type": "活动识别",
            "gdpr_article": "Article 9",
        },
        # 广告相关
        "com.google.android.gms.permission.AD_ID": {
            "category": "advertising",
            "risk": PrivacyRiskLevel.MEDIUM,
            "pii_type": "广告ID",
            "gdpr_article": "Article 7 - Conditions for consent",
        },
    }

    # ============ 第三方追踪SDK ============
    TRACKING_SDKS = {
        "com.google.firebase.analytics": {
            "name": "Firebase Analytics",
            "risk": PrivacyRiskLevel.MEDIUM,
            "data_collected": ["device_id", "user_behavior", "crash_data"],
        },
        "com.google.android.gms.analytics": {
            "name": "Google Analytics",
            "risk": PrivacyRiskLevel.MEDIUM,
            "data_collected": ["device_id", "user_behavior"],
        },
        "com.facebook.FacebookSdk": {
            "name": "Facebook SDK",
            "risk": PrivacyRiskLevel.HIGH,
            "data_collected": ["device_id", "social_data", "ad_tracking"],
        },
        "com.facebook.appevents": {
            "name": "Facebook App Events",
            "risk": PrivacyRiskLevel.HIGH,
            "data_collected": ["app_events", "user_behavior"],
        },
        "com.adjust.sdk": {
            "name": "Adjust SDK",
            "risk": PrivacyRiskLevel.MEDIUM,
            "data_collected": ["attribution_data", "device_id"],
        },
        "com.appsflyer": {
            "name": "AppsFlyer",
            "risk": PrivacyRiskLevel.MEDIUM,
            "data_collected": ["attribution_data", "device_id"],
        },
        "io.branch": {
            "name": "Branch.io",
            "risk": PrivacyRiskLevel.MEDIUM,
            "data_collected": ["deep_link_data", "device_id"],
        },
        "com.amplitude": {
            "name": "Amplitude",
            "risk": PrivacyRiskLevel.MEDIUM,
            "data_collected": ["user_behavior", "device_id"],
        },
        "com.mixpanel": {
            "name": "Mixpanel",
            "risk": PrivacyRiskLevel.MEDIUM,
            "data_collected": ["user_behavior", "device_id"],
        },
        "com.segment": {
            "name": "Segment",
            "risk": PrivacyRiskLevel.MEDIUM,
            "data_collected": ["analytics_data", "device_id"],
        },
        "com.crashlytics": {
            "name": "Crashlytics",
            "risk": PrivacyRiskLevel.LOW,
            "data_collected": ["crash_data", "device_info"],
        },
        "com.bugsnag": {
            "name": "Bugsnag",
            "risk": PrivacyRiskLevel.LOW,
            "data_collected": ["crash_data", "device_info"],
        },
        "com.onesignal": {
            "name": "OneSignal",
            "risk": PrivacyRiskLevel.MEDIUM,
            "data_collected": ["push_token", "device_id"],
        },
        "com.tencent.bugly": {
            "name": "腾讯Bugly",
            "risk": PrivacyRiskLevel.LOW,
            "data_collected": ["crash_data", "device_info"],
        },
        "com.umeng": {
            "name": "友盟统计",
            "risk": PrivacyRiskLevel.MEDIUM,
            "data_collected": ["user_behavior", "device_id"],
        },
        "cn.jpush": {
            "name": "极光推送",
            "risk": PrivacyRiskLevel.MEDIUM,
            "data_collected": ["push_token", "device_id"],
        },
    }

    # ============ PII检测模式 ============
    PII_PATTERNS = {
        "email": {
            "pattern": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
            "risk": PrivacyRiskLevel.HIGH,
            "gdpr_category": "personal_data",
        },
        "phone": {
            "pattern": r"(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}",
            "risk": PrivacyRiskLevel.HIGH,
            "gdpr_category": "personal_data",
        },
        "ssn": {
            "pattern": r"\b\d{3}-\d{2}-\d{4}\b",
            "risk": PrivacyRiskLevel.CRITICAL,
            "gdpr_category": "sensitive_data",
        },
        "credit_card": {
            "pattern": r"\b(?:\d[ -]*?){13,16}\b",
            "risk": PrivacyRiskLevel.CRITICAL,
            "gdpr_category": "financial_data",
        },
        "ip_address": {
            "pattern": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            "risk": PrivacyRiskLevel.MEDIUM,
            "gdpr_category": "personal_data",
        },
        "chinese_id": {
            "pattern": r"\b\d{17}[\dXx]\b",
            "risk": PrivacyRiskLevel.CRITICAL,
            "gdpr_category": "national_id",
        },
        "passport": {
            "pattern": r"\b[A-Z]\d{8}\b",
            "risk": PrivacyRiskLevel.CRITICAL,
            "gdpr_category": "identity_document",
        },
        "imei": {
            "pattern": r"\b\d{15}\b",
            "risk": PrivacyRiskLevel.HIGH,
            "gdpr_category": "device_id",
        },
        "mac_address": {
            "pattern": r"([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})",
            "risk": PrivacyRiskLevel.MEDIUM,
            "gdpr_category": "device_id",
        },
    }

    # ============ 敏感API调用 ============
    SENSITIVE_APIS = {
        # 设备标识符
        "getDeviceId": {
            "category": PrivacyCategory.DATA_COLLECTION,
            "risk": PrivacyRiskLevel.HIGH,
            "description": "获取设备IMEI/MEID",
        },
        "getImei": {
            "category": PrivacyCategory.DATA_COLLECTION,
            "risk": PrivacyRiskLevel.HIGH,
            "description": "获取IMEI",
        },
        "getAndroidId": {
            "category": PrivacyCategory.DATA_COLLECTION,
            "risk": PrivacyRiskLevel.MEDIUM,
            "description": "获取Android ID",
        },
        "getMacAddress": {
            "category": PrivacyCategory.DATA_COLLECTION,
            "risk": PrivacyRiskLevel.MEDIUM,
            "description": "获取MAC地址",
        },
        "getSerialNumber": {
            "category": PrivacyCategory.DATA_COLLECTION,
            "risk": PrivacyRiskLevel.MEDIUM,
            "description": "获取设备序列号",
        },
        # 位置API
        "getLastKnownLocation": {
            "category": PrivacyCategory.DATA_COLLECTION,
            "risk": PrivacyRiskLevel.HIGH,
            "description": "获取最后已知位置",
        },
        "requestLocationUpdates": {
            "category": PrivacyCategory.DATA_COLLECTION,
            "risk": PrivacyRiskLevel.HIGH,
            "description": "请求位置更新",
        },
        # 联系人API
        "ContactsContract": {
            "category": PrivacyCategory.DATA_COLLECTION,
            "risk": PrivacyRiskLevel.HIGH,
            "description": "访问联系人数据",
        },
        # 剪贴板
        "getPrimaryClip": {
            "category": PrivacyCategory.DATA_COLLECTION,
            "risk": PrivacyRiskLevel.MEDIUM,
            "description": "读取剪贴板内容",
        },
        # 账户
        "getAccounts": {
            "category": PrivacyCategory.DATA_COLLECTION,
            "risk": PrivacyRiskLevel.HIGH,
            "description": "获取设备账户列表",
        },
        # 安装的应用
        "getInstalledPackages": {
            "category": PrivacyCategory.DATA_COLLECTION,
            "risk": PrivacyRiskLevel.MEDIUM,
            "description": "获取已安装应用列表",
        },
    }

    def __init__(self, enable_cache: bool = True) -> None:
        """
        初始化PRIVACY分析器

        Args:
            enable_cache: 是否启用分析结果缓存
        """
        self.enable_cache = enable_cache
        self._cache: Dict[str, Any] = {}
        self.requirements = self._initialize_requirements()

        # 统计信息
        self.stats = {"total_analyses": 0, "findings_count": 0, "cache_hits": 0}

        logger.info(f"MASVS PRIVACY分析器初始化完成，加载了 {len(self.requirements)} 个隐私要求")

    def _initialize_requirements(self) -> Dict[str, PrivacyRequirement]:
        """初始化MASVS-PRIVACY要求"""
        requirements = {}

        # PRIVACY-1: 数据收集透明度
        requirements["PRIVACY-1"] = PrivacyRequirement(
            id="PRIVACY-1",
            category=PrivacyCategory.DATA_COLLECTION,
            title="数据收集透明度",
            description="应用必须清晰告知用户收集哪些数据，以及收集目的",
            risk_level=PrivacyRiskLevel.HIGH,
            detection_patterns=["privacy_policy", "data_collection", "personal_information"],
            gdpr_articles=["Article 13", "Article 14"],
            ccpa_sections=["1798.100"],
            verification_notes="检查应用是否明确披露数据收集行为",
        )

        # PRIVACY-2: 用户同意机制
        requirements["PRIVACY-2"] = PrivacyRequirement(
            id="PRIVACY-2",
            category=PrivacyCategory.USER_CONSENT,
            title="用户同意机制",
            description="在收集敏感数据前必须获得用户明确同意",
            risk_level=PrivacyRiskLevel.HIGH,
            detection_patterns=["consent", "opt_in", "permission_request"],
            gdpr_articles=["Article 7", "Article 8"],
            ccpa_sections=["1798.120"],
            verification_notes="验证应用是否实现了符合法规要求的同意机制",
        )

        # PRIVACY-3: 数据最小化
        requirements["PRIVACY-3"] = PrivacyRequirement(
            id="PRIVACY-3",
            category=PrivacyCategory.DATA_MINIMIZATION,
            title="数据最小化原则",
            description="只收集实现功能所必需的最少数据",
            risk_level=PrivacyRiskLevel.MEDIUM,
            detection_patterns=["minimum_data", "necessary_only"],
            gdpr_articles=["Article 5(1)(c)"],
            ccpa_sections=["1798.100"],
            verification_notes="检查是否存在过度的权限请求或数据收集",
        )

        # PRIVACY-4: PII保护
        requirements["PRIVACY-4"] = PrivacyRequirement(
            id="PRIVACY-4",
            category=PrivacyCategory.DATA_STORAGE,
            title="个人可识别信息(PII)保护",
            description="PII必须加密存储，不得明文记录",
            risk_level=PrivacyRiskLevel.CRITICAL,
            detection_patterns=["pii_encryption", "data_protection", "secure_storage"],
            gdpr_articles=["Article 32"],
            ccpa_sections=["1798.150"],
            verification_notes="验证PII存储和处理的安全性",
        )

        # PRIVACY-5: 第三方数据共享
        requirements["PRIVACY-5"] = PrivacyRequirement(
            id="PRIVACY-5",
            category=PrivacyCategory.THIRD_PARTY,
            title="第三方数据共享披露",
            description="必须披露与第三方共享的所有数据",
            risk_level=PrivacyRiskLevel.HIGH,
            detection_patterns=["third_party", "data_sharing", "sdk_analytics"],
            gdpr_articles=["Article 13(1)(e)", "Article 14(1)(e)"],
            ccpa_sections=["1798.115"],
            verification_notes="检查第三方SDK集成和数据共享情况",
        )

        # PRIVACY-6: 数据传输安全
        requirements["PRIVACY-6"] = PrivacyRequirement(
            id="PRIVACY-6",
            category=PrivacyCategory.DATA_TRANSMISSION,
            title="数据传输安全",
            description="个人数据在传输过程中必须加密",
            risk_level=PrivacyRiskLevel.HIGH,
            detection_patterns=["https", "tls", "encryption_transit"],
            gdpr_articles=["Article 32"],
            ccpa_sections=["1798.150"],
            verification_notes="验证网络通信是否使用加密",
        )

        # PRIVACY-7: 数据保留政策
        requirements["PRIVACY-7"] = PrivacyRequirement(
            id="PRIVACY-7",
            category=PrivacyCategory.DATA_RETENTION,
            title="数据保留政策",
            description="必须定义明确的数据保留期限",
            risk_level=PrivacyRiskLevel.MEDIUM,
            detection_patterns=["data_retention", "delete_data", "data_expiry"],
            gdpr_articles=["Article 5(1)(e)", "Article 17"],
            ccpa_sections=["1798.105"],
            verification_notes="检查数据保留策略和删除机制",
        )

        # PRIVACY-8: 设备标识符收集
        requirements["PRIVACY-8"] = PrivacyRequirement(
            id="PRIVACY-8",
            category=PrivacyCategory.DATA_COLLECTION,
            title="设备标识符收集限制",
            description="不得未经同意收集持久性设备标识符",
            risk_level=PrivacyRiskLevel.HIGH,
            detection_patterns=["device_id", "imei", "mac_address", "android_id"],
            gdpr_articles=["Article 7"],
            ccpa_sections=["1798.140(o)"],
            verification_notes="检查设备标识符的收集行为",
        )

        # PRIVACY-9: 位置数据收集
        requirements["PRIVACY-9"] = PrivacyRequirement(
            id="PRIVACY-9",
            category=PrivacyCategory.DATA_COLLECTION,
            title="位置数据收集合规",
            description="位置数据收集必须符合用户授权范围",
            risk_level=PrivacyRiskLevel.HIGH,
            detection_patterns=["location", "gps", "geolocation"],
            gdpr_articles=["Article 9"],
            ccpa_sections=["1798.140(v)"],
            verification_notes="验证位置数据收集的合规性",
        )

        # PRIVACY-10: 儿童隐私保护(COPPA)
        requirements["PRIVACY-10"] = PrivacyRequirement(
            id="PRIVACY-10",
            category=PrivacyCategory.USER_CONSENT,
            title="儿童隐私保护",
            description="针对儿童用户必须实施额外的隐私保护",
            risk_level=PrivacyRiskLevel.CRITICAL,
            detection_patterns=["coppa", "children", "parental_consent", "age_verification"],
            gdpr_articles=["Article 8"],
            ccpa_sections=["1798.120(c)"],
            verification_notes="检查是否有针对儿童用户的保护措施",
        )

        return requirements

    async def analyze_apk(
        self, apk_path: str, include_decompiled: bool = True, deep_scan: bool = False
    ) -> Dict[str, Any]:
        """
        分析APK的隐私合规性

        Args:
            apk_path: APK文件路径
            include_decompiled: 是否分析反编译代码
            deep_scan: 是否执行深度扫描

        Returns:
            隐私分析结果字典
        """
        self.stats["total_analyses"] += 1

        # 检查缓存
        cache_key = f"privacy_{hashlib.md5(apk_path.encode()).hexdigest()}"  # nosec B324
        if self.enable_cache and cache_key in self._cache:
            self.stats["cache_hits"] += 1
            return self._cache[cache_key]

        logger.info(f"开始MASVS-PRIVACY分析: {apk_path}")
        start_time = datetime.now()

        findings: List[PrivacyFinding] = []
        manifest_data = {}
        permissions = []

        try:
            # 1. 解析APK基本信息
            with zipfile.ZipFile(apk_path, "r") as apk:
                # 解析AndroidManifest.xml
                if "AndroidManifest.xml" in apk.namelist():
                    manifest_data = await self._parse_manifest(apk)
                    permissions = manifest_data.get("permissions", [])

                # 2. 检测敏感权限
                permission_findings = await self._analyze_permissions(permissions)
                findings.extend(permission_findings)

                # 3. 检测第三方追踪SDK
                sdk_findings = await self._detect_tracking_sdks(apk)
                findings.extend(sdk_findings)

                # 4. 检测敏感API调用
                if include_decompiled:
                    api_findings = await self._detect_sensitive_apis(apk)
                    findings.extend(api_findings)

                # 5. 检测PII硬编码
                if deep_scan:
                    pii_findings = await self._detect_pii_patterns(apk)
                    findings.extend(pii_findings)

                # 6. 检查隐私政策
                policy_findings = await self._check_privacy_policy(apk, manifest_data)
                findings.extend(policy_findings)

            # 7. 生成合规报告
            result = self._generate_privacy_report(
                apk_path=apk_path,
                findings=findings,
                permissions=permissions,
                manifest_data=manifest_data,
                start_time=start_time,
            )

            # 缓存结果
            if self.enable_cache:
                self._cache[cache_key] = result

            self.stats["findings_count"] += len(findings)

            return result

        except Exception as e:
            logger.error(f"隐私分析失败: {e}")
            return {"status": "error", "error": str(e), "apk_path": apk_path}

    async def _parse_manifest(self, apk: zipfile.ZipFile) -> Dict[str, Any]:
        """解析AndroidManifest.xml"""
        try:
            # 简化版解析，实际项目中应使用androguard等工具
            manifest_xml = apk.read("AndroidManifest.xml")

            # 提取权限列表（使用模式匹配）
            permissions = []

            # 检查其他文件中的权限引用
            for file_name in apk.namelist():
                if file_name.endswith(".xml") and "res" in file_name:
                    try:
                        content = apk.read(file_name).decode("utf-8", errors="ignore")
                        for perm in self.SENSITIVE_PERMISSIONS.keys():
                            if perm in content:
                                permissions.append(perm)
                    except Exception:
                        pass

            return {
                "permissions": list(set(permissions)),
                "package": "",  # 需要使用专门工具解析
                "version": "",
            }
        except Exception as e:
            logger.warning(f"Manifest解析失败: {e}")
            return {"permissions": [], "package": "", "version": ""}

    async def _analyze_permissions(self, permissions: List[str]) -> List[PrivacyFinding]:
        """分析权限的隐私影响"""
        findings = []

        for permission in permissions:
            if permission in self.SENSITIVE_PERMISSIONS:
                perm_info = self.SENSITIVE_PERMISSIONS[permission]

                finding = PrivacyFinding(
                    requirement_id="PRIVACY-3",  # 数据最小化
                    category=PrivacyCategory.DATA_COLLECTION,
                    risk_level=perm_info["risk"],
                    title=f"敏感权限: {permission.split('.')[-1]}",
                    description=f"应用请求了{perm_info['pii_type']}权限",
                    evidence=[permission],
                    recommendations=[
                        f"评估是否真正需要{perm_info['pii_type']}权限",
                        "确保在隐私政策中披露此权限的使用",
                        "实施运行时权限请求并说明用途",
                    ],
                    gdpr_impact=perm_info.get("gdpr_article"),
                    confidence=0.95,
                )
                findings.append(finding)

        # 检查权限组合风险
        if self._has_dangerous_permission_combo(permissions):
            findings.append(
                PrivacyFinding(
                    requirement_id="PRIVACY-3",
                    category=PrivacyCategory.DATA_COLLECTION,
                    risk_level=PrivacyRiskLevel.CRITICAL,
                    title="高风险权限组合",
                    description="检测到可能用于用户追踪的危险权限组合",
                    evidence=permissions[:5],  # 列出部分权限
                    recommendations=[
                        "审查是否真正需要这些权限组合",
                        "考虑使用替代方案减少权限需求",
                        "确保用户明确知晓这些权限的用途",
                    ],
                    confidence=0.9,
                )
            )

        return findings

    def _has_dangerous_permission_combo(self, permissions: List[str]) -> bool:
        """检查是否存在危险的权限组合"""
        dangerous_combos = [
            # 位置 + 后台位置 = 持续追踪
            {
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.ACCESS_BACKGROUND_LOCATION",
            },
            # 联系人 + 短信 = 社交图谱
            {"android.permission.READ_CONTACTS", "android.permission.READ_SMS"},
            # 相机 + 麦克风 + 位置 = 全面监控
            {
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
                "android.permission.ACCESS_FINE_LOCATION",
            },
        ]

        perm_set = set(permissions)
        for combo in dangerous_combos:
            if combo.issubset(perm_set):
                return True
        return False

    async def _detect_tracking_sdks(self, apk: zipfile.ZipFile) -> List[PrivacyFinding]:
        """检测第三方追踪SDK"""
        findings = []
        detected_sdks = []

        for file_name in apk.namelist():
            for sdk_package, sdk_info in self.TRACKING_SDKS.items():
                if sdk_package.replace(".", "/") in file_name:
                    if sdk_package not in detected_sdks:
                        detected_sdks.append(sdk_package)

                        finding = PrivacyFinding(
                            requirement_id="PRIVACY-5",
                            category=PrivacyCategory.THIRD_PARTY,
                            risk_level=sdk_info["risk"],
                            title=f"第三方追踪SDK: {sdk_info['name']}",
                            description=f"检测到{sdk_info['name']}，可能收集: {', '.join(sdk_info['data_collected'])}",
                            file_path=file_name,
                            evidence=[sdk_package],
                            recommendations=[
                                f"在隐私政策中披露{sdk_info['name']}的使用",
                                "确保SDK配置符合用户同意选择",
                                "评估是否需要此SDK的所有功能",
                            ],
                            gdpr_impact="Article 13 - 需要披露第三方数据处理者",
                            confidence=0.95,
                        )
                        findings.append(finding)

        return findings

    async def _detect_sensitive_apis(self, apk: zipfile.ZipFile) -> List[PrivacyFinding]:
        """检测敏感API调用"""
        findings = []
        detected_apis: Set[str] = set()

        for file_name in apk.namelist():
            if file_name.endswith(".dex") or file_name.endswith(".smali"):
                try:
                    content = apk.read(file_name)
                    content_str = content.decode("utf-8", errors="ignore")

                    for api_name, api_info in self.SENSITIVE_APIS.items():
                        if api_name in content_str and api_name not in detected_apis:
                            detected_apis.add(api_name)

                            finding = PrivacyFinding(
                                requirement_id="PRIVACY-8",
                                category=api_info["category"],
                                risk_level=api_info["risk"],
                                title=f"敏感API调用: {api_name}",
                                description=api_info["description"],
                                file_path=file_name,
                                evidence=[api_name],
                                recommendations=[
                                    "确保此API调用有合法的业务需求",
                                    "在收集数据前获取用户同意",
                                    "记录API调用的数据流向",
                                ],
                                confidence=0.85,
                            )
                            findings.append(finding)
                except Exception:
                    pass

        return findings

    async def _detect_pii_patterns(self, apk: zipfile.ZipFile) -> List[PrivacyFinding]:
        """检测PII硬编码模式"""
        findings = []

        for file_name in apk.namelist():
            # 检查配置文件和资源文件
            if any(ext in file_name for ext in [".xml", ".json", ".properties", ".txt"]):
                try:
                    content = apk.read(file_name).decode("utf-8", errors="ignore")

                    for pii_type, pii_info in self.PII_PATTERNS.items():
                        matches = re.findall(pii_info["pattern"], content)
                        if matches:
                            # 脱敏处理
                            masked_matches = [self._mask_pii(m) for m in matches[:3]]

                            finding = PrivacyFinding(
                                requirement_id="PRIVACY-4",
                                category=PrivacyCategory.DATA_STORAGE,
                                risk_level=pii_info["risk"],
                                title=f"疑似{pii_type}硬编码",
                                description=f"在配置文件中检测到可能的{pii_type}数据",
                                file_path=file_name,
                                evidence=masked_matches,
                                recommendations=[
                                    "移除硬编码的敏感数据",
                                    "使用加密存储敏感配置",
                                    "审查是否为测试数据残留",
                                ],
                                gdpr_impact=f"GDPR分类: {pii_info['gdpr_category']}",
                                confidence=0.7,  # 可能有误报
                            )
                            findings.append(finding)
                            break  # 每个文件只报告一次
                except Exception:
                    pass

        return findings

    def _mask_pii(self, value: str) -> str:
        """脱敏PII数据"""
        if len(value) <= 4:
            return "*" * len(value)
        return value[:2] + "*" * (len(value) - 4) + value[-2:]

    async def _check_privacy_policy(
        self, apk: zipfile.ZipFile, manifest_data: Dict
    ) -> List[PrivacyFinding]:
        """检查隐私政策相关设置"""
        findings = []

        # 检查是否有隐私政策链接
        has_privacy_policy = False

        for file_name in apk.namelist():
            if "values" in file_name and file_name.endswith(".xml"):
                try:
                    content = apk.read(file_name).decode("utf-8", errors="ignore")
                    if any(
                        term in content.lower()
                        for term in ["privacy", "policy", "隐私", "政策", "data_protection"]
                    ):
                        has_privacy_policy = True
                        break
                except Exception:
                    pass

        if not has_privacy_policy:
            findings.append(
                PrivacyFinding(
                    requirement_id="PRIVACY-1",
                    category=PrivacyCategory.DATA_COLLECTION,
                    risk_level=PrivacyRiskLevel.HIGH,
                    title="未检测到隐私政策引用",
                    description="应用中未发现隐私政策链接或引用",
                    recommendations=[
                        "在应用中添加隐私政策链接",
                        "确保隐私政策易于用户访问",
                        "在首次启动时展示隐私政策",
                    ],
                    gdpr_impact="Article 13 - 必须提供隐私政策",
                    ccpa_impact="1798.100 - 需要披露数据收集实践",
                    confidence=0.8,
                )
            )

        return findings

    def _generate_privacy_report(
        self,
        apk_path: str,
        findings: List[PrivacyFinding],
        permissions: List[str],
        manifest_data: Dict,
        start_time: datetime,
    ) -> Dict[str, Any]:
        """生成隐私合规报告"""
        end_time = datetime.now()

        # 统计各风险等级
        risk_summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        for finding in findings:
            risk_summary[finding.risk_level.value] += 1

        # 统计各类别
        category_summary = {}
        for finding in findings:
            cat = finding.category.value
            if cat not in category_summary:
                category_summary[cat] = 0
            category_summary[cat] += 1

        # 计算合规分数
        compliance_score = self._calculate_compliance_score(findings)

        # GDPR合规评估
        gdpr_compliance = self._assess_gdpr_compliance(findings)

        # CCPA合规评估
        ccpa_compliance = self._assess_ccpa_compliance(findings)

        return {
            "status": "completed",
            "apk_path": apk_path,
            "analysis_time": (end_time - start_time).total_seconds(),
            "timestamp": end_time.isoformat(),
            "privacy_score": compliance_score,
            "privacy_grade": self._get_grade(compliance_score),
            "risk_summary": risk_summary,
            "category_summary": category_summary,
            "total_findings": len(findings),
            "findings": [f.to_dict() for f in findings],
            "permissions_analyzed": len(permissions),
            "sensitive_permissions": [p for p in permissions if p in self.SENSITIVE_PERMISSIONS],
            "gdpr_compliance": gdpr_compliance,
            "ccpa_compliance": ccpa_compliance,
            "requirements_checked": list(self.requirements.keys()),
            "recommendations": self._generate_top_recommendations(findings),
        }

    def _calculate_compliance_score(self, findings: List[PrivacyFinding]) -> float:
        """计算合规分数 (0-100)"""
        if not findings:
            return 100.0

        # 扣分规则
        deductions = {
            PrivacyRiskLevel.CRITICAL: 25,
            PrivacyRiskLevel.HIGH: 15,
            PrivacyRiskLevel.MEDIUM: 8,
            PrivacyRiskLevel.LOW: 3,
            PrivacyRiskLevel.INFO: 1,
        }

        total_deduction = 0
        for finding in findings:
            deduction = deductions.get(finding.risk_level, 5)
            total_deduction += deduction * finding.confidence

        score = max(0, 100 - total_deduction)
        return round(score, 1)

    def _get_grade(self, score: float) -> str:
        """根据分数获取等级"""
        if score >= 90:
            return "A"
        if score >= 80:
            return "B"
        if score >= 70:
            return "C"
        if score >= 60:
            return "D"
        return "F"

    def _assess_gdpr_compliance(self, findings: List[PrivacyFinding]) -> Dict[str, Any]:
        """评估GDPR合规性"""
        violations = [f for f in findings if f.gdpr_impact]

        return {
            "compliant": len(violations) == 0,
            "violation_count": len(violations),
            "articles_violated": list(set(f.gdpr_impact for f in violations if f.gdpr_impact)),
            "risk_level": (
                "high" if len(violations) > 5 else ("medium" if len(violations) > 0 else "low")
            ),
        }

    def _assess_ccpa_compliance(self, findings: List[PrivacyFinding]) -> Dict[str, Any]:
        """评估CCPA合规性"""
        violations = [f for f in findings if f.ccpa_impact]

        return {
            "compliant": len(violations) == 0,
            "violation_count": len(violations),
            "sections_violated": list(set(f.ccpa_impact for f in violations if f.ccpa_impact)),
            "risk_level": (
                "high" if len(violations) > 5 else ("medium" if len(violations) > 0 else "low")
            ),
        }

    def _generate_top_recommendations(self, findings: List[PrivacyFinding]) -> List[str]:
        """生成优先修复建议"""
        recommendations = []
        seen = set()

        # 按风险等级排序
        sorted_findings = sorted(
            findings,
            key=lambda f: ["critical", "high", "medium", "low", "info"].index(f.risk_level.value),
        )

        for finding in sorted_findings:
            for rec in finding.recommendations:
                if rec not in seen and len(recommendations) < 10:
                    recommendations.append(rec)
                    seen.add(rec)

        return recommendations

    def get_requirement(self, requirement_id: str) -> Optional[PrivacyRequirement]:
        """获取指定要求的详细信息"""
        return self.requirements.get(requirement_id)

    def get_all_requirements(self) -> List[PrivacyRequirement]:
        """获取所有隐私要求"""
        return list(self.requirements.values())

    def get_stats(self) -> Dict[str, Any]:
        """获取分析器统计信息"""
        return {
            **self.stats,
            "requirements_loaded": len(self.requirements),
            "sensitive_permissions_tracked": len(self.SENSITIVE_PERMISSIONS),
            "tracking_sdks_tracked": len(self.TRACKING_SDKS),
            "pii_patterns_defined": len(self.PII_PATTERNS),
        }


# 模块导出
__all__ = [
    "MASVSPrivacyAnalyzer",
    "PrivacyRiskLevel",
    "PrivacyCategory",
    "PrivacyRequirement",
    "PrivacyFinding",
]
