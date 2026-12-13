#!/usr/bin/env python3
"""
MASVS 2.1 STORAGE 存储安全分析器
Innora-Sentinel MASVS-STORAGE类别实现

实现OWASP MASVS 2.1中MASVS-STORAGE类别的安全检测
涵盖数据存储、日志、备份、剪贴板等安全验证

参考来源:
- https://mas.owasp.org/MASVS/
- OWASP Mobile Application Security Verification Standard 2.1
- Android安全最佳实践
"""

import hashlib
import logging
import re
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


class RiskLevel(Enum):
    """存储风险等级"""

    CRITICAL = "critical"  # 严重风险
    HIGH = "high"  # 高风险
    MEDIUM = "medium"  # 中等风险
    LOW = "low"  # 低风险
    INFO = "info"  # 信息性


class StorageCategory(Enum):
    """MASVS-STORAGE子类别"""

    CREDENTIAL_STORAGE = "credential-storage"  # 凭证存储
    SENSITIVE_DATA = "sensitive-data"  # 敏感数据
    LOGGING = "logging"  # 日志泄露
    CLIPBOARD = "clipboard"  # 剪贴板泄露
    BACKUP = "backup"  # 备份安全
    KEYBOARD_CACHE = "keyboard-cache"  # 键盘缓存
    EXTERNAL_STORAGE = "external-storage"  # 外部存储
    SHARED_PREFS = "shared-prefs"  # SharedPreferences


@dataclass
class StorageRequirement:
    """MASVS-STORAGE要求定义"""

    id: str  # 要求ID (如 STORAGE-1)
    category: StorageCategory  # 所属类别
    title: str  # 要求标题
    description: str  # 详细描述
    risk_level: RiskLevel  # 默认风险等级
    detection_patterns: List[str] = field(default_factory=list)  # 检测模式
    verification_notes: str = ""  # 验证说明


@dataclass
class StorageFinding:
    """存储安全问题发现"""

    requirement_id: str  # 违反的要求ID
    category: StorageCategory  # 问题类别
    risk_level: RiskLevel  # 风险等级
    title: str  # 问题标题
    description: str  # 问题描述
    file_path: Optional[str] = None  # 相关文件
    line_number: Optional[int] = None  # 代码行号
    evidence: List[str] = field(default_factory=list)  # 证据
    recommendations: List[str] = field(default_factory=list)  # 修复建议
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
            "confidence": self.confidence,
        }


class MASVSStorageAnalyzer:
    """
    MASVS 2.1 STORAGE存储安全分析器

    实现OWASP MASVS 2.1中MASVS-STORAGE类别的完整检测

    功能:
    - 硬编码凭证检测
    - 外部存储安全检查
    - 日志泄露检测
    - 备份配置验证
    - 键盘缓存分析
    - 剪贴板安全检查
    - SharedPreferences安全验证
    - 数据库加密检查

    使用示例:
        analyzer = MASVSStorageAnalyzer()
        result = analyzer.analyze("/path/to/app.apk")
        print(f"存储风险: {result['risk_summary']}")
    """

    # ============ 敏感数据模式 ============
    CREDENTIAL_PATTERNS = {
        "api_key": {
            "pattern": r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\']([a-zA-Z0-9_\-]{20,})["\']',
            "risk": RiskLevel.CRITICAL,
            "description": "API密钥硬编码",
        },
        "secret": {
            "pattern": r'(?i)(secret|token)\s*[:=]\s*["\']([a-zA-Z0-9_\-]{20,})["\']',
            "risk": RiskLevel.CRITICAL,
            "description": "密钥/令牌硬编码",
        },
        "password": {
            "pattern": r'(?i)(password|passwd|pwd)\s*[:=]\s*["\']([^"\']{6,})["\']',
            "risk": RiskLevel.CRITICAL,
            "description": "密码硬编码",
        },
        "private_key": {
            "pattern": r"-----BEGIN (RSA|EC|DSA) PRIVATE KEY-----",
            "risk": RiskLevel.CRITICAL,
            "description": "私钥硬编码",
        },
        "aws_key": {
            "pattern": r'(?i)aws[_-]?access[_-]?key[_-]?id\s*[:=]\s*["\']([A-Z0-9]{20})["\']',
            "risk": RiskLevel.CRITICAL,
            "description": "AWS访问密钥",
        },
        "jwt": {
            "pattern": r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}",
            "risk": RiskLevel.HIGH,
            "description": "JWT令牌硬编码",
        },
        "oauth_token": {
            "pattern": r'(?i)(oauth|bearer)[_-]?token\s*[:=]\s*["\']([a-zA-Z0-9_\-]{20,})["\']',
            "risk": RiskLevel.HIGH,
            "description": "OAuth令牌硬编码",
        },
    }

    # ============ 外部存储API ============
    EXTERNAL_STORAGE_APIS = {
        "getExternalStorageDirectory": {
            "risk": RiskLevel.HIGH,
            "description": "使用外部存储根目录",
        },
        "getExternalStoragePublicDirectory": {
            "risk": RiskLevel.MEDIUM,
            "description": "使用外部公共目录",
        },
        "getExternalFilesDir": {"risk": RiskLevel.MEDIUM, "description": "使用应用外部文件目录"},
        "getExternalCacheDir": {"risk": RiskLevel.LOW, "description": "使用外部缓存目录"},
        "MediaStore": {"risk": RiskLevel.MEDIUM, "description": "使用MediaStore存储"},
    }

    # ============ 日志API ============
    LOGGING_APIS = {
        "Log.d": {"level": "debug", "risk": RiskLevel.MEDIUM},
        "Log.v": {"level": "verbose", "risk": RiskLevel.MEDIUM},
        "Log.i": {"level": "info", "risk": RiskLevel.LOW},
        "Log.w": {"level": "warning", "risk": RiskLevel.LOW},
        "Log.e": {"level": "error", "risk": RiskLevel.LOW},
        "System.out.println": {"level": "stdout", "risk": RiskLevel.MEDIUM},
        "printStackTrace": {"level": "error", "risk": RiskLevel.MEDIUM},
    }

    # ============ 敏感变量名模式 ============
    SENSITIVE_VAR_PATTERNS = [
        r"(?i)(password|passwd|pwd)",
        r"(?i)(token|secret|key)",
        r"(?i)(credit|card|cvv)",
        r"(?i)(ssn|social)",
        r"(?i)(pin|otp)",
        r"(?i)(username|email)",
        r"(?i)(private|confidential)",
    ]

    # ============ 剪贴板API ============
    CLIPBOARD_APIS = {
        "ClipboardManager": {"risk": RiskLevel.MEDIUM, "description": "使用剪贴板管理器"},
        "setPrimaryClip": {"risk": RiskLevel.MEDIUM, "description": "设置剪贴板内容"},
        "getPrimaryClip": {"risk": RiskLevel.MEDIUM, "description": "读取剪贴板内容"},
    }

    # ============ SharedPreferences模式 ============
    SHARED_PREFS_PATTERNS = {
        "MODE_WORLD_READABLE": {
            "risk": RiskLevel.CRITICAL,
            "description": "使用全局可读模式(已弃用)",
        },
        "MODE_WORLD_WRITEABLE": {
            "risk": RiskLevel.CRITICAL,
            "description": "使用全局可写模式(已弃用)",
        },
        "MODE_PRIVATE": {"risk": RiskLevel.INFO, "description": "使用私有模式(推荐)"},
    }

    # ============ 数据库API ============
    DATABASE_APIS = {
        "SQLiteDatabase": {"risk": RiskLevel.MEDIUM, "description": "使用SQLite数据库"},
        "openOrCreateDatabase": {"risk": RiskLevel.MEDIUM, "description": "创建/打开数据库"},
        "SQLCipher": {"risk": RiskLevel.INFO, "description": "使用SQLCipher加密(推荐)"},
        "EncryptedSharedPreferences": {
            "risk": RiskLevel.INFO,
            "description": "使用加密SharedPreferences(推荐)",
        },
    }

    def __init__(self, enable_cache: bool = True) -> None:
        """
        初始化STORAGE分析器

        Args:
            enable_cache: 是否启用分析结果缓存
        """
        self.enable_cache = enable_cache
        self._cache: Dict[str, Any] = {}
        self.requirements = self._initialize_requirements()

        # 统计信息
        self.stats = {"total_analyses": 0, "findings_count": 0, "cache_hits": 0}

        logger.info(f"MASVS STORAGE分析器初始化完成，加载了 {len(self.requirements)} 个存储要求")

    def _initialize_requirements(self) -> Dict[str, StorageRequirement]:
        """初始化MASVS-STORAGE要求"""
        requirements = {}

        # STORAGE-1: 凭证不应硬编码
        requirements["STORAGE-1"] = StorageRequirement(
            id="STORAGE-1",
            category=StorageCategory.CREDENTIAL_STORAGE,
            title="凭证不应硬编码在源码中",
            description="API密钥、密码、令牌等凭证不应以明文形式硬编码",
            risk_level=RiskLevel.CRITICAL,
            detection_patterns=["api_key", "password", "secret", "token"],
            verification_notes="检测源码和资源文件中的硬编码凭证",
        )

        # STORAGE-2: 敏感数据不应存储在外部存储
        requirements["STORAGE-2"] = StorageRequirement(
            id="STORAGE-2",
            category=StorageCategory.EXTERNAL_STORAGE,
            title="敏感数据不应存储在外部存储",
            description="敏感数据应存储在应用私有目录，不应使用外部存储",
            risk_level=RiskLevel.HIGH,
            detection_patterns=["getExternalStorageDirectory", "getExternalFilesDir"],
            verification_notes="检测外部存储API的使用",
        )

        # STORAGE-3: 日志不应包含敏感信息
        requirements["STORAGE-3"] = StorageRequirement(
            id="STORAGE-3",
            category=StorageCategory.LOGGING,
            title="日志不应包含敏感信息",
            description="日志输出不应包含密码、令牌等敏感数据",
            risk_level=RiskLevel.HIGH,
            detection_patterns=["Log.d", "Log.v", "System.out.println"],
            verification_notes="检测日志API调用和敏感变量打印",
        )

        # STORAGE-4: 应用不应允许明文备份
        requirements["STORAGE-4"] = StorageRequirement(
            id="STORAGE-4",
            category=StorageCategory.BACKUP,
            title="应用不应允许明文备份",
            description="AndroidManifest中应设置allowBackup=false或使用加密备份",
            risk_level=RiskLevel.HIGH,
            detection_patterns=["allowBackup"],
            verification_notes="检查AndroidManifest.xml中的备份配置",
        )

        # STORAGE-5: 键盘缓存应对敏感输入禁用
        requirements["STORAGE-5"] = StorageRequirement(
            id="STORAGE-5",
            category=StorageCategory.KEYBOARD_CACHE,
            title="键盘缓存应对敏感输入禁用",
            description="密码等敏感输入框应设置inputType禁用自动补全",
            risk_level=RiskLevel.MEDIUM,
            detection_patterns=["EditText", "inputType"],
            verification_notes="检查输入框是否正确配置inputType",
        )

        # STORAGE-6: 剪贴板不应包含敏感数据
        requirements["STORAGE-6"] = StorageRequirement(
            id="STORAGE-6",
            category=StorageCategory.CLIPBOARD,
            title="剪贴板不应包含敏感数据",
            description="密码等敏感数据不应复制到系统剪贴板",
            risk_level=RiskLevel.MEDIUM,
            detection_patterns=["ClipboardManager", "setPrimaryClip"],
            verification_notes="检测剪贴板API的使用",
        )

        # STORAGE-7: SharedPreferences应使用MODE_PRIVATE
        requirements["STORAGE-7"] = StorageRequirement(
            id="STORAGE-7",
            category=StorageCategory.SHARED_PREFS,
            title="SharedPreferences应使用MODE_PRIVATE",
            description="SharedPreferences必须使用MODE_PRIVATE，禁止使用WORLD_READABLE/WRITABLE",
            risk_level=RiskLevel.CRITICAL,
            detection_patterns=["MODE_WORLD_READABLE", "MODE_WORLD_WRITEABLE"],
            verification_notes="检查SharedPreferences的访问模式",
        )

        # STORAGE-8: 数据库应加密存储敏感数据
        requirements["STORAGE-8"] = StorageRequirement(
            id="STORAGE-8",
            category=StorageCategory.SENSITIVE_DATA,
            title="数据库应加密存储敏感数据",
            description="敏感数据应使用SQLCipher等加密数据库存储",
            risk_level=RiskLevel.HIGH,
            detection_patterns=["SQLiteDatabase", "SQLCipher"],
            verification_notes="检查是否使用加密数据库",
        )

        return requirements

    def analyze(self, apk_path: str, decompiled_path: Optional[str] = None) -> Dict[str, Any]:
        """
        分析APK的存储安全性

        Args:
            apk_path: APK文件路径
            decompiled_path: 可选的反编译代码路径

        Returns:
            存储安全分析结果字典
        """
        self.stats["total_analyses"] += 1

        # 检查缓存
        cache_key = f"storage_{hashlib.md5(apk_path.encode()).hexdigest()}"  # nosec B324
        if self.enable_cache and cache_key in self._cache:
            self.stats["cache_hits"] += 1
            return self._cache[cache_key]

        logger.info(f"开始MASVS-STORAGE分析: {apk_path}")
        start_time = datetime.now()

        findings: List[StorageFinding] = []
        manifest_data = {}

        try:
            # 1. 解析APK
            with zipfile.ZipFile(apk_path, "r") as apk:
                # 解析AndroidManifest.xml
                if "AndroidManifest.xml" in apk.namelist():
                    manifest_data = self._parse_manifest_basic(apk)

                # 2. 检测硬编码凭证
                credential_findings = self._check_hardcoded_credentials(apk)
                findings.extend(credential_findings)

                # 3. 检测外部存储使用
                storage_findings = self._check_external_storage(apk)
                findings.extend(storage_findings)

                # 4. 检测日志泄露
                logging_findings = self._check_logging_leaks(apk)
                findings.extend(logging_findings)

                # 5. 检查备份配置
                backup_findings = self._check_backup_config(apk, manifest_data)
                findings.extend(backup_findings)

                # 6. 检查键盘缓存
                keyboard_findings = self._check_keyboard_cache(apk)
                findings.extend(keyboard_findings)

                # 7. 检测剪贴板使用
                clipboard_findings = self._check_clipboard(apk)
                findings.extend(clipboard_findings)

                # 8. 检查SharedPreferences安全
                prefs_findings = self._check_shared_prefs_security(apk)
                findings.extend(prefs_findings)

                # 9. 检查数据库加密
                db_findings = self._check_database_encryption(apk)
                findings.extend(db_findings)

            # 10. 生成报告
            result = self._generate_report(
                apk_path=apk_path,
                findings=findings,
                manifest_data=manifest_data,
                start_time=start_time,
            )

            # 缓存结果
            if self.enable_cache:
                self._cache[cache_key] = result

            self.stats["findings_count"] += len(findings)

            return result

        except Exception as e:
            logger.error(f"存储安全分析失败: {e}", exc_info=True)
            return {"status": "error", "error": str(e), "apk_path": apk_path}

    def _parse_manifest_basic(self, apk: zipfile.ZipFile) -> Dict[str, Any]:
        """基础Manifest解析"""
        try:
            manifest_xml = apk.read("AndroidManifest.xml")
            # 简化版：检查关键字而非完整XML解析
            manifest_str = manifest_xml.decode("utf-8", errors="ignore")

            return {
                "has_backup": "allowBackup" in manifest_str,
                "backup_allowed": 'allowBackup="true"' in manifest_str
                or "allowBackup=true" in manifest_str,
                "has_backup_agent": "backupAgent" in manifest_str,
            }
        except Exception as e:
            logger.warning(f"Manifest解析失败: {e}")
            return {}

    def _check_hardcoded_credentials(self, apk: zipfile.ZipFile) -> List[StorageFinding]:
        """检测硬编码凭证"""
        findings = []
        checked_files = set()

        for file_name in apk.namelist():
            # 检查配置文件、代码文件、资源文件
            if any(
                ext in file_name
                for ext in [".xml", ".json", ".properties", ".smali", ".java", ".txt"]
            ):
                if file_name in checked_files:
                    continue
                checked_files.add(file_name)

                try:
                    content = apk.read(file_name).decode("utf-8", errors="ignore")

                    for cred_type, cred_info in self.CREDENTIAL_PATTERNS.items():
                        matches = re.findall(cred_info["pattern"], content)
                        if matches:
                            # 脱敏处理
                            if isinstance(matches[0], tuple):
                                evidence = [f"{m[0]}=***" for m in matches[:3]]
                            else:
                                evidence = ["***" for _ in matches[:3]]

                            finding = StorageFinding(
                                requirement_id="STORAGE-1",
                                category=StorageCategory.CREDENTIAL_STORAGE,
                                risk_level=cred_info["risk"],
                                title=f"检测到{cred_info['description']}",
                                description=f"在文件中发现硬编码的{cred_type}",
                                file_path=file_name,
                                evidence=evidence,
                                recommendations=[
                                    "移除硬编码的凭证信息",
                                    "使用Android Keystore存储敏感凭证",
                                    "使用加密配置文件或远程配置",
                                    "审查代码确保无测试凭证残留",
                                ],
                                confidence=0.85,
                            )
                            findings.append(finding)
                            break  # 每个文件只报告一次
                except Exception as _e:
                    logger.debug("Non-critical: %s", _e)

        return findings

    def _check_external_storage(self, apk: zipfile.ZipFile) -> List[StorageFinding]:
        """检测外部存储使用"""
        findings = []
        detected_apis: Set[str] = set()

        for file_name in apk.namelist():
            if file_name.endswith((".smali", ".dex", ".java")):
                try:
                    content = apk.read(file_name).decode("utf-8", errors="ignore")

                    for api_name, api_info in self.EXTERNAL_STORAGE_APIS.items():
                        if api_name in content and api_name not in detected_apis:
                            detected_apis.add(api_name)

                            finding = StorageFinding(
                                requirement_id="STORAGE-2",
                                category=StorageCategory.EXTERNAL_STORAGE,
                                risk_level=api_info["risk"],
                                title=f"使用外部存储API: {api_name}",
                                description=api_info["description"],
                                file_path=file_name,
                                evidence=[api_name],
                                recommendations=[
                                    "评估是否真正需要外部存储",
                                    "敏感数据使用内部存储(getFilesDir)",
                                    "外部存储数据应加密",
                                    "使用Scoped Storage (Android 10+)",
                                ],
                                confidence=0.9,
                            )
                            findings.append(finding)
                except Exception as _e:
                    logger.debug("Non-critical: %s", _e)

        return findings

    def _check_logging_leaks(self, apk: zipfile.ZipFile) -> List[StorageFinding]:
        """检测日志泄露"""
        findings = []
        potential_leaks = []

        for file_name in apk.namelist():
            if file_name.endswith((".smali", ".dex", ".java")):
                try:
                    content = apk.read(file_name).decode("utf-8", errors="ignore")
                    lines = content.split("\n")

                    for i, line in enumerate(lines):
                        # 检测日志API调用
                        for log_api in self.LOGGING_APIS.keys():
                            if log_api in line:
                                # 检查是否打印敏感变量
                                for var_pattern in self.SENSITIVE_VAR_PATTERNS:
                                    # 简化检测：检查日志语句附近是否有敏感变量名
                                    context_lines = "\n".join(
                                        lines[max(0, i - 2) : min(len(lines), i + 3)]
                                    )
                                    if re.search(var_pattern, context_lines):
                                        potential_leaks.append(
                                            {
                                                "file": file_name,
                                                "line": i + 1,
                                                "api": log_api,
                                                "context": line.strip()[:100],
                                            }
                                        )
                                        break
                                break
                except Exception as _e:
                    logger.debug("Non-critical: %s", _e)

        # 生成发现
        if potential_leaks:
            # 按文件分组
            files_with_leaks = set(leak["file"] for leak in potential_leaks)

            for file_path in files_with_leaks:
                file_leaks = [l for l in potential_leaks if l["file"] == file_path]
                apis_used = list(set(l["api"] for l in file_leaks))

                finding = StorageFinding(
                    requirement_id="STORAGE-3",
                    category=StorageCategory.LOGGING,
                    risk_level=RiskLevel.HIGH,
                    title="疑似日志泄露敏感信息",
                    description=f"检测到{len(file_leaks)}处可能泄露敏感变量的日志调用",
                    file_path=file_path,
                    evidence=apis_used,
                    recommendations=[
                        "移除生产环境的调试日志",
                        "使用ProGuard/R8移除日志语句",
                        "避免打印密码、令牌等敏感数据",
                        "使用日志脱敏工具",
                    ],
                    confidence=0.7,  # 可能有误报
                )
                findings.append(finding)

        return findings

    def _check_backup_config(
        self, apk: zipfile.ZipFile, manifest_data: Dict
    ) -> List[StorageFinding]:
        """检查备份配置"""
        findings = []

        if manifest_data.get("backup_allowed", False):
            finding = StorageFinding(
                requirement_id="STORAGE-4",
                category=StorageCategory.BACKUP,
                risk_level=RiskLevel.HIGH,
                title="允许明文备份(allowBackup=true)",
                description="应用允许通过adb backup进行明文备份，可能泄露敏感数据",
                file_path="AndroidManifest.xml",
                evidence=['allowBackup="true"'],
                recommendations=[
                    '设置allowBackup="false"禁用备份',
                    "或使用BackupAgent实现加密备份",
                    "或使用android:fullBackupContent排除敏感文件",
                    "确保备份不包含密钥、令牌等敏感数据",
                ],
                confidence=0.95,
            )
            findings.append(finding)
        elif not manifest_data.get("has_backup"):
            # 未明确配置(默认允许备份)
            finding = StorageFinding(
                requirement_id="STORAGE-4",
                category=StorageCategory.BACKUP,
                risk_level=RiskLevel.MEDIUM,
                title="未明确禁用备份",
                description="AndroidManifest未配置allowBackup，默认允许备份",
                file_path="AndroidManifest.xml",
                evidence=["allowBackup未配置"],
                recommendations=['显式设置allowBackup="false"', "或实施加密备份策略"],
                confidence=0.8,
            )
            findings.append(finding)

        return findings

    def _check_keyboard_cache(self, apk: zipfile.ZipFile) -> List[StorageFinding]:
        """检查键盘缓存配置"""
        findings = []
        suspicious_inputs = []

        for file_name in apk.namelist():
            if file_name.endswith(".xml") and "layout" in file_name:
                try:
                    content = apk.read(file_name).decode("utf-8", errors="ignore")

                    # 检测EditText控件
                    if "EditText" in content:
                        # 检查是否有密码相关hint但未设置正确的inputType
                        if any(
                            keyword in content.lower()
                            for keyword in ["password", "pwd", "pin", "otp", "密码"]
                        ):
                            if "textPassword" not in content and "numberPassword" not in content:
                                suspicious_inputs.append(file_name)
                except Exception as _e:
                    logger.debug("Non-critical: %s", _e)

        if suspicious_inputs:
            finding = StorageFinding(
                requirement_id="STORAGE-5",
                category=StorageCategory.KEYBOARD_CACHE,
                risk_level=RiskLevel.MEDIUM,
                title="敏感输入框未禁用键盘缓存",
                description=f"检测到{len(suspicious_inputs)}个疑似密码输入框未设置正确的inputType",
                evidence=suspicious_inputs[:5],
                recommendations=[
                    '为密码输入框设置inputType="textPassword"',
                    '为数字密码设置inputType="numberPassword"',
                    '设置android:inputType="textNoSuggestions"禁用自动补全',
                    "对所有敏感输入禁用键盘缓存",
                ],
                confidence=0.65,  # 基于启发式检测
            )
            findings.append(finding)

        return findings

    def _check_clipboard(self, apk: zipfile.ZipFile) -> List[StorageFinding]:
        """检测剪贴板使用"""
        findings = []
        detected_apis: Set[str] = set()

        for file_name in apk.namelist():
            if file_name.endswith((".smali", ".dex", ".java")):
                try:
                    content = apk.read(file_name).decode("utf-8", errors="ignore")

                    for api_name, api_info in self.CLIPBOARD_APIS.items():
                        if api_name in content and api_name not in detected_apis:
                            detected_apis.add(api_name)

                            finding = StorageFinding(
                                requirement_id="STORAGE-6",
                                category=StorageCategory.CLIPBOARD,
                                risk_level=api_info["risk"],
                                title=f"检测到剪贴板API: {api_name}",
                                description=api_info["description"],
                                file_path=file_name,
                                evidence=[api_name],
                                recommendations=[
                                    "避免将密码复制到剪贴板",
                                    "使用setPrimaryClip时审查数据敏感性",
                                    "考虑使用ClipData.newRawUri替代明文",
                                    "敏感操作后清空剪贴板",
                                ],
                                confidence=0.75,
                            )
                            findings.append(finding)
                except Exception as _e:
                    logger.debug("Non-critical: %s", _e)

        return findings

    def _check_shared_prefs_security(self, apk: zipfile.ZipFile) -> List[StorageFinding]:
        """检查SharedPreferences安全"""
        findings = []
        detected_modes: Set[str] = set()
        has_encryption = False

        for file_name in apk.namelist():
            if file_name.endswith((".smali", ".dex", ".java")):
                try:
                    content = apk.read(file_name).decode("utf-8", errors="ignore")

                    # 检查危险模式
                    for mode_name, mode_info in self.SHARED_PREFS_PATTERNS.items():
                        if mode_name in content and mode_name not in detected_modes:
                            detected_modes.add(mode_name)

                            if mode_info["risk"] == RiskLevel.CRITICAL:
                                finding = StorageFinding(
                                    requirement_id="STORAGE-7",
                                    category=StorageCategory.SHARED_PREFS,
                                    risk_level=mode_info["risk"],
                                    title=f"使用危险的SharedPreferences模式: {mode_name}",
                                    description=mode_info["description"],
                                    file_path=file_name,
                                    evidence=[mode_name],
                                    recommendations=[
                                        "禁止使用MODE_WORLD_READABLE/WRITEABLE",
                                        "使用MODE_PRIVATE确保数据私有",
                                        "迁移到EncryptedSharedPreferences",
                                        "审查所有SharedPreferences用法",
                                    ],
                                    confidence=0.95,
                                )
                                findings.append(finding)

                    # 检查是否使用加密
                    if "EncryptedSharedPreferences" in content:
                        has_encryption = True
                except Exception as _e:
                    logger.debug("Non-critical: %s", _e)

        # 如果没有使用加密SharedPreferences，给出建议
        if not has_encryption and not findings:
            finding = StorageFinding(
                requirement_id="STORAGE-7",
                category=StorageCategory.SHARED_PREFS,
                risk_level=RiskLevel.MEDIUM,
                title="未使用加密SharedPreferences",
                description="建议对敏感数据使用EncryptedSharedPreferences",
                evidence=["未检测到EncryptedSharedPreferences"],
                recommendations=[
                    "使用Jetpack Security库的EncryptedSharedPreferences",
                    "为敏感配置数据实施加密",
                    "定期审查SharedPreferences存储内容",
                ],
                confidence=0.6,
            )
            findings.append(finding)

        return findings

    def _check_database_encryption(self, apk: zipfile.ZipFile) -> List[StorageFinding]:
        """检查数据库加密"""
        findings = []
        has_sqlite = False
        has_sqlcipher = False

        for file_name in apk.namelist():
            if file_name.endswith((".smali", ".dex", ".java")):
                try:
                    content = apk.read(file_name).decode("utf-8", errors="ignore")

                    for api_name, api_info in self.DATABASE_APIS.items():
                        if api_name in content:
                            if api_name in ["SQLiteDatabase", "openOrCreateDatabase"]:
                                has_sqlite = True
                            elif api_name == "SQLCipher":
                                has_sqlcipher = True
                except Exception as _e:
                    logger.debug("Non-critical: %s", _e)

        # 如果使用了SQLite但没有加密
        if has_sqlite and not has_sqlcipher:
            finding = StorageFinding(
                requirement_id="STORAGE-8",
                category=StorageCategory.SENSITIVE_DATA,
                risk_level=RiskLevel.HIGH,
                title="数据库未使用加密",
                description="检测到SQLite数据库使用，但未发现SQLCipher等加密方案",
                evidence=["SQLiteDatabase"],
                recommendations=[
                    "使用SQLCipher加密数据库",
                    "或使用Room Persistence Library的加密支持",
                    "确保敏感数据在存储前加密",
                    "实施密钥管理策略",
                ],
                confidence=0.7,
            )
            findings.append(finding)

        return findings

    def _generate_report(
        self,
        apk_path: str,
        findings: List[StorageFinding],
        manifest_data: Dict,
        start_time: datetime,
    ) -> Dict[str, Any]:
        """生成存储安全报告"""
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

        # 统计已检查和通过的要求
        checked_requirements = list(self.requirements.keys())
        violated_requirements = set(f.requirement_id for f in findings)
        passed_requirements = [r for r in checked_requirements if r not in violated_requirements]

        return {
            "status": "completed",
            "apk_path": apk_path,
            "analysis_time": (end_time - start_time).total_seconds(),
            "timestamp": end_time.isoformat(),
            "compliance_score": compliance_score,
            "storage_grade": self._get_grade(compliance_score),
            "summary": {
                "total_findings": len(findings),
                "critical_findings": risk_summary["critical"],
                "high_findings": risk_summary["high"],
                "medium_findings": risk_summary["medium"],
                "passed_requirements": len(passed_requirements),
                "failed_requirements": len(violated_requirements),
                "checked_requirements": len(checked_requirements),
            },
            "risk_summary": risk_summary,
            "category_summary": category_summary,
            "findings": [f.to_dict() for f in findings],
            "checked_requirements": checked_requirements,
            "passed_requirements": passed_requirements,
            "manifest_analysis": manifest_data,
            "recommendations": self._generate_top_recommendations(findings),
        }

    def _calculate_compliance_score(self, findings: List[StorageFinding]) -> float:
        """计算合规分数 (0-100)"""
        if not findings:
            return 100.0

        # 扣分规则
        deductions = {
            RiskLevel.CRITICAL: 20,
            RiskLevel.HIGH: 12,
            RiskLevel.MEDIUM: 6,
            RiskLevel.LOW: 2,
            RiskLevel.INFO: 0,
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

    def _generate_top_recommendations(self, findings: List[StorageFinding]) -> List[str]:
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

    def get_requirement(self, requirement_id: str) -> Optional[StorageRequirement]:
        """获取指定要求的详细信息"""
        return self.requirements.get(requirement_id)

    def get_all_requirements(self) -> List[StorageRequirement]:
        """获取所有存储要求"""
        return list(self.requirements.values())

    def get_stats(self) -> Dict[str, Any]:
        """获取分析器统计信息"""
        return {
            **self.stats,
            "requirements_loaded": len(self.requirements),
            "credential_patterns": len(self.CREDENTIAL_PATTERNS),
            "storage_apis_tracked": len(self.EXTERNAL_STORAGE_APIS),
            "logging_apis_tracked": len(self.LOGGING_APIS),
        }


# 模块导出
__all__ = [
    "MASVSStorageAnalyzer",
    "RiskLevel",
    "StorageCategory",
    "StorageRequirement",
    "StorageFinding",
]
