#!/usr/bin/env python3
"""
iOS沙盒数据分析器

分析iOS应用沙盒数据，识别敏感信息和安全风险。
支持文件系统分析、敏感数据识别和沙盒权限检查。

作者: Claude
日期: 2025-05-28
版本: 0.1.0
"""

import binascii
import datetime
import hashlib
import json
import logging
import os
import plistlib
import re
import sqlite3
import tempfile
import zipfile
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


# 配置日志
logger = logging.getLogger(__name__)


class SensitivityLevel(Enum):
    """敏感级别枚举"""

    HIGH = "high"  # 高敏感度数据 (凭证、密钥等)
    MEDIUM = "medium"  # 中等敏感度数据 (个人信息等)
    LOW = "low"  # 低敏感度数据 (配置等)
    INFO = "info"  # 信息性数据 (非敏感)


class FileType(Enum):
    """文件类型枚举"""

    DATABASE = "database"  # 数据库文件 (SQLite等)
    PLIST = "plist"  # 属性列表文件
    JSON = "json"  # JSON文件
    XML = "xml"  # XML文件
    TEXT = "text"  # 文本文件
    BINARY = "binary"  # 二进制文件
    ARCHIVE = "archive"  # 归档文件 (zip等)
    IMAGE = "image"  # 图像文件
    CERTIFICATE = "certificate"  # 证书文件
    KEY = "key"  # 密钥文件
    LOG = "log"  # 日志文件
    CACHE = "cache"  # 缓存文件
    UNKNOWN = "unknown"  # 未知类型


class ProtectionClass(Enum):
    """数据保护级别枚举"""

    COMPLETE = "complete"  # 完全保护 (NSFileProtectionComplete)
    COMPLETE_UNLESS_OPEN = (
        "complete_unless_open"  # 除非打开否则完全保护 (NSFileProtectionCompleteUnlessOpen)
    )
    COMPLETE_UNTIL_FIRST_LOGIN = "complete_until_first_login"  # 直到首次登录前完全保护 (NSFileProtectionCompleteUntilFirstUserAuthentication)
    NONE = "none"  # 无保护 (NSFileProtectionNone)
    UNKNOWN = "unknown"  # 未知保护级别


class SandboxDataAnalyzer:
    """iOS沙盒数据分析器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化沙盒数据分析器

        参数:
            config: 配置字典
        """
        self.config = config or {}

        # 敏感数据模式
        self.sensitive_patterns = {
            # 高敏感度模式
            SensitivityLevel.HIGH: [
                # API密钥模式
                r'(?i)api[-_]?key\s*[:=]\s*[\'"][a-zA-Z0-9_\-]{20,}[\'"]',
                r'(?i)api[-_]?secret\s*[:=]\s*[\'"][a-zA-Z0-9_\-]{20,}[\'"]',
                r'(?i)access[-_]?token\s*[:=]\s*[\'"][a-zA-Z0-9_\-.]{20,}[\'"]',
                r'(?i)auth[-_]?token\s*[:=]\s*[\'"][a-zA-Z0-9_\-.]{20,}[\'"]',
                # AWS密钥模式
                r"(?i)AKIA[0-9A-Z]{16}",
                # 密码模式
                r'(?i)password\s*[:=]\s*[\'"][^\'"){10,}[\'"]',
                r'(?i)passwd\s*[:=]\s*[\'"][^\'"){10,}[\'"]',
                # 私钥指纹
                r"-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH)\s+PRIVATE\s+KEY-----",
                # 信用卡号
                r"(?:\d{4}[- ]?){3}\d{4}",
                # OAuth客户端密钥
                r'(?i)client[-_]?secret\s*[:=]\s*[\'"][a-zA-Z0-9_\-]{20,}[\'"]',
            ],
            # 中等敏感度模式
            SensitivityLevel.MEDIUM: [
                # 电子邮件地址
                r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
                # 电话号码 (国际格式)
                r"(?:\+\d{1,3}[- ]?)?\(?\d{3}\)?[- ]?\d{3,4}[- ]?\d{4}",
                # 设备标识符
                r'(?i)udid\s*[:=]\s*[\'"][a-fA-F0-9]{40}[\'"]',
                r'(?i)idfa\s*[:=]\s*[\'"][A-F0-9]{8}-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{12}[\'"]',
                # 社交安全号码 (SSN)
                r"\d{3}-\d{2}-\d{4}",
                # IP地址
                r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
                # 用户名
                r'(?i)username\s*[:=]\s*[\'"][a-zA-Z0-9_\-.]{3,}[\'"]',
                # 授权信息
                r"(?i)Authorization\s*:\s*Bearer\s+[a-zA-Z0-9_\-.]+",
                r"(?i)Authorization\s*:\s*Basic\s+[a-zA-Z0-9+/=]+",
            ],
            # 低敏感度模式
            SensitivityLevel.LOW: [
                # URL
                r'https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\s"\']*)?',
                # 配置值
                r'(?i)config\s*[:=]\s*[\'"][^\'"]{10,}[\'"]',
                # 设备名称
                r'(?i)device[-_]?name\s*[:=]\s*[\'"][^\'"]{3,}[\'"]',
                # 语言和区域设置
                r'(?i)locale\s*[:=]\s*[\'"][a-zA-Z_-]{2,10}[\'"]',
                # 版本号
                r'(?i)version\s*[:=]\s*[\'"][0-9.]{1,10}[\'"]',
            ],
        }

        # 文件类型映射
        self.file_extensions = {
            FileType.DATABASE: [".db", ".sqlite", ".sqlite3", ".realm"],
            FileType.PLIST: [".plist"],
            FileType.JSON: [".json"],
            FileType.XML: [".xml", ".pxml"],
            FileType.TEXT: [
                ".txt",
                ".log",
                ".md",
                ".csv",
                ".html",
                ".js",
                ".css",
                ".m",
                ".h",
                ".swift",
                ".strings",
            ],
            FileType.BINARY: [".bin", ".dat", ".data"],
            FileType.ARCHIVE: [".zip", ".tar", ".gz", ".bz2", ".ipa"],
            FileType.IMAGE: [".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff", ".ico", ".webp"],
            FileType.CERTIFICATE: [".cer", ".cert", ".crt", ".p12", ".pfx"],
            FileType.KEY: [".key", ".pem", ".p8", ".pub"],
            FileType.LOG: [".log"],
            FileType.CACHE: [".cache"],
        }

        # 敏感文件名模式
        self.sensitive_filenames = {
            SensitivityLevel.HIGH: [
                r"(?i).*key(store|chain).*",
                r"(?i).*password.*",
                r"(?i).*credential.*",
                r"(?i).*secret.*",
                r"(?i).*private.*key.*",
                r"(?i).*oauth.*",
                r"(?i).*token.*",
            ],
            SensitivityLevel.MEDIUM: [
                r"(?i).*account.*",
                r"(?i).*user.*info.*",
                r"(?i).*profile.*",
                r"(?i).*auth.*",
                r"(?i).*session.*",
                r"(?i).*identity.*",
            ],
            SensitivityLevel.LOW: [
                r"(?i).*config.*",
                r"(?i).*setting.*",
                r"(?i).*preference.*",
                r"(?i).*cache.*",
                r"(?i).*history.*",
                r"(?i).*log.*",
            ],
        }

        # 初始化临时目录
        self.temp_dir = tempfile.mkdtemp(prefix="sandbox_analysis_")

    def analyze_sandbox(self, sandbox_path: str) -> Dict[str, Any]:
        """
        分析应用沙盒

        参数:
            sandbox_path: 沙盒目录路径

        返回:
            分析结果字典
        """
        logger.info(f"开始分析沙盒: {sandbox_path}")

        if not os.path.exists(sandbox_path) or not os.path.isdir(sandbox_path):
            logger.error(f"沙盒路径不存在或不是目录: {sandbox_path}")
            return {"success": False, "error": "沙盒路径不存在或不是目录"}

        try:
            # 初始化结果
            result = {
                "success": True,
                "timestamp": datetime.datetime.now().isoformat(),
                "sandbox_path": sandbox_path,
                "structure": {
                    "documents": self._analyze_directory(os.path.join(sandbox_path, "Documents")),
                    "library": self._analyze_directory(os.path.join(sandbox_path, "Library")),
                    "tmp": self._analyze_directory(os.path.join(sandbox_path, "tmp")),
                    "caches": self._analyze_directory(os.path.join(sandbox_path, "Library/Caches")),
                },
                "sensitive_files": [],
                "file_protection": {
                    "complete": 0,
                    "complete_unless_open": 0,
                    "complete_until_first_login": 0,
                    "none": 0,
                    "unknown": 0,
                },
                "data_storage": {
                    "databases": [],
                    "plists": [],
                    "user_defaults": [],
                    "keychain_items": [],
                    "certificates": [],
                },
                "security_findings": [],
            }

            # 分析沙盒内容
            result["sensitive_files"] = self._find_sensitive_files(sandbox_path)

            # 分析文件保护
            result["file_protection"] = self._analyze_file_protection(sandbox_path)

            # 分析数据存储
            result["data_storage"]["databases"] = self._analyze_databases(sandbox_path)
            result["data_storage"]["plists"] = self._analyze_plists(sandbox_path)
            result["data_storage"]["user_defaults"] = self._analyze_user_defaults(sandbox_path)

            # 分析安全配置
            result["security_findings"] = self._analyze_security_configuration(sandbox_path)

            # 检查不安全存储的敏感数据
            result["insecure_storage"] = self._check_insecure_storage(result)

            # 计算总体风险评估
            result["risk_assessment"] = self._assess_risk(result)

            return result

        except Exception as e:
            logger.error(f"分析沙盒时出错: {e}")
            import traceback

            logger.error(traceback.format_exc())
            return {"success": False, "error": str(e)}

    def _analyze_directory(self, dir_path: str) -> Dict[str, Any]:
        """
        分析目录结构

        参数:
            dir_path: 目录路径

        返回:
            目录分析结果
        """
        if not os.path.exists(dir_path) or not os.path.isdir(dir_path):
            return {"exists": False, "size": 0, "files_count": 0, "dirs_count": 0, "file_types": {}}

        total_size = 0
        files_count = 0
        dirs_count = 0
        file_types = {}

        for root, dirs, files in os.walk(dir_path):
            dirs_count += len(dirs)
            files_count += len(files)

            for file in files:
                file_path = os.path.join(root, file)
                if os.path.exists(file_path):
                    try:
                        size = os.path.getsize(file_path)
                        total_size += size

                        # 分析文件类型
                        file_type = self._get_file_type(file_path)
                        if file_type.value in file_types:
                            file_types[file_type.value] += 1
                        else:
                            file_types[file_type.value] = 1
                    except Exception as e:
                        logger.warning(f"获取文件信息时出错: {file_path} - {e}")

        return {
            "exists": True,
            "size": total_size,
            "files_count": files_count,
            "dirs_count": dirs_count,
            "file_types": file_types,
        }

    def _get_file_type(self, file_path: str) -> FileType:
        """
        获取文件类型

        参数:
            file_path: 文件路径

        返回:
            文件类型枚举值
        """
        ext = os.path.splitext(file_path.lower())[1]

        for file_type, extensions in self.file_extensions.items():
            if ext in extensions:
                return file_type

        # 如果没有匹配的扩展名，尝试通过文件头识别
        try:
            with open(file_path, "rb") as f:
                header = f.read(16)

                # SQLite数据库
                if header.startswith(b"SQLite format"):
                    return FileType.DATABASE

                # XML文件
                if header.startswith(b"<?xml"):
                    return FileType.XML

                # ZIP归档 (包括IPA)
                if header.startswith(b"PK\x03\x04"):
                    return FileType.ARCHIVE

                # JPEG图像
                if header.startswith(b"\xff\xd8\xff"):
                    return FileType.IMAGE

                # PNG图像
                if header.startswith(b"\x89PNG\r\n\x1a\n"):
                    return FileType.IMAGE

                # 尝试以文本模式打开
                try:
                    with open(file_path, encoding="utf-8") as text_file:
                        content = text_file.read(1024)

                        # JSON文件
                        if content.strip().startswith("{") and content.strip().endswith("}"):
                            try:
                                json.loads(content)
                                return FileType.JSON
                            except Exception:
                                pass

                        # PEM格式密钥或证书
                        if "-----BEGIN " in content and " PRIVATE KEY-----" in content:
                            return FileType.KEY

                        if "-----BEGIN " in content and " CERTIFICATE-----" in content:
                            return FileType.CERTIFICATE

                        # 可能是文本文件
                        if all(c.isprintable() or c.isspace() for c in content):
                            return FileType.TEXT
                except Exception:
                    pass
        except Exception:
            pass

        return FileType.UNKNOWN

    def _find_sensitive_files(self, sandbox_path: str) -> List[Dict[str, Any]]:
        """
        查找敏感文件

        参数:
            sandbox_path: 沙盒路径

        返回:
            敏感文件列表
        """
        sensitive_files = []

        for root, dirs, files in os.walk(sandbox_path):
            for file in files:
                file_path = os.path.join(root, file)
                rel_path = os.path.relpath(file_path, sandbox_path)

                # 检查文件名是否匹配敏感模式
                sensitivity_level = self._check_filename_sensitivity(file)

                if sensitivity_level != SensitivityLevel.INFO:
                    file_type = self._get_file_type(file_path)
                    protection_class = self._get_file_protection_class(file_path)

                    sensitive_files.append(
                        {
                            "path": rel_path,
                            "type": file_type.value,
                            "sensitivity": sensitivity_level.value,
                            "protection": protection_class.value,
                            "size": os.path.getsize(file_path) if os.path.exists(file_path) else 0,
                            "reason": "文件名模式匹配",
                            "last_modified": (
                                datetime.datetime.fromtimestamp(
                                    os.path.getmtime(file_path)
                                ).isoformat()
                                if os.path.exists(file_path)
                                else None
                            ),
                        }
                    )
                    continue

                # 检查文件内容是否包含敏感数据
                if file_type in [FileType.TEXT, FileType.JSON, FileType.XML, FileType.PLIST]:
                    try:
                        with open(file_path, encoding="utf-8", errors="ignore") as f:
                            content = f.read()

                            sensitive_data = self._find_sensitive_data(content)
                            if sensitive_data and sensitive_data["level"] != SensitivityLevel.INFO:
                                protection_class = self._get_file_protection_class(file_path)

                                sensitive_files.append(
                                    {
                                        "path": rel_path,
                                        "type": file_type.value,
                                        "sensitivity": sensitive_data["level"].value,
                                        "protection": protection_class.value,
                                        "size": (
                                            os.path.getsize(file_path)
                                            if os.path.exists(file_path)
                                            else 0
                                        ),
                                        "reason": f"包含敏感数据: {sensitive_data['reason']}",
                                        "last_modified": (
                                            datetime.datetime.fromtimestamp(
                                                os.path.getmtime(file_path)
                                            ).isoformat()
                                            if os.path.exists(file_path)
                                            else None
                                        ),
                                    }
                                )
                    except Exception as e:
                        logger.warning(f"检查文件内容时出错: {file_path} - {e}")

        return sensitive_files

    def _check_filename_sensitivity(self, filename: str) -> SensitivityLevel:
        """
        检查文件名敏感级别

        参数:
            filename: 文件名

        返回:
            敏感级别枚举值
        """
        # 检查高敏感度模式
        for pattern in self.sensitive_filenames[SensitivityLevel.HIGH]:
            if re.match(pattern, filename):
                return SensitivityLevel.HIGH

        # 检查中等敏感度模式
        for pattern in self.sensitive_filenames[SensitivityLevel.MEDIUM]:
            if re.match(pattern, filename):
                return SensitivityLevel.MEDIUM

        # 检查低敏感度模式
        for pattern in self.sensitive_filenames[SensitivityLevel.LOW]:
            if re.match(pattern, filename):
                return SensitivityLevel.LOW

        return SensitivityLevel.INFO

    def _find_sensitive_data(self, content: str) -> Optional[Dict[str, Any]]:
        """
        在内容中查找敏感数据

        参数:
            content: 文本内容

        返回:
            敏感数据信息字典或None
        """
        # 检查高敏感度模式
        for pattern in self.sensitive_patterns[SensitivityLevel.HIGH]:
            matches = re.findall(pattern, content)
            if matches:
                return {
                    "level": SensitivityLevel.HIGH,
                    "matches": matches[:5],  # 最多返回5个匹配
                    "pattern": pattern,
                    "reason": "包含高敏感度数据",
                }

        # 检查中等敏感度模式
        for pattern in self.sensitive_patterns[SensitivityLevel.MEDIUM]:
            matches = re.findall(pattern, content)
            if matches:
                return {
                    "level": SensitivityLevel.MEDIUM,
                    "matches": matches[:5],  # 最多返回5个匹配
                    "pattern": pattern,
                    "reason": "包含中等敏感度数据",
                }

        # 检查低敏感度模式
        for pattern in self.sensitive_patterns[SensitivityLevel.LOW]:
            matches = re.findall(pattern, content)
            if matches:
                return {
                    "level": SensitivityLevel.LOW,
                    "matches": matches[:5],  # 最多返回5个匹配
                    "pattern": pattern,
                    "reason": "包含低敏感度数据",
                }

        return None

    def _get_file_protection_class(self, file_path: str) -> ProtectionClass:
        """
        获取文件保护级别

        参数:
            file_path: 文件路径

        返回:
            保护级别枚举值
        """
        # 在iOS中实际需要使用NSFileManager的attributesOfItemAtPath:error:
        # 此处为模拟实现，实际使用需要通过设备连接获取
        try:
            # 尝试从文件扩展属性获取保护类
            import xattr

            try:
                attrs = xattr.getxattr(file_path, "com.apple.system.Security", None)
                if attrs:
                    # 解析保护类
                    if b"NSFileProtectionComplete" in attrs:
                        return ProtectionClass.COMPLETE
                    if b"NSFileProtectionCompleteUnlessOpen" in attrs:
                        return ProtectionClass.COMPLETE_UNLESS_OPEN
                    if b"NSFileProtectionCompleteUntilFirstUserAuthentication" in attrs:
                        return ProtectionClass.COMPLETE_UNTIL_FIRST_LOGIN
                    if b"NSFileProtectionNone" in attrs:
                        return ProtectionClass.NONE
            except Exception:
                pass

            # 如果无法获取扩展属性，检查文件路径中的线索
            if "Documents" in file_path:
                # Documents目录通常默认为ProtectionClass.COMPLETE_UNTIL_FIRST_LOGIN
                return ProtectionClass.COMPLETE_UNTIL_FIRST_LOGIN
            if "Library/Caches" in file_path:
                # Caches目录通常默认为ProtectionClass.NONE
                return ProtectionClass.NONE
            if "tmp" in file_path:
                # tmp目录通常默认为ProtectionClass.NONE
                return ProtectionClass.NONE

            # 无法确定
            return ProtectionClass.UNKNOWN

        except Exception as e:
            logger.warning(f"获取文件保护级别时出错: {file_path} - {e}")
            return ProtectionClass.UNKNOWN

    def _analyze_file_protection(self, sandbox_path: str) -> Dict[str, int]:
        """
        分析文件保护级别统计

        参数:
            sandbox_path: 沙盒路径

        返回:
            保护级别统计字典
        """
        protection_stats = {
            "complete": 0,
            "complete_unless_open": 0,
            "complete_until_first_login": 0,
            "none": 0,
            "unknown": 0,
        }

        for root, dirs, files in os.walk(sandbox_path):
            for file in files:
                file_path = os.path.join(root, file)

                protection_class = self._get_file_protection_class(file_path)

                if protection_class == ProtectionClass.COMPLETE:
                    protection_stats["complete"] += 1
                elif protection_class == ProtectionClass.COMPLETE_UNLESS_OPEN:
                    protection_stats["complete_unless_open"] += 1
                elif protection_class == ProtectionClass.COMPLETE_UNTIL_FIRST_LOGIN:
                    protection_stats["complete_until_first_login"] += 1
                elif protection_class == ProtectionClass.NONE:
                    protection_stats["none"] += 1
                else:
                    protection_stats["unknown"] += 1

        return protection_stats

    def _analyze_databases(self, sandbox_path: str) -> List[Dict[str, Any]]:
        """
        分析数据库文件

        参数:
            sandbox_path: 沙盒路径

        返回:
            数据库分析结果列表
        """
        databases = []

        for root, dirs, files in os.walk(sandbox_path):
            for file in files:
                file_path = os.path.join(root, file)

                # 检查是否是SQLite数据库
                if self._get_file_type(file_path) == FileType.DATABASE:
                    try:
                        rel_path = os.path.relpath(file_path, sandbox_path)
                        db_info = {
                            "path": rel_path,
                            "size": os.path.getsize(file_path),
                            "protection": self._get_file_protection_class(file_path).value,
                            "tables": [],
                            "contains_sensitive_data": False,
                            "sensitivity_level": SensitivityLevel.INFO.value,
                        }

                        # 尝试打开数据库
                        try:
                            conn = sqlite3.connect(file_path)
                            cursor = conn.cursor()

                            # 获取表列表
                            cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
                            tables = cursor.fetchall()

                            for table in tables:
                                table_name = table[0]
                                db_info["tables"].append(table_name)

                                # 检查表名是否敏感
                                sensitivity = self._check_filename_sensitivity(table_name)
                                if sensitivity != SensitivityLevel.INFO:
                                    db_info["contains_sensitive_data"] = True
                                    db_info["sensitivity_level"] = sensitivity.value

                                # 抽样检查表内容
                                try:
                                    if table_name.isidentifier():
                                        cursor.execute(f"SELECT * FROM [{table_name}] LIMIT 10;")
                                    rows = cursor.fetchall()

                                    # 获取列名
                                    columns = [description[0] for description in cursor.description]

                                    # 检查列名和样本数据
                                    for col in columns:
                                        # 检查列名是否敏感
                                        col_sensitivity = self._check_filename_sensitivity(col)
                                        if col_sensitivity != SensitivityLevel.INFO:
                                            db_info["contains_sensitive_data"] = True
                                            if self._sensitivity_level_value(
                                                col_sensitivity
                                            ) > self._sensitivity_level_value(
                                                db_info["sensitivity_level"]
                                            ):
                                                db_info["sensitivity_level"] = col_sensitivity.value

                                    # 检查样本数据是否包含敏感信息
                                    for row in rows:
                                        for cell in row:
                                            if cell and isinstance(cell, str):
                                                sensitive_data = self._find_sensitive_data(cell)
                                                if (
                                                    sensitive_data
                                                    and sensitive_data["level"]
                                                    != SensitivityLevel.INFO
                                                ):
                                                    db_info["contains_sensitive_data"] = True
                                                    if self._sensitivity_level_value(
                                                        sensitive_data["level"]
                                                    ) > self._sensitivity_level_value(
                                                        db_info["sensitivity_level"]
                                                    ):
                                                        db_info["sensitivity_level"] = (
                                                            sensitive_data["level"].value
                                                        )

                                except Exception as e:
                                    logger.warning(f"检查表内容时出错: {table_name} - {e}")

                            conn.close()

                        except Exception as e:
                            logger.warning(f"打开数据库时出错: {file_path} - {e}")
                            db_info["error"] = str(e)

                        databases.append(db_info)

                    except Exception as e:
                        logger.warning(f"分析数据库时出错: {file_path} - {e}")

        return databases

    def _sensitivity_level_value(self, level: Any) -> int:
        """将敏感级别转换为数值，用于比较"""
        if isinstance(level, SensitivityLevel):
            level_str = level.value
        else:
            level_str = level

        if level_str == "high":
            return 3
        if level_str == "medium":
            return 2
        if level_str == "low":
            return 1
        return 0

    def _analyze_plists(self, sandbox_path: str) -> List[Dict[str, Any]]:
        """
        分析plist文件

        参数:
            sandbox_path: 沙盒路径

        返回:
            plist分析结果列表
        """
        plists = []

        for root, dirs, files in os.walk(sandbox_path):
            for file in files:
                if file.endswith(".plist"):
                    file_path = os.path.join(root, file)

                    try:
                        rel_path = os.path.relpath(file_path, sandbox_path)
                        plist_info = {
                            "path": rel_path,
                            "size": os.path.getsize(file_path),
                            "protection": self._get_file_protection_class(file_path).value,
                            "keys": [],
                            "contains_sensitive_data": False,
                            "sensitivity_level": SensitivityLevel.INFO.value,
                        }

                        # 尝试读取plist文件
                        try:
                            with open(file_path, "rb") as f:
                                plist_data = plistlib.load(f)

                                if isinstance(plist_data, dict):
                                    # 记录顶级键
                                    plist_info["keys"] = list(plist_data.keys())

                                    # 检查键和值
                                    for key, value in plist_data.items():
                                        # 检查键名是否敏感
                                        key_sensitivity = self._check_filename_sensitivity(key)
                                        if key_sensitivity != SensitivityLevel.INFO:
                                            plist_info["contains_sensitive_data"] = True
                                            if self._sensitivity_level_value(
                                                key_sensitivity
                                            ) > self._sensitivity_level_value(
                                                plist_info["sensitivity_level"]
                                            ):
                                                plist_info["sensitivity_level"] = (
                                                    key_sensitivity.value
                                                )

                                        # 检查值是否包含敏感数据
                                        if isinstance(value, str):
                                            sensitive_data = self._find_sensitive_data(value)
                                            if (
                                                sensitive_data
                                                and sensitive_data["level"] != SensitivityLevel.INFO
                                            ):
                                                plist_info["contains_sensitive_data"] = True
                                                if self._sensitivity_level_value(
                                                    sensitive_data["level"]
                                                ) > self._sensitivity_level_value(
                                                    plist_info["sensitivity_level"]
                                                ):
                                                    plist_info["sensitivity_level"] = (
                                                        sensitive_data["level"].value
                                                    )

                                elif isinstance(plist_data, list):
                                    plist_info["keys"] = ["[Array]"]

                                    # 检查数组元素
                                    for item in plist_data:
                                        if isinstance(item, str):
                                            sensitive_data = self._find_sensitive_data(item)
                                            if (
                                                sensitive_data
                                                and sensitive_data["level"] != SensitivityLevel.INFO
                                            ):
                                                plist_info["contains_sensitive_data"] = True
                                                if self._sensitivity_level_value(
                                                    sensitive_data["level"]
                                                ) > self._sensitivity_level_value(
                                                    plist_info["sensitivity_level"]
                                                ):
                                                    plist_info["sensitivity_level"] = (
                                                        sensitive_data["level"].value
                                                    )

                        except Exception as e:
                            logger.warning(f"读取plist文件时出错: {file_path} - {e}")
                            plist_info["error"] = str(e)

                        plists.append(plist_info)

                    except Exception as e:
                        logger.warning(f"分析plist文件时出错: {file_path} - {e}")

        return plists

    def _analyze_user_defaults(self, sandbox_path: str) -> List[Dict[str, Any]]:
        """
        分析NSUserDefaults数据

        参数:
            sandbox_path: 沙盒路径

        返回:
            用户默认值分析结果列表
        """
        user_defaults = []

        # NSUserDefaults存储在Library/Preferences目录中
        prefs_dir = os.path.join(sandbox_path, "Library/Preferences")
        if not os.path.exists(prefs_dir) or not os.path.isdir(prefs_dir):
            return user_defaults

        for file in os.listdir(prefs_dir):
            if file.endswith(".plist"):
                file_path = os.path.join(prefs_dir, file)

                try:
                    pref_info = {
                        "path": os.path.relpath(file_path, sandbox_path),
                        "size": os.path.getsize(file_path),
                        "protection": self._get_file_protection_class(file_path).value,
                        "keys": [],
                        "contains_sensitive_data": False,
                        "sensitivity_level": SensitivityLevel.INFO.value,
                    }

                    # 读取plist文件
                    try:
                        with open(file_path, "rb") as f:
                            plist_data = plistlib.load(f)

                            if isinstance(plist_data, dict):
                                # 记录键
                                pref_info["keys"] = list(plist_data.keys())

                                # 检查键和值
                                for key, value in plist_data.items():
                                    # 检查键名是否敏感
                                    key_sensitivity = self._check_filename_sensitivity(key)
                                    if key_sensitivity != SensitivityLevel.INFO:
                                        pref_info["contains_sensitive_data"] = True
                                        if self._sensitivity_level_value(
                                            key_sensitivity
                                        ) > self._sensitivity_level_value(
                                            pref_info["sensitivity_level"]
                                        ):
                                            pref_info["sensitivity_level"] = key_sensitivity.value

                                    # 检查值是否包含敏感数据
                                    if isinstance(value, str):
                                        sensitive_data = self._find_sensitive_data(value)
                                        if (
                                            sensitive_data
                                            and sensitive_data["level"] != SensitivityLevel.INFO
                                        ):
                                            pref_info["contains_sensitive_data"] = True
                                            if self._sensitivity_level_value(
                                                sensitive_data["level"]
                                            ) > self._sensitivity_level_value(
                                                pref_info["sensitivity_level"]
                                            ):
                                                pref_info["sensitivity_level"] = sensitive_data[
                                                    "level"
                                                ].value

                    except Exception as e:
                        logger.warning(f"读取偏好设置文件时出错: {file_path} - {e}")
                        pref_info["error"] = str(e)

                    user_defaults.append(pref_info)

                except Exception as e:
                    logger.warning(f"分析偏好设置文件时出错: {file_path} - {e}")

        return user_defaults

    def _analyze_security_configuration(self, sandbox_path: str) -> List[Dict[str, Any]]:
        """
        分析安全配置

        参数:
            sandbox_path: 沙盒路径

        返回:
            安全发现列表
        """
        findings = []

        # 检查ATS配置
        bundle_path = os.path.join(sandbox_path, "..", "Bundle")
        info_plist_path = os.path.join(bundle_path, "Info.plist")

        if os.path.exists(info_plist_path):
            try:
                with open(info_plist_path, "rb") as f:
                    info_plist = plistlib.load(f)

                    # 检查ATS配置
                    if "NSAppTransportSecurity" in info_plist:
                        ats = info_plist["NSAppTransportSecurity"]

                        if "NSAllowsArbitraryLoads" in ats and ats["NSAllowsArbitraryLoads"]:
                            findings.append(
                                {
                                    "type": "ats_disabled",
                                    "severity": "high",
                                    "title": "App Transport Security (ATS) 已禁用",
                                    "description": "应用已禁用App Transport Security，允许任意HTTP连接，这可能导致中间人攻击风险。",
                                    "recommendation": "启用ATS，并仅为特定需要的域名配置例外。避免使用NSAllowsArbitraryLoads设置。",
                                }
                            )

                        if "NSExceptionDomains" in ats:
                            domains = ats["NSExceptionDomains"]
                            for domain, settings in domains.items():
                                if (
                                    "NSExceptionAllowsInsecureHTTPLoads" in settings
                                    and settings["NSExceptionAllowsInsecureHTTPLoads"]
                                ):
                                    findings.append(
                                        {
                                            "type": "ats_exception",
                                            "severity": "medium",
                                            "title": "ATS例外配置",
                                            "description": f"应用为域名 '{domain}' 配置了HTTP加载例外，允许非安全HTTP连接",
                                            "recommendation": "尽可能对所有域名使用HTTPS，避免配置HTTP加载例外。如必须使用HTTP，请确保不传输敏感数据。",
                                        }
                                    )
            except Exception as e:
                logger.warning(f"分析Info.plist时出错: {e}")

        # 检查文件共享配置
        if os.path.exists(info_plist_path):
            try:
                with open(info_plist_path, "rb") as f:
                    info_plist = plistlib.load(f)

                    # 检查文件共享配置
                    if "UIFileSharingEnabled" in info_plist and info_plist["UIFileSharingEnabled"]:
                        findings.append(
                            {
                                "type": "file_sharing_enabled",
                                "severity": "medium",
                                "title": "文件共享已启用",
                                "description": "应用启用了文件共享功能，可能导致敏感数据通过iTunes/Finder暴露",
                                "recommendation": "如无必要，禁用UIFileSharingEnabled，防止敏感数据通过iTunes/Finder暴露",
                            }
                        )
            except Exception as e:
                logger.warning(f"分析Info.plist时出错: {e}")

        # 检查是否有高敏感度数据存储在tmp目录
        tmp_dir = os.path.join(sandbox_path, "tmp")
        if os.path.exists(tmp_dir) and os.path.isdir(tmp_dir):
            for root, dirs, files in os.walk(tmp_dir):
                for file in files:
                    file_path = os.path.join(root, file)

                    # 检查文件名是否敏感
                    filename_sensitivity = self._check_filename_sensitivity(file)
                    if filename_sensitivity == SensitivityLevel.HIGH:
                        findings.append(
                            {
                                "type": "sensitive_data_in_tmp",
                                "severity": "high",
                                "title": "高敏感度数据存储在临时目录",
                                "description": f"文件 '{os.path.relpath(file_path, sandbox_path)}' 可能包含高敏感度数据，但存储在临时目录中，不受数据保护",
                                "recommendation": "不要在tmp目录中存储敏感数据，而应使用Documents目录并启用适当的文件保护级别",
                            }
                        )
                        continue

                    # 检查文件内容是否包含敏感数据
                    file_type = self._get_file_type(file_path)
                    if file_type in [FileType.TEXT, FileType.JSON, FileType.XML, FileType.PLIST]:
                        try:
                            with open(file_path, encoding="utf-8", errors="ignore") as f:
                                content = f.read()

                                sensitive_data = self._find_sensitive_data(content)
                                if (
                                    sensitive_data
                                    and sensitive_data["level"] == SensitivityLevel.HIGH
                                ):
                                    findings.append(
                                        {
                                            "type": "sensitive_data_in_tmp",
                                            "severity": "high",
                                            "title": "高敏感度数据存储在临时目录",
                                            "description": f"文件 '{os.path.relpath(file_path, sandbox_path)}' 包含高敏感度数据，但存储在临时目录中，不受数据保护",
                                            "recommendation": "不要在tmp目录中存储敏感数据，而应使用Documents目录并启用适当的文件保护级别",
                                        }
                                    )
                        except Exception as e:
                            logger.warning(f"检查文件内容时出错: {file_path} - {e}")

        # 检查是否使用了低安全性的文件保护级别
        documents_dir = os.path.join(sandbox_path, "Documents")
        if os.path.exists(documents_dir) and os.path.isdir(documents_dir):
            for root, dirs, files in os.walk(documents_dir):
                for file in files:
                    file_path = os.path.join(root, file)

                    # 检查文件名是否敏感
                    filename_sensitivity = self._check_filename_sensitivity(file)
                    if filename_sensitivity == SensitivityLevel.HIGH:
                        protection_class = self._get_file_protection_class(file_path)
                        if protection_class == ProtectionClass.NONE:
                            findings.append(
                                {
                                    "type": "unprotected_sensitive_file",
                                    "severity": "high",
                                    "title": "敏感文件无保护",
                                    "description": f"高敏感度文件 '{os.path.relpath(file_path, sandbox_path)}' 没有启用文件保护",
                                    "recommendation": "对敏感文件使用NSFileProtectionComplete或NSFileProtectionCompleteUntilFirstUserAuthentication保护级别",
                                }
                            )

        return findings

    def _check_insecure_storage(self, result: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        检查不安全存储的敏感数据

        参数:
            result: 分析结果字典

        返回:
            不安全存储列表
        """
        insecure_storage = []

        # 检查敏感文件
        for file in result["sensitive_files"]:
            if file["sensitivity"] == "high" and file["protection"] == "none":
                insecure_storage.append(
                    {
                        "type": "unprotected_sensitive_file",
                        "path": file["path"],
                        "description": "高敏感度文件没有启用文件保护",
                        "recommendation": "对敏感文件使用NSFileProtectionComplete或NSFileProtectionCompleteUntilFirstUserAuthentication保护级别",
                    }
                )

            if file["sensitivity"] == "high" and "tmp/" in file["path"]:
                insecure_storage.append(
                    {
                        "type": "sensitive_data_in_tmp",
                        "path": file["path"],
                        "description": "高敏感度数据存储在临时目录",
                        "recommendation": "不要在tmp目录中存储敏感数据，而应使用Documents目录并启用适当的文件保护级别",
                    }
                )

        # 检查数据库
        for db in result["data_storage"]["databases"]:
            if (
                db["contains_sensitive_data"]
                and db["sensitivity_level"] == "high"
                and db["protection"] == "none"
            ):
                insecure_storage.append(
                    {
                        "type": "unprotected_sensitive_database",
                        "path": db["path"],
                        "description": "包含高敏感度数据的数据库没有启用文件保护",
                        "recommendation": "对敏感数据库使用NSFileProtectionComplete或NSFileProtectionCompleteUntilFirstUserAuthentication保护级别",
                    }
                )

        # 检查plist文件
        for plist in result["data_storage"]["plists"]:
            if (
                plist["contains_sensitive_data"]
                and plist["sensitivity_level"] == "high"
                and plist["protection"] == "none"
            ):
                insecure_storage.append(
                    {
                        "type": "unprotected_sensitive_plist",
                        "path": plist["path"],
                        "description": "包含高敏感度数据的plist文件没有启用文件保护",
                        "recommendation": "对敏感plist文件使用NSFileProtectionComplete或NSFileProtectionCompleteUntilFirstUserAuthentication保护级别",
                    }
                )

        # 检查用户默认值
        for defaults in result["data_storage"]["user_defaults"]:
            if defaults["contains_sensitive_data"] and defaults["sensitivity_level"] == "high":
                insecure_storage.append(
                    {
                        "type": "sensitive_data_in_user_defaults",
                        "path": defaults["path"],
                        "description": "用户默认值存储包含高敏感度数据，这不适合存储敏感信息",
                        "recommendation": "不要在NSUserDefaults中存储敏感数据，而应使用KeyChain",
                    }
                )

        return insecure_storage

    def _assess_risk(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """
        评估总体风险

        参数:
            result: 分析结果字典

        返回:
            风险评估结果
        """
        risk_assessment = {
            "overall_risk_level": "low",
            "data_exposure_risk": "low",
            "insecure_storage_count": len(result.get("insecure_storage", [])),
            "high_sensitivity_files_count": 0,
            "unprotected_files_percentage": 0,
            "recommendations": [],
        }

        # 计算高敏感度文件数量
        high_sensitivity_files = 0
        for file in result["sensitive_files"]:
            if file["sensitivity"] == "high":
                high_sensitivity_files += 1

        risk_assessment["high_sensitivity_files_count"] = high_sensitivity_files

        # 计算无保护文件百分比
        total_protection_count = sum(result["file_protection"].values())
        if total_protection_count > 0:
            unprotected_percentage = (
                result["file_protection"]["none"] / total_protection_count
            ) * 100
            risk_assessment["unprotected_files_percentage"] = round(unprotected_percentage, 2)

        # 评估总体风险级别
        if (
            high_sensitivity_files > 5
            or len(result.get("insecure_storage", [])) > 3
            or risk_assessment["unprotected_files_percentage"] > 50
        ):
            risk_assessment["overall_risk_level"] = "high"
            risk_assessment["data_exposure_risk"] = "high"
        elif (
            high_sensitivity_files > 2
            or len(result.get("insecure_storage", [])) > 1
            or risk_assessment["unprotected_files_percentage"] > 30
        ):
            risk_assessment["overall_risk_level"] = "medium"
            risk_assessment["data_exposure_risk"] = "medium"

        # 生成建议
        if high_sensitivity_files > 0:
            risk_assessment["recommendations"].append(
                "对所有包含敏感数据的文件使用适当的文件保护级别"
            )

        if len(result.get("insecure_storage", [])) > 0:
            risk_assessment["recommendations"].append("避免在临时目录和无保护的文件中存储敏感数据")

        if risk_assessment["unprotected_files_percentage"] > 30:
            risk_assessment["recommendations"].append(
                "增加使用文件保护的比例，特别是对敏感数据文件"
            )

        for finding in result["security_findings"]:
            if finding["severity"] == "high":
                risk_assessment["recommendations"].append(finding["recommendation"])

        return risk_assessment

    def cleanup(self) -> None:
        """清理临时资源"""
        import shutil

        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)


# 使用示例
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="iOS沙盒数据分析器")
    parser.add_argument("sandbox_path", help="应用沙盒路径")
    parser.add_argument("--output", help="输出文件路径")

    args = parser.parse_args()

    # 配置日志级别
    logging.basicConfig(level=logging.INFO)

    analyzer = SandboxDataAnalyzer()

    try:
        result = analyzer.analyze_sandbox(args.sandbox_path)

        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)
            print(f"分析结果已保存到: {args.output}")
        else:
            print(json.dumps(result, indent=2))
    finally:
        analyzer.cleanup()
