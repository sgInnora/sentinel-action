#!/usr/bin/env python3
"""
增强版iOS沙盒分析器

在原有基础上增加高级安全分析功能，包括：
- 高级敏感数据检测
- 沙盒违规检测
- 数据泄露分析
- 钥匙串访问分析
- 文件权限深度分析

作者: Claude
日期: 2025-07-16
版本: 0.3.0
"""

import base64
import binascii
import datetime
import hashlib
import json
import logging
import os
import plistlib
import re
import sqlite3
import subprocess
import tempfile
import zipfile
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .sandbox_data_analyzer import FileType, ProtectionClass, SandboxDataAnalyzer, SensitivityLevel


# 配置日志
logger = logging.getLogger(__name__)


class ViolationType(Enum):
    """沙盒违规类型枚举"""

    FILE_ACCESS = "file_access"  # 文件访问违规
    NETWORK_ACCESS = "network_access"  # 网络访问违规
    PROCESS_ACCESS = "process_access"  # 进程访问违规
    SYSTEM_CALL = "system_call"  # 系统调用违规
    KEYCHAIN_ACCESS = "keychain_access"  # 钥匙串访问违规
    PRIVACY_VIOLATION = "privacy_violation"  # 隐私违规


class DataLeakageType(Enum):
    """数据泄露类型枚举"""

    LOGS = "logs"  # 日志泄露
    CACHE = "cache"  # 缓存泄露
    TEMP_FILES = "temp_files"  # 临时文件泄露
    BACKUP = "backup"  # 备份泄露
    CLIPBOARD = "clipboard"  # 剪贴板泄露
    SCREENSHOT = "screenshot"  # 屏幕截图泄露
    NETWORK = "network"  # 网络泄露
    IPC = "ipc"  # 进程间通信泄露


class EnhancedSandboxAnalyzer(SandboxDataAnalyzer):
    """增强版iOS沙盒分析器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化增强版沙盒分析器

        参数:
            config: 配置字典
        """
        super().__init__(config)

        # 扩展敏感数据模式
        self.advanced_sensitive_patterns = {
            # 加密货币
            SensitivityLevel.HIGH: [
                r"(?:bitcoin:|btc:)?[13][a-km-zA-HJ-NP-Z1-9]{25,34}",  # Bitcoin地址
                r"0x[a-fA-F0-9]{40}",  # Ethereum地址
                r"(?:L|K|5)[a-km-zA-HJ-NP-Z1-9]{50,51}",  # Bitcoin私钥
                r"(?:xprv|xpub)[a-km-zA-HJ-NP-Z1-9]{107,}",  # HD钱包密钥
                # JWT令牌
                r"eyJ[a-zA-Z0-9_\-]*\.eyJ[a-zA-Z0-9_\-]*\.[a-zA-Z0-9_\-]*",
                # 数据库连接字符串
                r"(?i)(?:mysql|postgres|mongodb|redis)://[^:]+:[^@]+@[^/]+/\w+",
                # SSH密钥指纹
                r"(?:ssh-rsa|ssh-dss|ecdsa-sha2-nistp256) [A-Za-z0-9+/]+[=]{0,2}",
            ],
            # 生物特征数据
            SensitivityLevel.HIGH: [
                r"(?i)biometric[_-]?(?:data|template)",
                r"(?i)face[_-]?(?:id|recognition)",
                r"(?i)touch[_-]?id",
                r"(?i)fingerprint[_-]?(?:data|template)",
            ],
        }

        # 沙盒违规模式
        self.violation_patterns = {
            ViolationType.FILE_ACCESS: [
                r"/private/var/mobile/Library/SMS",
                r"/private/var/mobile/Library/CallHistory",
                r"/private/var/mobile/Library/AddressBook",
                r"/System/Library/Frameworks",
                r"/usr/lib/system",
            ],
            ViolationType.NETWORK_ACCESS: [
                r"(?i)vpn[_-]?connection",
                r"(?i)proxy[_-]?settings",
                r"(?i)dns[_-]?server",
                r"(?i)raw[_-]?socket",
            ],
            ViolationType.PROCESS_ACCESS: [
                r"(?i)ptrace",
                r"(?i)task_for_pid",
                r"(?i)proc_info",
                r"(?i)sysctl",
            ],
            ViolationType.KEYCHAIN_ACCESS: [
                r"(?i)SecItem",
                r"(?i)kSecClass",
                r"(?i)kSecAttr",
                r"(?i)keychain[_-]?dump",
            ],
            ViolationType.PRIVACY_VIOLATION: [
                r"(?i)IDFA",
                r"(?i)IDFV",
                r"(?i)advertiser[_-]?id",
                r"(?i)vendor[_-]?id",
                r"(?i)carrier[_-]?name",
                r"(?i)device[_-]?token",
            ],
        }

        # 数据泄露检测规则
        self.leakage_rules = {
            DataLeakageType.LOGS: {
                "paths": ["*.log", "*.txt"],
                "patterns": [
                    r"(?i)password\s*[:=]\s*\S+",
                    r"(?i)token\s*[:=]\s*\S+",
                    r"(?i)api[_-]?key\s*[:=]\s*\S+",
                    r"(?i)secret\s*[:=]\s*\S+",
                ],
            },
            DataLeakageType.CACHE: {
                "paths": ["Library/Caches/*", "tmp/*"],
                "patterns": [
                    r"(?i)session[_-]?(?:id|token)",
                    r"(?i)auth[_-]?(?:token|cookie)",
                    r"(?i)user[_-]?(?:data|info)",
                ],
            },
            DataLeakageType.TEMP_FILES: {
                "paths": ["tmp/*", "Documents/tmp/*"],
                "patterns": [
                    r"(?i)\.tmp$",
                    r"(?i)\.temp$",
                    r"(?i)\.bak$",
                    r"(?i)~$",
                ],
            },
            DataLeakageType.BACKUP: {
                "paths": ["*.bak", "*.backup", "*.old"],
                "patterns": [
                    r"(?i)backup[_-]?\d+",
                    r"(?i)\.old\.\d+",
                    r"(?i)\.bak\.\d+",
                ],
            },
            DataLeakageType.NETWORK: {
                "paths": ["Library/Cookies/*", "Library/WebKit/*"],
                "patterns": [
                    r"(?i)cookie",
                    r"(?i)session[_-]?storage",
                    r"(?i)local[_-]?storage",
                ],
            },
        }

        # 钥匙串项目类型
        self.keychain_classes = {
            "kSecClassGenericPassword": "通用密码",
            "kSecClassInternetPassword": "互联网密码",
            "kSecClassCertificate": "证书",
            "kSecClassKey": "密钥",
            "kSecClassIdentity": "身份",
        }

    def analyze_sandbox_advanced(self, sandbox_path: str) -> Dict[str, Any]:
        """
        执行高级沙盒分析

        参数:
            sandbox_path: 沙盒目录路径

        返回:
            高级分析结果字典
        """
        logger.info(f"开始高级沙盒分析: {sandbox_path}")

        # 首先执行基础分析
        base_result = self.analyze_sandbox(sandbox_path)

        if not base_result.get("success"):
            return base_result

        # 添加高级分析结果
        advanced_result = {
            **base_result,
            "advanced_sensitive_data": self._find_advanced_sensitive_data(sandbox_path),
            "sandbox_violations": self._detect_sandbox_violations(sandbox_path),
            "data_leakage": self._detect_data_leakage(sandbox_path),
            "keychain_analysis": self._analyze_keychain_access(sandbox_path),
            "permission_analysis": self._analyze_permission_usage(sandbox_path),
            "crypto_usage": self._analyze_crypto_usage(sandbox_path),
            "network_security": self._analyze_network_security(sandbox_path),
            "ipc_security": self._analyze_ipc_security(sandbox_path),
        }

        # 生成高级安全建议
        advanced_result["advanced_recommendations"] = self._generate_advanced_recommendations(
            advanced_result
        )

        # 计算高级风险评分
        advanced_result["advanced_risk_score"] = self._calculate_advanced_risk_score(
            advanced_result
        )

        return advanced_result

    def _find_advanced_sensitive_data(self, sandbox_path: str) -> List[Dict[str, Any]]:
        """
        查找高级敏感数据

        参数:
            sandbox_path: 沙盒路径

        返回:
            高级敏感数据列表
        """
        sensitive_findings = []

        for root, dirs, files in os.walk(sandbox_path):
            for file in files:
                file_path = os.path.join(root, file)
                rel_path = os.path.relpath(file_path, sandbox_path)

                try:
                    # 读取文件内容
                    content = ""
                    if self._is_text_file(file_path):
                        with open(file_path, encoding="utf-8", errors="ignore") as f:
                            content = f.read(1024 * 1024)  # 限制读取1MB

                    # 检查高级敏感模式
                    for level, patterns in self.advanced_sensitive_patterns.items():
                        for pattern in patterns:
                            matches = re.findall(pattern, content)
                            if matches:
                                finding = {
                                    "path": rel_path,
                                    "level": level.value,
                                    "pattern": pattern,
                                    "matches": matches[:5],  # 限制显示5个匹配
                                    "count": len(matches),
                                    "context": (
                                        self._extract_context(content, matches[0])
                                        if matches
                                        else ""
                                    ),
                                    "file_protection": self._get_file_protection_class(
                                        file_path
                                    ).value,
                                    "recommendation": self._get_sensitive_data_recommendation(
                                        level, pattern
                                    ),
                                }
                                sensitive_findings.append(finding)

                except Exception as e:
                    logger.warning(f"分析文件时出错: {file_path} - {e}")

        return sensitive_findings

    def _detect_sandbox_violations(self, sandbox_path: str) -> List[Dict[str, Any]]:
        """
        检测沙盒违规

        参数:
            sandbox_path: 沙盒路径

        返回:
            沙盒违规列表
        """
        violations = []

        # 分析日志文件查找违规访问
        log_files = self._find_files_by_extension(sandbox_path, [".log", ".txt"])

        for log_file in log_files:
            try:
                with open(log_file, encoding="utf-8", errors="ignore") as f:
                    content = f.read()

                for violation_type, patterns in self.violation_patterns.items():
                    for pattern in patterns:
                        matches = re.findall(pattern, content, re.IGNORECASE)
                        if matches:
                            violation = {
                                "type": violation_type.value,
                                "file": os.path.relpath(log_file, sandbox_path),
                                "pattern": pattern,
                                "matches": matches[:3],  # 限制显示3个匹配
                                "severity": self._assess_violation_severity(violation_type),
                                "description": self._get_violation_description(violation_type),
                                "recommendation": self._get_violation_recommendation(
                                    violation_type
                                ),
                            }
                            violations.append(violation)

            except Exception as e:
                logger.warning(f"分析日志文件时出错: {log_file} - {e}")

        return violations

    def _detect_data_leakage(self, sandbox_path: str) -> Dict[str, List[Dict[str, Any]]]:
        """
        检测数据泄露

        参数:
            sandbox_path: 沙盒路径

        返回:
            数据泄露检测结果
        """
        leakage_findings = {}

        for leakage_type, rules in self.leakage_rules.items():
            findings = []

            # 查找符合路径模式的文件
            for path_pattern in rules["paths"]:
                matched_files = self._find_files_by_pattern(sandbox_path, path_pattern)

                for file_path in matched_files:
                    try:
                        # 检查文件内容
                        with open(file_path, encoding="utf-8", errors="ignore") as f:
                            content = f.read(512 * 1024)  # 限制读取512KB

                        for pattern in rules["patterns"]:
                            matches = re.findall(pattern, content, re.IGNORECASE)
                            if matches:
                                finding = {
                                    "file": os.path.relpath(file_path, sandbox_path),
                                    "pattern": pattern,
                                    "matches": matches[:3],  # 限制显示3个匹配
                                    "file_size": os.path.getsize(file_path),
                                    "last_modified": datetime.datetime.fromtimestamp(
                                        os.path.getmtime(file_path)
                                    ).isoformat(),
                                    "severity": self._assess_leakage_severity(leakage_type),
                                    "recommendation": self._get_leakage_recommendation(
                                        leakage_type
                                    ),
                                }
                                findings.append(finding)

                    except Exception as e:
                        logger.warning(f"检测数据泄露时出错: {file_path} - {e}")

            if findings:
                leakage_findings[leakage_type.value] = findings

        return leakage_findings

    def _analyze_keychain_access(self, sandbox_path: str) -> Dict[str, Any]:
        """
        分析钥匙串访问

        参数:
            sandbox_path: 沙盒路径

        返回:
            钥匙串分析结果
        """
        keychain_analysis = {
            "keychain_references": [],
            "keychain_api_usage": [],
            "keychain_vulnerabilities": [],
            "recommendations": [],
        }

        # 检查钥匙串相关文件
        keychain_files = self._find_keychain_files(sandbox_path)

        for file_path in keychain_files:
            try:
                # 分析钥匙串文件
                keychain_info = {
                    "path": os.path.relpath(file_path, sandbox_path),
                    "size": os.path.getsize(file_path),
                    "protection": self._get_file_protection_class(file_path).value,
                }

                # 检查是否包含敏感数据
                if self._check_keychain_encryption(file_path):
                    keychain_info["encrypted"] = True
                else:
                    keychain_info["encrypted"] = False
                    keychain_info["vulnerability"] = "钥匙串数据未加密"
                    keychain_analysis["keychain_vulnerabilities"].append(
                        {
                            "file": keychain_info["path"],
                            "issue": "未加密的钥匙串数据",
                            "severity": "high",
                            "recommendation": "确保所有钥匙串数据都使用适当的加密",
                        }
                    )

                keychain_analysis["keychain_references"].append(keychain_info)

            except Exception as e:
                logger.warning(f"分析钥匙串文件时出错: {file_path} - {e}")

        # 检查代码中的钥匙串API使用
        source_files = self._find_source_files(sandbox_path)

        for source_file in source_files:
            try:
                with open(source_file, encoding="utf-8", errors="ignore") as f:
                    content = f.read()

                # 检查钥匙串API使用
                keychain_apis = self._find_keychain_api_usage(content)
                if keychain_apis:
                    keychain_analysis["keychain_api_usage"].append(
                        {
                            "file": os.path.relpath(source_file, sandbox_path),
                            "apis": keychain_apis,
                            "secure_usage": self._assess_keychain_api_security(keychain_apis),
                        }
                    )

            except Exception as e:
                logger.warning(f"分析源代码文件时出错: {source_file} - {e}")

        # 生成钥匙串安全建议
        if keychain_analysis["keychain_vulnerabilities"]:
            keychain_analysis["recommendations"].append("修复所有钥匙串安全漏洞")
            keychain_analysis["recommendations"].append("使用iOS钥匙串最佳实践")
            keychain_analysis["recommendations"].append("定期审查钥匙串访问权限")

        return keychain_analysis

    def _analyze_permission_usage(self, sandbox_path: str) -> Dict[str, Any]:
        """
        分析权限使用情况

        参数:
            sandbox_path: 沙盒路径

        返回:
            权限分析结果
        """
        permission_analysis = {
            "declared_permissions": [],
            "used_permissions": [],
            "unused_permissions": [],
            "dangerous_permissions": [],
            "recommendations": [],
        }

        # 分析Info.plist中声明的权限
        info_plist_path = self._find_info_plist(sandbox_path)
        if info_plist_path:
            try:
                with open(info_plist_path, "rb") as f:
                    plist_data = plistlib.load(f)

                # 查找权限声明
                permission_keys = [
                    "NSCameraUsageDescription",
                    "NSMicrophoneUsageDescription",
                    "NSLocationWhenInUseUsageDescription",
                    "NSLocationAlwaysUsageDescription",
                    "NSContactsUsageDescription",
                    "NSCalendarsUsageDescription",
                    "NSPhotoLibraryUsageDescription",
                    "NSHealthShareUsageDescription",
                    "NSHealthUpdateUsageDescription",
                    "NSMotionUsageDescription",
                    "NSSpeechRecognitionUsageDescription",
                    "NSFaceIDUsageDescription",
                    "NSHomeKitUsageDescription",
                    "NSAppleMusicUsageDescription",
                    "NSBluetoothAlwaysUsageDescription",
                    "NSBluetoothPeripheralUsageDescription",
                ]

                for key in permission_keys:
                    if key in plist_data:
                        permission_info = {
                            "permission": key,
                            "description": plist_data[key],
                            "category": self._categorize_permission(key),
                            "risk_level": self._assess_permission_risk(key),
                        }
                        permission_analysis["declared_permissions"].append(permission_info)

                        if permission_info["risk_level"] == "high":
                            permission_analysis["dangerous_permissions"].append(permission_info)

            except Exception as e:
                logger.warning(f"分析Info.plist时出错: {info_plist_path} - {e}")

        # 分析代码中实际使用的权限
        permission_analysis["used_permissions"] = self._find_used_permissions(sandbox_path)

        # 找出未使用的权限
        declared_names = {p["permission"] for p in permission_analysis["declared_permissions"]}
        used_names = {p["permission"] for p in permission_analysis["used_permissions"]}
        unused_names = declared_names - used_names

        for unused in unused_names:
            for declared in permission_analysis["declared_permissions"]:
                if declared["permission"] == unused:
                    permission_analysis["unused_permissions"].append(declared)

        # 生成权限建议
        if permission_analysis["unused_permissions"]:
            permission_analysis["recommendations"].append("移除未使用的权限声明")

        if permission_analysis["dangerous_permissions"]:
            permission_analysis["recommendations"].append("审查高风险权限的必要性")
            permission_analysis["recommendations"].append("为高风险权限提供清晰的使用说明")

        return permission_analysis

    def _analyze_crypto_usage(self, sandbox_path: str) -> Dict[str, Any]:
        """
        分析加密使用情况

        参数:
            sandbox_path: 沙盒路径

        返回:
            加密分析结果
        """
        crypto_analysis = {
            "crypto_apis": [],
            "weak_crypto": [],
            "crypto_implementations": [],
            "recommendations": [],
        }

        # 加密API模式
        crypto_patterns = {
            "strong": [
                r"AES(?:256|192)",
                r"RSA(?:2048|4096)",
                r"SHA(?:256|384|512)",
                r"ECDSA",
                r"ChaCha20",
                r"Poly1305",
            ],
            "weak": [r"DES\b", r"3DES", r"MD5", r"SHA1", r"RC4", r"ECB\s*mode", r"RSA(?:512|1024)"],
        }

        source_files = self._find_source_files(sandbox_path)

        for source_file in source_files:
            try:
                with open(source_file, encoding="utf-8", errors="ignore") as f:
                    content = f.read()

                # 检查强加密使用
                for pattern in crypto_patterns["strong"]:
                    matches = re.findall(pattern, content, re.IGNORECASE)
                    if matches:
                        crypto_analysis["crypto_apis"].append(
                            {
                                "file": os.path.relpath(source_file, sandbox_path),
                                "algorithm": pattern,
                                "type": "strong",
                                "occurrences": len(matches),
                            }
                        )

                # 检查弱加密使用
                for pattern in crypto_patterns["weak"]:
                    matches = re.findall(pattern, content, re.IGNORECASE)
                    if matches:
                        weak_crypto = {
                            "file": os.path.relpath(source_file, sandbox_path),
                            "algorithm": pattern,
                            "type": "weak",
                            "occurrences": len(matches),
                            "severity": "high",
                            "recommendation": self._get_crypto_recommendation(pattern),
                        }
                        crypto_analysis["weak_crypto"].append(weak_crypto)

            except Exception as e:
                logger.warning(f"分析加密使用时出错: {source_file} - {e}")

        # 生成加密建议
        if crypto_analysis["weak_crypto"]:
            crypto_analysis["recommendations"].append("替换所有弱加密算法")
            crypto_analysis["recommendations"].append("使用现代加密标准（AES-256, RSA-2048+）")
            crypto_analysis["recommendations"].append("避免使用ECB模式，推荐使用GCM或CBC模式")

        return crypto_analysis

    def _analyze_network_security(self, sandbox_path: str) -> Dict[str, Any]:
        """
        分析网络安全配置

        参数:
            sandbox_path: 沙盒路径

        返回:
            网络安全分析结果
        """
        network_analysis = {
            "ats_config": {},
            "network_apis": [],
            "insecure_connections": [],
            "certificate_pinning": [],
            "recommendations": [],
        }

        # 分析App Transport Security (ATS)配置
        info_plist_path = self._find_info_plist(sandbox_path)
        if info_plist_path:
            try:
                with open(info_plist_path, "rb") as f:
                    plist_data = plistlib.load(f)

                if "NSAppTransportSecurity" in plist_data:
                    ats_config = plist_data["NSAppTransportSecurity"]
                    network_analysis["ats_config"] = ats_config

                    # 检查ATS异常配置
                    if ats_config.get("NSAllowsArbitraryLoads", False):
                        network_analysis["insecure_connections"].append(
                            {
                                "type": "ats_disabled",
                                "severity": "high",
                                "description": "ATS完全禁用，允许所有不安全连接",
                                "recommendation": "启用ATS并仅为必要的域名添加例外",
                            }
                        )

                    # 检查域名例外
                    if "NSExceptionDomains" in ats_config:
                        for domain, config in ats_config["NSExceptionDomains"].items():
                            if config.get("NSExceptionAllowsInsecureHTTPLoads", False):
                                network_analysis["insecure_connections"].append(
                                    {
                                        "type": "domain_exception",
                                        "domain": domain,
                                        "severity": "medium",
                                        "description": f"域名{domain}允许不安全的HTTP连接",
                                        "recommendation": f"为{domain}启用HTTPS或实现证书固定",
                                    }
                                )

            except Exception as e:
                logger.warning(f"分析ATS配置时出错: {info_plist_path} - {e}")

        # 分析网络API使用
        network_patterns = {
            "secure": [r"https://", r"URLSession", r"NSURLSession", r"AFNetworking", r"Alamofire"],
            "insecure": [
                r"http://",
                r"NSURLConnection",
                r"NSAllowsInsecureHTTPLoads",
                r"kCFStreamSSLAllowsExpiredCertificates",
                r"kCFStreamSSLAllowsAnyRoot",
            ],
        }

        source_files = self._find_source_files(sandbox_path)

        for source_file in source_files:
            try:
                with open(source_file, encoding="utf-8", errors="ignore") as f:
                    content = f.read()

                # 检查不安全的网络使用
                for pattern in network_patterns["insecure"]:
                    matches = re.findall(pattern, content)
                    if matches:
                        network_analysis["network_apis"].append(
                            {
                                "file": os.path.relpath(source_file, sandbox_path),
                                "pattern": pattern,
                                "type": "insecure",
                                "occurrences": len(matches),
                                "severity": "high",
                            }
                        )

            except Exception as e:
                logger.warning(f"分析网络安全时出错: {source_file} - {e}")

        # 生成网络安全建议
        if network_analysis["insecure_connections"]:
            network_analysis["recommendations"].append("修复所有不安全的网络连接")
            network_analysis["recommendations"].append("启用ATS并最小化例外配置")

        if network_analysis["network_apis"]:
            network_analysis["recommendations"].append("使用HTTPS替代HTTP")
            network_analysis["recommendations"].append("实现证书固定以防止中间人攻击")

        return network_analysis

    def _analyze_ipc_security(self, sandbox_path: str) -> Dict[str, Any]:
        """
        分析进程间通信安全

        参数:
            sandbox_path: 沙盒路径

        返回:
            IPC安全分析结果
        """
        ipc_analysis = {
            "url_schemes": [],
            "app_groups": [],
            "shared_containers": [],
            "ipc_vulnerabilities": [],
            "recommendations": [],
        }

        # 分析URL Schemes
        info_plist_path = self._find_info_plist(sandbox_path)
        if info_plist_path:
            try:
                with open(info_plist_path, "rb") as f:
                    plist_data = plistlib.load(f)

                # 检查URL Types
                if "CFBundleURLTypes" in plist_data:
                    for url_type in plist_data["CFBundleURLTypes"]:
                        if "CFBundleURLSchemes" in url_type:
                            for scheme in url_type["CFBundleURLSchemes"]:
                                scheme_info = {
                                    "scheme": scheme,
                                    "name": url_type.get("CFBundleURLName", "Unknown"),
                                    "security_assessment": self._assess_url_scheme_security(scheme),
                                }
                                ipc_analysis["url_schemes"].append(scheme_info)

                                if scheme_info["security_assessment"]["risk_level"] == "high":
                                    ipc_analysis["ipc_vulnerabilities"].append(
                                        {
                                            "type": "insecure_url_scheme",
                                            "scheme": scheme,
                                            "severity": "high",
                                            "description": f"URL scheme '{scheme}' 可能存在安全风险",
                                            "recommendation": "验证URL scheme输入并实施适当的访问控制",
                                        }
                                    )

                # 检查App Groups
                if "com.apple.security.application-groups" in plist_data:
                    app_groups = plist_data["com.apple.security.application-groups"]
                    for group in app_groups:
                        group_info = {
                            "group": group,
                            "shared_data_risk": self._assess_app_group_risk(group),
                        }
                        ipc_analysis["app_groups"].append(group_info)

            except Exception as e:
                logger.warning(f"分析IPC配置时出错: {info_plist_path} - {e}")

        # 检查共享容器
        shared_container_path = os.path.join(sandbox_path, "Library/Group Containers")
        if os.path.exists(shared_container_path):
            for container in os.listdir(shared_container_path):
                container_path = os.path.join(shared_container_path, container)
                if os.path.isdir(container_path):
                    container_info = {
                        "container": container,
                        "size": self._get_directory_size(container_path),
                        "sensitive_data": self._check_sensitive_data_in_container(container_path),
                    }
                    ipc_analysis["shared_containers"].append(container_info)

                    if container_info["sensitive_data"]:
                        ipc_analysis["ipc_vulnerabilities"].append(
                            {
                                "type": "sensitive_data_in_shared_container",
                                "container": container,
                                "severity": "high",
                                "description": f"共享容器 '{container}' 中发现敏感数据",
                                "recommendation": "避免在共享容器中存储敏感数据，或使用适当的加密",
                            }
                        )

        # 生成IPC安全建议
        if ipc_analysis["ipc_vulnerabilities"]:
            ipc_analysis["recommendations"].append("修复所有IPC安全漏洞")
            ipc_analysis["recommendations"].append("对URL scheme实施严格的输入验证")
            ipc_analysis["recommendations"].append("最小化应用间的数据共享")
            ipc_analysis["recommendations"].append("使用加密保护共享数据")

        return ipc_analysis

    # 辅助方法

    def _is_text_file(self, file_path: str) -> bool:
        """判断是否为文本文件"""
        text_extensions = [
            ".txt",
            ".log",
            ".json",
            ".xml",
            ".plist",
            ".js",
            ".css",
            ".html",
            ".m",
            ".h",
            ".swift",
            ".c",
            ".cpp",
        ]
        return any(file_path.lower().endswith(ext) for ext in text_extensions)

    def _extract_context(self, content: str, match: str, context_size: int = 50) -> str:
        """提取匹配的上下文"""
        index = content.find(match)
        if index == -1:
            return ""

        start = max(0, index - context_size)
        end = min(len(content), index + len(match) + context_size)

        context = content[start:end]
        return context.replace("\n", " ").strip()

    def _find_files_by_extension(self, sandbox_path: str, extensions: List[str]) -> List[str]:
        """按扩展名查找文件"""
        files = []
        for root, dirs, filenames in os.walk(sandbox_path):
            for filename in filenames:
                if any(filename.lower().endswith(ext) for ext in extensions):
                    files.append(os.path.join(root, filename))
        return files

    def _find_files_by_pattern(self, sandbox_path: str, pattern: str) -> List[str]:
        """按模式查找文件"""
        import fnmatch

        files = []
        for root, dirs, filenames in os.walk(sandbox_path):
            for filename in filenames:
                if fnmatch.fnmatch(filename, pattern):
                    files.append(os.path.join(root, filename))
        return files

    def _find_keychain_files(self, sandbox_path: str) -> List[str]:
        """查找钥匙串相关文件"""
        keychain_patterns = ["*.keychain", "*.keychain-db", "keychain-2.db"]
        files = []
        for pattern in keychain_patterns:
            files.extend(self._find_files_by_pattern(sandbox_path, pattern))
        return files

    def _find_source_files(self, sandbox_path: str) -> List[str]:
        """查找源代码文件"""
        source_extensions = [".m", ".h", ".swift", ".c", ".cpp", ".mm"]
        return self._find_files_by_extension(sandbox_path, source_extensions)

    def _find_info_plist(self, sandbox_path: str) -> Optional[str]:
        """查找Info.plist文件"""
        for root, dirs, files in os.walk(sandbox_path):
            if "Info.plist" in files:
                return os.path.join(root, "Info.plist")
        return None

    def _check_keychain_encryption(self, file_path: str) -> bool:
        """检查钥匙串文件是否加密"""
        try:
            with open(file_path, "rb") as f:
                header = f.read(16)
                # 简单检查文件头来判断是否加密
                return not header.startswith(b"SQLite format 3")
        except Exception:
            return True

    def _find_keychain_api_usage(self, content: str) -> List[str]:
        """查找钥匙串API使用"""
        keychain_apis = [
            "SecItemAdd",
            "SecItemUpdate",
            "SecItemDelete",
            "SecItemCopyMatching",
            "kSecClass",
            "kSecAttr",
        ]

        found_apis = []
        for api in keychain_apis:
            if api in content:
                found_apis.append(api)

        return found_apis

    def _assess_keychain_api_security(self, apis: List[str]) -> Dict[str, Any]:
        """评估钥匙串API使用安全性"""
        security_assessment = {"secure": True, "issues": []}

        # 这里可以添加更详细的安全评估逻辑
        if "SecItemAdd" in apis and "kSecAttrAccessible" not in apis:
            security_assessment["secure"] = False
            security_assessment["issues"].append("未设置适当的可访问性属性")

        return security_assessment

    def _find_used_permissions(self, sandbox_path: str) -> List[Dict[str, Any]]:
        """查找实际使用的权限"""
        used_permissions = []

        # 权限API映射
        permission_apis = {
            "NSCameraUsageDescription": ["AVCaptureDevice", "UIImagePickerController"],
            "NSMicrophoneUsageDescription": ["AVAudioRecorder", "AVCaptureDevice"],
            "NSLocationWhenInUseUsageDescription": [
                "CLLocationManager",
                "requestWhenInUseAuthorization",
            ],
            "NSLocationAlwaysUsageDescription": ["CLLocationManager", "requestAlwaysAuthorization"],
            "NSContactsUsageDescription": ["CNContactStore", "CNContact"],
            "NSCalendarsUsageDescription": ["EKEventStore", "EKCalendar"],
            "NSPhotoLibraryUsageDescription": ["PHPhotoLibrary", "UIImagePickerController"],
            "NSFaceIDUsageDescription": ["LAContext", "evaluatePolicy"],
        }

        source_files = self._find_source_files(sandbox_path)

        for source_file in source_files:
            try:
                with open(source_file, encoding="utf-8", errors="ignore") as f:
                    content = f.read()

                for permission, apis in permission_apis.items():
                    for api in apis:
                        if api in content:
                            used_permissions.append(
                                {
                                    "permission": permission,
                                    "api": api,
                                    "file": os.path.relpath(source_file, sandbox_path),
                                }
                            )
                            break

            except Exception as e:
                logger.warning(f"查找使用权限时出错: {source_file} - {e}")

        return used_permissions

    def _categorize_permission(self, permission: str) -> str:
        """权限分类"""
        categories = {
            "privacy": [
                "Camera",
                "Microphone",
                "Location",
                "Contacts",
                "Calendar",
                "Photo",
                "FaceID",
            ],
            "hardware": ["Motion", "Bluetooth", "HomeKit"],
            "health": ["Health"],
            "media": ["Music", "Speech"],
        }

        for category, keywords in categories.items():
            if any(keyword in permission for keyword in keywords):
                return category

        return "other"

    def _assess_permission_risk(self, permission: str) -> str:
        """评估权限风险级别"""
        high_risk = ["Location", "Contacts", "Calendar", "Photo", "Camera", "Microphone", "Health"]
        medium_risk = ["FaceID", "Bluetooth", "Motion"]

        if any(risk in permission for risk in high_risk):
            return "high"
        if any(risk in permission for risk in medium_risk):
            return "medium"
        return "low"

    def _get_crypto_recommendation(self, algorithm: str) -> str:
        """获取加密算法建议"""
        recommendations = {
            "DES": "使用AES-256替代DES",
            "3DES": "使用AES-256替代3DES",
            "MD5": "使用SHA-256或SHA-512替代MD5",
            "SHA1": "使用SHA-256或SHA-512替代SHA1",
            "RC4": "使用AES-GCM替代RC4",
            "ECB": "使用CBC或GCM模式替代ECB模式",
            "RSA512": "使用至少2048位的RSA密钥",
            "RSA1024": "使用至少2048位的RSA密钥",
        }

        for pattern, recommendation in recommendations.items():
            if pattern.lower() in algorithm.lower():
                return recommendation

        return "使用现代加密算法和安全的配置"

    def _assess_url_scheme_security(self, scheme: str) -> Dict[str, Any]:
        """评估URL scheme安全性"""
        assessment = {"risk_level": "low", "issues": []}

        # 常见的不安全scheme
        if scheme.lower() in ["http", "ftp", "telnet"]:
            assessment["risk_level"] = "high"
            assessment["issues"].append("使用不安全的协议")

        # 过于通用的scheme
        if len(scheme) < 5 or scheme.lower() in ["app", "open", "launch"]:
            assessment["risk_level"] = "medium"
            assessment["issues"].append("URL scheme过于通用，容易被恶意应用劫持")

        return assessment

    def _assess_app_group_risk(self, group: str) -> str:
        """评估App Group风险"""
        # 这里可以添加更详细的风险评估逻辑
        if "shared" in group.lower() or "common" in group.lower():
            return "medium"
        return "low"

    def _get_directory_size(self, path: str) -> int:
        """获取目录大小"""
        total_size = 0
        for dirpath, dirnames, filenames in os.walk(path):
            for filename in filenames:
                filepath = os.path.join(dirpath, filename)
                try:
                    total_size += os.path.getsize(filepath)
                except Exception:
                    pass
        return total_size

    def _check_sensitive_data_in_container(self, container_path: str) -> bool:
        """检查容器中的敏感数据"""
        sensitive_files = []

        for root, dirs, files in os.walk(container_path):
            for file in files:
                file_path = os.path.join(root, file)

                # 检查文件名
                sensitivity = self._check_filename_sensitivity(file)
                if sensitivity != SensitivityLevel.INFO:
                    return True

                # 检查文件内容
                if self._is_text_file(file_path):
                    try:
                        with open(file_path, encoding="utf-8", errors="ignore") as f:
                            content = f.read(10240)  # 只读取前10KB

                        sensitive_data = self._find_sensitive_data(content)
                        if sensitive_data and sensitive_data["level"] != SensitivityLevel.INFO:
                            return True
                    except Exception:
                        pass

        return False

    def _assess_violation_severity(self, violation_type: ViolationType) -> str:
        """评估违规严重性"""
        severity_map = {
            ViolationType.FILE_ACCESS: "high",
            ViolationType.NETWORK_ACCESS: "medium",
            ViolationType.PROCESS_ACCESS: "high",
            ViolationType.SYSTEM_CALL: "medium",
            ViolationType.KEYCHAIN_ACCESS: "high",
            ViolationType.PRIVACY_VIOLATION: "high",
        }

        return severity_map.get(violation_type, "medium")

    def _get_violation_description(self, violation_type: ViolationType) -> str:
        """获取违规描述"""
        descriptions = {
            ViolationType.FILE_ACCESS: "检测到未授权的文件系统访问",
            ViolationType.NETWORK_ACCESS: "检测到可疑的网络访问行为",
            ViolationType.PROCESS_ACCESS: "检测到进程操作违规",
            ViolationType.SYSTEM_CALL: "检测到受限的系统调用",
            ViolationType.KEYCHAIN_ACCESS: "检测到不当的钥匙串访问",
            ViolationType.PRIVACY_VIOLATION: "检测到隐私数据访问违规",
        }

        return descriptions.get(violation_type, "检测到沙盒违规行为")

    def _get_violation_recommendation(self, violation_type: ViolationType) -> str:
        """获取违规建议"""
        recommendations = {
            ViolationType.FILE_ACCESS: "仅访问应用沙盒内的文件和已授权的共享目录",
            ViolationType.NETWORK_ACCESS: "使用标准的网络API并遵循ATS配置",
            ViolationType.PROCESS_ACCESS: "避免使用私有API和进程操作",
            ViolationType.SYSTEM_CALL: "使用Apple提供的公开API",
            ViolationType.KEYCHAIN_ACCESS: "正确使用Keychain Services API",
            ViolationType.PRIVACY_VIOLATION: "请求必要的权限并遵循隐私最佳实践",
        }

        return recommendations.get(violation_type, "遵循iOS安全最佳实践")

    def _assess_leakage_severity(self, leakage_type: DataLeakageType) -> str:
        """评估数据泄露严重性"""
        severity_map = {
            DataLeakageType.LOGS: "high",
            DataLeakageType.CACHE: "medium",
            DataLeakageType.TEMP_FILES: "medium",
            DataLeakageType.BACKUP: "high",
            DataLeakageType.CLIPBOARD: "medium",
            DataLeakageType.SCREENSHOT: "low",
            DataLeakageType.NETWORK: "high",
            DataLeakageType.IPC: "medium",
        }

        return severity_map.get(leakage_type, "medium")

    def _get_leakage_recommendation(self, leakage_type: DataLeakageType) -> str:
        """获取数据泄露建议"""
        recommendations = {
            DataLeakageType.LOGS: "避免在日志中记录敏感信息，使用日志级别控制",
            DataLeakageType.CACHE: "对缓存数据进行加密，定期清理缓存",
            DataLeakageType.TEMP_FILES: "及时删除临时文件，避免存储敏感数据",
            DataLeakageType.BACKUP: "禁用敏感数据的iCloud备份",
            DataLeakageType.CLIPBOARD: "限制剪贴板的使用，避免复制敏感信息",
            DataLeakageType.SCREENSHOT: "在显示敏感信息时禁用屏幕截图",
            DataLeakageType.NETWORK: "使用HTTPS和证书固定，避免明文传输",
            DataLeakageType.IPC: "验证IPC数据，使用加密保护敏感信息",
        }

        return recommendations.get(leakage_type, "实施数据保护最佳实践")

    def _get_sensitive_data_recommendation(self, level: SensitivityLevel, pattern: str) -> str:
        """获取敏感数据建议"""
        if level == SensitivityLevel.HIGH:
            if "key" in pattern.lower() or "secret" in pattern.lower():
                return "永远不要在代码或配置文件中硬编码密钥，使用安全的密钥管理服务"
            if "password" in pattern.lower():
                return "不要存储明文密码，使用安全的凭证管理系统"
            if "credit" in pattern.lower() or "card" in pattern.lower():
                return "遵循PCI DSS标准处理信用卡信息"
            if "bitcoin" in pattern.lower() or "0x" in pattern:
                return "使用硬件钱包或安全的密钥管理系统存储加密货币密钥"
            return "对高敏感度数据使用强加密并限制访问"

        if level == SensitivityLevel.MEDIUM:
            return "对个人信息使用适当的保护措施，遵循隐私法规"

        return "定期审查数据存储实践，最小化数据收集"

    def _generate_advanced_recommendations(self, analysis_result: Dict[str, Any]) -> List[str]:
        """生成高级安全建议"""
        recommendations = []

        # 基于分析结果生成针对性建议
        if analysis_result.get("advanced_sensitive_data"):
            recommendations.append("立即移除或加密所有检测到的高敏感度数据")
            recommendations.append("实施密钥管理最佳实践，避免硬编码敏感信息")

        if analysis_result.get("sandbox_violations"):
            recommendations.append("审查并修复所有沙盒违规行为")
            recommendations.append("仅使用Apple批准的API和功能")

        if analysis_result.get("data_leakage"):
            recommendations.append("实施全面的数据泄露防护策略")
            recommendations.append("对所有敏感数据传输和存储使用加密")

        keychain_analysis = analysis_result.get("keychain_analysis", {})
        if keychain_analysis.get("keychain_vulnerabilities"):
            recommendations.append("加强钥匙串安全配置")
            recommendations.append("设置适当的钥匙串项目访问控制")

        crypto_analysis = analysis_result.get("crypto_usage", {})
        if crypto_analysis.get("weak_crypto"):
            recommendations.append("升级所有弱加密算法到现代标准")
            recommendations.append("实施加密密钥轮换策略")

        network_analysis = analysis_result.get("network_security", {})
        if network_analysis.get("insecure_connections"):
            recommendations.append("启用App Transport Security (ATS)")
            recommendations.append("实施证书固定防止中间人攻击")

        # 添加通用安全建议
        recommendations.extend(
            [
                "定期进行安全审计和渗透测试",
                "实施安全开发生命周期(SDL)",
                "保持所有依赖项和框架的更新",
                "实施最小权限原则",
                "启用所有可用的iOS安全功能",
            ]
        )

        # 去重并返回
        return list(dict.fromkeys(recommendations))

    def _calculate_advanced_risk_score(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """计算高级风险评分"""
        risk_score = {"total_score": 0, "max_score": 100, "risk_level": "low", "breakdown": {}}

        # 评分权重
        weights = {
            "advanced_sensitive_data": 15,
            "sandbox_violations": 20,
            "data_leakage": 15,
            "keychain_vulnerabilities": 10,
            "weak_crypto": 15,
            "insecure_connections": 15,
            "permission_issues": 10,
        }

        # 计算各项得分
        if analysis_result.get("advanced_sensitive_data"):
            high_sensitivity_count = sum(
                1 for item in analysis_result["advanced_sensitive_data"] if item["level"] == "high"
            )
            score = min(weights["advanced_sensitive_data"], high_sensitivity_count * 3)
            risk_score["breakdown"]["advanced_sensitive_data"] = score
            risk_score["total_score"] += score

        if analysis_result.get("sandbox_violations"):
            violation_count = len(analysis_result["sandbox_violations"])
            score = min(weights["sandbox_violations"], violation_count * 4)
            risk_score["breakdown"]["sandbox_violations"] = score
            risk_score["total_score"] += score

        if analysis_result.get("data_leakage"):
            leakage_count = sum(
                len(findings) for findings in analysis_result["data_leakage"].values()
            )
            score = min(weights["data_leakage"], leakage_count * 3)
            risk_score["breakdown"]["data_leakage"] = score
            risk_score["total_score"] += score

        keychain_analysis = analysis_result.get("keychain_analysis", {})
        if keychain_analysis.get("keychain_vulnerabilities"):
            vulnerability_count = len(keychain_analysis["keychain_vulnerabilities"])
            score = min(weights["keychain_vulnerabilities"], vulnerability_count * 5)
            risk_score["breakdown"]["keychain_vulnerabilities"] = score
            risk_score["total_score"] += score

        crypto_analysis = analysis_result.get("crypto_usage", {})
        if crypto_analysis.get("weak_crypto"):
            weak_crypto_count = len(crypto_analysis["weak_crypto"])
            score = min(weights["weak_crypto"], weak_crypto_count * 5)
            risk_score["breakdown"]["weak_crypto"] = score
            risk_score["total_score"] += score

        network_analysis = analysis_result.get("network_security", {})
        if network_analysis.get("insecure_connections"):
            insecure_count = len(network_analysis["insecure_connections"])
            score = min(weights["insecure_connections"], insecure_count * 5)
            risk_score["breakdown"]["insecure_connections"] = score
            risk_score["total_score"] += score

        permission_analysis = analysis_result.get("permission_analysis", {})
        if permission_analysis.get("dangerous_permissions"):
            dangerous_count = len(permission_analysis["dangerous_permissions"])
            score = min(weights["permission_issues"], dangerous_count * 3)
            risk_score["breakdown"]["permission_issues"] = score
            risk_score["total_score"] += score

        # 确定风险级别
        if risk_score["total_score"] >= 60:
            risk_score["risk_level"] = "critical"
        elif risk_score["total_score"] >= 40:
            risk_score["risk_level"] = "high"
        elif risk_score["total_score"] >= 20:
            risk_score["risk_level"] = "medium"
        else:
            risk_score["risk_level"] = "low"

        return risk_score

    def cleanup(self) -> None:
        """清理临时资源"""
        super().cleanup()
        # 这里可以添加额外的清理逻辑


# 使用示例
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="增强版iOS沙盒安全分析")
    parser.add_argument("sandbox_path", help="沙盒目录路径")
    parser.add_argument("--output", help="输出文件路径")
    parser.add_argument("--verbose", action="store_true", help="详细输出")

    args = parser.parse_args()

    # 配置日志级别
    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)
    else:
        logging.basicConfig(level=logging.INFO)

    # 创建分析器
    analyzer = EnhancedSandboxAnalyzer()

    # 执行高级分析
    result = analyzer.analyze_sandbox_advanced(args.sandbox_path)

    # 保存或显示结果
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)
        logger.info(f"分析结果已保存到: {args.output}")
    else:
        print("\n===== 增强版iOS沙盒安全分析摘要 =====")
        risk_score = result.get("advanced_risk_score", {})
        print(
            f"总体风险评分: {risk_score.get('total_score', 0)}/{risk_score.get('max_score', 100)}"
        )
        print(f"风险级别: {risk_score.get('risk_level', 'unknown').upper()}")

        # 显示各项分析结果
        if result.get("advanced_sensitive_data"):
            print(f"\n高级敏感数据发现: {len(result['advanced_sensitive_data'])} 项")
            for item in result["advanced_sensitive_data"][:3]:
                print(f"  - [{item['level']}] {item['path']}")

        if result.get("sandbox_violations"):
            print(f"\n沙盒违规: {len(result['sandbox_violations'])} 项")
            for violation in result["sandbox_violations"][:3]:
                print(f"  - [{violation['type']}] {violation['description']}")

        if result.get("data_leakage"):
            print(f"\n数据泄露风险: {len(result['data_leakage'])} 类型")
            for leakage_type, findings in list(result["data_leakage"].items())[:3]:
                print(f"  - {leakage_type}: {len(findings)} 处")

        # 显示建议
        if result.get("advanced_recommendations"):
            print("\n主要建议:")
            for i, rec in enumerate(result["advanced_recommendations"][:5], 1):
                print(f"{i}. {rec}")
