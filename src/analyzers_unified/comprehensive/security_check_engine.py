"""
安全检查引擎
===========

执行各种安全检查，包括Root检测、反调试、混淆分析、加壳检测和漏洞扫描。

主要功能:
- Root检测机制分析
- 反调试保护检测
- 代码混淆分析
- 加壳和保护检测
- 已知漏洞扫描
"""

import asyncio
import hashlib
import json
import logging
import os
import re
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


class SecurityLevel(Enum):
    """安全级别"""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SecurityCheckEngine:
    """安全检查引擎"""

    def __init__(self) -> None:
        """初始化安全检查引擎"""
        # 漏洞数据库（简化版）
        self.vulnerability_db = self._load_vulnerability_db()

        # 已知恶意签名
        self.malware_signatures = self._load_malware_signatures()

        # 检测模式
        self.detection_patterns = {
            "root_detection": self._get_root_detection_patterns(),
            "anti_debugging": self._get_anti_debug_patterns(),
            "obfuscation": self._get_obfuscation_patterns(),
            "packing": self._get_packing_patterns(),
        }

    async def initialize(self) -> None:
        """初始化引擎"""
        logger.info("Initializing Security Check Engine")

    async def check(self, apk_path: str, work_dir: Path, config: Dict[str, bool]) -> Dict[str, Any]:
        """
        执行安全检查

        Args:
            apk_path: APK文件路径
            work_dir: 工作目录
            config: 检查配置

        Returns:
            安全检查结果
        """
        logger.info(f"Starting security checks for {apk_path}")

        results = {
            "root_detection": {},
            "anti_debugging": {},
            "obfuscation": {},
            "packing": {},
            "vulnerabilities": [],
            "malware_check": {},
            "overall_risk": 0,
        }

        extract_dir = work_dir / "extracted"

        # 1. Root检测分析
        if config.get("root_detection", True):
            root_results = await self._check_root_detection(extract_dir)
            results["root_detection"] = root_results

        # 2. 反调试检测
        if config.get("anti_debugging", True):
            anti_debug_results = await self._check_anti_debugging(extract_dir)
            results["anti_debugging"] = anti_debug_results

        # 3. 混淆分析
        if config.get("obfuscation", True):
            obfuscation_results = await self._check_obfuscation(extract_dir)
            results["obfuscation"] = obfuscation_results

        # 4. 加壳检测
        if config.get("packing", True):
            packing_results = await self._check_packing(apk_path, extract_dir)
            results["packing"] = packing_results

        # 5. 漏洞扫描
        if config.get("vulnerability_scan", True):
            vuln_results = await self._scan_vulnerabilities(apk_path, extract_dir)
            results["vulnerabilities"] = vuln_results

        # 6. 恶意软件检查
        malware_results = await self._check_malware(apk_path, extract_dir)
        results["malware_check"] = malware_results

        # 7. 计算总体风险
        results["overall_risk"] = self._calculate_overall_risk(results)

        return results

    def _load_vulnerability_db(self) -> Dict[str, Any]:
        """加载漏洞数据库"""
        # 简化的漏洞数据库
        return {
            "CVE-2021-0928": {
                "title": "Android System UI Privilege Escalation",
                "severity": "high",
                "affected_versions": ["10", "11"],
                "description": "Privilege escalation vulnerability in System UI",
                "cwe": "CWE-269",
            },
            "CVE-2020-0219": {
                "title": "MediaTek Command Injection",
                "severity": "critical",
                "affected_components": ["libMtkOmxVdec"],
                "description": "Command injection in MediaTek components",
                "cwe": "CWE-78",
            },
        }

    def _load_malware_signatures(self) -> Dict[str, Any]:
        """加载恶意软件签名"""
        # 简化的恶意签名数据库
        return {
            "banking_trojans": {
                "patterns": ["com.banking.trojan", "overlay.attack", "keylogger.service"],
                "hashes": [],
            },
            "adware": {"patterns": ["com.airpush", "com.startapp", "com.mobclix"], "hashes": []},
        }

    def _get_root_detection_patterns(self) -> Dict[str, List[str]]:
        """获取Root检测模式"""
        return {
            "files": [
                "/system/app/Superuser.apk",
                "/sbin/su",
                "/system/bin/su",
                "/system/xbin/su",
                "/data/local/xbin/su",
                "/data/local/bin/su",
                "/system/sd/xbin/su",
                "/system/bin/failsafe/su",
                "/data/local/su",
                "/su/bin/su",
            ],
            "packages": [
                "com.topjohnwu.magisk",
                "com.koushikdutta.superuser",
                "com.noshufou.android.su",
                "com.noshufou.android.su.elite",
                "eu.chainfire.supersu",
            ],
            "properties": ["ro.debuggable", "ro.secure", "service.adb.root", "ro.build.selinux"],
            "commands": ["which su", "busybox", "test -f /system/xbin/su"],
        }

    def _get_anti_debug_patterns(self) -> Dict[str, List[str]]:
        """获取反调试模式"""
        return {
            "apis": [
                "android.os.Debug.isDebuggerConnected",
                "android.os.Debug.waitingForDebugger",
                "ptrace",
                "TracerPid",
            ],
            "files": ["/proc/self/status", "/proc/self/stat", "/proc/self/cmdline"],
            "timing_checks": ["System.currentTimeMillis", "SystemClock.elapsedRealtime"],
            "debugger_checks": ["BuildConfig.DEBUG", "ApplicationInfo.FLAG_DEBUGGABLE"],
        }

    def _get_obfuscation_patterns(self) -> Dict[str, Any]:
        """获取混淆模式"""
        return {
            "class_patterns": {
                "proguard": [r"^[a-z]$", r"^[a-z]{1,3}$"],
                "dexguard": [r"^[oO0]{3,}", r"^[il1]{3,}"],
                "custom": [r"^[A-Za-z]{32,}$"],
            },
            "string_encryption": [
                "javax.crypto.Cipher",
                "java.security.SecureRandom",
                "android.util.Base64",
            ],
            "control_flow": ["goto", "packed-switch", "sparse-switch"],
        }

    def _get_packing_patterns(self) -> Dict[str, Any]:
        """获取加壳模式"""
        return {
            "known_packers": {
                "Bangcle": {
                    "files": ["libsecexe.so", "libsecmain.so"],
                    "classes": ["com.secneo.apkwrapper"],
                },
                "Ijiami": {"files": ["libexec.so", "libexecmain.so"], "classes": ["com.shell"]},
                "Qihoo360": {
                    "files": ["libprotectClass.so", "libjiagu.so"],
                    "classes": ["com.stub.StubApp"],
                },
                "Tencent": {
                    "files": ["libtup.so", "libshell.so"],
                    "classes": ["com.tencent.StubShell"],
                },
            },
            "generic_indicators": {
                "dynamic_dex_loading": [
                    "DexClassLoader",
                    "PathClassLoader",
                    "InMemoryDexClassLoader",
                ],
                "native_unpacking": ["attachBaseContext", "Runtime.load", "System.load"],
            },
        }

    async def _check_root_detection(self, extract_dir: Path) -> Dict[str, Any]:
        """检查Root检测机制"""
        logger.info("Checking for root detection mechanisms")

        results = {"detected": False, "methods": [], "confidence": 0, "details": []}

        patterns = self.detection_patterns["root_detection"]

        # 搜索代码中的Root检测
        found_methods = []

        # 检查文件检测
        for root_file in patterns["files"]:
            if self._search_in_code(extract_dir, root_file):
                found_methods.append({"type": "file_check", "target": root_file})

        # 检查包名检测
        for package in patterns["packages"]:
            if self._search_in_code(extract_dir, package):
                found_methods.append({"type": "package_check", "target": package})

        # 检查属性检测
        for prop in patterns["properties"]:
            if self._search_in_code(extract_dir, prop):
                found_methods.append({"type": "property_check", "target": prop})

        # 检查命令执行
        for cmd in patterns["commands"]:
            if self._search_in_code(extract_dir, cmd):
                found_methods.append({"type": "command_check", "target": cmd})

        if found_methods:
            results["detected"] = True
            results["methods"] = found_methods
            results["confidence"] = min(len(found_methods) * 20, 100)
            results["details"] = [
                f"Found {len(found_methods)} root detection methods",
                "App actively checks for root access",
            ]

        return results

    async def _check_anti_debugging(self, extract_dir: Path) -> Dict[str, Any]:
        """检查反调试保护"""
        logger.info("Checking for anti-debugging protections")

        results = {"detected": False, "techniques": [], "strength": "none", "details": []}

        patterns = self.detection_patterns["anti_debugging"]
        found_techniques = []

        # 检查调试检测API
        for api in patterns["apis"]:
            if self._search_in_code(extract_dir, api):
                found_techniques.append({"type": "api_check", "technique": api})

        # 检查进程状态检测
        for file_check in patterns["files"]:
            if self._search_in_code(extract_dir, file_check):
                found_techniques.append({"type": "proc_check", "technique": file_check})

        # 检查时间检测
        timing_count = 0
        for timing_api in patterns["timing_checks"]:
            if self._search_in_code(extract_dir, timing_api):
                timing_count += 1

        if timing_count >= 2:  # 多次时间检查可能是反调试
            found_techniques.append({"type": "timing_check", "technique": "Time-based detection"})

        if found_techniques:
            results["detected"] = True
            results["techniques"] = found_techniques

            # 评估强度
            if len(found_techniques) >= 5:
                results["strength"] = "high"
            elif len(found_techniques) >= 3:
                results["strength"] = "medium"
            else:
                results["strength"] = "low"

            results["details"] = [
                f"Found {len(found_techniques)} anti-debugging techniques",
                f"Protection strength: {results['strength']}",
            ]

        return results

    async def _check_obfuscation(self, extract_dir: Path) -> Dict[str, Any]:
        """检查代码混淆"""
        logger.info("Checking code obfuscation")

        results = {"detected": False, "level": "none", "types": [], "tools": [], "details": []}

        patterns = self.detection_patterns["obfuscation"]
        obfuscation_indicators = []

        # 反欺骗止血: 原"类名混淆检查"未实现 (注释"这里应该解析DEX文件检查类名/简化实现"),
        # 却对**任意含 .dex 的 APK 无条件** append class_name_obfuscation confidence=0.7 → 每个
        # APK 恒报伪造类名混淆 (并据此推断 "ProGuard" 工具), 违反"禁止伪造结果"铁律。真实类名
        # 混淆检测需解析 DEX 类名/方法名熵。实现前不伪造; 下方 string_encryption 是真实检查 (保留)。

        # 检查字符串加密 (真实: _search_in_code 扫描真实代码)
        for enc_api in patterns["string_encryption"]:
            if self._search_in_code(extract_dir, enc_api):
                obfuscation_indicators.append({"type": "string_encryption", "api": enc_api})

        # 检查控制流混淆
        # 简化实现，实际应分析字节码

        if obfuscation_indicators:
            results["detected"] = True

            # 判断混淆级别
            indicator_count = len(obfuscation_indicators)
            if indicator_count >= 4:
                results["level"] = "high"
            elif indicator_count >= 2:
                results["level"] = "medium"
            else:
                results["level"] = "low"

            results["types"] = [ind["type"] for ind in obfuscation_indicators]

            # 尝试识别混淆工具
            if "class_name_obfuscation" in results["types"]:
                results["tools"].append("ProGuard or similar")

        return results

    async def _check_packing(self, apk_path: str, extract_dir: Path) -> Dict[str, Any]:
        """检查加壳保护"""
        logger.info("Checking for packing/protection")

        results = {
            "detected": False,
            "packer": "none",
            "confidence": 0,
            "indicators": [],
            "details": [],
        }

        patterns = self.detection_patterns["packing"]

        # 检查已知加壳器
        for packer_name, packer_info in patterns["known_packers"].items():
            found_indicators = []

            # 检查特征文件
            for packer_file in packer_info["files"]:
                if (extract_dir / "lib").exists():
                    for lib_file in (extract_dir / "lib").rglob(packer_file):
                        found_indicators.append({"type": "file", "value": packer_file})

            # 检查特征类
            for packer_class in packer_info["classes"]:
                if self._search_in_code(extract_dir, packer_class):
                    found_indicators.append({"type": "class", "value": packer_class})

            if found_indicators:
                results["detected"] = True
                results["packer"] = packer_name
                results["confidence"] = min(len(found_indicators) * 50, 100)
                results["indicators"] = found_indicators
                break

        # 如果没有检测到已知加壳器，检查通用指标
        if not results["detected"]:
            generic_indicators = []

            # 检查动态加载
            for dex_loader in patterns["generic_indicators"]["dynamic_dex_loading"]:
                if self._search_in_code(extract_dir, dex_loader):
                    generic_indicators.append({"type": "dynamic_loading", "value": dex_loader})

            # 检查native解壳
            for native_api in patterns["generic_indicators"]["native_unpacking"]:
                if self._search_in_code(extract_dir, native_api):
                    generic_indicators.append({"type": "native_unpacking", "value": native_api})

            if generic_indicators:
                results["detected"] = True
                results["packer"] = "unknown"
                results["confidence"] = min(len(generic_indicators) * 30, 70)
                results["indicators"] = generic_indicators

        if results["detected"]:
            results["details"] = [
                f"Packer detected: {results['packer']}",
                f"Confidence: {results['confidence']}%",
                f"Indicators found: {len(results['indicators'])}",
            ]

        return results

    async def _scan_vulnerabilities(self, apk_path: str, extract_dir: Path) -> List[Dict[str, Any]]:
        """扫描已知漏洞"""
        logger.info("Scanning for known vulnerabilities")

        vulnerabilities = []

        # 检查组件漏洞
        component_vulns = self._check_component_vulnerabilities(extract_dir)
        vulnerabilities.extend(component_vulns)

        # 检查加密漏洞
        crypto_vulns = self._check_crypto_vulnerabilities(extract_dir)
        vulnerabilities.extend(crypto_vulns)

        # 检查网络漏洞
        network_vulns = self._check_network_vulnerabilities(extract_dir)
        vulnerabilities.extend(network_vulns)

        # 检查注入漏洞
        injection_vulns = self._check_injection_vulnerabilities(extract_dir)
        vulnerabilities.extend(injection_vulns)

        return vulnerabilities

    def _check_component_vulnerabilities(self, extract_dir: Path) -> List[Dict[str, Any]]:
        """检查组件漏洞"""
        vulns = []

        # 检查Activity劫持
        if self._search_in_code(extract_dir, 'android:exported="true"'):
            vulns.append(
                {
                    "id": "VULN-001",
                    "title": "Exported Component Vulnerability",
                    "severity": "medium",
                    "cwe": "CWE-927",
                    "description": "Exported components without proper permission checks",
                    "location": "AndroidManifest.xml",
                    "remediation": "Add permission requirements to exported components",
                }
            )

        # 检查Provider注入
        if self._search_in_code(extract_dir, "content://"):
            # 简化检查，实际应该分析URI处理
            vulns.append(
                {
                    "id": "VULN-002",
                    "title": "Potential Content Provider Injection",
                    "severity": "medium",
                    "cwe": "CWE-89",
                    "description": "Content provider may be vulnerable to SQL injection",
                    "location": "Content Provider implementation",
                    "remediation": "Use parameterized queries and input validation",
                }
            )

        return vulns

    def _check_crypto_vulnerabilities(self, extract_dir: Path) -> List[Dict[str, Any]]:
        """检查加密漏洞"""
        vulns = []

        # 检查弱加密算法
        weak_algos = ["DES", "MD5", "SHA1", "RC4"]
        for algo in weak_algos:
            if self._search_in_code(extract_dir, f'"{algo}"') or self._search_in_code(
                extract_dir, f'.getInstance("{algo}")'
            ):
                vulns.append(
                    {
                        "id": f"VULN-CRYPTO-{algo}",
                        "title": f"Weak Cryptographic Algorithm: {algo}",
                        "severity": "high",
                        "cwe": "CWE-327",
                        "description": f"Application uses weak cryptographic algorithm {algo}",
                        "location": "Cryptographic implementation",
                        "remediation": "Use strong algorithms like AES-256, SHA-256",
                    }
                )

        # 检查硬编码密钥
        if self._search_in_code(extract_dir, "SecretKeySpec") and (
            self._search_in_code(extract_dir, '"[A-Za-z0-9]{16,}"')
            or self._search_in_code(extract_dir, "byte\\[\\]\\s*{.*}")
        ):
            vulns.append(
                {
                    "id": "VULN-003",
                    "title": "Hardcoded Cryptographic Key",
                    "severity": "critical",
                    "cwe": "CWE-798",
                    "description": "Cryptographic key appears to be hardcoded",
                    "location": "Key initialization code",
                    "remediation": "Store keys securely using Android Keystore",
                }
            )

        return vulns

    def _check_network_vulnerabilities(self, extract_dir: Path) -> List[Dict[str, Any]]:
        """检查网络漏洞"""
        vulns = []

        # 检查HTTP使用
        if self._search_in_code(extract_dir, "http://") and not self._search_in_code(
            extract_dir, "https://"
        ):
            vulns.append(
                {
                    "id": "VULN-004",
                    "title": "Cleartext Network Traffic",
                    "severity": "medium",
                    "cwe": "CWE-319",
                    "description": "Application uses unencrypted HTTP connections",
                    "location": "Network communication code",
                    "remediation": "Use HTTPS for all network communications",
                }
            )

        # 检查证书验证
        if self._search_in_code(extract_dir, "setHostnameVerifier") or self._search_in_code(
            extract_dir, "ALLOW_ALL_HOSTNAME_VERIFIER"
        ):
            vulns.append(
                {
                    "id": "VULN-005",
                    "title": "Disabled Certificate Validation",
                    "severity": "high",
                    "cwe": "CWE-295",
                    "description": "SSL/TLS certificate validation may be disabled",
                    "location": "SSL/TLS configuration",
                    "remediation": "Enable proper certificate validation",
                }
            )

        return vulns

    def _check_injection_vulnerabilities(self, extract_dir: Path) -> List[Dict[str, Any]]:
        """检查注入漏洞"""
        vulns = []

        # SQL注入
        if self._search_in_code(extract_dir, "rawQuery") or self._search_in_code(
            extract_dir, "execSQL"
        ):
            vulns.append(
                {
                    "id": "VULN-006",
                    "title": "Potential SQL Injection",
                    "severity": "high",
                    "cwe": "CWE-89",
                    "description": "Raw SQL queries may be vulnerable to injection",
                    "location": "Database queries",
                    "remediation": "Use parameterized queries",
                }
            )

        # WebView JavaScript注入
        if self._search_in_code(extract_dir, "addJavascriptInterface") and self._search_in_code(
            extract_dir, "setJavaScriptEnabled(true)"
        ):
            vulns.append(
                {
                    "id": "VULN-007",
                    "title": "WebView JavaScript Interface Vulnerability",
                    "severity": "high",
                    "cwe": "CWE-749",
                    "description": "WebView exposes dangerous JavaScript interface",
                    "location": "WebView configuration",
                    "remediation": "Remove JavaScript interface or restrict to HTTPS origins",
                }
            )

        return vulns

    async def _check_malware(self, apk_path: str, extract_dir: Path) -> Dict[str, Any]:
        """检查恶意软件"""
        logger.info("Checking for malware indicators")

        results = {
            "detected": False,
            "confidence": 0,
            "type": "none",
            "indicators": [],
            "details": [],
        }

        indicators = []

        # 检查恶意模式
        for mal_type, mal_info in self.malware_signatures.items():
            for pattern in mal_info["patterns"]:
                if self._search_in_code(extract_dir, pattern):
                    indicators.append({"type": mal_type, "pattern": pattern})

        # 检查可疑行为
        suspicious_behaviors = [
            ("sms_theft", ["sendTextMessage", "SMS_RECEIVED"]),
            ("call_intercept", ["TelephonyManager", "CALL_STATE"]),
            ("keylogger", ["dispatchKeyEvent", "TYPE_TEXT_FLAG_NO_SUGGESTIONS"]),
            ("overlay_attack", ["TYPE_SYSTEM_ALERT", "SYSTEM_ALERT_WINDOW"]),
        ]

        for behavior_type, behavior_patterns in suspicious_behaviors:
            pattern_count = 0
            for pattern in behavior_patterns:
                if self._search_in_code(extract_dir, pattern):
                    pattern_count += 1

            if pattern_count >= len(behavior_patterns) // 2:
                indicators.append({"type": "suspicious_behavior", "behavior": behavior_type})

        if indicators:
            results["detected"] = True
            results["confidence"] = min(len(indicators) * 25, 100)
            results["indicators"] = indicators

            # 判断恶意软件类型
            indicator_types = [ind["type"] for ind in indicators]
            if "banking_trojans" in indicator_types:
                results["type"] = "banking_trojan"
            elif "adware" in indicator_types:
                results["type"] = "adware"
            else:
                results["type"] = "potentially_unwanted"

        return results

    def _search_in_code(self, extract_dir: Path, pattern: str) -> bool:
        """在代码中搜索模式"""
        # 简化实现，实际应该搜索反编译后的代码
        # 这里只搜索字符串资源和部分文件

        search_files = ["strings.xml", "AndroidManifest.xml", "resources.arsc"]

        for search_file in search_files:
            for file_path in extract_dir.rglob(search_file):
                try:
                    with open(file_path, encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                        if pattern in content:
                            return True
                except Exception:
                    pass

        # 也检查.dex文件（粗略检查）
        for dex_file in extract_dir.glob("*.dex"):
            try:
                with open(dex_file, "rb") as f:
                    content = f.read()
                    if pattern.encode("utf-8") in content:
                        return True
            except Exception:
                pass

        return False

    def _calculate_overall_risk(self, results: Dict[str, Any]) -> float:
        """计算总体风险分数"""
        risk_score = 0

        # Root检测
        if results["root_detection"].get("detected"):
            risk_score += 5  # 有root检测不一定是坏事

        # 反调试
        anti_debug = results["anti_debugging"]
        if anti_debug.get("detected"):
            strength = anti_debug.get("strength", "low")
            if strength == "high":
                risk_score += 15
            elif strength == "medium":
                risk_score += 10
            else:
                risk_score += 5

        # 混淆
        obfuscation = results["obfuscation"]
        if obfuscation.get("detected"):
            level = obfuscation.get("level", "low")
            if level == "high":
                risk_score += 10  # 高度混淆可能隐藏恶意代码
            elif level == "medium":
                risk_score += 5

        # 加壳
        if results["packing"].get("detected"):
            risk_score += 20  # 加壳通常用于隐藏恶意行为

        # 漏洞
        vulnerabilities = results.get("vulnerabilities", [])
        for vuln in vulnerabilities:
            severity = vuln.get("severity", "low")
            if severity == "critical":
                risk_score += 15
            elif severity == "high":
                risk_score += 10
            elif severity == "medium":
                risk_score += 5

        # 恶意软件
        malware = results["malware_check"]
        if malware.get("detected"):
            confidence = malware.get("confidence", 0)
            risk_score += confidence * 0.5  # 最多增加50分

        # 确保分数在0-100范围内
        return min(max(risk_score, 0), 100)
