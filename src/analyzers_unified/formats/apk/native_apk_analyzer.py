#!/usr/bin/env python3

"""
原生APK分析器
集成MobSF功能，实现完全原生的APK分析
"""

import hashlib
import json
import logging
import os
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.utils.safe_extract import safe_extract_member

from ...core.data_access_layer import data_access
from ...core.native_aapt import NativeAAPT
from ...core.security_rules import default_rules_engine
from ...core.tool_manager import tool_manager


class NativeAPKAnalyzer:
    """原生APK分析器 - 从MobSF移植并增强"""

    def __init__(self) -> None:
        """初始化APK分析器"""
        self.logger = logging.getLogger(__name__)

    def can_analyze(self, file_path: str) -> bool:
        """检查是否能分析给定的文件"""
        if not os.path.exists(file_path):
            return False

        try:
            with zipfile.ZipFile(file_path, "r") as z:
                return "AndroidManifest.xml" in z.namelist()
        except Exception:
            return False

    def analyze(self, file_path: str, options: Dict[str, Any] = None) -> Dict[str, Any]:
        """分析APK文件 - 全面集成MobSF功能"""
        if not os.path.exists(file_path):
            return {"error": "文件不存在", "success": False}

        if not self.can_analyze(file_path):
            return {"error": "不是有效的APK文件", "success": False}

        result = {
            "success": True,
            "file_info": self._get_file_info(file_path),
            "analysis_results": {},
        }

        # 分析选项
        options = options or {}
        plugins = options.get(
            "plugins",
            [
                "basic_info",
                "permissions",
                "components",
                "strings",
                "manifest_analysis",
                "security_checks",
                "aapt_analysis",
            ],
        )

        try:
            # 基本信息
            if "basic_info" in plugins:
                result["analysis_results"]["basic_info"] = self._analyze_basic_info(file_path)

            # AAPT分析
            if "aapt_analysis" in plugins:
                result["analysis_results"]["aapt_analysis"] = self._analyze_with_aapt(file_path)

            # 权限分析
            if "permissions" in plugins:
                result["analysis_results"]["permissions"] = self._analyze_permissions(file_path)

            # 组件分析
            if "components" in plugins:
                result["analysis_results"]["components"] = self._analyze_components(file_path)

            # 字符串分析
            if "strings" in plugins:
                result["analysis_results"]["strings"] = self._analyze_strings(file_path)

            # Manifest分析
            if "manifest_analysis" in plugins:
                result["analysis_results"]["manifest"] = self._analyze_manifest(file_path)

            # 安全检查
            if "security_checks" in plugins:
                result["analysis_results"]["security"] = self._analyze_security(file_path)

            # 代码分析
            if "code_analysis" in plugins:
                result["analysis_results"]["code_analysis"] = self._analyze_code(file_path)

            # 证书分析
            if "certificate_analysis" in plugins:
                result["analysis_results"]["certificate"] = self._analyze_certificate(file_path)

        except Exception as e:
            self.logger.error(f"Analysis failed: {e}")
            result["error"] = str(e)
            result["success"] = False

        # 保存分析结果到数据库
        if result.get("success"):
            self._save_analysis_results(result, file_path)

        return result

    def _get_file_info(self, file_path: str) -> Dict[str, Any]:
        """获取文件基本信息"""
        return {
            "filename": os.path.basename(file_path),
            "file_size": os.path.getsize(file_path),
            "file_type": "APK",
            "md5": self._calculate_hash(file_path, "md5"),
            "sha1": self._calculate_hash(file_path, "sha1"),
            "sha256": self._calculate_hash(file_path, "sha256"),
            "path": file_path,
        }

    def _calculate_hash(self, file_path: str, algorithm: str) -> str:
        """计算文件哈希值"""
        if algorithm == "md5":
            hash_obj = hashlib.md5(usedforsecurity=False)
        elif algorithm == "sha1":
            hash_obj = hashlib.sha1(usedforsecurity=False)
        elif algorithm == "sha256":
            hash_obj = hashlib.sha256()
        else:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")

        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_obj.update(chunk)
        return hash_obj.hexdigest()

    def _analyze_basic_info(self, file_path: str) -> Dict[str, Any]:
        """分析基本信息"""
        basic_info = {}

        try:
            # 获取APK文件列表
            with zipfile.ZipFile(file_path, "r") as zf:
                file_list = zf.namelist()
                basic_info["total_files"] = len(file_list)
                basic_info["dex_files"] = [f for f in file_list if f.endswith(".dex")]
                basic_info["so_files"] = [f for f in file_list if f.endswith(".so")]
                basic_info["resource_files"] = [f for f in file_list if f.startswith("res/")]
                basic_info["asset_files"] = [f for f in file_list if f.startswith("assets/")]

        except Exception as e:
            self.logger.error(f"Basic info analysis failed: {e}")
            basic_info["error"] = str(e)

        return basic_info

    def _analyze_with_aapt(self, file_path: str) -> Dict[str, Any]:
        """使用原生AAPT分析"""
        try:
            aapt_analyzer = NativeAAPT(file_path)
            return aapt_analyzer.analyze_comprehensive()
        except Exception as e:
            self.logger.error(f"AAPT analysis failed: {e}")
            return {"error": str(e), "success": False}

    def _analyze_permissions(self, file_path: str) -> List[Dict[str, Any]]:
        """分析权限 - 增强版本"""
        permissions = []

        try:
            # 使用AAPT获取权限
            aapt_analyzer = NativeAAPT(file_path)
            aapt_permissions = aapt_analyzer.get_permissions()

            # 权限风险评估
            dangerous_keywords = [
                "CAMERA",
                "RECORD",
                "LOCATION",
                "SMS",
                "CALL",
                "CONTACTS",
                "STORAGE",
                "PHONE",
                "MICROPHONE",
            ]

            for perm in aapt_permissions:
                severity = "low"
                risk_level = "low"

                # 评估权限风险
                if any(keyword in perm.upper() for keyword in dangerous_keywords):
                    severity = "medium"
                    risk_level = "medium"

                if "DANGEROUS" in perm or any(
                    critical in perm.upper()
                    for critical in [
                        "WRITE_EXTERNAL_STORAGE",
                        "READ_CONTACTS",
                        "ACCESS_FINE_LOCATION",
                    ]
                ):
                    severity = "high"
                    risk_level = "high"

                permissions.append(
                    {
                        "name": perm,
                        "severity": severity,
                        "risk_level": risk_level,
                        "description": self._get_permission_description(perm),
                    }
                )

        except Exception as e:
            self.logger.error(f"Permission analysis failed: {e}")
            permissions.append({"error": str(e)})

        return permissions

    def _get_permission_description(self, permission: str) -> str:
        """获取权限描述"""
        descriptions = {
            "android.permission.CAMERA": "访问设备摄像头",
            "android.permission.RECORD_AUDIO": "录制音频",
            "android.permission.ACCESS_FINE_LOCATION": "访问精确位置",
            "android.permission.ACCESS_COARSE_LOCATION": "访问大致位置",
            "android.permission.READ_CONTACTS": "读取联系人",
            "android.permission.WRITE_CONTACTS": "修改联系人",
            "android.permission.READ_SMS": "读取短信",
            "android.permission.SEND_SMS": "发送短信",
            "android.permission.WRITE_EXTERNAL_STORAGE": "写入外部存储",
            "android.permission.READ_EXTERNAL_STORAGE": "读取外部存储",
            "android.permission.INTERNET": "访问互联网",
            "android.permission.CALL_PHONE": "直接拨打电话",
        }
        return descriptions.get(permission, "未知权限")

    def _analyze_components(self, file_path: str) -> Dict[str, Any]:
        """分析组件 - 使用AAPT和Manifest解析"""
        components = {
            "activities": [],
            "services": [],
            "receivers": [],
            "providers": [],
            "exported_components": {},
        }

        try:
            # 使用AAPT获取基本组件信息
            aapt_analyzer = NativeAAPT(file_path)
            manifest_xml = aapt_analyzer.get_manifest_xml()

            if manifest_xml:
                # 解析导出组件（安全风险）
                exported_activities = self._extract_exported_components(manifest_xml, "activity")
                exported_services = self._extract_exported_components(manifest_xml, "service")
                exported_receivers = self._extract_exported_components(manifest_xml, "receiver")
                exported_providers = self._extract_exported_components(manifest_xml, "provider")

                components["exported_components"] = {
                    "activities": exported_activities,
                    "services": exported_services,
                    "receivers": exported_receivers,
                    "providers": exported_providers,
                }

        except Exception as e:
            self.logger.error(f"Component analysis failed: {e}")
            components["error"] = str(e)

        return components

    def _extract_exported_components(self, manifest_xml: str, component_type: str) -> List[str]:
        """从Manifest XML中提取导出组件"""
        # 简单的字符串匹配，实际应该使用XML解析器
        import re

        pattern = rf'<{component_type}[^>]*android:exported="true"[^>]*android:name="([^"]+)"'
        matches = re.findall(pattern, manifest_xml)
        return matches

    def _analyze_strings(self, file_path: str) -> List[Dict[str, Any]]:
        """分析字符串 - 增强版本"""
        strings = []

        try:
            # 使用AAPT获取资源字符串
            aapt_analyzer = NativeAAPT(file_path)
            aapt_strings = aapt_analyzer.get_apk_strings()

            # 从DEX文件提取字符串
            dex_strings = self._extract_dex_strings(file_path)

            # 合并和分类字符串
            all_strings = set(aapt_strings + dex_strings)

            for string_value in all_strings:
                if len(string_value) < 3:  # 过滤过短的字符串
                    continue

                category = self._categorize_string(string_value)
                sensitivity = self._assess_string_sensitivity(string_value)

                strings.append(
                    {
                        "value": string_value,
                        "category": category,
                        "sensitivity": sensitivity,
                        "length": len(string_value),
                    }
                )

        except Exception as e:
            self.logger.error(f"String analysis failed: {e}")
            strings.append({"error": str(e)})

        return strings

    def _extract_dex_strings(self, file_path: str) -> List[str]:
        """从DEX文件提取字符串"""
        strings = []

        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                with zipfile.ZipFile(file_path, "r") as zf:
                    dex_files = [f for f in zf.namelist() if f.endswith(".dex")]

                    for dex_file in dex_files:
                        safe_extract_member(zf, dex_file, temp_dir)
                        dex_path = os.path.join(temp_dir, dex_file)

                        # 使用strings命令提取字符串
                        result = tool_manager.execute_command(["strings", "-n", "4", dex_path])

                        if result["success"]:
                            for line in result["stdout"].splitlines():
                                line = line.strip()
                                if line and not line.startswith("dex"):
                                    strings.append(line)

        except Exception as e:
            self.logger.error(f"DEX string extraction failed: {e}")

        return strings

    def _categorize_string(self, string_value: str) -> str:
        """对字符串进行分类"""
        import re

        if re.match(r"^https?://", string_value):
            return "url"
        elif re.match(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", string_value):
            return "email"
        elif re.match(r"^[A-Za-z0-9+/]{40,}={0,2}$", string_value):
            return "base64"
        elif re.match(r"^[a-f0-9]{32}$", string_value, re.IGNORECASE):
            return "md5_hash"
        elif re.match(r"^[a-f0-9]{40}$", string_value, re.IGNORECASE):
            return "sha1_hash"
        elif re.match(r"^[a-f0-9]{64}$", string_value, re.IGNORECASE):
            return "sha256_hash"
        elif "password" in string_value.lower() or "secret" in string_value.lower():
            return "credential"
        elif string_value.startswith("/"):
            return "file_path"
        else:
            return "general"

    def _assess_string_sensitivity(self, string_value: str) -> str:
        """评估字符串敏感性"""
        sensitive_keywords = [
            "password",
            "secret",
            "key",
            "token",
            "api",
            "private",
            "credential",
            "auth",
            "session",
            "oauth",
            "jwt",
        ]

        if any(keyword in string_value.lower() for keyword in sensitive_keywords):
            return "high"
        elif any(keyword in string_value.lower() for keyword in ["config", "server", "database"]):
            return "medium"
        else:
            return "low"

    def _analyze_manifest(self, file_path: str) -> List[Dict[str, Any]]:
        """分析AndroidManifest.xml"""
        findings = []

        try:
            aapt_analyzer = NativeAAPT(file_path)
            manifest_xml = aapt_analyzer.get_manifest_xml()

            if not manifest_xml:
                return [{"error": "Cannot extract AndroidManifest.xml"}]

            # 检查导出组件
            self._check_exported_components(manifest_xml, findings)

            # 检查备份设置
            if 'android:allowBackup="true"' in manifest_xml:
                findings.append(
                    {
                        "description": "允许应用备份，可能导致数据泄露",
                        "severity": "medium",
                        "category": "backup_settings",
                    }
                )

            # 检查调试设置
            if 'android:debuggable="true"' in manifest_xml:
                findings.append(
                    {
                        "description": "应用可调试，不应在生产版本中启用",
                        "severity": "high",
                        "category": "debug_settings",
                    }
                )

            # 检查网络安全配置
            if 'android:usesCleartextTraffic="true"' in manifest_xml:
                findings.append(
                    {
                        "description": "允许明文网络流量，存在安全风险",
                        "severity": "medium",
                        "category": "network_security",
                    }
                )

        except Exception as e:
            self.logger.error(f"Manifest analysis failed: {e}")
            findings.append({"error": str(e)})

        return findings

    def _check_exported_components(self, manifest_xml: str, findings: List[Dict[str, Any]]) -> None:
        """检查导出组件"""
        component_types = ["activity", "service", "receiver", "provider"]

        for comp_type in component_types:
            exported_comps = self._extract_exported_components(manifest_xml, comp_type)
            if exported_comps:
                findings.append(
                    {
                        "description": f"发现 {len(exported_comps)} 个导出的 {comp_type}",
                        "severity": "medium" if comp_type in ["service", "receiver"] else "low",
                        "category": "exported_components",
                        "details": exported_comps[:5],  # 只显示前5个
                    }
                )

    def _analyze_security(self, file_path: str) -> List[Dict[str, Any]]:
        """安全分析 - 使用规则引擎"""
        findings = []

        try:
            # 代码安全扫描
            code_findings = self._scan_code_with_rules(file_path)
            findings.extend(code_findings)

            # APK完整性检查
            validation_result = self._validate_apk_integrity(file_path)
            if not validation_result["is_valid"]:
                findings.append(
                    {
                        "description": "APK文件完整性检查失败",
                        "severity": "high",
                        "category": "integrity",
                        "details": validation_result["issues"],
                    }
                )

            # 签名检查
            signature_check = self._check_apk_signature(file_path)
            findings.extend(signature_check)

        except Exception as e:
            self.logger.error(f"Security analysis failed: {e}")
            findings.append({"error": str(e)})

        return findings

    def _scan_code_with_rules(self, file_path: str) -> List[Dict[str, Any]]:
        """使用规则引擎扫描代码"""
        findings = []

        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                # 提取DEX文件并转换为可读格式
                with zipfile.ZipFile(file_path, "r") as zf:
                    dex_files = [f for f in zf.namelist() if f.endswith(".dex")]

                    for dex_file in dex_files:
                        safe_extract_member(zf, dex_file, temp_dir)
                        dex_path = os.path.join(temp_dir, dex_file)

                        # 提取字符串进行规则扫描
                        result = tool_manager.execute_command(["strings", dex_path])

                        if result["success"]:
                            # 使用安全规则引擎扫描
                            rule_findings = default_rules_engine.scan_code(
                                result["stdout"], dex_file
                            )
                            findings.extend(rule_findings)

        except Exception as e:
            self.logger.error(f"Code scanning with rules failed: {e}")

        return findings

    def _validate_apk_integrity(self, file_path: str) -> Dict[str, Any]:
        """验证APK完整性"""
        try:
            aapt_analyzer = NativeAAPT(file_path)
            return aapt_analyzer.validate_apk()
        except Exception as e:
            return {"is_valid": False, "issues": [f"Validation error: {str(e)}"]}

    def _check_apk_signature(self, file_path: str) -> List[Dict[str, Any]]:
        """检查APK签名"""
        findings = []

        try:
            # 检查META-INF目录
            with zipfile.ZipFile(file_path, "r") as zf:
                meta_inf_files = [f for f in zf.namelist() if f.startswith("META-INF/")]

                cert_files = [f for f in meta_inf_files if f.endswith((".RSA", ".DSA", ".EC"))]

                if not cert_files:
                    findings.append(
                        {
                            "description": "APK未签名或签名文件缺失",
                            "severity": "high",
                            "category": "signature",
                        }
                    )
                else:
                    findings.append(
                        {
                            "description": f"发现 {len(cert_files)} 个签名文件",
                            "severity": "info",
                            "category": "signature",
                            "details": cert_files,
                        }
                    )

        except Exception as e:
            self.logger.error(f"Signature check failed: {e}")
            findings.append({"error": str(e)})

        return findings

    def _analyze_code(self, file_path: str) -> Dict[str, Any]:
        """代码分析"""
        analysis_result = {"dex_analysis": {}, "java_code": {}, "smali_code": {}}

        try:
            # DEX文件分析
            with zipfile.ZipFile(file_path, "r") as zf:
                dex_files = [f for f in zf.namelist() if f.endswith(".dex")]
                analysis_result["dex_analysis"]["file_count"] = len(dex_files)
                analysis_result["dex_analysis"]["files"] = dex_files

                total_size = sum(zf.getinfo(f).file_size for f in dex_files)
                analysis_result["dex_analysis"]["total_size"] = total_size

        except Exception as e:
            self.logger.error(f"Code analysis failed: {e}")
            analysis_result["error"] = str(e)

        return analysis_result

    def _analyze_certificate(self, file_path: str) -> Dict[str, Any]:
        """证书分析"""
        cert_info = {
            "has_certificate": False,
            "certificate_files": [],
            "signature_algorithm": "unknown",
            "certificate_details": {},
        }

        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                # 查找证书文件
                cert_files = [
                    f
                    for f in zf.namelist()
                    if f.startswith("META-INF/") and f.endswith((".RSA", ".DSA", ".EC"))
                ]

                cert_info["certificate_files"] = cert_files
                cert_info["has_certificate"] = len(cert_files) > 0

                if cert_files:
                    # 提取第一个证书的基本信息
                    cert_file = cert_files[0]
                    cert_info["signature_algorithm"] = cert_file.split(".")[-1]

        except Exception as e:
            self.logger.error(f"Certificate analysis failed: {e}")
            cert_info["error"] = str(e)

        return cert_info

    def get_available_plugins(self) -> List[str]:
        """获取可用插件列表"""
        return [
            "basic_info",
            "aapt_analysis",
            "permissions",
            "components",
            "strings",
            "manifest_analysis",
            "security_checks",
            "code_analysis",
            "certificate_analysis",
        ]

    def _save_analysis_results(self, result: Dict[str, Any], file_path: str) -> None:
        """保存分析结果到数据库"""
        try:
            file_info = result.get("file_info", {})
            analysis_results = result.get("analysis_results", {})

            # 准备扫描记录数据
            scan_data = {
                "md5": file_info.get("md5", ""),
                "file_name": file_info.get("filename", ""),
                "scan_type": "apk",
                "app_name": "",
                "package_name": "",
                "version_name": "",
                "scan_logs": [],
            }

            # 准备Android分析数据
            android_data = {
                "md5": file_info.get("md5", ""),
                "file_name": file_info.get("filename", ""),
                "app_name": "",
                "app_type": "apk",
                "size": str(file_info.get("file_size", 0)),
                "sha1": file_info.get("sha1", ""),
                "sha256": file_info.get("sha256", ""),
                "package_name": "",
                "version_name": "",
                "version_code": "",
                "target_sdk": "",
                "min_sdk": "",
                "max_sdk": "",
            }

            # 从AAPT分析结果中提取包信息
            if "aapt_analysis" in analysis_results and analysis_results["aapt_analysis"].get(
                "success"
            ):
                aapt_data = analysis_results["aapt_analysis"].get("basic_info", {})
                package_info = (
                    aapt_data.get("package_info", {}) if isinstance(aapt_data, dict) else {}
                )

                # 更新扫描记录
                scan_data["app_name"] = aapt_data.get("application_label", "")
                scan_data["package_name"] = aapt_data.get("package", "")
                scan_data["version_name"] = aapt_data.get("version_name", "")

                # 更新Android数据
                android_data["app_name"] = aapt_data.get("application_label", "")
                android_data["package_name"] = aapt_data.get("package", "")
                android_data["version_name"] = aapt_data.get("version_name", "")
                android_data["version_code"] = aapt_data.get("version_code", "")
                android_data["target_sdk"] = aapt_data.get("target_sdk_version", "")
                android_data["min_sdk"] = aapt_data.get("min_sdk_version", "")
                android_data["icon_path"] = aapt_data.get("application_icon", "")

            # 保存权限信息
            if "permissions" in analysis_results:
                android_data["permissions"] = {
                    "permissions": [
                        p["name"] for p in analysis_results["permissions"] if isinstance(p, dict)
                    ]
                }

            # 保存组件信息
            if "components" in analysis_results:
                components = analysis_results["components"]
                android_data["activities"] = components.get("activities", [])
                android_data["services"] = components.get("services", [])
                android_data["receivers"] = components.get("receivers", [])
                android_data["providers"] = components.get("providers", [])
                android_data["exported_activities"] = components.get("exported_components", {}).get(
                    "activities", []
                )
                android_data["exported_count"] = {
                    "activities": len(
                        components.get("exported_components", {}).get("activities", [])
                    ),
                    "services": len(components.get("exported_components", {}).get("services", [])),
                    "receivers": len(
                        components.get("exported_components", {}).get("receivers", [])
                    ),
                    "providers": len(
                        components.get("exported_components", {}).get("providers", [])
                    ),
                }

            # 保存字符串信息
            if "strings" in analysis_results:
                strings_data = {}
                for string_info in analysis_results["strings"]:
                    if isinstance(string_info, dict):
                        category = string_info.get("category", "general")
                        if category not in strings_data:
                            strings_data[category] = []
                        strings_data[category].append(string_info.get("value", ""))

                android_data["strings"] = strings_data
                android_data["urls"] = strings_data.get("url", [])
                android_data["emails"] = strings_data.get("email", [])

            # 保存Manifest分析
            if "manifest" in analysis_results:
                android_data["manifest_analysis"] = analysis_results["manifest"]

            # 保存安全检查结果
            if "security" in analysis_results:
                android_data["code_analysis"] = {"findings": analysis_results["security"]}

            # 保存证书分析
            if "certificate" in analysis_results:
                android_data["certificate_analysis"] = analysis_results["certificate"]

            # 保存到数据库
            data_access.add_recent_scan(scan_data)
            data_access.save_android_analysis(android_data)

            self.logger.info(f"Analysis results saved for: {file_info.get('md5', 'unknown')}")

        except Exception as e:
            self.logger.error(f"Failed to save analysis results: {e}")
            import traceback

            traceback.print_exc()
