#!/usr/bin/env python3

"""
MobSF分析器集成
将MobSF核心分析功能集成到统一分析器体系
"""

import json
import logging
import shutil
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from src.utils.safe_extract import safe_extract_apk, safe_extract_zip


# 设置日志
logger = logging.getLogger(__name__)


class MobSFAnalyzer:
    """MobSF分析器集成"""

    def __init__(self) -> None:
        """初始化分析器"""
        self.components = {}
        self.temp_dir = None
        self.analysis_result = {}
        self._init_components()

    def _init_components(self) -> None:
        """初始化组件"""
        try:
            # 导入核心组件
            from .core.cert_analyzer import CertificateAnalyzer
            from .core.manifest_parser import ManifestParser
            from .core.string_extractor import StringExtractor

            self.components["manifest_parser"] = ManifestParser()
            self.components["cert_analyzer"] = CertificateAnalyzer()
            self.components["string_extractor"] = StringExtractor()

            # 导入已有的工具
            try:
                from ...core.tool_manager import ToolManager

                self.components["tool_manager"] = ToolManager()
            except ImportError:
                logger.warning("无法导入ToolManager")

            # 导入安全规则
            try:
                from ...core.security_rules import SecurityRulesEngine

                self.components["rule_engine"] = SecurityRulesEngine()
            except ImportError:
                logger.warning("无法导入SecurityRuleEngine")

            # 导入AAPT封装
            try:
                from ...core.native_aapt import NativeAAPT

                self.components["aapt"] = NativeAAPT
            except ImportError:
                logger.warning("无法导入NativeAAPT")

            # 导入数据访问层
            try:
                from ...core.data_access_layer import DataAccessLayer

                self.components["dal"] = DataAccessLayer()
            except ImportError:
                logger.warning("无法导入DataAccessLayer")

        except Exception as e:
            logger.error(f"初始化组件失败: {e}")

    def analyze_apk(
        self, apk_path: Union[str, Path], save_to_db: bool = False, scan_type: str = "comprehensive"
    ) -> Dict[str, Any]:
        """分析APK文件"""
        apk_path = Path(apk_path)

        if not apk_path.exists():
            raise FileNotFoundError(f"APK文件不存在: {apk_path}")

        # 初始化分析结果
        self.analysis_result = {
            "metadata": {
                "analyzer": "mobsf_native",
                "version": "1.0.0",
                "analysis_time": datetime.now().isoformat(),
                "scan_type": scan_type,
            },
            "file_info": {
                "file_name": apk_path.name,
                "file_path": str(apk_path),
                "file_size": apk_path.stat().st_size,
            },
            "manifest": {},
            "certificate": {},
            "strings": {},
            "code_analysis": {},
            "permissions": {},
            "components": {},
            "security_issues": [],
            "summary": {},
        }

        try:
            # 创建临时目录
            self.temp_dir = tempfile.mkdtemp(prefix="mobsf_analysis_")

            # 解压APK
            extracted_path = self._extract_apk(apk_path)

            # 计算文件哈希
            self._calculate_hashes(apk_path)

            # 1. 分析Manifest
            self._analyze_manifest(extracted_path)

            # 2. 分析证书
            self._analyze_certificate(apk_path)

            # 3. 提取字符串
            self._extract_strings(apk_path)

            # 4. 使用AAPT提取信息
            if "aapt" in self.components:
                self._extract_with_aapt(apk_path)

            # 5. 代码安全分析
            if scan_type in ["standard", "comprehensive"]:
                self._analyze_code_security(extracted_path)

            # 6. 综合安全分析
            self._perform_security_analysis()

            # 7. 生成摘要
            self._generate_summary()

            # 8. 保存到数据库
            if save_to_db and "dal" in self.components:
                self._save_to_database()

        except Exception as e:
            logger.error(f"APK分析失败: {e}")
            self.analysis_result["error"] = str(e)
            raise
        finally:
            # 清理临时目录
            if self.temp_dir and Path(self.temp_dir).exists():
                shutil.rmtree(self.temp_dir)

        return self.analysis_result

    def _extract_apk(self, apk_path: Path) -> Path:
        """解压APK文件"""
        extract_path = Path(self.temp_dir) / "extracted"
        extract_path.mkdir(exist_ok=True)

        safe_extract_apk(str(apk_path), str(extract_path))

        return extract_path

    def _calculate_hashes(self, apk_path: Path) -> None:
        """计算文件哈希"""
        import hashlib

        with open(apk_path, "rb") as f:
            content = f.read()

            self.analysis_result["file_info"]["md5"] = hashlib.md5(
                content, usedforsecurity=False
            ).hexdigest()
            self.analysis_result["file_info"]["sha1"] = hashlib.sha1(
                content, usedforsecurity=False
            ).hexdigest()
            self.analysis_result["file_info"]["sha256"] = hashlib.sha256(content).hexdigest()

    def _analyze_manifest(self, extracted_path: Path) -> None:
        """分析AndroidManifest.xml"""
        manifest_path = extracted_path / "AndroidManifest.xml"

        if manifest_path.exists():
            try:
                manifest_data = self.components["manifest_parser"].parse_file(manifest_path)

                # 存储基本信息
                self.analysis_result["manifest"] = manifest_data

                # 提取关键信息
                self.analysis_result["file_info"]["package_name"] = manifest_data.get(
                    "package_name", ""
                )
                self.analysis_result["file_info"]["app_name"] = manifest_data.get(
                    "application", {}
                ).get("label", "")
                self.analysis_result["file_info"]["version_name"] = manifest_data.get(
                    "version_name", ""
                )
                self.analysis_result["file_info"]["version_code"] = manifest_data.get(
                    "version_code", ""
                )

                # 存储权限信息
                self.analysis_result["permissions"] = {
                    "uses": manifest_data.get("uses_permissions", []),
                    "custom": manifest_data.get("custom_permissions", []),
                    "count": len(manifest_data.get("uses_permissions", [])),
                }

                # 存储组件信息
                self.analysis_result["components"] = {
                    "activities": manifest_data.get("activities", []),
                    "services": manifest_data.get("services", []),
                    "receivers": manifest_data.get("receivers", []),
                    "providers": manifest_data.get("providers", []),
                    "exported": manifest_data.get("exported_components", []),
                }

                # 添加Manifest安全问题
                for issue in manifest_data.get("security_issues", []):
                    issue["source"] = "manifest"
                    self.analysis_result["security_issues"].append(issue)

            except Exception as e:
                logger.error(f"Manifest分析失败: {e}")
                self.analysis_result["manifest"]["error"] = str(e)

    def _analyze_certificate(self, apk_path: Path) -> None:
        """分析APK证书"""
        try:
            cert_data = self.components["cert_analyzer"].analyze(apk_path)
            self.analysis_result["certificate"] = cert_data

            # 添加证书安全问题
            for issue in cert_data.get("security_issues", []):
                issue["source"] = "certificate"
                self.analysis_result["security_issues"].append(issue)

        except Exception as e:
            logger.error(f"证书分析失败: {e}")
            self.analysis_result["certificate"]["error"] = str(e)

    def _extract_strings(self, apk_path: Path) -> None:
        """提取字符串"""
        try:
            string_data = self.components["string_extractor"].extract_from_apk(apk_path)
            self.analysis_result["strings"] = string_data

            # 如果发现敏感数据，添加安全问题
            if string_data.get("api_keys"):
                self.analysis_result["security_issues"].append(
                    {
                        "id": "API_KEYS_FOUND",
                        "severity": "high",
                        "category": "sensitive_data",
                        "description": f"发现{len(string_data['api_keys'])}种类型的API密钥",
                        "source": "strings",
                        "details": list(string_data["api_keys"].keys()),
                    }
                )

            if string_data.get("secrets"):
                self.analysis_result["security_issues"].append(
                    {
                        "id": "SECRETS_FOUND",
                        "severity": "critical",
                        "category": "sensitive_data",
                        "description": f"发现{len(string_data['secrets'])}个敏感信息",
                        "source": "strings",
                    }
                )

        except Exception as e:
            logger.error(f"字符串提取失败: {e}")
            self.analysis_result["strings"]["error"] = str(e)

    def _extract_with_aapt(self, apk_path: Path) -> None:
        """使用AAPT提取APK信息"""
        try:
            if "aapt" in self.components:
                aapt = self.components["aapt"](apk_path)
                features = aapt.get_apk_features()

                # 更新文件信息
                if features.get("package_info"):
                    pkg_info = features["package_info"]
                    self.analysis_result["file_info"].update(
                        {
                            "package_name": pkg_info.get(
                                "name", self.analysis_result["file_info"].get("package_name", "")
                            ),
                            "version_code": pkg_info.get(
                                "versionCode",
                                self.analysis_result["file_info"].get("version_code", ""),
                            ),
                            "version_name": pkg_info.get(
                                "versionName",
                                self.analysis_result["file_info"].get("version_name", ""),
                            ),
                        }
                    )

                # 更新SDK信息
                if features.get("sdk_info"):
                    sdk_info = features["sdk_info"]
                    self.analysis_result["manifest"]["min_sdk"] = sdk_info.get("minSdkVersion", "")
                    self.analysis_result["manifest"]["target_sdk"] = sdk_info.get(
                        "targetSdkVersion", ""
                    )

        except Exception as e:
            logger.error(f"AAPT提取失败: {e}")

    def _analyze_code_security(self, extracted_path: Path) -> None:
        """分析代码安全"""
        if "rule_engine" not in self.components:
            logger.warning("规则引擎不可用，跳过代码安全分析")
            return

        try:
            # 扫描所有Java/Kotlin文件
            findings = []
            code_files = (
                list(extracted_path.rglob("*.java"))
                + list(extracted_path.rglob("*.kt"))
                + list(extracted_path.rglob("*.smali"))
            )

            for code_file in code_files:
                try:
                    with open(code_file, encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                        file_findings = self.components["rule_engine"].scan_code(
                            content, str(code_file)
                        )
                        findings.extend(file_findings)
                except Exception as e:
                    logger.debug(f"无法分析文件 {code_file}: {e}")

            # 存储代码分析结果
            self.analysis_result["code_analysis"] = {
                "findings": findings,
                "total_files": len(code_files),
                "total_issues": len(findings),
                "by_severity": self._count_by_severity(findings),
            }

            # 添加到安全问题
            for finding in findings:
                if finding.get("metadata", {}).get("severity") in ["high", "critical"]:
                    self.analysis_result["security_issues"].append(
                        {
                            "id": finding.get("metadata", {}).get("id", "CODE_ISSUE"),
                            "severity": finding.get("metadata", {}).get("severity", "medium"),
                            "category": "code",
                            "description": finding.get("metadata", {}).get("desc", ""),
                            "source": "code_analysis",
                            "file": finding.get("file_path", ""),
                            "details": finding,
                        }
                    )

        except Exception as e:
            logger.error(f"代码安全分析失败: {e}")
            self.analysis_result["code_analysis"]["error"] = str(e)

    def _count_by_severity(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        """按严重级别统计发现"""
        severity_count = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        for finding in findings:
            severity = finding.get("metadata", {}).get("severity", "info")
            if severity in severity_count:
                severity_count[severity] += 1

        return severity_count

    def _perform_security_analysis(self) -> None:
        """执行综合安全分析"""
        # 检查危险权限组合
        dangerous_combos = [
            (
                ["android.permission.INTERNET", "android.permission.READ_CONTACTS"],
                "INTERNET_CONTACTS",
                "网络和联系人访问",
            ),
            (
                ["android.permission.INTERNET", "android.permission.READ_SMS"],
                "INTERNET_SMS",
                "网络和短信访问",
            ),
            (
                ["android.permission.INTERNET", "android.permission.ACCESS_FINE_LOCATION"],
                "INTERNET_LOCATION",
                "网络和位置访问",
            ),
            (
                [
                    "android.permission.INTERNET",
                    "android.permission.CAMERA",
                    "android.permission.RECORD_AUDIO",
                ],
                "INTERNET_MEDIA",
                "网络和媒体访问",
            ),
        ]

        user_permissions = self.analysis_result.get("permissions", {}).get("uses", [])

        for combo, issue_id, desc in dangerous_combos:
            if all(perm in user_permissions for perm in combo):
                self.analysis_result["security_issues"].append(
                    {
                        "id": issue_id,
                        "severity": "medium",
                        "category": "permission",
                        "description": f"危险权限组合: {desc}",
                        "source": "permission_analysis",
                        "details": combo,
                    }
                )

        # 检查导出组件数量
        exported_count = len(self.analysis_result.get("components", {}).get("exported", []))
        if exported_count > 5:
            self.analysis_result["security_issues"].append(
                {
                    "id": "TOO_MANY_EXPORTED",
                    "severity": "medium",
                    "category": "component",
                    "description": f"过多的导出组件 ({exported_count}个)，增加攻击面",
                    "source": "component_analysis",
                }
            )

    def _generate_summary(self) -> None:
        """生成分析摘要"""
        # 统计安全问题
        security_summary = self._count_by_severity(self.analysis_result["security_issues"])

        # 计算安全评分
        score = 100
        score -= security_summary.get("critical", 0) * 15
        score -= security_summary.get("high", 0) * 10
        score -= security_summary.get("medium", 0) * 5
        score -= security_summary.get("low", 0) * 2
        score = max(0, score)

        # 生成摘要
        self.analysis_result["summary"] = {
            "package_name": self.analysis_result["file_info"].get("package_name", ""),
            "app_name": self.analysis_result["file_info"].get("app_name", ""),
            "version": self.analysis_result["file_info"].get("version_name", ""),
            "security_score": score,
            "security_level": self._get_security_level(score),
            "total_issues": len(self.analysis_result["security_issues"]),
            "issues_by_severity": security_summary,
            "permissions_count": self.analysis_result["permissions"].get("count", 0),
            "exported_components": len(self.analysis_result["components"].get("exported", [])),
            "has_certificate": self.analysis_result["certificate"].get("has_signature", False),
            "api_keys_found": len(self.analysis_result["strings"].get("api_keys", {})),
            "analysis_time": self.analysis_result["metadata"]["analysis_time"],
        }

    def _get_security_level(self, score: int) -> str:
        """根据评分获取安全级别"""
        if score >= 90:
            return "excellent"
        elif score >= 80:
            return "good"
        elif score >= 70:
            return "fair"
        elif score >= 60:
            return "poor"
        else:
            return "critical"

    def _save_to_database(self) -> None:
        """保存分析结果到数据库"""
        try:
            dal = self.components["dal"]

            # 保存扫描记录
            scan_info = {
                "md5": self.analysis_result["file_info"].get("md5", ""),
                "file_name": self.analysis_result["file_info"].get("file_name", ""),
                "scan_type": self.analysis_result["metadata"].get("scan_type", ""),
                "app_name": self.analysis_result["file_info"].get("app_name", ""),
                "package_name": self.analysis_result["file_info"].get("package_name", ""),
                "version_name": self.analysis_result["file_info"].get("version_name", ""),
            }
            dal.add_recent_scan(scan_info)

            # 保存Android分析结果
            android_data = {
                "md5": self.analysis_result["file_info"].get("md5", ""),
                "file_name": self.analysis_result["file_info"].get("file_name", ""),
                "app_name": self.analysis_result["file_info"].get("app_name", ""),
                "app_type": "apk",
                "size": str(self.analysis_result["file_info"].get("file_size", 0)),
                "sha1": self.analysis_result["file_info"].get("sha1", ""),
                "sha256": self.analysis_result["file_info"].get("sha256", ""),
                "package_name": self.analysis_result["file_info"].get("package_name", ""),
                "version_name": self.analysis_result["file_info"].get("version_name", ""),
                "version_code": self.analysis_result["file_info"].get("version_code", ""),
                "min_sdk": self.analysis_result["manifest"].get("min_sdk", ""),
                "target_sdk": self.analysis_result["manifest"].get("target_sdk", ""),
                "permissions": self.analysis_result["permissions"],
                "activities": [
                    a["name"] for a in self.analysis_result["components"].get("activities", [])
                ],
                "services": [
                    s["name"] for s in self.analysis_result["components"].get("services", [])
                ],
                "receivers": [
                    r["name"] for r in self.analysis_result["components"].get("receivers", [])
                ],
                "providers": [
                    p["name"] for p in self.analysis_result["components"].get("providers", [])
                ],
                "exported_activities": [
                    c["name"]
                    for c in self.analysis_result["components"].get("exported", [])
                    if c["type"] == "activity"
                ],
                "manifest_analysis": self.analysis_result["manifest"].get("security_issues", []),
                "certificate_analysis": self.analysis_result["certificate"],
                "code_analysis": self.analysis_result["code_analysis"],
                "strings": self.analysis_result["strings"],
                "urls": self.analysis_result["strings"].get("urls", []),
                "emails": self.analysis_result["strings"].get("emails", []),
                "secrets": self.analysis_result["strings"].get("secrets", []),
            }
            dal.save_android_analysis(android_data)

            logger.info(f"分析结果已保存到数据库: {scan_info['md5']}")

        except Exception as e:
            logger.error(f"保存到数据库失败: {e}")

    def get_analysis_result(self) -> Dict[str, Any]:
        """获取分析结果"""
        return self.analysis_result

    def get_security_report(self) -> Dict[str, Any]:
        """获取安全报告"""
        return {
            "summary": self.analysis_result.get("summary", {}),
            "security_issues": self.analysis_result.get("security_issues", []),
            "permissions": self.analysis_result.get("permissions", {}),
            "certificate": self.analysis_result.get("certificate", {}),
            "sensitive_data": {
                "api_keys": self.analysis_result.get("strings", {}).get("api_keys", {}),
                "secrets": self.analysis_result.get("strings", {}).get("secrets", []),
                "high_entropy_strings": self.analysis_result.get("strings", {}).get(
                    "high_entropy_strings", []
                ),
            },
        }

    def to_json(self, indent: int = 2) -> str:
        """转换为JSON格式"""
        return json.dumps(self.analysis_result, indent=indent, ensure_ascii=False)
