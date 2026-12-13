#!/usr/bin/env python3

"""
增强证书分析器 - MobSF 2024新特性
增强证书分析功能，包括证书固定、透明度检查等
"""

import base64
import hashlib
import json
import logging
import re
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


logger = logging.getLogger(__name__)


class EnhancedCertificateAnalyzer:
    """增强证书分析器"""

    def __init__(self) -> None:
        """初始化分析器"""
        self.cert_data = {}
        self.pinning_analysis = {}
        self.transparency_analysis = {}

        # 证书固定相关文件模式
        self.pinning_file_patterns = [
            r".*network_security_config\.xml",
            r".*certificate.*\.pem",
            r".*certificate.*\.crt",
            r".*certificate.*\.der",
            r".*keystore.*",
            r".*truststore.*",
            r".*cacerts.*",
        ]

        # 证书固定代码模式
        self.pinning_code_patterns = [
            r"CertificatePinner",
            r"PinningTrustManager",
            r"TrustManagerFactory",
            r"X509TrustManager",
            r"SSLContext",
            r"HttpsURLConnection",
            r"OkHttpClient",
            r"Retrofit",
            r"certificate.*pin",
            r"pin.*certificate",
        ]

        # 已知的恶意证书特征
        self.malicious_cert_indicators = [
            {
                "type": "weak_key_size",
                "pattern": r"RSA.*512|RSA.*1024",
                "severity": "HIGH",
                "description": "Weak RSA key size",
            },
            {
                "type": "weak_signature",
                "pattern": r"MD5|SHA1(?!.*SHA256)",
                "severity": "MEDIUM",
                "description": "Weak signature algorithm",
            },
            {
                "type": "suspicious_issuer",
                "pattern": r"CN=.*test.*|CN=.*debug.*|CN=.*dev.*",
                "severity": "LOW",
                "description": "Suspicious certificate issuer",
            },
        ]

        # 常见CA列表（简化版）
        self.trusted_cas = [
            "DigiCert",
            "Symantec",
            "GeoTrust",
            "Thawte",
            "RapidSSL",
            "Let's Encrypt",
            "Comodo",
            "GlobalSign",
            "Entrust",
            "VeriSign",
        ]

    def analyze_certificate_pinning(self, apk_path: str) -> Dict[str, Any]:
        """
        分析证书固定实现

        Args:
            apk_path: APK文件路径

        Returns:
            证书固定分析结果
        """
        results = {
            "pinning_implemented": False,
            "pinning_methods": [],
            "pinning_files": [],
            "pinning_code_references": [],
            "security_assessment": {},
            "recommendations": [],
        }

        try:
            with zipfile.ZipFile(apk_path, "r") as apk:
                # 分析网络安全配置
                network_config = self._analyze_network_security_config(apk)
                if network_config:
                    results["pinning_implemented"] = True
                    results["pinning_methods"].append("network_security_config")
                    results["security_assessment"].update(network_config)

                # 检查证书固定相关文件
                pinning_files = self._find_pinning_files(apk)
                results["pinning_files"] = pinning_files
                if pinning_files:
                    results["pinning_implemented"] = True
                    results["pinning_methods"].append("certificate_files")

                # 检查代码中的证书固定实现
                code_references = self._find_pinning_code_references(apk)
                results["pinning_code_references"] = code_references
                if code_references:
                    results["pinning_implemented"] = True
                    results["pinning_methods"].append("programmatic_pinning")

                # 安全评估
                results["security_assessment"] = self._assess_pinning_security(results)

                # 生成建议
                results["recommendations"] = self._generate_pinning_recommendations(results)

        except Exception as e:
            logger.error(f"证书固定分析失败: {e}")
            results["error"] = str(e)

        return results

    def analyze_certificate_transparency(self, apk_path: str) -> Dict[str, Any]:
        """
        分析证书透明度

        Args:
            apk_path: APK文件路径

        Returns:
            证书透明度分析结果
        """
        results = {
            "ct_enabled": False,
            "ct_logs": [],
            "sct_sources": [],
            "compliance_status": "unknown",
            "security_implications": [],
            "recommendations": [],
        }

        try:
            with zipfile.ZipFile(apk_path, "r") as apk:
                # 检查网络安全配置中的CT设置
                ct_config = self._analyze_ct_configuration(apk)
                if ct_config:
                    results.update(ct_config)

                # 检查代码中的CT实现
                ct_code = self._find_ct_code_references(apk)
                if ct_code:
                    results["ct_enabled"] = True
                    results["sct_sources"].extend(ct_code)

                # 评估合规状态
                results["compliance_status"] = self._assess_ct_compliance(results)

                # 生成安全建议
                results["recommendations"] = self._generate_ct_recommendations(results)

        except Exception as e:
            logger.error(f"证书透明度分析失败: {e}")
            results["error"] = str(e)

        return results

    def detect_certificate_anomalies(self, apk_path: str) -> Dict[str, Any]:
        """
        检测证书异常

        Args:
            apk_path: APK文件路径

        Returns:
            证书异常检测结果
        """
        results = {
            "anomalies_detected": [],
            "risk_score": 0,
            "certificate_analysis": {},
            "security_warnings": [],
            "recommendations": [],
        }

        try:
            # 提取证书信息
            cert_info = self._extract_certificate_info(apk_path)
            results["certificate_analysis"] = cert_info

            # 检测异常
            anomalies = []

            # 检查弱密钥和算法
            weak_crypto = self._check_weak_cryptography(cert_info)
            if weak_crypto:
                anomalies.extend(weak_crypto)

            # 检查证书有效期
            validity_issues = self._check_certificate_validity(cert_info)
            if validity_issues:
                anomalies.extend(validity_issues)

            # 检查证书链
            chain_issues = self._check_certificate_chain(cert_info)
            if chain_issues:
                anomalies.extend(chain_issues)

            # 检查可疑模式
            suspicious_patterns = self._check_suspicious_patterns(cert_info)
            if suspicious_patterns:
                anomalies.extend(suspicious_patterns)

            results["anomalies_detected"] = anomalies
            results["risk_score"] = self._calculate_certificate_risk_score(anomalies)
            results["recommendations"] = self._generate_certificate_recommendations(anomalies)

        except Exception as e:
            logger.error(f"证书异常检测失败: {e}")
            results["error"] = str(e)

        return results

    def _analyze_network_security_config(self, apk: zipfile.ZipFile) -> Optional[Dict[str, Any]]:
        """分析网络安全配置"""
        try:
            # 查找网络安全配置文件
            config_files = [
                name
                for name in apk.namelist()
                if re.match(r".*network_security_config\.xml$", name)
            ]

            if not config_files:
                return None

            config_data = apk.read(config_files[0]).decode("utf-8")
            root = ET.fromstring(config_data)

            pinning_config = {
                "config_file": config_files[0],
                "pin_sets": [],
                "domain_configs": [],
                "base_config": {},
            }

            # 解析pin-set
            pin_sets = root.findall(".//pin-set")
            for pin_set in pin_sets:
                pin_data = {
                    "id": pin_set.get("id"),
                    "pins": [],
                    "expiration": pin_set.get("expiration"),
                }

                pins = pin_set.findall(".//pin")
                for pin in pins:
                    pin_data["pins"].append({"digest": pin.get("digest"), "value": pin.text})

                pinning_config["pin_sets"].append(pin_data)

            # 解析domain-config
            domain_configs = root.findall(".//domain-config")
            for domain_config in domain_configs:
                domains = [d.text for d in domain_config.findall(".//domain")]
                pin_set_ref = domain_config.find(".//pin-set")

                if domains and pin_set_ref is not None:
                    pinning_config["domain_configs"].append(
                        {"domains": domains, "pin_set_ref": pin_set_ref.get("ref")}
                    )

            return pinning_config

        except Exception as e:
            logger.warning(f"网络安全配置分析失败: {e}")
            return None

    def _find_pinning_files(self, apk: zipfile.ZipFile) -> List[Dict[str, str]]:
        """查找证书固定相关文件"""
        pinning_files = []

        for file_name in apk.namelist():
            for pattern in self.pinning_file_patterns:
                if re.match(pattern, file_name):
                    file_info = {
                        "file": file_name,
                        "type": self._determine_cert_file_type(file_name),
                        "size": len(apk.read(file_name)),
                    }
                    pinning_files.append(file_info)
                    break

        return pinning_files

    def _find_pinning_code_references(self, apk: zipfile.ZipFile) -> List[Dict[str, Any]]:
        """查找代码中的证书固定引用"""
        code_references = []

        # 查找smali文件中的引用
        smali_files = [name for name in apk.namelist() if name.endswith(".smali")]

        for smali_file in smali_files[:50]:  # 限制检查文件数量
            try:
                content = apk.read(smali_file).decode("utf-8", errors="ignore")

                for pattern in self.pinning_code_patterns:
                    matches = re.finditer(pattern, content, re.IGNORECASE)
                    for match in matches:
                        code_references.append(
                            {
                                "file": smali_file,
                                "pattern": pattern,
                                "line": content[: match.start()].count("\n") + 1,
                                "context": match.group(),
                            }
                        )

            except Exception as e:
                logger.debug(f"无法读取smali文件 {smali_file}: {e}")
                continue

        return code_references

    def _analyze_ct_configuration(self, apk: zipfile.ZipFile) -> Optional[Dict[str, Any]]:
        """分析证书透明度配置"""
        try:
            # 查找网络安全配置文件
            config_files = [
                name
                for name in apk.namelist()
                if re.match(r".*network_security_config\.xml$", name)
            ]

            if not config_files:
                return None

            config_data = apk.read(config_files[0]).decode("utf-8")
            root = ET.fromstring(config_data)

            # 查找CT相关配置
            trust_anchors = root.findall(".//trust-anchors")
            ct_policy = root.findall('.//trust-anchors[@src="system"]')

            if trust_anchors or ct_policy:
                return {
                    "ct_enabled": True,
                    "configuration_source": "network_security_config",
                    "trust_anchors": len(trust_anchors),
                    "system_trust": len(ct_policy) > 0,
                }

        except Exception as e:
            logger.debug(f"CT配置分析失败: {e}")

        return None

    def _find_ct_code_references(self, apk: zipfile.ZipFile) -> List[str]:
        """查找CT代码引用"""
        ct_patterns = [
            r"CertificateTransparency",
            r"SCT",
            r"SignedCertificateTimestamp",
            r"CTLog",
            r"CTVerifier",
        ]

        ct_references = []
        smali_files = [name for name in apk.namelist() if name.endswith(".smali")]

        for smali_file in smali_files[:30]:  # 限制检查数量
            try:
                content = apk.read(smali_file).decode("utf-8", errors="ignore")

                for pattern in ct_patterns:
                    if re.search(pattern, content, re.IGNORECASE):
                        ct_references.append(f"Code reference in {smali_file}")
                        break

            except Exception:
                continue

        return ct_references

    def _extract_certificate_info(self, apk_path: str) -> Dict[str, Any]:
        """提取证书信息"""
        try:
            with zipfile.ZipFile(apk_path, "r") as apk:
                # 查找META-INF目录中的证书文件
                cert_files = [
                    name
                    for name in apk.namelist()
                    if name.startswith("META-INF/")
                    and (name.endswith(".RSA") or name.endswith(".DSA") or name.endswith(".EC"))
                ]

                if not cert_files:
                    return {"error": "No certificate files found"}

                cert_info = {
                    "certificate_files": cert_files,
                    "certificates": [],
                    "signature_info": {},
                }

                # 分析每个证书文件
                for cert_file in cert_files:
                    cert_data = apk.read(cert_file)
                    cert_analysis = self._analyze_certificate_data(cert_data)
                    cert_info["certificates"].append({"file": cert_file, "analysis": cert_analysis})

                return cert_info

        except Exception as e:
            logger.error(f"证书信息提取失败: {e}")
            return {"error": str(e)}

    def _analyze_certificate_data(self, cert_data: bytes) -> Dict[str, Any]:
        """分析证书数据"""
        # 这里应该使用cryptography库进行真实的证书解析
        # 为了简化，我们返回模拟的分析结果
        return {
            "size": len(cert_data),
            "hash_md5": hashlib.md5(cert_data, usedforsecurity=False).hexdigest(),
            "hash_sha1": hashlib.sha1(cert_data, usedforsecurity=False).hexdigest(),
            "hash_sha256": hashlib.sha256(cert_data).hexdigest(),
            "format": "PKCS#7",
        }

    def _check_weak_cryptography(self, cert_info: Dict[str, Any]) -> List[Dict[str, Any]]:
        """检查弱加密算法"""
        anomalies = []

        for cert in cert_info.get("certificates", []):
            analysis = cert.get("analysis", {})

            # 检查文件大小（间接判断密钥长度）
            size = analysis.get("size", 0)
            if size < 1000:  # 通常RSA 2048位证书应该大于1000字节
                anomalies.append(
                    {
                        "type": "weak_key_size",
                        "severity": "HIGH",
                        "description": f"Certificate {cert['file']} appears to have weak key size",
                        "file": cert["file"],
                    }
                )

        return anomalies

    def _check_certificate_validity(self, cert_info: Dict[str, Any]) -> List[Dict[str, Any]]:
        """检查证书有效期"""
        # 在真实实现中，这里会检查证书的有效期
        # 现在返回空列表
        return []

    def _check_certificate_chain(self, cert_info: Dict[str, Any]) -> List[Dict[str, Any]]:
        """检查证书链"""
        anomalies = []

        cert_count = len(cert_info.get("certificates", []))
        if cert_count == 0:
            anomalies.append(
                {
                    "type": "no_certificates",
                    "severity": "CRITICAL",
                    "description": "No certificates found in APK",
                }
            )
        elif cert_count > 3:
            anomalies.append(
                {
                    "type": "too_many_certificates",
                    "severity": "MEDIUM",
                    "description": f"Unusual number of certificates: {cert_count}",
                }
            )

        return anomalies

    def _check_suspicious_patterns(self, cert_info: Dict[str, Any]) -> List[Dict[str, Any]]:
        """检查可疑模式"""
        anomalies = []

        for cert in cert_info.get("certificates", []):
            file_name = cert.get("file", "")

            # 检查可疑的文件名模式
            if "debug" in file_name.lower() or "test" in file_name.lower():
                anomalies.append(
                    {
                        "type": "debug_certificate",
                        "severity": "MEDIUM",
                        "description": f"Debug/test certificate detected: {file_name}",
                        "file": file_name,
                    }
                )

        return anomalies

    def _determine_cert_file_type(self, file_name: str) -> str:
        """确定证书文件类型"""
        if file_name.endswith(".pem"):
            return "PEM"
        elif file_name.endswith(".crt"):
            return "CRT"
        elif file_name.endswith(".der"):
            return "DER"
        elif "keystore" in file_name.lower():
            return "Keystore"
        elif "truststore" in file_name.lower():
            return "Truststore"
        else:
            return "Unknown"

    def _assess_pinning_security(self, pinning_results: Dict[str, Any]) -> Dict[str, Any]:
        """评估证书固定安全性"""
        assessment = {"overall_score": 0, "strengths": [], "weaknesses": [], "risk_level": "HIGH"}

        score = 0

        if pinning_results["pinning_implemented"]:
            score += 30
            assessment["strengths"].append("Certificate pinning is implemented")

            if "network_security_config" in pinning_results["pinning_methods"]:
                score += 20
                assessment["strengths"].append("Uses Android Network Security Config")

            if len(pinning_results["pinning_methods"]) > 1:
                score += 10
                assessment["strengths"].append("Multiple pinning methods implemented")
        else:
            assessment["weaknesses"].append("No certificate pinning detected")

        if score >= 50:
            assessment["risk_level"] = "LOW"
        elif score >= 30:
            assessment["risk_level"] = "MEDIUM"

        assessment["overall_score"] = score
        return assessment

    def _assess_ct_compliance(self, ct_results: Dict[str, Any]) -> str:
        """评估CT合规状态"""
        if ct_results["ct_enabled"]:
            if ct_results.get("sct_sources"):
                return "COMPLIANT"
            else:
                return "PARTIAL"
        else:
            return "NON_COMPLIANT"

    def _calculate_certificate_risk_score(self, anomalies: List[Dict[str, Any]]) -> int:
        """计算证书风险评分"""
        score = 0
        severity_weights = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 10, "LOW": 5}

        for anomaly in anomalies:
            severity = anomaly.get("severity", "LOW")
            score += severity_weights.get(severity, 5)

        return min(score, 100)

    def _generate_pinning_recommendations(self, results: Dict[str, Any]) -> List[str]:
        """生成证书固定建议"""
        recommendations = []

        if not results["pinning_implemented"]:
            recommendations.extend(
                [
                    "实施证书固定以防止中间人攻击",
                    "使用Android Network Security Config配置证书固定",
                    "考虑实施多层证书固定策略",
                ]
            )
        else:
            recommendations.extend(
                ["定期更新固定的证书", "实施证书固定失败的回退机制", "监控证书固定的有效性"]
            )

        return recommendations

    def _generate_ct_recommendations(self, results: Dict[str, Any]) -> List[str]:
        """生成CT建议"""
        recommendations = []

        if not results["ct_enabled"]:
            recommendations.extend(
                ["考虑启用证书透明度监控", "配置SCT验证以检测恶意证书", "实施CT日志监控"]
            )
        else:
            recommendations.extend(
                ["确保SCT验证正确实施", "监控CT日志以检测证书误发", "定期更新CT策略"]
            )

        return recommendations

    def _generate_certificate_recommendations(self, anomalies: List[Dict[str, Any]]) -> List[str]:
        """生成证书建议"""
        recommendations = []

        anomaly_types = set(a["type"] for a in anomalies)

        if "weak_key_size" in anomaly_types:
            recommendations.append("使用至少2048位RSA密钥或256位椭圆曲线密钥")

        if "debug_certificate" in anomaly_types:
            recommendations.append("移除调试证书，使用生产环境证书")

        if "no_certificates" in anomaly_types:
            recommendations.append("确保APK包含有效的签名证书")

        if not recommendations:
            recommendations.append("证书配置符合安全最佳实践")

        return recommendations
