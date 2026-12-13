#!/usr/bin/env python3

"""
原生证书分析器
从MobSF移植的APK签名和证书分析功能
"""

import hashlib
import json
import logging
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


# 设置日志
logger = logging.getLogger(__name__)


class CertificateAnalyzer:
    """APK证书和签名分析器"""

    # 签名算法映射
    SIGNATURE_ALGORITHMS = {
        "SHA1withRSA": "SHA1 with RSA",
        "SHA256withRSA": "SHA256 with RSA",
        "SHA384withRSA": "SHA384 with RSA",
        "SHA512withRSA": "SHA512 with RSA",
        "SHA1withDSA": "SHA1 with DSA",
        "SHA256withDSA": "SHA256 with DSA",
        "SHA1withECDSA": "SHA1 with ECDSA",
        "SHA256withECDSA": "SHA256 with ECDSA",
        "SHA384withECDSA": "SHA384 with ECDSA",
        "SHA512withECDSA": "SHA512 with ECDSA",
    }

    # 证书文件模式
    CERT_PATTERNS = [
        r"META-INF/[\w\.-]+\.(RSA|DSA|EC)",
        r"META-INF/[\w\.-]+\.SF",
        r"META-INF/MANIFEST\.MF",
    ]

    def __init__(self) -> None:
        """初始化分析器"""
        self.cert_data = {}
        self.security_findings = []

    def analyze(self, apk_path: Union[str, Path]) -> Dict[str, Any]:
        """分析APK证书和签名"""
        apk_path = Path(apk_path)

        if not apk_path.exists():
            raise FileNotFoundError(f"APK文件不存在: {apk_path}")

        self.cert_data = {
            "has_signature": False,
            "signature_versions": [],
            "certificates": [],
            "certificate_files": [],
            "hardcoded_certs": [],
            "signing_info": {},
            "security_issues": [],
        }

        try:
            # 检查签名文件
            self._check_signature_files(apk_path)

            # 分析证书
            self._analyze_certificates(apk_path)

            # 检查签名版本
            self._check_signature_versions(apk_path)

            # 扫描硬编码证书
            self._scan_hardcoded_certificates(apk_path)

            # 执行安全分析
            self._analyze_security()

        except Exception as e:
            logger.error(f"证书分析失败: {e}")
            self.cert_data["error"] = str(e)

        return self.cert_data

    def _check_signature_files(self, apk_path: Path) -> None:
        """检查签名文件"""
        with zipfile.ZipFile(apk_path, "r") as apk:
            file_list = apk.namelist()

            # 查找签名文件
            for file_name in file_list:
                for pattern in self.CERT_PATTERNS:
                    if re.match(pattern, file_name):
                        self.cert_data["certificate_files"].append(file_name)

                        # 检查证书类型
                        if file_name.endswith(".RSA"):
                            self.cert_data["has_signature"] = True
                        elif file_name.endswith(".DSA"):
                            self.cert_data["has_signature"] = True
                        elif file_name.endswith(".EC"):
                            self.cert_data["has_signature"] = True

    def _analyze_certificates(self, apk_path: Path) -> None:
        """分析证书详情"""
        with zipfile.ZipFile(apk_path, "r") as apk:
            for cert_file in self.cert_data["certificate_files"]:
                if cert_file.endswith((".RSA", ".DSA", ".EC")):
                    cert_content = apk.read(cert_file)
                    cert_info = self._parse_certificate(cert_content, cert_file)
                    if cert_info:
                        self.cert_data["certificates"].append(cert_info)

    def _parse_certificate(self, cert_content: bytes, cert_file: str) -> Optional[Dict[str, Any]]:
        """解析证书内容"""
        try:
            # 这里可以使用keytool或pyOpenSSL解析
            # 为了避免复杂依赖，先使用基本分析
            cert_info = {"file": cert_file, "size": len(cert_content), "fingerprints": {}}

            # 计算指纹
            cert_info["fingerprints"]["md5"] = hashlib.md5(
                cert_content, usedforsecurity=False
            ).hexdigest()
            cert_info["fingerprints"]["sha1"] = hashlib.sha1(
                cert_content, usedforsecurity=False
            ).hexdigest()
            cert_info["fingerprints"]["sha256"] = hashlib.sha256(cert_content).hexdigest()
            cert_info["fingerprints"]["sha512"] = hashlib.sha512(cert_content).hexdigest()

            # 尝试使用keytool获取详细信息
            detailed_info = self._get_certificate_details_with_keytool(cert_content)
            if detailed_info:
                cert_info.update(detailed_info)

            return cert_info

        except Exception as e:
            logger.error(f"解析证书失败: {e}")
            return None

    def _get_certificate_details_with_keytool(
        self, cert_content: bytes
    ) -> Optional[Dict[str, Any]]:
        """使用keytool获取证书详细信息"""
        try:
            # 检查keytool是否可用
            result = subprocess.run(
                ["which", "keytool"], capture_output=True, text=True, timeout=10
            )
            if result.returncode != 0:
                logger.debug("keytool不可用，跳过详细分析")
                return None

            # 创建临时文件
            with tempfile.NamedTemporaryFile(suffix=".cert", delete=False) as tmp:
                tmp.write(cert_content)
                tmp_path = tmp.name

            try:
                # 使用keytool分析
                cmd = ["keytool", "-printcert", "-file", tmp_path, "-v"]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

                if result.returncode == 0:
                    return self._parse_keytool_output(result.stdout)
                else:
                    logger.error(f"keytool执行失败: {result.stderr}")
                    return None

            finally:
                # 清理临时文件
                Path(tmp_path).unlink(missing_ok=True)

        except Exception as e:
            logger.error(f"keytool分析失败: {e}")
            return None

    def _parse_keytool_output(self, output: str) -> Dict[str, Any]:
        """解析keytool输出"""
        info = {
            "subject": "",
            "issuer": "",
            "serial_number": "",
            "valid_from": "",
            "valid_until": "",
            "signature_algorithm": "",
            "public_key_algorithm": "",
            "key_size": 0,
        }

        # 解析keytool输出
        lines = output.split("\n")
        for line in lines:
            line = line.strip()
            if line.startswith("Owner:"):
                info["subject"] = line.replace("Owner:", "").strip()
            elif line.startswith("Issuer:"):
                info["issuer"] = line.replace("Issuer:", "").strip()
            elif line.startswith("Serial number:"):
                info["serial_number"] = line.replace("Serial number:", "").strip()
            elif line.startswith("Valid from:"):
                # 解析有效期
                parts = line.split("until:")
                if len(parts) == 2:
                    info["valid_from"] = parts[0].replace("Valid from:", "").strip()
                    info["valid_until"] = parts[1].strip()
            elif "Signature algorithm name:" in line:
                info["signature_algorithm"] = line.split(":")[1].strip()
            elif "Public Key Algorithm:" in line:
                info["public_key_algorithm"] = line.split(":")[1].strip()
            elif "key size" in line.lower():
                # 提取密钥长度
                match = re.search(r"(\d+)\s*bit", line, re.IGNORECASE)
                if match:
                    info["key_size"] = int(match.group(1))

        return info

    def _check_signature_versions(self, apk_path: Path) -> None:
        """检查APK签名版本"""
        try:
            # 检查apksigner是否可用
            result = subprocess.run(
                ["which", "apksigner"], capture_output=True, text=True, timeout=10
            )
            if result.returncode != 0:
                logger.debug("apksigner不可用，使用基本检查")
                self._check_signature_versions_basic(apk_path)
                return

            # 使用apksigner验证
            cmd = ["apksigner", "verify", "--verbose", str(apk_path)]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

            if result.returncode == 0:
                self._parse_apksigner_output(result.stdout)
            else:
                logger.error(f"apksigner验证失败: {result.stderr}")

        except Exception as e:
            logger.error(f"检查签名版本失败: {e}")
            self._check_signature_versions_basic(apk_path)

    def _check_signature_versions_basic(self, apk_path: Path) -> None:
        """基本的签名版本检查"""
        with zipfile.ZipFile(apk_path, "r") as apk:
            file_list = apk.namelist()

            # V1签名 - META-INF目录
            if any(
                f.startswith("META-INF/") and f.endswith((".RSA", ".DSA", ".EC")) for f in file_list
            ):
                self.cert_data["signature_versions"].append("v1")

            # V2签名 - APK签名块
            # 需要检查APK中心目录之前的签名块
            # 这里简化处理，如果有CERT.RSA但没有修改过的迹象，可能有V2
            if self.cert_data["has_signature"]:
                # 简单判断：如果APK较新，可能包含V2签名
                self.cert_data["signature_versions"].append("v2 (possible)")

    def _parse_apksigner_output(self, output: str) -> None:
        """解析apksigner输出"""
        lines = output.split("\n")
        for line in lines:
            if "v1 scheme" in line.lower() and "true" in line.lower():
                if "v1" not in self.cert_data["signature_versions"]:
                    self.cert_data["signature_versions"].append("v1")
            elif "v2 scheme" in line.lower() and "true" in line.lower():
                if "v2" not in self.cert_data["signature_versions"]:
                    self.cert_data["signature_versions"].append("v2")
            elif "v3 scheme" in line.lower() and "true" in line.lower():
                if "v3" not in self.cert_data["signature_versions"]:
                    self.cert_data["signature_versions"].append("v3")
            elif "v4 scheme" in line.lower() and "true" in line.lower():
                if "v4" not in self.cert_data["signature_versions"]:
                    self.cert_data["signature_versions"].append("v4")

    def _scan_hardcoded_certificates(self, apk_path: Path) -> None:
        """扫描硬编码的证书和密钥库"""
        hardcoded_patterns = [
            (r"\.p12$", "PKCS12 keystore"),
            (r"\.pfx$", "PFX keystore"),
            (r"\.key$", "Private key"),
            (r"\.pem$", "PEM certificate"),
            (r"\.der$", "DER certificate"),
            (r"\.crt$", "Certificate"),
            (r"\.cer$", "Certificate"),
            (r"\.jks$", "Java keystore"),
            (r"\.bks$", "Bouncy Castle keystore"),
        ]

        with zipfile.ZipFile(apk_path, "r") as apk:
            for file_name in apk.namelist():
                # 跳过META-INF目录
                if file_name.startswith("META-INF/"):
                    continue

                # 检查硬编码证书
                for pattern, cert_type in hardcoded_patterns:
                    if re.search(pattern, file_name, re.IGNORECASE):
                        self.cert_data["hardcoded_certs"].append(
                            {"file": file_name, "type": cert_type, "severity": "high"}
                        )

    def _analyze_security(self) -> None:
        """执行安全分析"""
        issues = []

        # 检查是否有签名
        if not self.cert_data["has_signature"]:
            issues.append(
                {
                    "id": "NO_SIGNATURE",
                    "severity": "critical",
                    "category": "signature",
                    "description": "APK没有签名，可能被篡改",
                    "recommendation": "确保APK已经正确签名",
                }
            )

        # 检查证书信息
        for cert in self.cert_data.get("certificates", []):
            # 检查自签名
            if cert.get("issuer") == cert.get("subject"):
                issues.append(
                    {
                        "id": "SELF_SIGNED_CERT",
                        "severity": "info",
                        "category": "certificate",
                        "description": "使用自签名证书",
                        "details": {
                            "subject": cert.get("subject", ""),
                            "file": cert.get("file", ""),
                        },
                        "recommendation": "生产环境应使用CA签发的证书",
                    }
                )

            # 检查密钥长度
            key_size = cert.get("key_size", 0)
            if key_size > 0 and key_size < 2048:
                issues.append(
                    {
                        "id": "WEAK_KEY_SIZE",
                        "severity": "high",
                        "category": "certificate",
                        "description": f"密钥长度过短 ({key_size} bits)",
                        "details": {"key_size": key_size, "file": cert.get("file", "")},
                        "recommendation": "使用至少2048位的密钥",
                    }
                )

            # 检查签名算法
            sig_algo = cert.get("signature_algorithm", "")
            if "SHA1" in sig_algo:
                issues.append(
                    {
                        "id": "WEAK_SIGNATURE_ALGO",
                        "severity": "medium",
                        "category": "certificate",
                        "description": f"使用较弱的签名算法 ({sig_algo})",
                        "details": {"algorithm": sig_algo, "file": cert.get("file", "")},
                        "recommendation": "使用SHA256或更强的哈希算法",
                    }
                )

        # 检查签名版本
        if "v1" in self.cert_data.get("signature_versions", []) and "v2" not in self.cert_data.get(
            "signature_versions", []
        ):
            issues.append(
                {
                    "id": "ONLY_V1_SIGNATURE",
                    "severity": "medium",
                    "category": "signature",
                    "description": "仅使用v1签名，容易被篡改",
                    "recommendation": "使用v2或更高版本的签名方案",
                }
            )

        # 检查硬编码证书
        if self.cert_data.get("hardcoded_certs"):
            for hardcoded in self.cert_data["hardcoded_certs"]:
                issues.append(
                    {
                        "id": "HARDCODED_CERTIFICATE",
                        "severity": "high",
                        "category": "certificate",
                        "description": f"发现硬编码的{hardcoded['type']}",
                        "details": {"file": hardcoded["file"], "type": hardcoded["type"]},
                        "recommendation": "不要在APK中包含私钥或证书文件",
                    }
                )

        self.cert_data["security_issues"] = issues

    def get_certificate_info(self) -> Dict[str, Any]:
        """获取证书信息"""
        return self.cert_data

    def get_security_issues(self) -> List[Dict[str, Any]]:
        """获取安全问题"""
        return self.cert_data.get("security_issues", [])

    def to_json(self, indent: int = 2) -> str:
        """转换为JSON格式"""
        return json.dumps(self.cert_data, indent=indent, ensure_ascii=False)


# 便捷函数
def analyze_certificate(apk_path: Union[str, Path]) -> Dict[str, Any]:
    """便捷函数：分析APK证书"""
    analyzer = CertificateAnalyzer()
    return analyzer.analyze(apk_path)
