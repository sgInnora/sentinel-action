import os

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))
"""
加密分析模块 - 识别和分析二进制文件中的加密算法和协议
"""

import asyncio
import hashlib
import json
import logging
import os
import re
import subprocess
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np


logger = logging.getLogger(__name__)

# 常见的加密算法特征
CRYPTO_ALGORITHMS = {
    "AES": {
        "constants": [
            # AES S-box
            "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0",
            # AES Inverse S-box
            "52096ad53036a538bf40a39e81f3d7fb7ce339829b2fff87348e4344c4dee9cb",
            # AES Round Constants
            "01020408102040801b36",
        ],
        "signatures": [
            r"AES_encrypt",
            r"AES_decrypt",
            r"aes_set_key",
            r"javax\.crypto\.Cipher.*AES",
            r"crypto\.createCipher.*aes",
            r"CipherInit.*AES",
        ],
        "risk_level": "medium",
        "description": "高级加密标准(AES)是一种对称加密算法，广泛应用于数据保护",
        "weaknesses": [
            "实现不当可能导致填充预言攻击",
            "在某些模式下(如ECB)可能存在模式重用问题",
            "密钥管理不当可能导致密钥泄露",
        ],
    },
    "DES": {
        "constants": [
            # DES S-box 1
            "e4d12fb83a6c5907",
            # DES Initial Permutation
            "58502e1c6a3e2214",
        ],
        "signatures": [
            r"DES_encrypt",
            r"DES_set_key",
            r"javax\.crypto\.Cipher.*DES",
            r"crypto\.createCipher.*des",
            r"DESKeySpec",
        ],
        "risk_level": "high",
        "description": "数据加密标准(DES)是一种过时的对称加密算法，密钥长度不足",
        "weaknesses": [
            "56位密钥长度不足，易受暴力破解",
            "多个已知的攻击向量使其不再安全",
            "不应用于新系统，已被AES替代",
        ],
    },
    "RC4": {
        "signatures": [
            r"RC4_set_key",
            r"RC4_encrypt",
            r"javax\.crypto\.Cipher.*RC4",
            r"crypto\.createCipher.*rc4",
        ],
        "risk_level": "critical",
        "description": "RC4是一种已知不安全的流加密算法，存在多个严重漏洞",
        "weaknesses": [
            "密钥流存在偏差，容易受到统计分析",
            "WEP协议中的RC4实现被证明极易破解",
            "易受到相关密钥攻击",
            "在TLS中使用RC4已被弃用并不再推荐",
        ],
    },
    "MD5": {
        "constants": [
            # MD5 Initial Constants
            "67452301efcdab8998badcfe10325476"
        ],
        "signatures": [
            r"MD5_Init",
            r"MD5_Update",
            r"MD5_Final",
            r"java\.security\.MessageDigest.*MD5",
            r"crypto\.createHash.*md5",
        ],
        "risk_level": "critical",
        "description": "MD5是一种已破解的哈希算法，存在碰撞攻击风险",
        "weaknesses": [
            "易受碰撞攻击，可生成具有相同哈希值的不同输入",
            "不应用于安全验证或数字签名",
            "对于安全应用应使用SHA-256或更强的哈希函数",
        ],
    },
    "SHA1": {
        "constants": [
            # SHA1 Initial Constants
            "67452301efcdab8998badcfe10325476c3d2e1f0"
        ],
        "signatures": [
            r"SHA1_Init",
            r"SHA1_Update",
            r"SHA1_Final",
            r"java\.security\.MessageDigest.*SHA-?1",
            r"crypto\.createHash.*sha1",
        ],
        "risk_level": "high",
        "description": "SHA1是一种已被攻破的哈希算法，不应用于新的安全应用",
        "weaknesses": [
            "易受碰撞攻击，不应用于证书验证或数字签名",
            "计算能力提升使得SHA1碰撞攻击变得实用",
            "应使用SHA-256或更强的哈希算法代替",
        ],
    },
    "RSA": {
        "signatures": [
            r"RSA_public_encrypt",
            r"RSA_private_decrypt",
            r"java\.security\.KeyPair.*RSA",
            r"javax\.crypto\.Cipher.*RSA",
            r"crypto\.publicEncrypt",
            r"RSAPublicKey",
            r"RSAPrivateKey",
        ],
        "risk_level": "medium",
        "description": "RSA是广泛使用的非对称加密算法，但实现和参数配置不当可能导致风险",
        "weaknesses": [
            "密钥长度<2048位被认为不安全",
            "填充方案实现不当可能导致信息泄露(如Bleichenbacher攻击)",
            "PKCS#1 v1.5填充方案已知存在缺陷",
            "应使用OAEP等现代填充方案",
        ],
    },
    "HMAC": {
        "signatures": [
            r"HMAC_Init",
            r"HMAC_Update",
            r"HMAC_Final",
            r"javax\.crypto\.Mac.*HmacSHA",
            r"crypto\.createHmac",
        ],
        "risk_level": "low",
        "description": "HMAC是用于消息认证的算法，安全性取决于底层哈希函数",
        "weaknesses": [
            "使用弱哈希函数(如MD5)作为HMAC的基础会降低安全性",
            "密钥管理不当可能导致HMAC密钥泄露",
            "应优先使用HMAC-SHA256或更强的变体",
        ],
    },
    "ECDSA": {
        "signatures": [
            r"ECDSA_sign",
            r"ECDSA_verify",
            r"java\.security\.Signature.*ECDSA",
            r"crypto\.createSign.*ecdsa",
        ],
        "risk_level": "low",
        "description": "ECDSA是基于椭圆曲线的数字签名算法，普遍认为安全",
        "weaknesses": [
            "实现中的随机数生成器缺陷可能导致私钥泄露",
            "选择不当的曲线参数可能降低安全性",
            "应使用P-256等标准曲线参数",
        ],
    },
    "Blowfish": {
        "signatures": [
            r"BF_encrypt",
            r"BF_set_key",
            r"javax\.crypto\.Cipher.*Blowfish",
            r"crypto\.createCipher.*blowfish",
        ],
        "risk_level": "medium",
        "description": "Blowfish是一种较老的对称加密算法，已被更新的算法(如AES)取代",
        "weaknesses": [
            "64位块大小在某些应用场景下不够安全",
            "对于大量数据处理不如AES高效",
            "不建议用于新系统，建议使用AES",
        ],
    },
}

# 加密协议特征
CRYPTO_PROTOCOLS = {
    "SSL/TLS": {
        "signatures": [
            r"SSL_connect",
            r"SSL_accept",
            r"TLS_",
            r"javax\.net\.ssl",
            r"SSLContext",
            r"SSLSocket",
            r"createSSLEngine",
        ],
        "risk_patterns": {
            "SSLv2": {
                "signatures": [r"SSLv2", r"SSL2_"],
                "severity": "critical",
                "description": "SSLv2是一种已知不安全的过时协议，包含多个严重安全漏洞",
            },
            "SSLv3": {
                "signatures": [r"SSLv3", r"SSL3_"],
                "severity": "critical",
                "description": "SSLv3已被POODLE攻击所破解，不应使用",
            },
            "TLSv1.0": {
                "signatures": [r"TLSv1[^.12]", r"TLSv1_(?!1|2)"],
                "severity": "high",
                "description": "TLSv1.0存在已知漏洞，包括BEAST攻击，应避免使用",
            },
            "TLSv1.1": {
                "signatures": [r"TLSv1\.1", r"TLSv1_1"],
                "severity": "medium",
                "description": "TLSv1.1已被认为不够安全，建议使用TLSv1.2+",
            },
        },
    },
    "Certificate Pinning": {
        "signatures": [r"CertificatePinner", r"pinned", r"SSL_CTX_set_verify", r"X509_verify_cert"],
        "is_security_feature": True,
        "description": "证书固定是一种重要的安全功能，可防止中间人攻击",
        "best_practices": [
            "正确实现证书固定机制，固定公钥而非整个证书",
            "包含备用证书策略以防主证书过期",
            "实现证书透明度检查以增强安全性",
        ],
    },
    "OAuth": {
        "signatures": [r"OAuth", r"AccessToken", r"TokenRequest", r"OAuthProvider"],
        "risk_patterns": {
            "Insecure OAuth": {
                "signatures": [r"http(?!s).*oauth", r"redirect_uri.*localhost"],
                "severity": "high",
                "description": "检测到潜在的不安全OAuth实现，如使用HTTP而非HTTPS或不安全的重定向URI",
            }
        },
    },
    "JWT": {
        "signatures": [r"JWT", r"parseJwt", r"jwtDecode", r"sign.*JWT", r"verify.*JWT"],
        "risk_patterns": {
            "Weak JWT": {
                "signatures": [
                    r"none.*algorithm",
                    r"HS256",
                    r"\"alg\":\"none\"",
                    r"JWT.*verify.*false",
                ],
                "severity": "critical",
                "description": "检测到潜在的弱JWT实现，如使用'none'算法或禁用验证",
            }
        },
    },
}


class CryptoFinding:
    """加密算法或协议发现结果"""

    def __init__(
        self,
        name: str,
        type: str,  # "algorithm" or "protocol"
        locations: List[Dict[str, Any]],
        risk_level: str,
        description: str,
        weaknesses: List[str] = None,
        recommendation: str = None,
        verification_method: str = None,
    ):
        self.name = name
        self.type = type
        self.locations = locations  # [{file, function, address, snippet}]
        self.risk_level = risk_level  # "critical", "high", "medium", "low"
        self.description = description
        self.weaknesses = weaknesses or []
        self.recommendation = recommendation
        self.verification_method = verification_method
        self.detection_confidence = self._calculate_confidence()

    def _calculate_confidence(self) -> str:
        """基于检测位置和模式计算置信度"""
        if len(self.locations) > 5:
            return "high"
        if len(self.locations) > 2:
            return "medium"
        return "low"

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式用于序列化"""
        return {
            "name": self.name,
            "type": self.type,
            "locations": self.locations,
            "risk_level": self.risk_level,
            "description": self.description,
            "weaknesses": self.weaknesses,
            "recommendation": self.recommendation,
            "verification_method": self.verification_method,
            "detection_confidence": self.detection_confidence,
        }

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> "CryptoFinding":
        """从字典创建实例"""
        return CryptoFinding(
            name=data["name"],
            type=data["type"],
            locations=data["locations"],
            risk_level=data["risk_level"],
            description=data["description"],
            weaknesses=data.get("weaknesses", []),
            recommendation=data.get("recommendation"),
            verification_method=data.get("verification_method"),
        )


class CryptoAnalyzer:
    """加密算法和协议分析器"""

    def __init__(
        self,
        radare2_path: str = "radare2",
        openssl_path: str = "openssl",
        ai_service_url: str = None,
    ):
        self.radare2_path = radare2_path
        self.openssl_path = openssl_path
        self.ai_service_url = ai_service_url
        self.logger = logger

    async def analyze_file(self, file_path: str, file_type: str = None) -> Dict[str, Any]:
        """
        分析文件中的加密算法和协议

        Args:
            file_path: 文件路径
            file_type: 文件类型(可选，自动检测)

        Returns:
            包含加密分析结果的字典
        """
        self.logger.info(f"开始分析 {file_path} 的加密特性")

        # 创建结果字典
        result = {
            "algorithms": [],  # 检测到的加密算法
            "protocols": [],  # 检测到的加密协议
            "custom_implementations": [],  # 自定义加密实现
            "key_material": [],  # 检测到的密钥材料
            "risk_summary": {"critical": 0, "high": 0, "medium": 0, "low": 0},  # 风险总结
            "analysis_metadata": {  # 分析元数据
                "start_time": datetime.now().isoformat(),
                "file_path": file_path,
                "file_type": file_type,
                "analyzer_version": "1.0.0",
            },
        }

        try:
            # 1. 提取字符串和符号
            strings, symbols = await self._extract_strings_and_symbols(file_path)

            # 2. 检测常见加密算法
            algorithms = await self._detect_crypto_algorithms(file_path, strings, symbols)
            result["algorithms"] = [algo.to_dict() for algo in algorithms]

            # 3. 检测加密协议
            protocols = await self._detect_crypto_protocols(file_path, strings, symbols)
            result["protocols"] = [proto.to_dict() for proto in protocols]

            # 4. 检测自定义加密实现
            custom_impls = await self._detect_custom_implementations(
                file_path, strings, symbols, algorithms
            )
            result["custom_implementations"] = custom_impls

            # 5. 提取潜在的密钥材料
            key_material = await self._extract_key_material(file_path, strings)
            result["key_material"] = key_material

            # 6. 使用AI增强分析结果
            if self.ai_service_url:
                await self._enhance_with_ai(result, file_path)

            # 7. 生成风险总结
            self._generate_risk_summary(result)

            # 8. 生成安全建议
            result["recommendations"] = self._generate_recommendations(result)

            # 9. 生成验证方法
            result["verification_methods"] = self._generate_verification_methods(result)

            # 设置完成时间
            result["analysis_metadata"]["end_time"] = datetime.now().isoformat()
            self.logger.info(f"完成 {file_path} 的加密分析")

        except Exception as e:
            self.logger.error(f"分析 {file_path} 时出错: {e!s}")
            result["analysis_metadata"]["error"] = str(e)
            result["analysis_metadata"]["end_time"] = datetime.now().isoformat()

        return result

    async def analyze_apk(self, apk_path: str) -> Dict[str, Any]:
        """特别针对APK文件的加密分析"""
        self.logger.info(f"开始分析APK文件 {apk_path} 的加密特性")
        result = await self.analyze_file(apk_path, "apk")

        try:
            # 额外分析DEX文件中的加密特性
            dex_findings = await self._analyze_dex_files(apk_path)

            # 合并DEX分析结果
            for algo in dex_findings.get("algorithms", []):
                result["algorithms"].append(algo)

            for proto in dex_findings.get("protocols", []):
                result["protocols"].append(proto)

            # 更新风险总结
            self._generate_risk_summary(result)

        except Exception as e:
            self.logger.error(f"分析APK {apk_path} 的DEX文件时出错: {e!s}")
            result["analysis_metadata"]["dex_analysis_error"] = str(e)

        return result

    async def generate_crypto_report(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        基于分析结果生成加密分析报告

        Args:
            analysis_result: 加密分析结果

        Returns:
            包含结构化报告的字典
        """
        report = {
            "title": "加密算法和协议分析报告",
            "summary": {
                "file_info": analysis_result["analysis_metadata"],
                "risk_level": self._determine_overall_risk(analysis_result),
                "findings_count": {
                    "algorithms": len(analysis_result["algorithms"]),
                    "protocols": len(analysis_result["protocols"]),
                    "custom_implementations": len(analysis_result["custom_implementations"]),
                    "key_material": len(analysis_result["key_material"]),
                },
                "risk_distribution": analysis_result["risk_summary"],
            },
            "detailed_findings": {
                "high_risk_findings": [],
                "algorithms_analysis": analysis_result["algorithms"],
                "protocols_analysis": analysis_result["protocols"],
                "custom_implementations": analysis_result["custom_implementations"],
                "key_material": analysis_result["key_material"],
            },
            "recommendations": analysis_result["recommendations"],
            "verification_methods": analysis_result.get("verification_methods", []),
        }

        # 提取高风险发现
        for algo in analysis_result["algorithms"]:
            if algo["risk_level"] in ["critical", "high"]:
                report["detailed_findings"]["high_risk_findings"].append(
                    {
                        "type": "algorithm",
                        "name": algo["name"],
                        "risk_level": algo["risk_level"],
                        "description": algo["description"],
                    }
                )

        for proto in analysis_result["protocols"]:
            if proto["risk_level"] in ["critical", "high"]:
                report["detailed_findings"]["high_risk_findings"].append(
                    {
                        "type": "protocol",
                        "name": proto["name"],
                        "risk_level": proto["risk_level"],
                        "description": proto["description"],
                    }
                )

        return report

    async def generate_poc(
        self, finding: Dict[str, Any], file_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        为特定的加密发现生成验证POC

        Args:
            finding: 单个加密发现
            file_path: 原始分析文件路径

        Returns:
            包含POC代码和说明的字典，如果无法生成则返回None
        """
        if finding["type"] == "algorithm" and finding["risk_level"] in ["critical", "high"]:
            poc = await self._generate_algorithm_poc(finding, file_path)
            if poc:
                return poc

        elif finding["type"] == "protocol" and finding["risk_level"] in ["critical", "high"]:
            poc = await self._generate_protocol_poc(finding, file_path)
            if poc:
                return poc

        return None

    # 私有辅助方法

    async def _extract_strings_and_symbols(self, file_path: str) -> Tuple[List[str], List[str]]:
        """提取文件中的字符串和符号"""
        strings = []
        symbols = []

        # 提取字符串
        try:
            cmd = ["strings", file_path]
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await proc.communicate()
            if proc.returncode == 0:
                strings = stdout.decode().splitlines()
        except Exception as e:
            self.logger.error(f"提取字符串失败: {e!s}")

        # 使用radare2提取符号
        try:
            cmd = [self.radare2_path, "-qc", "is", file_path]
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await proc.communicate()
            if proc.returncode == 0:
                symbols_raw = stdout.decode().splitlines()
                for line in symbols_raw:
                    if " " in line:
                        parts = line.split()
                        if len(parts) >= 2:
                            symbols.append(parts[-1])  # 获取符号名称
        except Exception as e:
            self.logger.error(f"提取符号失败: {e!s}")

        return strings, symbols

    async def _detect_crypto_algorithms(
        self, file_path: str, strings: List[str], symbols: List[str]
    ) -> List[CryptoFinding]:
        """检测文件中的加密算法"""
        findings = []

        # 组合字符串和符号进行搜索
        combined_text = "\n".join(strings + symbols)

        for algo_name, algo_info in CRYPTO_ALGORITHMS.items():
            locations = []

            # 检查签名
            if "signatures" in algo_info:
                for signature in algo_info["signatures"]:
                    matches = re.finditer(signature, combined_text, re.IGNORECASE)
                    for match in matches:
                        context = self._get_context(combined_text, match.start(), 50)
                        locations.append(
                            {
                                "match_type": "signature",
                                "pattern": signature,
                                "context": context,
                                "file": file_path,
                            }
                        )

            # 检查常量
            if "constants" in algo_info:
                for constant in algo_info["constants"]:
                    if constant.lower() in combined_text.lower():
                        context = combined_text[
                            combined_text.lower().find(constant.lower())
                            - 20 : combined_text.lower().find(constant.lower()) + len(constant) + 20
                        ]
                        locations.append(
                            {
                                "match_type": "constant",
                                "pattern": constant,
                                "context": context,
                                "file": file_path,
                            }
                        )

            # 如果找到匹配项，创建发现
            if locations:
                # 确定算法推荐
                recommendation = self._get_algorithm_recommendation(algo_name)

                finding = CryptoFinding(
                    name=algo_name,
                    type="algorithm",
                    locations=locations,
                    risk_level=algo_info["risk_level"],
                    description=algo_info["description"],
                    weaknesses=algo_info.get("weaknesses", []),
                    recommendation=recommendation,
                    verification_method=self._get_verification_method(algo_name),
                )
                findings.append(finding)

        return findings

    async def _detect_crypto_protocols(
        self, file_path: str, strings: List[str], symbols: List[str]
    ) -> List[CryptoFinding]:
        """检测文件中的加密协议"""
        findings = []

        # 组合字符串和符号进行搜索
        combined_text = "\n".join(strings + symbols)

        for proto_name, proto_info in CRYPTO_PROTOCOLS.items():
            # 检查基本协议签名
            basic_locations = []
            for signature in proto_info["signatures"]:
                matches = re.finditer(signature, combined_text, re.IGNORECASE)
                for match in matches:
                    context = self._get_context(combined_text, match.start(), 50)
                    basic_locations.append(
                        {
                            "match_type": "signature",
                            "pattern": signature,
                            "context": context,
                            "file": file_path,
                        }
                    )

            if basic_locations:
                # 检查有风险的协议模式
                risk_level = "low"  # 默认风险级别
                description = f"检测到{proto_name}协议的使用"
                weaknesses = []

                if "risk_patterns" in proto_info:
                    for pattern_name, pattern_info in proto_info["risk_patterns"].items():
                        for signature in pattern_info["signatures"]:
                            if re.search(signature, combined_text, re.IGNORECASE):
                                risk_level = pattern_info["severity"]
                                if pattern_info["description"] not in weaknesses:
                                    weaknesses.append(pattern_info["description"])

                # 如果是安全功能（如证书固定），降低风险级别
                if proto_info.get("is_security_feature", False):
                    risk_level = "low"
                    description = f"检测到安全功能: {proto_name}"
                    if "best_practices" in proto_info:
                        weaknesses = proto_info["best_practices"]

                recommendation = self._get_protocol_recommendation(proto_name, risk_level)

                finding = CryptoFinding(
                    name=proto_name,
                    type="protocol",
                    locations=basic_locations,
                    risk_level=risk_level,
                    description=description,
                    weaknesses=weaknesses,
                    recommendation=recommendation,
                    verification_method=self._get_verification_method(proto_name, is_protocol=True),
                )
                findings.append(finding)

        return findings

    async def _detect_custom_implementations(
        self,
        file_path: str,
        strings: List[str],
        symbols: List[str],
        known_algorithms: List[CryptoFinding],
    ) -> List[Dict[str, Any]]:
        """检测自定义加密实现"""
        custom_impls = []

        # 检测潜在的自定义加密关键词
        crypto_keywords = [
            "encrypt",
            "decrypt",
            "cipher",
            "hash",
            "digest",
            "hmac",
            "sign",
            "verify",
            "random",
            "seed",
            "salt",
            "iv",
            "key",
            "padding",
            "nonce",
            "crypto",
        ]

        # 已知算法的名称
        known_algo_names = [algo.name for algo in known_algorithms]

        # 搜索潜在的自定义实现
        for symbol in symbols:
            for keyword in crypto_keywords:
                if keyword.lower() in symbol.lower():
                    # 检查这不是已知算法的一部分
                    if not any(
                        algo_name.lower() in symbol.lower() for algo_name in known_algo_names
                    ):
                        custom_impls.append(
                            {
                                "name": symbol,
                                "type": "potential_custom_implementation",
                                "match_keyword": keyword,
                                "file": file_path,
                                "risk_level": "medium",
                                "description": f"可能的自定义加密实现: {symbol}",
                                "recommendation": "自定义加密实现可能存在安全缺陷，建议使用经过验证的标准库",
                            }
                        )

        # 检查与已知算法相似但不完全匹配的模式
        combined_text = "\n".join(strings + symbols)
        for algo_name in ["aes", "des", "rsa", "sha", "md5"]:
            custom_pattern = f"custom[_-]?{algo_name}|my[_-]?{algo_name}|{algo_name}[_-]?impl"
            matches = re.finditer(custom_pattern, combined_text, re.IGNORECASE)
            for match in matches:
                context = self._get_context(combined_text, match.start(), 50)
                custom_impls.append(
                    {
                        "name": match.group(0),
                        "type": "custom_algorithm_variant",
                        "match_pattern": custom_pattern,
                        "context": context,
                        "file": file_path,
                        "risk_level": "high",
                        "description": f"检测到自定义{algo_name.upper()}算法变体",
                        "recommendation": f"自定义加密算法实现存在高风险，建议使用标准{algo_name.upper()}库实现",
                    }
                )

        return custom_impls

    async def _extract_key_material(
        self, file_path: str, strings: List[str]
    ) -> List[Dict[str, Any]]:
        """提取潜在的密钥材料"""
        key_materials = []

        # 检测base64编码密钥
        base64_pattern = r"(?:[A-Za-z0-9+/]{4}){10,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?"

        # 检测潜在的API密钥和令牌模式
        api_key_patterns = [
            r'api[_-]?key[=: "\']+[A-Za-z0-9_\-\.]{16,}',
            r'secret[_-]?key[=: "\']+[A-Za-z0-9_\-\.]{16,}',
            r'token[=: "\']+[A-Za-z0-9_\-\.]{16,}',
            r'access[_-]?key[=: "\']+[A-Za-z0-9_\-\.]{16,}',
            r'password[=: "\']+[A-Za-z0-9_\-\.]{8,}',
        ]

        # 检测可能的密钥内容
        for string in strings:
            # 检查base64编码内容
            if re.match(base64_pattern, string) and len(string) >= 40:
                if self._is_high_entropy(string) and not self._is_common_code(string):
                    key_materials.append(
                        {
                            "type": "potential_key_base64",
                            "value": string[:10] + "..." + string[-10:],  # 截断显示以防止密钥泄露
                            "entropy": self._calculate_entropy(string),
                            "length": len(string),
                            "file": file_path,
                            "risk_level": "medium",
                            "recommendation": "潜在的硬编码密钥，应移至安全存储",
                        }
                    )

            # 检查API密钥模式
            for pattern in api_key_patterns:
                if re.search(pattern, string, re.IGNORECASE):
                    key_materials.append(
                        {
                            "type": "api_key_or_credential",
                            "value_preview": self._safe_preview(string),
                            "match_pattern": pattern,
                            "file": file_path,
                            "risk_level": "high",
                            "recommendation": "硬编码的API密钥或凭证，应移至安全存储或环境变量",
                        }
                    )

        return key_materials

    async def _analyze_dex_files(self, apk_path: str) -> Dict[str, Any]:
        """分析APK中的DEX文件"""
        # 此处应添加实际的DEX分析逻辑
        # 可以使用jadx, baksmali等工具提取DEX文件并分析Java代码
        # 目前返回一个空的结果框架
        return {"algorithms": [], "protocols": [], "custom_implementations": [], "key_material": []}

    async def _enhance_with_ai(self, result: Dict[str, Any], file_path: str) -> None:
        """使用AI增强分析结果"""
        # 如果提供了AI服务URL，可以实现调用AI服务的逻辑
        # 目前此方法是占位符
        pass

    def _generate_risk_summary(self, result: Dict[str, Any]) -> None:
        """生成风险总结统计"""
        risk_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        # 计算算法风险
        for algo in result["algorithms"]:
            if algo["risk_level"] in risk_counts:
                risk_counts[algo["risk_level"]] += 1

        # 计算协议风险
        for proto in result["protocols"]:
            if proto["risk_level"] in risk_counts:
                risk_counts[proto["risk_level"]] += 1

        # 计算自定义实现风险
        for impl in result["custom_implementations"]:
            if impl["risk_level"] in risk_counts:
                risk_counts[impl["risk_level"]] += 1

        # 计算密钥材料风险
        for key in result["key_material"]:
            if key["risk_level"] in risk_counts:
                risk_counts[key["risk_level"]] += 1

        result["risk_summary"] = risk_counts

    def _determine_overall_risk(self, result: Dict[str, Any]) -> str:
        """确定整体风险级别"""
        risk_summary = result["risk_summary"]

        if risk_summary["critical"] > 0:
            return "critical"
        if risk_summary["high"] > 0:
            return "high"
        if risk_summary["medium"] > 0:
            return "medium"
        return "low"

    def _generate_recommendations(self, result: Dict[str, Any]) -> List[Dict[str, Any]]:
        """生成安全建议"""
        recommendations = []

        # 基于算法发现生成建议
        for algo in result["algorithms"]:
            if algo["risk_level"] in ["critical", "high"]:
                recommendations.append(
                    {
                        "for": algo["name"],
                        "type": "algorithm_replacement",
                        "severity": "high",
                        "description": algo.get(
                            "recommendation", f"更换不安全的{algo['name']}算法"
                        ),
                    }
                )

        # 基于协议发现生成建议
        for proto in result["protocols"]:
            if proto["risk_level"] in ["critical", "high"]:
                recommendations.append(
                    {
                        "for": proto["name"],
                        "type": "protocol_update",
                        "severity": "high",
                        "description": proto.get(
                            "recommendation", f"更新不安全的{proto['name']}协议"
                        ),
                    }
                )

        # 基于密钥材料生成建议
        if result["key_material"]:
            recommendations.append(
                {
                    "for": "key_management",
                    "type": "credential_management",
                    "severity": "high",
                    "description": "移除硬编码的密钥和凭证，使用安全的密钥管理解决方案",
                }
            )

        return recommendations

    def _generate_verification_methods(self, result: Dict[str, Any]) -> List[Dict[str, Any]]:
        """生成验证方法"""
        verification_methods = []

        # 添加验证方法
        # 这只是一个示例，实际实现可以更复杂
        crypto_findings = []
        for algo in result["algorithms"]:
            if algo["risk_level"] in ["critical", "high"]:
                crypto_findings.append(algo)

        for proto in result["protocols"]:
            if proto["risk_level"] in ["critical", "high"]:
                crypto_findings.append(proto)

        for finding in crypto_findings:
            if finding.get("verification_method"):
                verification_methods.append(
                    {
                        "for": finding["name"],
                        "method": finding["verification_method"],
                        "type": finding["type"],
                    }
                )

        return verification_methods

    # 辅助方法

    def _get_context(self, text: str, position: int, context_size: int) -> str:
        """获取匹配上下文"""
        start = max(0, position - context_size)
        end = min(len(text), position + context_size)
        return text[start:end]

    def _get_algorithm_recommendation(self, algo_name: str) -> str:
        """获取算法特定的安全建议"""
        recommendations = {
            "MD5": "使用SHA-256或SHA-3等更安全的哈希算法替代MD5",
            "SHA1": "使用SHA-256或SHA-3等更安全的哈希算法替代SHA1",
            "DES": "使用AES-256-GCM等现代加密算法替代DES",
            "RC4": "立即停止使用RC4，使用AES-GCM或ChaCha20-Poly1305等现代加密算法代替",
            "RSA": "确保RSA密钥长度至少为2048位，并使用OAEP填充方案",
            "AES": "使用AES-GCM模式而非ECB/CBC模式，确保正确的密钥管理和IV生成",
            "Blowfish": "考虑使用AES等更现代的加密算法",
        }

        return recommendations.get(algo_name, f"确保{algo_name}的实现符合最新的安全最佳实践")

    def _get_protocol_recommendation(self, proto_name: str, risk_level: str) -> str:
        """获取协议特定的安全建议"""
        if proto_name == "SSL/TLS" and risk_level in ["critical", "high"]:
            return "升级到TLSv1.2+并禁用所有较老的协议版本，确保使用强密码套件"
        if proto_name == "OAuth" and risk_level in ["critical", "high"]:
            return "确保正确实现OAuth流程，使用HTTPS，验证redirect_uri，实施PKCE"
        if proto_name == "JWT" and risk_level in ["critical", "high"]:
            return "使用强算法(如RS256)，永不接受'none'算法，正确验证签名"
        if proto_name == "Certificate Pinning":
            return "确保正确实现证书固定，固定公钥而非整个证书，并有备用证书策略"

        return f"确保{proto_name}的实现符合最新的安全最佳实践"

    def _get_verification_method(self, name: str, is_protocol: bool = False) -> str:
        """获取验证方法"""
        if name == "MD5" or name == "SHA1":
            return "使用以下命令替换算法并验证哈希值是否更改: openssl dgst -sha256 [文件]"
        if name == "DES" or name == "RC4":
            return "创建使用该算法的测试程序，验证能否正常加解密数据"
        if name == "SSL/TLS" and is_protocol:
            return "使用以下命令验证服务器支持的TLS版本: nmap --script ssl-enum-ciphers -p [端口] [主机]"
        if name == "RSA":
            return "检查RSA密钥长度是否足够，可使用: openssl rsa -in [密钥文件] -text -noout"

        return f"创建针对{name}的测试用例以验证安全性问题"

    def _calculate_entropy(self, data: str) -> float:
        """计算字符串的Shannon熵"""
        if not data:
            return 0

        entropy = 0
        for char in set(data):
            p_x = data.count(char) / len(data)
            entropy -= p_x * np.log2(p_x)

        return entropy

    def _is_high_entropy(self, data: str, threshold: float = 5.0) -> bool:
        """判断字符串是否具有高熵（可能是加密内容）"""
        return self._calculate_entropy(data) > threshold

    def _is_common_code(self, data: str) -> bool:
        """检查是否为常见代码（而非密钥）"""
        common_code_patterns = [
            r"function\\s+\w+",
            r"class\\s+\w+",
            r"import\\s+",
            r"package\\s+",
            r"<\?xml",
            r"<!DOCTYPE",
            r"<html",
            r"public\\s+static",
        ]

        return any(re.search(pattern, data, re.IGNORECASE) for pattern in common_code_patterns)

    def _safe_preview(self, data: str) -> str:
        """安全显示可能的敏感数据，截断或部分混淆"""
        # 这里实现一个简单的预览方法，以防止意外泄露敏感信息
        if "=" in data:
            parts = data.split("=", 1)
            if len(parts) == 2:
                key, value = parts
                # 只显示值的部分内容
                if len(value) > 10:
                    safe_value = value[:4] + "..." + value[-4:]
                    return f"{key}={safe_value}"

        # 对于其他情况，只显示前后部分
        if len(data) > 20:
            return data[:10] + "..." + data[-10:]

        return data


async def analyze_crypto(file_path: str, file_type: str = None) -> Dict[str, Any]:
    """
    便捷函数: 分析文件中的加密算法和协议

    Args:
        file_path: 文件路径
        file_type: 文件类型(可选)

    Returns:
        包含加密分析结果的字典
    """
    analyzer = CryptoAnalyzer()
    return await analyzer.analyze_file(file_path, file_type)


async def analyze_apk_crypto(apk_path: str) -> Dict[str, Any]:
    """
    便捷函数: 分析APK文件中的加密算法和协议

    Args:
        apk_path: APK文件路径

    Returns:
        包含加密分析结果的字典
    """
    analyzer = CryptoAnalyzer()
    return await analyzer.analyze_apk(apk_path)


async def generate_crypto_report(analysis_result: Dict[str, Any]) -> Dict[str, Any]:
    """
    便捷函数: 生成加密分析报告

    Args:
        analysis_result: 加密分析结果

    Returns:
        包含结构化报告的字典
    """
    analyzer = CryptoAnalyzer()
    return await analyzer.generate_crypto_report(analysis_result)
