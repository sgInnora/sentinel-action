#!/usr/bin/env python3

"""
加密分析插件
==========

提供加密算法检测和密码学分析功能，包括：
- 常见加密算法识别
- 密钥检测和提取
- 加密常量识别
- 密码学库使用分析
- 加密强度评估
"""

import asyncio
import logging
import re
import struct
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from ..plugin_base import AnalysisPlugin, PluginMetadata, PluginPriority, PluginType


class CryptoAnalysisPlugin(AnalysisPlugin):
    """加密分析插件"""

    @property
    def metadata(self) -> PluginMetadata:
        """插件元数据"""
        return PluginMetadata(
            name="crypto_analysis",
            version="1.0.0",
            description="加密算法检测和密码学分析插件，支持多种加密算法识别和密钥提取",
            author="Innora-Sentinel Team",
            plugin_type=PluginType.ANALYSIS,
            priority=PluginPriority.HIGH,
            supported_formats=["elf", "pe", "macho", "raw"],
            supported_architectures=["x86", "x64", "arm", "arm64"],
            dependencies=["cmd:r2", "python:re", "python:struct"],
            created_at=datetime.now(),
        )

    async def _initialize_plugin(self) -> None:
        """初始化加密分析插件"""
        self.logger.info("初始化加密分析插件")

        # 加密算法特征库
        self.crypto_signatures = {
            "aes": {
                "sbox": [
                    0x63,
                    0x7C,
                    0x77,
                    0x7B,
                    0xF2,
                    0x6B,
                    0x6F,
                    0xC5,
                    0x30,
                    0x01,
                    0x67,
                    0x2B,
                    0xFE,
                    0xD7,
                    0xAB,
                    0x76,
                    0xCA,
                    0x82,
                    0xC9,
                    0x7D,
                    0xFA,
                    0x59,
                    0x47,
                    0xF0,
                    0xAD,
                    0xD4,
                    0xA2,
                    0xAF,
                    0x9C,
                    0xA4,
                    0x72,
                    0xC0,
                ],
                "rcon": [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36],
                "strings": ["AES", "Rijndael", "aes_encrypt", "aes_decrypt", "aes_key_expansion"],
            },
            "des": {
                "ip_table": [
                    58,
                    50,
                    42,
                    34,
                    26,
                    18,
                    10,
                    2,
                    60,
                    52,
                    44,
                    36,
                    28,
                    20,
                    12,
                    4,
                    62,
                    54,
                    46,
                    38,
                    30,
                    22,
                    14,
                    6,
                    64,
                    56,
                    48,
                    40,
                    32,
                    24,
                    16,
                    8,
                ],
                "strings": ["DES", "des_encrypt", "des_decrypt", "des_key_schedule"],
            },
            "rsa": {
                "constants": [0x10001, 65537],  # 常见的RSA公钥指数
                "strings": [
                    "RSA",
                    "rsa_encrypt",
                    "rsa_decrypt",
                    "rsa_sign",
                    "rsa_verify",
                    "modulus",
                    "exponent",
                ],
            },
            "sha1": {
                "init_values": [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
                "strings": ["SHA1", "sha1_init", "sha1_update", "sha1_final"],
            },
            "sha256": {
                "init_values": [
                    0x6A09E667,
                    0xBB67AE85,
                    0x3C6EF372,
                    0xA54FF53A,
                    0x510E527F,
                    0x9B05688C,
                    0x1F83D9AB,
                    0x5BE0CD19,
                ],
                "strings": ["SHA256", "sha256_init", "sha256_update", "sha256_final"],
            },
            "md5": {
                "init_values": [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476],
                "strings": ["MD5", "md5_init", "md5_update", "md5_final"],
            },
        }

        # 加密库模式
        self.crypto_libraries = [
            "openssl",
            "libcrypto",
            "mbedtls",
            "crypto++",
            "libsodium",
            "botan",
            "cryptlib",
            "wolfssl",
            "nettle",
            "gcrypt",
        ]

        # 弱加密算法列表
        self.weak_algorithms = ["des", "md4", "md5", "sha1", "rc4", "blowfish"]

        # 密钥长度标准
        self.key_length_standards = {
            "aes": {"weak": [64, 128], "acceptable": [192], "strong": [256]},
            "rsa": {"weak": [512, 1024], "acceptable": [2048], "strong": [4096]},
            "des": {"weak": [56], "acceptable": [], "strong": []},
            "triple_des": {"weak": [], "acceptable": [112, 168], "strong": []},
        }

    async def _execute_analysis(self, r2_session: Any, context: Dict[str, Any]) -> Dict[str, Any]:
        """执行加密分析"""
        file_path = context.get("file_path", "")

        # 执行各种加密分析
        results = {
            "crypto_algorithms": await self.detect_crypto_algorithms(r2_session),
            "crypto_libraries": await self.detect_crypto_libraries(r2_session),
            "crypto_constants": await self.find_crypto_constants(r2_session),
            "potential_keys": await self.find_potential_keys(r2_session),
            "entropy_analysis": await self.analyze_entropy(r2_session),
            "crypto_functions": await self.identify_crypto_functions(r2_session),
            "security_assessment": {},
        }

        # 生成安全评估
        results["security_assessment"] = await self.assess_crypto_security(results)

        return results

    async def perform_analysis(self, r2_session: Any, context: Dict[str, Any]) -> Dict[str, Any]:
        """执行分析功能（AnalysisPlugin接口实现）"""
        return await self._execute_analysis(r2_session, context)

    def get_analysis_capabilities(self) -> List[str]:
        """获取分析能力列表"""
        return [
            "crypto_algorithm_detection",
            "crypto_library_identification",
            "crypto_constant_extraction",
            "key_detection",
            "entropy_analysis",
            "crypto_function_identification",
            "security_assessment",
        ]

    async def detect_crypto_algorithms(self, r2_session: Any) -> Dict[str, Any]:
        """检测加密算法"""
        detected_algorithms = {
            "algorithms": [],
            "confidence_scores": {},
            "locations": {},
            "analysis_methods": [],
        }

        try:
            # 方法1: 通过特征常量检测
            constant_detection = await self._detect_by_constants(r2_session)
            detected_algorithms["algorithms"].extend(constant_detection["algorithms"])
            detected_algorithms["confidence_scores"].update(constant_detection["scores"])
            detected_algorithms["analysis_methods"].append("constant_detection")

            # 方法2: 通过字符串检测
            string_detection = await self._detect_by_strings(r2_session)
            detected_algorithms["algorithms"].extend(string_detection["algorithms"])
            detected_algorithms["confidence_scores"].update(string_detection["scores"])
            detected_algorithms["analysis_methods"].append("string_detection")

            # 方法3: 通过函数名检测
            function_detection = await self._detect_by_functions(r2_session)
            detected_algorithms["algorithms"].extend(function_detection["algorithms"])
            detected_algorithms["confidence_scores"].update(function_detection["scores"])
            detected_algorithms["analysis_methods"].append("function_detection")

            # 去重和排序
            detected_algorithms["algorithms"] = list(set(detected_algorithms["algorithms"]))

        except Exception as e:
            self.logger.error(f"加密算法检测失败: {e}")
            detected_algorithms["error"] = str(e)

        return detected_algorithms

    async def _detect_by_constants(self, r2_session: Any) -> Dict[str, Any]:
        """通过特征常量检测算法"""
        detection_results = {"algorithms": [], "scores": {}}

        try:
            # 搜索AES S-box
            aes_sbox = self.crypto_signatures["aes"]["sbox"]
            sbox_pattern = "".join([f"{x:02x}" for x in aes_sbox[:16]])  # 搜索前16字节

            search_cmd = f"/x {sbox_pattern}"
            aes_result = await self._execute_r2_command(r2_session, search_cmd)

            if aes_result:
                detection_results["algorithms"].append("aes")
                detection_results["scores"]["aes"] = 0.95

            # 搜索SHA-256初始值
            sha256_init = self.crypto_signatures["sha256"]["init_values"]
            for i, init_val in enumerate(sha256_init[:4]):
                search_cmd = f"/x {init_val:08x}"
                result = await self._execute_r2_command(r2_session, search_cmd)

                if result and "sha256" not in detection_results["algorithms"]:
                    detection_results["algorithms"].append("sha256")
                    detection_results["scores"]["sha256"] = 0.8 + (i * 0.05)

            # 搜索RSA常见指数
            rsa_constants = self.crypto_signatures["rsa"]["constants"]
            for constant in rsa_constants:
                search_cmd = f"/x {constant:08x}"
                result = await self._execute_r2_command(r2_session, search_cmd)

                if result and "rsa" not in detection_results["algorithms"]:
                    detection_results["algorithms"].append("rsa")
                    detection_results["scores"]["rsa"] = 0.7

        except Exception as e:
            self.logger.error(f"常量检测失败: {e}")

        return detection_results

    async def _detect_by_strings(self, r2_session: Any) -> Dict[str, Any]:
        """通过字符串检测算法"""
        detection_results = {"algorithms": [], "scores": {}}

        try:
            # 获取所有字符串
            strings_cmd = "izj"
            strings_output = await self._execute_r2_command(r2_session, strings_cmd)

            if strings_output:
                import json

                try:
                    strings_data = json.loads(strings_output)
                    all_strings = [s.get("string", "").lower() for s in strings_data]

                    # 检查每种算法的字符串特征
                    for algo, sig in self.crypto_signatures.items():
                        if "strings" in sig:
                            matches = 0
                            total_patterns = len(sig["strings"])

                            for pattern in sig["strings"]:
                                pattern_lower = pattern.lower()
                                if any(pattern_lower in s for s in all_strings):
                                    matches += 1

                            if matches > 0:
                                detection_results["algorithms"].append(algo)
                                confidence = min(0.9, 0.3 + (matches / total_patterns) * 0.6)
                                detection_results["scores"][algo] = confidence

                except json.JSONDecodeError:
                    # 回退到简单字符串搜索
                    for algo, sig in self.crypto_signatures.items():
                        if "strings" in sig:
                            for pattern in sig["strings"]:
                                search_cmd = f"iz~{pattern}"
                                result = await self._execute_r2_command(r2_session, search_cmd)

                                if result and algo not in detection_results["algorithms"]:
                                    detection_results["algorithms"].append(algo)
                                    detection_results["scores"][algo] = 0.6
                                    break

        except Exception as e:
            self.logger.error(f"字符串检测失败: {e}")

        return detection_results

    async def _detect_by_functions(self, r2_session: Any) -> Dict[str, Any]:
        """通过函数名检测算法"""
        detection_results = {"algorithms": [], "scores": {}}

        try:
            # 获取导入函数
            imports_cmd = "ii"
            imports_output = await self._execute_r2_command(r2_session, imports_cmd)

            # 获取符号表
            symbols_cmd = "is"
            symbols_output = await self._execute_r2_command(r2_session, symbols_cmd)

            all_functions = (imports_output + " " + symbols_output).lower()

            # 搜索加密函数模式
            crypto_patterns = {
                "aes": ["aes_", "rijndael"],
                "des": ["des_", "_des"],
                "rsa": ["rsa_", "_rsa"],
                "sha1": ["sha1_", "_sha1"],
                "sha256": ["sha256_", "_sha256"],
                "md5": ["md5_", "_md5"],
                "hmac": ["hmac_", "_hmac"],
                "ecdsa": ["ecdsa_", "_ecdsa"],
            }

            for algo, patterns in crypto_patterns.items():
                for pattern in patterns:
                    if pattern in all_functions:
                        if algo not in detection_results["algorithms"]:
                            detection_results["algorithms"].append(algo)
                            detection_results["scores"][algo] = 0.8
                        break

        except Exception as e:
            self.logger.error(f"函数检测失败: {e}")

        return detection_results

    async def detect_crypto_libraries(self, r2_session: Any) -> Dict[str, Any]:
        """检测加密库"""
        library_info = {
            "detected_libraries": [],
            "library_versions": {},
            "library_functions": {},
            "confidence_scores": {},
        }

        try:
            # 检查导入的库
            libs_cmd = "il"
            libs_output = await self._execute_r2_command(r2_session, libs_cmd)

            if libs_output:
                for lib_name in self.crypto_libraries:
                    if lib_name in libs_output.lower():
                        library_info["detected_libraries"].append(lib_name)
                        library_info["confidence_scores"][lib_name] = 0.95

            # 检查导入的函数
            imports_cmd = "ii"
            imports_output = await self._execute_r2_command(r2_session, imports_cmd)

            if imports_output:
                for lib_name in self.crypto_libraries:
                    lib_functions = []
                    for line in imports_output.split("\n"):
                        if lib_name in line.lower():
                            lib_functions.append(line.strip())

                    if lib_functions:
                        if lib_name not in library_info["detected_libraries"]:
                            library_info["detected_libraries"].append(lib_name)
                            library_info["confidence_scores"][lib_name] = 0.8
                        library_info["library_functions"][lib_name] = lib_functions

            # 检查字符串中的库引用
            strings_cmd = "iz~crypto"
            crypto_strings = await self._execute_r2_command(r2_session, strings_cmd)

            if crypto_strings:
                for lib_name in self.crypto_libraries:
                    if lib_name in crypto_strings.lower():
                        if lib_name not in library_info["detected_libraries"]:
                            library_info["detected_libraries"].append(lib_name)
                            library_info["confidence_scores"][lib_name] = 0.6

        except Exception as e:
            self.logger.error(f"加密库检测失败: {e}")
            library_info["error"] = str(e)

        return library_info

    async def find_crypto_constants(self, r2_session: Any) -> Dict[str, Any]:
        """查找加密常量"""
        constants_info = {
            "magic_numbers": [],
            "round_constants": [],
            "initialization_vectors": [],
            "potential_keys": [],
        }

        try:
            # 搜索常见的加密魔术数字
            magic_numbers = {
                "0x61707865": "ChaCha20 constant",
                "0x3320646e": "ChaCha20 constant",
                "0x79622d36": "ChaCha20 constant",
                "0x6b206574": "ChaCha20 constant",
                "0x67452301": "MD5/SHA1 init",
                "0xEFCDAB89": "MD5/SHA1 init",
            }

            for magic_hex, description in magic_numbers.items():
                search_cmd = f"/x {magic_hex[2:]}"  # 移除0x前缀
                result = await self._execute_r2_command(r2_session, search_cmd)

                if result:
                    constants_info["magic_numbers"].append(
                        {
                            "value": magic_hex,
                            "description": description,
                            "locations": result.split("\n")[:5],  # 限制结果数量
                        }
                    )

            # 搜索高熵数据块（可能的密钥或IV）
            entropy_analysis = await self._find_high_entropy_blocks(r2_session)
            constants_info["potential_keys"] = entropy_analysis

        except Exception as e:
            self.logger.error(f"加密常量查找失败: {e}")
            constants_info["error"] = str(e)

        return constants_info

    async def find_potential_keys(self, r2_session: Any) -> Dict[str, Any]:
        """查找潜在的密钥"""
        key_info = {
            "potential_keys": [],
            "key_patterns": [],
            "entropy_blocks": [],
            "base64_encoded": [],
        }

        try:
            # 查找高熵字符串（可能的编码密钥）
            strings_cmd = "izj"
            strings_output = await self._execute_r2_command(r2_session, strings_cmd)

            if strings_output:
                import json

                try:
                    strings_data = json.loads(strings_output)

                    for string_entry in strings_data:
                        string_val = string_entry.get("string", "")
                        string_len = len(string_val)

                        # 检查常见密钥长度的字符串
                        if string_len in [16, 24, 32, 44, 64]:  # 常见的密钥长度（字节或base64）
                            entropy = self._calculate_string_entropy(string_val)

                            if entropy > 3.5:  # 高熵阈值
                                key_info["potential_keys"].append(
                                    {
                                        "value": string_val,
                                        "length": string_len,
                                        "entropy": entropy,
                                        "address": string_entry.get("vaddr", 0),
                                        "type": "high_entropy_string",
                                    }
                                )

                        # 检查Base64编码模式
                        if self._is_base64_like(string_val) and string_len > 20:
                            key_info["base64_encoded"].append(
                                {
                                    "value": string_val,
                                    "length": string_len,
                                    "address": string_entry.get("vaddr", 0),
                                }
                            )

                except json.JSONDecodeError:
                    self.logger.warning("无法解析字符串JSON输出")

            # 搜索特定的密钥模式
            key_patterns = [
                r"-----BEGIN.*KEY-----",
                r"-----BEGIN.*CERTIFICATE-----",
                r"[A-Za-z0-9+/]{40,}={0,2}",  # Base64模式
                r"[0-9a-fA-F]{32,}",  # 十六进制模式
            ]

            for pattern in key_patterns:
                pattern_cmd = f"iz~{pattern}"
                result = await self._execute_r2_command(r2_session, pattern_cmd)

                if result:
                    key_info["key_patterns"].append(
                        {
                            "pattern": pattern,
                            "matches": result.split("\n")[:3],  # 限制结果数量
                        }
                    )

        except Exception as e:
            self.logger.error(f"密钥查找失败: {e}")
            key_info["error"] = str(e)

        return key_info

    async def analyze_entropy(self, r2_session: Any) -> Dict[str, Any]:
        """分析文件熵值"""
        entropy_info = {
            "overall_entropy": 0.0,
            "section_entropy": {},
            "high_entropy_regions": [],
            "low_entropy_regions": [],
        }

        try:
            # 计算整体熵值
            entropy_cmd = "p=e"
            entropy_output = await self._execute_r2_command(r2_session, entropy_cmd)

            if entropy_output and entropy_output.strip():
                try:
                    entropy_info["overall_entropy"] = float(entropy_output.strip())
                except ValueError:
                    pass

            # 分析各个段的熵值
            sections_cmd = "iSj"
            sections_output = await self._execute_r2_command(r2_session, sections_cmd)

            if sections_output:
                import json

                try:
                    sections_data = json.loads(sections_output)

                    for section in sections_data:
                        section_name = section.get("name", "")
                        section_addr = section.get("vaddr", 0)
                        section_size = section.get("size", 0)

                        if section_size > 0:
                            # 计算段熵值（简化版）
                            entropy_cmd = f"p=e {section_size} @ {section_addr}"
                            section_entropy_output = await self._execute_r2_command(
                                r2_session, entropy_cmd
                            )

                            if section_entropy_output and section_entropy_output.strip():
                                try:
                                    section_entropy = float(section_entropy_output.strip())
                                    entropy_info["section_entropy"][section_name] = section_entropy

                                    # 识别高/低熵区域
                                    if section_entropy > 7.5:
                                        entropy_info["high_entropy_regions"].append(
                                            {
                                                "name": section_name,
                                                "entropy": section_entropy,
                                                "address": section_addr,
                                                "size": section_size,
                                            }
                                        )
                                    elif section_entropy < 2.0:
                                        entropy_info["low_entropy_regions"].append(
                                            {
                                                "name": section_name,
                                                "entropy": section_entropy,
                                                "address": section_addr,
                                                "size": section_size,
                                            }
                                        )
                                except ValueError:
                                    pass

                except json.JSONDecodeError:
                    self.logger.warning("无法解析段信息JSON输出")

        except Exception as e:
            self.logger.error(f"熵值分析失败: {e}")
            entropy_info["error"] = str(e)

        return entropy_info

    async def identify_crypto_functions(self, r2_session: Any) -> Dict[str, Any]:
        """识别加密函数"""
        function_info = {
            "crypto_functions": [],
            "hash_functions": [],
            "cipher_functions": [],
            "key_generation_functions": [],
            "signature_functions": [],
        }

        try:
            # 获取所有函数
            functions_cmd = "aflj"
            functions_output = await self._execute_r2_command(r2_session, functions_cmd)

            if functions_output:
                import json

                try:
                    functions_data = json.loads(functions_output)

                    for func in functions_data:
                        func_name = func.get("name", "").lower()
                        func_addr = func.get("offset", 0)
                        func_size = func.get("size", 0)

                        # 分类加密函数
                        if any(
                            pattern in func_name for pattern in ["encrypt", "decrypt", "cipher"]
                        ):
                            function_info["cipher_functions"].append(
                                {"name": func_name, "address": func_addr, "size": func_size}
                            )

                        if any(
                            pattern in func_name for pattern in ["hash", "md5", "sha", "digest"]
                        ):
                            function_info["hash_functions"].append(
                                {"name": func_name, "address": func_addr, "size": func_size}
                            )

                        if any(
                            pattern in func_name for pattern in ["keygen", "key_gen", "derive_key"]
                        ):
                            function_info["key_generation_functions"].append(
                                {"name": func_name, "address": func_addr, "size": func_size}
                            )

                        if any(pattern in func_name for pattern in ["sign", "verify", "signature"]):
                            function_info["signature_functions"].append(
                                {"name": func_name, "address": func_addr, "size": func_size}
                            )

                        # 总的加密相关函数
                        crypto_keywords = [
                            "crypto",
                            "encrypt",
                            "decrypt",
                            "hash",
                            "sign",
                            "verify",
                            "aes",
                            "des",
                            "rsa",
                            "ecdsa",
                            "sha",
                            "md5",
                            "hmac",
                        ]

                        if any(keyword in func_name for keyword in crypto_keywords):
                            function_info["crypto_functions"].append(
                                {
                                    "name": func_name,
                                    "address": func_addr,
                                    "size": func_size,
                                    "type": "general_crypto",
                                }
                            )

                except json.JSONDecodeError:
                    self.logger.warning("无法解析函数JSON输出")

        except Exception as e:
            self.logger.error(f"加密函数识别失败: {e}")
            function_info["error"] = str(e)

        return function_info

    async def assess_crypto_security(self, analysis_results: Dict[str, Any]) -> Dict[str, Any]:
        """评估加密安全性"""
        assessment = {
            "security_score": 0,
            "security_level": "unknown",
            "vulnerabilities": [],
            "recommendations": [],
            "algorithm_strength": {},
            "implementation_issues": [],
        }

        try:
            detected_algorithms = analysis_results.get("crypto_algorithms", {}).get(
                "algorithms", []
            )
            crypto_libraries = analysis_results.get("crypto_libraries", {}).get(
                "detected_libraries", []
            )

            # 评估算法强度
            weak_algos = []
            strong_algos = []

            for algo in detected_algorithms:
                if algo in self.weak_algorithms:
                    weak_algos.append(algo)
                    assessment["algorithm_strength"][algo] = "weak"
                    assessment["vulnerabilities"].append(
                        {
                            "type": "weak_algorithm",
                            "algorithm": algo,
                            "severity": "high",
                            "description": f"{algo.upper()} is considered cryptographically weak",
                        }
                    )
                else:
                    strong_algos.append(algo)
                    assessment["algorithm_strength"][algo] = "strong"

            # 计算安全评分
            base_score = 50

            # 检测到强算法加分
            if strong_algos:
                base_score += len(strong_algos) * 10

            # 检测到弱算法扣分
            if weak_algos:
                base_score -= len(weak_algos) * 20

            # 使用成熟加密库加分
            reputable_libs = ["openssl", "libcrypto", "mbedtls", "libsodium"]
            if any(lib in crypto_libraries for lib in reputable_libs):
                base_score += 15

            # 分析熵值
            entropy_info = analysis_results.get("entropy_analysis", {})
            overall_entropy = entropy_info.get("overall_entropy", 0)

            if overall_entropy > 7.0:
                base_score += 10  # 高熵通常表示良好的加密
            elif overall_entropy < 3.0:
                base_score -= 10  # 低熵可能表示弱加密或明文

            assessment["security_score"] = min(100, max(0, base_score))

            # 确定安全级别
            if assessment["security_score"] >= 80:
                assessment["security_level"] = "high"
            elif assessment["security_score"] >= 60:
                assessment["security_level"] = "medium"
            elif assessment["security_score"] >= 40:
                assessment["security_level"] = "low"
            else:
                assessment["security_level"] = "very_low"

            # 生成建议
            if weak_algos:
                assessment["recommendations"].append(
                    f"Replace weak algorithms ({', '.join(weak_algos)}) with stronger alternatives"
                )

            if not crypto_libraries:
                assessment["recommendations"].append(
                    "Consider using well-established cryptographic libraries"
                )

            if overall_entropy < 5.0:
                assessment["recommendations"].append(
                    "Review encryption implementation - low entropy detected"
                )

            # 检查实现问题
            potential_keys = analysis_results.get("potential_keys", {}).get("potential_keys", [])
            if potential_keys:
                assessment["implementation_issues"].append(
                    {
                        "type": "hardcoded_keys",
                        "severity": "high",
                        "description": "Potential hardcoded cryptographic keys detected",
                        "count": len(potential_keys),
                    }
                )
                assessment["recommendations"].append(
                    "Remove hardcoded cryptographic keys and use secure key management"
                )

        except Exception as e:
            self.logger.error(f"安全评估失败: {e}")
            assessment["error"] = str(e)

        return assessment

    async def _find_high_entropy_blocks(self, r2_session: Any) -> List[Dict[str, Any]]:
        """查找高熵数据块"""
        high_entropy_blocks = []

        try:
            # 这里实现高熵块查找的简化版本
            # 在实际实现中，可能需要更复杂的熵分析

            # 搜索看起来像加密数据的模式
            hex_patterns = [
                "[0-9a-fA-F]{64,}",  # 长十六进制字符串
                "[A-Za-z0-9+/]{40,}={0,2}",  # Base64字符串
            ]

            for pattern in hex_patterns:
                search_cmd = f"iz~{pattern}"
                result = await self._execute_r2_command(r2_session, search_cmd)

                if result:
                    for line in result.split("\n")[:5]:  # 限制结果数量
                        if line.strip():
                            high_entropy_blocks.append(
                                {
                                    "pattern": pattern,
                                    "data": line.strip(),
                                    "length": len(line.strip()),
                                    "type": "potential_encrypted_data",
                                }
                            )

        except Exception as e:
            self.logger.error(f"高熵块查找失败: {e}")

        return high_entropy_blocks

    def _calculate_string_entropy(self, s: str) -> float:
        """计算字符串熵值"""
        if not s:
            return 0.0

        # 计算字符频率
        char_counts = {}
        for char in s:
            char_counts[char] = char_counts.get(char, 0) + 1

        # 计算熵值
        import math

        entropy = 0.0
        length = len(s)

        for count in char_counts.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)

        return entropy

    def _is_base64_like(self, s: str) -> bool:
        """检查字符串是否像Base64编码"""
        if not s:
            return False

        # Base64字符集
        base64_chars = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")

        # 检查字符是否都在Base64字符集中
        if not all(c in base64_chars for c in s):
            return False

        # 检查长度是否为4的倍数（考虑填充）
        if len(s) % 4 != 0:
            return False

        # 检查填充
        padding_count = s.count("=")
        if padding_count > 2:
            return False

        if padding_count > 0 and not s.endswith("=" * padding_count):
            return False

        return True

    async def _execute_r2_command(self, r2_session: Any, command: str) -> str:
        """执行Radare2命令"""
        try:
            if hasattr(r2_session, "cmd"):
                return r2_session.cmd(command)
            return ""
        except Exception as e:
            self.logger.error(f"执行R2命令失败 '{command}': {e}")
            return ""
