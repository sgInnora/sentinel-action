#!/usr/bin/env python3
"""
加密和勒索行为检测插件 (encryption_behavior_analysis)

用于检测PE文件中的加密相关行为，如加密API调用、RSA/AES密钥存在、加密文件后缀模式等。
特别关注勒索软件常见的加密行为模式，如WannaCry的.WNCRY后缀。
可作为pecompare_simple.py的插件使用，增强其基础分析能力。
"""

import binascii
import logging
import re
from typing import Any, Dict, List, Optional

import pefile


logger = logging.getLogger("encryption_behavior_analysis")


class EncryptionBehaviorAnalyzer:
    """检测PE文件中的加密和勒索行为"""

    # 加密相关API
    ENCRYPTION_APIS = [
        # 通用加密API
        "CryptEncrypt",
        "CryptDecrypt",
        "CryptDeriveKey",
        "CryptCreateHash",
        "CryptHashData",
        "CryptGenKey",
        "CryptImportKey",
        "CryptExportKey",
        "CryptAcquireContext",
        "CryptGenRandom",
        "CryptReleaseContext",
        # RSA相关
        "RSAEncrypt",
        "RSADecrypt",
        "RSASign",
        "RSAVerify",
        "NCryptEncrypt",
        "NCryptDecrypt",
        "NCryptSignHash",
        "NCryptVerifySignature",
        # AES相关
        "AES_encrypt",
        "AES_decrypt",
        "EVP_EncryptInit",
        "EVP_EncryptUpdate",
        "EVP_DecryptInit",
        "EVP_DecryptUpdate",
        # OpenSSL相关
        "SSL_read",
        "SSL_write",
        "EVP_DigestInit",
        "EVP_DigestUpdate",
        "EVP_CipherInit",
        "EVP_CipherUpdate",
        "EVP_CipherFinal",
        # .NET加密相关
        "System.Security.Cryptography",
        "RijndaelManaged",
        "AesManaged",
        "RSACryptoServiceProvider",
        "EncryptStringToBytes",
        "DecryptStringFromBytes",
    ]

    # 文件操作API
    FILE_APIS = [
        "CreateFile",
        "ReadFile",
        "WriteFile",
        "CloseHandle",
        "FindFirstFile",
        "FindNextFile",
        "FindClose",
        "SetFilePointer",
        "SetEndOfFile",
        "GetFileSize",
        "CopyFile",
        "MoveFile",
        "DeleteFile",
        "fopen",
        "fread",
        "fwrite",
        "fclose",
        "fseek",
    ]

    # 加密算法名称
    ENCRYPTION_ALGORITHMS = [
        "RSA",
        "AES",
        "DES",
        "3DES",
        "RC4",
        "RC5",
        "RC6",
        "Blowfish",
        "ChaCha",
        "Salsa20",
        "Twofish",
        "ECDH",
        "ECDSA",
        "SHA",
        "MD5",
    ]

    # 加密库名称
    ENCRYPTION_LIBRARIES = [
        "OpenSSL",
        "CryptoAPI",
        "Crypto++",
        "Botan",
        "BouncyCastle",
        "GnuTLS",
        "NSS",
        "mbedTLS",
        "wolfSSL",
        "Libgcrypt",
    ]

    # 勒索软件常见文件后缀
    RANSOMWARE_EXTENSIONS = [
        ".WNCRY",
        ".wcry",
        ".wncry",
        ".wncryt",
        ".wncrypt",  # WannaCry
        ".locked",
        ".crypt",
        ".crypto",
        ".encrypted",
        ".enc",  # 通用
        ".locky",
        ".zepto",
        ".thor",
        ".aesir",
        ".osiris",  # Locky
        ".cerber",
        ".cerber2",
        ".cerber3",  # Cerber
        ".cryp1",
        ".crinf",
        ".r5a",
        ".ACCDFISA",
        ".r4a",
        ".r4a",  # TeslaCrypt
        ".READMEdecrypt",
        ".oor",
        ".RRK",  # Sodinokibi/REvil
        ".RYUK",
        "._ryuk",
        ".RYK",  # Ryuk
        ".sage",
        ".SAGE",  # Sage
        ".petya",
        ".gf7",
        ".golden",
        ".ptn",
        ".krab",  # Petya
        ".CrySiS",
        ".dharma",
        ".wallet",
        ".arena",  # Dharma
        ".id-[id]-readme",
        ".id-[id]",  # Shade
        ".atlas",
        ".nuke",
        ".supercrypt",  # Gandcrab
        ".bip",
        ".grt",
        ".top",
        ".crypted000007",  # Jigsaw
        ".KRAB",
        ".kraken",
        ".JUST",
        ".cry",
        ".KEYH0LES",  # 其他
    ]

    # 勒索信息关键词
    RANSOM_NOTE_KEYWORDS = [
        "ransom",
        "payment",
        "bitcoin",
        "btc",
        "decrypt",
        "decryptor",
        "pay",
        "money",
        "victim",
        "recover",
        "files",
        "encrypted",
        "wallet",
        "unlock",
        "crypto",
        "currency",
        "lost",
        "restore",
        "password",
        "deadline",
        "hour",
        "warning",
        "attention",
        "私钥",
        "解密",
        "比特币",
        "支付",
        "赎金",
        "钱包",
        "加密",
    ]

    # 比特币模式
    BITCOIN_ADDRESS_PATTERN = r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b"

    # 可能的加密常量(部分AES S-box和RSA常量的十六进制表示)
    ENCRYPTION_CONSTANTS = [
        # AES S-Box的部分值(十六进制)
        "63",
        "7c",
        "77",
        "7b",
        "f2",
        "6b",
        "6f",
        "c5",
        "30",
        "01",
        "67",
        "2b",
        "fe",
        "d7",
        "ab",
        "76",
        "ca",
        "82",
        "c9",
        "7d",
        # AES轮常量
        "01000000",
        "02000000",
        "04000000",
        "08000000",
        "10000000",
        # RSA常用指数
        "010001",  # 65537 (0x10001) - 常用RSA公钥指数
    ]

    def __init__(self) -> None:
        self.findings = []

    def analyze(self, pe_file: str) -> List[Dict[str, Any]]:
        """分析PE文件中的加密和勒索行为"""
        try:
            pe = pefile.PE(pe_file)

            # 清空之前的发现
            self.findings = []

            # 执行各类检测
            self._check_encryption_apis(pe)
            self._check_encryption_strings(pe)
            self._check_file_operations(pe)
            self._check_ransom_extensions(pe)
            self._check_bitcoin_addresses(pe)
            self._check_ransom_notes(pe)
            self._check_encryption_constants(pe)
            self._check_ransomware_patterns(pe)

            return self.findings

        except Exception as e:
            logger.error(f"分析错误: {e!s}")
            return [
                {
                    "type": "error",
                    "severity": "info",
                    "description": f"加密行为分析时发生错误: {e!s}",
                }
            ]

    def _check_encryption_apis(self, pe: pefile.PE) -> None:
        """检测加密相关API调用"""
        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return

        encryption_api_calls = []

        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode().lower()

            for imp in entry.imports:
                if not imp.name:
                    continue

                api_name = imp.name.decode()

                # 检查是否为已知的加密API
                for enc_api in self.ENCRYPTION_APIS:
                    if enc_api.lower() in api_name.lower():
                        encryption_api_calls.append(f"{dll_name}.{api_name}")
                        break

        # 对发现进行分类并添加结果
        if encryption_api_calls:
            # 提取加密算法类型
            crypto_types = []
            if any("RSA" in api for api in encryption_api_calls):
                crypto_types.append("RSA")
            if any("AES" in api for api in encryption_api_calls):
                crypto_types.append("AES")
            if any("Crypt" in api for api in encryption_api_calls):
                crypto_types.append("通用加密")

            self.findings.append(
                {
                    "type": "encryption_api_usage",
                    "severity": "medium",
                    "description": "检测到加密API调用",
                    "details": f"程序使用{', '.join(crypto_types) or '未知'}加密算法的API: {', '.join(encryption_api_calls)}",
                    "api_calls": encryption_api_calls,
                    "crypto_types": crypto_types,
                }
            )

    def _check_encryption_strings(self, pe: pefile.PE) -> None:
        """检测与加密相关的字符串"""
        strings = self._extract_strings(pe)

        # 加密算法名称检测
        algorithm_matches = []
        for string in strings:
            for algorithm in self.ENCRYPTION_ALGORITHMS:
                if algorithm in string:
                    algorithm_matches.append((algorithm, string))
                    break

        # 加密库检测
        library_matches = []
        for string in strings:
            for library in self.ENCRYPTION_LIBRARIES:
                if library in string:
                    library_matches.append((library, string))
                    break

        # 汇总加密算法发现
        if algorithm_matches:
            algorithms = list(set(match[0] for match in algorithm_matches))
            self.findings.append(
                {
                    "type": "encryption_algorithm_reference",
                    "severity": "medium",
                    "description": "检测到加密算法引用",
                    "details": f"发现对{', '.join(algorithms)}等加密算法的引用",
                    "algorithms": algorithms,
                    "matches": [match[1][:100] for match in algorithm_matches[:5]],
                }
            )

        # 汇总加密库发现
        if library_matches:
            libraries = list(set(match[0] for match in library_matches))
            self.findings.append(
                {
                    "type": "encryption_library_reference",
                    "severity": "low",
                    "description": "检测到加密库引用",
                    "details": f"发现对{', '.join(libraries)}等加密库的引用",
                    "libraries": libraries,
                    "matches": [match[1][:100] for match in library_matches[:5]],
                }
            )

    def _check_file_operations(self, pe: pefile.PE) -> None:
        """检测大量文件操作API的使用，这是勒索软件的常见特征"""
        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return

        file_api_calls = []

        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode().lower()

            for imp in entry.imports:
                if not imp.name:
                    continue

                api_name = imp.name.decode()

                # 检查文件操作API
                for file_api in self.FILE_APIS:
                    if file_api.lower() == api_name.lower():
                        file_api_calls.append(f"{dll_name}.{api_name}")
                        break

        # 如果发现多种文件操作API(勒索软件通常需要查找、读取、写入和删除大量文件)
        if len(file_api_calls) >= 5:
            # 找出用于文件查找、读取、写入、删除的API
            find_apis = [api for api in file_api_calls if "Find" in api or "find" in api]
            read_apis = [api for api in file_api_calls if "Read" in api or "read" in api]
            write_apis = [api for api in file_api_calls if "Write" in api or "write" in api]
            delete_apis = [api for api in file_api_calls if "Delete" in api or "delete" in api]

            # 如果这四种类型的API都被使用，那么这符合勒索软件模式
            if find_apis and read_apis and write_apis and delete_apis:
                self.findings.append(
                    {
                        "type": "ransomware_file_operations",
                        "severity": "high",
                        "description": "检测到勒索软件特征的文件操作模式",
                        "details": "程序使用文件查找、读取、写入和删除操作的组合，这符合勒索软件加密文件的行为模式",
                        "api_calls": file_api_calls,
                    }
                )
            else:
                self.findings.append(
                    {
                        "type": "file_operations",
                        "severity": "medium",
                        "description": "检测到大量文件操作API",
                        "details": f"程序使用{len(file_api_calls)}个文件操作API，可能对大量文件进行处理",
                        "api_calls": file_api_calls,
                    }
                )

    def _check_ransom_extensions(self, pe: pefile.PE) -> None:
        """检测勒索软件常见的文件扩展名"""
        strings = self._extract_strings(pe)

        extension_matches = []
        for string in strings:
            for extension in self.RANSOMWARE_EXTENSIONS:
                if extension in string:
                    extension_matches.append((extension, string))
                    break

        # 如果找到勒索软件常见扩展名
        if extension_matches:
            extensions = list(set(match[0] for match in extension_matches))

            # 检查是否有WannaCry的特征扩展名
            is_wannacry = any(
                ext in [".WNCRY", ".wcry", ".wncry", ".wncryt", ".wncrypt"] for ext in extensions
            )

            severity = "critical" if is_wannacry else "high"
            malware_family = "WannaCry" if is_wannacry else "未知勒索软件"

            self.findings.append(
                {
                    "type": "ransomware_extension",
                    "severity": severity,
                    "description": f"检测到{malware_family}勒索软件文件扩展名",
                    "details": f"发现勒索软件常用的加密文件扩展名: {', '.join(extensions)}",
                    "extensions": extensions,
                    "possible_family": malware_family,
                    "matches": [match[1][:100] for match in extension_matches[:5]],
                }
            )

    def _check_bitcoin_addresses(self, pe: pefile.PE) -> None:
        """检测比特币钱包地址，这是勒索软件勒索信息中常见的元素"""
        strings = self._extract_strings(pe)

        bitcoin_addresses = []
        for string in strings:
            # 查找可能的比特币地址模式
            btc_matches = re.findall(self.BITCOIN_ADDRESS_PATTERN, string)
            bitcoin_addresses.extend(btc_matches)

        if bitcoin_addresses:
            self.findings.append(
                {
                    "type": "bitcoin_addresses",
                    "severity": "high",
                    "description": "检测到比特币钱包地址",
                    "details": f"发现{len(bitcoin_addresses)}个疑似比特币钱包地址，这是勒索软件用于接收赎金的常见方式",
                    "addresses": bitcoin_addresses,
                }
            )

    def _check_ransom_notes(self, pe: pefile.PE) -> None:
        """检测勒索信息中的关键词"""
        strings = self._extract_strings(pe)

        ransom_note_indicators = []
        for string in strings:
            # 计算一个字符串中包含的勒索相关关键词数量
            keyword_count = sum(
                1 for keyword in self.RANSOM_NOTE_KEYWORDS if keyword.lower() in string.lower()
            )

            # 如果一个字符串包含3个以上的关键词，就可能是勒索信息
            if keyword_count >= 3 and len(string) > 30:
                ransom_note_indicators.append(string)

        if ransom_note_indicators:
            self.findings.append(
                {
                    "type": "ransom_note",
                    "severity": "critical",
                    "description": "检测到可能的勒索信息",
                    "details": "发现包含多个勒索相关关键词的文本，可能是勒索信息内容",
                    "notes": [
                        note[:200] + "..." if len(note) > 200 else note
                        for note in ransom_note_indicators[:3]
                    ],
                }
            )

    def _check_encryption_constants(self, pe: pefile.PE) -> None:
        """检测可能的加密常量"""
        # 这是一个高级功能，需要检查二进制数据中的加密常量
        for section in pe.sections:
            try:
                data = pe.get_data(section.VirtualAddress, section.SizeOfRawData)

                # 将数据转换为十六进制字符串
                hex_data = binascii.hexlify(data).decode()

                # 检查是否包含加密常量
                constant_matches = []
                for constant in self.ENCRYPTION_CONSTANTS:
                    if constant in hex_data:
                        constant_matches.append(constant)

                if len(constant_matches) >= 3:
                    section_name = section.Name.decode().rstrip("\x00")
                    self.findings.append(
                        {
                            "type": "encryption_constants",
                            "severity": "medium",
                            "description": f"在{section_name}节中检测到加密常量",
                            "details": "发现多个可能与AES或RSA加密相关的常量",
                            "constants": constant_matches,
                            "section": section_name,
                        }
                    )

            except Exception:
                continue

    def _check_ransomware_patterns(self, pe: pefile.PE) -> None:
        """检测勒索软件行为模式的综合分析"""
        # 分析已有的发现，进行综合判断

        # 计算各种勒索软件特征的数量
        encryption_api_count = sum(1 for f in self.findings if f["type"] == "encryption_api_usage")
        file_ops_count = sum(
            1
            for f in self.findings
            if f["type"] in ["ransomware_file_operations", "file_operations"]
        )
        ransom_extension_count = sum(
            1 for f in self.findings if f["type"] == "ransomware_extension"
        )
        bitcoin_address_count = sum(1 for f in self.findings if f["type"] == "bitcoin_addresses")
        ransom_note_count = sum(1 for f in self.findings if f["type"] == "ransom_note")

        # 勒索软件特征总分
        ransomware_score = (
            encryption_api_count * 2
            + file_ops_count * 2
            + ransom_extension_count * 3
            + bitcoin_address_count * 2
            + ransom_note_count * 3
        )

        # 如果至少有3点特征，且总分达到5分或以上
        if (
            ransomware_score >= 5
            and (
                encryption_api_count
                + file_ops_count
                + ransom_extension_count
                + bitcoin_address_count
                + ransom_note_count
            )
            >= 3
        ):
            # 尝试识别勒索软件家族
            family = "未知"
            confidence = "中"

            # 检查是否有WannaCry特征
            wannacry_indicators = sum(
                1
                for f in self.findings
                if (
                    f["type"] == "ransomware_extension"
                    and any(ext in [".WNCRY", ".wcry", ".wncry"] for ext in f.get("extensions", []))
                )
                or (
                    f["type"] == "ransom_note"
                    and any("WannaCry" in note for note in f.get("notes", []))
                )
            )

            if wannacry_indicators > 0:
                family = "WannaCry"
                confidence = "高" if wannacry_indicators >= 2 else "中"

            severity = "critical" if ransomware_score >= 8 else "high"

            self.findings.append(
                {
                    "type": "ransomware_behavior",
                    "severity": severity,
                    "description": "检测到勒索软件行为模式",
                    "details": f"程序显示多种勒索软件特征，可能是{family}勒索软件(置信度:{confidence})",
                    "score": ransomware_score,
                    "possible_family": family,
                    "confidence": confidence,
                }
            )

    def _extract_strings(self, pe: pefile.PE) -> List[str]:
        """从PE文件提取字符串"""
        strings = []

        for section in pe.sections:
            try:
                data = pe.get_data(section.VirtualAddress, section.SizeOfRawData)

                # ASCII字符串
                ascii_strings = re.findall(b"[\x20-\x7e]{4,}", data)
                for s in ascii_strings:
                    strings.append(s.decode(errors="ignore"))

                # UNICODE字符串
                unicode_strings = re.findall(b"(?:[\x20-\x7e]\x00){4,}", data)
                for s in unicode_strings:
                    strings.append(s.decode("utf-16le", errors="ignore"))
            except Exception:
                continue

        return strings


# 集成到主分析工具的函数
def enhance_pe_analysis(file_path: str) -> List[Dict[str, Any]]:
    """增强PE文件分析的入口点函数"""
    analyzer = EncryptionBehaviorAnalyzer()
    return analyzer.analyze(file_path)


# 直接从命令行运行时的主函数
if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print("使用方法: python encryption_behavior_analysis.py <PE文件路径>")
        sys.exit(1)

    analyzer = EncryptionBehaviorAnalyzer()
    results = analyzer.analyze(sys.argv[1])

    print(json.dumps(results, ensure_ascii=False, indent=2))
