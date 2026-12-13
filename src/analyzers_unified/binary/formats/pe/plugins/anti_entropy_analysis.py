#!/usr/bin/env python3
"""
熵值分析插件 (anti_entropy_analysis)

用于检测PE文件中的异常熵值，识别可能加壳、加密或混淆的区域。
可作为pecompare_simple.py的插件使用，增强其基础分析能力。
"""

import logging
import math
import re
from typing import Any, Dict, List, Optional, Tuple

import pefile


logger = logging.getLogger("anti_entropy_analysis")


class EntropyAnalyzer:
    """检测PE文件中的异常熵值"""

    # 熵值阈值
    HIGH_ENTROPY_THRESHOLD = 7.0  # 高熵阈值
    VERY_HIGH_ENTROPY_THRESHOLD = 7.8  # 极高熵阈值
    LOW_ENTROPY_THRESHOLD = 1.0  # 低熵阈值

    # 已知的壳类型及其熵值特征
    PACKERS = {
        "UPX": {"entropy_range": (6.8, 7.2), "signature": b"UPX"},
        "MPRESS": {"entropy_range": (7.0, 7.4), "signature": b"MPRESS"},
        "ASPack": {"entropy_range": (6.5, 7.0), "signature": b"ASPack"},
        "Themida": {"entropy_range": (7.5, 7.9), "signature": b"Themida"},
        "VMProtect": {"entropy_range": (7.7, 7.95), "signature": b"VMProtect"},
        "Enigma": {"entropy_range": (7.2, 7.6), "signature": b"Enigma"},
        "PECompact": {"entropy_range": (6.7, 7.1), "signature": b"PEC2"},
        "WinRAR SFX": {"entropy_range": (6.5, 7.0), "signature": b"WinRAR SFX"},
    }

    # 常见的加密算法特征
    ENCRYPTION_SIGNATURES = [
        "AES",
        "DES",
        "3DES",
        "RC4",
        "RC5",
        "RC6",
        "Blowfish",
        "CAST",
        "IDEA",
        "TEA",
        "RSA",
        "DSA",
        "DH",
        "ECC",
        "ECDSA",
        "ChaCha",
        "Salsa20",
        "Serpent",
        "Twofish",
        "Camellia",
        "CryptoAPI",
        "Crypto",
        "加密",
        "encrypt",
    ]

    def __init__(self) -> None:
        self.findings = []

    def analyze(self, pe_file: str) -> List[Dict[str, Any]]:
        """分析PE文件中的熵值异常"""
        try:
            pe = pefile.PE(pe_file)

            # 清空之前的发现
            self.findings = []

            # 执行各类检测
            self._check_section_entropy(pe)
            self._check_resource_entropy(pe)
            self._check_malware_entropy_pattern(pe)
            self._check_packer_signatures(pe)
            self._check_encryption_strings(pe)
            self._check_entropy_variation(pe)

            return self.findings

        except Exception as e:
            logger.error(f"分析错误: {e!s}")
            return [
                {
                    "type": "error",
                    "severity": "info",
                    "description": f"熵值分析时发生错误: {e!s}",
                }
            ]

    def _check_section_entropy(self, pe: pefile.PE) -> None:
        """检测节的熵值"""
        for section in pe.sections:
            section_name = section.Name.decode().rstrip("\x00")
            entropy = section.get_entropy()

            # 检查高熵值节
            if entropy > self.VERY_HIGH_ENTROPY_THRESHOLD:
                self.findings.append(
                    {
                        "type": "extreme_high_entropy",
                        "severity": "high",
                        "description": f"发现极高熵值节: {section_name}",
                        "details": f"节 {section_name} 熵值为 {entropy:.2f}，远高于正常值，强烈暗示存在加密或混淆代码",
                        "entropy": entropy,
                        "location": section_name,
                    }
                )
            elif entropy > self.HIGH_ENTROPY_THRESHOLD:
                self.findings.append(
                    {
                        "type": "high_entropy",
                        "severity": "medium",
                        "description": f"发现高熵值节: {section_name}",
                        "details": f"节 {section_name} 熵值为 {entropy:.2f}，高于正常值，可能表明存在压缩、加密或混淆",
                        "entropy": entropy,
                        "location": section_name,
                    }
                )

            # 检查异常低熵值节(可能是用0填充或未初始化的数据)
            if entropy < self.LOW_ENTROPY_THRESHOLD and section.SizeOfRawData > 1024:
                self.findings.append(
                    {
                        "type": "suspicious_low_entropy",
                        "severity": "low",
                        "description": f"发现异常低熵值节: {section_name}",
                        "details": f"节 {section_name} 熵值为 {entropy:.2f}，异常低，可能包含大量零填充或未初始化数据，某些恶意软件会使用这种技术隐藏代码",
                        "entropy": entropy,
                        "location": section_name,
                    }
                )

    def _check_resource_entropy(self, pe: pefile.PE) -> None:
        """检查资源区域的熵值"""
        if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            return

        for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            for resource_id in resource_type.directory.entries:
                for resource_lang in resource_id.directory.entries:
                    try:
                        # 获取资源数据
                        offset = resource_lang.data.struct.OffsetToData
                        size = resource_lang.data.struct.Size
                        data = pe.get_data(offset, size)

                        # 计算熵值
                        entropy = self._calculate_entropy(data)

                        # 检查高熵值资源
                        if entropy > self.HIGH_ENTROPY_THRESHOLD and size > 1024:
                            try:
                                res_type = pefile.RESOURCE_TYPE.get(
                                    resource_type.id, resource_type.id
                                )
                            except Exception:
                                res_type = f"未知类型({resource_type.id})"

                            self.findings.append(
                                {
                                    "type": "high_entropy_resource",
                                    "severity": "medium",
                                    "description": f"发现高熵值资源: {res_type}",
                                    "details": f"资源类型 {res_type} ID {resource_id.id} 熵值为 {entropy:.2f}，高于正常值，可能包含加密数据或隐藏代码",
                                    "entropy": entropy,
                                    "location": f"资源区域 - 类型 {res_type}",
                                }
                            )
                    except Exception:
                        continue

    def _check_malware_entropy_pattern(self, pe: pefile.PE) -> None:
        """检测恶意软件常见的熵值模式"""
        # 计算所有节的平均熵值
        total_entropy = 0
        section_count = len(pe.sections)

        if section_count == 0:
            return

        high_entropy_count = 0
        code_section_with_high_entropy = False

        for section in pe.sections:
            entropy = section.get_entropy()
            total_entropy += entropy

            # 计算高熵值节的数量
            if entropy > self.HIGH_ENTROPY_THRESHOLD:
                high_entropy_count += 1

                # 检测代码节是否具有高熵值
                section_name = section.Name.decode().rstrip("\x00").lower()
                if section_name in [".text", ".code", "code", "text"]:
                    code_section_with_high_entropy = True

        # 平均熵值
        avg_entropy = total_entropy / section_count

        # 高熵值节比例
        high_entropy_ratio = high_entropy_count / section_count

        # 检查恶意软件常见的熵值模式

        # 模式1: 多个高熵值节(超过50%)
        if high_entropy_ratio > 0.5 and section_count > 2:
            self.findings.append(
                {
                    "type": "malware_entropy_pattern",
                    "severity": "high",
                    "description": "发现恶意软件熵值模式: 多个高熵值节",
                    "details": f"文件中{high_entropy_count}/{section_count}个节具有高熵值，这是打包恶意软件的常见特征",
                    "entropy_ratio": high_entropy_ratio,
                }
            )

        # 模式2: 代码节具有异常高熵值
        if code_section_with_high_entropy:
            self.findings.append(
                {
                    "type": "malware_entropy_pattern",
                    "severity": "high",
                    "description": "发现恶意软件熵值模式: 代码节异常",
                    "details": "代码节具有异常高熵值，这表明代码被加密或混淆，是恶意软件常见特征",
                    "avg_entropy": avg_entropy,
                }
            )

        # 模式3: 整体高熵值
        if avg_entropy > 6.5:
            self.findings.append(
                {
                    "type": "malware_entropy_pattern",
                    "severity": "medium",
                    "description": "发现恶意软件熵值模式: 整体高熵值",
                    "details": f"文件整体熵值较高({avg_entropy:.2f})，可能被加壳或加密",
                    "avg_entropy": avg_entropy,
                }
            )

    def _check_packer_signatures(self, pe: pefile.PE) -> None:
        """检测壳的签名"""
        # 获取所有节的数据
        for section in pe.sections:
            section_name = section.Name.decode().rstrip("\x00")
            entropy = section.get_entropy()
            data = pe.get_data(section.VirtualAddress, section.SizeOfRawData)

            # 检查已知的壳签名
            for packer_name, packer_info in self.PACKERS.items():
                # 检查熵值范围
                min_entropy, max_entropy = packer_info["entropy_range"]
                if min_entropy <= entropy <= max_entropy:
                    # 检查签名
                    signature = packer_info["signature"]
                    if signature in data:
                        self.findings.append(
                            {
                                "type": "packer_detected",
                                "severity": "medium",
                                "description": f"检测到可能的壳: {packer_name}",
                                "details": f"节 {section_name} 具有{packer_name}壳的特征(熵值:{entropy:.2f}，包含特征签名)",
                                "packer": packer_name,
                                "location": section_name,
                            }
                        )

    def _check_encryption_strings(self, pe: pefile.PE) -> None:
        """检测加密相关字符串"""
        strings = self._extract_strings(pe)

        for enc_sig in self.ENCRYPTION_SIGNATURES:
            for string in strings:
                if enc_sig.lower() in string.lower():
                    # 寻找附近节
                    section_name = self._find_section_for_string(pe, string)

                    self.findings.append(
                        {
                            "type": "encryption_reference",
                            "severity": "medium",
                            "description": f"发现加密算法引用: {enc_sig}",
                            "details": f"文件中包含对加密算法'{enc_sig}'的引用，结合高熵值可能表明存在加密行为",
                            "algorithm": enc_sig,
                            "location": f"字符串: {string[:50]}..." if len(string) > 50 else string,
                            "section": section_name,
                        }
                    )
                    break

    def _check_entropy_variation(self, pe: pefile.PE) -> None:
        """检测节内熵值变化"""
        for section in pe.sections:
            section_name = section.Name.decode().rstrip("\x00")
            data = pe.get_data(section.VirtualAddress, section.SizeOfRawData)

            # 节太小不做分析
            if len(data) < 4096:
                continue

            # 将节分成几个块
            block_size = 1024  # 1KB块
            blocks = [data[i : i + block_size] for i in range(0, len(data), block_size)]

            # 计算每个块的熵值
            block_entropies = [self._calculate_entropy(block) for block in blocks]

            # 计算熵值变化
            entropy_changes = []
            for i in range(1, len(block_entropies)):
                entropy_changes.append(abs(block_entropies[i] - block_entropies[i - 1]))

            # 检测大的熵值变化
            if entropy_changes and max(entropy_changes) > 3.0:
                self.findings.append(
                    {
                        "type": "entropy_variation",
                        "severity": "medium",
                        "description": f"发现节内熵值剧烈变化: {section_name}",
                        "details": f"节 {section_name} 内部熵值存在剧烈变化(最大变化:{max(entropy_changes):.2f})，这可能表明存在加密代码和明文代码混合或隐藏数据",
                        "max_variation": max(entropy_changes),
                        "location": section_name,
                    }
                )

    def _calculate_entropy(self, data: bytes) -> float:
        """计算数据的熵值"""
        if not data:
            return 0.0

        byte_count = len(data)
        frequency = {}

        # 计算每个字节的频率
        for byte in data:
            if byte in frequency:
                frequency[byte] += 1
            else:
                frequency[byte] = 1

        # 计算熵值
        entropy = 0.0
        for count in frequency.values():
            probability = count / byte_count
            entropy -= probability * math.log2(probability)

        return entropy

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

    def _find_section_for_string(self, pe: pefile.PE, target_string: str) -> str:
        """找到包含目标字符串的节"""
        target_bytes = target_string.encode(errors="ignore")

        for section in pe.sections:
            try:
                data = pe.get_data(section.VirtualAddress, section.SizeOfRawData)
                if target_bytes in data:
                    return section.Name.decode().rstrip("\x00")
            except Exception:
                continue

        return "未知节"


# 集成到主分析工具的函数
def enhance_pe_analysis(file_path: str) -> List[Dict[str, Any]]:
    """增强PE文件分析的入口点函数"""
    analyzer = EntropyAnalyzer()
    return analyzer.analyze(file_path)


# 直接从命令行运行时的主函数
if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print("使用方法: python anti_entropy_analysis.py <PE文件路径>")
        sys.exit(1)

    analyzer = EntropyAnalyzer()
    results = analyzer.analyze(sys.argv[1])

    print(json.dumps(results, ensure_ascii=False, indent=2))
