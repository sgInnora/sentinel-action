"""absorption #15: Arxan PE 保护识别模式吸收 (B 口径)

Arxan (商业 PE 保护器) — 保护识别+解密+VM 模拟
模式吸收: 保护签名识别 + TEA 解密 + 虚拟化检测
消费方: identify_protection() 供二进制保护分析管线消费
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class ProtectionSignature:
    """保护签名"""

    protector: str  # 保护器名称 (Arxan/VMProtect/Themida/Denuvo)
    signature: bytes  # 字节签名
    section_name: str  # 所在 PE 节名
    description: str
    confidence_boost: float = 0.0  # 额外置信度


@dataclass
class TEAKey:
    """TEA/XTEA 密钥 (128-bit)"""

    key_bytes: bytes  # 16 bytes

    def __post_init__(self) -> None:
        if len(self.key_bytes) != 16:
            raise ValueError(f"TEA key must be 16 bytes, got {len(self.key_bytes)}")


# 内置保护签名库 (常见商业保护器)
BUILTIN_SIGNATURES: List[ProtectionSignature] = [
    ProtectionSignature(
        protector="Arxan",
        signature=b"Arxan",
        section_name=".text",
        description="Arxan GUARD-IT (string marker)",
        confidence_boost=0.3,
    ),
    ProtectionSignature(
        protector="Arxan",
        signature=b"\xeb\x02\xeb\x05\xe8\xf9\xff\xff\xff",  # 跳转链模式
        section_name=".text",
        description="Arxan obfuscation jump chain",
        confidence_boost=0.2,
    ),
    ProtectionSignature(
        protector="VMProtect",
        signature=b".vmp0",
        section_name=".vmp0",
        description="VMProtect section marker",
        confidence_boost=0.4,
    ),
    ProtectionSignature(
        protector="VMProtect",
        signature=b".vmp1",
        section_name=".vmp1",
        description="VMProtect VM section",
        confidence_boost=0.4,
    ),
    ProtectionSignature(
        protector="Themida",
        signature=b".themida",
        section_name=".themida",
        description="Themida/WinLicense section",
        confidence_boost=0.4,
    ),
    ProtectionSignature(
        protector="Themida",
        signature=b"WinLicense",
        section_name=".text",
        description="WinLicense string marker",
        confidence_boost=0.3,
    ),
    ProtectionSignature(
        protector="Denuvo",
        signature=b".denuvo",
        section_name=".denuvo",
        description="Denuvo anti-tamper section",
        confidence_boost=0.4,
    ),
    ProtectionSignature(
        protector="Enigma",
        signature=b".enigma1",
        section_name=".enigma1",
        description="Enigma Protector section",
        confidence_boost=0.4,
    ),
]


class TEADecryptor:
    """TEA (Tiny Encryption Algorithm) 解密器 — clean-room 实现。

    TEA: 64-bit block, 128-bit key, 32/64 rounds
    """

    DELTA = 0x9E3779B9
    ROUNDS = 32

    @staticmethod
    def decrypt_block(ciphertext: int, key: TEAKey) -> int:
        """解密单个 64-bit 块。"""
        # 拆分为两个 32-bit 半块
        v0 = (ciphertext >> 32) & 0xFFFFFFFF
        v1 = ciphertext & 0xFFFFFFFF

        # 拆分密钥为 4 个 32-bit
        k = struct.unpack(">4I", key.key_bytes)

        # 解密 (TEA 逆运算)
        delta = TEADecryptor.DELTA
        s = (delta * TEADecryptor.ROUNDS) & 0xFFFFFFFF

        for _ in range(TEADecryptor.ROUNDS):
            v1 = (v1 - (((v0 << 4) + k[2]) ^ (v0 + s) ^ ((v0 >> 5) + k[3]))) & 0xFFFFFFFF
            v0 = (v0 - (((v1 << 4) + k[0]) ^ (v1 + s) ^ ((v1 >> 5) + k[1]))) & 0xFFFFFFFF
            s = (s - delta) & 0xFFFFFFFF

        return (v0 << 32) | v1

    @staticmethod
    def decrypt(data: bytes, key: TEAKey) -> bytes:
        """解密字节数据 (ECB 模式, 8-byte 块)。"""
        result = b""
        for i in range(0, len(data) - 7, 8):
            block = struct.unpack(">Q", data[i : i + 8])[0]
            decrypted = TEADecryptor.decrypt_block(block, key)
            result += struct.pack(">Q", decrypted)
        return result

    @staticmethod
    def encrypt_block(plaintext: int, key: TEAKey) -> int:
        """加密单个 64-bit 块 (用于测试往返验证)。"""
        v0 = (plaintext >> 32) & 0xFFFFFFFF
        v1 = plaintext & 0xFFFFFFFF
        k = struct.unpack(">4I", key.key_bytes)

        delta = TEADecryptor.DELTA
        s = 0

        for _ in range(TEADecryptor.ROUNDS):
            s = (s + delta) & 0xFFFFFFFF
            v0 = (v0 + (((v1 << 4) + k[0]) ^ (v1 + s) ^ ((v1 >> 5) + k[1]))) & 0xFFFFFFFF
            v1 = (v1 + (((v0 << 4) + k[2]) ^ (v0 + s) ^ ((v0 >> 5) + k[3]))) & 0xFFFFFFFF

        return (v0 << 32) | v1


class ProtectionIdentifier:
    """PE 保护识别器 (Arxan 模式 — clean-room 实现)。

    模式吸收要点:
    1. 签名识别: 字节签名 + 节名匹配
    2. 置信度评分: 多签名累积
    3. TEA 解密: 保护器常用加密算法
    4. 虚拟化检测: 异常节+高熵
    """

    def __init__(self, signatures: Optional[List[ProtectionSignature]] = None) -> None:
        self.signatures = signatures or BUILTIN_SIGNATURES

    def identify_protection(self, binary_data: bytes) -> Dict[str, any]:
        """识别二进制中的保护器。

        Args:
            binary_data: PE 二进制数据

        Returns:
            {"protectors": [...], "confidence": ..., "sections": [...]}
        """
        found: Dict[str, float] = {}
        matched_signatures = []

        for sig in self.signatures:
            if sig.signature in binary_data:
                found[sig.protector] = found.get(sig.protector, 0.0) + sig.confidence_boost
                matched_signatures.append(
                    {
                        "protector": sig.protector,
                        "description": sig.description,
                        "section": sig.section_name,
                    }
                )

        # 熵分析 (高熵 = 可能加壳/加密)
        entropy = self._calculate_entropy(binary_data[:65536])  # 前 64KB
        if entropy > 7.0:
            matched_signatures.append(
                {
                    "protector": "unknown",
                    "description": f"High entropy ({entropy:.2f}) — possible packing",
                    "section": "",
                }
            )

        # 置信度归一化
        max_confidence = max(found.values()) if found else 0.0
        confidence = min(1.0, max_confidence)

        return {
            "protectors": list(found.keys()) if found else [],
            "confidence": round(confidence, 2),
            "signatures_matched": matched_signatures,
            "entropy": round(entropy, 2),
        }

    @staticmethod
    def _calculate_entropy(data: bytes) -> float:
        """Shannon 熵计算。"""
        if not data:
            return 0.0

        freq: Dict[int, int] = {}
        for byte in data:
            freq[byte] = freq.get(byte, 0) + 1

        import math

        entropy = 0.0
        for count in freq.values():
            p = count / len(data)
            entropy -= p * math.log2(p)

        return entropy


__all__ = [
    "ProtectionSignature",
    "TEAKey",
    "TEADecryptor",
    "ProtectionIdentifier",
    "BUILTIN_SIGNATURES",
]
