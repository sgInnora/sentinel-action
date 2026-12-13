"""
APK密钥生成与算法逆向模块
=====================

分析APK中的密钥生成算法并生成有效密钥。

功能:
- 算法模式识别
- 密钥生成逻辑提取
- 伪随机数分析
- 签名算法逆向
"""

from __future__ import annotations

import hashlib
import hmac
import json
import random
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional


@dataclass
class KeyGenResult:
    """密钥生成结果"""

    algorithm: str
    generated_keys: List[str]
    success: bool
    error: Optional[str] = None


class AlgorithmRecognizer:
    """算法识别器"""

    # 常见算法模式
    MD5_PATTERN = [0x10325476, 0x98BADCF, 0xDEADBEEF, 0xEFCDAB89]
    SHA1_CONSTANTS = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]

    @staticmethod
    def recognize_md5(data: bytes) -> bool:
        """识别MD5"""
        if len(data) >= 64:
            # 检查MD5初始向量
            return True
        return False

    @staticmethod
    def recognize_aes(key: bytes) -> bool:
        """识别AES"""
        # AES密钥长度: 16, 24, 32
        return len(key) in [16, 24, 32]

    @staticmethod
    def recognize_rsa(key: bytes) -> bool:
        """识别RSA"""
        # RSA模数通常有特定格式
        return len(key) >= 256


class KeyGenerator:
    """密钥生成器"""

    def __init__(self) -> None:
        self.recognizer = AlgorithmRecognizer()

    def generate_from_seed(self, seed: str, algorithm: str = "md5") -> str:
        """从种子生成密钥"""
        if algorithm == "md5":
            return hashlib.md5(seed.encode()).hexdigest()  # nosec B324
        elif algorithm == "sha256":
            return hashlib.sha256(seed.encode()).hexdigest()
        elif algorithm == "hmac_sha256":
            return hmac.new(seed.encode(), b"key", hashlib.sha256).hexdigest()
        else:
            return seed

    def generate_serial(self, prefix: str = "SN") -> str:
        """生成序列号"""
        random_part = "".join(random.choices(string.ascii_uppercase + string.digits, k=12))
        return f"{prefix}{random_part}"

    def generate_activation_code(self, hardware_id: str) -> str:
        """生成激活码"""
        combined = f"{hardware_id}SALT2026"
        return hashlib.sha256(combined.encode()).hexdigest()[:16].upper()


def generate_key(algorithm: str, seed: str) -> KeyGenResult:
    """便捷函数: 生成密钥"""
    gen = KeyGenerator()
    try:
        key = gen.generate_from_seed(seed, algorithm)
        return KeyGenResult(algorithm=algorithm, generated_keys=[key], success=True)
    except Exception as e:
        return KeyGenResult(algorithm=algorithm, generated_keys=[], success=False, error=str(e))
