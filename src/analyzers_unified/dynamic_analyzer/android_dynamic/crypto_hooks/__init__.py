#!/usr/bin/env python3

"""
加密Hook模块
============

提供针对各种加密操作的Frida Hook管理器。

子模块：
- crypto_hook_manager: 通用加密API监控
- sqlcipher_hooks: SQLCipher专用密钥和参数捕获
"""

from .crypto_hook_manager import (
    CryptoHookManager,
    CryptoKeyInfo,
    CryptoOperation,
    CryptoStrength,
    CryptoVulnerability,
)


__all__ = [
    "CryptoHookManager",
    "CryptoOperation",
    "CryptoKeyInfo",
    "CryptoStrength",
    "CryptoVulnerability",
]
