#!/usr/bin/env python3

"""
存储加密模块 v0.3.8

使用AES-256进行服务端静态加密存储。

作者: Claude
日期: 2026-02-16
版本: 0.3.8-beta
"""

import hashlib
import logging
import os
import secrets
from base64 import b64decode, b64encode
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple


try:
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

logger = logging.getLogger("binary_analysis.storage_encryption")


@dataclass
class EncryptionResult:
    """加密结果"""

    ciphertext: bytes
    nonce: bytes
    salt: bytes
    key_id: str


class StorageEncryption:
    """
    存储加密器

    支持:
    - AES-256-GCM加密
    - PBKDF2密钥派生
    - 多密钥管理
    - 文件加密存储
    """

    DEFAULT_KEY_SIZE = 32  # 256 bits
    DEFAULT_NONCE_SIZE = 12  # 96 bits for GCM
    DEFAULT_SALT_SIZE = 32
    DEFAULT_ITERATIONS = 100000

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化加密器

        Args:
            config: 配置字典
                - master_key: 主密钥 (base64编码)
                - key_size: 密钥大小 (默认32字节)
                - iterations: PBKDF2迭代次数
        """
        if not CRYPTO_AVAILABLE:
            raise ImportError("cryptography library required: pip install cryptography")

        self.config = config or {}
        self._key_size = self.config.get("key_size", self.DEFAULT_KEY_SIZE)
        self._iterations = self.config.get("iterations", self.DEFAULT_ITERATIONS)

        # 密钥存储
        self._keys: Dict[str, bytes] = {}
        self._current_key_id = "default"

        # 初始化默认密钥
        self._init_default_key()

    def _init_default_key(self) -> None:
        """初始化默认密钥"""
        master_key = self.config.get("master_key")
        if master_key:
            # 使用提供的密钥
            key = b64decode(master_key)
        else:
            # 生成随机密钥
            key = secrets.token_bytes(self._key_size)
            logger.warning("No master key provided, using random key (won't persist)")

        key_id = hashlib.sha256(key[:16]).hexdigest()[:16]
        self._keys[key_id] = key
        self._current_key_id = key_id

    def _derive_key(self, password: str, salt: bytes) -> bytes:
        """派生密钥"""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=self._key_size,
            salt=salt,
            iterations=self._iterations,
            backend=default_backend(),
        )
        return kdf.derive(password.encode())

    def encrypt(self, plaintext: bytes, key_id: Optional[str] = None) -> EncryptionResult:
        """
        加密数据

        Args:
            plaintext: 明文数据
            key_id: 密钥ID (默认使用当前密钥)

        Returns:
            EncryptionResult: 加密结果
        """
        key_id = key_id or self._current_key_id
        key = self._keys.get(key_id)
        if not key:
            raise ValueError(f"Unknown key_id: {key_id}")

        # 生成随机nonce
        nonce = secrets.token_bytes(self.DEFAULT_NONCE_SIZE)

        # 生成随机salt
        salt = secrets.token_bytes(self.DEFAULT_SALT_SIZE)

        # 加密
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(nonce, plaintext, salt)

        return EncryptionResult(
            ciphertext=ciphertext,
            nonce=nonce,
            salt=salt,
            key_id=key_id,
        )

    def decrypt(self, result: EncryptionResult) -> bytes:
        """
        解密数据

        Args:
            result: 加密结果

        Returns:
            bytes: 明文数据
        """
        key = self._keys.get(result.key_id)
        if not key:
            raise ValueError(f"Unknown key_id: {result.key_id}")

        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(result.nonce, result.ciphertext, result.salt)

        return plaintext

    def encrypt_file(self, input_path: str, output_path: Optional[str] = None) -> str:
        """
        加密文件

        Args:
            input_path: 输入文件路径
            output_path: 输出文件路径 (默认添加.enc后缀)

        Returns:
            str: 输出文件路径
        """
        if output_path is None:
            output_path = input_path + ".enc"

        with open(input_path, "rb") as f:
            plaintext = f.read()

        result = self.encrypt(plaintext)

        # 写入加密文件: salt + nonce + ciphertext
        with open(output_path, "wb") as f:
            f.write(result.salt)
            f.write(result.nonce)
            f.write(result.ciphertext)

        logger.info(f"Encrypted file: {input_path} -> {output_path}")

        return output_path

    def decrypt_file(self, input_path: str, output_path: Optional[str] = None) -> str:
        """
        解密文件

        Args:
            input_path: 输入加密文件路径
            output_path: 输出文件路径 (默认移除.enc后缀)

        Returns:
            str: 输出文件路径
        """
        if output_path is None:
            if input_path.endswith(".enc"):
                output_path = input_path[:-4]
            else:
                output_path = input_path + ".dec"

        with open(input_path, "rb") as f:
            data = f.read()

        # 解析: salt + nonce + ciphertext
        salt = data[: self.DEFAULT_SALT_SIZE]
        nonce = data[self.DEFAULT_SALT_SIZE : self.DEFAULT_SALT_SIZE + self.DEFAULT_NONCE_SIZE]
        ciphertext = data[self.DEFAULT_SALT_SIZE + self.DEFAULT_NONCE_SIZE :]

        # 尝试用当前密钥解密
        result = EncryptionResult(
            ciphertext=ciphertext,
            nonce=nonce,
            salt=salt,
            key_id=self._current_key_id,
        )

        try:
            plaintext = self.decrypt(result)
        except Exception as e:
            logger.error(f"Decryption failed: {e}")
            raise

        with open(output_path, "wb") as f:
            f.write(plaintext)

        logger.info(f"Decrypted file: {input_path} -> {output_path}")

        return output_path

    def add_key(self, key_id: str, key: bytes) -> None:
        """添加密钥"""
        if len(key) != self._key_size:
            raise ValueError(f"Key must be {self._key_size} bytes")
        self._keys[key_id] = key

    def rotate_key(self, new_key_id: Optional[str] = None) -> str:
        """
        轮换密钥

        Args:
            new_key_id: 新密钥ID

        Returns:
            str: 新密钥ID
        """
        new_key = secrets.token_bytes(self._key_size)
        if new_key_id is None:
            new_key_id = hashlib.sha256(new_key[:16]).hexdigest()[:16]

        self.add_key(new_key_id, new_key)
        self._current_key_id = new_key_id

        logger.info(f"Rotated to new key: {new_key_id}")

        return new_key_id

    def get_key_id(self) -> str:
        """获取当前密钥ID"""
        return self._current_key_id


def encrypt_data(
    data: bytes, config: Optional[Dict[str, Any]] = None
) -> Tuple[bytes, bytes, bytes, str, str]:
    """
    便捷加密函数

    Returns:
        Tuple[ciphertext, nonce, salt, key_id, key_base64]
    """
    enc = StorageEncryption(config)
    key = enc._keys[enc._current_key_id]
    result = enc.encrypt(data)
    return result.ciphertext, result.nonce, result.salt, result.key_id, b64encode(key).decode()


def decrypt_data(
    ciphertext: bytes,
    nonce: bytes,
    salt: bytes,
    key_id: str,
    key_base64: str,
    config: Optional[Dict[str, Any]] = None,
) -> bytes:
    """
    便捷解密函数

    Args:
        key_base64: 加密时返回的密钥(base64编码)

    Returns:
        bytes: 明文
    """
    # 使用加密时的密钥创建加密器
    enc_config = dict(config or {})
    enc_config["master_key"] = key_base64
    enc = StorageEncryption(enc_config)
    result = EncryptionResult(ciphertext=ciphertext, nonce=nonce, salt=salt, key_id=key_id)
    return enc.decrypt(result)
