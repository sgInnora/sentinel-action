"""
数据库数据加密模块
Created: 2025-06-06 20:42:05 +08

提供数据库敏感数据加密功能，包括：
- 字段级数据加密
- 密钥管理
- 加密验证
- 批量加密/解密
"""

import base64
import hashlib
import json
import logging
import os
from typing import Any, Dict, List, Optional

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


# 配置日志
logger = logging.getLogger(__name__)


class DatabaseEncryption:
    """数据库字段加密类"""

    def __init__(self, encryption_key: Optional[str] = None) -> None:
        """
        初始化加密器

        Args:
            encryption_key: 32位加密密钥，如果为空则从环境变量获取
        """
        self.encryption_key = encryption_key or os.getenv("DB_ENCRYPTION_KEY")

        if not self.encryption_key:
            # 如果没有提供密钥，生成一个新的
            self.encryption_key = self.generate_key()
            logger.warning("未找到DB_ENCRYPTION_KEY，已生成新密钥，请保存到环境变量中")

        # 验证密钥长度
        if len(self.encryption_key) < 32:
            raise ValueError("加密密钥长度必须至少32个字符")

        # 创建Fernet加密器
        self.fernet = self._create_fernet_key(self.encryption_key)

    def _create_fernet_key(self, password: str) -> Fernet:
        """基于密码创建Fernet密钥"""
        # 使用密码的前16字节作为盐
        salt = password[:16].encode()

        # 生成密钥
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
        return Fernet(key)

    @staticmethod
    def generate_key() -> str:
        """生成新的32位加密密钥"""
        return base64.urlsafe_b64encode(os.urandom(32)).decode()[:32]

    def encrypt_field(self, data: str) -> str:
        """
        加密单个字段

        Args:
            data: 要加密的数据

        Returns:
            Base64编码的加密数据
        """
        if not data:
            return data

        try:
            encrypted_data = self.fernet.encrypt(data.encode())
            return base64.urlsafe_b64encode(encrypted_data).decode()
        except Exception as e:
            logger.error(f"字段加密失败: {e}")
            raise

    def decrypt_field(self, encrypted_data: str) -> str:
        """
        解密单个字段

        Args:
            encrypted_data: Base64编码的加密数据

        Returns:
            解密后的原始数据
        """
        if not encrypted_data:
            return encrypted_data

        try:
            decoded_data = base64.urlsafe_b64decode(encrypted_data.encode())
            decrypted_data = self.fernet.decrypt(decoded_data)
            return decrypted_data.decode()
        except Exception as e:
            logger.error(f"字段解密失败: {e}")
            raise

    def encrypt_dict(self, data: Dict[str, Any], fields_to_encrypt: List[str]) -> Dict[str, Any]:
        """
        加密字典中的指定字段

        Args:
            data: 原始数据字典
            fields_to_encrypt: 需要加密的字段列表

        Returns:
            加密后的数据字典
        """
        encrypted_data = data.copy()

        for field in fields_to_encrypt:
            if field in encrypted_data and encrypted_data[field]:
                encrypted_data[field] = self.encrypt_field(str(encrypted_data[field]))

        return encrypted_data

    def decrypt_dict(
        self, encrypted_data: Dict[str, Any], fields_to_decrypt: List[str]
    ) -> Dict[str, Any]:
        """
        解密字典中的指定字段

        Args:
            encrypted_data: 加密的数据字典
            fields_to_decrypt: 需要解密的字段列表

        Returns:
            解密后的数据字典
        """
        decrypted_data = encrypted_data.copy()

        for field in fields_to_decrypt:
            if field in decrypted_data and decrypted_data[field]:
                decrypted_data[field] = self.decrypt_field(decrypted_data[field])

        return decrypted_data

    def hash_sensitive_data(self, data: str) -> str:
        """
        对敏感数据进行哈希处理（用于查询）

        Args:
            data: 要哈希的数据

        Returns:
            SHA256哈希值
        """
        if not data:
            return data

        return hashlib.sha256(data.encode()).hexdigest()

    def verify_encrypted_data(self, original: str, encrypted: str) -> bool:
        """
        验证加密数据的完整性

        Args:
            original: 原始数据
            encrypted: 加密后的数据

        Returns:
            验证结果
        """
        try:
            decrypted = self.decrypt_field(encrypted)
            return original == decrypted
        except Exception:
            return False


class EncryptedField:
    """加密字段装饰器类"""

    def __init__(self, encryptor: DatabaseEncryption) -> None:
        self.encryptor = encryptor

    def __get__(self, obj: Any, objtype: Optional[Any] = None) -> None:
        if obj is None:
            return self

        encrypted_value = getattr(obj, f"_{self.name}", None)
        if encrypted_value:
            return self.encryptor.decrypt_field(encrypted_value)
        return None

    def __set__(self, obj: Any, value: Any) -> None:
        if value:
            encrypted_value = self.encryptor.encrypt_field(str(value))
            setattr(obj, f"_{self.name}", encrypted_value)
        else:
            setattr(obj, f"_{self.name}", None)

    def __set_name__(self, owner: Any, name: Any) -> None:
        self.name = name


class SensitiveDataManager:
    """敏感数据管理器"""

    # 定义需要加密的字段类型
    SENSITIVE_FIELDS = {
        "api_keys": ["openai_key", "anthropic_key", "custom_api_key"],
        "credentials": ["password", "token", "secret", "private_key"],
        "personal_info": ["email", "phone", "address", "id_number"],
        "business_data": ["license_key", "customer_data", "financial_data"],
    }

    def __init__(self, encryptor: DatabaseEncryption) -> None:
        self.encryptor = encryptor

    def encrypt_user_data(self, user_data: Dict[str, Any]) -> Dict[str, Any]:
        """加密用户数据"""
        fields_to_encrypt = ["email", "phone", "api_key", "password_hash"]
        return self.encryptor.encrypt_dict(user_data, fields_to_encrypt)

    def decrypt_user_data(self, encrypted_data: Dict[str, Any]) -> Dict[str, Any]:
        """解密用户数据"""
        fields_to_decrypt = ["email", "phone", "api_key"]
        return self.encryptor.decrypt_dict(encrypted_data, fields_to_decrypt)

    def encrypt_analysis_result(self, result_data: Dict[str, Any]) -> Dict[str, Any]:
        """加密分析结果中的敏感信息"""
        fields_to_encrypt = ["source_info", "private_data", "credentials"]
        return self.encryptor.encrypt_dict(result_data, fields_to_encrypt)

    def decrypt_analysis_result(self, encrypted_data: Dict[str, Any]) -> Dict[str, Any]:
        """解密分析结果"""
        fields_to_decrypt = ["source_info", "private_data", "credentials"]
        return self.encryptor.decrypt_dict(encrypted_data, fields_to_decrypt)

    def encrypt_config_data(self, config_data: Dict[str, Any]) -> Dict[str, Any]:
        """加密配置数据"""
        fields_to_encrypt = ["database_url", "redis_password", "secret_keys"]
        return self.encryptor.encrypt_dict(config_data, fields_to_encrypt)

    def is_field_sensitive(self, field_name: str) -> bool:
        """检查字段是否为敏感字段"""
        field_lower = field_name.lower()
        for category, fields in self.SENSITIVE_FIELDS.items():
            if any(sensitive in field_lower for sensitive in fields):
                return True
        return False


# 全局加密器实例
_global_encryptor = None


def get_database_encryptor() -> DatabaseEncryption:
    """获取全局数据库加密器实例"""
    global _global_encryptor
    if _global_encryptor is None:
        _global_encryptor = DatabaseEncryption()
    return _global_encryptor


def initialize_encryption() -> Dict[str, Any]:
    """初始化加密系统"""
    try:
        encryptor = get_database_encryptor()

        # 测试加密功能
        test_data = "test_encryption_data"
        encrypted = encryptor.encrypt_field(test_data)
        decrypted = encryptor.decrypt_field(encrypted)

        if test_data != decrypted:
            raise ValueError("加密系统自检失败")

        return {
            "status": "success",
            "encryption_enabled": True,
            "test_passed": True,
            "key_length": len(encryptor.encryption_key),
            "timestamp": "2025-06-06 20:42:05 +08",
        }

    except Exception as e:
        logger.error(f"加密系统初始化失败: {e}")
        return {
            "status": "failed",
            "error": str(e),
            "encryption_enabled": False,
            "timestamp": "2025-06-06 20:42:05 +08",
        }


# 导出主要类和函数
__all__ = [
    "DatabaseEncryption",
    "EncryptedField",
    "SensitiveDataManager",
    "get_database_encryptor",
    "initialize_encryption",
]
