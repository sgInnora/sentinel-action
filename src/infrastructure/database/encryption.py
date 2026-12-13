"""
数据库加密模块

提供敏感数据加密、解密和安全处理功能。
"""

import base64
import json
import logging
import os
from typing import Any, Dict, Optional, Union

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from .config import ENABLE_SENSITIVE_DATA_ENCRYPTION, ENCRYPTION_KEY_PATH
from .connection import get_db_session
from .models import SensitiveData


logger = logging.getLogger(__name__)


class DataEncryption:
    """敏感数据加密管理类"""

    _instance = None
    _encryption_key = None
    _cipher_suite = None

    def __new__(cls) -> Any:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialize()
        return cls._instance

    def _initialize(self) -> None:
        """初始化加密管理器"""
        if not ENABLE_SENSITIVE_DATA_ENCRYPTION:
            logger.info("敏感数据加密功能已禁用")
            return

        try:
            # 加载或生成加密密钥
            self._load_encryption_key()

            # 创建加密套件
            self._cipher_suite = Fernet(self._encryption_key)

            logger.info("敏感数据加密管理器已初始化")
        except Exception as e:
            logger.error(f"初始化敏感数据加密管理器失败: {e!s}")

    def _load_encryption_key(self) -> None:
        """加载或生成加密密钥"""
        # 确保密钥目录存在
        key_dir = os.path.dirname(ENCRYPTION_KEY_PATH)
        os.makedirs(key_dir, exist_ok=True)

        if os.path.exists(ENCRYPTION_KEY_PATH):
            # 从文件加载密钥
            with open(ENCRYPTION_KEY_PATH, "rb") as f:
                self._encryption_key = f.read()
        else:
            # 生成新的加密密钥
            self._encryption_key = Fernet.generate_key()

            # 保存密钥到文件
            with open(ENCRYPTION_KEY_PATH, "wb") as f:
                f.write(self._encryption_key)

            # 设置安全权限
            os.chmod(ENCRYPTION_KEY_PATH, 0o600)

            logger.info(f"已生成新的加密密钥并保存到 {ENCRYPTION_KEY_PATH}")

    def encrypt_data(self, data: Union[str, bytes, Dict]) -> bytes:
        """
        加密数据

        Args:
            data: 要加密的数据，可以是字符串、字节或字典

        Returns:
            bytes: 加密后的数据
        """
        if not ENABLE_SENSITIVE_DATA_ENCRYPTION:
            raise ValueError("敏感数据加密功能已禁用")

        if self._cipher_suite is None:
            raise ValueError("加密套件未初始化")

        try:
            # 将数据转换为字节
            if isinstance(data, dict):
                data_bytes = json.dumps(data).encode("utf-8")
            elif isinstance(data, str):
                data_bytes = data.encode("utf-8")
            elif isinstance(data, bytes):
                data_bytes = data
            else:
                raise ValueError(f"不支持的数据类型: {type(data)}")

            # 加密数据
            encrypted_data = self._cipher_suite.encrypt(data_bytes)

            return encrypted_data
        except Exception as e:
            logger.error(f"加密数据失败: {e!s}")
            raise

    def decrypt_data(self, encrypted_data: bytes) -> Union[str, Dict]:
        """
        解密数据

        Args:
            encrypted_data: 加密后的数据

        Returns:
            Union[str, Dict]: 解密后的数据
        """
        if not ENABLE_SENSITIVE_DATA_ENCRYPTION:
            raise ValueError("敏感数据加密功能已禁用")

        if self._cipher_suite is None:
            raise ValueError("加密套件未初始化")

        try:
            # 解密数据
            decrypted_data = self._cipher_suite.decrypt(encrypted_data)

            # 尝试解析为JSON
            try:
                return json.loads(decrypted_data.decode("utf-8"))
            except json.JSONDecodeError:
                # 不是JSON，返回字符串
                return decrypted_data.decode("utf-8")
        except Exception as e:
            logger.error(f"解密数据失败: {e!s}")
            raise

    def store_sensitive_data(
        self,
        data_type: str,
        reference_id: str,
        data: Union[str, Dict],
        access_level: str = "standard",
    ) -> str:
        """
        安全存储敏感数据

        Args:
            data_type: 数据类型
            reference_id: 引用ID
            data: 要存储的敏感数据
            access_level: 访问级别

        Returns:
            str: 数据记录ID
        """
        if not ENABLE_SENSITIVE_DATA_ENCRYPTION:
            logger.warning("敏感数据加密功能已禁用，数据将未加密存储")
            return reference_id

        try:
            # 加密数据
            encrypted_data = self.encrypt_data(data)

            with get_db_session() as session:
                # 检查是否已存在记录
                existing_record = (
                    session.query(SensitiveData)
                    .filter(
                        SensitiveData.data_type == data_type,
                        SensitiveData.reference_id == reference_id,
                    )
                    .first()
                )

                if existing_record:
                    # 更新现有记录
                    existing_record.encrypted_data = encrypted_data
                    existing_record.encryption_method = "fernet"
                    existing_record.access_level = access_level
                    existing_record.last_accessed = None
                    existing_record.access_count = 0
                    record_id = existing_record.id
                else:
                    # 创建新记录
                    record = SensitiveData(
                        data_type=data_type,
                        reference_id=reference_id,
                        encrypted_data=encrypted_data,
                        encryption_method="fernet",
                        access_level=access_level,
                    )
                    session.add(record)
                    session.flush()
                    record_id = record.id

                session.commit()

            logger.info(f"已安全存储敏感数据: {data_type} - {reference_id}")
            return record_id
        except Exception as e:
            logger.error(f"存储敏感数据失败: {e!s}")
            raise

    def retrieve_sensitive_data(
        self, data_type: str, reference_id: str
    ) -> Optional[Union[str, Dict]]:
        """
        检索敏感数据

        Args:
            data_type: 数据类型
            reference_id: 引用ID

        Returns:
            Optional[Union[str, Dict]]: 解密后的敏感数据，如果不存在则返回None
        """
        if not ENABLE_SENSITIVE_DATA_ENCRYPTION:
            logger.warning("敏感数据加密功能已禁用，无法检索加密数据")
            return None

        try:
            with get_db_session() as session:
                # 查询记录
                record = (
                    session.query(SensitiveData)
                    .filter(
                        SensitiveData.data_type == data_type,
                        SensitiveData.reference_id == reference_id,
                    )
                    .first()
                )

                if not record:
                    return None

                # 更新访问信息
                record.last_accessed = None
                record.access_count += 1
                session.commit()

                # 解密数据
                if record.encryption_method == "fernet":
                    return self.decrypt_data(record.encrypted_data)
                logger.error(f"不支持的加密方法: {record.encryption_method}")
                return None
        except Exception as e:
            logger.error(f"检索敏感数据失败: {e!s}")
            return None

    def delete_sensitive_data(self, data_type: str, reference_id: str) -> bool:
        """
        删除敏感数据

        Args:
            data_type: 数据类型
            reference_id: 引用ID

        Returns:
            bool: 删除是否成功
        """
        try:
            with get_db_session() as session:
                # 查询并删除记录
                record = (
                    session.query(SensitiveData)
                    .filter(
                        SensitiveData.data_type == data_type,
                        SensitiveData.reference_id == reference_id,
                    )
                    .first()
                )

                if not record:
                    return False

                session.delete(record)
                session.commit()

                logger.info(f"已删除敏感数据: {data_type} - {reference_id}")
                return True
        except Exception as e:
            logger.error(f"删除敏感数据失败: {e!s}")
            return False

    def rotate_encryption_key(self) -> bool:
        """
        轮换加密密钥并重新加密所有敏感数据

        Returns:
            bool: 操作是否成功
        """
        if not ENABLE_SENSITIVE_DATA_ENCRYPTION:
            logger.warning("敏感数据加密功能已禁用，无法轮换密钥")
            return False

        try:
            # 生成新的加密密钥
            new_key = Fernet.generate_key()
            new_cipher_suite = Fernet(new_key)

            with get_db_session() as session:
                # 获取所有敏感数据记录
                records = session.query(SensitiveData).all()

                # 使用新密钥重新加密所有数据
                for record in records:
                    if record.encryption_method == "fernet":
                        # 先用旧密钥解密
                        decrypted_data = self._cipher_suite.decrypt(record.encrypted_data)

                        # 用新密钥加密
                        record.encrypted_data = new_cipher_suite.encrypt(decrypted_data)

                # 保存新密钥
                self._encryption_key = new_key
                self._cipher_suite = new_cipher_suite

                # 保存到文件
                with open(ENCRYPTION_KEY_PATH, "wb") as f:
                    f.write(new_key)

                # 设置安全权限
                os.chmod(ENCRYPTION_KEY_PATH, 0o600)

                session.commit()

                logger.info("已成功轮换加密密钥并重新加密所有敏感数据")
                return True
        except Exception as e:
            logger.error(f"轮换加密密钥失败: {e!s}")
            return False

    def generate_derived_key(self, purpose: str, salt: Optional[bytes] = None) -> bytes:
        """
        从主密钥派生特定用途的子密钥

        Args:
            purpose: 密钥用途
            salt: 可选的盐值，如果未提供则生成新的

        Returns:
            bytes: 派生的密钥
        """
        if not ENABLE_SENSITIVE_DATA_ENCRYPTION:
            raise ValueError("敏感数据加密功能已禁用")

        if self._encryption_key is None:
            raise ValueError("加密密钥未初始化")

        try:
            # 生成或使用提供的盐值
            if salt is None:
                salt = os.urandom(16)

            # 使用PBKDF2派生密钥
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
            )

            # 使用主密钥和用途生成派生密钥
            purpose_bytes = purpose.encode("utf-8")
            derived_key = kdf.derive(self._encryption_key + purpose_bytes)

            return derived_key
        except Exception as e:
            logger.error(f"生成派生密钥失败: {e!s}")
            raise


# 创建全局实例
data_encryption = DataEncryption()
