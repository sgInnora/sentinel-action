#!/usr/bin/env python3

"""
.idsig文件解析器 (APK Signature Scheme v4)

APK签名v4格式参考:
- https://source.android.com/docs/security/features/apksigning/v4
- .idsig文件是一个独立的签名文件
- 支持Merkle哈希树用于增量安装

.idsig文件结构:
├── 魔数 (4 bytes): 0x6dff800d
├── signing_info_size (4 bytes, LE)
├── signing_info (variable)
│   ├── sign_info_version (4 bytes)
│   ├── tree_length (4 bytes)
│   ├── level 0-N merkle leaves
│   └── salt + hash值
├── merkle_tree (variable)
│   └── tree节点数据
└── (可选) 额外的signer blocks
"""

import hashlib
import logging
import struct
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


logger = logging.getLogger(__name__)


class SignatureAlgorithmId(IntEnum):
    """签名算法ID (APK Signature v4)"""

    RSA_PSS_SHA256 = 0x0101
    RSA_PSS_SHA512 = 0x0102
    RSA_PKCS1_V1_5_SHA256 = 0x0103
    RSA_PKCS1_V1_5_SHA512 = 0x0104
    ECDSA_SHA256 = 0x0201
    ECDSA_SHA512 = 0x0202
    DSA_SHA256 = 0x0301
    VERITY_RSA_PKCS1_V1_5_SHA256 = 0x0421
    VERITY_ECDSA_SHA256 = 0x0423
    VERITY_DSA_SHA256 = 0x0425


@dataclass
class SignatureAlgorithmInfo:
    """签名算法信息"""

    algorithm_id: int
    algorithm_name: str = ""
    hash_algorithm: str = ""
    signing_algorithm: str = ""
    min_sdk_version: int = 0

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "algorithm_id": self.algorithm_id,
            "algorithm_name": self.algorithm_name,
            "hash_algorithm": self.hash_algorithm,
            "signing_algorithm": self.signing_algorithm,
            "min_sdk_version": self.min_sdk_version,
        }


@dataclass
class IdSigHeader:
    """idsig文件头信息"""

    magic_number: bytes = b""  # 应为 0x6dff800d
    version: int = 0
    signing_info_size: int = 0
    offset: int = 0  # 当前解析位置

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "magic_number": self.magic_number.hex() if self.magic_number else "",
            "version": self.version,
            "signing_info_size": self.signing_info_size,
            "offset": self.offset,
        }


@dataclass
class SigningInfoBlock:
    """签名信息块"""

    version: int = 0
    signing_algorithm_id: int = 0
    signature: bytes = b""
    certificate_chain: List[bytes] = field(default_factory=list)
    public_key: bytes = b""
    signature_algorithm: Optional[SignatureAlgorithmInfo] = None
    min_sdk_version: int = 0
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "version": self.version,
            "signing_algorithm_id": self.signing_algorithm_id,
            "signature": self.signature.hex() if self.signature else "",
            "certificate_count": len(self.certificate_chain),
            "certificates": [c.hex() if c else "" for c in self.certificate_chain],
            "public_key": self.public_key.hex() if self.public_key else "",
            "signature_algorithm": (
                self.signature_algorithm.to_dict() if self.signature_algorithm else {}
            ),
            "min_sdk_version": self.min_sdk_version,
            "errors": self.errors,
        }


@dataclass
class IdSigFile:
    """idsig文件完整信息"""

    file_path: str = ""
    file_size: int = 0
    header: Optional[IdSigHeader] = None
    signing_info_blocks: List[SigningInfoBlock] = field(default_factory=list)
    merkle_tree_data: bytes = b""
    fsverity_metadata: Dict[str, Any] = field(default_factory=dict)
    verification_status: str = "unknown"
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "file_path": self.file_path,
            "file_size": self.file_size,
            "header": self.header.to_dict() if self.header else {},
            "signing_info_blocks_count": len(self.signing_info_blocks),
            "signing_info_blocks": [b.to_dict() for b in self.signing_info_blocks],
            "merkle_tree_size": len(self.merkle_tree_data),
            "fsverity_metadata": self.fsverity_metadata,
            "verification_status": self.verification_status,
            "errors": self.errors,
        }


class IdSigParser:
    """
    .idsig文件解析器

    实现APK Signature Scheme v4格式的完整解析
    """

    # 已知的魔数
    MAGIC_NUMBER = 0x6DFF800D  # Android v4签名魔数
    MAGIC_BYTES = struct.pack("<I", MAGIC_NUMBER)

    def __init__(self) -> None:
        """初始化解析器"""
        self.idsig_file: Optional[IdSigFile] = None

    def parse(self, idsig_path: Union[str, Path]) -> IdSigFile:
        """
        解析.idsig文件

        Args:
            idsig_path: .idsig文件路径

        Returns:
            解析后的IdSigFile对象

        Raises:
            FileNotFoundError: 文件不存在
            ValueError: 文件格式无效
        """
        idsig_path = Path(idsig_path)

        if not idsig_path.exists():
            raise FileNotFoundError(f"idsig文件不存在: {idsig_path}")

        self.idsig_file = IdSigFile(
            file_path=str(idsig_path),
            file_size=idsig_path.stat().st_size,
        )

        try:
            content = idsig_path.read_bytes()
            self._parse_content(content)
        except Exception as e:
            logger.error(f"解析idsig文件失败: {e}")
            self.idsig_file.errors.append(str(e))
            self.idsig_file.verification_status = "error"

        return self.idsig_file

    def _parse_content(self, content: bytes) -> None:
        """解析idsig文件内容"""
        if len(content) < 8:
            raise ValueError(f"idsig文件过小: {len(content)} bytes")

        offset = 0

        # 解析头部 (8 bytes)
        magic_bytes = content[offset : offset + 4]
        offset += 4

        if magic_bytes != self.MAGIC_BYTES:
            self.idsig_file.errors.append(
                f"魔数不匹配: {magic_bytes.hex()} != {self.MAGIC_BYTES.hex()}"
            )
            # 继续尝试解析

        # 读取version (4 bytes, LE)
        version = struct.unpack("<I", content[offset : offset + 4])[0]
        offset += 4

        # 创建头部信息
        header = IdSigHeader(
            magic_number=magic_bytes,
            version=version,
            offset=offset,
        )
        self.idsig_file.header = header

        logger.debug(f"idsig版本: {version}")

        # 解析signing_info块
        self._parse_signing_info_blocks(content, offset)

    def _parse_signing_info_blocks(self, content: bytes, start_offset: int) -> None:
        """
        解析signing_info块

        v4签名支持多个signer block
        """
        offset = start_offset

        try:
            # 读取signing_info块数量
            if offset + 4 > len(content):
                self.idsig_file.errors.append("无法读取签名块数量")
                return

            # 尝试读取第一个块的大小
            block_size = struct.unpack("<I", content[offset : offset + 4])[0]

            if block_size <= 0 or block_size > len(content) - offset:
                logger.debug(f"签名块大小异常: {block_size}")
                return

            offset += 4
            block_data = content[offset : offset + block_size]
            offset += block_size

            # 解析签名块
            signing_info = self._parse_signing_info_block(block_data)
            self.idsig_file.signing_info_blocks.append(signing_info)

            # 保存剩余数据为merkle_tree
            if offset < len(content):
                self.idsig_file.merkle_tree_data = content[offset:]

        except struct.error as e:
            logger.error(f"解析签名块时struct错误: {e}")
            self.idsig_file.errors.append(f"struct解析错误: {e}")
        except Exception as e:
            logger.error(f"解析签名块失败: {e}")
            self.idsig_file.errors.append(f"签名块解析错误: {e}")

    def _parse_signing_info_block(self, block_data: bytes) -> SigningInfoBlock:
        """
        解析单个signing_info块

        结构:
        - version (4 bytes, LE)
        - signing_algorithm_id (4 bytes, LE)
        - signature_size (4 bytes, LE)
        - signature (variable)
        - certificate_chain_size (4 bytes, LE)
        - certificate_chain (variable)
        """
        signing_info = SigningInfoBlock()
        offset = 0

        try:
            # version
            if offset + 4 <= len(block_data):
                signing_info.version = struct.unpack("<I", block_data[offset : offset + 4])[0]
                offset += 4

            # signing_algorithm_id
            if offset + 4 <= len(block_data):
                algo_id = struct.unpack("<I", block_data[offset : offset + 4])[0]
                signing_info.signing_algorithm_id = algo_id
                signing_info.signature_algorithm = self._get_algorithm_info(algo_id)
                offset += 4

            # signature
            if offset + 4 <= len(block_data):
                sig_size = struct.unpack("<I", block_data[offset : offset + 4])[0]
                offset += 4
                if offset + sig_size <= len(block_data):
                    signing_info.signature = block_data[offset : offset + sig_size]
                    offset += sig_size

            # certificate_chain
            if offset + 4 <= len(block_data):
                cert_chain_size = struct.unpack("<I", block_data[offset : offset + 4])[0]
                offset += 4

                if cert_chain_size > 0 and offset + cert_chain_size <= len(block_data):
                    cert_data = block_data[offset : offset + cert_chain_size]
                    offset += cert_chain_size

                    # 解析证书链
                    self._parse_certificate_chain(cert_data, signing_info)

            # min_sdk_version
            if offset + 4 <= len(block_data):
                signing_info.min_sdk_version = struct.unpack("<I", block_data[offset : offset + 4])[
                    0
                ]
                offset += 4

        except struct.error as e:
            logger.error(f"解析signing_info块时struct错误: {e}")
            signing_info.errors.append(f"struct解析错误: {e}")
        except Exception as e:
            logger.error(f"解析signing_info块失败: {e}")
            signing_info.errors.append(f"解析错误: {e}")

        return signing_info

    def _parse_certificate_chain(self, cert_data: bytes, signing_info: SigningInfoBlock) -> None:
        """
        解析证书链

        结构:
        - cert_count (4 bytes, LE)
        - certificate_1 (variable)
        - certificate_2 (variable)
        - ...
        """
        try:
            offset = 0

            if offset + 4 > len(cert_data):
                signing_info.errors.append("无法读取证书数量")
                return

            cert_count = struct.unpack("<I", cert_data[offset : offset + 4])[0]
            offset += 4

            logger.debug(f"证书链中的证书数: {cert_count}")

            for i in range(cert_count):
                if offset + 4 > len(cert_data):
                    break

                cert_size = struct.unpack("<I", cert_data[offset : offset + 4])[0]
                offset += 4

                if offset + cert_size > len(cert_data):
                    signing_info.errors.append(f"证书{i}数据不完整")
                    break

                cert = cert_data[offset : offset + cert_size]
                offset += cert_size

                signing_info.certificate_chain.append(cert)
                logger.debug(f"解析证书{i}: {len(cert)} bytes")

        except struct.error as e:
            logger.error(f"解析证书链struct错误: {e}")
            signing_info.errors.append(f"证书链struct错误: {e}")
        except Exception as e:
            logger.error(f"解析证书链失败: {e}")
            signing_info.errors.append(f"证书链解析错误: {e}")

    def _get_algorithm_info(self, algo_id: int) -> Optional[SignatureAlgorithmInfo]:
        """获取签名算法信息"""
        algo_map = {
            SignatureAlgorithmId.RSA_PSS_SHA256: SignatureAlgorithmInfo(
                algorithm_id=algo_id,
                algorithm_name="RSA-PSS with SHA256",
                hash_algorithm="SHA256",
                signing_algorithm="RSA-PSS",
                min_sdk_version=24,
            ),
            SignatureAlgorithmId.RSA_PSS_SHA512: SignatureAlgorithmInfo(
                algorithm_id=algo_id,
                algorithm_name="RSA-PSS with SHA512",
                hash_algorithm="SHA512",
                signing_algorithm="RSA-PSS",
                min_sdk_version=24,
            ),
            SignatureAlgorithmId.ECDSA_SHA256: SignatureAlgorithmInfo(
                algorithm_id=algo_id,
                algorithm_name="ECDSA with SHA256",
                hash_algorithm="SHA256",
                signing_algorithm="ECDSA",
                min_sdk_version=24,
            ),
            SignatureAlgorithmId.ECDSA_SHA512: SignatureAlgorithmInfo(
                algorithm_id=algo_id,
                algorithm_name="ECDSA with SHA512",
                hash_algorithm="SHA512",
                signing_algorithm="ECDSA",
                min_sdk_version=24,
            ),
            SignatureAlgorithmId.DSA_SHA256: SignatureAlgorithmInfo(
                algorithm_id=algo_id,
                algorithm_name="DSA with SHA256",
                hash_algorithm="SHA256",
                signing_algorithm="DSA",
                min_sdk_version=24,
            ),
            SignatureAlgorithmId.VERITY_RSA_PKCS1_V1_5_SHA256: SignatureAlgorithmInfo(
                algorithm_id=algo_id,
                algorithm_name="Verity RSA with SHA256",
                hash_algorithm="SHA256",
                signing_algorithm="RSA-PKCS1-v1.5",
                min_sdk_version=30,
            ),
            SignatureAlgorithmId.VERITY_ECDSA_SHA256: SignatureAlgorithmInfo(
                algorithm_id=algo_id,
                algorithm_name="Verity ECDSA with SHA256",
                hash_algorithm="SHA256",
                signing_algorithm="ECDSA",
                min_sdk_version=30,
            ),
            SignatureAlgorithmId.VERITY_DSA_SHA256: SignatureAlgorithmInfo(
                algorithm_id=algo_id,
                algorithm_name="Verity DSA with SHA256",
                hash_algorithm="SHA256",
                signing_algorithm="DSA",
                min_sdk_version=30,
            ),
        }

        return algo_map.get(algo_id)

    def get_root_hash(self) -> Optional[bytes]:
        """
        从merkle_tree_data中提取root hash

        Returns:
            根哈希值 (通常32字节 SHA256)
        """
        if not self.idsig_file or not self.idsig_file.merkle_tree_data:
            return None

        try:
            # 简化的提取: 假设merkle_tree数据开头是root hash
            # 实际结构取决于具体的merkle树实现
            if len(self.idsig_file.merkle_tree_data) >= 32:
                # 尝试提取前32字节作为SHA256 root hash
                root_hash = self.idsig_file.merkle_tree_data[:32]
                return root_hash
        except Exception as e:
            logger.error(f"提取root hash失败: {e}")

        return None

    def get_merkle_tree_structure(self) -> Dict[str, Any]:
        """获取merkle树结构信息"""
        if not self.idsig_file:
            return {}

        return {
            "merkle_tree_size": len(self.idsig_file.merkle_tree_data),
            "root_hash": self.get_root_hash().hex() if self.get_root_hash() else "",
            "verified": self.idsig_file.verification_status == "verified",
        }

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        if not self.idsig_file:
            return {}

        return self.idsig_file.to_dict()
