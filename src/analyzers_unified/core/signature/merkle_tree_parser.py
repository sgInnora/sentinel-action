#!/usr/bin/env python3

"""
Merkle树解析和验证模块 (APK Signature Scheme v4)

Merkle树是APK Signature v4的核心，用于支持增量安装。
支持4KB块大小、层级验证、root hash验证。

fs-verity参考:
- https://www.kernel.org/doc/html/latest/filesystems/fsverity.html
- 块大小通常为4096字节
- 使用SHA256哈希
- 支持增量验证和部分数据验证

Merkle树结构:
Level 0 (叶子): 每个block (4KB) 的哈希
Level 1-N: 相邻两个哈希的哈希
Root: 单个哈希值，代表整个文件
"""

import hashlib
import logging
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


logger = logging.getLogger(__name__)


@dataclass
class MerkleTreeNode:
    """Merkle树节点"""

    level: int = 0  # 树的级别 (0=叶子)
    index: int = 0  # 同级中的索引
    hash_value: bytes = b""  # 节点的哈希值
    hash_algorithm: str = "SHA256"  # 哈希算法
    children_count: int = 0  # 子节点数量 (仅叶子节点)
    verified: bool = False  # 是否已验证

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "level": self.level,
            "index": self.index,
            "hash": self.hash_value.hex() if self.hash_value else "",
            "hash_algorithm": self.hash_algorithm,
            "children_count": self.children_count,
            "verified": self.verified,
        }


@dataclass
class MerkleTreeInfo:
    """Merkle树完整信息"""

    file_size: int = 0
    block_size: int = 4096  # 标准4KB块大小
    leaf_count: int = 0
    tree_height: int = 0
    root_hash: bytes = b""
    hash_algorithm: str = "SHA256"
    nodes: List[MerkleTreeNode] = field(default_factory=list)
    leaf_hashes: List[bytes] = field(default_factory=list)
    verification_result: str = "unknown"
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "file_size": self.file_size,
            "block_size": self.block_size,
            "leaf_count": self.leaf_count,
            "tree_height": self.tree_height,
            "root_hash": self.root_hash.hex() if self.root_hash else "",
            "hash_algorithm": self.hash_algorithm,
            "node_count": len(self.nodes),
            "verification_result": self.verification_result,
            "errors": self.errors,
        }


class MerkleTreeParser:
    """
    Merkle树解析和验证器

    实现APK Signature v4的Merkle树验证
    支持fs-verity格式的块级别验证
    """

    def __init__(self, block_size: int = 4096, hash_algorithm: str = "SHA256") -> None:
        """
        初始化解析器

        Args:
            block_size: 块大小 (字节), 通常为4096
            hash_algorithm: 哈希算法, 支持SHA256/SHA512
        """
        self.block_size = block_size
        self.hash_algorithm = hash_algorithm
        self.merkle_tree: Optional[MerkleTreeInfo] = None

    def build_from_file(
        self, file_path: Union[str, Path], root_hash: bytes = b""
    ) -> MerkleTreeInfo:
        """
        从文件构建Merkle树

        Args:
            file_path: 文件路径
            root_hash: 预期的根哈希值 (用于验证)

        Returns:
            MerkleTreeInfo对象
        """
        file_path = Path(file_path)

        if not file_path.exists():
            raise FileNotFoundError(f"文件不存在: {file_path}")

        self.merkle_tree = MerkleTreeInfo(
            file_size=file_path.stat().st_size,
            block_size=self.block_size,
            hash_algorithm=self.hash_algorithm,
            root_hash=root_hash,
        )

        try:
            # 读取文件内容
            content = file_path.read_bytes()

            # 计算leaf节点
            self._compute_leaf_hashes(content)

            # 构建树
            self._build_tree()

            # 验证
            if root_hash:
                self._verify_tree()

        except Exception as e:
            logger.error(f"构建Merkle树失败: {e}")
            self.merkle_tree.errors.append(str(e))
            self.merkle_tree.verification_result = "error"

        return self.merkle_tree

    def _compute_leaf_hashes(self, content: bytes) -> None:
        """
        计算叶子节点哈希

        将文件分割成block_size的块，每块计算一个哈希
        """
        if not self.merkle_tree:
            return

        leaf_count = (len(content) + self.block_size - 1) // self.block_size
        self.merkle_tree.leaf_count = leaf_count

        logger.debug(f"文件大小: {len(content)} bytes, 块数: {leaf_count}")

        hash_func = self._get_hash_function()

        for i in range(0, len(content), self.block_size):
            block = content[i : i + self.block_size]

            # 如果块小于block_size，填充零
            if len(block) < self.block_size:
                block = block + b"" * (self.block_size - len(block))

            # 计算块的哈希
            block_hash = hash_func(block).digest()
            self.merkle_tree.leaf_hashes.append(block_hash)

            # 创建叶子节点
            node = MerkleTreeNode(
                level=0,
                index=len(self.merkle_tree.leaf_hashes) - 1,
                hash_value=block_hash,
                hash_algorithm=self.hash_algorithm,
            )
            self.merkle_tree.nodes.append(node)

        logger.debug(f"计算了{len(self.merkle_tree.leaf_hashes)}个叶子节点")

    def _build_tree(self) -> None:
        """
        从叶子节点构建完整的Merkle树

        逐层向上合并相邻的哈希
        """
        if not self.merkle_tree or not self.merkle_tree.leaf_hashes:
            return

        hash_func = self._get_hash_function()

        current_level = list(self.merkle_tree.leaf_hashes)
        level = 1

        while len(current_level) > 1:
            next_level = []

            # 处理偶数个节点
            for i in range(0, len(current_level), 2):
                if i + 1 < len(current_level):
                    # 合并两个节点
                    left = current_level[i]
                    right = current_level[i + 1]
                    combined = left + right
                else:
                    # 奇数个节点，最后一个节点重复
                    left = current_level[i]
                    combined = left + left

                parent_hash = hash_func(combined).digest()
                next_level.append(parent_hash)

                # 创建非叶子节点
                node = MerkleTreeNode(
                    level=level,
                    index=len(next_level) - 1,
                    hash_value=parent_hash,
                    hash_algorithm=self.hash_algorithm,
                )
                self.merkle_tree.nodes.append(node)

            current_level = next_level
            level += 1

        # 设置树高和根哈希
        self.merkle_tree.tree_height = level
        if current_level:
            self.merkle_tree.root_hash = current_level[0]

        logger.debug(f"Merkle树构建完成, 高度: {self.merkle_tree.tree_height}")

    def _verify_tree(self) -> None:
        """
        验证Merkle树的根哈希

        比较计算的根哈希与预期的根哈希
        """
        if not self.merkle_tree:
            return

        if self.merkle_tree.root_hash == b"":
            self.merkle_tree.verification_result = "no_root_hash"
            return

        # 重新计算根哈希
        computed_root = self._recalculate_root_hash()

        if computed_root == self.merkle_tree.root_hash:
            self.merkle_tree.verification_result = "verified"
            logger.info("Merkle树验证成功")
        else:
            self.merkle_tree.verification_result = "failed"
            logger.error(
                f"Merkle树验证失败: "
                f"计算={computed_root.hex()}, "
                f"预期={self.merkle_tree.root_hash.hex()}"
            )
            self.merkle_tree.errors.append("根哈希不匹配")

    def _recalculate_root_hash(self) -> bytes:
        """重新计算根哈希"""
        if not self.merkle_tree or not self.merkle_tree.leaf_hashes:
            return b""

        hash_func = self._get_hash_function()

        current_level = list(self.merkle_tree.leaf_hashes)

        while len(current_level) > 1:
            next_level = []

            for i in range(0, len(current_level), 2):
                if i + 1 < len(current_level):
                    left = current_level[i]
                    right = current_level[i + 1]
                    combined = left + right
                else:
                    left = current_level[i]
                    combined = left + left

                parent_hash = hash_func(combined).digest()
                next_level.append(parent_hash)

            current_level = next_level

        return current_level[0] if current_level else b""

    def verify_block(self, block_index: int, block_data: bytes, branch_hashes: List[bytes]) -> bool:
        """
        验证单个块

        用于增量验证 (部分数据已下载)

        Args:
            block_index: 块索引
            block_data: 块数据
            branch_hashes: 验证路径上的哈希值

        Returns:
            验证是否成功
        """
        if not self.merkle_tree:
            return False

        hash_func = self._get_hash_function()

        # 计算块的哈希
        if len(block_data) < self.block_size:
            block_data = block_data + b"" * (self.block_size - len(block_data))

        block_hash = hash_func(block_data).digest()

        # 沿着验证路径向上计算
        current_hash = block_hash
        current_index = block_index

        for sibling_hash in branch_hashes:
            # 确定左右顺序
            if current_index % 2 == 0:
                combined = current_hash + sibling_hash
            else:
                combined = sibling_hash + current_hash

            current_hash = hash_func(combined).digest()
            current_index //= 2

        # 验证最终哈希是否匹配根哈希
        return current_hash == self.merkle_tree.root_hash

    def get_verification_path(self, block_index: int) -> List[bytes]:
        """
        获取单个块的验证路径

        返回从叶子到根的验证路径上的哈希值

        Args:
            block_index: 块索引

        Returns:
            验证路径上的哈希列表
        """
        if not self.merkle_tree or not self.merkle_tree.leaf_hashes:
            return []

        path = []
        current_level = list(self.merkle_tree.leaf_hashes)
        current_index = block_index

        while len(current_level) > 1:
            # 找到兄弟节点
            if current_index % 2 == 0:
                sibling_index = current_index + 1
            else:
                sibling_index = current_index - 1

            if sibling_index < len(current_level):
                path.append(current_level[sibling_index])

            # 移到上一层
            next_level = []
            hash_func = self._get_hash_function()

            for i in range(0, len(current_level), 2):
                if i + 1 < len(current_level):
                    combined = current_level[i] + current_level[i + 1]
                else:
                    combined = current_level[i] + current_level[i]

                next_level.append(hash_func(combined).digest())

            current_level = next_level
            current_index //= 2

        return path

    def _get_hash_function(self) -> Any:
        """获取哈希函数"""
        if self.hash_algorithm == "SHA256":
            return hashlib.sha256
        if self.hash_algorithm == "SHA512":
            return hashlib.sha512
        logger.warning(f"未知的哈希算法: {self.hash_algorithm}, 使用SHA256")
        return hashlib.sha256

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        if not self.merkle_tree:
            return {}

        return self.merkle_tree.to_dict()

    def get_tree_statistics(self) -> Dict[str, Any]:
        """获取树统计信息"""
        if not self.merkle_tree:
            return {}

        return {
            "file_size": self.merkle_tree.file_size,
            "block_count": self.merkle_tree.leaf_count,
            "tree_height": self.merkle_tree.tree_height,
            "node_count": len(self.merkle_tree.nodes),
            "verification_result": self.merkle_tree.verification_result,
            "total_data_size": self.merkle_tree.leaf_count * self.merkle_tree.block_size,
        }
