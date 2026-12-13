#!/usr/bin/env python3

"""
缓存持久化模块
------------

提供缓存持久化机制，用于保存和加载缓存数据。
"""

import logging
import os
import pickle
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, Optional

from .cache_entry import CacheEntry


logger = logging.getLogger(__name__)


class CachePersistence(ABC):
    """缓存持久化抽象基类"""

    @abstractmethod
    def save(self, cache: Dict[str, CacheEntry]) -> bool:
        """
        保存缓存

        Args:
            cache: 缓存字典

        Returns:
            是否成功保存
        """
        pass

    @abstractmethod
    def load(self) -> Optional[Dict[str, CacheEntry]]:
        """
        加载缓存

        Returns:
            加载的缓存字典，如果加载失败则返回None
        """
        pass


class PicklePersistence(CachePersistence):
    """使用Pickle的缓存持久化实现"""

    def __init__(
        self,
        filepath: str,
        save_interval: int = 300,  # 默认5分钟保存一次
        create_backup: bool = True,
    ):
        """
        初始化Pickle持久化

        Args:
            filepath: 文件路径
            save_interval: 保存间隔（秒）
            create_backup: 是否创建备份
        """
        self.filepath = filepath
        self.save_interval = save_interval
        self.create_backup = create_backup
        self.last_save_time = 0

        # 确保目录存在
        directory = os.path.dirname(filepath)
        if directory and not os.path.exists(directory):
            os.makedirs(directory, exist_ok=True)

    def save(self, cache: Dict[str, CacheEntry]) -> bool:
        """
        保存缓存

        Args:
            cache: 缓存字典

        Returns:
            是否成功保存
        """
        # 检查是否需要保存
        now = time.time()
        if now - self.last_save_time < self.save_interval:
            return True  # 间隔内不保存

        try:
            # 创建备份
            if self.create_backup and os.path.exists(self.filepath):
                backup_path = f"{self.filepath}.bak"
                try:
                    os.replace(self.filepath, backup_path)
                except Exception as e:
                    logger.warning(f"创建缓存备份失败: {e}")

            # 保存缓存
            with open(self.filepath, "wb") as f:
                pickle.dump(cache, f, protocol=pickle.HIGHEST_PROTOCOL)

            self.last_save_time = now
            logger.debug(
                f"缓存已保存到 {self.filepath}，大小: {os.path.getsize(self.filepath)} 字节"
            )
            return True

        except Exception as e:
            logger.error(f"保存缓存失败: {e}")
            return False

    def load(self) -> Optional[Dict[str, CacheEntry]]:
        """
        加载缓存

        Returns:
            加载的缓存字典，如果加载失败则返回None
        """
        # 如果文件不存在，尝试使用备份
        if not os.path.exists(self.filepath) and self.create_backup:
            backup_path = f"{self.filepath}.bak"
            if os.path.exists(backup_path):
                try:
                    os.replace(backup_path, self.filepath)
                    logger.info(f"从备份 {backup_path} 恢复缓存")
                except Exception as e:
                    logger.warning(f"从备份恢复缓存失败: {e}")

        # 加载缓存
        if os.path.exists(self.filepath):
            try:
                with open(self.filepath, "rb") as f:
                    cache = pickle.load(f)

                logger.info(f"从 {self.filepath} 加载了缓存，条目数: {len(cache)}")
                return cache

            except Exception as e:
                logger.error(f"加载缓存失败: {e}")

                # 如果加载失败，尝试使用备份
                if self.create_backup:
                    backup_path = f"{self.filepath}.bak"
                    if os.path.exists(backup_path):
                        try:
                            with open(backup_path, "rb") as f:
                                cache = pickle.load(f)

                            logger.info(f"从备份 {backup_path} 加载了缓存，条目数: {len(cache)}")
                            return cache
                        except Exception as e2:
                            logger.error(f"从备份加载缓存失败: {e2}")

        return None
