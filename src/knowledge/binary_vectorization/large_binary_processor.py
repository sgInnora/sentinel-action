"""
大型二进制文件处理器
----------------

优化处理大型二进制文件的性能，实现分段处理和并行计算。
"""

import hashlib
import logging
import multiprocessing
import os
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, BinaryIO, Dict, List, Optional, Tuple

import numpy as np

from .feature_extractor import BinaryFeature, BinaryFeatureExtractor, FeatureType
from .models import BinaryFeatureSet


# 配置日志
logger = logging.getLogger(__name__)

# 默认分块大小 (16 MB)
DEFAULT_CHUNK_SIZE = 16 * 1024 * 1024


@dataclass
class BinaryChunk:
    """二进制文件分块"""

    data: bytes
    """块数据"""

    offset: int
    """块在文件中的偏移"""

    index: int
    """块索引"""

    total_chunks: int
    """总块数"""

    file_size: int
    """文件总大小"""

    file_path: str
    """原始文件路径"""

    chunk_hash: str = field(default="")
    """块哈希值"""

    def __post_init__(self) -> None:
        """计算块哈希"""
        if not self.chunk_hash:
            hash_obj = hashlib.sha256()
            hash_obj.update(self.data)
            self.chunk_hash = hash_obj.hexdigest()

    def write_to_temp_file(self) -> str:
        """
        将块写入临时文件

        Returns:
            临时文件路径
        """
        fd, path = tempfile.mkstemp(prefix=f"binary_chunk_{self.index}_", suffix=".bin")
        with os.fdopen(fd, "wb") as f:
            f.write(self.data)
        return path

    def get_info(self) -> Dict[str, Any]:
        """
        获取块信息

        Returns:
            块信息字典
        """
        return {
            "index": self.index,
            "offset": self.offset,
            "size": len(self.data),
            "total_chunks": self.total_chunks,
            "file_size": self.file_size,
            "hash": self.chunk_hash,
        }


class LargeBinaryProcessor:
    """大型二进制文件处理器"""

    def __init__(
        self,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        max_workers: int = None,
        use_processes: bool = False,
        temp_dir: Optional[str] = None,
    ):
        """
        初始化处理器

        Args:
            chunk_size: 分块大小（字节）
            max_workers: 最大工作线程/进程数
            use_processes: 是否使用多进程（而非多线程）
            temp_dir: 临时文件目录
        """
        self.chunk_size = chunk_size
        self.max_workers = max_workers or min(32, (os.cpu_count() or 1) + 4)
        self.use_processes = use_processes
        self.temp_dir = temp_dir

        # 性能统计
        self.stats = {
            "processed_files": 0,
            "processed_chunks": 0,
            "extracted_features": 0,
            "total_size": 0,
            "processing_time": 0.0,
        }

    def _get_executor(self) -> Any:
        """
        获取执行器

        Returns:
            线程池或进程池执行器
        """
        if self.use_processes:
            return ProcessPoolExecutor(max_workers=self.max_workers)
        return ThreadPoolExecutor(max_workers=self.max_workers)

    def _chunk_binary_file(self, file_path: str) -> Iterator[BinaryChunk]:
        """
        将二进制文件分块

        Args:
            file_path: 文件路径

        Yields:
            二进制文件分块
        """
        file_size = os.path.getsize(file_path)
        total_chunks = (file_size + self.chunk_size - 1) // self.chunk_size

        with open(file_path, "rb") as f:
            chunk_index = 0
            offset = 0

            while offset < file_size:
                # 读取一个块
                data = f.read(self.chunk_size)
                if not data:
                    break

                # 创建块对象
                chunk = BinaryChunk(
                    data=data,
                    offset=offset,
                    index=chunk_index,
                    total_chunks=total_chunks,
                    file_size=file_size,
                    file_path=file_path,
                )

                yield chunk

                # 更新计数器
                chunk_index += 1
                offset += len(data)

    def _process_chunk(
        self,
        chunk: BinaryChunk,
        extractor: BinaryFeatureExtractor,
        feature_types: Optional[List[FeatureType]] = None,
    ) -> List[BinaryFeature]:
        """
        处理单个分块

        Args:
            chunk: 二进制分块
            extractor: 特征提取器
            feature_types: 要提取的特征类型

        Returns:
            提取的特征列表
        """
        # 创建临时文件
        temp_path = chunk.write_to_temp_file()
        try:
            # 设置二进制文件
            extractor.set_binary(temp_path)

            # 提取特征
            feature_set = extractor.extract_features(feature_types)

            # 更新特征的元数据
            for feature in feature_set.features:
                # 添加分块信息
                feature.metadata["chunk"] = chunk.get_info()

                # 更新特征偏移（如果有）
                if "offset" in feature.metadata:
                    feature.metadata["original_offset"] = feature.metadata["offset"]
                    feature.metadata["offset"] = feature.metadata["offset"] + chunk.offset

            return feature_set.features

        finally:
            # 删除临时文件
            try:
                os.unlink(temp_path)
            except Exception as e:
                logger.warning(f"删除临时文件失败: {e}")

    def _merge_features(self, features_lists: List[List[BinaryFeature]]) -> List[BinaryFeature]:
        """
        合并多个特征列表

        Args:
            features_lists: 特征列表的列表

        Returns:
            合并后的特征列表
        """
        # 使用字典去重
        feature_dict = {}

        for features in features_lists:
            for feature in features:
                # 使用特征类型和名称作为键
                key = (feature.feature_type, feature.name)

                # 如果特征已存在，检查是否需要更新
                if key in feature_dict:
                    existing = feature_dict[key]

                    # 对于某些类型的特征，合并值
                    if feature.feature_type in ["string", "function", "symbol"]:
                        # 避免重复
                        if feature.value != existing.value:
                            feature_dict[key] = feature
                    elif feature.feature_type == "import":
                        # 保留所有导入
                        import_key = (feature.feature_type, feature.name, feature.value)
                        feature_dict[import_key] = feature
                else:
                    feature_dict[key] = feature

        # 返回去重后的特征列表
        return list(feature_dict.values())

    def process_binary(
        self, binary_path: str, feature_types: Optional[List[FeatureType]] = None
    ) -> BinaryFeatureSet:
        """
        处理大型二进制文件

        Args:
            binary_path: 二进制文件路径
            feature_types: 要提取的特征类型

        Returns:
            二进制特征集
        """
        start_time = time.time()

        # 检查文件是否存在
        if not os.path.exists(binary_path):
            raise FileNotFoundError(f"文件不存在: {binary_path}")

        # 检查文件大小
        file_size = os.path.getsize(binary_path)
        if file_size == 0:
            raise ValueError(f"空文件: {binary_path}")

        # 更新统计信息
        self.stats["processed_files"] += 1
        self.stats["total_size"] += file_size

        # 创建特征提取器
        extractor = BinaryFeatureExtractor(temp_dir=self.temp_dir)

        # 确定是否需要分块处理
        if file_size <= self.chunk_size:
            # 小文件直接处理
            logger.info(f"直接处理小文件: {binary_path} ({file_size} 字节)")
            extractor.set_binary(binary_path)
            result = extractor.extract_features(feature_types)

            # 更新统计信息
            self.stats["processed_chunks"] += 1
            self.stats["extracted_features"] += len(result.features)
            self.stats["processing_time"] += time.time() - start_time

            return result

        # 大文件分块处理
        logger.info(
            f"分块处理大文件: {binary_path} ({file_size} 字节，分块大小: {self.chunk_size} 字节)"
        )

        # 创建基本特征集
        result = BinaryFeatureSet.create(binary_path)

        # 分块并并行处理
        chunk_results = []

        with self._get_executor() as executor:
            # 提交处理任务
            future_to_chunk = {}

            for chunk in self._chunk_binary_file(binary_path):
                # 创建本地提取器（避免线程安全问题）
                local_extractor = BinaryFeatureExtractor(temp_dir=self.temp_dir)

                # 提交任务
                future = executor.submit(self._process_chunk, chunk, local_extractor, feature_types)

                future_to_chunk[future] = chunk

            # 收集结果
            for future in future_to_chunk:
                try:
                    features = future.result()
                    chunk_results.append(features)

                    # 更新统计信息
                    self.stats["processed_chunks"] += 1
                    self.stats["extracted_features"] += len(features)

                    # 显示进度
                    chunk = future_to_chunk[future]
                    progress = (chunk.index + 1) / chunk.total_chunks * 100
                    logger.debug(
                        f"处理分块 {chunk.index + 1}/{chunk.total_chunks} 完成 ({progress:.1f}%)"
                    )

                except Exception as e:
                    chunk = future_to_chunk[future]
                    logger.error(f"处理分块 {chunk.index} 失败: {e}")

        # 合并特征
        merged_features = self._merge_features(chunk_results)
        result.features = merged_features

        # 更新统计信息
        self.stats["processing_time"] += time.time() - start_time

        logger.info(
            f"大文件处理完成: {binary_path}，提取了 {len(merged_features)} 个特征，耗时 {time.time() - start_time:.2f} 秒"
        )

        return result

    def get_stats(self) -> Dict[str, Any]:
        """
        获取性能统计信息

        Returns:
            统计信息字典
        """
        stats = self.stats.copy()

        # 添加额外计算的指标
        if stats["processed_files"] > 0:
            stats["avg_file_size"] = stats["total_size"] / stats["processed_files"]
        else:
            stats["avg_file_size"] = 0

        if stats["processed_chunks"] > 0:
            stats["avg_features_per_chunk"] = (
                stats["extracted_features"] / stats["processed_chunks"]
            )
        else:
            stats["avg_features_per_chunk"] = 0

        if stats["processing_time"] > 0:
            stats["processing_speed"] = (
                stats["total_size"] / stats["processing_time"] / (1024 * 1024)
            )  # MB/s
        else:
            stats["processing_speed"] = 0

        return stats

    def clear_stats(self) -> None:
        """清除性能统计信息"""
        self.stats = {
            "processed_files": 0,
            "processed_chunks": 0,
            "extracted_features": 0,
            "total_size": 0,
            "processing_time": 0.0,
        }


# 优化的特征提取函数，用于批量处理
def batch_process_binaries(
    binary_paths: List[str],
    output_dir: Optional[str] = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    max_workers: int = None,
    use_processes: bool = True,
    feature_types: Optional[List[FeatureType]] = None,
) -> Dict[str, BinaryFeatureSet]:
    """
    批量处理多个二进制文件

    Args:
        binary_paths: 二进制文件路径列表
        output_dir: 输出目录（可选）
        chunk_size: 分块大小（字节）
        max_workers: 最大工作线程/进程数
        use_processes: 是否使用多进程
        feature_types: 要提取的特征类型

    Returns:
        {文件路径: 特征集} 字典
    """
    if not binary_paths:
        return {}

    # 创建处理器
    processor = LargeBinaryProcessor(
        chunk_size=chunk_size,
        max_workers=max_workers,
        use_processes=use_processes,
        temp_dir=output_dir,
    )

    # 处理每个文件
    results = {}

    for binary_path in binary_paths:
        try:
            # 处理二进制文件
            feature_set = processor.process_binary(binary_path, feature_types)
            results[binary_path] = feature_set

            # 如果指定了输出目录，保存结果
            if output_dir:
                # 创建输出文件路径
                base_name = os.path.basename(binary_path)
                output_path = os.path.join(output_dir, f"{base_name}.features.json")

                # 保存特征集
                feature_set.save(output_path)
                logger.info(f"已保存特征集到: {output_path}")

        except Exception as e:
            logger.error(f"处理文件失败: {binary_path}, 错误: {e}")

    # 返回统计信息
    logger.info(f"批量处理完成，共处理 {len(results)}/{len(binary_paths)} 个文件")
    logger.info(f"处理性能: {processor.get_stats()}")

    return results


# 流式处理大型二进制文件（适用于超大文件）
def stream_process_binary(
    binary_path: str,
    callback: Callable[[List[BinaryFeature], BinaryChunk], None],
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    feature_types: Optional[List[FeatureType]] = None,
    temp_dir: Optional[str] = None,
) -> int:
    """
    流式处理大型二进制文件，按块处理并回调

    Args:
        binary_path: 二进制文件路径
        callback: 处理回调函数，接收(特征列表, 块)参数
        chunk_size: 分块大小（字节）
        feature_types: 要提取的特征类型
        temp_dir: 临时目录

    Returns:
        处理的块数
    """
    if not os.path.exists(binary_path):
        raise FileNotFoundError(f"文件不存在: {binary_path}")

    # 创建处理器
    processor = LargeBinaryProcessor(
        chunk_size=chunk_size,
        max_workers=1,  # 流式处理只使用单线程
        use_processes=False,
        temp_dir=temp_dir,
    )

    # 创建提取器
    extractor = BinaryFeatureExtractor(temp_dir=temp_dir)

    # 逐块处理
    processed_chunks = 0

    for chunk in processor._chunk_binary_file(binary_path):
        try:
            # 处理块
            features = processor._process_chunk(chunk, extractor, feature_types)

            # 调用回调函数
            callback(features, chunk)

            # 更新计数
            processed_chunks += 1

        except Exception as e:
            logger.error(f"处理分块 {chunk.index} 失败: {e}")

    return processed_chunks
