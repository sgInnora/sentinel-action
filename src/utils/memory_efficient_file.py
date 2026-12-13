#!/usr/bin/env python3
"""
内存高效的文件处理模块

提供大文件处理的内存优化方案，包括：
- 流式文件读写
- 内存映射文件访问
- 分块处理大文件
- 智能缓冲区管理
"""

import contextlib
import hashlib
import json
import logging
import mmap
import os
import shutil
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, BinaryIO, Dict, List, Optional, Union


logger = logging.getLogger(__name__)


class MemoryEfficientFileHandler:
    """内存高效的文件处理器"""

    # 默认缓冲区大小
    DEFAULT_BUFFER_SIZE = 8 * 1024 * 1024  # 8MB
    # 大文件阈值
    LARGE_FILE_THRESHOLD = 50 * 1024 * 1024  # 50MB
    # 内存映射阈值
    MMAP_THRESHOLD = 100 * 1024 * 1024  # 100MB

    def __init__(self, buffer_size: int = None, auto_detect: bool = True) -> None:
        """
        初始化文件处理器

        Args:
            buffer_size: 缓冲区大小，None则使用默认值
            auto_detect: 是否自动检测最佳处理方式
        """
        self.buffer_size = buffer_size or self.DEFAULT_BUFFER_SIZE
        self.auto_detect = auto_detect

    def compute_file_hash_streaming(
        self, file_path: str, algorithm: str = "sha256"
    ) -> Optional[str]:
        """
        使用流式处理计算文件哈希

        Args:
            file_path: 文件路径
            algorithm: 哈希算法

        Returns:
            文件哈希值
        """
        try:
            hash_func = getattr(hashlib, algorithm)()

            with open(file_path, "rb") as f:
                for chunk in self._read_chunks(f):
                    hash_func.update(chunk)

            return hash_func.hexdigest()

        except Exception as e:
            logger.error(f"计算文件哈希失败 {file_path}: {e}")
            return None

    def _read_chunks(self, file_obj: BinaryIO, chunk_size: int = None) -> Iterator[bytes]:
        """
        分块读取文件

        Args:
            file_obj: 文件对象
            chunk_size: 块大小

        Yields:
            文件块
        """
        chunk_size = chunk_size or self.buffer_size

        while True:
            chunk = file_obj.read(chunk_size)
            if not chunk:
                break
            yield chunk

    @contextlib.contextmanager
    def memory_mapped_file(self, file_path: str, mode: str = "r") -> None:
        """
        使用内存映射访问文件

        Args:
            file_path: 文件路径
            mode: 访问模式 ('r'=只读, 'w'=读写)

        Yields:
            内存映射对象
        """
        file_size = os.path.getsize(file_path)

        # 对于小文件，不使用内存映射
        if file_size < self.MMAP_THRESHOLD:
            logger.debug(f"文件 {file_path} 太小，不使用内存映射")
            with open(file_path, "rb" if mode == "r" else "r+b") as f:
                yield f.read()
            return

        access_mode = mmap.ACCESS_READ if mode == "r" else mmap.ACCESS_WRITE

        with open(file_path, "rb" if mode == "r" else "r+b") as f:
            with mmap.mmap(f.fileno(), 0, access=access_mode) as m:
                yield m

    def process_large_file(
        self,
        file_path: str,
        processor: Callable[[bytes], Any],
        result_aggregator: Callable[[List[Any]], Any] = None,
    ) -> Any:
        """
        处理大文件

        Args:
            file_path: 文件路径
            processor: 处理函数，接收文件块并返回结果
            result_aggregator: 结果聚合函数

        Returns:
            处理结果
        """
        results = []

        try:
            file_size = os.path.getsize(file_path)

            # 智能选择处理方式
            if self.auto_detect and file_size > self.MMAP_THRESHOLD:
                # 使用内存映射
                logger.info(f"使用内存映射处理大文件: {file_path} ({file_size} bytes)")
                with self.memory_mapped_file(file_path) as mmap_obj:
                    # 分块处理内存映射
                    for i in range(0, len(mmap_obj), self.buffer_size):
                        chunk = mmap_obj[i : i + self.buffer_size]
                        result = processor(chunk)
                        if result is not None:
                            results.append(result)
            else:
                # 使用流式处理
                logger.info(f"使用流式处理文件: {file_path} ({file_size} bytes)")
                with open(file_path, "rb") as f:
                    for chunk in self._read_chunks(f):
                        result = processor(chunk)
                        if result is not None:
                            results.append(result)

            # 聚合结果
            if result_aggregator:
                return result_aggregator(results)
            return results

        except Exception as e:
            logger.error(f"处理大文件失败 {file_path}: {e}")
            raise

    def copy_large_file(
        self, src_path: str, dst_path: str, progress_callback: Callable[[int, int], None] = None
    ) -> bool:
        """
        复制大文件（内存高效）

        Args:
            src_path: 源文件路径
            dst_path: 目标文件路径
            progress_callback: 进度回调函数 (copied_bytes, total_bytes)

        Returns:
            是否成功
        """
        try:
            # 确保目标目录存在
            os.makedirs(os.path.dirname(dst_path), exist_ok=True)

            file_size = os.path.getsize(src_path)
            copied_bytes = 0

            # 使用临时文件避免部分写入
            with tempfile.NamedTemporaryFile(
                dir=os.path.dirname(dst_path), delete=False
            ) as tmp_file:
                tmp_path = tmp_file.name

                with open(src_path, "rb") as src:
                    for chunk in self._read_chunks(src):
                        tmp_file.write(chunk)
                        copied_bytes += len(chunk)

                        if progress_callback:
                            progress_callback(copied_bytes, file_size)

            # 原子移动
            shutil.move(tmp_path, dst_path)
            return True

        except Exception as e:
            logger.error(f"复制大文件失败 {src_path} -> {dst_path}: {e}")
            # 清理临时文件
            if "tmp_path" in locals() and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except Exception:
                    pass
            return False

    def stream_json_file(self, file_path: str) -> Iterator[Dict[str, Any]]:
        """
        流式读取JSON文件（支持JSON Lines格式）

        Args:
            file_path: JSON文件路径

        Yields:
            JSON对象
        """
        try:
            with open(file_path, encoding="utf-8") as f:
                # 尝试读取为JSON Lines格式
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            yield json.loads(line)
                        except json.JSONDecodeError:
                            # 不是JSON Lines格式，尝试作为单个JSON处理
                            f.seek(0)
                            yield json.load(f)
                            break

        except Exception as e:
            logger.error(f"流式读取JSON文件失败 {file_path}: {e}")
            raise

    def write_json_streaming(
        self, file_path: str, data_iterator: Iterator[Dict[str, Any]], as_json_lines: bool = True
    ) -> bool:
        """
        流式写入JSON文件

        Args:
            file_path: 文件路径
            data_iterator: 数据迭代器
            as_json_lines: 是否写为JSON Lines格式

        Returns:
            是否成功
        """
        try:
            # 确保目录存在
            os.makedirs(os.path.dirname(file_path), exist_ok=True)

            # 使用临时文件
            with tempfile.NamedTemporaryFile(
                mode="w", dir=os.path.dirname(file_path), delete=False, encoding="utf-8"
            ) as tmp_file:
                tmp_path = tmp_file.name

                if as_json_lines:
                    # JSON Lines格式
                    for item in data_iterator:
                        json.dump(item, tmp_file, ensure_ascii=False)
                        tmp_file.write("\n")
                else:
                    # 标准JSON格式（数组）
                    tmp_file.write("[")
                    first = True
                    for item in data_iterator:
                        if not first:
                            tmp_file.write(",")
                        json.dump(item, tmp_file, ensure_ascii=False)
                        first = False
                    tmp_file.write("]")

            # 原子移动
            shutil.move(tmp_path, file_path)
            return True

        except Exception as e:
            logger.error(f"流式写入JSON文件失败 {file_path}: {e}")
            # 清理临时文件
            if "tmp_path" in locals() and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except Exception:
                    pass
            return False

    def split_large_file(
        self, file_path: str, max_chunk_size: int, output_dir: str = None
    ) -> List[str]:
        """
        分割大文件

        Args:
            file_path: 文件路径
            max_chunk_size: 最大块大小
            output_dir: 输出目录

        Returns:
            分割后的文件路径列表
        """
        if output_dir is None:
            output_dir = os.path.dirname(file_path)

        os.makedirs(output_dir, exist_ok=True)

        base_name = os.path.basename(file_path)
        chunk_paths = []

        try:
            with open(file_path, "rb") as src:
                chunk_num = 0

                while True:
                    chunk_path = os.path.join(output_dir, f"{base_name}.part{chunk_num:04d}")

                    bytes_written = 0
                    with open(chunk_path, "wb") as dst:
                        for chunk in self._read_chunks(src, min(self.buffer_size, max_chunk_size)):
                            if bytes_written + len(chunk) > max_chunk_size:
                                # 写入部分块
                                remaining = max_chunk_size - bytes_written
                                dst.write(chunk[:remaining])
                                # 将剩余部分放回
                                src.seek(src.tell() - len(chunk) + remaining)
                                break
                            else:
                                dst.write(chunk)
                                bytes_written += len(chunk)

                    if bytes_written == 0:
                        # 没有数据写入，删除空文件
                        os.remove(chunk_path)
                        break

                    chunk_paths.append(chunk_path)
                    chunk_num += 1

            return chunk_paths

        except Exception as e:
            logger.error(f"分割文件失败 {file_path}: {e}")
            # 清理已创建的文件
            for path in chunk_paths:
                if os.path.exists(path):
                    try:
                        os.remove(path)
                    except Exception:
                        pass
            raise

    def merge_file_chunks(
        self, chunk_paths: List[str], output_path: str, delete_chunks: bool = False
    ) -> bool:
        """
        合并文件块

        Args:
            chunk_paths: 文件块路径列表
            output_path: 输出文件路径
            delete_chunks: 是否删除原始块

        Returns:
            是否成功
        """
        try:
            # 确保目录存在
            os.makedirs(os.path.dirname(output_path), exist_ok=True)

            # 使用临时文件
            with tempfile.NamedTemporaryFile(
                dir=os.path.dirname(output_path), delete=False
            ) as tmp_file:
                tmp_path = tmp_file.name

                for chunk_path in chunk_paths:
                    if not os.path.exists(chunk_path):
                        raise FileNotFoundError(f"文件块不存在: {chunk_path}")

                    with open(chunk_path, "rb") as chunk_file:
                        shutil.copyfileobj(chunk_file, tmp_file, length=self.buffer_size)

            # 原子移动
            shutil.move(tmp_path, output_path)

            # 删除块文件
            if delete_chunks:
                for chunk_path in chunk_paths:
                    try:
                        os.remove(chunk_path)
                    except Exception as e:
                        logger.warning(f"删除块文件失败 {chunk_path}: {e}")

            return True

        except Exception as e:
            logger.error(f"合并文件块失败 -> {output_path}: {e}")
            # 清理临时文件
            if "tmp_path" in locals() and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except Exception:
                    pass
            return False


# 便捷函数
_default_handler = MemoryEfficientFileHandler()


def compute_file_hash_efficient(file_path: str, algorithm: str = "sha256") -> Optional[str]:
    """计算文件哈希（内存高效）"""
    return _default_handler.compute_file_hash_streaming(file_path, algorithm)


def copy_large_file_efficient(src: str, dst: str, progress_callback: Callable = None) -> bool:
    """复制大文件（内存高效）"""
    return _default_handler.copy_large_file(src, dst, progress_callback)


def process_large_file_efficient(
    file_path: str, processor: Callable, aggregator: Callable = None
) -> Any:
    """处理大文件（内存高效）"""
    return _default_handler.process_large_file(file_path, processor, aggregator)
