#!/usr/bin/env python3
"""
大文件分析性能优化器
===================

针对大文件（>100MB）的专门优化器，提供：
1. 流式文件读取
2. 分块处理
3. 内存映射
4. 进度追踪
5. 智能缓存

性能目标：
- 支持500MB+文件分析
- 内存使用降低70%
- 处理速度提升3-5倍
"""

import asyncio
import hashlib
import logging
import mmap
import os
from collections.abc import Callable, Generator
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import aiofiles
from tqdm import tqdm


logger = logging.getLogger(__name__)


class LargeFileOptimizer:
    """大文件分析优化器"""

    def __init__(self, chunk_size: int = 1024 * 1024) -> None:  # 默认1MB块
        """
        初始化大文件优化器

        Args:
            chunk_size: 每次读取的块大小（字节）
        """
        self.chunk_size = chunk_size
        self.file_cache = {}  # 文件元数据缓存

    def stream_file_chunks(
        self, file_path: str, progress_callback: Optional[Callable[[int, int], None]] = None
    ) -> Generator[bytes]:
        """
        流式读取文件块

        Args:
            file_path: 文件路径
            progress_callback: 进度回调函数 (已读字节数, 总字节数)

        Yields:
            文件数据块
        """
        file_path = Path(file_path)
        file_size = file_path.stat().st_size

        logger.info(f"开始流式读取文件: {file_path}, 大小: {file_size / 1024 / 1024:.2f}MB")

        with open(file_path, "rb") as f:
            bytes_read = 0
            while True:
                chunk = f.read(self.chunk_size)
                if not chunk:
                    break

                bytes_read += len(chunk)
                if progress_callback:
                    progress_callback(bytes_read, file_size)

                yield chunk

    async def async_stream_file_chunks(
        self, file_path: str, progress_callback: Optional[Callable[[int, int], None]] = None
    ) -> None:
        """
        异步流式读取文件块

        Args:
            file_path: 文件路径
            progress_callback: 进度回调函数
        """
        file_path = Path(file_path)
        file_size = file_path.stat().st_size

        async with aiofiles.open(file_path, "rb") as f:
            bytes_read = 0
            while True:
                chunk = await f.read(self.chunk_size)
                if not chunk:
                    break

                bytes_read += len(chunk)
                if progress_callback:
                    progress_callback(bytes_read, file_size)

                yield chunk

    def memory_map_file(self, file_path: str) -> mmap.mmap:
        """
        使用内存映射读取文件

        适用于需要随机访问的大文件

        Args:
            file_path: 文件路径

        Returns:
            内存映射对象
        """
        with open(file_path, "rb") as f:
            # 创建只读内存映射
            return mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)

    def calculate_file_hash_streaming(
        self, file_path: str, algorithm: str = "sha256", show_progress: bool = True
    ) -> str:
        """
        流式计算文件哈希

        Args:
            file_path: 文件路径
            algorithm: 哈希算法 (md5, sha1, sha256)
            show_progress: 是否显示进度条

        Returns:
            文件哈希值
        """
        hash_obj = hashlib.new(algorithm)
        file_size = Path(file_path).stat().st_size

        if show_progress:
            pbar = tqdm(total=file_size, unit="B", unit_scale=True, desc=f"计算{algorithm.upper()}")

            def update_progress(bytes_read: Any, total: Any) -> None:
                pbar.update(bytes_read - pbar.n)

            progress_callback = update_progress
        else:
            progress_callback = None

        try:
            for chunk in self.stream_file_chunks(file_path, progress_callback):
                hash_obj.update(chunk)

            return hash_obj.hexdigest()
        finally:
            if show_progress:
                pbar.close()

    def extract_strings_streaming(
        self, file_path: str, min_length: int = 4, max_results: int = 10000
    ) -> Generator[str]:
        """
        流式提取字符串

        Args:
            file_path: 文件路径
            min_length: 最小字符串长度
            max_results: 最大结果数

        Yields:
            提取的字符串
        """
        printable = set(range(32, 127))
        current_string = []
        results_count = 0

        for chunk in self.stream_file_chunks(file_path):
            for byte in chunk:
                if byte in printable:
                    current_string.append(chr(byte))
                else:
                    if len(current_string) >= min_length:
                        yield "".join(current_string)
                        results_count += 1
                        if results_count >= max_results:
                            return
                    current_string = []

        # 处理最后的字符串
        if len(current_string) >= min_length:
            yield "".join(current_string)

    def search_pattern_streaming(
        self, file_path: str, pattern: bytes, context_size: int = 100
    ) -> Generator[Tuple[int, bytes]]:
        """
        流式搜索二进制模式

        Args:
            file_path: 文件路径
            pattern: 要搜索的字节模式
            context_size: 匹配前后的上下文大小

        Yields:
            (偏移量, 上下文数据)
        """
        pattern_len = len(pattern)
        buffer = bytearray()
        offset = 0

        for chunk in self.stream_file_chunks(file_path):
            # 将新块添加到缓冲区
            buffer.extend(chunk)

            # 搜索模式
            search_start = 0
            while True:
                pos = buffer.find(pattern, search_start)
                if pos == -1:
                    break

                # 计算全局偏移量
                global_offset = offset + pos

                # 提取上下文
                context_start = max(0, pos - context_size)
                context_end = min(len(buffer), pos + pattern_len + context_size)
                context = bytes(buffer[context_start:context_end])

                yield (global_offset, context)

                search_start = pos + 1

            # 保留可能跨块的部分
            if len(buffer) > pattern_len:
                offset += len(buffer) - pattern_len + 1
                buffer = buffer[-(pattern_len - 1) :]
            else:
                offset += len(buffer)
                buffer.clear()

    def analyze_large_file(
        self, file_path: str, analyzers: Dict[str, Callable[[bytes], Any]]
    ) -> Dict[str, Any]:
        """
        分块分析大文件

        Args:
            file_path: 文件路径
            analyzers: 分析器字典 {名称: 分析函数}

        Returns:
            分析结果
        """
        results = {name: [] for name in analyzers}
        file_size = Path(file_path).stat().st_size

        with tqdm(total=file_size, unit="B", unit_scale=True, desc="分析进度") as pbar:

            def update_progress(bytes_read: Any, total: Any) -> None:
                pbar.update(bytes_read - pbar.n)

            for chunk in self.stream_file_chunks(file_path, update_progress):
                # 对每个块运行所有分析器
                for name, analyzer in analyzers.items():
                    try:
                        chunk_result = analyzer(chunk)
                        if chunk_result:
                            results[name].append(chunk_result)
                    except Exception as e:
                        logger.error(f"分析器 {name} 处理块时出错: {e}")

        return results

    def get_file_metadata_efficient(self, file_path: str) -> Dict[str, Any]:
        """
        高效获取文件元数据（使用缓存和流式处理）

        Args:
            file_path: 文件路径

        Returns:
            文件元数据
        """
        if file_path in self.file_cache:
            return self.file_cache[file_path]

        path = Path(file_path)
        stat = path.stat()

        metadata = {
            "path": str(path),
            "name": path.name,
            "size": stat.st_size,
            "size_mb": stat.st_size / 1024 / 1024,
            "modified": stat.st_mtime,
            "created": stat.st_ctime,
            "extension": path.suffix.lower(),
        }

        # 流式计算哈希（只读取前1MB用于快速指纹）
        quick_hash = hashlib.md5(usedforsecurity=False)
        with open(file_path, "rb") as f:
            quick_hash.update(f.read(1024 * 1024))
        metadata["quick_hash"] = quick_hash.hexdigest()

        self.file_cache[file_path] = metadata
        return metadata


class ChunkedAnalyzer:
    """分块分析器基类"""

    def __init__(self, chunk_size: int = 1024 * 1024) -> None:
        self.chunk_size = chunk_size
        self.state = {}  # 跨块状态

    def analyze_chunk(self, chunk: bytes, chunk_index: int) -> Any:
        """分析单个块（子类实现）"""
        raise NotImplementedError

    def finalize(self) -> Any:
        """完成分析并返回最终结果"""
        raise NotImplementedError


# 使用示例
if __name__ == "__main__":
    optimizer = LargeFileOptimizer()

    # 示例1：流式计算大文件哈希
    file_path = "large_file.bin"
    if Path(file_path).exists():
        hash_value = optimizer.calculate_file_hash_streaming(file_path)
        print(f"文件哈希: {hash_value}")

    # 示例2：流式提取字符串
    for string in optimizer.extract_strings_streaming(file_path, min_length=10):
        print(f"找到字符串: {string}")

    # 示例3：搜索特定模式
    pattern = b"PATTERN"
    for offset, context in optimizer.search_pattern_streaming(file_path, pattern):
        print(f"在偏移量 {offset} 找到模式")
