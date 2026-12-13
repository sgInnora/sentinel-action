#!/usr/bin/env python3
"""
文件工具模块

提供文件操作的辅助函数，包括文件检查、哈希计算、安全文件读写等。
"""

import hashlib
import json
import logging
import os
import pickle
import re
import shutil
import stat
import tempfile
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, BinaryIO, Dict, List, Optional, TextIO, Tuple, Union
from urllib.parse import urlparse

import requests

from src.utils.safe_extract import safe_extract_zip


# 设置日志记录器
logger = logging.getLogger("sentinel.file_utils")


def is_valid_file(file_path: str, min_size: int = 0, check_readable: bool = True) -> bool:
    """
    检查文件是否有效

    Args:
        file_path: 文件路径
        min_size: 最小文件大小（字节）
        check_readable: 是否检查文件可读性

    Returns:
        文件是否有效
    """
    try:
        # 检查文件是否存在
        if not os.path.exists(file_path):
            return False

        # 检查是否为文件（非目录）
        if not os.path.isfile(file_path):
            return False

        # 检查大小
        if min_size > 0 and os.path.getsize(file_path) < min_size:
            return False

        # 检查可读性
        if check_readable:
            with open(file_path, "rb") as f:
                # 尝试读取头部，检查可读性
                f.read(1)

        return True

    except Exception as e:
        logger.debug(f"文件有效性检查失败 {file_path}: {e!s}")
        return False


def compute_file_hash(
    file_path: str, algorithm: str = "md5", chunk_size: int = 8192
) -> Optional[str]:
    """
    计算文件哈希值

    Args:
        file_path: 文件路径
        algorithm: 哈希算法，支持 md5, sha1, sha256
        chunk_size: 分块读取大小

    Returns:
        文件哈希值，如果计算失败则返回None
    """
    try:
        # 选择哈希算法
        hash_func = {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256}.get(
            algorithm.lower()
        )

        if not hash_func:
            logger.error(f"不支持的哈希算法: {algorithm}")
            return None

        # 计算哈希
        hasher = hash_func()

        with open(file_path, "rb") as f:
            # 分块读取文件
            chunk = f.read(chunk_size)
            while chunk:
                hasher.update(chunk)
                chunk = f.read(chunk_size)

        return hasher.hexdigest()

    except Exception as e:
        logger.error(f"计算文件哈希失败 {file_path}: {e!s}")
        return None


def get_file_info(file_path: str) -> Dict[str, Any]:
    """
    获取文件详细信息

    Args:
        file_path: 文件路径

    Returns:
        文件信息字典
    """
    try:
        stat_info = os.stat(file_path)

        # 基本文件信息
        info = {
            "path": file_path,
            "name": os.path.basename(file_path),
            "directory": os.path.dirname(file_path),
            "extension": os.path.splitext(file_path)[1],
            "size": stat_info.st_size,
            "size_human": format_size(stat_info.st_size),
            "created": datetime.fromtimestamp(stat_info.st_ctime).isoformat(),
            "modified": datetime.fromtimestamp(stat_info.st_mtime).isoformat(),
            "accessed": datetime.fromtimestamp(stat_info.st_atime).isoformat(),
            "permissions": stat_info.st_mode,
            "permissions_octal": oct(stat.S_IMODE(stat_info.st_mode)),
            "is_symlink": os.path.islink(file_path),
            "uid": stat_info.st_uid,
            "gid": stat_info.st_gid,
        }

        # 尝试添加MIME类型
        try:
            import magic

            info["mime_type"] = magic.from_file(file_path, mime=True)
        except Exception:
            # 如果python-magic不可用，尝试基于扩展名猜测
            import mimetypes

            mime_type, _ = mimetypes.guess_type(file_path)
            info["mime_type"] = mime_type or "application/octet-stream"

        # 对于文本文件，检测编码
        if info["mime_type"] and info["mime_type"].startswith("text/"):
            try:
                import chardet

                with open(file_path, "rb") as f:
                    result = chardet.detect(f.read(1024))
                info["encoding"] = result["encoding"]
                info["encoding_confidence"] = result["confidence"]
            except Exception:
                pass

        return info

    except Exception as e:
        logger.error(f"获取文件信息失败 {file_path}: {e!s}")
        return {"path": file_path, "error": str(e)}


def format_size(size_bytes: int) -> str:
    """
    格式化文件大小

    Args:
        size_bytes: 文件大小（字节）

    Returns:
        人类可读的文件大小字符串
    """
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    if size_bytes < 1024 * 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.1f} MB"
    return f"{size_bytes / (1024 * 1024 * 1024):.2f} GB"


def ensure_directory(directory_path: str) -> bool:
    """
    确保目录存在，如果不存在则创建

    Args:
        directory_path: 目录路径

    Returns:
        是否成功确保目录存在
    """
    try:
        os.makedirs(directory_path, exist_ok=True)
        return True
    except Exception as e:
        logger.error(f"创建目录失败 {directory_path}: {e!s}")
        return False


def safe_remove(file_path: str) -> bool:
    """
    安全删除文件

    Args:
        file_path: 文件路径

    Returns:
        是否成功删除
    """
    try:
        if os.path.exists(file_path):
            os.remove(file_path)
        return True
    except Exception as e:
        logger.error(f"删除文件失败 {file_path}: {e!s}")
        return False


def safe_rename(src_path: str, dst_path: str, overwrite: bool = False) -> bool:
    """
    安全重命名/移动文件

    Args:
        src_path: 源文件路径
        dst_path: 目标文件路径
        overwrite: 如果目标文件存在，是否覆盖

    Returns:
        是否成功重命名
    """
    try:
        # 检查源文件是否存在
        if not os.path.exists(src_path):
            logger.error(f"源文件不存在: {src_path}")
            return False

        # 检查目标文件是否存在
        if os.path.exists(dst_path):
            if overwrite:
                os.remove(dst_path)
            else:
                logger.error(f"目标文件已存在: {dst_path}")
                return False

        # 确保目标目录存在
        dst_dir = os.path.dirname(dst_path)
        ensure_directory(dst_dir)

        # 重命名文件
        os.rename(src_path, dst_path)
        return True

    except Exception as e:
        logger.error(f"重命名文件失败 {src_path} -> {dst_path}: {e!s}")
        return False


def safe_copy(src_path: str, dst_path: str, overwrite: bool = False) -> bool:
    """
    安全复制文件

    Args:
        src_path: 源文件路径
        dst_path: 目标文件路径
        overwrite: 如果目标文件存在，是否覆盖

    Returns:
        是否成功复制
    """
    try:
        # 检查源文件是否存在
        if not os.path.exists(src_path):
            logger.error(f"源文件不存在: {src_path}")
            return False

        # 检查目标文件是否存在
        if os.path.exists(dst_path):
            if overwrite:
                os.remove(dst_path)
            else:
                logger.error(f"目标文件已存在: {dst_path}")
                return False

        # 确保目标目录存在
        dst_dir = os.path.dirname(dst_path)
        ensure_directory(dst_dir)

        # 复制文件
        shutil.copy2(src_path, dst_path)
        return True

    except Exception as e:
        logger.error(f"复制文件失败 {src_path} -> {dst_path}: {e!s}")
        return False


def find_files(
    directory: str, pattern: str = "*", recursive: bool = True, include_dirs: bool = False
) -> List[str]:
    """
    查找符合模式的文件

    Args:
        directory: 目录路径
        pattern: 文件模式 (使用glob语法)
        recursive: 是否递归搜索
        include_dirs: 是否包含目录

    Returns:
        符合条件的文件路径列表
    """
    try:
        import glob

        # 构建搜索路径
        if recursive:
            search_pattern = os.path.join(directory, "**", pattern)
        else:
            search_pattern = os.path.join(directory, pattern)

        # 执行搜索
        matches = glob.glob(search_pattern, recursive=recursive)

        # 过滤结果
        if not include_dirs:
            matches = [p for p in matches if os.path.isfile(p)]

        return matches

    except Exception as e:
        logger.error(f"查找文件失败 {directory}/{pattern}: {e!s}")
        return []


def read_text_file(file_path: str, encoding: str = "utf-8") -> Optional[str]:
    """
    读取文本文件

    Args:
        file_path: 文件路径
        encoding: 文件编码

    Returns:
        文件内容，如果读取失败则返回None
    """
    try:
        with open(file_path, encoding=encoding) as f:
            return f.read()
    except UnicodeDecodeError:
        # 尝试用不同的编码读取
        try:
            import chardet

            with open(file_path, "rb") as f:
                content = f.read()
                result = chardet.detect(content)

            # 使用检测到的编码再次尝试
            detected_encoding = result["encoding"]
            if detected_encoding:
                with open(file_path, encoding=detected_encoding) as f:
                    return f.read()

            return None
        except Exception:
            return None
    except Exception as e:
        logger.error(f"读取文本文件失败 {file_path}: {e!s}")
        return None


def write_text_file(file_path: str, content: str, encoding: str = "utf-8") -> bool:
    """
    写入文本文件

    Args:
        file_path: 文件路径
        content: 文件内容
        encoding: 文件编码

    Returns:
        是否成功写入
    """
    try:
        # 确保目录存在
        directory = os.path.dirname(file_path)
        ensure_directory(directory)

        # 写入文件
        with open(file_path, "w", encoding=encoding) as f:
            f.write(content)

        return True

    except Exception as e:
        logger.error(f"写入文本文件失败 {file_path}: {e!s}")
        return False


def read_binary_file(file_path: str) -> Optional[bytes]:
    """
    读取二进制文件

    Args:
        file_path: 文件路径

    Returns:
        文件内容，如果读取失败则返回None
    """
    try:
        with open(file_path, "rb") as f:
            return f.read()
    except Exception as e:
        logger.error(f"读取二进制文件失败 {file_path}: {e!s}")
        return None


def write_binary_file(file_path: str, content: bytes) -> bool:
    """
    写入二进制文件

    Args:
        file_path: 文件路径
        content: 文件内容

    Returns:
        是否成功写入
    """
    try:
        # 确保目录存在
        directory = os.path.dirname(file_path)
        ensure_directory(directory)

        # 写入文件
        with open(file_path, "wb") as f:
            f.write(content)

        return True

    except Exception as e:
        logger.error(f"写入二进制文件失败 {file_path}: {e!s}")
        return False


def load_json_file(file_path: str, default: Any = None) -> Any:
    """
    加载JSON文件

    Args:
        file_path: 文件路径
        default: 默认返回值（如果加载失败）

    Returns:
        JSON对象，如果加载失败则返回默认值
    """
    try:
        with open(file_path, encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        logger.error(f"加载JSON文件失败 {file_path}: {e!s}")
        return default


def save_json_file(file_path: str, data: Any, indent: Optional[int] = 2) -> bool:
    """
    保存JSON文件

    Args:
        file_path: 文件路径
        data: 要保存的数据
        indent: 缩进空格数，如果为None则不格式化

    Returns:
        是否成功保存
    """
    try:
        # 确保目录存在
        directory = os.path.dirname(file_path)
        ensure_directory(directory)

        # 安全写入（先写入临时文件，再重命名）
        with tempfile.NamedTemporaryFile(
            "w",
            dir=directory,
            prefix=os.path.basename(file_path) + ".",
            suffix=".tmp",
            delete=False,
            encoding="utf-8",
        ) as f:
            json.dump(data, f, indent=indent, ensure_ascii=False)
            temp_path = f.name

        # 重命名为目标文件
        safe_rename(temp_path, file_path, overwrite=True)
        return True

    except Exception as e:
        logger.error(f"保存JSON文件失败 {file_path}: {e!s}")
        return False


def load_pickle_file(file_path: str, default: Any = None) -> Any:
    """
    加载Pickle文件

    Args:
        file_path: 文件路径
        default: 默认返回值（如果加载失败）

    Returns:
        对象，如果加载失败则返回默认值
    """
    try:
        with open(file_path, "rb") as f:
            return pickle.load(f)
    except Exception as e:
        logger.error(f"加载Pickle文件失败 {file_path}: {e!s}")
        return default


def save_pickle_file(file_path: str, data: Any) -> bool:
    """
    保存Pickle文件

    Args:
        file_path: 文件路径
        data: 要保存的数据

    Returns:
        是否成功保存
    """
    try:
        # 确保目录存在
        directory = os.path.dirname(file_path)
        ensure_directory(directory)

        # 安全写入（先写入临时文件，再重命名）
        with tempfile.NamedTemporaryFile(
            "wb",
            dir=directory,
            prefix=os.path.basename(file_path) + ".",
            suffix=".tmp",
            delete=False,
        ) as f:
            pickle.dump(data, f)
            temp_path = f.name

        # 重命名为目标文件
        safe_rename(temp_path, file_path, overwrite=True)
        return True

    except Exception as e:
        logger.error(f"保存Pickle文件失败 {file_path}: {e!s}")
        return False


def create_unique_filename(
    directory: str,
    prefix: str = "",
    suffix: str = "",
    extension: str = "",
    include_timestamp: bool = True,
) -> str:
    """
    创建唯一文件名

    Args:
        directory: 目录路径
        prefix: 文件名前缀
        suffix: 文件名后缀
        extension: 文件扩展名（不包含点）
        include_timestamp: 是否包含时间戳

    Returns:
        唯一文件路径
    """
    # 确保目录存在
    ensure_directory(directory)

    # 构建文件名
    filename = prefix

    # 添加时间戳
    if include_timestamp:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename += f"{timestamp}_"

    # 添加UUID
    filename += str(uuid.uuid4())[:8]

    # 添加后缀
    if suffix:
        filename += f"_{suffix}"

    # 添加扩展名
    if extension:
        if not extension.startswith("."):
            extension = f".{extension}"
        filename += extension

    # 返回完整路径
    return os.path.join(directory, filename)


def get_file_extension(file_path: str) -> str:
    """
    获取文件扩展名

    Args:
        file_path: 文件路径

    Returns:
        文件扩展名（包含点）
    """
    return os.path.splitext(file_path)[1]


def get_base_name(file_path: str) -> str:
    """
    获取文件基本名（不包含目录和扩展名）

    Args:
        file_path: 文件路径

    Returns:
        文件基本名
    """
    return os.path.splitext(os.path.basename(file_path))[0]


def is_binary_file(file_path: str, sample_size: int = 1024) -> bool:
    """
    检查文件是否为二进制文件

    Args:
        file_path: 文件路径
        sample_size: 采样大小

    Returns:
        是否为二进制文件
    """
    try:
        with open(file_path, "rb") as f:
            # 读取文件头部
            sample = f.read(sample_size)

        # 通常文本文件的字节要么是可打印ASCII，要么是常见的Unicode编码
        # 如果二进制零值比例较高或包含特定控制字符，很可能是二进制文件

        # 统计空字节和控制字符
        control_chars = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10"
        control_char_count = sum(
            sample.count(bytes([char])) for char in range(32) if char not in [9, 10, 13]
        )

        # 比例超过10%的非文本字符，判定为二进制文件
        if control_char_count / len(sample) > 0.1:
            return True

        # 尝试解码为UTF-8，如果失败可能是二进制文件
        try:
            sample.decode("utf-8")
            return False
        except UnicodeDecodeError:
            # 尝试其他常见编码
            try:
                sample.decode("latin-1")
                return False
            except UnicodeDecodeError:
                return True

    except Exception:
        # 默认情况下，错误时假设为二进制
        return True


def split_file(
    file_path: str,
    chunk_size: int = 1024 * 1024,
    output_dir: Optional[str] = None,
    prefix: Optional[str] = None,
) -> List[str]:
    """
    分割大文件

    Args:
        file_path: 文件路径
        chunk_size: 分块大小（字节）
        output_dir: 输出目录，如果为None则使用文件所在目录
        prefix: 输出文件前缀，如果为None则使用原文件名

    Returns:
        分割后的文件路径列表
    """
    try:
        # 确定输出目录
        if output_dir is None:
            output_dir = os.path.dirname(file_path)

        # 确保输出目录存在
        ensure_directory(output_dir)

        # 确定输出文件前缀
        if prefix is None:
            prefix = get_base_name(file_path)

        # 读取和分割文件
        output_files = []
        with open(file_path, "rb") as f:
            chunk_number = 0

            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break

                # 创建分块文件名
                chunk_file = os.path.join(output_dir, f"{prefix}.part{chunk_number:03d}")

                # 写入分块
                with open(chunk_file, "wb") as chunk_f:
                    chunk_f.write(chunk)

                output_files.append(chunk_file)
                chunk_number += 1

        return output_files

    except Exception as e:
        logger.error(f"分割文件失败 {file_path}: {e!s}")
        return []


def merge_files(file_paths: List[str], output_path: str) -> bool:
    """
    合并多个文件

    Args:
        file_paths: 要合并的文件路径列表
        output_path: 输出文件路径

    Returns:
        是否成功合并
    """
    try:
        # 确保输出目录存在
        directory = os.path.dirname(output_path)
        ensure_directory(directory)

        # 合并文件
        with open(output_path, "wb") as outfile:
            for file_path in file_paths:
                if os.path.exists(file_path):
                    with open(file_path, "rb") as infile:
                        shutil.copyfileobj(infile, outfile)

        return True

    except Exception as e:
        logger.error(f"合并文件失败 -> {output_path}: {e!s}")
        return False


def file_age_days(file_path: str) -> Optional[float]:
    """
    获取文件年龄（天数）

    Args:
        file_path: 文件路径

    Returns:
        文件年龄（天数），如果文件不存在则返回None
    """
    try:
        if not os.path.exists(file_path):
            return None

        file_mtime = os.path.getmtime(file_path)
        age_seconds = time.time() - file_mtime
        return age_seconds / 86400  # 转换为天数

    except Exception as e:
        logger.error(f"获取文件年龄失败 {file_path}: {e!s}")
        return None


def clean_old_files(
    directory: str,
    max_age_days: float,
    recursive: bool = False,
    exclude_patterns: Optional[List[str]] = None,
) -> int:
    """
    清理旧文件

    Args:
        directory: 目录路径
        max_age_days: 最大保留天数
        recursive: 是否递归处理子目录
        exclude_patterns: 要排除的文件模式列表

    Returns:
        删除的文件数量
    """
    try:
        exclude_patterns = exclude_patterns or []
        deleted_count = 0

        # 获取目录中的所有文件
        for item in os.listdir(directory):
            item_path = os.path.join(directory, item)

            # 检查是否要排除
            if any(pattern in item for pattern in exclude_patterns):
                continue

            # 处理文件
            if os.path.isfile(item_path):
                age = file_age_days(item_path)
                if age is not None and age > max_age_days:
                    if safe_remove(item_path):
                        deleted_count += 1

            # 递归处理子目录
            elif recursive and os.path.isdir(item_path):
                deleted_count += clean_old_files(
                    item_path, max_age_days, recursive, exclude_patterns
                )

        return deleted_count

    except Exception as e:
        logger.error(f"清理旧文件失败 {directory}: {e!s}")
        return 0


def create_file_backup(file_path: str, backup_dir: Optional[str] = None) -> Optional[str]:
    """
    创建文件备份

    Args:
        file_path: 文件路径
        backup_dir: 备份目录，如果为None则使用file_path所在目录下的backups子目录

    Returns:
        备份文件路径，如果备份失败则返回None
    """
    try:
        if not os.path.exists(file_path):
            logger.error(f"要备份的文件不存在: {file_path}")
            return None

        # 确定备份目录
        if backup_dir is None:
            backup_dir = os.path.join(os.path.dirname(file_path), "backups")

        # 确保备份目录存在
        ensure_directory(backup_dir)

        # 构建备份文件名
        base_name = get_base_name(file_path)
        ext = get_file_extension(file_path)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = os.path.join(backup_dir, f"{base_name}_{timestamp}{ext}")

        # 复制文件
        if safe_copy(file_path, backup_path):
            return backup_path

        return None

    except Exception as e:
        logger.error(f"创建文件备份失败 {file_path}: {e!s}")
        return None


def restore_from_backup(backup_path: str, target_path: str, overwrite: bool = False) -> bool:
    """
    从备份恢复文件

    Args:
        backup_path: 备份文件路径
        target_path: 目标文件路径
        overwrite: 如果目标文件存在，是否覆盖

    Returns:
        是否成功恢复
    """
    try:
        if not os.path.exists(backup_path):
            logger.error(f"备份文件不存在: {backup_path}")
            return False

        # 检查目标文件是否存在
        if os.path.exists(target_path) and not overwrite:
            logger.error(f"目标文件已存在: {target_path}")
            return False

        # 复制文件
        return safe_copy(backup_path, target_path, overwrite=True)

    except Exception as e:
        logger.error(f"从备份恢复文件失败 {backup_path} -> {target_path}: {e!s}")
        return False


def compare_files(file1: str, file2: str, max_bytes: int = 8192) -> bool:
    """
    比较两个文件内容是否相同

    Args:
        file1: 第一个文件路径
        file2: 第二个文件路径
        max_bytes: 一次读取的最大字节数

    Returns:
        两个文件是否相同
    """
    try:
        if not (os.path.exists(file1) and os.path.exists(file2)):
            return False

        # 检查文件大小
        if os.path.getsize(file1) != os.path.getsize(file2):
            return False

        # 逐块比较文件内容
        with open(file1, "rb") as f1, open(file2, "rb") as f2:
            while True:
                chunk1 = f1.read(max_bytes)
                chunk2 = f2.read(max_bytes)

                if chunk1 != chunk2:
                    return False

                if not chunk1:  # 文件已读完
                    break

        return True

    except Exception as e:
        logger.error(f"比较文件失败 {file1} vs {file2}: {e!s}")
        return False


def compress_file(
    file_path: str, output_path: Optional[str] = None, compression: str = "zip"
) -> Optional[str]:
    """
    压缩文件

    Args:
        file_path: 要压缩的文件路径
        output_path: 输出文件路径，如果为None则使用file_path加上适当的扩展名
        compression: 压缩格式，支持 zip, gzip, bzip2

    Returns:
        压缩后的文件路径，如果压缩失败则返回None
    """
    try:
        if not os.path.exists(file_path):
            logger.error(f"要压缩的文件不存在: {file_path}")
            return None

        # 确定输出路径
        if output_path is None:
            ext = {"zip": ".zip", "gzip": ".gz", "bzip2": ".bz2"}.get(compression, ".zip")

            output_path = file_path + ext

        # 确保输出目录存在
        output_dir = os.path.dirname(output_path)
        ensure_directory(output_dir)

        # 根据压缩格式选择不同的实现
        if compression == "zip":
            import zipfile

            with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zf:
                arcname = os.path.basename(file_path)
                zf.write(file_path, arcname)

        elif compression == "gzip":
            import gzip

            with open(file_path, "rb") as f_in, gzip.open(output_path, "wb") as f_out:
                shutil.copyfileobj(f_in, f_out)

        elif compression == "bzip2":
            import bz2

            with open(file_path, "rb") as f_in, bz2.open(output_path, "wb") as f_out:
                shutil.copyfileobj(f_in, f_out)

        else:
            logger.error(f"不支持的压缩格式: {compression}")
            return None

        return output_path

    except Exception as e:
        logger.error(f"压缩文件失败 {file_path}: {e!s}")
        return None


def decompress_file(
    file_path: str, output_dir: Optional[str] = None, output_name: Optional[str] = None
) -> Optional[List[str]]:
    """
    解压文件

    Args:
        file_path: 要解压的文件路径
        output_dir: 输出目录，如果为None则使用文件所在目录
        output_name: 输出文件名（仅适用于非zip格式），如果为None则使用原文件名

    Returns:
        解压后的文件路径列表，如果解压失败则返回None
    """
    try:
        if not os.path.exists(file_path):
            logger.error(f"要解压的文件不存在: {file_path}")
            return None

        # 确定输出目录
        if output_dir is None:
            output_dir = os.path.dirname(file_path)

        # 确保输出目录存在
        ensure_directory(output_dir)

        # 根据文件扩展名判断压缩格式
        ext = get_file_extension(file_path).lower()

        if ext == ".zip":
            import zipfile

            output_files = []
            safe_extract_zip(file_path, output_dir)
            with zipfile.ZipFile(file_path, "r") as zf:
                output_files = [os.path.join(output_dir, name) for name in zf.namelist()]

            return output_files

        if ext in [".gz", ".gzip"]:
            import gzip

            # 确定输出文件名
            if output_name is None:
                base_name = get_base_name(file_path)
                if base_name.endswith(".tar"):
                    # 处理.tar.gz文件
                    output_path = os.path.join(output_dir, base_name)
                else:
                    output_path = os.path.join(output_dir, base_name)
            else:
                output_path = os.path.join(output_dir, output_name)

            # 解压文件
            with gzip.open(file_path, "rb") as f_in, open(output_path, "wb") as f_out:
                shutil.copyfileobj(f_in, f_out)

            return [output_path]

        if ext in [".bz2", ".bzip2"]:
            import bz2

            # 确定输出文件名
            if output_name is None:
                base_name = get_base_name(file_path)
                if base_name.endswith(".tar"):
                    # 处理.tar.bz2文件
                    output_path = os.path.join(output_dir, base_name)
                else:
                    output_path = os.path.join(output_dir, base_name)
            else:
                output_path = os.path.join(output_dir, output_name)

            # 解压文件
            with bz2.open(file_path, "rb") as f_in, open(output_path, "wb") as f_out:
                shutil.copyfileobj(f_in, f_out)

            return [output_path]

        logger.error(f"不支持的压缩格式: {ext}")
        return None

    except Exception as e:
        logger.error(f"解压文件失败 {file_path}: {e!s}")
        return None


def download_file(
    url: str,
    output_path: str,
    timeout: int = 60,
    max_retries: int = 3,
    verify_ssl: bool = True,
    chunk_size: int = 8192,
    headers: Optional[Dict[str, str]] = None,
) -> Optional[str]:
    """
    从URL下载文件

    Args:
        url: 文件URL
        output_path: 输出文件路径
        timeout: 连接和读取超时（秒）
        max_retries: 最大重试次数
        verify_ssl: 是否验证SSL证书
        chunk_size: 下载分块大小
        headers: 请求头

    Returns:
        下载文件的路径，如果下载失败则返回None
    """
    # 安全 (审计 N6): SSRF 防护 — 下载前校验 URL, 拒绝内网/回环/危险目标 (fail-closed 返 None)
    from src.utils.url_validator import SSRFError, validate_url

    try:
        validate_url(url)
    except (SSRFError, ValueError) as e:
        logger.error(f"下载被 SSRF 防护拦截 {url}: {e}")
        return None

    try:
        # 确保输出目录存在
        output_dir = os.path.dirname(output_path)
        ensure_directory(output_dir)

        # 设置请求头
        if not headers:
            headers = {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
            }

        # 重试下载
        for attempt in range(max_retries):
            try:
                with requests.get(
                    url, stream=True, timeout=timeout, headers=headers, verify=verify_ssl
                ) as response:
                    # 检查响应状态
                    response.raise_for_status()

                    # 创建临时文件
                    temp_path = output_path + ".download"

                    # 下载文件
                    total_size = int(response.headers.get("content-length", 0))
                    downloaded = 0

                    with open(temp_path, "wb") as f:
                        for chunk in response.iter_content(chunk_size=chunk_size):
                            if chunk:
                                f.write(chunk)
                                downloaded += len(chunk)

                    # 完成下载后重命名
                    if os.path.exists(output_path):
                        os.remove(output_path)
                    os.rename(temp_path, output_path)

                    return output_path

            except (OSError, requests.exceptions.RequestException) as e:
                if attempt == max_retries - 1:  # 最后一次尝试失败
                    logger.error(f"下载文件失败 {url}: {e!s}")
                    return None
                # 指数退避重试
                wait_time = 2**attempt
                logger.warning(f"下载失败，{wait_time}秒后重试: {url}")
                time.sleep(wait_time)

    except Exception as e:
        logger.error(f"下载文件异常 {url}: {e!s}")
        return None


def verify_apk(file_path: str) -> bool:
    """
    验证APK文件

    Args:
        file_path: APK文件路径

    Returns:
        是否为有效的APK文件
    """
    try:
        # 检查文件存在性和最小大小
        if not is_valid_file(file_path, min_size=1024):
            return False

        # 检查文件扩展名
        if not file_path.lower().endswith(".apk") and not file_path.lower().endswith(".xapk"):
            return False

        # 尝试验证ZIP结构
        import zipfile

        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                # 检查APK必要文件是否存在
                required_files = ["AndroidManifest.xml", "classes.dex"]
                file_list = zf.namelist()

                for req_file in required_files:
                    if not any(f.endswith(req_file) for f in file_list):
                        return False

                # 检查文件完整性
                corrupt_check = zf.testzip()
                if corrupt_check:
                    logger.warning(f"APK文件有损坏: {corrupt_check}")
                    return False

                return True

        except zipfile.BadZipFile:
            return False

    except Exception as e:
        logger.error(f"验证APK文件失败 {file_path}: {e!s}")
        return False


def get_apk_info(file_path: str) -> Dict[str, Any]:
    """
    获取APK文件信息

    Args:
        file_path: APK文件路径

    Returns:
        APK文件信息字典
    """
    try:
        # 基本文件信息
        basic_info = get_file_info(file_path)

        # APK特定信息
        apk_info = {
            "file_path": file_path,
            "size": basic_info.get("size", 0),
            "size_human": basic_info.get("size_human", ""),
            "file_hash": compute_file_hash(file_path, algorithm="sha256"),
            "file_hash_md5": compute_file_hash(file_path, algorithm="md5"),
            "is_valid_apk": verify_apk(file_path),
        }

        # 尝试提取更多信息（如果有aapt或apktool可用）
        try:
            import subprocess

            # 尝试使用aapt提取包名和版本
            aapt_output = subprocess.check_output(
                ["aapt", "dump", "badging", file_path],
                stderr=subprocess.STDOUT,
                universal_newlines=True,
            )

            # 解析aapt输出
            package_match = re.search(
                r"package: name='([^']+)' versionCode='([^']+)' versionName='([^']+)'", aapt_output
            )
            if package_match:
                apk_info["package_name"] = package_match.group(1)
                apk_info["version_code"] = package_match.group(2)
                apk_info["version_name"] = package_match.group(3)

            # 解析应用名称
            app_name_match = re.search(r"application-label:'([^']+)'", aapt_output)
            if app_name_match:
                apk_info["app_name"] = app_name_match.group(1)

            # 解析SDK信息
            sdk_match = re.search(r"sdkVersion:'([^']+)'", aapt_output)
            if sdk_match:
                apk_info["min_sdk"] = sdk_match.group(1)

            target_sdk_match = re.search(r"targetSdkVersion:'([^']+)'", aapt_output)
            if target_sdk_match:
                apk_info["target_sdk"] = target_sdk_match.group(1)

        except (subprocess.SubprocessError, FileNotFoundError):
            # aapt不可用，尝试使用zipfile提取基本信息
            import zipfile

            try:
                with zipfile.ZipFile(file_path, "r") as zf:
                    file_list = zf.namelist()
                    apk_info["file_count"] = len(file_list)
                    apk_info["dex_count"] = sum(1 for f in file_list if f.endswith(".dex"))

                    # 检查是否为XAPK
                    if file_path.lower().endswith(".xapk"):
                        apk_info["is_xapk"] = True
                        apk_info["contained_apks"] = [f for f in file_list if f.endswith(".apk")]

            except zipfile.BadZipFile:
                pass

        return apk_info

    except Exception as e:
        logger.error(f"获取APK信息失败 {file_path}: {e!s}")
        return {"file_path": file_path, "error": str(e)}
