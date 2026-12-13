#!/usr/bin/env python3
"""
增强的文件类型检测模块

提供更精确、更高效的文件格式检测功能，支持广泛的二进制格式识别，
包括各种可执行文件、库文件和容器格式，通过组合多种检测方法实现高准确率。
"""

import hashlib
import logging
import os
import re
import struct
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple, Union


try:
    import magic
except ImportError:
    magic = None

# 设置日志
logger = logging.getLogger("binary_analyzer.enhanced_file_type_detector")

# 文件类型映射（文件头描述 -> 类型）
FILE_TYPE_MAPPING = {
    "PE32": "pe",
    "PE32+": "pe",
    "MS-DOS executable": "pe",
    "Zip archive data": "zip",  # 需进一步验证是否为APK/JAR
    "Java archive data (JAR)": "jar",
    "ELF": "elf",
    "Mach-O": "macho",
    "Java class data": "class",
    "compiled Java class data": "class",
    "dex file": "dex",
    "Dalvik dex file": "dex",
    "ASCII text": "text",
    "Unicode text": "text",
    "UTF-8 text": "text",
    "shared library": "so",
    "relocatable": "o",
    "current ar archive": "a",
    "ar archive": "a",
    "gzip compressed data": "gz",
    "bzip2 compressed data": "bz2",
    "XZ compressed data": "xz",
    "LZMA compressed data": "lzma",
    "PNG image data": "png",
    "JPEG image data": "jpeg",
    "GIF image data": "gif",
    "PDF document": "pdf",
    "Python script": "py",
    "XML document": "xml",
    "HTML document": "html",
    "JSON data": "json",
    "SQLite 3.x database": "sqlite",
    "Java KeyStore": "jks",
    "Android binary XML": "xml",
}

# 文件扩展名映射（后缀 -> 类型）
EXTENSION_MAPPING = {
    ".exe": "pe",
    ".dll": "pe",
    ".sys": "pe",
    ".scr": "pe",
    ".ocx": "pe",
    ".cpl": "pe",
    ".apk": "apk",
    ".jar": "jar",
    ".war": "jar",
    ".ear": "jar",
    ".so": "elf",
    ".elf": "elf",
    ".bin": None,  # 需要进一步检测
    ".dylib": "macho",
    ".bundle": "macho",
    ".app": "macho",
    ".class": "class",
    ".dex": "dex",
    ".odex": "dex",
    ".vdex": "dex",
    ".oat": "oat",
    ".o": "o",
    ".a": "a",
    ".lib": "lib",
    ".py": "py",
    ".pyc": "pyc",
    ".zip": "zip",
    ".gz": "gz",
    ".bz2": "bz2",
    ".xz": "xz",
    ".7z": "7z",
    ".tar": "tar",
    ".tgz": "tgz",
    ".ko": "ko",
    ".img": "img",
    ".iso": "iso",
    ".ipa": "ipa",
    ".jks": "jks",
    ".keystore": "jks",
    ".bks": "bks",
    ".sqlite": "sqlite",
    ".db": "db",
    ".text": "text",
    ".txt": "text",
    ".xml": "xml",
    ".html": "html",
    ".json": "json",
    ".js": "js",
    ".css": "css",
    ".png": "png",
    ".jpg": "jpeg",
    ".jpeg": "jpeg",
    ".gif": "gif",
    ".pdf": "pdf",
}

# 文件头特征（字节序列 -> 类型）
FILE_SIGNATURES = {
    b"MZ": "pe",  # PE文件
    b"\x7fELF": "elf",  # ELF文件
    b"PK\x03\x04": "zip",  # ZIP文件（包括APK、JAR等）
    b"\xca\xfe\xba\xbe": "class",  # Java类文件
    b"\xcf\xfa\xed\xfe": "macho",  # Mach-O文件 (macOS/iOS)
    b"\xfe\xed\xfa\xcf": "macho",  # Mach-O文件 (macOS/iOS，大端序)
    b"\xce\xfa\xed\xfe": "macho",  # Mach-O文件 (macOS/iOS，64位)
    b"\xfe\xed\xfa\xce": "macho",  # Mach-O文件 (macOS/iOS，64位，大端序)
    b"dex\n": "dex",  # DEX文件
    b"!<arch>\n": "a",  # AR文件
    b"\x1f\x8b\x08": "gz",  # GZIP文件
    b"BZ": "bz2",  # BZIP2文件
    b"\xfd\x37\x7a\x58\x5a\x00": "xz",  # XZ文件
    b"\x89PNG\r\n\x1a\n": "png",  # PNG文件
    b"\xff\xd8\xff": "jpeg",  # JPEG文件
    b"GIF8": "gif",  # GIF文件
    b"%PDF": "pdf",  # PDF文件
    b"SQLite format": "sqlite",  # SQLite数据库
    b"#!/": "script",  # 脚本文件
    b"<?xml": "xml",  # XML文件
    b"<!DOCTYPE HTML": "html",  # HTML文件
    b"<!DOCTYPE html": "html",  # HTML5文件
    b"<html": "html",  # HTML文件
    b"{": "json",  # 可能是JSON（需进一步验证）
    b"#!python": "py",  # Python脚本
    b"\x03\x00\x00\x00": "pyc",  # Python编译文件
}

# 容器文件格式特征
CONTAINER_FEATURES = {
    "apk": ["AndroidManifest.xml", "classes.dex"],  # APK文件
    "jar": ["META-INF/MANIFEST.MF"],  # JAR文件
    "ipa": ["Payload/", ".app/Info.plist"],  # IPA文件
    "aar": ["AndroidManifest.xml", "classes.jar"],  # Android库
    "war": ["WEB-INF/web.xml"],  # Web应用
    "ear": ["META-INF/application.xml"],  # Enterprise应用
}


class EnhancedFileTypeDetector:
    """增强的文件类型检测器，支持多种检测方法和并行处理"""

    def __init__(
        self,
        max_workers: int = 4,
        read_buffer_size: int = 8192,
        enable_magic: bool = True,
        cache_results: bool = True,
        cache_ttl: int = 3600,
    ):
        """
        初始化文件类型检测器

        Args:
            max_workers: 最大工作线程数
            read_buffer_size: 读取缓冲区大小（字节）
            enable_magic: 是否启用magic库进行检测
            cache_results: 是否缓存检测结果
            cache_ttl: 缓存有效期（秒）
        """
        self.max_workers = max_workers
        self.read_buffer_size = read_buffer_size
        self.enable_magic = enable_magic and magic is not None
        self.cache_results = cache_results
        self.cache_ttl = cache_ttl

        # 初始化线程池
        self._executor = ThreadPoolExecutor(max_workers=max_workers)

        # 初始化缓存
        self._cache = {}

        logger.debug(f"增强文件类型检测器初始化: 线程={max_workers}, 缓存={cache_results}")

    def detect_type(self, file_path: Union[str, Path]) -> str:
        """
        检测文件类型

        使用多种方法检测文件类型，包括文件扩展名、文件头和内容特征。

        Args:
            file_path: 文件路径

        Returns:
            文件类型标识符，如"pe"、"apk"、"elf"等，未知类型返回"unknown"
        """
        file_path = str(file_path)

        # 检查缓存
        if self.cache_results and file_path in self._cache:
            cache_entry = self._cache[file_path]
            if cache_entry["expire_time"] > time.time():
                return cache_entry["file_type"]
            # 缓存已过期，从缓存中删除
            del self._cache[file_path]

        if not os.path.exists(file_path):
            logger.error(f"文件不存在: {file_path}")
            return "unknown"

        if not os.path.isfile(file_path):
            logger.error(f"路径不是文件: {file_path}")
            return "unknown"

        # 文件过小，可能不是二进制文件
        if os.path.getsize(file_path) < 4:
            return "unknown"

        # 并行运行多种检测方法，使用第一个返回结果
        detection_methods = [
            (self._detect_by_extension, (file_path,)),
            (self._detect_by_signature, (file_path,)),
        ]

        # 添加magic检测（如果启用）
        if self.enable_magic:
            detection_methods.append((self._detect_by_magic, (file_path,)))

        # 提交所有检测任务
        future_to_method = {
            self._executor.submit(method, *args): (method.__name__, args)
            for method, args in detection_methods
        }

        detected_type = None

        # 获取第一个有效结果
        for future in future_to_method:
            try:
                result = future.result()
                if result:
                    method_name = future_to_method[future][0]
                    logger.debug(f"文件类型检测成功 ({method_name}): {file_path} -> {result}")
                    detected_type = result
                    # ZIP类型需要进一步分析
                    if detected_type in ["zip", "jar", "apk", "aar", "war", "ear", "ipa"]:
                        container_type = self._analyze_container_type(file_path)
                        if container_type:
                            detected_type = container_type
                    break
            except Exception as e:
                logger.warning(f"文件类型检测方法异常: {e}")

        # 如果所有并行方法失败，尝试备选方法
        if not detected_type:
            # 对于ZIP类型文件，尝试识别容器类型
            container_type = self._analyze_container_type(file_path)
            if container_type:
                detected_type = container_type

        # 仍然未检测到类型
        if not detected_type:
            logger.warning(f"无法识别的文件类型: {file_path}")
            detected_type = "unknown"

        # 缓存结果
        if self.cache_results:
            self._cache[file_path] = {
                "file_type": detected_type,
                "expire_time": time.time() + self.cache_ttl,
            }

        return detected_type

    def _detect_by_extension(self, file_path: str) -> Optional[str]:
        """基于文件扩展名检测类型"""
        file_ext = os.path.splitext(file_path)[1].lower()
        if file_ext in EXTENSION_MAPPING:
            file_type = EXTENSION_MAPPING[file_ext]
            if file_type:
                logger.debug(f"根据扩展名检测到文件类型: {file_type}")
                return file_type
        return None

    def _detect_by_magic(self, file_path: str) -> Optional[str]:
        """使用python-magic库检测文件类型"""
        if not self.enable_magic:
            return None

        try:
            file_magic = magic.from_file(file_path)

            # 检查常见类型
            for magic_pattern, file_type in FILE_TYPE_MAPPING.items():
                if magic_pattern in file_magic:
                    logger.debug(f"根据magic检测到文件类型: {file_type}")
                    return file_type

            # 检查特殊类型
            if "Android package" in file_magic:
                return "apk"
            if "iOS App Store Package" in file_magic:
                return "ipa"
            if "Dalvik dex file" in file_magic:
                return "dex"
            if "Java archive" in file_magic:
                return "jar"

        except Exception as e:
            logger.warning(f"使用magic检测文件类型时出错: {e!s}")

        return None

    def _detect_by_signature(self, file_path: str) -> Optional[str]:
        """基于文件头特征检测类型"""
        try:
            with open(file_path, "rb") as f:
                # 读取前128字节，足够覆盖常见的文件头
                header = f.read(128)

                if not header:
                    return None

                # 检查每种文件头特征
                for signature, file_type in FILE_SIGNATURES.items():
                    if header.startswith(signature):
                        logger.debug(f"根据文件头检测到文件类型: {file_type}")
                        return file_type

                # 特殊检查
                # DEX文件格式（可能在不同位置有特征）
                if b"dex\n" in header:
                    return "dex"

                # OAT文件
                if b"oat\n" in header:
                    return "oat"

                # 检查文本文件
                if self._is_text_file(header):
                    return "text"

        except Exception as e:
            logger.warning(f"读取文件头时出错: {e!s}")

        return None

    def _analyze_container_type(self, file_path: str) -> Optional[str]:
        """分析容器类型（ZIP、APK、JAR等）"""
        try:
            # 首先检查文件是否为ZIP格式
            if not zipfile.is_zipfile(file_path):
                return None

            with zipfile.ZipFile(file_path, "r") as z:
                file_list = z.namelist()

                # 检查每种容器类型的特征
                for container_type, features in CONTAINER_FEATURES.items():
                    match_count = 0
                    for feature in features:
                        # 对于目录特征，检查是否有以该路径开头的文件
                        if feature.endswith("/"):
                            for file_name in file_list:
                                if file_name.startswith(feature):
                                    match_count += 1
                                    break
                        # 对于文件特征，直接检查是否存在
                        else:
                            for file_name in file_list:
                                if file_name == feature or file_name.endswith("/" + feature):
                                    match_count += 1
                                    break

                    # 如果所有特征都匹配，则确认容器类型
                    if match_count == len(features):
                        logger.debug(f"确认为{container_type}文件")
                        return container_type

                # 特殊检查：简单的JAR文件（可能没有MANIFEST.MF）
                class_files = [f for f in file_list if f.endswith(".class")]
                if class_files and not any(f.endswith(".dex") for f in file_list):
                    return "jar"

                # 如果没有匹配任何特定容器类型，则返回通用ZIP类型
                return "zip"

        except Exception as e:
            logger.warning(f"分析容器类型时出错: {e!s}")
            return None

    def _is_text_file(self, data: bytes) -> bool:
        """检查数据是否为文本文件"""
        # 简单启发式方法：检查前128字节是否都是可打印ASCII字符或常见控制字符
        control_chars = set(range(9, 14))  # Tab, LF, VT, FF, CR
        for byte in data:
            if byte not in control_chars and (byte < 32 or byte > 126):
                return False
        return True

    def get_supported_types(self) -> List[str]:
        """
        获取支持的文件类型列表

        Returns:
            支持的文件类型列表
        """
        # 收集所有映射中的类型
        types = set()
        for v in EXTENSION_MAPPING.values():
            if v:
                types.add(v)
        for v in FILE_TYPE_MAPPING.values():
            types.add(v)
        for v in FILE_SIGNATURES.values():
            types.add(v)
        for v in CONTAINER_FEATURES.keys():
            types.add(v)

        # 排序并返回
        return sorted(list(types))

    def get_supported_extensions(self, file_type: Optional[str] = None) -> List[str]:
        """
        获取支持的文件扩展名列表

        Args:
            file_type: 可选的文件类型过滤

        Returns:
            支持的文件扩展名列表
        """
        extensions = []

        for ext, ext_type in EXTENSION_MAPPING.items():
            if file_type is None or ext_type == file_type:
                extensions.append(ext)

        return sorted(extensions)

    def clear_cache(self) -> None:
        """清除文件类型检测缓存"""
        if self.cache_results:
            self._cache.clear()
            logger.debug("文件类型检测缓存已清除")

    def shutdown(self) -> None:
        """关闭线程池"""
        self._executor.shutdown()
        logger.debug("文件类型检测器线程池已关闭")

    def __del__(self) -> None:
        """析构函数，确保线程池关闭"""
        try:
            self.shutdown()
        except Exception:
            pass


# 导出
__all__ = ["EnhancedFileTypeDetector"]
