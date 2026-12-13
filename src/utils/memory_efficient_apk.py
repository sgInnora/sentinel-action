#!/usr/bin/env python3
"""
内存高效的APK处理模块

专门针对APK文件的内存优化处理，包括：
- 流式解压和分析
- 按需加载文件内容
- 内存映射大文件
- 智能缓存管理
"""

import hashlib
import json
import logging
import os
import re
import struct
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Iterator
from io import BytesIO
from pathlib import Path
from typing import Any, BinaryIO, Dict, List, Optional, Tuple

from .memory_efficient_file import MemoryEfficientFileHandler


logger = logging.getLogger(__name__)


class MemoryEfficientAPKProcessor:
    """内存高效的APK处理器"""

    # APK文件大小阈值
    SMALL_APK_THRESHOLD = 10 * 1024 * 1024  # 10MB
    MEDIUM_APK_THRESHOLD = 50 * 1024 * 1024  # 50MB
    LARGE_APK_THRESHOLD = 100 * 1024 * 1024  # 100MB

    # 缓存配置
    MAX_CACHED_FILES = 10
    MAX_CACHE_SIZE = 50 * 1024 * 1024  # 50MB

    def __init__(self, temp_dir: str = None, enable_cache: bool = True) -> None:
        """
        初始化APK处理器

        Args:
            temp_dir: 临时目录
            enable_cache: 是否启用缓存
        """
        self.temp_dir = temp_dir or tempfile.gettempdir()
        self.enable_cache = enable_cache
        self.file_handler = MemoryEfficientFileHandler()

        # 内存缓存
        self._cache = {}
        self._cache_size = 0
        self._cache_order = []

    def analyze_apk_streaming(self, apk_path: str) -> Dict[str, Any]:
        """
        流式分析APK文件

        Args:
            apk_path: APK文件路径

        Returns:
            分析结果
        """
        try:
            file_size = os.path.getsize(apk_path)
            logger.info(f"开始流式分析APK: {apk_path} (大小: {file_size} bytes)")

            result = {
                "file_info": self._get_file_info(apk_path),
                "manifest": {},
                "permissions": [],
                "components": {},
                "dex_info": [],
                "native_libs": [],
                "resources": {},
                "signatures": [],
            }

            # 根据文件大小选择处理策略
            if file_size < self.SMALL_APK_THRESHOLD:
                # 小文件：完全加载到内存
                result.update(self._analyze_small_apk(apk_path))
            elif file_size < self.LARGE_APK_THRESHOLD:
                # 中等文件：流式处理
                result.update(self._analyze_medium_apk(apk_path))
            else:
                # 大文件：使用临时文件和内存映射
                result.update(self._analyze_large_apk(apk_path))

            return result

        except Exception as e:
            logger.error(f"分析APK失败 {apk_path}: {e}")
            raise

    def _get_file_info(self, apk_path: str) -> Dict[str, Any]:
        """获取文件基本信息"""
        return {
            "path": apk_path,
            "name": os.path.basename(apk_path),
            "size": os.path.getsize(apk_path),
            "md5": self.file_handler.compute_file_hash_streaming(apk_path, "md5"),
            "sha256": self.file_handler.compute_file_hash_streaming(apk_path, "sha256"),
        }

    def _analyze_small_apk(self, apk_path: str) -> Dict[str, Any]:
        """分析小型APK（完全加载）"""
        result = {}

        with zipfile.ZipFile(apk_path, "r") as zf:
            # 提取AndroidManifest.xml
            if "AndroidManifest.xml" in zf.namelist():
                manifest_data = zf.read("AndroidManifest.xml")
                result["manifest"] = self._parse_android_manifest(manifest_data)
                result["permissions"] = self._extract_permissions(manifest_data)
                result["components"] = self._extract_components(manifest_data)

            # 分析DEX文件
            result["dex_info"] = self._analyze_dex_files(zf)

            # 分析native库
            result["native_libs"] = self._analyze_native_libs(zf)

            # 分析资源
            result["resources"] = self._analyze_resources(zf)

            # 提取签名
            result["signatures"] = self._extract_signatures(zf)

        return result

    def _analyze_medium_apk(self, apk_path: str) -> Dict[str, Any]:
        """分析中等大小APK（流式处理）"""
        result = {}

        with zipfile.ZipFile(apk_path, "r") as zf:
            # 逐个处理文件，避免一次性加载
            for file_info in zf.filelist:
                if file_info.filename == "AndroidManifest.xml":
                    # 流式读取并处理
                    with zf.open(file_info) as f:
                        manifest_data = f.read()
                        result["manifest"] = self._parse_android_manifest(manifest_data)
                        result["permissions"] = self._extract_permissions(manifest_data)
                        result["components"] = self._extract_components(manifest_data)

            # 流式分析其他组件
            result["dex_info"] = self._analyze_dex_files_streaming(zf)
            result["native_libs"] = self._analyze_native_libs_streaming(zf)
            result["resources"] = self._analyze_resources_streaming(zf)
            result["signatures"] = self._extract_signatures_streaming(zf)

        return result

    def _analyze_large_apk(self, apk_path: str) -> Dict[str, Any]:
        """分析大型APK（使用临时文件）"""
        result = {}

        # 创建临时目录
        with tempfile.TemporaryDirectory(dir=self.temp_dir) as tmp_dir:
            # 只解压必要的文件
            essential_files = ["AndroidManifest.xml", "classes.dex", "resources.arsc"]

            with zipfile.ZipFile(apk_path, "r") as zf:
                # 流式扫描文件列表
                file_list = []
                dex_files = []
                lib_files = []

                for file_info in zf.filelist:
                    filename = file_info.filename
                    file_list.append(
                        {
                            "name": filename,
                            "size": file_info.file_size,
                            "compressed_size": file_info.compress_size,
                        }
                    )

                    # 分类文件
                    if filename.endswith(".dex"):
                        dex_files.append(file_info)
                    elif filename.startswith("lib/"):
                        lib_files.append(file_info)

                # 提取必要文件到临时目录
                for filename in essential_files:
                    if filename in zf.namelist():
                        zf.extract(filename, tmp_dir)

                # 分析AndroidManifest.xml
                manifest_path = os.path.join(tmp_dir, "AndroidManifest.xml")
                if os.path.exists(manifest_path):
                    with open(manifest_path, "rb") as f:
                        manifest_data = f.read()
                        result["manifest"] = self._parse_android_manifest(manifest_data)
                        result["permissions"] = self._extract_permissions(manifest_data)
                        result["components"] = self._extract_components(manifest_data)

                # 流式分析DEX文件
                result["dex_info"] = []
                for dex_file in dex_files[:5]:  # 限制分析的DEX文件数量
                    info = self._analyze_single_dex_streaming(zf, dex_file)
                    result["dex_info"].append(info)

                # 统计native库
                result["native_libs"] = self._summarize_native_libs(lib_files)

                # 基本资源信息
                result["resources"] = {
                    "total_files": len(file_list),
                    "total_size": sum(f["size"] for f in file_list),
                    "compressed_size": sum(f["compressed_size"] for f in file_list),
                }

                # 签名信息
                result["signatures"] = self._extract_signatures_minimal(zf)

        return result

    def _parse_android_manifest(self, data: bytes) -> Dict[str, Any]:
        """解析AndroidManifest.xml（二进制格式）"""
        try:
            # 这里应该使用专门的AXML解析器
            # 简化实现：提取基本信息
            return {
                "package": self._extract_package_name(data),
                "version_code": self._extract_version_code(data),
                "version_name": self._extract_version_name(data),
            }
        except Exception as e:
            logger.error(f"解析AndroidManifest失败: {e}")
            return {}

    def _extract_package_name(self, manifest_data: bytes) -> str:
        """从二进制AndroidManifest中提取包名"""
        # 简化实现：搜索包名模式
        try:
            # 查找常见的包名模式
            patterns = [b"com\x00.\x00", b"org\x00.\x00", b"net\x00.\x00", b"io\x00.\x00"]

            for pattern in patterns:
                pos = manifest_data.find(pattern)
                if pos > 0:
                    # 提取包名
                    start = pos
                    end = manifest_data.find(b"\x00\x00", start)
                    if end > start:
                        package_bytes = manifest_data[start:end]
                        # 移除null字节
                        package = package_bytes.replace(b"\x00", b"").decode(
                            "utf-8", errors="ignore"
                        )
                        if "." in package:
                            return package

            return "unknown"

        except Exception:
            return "unknown"

    def _extract_version_code(self, manifest_data: bytes) -> int:
        """提取版本代码"""
        # 简化实现
        return 0

    def _extract_version_name(self, manifest_data: bytes) -> str:
        """提取版本名称"""
        # 简化实现
        return "unknown"

    def _extract_permissions(self, manifest_data: bytes) -> List[str]:
        """提取权限列表"""
        permissions = []

        # 搜索Android权限模式
        permission_pattern = b"android.permission."
        pos = 0

        while True:
            pos = manifest_data.find(permission_pattern, pos)
            if pos == -1:
                break

            # 提取权限名称
            start = pos
            end = manifest_data.find(b"\x00", start)
            if end > start:
                perm_bytes = manifest_data[start:end]
                permission = perm_bytes.decode("utf-8", errors="ignore")
                if permission not in permissions:
                    permissions.append(permission)

            pos = end if end > start else pos + 1

        return permissions

    def _extract_components(self, manifest_data: bytes) -> Dict[str, List[str]]:
        """提取组件信息"""
        return {"activities": [], "services": [], "receivers": [], "providers": []}

    def _analyze_dex_files(self, zf: zipfile.ZipFile) -> List[Dict[str, Any]]:
        """分析DEX文件"""
        dex_info = []

        for filename in zf.namelist():
            if filename.endswith(".dex"):
                try:
                    data = zf.read(filename)
                    info = self._analyze_dex_header(data)
                    info["filename"] = filename
                    dex_info.append(info)
                except Exception as e:
                    logger.error(f"分析DEX文件失败 {filename}: {e}")

        return dex_info

    def _analyze_dex_files_streaming(self, zf: zipfile.ZipFile) -> List[Dict[str, Any]]:
        """流式分析DEX文件"""
        dex_info = []

        for file_info in zf.filelist:
            if file_info.filename.endswith(".dex"):
                info = self._analyze_single_dex_streaming(zf, file_info)
                dex_info.append(info)

        return dex_info

    def _analyze_single_dex_streaming(
        self, zf: zipfile.ZipFile, file_info: zipfile.ZipInfo
    ) -> Dict[str, Any]:
        """流式分析单个DEX文件"""
        try:
            # 只读取DEX头部（100字节足够）
            with zf.open(file_info) as f:
                header_data = f.read(100)

            info = self._analyze_dex_header(header_data)
            info["filename"] = file_info.filename
            info["file_size"] = file_info.file_size

            return info

        except Exception as e:
            logger.error(f"流式分析DEX文件失败 {file_info.filename}: {e}")
            return {"filename": file_info.filename, "error": str(e)}

    def _analyze_dex_header(self, data: bytes) -> Dict[str, Any]:
        """分析DEX文件头"""
        if len(data) < 100:
            return {"error": "Invalid DEX header"}

        # DEX文件魔数
        if data[:4] != b"dex\n":
            return {"error": "Not a DEX file"}

        # 解析基本信息
        try:
            # DEX版本
            version = data[4:7].decode("ascii")

            # 文件大小（偏移0x20）
            file_size = struct.unpack("<I", data[0x20:0x24])[0]

            # 头部大小（偏移0x24）
            header_size = struct.unpack("<I", data[0x24:0x28])[0]

            # 字符串数量（偏移0x38）
            string_count = struct.unpack("<I", data[0x38:0x3C])[0]

            # 类型数量（偏移0x40）
            type_count = struct.unpack("<I", data[0x40:0x44])[0]

            # 方法数量（偏移0x58）
            method_count = struct.unpack("<I", data[0x58:0x5C])[0]

            # 类数量（偏移0x60）
            class_count = struct.unpack("<I", data[0x60:0x64])[0]

            return {
                "version": version,
                "file_size": file_size,
                "header_size": header_size,
                "string_count": string_count,
                "type_count": type_count,
                "method_count": method_count,
                "class_count": class_count,
            }

        except Exception as e:
            return {"error": f"Failed to parse DEX header: {e}"}

    def _analyze_native_libs(self, zf: zipfile.ZipFile) -> List[Dict[str, Any]]:
        """分析native库"""
        libs = []

        for filename in zf.namelist():
            if filename.startswith("lib/") and filename.endswith(".so"):
                libs.append(
                    {
                        "path": filename,
                        "arch": filename.split("/")[1] if "/" in filename else "unknown",
                        "name": os.path.basename(filename),
                    }
                )

        return libs

    def _analyze_native_libs_streaming(self, zf: zipfile.ZipFile) -> List[Dict[str, Any]]:
        """流式分析native库"""
        libs = []

        for file_info in zf.filelist:
            if file_info.filename.startswith("lib/") and file_info.filename.endswith(".so"):
                libs.append(
                    {
                        "path": file_info.filename,
                        "arch": (
                            file_info.filename.split("/")[1]
                            if "/" in file_info.filename
                            else "unknown"
                        ),
                        "name": os.path.basename(file_info.filename),
                        "size": file_info.file_size,
                        "compressed_size": file_info.compress_size,
                    }
                )

        return libs

    def _summarize_native_libs(self, lib_files: List[zipfile.ZipInfo]) -> Dict[str, Any]:
        """统计native库信息"""
        arch_stats = {}
        total_size = 0

        for file_info in lib_files:
            if file_info.filename.endswith(".so"):
                parts = file_info.filename.split("/")
                if len(parts) >= 2:
                    arch = parts[1]
                    if arch not in arch_stats:
                        arch_stats[arch] = {"count": 0, "size": 0, "libs": []}
                    arch_stats[arch]["count"] += 1
                    arch_stats[arch]["size"] += file_info.file_size
                    arch_stats[arch]["libs"].append(os.path.basename(file_info.filename))

                total_size += file_info.file_size

        return {
            "total_count": len(lib_files),
            "total_size": total_size,
            "architectures": arch_stats,
        }

    def _analyze_resources(self, zf: zipfile.ZipFile) -> Dict[str, Any]:
        """分析资源文件"""
        resources = {"images": 0, "layouts": 0, "values": 0, "total": 0}

        for filename in zf.namelist():
            if filename.startswith("res/"):
                resources["total"] += 1
                if "/drawable" in filename or "/mipmap" in filename:
                    resources["images"] += 1
                elif "/layout" in filename:
                    resources["layouts"] += 1
                elif "/values" in filename:
                    resources["values"] += 1

        return resources

    def _analyze_resources_streaming(self, zf: zipfile.ZipFile) -> Dict[str, Any]:
        """流式分析资源文件"""
        resources = {"images": 0, "layouts": 0, "values": 0, "total": 0, "total_size": 0}

        for file_info in zf.filelist:
            if file_info.filename.startswith("res/"):
                resources["total"] += 1
                resources["total_size"] += file_info.file_size

                if "/drawable" in file_info.filename or "/mipmap" in file_info.filename:
                    resources["images"] += 1
                elif "/layout" in file_info.filename:
                    resources["layouts"] += 1
                elif "/values" in file_info.filename:
                    resources["values"] += 1

        return resources

    def _extract_signatures(self, zf: zipfile.ZipFile) -> List[Dict[str, Any]]:
        """提取签名信息"""
        signatures = []

        for filename in zf.namelist():
            if filename.startswith("META-INF/") and filename.endswith(".RSA"):
                try:
                    data = zf.read(filename)
                    # 这里应该解析证书信息
                    signatures.append({"file": filename, "size": len(data)})
                except Exception as e:
                    logger.error(f"读取签名文件失败 {filename}: {e}")

        return signatures

    def _extract_signatures_streaming(self, zf: zipfile.ZipFile) -> List[Dict[str, Any]]:
        """流式提取签名信息"""
        signatures = []

        for file_info in zf.filelist:
            if file_info.filename.startswith("META-INF/") and file_info.filename.endswith(".RSA"):
                signatures.append({"file": file_info.filename, "size": file_info.file_size})

        return signatures

    def _extract_signatures_minimal(self, zf: zipfile.ZipFile) -> List[str]:
        """最小化签名信息提取"""
        signatures = []

        for file_info in zf.filelist:
            if file_info.filename.startswith("META-INF/") and (
                file_info.filename.endswith(".RSA") or file_info.filename.endswith(".DSA")
            ):
                signatures.append(file_info.filename)

        return signatures

    def extract_specific_files(
        self, apk_path: str, file_patterns: List[str], output_dir: str
    ) -> Dict[str, str]:
        """
        提取特定文件（内存高效）

        Args:
            apk_path: APK文件路径
            file_patterns: 文件模式列表
            output_dir: 输出目录

        Returns:
            提取的文件路径映射
        """
        extracted = {}
        os.makedirs(output_dir, exist_ok=True)

        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                for file_info in zf.filelist:
                    for pattern in file_patterns:
                        if self._match_pattern(file_info.filename, pattern):
                            # 流式提取
                            output_path = os.path.join(
                                output_dir, file_info.filename.replace("/", "_")
                            )

                            with zf.open(file_info) as src, open(output_path, "wb") as dst:
                                # 流式复制
                                shutil.copyfileobj(src, dst, length=8192)

                            extracted[file_info.filename] = output_path
                            break

        except Exception as e:
            logger.error(f"提取文件失败 {apk_path}: {e}")

        return extracted

    def _match_pattern(self, filename: str, pattern: str) -> bool:
        """匹配文件模式"""
        import fnmatch

        return fnmatch.fnmatch(filename, pattern)

    def iterate_apk_files(self, apk_path: str) -> Iterator[Tuple[str, BinaryIO]]:
        """
        迭代APK中的文件（不加载到内存）

        Args:
            apk_path: APK文件路径

        Yields:
            (filename, file_object) 元组
        """
        with zipfile.ZipFile(apk_path, "r") as zf:
            for file_info in zf.filelist:
                with zf.open(file_info) as f:
                    yield (file_info.filename, f)


# 便捷函数
def analyze_apk_efficient(apk_path: str) -> Dict[str, Any]:
    """内存高效地分析APK"""
    processor = MemoryEfficientAPKProcessor()
    return processor.analyze_apk_streaming(apk_path)


def extract_apk_files_efficient(
    apk_path: str, patterns: List[str], output_dir: str
) -> Dict[str, str]:
    """内存高效地提取APK文件"""
    processor = MemoryEfficientAPKProcessor()
    return processor.extract_specific_files(apk_path, patterns, output_dir)
