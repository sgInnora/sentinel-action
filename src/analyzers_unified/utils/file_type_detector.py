#!/usr/bin/env python3
"""
文件类型检测器
============

提供统一的文件类型检测功能，支持多种二进制格式的识别。
基于文件头、扩展名和内容特征进行智能检测。
"""

import logging
import os
from typing import Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


class FileTypeDetector:
    """
    文件类型检测器

    提供多种文件格式的自动检测功能，支持：
    - 基于文件头（magic number）的检测
    - 基于文件扩展名的检测
    - 基于文件内容特征的检测
    """

    # 文件头特征映射
    MAGIC_NUMBERS = {
        # ELF可执行文件
        b"\x7fELF": "elf",
        # PE可执行文件
        b"MZ": "pe",
        # ZIP格式（APK、JAR等）
        b"PK\x03\x04": "zip",
        b"PK\x05\x06": "zip",
        b"PK\x07\x08": "zip",
        # DEX文件
        b"dex\n": "dex",
        # Mach-O格式
        b"\xfe\xed\xfa\xce": "macho",
        b"\xfe\xed\xfa\xcf": "macho",
        b"\xce\xfa\xed\xfe": "macho",
        b"\xcf\xfa\xed\xfe": "macho",
        # Java Class文件
        b"\xca\xfe\xba\xbe": "class",
        # PDF文件
        b"%PDF": "pdf",
        # 图片格式
        b"\x89PNG": "png",
        b"\xff\xd8\xff": "jpeg",
        b"GIF8": "gif",
        # 压缩格式
        b"\x1f\x8b": "gzip",
        b"BZ": "bzip2",
        b"7z": "7zip",
        # Office文档
        b"\xd0\xcf\x11\xe0": "ole",
    }

    # 扩展名映射
    EXTENSION_MAPPING = {
        # Android应用
        ".apk": "apk",
        ".xapk": "apk",
        ".aab": "aab",
        # iOS应用
        ".ipa": "ipa",
        ".app": "app",
        # Java相关
        ".jar": "jar",
        ".war": "war",
        ".ear": "ear",
        ".dex": "dex",
        ".class": "class",
        # 可执行文件
        ".exe": "pe",
        ".dll": "pe",
        ".sys": "pe",
        ".scr": "pe",
        ".com": "pe",
        ".so": "elf",
        ".o": "elf",
        ".dylib": "macho",
        ".bundle": "macho",
        # 脚本文件
        ".py": "python",
        ".js": "javascript",
        ".sh": "shell",
        ".bat": "batch",
        ".ps1": "powershell",
        # 压缩文件
        ".zip": "zip",
        ".rar": "rar",
        ".7z": "7zip",
        ".tar": "tar",
        ".gz": "gzip",
        ".bz2": "bzip2",
        # 文档
        ".pdf": "pdf",
        ".doc": "doc",
        ".docx": "docx",
        ".xls": "xls",
        ".xlsx": "xlsx",
        ".ppt": "ppt",
        ".pptx": "pptx",
    }

    # 支持的文件类型
    SUPPORTED_TYPES = [
        "apk",
        "ipa",
        "jar",
        "dex",
        "class",
        "elf",
        "pe",
        "macho",
        "zip",
        "rar",
        "7zip",
        "tar",
        "gzip",
        "python",
        "javascript",
        "shell",
        "pdf",
        "png",
        "jpeg",
        "gif",
    ]

    @classmethod
    def detect_type(cls, file_path: str) -> str:
        """
        检测文件类型

        Args:
            file_path: 文件路径

        Returns:
            检测到的文件类型，如果无法识别则返回'unknown'
        """
        if not os.path.exists(file_path):
            logger.warning(f"文件不存在: {file_path}")
            return "unknown"

        try:
            # 首先尝试基于文件头检测
            magic_type = cls._detect_by_magic(file_path)
            if magic_type and magic_type != "unknown":
                # 对于ZIP格式，进一步细化检测
                if magic_type == "zip":
                    refined_type = cls._refine_zip_type(file_path)
                    if refined_type:
                        return refined_type
                return magic_type

            # 如果文件头检测失败，使用扩展名检测
            extension_type = cls._detect_by_extension(file_path)
            if extension_type and extension_type != "unknown":
                return extension_type

            # 最后尝试内容检测
            content_type = cls._detect_by_content(file_path)
            if content_type and content_type != "unknown":
                return content_type

        except Exception as e:
            logger.error(f"文件类型检测失败 {file_path}: {e}")

        return "unknown"

    @classmethod
    def _detect_by_magic(cls, file_path: str) -> Optional[str]:
        """基于文件头检测"""
        try:
            with open(file_path, "rb") as f:
                header = f.read(16)

            # 检查各种魔数
            for magic, file_type in cls.MAGIC_NUMBERS.items():
                if header.startswith(magic):
                    return file_type

        except Exception as e:
            logger.debug(f"魔数检测失败 {file_path}: {e}")

        return None

    @classmethod
    def _detect_by_extension(cls, file_path: str) -> Optional[str]:
        """基于文件扩展名检测"""
        try:
            ext = os.path.splitext(file_path)[1].lower()
            return cls.EXTENSION_MAPPING.get(ext)
        except Exception as e:
            logger.debug(f"扩展名检测失败 {file_path}: {e}")

        return None

    @classmethod
    def _detect_by_content(cls, file_path: str) -> Optional[str]:
        """基于文件内容检测"""
        try:
            with open(file_path, "rb") as f:
                content = f.read(1024)  # 读取前1KB

            # 检测DEX文件（除了标准魔数外）
            if b"classes.dex" in content:
                return "dex"

            # 检测Android manifest
            if b"AndroidManifest.xml" in content:
                return "apk"

            # 检测Java字节码特征
            if b"\xca\xfe\xba\xbe" in content:
                return "class"

            # 检测Python字节码
            if content.startswith(b"\x03\xf3\r\n") or content.startswith(b"\x42\x0d\r\n"):
                return "pyc"

        except Exception as e:
            logger.debug(f"内容检测失败 {file_path}: {e}")

        return None

    @classmethod
    def _refine_zip_type(cls, file_path: str) -> Optional[str]:
        """细化ZIP格式文件的类型检测"""
        try:
            import zipfile

            with zipfile.ZipFile(file_path, "r") as zip_file:
                file_list = zip_file.namelist()

                # APK文件特征
                if "AndroidManifest.xml" in file_list:
                    return "apk"

                # JAR文件特征
                if any(f.endswith(".class") for f in file_list):
                    return "jar"

                # WAR文件特征
                if "WEB-INF/" in " ".join(file_list):
                    return "war"

                # EAR文件特征
                if "META-INF/application.xml" in file_list:
                    return "ear"

                # Office文档
                if "word/" in " ".join(file_list):
                    return "docx"
                if "xl/" in " ".join(file_list):
                    return "xlsx"
                if "ppt/" in " ".join(file_list):
                    return "pptx"

        except Exception as e:
            logger.debug(f"ZIP类型细化失败 {file_path}: {e}")

        # 基于扩展名作为后备
        ext = os.path.splitext(file_path)[1].lower()
        if ext == ".apk":
            return "apk"
        if ext == ".jar":
            return "jar"
        if ext == ".ipa":
            return "ipa"

        return "zip"

    @classmethod
    def get_supported_types(cls) -> List[str]:
        """
        获取支持的文件类型列表

        Returns:
            支持的文件类型列表
        """
        return cls.SUPPORTED_TYPES.copy()

    @classmethod
    def is_supported(cls, file_type: str) -> bool:
        """
        检查是否支持指定的文件类型

        Args:
            file_type: 文件类型

        Returns:
            是否支持
        """
        return file_type in cls.SUPPORTED_TYPES

    @classmethod
    def get_file_info(cls, file_path: str) -> Dict[str, any]:
        """
        获取文件的详细信息

        Args:
            file_path: 文件路径

        Returns:
            包含文件信息的字典
        """
        info = {
            "path": file_path,
            "exists": False,
            "size": 0,
            "type": "unknown",
            "extension": "",
            "magic_type": None,
            "extension_type": None,
            "confidence": 0.0,
        }

        if not os.path.exists(file_path):
            return info

        try:
            # 基本信息
            stat = os.stat(file_path)
            info.update(
                {
                    "exists": True,
                    "size": stat.st_size,
                    "extension": os.path.splitext(file_path)[1].lower(),
                }
            )

            # 类型检测
            magic_type = cls._detect_by_magic(file_path)
            extension_type = cls._detect_by_extension(file_path)
            final_type = cls.detect_type(file_path)

            info.update(
                {"magic_type": magic_type, "extension_type": extension_type, "type": final_type}
            )

            # 计算置信度
            confidence = 0.5  # 基础置信度
            if magic_type and extension_type and magic_type == extension_type:
                confidence = 0.9  # 魔数和扩展名一致
            elif magic_type and not extension_type:
                confidence = 0.7  # 只有魔数
            elif not magic_type and extension_type:
                confidence = 0.6  # 只有扩展名
            elif magic_type and extension_type and magic_type != extension_type:
                confidence = 0.4  # 魔数和扩展名不一致

            info["confidence"] = confidence

        except Exception as e:
            logger.error(f"获取文件信息失败 {file_path}: {e}")
            info["error"] = str(e)

        return info
