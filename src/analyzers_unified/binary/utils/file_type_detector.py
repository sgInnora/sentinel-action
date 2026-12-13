#!/usr/bin/env python3
"""
文件类型检测模块

提供各种文件格式的检测功能，支持通过文件签名、扩展名和内容特征进行识别。
"""

import logging
import os
import zipfile
from typing import Dict, List, Optional, Set, Tuple


try:
    import magic
except ImportError:
    # 如果没有python-magic，使用文件扩展名来判断
    magic = None

# 设置日志
logger = logging.getLogger("binary_analyzer.file_type_detector")

# 文件类型映射（文件头描述 -> 类型）
FILE_TYPE_MAPPING = {
    "PE32": "pe",
    "PE32+": "pe",
    "MS-DOS executable": "pe",
    "Zip archive data": "apk",  # 需进一步验证是否为APK
    "Java archive data (JAR)": "jar",
    "ELF": "elf",
    "Mach-O": "macho",
}

# 文件扩展名映射（后缀 -> 类型）
EXTENSION_MAPPING = {
    ".exe": "pe",
    ".dll": "pe",
    ".sys": "pe",
    ".scr": "pe",
    ".ocx": "pe",
    ".apk": "apk",
    ".jar": "jar",
    ".so": "elf",
    ".elf": "elf",
    ".bin": None,  # 需要进一步检测
    ".dylib": "macho",
    ".bundle": "macho",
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
}


class FileTypeDetector:
    """文件类型检测器，支持多种检测方法"""

    @staticmethod
    def detect_type(file_path: str) -> str:
        """检测文件类型

        使用多种方法检测文件类型，包括文件扩展名、文件头和内容特征。

        Args:
            file_path: 文件路径

        Returns:
            文件类型标识符，如"pe"、"apk"、"elf"等，未知类型返回"unknown"
        """
        if not os.path.exists(file_path):
            logger.error(f"文件不存在: {file_path}")
            return "unknown"

        # 1. 基于文件扩展名进行判断
        file_type = FileTypeDetector._detect_by_extension(file_path)
        if file_type and file_type != "zip":  # 如果不是ZIP类型（需要进一步确认），直接返回
            return file_type

        # 2. 尝试使用magic库进行更精确的检测
        if magic:
            magic_type = FileTypeDetector._detect_by_magic(file_path)
            if magic_type:
                # 如果检测到了ZIP/APK类型，进一步确认
                if magic_type == "apk" or magic_type == "zip":
                    # 确认是否为APK
                    if FileTypeDetector._is_apk_file(file_path):
                        return "apk"
                    # 确认是否为JAR
                    if FileTypeDetector._is_jar_file(file_path):
                        return "jar"
                    # 其他ZIP文件
                    return "zip"
                return magic_type

        # 3. 基于文件头进行检测
        signature_type = FileTypeDetector._detect_by_signature(file_path)
        if signature_type:
            # 如果检测到了ZIP类型，进一步确认
            if signature_type == "zip":
                # 确认是否为APK
                if FileTypeDetector._is_apk_file(file_path):
                    return "apk"
                # 确认是否为JAR
                if FileTypeDetector._is_jar_file(file_path):
                    return "jar"
                # 其他ZIP文件
                return "zip"
            return signature_type

        # 无法识别的文件类型
        logger.warning(f"无法识别的文件类型: {file_path}")
        return "unknown"

    @staticmethod
    def _detect_by_extension(file_path: str) -> Optional[str]:
        """基于文件扩展名检测类型"""
        file_ext = os.path.splitext(file_path)[1].lower()
        if file_ext in EXTENSION_MAPPING:
            file_type = EXTENSION_MAPPING[file_ext]
            if file_type:
                logger.debug(f"根据扩展名检测到文件类型: {file_type}")
                return file_type
        return None

    @staticmethod
    def _detect_by_magic(file_path: str) -> Optional[str]:
        """使用python-magic库检测文件类型"""
        try:
            file_magic = magic.from_file(file_path)

            # 检查ELF文件
            if "ELF" in file_magic:
                logger.debug("检测到ELF文件")
                return "elf"

            # 检查其他类型
            for magic_pattern, file_type in FILE_TYPE_MAPPING.items():
                if magic_pattern in file_magic:
                    logger.debug(f"根据magic检测到文件类型: {file_type}")
                    return file_type

            # 检查ZIP文件
            if file_magic.startswith("Zip archive data"):
                logger.debug("检测到ZIP文件，进一步确认具体类型")
                return "zip"

        except Exception as e:
            logger.error(f"使用magic检测文件类型时出错: {e!s}")

        return None

    @staticmethod
    def _detect_by_signature(file_path: str) -> Optional[str]:
        """基于文件头特征检测类型"""
        try:
            with open(file_path, "rb") as f:
                # 读取前16字节，足够覆盖常见的文件头
                header = f.read(16)

                # 检查每种文件头特征
                for signature, file_type in FILE_SIGNATURES.items():
                    if header.startswith(signature):
                        logger.debug(f"根据文件头检测到文件类型: {file_type}")
                        return file_type

        except Exception as e:
            logger.error(f"读取文件头时出错: {e!s}")

        return None

    @staticmethod
    def _is_apk_file(file_path: str) -> bool:
        """检查ZIP文件是否为APK文件"""
        try:
            with zipfile.ZipFile(file_path, "r") as z:
                # APK文件必须包含AndroidManifest.xml
                if "AndroidManifest.xml" in z.namelist():
                    logger.debug("确认为APK文件")
                    return True
                return False
        except Exception as e:
            logger.debug(f"检查APK文件时出错: {e!s}")
            return False

    @staticmethod
    def _is_jar_file(file_path: str) -> bool:
        """检查ZIP文件是否为JAR文件"""
        try:
            with zipfile.ZipFile(file_path, "r") as z:
                # JAR文件通常包含META-INF/MANIFEST.MF
                if "META-INF/MANIFEST.MF" in z.namelist():
                    # 确保不是APK (APK也可能包含MANIFEST.MF)
                    if "AndroidManifest.xml" not in z.namelist():
                        logger.debug("确认为JAR文件")
                        return True
                return False
        except Exception as e:
            logger.debug(f"检查JAR文件时出错: {e!s}")
            return False

    @staticmethod
    def get_supported_types() -> List[str]:
        """获取支持的文件类型列表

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

        # 排序并返回
        return sorted(list(types))

    @staticmethod
    def get_supported_extensions(file_type: Optional[str] = None) -> List[str]:
        """获取支持的文件扩展名列表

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


# 导出
__all__ = ["FileTypeDetector"]
