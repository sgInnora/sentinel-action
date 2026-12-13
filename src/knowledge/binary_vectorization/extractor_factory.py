"""
特征提取器工厂
------------

根据二进制文件类型创建适当的特征提取器。
"""

import logging
import os
from typing import Any, Dict, List, Optional, Type, Union

import magic

from .apk_extractor import APKExtractor
from .feature_extractor import BinaryFeatureExtractor, FeatureType
from .models import BinaryFeatureSet


# 配置日志
logger = logging.getLogger(__name__)

# 尝试导入可选的提取器模块
try:
    from .dex_extractor import DEXExtractor

    DEX_EXTRACTOR_AVAILABLE = True
except ImportError:
    DEX_EXTRACTOR_AVAILABLE = False

try:
    from .macho_extractor import MachOExtractor

    MACHO_EXTRACTOR_AVAILABLE = True
except ImportError:
    MACHO_EXTRACTOR_AVAILABLE = False


class ExtractorFactory:
    """特征提取器工厂"""

    def __init__(self, temp_dir: Optional[str] = None) -> None:
        """
        初始化提取器工厂

        Args:
            temp_dir: 临时文件目录
        """
        self.temp_dir = temp_dir

        # 缓存提取器实例
        self._extractors = {}

        # 注册内置提取器
        self._register_builtin_extractors()

        # 性能统计
        self.stats = {
            "created_extractors": 0,
            "extraction_requests": 0,
            "successful_extractions": 0,
            "failed_extractions": 0,
        }

    def _register_builtin_extractors(self) -> None:
        """注册内置提取器"""
        # 注册默认提取器
        self.register_extractor(
            file_types=["elf", "pe", "binary", "unknown"],
            extractor_class=BinaryFeatureExtractor,
            is_default=True,
        )

        # 注册APK提取器
        self.register_extractor(file_types=["apk", "zip", "jar"], extractor_class=APKExtractor)

        # 注册DEX提取器（如果可用）
        if DEX_EXTRACTOR_AVAILABLE:
            self.register_extractor(file_types=["dex"], extractor_class=DEXExtractor)

        # 注册MachO提取器（如果可用）
        if MACHO_EXTRACTOR_AVAILABLE:
            self.register_extractor(file_types=["macho", "mach-o"], extractor_class=MachOExtractor)

    def register_extractor(
        self, file_types: List[str], extractor_class: Type, is_default: bool = False
    ) -> None:
        """
        注册提取器类

        Args:
            file_types: 支持的文件类型列表
            extractor_class: 提取器类
            is_default: 是否设为默认提取器
        """
        for file_type in file_types:
            self._extractors[file_type.lower()] = {
                "class": extractor_class,
                "instance": None,
                "is_default": is_default,
            }

        logger.info(f"已注册提取器 {extractor_class.__name__} 用于类型: {', '.join(file_types)}")

    def get_extractor(self, file_type: str) -> Union[BinaryFeatureExtractor, APKExtractor]:
        """
        获取适用于指定文件类型的提取器

        Args:
            file_type: 文件类型

        Returns:
            特征提取器实例
        """
        file_type = file_type.lower()

        # 更新统计信息
        self.stats["extraction_requests"] += 1

        # 查找注册的提取器
        if file_type in self._extractors:
            extractor_info = self._extractors[file_type]

            # 如果已有实例，直接返回
            if extractor_info["instance"] is not None:
                return extractor_info["instance"]

            # 创建新实例
            try:
                extractor = extractor_info["class"](temp_dir=self.temp_dir)
                extractor_info["instance"] = extractor

                # 更新统计信息
                self.stats["created_extractors"] += 1

                return extractor

            except Exception as e:
                logger.error(f"创建提取器实例失败: {e}")
                # 尝试使用默认提取器

        # 找不到适用的提取器，使用默认提取器
        for extractor_info in self._extractors.values():
            if extractor_info["is_default"]:
                try:
                    if extractor_info["instance"] is None:
                        extractor_info["instance"] = extractor_info["class"](temp_dir=self.temp_dir)
                        self.stats["created_extractors"] += 1

                    logger.warning(f"使用默认提取器处理类型: {file_type}")
                    return extractor_info["instance"]
                except Exception as e:
                    logger.error(f"创建默认提取器实例失败: {e}")

        # 如果所有尝试都失败，创建一个新的基本提取器
        logger.warning(f"未找到适用于类型 {file_type} 的提取器，创建新的基本提取器")
        extractor = BinaryFeatureExtractor(temp_dir=self.temp_dir)
        self.stats["created_extractors"] += 1

        return extractor

    def extract_features(
        self,
        binary_path: str,
        file_type: Optional[str] = None,
        feature_types: Optional[List[FeatureType]] = None,
    ) -> BinaryFeatureSet:
        """
        提取二进制特征

        Args:
            binary_path: 二进制文件路径
            file_type: 文件类型（可选）
            feature_types: 要提取的特征类型（可选）

        Returns:
            二进制特征集
        """
        # 检查文件是否存在
        if not os.path.exists(binary_path):
            logger.error(f"文件不存在: {binary_path}")
            # 返回空特征集
            feature_set = BinaryFeatureSet.create(binary_path, file_type="unknown")
            self.stats["failed_extractions"] += 1
            return feature_set

        try:
            # 如果未指定文件类型，自动检测
            if file_type is None:
                file_type = self._detect_file_type(binary_path)
                logger.info(f"检测到文件类型: {file_type}")

            # 获取适合的提取器
            extractor = self.get_extractor(file_type)

            # 设置二进制文件
            if isinstance(extractor, APKExtractor):
                extractor.set_apk(binary_path)
            else:
                extractor.set_binary(binary_path)

            # 提取特征
            feature_set = extractor.extract_features(feature_types)

            # 更新统计信息
            self.stats["successful_extractions"] += 1

            return feature_set

        except Exception as e:
            logger.error(f"提取特征失败: {e}")

            # 返回空特征集
            feature_set = BinaryFeatureSet.create(binary_path, file_type=file_type or "unknown")
            self.stats["failed_extractions"] += 1

            return feature_set

    def _detect_file_type(self, file_path: str) -> str:
        """
        检测文件类型

        Args:
            file_path: 文件路径

        Returns:
            文件类型
        """
        try:
            # 使用文件扩展名
            _, ext = os.path.splitext(file_path)
            if ext:
                ext = ext.lower()[1:]  # 移除点号

                # 检查常见扩展名
                if ext in ["apk"]:
                    return "apk"
                if ext in ["dex"]:
                    return "dex"
                if ext in ["so", "o", "elf"]:
                    return "elf"
                if ext in ["exe", "dll", "sys", "ocx", "cpl"]:
                    return "pe"
                if ext in ["dylib", "bundle", "app"]:
                    return "macho"

            # 使用魔数检测
            try:
                # 使用python-magic库识别文件类型
                mime_type = magic.from_file(file_path, mime=True)
                file_desc = magic.from_file(file_path)

                # 根据MIME类型和描述判断
                if "application/zip" in mime_type and "Java archive" in file_desc:
                    return "jar"
                if "application/zip" in mime_type and "Android package" in file_desc:
                    return "apk"
                if "application/x-dex" in mime_type or "Dalvik dex file" in file_desc:
                    return "dex"
                if "application/x-executable" in mime_type and "ELF" in file_desc:
                    return "elf"
                if "application/x-dosexec" in mime_type or "PE32" in file_desc:
                    return "pe"
                if "application/x-mach-binary" in mime_type or "Mach-O" in file_desc:
                    return "macho"

            except ImportError:
                # python-magic不可用，尝试使用文件头
                with open(file_path, "rb") as f:
                    header = f.read(16)

                    # 检查文件头
                    if header.startswith(b"PK\x03\x04"):
                        # ZIP格式，可能是APK或JAR
                        if file_path.endswith(".apk"):
                            return "apk"
                        if file_path.endswith(".jar"):
                            return "jar"
                        return "zip"
                    if header.startswith(b"dex\n"):
                        return "dex"
                    if header.startswith(b"\x7fELF"):
                        return "elf"
                    if header.startswith(b"MZ"):
                        return "pe"
                    if header.startswith(b"\xca\xfe\xba\xbe") or header.startswith(
                        b"\xcf\xfa\xed\xfe"
                    ):
                        return "macho"

            # 默认为二进制文件
            return "binary"

        except Exception as e:
            logger.warning(f"检测文件类型失败: {e}")
            return "unknown"

    def get_stats(self) -> Dict[str, Any]:
        """
        获取性能统计信息

        Returns:
            统计信息字典
        """
        stats = self.stats.copy()

        # 添加额外计算的指标
        if stats["extraction_requests"] > 0:
            stats["success_rate"] = stats["successful_extractions"] / stats["extraction_requests"]
        else:
            stats["success_rate"] = 0

        return stats

    def clear_cache(self) -> None:
        """清空提取器缓存"""
        for extractor_info in self._extractors.values():
            extractor_info["instance"] = None

        logger.info("已清空提取器缓存")


# 创建全局工厂实例，便于导入使用
def get_extractor_factory(temp_dir: Optional[str] = None) -> ExtractorFactory:
    """
    获取或创建提取器工厂实例

    Args:
        temp_dir: 临时目录路径

    Returns:
        提取器工厂实例
    """
    global _FACTORY_INSTANCE

    if "_FACTORY_INSTANCE" not in globals() or _FACTORY_INSTANCE is None:
        _FACTORY_INSTANCE = ExtractorFactory(temp_dir=temp_dir)

    return _FACTORY_INSTANCE


# 便捷函数，直接提取特征
def extract_features(
    binary_path: str,
    file_type: Optional[str] = None,
    feature_types: Optional[List[FeatureType]] = None,
    temp_dir: Optional[str] = None,
) -> BinaryFeatureSet:
    """
    提取二进制特征（便捷函数）

    Args:
        binary_path: 二进制文件路径
        file_type: 文件类型（可选）
        feature_types: 要提取的特征类型（可选）
        temp_dir: 临时目录路径

    Returns:
        二进制特征集
    """
    factory = get_extractor_factory(temp_dir)
    return factory.extract_features(binary_path, file_type, feature_types)
