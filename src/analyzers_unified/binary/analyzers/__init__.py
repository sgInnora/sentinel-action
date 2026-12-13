#!/usr/bin/env python3
"""
分析器基类模块

提供通用的分析器基类和接口，用于统一所有文件格式分析器的行为。
"""

import logging
import os
from typing import Optional

from .base import BaseAnalyzer


# 设置日志
logger = logging.getLogger("binary_analyzer.base")


class AnalyzerFactory:
    """分析器工厂，用于创建和管理分析器实例"""

    _analyzers = {}  # 分析器缓存

    @classmethod
    def get_analyzer(cls, analyzer_type: str) -> Optional[BaseAnalyzer]:
        """获取指定类型的分析器实例

        Args:
            analyzer_type: 分析器类型，如 "pe"、"apk"、"elf" 等

        Returns:
            分析器实例，如果不支持则返回None
        """
        # 如果缓存中有，直接返回
        if analyzer_type in cls._analyzers:
            return cls._analyzers[analyzer_type]

        # 导入相应的分析器模块
        analyzer = None
        try:
            # 动态导入
            if analyzer_type == "pe":
                try:
                    # Try relative import first
                    from .pe_analyzer import PEAnalyzer
                except (ImportError, ValueError):
                    try:
                        # Fall back to absolute import
                        from binary_analysis.analyzers.pe_analyzer import PEAnalyzer
                    except ImportError:
                        logger.warning("无法导入PEAnalyzer类，将创建通用分析器")
                        return cls._create_generic_analyzer(analyzer_type)

                analyzer = PEAnalyzer()
            elif analyzer_type == "apk":
                try:
                    # Try relative import first
                    from .apk_analyzer import APKAnalyzer
                except (ImportError, ValueError):
                    try:
                        # Fall back to absolute import
                        from binary_analysis.analyzers.apk_analyzer import APKAnalyzer
                    except ImportError:
                        logger.warning("无法导入APKAnalyzer类，将创建通用分析器")
                        return cls._create_generic_analyzer(analyzer_type)

                analyzer = APKAnalyzer()
            elif analyzer_type == "elf":
                try:
                    # Try relative import first
                    from .elf_analyzer import ELFAnalyzer
                except (ImportError, ValueError):
                    try:
                        # Fall back to absolute import
                        from binary_analysis.analyzers.elf_analyzer import ELFAnalyzer
                    except ImportError:
                        logger.warning("无法导入ELFAnalyzer类，将创建通用分析器")
                        return cls._create_generic_analyzer(analyzer_type)

                analyzer = ELFAnalyzer()
            elif analyzer_type == "macho":
                try:
                    # Try relative import first
                    from .macho_analyzer import MachoAnalyzer
                except (ImportError, ValueError):
                    try:
                        # Fall back to absolute import
                        from binary_analysis.formats.macho_analyzer import MachoAnalyzer
                    except ImportError:
                        try:
                            from binary_analysis.analyzers.macho_analyzer import MachoAnalyzer
                        except ImportError:
                            logger.warning("无法导入MachoAnalyzer类，将创建通用分析器")
                            return cls._create_generic_analyzer(analyzer_type)

                analyzer = MachoAnalyzer()
            else:
                # 如果不是预定义的类型，尝试创建通用分析器
                return cls._create_generic_analyzer(analyzer_type)
            # 可添加更多类型

            # 缓存分析器实例
            if analyzer:
                cls._analyzers[analyzer_type] = analyzer

        except ImportError as e:
            logger.error(f"导入{analyzer_type}分析器失败: {e!s}")
        except Exception as e:
            logger.error(f"创建{analyzer_type}分析器实例失败: {e!s}")

        return analyzer

    @classmethod
    def register_analyzer(cls, analyzer_type: str, analyzer: BaseAnalyzer) -> None:
        """注册分析器实例

        Args:
            analyzer_type: 分析器类型
            analyzer: 分析器实例
        """
        cls._analyzers[analyzer_type] = analyzer

    @classmethod
    def _create_generic_analyzer(cls, analyzer_type: str) -> BaseAnalyzer:
        """创建通用分析器实例

        当无法导入特定分析器时，创建一个通用分析器

        Args:
            analyzer_type: 分析器类型

        Returns:
            通用分析器实例
        """

        # 创建一个通用分析器类
        class GenericAnalyzer(BaseAnalyzer):
            def __init__(self, analyzer_type: str) -> None:
                super().__init__(analyzer_type)

            def _is_valid_file(self, file_path: str) -> bool:
                # 简单验证文件存在
                return os.path.exists(file_path)

        return GenericAnalyzer(analyzer_type)


# 导出
__all__ = ["BaseAnalyzer", "AnalyzerFactory"]
