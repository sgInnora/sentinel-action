#!/usr/bin/env python3
"""
基础分析器

所有分析器的基类，定义了通用的接口和功能。
"""

import hashlib
import logging
import os
import time
import traceback
import uuid
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, ClassVar, Dict, List, Optional, Type

from ..models.base_models import (
    AnalysisConfig,
    AnalysisResult,
    AnalysisStatus,
    AnalysisType,
    AnalyzerInfo,
    FileInfo,
)


# 设置日志
logger = logging.getLogger("analyzer_engine.base_analyzer")


class BaseAnalyzer(ABC):
    """基础分析器类"""

    # 类变量
    analyzer_id: ClassVar[str] = "base_analyzer"
    analyzer_name: ClassVar[str] = "Base Analyzer"
    analyzer_version: ClassVar[str] = "1.0.0"
    supported_file_types: ClassVar[List[str]] = []
    supported_analysis_types: ClassVar[List[AnalysisType]] = [AnalysisType.STATIC]
    description: ClassVar[str] = "Base analyzer class"
    author: ClassVar[str] = "Innora-Sentinel"

    def __init__(self, config: Optional[AnalysisConfig] = None) -> None:
        """初始化分析器

        Args:
            config: 分析配置
        """
        self.config = config or AnalysisConfig()
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")

    @abstractmethod
    def _do_analyze(
        self, file_path: str, options: Dict[str, Any], result: AnalysisResult
    ) -> AnalysisResult:
        """执行分析的抽象方法

        Args:
            file_path: 文件路径
            options: 分析选项
            result: 当前结果对象

        Returns:
            AnalysisResult: 更新后的分析结果
        """
        pass

    def analyze(self, file_path: str, options: Optional[Dict[str, Any]] = None) -> AnalysisResult:
        """分析文件

        Args:
            file_path: 文件路径
            options: 分析选项

        Returns:
            AnalysisResult: 分析结果
        """
        options = options or {}

        # 创建分析结果对象
        result = AnalysisResult(
            analyzer_id=self.analyzer_id,
            analyzer_name=self.analyzer_name,
            file_path=file_path,
            start_time=datetime.now(),
            status=AnalysisStatus.RUNNING,
        )

        try:
            # 执行具体的分析
            result = self._do_analyze(file_path, options, result)

            # H5b: 仅当子类 _do_analyze 未内部设置终态时才升为 COMPLETED。
            # 原无条件覆写会把子类内层 try/except 设的 FAILED 静默改成 COMPLETED
            # (false-green: ELF/PE 分析内部崩溃却报 COMPLETED + 空 findings)。
            if result.status == AnalysisStatus.RUNNING:
                result.status = AnalysisStatus.COMPLETED
            result.end_time = datetime.now()

        except Exception as e:
            result.status = AnalysisStatus.FAILED
            result.error = str(e)
            result.end_time = datetime.now()
            logger.error(f"分析失败: {e}")

        return result

    def get_analyzer_info(self) -> AnalyzerInfo:
        """获取分析器信息

        Returns:
            AnalyzerInfo: 分析器信息对象
        """
        return AnalyzerInfo(
            id=self.analyzer_id,
            name=self.analyzer_name,
            version=self.analyzer_version,
            description=self.description,
            author=self.author,
            supported_types=self.supported_file_types,
        )

    def can_handle(self, file_path: str) -> bool:
        """检查是否可以处理指定文件

        Args:
            file_path: 文件路径

        Returns:
            bool: 是否可以处理
        """
        if not self.supported_file_types:
            return True  # 如果没有指定类型限制，默认可以处理

        file_extension = os.path.splitext(file_path)[1].lower()
        return file_extension in self.supported_file_types

    def get_logger(self) -> Any:
        """获取日志记录器"""
        return logger
