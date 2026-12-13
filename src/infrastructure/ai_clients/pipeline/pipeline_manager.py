"""
Pipeline Manager
--------------

管理不同类型的分析流水线和配置。
"""

import json
import logging
import os
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Type, Union

from .binary_analysis_pipeline import AnalysisRequest, AnalysisResult, BinaryAnalysisPipeline


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class PipelineConfig:
    """流水线配置"""

    name: str
    """流水线名称"""

    pipeline_type: str
    """流水线类型"""

    config: Dict[str, Any]
    """配置参数"""

    description: str = ""
    """描述"""

    enabled: bool = True
    """是否启用"""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PipelineConfig":
        """
        从字典创建配置

        Args:
            data: 配置字典

        Returns:
            流水线配置
        """
        return cls(
            name=data["name"],
            pipeline_type=data["pipeline_type"],
            config=data.get("config", {}),
            description=data.get("description", ""),
            enabled=data.get("enabled", True),
        )

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            配置字典
        """
        return {
            "name": self.name,
            "pipeline_type": self.pipeline_type,
            "config": self.config,
            "description": self.description,
            "enabled": self.enabled,
        }


class PipelineManager:
    """管理多个分析流水线"""

    def __init__(self, config_path: Optional[str] = None, base_dir: Optional[str] = None) -> None:
        """
        初始化流水线管理器

        Args:
            config_path: 配置文件路径
            base_dir: 基础目录
        """
        self.config_path = config_path
        self.base_dir = base_dir or os.getcwd()

        # 注册的流水线类型
        self.pipeline_types = {"binary": BinaryAnalysisPipeline}

        # 流水线实例
        self.pipelines: Dict[str, Any] = {}

        # 流水线配置
        self.configs: Dict[str, PipelineConfig] = {}

        # 加载配置
        self._load_config()

        # 初始化默认流水线
        self._init_default_pipelines()

        # 线程锁
        self._lock = threading.RLock()

    def _load_config(self) -> None:
        """加载配置文件"""
        if not self.config_path or not os.path.exists(self.config_path):
            logger.info("配置文件不存在，使用默认配置")
            return

        try:
            with open(self.config_path, encoding="utf-8") as f:
                config_data = json.load(f)

            if not isinstance(config_data, dict) or "pipelines" not in config_data:
                logger.warning(f"配置文件格式无效: {self.config_path}")
                return

            pipeline_configs = config_data.get("pipelines", [])

            for config_data in pipeline_configs:
                try:
                    config = PipelineConfig.from_dict(config_data)
                    self.configs[config.name] = config
                except Exception as e:
                    logger.error(f"解析流水线配置失败: {e}")

            logger.info(f"已加载 {len(self.configs)} 个流水线配置")

        except Exception as e:
            logger.error(f"加载配置文件失败: {e}")

    def _save_config(self) -> bool:
        """
        保存配置到文件

        Returns:
            是否保存成功
        """
        if not self.config_path:
            logger.warning("未指定配置文件路径，无法保存")
            return False

        try:
            config_data = {"pipelines": [config.to_dict() for config in self.configs.values()]}

            with open(self.config_path, "w", encoding="utf-8") as f:
                json.dump(config_data, f, indent=2, ensure_ascii=False)

            logger.info(f"已保存配置到: {self.config_path}")
            return True

        except Exception as e:
            logger.error(f"保存配置失败: {e}")
            return False

    def _init_default_pipelines(self) -> None:
        """初始化默认流水线"""
        # 如果没有配置，创建默认配置
        if not self.configs:
            default_config = PipelineConfig(
                name="default_binary",
                pipeline_type="binary",
                config={
                    "cache_dir": os.path.join(self.base_dir, "cache"),
                    "models_dir": os.path.join(self.base_dir, "models"),
                    "prompts_dir": os.path.join(self.base_dir, "prompts"),
                    "temp_dir": os.path.join(self.base_dir, "temp"),
                    "use_cache": True,
                },
                description="默认二进制分析流水线",
            )

            self.configs[default_config.name] = default_config

            # 保存配置
            if self.config_path:
                self._save_config()

        # 初始化已配置的流水线
        for name, config in self.configs.items():
            if config.enabled and config.pipeline_type in self.pipeline_types:
                self._init_pipeline(name, config)

    def _init_pipeline(self, name: str, config: PipelineConfig) -> bool:
        """
        初始化单个流水线

        Args:
            name: 流水线名称
            config: 流水线配置

        Returns:
            是否成功初始化
        """
        if config.pipeline_type not in self.pipeline_types:
            logger.error(f"未知的流水线类型: {config.pipeline_type}")
            return False

        try:
            # 获取流水线类
            pipeline_class = self.pipeline_types[config.pipeline_type]

            # 创建流水线实例
            pipeline = pipeline_class(**config.config)

            # 保存实例
            self.pipelines[name] = pipeline

            logger.info(f"已初始化流水线: {name} (类型: {config.pipeline_type})")
            return True

        except Exception as e:
            logger.error(f"初始化流水线失败: {name}: {e}")
            return False

    def get_pipeline(self, name: str = "default_binary") -> Optional[Any]:
        """
        获取指定名称的流水线

        Args:
            name: 流水线名称

        Returns:
            流水线实例，如果不存在则返回None
        """
        with self._lock:
            # 如果流水线不存在但配置存在，尝试初始化
            if name not in self.pipelines and name in self.configs:
                self._init_pipeline(name, self.configs[name])

            return self.pipelines.get(name)

    def analyze_binary(
        self,
        binary_path: str,
        analysis_type: str,
        pipeline_name: str = "default_binary",
        parameters: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> Optional[AnalysisResult]:
        """
        分析二进制文件

        Args:
            binary_path: 二进制文件路径
            analysis_type: 分析类型
            pipeline_name: 流水线名称
            parameters: 分析参数
            **kwargs: 其他参数

        Returns:
            分析结果，如果失败则返回None
        """
        pipeline = self.get_pipeline(pipeline_name)

        if not pipeline:
            logger.error(f"找不到流水线: {pipeline_name}")
            return None

        if not os.path.exists(binary_path):
            logger.error(f"二进制文件不存在: {binary_path}")
            return None

        try:
            # 调用流水线分析方法
            result = pipeline.analyze_binary(
                binary_path=binary_path,
                analysis_type=analysis_type,
                parameters=parameters,
                **kwargs,
            )

            return result

        except Exception as e:
            logger.error(f"分析失败: {e}")
            return None

    def register_pipeline_type(self, name: str, pipeline_class: Type) -> None:
        """
        注册新的流水线类型

        Args:
            name: 类型名称
            pipeline_class: 流水线类
        """
        with self._lock:
            self.pipeline_types[name] = pipeline_class
            logger.info(f"已注册流水线类型: {name}")

    def add_pipeline_config(self, config: PipelineConfig) -> bool:
        """
        添加流水线配置

        Args:
            config: 流水线配置

        Returns:
            是否成功添加
        """
        with self._lock:
            if config.name in self.configs:
                logger.warning(f"流水线配置已存在: {config.name}")
                return False

            self.configs[config.name] = config

            # 如果流水线类型有效且配置启用，初始化流水线
            if config.enabled and config.pipeline_type in self.pipeline_types:
                self._init_pipeline(config.name, config)

            # 保存配置
            if self.config_path:
                self._save_config()

            return True

    def update_pipeline_config(self, config: PipelineConfig) -> bool:
        """
        更新流水线配置

        Args:
            config: 流水线配置

        Returns:
            是否成功更新
        """
        with self._lock:
            if config.name not in self.configs:
                logger.warning(f"流水线配置不存在: {config.name}")
                return False

            # 更新配置
            self.configs[config.name] = config

            # 如果已存在实例，移除它以便重新初始化
            if config.name in self.pipelines:
                del self.pipelines[config.name]

            # 如果流水线类型有效且配置启用，初始化流水线
            if config.enabled and config.pipeline_type in self.pipeline_types:
                self._init_pipeline(config.name, config)

            # 保存配置
            if self.config_path:
                self._save_config()

            return True

    def remove_pipeline(self, name: str) -> bool:
        """
        移除流水线

        Args:
            name: 流水线名称

        Returns:
            是否成功移除
        """
        with self._lock:
            if name not in self.configs:
                logger.warning(f"流水线配置不存在: {name}")
                return False

            # 移除配置
            del self.configs[name]

            # 移除实例
            if name in self.pipelines:
                del self.pipelines[name]

            # 保存配置
            if self.config_path:
                self._save_config()

            return True

    def get_pipeline_configs(self) -> List[PipelineConfig]:
        """
        获取所有流水线配置

        Returns:
            配置列表
        """
        return list(self.configs.values())

    def get_pipeline_types(self) -> List[str]:
        """
        获取所有支持的流水线类型

        Returns:
            类型列表
        """
        return list(self.pipeline_types.keys())

    def get_statistics(self) -> Dict[str, Any]:
        """
        获取所有流水线的统计信息

        Returns:
            统计信息字典
        """
        stats = {}

        for name, pipeline in self.pipelines.items():
            try:
                pipeline_stats = pipeline.get_stats()
                stats[name] = pipeline_stats
            except Exception as e:
                logger.error(f"获取流水线统计信息失败: {name}: {e}")
                stats[name] = {"error": str(e)}

        return stats
