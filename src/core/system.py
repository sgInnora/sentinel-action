#!/usr/bin/env python3
"""
系统核心模块

此模块提供了系统核心功能，包括初始化、配置加载和组件管理。
"""

import asyncio
import json
import logging
import os
from typing import Any, Dict, List, Optional, Union

# 导入组件
from src.core.adapters.adapter_manager import AdapterManager


# AI service factory - 使用hexagonal重构后的新路径
try:
    from src.infrastructure.ai_clients.services.factory import create_ai_service
except ImportError:
    create_ai_service = None
from src.utils.resource_manager import ResourceManager


# VectorStore 可选导入 - 避免 chromadb/pydantic 兼容性问题阻止核心功能
VectorStore = None
try:
    from src.knowledge.vector_db.vector_store import VectorStore
except Exception as e:
    logging.warning(f"VectorStore导入失败: {e}. 向量数据库功能将被禁用。")

logger = logging.getLogger(__name__)


class System:
    """系统核心，管理所有组件"""

    _instance = None

    def __new__(cls, *args: Any, **kwargs: Any) -> Any:
        """单例模式"""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self, config_path: str = None) -> None:
        """初始化系统

        Args:
            config_path: 配置文件路径
        """
        # 避免重复初始化
        if self._initialized:
            return

        # 加载配置
        self.config = self._load_config(config_path)

        # 初始化日志
        self._setup_logging()

        # 创建组件
        self.adapter_manager = AdapterManager()
        self.resource_manager = ResourceManager()

        # AI服务和向量存储将在初始化时创建
        self.ai_service = None
        self.vector_store = None

        # 标记为已初始化
        self._initialized = True

        logger.debug("系统核心初始化完成")

    def _load_config(self, config_path: str = None) -> Dict[str, Any]:
        """加载配置

        Args:
            config_path: 配置文件路径

        Returns:
            配置字典
        """
        # 默认配置
        default_config = {
            "debug": False,
            "log_level": "INFO",
            "log_file": "logs/sentinel.log",
            "plugin_dirs": ["plugins"],
            "vector_db": {
                "persist_directory": "data/vector_db",
                "collection_name": "binary_analysis",
            },
            "ai_service": {"type": "openai", "model": "gpt-4o", "temperature": 0.1},
        }

        # 如果未指定配置文件，使用默认路径
        if not config_path:
            config_path = "api_unified/core/config.json"

        # 加载配置文件
        config = default_config.copy()
        try:
            if os.path.exists(config_path):
                with open(config_path, encoding="utf-8") as f:
                    file_config = json.load(f)
                    config.update(file_config)
        except Exception as e:
            print(f"加载配置文件时出错: {e}")

        return config

    def _setup_logging(self) -> None:
        """设置日志"""
        log_level = getattr(logging, self.config.get("log_level", "INFO"))
        log_file = self.config.get("log_file", "logs/sentinel.log")

        # 确保日志目录存在
        os.makedirs(os.path.dirname(log_file), exist_ok=True)

        # 配置日志
        logging.basicConfig(
            level=log_level,
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
            handlers=[logging.FileHandler(log_file), logging.StreamHandler()],
        )

    async def initialize(self) -> bool:
        """初始化系统组件

        Returns:
            初始化是否成功
        """
        try:
            # 创建AI服务
            ai_config = self.config.get("ai_service", {})
            self.ai_service = create_ai_service("auto", **ai_config)

            # 创建向量存储
            vector_db_config = self.config.get("vector_db", {})
            self.vector_store = VectorStore(**vector_db_config)

            # 发现并注册适配器
            await self.adapter_manager.discover_adapters()

            # 注册上下文
            self.adapter_manager.set_context("ai_service", self.ai_service)
            self.adapter_manager.set_context("vector_store", self.vector_store)

            logger.info("系统组件初始化完成")
            return True
        except Exception as e:
            logger.error(f"初始化系统组件时出错: {e}")
            return False

    async def create_adapters(self) -> bool:
        """创建配置中定义的适配器

        Returns:
            是否成功创建
        """
        adapters_config = self.config.get("adapters", {})
        if not adapters_config:
            logger.info("配置中未定义适配器")
            return True

        success = True
        for adapter_type, adapter_config in adapters_config.items():
            try:
                # 创建适配器
                adapter = await self.adapter_manager.create_adapter(
                    adapter_type, ai_service=self.ai_service, **adapter_config
                )

                if not adapter:
                    logger.error(f"创建适配器失败: {adapter_type}")
                    success = False
            except Exception as e:
                logger.error(f"创建适配器时出错: {adapter_type} - {e}")
                success = False

        return success

    async def analyze_file(self, file_path: str, options: Dict[str, Any] = None) -> Dict[str, Any]:
        """分析文件

        Args:
            file_path: 文件路径
            options: 分析选项

        Returns:
            分析结果
        """
        options = options or {}

        try:
            # 基础分析
            result = await self.adapter_manager.analyze_file(file_path, options)

            # AI增强
            if options.get("use_ai", False) and self.ai_service:
                ai_result = await self.ai_service.analyze_binary(
                    result, options.get("ai_analysis_type", "security")
                )
                result["ai_analysis"] = ai_result

            # 存储结果（如果启用）
            if options.get("store_result", False) and self.vector_store:
                metadata = {
                    "file_path": file_path,
                    "file_type": result.get("file_type", "unknown"),
                    "analysis_time": result.get("analysis_time"),
                    "analyzer": result.get("analyzer"),
                }

                # 存储到向量数据库
                doc_id = await self.vector_store.add_document(result, metadata)
                result["document_id"] = doc_id

            return result
        except Exception as e:
            logger.error(f"分析文件时出错: {file_path} - {e}")
            return {"error": str(e)}

    async def analyze_file_with_adapters(
        self, file_path: str, adapter_types: List[str], options: Dict[str, Any] = None
    ) -> Dict[str, Dict[str, Any]]:
        """使用多个适配器分析文件

        Args:
            file_path: 文件路径
            adapter_types: 适配器类型列表
            options: 分析选项

        Returns:
            适配器ID到分析结果的映射
        """
        return await self.adapter_manager.analyze_file_with_adapters(
            file_path, adapter_types, options
        )

    async def search_similar_files(
        self, file_path: str, n_results: int = 5
    ) -> List[Dict[str, Any]]:
        """搜索类似文件

        Args:
            file_path: 文件路径
            n_results: 结果数量

        Returns:
            搜索结果
        """
        if not self.vector_store:
            return []

        try:
            # 先分析文件
            result = await self.adapter_manager.analyze_file(file_path)

            # 提取查询文本
            if isinstance(result, dict):
                query = json.dumps(result)
            else:
                query = str(result)

            # 搜索相似文件
            similar_files = await self.vector_store.search(query, n_results=n_results)
            return similar_files
        except Exception as e:
            logger.error(f"搜索类似文件时出错: {file_path} - {e}")
            return []

    async def cleanup(self) -> None:
        """清理系统资源"""
        try:
            # 关闭适配器
            await self.adapter_manager.close_all_adapters()

            # 关闭AI服务
            if self.ai_service and hasattr(self.ai_service, "close"):
                await self.ai_service.close()

            # 关闭向量存储
            if self.vector_store and hasattr(self.vector_store, "close"):
                await self.vector_store.close()

            # 清理资源
            await self.resource_manager.cleanup()

            logger.info("系统资源清理完成")
        except Exception as e:
            logger.error(f"清理系统资源时出错: {e}")


# 创建全局实例
system = System()
