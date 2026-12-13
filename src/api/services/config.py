#!/usr/bin/env python3

"""
API服务配置管理
------------

管理API服务的配置参数，包括服务器地址、端口、数据库连接等。
"""

import logging
import os
import time


try:
    # For pydantic v2
    from pydantic_settings import BaseSettings
except ImportError:
    # For pydantic v1
    from pydantic import BaseSettings

from datetime import datetime
from functools import lru_cache
from typing import Any, Dict, List, Optional


# 配置日志
logger = logging.getLogger("Config")


class Config(BaseSettings):
    """API服务配置类"""

    # 基本配置
    api_host: str = os.getenv("API_HOST", "0.0.0.0")
    api_port: int = int(os.getenv("API_PORT", "8000"))
    debug_mode: bool = os.getenv("DEBUG_MODE", "False").lower() == "true"
    environment: str = os.getenv("ENVIRONMENT", "development")
    server_start_time: str = datetime.now().isoformat()

    # 安全配置
    secret_key: str = os.getenv(
        "SECRET_KEY", ""
    )  # No default — validated in _check_required_configs (fail-loud in production)
    token_expire_minutes: int = int(os.getenv("TOKEN_EXPIRE_MINUTES", "1440"))  # 24小时

    # 数据库配置
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./innora_sentinel.db")

    # 存储配置
    upload_dir: str = os.getenv("UPLOAD_DIR", "./uploads")
    result_dir: str = os.getenv("RESULT_DIR", "./results")

    # 引擎配置
    default_engine: str = os.getenv("DEFAULT_ENGINE", "ghidra")
    available_engines: List[str] = os.getenv("AVAILABLE_ENGINES", "ghidra,radare2,angr").split(",")

    # Celery配置
    celery_broker_url: str = os.getenv("CELERY_BROKER_URL", "redis://localhost:6379/0")
    celery_result_backend: str = os.getenv("CELERY_RESULT_BACKEND", "redis://localhost:6379/0")

    # CORS配置
    cors_origins: List[str] = os.getenv(
        "CORS_ORIGINS", "http://localhost,http://localhost:3000"
    ).split(",")

    # AI服务配置
    openai_api_key: Optional[str] = os.getenv("OPENAI_API_KEY")
    anthropic_api_key: Optional[str] = os.getenv("ANTHROPIC_API_KEY")

    # Bing搜索API配置
    bing_search_api_key: Optional[str] = os.getenv("BING_SEARCH_API_KEY")
    bing_search_endpoint: str = os.getenv(
        "BING_SEARCH_ENDPOINT", "https://api.bing.microsoft.com/v7.0/search"
    )
    bing_search_custom_config: Optional[str] = os.getenv("BING_SEARCH_CUSTOM_CONFIG")
    bing_download_dir: str = os.getenv("BING_DOWNLOAD_DIR", "./downloads")

    # Android SDK配置
    android_sdk_root: Optional[str] = os.getenv("ANDROID_SDK_ROOT")
    android_sdk_platforms: Optional[str] = os.getenv("ANDROID_SDK_PLATFORMS")

    class Config:
        env_file = ".env"
        extra = "ignore"  # Allow extra fields in environment variables

    def initialize(self) -> Any:
        """初始化配置"""
        # 确保目录存在
        os.makedirs(self.upload_dir, exist_ok=True)
        os.makedirs(self.result_dir, exist_ok=True)

        # 记录配置信息
        logger.info(f"API服务配置已加载，环境: {self.environment}")
        logger.info(f"服务将在 {self.api_host}:{self.api_port} 上启动")
        logger.info(f"可用引擎: {', '.join(self.available_engines)}")

        # 检查必要的配置
        self._check_required_configs()

        return self

    def _check_required_configs(self) -> bool:
        """检查必要的配置"""
        # 检查安全配置 — SECRET_KEY 必须在生产环境显式设置且足够强
        _INSECURE_KEYS = frozenset(
            {
                "",
                "your-secret-key-change-in-production",
                "change_this_in_production",
                "secret",
                "changeme",
            }
        )
        _sk = (self.secret_key or "").strip()
        if self.environment == "production":
            if _sk in _INSECURE_KEYS or len(_sk) < 32:
                raise RuntimeError(
                    "SECRET_KEY is unset or insecure in production "
                    "(must be >=32 chars and not a known default). "
                    'Generate: python -c "import secrets; print(secrets.token_urlsafe(64))"'
                )
        elif _sk in _INSECURE_KEYS:
            logger.warning("⚠️ SECRET_KEY 未设置或不安全 — 开发模式下 JWT 不稳定 (重启即失效)")

        # 检查AI服务密钥
        if not self.openai_api_key and not self.anthropic_api_key:
            logger.warning("未设置AI服务API密钥，AI分析功能将不可用")

        # 检查Bing搜索API密钥
        if not self.bing_search_api_key:
            logger.warning("未设置Bing搜索API密钥，搜索和下载功能将不可用")

        # 确保下载目录存在
        try:
            os.makedirs(self.bing_download_dir, exist_ok=True)
        except OSError:
            logger.warning(f"无法创建下载目录 {self.bing_download_dir} (只读文件系统?)")

        # 返回检查结果
        return True


@lru_cache
def get_config() -> Any:
    """
    获取配置单例

    Returns:
        Config: 配置实例
    """
    return Config().initialize()


# 创建一个全局配置实例供其他模块使用
analysis_config = get_config()
