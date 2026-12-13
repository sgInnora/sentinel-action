"""
Sandbox Configuration - 沙箱配置管理
=================================

此模块提供沙箱的统一配置管理：
1. YAML/JSON 配置加载
2. 环境变量覆盖
3. 配置验证
4. 多环境支持
"""

import json
import logging
import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml


logger = logging.getLogger(__name__)


# ============================================================================
# 配置类
# ============================================================================


class Environment(Enum):
    """环境类型"""

    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"


@dataclass
class SandboxSettings:
    """沙箱设置"""

    # CAPE 配置
    cape_enabled: bool = True
    cape_url: str = "http://localhost:8090"
    cape_api_key: str = ""
    cape_verify_ssl: bool = True
    cape_default_timeout: int = 120

    # Cuckoo 配置
    cuckoo_enabled: bool = False
    cuckoo_url: str = "http://localhost:8090"

    # 行为监控
    enable_injection_detection: bool = True
    enable_anomaly_detection: bool = True
    enable_evasion_detection: bool = True

    # 自动化
    max_concurrent_tasks: int = 3
    task_timeout: int = 600
    enable_batch_processing: bool = True

    # IOC
    enable_ioc_extraction: bool = True
    enable_threat_intel: bool = False

    # 输出
    output_format: str = "json"
    verbose: bool = False


class ConfigurationManager:
    """配置管理器"""

    DEFAULT_CONFIG_LOCATIONS = [
        "config/sandbox.yaml",
        "config/sandbox.yml",
        "~/.innora/sandbox.yaml",
        "/etc/innora/sandbox.yaml",
    ]

    def __init__(self) -> None:
        self.settings = SandboxSettings()
        self.environment = Environment.DEVELOPMENT

    def load_from_file(self, path: str) -> SandboxSettings:
        """从文件加载配置"""
        config_path = Path(path)

        if not config_path.exists():
            logger.warning(f"Config file not found: {path}")
            return self.settings

        # 根据扩展名选择加载方式
        if config_path.suffix in [".yaml", ".yml"]:
            with open(config_path, encoding="utf-8") as f:
                data = yaml.safe_load(f)
        elif config_path.suffix == ".json":
            with open(config_path, encoding="utf-8") as f:
                data = json.load(f)
        else:
            logger.error(f"Unsupported config format: {config_path.suffix}")
            return self.settings

        self._apply_config(data)
        return self.settings

    def load_from_env(self) -> SandboxSettings:
        """从环境变量加载配置"""
        # CAPE
        if os.getenv("CAPE_ENABLED"):
            self.settings.cape_enabled = os.getenv("CAPE_ENABLED").lower() == "true"

        if os.getenv("CAPE_URL"):
            self.settings.cape_url = os.getenv("CAPE_URL")

        if os.getenv("CAPE_API_KEY"):
            self.settings.cape_api_key = os.getenv("CAPE_API_KEY")

        # Cuckoo
        if os.getenv("CUCKOO_ENABLED"):
            self.settings.cuckoo_enabled = os.getenv("CUCKOO_ENABLED").lower() == "true"

        # 自动化
        if os.getenv("SANDBOX_MAX_CONCURRENT"):
            self.settings.max_concurrent_tasks = int(os.getenv("SANDBOX_MAX_CONCURRENT"))

        # 环境
        env = os.getenv("INNORA_ENV", "development")
        try:
            self.environment = Environment(env)
        except Exception:
            self.environment = Environment.DEVELOPMENT

        return self.settings

    def load(self, config_path: Optional[str] = None) -> SandboxSettings:
        """加载配置（文件 + 环境变量）"""
        # 尝试从默认位置加载
        if not config_path:
            for loc in self.DEFAULT_CONFIG_LOCATIONS:
                path = Path(loc).expanduser()
                if path.exists():
                    config_path = str(path)
                    break

        # 从文件加载
        if config_path:
            self.load_from_file(config_path)

        # 环境变量覆盖
        self.load_from_env()

        return self.settings

    def _apply_config(self, data: Dict) -> None:
        """应用配置数据"""
        if not data:
            return

        # CAPE
        if "cape" in data:
            cape = data["cape"]
            self.settings.cape_enabled = cape.get("enabled", self.settings.cape_enabled)
            self.settings.cape_url = cape.get("url", self.settings.cape_url)
            self.settings.cape_api_key = cape.get("api_key", self.settings.cape_api_key)
            self.settings.cape_verify_ssl = cape.get("verify_ssl", self.settings.cape_verify_ssl)
            self.settings.cape_default_timeout = cape.get(
                "timeout", self.settings.cape_default_timeout
            )

        # Cuckoo
        if "cuckoo" in data:
            cuckoo = data["cuckoo"]
            self.settings.cuckoo_enabled = cuckoo.get("enabled", self.settings.cuckoo_enabled)
            self.settings.cuckoo_url = cuckoo.get("url", self.settings.cuckoo_url)

        # 行为监控
        if "behavior" in data:
            behavior = data["behavior"]
            self.settings.enable_injection_detection = behavior.get("injection_detection", True)
            self.settings.enable_anomaly_detection = behavior.get("anomaly_detection", True)
            self.settings.enable_evasion_detection = behavior.get("evasion_detection", True)

        # 自动化
        if "automation" in data:
            auto = data["automation"]
            self.settings.max_concurrent_tasks = auto.get("max_concurrent", 3)
            self.settings.task_timeout = auto.get("timeout", 600)
            self.settings.enable_batch_processing = auto.get("batch", True)

        # IOC
        if "ioc" in data:
            ioc = data["ioc"]
            self.settings.enable_ioc_extraction = ioc.get("extraction", True)
            self.settings.enable_threat_intel = ioc.get("threat_intel", False)

    def validate(self) -> List[str]:
        """验证配置"""
        errors = []

        # CAPE
        if self.settings.cape_enabled:
            if not self.settings.cape_url:
                errors.append("CAPE URL is required when enabled")

        # Cuckoo
        if self.settings.cuckoo_enabled:
            if not self.settings.cuckoo_url:
                errors.append("Cuckoo URL is required when enabled")

        # 自动化
        if self.settings.max_concurrent_tasks < 1:
            errors.append("Max concurrent tasks must be at least 1")

        if self.settings.task_timeout < 60:
            errors.append("Task timeout must be at least 60 seconds")

        return errors

    def to_dict(self) -> Dict:
        """转换为字典"""
        return {
            "cape": {
                "enabled": self.settings.cape_enabled,
                "url": self.settings.cape_url,
                "verify_ssl": self.settings.cape_verify_ssl,
                "timeout": self.settings.cape_default_timeout,
            },
            "cuckoo": {
                "enabled": self.settings.cuckoo_enabled,
                "url": self.settings.cuckoo_url,
            },
            "behavior": {
                "injection_detection": self.settings.enable_injection_detection,
                "anomaly_detection": self.settings.enable_anomaly_detection,
                "evasion_detection": self.settings.enable_evasion_detection,
            },
            "automation": {
                "max_concurrent": self.settings.max_concurrent_tasks,
                "timeout": self.settings.task_timeout,
                "batch": self.settings.enable_batch_processing,
            },
            "ioc": {
                "extraction": self.settings.enable_ioc_extraction,
                "threat_intel": self.settings.enable_threat_intel,
            },
            "environment": self.environment.value,
        }


# ============================================================================
# 便捷函数
# ============================================================================


def load_config(config_path: Optional[str] = None) -> SandboxSettings:
    """加载配置的便捷函数"""
    manager = ConfigurationManager()
    return manager.load(config_path)


def get_settings() -> SandboxSettings:
    """获取设置的便捷函数"""
    return load_config()
