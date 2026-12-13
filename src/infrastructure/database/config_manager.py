"""
数据库配置管理模块

提供动态配置管理功能，支持运行时更新配置参数，
并确保配置更改的持久化和一致性。
"""

import json
import logging
import os
from datetime import datetime
from typing import Any, Dict, List, Optional, Union

import dotenv

from .config import (
    ARCHIVE_OLDER_THAN_DAYS,
    ARCHIVE_STORAGE_PATH,
    DATABASE_MAX_OVERFLOW,
    DATABASE_POOL_PRE_PING,
    DATABASE_POOL_RECYCLE,
    DATABASE_POOL_SIZE,
    DATABASE_TIMEOUT,
    DATABASE_URL,
    ENABLE_PARTITIONING,
    ENABLE_QUERY_MONITORING,
    ENABLE_READ_REPLICAS,
    ENABLE_SENSITIVE_DATA_ENCRYPTION,
    ENCRYPTION_KEY_PATH,
    MIGRATIONS_DIR,
    PARTITION_INTERVAL_DAYS,
    READ_REPLICA_URLS,
    SLOW_QUERY_THRESHOLD_MS,
)


logger = logging.getLogger(__name__)

# 配置文件路径
CONFIG_FILE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "config", "database_config.json"
)
ENV_FILE_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), ".env")


class DatabaseConfigManager:
    """
    数据库配置管理类，提供配置的读取、更新和持久化功能
    """

    _instance = None

    def __new__(cls) -> Any:
        """单例模式，确保全局只有一个配置管理器实例"""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self) -> None:
        """初始化配置管理器"""
        if self._initialized:
            return

        # 确保配置目录存在
        config_dir = os.path.dirname(CONFIG_FILE_PATH)
        os.makedirs(config_dir, exist_ok=True)

        # 加载当前配置
        self._config = self._load_config()

        # 记录默认配置（用于重置）
        self._default_config = self._get_default_config()

        # 记录初始化完成
        self._initialized = True
        logger.info("数据库配置管理器已初始化")

    def _load_config(self) -> Dict[str, Any]:
        """
        加载配置，优先级：配置文件 > 环境变量 > 默认值

        Returns:
            Dict[str, Any]: 配置字典
        """
        # 首先获取默认配置
        config = self._get_default_config()

        # 尝试从配置文件加载
        if os.path.exists(CONFIG_FILE_PATH):
            try:
                with open(CONFIG_FILE_PATH, encoding="utf-8") as f:
                    file_config = json.load(f)
                    config.update(file_config)
                    logger.debug(f"从配置文件加载了 {len(file_config)} 个配置项")
            except Exception as e:
                logger.error(f"从配置文件加载配置失败: {e!s}")

        # 从环境变量加载（高优先级）
        env_config = self._load_from_env()
        if env_config:
            config.update(env_config)
            logger.debug(f"从环境变量加载了 {len(env_config)} 个配置项")

        return config

    def _get_default_config(self) -> Dict[str, Any]:
        """
        获取默认配置

        Returns:
            Dict[str, Any]: 默认配置字典
        """
        return {
            "database_url": DATABASE_URL,
            "pool_size": DATABASE_POOL_SIZE,
            "max_overflow": DATABASE_MAX_OVERFLOW,
            "pool_recycle": DATABASE_POOL_RECYCLE,
            "pool_timeout": DATABASE_TIMEOUT,
            "pool_pre_ping": DATABASE_POOL_PRE_PING,
            "read_replica_urls": READ_REPLICA_URLS,
            "enable_read_replicas": ENABLE_READ_REPLICAS,
            "enable_query_monitoring": ENABLE_QUERY_MONITORING,
            "slow_query_threshold_ms": SLOW_QUERY_THRESHOLD_MS,
            "enable_partitioning": ENABLE_PARTITIONING,
            "partition_interval_days": PARTITION_INTERVAL_DAYS,
            "archive_older_than_days": ARCHIVE_OLDER_THAN_DAYS,
            "archive_storage_path": ARCHIVE_STORAGE_PATH,
            "enable_sensitive_data_encryption": ENABLE_SENSITIVE_DATA_ENCRYPTION,
            "encryption_key_path": ENCRYPTION_KEY_PATH,
            "migrations_dir": MIGRATIONS_DIR,
        }

    def _load_from_env(self) -> Dict[str, Any]:
        """
        从环境变量加载配置

        Returns:
            Dict[str, Any]: 从环境变量加载的配置
        """
        # 重新加载环境变量
        dotenv.load_dotenv(ENV_FILE_PATH, override=True)

        config = {}

        # 数据库连接配置
        if os.getenv("DATABASE_URL"):
            config["database_url"] = os.getenv("DATABASE_URL")

        # 连接池配置
        if os.getenv("DATABASE_POOL_SIZE"):
            config["pool_size"] = int(os.getenv("DATABASE_POOL_SIZE"))

        if os.getenv("DATABASE_MAX_OVERFLOW"):
            config["max_overflow"] = int(os.getenv("DATABASE_MAX_OVERFLOW"))

        if os.getenv("DATABASE_POOL_RECYCLE"):
            config["pool_recycle"] = int(os.getenv("DATABASE_POOL_RECYCLE"))

        if os.getenv("DATABASE_TIMEOUT"):
            config["pool_timeout"] = int(os.getenv("DATABASE_TIMEOUT"))

        if os.getenv("DATABASE_POOL_PRE_PING"):
            config["pool_pre_ping"] = os.getenv("DATABASE_POOL_PRE_PING").lower() == "true"

        # 读写分离配置
        if os.getenv("READ_REPLICA_URLS"):
            config["read_replica_urls"] = (
                os.getenv("READ_REPLICA_URLS").split(",") if os.getenv("READ_REPLICA_URLS") else []
            )
            config["enable_read_replicas"] = len(config["read_replica_urls"]) > 0

        # 监控配置
        if os.getenv("ENABLE_QUERY_MONITORING"):
            config["enable_query_monitoring"] = (
                os.getenv("ENABLE_QUERY_MONITORING").lower() == "true"
            )

        if os.getenv("SLOW_QUERY_THRESHOLD_MS"):
            config["slow_query_threshold_ms"] = int(os.getenv("SLOW_QUERY_THRESHOLD_MS"))

        # 分区配置
        if os.getenv("ENABLE_PARTITIONING"):
            config["enable_partitioning"] = os.getenv("ENABLE_PARTITIONING").lower() == "true"

        if os.getenv("PARTITION_INTERVAL_DAYS"):
            config["partition_interval_days"] = int(os.getenv("PARTITION_INTERVAL_DAYS"))

        # 归档配置
        if os.getenv("ARCHIVE_OLDER_THAN_DAYS"):
            config["archive_older_than_days"] = int(os.getenv("ARCHIVE_OLDER_THAN_DAYS"))

        if os.getenv("ARCHIVE_STORAGE_PATH"):
            config["archive_storage_path"] = os.getenv("ARCHIVE_STORAGE_PATH")

        # 加密配置
        if os.getenv("ENABLE_SENSITIVE_DATA_ENCRYPTION"):
            config["enable_sensitive_data_encryption"] = (
                os.getenv("ENABLE_SENSITIVE_DATA_ENCRYPTION").lower() == "true"
            )

        if os.getenv("ENCRYPTION_KEY_PATH"):
            config["encryption_key_path"] = os.getenv("ENCRYPTION_KEY_PATH")

        return config

    def get_config(self, key: Optional[str] = None) -> Any:
        """
        获取配置值

        Args:
            key: 配置键名，如果为None则返回整个配置字典

        Returns:
            Any: 配置值或整个配置字典
        """
        if key is None:
            return self._config.copy()

        return self._config.get(key)

    def update_config(self, key: str, value: Any) -> bool:
        """
        更新配置值

        Args:
            key: 配置键名
            value: 新的配置值

        Returns:
            bool: 更新是否成功
        """
        if key not in self._config:
            logger.warning(f"尝试更新不存在的配置项: {key}")
            return False

        # 类型检查
        old_value = self._config[key]
        if not isinstance(value, type(old_value)) and old_value is not None:
            logger.warning(f"配置项 {key} 的类型不匹配: 期望 {type(old_value)}, 实际 {type(value)}")
            return False

        # 更新配置
        self._config[key] = value
        logger.info(f"已更新配置项 {key}: {old_value} -> {value}")

        return True

    def save_config(self) -> bool:
        """
        保存配置到文件

        Returns:
            bool: 保存是否成功
        """
        try:
            with open(CONFIG_FILE_PATH, "w", encoding="utf-8") as f:
                json.dump(self._config, f, indent=2, ensure_ascii=False)

            logger.info(f"配置已保存到 {CONFIG_FILE_PATH}")
            return True
        except Exception as e:
            logger.error(f"保存配置失败: {e!s}")
            return False

    def update_env_file(self) -> bool:
        """
        更新环境变量文件

        Returns:
            bool: 更新是否成功
        """
        try:
            # 加载现有的.env文件
            env_vars = {}
            if os.path.exists(ENV_FILE_PATH):
                with open(ENV_FILE_PATH, encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#") and "=" in line:
                            key, value = line.split("=", 1)
                            env_vars[key] = value

            # 更新环境变量
            env_vars["DATABASE_URL"] = self._config["database_url"]
            env_vars["DATABASE_POOL_SIZE"] = str(self._config["pool_size"])
            env_vars["DATABASE_MAX_OVERFLOW"] = str(self._config["max_overflow"])
            env_vars["DATABASE_POOL_RECYCLE"] = str(self._config["pool_recycle"])
            env_vars["DATABASE_TIMEOUT"] = str(self._config["pool_timeout"])
            env_vars["DATABASE_POOL_PRE_PING"] = (
                "true" if self._config["pool_pre_ping"] else "false"
            )

            if self._config["read_replica_urls"]:
                env_vars["READ_REPLICA_URLS"] = ",".join(self._config["read_replica_urls"])
            else:
                env_vars["READ_REPLICA_URLS"] = ""

            env_vars["ENABLE_QUERY_MONITORING"] = (
                "true" if self._config["enable_query_monitoring"] else "false"
            )
            env_vars["SLOW_QUERY_THRESHOLD_MS"] = str(self._config["slow_query_threshold_ms"])

            env_vars["ENABLE_PARTITIONING"] = (
                "true" if self._config["enable_partitioning"] else "false"
            )
            env_vars["PARTITION_INTERVAL_DAYS"] = str(self._config["partition_interval_days"])

            env_vars["ARCHIVE_OLDER_THAN_DAYS"] = str(self._config["archive_older_than_days"])
            env_vars["ARCHIVE_STORAGE_PATH"] = self._config["archive_storage_path"]

            env_vars["ENABLE_SENSITIVE_DATA_ENCRYPTION"] = (
                "true" if self._config["enable_sensitive_data_encryption"] else "false"
            )
            env_vars["ENCRYPTION_KEY_PATH"] = self._config["encryption_key_path"]

            # 写入.env文件
            with open(ENV_FILE_PATH, "w", encoding="utf-8") as f:
                for key, value in env_vars.items():
                    f.write(f"{key}={value}\n")

            logger.info(f"环境变量已更新到 {ENV_FILE_PATH}")

            # 重新加载环境变量
            dotenv.load_dotenv(ENV_FILE_PATH, override=True)

            return True
        except Exception as e:
            logger.error(f"更新环境变量文件失败: {e!s}")
            return False

    def apply_config(self) -> bool:
        """
        应用配置更改，保存配置并更新环境变量

        Returns:
            bool: 应用是否成功
        """
        # 保存配置到文件
        if not self.save_config():
            return False

        # 更新环境变量文件
        if not self.update_env_file():
            return False

        logger.info("配置更改已成功应用")
        return True

    def reset_to_default(self) -> bool:
        """
        重置配置到默认值

        Returns:
            bool: 重置是否成功
        """
        self._config = self._default_config.copy()
        logger.info("配置已重置为默认值")

        # 保存并应用
        return self.apply_config()

    def validate_config(self) -> Dict[str, Any]:
        """
        验证当前配置的有效性

        Returns:
            Dict[str, Any]: 验证结果
        """
        issues = []

        # 检查数据库URL
        if not self._config.get("database_url"):
            issues.append("database_url 不能为空")

        # 检查连接池参数
        if self._config.get("pool_size", 0) <= 0:
            issues.append("pool_size 必须大于0")

        if self._config.get("max_overflow", 0) < 0:
            issues.append("max_overflow 不能小于0")

        if self._config.get("pool_recycle", 0) <= 0:
            issues.append("pool_recycle 必须大于0")

        if self._config.get("pool_timeout", 0) <= 0:
            issues.append("pool_timeout 必须大于0")

        # 检查读写分离配置
        if self._config.get("enable_read_replicas") and not self._config.get("read_replica_urls"):
            issues.append("启用了读写分离但没有提供副本URL")

        # 检查分区配置
        if (
            self._config.get("enable_partitioning")
            and self._config.get("partition_interval_days", 0) <= 0
        ):
            issues.append("启用了分区但分区间隔天数无效")

        # 检查归档配置
        if self._config.get("archive_older_than_days", 0) <= 0:
            issues.append("archive_older_than_days 必须大于0")

        if not self._config.get("archive_storage_path"):
            issues.append("archive_storage_path 不能为空")

        # 检查加密配置
        if self._config.get("enable_sensitive_data_encryption") and not self._config.get(
            "encryption_key_path"
        ):
            issues.append("启用了敏感数据加密但没有提供密钥路径")

        return {"valid": len(issues) == 0, "issues": issues}

    def get_config_history(self) -> List[Dict[str, Any]]:
        """
        获取配置更改历史

        Returns:
            List[Dict[str, Any]]: 配置更改历史
        """
        history_file = os.path.join(
            os.path.dirname(CONFIG_FILE_PATH), "database_config_history.json"
        )

        if not os.path.exists(history_file):
            return []

        try:
            with open(history_file, encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"加载配置历史失败: {e!s}")
            return []

    def save_config_history(self, changes: Dict[str, Any], comment: str = "") -> bool:
        """
        保存配置更改历史

        Args:
            changes: 更改的配置项
            comment: 更改注释

        Returns:
            bool: 保存是否成功
        """
        history_file = os.path.join(
            os.path.dirname(CONFIG_FILE_PATH), "database_config_history.json"
        )

        # 加载现有历史
        history = self.get_config_history()

        # 添加新记录
        history.append(
            {"timestamp": datetime.now().isoformat(), "changes": changes, "comment": comment}
        )

        # 保留最近100条记录
        if len(history) > 100:
            history = history[-100:]

        try:
            with open(history_file, "w", encoding="utf-8") as f:
                json.dump(history, f, indent=2, ensure_ascii=False)

            logger.info(f"配置历史已保存到 {history_file}")
            return True
        except Exception as e:
            logger.error(f"保存配置历史失败: {e!s}")
            return False


# 创建配置管理器工厂函数
def get_config_manager() -> DatabaseConfigManager:
    """
    获取数据库配置管理器单例

    Returns:
        DatabaseConfigManager: 配置管理器实例
    """
    return DatabaseConfigManager()


if __name__ == "__main__":
    # 作为脚本运行时的简单命令行界面
    import argparse

    parser = argparse.ArgumentParser(description="数据库配置管理工具")
    parser.add_argument("--get", help="获取指定配置项的值")
    parser.add_argument("--set", help="设置指定配置项的值，格式为key=value")
    parser.add_argument("--show", action="store_true", help="显示所有配置")
    parser.add_argument("--validate", action="store_true", help="验证当前配置")
    parser.add_argument("--reset", action="store_true", help="重置配置为默认值")
    parser.add_argument("--save", action="store_true", help="保存当前配置")
    parser.add_argument("--history", action="store_true", help="显示配置更改历史")
    parser.add_argument("--comment", help="设置配置更改的注释")

    args = parser.parse_args()

    config_manager = get_config_manager()

    if args.get:
        value = config_manager.get_config(args.get)
        print(f"{args.get} = {value}")

    if args.set:
        if "=" not in args.set:
            print("错误: --set参数格式应为key=value")
        else:
            key, value_str = args.set.split("=", 1)

            # 尝试转换值的类型
            old_value = config_manager.get_config(key)
            if old_value is not None:
                if isinstance(old_value, bool):
                    value = value_str.lower() in ("true", "yes", "1")
                elif isinstance(old_value, int):
                    value = int(value_str)
                elif isinstance(old_value, float):
                    value = float(value_str)
                elif isinstance(old_value, list):
                    value = value_str.split(",") if value_str else []
                else:
                    value = value_str
            else:
                value = value_str

            if config_manager.update_config(key, value):
                print(f"已更新 {key} = {value}")

                # 保存更改
                changes = {key: {"old": old_value, "new": value}}

                if args.save:
                    if config_manager.apply_config():
                        print("配置已保存并应用")
                    else:
                        print("保存配置失败")

                    # 保存历史
                    config_manager.save_config_history(changes, args.comment or "")
            else:
                print(f"更新 {key} 失败")

    if args.show:
        config = config_manager.get_config()
        print("当前配置:")
        for key, value in sorted(config.items()):
            print(f"{key} = {value}")

    if args.validate:
        result = config_manager.validate_config()
        if result["valid"]:
            print("配置验证通过")
        else:
            print("配置验证失败:")
            for issue in result["issues"]:
                print(f" - {issue}")

    if args.reset:
        if config_manager.reset_to_default():
            print("配置已重置为默认值")
        else:
            print("重置配置失败")

    if args.save and not args.set:
        if config_manager.apply_config():
            print("配置已保存并应用")
        else:
            print("保存配置失败")

    if args.history:
        history = config_manager.get_config_history()
        if history:
            print("配置更改历史:")
            for i, entry in enumerate(reversed(history), 1):
                timestamp = entry["timestamp"]
                changes = entry["changes"]
                comment = entry["comment"]

                print(f"{i}. {timestamp}")
                if comment:
                    print(f"   注释: {comment}")
                for key, change in changes.items():
                    print(f"   - {key}: {change['old']} -> {change['new']}")
                print()
        else:
            print("没有配置更改历史")
