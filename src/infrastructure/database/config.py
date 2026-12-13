"""
数据库配置模块

提供数据库连接配置参数和环境设置。
"""

import os

from dotenv import load_dotenv


# 加载环境变量
load_dotenv()

# 数据库连接URL
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./innora_sentinel.db")

# 池化配置
DATABASE_POOL_SIZE = int(os.getenv("DATABASE_POOL_SIZE", "20"))
DATABASE_MAX_OVERFLOW = int(os.getenv("DATABASE_MAX_OVERFLOW", "10"))
DATABASE_POOL_RECYCLE = int(os.getenv("DATABASE_POOL_RECYCLE", "3600"))  # 1小时
DATABASE_POOL_PRE_PING = os.getenv("DATABASE_POOL_PRE_PING", "true").lower() == "true"

# 超时设置
DATABASE_TIMEOUT = int(os.getenv("DATABASE_TIMEOUT", "60"))  # 60秒

# 迁移配置
MIGRATIONS_DIR = os.path.join(os.path.dirname(__file__), "migrations")

# 分区配置
ENABLE_PARTITIONING = os.getenv("ENABLE_PARTITIONING", "true").lower() == "true"
PARTITION_INTERVAL_DAYS = int(os.getenv("PARTITION_INTERVAL_DAYS", "30"))  # 默认30天一个分区

# 读写分离配置
READ_REPLICA_URLS = (
    os.getenv("READ_REPLICA_URLS", "").split(",") if os.getenv("READ_REPLICA_URLS") else []
)
ENABLE_READ_REPLICAS = len(READ_REPLICA_URLS) > 0

# 数据归档配置
ARCHIVE_OLDER_THAN_DAYS = int(os.getenv("ARCHIVE_OLDER_THAN_DAYS", "365"))  # 默认1年后归档
ARCHIVE_STORAGE_PATH = os.getenv("ARCHIVE_STORAGE_PATH", "./data/archives")

# 加密配置
ENABLE_SENSITIVE_DATA_ENCRYPTION = (
    os.getenv("ENABLE_SENSITIVE_DATA_ENCRYPTION", "true").lower() == "true"
)
ENCRYPTION_KEY_PATH = os.getenv("ENCRYPTION_KEY_PATH", "./data/keys/db_encryption_key.key")

# 缓存配置
RESULT_CACHE_TTL = int(os.getenv("RESULT_CACHE_TTL", "86400"))  # 默认24小时

# 性能监控
ENABLE_QUERY_MONITORING = os.getenv("ENABLE_QUERY_MONITORING", "true").lower() == "true"
SLOW_QUERY_THRESHOLD_MS = int(os.getenv("SLOW_QUERY_THRESHOLD_MS", "1000"))  # 1秒

# 防止SQL注入配置
ENABLE_SQL_INJECTION_PROTECTION = (
    os.getenv("ENABLE_SQL_INJECTION_PROTECTION", "true").lower() == "true"
)
