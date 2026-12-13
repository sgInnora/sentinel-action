"""资源类型定义"""

from enum import Enum


class ResourceType(Enum):
    """分析过程中使用的资源类型"""

    FILE = "file"
    TEMP_FILE = "temp_file"
    TEMP_DIR = "temp_dir"
    PROCESS = "process"
    NETWORK = "network"
    MEMORY = "memory"
