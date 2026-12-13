"""
统一版本管理模块

Single Source of Truth (SSoT) - 所有版本号应从本模块导入
"""

from importlib.metadata import PackageNotFoundError, version
from pathlib import Path


# 项目根目录
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def get_version() -> str:
    """动态获取项目版本号"""
    try:
        # 优先从已安装的包获取
        return version("innora-sentinel")
    except PackageNotFoundError:
        # 回退：尝试从VERSION文件读取
        version_file = PROJECT_ROOT / "VERSION"
        if version_file.exists():
            return version_file.read_text().strip()
        # 开发环境回退
        return "0.9.0rc1"


__version__ = get_version()

# 为方便导入
__all__ = ["__version__", "get_version"]
