#!/usr/bin/env python3

"""
服务管理模块

提供服务检查、启动和连接管理的功能，帮助确保主要分析服务可用。
实现防御性编程策略，避免因服务不可用而导致的分析失败。
"""

import asyncio
import atexit
import json
import logging
import os
import socket
import sys
from collections.abc import Awaitable, Callable
from typing import Any, Dict, List, Optional, TypeVar


# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("service_manager")

# 定义安全的异步执行函数
T = TypeVar("T")


async def safe_async_run[T](func: Callable[..., Awaitable[T]], *args: Any, **kwargs: Any) -> T:
    """
    安全地执行异步函数，处理可能的事件循环问题

    Args:
        func: 要执行的异步函数
        *args: 传递给函数的位置参数
        **kwargs: 传递给函数的关键字参数

    Returns:
        函数的返回值
    """
    try:
        # 尝试获取当前事件循环
        loop = asyncio.get_running_loop()
        return await func(*args, **kwargs)
    except RuntimeError:
        # 如果当前没有事件循环，创建一个新的
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            return loop.run_until_complete(func(*args, **kwargs))
        finally:
            # 确保关闭事件循环前清理异步生成器
            loop.run_until_complete(loop.shutdown_asyncgens())
            loop.close()


# 依赖路径检查器
class DependencyPathChecker:
    """负责检查依赖文件路径，支持多路径搜索"""

    @staticmethod
    def find_file(filename: str, search_paths: List[str]) -> Optional[str]:
        """在多个路径中搜索文件

        Args:
            filename: 要查找的文件名
            search_paths: 搜索路径列表

        Returns:
            找到的文件完整路径，如果未找到则返回None
        """
        for path in search_paths:
            full_path = os.path.join(path, filename)
            if os.path.exists(full_path):
                logger.debug(f"依赖文件 '{filename}' 找到于: {full_path}")
                return full_path

        logger.warning(f"依赖文件 '{filename}' 未找到，搜索路径: {search_paths}")
        return None

    @staticmethod
    def get_requirement_paths(project_root: str) -> List[str]:
        """获取可能的requirements.txt路径列表

        Args:
            project_root: 项目根目录

        Returns:
            可能的路径列表
        """
        return [
            os.path.join(project_root, "requirements.txt"),
            os.path.join(project_root, "analysis-engine", "requirements.txt"),
            os.path.join(project_root, "analysis_engine", "requirements.txt"),
            os.path.join(project_root, "src", "analysis_engine", "requirements.txt"),
        ]

    @staticmethod
    def check_dependencies(project_root: str) -> Dict[str, Any]:
        """检查项目依赖文件是否存在

        Args:
            project_root: 项目根目录

        Returns:
            Dict: 依赖检查结果
        """
        results = {}

        # 检查requirements.txt
        req_paths = DependencyPathChecker.get_requirement_paths(project_root)
        req_path = DependencyPathChecker.find_file("requirements.txt", req_paths)
        results["requirements_txt"] = {"found": req_path is not None, "path": req_path}

        # 检查配置文件
        config_path = os.path.join(project_root, "config.json")
        results["config_json"] = {
            "found": os.path.exists(config_path),
            "path": config_path if os.path.exists(config_path) else None,
        }

        return results


# 定义模拟AI客户端类，在真实服务不可用时提供降级服务
class MockAIClient:
    """提供模拟的AI服务，当真实服务不可用时使用"""

    def __init__(self, **kwargs: Any) -> None:
        """初始化模拟AI客户端

        Args:
            **kwargs: 构造参数，与真实客户端保持一致的接口
        """
        logger.warning("使用模拟AI客户端 - 真实AI服务不可用")

    def analyze_crypto_code(self, code: Any, context: Optional[Any] = None) -> Any:
        """模拟加密代码分析功能

        Args:
            code: 代码内容
            context: 上下文信息

        Returns:
            Dict: 模拟分析结果
        """
        return {
            "risk_level": "Medium",
            "findings": ["模拟分析结果 - 真实AI服务不可用"],
            "recommendations": ["启动AI服务以获取真实分析结果"],
        }

    def analyze_binary(self, binary_info: Any) -> Any:
        """模拟二进制分析功能

        Args:
            binary_info: 二进制信息

        Returns:
            Dict: 模拟分析结果
        """
        return {
            "risk_level": "Medium",
            "findings": ["模拟分析结果 - 真实AI服务不可用"],
            "recommendations": ["启动AI服务以获取真实分析结果"],
        }

    def analyze_apk_security(self, apk_info: Any) -> Any:
        """模拟APK安全分析功能

        Args:
            apk_info: APK信息

        Returns:
            Dict: 模拟分析结果
        """
        return {
            "risk_level": "Medium",
            "security_score": 70,
            "findings": ["模拟分析结果 - 真实AI服务不可用"],
            "recommendations": ["启动AI服务以获取真实分析结果"],
        }


class ServiceManager:
    """服务管理器，负责检查和启动分析所需的服务"""

    def __init__(self, config_file: str = None) -> None:
        """初始化服务管理器

        Args:
            config_file: 配置文件路径，默认使用项目根目录的config.json
        """
        # 获取项目根目录
        self.project_root = self._get_project_root()

        # 加载配置
        self.config = self._load_config(config_file)

        # 初始化服务状态跟踪
        self.services = {
            "ai_service": {
                "enabled": self.config.get("ai_service", {}).get("enabled", False),
                "url": self.config.get("ai_service", {}).get("url", "http://localhost:8080"),
                "process": None,
                "running": False,
            },
            "autogdb": {
                "enabled": self.config.get("autogdb", {}).get("enabled", False),
                "process": None,
                "running": False,
                "port": self.config.get("autogdb", {}).get("port", 8888),
            },
        }

        # 加载环境变量
        self._load_env()

        # 注册退出处理函数，确保子进程被清理
        atexit.register(self.cleanup)

    def _get_project_root(self) -> str:
        """获取项目根目录

        Returns:
            str: 项目根目录路径
        """
        # 从环境变量获取
        if "PROJECT_ROOT" in os.environ:
            return os.environ["PROJECT_ROOT"]

        # 或者从当前文件推测
        current_file = os.path.abspath(__file__)
        parent_dir = os.path.dirname(current_file)
        # 向上两级目录通常是项目根目录
        return os.path.abspath(os.path.join(parent_dir, "../.."))

    def _load_config(self, config_file: Optional[str] = None) -> Dict[str, Any]:
        """加载配置文件

        Args:
            config_file: 配置文件路径，默认使用项目根目录的config.json

        Returns:
            Dict: 配置字典
        """
        if not config_file:
            config_file = os.path.join(self.project_root, "config.json")

        try:
            with open(config_file, encoding="utf-8") as f:
                return json.load(f)
        except (FileNotFoundError, json.JSONDecodeError) as e:
            logger.warning(f"加载配置文件失败: {e}，将使用默认配置")
            return {
                "ai_service": {"enabled": True, "url": "http://localhost:8080"},
                "autogdb": {"enabled": True, "port": 8888},
            }

    def _load_env(self) -> None:
        """加载环境变量文件（.env）"""
        env_file = os.path.join(self.project_root, ".env")
        if os.path.exists(env_file):
            try:
                with open(env_file, encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        key, value = line.split("=", 1)
                        # 避免覆盖已设置的环境变量
                        if key not in os.environ:
                            os.environ[key] = value
                logger.debug("已加载.env环境变量")
            except Exception as e:
                logger.warning(f"加载.env文件失败: {e}")

    def is_port_in_use(self, port: int) -> bool:
        """检查端口是否已被占用

        Args:
            port: 端口号

        Returns:
            bool: 如果端口已被占用返回True，否则返回False
        """
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            return s.connect_ex(("localhost", port)) == 0

    def check_ai_service(self) -> bool:
        """检查AI服务是否可用

        Returns:
            bool: 如果服务可用返回True，否则返回False
        """
        if not self.services["ai_service"]["enabled"]:
            logger.info("AI服务未启用")
            return False

        # 检查OpenAI API密钥是否设置
        if os.environ.get("OPENAI_API_KEY"):
            logger.info("OpenAI API密钥已配置，API服务可用")
            self.services["ai_service"]["running"] = True
            return True

        # 检查Claude API密钥是否设置
        if os.environ.get("ANTHROPIC_API_KEY"):
            logger.info("Claude API密钥已配置，API服务可用")
            self.services["ai_service"]["running"] = True
            return True

        logger.warning("未找到API密钥，AI服务不可用")
        return False

    def check_autogdb(self) -> bool:
        """检查AutoGDB服务是否可用

        Returns:
            bool: 如果服务可用返回True，否则返回False
        """
        if not self.services["autogdb"]["enabled"]:
            logger.info("AutoGDB未启用")
            return False

        port = self.services["autogdb"]["port"]
        # AutoGDB不需要预先启动，只需检查端口是否可用
        if self.is_port_in_use(port):
            logger.warning(f"端口 {port} 已被占用，AutoGDB可能无法启动")
            return False

        logger.info("AutoGDB端口可用")
        return True

    def start_ai_service(self) -> bool:
        """启动AI服务

        Returns:
            bool: 如果启动成功返回True，否则返回False
        """
        if not self.services["ai_service"]["enabled"]:
            return False

        # 对于API模式，不需要启动本地服务，只需检查API密钥是否可用
        return self.check_ai_service()

    def cleanup(self) -> None:
        """清理服务进程"""
        for service_name, service_info in self.services.items():
            process = service_info.get("process")
            if process:
                try:
                    logger.info(f"正在停止{service_name}服务 (PID: {process.pid})...")
                    process.terminate()
                    process.wait(timeout=5)
                except Exception as e:
                    logger.warning(f"停止{service_name}服务时出错: {e}")
                    try:
                        process.kill()
                    except Exception:
                        pass

    def ensure_services(self) -> Dict[str, bool]:
        """确保所有必要的服务可用，如果需要则启动它们

        Returns:
            Dict[str, bool]: 服务状态字典，键为服务名，值为是否可用
        """
        status = {}

        # 检查AI服务
        if self.services["ai_service"]["enabled"]:
            ai_available = self.check_ai_service()
            if not ai_available:
                ai_available = self.start_ai_service()
            status["ai_service"] = ai_available
        else:
            status["ai_service"] = False

        # 检查AutoGDB
        if self.services["autogdb"]["enabled"]:
            autogdb_available = self.check_autogdb()
            status["autogdb"] = autogdb_available
        else:
            status["autogdb"] = False

        return status

    def get_ai_client(self) -> Any:
        """获取AI服务客户端

        Returns:
            客户端对象，实际客户端或模拟客户端（永不返回None）
        """
        use_mock = self.config.get("use_mock_services", False)

        # 如果服务未启用或未运行，且配置为不使用模拟服务，则返回模拟客户端
        if (
            not self.services["ai_service"]["enabled"]
            or not self.services["ai_service"]["running"]
            or use_mock
        ):
            logger.warning("AI服务不可用，将使用模拟客户端")
            return MockAIClient(base_url=self.services["ai_service"]["url"])

        try:
            # 动态导入AI客户端
            sys.path.insert(0, os.path.join(self.project_root, "src"))
            from src.api.services.ai_service import AIServiceClient

            return AIServiceClient(base_url=self.services["ai_service"]["url"])
        except ImportError as e:
            logger.error(f"导入AI客户端时出错: {e}，将使用模拟客户端")
            return MockAIClient(base_url=self.services["ai_service"]["url"])
        except Exception as e:
            logger.error(f"创建AI客户端时出错: {e}，将使用模拟客户端")
            return MockAIClient(base_url=self.services["ai_service"]["url"])

    def get_autogdb_engine(self) -> Optional[Any]:
        """获取AutoGDB引擎实例

        Returns:
            AutoGDBEngine实例，如果服务不可用则返回None
        """
        if not self.services["autogdb"]["enabled"]:
            return None

        try:
            # 动态导入AutoGDB引擎
            sys.path.insert(0, os.path.join(self.project_root, "src"))
            from modules.autogdb.autogdb_engine import AutoGDBEngine

            # 配置引擎
            config = {
                "server_port": self.services["autogdb"]["port"],
                "debug": True,
                "enable_ai_analysis": self.services["ai_service"]["running"],
            }

            return AutoGDBEngine(config=config)
        except ImportError as e:
            logger.error(f"导入AutoGDB引擎时出错: {e}")
            return None
        except Exception as e:
            logger.error(f"创建AutoGDB引擎时出错: {e}")
            return None


# 单例实例，方便导入
_instance = None


def get_instance(config_file: Optional[str] = None) -> ServiceManager:
    """获取ServiceManager的单例实例

    Args:
        config_file: 配置文件路径

    Returns:
        ServiceManager实例
    """
    global _instance
    if _instance is None:
        _instance = ServiceManager(config_file=config_file)
    return _instance


# 便捷函数
def ensure_services(config_file: Optional[str] = None) -> Dict[str, bool]:
    """确保所有必要的服务可用

    Args:
        config_file: 配置文件路径

    Returns:
        Dict[str, bool]: 服务状态字典
    """
    manager = get_instance(config_file)
    return manager.ensure_services()


def get_ai_client(config_file: Optional[str] = None) -> Any:
    """获取AI服务客户端

    Args:
        config_file: 配置文件路径

    Returns:
        AI服务客户端对象，实际客户端或模拟客户端（永不返回None）
    """
    manager = get_instance(config_file)
    return manager.get_ai_client()


def get_autogdb_engine(config_file: Optional[str] = None) -> Optional[Any]:
    """获取AutoGDB引擎实例

    Args:
        config_file: 配置文件路径

    Returns:
        AutoGDBEngine实例，如果服务不可用则返回None
    """
    manager = get_instance(config_file)
    return manager.get_autogdb_engine()
