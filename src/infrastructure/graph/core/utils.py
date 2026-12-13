"""
知识图谱工具模块

为各个核心组件提供通用工具函数和类，包括单例模式实现、日志记录、
数据处理、向量操作和配置加载等功能。
"""

import hashlib
import json
import logging
import os
import re
import threading
from typing import Any, Dict, Generic, List, Optional, Type, TypeVar, Union, cast


# 类型变量
T = TypeVar("T")

# 配置日志记录
logger = logging.getLogger(__name__)


class Singleton(type):
    """
    单例元类

    确保一个类只有一个实例，并提供全局访问点。
    """

    _instances: Dict[Type, Any] = {}
    _lock = threading.Lock()

    def __call__(cls, *args: Any, **kwargs: Any) -> Any:
        with cls._lock:
            if cls not in cls._instances:
                instance = super().__call__(*args, **kwargs)
                cls._instances[cls] = instance
        return cls._instances[cls]


def load_config(config_path: str) -> Dict[str, Any]:
    """
    加载配置文件

    Args:
        config_path: 配置文件路径

    Returns:
        配置字典
    """
    if not os.path.exists(config_path):
        logger.warning(f"配置文件不存在: {config_path}")
        return {}

    try:
        with open(config_path, encoding="utf-8") as f:
            if config_path.endswith(".json"):
                return json.load(f)
            if config_path.endswith(".yaml") or config_path.endswith(".yml"):
                try:
                    import yaml

                    return yaml.safe_load(f)
                except ImportError:
                    logger.error("需要安装PyYAML库来解析YAML配置")
                    return {}
            else:
                logger.warning(f"不支持的配置文件格式: {config_path}")
                return {}
    except Exception as e:
        logger.error(f"加载配置文件失败: {e}")
        return {}


def compute_hash(data: Union[str, bytes, Dict, List]) -> str:
    """
    计算数据的哈希值

    Args:
        data: 要哈希的数据

    Returns:
        MD5哈希值
    """
    if isinstance(data, (dict, list)):
        data = json.dumps(data, sort_keys=True)

    if isinstance(data, str):
        data = data.encode("utf-8")

    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def compute_similarity(vec1: List[float], vec2: List[float]) -> float:
    """
    计算两个向量的余弦相似度

    Args:
        vec1: 第一个向量
        vec2: 第二个向量

    Returns:
        余弦相似度 (0-1)
    """
    if len(vec1) != len(vec2):
        raise ValueError(f"向量维度不匹配: {len(vec1)} vs {len(vec2)}")

    # 计算点积
    dot_product = sum(a * b for a, b in zip(vec1, vec2))

    # 计算向量模长
    magnitude1 = sum(a * a for a in vec1) ** 0.5
    magnitude2 = sum(b * b for b in vec2) ** 0.5

    # 防止除零
    if magnitude1 == 0 or magnitude2 == 0:
        return 0.0

    return dot_product / (magnitude1 * magnitude2)


def normalize_vector(vec: List[float]) -> List[float]:
    """
    规范化向量

    Args:
        vec: 输入向量

    Returns:
        规范化后的向量
    """
    magnitude = sum(v * v for v in vec) ** 0.5

    if magnitude == 0:
        return [0.0] * len(vec)

    return [v / magnitude for v in vec]


def chunk_text(text: str, chunk_size: int = 512, overlap: int = 50) -> List[str]:
    """
    将文本分块

    Args:
        text: 文本内容
        chunk_size: 块大小
        overlap: 重叠大小

    Returns:
        文本块列表
    """
    if not text:
        return []

    # 按自然段落分割
    paragraphs = re.split(r"\n\s*\n", text)

    chunks = []
    current_chunk = ""

    for paragraph in paragraphs:
        paragraph = paragraph.strip()
        if not paragraph:
            continue

        # 如果段落太长，进行拆分
        if len(paragraph) > chunk_size:
            # 按句子分割
            sentences = re.split(r"(?<=[.!?])\s+", paragraph)

            for sentence in sentences:
                sentence = sentence.strip()
                if not sentence:
                    continue

                # 如果当前块+新句子超过块大小，添加当前块到结果
                if len(current_chunk) + len(sentence) > chunk_size:
                    if current_chunk:
                        chunks.append(current_chunk)

                        # 保留重叠部分
                        words = current_chunk.split()
                        if len(words) > overlap:
                            current_chunk = " ".join(words[-overlap:])
                        else:
                            current_chunk = ""

                # 添加句子到当前块
                if current_chunk:
                    current_chunk += " " + sentence
                else:
                    current_chunk = sentence
        else:
            # 如果当前块+新段落超过块大小，添加当前块到结果
            if len(current_chunk) + len(paragraph) > chunk_size:
                if current_chunk:
                    chunks.append(current_chunk)

                    # 保留重叠部分
                    words = current_chunk.split()
                    if len(words) > overlap:
                        current_chunk = " ".join(words[-overlap:])
                    else:
                        current_chunk = ""

            # 添加段落到当前块
            if current_chunk:
                current_chunk += "\n\n" + paragraph
            else:
                current_chunk = paragraph

    # 添加最后一个块
    if current_chunk:
        chunks.append(current_chunk)

    return chunks


def get_url_content(url: str, timeout: int = 10) -> Optional[str]:
    """
    获取URL内容

    Args:
        url: 目标URL
        timeout: 超时时间(秒)

    Returns:
        URL内容或None
    """
    try:
        import requests

        response = requests.get(url, timeout=timeout)
        response.raise_for_status()
        return response.text
    except ImportError:
        logger.error("需要安装requests库来获取URL内容")
        return None
    except Exception as e:
        logger.error(f"获取URL内容失败: {e}")
        return None


def clean_text(text: str) -> str:
    """
    清理文本

    Args:
        text: 输入文本

    Returns:
        清理后的文本
    """
    # 去除多余空白
    text = re.sub(r"\s+", " ", text)

    # 去除控制字符
    text = re.sub(r"[\x00-\x1F\x7F]", "", text)

    # 规范化引号
    text = text.replace('"', '"').replace('"', '"')
    text = text.replace(""", "'").replace(""", "'")

    return text.strip()


def safe_json_loads(text: str, default: Any = None) -> Any:
    """
    安全解析JSON

    Args:
        text: JSON字符串
        default: 解析失败时的默认值

    Returns:
        解析结果或默认值
    """
    try:
        return json.loads(text)
    except Exception as e:
        logger.warning(f"JSON解析失败: {e}")
        return default


def get_memory_usage() -> Dict[str, float]:
    """
    获取当前进程的内存使用情况

    Returns:
        内存使用信息字典(MB)
    """
    try:
        import psutil

        process = psutil.Process(os.getpid())
        mem_info = process.memory_info()

        return {
            "rss": mem_info.rss / (1024 * 1024),  # 常驻内存(MB)
            "vms": mem_info.vms / (1024 * 1024),  # 虚拟内存(MB)
        }
    except ImportError:
        logger.warning("需要安装psutil库来获取内存使用情况")
        return {"rss": 0.0, "vms": 0.0}
    except Exception as e:
        logger.error(f"获取内存使用情况失败: {e}")
        return {"rss": 0.0, "vms": 0.0}


class DataBatcher:
    """批处理工具类"""

    @staticmethod
    def batch(items: List[T], batch_size: int) -> List[List[T]]:
        """
        将列表分批

        Args:
            items: 项目列表
            batch_size: 批大小

        Returns:
            批次列表
        """
        return [items[i : i + batch_size] for i in range(0, len(items), batch_size)]
