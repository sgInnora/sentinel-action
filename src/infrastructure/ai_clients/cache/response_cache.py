import hashlib
import os
import pickle
import time
from typing import Any, Dict, Optional


class ResponseCache:
    """简单的响应缓存实现"""

    def __init__(self, cache_dir: str = ".cache/responses", ttl: int = 3600) -> None:
        """初始化响应缓存

        Args:
            cache_dir: 缓存文件存储目录
            ttl: 缓存有效期（秒）
        """
        self.cache_dir = cache_dir
        self.ttl = ttl
        os.makedirs(cache_dir, exist_ok=True)

    def _generate_key(self, prompt: str, **kwargs: Any) -> str:
        """基于请求参数生成缓存键

        Args:
            prompt: 输入提示词
            **kwargs: 其他参数

        Returns:
            缓存键字符串
        """
        # 将所有相关参数合并为字典
        key_dict = {"prompt": prompt}
        # 只包含影响结果的关键参数
        important_params = ["model", "temperature", "max_tokens", "top_p"]
        for param in important_params:
            if param in kwargs:
                key_dict[param] = kwargs[param]

        # 序列化并计算哈希值
        serialized = str(sorted(key_dict.items()))
        return hashlib.md5(serialized.encode()).hexdigest()  # nosec B324

    def _get_cache_path(self, key: str) -> str:
        """获取缓存文件路径

        Args:
            key: 缓存键

        Returns:
            缓存文件的完整路径
        """
        return os.path.join(self.cache_dir, f"{key}.pkl")

    def get(self, prompt: str, **kwargs: Any) -> Optional[Dict[str, Any]]:
        """获取缓存的响应

        Args:
            prompt: 输入提示词
            **kwargs: 其他参数

        Returns:
            缓存的响应，如果不存在或已过期则返回None
        """
        key = self._generate_key(prompt, **kwargs)
        cache_path = self._get_cache_path(key)

        if not os.path.exists(cache_path):
            return None

        try:
            with open(cache_path, "rb") as f:
                cached_data = pickle.load(f)

            # 检查是否过期
            if time.time() - cached_data.get("timestamp", 0) > self.ttl:
                # 过期了，删除缓存文件
                os.remove(cache_path)
                return None

            return cached_data.get("response")
        except (OSError, pickle.PickleError, EOFError):
            # 缓存文件损坏或读取错误
            if os.path.exists(cache_path):
                os.remove(cache_path)
            return None

    def set(self, prompt: str, response: Dict[str, Any], **kwargs: Any) -> None:
        """设置响应缓存

        Args:
            prompt: 输入提示词
            response: 响应数据
            **kwargs: 其他参数
        """
        key = self._generate_key(prompt, **kwargs)
        cache_path = self._get_cache_path(key)

        cache_data = {"timestamp": time.time(), "response": response}

        try:
            with open(cache_path, "wb") as f:
                pickle.dump(cache_data, f)
        except (OSError, pickle.PickleError):
            # 缓存写入失败，忽略错误（缓存只是性能优化）
            pass

    def clear(self, max_age: Optional[int] = None) -> int:
        """清理缓存

        Args:
            max_age: 如果指定，只清理超过此时间（秒）的缓存项

        Returns:
            清理的缓存项数量
        """
        cleaned = 0
        now = time.time()

        for filename in os.listdir(self.cache_dir):
            if not filename.endswith(".pkl"):
                continue

            file_path = os.path.join(self.cache_dir, filename)

            # 如果指定了最大年龄，需要读取并检查时间戳
            if max_age is not None:
                try:
                    with open(file_path, "rb") as f:
                        cached_data = pickle.load(f)

                    if now - cached_data.get("timestamp", 0) <= max_age:
                        continue  # 未过期，跳过
                except (OSError, pickle.PickleError, EOFError):
                    # 缓存文件损坏，继续删除
                    pass

            # 删除缓存文件
            try:
                os.remove(file_path)
                cleaned += 1
            except OSError:
                pass

        return cleaned
