"""
AI 模型服务适配器基类模块

提供 AI 模型服务的统一接口抽象，定义标准请求格式和响应处理。
支持各种模型服务，包括 OpenAI、Claude 和本地模型部署。
"""

import abc
import asyncio
import hashlib
import json
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Generic, List, Optional, Tuple, TypeVar, Union


# 类型定义
T = TypeVar("T")
ResponseType = TypeVar("ResponseType")
ModelRequestType = Dict[str, Any]
ModelResponseType = Dict[str, Any]

# 设置日志
logger = logging.getLogger("ai_integration")

# Providers that never open a socket off this machine. Only consulted when no base_url is configured.
LOCAL_PROVIDER_NAMES = frozenset({"mlx", "mlx_local", "local", "ollama_local", "llamacpp", "stub"})
# Request keys that carry no free text. Anything else is redacted, because the field that leaks is
# always the one nobody remembered to list (the `system` prompt was missed for exactly that reason).
_STRUCTURAL_REQUEST_FIELDS = frozenset(
    {
        "model",
        "model_id",
        "model_type",
        "request_id",
        "timestamp",
        "stream",
        "temperature",
        "top_p",
        "top_k",
        "max_tokens",
        "max_completion_tokens",
        "n",
        "seed",
        "stop",
        "presence_penalty",
        "frequency_penalty",
        "response_format",
        "timeout",
        "user",
    }
)
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "0.0.0.0", "::1", "[::1]")


def _is_loopback_url(url: str) -> bool:
    """True only when the URL's host is a loopback name, not merely containing one as a substring.

    `https://api.example.com/?next=127.0.0.1` used to classify as local.
    """
    from urllib.parse import urlsplit

    raw = url.strip()
    if not raw:
        return False
    parsed = urlsplit(raw if "//" in raw else f"//{raw}")
    host = (parsed.hostname or "").lower()
    return host in {h.strip("[]") for h in LOOPBACK_HOSTS}


class ModelType(Enum):
    """模型类型枚举"""

    COMPLETION = "completion"  # 文本补全模型
    CHAT = "chat"  # 对话模型
    EMBEDDING = "embedding"  # 嵌入模型
    IMAGE = "image"  # 图像生成模型
    MULTIMODAL = "multimodal"  # 多模态模型
    CUSTOM = "custom"  # 自定义模型


class AdapterError(Exception):
    """适配器错误基类"""

    def __init__(
        self, message: str, code: str = "adapter_error", original_error: Optional[Exception] = None
    ):
        self.message = message
        self.code = code
        self.original_error = original_error
        super().__init__(message)


class RequestError(AdapterError):
    """请求错误"""

    def __init__(self, message: str, original_error: Optional[Exception] = None) -> None:
        super().__init__(message, "request_error", original_error)


class AuthenticationError(AdapterError):
    """认证错误"""

    def __init__(self, message: str, original_error: Optional[Exception] = None) -> None:
        super().__init__(message, "authentication_error", original_error)


class RateLimitError(AdapterError):
    """速率限制错误"""

    def __init__(
        self,
        message: str,
        retry_after: Optional[int] = None,
        original_error: Optional[Exception] = None,
    ):
        self.retry_after = retry_after
        super().__init__(message, "rate_limit_error", original_error)


class ModelNotFoundError(AdapterError):
    """模型不存在错误"""

    def __init__(
        self, message: str, model: str, original_error: Optional[Exception] = None
    ) -> None:
        self.model = model
        super().__init__(message, "model_not_found", original_error)


class ModelServerError(AdapterError):
    """模型服务器错误"""

    def __init__(
        self,
        message: str,
        status_code: Optional[int] = None,
        original_error: Optional[Exception] = None,
    ):
        self.status_code = status_code
        super().__init__(message, "model_server_error", original_error)


class InvalidRequestError(AdapterError):
    """无效请求错误"""

    def __init__(
        self, message: str, param: Optional[str] = None, original_error: Optional[Exception] = None
    ):
        self.param = param
        super().__init__(message, "invalid_request", original_error)


@dataclass
class ModelResponse[ResponseType]:
    """模型响应数据类"""

    content: ResponseType  # 响应内容
    model: str  # 使用的模型名称
    usage: Dict[str, int]  # 用量统计（tokens等）
    response_ms: int  # 响应时间（毫秒）
    request_id: str  # 请求ID
    raw_response: Any  # 原始响应对象
    created_at: float  # 创建时间戳


class ModelCache:
    """模型响应缓存"""

    def __init__(self, capacity: int = 1000, ttl: int = 3600) -> None:
        """
        初始化缓存

        Args:
            capacity: 缓存容量（条目数）
            ttl: 缓存生存时间（秒）
        """
        self.capacity = capacity
        self.ttl = ttl
        self.cache: Dict[str, Tuple[Any, float]] = {}  # (value, timestamp)
        self.access_order: List[str] = []  # LRU访问顺序

    def _generate_key(self, request: ModelRequestType) -> str:
        """
        根据请求生成缓存键

        Args:
            request: 模型请求

        Returns:
            缓存键字符串
        """
        # 从请求中移除不影响结果的字段，如stream标志和请求ID
        cache_request = request.copy()
        cache_request.pop("stream", None)
        cache_request.pop("request_id", None)

        # 规范化JSON字符串并生成哈希
        serialized = json.dumps(cache_request, sort_keys=True)
        return hashlib.md5(serialized.encode()).hexdigest()  # nosec B324

    def get(self, request: ModelRequestType) -> Optional[Any]:
        """
        从缓存获取响应

        Args:
            request: 模型请求

        Returns:
            缓存的响应，如不存在或已过期则返回None
        """
        key = self._generate_key(request)
        if key not in self.cache:
            return None

        value, timestamp = self.cache[key]
        current_time = time.time()

        # 检查是否过期
        if current_time - timestamp > self.ttl:
            # 移除过期项
            del self.cache[key]
            self.access_order.remove(key)
            return None

        # 更新访问顺序 (LRU)
        self.access_order.remove(key)
        self.access_order.append(key)

        return value

    def put(self, request: ModelRequestType, response: Any) -> None:
        """
        将响应添加到缓存

        Args:
            request: 模型请求
            response: 模型响应
        """
        key = self._generate_key(request)
        current_time = time.time()

        # 如果键已存在，更新现有条目
        if key in self.cache:
            self.cache[key] = (response, current_time)
            self.access_order.remove(key)
            self.access_order.append(key)
            return

        # 如果缓存已满，移除最久未使用的条目
        if len(self.cache) >= self.capacity:
            oldest_key = self.access_order.pop(0)
            del self.cache[oldest_key]

        # 添加新条目
        self.cache[key] = (response, current_time)
        self.access_order.append(key)

    def clear(self) -> None:
        """清空缓存"""
        self.cache.clear()
        self.access_order.clear()

    def remove(self, request: ModelRequestType) -> bool:
        """
        从缓存中移除特定请求的响应

        Args:
            request: 模型请求

        Returns:
            如果找到并移除则为True，否则为False
        """
        key = self._generate_key(request)
        if key in self.cache:
            del self.cache[key]
            self.access_order.remove(key)
            return True
        return False

    def size(self) -> int:
        """
        返回当前缓存大小

        Returns:
            缓存中的条目数
        """
        return len(self.cache)


class BatchProcessor:
    """
    批处理器 - 将多个单独请求合并为批量请求
    """

    def __init__(
        self,
        batch_size: int = 10,
        max_wait_time: float = 0.1,
        process_func: Optional[Callable] = None,
    ):
        """
        初始化批处理器

        Args:
            batch_size: 最大批处理大小
            max_wait_time: 最大等待时间（秒）
            process_func: 批处理函数
        """
        self.batch_size = batch_size
        self.max_wait_time = max_wait_time
        self.process_func = process_func
        self.batch_queue: List[Dict[str, Any]] = []
        self.results: Dict[str, asyncio.Future] = {}
        self.batch_lock = asyncio.Lock()
        self.processing = False
        self.batch_event = asyncio.Event()

    async def submit(self, item: Dict[str, Any]) -> Any:
        """
        提交项目进行批处理

        Args:
            item: 要处理的项目

        Returns:
            处理结果
        """
        if self.process_func is None:
            raise ValueError("No process function defined for batch processor")

        # 创建一个Future来接收结果
        future = asyncio.Future()
        item_id = hashlib.md5(
            json.dumps(item, sort_keys=True, usedforsecurity=False).encode()
        ).hexdigest()  # nosec B324

        async with self.batch_lock:
            self.batch_queue.append(item)
            self.results[item_id] = future

            # 如果队列达到批处理大小，立即触发处理
            if len(self.batch_queue) >= self.batch_size:
                self.batch_event.set()

            # 如果没有正在运行的处理器，启动一个
            if not self.processing:
                self.processing = True
                asyncio.create_task(self._process_batch_loop())

        # 等待结果
        return await future

    async def _process_batch_loop(self) -> None:
        """批处理循环"""
        while True:
            # 等待批处理事件或超时
            try:
                await asyncio.wait_for(self.batch_event.wait(), self.max_wait_time)
            except TimeoutError:
                # 超时，如果有项目则处理
                pass

            self.batch_event.clear()

            # 获取当前批次
            current_batch = []
            current_ids = []

            async with self.batch_lock:
                if not self.batch_queue:
                    # 队列为空，结束处理循环
                    self.processing = False
                    return

                # 获取最多batch_size个项目
                items_to_process = min(len(self.batch_queue), self.batch_size)
                current_batch = self.batch_queue[:items_to_process]
                self.batch_queue = self.batch_queue[items_to_process:]

                # 为每个项目生成ID
                current_ids = [
                    hashlib.md5(
                        json.dumps(item, sort_keys=True, usedforsecurity=False).encode()
                    ).hexdigest()  # nosec B324
                    for item in current_batch
                ]

            try:
                # 处理批次
                results = await self.process_func(current_batch)

                # 设置每个项目的结果
                for i, item_id in enumerate(current_ids):
                    if item_id in self.results:
                        future = self.results.pop(item_id)
                        if not future.done():
                            if i < len(results):
                                future.set_result(results[i])
                            else:
                                future.set_exception(
                                    AdapterError(
                                        "Batch processing returned fewer results than expected"
                                    )
                                )
            except Exception as e:
                # 处理出错，为所有项目设置异常
                for item_id in current_ids:
                    if item_id in self.results:
                        future = self.results.pop(item_id)
                        if not future.done():
                            future.set_exception(e)

                logger.error(f"Batch processing error: {e!s}", exc_info=True)


def _count_marker(before: Any, after: Any) -> int:
    """How many values the redaction replaced, without importing the audit module per call."""
    try:
        from src.infrastructure.ai_clients.egress_audit import REDACTION_MARKER
    except ImportError:  # pragma: no cover
        return 0
    text = str(after)
    count = text.count(REDACTION_MARKER)
    if count:
        return count
    # Nested structures stringify differently; fall back to a structural walk.
    try:
        from src.infrastructure.ai_clients.egress_audit import count_masked

        return count_masked(after)
    except ImportError:  # pragma: no cover
        return 0


class ModelAdapter(abc.ABC):
    """
    AI 模型服务适配器基类

    为不同的 AI 模型服务提供统一的接口，包括：
    - 统一的请求格式和响应处理
    - 错误处理机制
    - 结果缓存
    - 批处理支持
    """

    def __init__(self, config: Dict[str, Any]) -> None:
        """
        初始化模型适配器

        Args:
            config: 适配器配置
        """
        self.config = config
        self.name = config.get("name", self.__class__.__name__)
        self.default_model = config.get("default_model", "")

        # 初始化缓存
        cache_enabled = config.get("cache_enabled", True)
        cache_capacity = config.get("cache_capacity", 1000)
        cache_ttl = config.get("cache_ttl", 3600)  # 1小时
        self.cache = ModelCache(cache_capacity, cache_ttl) if cache_enabled else None

        # 初始化批处理
        batch_enabled = config.get("batch_enabled", False)
        batch_size = config.get("batch_size", 10)
        batch_wait_time = config.get("batch_wait_time", 0.1)  # 100毫秒
        self.batch_processor = (
            BatchProcessor(batch_size, batch_wait_time) if batch_enabled else None
        )

        # 设置重试参数
        self.max_retries = config.get("max_retries", 3)
        self.retry_base_delay = config.get("retry_base_delay", 1.0)  # 秒
        self.retry_max_delay = config.get("retry_max_delay", 30.0)  # 秒

        # 设置请求ID生成器
        self.next_request_id = 0

    def _generate_request_id(self) -> str:
        """
        生成唯一请求ID

        Returns:
            请求ID
        """
        request_id = f"{self.name}_{int(time.time())}_{self.next_request_id}"
        self.next_request_id += 1
        return request_id

    @abc.abstractmethod
    async def _send_request(self, request: ModelRequestType) -> ModelResponseType:
        """
        发送请求到 AI 模型服务

        Args:
            request: 模型请求

        Returns:
            模型响应

        Raises:
            AdapterError: 请求处理错误
        """
        pass

    @abc.abstractmethod
    async def _process_response(self, request: ModelRequestType, response: Any) -> ModelResponse:
        """
        处理模型服务响应

        Args:
            request: 原始请求
            response: 服务返回的响应

        Returns:
            处理后的标准响应
        """
        pass

    async def _send_with_retry(self, request: ModelRequestType) -> ModelResponseType:
        """
        带重试机制的请求发送

        Args:
            request: 模型请求

        Returns:
            模型响应

        Raises:
            AdapterError: 多次重试后仍失败
        """
        retries = 0
        last_error = None

        while retries <= self.max_retries:
            try:
                return await self._send_request(request)
            except RateLimitError as e:
                last_error = e
                retry_after = e.retry_after or self._calculate_retry_delay(retries)
                logger.warning(
                    f"Rate limit exceeded, retrying after {retry_after}s (attempt {retries + 1}/{self.max_retries + 1})"
                )
                await asyncio.sleep(retry_after)
            except (RequestError, ModelServerError) as e:
                last_error = e
                # 只有服务器错误才重试
                if isinstance(e, ModelServerError) and e.status_code and e.status_code >= 500:
                    delay = self._calculate_retry_delay(retries)
                    logger.warning(
                        f"Server error, retrying after {delay}s (attempt {retries + 1}/{self.max_retries + 1})"
                    )
                    await asyncio.sleep(delay)
                else:
                    # 客户端错误不重试
                    raise
            except Exception as e:
                logger.error(f"Unexpected error during request: {e!s}", exc_info=True)
                raise AdapterError(f"Unexpected error: {e!s}", original_error=e)

            retries += 1

        # 所有重试失败
        if last_error:
            logger.error(f"All retries failed: {last_error!s}")
            raise last_error
        else:
            raise AdapterError("All retries failed with unknown error")

    def _calculate_retry_delay(self, retry_count: int) -> float:
        """
        计算重试延迟时间（指数退避）

        Args:
            retry_count: 当前重试次数

        Returns:
            延迟时间（秒）
        """
        delay = min(self.retry_max_delay, self.retry_base_delay * (2**retry_count))
        # 添加随机抖动 (±10%)
        jitter = delay * 0.1
        return delay + (jitter * (2 * (0.5 - (hash(str(time.time())) % 100) / 100)))

    def _prepare_request(
        self, model_type: ModelType, model: Optional[str] = None, **kwargs: Any
    ) -> ModelRequestType:
        """
        准备请求参数

        Args:
            model_type: 模型类型
            model: 模型名称（如未提供使用默认模型）
            **kwargs: 其他参数

        Returns:
            格式化的请求
        """
        request = {
            "model_type": model_type.value,
            "model": model or self.default_model,
            "request_id": self._generate_request_id(),
            "timestamp": time.time(),
        }
        request.update(kwargs)
        # 出境前脱敏：prompt/messages/texts 里可能夹带被分析样本中的密钥、token 或私钥。
        # 本地 provider 不需要改动，云端 provider 才是这里要防的泄漏面。
        remote = self._is_remote_provider()
        masked = 0
        if remote:
            request, masked = self._redact_outbound(request)
        self._record_egress(request, model_type=model_type, masked=masked, remote=remote)
        return request

    def _provider_name(self) -> str:
        return self._config_value("provider") or getattr(self, "name", "") or "unknown"

    def _record_egress(self, request: dict, *, model_type: Any, masked: int, remote: bool) -> None:
        """每次请求留一条审计记录（只记计数，不记正文）。失败不影响请求本身。"""
        try:
            from src.infrastructure.ai_clients import egress_audit
        except (
            ImportError
        ) as exc:  # pragma: no cover - module is local, only a broken install hits this
            # Losing the audit trail silently is exactly the failure mode the record exists to prevent.
            logger.warning("egress_audit_unavailable: %s (this request left without a record)", exc)
            return
        payload = {k: request.get(k) for k in ("prompt", "messages", "texts") if k in request}
        egress_audit.record_egress(
            provider=self._provider_name(),
            model=str(request.get("model") or ""),
            kind=str(getattr(model_type, "value", model_type)),
            masked_values=masked,
            chars=egress_audit.payload_chars(payload),
            remote=remote,
        )

    def _config_value(self, name: str) -> str:
        """config 可能是 dict 也可能是对象；两种都要读得到，否则脱敏会静默失效。"""
        config = getattr(self, "config", None)
        if isinstance(config, dict):
            value = config.get(name, "")
        else:
            value = getattr(config, name, "")
        return str(value or "").lower()

    def _is_remote_provider(self) -> bool:
        """判断请求是否会离开本机。

        未知情况按「会出网」处理：脱敏只遮住像凭据的字符串，代价很小；反过来的错误是把
        样本里的密钥发到云端。
        """
        provider = self._config_value("provider")
        base_url = self._config_value("base_url")
        if base_url:
            # The endpoint decides. A provider named "mlx" pointed at a public host is still an
            # egress; trusting the name here would leak silently on a misconfiguration.
            return not _is_loopback_url(base_url)
        # No endpoint configured: fall back to the provider's own promise, and treat anything
        # unrecognised as remote.
        return provider not in LOCAL_PROVIDER_NAMES

    def _redact_outbound(self, request: dict) -> tuple[dict, int]:
        """返回 (脱敏后的请求, 被遮住的值的数量)。"""
        try:
            from src.core.log_redaction import redact
        except ImportError:
            # Only the import can fail here; catching Exception would hide real redaction bugs and
            # quietly send the payload as-is (the silent_except ratchet caught exactly that).
            logger.warning("outbound redaction unavailable; sending payload unredacted")
            return request, 0
        masked = 0
        for key, value in list(request.items()):
            if key in _STRUCTURAL_REQUEST_FIELDS:
                # Numbers, booleans and model names: redacting these would corrupt the request and
                # cannot leak a credential.
                continue
            if not isinstance(value, (str, list, tuple, dict)):
                continue
            before = value
            request[key] = redact(value)
            masked += _count_marker(before, request[key])
        if masked:
            self._outbound_redaction_count = getattr(self, "_outbound_redaction_count", 0) + 1
        return request, masked

    async def _get_batch_processor(self, process_func: Callable) -> BatchProcessor:
        """
        获取批处理器

        Args:
            process_func: 批处理函数

        Returns:
            批处理器实例
        """
        if self.batch_processor is None:
            batch_size = self.config.get("batch_size", 10)
            batch_wait_time = self.config.get("batch_wait_time", 0.1)
            self.batch_processor = BatchProcessor(batch_size, batch_wait_time, process_func)
        elif self.batch_processor.process_func is None:
            self.batch_processor.process_func = process_func

        return self.batch_processor

    async def _handle_request(self, request: ModelRequestType) -> ModelResponse:
        """
        处理请求，包括缓存和重试逻辑

        Args:
            request: 模型请求

        Returns:
            模型响应
        """
        start_time = time.time()

        # 检查缓存
        if self.cache is not None and not request.get("stream", False):
            cached_response = self.cache.get(request)
            if cached_response:
                logger.debug(f"Cache hit for request: {request.get('request_id')}")
                return cached_response

        # 发送请求并处理响应
        try:
            raw_response = await self._send_with_retry(request)
            response = await self._process_response(request, raw_response)

            # 设置响应时间
            response_time = int((time.time() - start_time) * 1000)  # 毫秒
            response.response_ms = response_time

            # 缓存响应（如果启用缓存且不是流式响应）
            if self.cache is not None and not request.get("stream", False):
                self.cache.put(request, response)

            return response

        except Exception as e:
            logger.error(
                f"Error handling request {request.get('request_id')}: {e!s}", exc_info=True
            )
            if isinstance(e, AdapterError):
                raise
            else:
                raise AdapterError(f"Error processing request: {e!s}", original_error=e)

    async def text_completion(
        self, prompt: str, model: Optional[str] = None, **kwargs: Any
    ) -> ModelResponse[str]:
        """
        文本补全

        Args:
            prompt: 提示文本
            model: 模型名称（可选）
            **kwargs: 其他参数

        Returns:
            文本补全响应
        """
        request = self._prepare_request(
            model_type=ModelType.COMPLETION, model=model, prompt=prompt, **kwargs
        )
        return await self._handle_request(request)

    async def chat_completion(
        self, messages: List[Dict[str, str]], model: Optional[str] = None, **kwargs: Any
    ) -> ModelResponse[str]:
        """
        聊天补全

        Args:
            messages: 消息列表
            model: 模型名称（可选）
            **kwargs: 其他参数

        Returns:
            聊天响应
        """
        request = self._prepare_request(
            model_type=ModelType.CHAT, model=model, messages=messages, **kwargs
        )
        return await self._handle_request(request)

    async def generate_embeddings(
        self, texts: Union[str, List[str]], model: Optional[str] = None, **kwargs: Any
    ) -> ModelResponse[List[List[float]]]:
        """
        生成嵌入向量

        Args:
            texts: 文本或文本列表
            model: 模型名称（可选）
            **kwargs: 其他参数

        Returns:
            嵌入向量响应
        """
        request = self._prepare_request(
            model_type=ModelType.EMBEDDING,
            model=model,
            texts=texts if isinstance(texts, list) else [texts],
            **kwargs,
        )
        return await self._handle_request(request)

    async def generate_image(
        self, prompt: str, model: Optional[str] = None, **kwargs: Any
    ) -> ModelResponse[List[str]]:
        """
        生成图像

        Args:
            prompt: 描述文本
            model: 模型名称（可选）
            **kwargs: 其他参数

        Returns:
            图像URL或base64编码的图像数据列表
        """
        request = self._prepare_request(
            model_type=ModelType.IMAGE, model=model, prompt=prompt, **kwargs
        )
        return await self._handle_request(request)

    async def multimodal_completion(
        self, messages: List[Dict[str, Any]], model: Optional[str] = None, **kwargs: Any
    ) -> ModelResponse[str]:
        """
        多模态补全（支持图像和文本输入）

        Args:
            messages: 多模态消息列表
            model: 模型名称（可选）
            **kwargs: 其他参数

        Returns:
            多模态响应
        """
        request = self._prepare_request(
            model_type=ModelType.MULTIMODAL, model=model, messages=messages, **kwargs
        )
        return await self._handle_request(request)

    async def clear_cache(self) -> None:
        """清空缓存"""
        if self.cache:
            self.cache.clear()

    def get_cache_size(self) -> int:
        """
        获取当前缓存大小

        Returns:
            缓存条目数，如未启用缓存则为0
        """
        return self.cache.size() if self.cache else 0
