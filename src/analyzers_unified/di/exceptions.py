"""依赖注入异常定义"""

from typing import Any, Optional


class ServiceResolutionException(Exception):
    """服务解析失败异常"""

    def __init__(
        self, message: str = "Service resolution failed", service_type: Optional[Any] = None
    ) -> None:
        self.service_type = service_type
        super().__init__(message)
