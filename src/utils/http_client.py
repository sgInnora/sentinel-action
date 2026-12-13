"""
统一HTTP客户端，标准化请求与错误处理
"""

import logging
from typing import Any

import requests


logger = logging.getLogger(__name__)


class HTTPClient:
    def __init__(self, base_url: str = "", timeout: int = 30) -> None:
        self.session = requests.Session()
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def request(self, method: Any, endpoint: Any, **kwargs: Any) -> Any:
        url = f"{self.base_url}/{endpoint.lstrip('/')}"
        try:
            response = self.session.request(method, url, timeout=self.timeout, **kwargs)
            response.raise_for_status()
            return response.json()
        except requests.RequestException as e:
            logger.error(f"HTTP error: {e}")
            raise


client = HTTPClient()


def get(*args: Any, **kwargs: Any) -> Any:
    return client.request("GET", *args, **kwargs)


def post(*args: Any, **kwargs: Any) -> Any:
    return client.request("POST", *args, **kwargs)


def put(*args: Any, **kwargs: Any) -> Any:
    return client.request("PUT", *args, **kwargs)


def delete(*args: Any, **kwargs: Any) -> Any:
    return client.request("DELETE", *args, **kwargs)
