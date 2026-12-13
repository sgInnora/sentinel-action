"""
@author: retr0@retr0.blog
Updated: 使用Qwen-Agent实现
"""

# 优先使用Qwen-Agent实现
try:
    from .qwen_models import QwenAutoGDB as AutoGDB
    from .qwen_models import QwenStreamingHandler

    USING_QWEN = True
except ImportError:
    USING_QWEN = False

import asyncio
from typing import Any

import httpx


# 如果没有导入Qwen版本，定义兼容的AutoGDB类
if "AutoGDB" not in globals():

    class AutoGDB:
        def __init__(self, server: str, port: str) -> None:
            """
            This class is usually used to built the tool for PwnAgent to use,
            Please use GdbGpt().tool() to obtain the tool.
            """
            self.server = server
            self.port = port
            self.server_body = f"{self.server}:{self.port}"

        async def gdb_send(self, command: str = None) -> str:
            """
            Sends a command to a local server and awaits the response.
            The command is sent as a query parameter 'instruction' to the '/instruct/' endpoint.
            """
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.post(
                    f"http://{self.server_body}/instruct/",
                    params={"instruction": command},
                    headers={"accept": "application/json"},
                )
                response.raise_for_status()
                return response.text

        def gdb_run(self, command: str = None) -> str:
            return asyncio.run(self.gdb_send(str(command)))

        def tool(self) -> Any:
            """返回工具配置字典"""
            return {
                "name": "gdb",
                "func": self.gdb_run,
                "description": "Run gdb commands on this binary file on this specific frame in gdb, given arguments: command(only accept gdb in pwndbg version command)",
            }
