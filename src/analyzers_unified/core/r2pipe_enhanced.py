#!/usr/bin/env python3

"""
增强的R2Pipe集成模块
==================

提供优化的Radare2集成，包括：
- 异步命令执行优化
- 批量操作性能提升
- 内存使用优化
- 连接池管理
- 命令缓存机制
"""

import asyncio
import hashlib
import json
import logging
import os
import subprocess
import tempfile
import time
from collections import defaultdict
from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple, Union


@dataclass
class R2Command:
    """R2命令封装"""

    command: str
    timeout: float = 30.0
    cache_key: Optional[str] = None
    priority: int = 0  # 0=低, 1=中, 2=高


@dataclass
class R2CommandResult:
    """R2命令执行结果"""

    success: bool
    output: str
    error: str
    execution_time: float
    cached: bool = False


class R2ConnectionPool:
    """Radare2连接池"""

    def __init__(self, max_connections: int = 5, connection_timeout: float = 30.0) -> None:
        """
        初始化连接池

        Args:
            max_connections: 最大连接数
            connection_timeout: 连接超时时间
        """
        self.max_connections = max_connections
        self.connection_timeout = connection_timeout
        self.logger = logging.getLogger(__name__)

        # 连接管理
        self._available_connections = asyncio.Queue(maxsize=max_connections)
        self._active_connections = set()
        self._connection_stats = defaultdict(int)

        # 初始化标志
        self._initialized = False
        self._shutdown = False

    async def initialize(self) -> None:
        """初始化连接池"""
        if self._initialized:
            return

        self.logger.info(f"初始化R2连接池，最大连接数: {self.max_connections}")
        self._initialized = True

    async def get_connection(self, file_path: str) -> "R2Connection":
        """
        获取连接

        Args:
            file_path: 要分析的文件路径

        Returns:
            R2连接对象
        """
        if self._shutdown:
            raise RuntimeError("连接池已关闭")

        # 尝试从池中获取可用连接
        try:
            connection = await asyncio.wait_for(
                self._available_connections.get(), timeout=self.connection_timeout
            )

            # 检查连接是否有效
            if await connection.is_alive():
                self._active_connections.add(connection)
                return connection
            # 连接已失效，创建新连接
            await connection.close()

        except TimeoutError:
            # 池中没有可用连接，创建新连接
            pass

        # 创建新连接
        if len(self._active_connections) < self.max_connections:
            connection = await self._create_connection(file_path)
            self._active_connections.add(connection)
            return connection
        raise RuntimeError("连接池已满，无法创建新连接")

    async def return_connection(self, connection: "R2Connection") -> None:
        """
        归还连接到池中

        Args:
            connection: 要归还的连接
        """
        if connection in self._active_connections:
            self._active_connections.remove(connection)

            if await connection.is_alive() and not self._shutdown:
                # 连接仍然有效，放回池中
                try:
                    await self._available_connections.put(connection)
                except asyncio.QueueFull:
                    # 池已满，关闭连接
                    await connection.close()
            else:
                # 连接已失效，关闭它
                await connection.close()

    async def _create_connection(self, file_path: str) -> "R2Connection":
        """创建新的R2连接"""
        connection = R2Connection(file_path)
        await connection.connect()

        self._connection_stats["created"] += 1
        self.logger.debug(f"创建新的R2连接，文件: {file_path}")

        return connection

    async def shutdown(self) -> None:
        """关闭连接池"""
        self._shutdown = True
        self.logger.info("关闭R2连接池")

        # 关闭所有活跃连接
        for connection in list(self._active_connections):
            await connection.close()

        # 关闭池中的连接
        while not self._available_connections.empty():
            try:
                connection = await asyncio.wait_for(self._available_connections.get(), timeout=1.0)
                await connection.close()
            except TimeoutError:
                break

        self._active_connections.clear()

    def get_stats(self) -> Dict[str, Any]:
        """获取连接池统计信息"""
        return {
            "max_connections": self.max_connections,
            "active_connections": len(self._active_connections),
            "available_connections": self._available_connections.qsize(),
            "stats": dict(self._connection_stats),
        }


class R2Connection:
    """单个Radare2连接"""

    def __init__(self, file_path: str) -> None:
        """
        初始化R2连接

        Args:
            file_path: 要分析的文件路径
        """
        self.file_path = file_path
        self.logger = logging.getLogger(__name__)

        # 进程管理
        self._process = None
        self._connected = False
        self._last_activity = time.time()

        # 性能统计
        self._command_count = 0
        self._total_execution_time = 0.0

    async def connect(self) -> None:
        """建立到Radare2的连接"""
        if self._connected:
            return

        try:
            # 启动Radare2进程
            cmd = ["r2", "-q0", self.file_path]
            self._process = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            # 等待进程启动
            await asyncio.sleep(0.1)

            # 检查进程是否启动成功
            if self._process.returncode is None:
                self._connected = True
                self._last_activity = time.time()
                self.logger.debug(f"R2连接已建立: {self.file_path}")
            else:
                raise RuntimeError(f"Radare2进程启动失败: {self._process.returncode}")

        except Exception as e:
            self.logger.error(f"建立R2连接失败: {e}")
            raise

    async def execute_command(self, command: str, timeout: float = 30.0) -> R2CommandResult:
        """
        执行单个Radare2命令

        Args:
            command: 要执行的命令
            timeout: 超时时间

        Returns:
            命令执行结果
        """
        if not self._connected or not await self.is_alive():
            raise RuntimeError("R2连接未建立或已失效")

        start_time = time.time()

        try:
            # 发送命令
            command_bytes = (command + "\n").encode("utf-8")
            self._process.stdin.write(command_bytes)
            await self._process.stdin.drain()

            # 读取输出
            output_lines = []
            error_lines = []

            try:
                # 读取直到找到结束标记或超时
                end_time = start_time + timeout

                while time.time() < end_time:
                    try:
                        line = await asyncio.wait_for(self._process.stdout.readline(), timeout=1.0)

                        if not line:
                            break

                        decoded_line = line.decode("utf-8", errors="replace").rstrip()
                        output_lines.append(decoded_line)

                        # 检查是否为命令结束标记
                        if decoded_line == "[0x00000000]>" or not decoded_line:
                            break

                    except TimeoutError:
                        # 检查是否还有更多输出
                        if self._process.stdout.at_eof():
                            break
                        continue

                # 读取错误输出
                try:
                    while True:
                        error_line = await asyncio.wait_for(
                            self._process.stderr.readline(), timeout=0.1
                        )

                        if not error_line:
                            break

                        decoded_error = error_line.decode("utf-8", errors="replace").rstrip()
                        error_lines.append(decoded_error)

                except TimeoutError:
                    pass

            except TimeoutError:
                return R2CommandResult(
                    success=False,
                    output="",
                    error=f"命令执行超时: {command}",
                    execution_time=time.time() - start_time,
                )

            execution_time = time.time() - start_time
            output = "\n".join(output_lines)
            error = "\n".join(error_lines)

            # 更新统计信息
            self._command_count += 1
            self._total_execution_time += execution_time
            self._last_activity = time.time()

            return R2CommandResult(
                success=True, output=output, error=error, execution_time=execution_time
            )

        except Exception as e:
            execution_time = time.time() - start_time
            self.logger.error(f"执行R2命令失败 '{command}': {e}")

            return R2CommandResult(
                success=False, output="", error=str(e), execution_time=execution_time
            )

    async def is_alive(self) -> bool:
        """检查连接是否还活着"""
        if not self._process:
            return False

        # 检查进程是否还在运行
        if self._process.returncode is not None:
            return False

        # 发送简单命令测试连接
        try:
            result = await self.execute_command("?", timeout=5.0)
            return result.success
        except Exception:
            return False

    async def close(self) -> None:
        """关闭连接"""
        if self._process and self._process.returncode is None:
            try:
                # 发送退出命令
                self._process.stdin.write(b"q\n")
                await self._process.stdin.drain()

                # 等待进程结束
                try:
                    await asyncio.wait_for(self._process.wait(), timeout=5.0)
                except TimeoutError:
                    # 强制终止进程
                    self._process.terminate()
                    try:
                        await asyncio.wait_for(self._process.wait(), timeout=2.0)
                    except TimeoutError:
                        self._process.kill()

            except Exception as e:
                self.logger.error(f"关闭R2连接时出错: {e}")

        self._connected = False
        self.logger.debug(f"R2连接已关闭: {self.file_path}")

    def get_stats(self) -> Dict[str, Any]:
        """获取连接统计信息"""
        avg_execution_time = (
            self._total_execution_time / self._command_count if self._command_count > 0 else 0.0
        )

        return {
            "file_path": self.file_path,
            "connected": self._connected,
            "command_count": self._command_count,
            "total_execution_time": self._total_execution_time,
            "average_execution_time": avg_execution_time,
            "last_activity": self._last_activity,
        }


class R2CommandCache:
    """R2命令缓存"""

    def __init__(self, max_size: int = 1000, ttl: float = 3600.0) -> None:
        """
        初始化命令缓存

        Args:
            max_size: 最大缓存条目数
            ttl: 缓存生存时间（秒）
        """
        self.max_size = max_size
        self.ttl = ttl
        self.logger = logging.getLogger(__name__)

        # 缓存存储
        self._cache = {}
        self._access_times = {}
        self._hit_count = 0
        self._miss_count = 0

    def _generate_cache_key(self, file_path: str, command: str) -> str:
        """生成缓存键"""
        # 获取文件的修改时间作为版本标识
        try:
            file_mtime = os.path.getmtime(file_path)
        except OSError:
            file_mtime = 0

        # 生成缓存键
        cache_data = f"{file_path}|{file_mtime}|{command}"
        return hashlib.md5(cache_data.encode()).hexdigest()  # nosec B324

    def get(self, file_path: str, command: str) -> Optional[R2CommandResult]:
        """
        从缓存获取命令结果

        Args:
            file_path: 文件路径
            command: 命令

        Returns:
            缓存的命令结果或None
        """
        cache_key = self._generate_cache_key(file_path, command)

        if cache_key in self._cache:
            cached_result, timestamp = self._cache[cache_key]

            # 检查是否过期
            if time.time() - timestamp <= self.ttl:
                self._access_times[cache_key] = time.time()
                self._hit_count += 1

                # 标记结果为缓存
                cached_result.cached = True
                return cached_result
            # 过期，删除缓存项
            del self._cache[cache_key]
            del self._access_times[cache_key]

        self._miss_count += 1
        return None

    def put(self, file_path: str, command: str, result: R2CommandResult) -> None:
        """
        将命令结果放入缓存

        Args:
            file_path: 文件路径
            command: 命令
            result: 命令结果
        """
        cache_key = self._generate_cache_key(file_path, command)
        current_time = time.time()

        # 检查缓存大小，必要时清理
        if len(self._cache) >= self.max_size:
            self._evict_oldest()

        # 存储到缓存
        self._cache[cache_key] = (result, current_time)
        self._access_times[cache_key] = current_time

    def _evict_oldest(self) -> None:
        """清理最旧的缓存项"""
        if not self._access_times:
            return

        # 找到最久未使用的缓存项
        oldest_key = min(self._access_times.keys(), key=lambda k: self._access_times[k])

        # 删除缓存项
        del self._cache[oldest_key]
        del self._access_times[oldest_key]

        self.logger.debug(f"清理缓存项: {oldest_key}")

    def clear(self) -> None:
        """清空缓存"""
        self._cache.clear()
        self._access_times.clear()
        self.logger.info("缓存已清空")

    def get_stats(self) -> Dict[str, Any]:
        """获取缓存统计信息"""
        total_requests = self._hit_count + self._miss_count
        hit_rate = self._hit_count / total_requests if total_requests > 0 else 0.0

        return {
            "cache_size": len(self._cache),
            "max_size": self.max_size,
            "hit_count": self._hit_count,
            "miss_count": self._miss_count,
            "hit_rate": hit_rate,
            "ttl": self.ttl,
        }


class EnhancedR2Pipe:
    """增强的R2Pipe类"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化增强R2Pipe

        Args:
            config: 配置选项
        """
        self.config = config or {}
        self.logger = logging.getLogger(__name__)

        # 连接池配置
        max_connections = self.config.get("max_connections", 5)
        connection_timeout = self.config.get("connection_timeout", 30.0)

        # 缓存配置
        cache_size = self.config.get("cache_size", 1000)
        cache_ttl = self.config.get("cache_ttl", 3600.0)

        # 初始化组件
        self.connection_pool = R2ConnectionPool(max_connections, connection_timeout)
        self.command_cache = R2CommandCache(cache_size, cache_ttl)

        # 批量处理配置
        self.batch_size = self.config.get("batch_size", 10)
        self.batch_timeout = self.config.get("batch_timeout", 5.0)

        # 性能统计
        self._total_commands = 0
        self._total_execution_time = 0.0
        self._batch_commands = 0

        # 初始化状态
        self._initialized = False

    async def initialize(self) -> None:
        """初始化R2Pipe"""
        if self._initialized:
            return

        await self.connection_pool.initialize()
        self._initialized = True
        self.logger.info("增强R2Pipe已初始化")

    @asynccontextmanager
    async def get_session(self, file_path: str) -> None:
        """
        获取R2会话上下文管理器

        Args:
            file_path: 要分析的文件路径
        """
        if not self._initialized:
            await self.initialize()

        connection = await self.connection_pool.get_connection(file_path)

        try:
            yield R2Session(connection, self.command_cache, file_path)
        finally:
            await self.connection_pool.return_connection(connection)

    async def execute_single_command(
        self, file_path: str, command: str, timeout: float = 30.0, use_cache: bool = True
    ) -> R2CommandResult:
        """
        执行单个命令

        Args:
            file_path: 文件路径
            command: 要执行的命令
            timeout: 超时时间
            use_cache: 是否使用缓存

        Returns:
            命令执行结果
        """
        async with self.get_session(file_path) as session:
            return await session.execute_command(command, timeout, use_cache)

    async def execute_batch_commands(
        self, file_path: str, commands: List[Union[str, R2Command]], parallel: bool = True
    ) -> List[R2CommandResult]:
        """
        批量执行命令

        Args:
            file_path: 文件路径
            commands: 命令列表
            parallel: 是否并行执行

        Returns:
            命令执行结果列表
        """
        async with self.get_session(file_path) as session:
            return await session.execute_batch_commands(commands, parallel)

    async def shutdown(self) -> None:
        """关闭R2Pipe"""
        await self.connection_pool.shutdown()
        self.command_cache.clear()
        self.logger.info("增强R2Pipe已关闭")

    def get_stats(self) -> Dict[str, Any]:
        """获取性能统计信息"""
        pool_stats = self.connection_pool.get_stats()
        cache_stats = self.command_cache.get_stats()

        avg_execution_time = (
            self._total_execution_time / self._total_commands if self._total_commands > 0 else 0.0
        )

        return {
            "total_commands": self._total_commands,
            "batch_commands": self._batch_commands,
            "total_execution_time": self._total_execution_time,
            "average_execution_time": avg_execution_time,
            "connection_pool": pool_stats,
            "command_cache": cache_stats,
        }


class R2Session:
    """R2会话封装"""

    def __init__(self, connection: R2Connection, cache: R2CommandCache, file_path: str) -> None:
        """
        初始化R2会话

        Args:
            connection: R2连接
            cache: 命令缓存
            file_path: 文件路径
        """
        self.connection = connection
        self.cache = cache
        self.file_path = file_path
        self.logger = logging.getLogger(__name__)

    async def execute_command(
        self, command: str, timeout: float = 30.0, use_cache: bool = True
    ) -> R2CommandResult:
        """
        执行单个命令

        Args:
            command: 要执行的命令
            timeout: 超时时间
            use_cache: 是否使用缓存

        Returns:
            命令执行结果
        """
        # 检查缓存
        if use_cache:
            cached_result = self.cache.get(self.file_path, command)
            if cached_result:
                return cached_result

        # 执行命令
        result = await self.connection.execute_command(command, timeout)

        # 缓存结果（仅对成功的只读命令）
        if use_cache and result.success and self._is_cacheable_command(command):
            self.cache.put(self.file_path, command, result)

        return result

    async def execute_batch_commands(
        self, commands: List[Union[str, R2Command]], parallel: bool = True
    ) -> List[R2CommandResult]:
        """
        批量执行命令

        Args:
            commands: 命令列表
            parallel: 是否并行执行

        Returns:
            命令执行结果列表
        """
        if not commands:
            return []

        # 转换命令格式
        r2_commands = []
        for cmd in commands:
            if isinstance(cmd, str):
                r2_commands.append(R2Command(cmd))
            else:
                r2_commands.append(cmd)

        if parallel:
            return await self._execute_parallel_commands(r2_commands)
        return await self._execute_sequential_commands(r2_commands)

    async def _execute_parallel_commands(self, commands: List[R2Command]) -> List[R2CommandResult]:
        """并行执行命令"""
        # 注意：由于R2的限制，这里实际上是快速顺序执行
        # 真正的并行需要多个R2实例
        tasks = []

        for cmd in commands:
            task = asyncio.create_task(
                self.execute_command(cmd.command, cmd.timeout, cmd.cache_key is not None)
            )
            tasks.append(task)

        return await asyncio.gather(*tasks, return_exceptions=False)

    async def _execute_sequential_commands(
        self, commands: List[R2Command]
    ) -> List[R2CommandResult]:
        """顺序执行命令"""
        results = []

        for cmd in commands:
            result = await self.execute_command(cmd.command, cmd.timeout, cmd.cache_key is not None)
            results.append(result)

        return results

    def _is_cacheable_command(self, command: str) -> bool:
        """检查命令是否可缓存"""
        # 只缓存只读命令
        readonly_prefixes = [
            "i",  # info commands
            "p",  # print commands
            "af",  # analysis functions
            "iz",  # strings
            "s",  # seek (only for reading)
            "?",  # help
            "pd",  # disassemble
            "px",  # hexdump
        ]

        # 不缓存的命令
        non_cacheable = [
            "q",  # quit
            "w",  # write
            "o",  # open
        ]

        command_lower = command.lower().strip()

        # 检查是否为不可缓存命令
        for prefix in non_cacheable:
            if command_lower.startswith(prefix):
                return False

        # 检查是否为只读命令
        for prefix in readonly_prefixes:
            if command_lower.startswith(prefix):
                return True

        # 默认不缓存
        return False

    async def cmd(self, command: str) -> str:
        """
        兼容性方法 - 执行命令并返回输出

        Args:
            command: 要执行的命令

        Returns:
            命令输出
        """
        result = await self.execute_command(command)
        return result.output if result.success else ""
