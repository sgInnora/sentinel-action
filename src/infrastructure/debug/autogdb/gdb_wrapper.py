#!/usr/bin/env python3

"""
GDB封装模块

提供Python与GDB交互的核心功能，支持命令执行、进程附加和调试会话管理。
"""

import asyncio
import logging
import os
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple, Union


logger = logging.getLogger(__name__)


class GDBWrapper:
    """GDB交互封装，提供与GDB进行交互的高级接口"""

    def __init__(self, gdb_path: str = None, config: Dict[str, Any] = None) -> None:
        """初始化GDB封装

        Args:
            gdb_path: GDB可执行文件路径，如果为None则自动查找
            config: 配置参数
        """
        self.config = config or {}
        self.gdb_path = gdb_path or self._find_gdb()
        self.gdb_process = None
        self.command_timeout = self.config.get("command_timeout", 30)  # 命令超时(秒)
        self.init_commands = self.config.get("init_commands", [])  # GDB初始化命令
        self.temp_files = []
        self.breakpoints = []
        self.is_attached = False
        self.target_pid = None
        self.target_binary = None

    def _find_gdb(self) -> str:
        """查找GDB路径

        Returns:
            GDB可执行文件路径
        """
        # 常见的GDB路径
        gdb_paths = ["/usr/bin/gdb", "/usr/local/bin/gdb", "/opt/homebrew/bin/gdb"]

        # 尝试从PATH环境变量中查找
        try:
            which_gdb = subprocess.check_output(["which", "gdb"], universal_newlines=True).strip()
            if which_gdb:
                return which_gdb
        except subprocess.SubprocessError:
            pass

        # 检查已知路径
        for path in gdb_paths:
            if os.path.exists(path) and os.access(path, os.X_OK):
                return path

        # 如果未找到，使用默认值并记录警告
        logger.warning("未找到GDB可执行文件，将使用'gdb'命令")
        return "gdb"

    async def start(self) -> bool:
        """启动GDB进程

        Returns:
            启动是否成功
        """
        if self.gdb_process:
            logger.warning("GDB进程已经在运行")
            return True

        try:
            # 创建命令历史文件
            hist_fd, hist_path = tempfile.mkstemp(prefix="autogdb_history_")
            os.close(hist_fd)
            self.temp_files.append(hist_path)

            # 创建GDB配置文件
            init_fd, init_path = tempfile.mkstemp(prefix="autogdb_init_")
            with os.fdopen(init_fd, "w", encoding="utf-8") as f:
                f.write("set pagination off\n")
                f.write("set print pretty on\n")
                f.write("set print array on\n")
                f.write("set print array-indexes on\n")
                f.write("set confirm off\n")
                f.write("set history save on\n")
                f.write(f"set history filename {hist_path}\n")

                # 写入自定义初始化命令
                for cmd in self.init_commands:
                    f.write(f"{cmd}\n")
            self.temp_files.append(init_path)

            # 启动GDB进程
            self.gdb_process = await asyncio.create_subprocess_exec(
                self.gdb_path,
                "-q",  # 静默模式
                "-x",
                init_path,  # 使用配置文件
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            logger.info(f"GDB进程已启动，PID: {self.gdb_process.pid}")

            # 读取初始输出
            output = await self._read_output(timeout=2.0)
            if not output or "GNU gdb" not in output:
                logger.error(f"GDB启动失败，输出: {output}")
                return False

            return True
        except Exception as e:
            logger.error(f"启动GDB进程时出错: {e}")
            return False

    async def _read_output(self, timeout: float = None) -> str:
        """从GDB读取输出

        Args:
            timeout: 读取超时时间(秒)，默认使用command_timeout

        Returns:
            GDB输出内容
        """
        if not self.gdb_process:
            logger.error("GDB进程未启动")
            return ""

        if timeout is None:
            timeout = self.command_timeout

        try:
            # 设置读取超时
            output_data = await asyncio.wait_for(
                self.gdb_process.stdout.read(4096), timeout=timeout
            )

            # 解码输出
            return output_data.decode("utf-8", errors="replace")
        except TimeoutError:
            logger.warning(f"读取GDB输出超时 ({timeout}秒)")
            return ""
        except Exception as e:
            logger.error(f"读取GDB输出时出错: {e}")
            return ""

    async def _send_command(self, command: str, timeout: float = None) -> str:
        """向GDB发送命令

        Args:
            command: 要发送的GDB命令
            timeout: 命令超时时间(秒)，默认使用command_timeout

        Returns:
            命令输出内容
        """
        if not self.gdb_process:
            logger.error("GDB进程未启动")
            return ""

        if timeout is None:
            timeout = self.command_timeout

        try:
            # 添加命令终止符
            if not command.endswith("\n"):
                command += "\n"

            # 发送命令
            self.gdb_process.stdin.write(command.encode("utf-8"))
            await self.gdb_process.stdin.drain()

            # 等待命令执行完成并读取输出
            output = await self._read_output(timeout=timeout)
            return output
        except Exception as e:
            logger.error(f"发送GDB命令时出错: {e}")
            return ""

    async def attach(self, pid: int = None, binary_path: str = None) -> bool:
        """附加到进程

        Args:
            pid: 要附加的进程ID
            binary_path: 二进制文件路径，如果PID为None则直接加载此文件

        Returns:
            附加是否成功
        """
        if not self.gdb_process:
            logger.error("GDB进程未启动")
            return False

        try:
            # 保存目标信息
            self.target_pid = pid
            self.target_binary = binary_path

            if pid:
                # 附加到进程
                logger.info(f"正在附加到进程 PID: {pid}")
                output = await self._send_command(f"attach {pid}")

                # 检查是否成功附加
                if "ptrace: Operation not permitted" in output:
                    logger.error(f"无权限附加到进程 {pid}，可能需要root权限")
                    return False
                if "No such process" in output:
                    logger.error(f"找不到进程 {pid}")
                    return False
                if "Remote communication error" in output:
                    logger.error("远程通信错误")
                    return False

                self.is_attached = "Attaching to" in output and "ptrace" not in output
            elif binary_path:
                # 加载二进制文件
                logger.info(f"正在加载二进制文件: {binary_path}")
                output = await self._send_command(f"file {binary_path}")

                # 检查是否成功加载
                if "No such file" in output or "Failed to open" in output:
                    logger.error(f"找不到二进制文件: {binary_path}")
                    return False

                self.is_attached = "Reading symbols from" in output
            else:
                logger.error("未指定PID或二进制文件路径")
                return False

            logger.info(f"{'附加' if pid else '加载'}成功")
            return self.is_attached
        except Exception as e:
            logger.error(f"附加到进程时出错: {e}")
            return False

    async def detach(self) -> bool:
        """从进程分离

        Returns:
            分离是否成功
        """
        if not self.gdb_process or not self.is_attached:
            logger.warning("GDB未启动或未附加到进程")
            return True

        try:
            # 发送detach命令
            output = await self._send_command("detach")

            # 重置状态
            self.is_attached = False
            self.target_pid = None

            logger.info("已从进程分离")
            return True
        except Exception as e:
            logger.error(f"从进程分离时出错: {e}")
            return False

    async def set_breakpoint(self, location: str) -> bool:
        """设置断点

        Args:
            location: 断点位置，可以是函数名、文件:行号等

        Returns:
            设置是否成功
        """
        if not self.gdb_process:
            logger.error("GDB进程未启动")
            return False

        try:
            # 发送设置断点命令
            output = await self._send_command(f"break {location}")

            # 检查是否成功设置
            if "No symbol" in output or "No source file" in output:
                logger.warning(f"无法设置断点: {location}")
                return False

            # 从输出中提取断点编号
            matches = re.search(r"Breakpoint (\d+) at", output)
            if matches:
                bp_num = int(matches.group(1))
                self.breakpoints.append((bp_num, location))
                logger.info(f"已设置断点 #{bp_num} 在 {location}")
                return True
            logger.warning(f"设置断点成功，但无法获取断点编号: {location}")
            return True
        except Exception as e:
            logger.error(f"设置断点时出错: {e}")
            return False

    async def delete_breakpoint(self, bp_id: int) -> bool:
        """删除断点

        Args:
            bp_id: 断点ID

        Returns:
            删除是否成功
        """
        if not self.gdb_process:
            logger.error("GDB进程未启动")
            return False

        try:
            # 发送删除断点命令
            output = await self._send_command(f"delete {bp_id}")

            # 从断点列表中移除
            self.breakpoints = [(num, loc) for num, loc in self.breakpoints if num != bp_id]

            logger.info(f"已删除断点 #{bp_id}")
            return True
        except Exception as e:
            logger.error(f"删除断点时出错: {e}")
            return False

    async def continue_execution(self) -> str:
        """继续执行

        Returns:
            执行输出
        """
        if not self.gdb_process or not self.is_attached:
            logger.error("GDB未启动或未附加到进程")
            return ""

        try:
            # 发送continue命令
            output = await self._send_command("continue", timeout=self.command_timeout * 2)

            return output
        except Exception as e:
            logger.error(f"继续执行时出错: {e}")
            return ""

    async def execute_command(self, command: str, timeout: float = None) -> str:
        """执行GDB命令

        Args:
            command: 要执行的GDB命令
            timeout: 命令超时时间(秒)

        Returns:
            命令输出
        """
        if not self.gdb_process:
            logger.error("GDB进程未启动")
            return ""

        return await self._send_command(command, timeout=timeout)

    async def get_memory_info(self) -> List[Dict[str, Any]]:
        """获取内存映射信息

        Returns:
            内存映射列表
        """
        if not self.gdb_process or not self.is_attached:
            logger.error("GDB未启动或未附加到进程")
            return []

        try:
            # 获取内存映射
            output = await self._send_command("info proc mappings")

            # 解析输出
            mapping_pattern = (
                r"0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(.+)"
            )
            mappings = []

            for line in output.splitlines():
                match = re.search(mapping_pattern, line)
                if match:
                    start_addr = int(match.group(1), 16)
                    end_addr = int(match.group(2), 16)
                    size = int(match.group(3), 16)
                    offset = int(match.group(4), 16)
                    name = match.group(5).strip()

                    mappings.append(
                        {
                            "start_address": f"0x{start_addr:x}",
                            "end_address": f"0x{end_addr:x}",
                            "size": size,
                            "offset": offset,
                            "name": name,
                        }
                    )

            return mappings
        except Exception as e:
            logger.error(f"获取内存映射时出错: {e}")
            return []

    async def get_backtrace(self) -> List[Dict[str, Any]]:
        """获取堆栈回溯

        Returns:
            堆栈帧列表
        """
        if not self.gdb_process or not self.is_attached:
            logger.error("GDB未启动或未附加到进程")
            return []

        try:
            # 获取堆栈回溯
            output = await self._send_command("backtrace full")

            # 解析输出
            frame_pattern = (
                r"#(\d+)\s+((0x[0-9a-f]+)\s+in\s+)?([^\s\(]+)(\s+\([^)]*\))?\s+at\s+([^:]+):(\d+)"
            )
            frames = []

            for line in output.splitlines():
                match = re.search(frame_pattern, line)
                if match:
                    frame_id = int(match.group(1))
                    addr = match.group(3)
                    func = match.group(4)
                    file = match.group(6)
                    line_num = int(match.group(7)) if match.group(7) else 0

                    frames.append(
                        {
                            "frame_id": frame_id,
                            "address": addr,
                            "function": func,
                            "file": file,
                            "line": line_num,
                        }
                    )

            return frames
        except Exception as e:
            logger.error(f"获取堆栈回溯时出错: {e}")
            return []

    async def get_registers(self) -> Dict[str, str]:
        """获取寄存器值

        Returns:
            寄存器值字典
        """
        if not self.gdb_process or not self.is_attached:
            logger.error("GDB未启动或未附加到进程")
            return {}

        try:
            # 获取寄存器值
            output = await self._send_command("info registers")

            # 解析输出
            reg_pattern = r"(\w+)\s+(0x[0-9a-f]+)\s+(.+)?"
            registers = {}

            for line in output.splitlines():
                match = re.search(reg_pattern, line)
                if match:
                    reg_name = match.group(1)
                    reg_value = match.group(2)
                    reg_info = match.group(3) if match.group(3) else ""

                    registers[reg_name] = reg_value

            return registers
        except Exception as e:
            logger.error(f"获取寄存器值时出错: {e}")
            return {}

    async def examine_memory(self, address: str, count: int = 16, format_type: str = "x") -> str:
        """读取内存内容

        Args:
            address: 内存地址
            count: 读取的单元数量
            format_type: 格式类型 (x: 十六进制, d: 十进制, s: 字符串)

        Returns:
            内存内容
        """
        if not self.gdb_process or not self.is_attached:
            logger.error("GDB未启动或未附加到进程")
            return ""

        try:
            # 读取内存内容
            output = await self._send_command(f"x/{count}{format_type} {address}")
            return output
        except Exception as e:
            logger.error(f"读取内存内容时出错: {e}")
            return ""

    async def get_source_code(self, file_path: str, line: int, context: int = 5) -> List[str]:
        """获取源代码

        Args:
            file_path: 源文件路径
            line: 代码行号
            context: 上下文行数

        Returns:
            源代码行列表
        """
        if not self.gdb_process:
            logger.error("GDB进程未启动")
            return []

        try:
            # 计算起始和结束行号
            start_line = max(1, line - context)
            end_line = line + context

            # 获取源代码
            output = await self._send_command(f"list {file_path}:{start_line},{end_line}")

            # 解析输出
            lines = []
            line_pattern = r"(\d+)\s+(.*)"

            for line in output.splitlines():
                match = re.search(line_pattern, line)
                if match:
                    line_num = int(match.group(1))
                    code = match.group(2)
                    lines.append((line_num, code))

            return lines
        except Exception as e:
            logger.error(f"获取源代码时出错: {e}")
            return []

    async def close(self) -> bool:
        """关闭GDB进程

        Returns:
            关闭是否成功
        """
        if not self.gdb_process:
            logger.warning("GDB进程未启动")
            return True

        try:
            # 如果已附加到进程，先分离
            if self.is_attached:
                await self.detach()

            # 发送退出命令
            await self._send_command("quit")

            # 等待进程退出
            try:
                await asyncio.wait_for(self.gdb_process.wait(), timeout=5.0)
            except TimeoutError:
                # 如果超时，强制终止
                self.gdb_process.terminate()
                await self.gdb_process.wait()

            # 清理临时文件
            for temp_file in self.temp_files:
                try:
                    if os.path.exists(temp_file):
                        os.unlink(temp_file)
                except Exception as e:
                    logger.warning(f"清理临时文件时出错: {e}")

            self.gdb_process = None
            self.is_attached = False
            self.breakpoints = []
            self.temp_files = []

            logger.info("GDB进程已关闭")
            return True
        except Exception as e:
            logger.error(f"关闭GDB进程时出错: {e}")
            return False

    async def __aenter__(self) -> Any:
        """异步上下文管理器入口"""
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """异步上下文管理器退出"""
        await self.close()
