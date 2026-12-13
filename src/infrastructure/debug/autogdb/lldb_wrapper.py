#!/usr/bin/env python3

"""
LLDB封装模块

提供Python与LLDB交互的核心功能，支持命令执行、进程附加和调试会话管理。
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


class LLDBWrapper:
    """LLDB交互封装，提供与LLDB进行交互的高级接口"""

    def __init__(self, lldb_path: str = None, config: Dict[str, Any] = None) -> None:
        """初始化LLDB封装

        Args:
            lldb_path: LLDB可执行文件路径，如果为None则自动查找
            config: 配置参数
        """
        self.config = config or {}
        self.lldb_path = lldb_path or self._find_lldb()
        self.lldb_process = None
        self.command_timeout = self.config.get("command_timeout", 30)  # 命令超时(秒)
        self.init_commands = self.config.get("init_commands", [])  # LLDB初始化命令
        self.temp_files = []
        self.breakpoints = []
        self.is_attached = False
        self.target_pid = None
        self.target_binary = None
        # LLDB特有的属性
        self.prompt_pattern = re.compile(r"\(lldb\) $")
        self.last_output = ""
        self.history = []

    def _find_lldb(self) -> str:
        """查找LLDB路径

        Returns:
            LLDB可执行文件路径
        """
        # 常见的LLDB路径
        lldb_paths = ["/usr/bin/lldb", "/usr/local/bin/lldb", "/opt/homebrew/bin/lldb"]

        # 尝试从PATH环境变量中查找
        try:
            which_lldb = subprocess.check_output(["which", "lldb"], universal_newlines=True).strip()
            if which_lldb:
                return which_lldb
        except subprocess.SubprocessError:
            pass

        # 检查已知路径
        for path in lldb_paths:
            if os.path.exists(path) and os.access(path, os.X_OK):
                return path

        # 如果未找到，使用默认值并记录警告
        logger.warning("未找到LLDB可执行文件，将使用'lldb'命令")
        return "lldb"

    async def start(self) -> bool:
        """启动LLDB进程

        Returns:
            启动是否成功
        """
        if self.lldb_process:
            logger.warning("LLDB进程已经在运行")
            return True

        try:
            # 创建命令历史文件
            hist_fd, hist_path = tempfile.mkstemp(prefix="innora_lldb_history_")
            os.close(hist_fd)
            self.temp_files.append(hist_path)

            # 创建LLDB配置文件
            init_fd, init_path = tempfile.mkstemp(prefix="innora_lldb_init_")
            with os.fdopen(init_fd, "w", encoding="utf-8") as f:
                # 基本设置
                f.write(
                    "settings set frame-format frame #{frame.index}: {frame.pc}{ {module.file.basename}}`}{function.name}{function.pc-offset}{ at {line.file.filename}:{line.number}}\n"
                )
                f.write("settings set auto-confirm true\n")
                f.write("settings set stop-line-count-before 3\n")
                f.write("settings set stop-line-count-after 3\n")

                # 写入自定义初始化命令
                for cmd in self.init_commands:
                    f.write(f"{cmd}\n")
            self.temp_files.append(init_path)

            # 启动LLDB进程
            self.lldb_process = await asyncio.create_subprocess_exec(
                self.lldb_path,
                "--no-lldbinit",  # 不使用系统默认配置
                "--source",
                init_path,  # 使用配置文件
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            logger.info(f"LLDB进程已启动，PID: {self.lldb_process.pid}")

            # 读取初始输出
            output = await self._read_output(timeout=2.0)
            if not output or "LLDB" not in output:
                logger.error(f"LLDB启动失败，输出: {output}")
                return False

            return True
        except Exception as e:
            logger.error(f"启动LLDB进程时出错: {e}")
            return False

    async def _read_output(self, timeout: float = None) -> str:
        """从LLDB读取输出，直到遇到提示符

        Args:
            timeout: 读取超时时间(秒)，默认使用command_timeout

        Returns:
            LLDB输出内容
        """
        if not self.lldb_process:
            logger.error("LLDB进程未启动")
            return ""

        if timeout is None:
            timeout = self.command_timeout

        try:
            # 初始化输出缓冲
            output_buffer = ""
            start_time = time.time()

            # 持续读取直到遇到提示符或超时
            while time.time() - start_time < timeout:
                # 尝试读取一个数据块
                try:
                    data = await asyncio.wait_for(self.lldb_process.stdout.read(4096), timeout=0.5)
                    if not data:
                        break

                    chunk = data.decode("utf-8", errors="replace")
                    output_buffer += chunk

                    # 检查是否已经收到提示符
                    if self.prompt_pattern.search(output_buffer):
                        # 移除提示符
                        output = output_buffer.replace("(lldb) ", "").strip()
                        return output
                except TimeoutError:
                    # 短暂超时，继续尝试读取
                    continue

            # 如果退出循环，可能是超时或其他原因
            logger.warning(f"读取LLDB输出超时或未找到提示符 ({timeout}秒)")
            return output_buffer.replace("(lldb) ", "").strip()
        except Exception as e:
            logger.error(f"读取LLDB输出时出错: {e}")
            return ""

    async def _send_command(self, command: str, timeout: float = None) -> str:
        """向LLDB发送命令

        Args:
            command: 要发送的LLDB命令
            timeout: 命令超时时间(秒)，默认使用command_timeout

        Returns:
            命令输出内容
        """
        if not self.lldb_process:
            logger.error("LLDB进程未启动")
            return ""

        if timeout is None:
            timeout = self.command_timeout

        try:
            # 添加命令终止符
            if not command.endswith("\n"):
                command += "\n"

            # 记录命令
            self.history.append(command.strip())

            # 发送命令
            self.lldb_process.stdin.write(command.encode("utf-8"))
            await self.lldb_process.stdin.drain()

            # 等待命令执行完成并读取输出
            output = await self._read_output(timeout=timeout)
            self.last_output = output
            return output
        except Exception as e:
            logger.error(f"发送LLDB命令时出错: {e}")
            return ""

    async def attach(self, pid: int = None, binary_path: str = None) -> bool:
        """附加到进程

        Args:
            pid: 要附加的进程ID
            binary_path: 二进制文件路径，如果PID为None则直接加载此文件

        Returns:
            附加是否成功
        """
        if not self.lldb_process:
            logger.error("LLDB进程未启动")
            return False

        try:
            # 保存目标信息
            self.target_pid = pid
            self.target_binary = binary_path

            if pid:
                # 附加到进程
                logger.info(f"正在附加到进程 PID: {pid}")
                output = await self._send_command(f"process attach --pid {pid}")

                # 检查是否成功附加
                if "error:" in output or "Error:" in output:
                    logger.error(f"附加到进程失败: {output}")
                    return False

                self.is_attached = "Process" in output and "stopped" in output
            elif binary_path:
                # 加载二进制文件
                logger.info(f"正在加载二进制文件: {binary_path}")
                output = await self._send_command(f"file {binary_path}")

                # 检查是否成功加载
                if "error:" in output or "Error:" in output:
                    logger.error(f"加载二进制文件失败: {output}")
                    return False

                self.is_attached = "Current executable set to" in output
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
        if not self.lldb_process or not self.is_attached:
            logger.warning("LLDB未启动或未附加到进程")
            return True

        try:
            # 发送detach命令
            output = await self._send_command("process detach")

            # 重置状态
            self.is_attached = False
            self.target_pid = None

            logger.info("已从进程分离")
            return True
        except Exception as e:
            logger.error(f"从进程分离时出错: {e}")
            return False

    async def set_breakpoint(self, location: str, condition: str = None) -> Optional[str]:
        """设置断点

        Args:
            location: 断点位置，可以是函数名、文件:行号等
            condition: 断点条件表达式

        Returns:
            断点ID，如果失败则返回None
        """
        if not self.lldb_process:
            logger.error("LLDB进程未启动")
            return None

        try:
            # 构建命令
            command = f"breakpoint set --{self._parse_location_type(location)} {location}"

            # 添加条件（如果有）
            if condition:
                command += f" --condition '{condition}'"

            # 发送设置断点命令
            output = await self._send_command(command)

            # 检查是否成功设置
            if "error:" in output or "Error:" in output:
                logger.warning(f"无法设置断点: {location}")
                return None

            # 从输出中提取断点编号
            matches = re.search(r"Breakpoint (\d+):", output)
            if matches:
                bp_num = matches.group(1)
                self.breakpoints.append((bp_num, location))
                logger.info(f"已设置断点 #{bp_num} 在 {location}")
                return bp_num
            logger.warning(f"设置断点成功，但无法获取断点编号: {location}")
            return None
        except Exception as e:
            logger.error(f"设置断点时出错: {e}")
            return None

    def _parse_location_type(self, location: str) -> str:
        """解析断点位置类型

        Args:
            location: 断点位置

        Returns:
            LLDB断点类型参数
        """
        # 检查是否是文件:行号格式
        if re.match(r".*:\d+$", location):
            return "file"
        # 检查是否是内存地址
        if location.startswith("0x") or location.startswith("*0x"):
            return "address"
        # 默认为函数名
        return "name"

    async def delete_breakpoint(self, bp_id: str) -> bool:
        """删除断点

        Args:
            bp_id: 断点ID

        Returns:
            删除是否成功
        """
        if not self.lldb_process:
            logger.error("LLDB进程未启动")
            return False

        try:
            # 发送删除断点命令
            output = await self._send_command(f"breakpoint delete {bp_id}")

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
        if not self.lldb_process or not self.is_attached:
            logger.error("LLDB未启动或未附加到进程")
            return ""

        try:
            # 发送continue命令
            output = await self._send_command("continue", timeout=self.command_timeout * 2)

            return output
        except Exception as e:
            logger.error(f"继续执行时出错: {e}")
            return ""

    async def execute_command(self, command: str, timeout: float = None) -> str:
        """执行LLDB命令

        Args:
            command: 要执行的LLDB命令
            timeout: 命令超时时间(秒)

        Returns:
            命令输出
        """
        if not self.lldb_process:
            logger.error("LLDB进程未启动")
            return ""

        return await self._send_command(command, timeout=timeout)

    async def get_memory_info(self) -> List[Dict[str, Any]]:
        """获取内存映射信息

        Returns:
            内存映射列表
        """
        if not self.lldb_process or not self.is_attached:
            logger.error("LLDB未启动或未附加到进程")
            return []

        try:
            # 获取内存映射
            output = await self._send_command("memory region --all")

            # 解析输出
            regions = []
            current_region = {}

            for line in output.splitlines():
                line = line.strip()

                # 新区域的开始
                if line.startswith("["):
                    # 保存前一个区域
                    if current_region and "start_address" in current_region:
                        regions.append(current_region)

                    # 创建新区域
                    current_region = {}

                    # 解析地址范围
                    range_match = re.search(r"\[(.+?) - (.+?)\)", line)
                    if range_match:
                        current_region["start_address"] = range_match.group(1)
                        current_region["end_address"] = range_match.group(2)

                # 区域属性
                elif ":" in line:
                    key, value = line.split(":", 1)
                    key = key.strip().lower()
                    value = value.strip()

                    # 映射一些键
                    if key == "permissions":
                        current_region["permissions"] = value
                    elif key == "type":
                        current_region["type"] = value
                    elif key == "name":
                        current_region["name"] = value

            # 添加最后一个区域
            if current_region and "start_address" in current_region:
                regions.append(current_region)

            return regions
        except Exception as e:
            logger.error(f"获取内存映射时出错: {e}")
            return []

    async def get_backtrace(self) -> List[Dict[str, Any]]:
        """获取堆栈回溯

        Returns:
            堆栈帧列表
        """
        if not self.lldb_process or not self.is_attached:
            logger.error("LLDB未启动或未附加到进程")
            return []

        try:
            # 获取堆栈回溯
            output = await self._send_command("thread backtrace")

            # 解析输出
            frames = []

            for line in output.splitlines():
                # 解析帧信息，格式类似：
                # frame #0: 0x00007fff6b2a1c80 libsystem_kernel.dylib`semaphore_wait_trap + 8
                frame_match = re.search(
                    r"frame #(\d+): (0x[0-9a-f]+) ([^`]+)`([^+]+)(?:\+ (\d+))?(?: at ([^:]+):(\d+))?",
                    line,
                )

                if frame_match:
                    frame_id = int(frame_match.group(1))
                    addr = frame_match.group(2)
                    module = frame_match.group(3).strip()
                    func = frame_match.group(4).strip()
                    offset = frame_match.group(5) if frame_match.group(5) else None
                    file = frame_match.group(6) if frame_match.group(6) else None
                    line_num = int(frame_match.group(7)) if frame_match.group(7) else 0

                    frames.append(
                        {
                            "frame_id": frame_id,
                            "address": addr,
                            "module": module,
                            "function": func,
                            "offset": offset,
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
        if not self.lldb_process or not self.is_attached:
            logger.error("LLDB未启动或未附加到进程")
            return {}

        try:
            # 获取寄存器值
            output = await self._send_command("register read")

            # 解析输出
            registers = {}

            for line in output.splitlines():
                # 跳过标题行
                if "General Purpose Registers" in line or "=" in line or not line.strip():
                    continue

                # 解析寄存器值，格式类似:
                # rax = 0x0000000000000000
                reg_match = re.search(r"\s*(\w+)\s+=\s+(0x[0-9a-f]+)", line)
                if reg_match:
                    reg_name = reg_match.group(1)
                    reg_value = reg_match.group(2)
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
        if not self.lldb_process or not self.is_attached:
            logger.error("LLDB未启动或未附加到进程")
            return ""

        try:
            # 映射格式类型
            format_map = {
                "x": "x",  # 十六进制
                "d": "d",  # 十进制
                "s": "s",  # 字符串
                "u": "u",  # 无符号十进制
                "f": "f",  # 浮点数
            }

            lldb_format = format_map.get(format_type, "x")

            # 读取内存内容
            output = await self._send_command(
                f"memory read --format {lldb_format} --count {count} {address}"
            )
            return output
        except Exception as e:
            logger.error(f"读取内存内容时出错: {e}")
            return ""

    async def get_source_code(
        self, file_path: str, line: int, context: int = 5
    ) -> List[Tuple[int, str]]:
        """获取源代码

        Args:
            file_path: 源文件路径
            line: 代码行号
            context: 上下文行数

        Returns:
            源代码行列表
        """
        if not self.lldb_process:
            logger.error("LLDB进程未启动")
            return []

        try:
            # 构造命令
            command = f"source list --file {file_path} --line {line} --count {context * 2 + 1}"

            # 获取源代码
            output = await self._send_command(command)

            # 解析输出
            lines = []

            for line_text in output.splitlines():
                # 匹配格式: 101
                line_match = re.search(r"^\s*(\d+):\s+(.*)$", line_text)
                if line_match:
                    line_num = int(line_match.group(1))
                    code = line_match.group(2)
                    lines.append((line_num, code))

            return lines
        except Exception as e:
            logger.error(f"获取源代码时出错: {e}")
            return []

    async def close(self) -> bool:
        """关闭LLDB进程

        Returns:
            关闭是否成功
        """
        if not self.lldb_process:
            logger.warning("LLDB进程未启动")
            return True

        try:
            # 如果已附加到进程，先分离
            if self.is_attached:
                await self.detach()

            # 发送退出命令
            await self._send_command("quit")

            # 等待进程退出
            try:
                await asyncio.wait_for(self.lldb_process.wait(), timeout=5.0)
            except TimeoutError:
                # 如果超时，强制终止
                self.lldb_process.terminate()
                await self.lldb_process.wait()

            # 清理临时文件
            for temp_file in self.temp_files:
                try:
                    if os.path.exists(temp_file):
                        os.unlink(temp_file)
                except Exception as e:
                    logger.warning(f"清理临时文件时出错: {e}")

            self.lldb_process = None
            self.is_attached = False
            self.breakpoints = []
            self.temp_files = []

            logger.info("LLDB进程已关闭")
            return True
        except Exception as e:
            logger.error(f"关闭LLDB进程时出错: {e}")
            return False

    async def __aenter__(self) -> Any:
        """异步上下文管理器入口"""
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """异步上下文管理器退出"""
        await self.close()
