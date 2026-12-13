#!/usr/bin/env python3
"""
代码覆盖率分析模块

此模块提供了AutoGDB的代码覆盖率分析功能，用于跟踪二进制执行过程中的代码覆盖情况。
"""

import asyncio
import hashlib
import json
import logging
import os
import re
import time
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple, Union


logger = logging.getLogger(__name__)


class CoverageAnalyzer:
    """
    代码覆盖率分析器

    此类实现了对二进制文件执行的代码覆盖率分析，通过GDB的断点和跟踪机制
    收集执行路径信息，并提供覆盖率报告。
    """

    def __init__(self, gdb_wrapper: Any, session_id: Optional[Any] = None) -> None:
        """
        初始化覆盖率分析器

        Args:
            gdb_wrapper: GDB包装器实例
            session_id: 会话ID
        """
        self.gdb = gdb_wrapper
        self.session_id = session_id or str(hash(time.time()))[:8]

        # 代码段信息
        self.code_sections = []

        # 已访问的地址集合
        self.visited_addresses = set()

        # 函数信息映射: {函数地址: 函数信息}
        self.functions = {}

        # 基本块信息: {基本块地址: 基本块信息}
        self.basic_blocks = {}

        # 执行路径: [(时间戳, 地址, 函数名)]
        self.execution_path = []

        # 函数覆盖率信息: {函数地址: 覆盖率百分比}
        self.function_coverage = {}

        # 分析结果缓存
        self._cache = {}

        # 已设置的断点地址
        self.breakpoints = set()

        # 标记是否已初始化
        self.initialized = False

        logger.debug(f"Code coverage analyzer initialized (session: {self.session_id})")

    async def initialize(self, binary_path: str) -> bool:
        """
        初始化覆盖率分析器

        加载二进制文件，获取代码段和函数信息。

        Args:
            binary_path: 二进制文件路径

        Returns:
            初始化是否成功
        """
        if self.initialized:
            logger.debug("Coverage analyzer already initialized")
            return True

        try:
            logger.info(f"Initializing coverage analyzer for {os.path.basename(binary_path)}")

            # 加载二进制文件
            if not await self.gdb.load_binary(binary_path):
                logger.error("Failed to load binary file")
                return False

            # 获取代码段信息
            self.code_sections = await self._get_code_sections()
            if not self.code_sections:
                logger.warning("No code sections found")

            # 获取函数信息
            self.functions = await self._get_functions()
            logger.info(f"Found {len(self.functions)} functions")

            # 获取基本块信息
            self.basic_blocks = await self._get_basic_blocks()
            logger.info(f"Found {len(self.basic_blocks)} basic blocks")

            # 清除之前的分析数据
            self.visited_addresses.clear()
            self.execution_path.clear()
            self.function_coverage.clear()

            self.initialized = True
            return True

        except Exception as e:
            logger.error(f"Error initializing coverage analyzer: {e}")
            return False

    async def start_coverage_analysis(self, options: Dict[str, Any] = None) -> bool:
        """
        开始覆盖率分析

        设置必要的断点和跟踪器，准备进行覆盖率分析。

        Args:
            options: 分析选项
                - track_blocks: 是否跟踪基本块 (默认: True)
                - track_functions: 是否跟踪函数 (默认: True)
                - sampling_rate: 采样率，1表示全采样，2表示每两个指令采样一次 (默认: 1)
                - max_trace_points: 最大断点数量 (默认: 5000)

        Returns:
            分析是否成功开始
        """
        if not self.initialized:
            logger.error("Coverage analyzer not initialized")
            return False

        options = options or {}

        # 提取选项
        track_blocks = options.get("track_blocks", True)
        track_functions = options.get("track_functions", True)
        sampling_rate = max(1, options.get("sampling_rate", 1))
        max_trace_points = options.get("max_trace_points", 5000)

        try:
            # 清除所有断点
            await self.gdb.execute_command("delete breakpoints")
            self.breakpoints.clear()

            # 设置跟踪点
            breakpoints_set = 0

            # 设置函数入口断点
            if track_functions:
                logger.info("Setting function entry breakpoints...")

                # 按照重要性排序函数
                sorted_functions = sorted(
                    self.functions.values(),
                    key=lambda f: (
                        f.get("size", 0) + (0 if f.get("name", "").startswith("__") else 1000)
                    ),
                    reverse=True,
                )

                # 限制函数断点数量
                max_function_breakpoints = min(len(sorted_functions), max_trace_points // 2)

                for i, func in enumerate(sorted_functions[:max_function_breakpoints]):
                    if breakpoints_set >= max_trace_points:
                        break

                    address = func.get("address")
                    if address and address not in self.breakpoints:
                        # 设置函数入口断点
                        cmd = f"break *{address}"
                        await self.gdb.execute_command(cmd)

                        # 为每个断点设置回调命令，记录执行路径
                        cmd = f'commands\npython print("COVERAGE_HIT: {address}")\ncontinue\nend'
                        await self.gdb.execute_command(cmd)

                        self.breakpoints.add(address)
                        breakpoints_set += 1

            # 设置基本块断点
            if track_blocks and breakpoints_set < max_trace_points:
                logger.info("Setting basic block breakpoints...")

                # 按照大小排序基本块
                sorted_blocks = sorted(
                    self.basic_blocks.values(), key=lambda b: b.get("size", 0), reverse=True
                )

                # 计算剩余断点配额
                remaining_breakpoints = max_trace_points - breakpoints_set

                # 使用采样率确定要设置断点的基本块
                sampled_blocks = sorted_blocks[::sampling_rate]
                selected_blocks = sampled_blocks[:remaining_breakpoints]

                for block in selected_blocks:
                    address = block.get("address")
                    if address and address not in self.breakpoints:
                        # 设置基本块断点
                        cmd = f"break *{address}"
                        await self.gdb.execute_command(cmd)

                        # 为每个断点设置回调命令，记录执行路径
                        cmd = f'commands\npython print("COVERAGE_HIT: {address}")\ncontinue\nend'
                        await self.gdb.execute_command(cmd)

                        self.breakpoints.add(address)
                        breakpoints_set += 1

            logger.info(f"Set {breakpoints_set} breakpoints for coverage analysis")

            # 设置日志记录器
            await self.gdb.execute_command("set logging on")

            return True

        except Exception as e:
            logger.error(f"Error starting coverage analysis: {e}")
            return False

    async def process_execution_log(self, log_content: str) -> None:
        """
        处理执行日志

        从GDB日志中解析覆盖率信息。

        Args:
            log_content: GDB日志内容
        """
        if not log_content:
            logger.warning("Empty execution log")
            return

        # 使用正则表达式匹配覆盖率记录
        pattern = r"COVERAGE_HIT: (0x[0-9a-fA-F]+)"
        matches = re.findall(pattern, log_content)

        # 处理匹配结果
        timestamp = time.time()
        for address_str in matches:
            try:
                # 将地址转换为整数
                address = int(address_str, 16)

                # 记录访问的地址
                self.visited_addresses.add(address)

                # 查找地址所属的函数
                function_name = "unknown"
                for func_addr, func_info in self.functions.items():
                    if isinstance(func_addr, str) and func_addr.startswith("0x"):
                        func_addr = int(func_addr, 16)

                    # 检查地址是否在函数范围内
                    start = func_info.get("address", 0)
                    end = start + func_info.get("size", 0)
                    if start <= address < end:
                        function_name = func_info.get("name", "unknown")
                        break

                # 记录执行路径
                self.execution_path.append((timestamp, address, function_name))

            except ValueError:
                logger.warning(f"Invalid address format: {address_str}")

    async def analyze_coverage(self) -> Dict[str, Any]:
        """
        分析覆盖率

        计算函数和代码段的覆盖率。

        Returns:
            覆盖率分析结果
        """
        if not self.initialized:
            logger.error("Coverage analyzer not initialized")
            return {"error": "Not initialized"}

        try:
            # 分析函数覆盖率
            await self._analyze_function_coverage()

            # 分析代码段覆盖率
            segment_coverage = await self._analyze_segment_coverage()

            # 生成覆盖率报告
            coverage_report = {
                "timestamp": time.time(),
                "session_id": self.session_id,
                "binary_name": await self._get_binary_name(),
                "total_functions": len(self.functions),
                "covered_functions": sum(1 for cov in self.function_coverage.values() if cov > 0),
                "function_coverage_data": self.function_coverage,
                "segment_coverage": segment_coverage,
                "execution_path_length": len(self.execution_path),
                "visited_addresses_count": len(self.visited_addresses),
            }

            # 计算总体覆盖率
            if self.functions:
                coverage_report["function_coverage_percent"] = (
                    coverage_report["covered_functions"] / coverage_report["total_functions"] * 100
                )
            else:
                coverage_report["function_coverage_percent"] = 0

            # 计算代码段总体覆盖率
            total_code_size = sum(section.get("size", 0) for section in self.code_sections)
            if total_code_size > 0:
                coverage_report["code_coverage_percent"] = self._calculate_code_coverage() * 100
            else:
                coverage_report["code_coverage_percent"] = 0

            # 添加覆盖路径数据
            coverage_report["execution_path"] = self._get_execution_path_summary()

            # 添加热点函数分析
            coverage_report["hotspot_functions"] = self._analyze_hotspot_functions()

            return coverage_report

        except Exception as e:
            logger.error(f"Error analyzing coverage: {e}")
            return {"error": str(e)}

    async def _get_code_sections(self) -> List[Dict[str, Any]]:
        """
        获取代码段信息

        Returns:
            代码段信息列表
        """
        sections = []

        try:
            # 使用GDB的info sections命令获取段信息
            output = await self.gdb.execute_command("maintenance info sections")

            # 解析输出
            lines = output.split("\n")
            for line in lines:
                # 查找代码段
                if ".text" in line and "ALLOC" in line and "LOAD" in line and "CODE" in line:
                    parts = line.split()
                    if len(parts) >= 4:
                        try:
                            start = int(parts[1], 16)
                            end = int(parts[2], 16)
                            name = parts[0]

                            sections.append(
                                {"name": name, "start": start, "end": end, "size": end - start}
                            )
                        except (ValueError, IndexError):
                            continue

            return sections

        except Exception as e:
            logger.error(f"Error getting code sections: {e}")
            return []

    async def _get_functions(self) -> Dict[str, Dict[str, Any]]:
        """
        获取函数信息

        Returns:
            函数信息字典
        """
        functions = {}

        try:
            # 使用GDB的info functions命令获取函数信息
            output = await self.gdb.execute_command("info functions")

            # 解析输出
            current_file = None
            lines = output.split("\n")
            for line in lines:
                # 文件名行
                if line.startswith("File "):
                    current_file = line[5:].strip()
                    continue

                # 函数定义行
                match = re.search(r"(0x[0-9a-fA-F]+) +<(.+)>$", line)
                if match:
                    address = match.group(1)
                    name = match.group(2)

                    # 解析地址
                    try:
                        addr_int = int(address, 16)
                    except ValueError:
                        continue

                    # 创建函数信息
                    functions[address] = {
                        "address": addr_int,
                        "name": name,
                        "file": current_file,
                        "size": 0,  # 初始大小为0，后续更新
                        "covered": False,
                    }

            # 获取函数大小信息
            await self._update_function_sizes(functions)

            return functions

        except Exception as e:
            logger.error(f"Error getting functions: {e}")
            return {}

    async def _update_function_sizes(self, functions: Dict[str, Dict[str, Any]]) -> None:
        """
        更新函数大小信息

        Args:
            functions: 函数信息字典
        """
        try:
            # 按地址排序函数
            sorted_addrs = sorted([func["address"] for func in functions.values()])

            # 使用相邻函数地址计算大小
            for i, addr in enumerate(sorted_addrs[:-1]):
                next_addr = sorted_addrs[i + 1]
                size = next_addr - addr

                # 更新大小
                for func_addr, func_info in functions.items():
                    if func_info["address"] == addr:
                        func_info["size"] = size
                        break

            # 为最后一个函数设定默认大小
            if sorted_addrs:
                last_addr = sorted_addrs[-1]
                for func_addr, func_info in functions.items():
                    if func_info["address"] == last_addr:
                        func_info["size"] = 256  # 默认大小
                        break

        except Exception as e:
            logger.error(f"Error updating function sizes: {e}")

    async def _get_basic_blocks(self) -> Dict[str, Dict[str, Any]]:
        """
        获取基本块信息

        Returns:
            基本块信息字典
        """
        basic_blocks = {}

        try:
            # 对每个函数获取基本块信息
            for func_addr, func_info in self.functions.items():
                addr = func_info["address"]

                # 获取函数的反汇编
                output = await self.gdb.execute_command(f"disassemble {addr}")

                # 解析基本块
                current_block = None
                current_block_addr = None
                block_size = 0

                lines = output.split("\n")
                for line in lines:
                    # 尝试解析地址
                    addr_match = re.search(r"(0x[0-9a-fA-F]+)", line)
                    if not addr_match:
                        continue

                    instruction_addr = addr_match.group(1)

                    # 检查是否为跳转指令或标签
                    is_branch = any(insn in line for insn in ["j", "call", "ret", "leave", "loop"])
                    has_label = ":" in line

                    # 如果是跳转指令或标签，则认为是基本块边界
                    if is_branch or has_label or current_block is None:
                        # 结束当前块
                        if current_block is not None:
                            current_block["size"] = block_size
                            basic_blocks[current_block_addr] = current_block

                        # 开始新块
                        try:
                            block_addr = int(instruction_addr, 16)
                            current_block_addr = instruction_addr
                            current_block = {
                                "address": block_addr,
                                "function": func_info["name"],
                                "function_address": addr,
                                "size": 0,
                                "covered": False,
                            }
                            block_size = 4  # 默认指令大小
                        except ValueError:
                            current_block = None
                    else:
                        # 累计块大小
                        block_size += 4  # 默认指令大小

                # 保存最后一个块
                if current_block is not None:
                    current_block["size"] = block_size
                    basic_blocks[current_block_addr] = current_block

            return basic_blocks

        except Exception as e:
            logger.error(f"Error getting basic blocks: {e}")
            return {}

    async def _analyze_function_coverage(self) -> None:
        """
        分析函数覆盖率

        计算每个函数的覆盖率。
        """
        try:
            for func_addr, func_info in self.functions.items():
                addr = func_info["address"]
                size = func_info["size"]

                if size == 0:
                    continue

                # 计算覆盖的指令数
                covered_instructions = 0
                for visited_addr in self.visited_addresses:
                    if addr <= visited_addr < addr + size:
                        covered_instructions += 1

                # 计算覆盖率
                estimated_instr_count = max(1, size // 4)  # 每4字节估算一条指令
                coverage = min(100, covered_instructions / estimated_instr_count * 100)

                # 记录函数覆盖率
                self.function_coverage[func_addr] = coverage

                # 更新函数信息
                func_info["covered"] = coverage > 0

        except Exception as e:
            logger.error(f"Error analyzing function coverage: {e}")

    async def _analyze_segment_coverage(self) -> Dict[str, Any]:
        """
        分析代码段覆盖率

        Returns:
            代码段覆盖率信息
        """
        segment_coverage = {}

        try:
            for section in self.code_sections:
                name = section["name"]
                start = section["start"]
                end = section["end"]
                size = section["size"]

                # 计算覆盖的地址数
                covered_addresses = 0
                for visited_addr in self.visited_addresses:
                    if start <= visited_addr < end:
                        covered_addresses += 1

                # 计算覆盖率
                if size > 0:
                    coverage_percent = covered_addresses / (size // 4) * 100
                else:
                    coverage_percent = 0

                segment_coverage[name] = {
                    "start": start,
                    "end": end,
                    "size": size,
                    "covered_addresses": covered_addresses,
                    "coverage_percent": min(100, coverage_percent),
                }

            return segment_coverage

        except Exception as e:
            logger.error(f"Error analyzing segment coverage: {e}")
            return {}

    def _calculate_code_coverage(self) -> float:
        """
        计算总体代码覆盖率

        Returns:
            代码覆盖率百分比（0-1）
        """
        try:
            total_size = 0
            covered_size = 0

            for section in self.code_sections:
                section_size = section["size"]
                total_size += section_size

                # 计算该段覆盖的大小
                start = section["start"]
                end = section["end"]

                for visited_addr in self.visited_addresses:
                    if start <= visited_addr < end:
                        covered_size += 4  # 每个地址估算为4字节

            # 计算覆盖率
            if total_size > 0:
                return min(1.0, covered_size / total_size)
            return 0.0

        except Exception as e:
            logger.error(f"Error calculating code coverage: {e}")
            return 0.0

    def _get_execution_path_summary(self) -> List[Dict[str, Any]]:
        """
        获取执行路径摘要

        Returns:
            执行路径摘要列表
        """
        try:
            # 限制路径长度
            max_path_entries = 1000
            sampled_path = self.execution_path[:max_path_entries]

            # 创建摘要
            path_summary = []
            for timestamp, address, function_name in sampled_path:
                path_summary.append(
                    {"timestamp": timestamp, "address": address, "function": function_name}
                )

            return path_summary

        except Exception as e:
            logger.error(f"Error getting execution path summary: {e}")
            return []

    def _analyze_hotspot_functions(self) -> List[Dict[str, Any]]:
        """
        分析热点函数

        基于执行路径找出最常执行的函数。

        Returns:
            热点函数列表
        """
        try:
            # 统计函数调用次数
            function_counts = {}
            for _, _, function_name in self.execution_path:
                function_counts[function_name] = function_counts.get(function_name, 0) + 1

            # 按调用次数排序
            sorted_functions = sorted(function_counts.items(), key=lambda x: x[1], reverse=True)

            # 创建热点函数列表
            hotspot_functions = []
            for function_name, count in sorted_functions[:20]:  # 只取前20个
                # 查找函数地址
                address = None
                for func_addr, func_info in self.functions.items():
                    if func_info["name"] == function_name:
                        address = func_info["address"]
                        break

                hotspot_functions.append(
                    {
                        "name": function_name,
                        "address": address,
                        "execution_count": count,
                        "percentage": (
                            count / len(self.execution_path) * 100 if self.execution_path else 0
                        ),
                    }
                )

            return hotspot_functions

        except Exception as e:
            logger.error(f"Error analyzing hotspot functions: {e}")
            return []

    async def _get_binary_name(self) -> str:
        """
        获取二进制文件名

        Returns:
            二进制文件名
        """
        try:
            output = await self.gdb.execute_command("info target")
            match = re.search(r"file type (.+)\.", output)
            if match:
                return match.group(1)
            return "unknown"

        except Exception as e:
            logger.error(f"Error getting binary name: {e}")
            return "unknown"

    async def generate_coverage_report(self, format: str = "json") -> Any:
        """
        生成覆盖率报告

        Args:
            format: 报告格式，json或html

        Returns:
            覆盖率报告
        """
        # 获取覆盖率分析结果
        coverage_data = await self.analyze_coverage()

        if format == "html":
            return self._generate_html_report(coverage_data)
        return coverage_data

    def _generate_html_report(self, coverage_data: Dict[str, Any]) -> str:
        """
        生成HTML格式的覆盖率报告

        Args:
            coverage_data: 覆盖率数据

        Returns:
            HTML格式的覆盖率报告
        """
        try:
            # 生成基本HTML结构
            html = """  # noqa: F524
            <!DOCTYPE html>
            <html>
            <head>
                <title>Code Coverage Report</title>
                <style>
                    body { font-family: Arial, sans-serif; margin: 20px; }
                    h1, h2, h3 { color: #333; }
                    .summary { background-color: #f5f5f5; padding: 10px; border-radius: 5px; }
                    .progress { background-color: #e0e0e0; height: 20px; border-radius: 3px; margin: 10px 0; }
                    .progress-bar { background-color: #4CAF50; height: 100%; border-radius: 3px; }
                    .function-table { width: 100%; border-collapse: collapse; margin: 20px 0; }
                    .function-table th, .function-table td { border: 1px solid #ddd; padding: 8px; text-align: left; }
                    .function-table th { background-color: #f2f2f2; }
                    .function-table tr:nth-child(even) { background-color: #f9f9f9; }
                    .hotspot { background-color: #ffecb3; }
                </style>
            </head>
            <body>
                <h1>Code Coverage Report</h1>
                <div class="summary">
                    <h2>Summary</h2>
                    <p><strong>Binary:</strong> {binary_name}</p>
                    <p><strong>Analysis Time:</strong> {timestamp}</p>
                    <p><strong>Function Coverage:</strong> {covered_functions}/{total_functions} ({function_coverage_percent:.2f}%)</p>
                    <div class="progress">
                        <div class="progress-bar" style="width: {function_coverage_percent:.2f}%"></div>
                    </div>
                    <p><strong>Code Coverage:</strong> {code_coverage_percent:.2f}%</p>
                    <div class="progress">
                        <div class="progress-bar" style="width: {code_coverage_percent:.2f}%"></div>
                    </div>
                </div>
            """.format(
                binary_name=coverage_data.get("binary_name", "unknown"),
                timestamp=time.strftime(
                    "%Y-%m-%d %H:%M:%S", time.localtime(coverage_data.get("timestamp", 0))
                ),
                covered_functions=coverage_data.get("covered_functions", 0),
                total_functions=coverage_data.get("total_functions", 0),
                function_coverage_percent=coverage_data.get("function_coverage_percent", 0),
                code_coverage_percent=coverage_data.get("code_coverage_percent", 0),
            )

            # 添加热点函数表格
            html += """
                <h2>Hotspot Functions</h2>
                <table class="function-table">
                    <tr>
                        <th>Function</th>
                        <th>Address</th>
                        <th>Execution Count</th>
                        <th>Percentage</th>
                    </tr>
            """

            for hotspot in coverage_data.get("hotspot_functions", []):
                html += """
                    <tr class="hotspot">
                        <td>{name}</td>
                        <td>{address}</td>
                        <td>{execution_count}</td>
                        <td>{percentage:.2f}%</td>
                    </tr>
                """.format(
                    name=hotspot.get("name", ""),
                    address=hex(hotspot.get("address", 0)) if hotspot.get("address") else "",
                    execution_count=hotspot.get("execution_count", 0),
                    percentage=hotspot.get("percentage", 0),
                )

            html += """
                </table>

                <h2>Function Coverage Details</h2>
                <table class="function-table">
                    <tr>
                        <th>Function</th>
                        <th>Address</th>
                        <th>Coverage</th>
                    </tr>
            """

            # 添加函数覆盖率表格
            for func_addr, coverage in coverage_data.get("function_coverage_data", {}).items():
                # 查找函数信息
                func_info = None
                for addr, info in self.functions.items():
                    if str(addr) == str(func_addr):
                        func_info = info
                        break

                if func_info:
                    html += """
                        <tr>
                            <td>{name}</td>
                            <td>{address}</td>
                            <td>
                                <div class="progress">
                                    <div class="progress-bar" style="width: {coverage:.2f}%"></div>
                                </div>
                                {coverage:.2f}%
                            </td>
                        </tr>
                    """.format(
                        name=func_info.get("name", ""),
                        address=hex(func_info.get("address", 0)),
                        coverage=coverage,
                    )

            html += """
                </table>
            </body>
            </html>
            """

            return html

        except Exception as e:
            logger.error(f"Error generating HTML report: {e}")
            return f"<html><body><h1>Error generating report</h1><p>{e!s}</p></body></html>"
