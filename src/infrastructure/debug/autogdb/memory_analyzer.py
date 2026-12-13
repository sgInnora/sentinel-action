#!/usr/bin/env python3

"""
内存分析器模块

提供高级内存分析功能，包括堆分析、内存泄漏检测、敏感数据检测和内存访问模式分析。
此模块是AutoGDB引擎的扩展，增强了二进制文件的内存安全分析能力。

作者: AutoGDB Team
日期: 2025-04-11
版本: 1.0.0
"""

import asyncio
import json
import logging
import os
import re
import tempfile
import time
import traceback
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .async_resource_manager import AutoGDBAsyncResourceLock, AutoGDBResourceType, LockMode
from .exceptions import AutoGDBBaseException, ProcessException, ResourceException

# 导入GDB包装器
from .gdb_wrapper import GDBWrapper


logger = logging.getLogger(__name__)


class MemoryIssueType(Enum):
    """内存问题类型枚举"""

    LEAK = "leak"  # 内存泄漏
    USE_AFTER_FREE = "use_after_free"  # 释放后使用
    DOUBLE_FREE = "double_free"  # 重复释放
    BUFFER_OVERFLOW = "buffer_overflow"  # 缓冲区溢出
    BUFFER_UNDERFLOW = "buffer_underflow"  # 缓冲区下溢
    UNINITIALIZED = "uninitialized"  # 未初始化内存使用
    NULL_POINTER = "null_pointer"  # 空指针解引用
    WILD_POINTER = "wild_pointer"  # 野指针
    STACK_OVERFLOW = "stack_overflow"  # 栈溢出
    HEAP_CORRUPTION = "heap_corruption"  # 堆损坏


class MemoryAccessType(Enum):
    """内存访问类型枚举"""

    READ = "read"  # 读取
    WRITE = "write"  # 写入
    EXECUTE = "execute"  # 执行
    ALLOCATE = "allocate"  # 分配
    FREE = "free"  # 释放


@dataclass
class MemoryAllocation:
    """内存分配记录"""

    address: str  # 分配的内存地址
    size: int  # 分配的大小（字节）
    backtrace: List[Dict]  # 分配时的调用栈
    timestamp: float  # 分配时间戳
    deallocated: bool = False  # 是否已释放
    free_backtrace: Optional[List[Dict]] = None  # 释放时的调用栈
    free_timestamp: Optional[float] = None  # 释放时间戳


class MemoryAnalyzer:
    """内存分析器，提供高级内存分析功能"""

    def __init__(self, gdb_wrapper: GDBWrapper, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化内存分析器

        Args:
            gdb_wrapper: GDB包装器实例
            config: 配置参数
        """
        self.gdb = gdb_wrapper
        self.config = config or {}
        self.resource_lock = AutoGDBAsyncResourceLock(owner_id="memory_analyzer")

        # 分析配置
        self.pattern_search = self.config.get("pattern_search", True)  # 是否进行模式搜索
        self.scan_heap = self.config.get("scan_heap", True)  # 是否扫描堆
        self.scan_stack = self.config.get("scan_stack", True)  # 是否扫描栈
        self.analyze_allocations = self.config.get("analyze_allocations", True)  # 是否分析内存分配
        self.security_check = self.config.get("security_check", True)  # 是否进行安全检查
        self.timeout = self.config.get("timeout", 120)  # 分析超时（秒）

        # 分析状态
        self.allocations: Dict[str, MemoryAllocation] = {}  # 地址 -> 分配记录
        self.memory_accesses: List[Dict[str, Any]] = []  # 内存访问记录
        self.memory_issues: List[Dict[str, Any]] = []  # 内存问题记录
        self.sensitive_data: List[Dict[str, Any]] = []  # 敏感数据记录

        # 统计信息
        self.stats = {
            "total_allocations": 0,  # 总分配次数
            "total_deallocations": 0,  # 总释放次数
            "active_allocations": 0,  # 活跃分配数
            "potential_leaks": 0,  # 潜在泄漏数
            "access_violations": 0,  # 访问违规数
            "analyzed_memory_regions": 0,  # 分析的内存区域数
            "analysis_time_ms": 0,  # 分析时间（毫秒）
        }

    async def analyze_memory(self, binary_path: Optional[str] = None) -> Dict[str, Any]:
        """执行完整的内存分析

        Args:
            binary_path: 二进制文件路径（可选，如果GDB已加载则不需要）

        Returns:
            内存分析结果
        """
        start_time = time.time()

        # 检查GDB状态
        if not self.gdb or not hasattr(self.gdb, "execute_command"):
            logger.error("GDB包装器未初始化")
            return {"error": "GDB包装器未初始化"}

        # 如果提供了二进制路径且GDB尚未加载，加载二进制文件
        if binary_path and not self.gdb.is_attached:
            if not await self.gdb.attach(binary_path=binary_path):
                logger.error(f"无法加载二进制文件: {binary_path}")
                return {"error": f"无法加载二进制文件: {binary_path}"}

        logger.info("开始执行内存分析")

        try:
            # 获取内存映射
            memory_regions = await self._get_memory_regions()

            # 获取安全特性
            security_features = await self._get_security_features()

            # 如果启用了堆扫描，分析堆
            heap_analysis = {}
            if self.scan_heap:
                heap_analysis = await self._analyze_heap()

            # 如果启用了栈扫描，分析栈
            stack_analysis = {}
            if self.scan_stack:
                stack_analysis = await self._analyze_stack()

            # 如果启用了内存分配分析，分析内存分配
            allocation_analysis = {}
            if self.analyze_allocations:
                allocation_analysis = await self._analyze_allocations()

            # 扫描敏感数据
            await self._scan_for_sensitive_data(memory_regions)

            # 执行安全检查
            if self.security_check:
                await self._perform_security_checks()

            # 计算分析时间
            analysis_time_ms = int((time.time() - start_time) * 1000)
            self.stats["analysis_time_ms"] = analysis_time_ms

            # 准备结果
            result = {
                "memory_regions": memory_regions,
                "security_features": security_features,
                "heap_analysis": heap_analysis,
                "stack_analysis": stack_analysis,
                "allocation_analysis": allocation_analysis,
                "memory_issues": self.memory_issues,
                "sensitive_data": self.sensitive_data,
                "statistics": self.stats,
                "analysis_time_ms": analysis_time_ms,
            }

            logger.info(f"内存分析完成，用时: {analysis_time_ms}ms")
            return result

        except Exception as e:
            logger.error(f"内存分析失败: {e}")
            traceback.print_exc()
            return {
                "error": f"内存分析失败: {e!s}",
                "statistics": self.stats,
                "analysis_time_ms": int((time.time() - start_time) * 1000),
            }

    async def _get_memory_regions(self) -> List[Dict[str, Any]]:
        """获取内存区域信息

        Returns:
            内存区域列表
        """
        logger.info("获取内存区域信息")

        # 使用GDB获取内存映射
        mappings = await self.gdb.get_memory_info()

        # 增强内存区域信息
        enhanced_regions = []
        for mapping in mappings:
            # 获取权限信息
            permissions = "---"  # 默认为无权限

            # 尝试获取更详细的权限信息
            if "name" in mapping and mapping["name"]:
                # 执行GDB命令获取权限
                vmmap_output = await self.gdb.execute_command("maintenance info sections")

                # 查找此区域的信息
                region_pattern = (
                    rf"{mapping['start_address']}.*?{mapping['end_address']}.*?([rwx-]{{3}})"
                )
                permission_match = re.search(region_pattern, vmmap_output, re.DOTALL)

                if permission_match:
                    permissions = permission_match.group(1)

            # 确定内存区域类型
            region_type = "unknown"
            if "name" in mapping:
                name = mapping["name"].lower()
                if "[heap]" in name:
                    region_type = "heap"
                elif "[stack]" in name:
                    region_type = "stack"
                elif ".so" in name or ".dylib" in name or ".dll" in name:
                    region_type = "library"
                elif ".text" in name:
                    region_type = "code"
                elif ".data" in name:
                    region_type = "data"
                elif ".bss" in name:
                    region_type = "bss"

            # 增强的区域信息
            enhanced_region = {
                "start": mapping.get("start_address", "0x0"),
                "end": mapping.get("end_address", "0x0"),
                "size": mapping.get("size", 0),
                "perms": permissions,
                "type": region_type,
                "name": mapping.get("name", ""),
                "offset": mapping.get("offset", 0),
            }

            enhanced_regions.append(enhanced_region)

        self.stats["analyzed_memory_regions"] = len(enhanced_regions)
        logger.info(f"找到 {len(enhanced_regions)} 个内存区域")

        return enhanced_regions

    async def _get_security_features(self) -> Dict[str, bool]:
        """检测二进制文件的安全特性

        Returns:
            安全特性字典，包含各种保护机制的状态
        """
        logger.info("检测安全特性")

        # 初始化结果
        security_features = {
            "nx": False,  # 不可执行内存保护
            "aslr": False,  # 地址空间布局随机化
            "stack_canary": False,  # 栈保护
            "pie": False,  # 位置独立可执行
            "relro": False,  # 重定位只读
            "fortify": False,  # FORTIFY_SOURCE保护
        }

        try:
            # 检查不可执行内存保护（NX）
            # 获取内存区域，检查堆栈是否可执行
            memory_regions = await self._get_memory_regions()
            stack_exec = any(
                region["type"] == "stack" and "x" in region["perms"] for region in memory_regions
            )
            security_features["nx"] = not stack_exec

            # 检查ASLR
            # 可以通过检查可执行文件是否有重定位段来确定
            file_info = await self.gdb.execute_command("info file")
            security_features["aslr"] = "PIE" in file_info

            # 检查栈保护（Stack Canary）
            # 检查是否存在与栈保护相关的符号
            symbols_output = await self.gdb.execute_command("info functions __stack_chk_fail")
            security_features["stack_canary"] = "__stack_chk_fail" in symbols_output

            # 检查PIE（Position Independent Executable）
            security_features["pie"] = "PIE" in file_info

            # 检查RELRO（Relocation Read-Only）
            security_features["relro"] = "GNU_RELRO" in file_info

            # 检查FORTIFY_SOURCE保护
            fortify_output = await self.gdb.execute_command("info functions __fortify_fail")
            security_features["fortify"] = "__fortify_fail" in fortify_output

            logger.info(f"安全特性检测完成: {json.dumps(security_features)}")
            return security_features

        except Exception as e:
            logger.error(f"安全特性检测失败: {e}")
            return security_features

    async def _analyze_heap(self) -> Dict[str, Any]:
        """分析堆内存

        Returns:
            堆分析结果字典
        """
        logger.info("开始堆内存分析")

        heap_analysis = {
            "chunks": [],  # 堆块信息
            "free_list": [],  # 空闲列表
            "statistics": {  # 统计信息
                "total_chunks": 0,
                "allocated_chunks": 0,
                "free_chunks": 0,
                "total_heap_size": 0,
                "allocated_size": 0,
                "free_size": 0,
            },
            "issues": [],  # 堆相关问题
        }

        try:
            # 首先尝试使用libc分配器的特定命令
            heap_info_output = await self.gdb.execute_command("heap info")

            # 如果heap info命令可用，解析其输出
            if "using glibc heap" in heap_info_output.lower():
                # 获取堆块信息
                chunks_output = await self.gdb.execute_command("heap chunks")
                await self._parse_heap_chunks(chunks_output, heap_analysis)

                # 获取空闲列表信息
                free_list_output = await self.gdb.execute_command("heap bins")
                await self._parse_heap_bins(free_list_output, heap_analysis)
            else:
                # 如果heap info不可用，尝试使用自定义方法
                # 定位堆区域
                memory_regions = await self._get_memory_regions()
                heap_regions = [r for r in memory_regions if r["type"] == "heap"]

                if heap_regions:
                    # 分析找到的每个堆区域
                    for heap_region in heap_regions:
                        await self._analyze_heap_region(heap_region, heap_analysis)
                else:
                    logger.warning("未找到堆区域")
                    heap_analysis["issues"].append(
                        {"type": "warning", "message": "未找到堆区域，无法执行详细堆分析"}
                    )

            # 记录堆统计信息
            self.stats.update(
                {
                    "heap_chunks": heap_analysis["statistics"]["total_chunks"],
                    "heap_allocated_size": heap_analysis["statistics"]["allocated_size"],
                    "heap_free_size": heap_analysis["statistics"]["free_size"],
                }
            )

            logger.info(
                f"堆分析完成: {heap_analysis['statistics']['total_chunks']} 块, "
                f"{heap_analysis['statistics']['allocated_size']} 字节已分配"
            )

            return heap_analysis

        except Exception as e:
            logger.error(f"堆分析失败: {e}")
            heap_analysis["issues"].append({"type": "error", "message": f"堆分析过程中出错: {e!s}"})
            return heap_analysis

    async def _parse_heap_chunks(self, chunks_output: str, heap_analysis: Dict[str, Any]) -> None:
        """解析堆块信息

        Args:
            chunks_output: 堆块命令输出
            heap_analysis: 堆分析结果字典
        """
        # 解析堆块信息
        # 示例行: "0x1234560    0x40    inuse"
        chunk_pattern = r"(0x[0-9a-f]+)\s+0x([0-9a-f]+)\s+(\w+)"

        total_chunks = 0
        allocated_chunks = 0
        free_chunks = 0
        total_size = 0
        allocated_size = 0
        free_size = 0

        for line in chunks_output.splitlines():
            match = re.search(chunk_pattern, line)
            if match:
                addr = match.group(1)
                size = int(match.group(2), 16)
                status = match.group(3)

                chunk = {"address": addr, "size": size, "status": status}

                # 添加到堆块列表
                heap_analysis["chunks"].append(chunk)

                # 更新统计信息
                total_chunks += 1
                total_size += size

                if status == "inuse":
                    allocated_chunks += 1
                    allocated_size += size
                else:
                    free_chunks += 1
                    free_size += size

        # 更新统计数据
        heap_analysis["statistics"].update(
            {
                "total_chunks": total_chunks,
                "allocated_chunks": allocated_chunks,
                "free_chunks": free_chunks,
                "total_heap_size": total_size,
                "allocated_size": allocated_size,
                "free_size": free_size,
            }
        )

    async def _parse_heap_bins(self, bins_output: str, heap_analysis: Dict[str, Any]) -> None:
        """解析堆空闲列表

        Args:
            bins_output: 堆bins命令输出
            heap_analysis: 堆分析结果字典
        """
        bin_pattern = r"(0x[0-9a-f]+): (0x[0-9a-f]+)"

        # 解析bin信息
        for line in bins_output.splitlines():
            if "FREE LIST" in line:
                bin_type = line.strip()
                continue

            match = re.search(bin_pattern, line)
            if match:
                bin_addr = match.group(1)
                chunk_addr = match.group(2)

                free_chunk = {
                    "address": chunk_addr,
                    "bin_address": bin_addr,
                    "bin_type": bin_type if "bin_type" in locals() else "unknown",
                }

                heap_analysis["free_list"].append(free_chunk)

    async def _analyze_heap_region(
        self, heap_region: Dict[str, Any], heap_analysis: Dict[str, Any]
    ) -> None:
        """手动分析堆区域

        Args:
            heap_region: 堆内存区域信息
            heap_analysis: 堆分析结果字典
        """
        start_addr = (
            int(heap_region["start"], 16)
            if isinstance(heap_region["start"], str)
            else heap_region["start"]
        )
        end_addr = (
            int(heap_region["end"], 16)
            if isinstance(heap_region["end"], str)
            else heap_region["end"]
        )
        region_size = heap_region["size"]

        logger.info(f"分析堆区域: {heap_region['start']}-{heap_region['end']} ({region_size} 字节)")

        # 更新统计信息
        heap_analysis["statistics"]["total_heap_size"] += region_size

        # 对于没有特定堆分析器的情况，我们检查内存模式
        # 这只是一个近似分析，不如libc分配器提供的信息详细

        # 尝试识别常见的堆块结构模式
        current_addr = start_addr
        while current_addr < end_addr:
            # 读取可能的块头信息 (假设前8字节为大小)
            size_info = await self.gdb.examine_memory(f"0x{current_addr:x}", 2, "x")

            # 尝试解析大小信息
            size_match = re.search(r":\s+(0x[0-9a-f]+)", size_info)
            if size_match:
                possible_size = int(size_match.group(1), 16)

                # 验证块大小是否合理 (8的倍数且不超过区域大小的1/4)
                if possible_size % 8 == 0 and 8 <= possible_size <= region_size // 4:
                    # 检查块内容以确定是否已分配
                    content = await self.gdb.examine_memory(f"0x{current_addr + 16:x}", 4, "x")
                    status = "inuse" if "0x0" not in content else "free"

                    chunk = {
                        "address": f"0x{current_addr:x}",
                        "size": possible_size,
                        "status": status,
                    }

                    # 添加到堆块列表
                    heap_analysis["chunks"].append(chunk)

                    # 更新统计信息
                    heap_analysis["statistics"]["total_chunks"] += 1
                    if status == "inuse":
                        heap_analysis["statistics"]["allocated_chunks"] += 1
                        heap_analysis["statistics"]["allocated_size"] += possible_size
                    else:
                        heap_analysis["statistics"]["free_chunks"] += 1
                        heap_analysis["statistics"]["free_size"] += possible_size

                    # 前进到下一个可能的块
                    current_addr += possible_size
                    continue

            # 如果无法识别为块头，前进一个字节
            current_addr += 8

    async def _analyze_stack(self) -> Dict[str, Any]:
        """分析栈内存

        Returns:
            栈分析结果字典
        """
        logger.info("开始栈内存分析")

        stack_analysis = {
            "frames": [],  # 栈帧信息
            "variables": [],  # 局部变量
            "arguments": [],  # 函数参数
            "patterns": [],  # 识别的模式
            "issues": [],  # 栈相关问题
        }

        try:
            # 获取栈回溯
            backtrace = await self.gdb.get_backtrace()
            if not backtrace:
                logger.warning("无法获取栈回溯")
                stack_analysis["issues"].append(
                    {"type": "warning", "message": "无法获取栈回溯，栈分析将不完整"}
                )
                return stack_analysis

            # 处理每个栈帧
            for frame in backtrace:
                frame_info = {
                    "frame_id": frame.get("frame_id", 0),
                    "function": frame.get("function", "unknown"),
                    "address": frame.get("address", "0x0"),
                    "file": frame.get("file", ""),
                    "line": frame.get("line", 0),
                    "variables": [],
                    "arguments": [],
                }

                # 获取帧详细信息
                frame_id = frame.get("frame_id", 0)
                frame_details = await self.gdb.execute_command(f"frame {frame_id}")

                # 获取局部变量
                locals_output = await self.gdb.execute_command("info locals")

                # 解析局部变量
                var_pattern = r"(\w+) = (.+)"
                for line in locals_output.splitlines():
                    match = re.search(var_pattern, line)
                    if match:
                        var_name = match.group(1)
                        var_value = match.group(2)

                        variable = {"name": var_name, "value": var_value, "frame_id": frame_id}

                        frame_info["variables"].append(variable)
                        stack_analysis["variables"].append(variable)

                # 获取函数参数
                args_output = await self.gdb.execute_command("info args")

                # 解析函数参数
                for line in args_output.splitlines():
                    match = re.search(var_pattern, line)
                    if match:
                        arg_name = match.group(1)
                        arg_value = match.group(2)

                        argument = {"name": arg_name, "value": arg_value, "frame_id": frame_id}

                        frame_info["arguments"].append(argument)
                        stack_analysis["arguments"].append(argument)

                # 添加到栈帧列表
                stack_analysis["frames"].append(frame_info)

            # 分析栈上的模式
            await self._analyze_stack_patterns(stack_analysis)

            logger.info(
                f"栈分析完成: {len(stack_analysis['frames'])} 帧, "
                f"{len(stack_analysis['variables'])} 变量"
            )

            return stack_analysis

        except Exception as e:
            logger.error(f"栈分析失败: {e}")
            stack_analysis["issues"].append(
                {"type": "error", "message": f"栈分析过程中出错: {e!s}"}
            )
            return stack_analysis

    async def _analyze_stack_patterns(self, stack_analysis: Dict[str, Any]) -> None:
        """分析栈上的模式和潜在问题

        Args:
            stack_analysis: 栈分析结果字典
        """
        # 分析局部变量寻找模式
        string_vars = []
        pointer_vars = []
        integer_vars = []

        # 遍历所有变量，对其进行分类
        for var in stack_analysis["variables"]:
            var_value = var.get("value", "")

            # 判断变量类型
            if '"' in var_value:
                # 字符串变量
                string_vars.append(var)

                # 检查字符串长度
                if len(var_value) > 100:
                    stack_analysis["patterns"].append(
                        {
                            "type": "large_string",
                            "variable": var.get("name"),
                            "description": f"大型字符串 (长度约 {len(var_value)} 字符)",
                            "frame_id": var.get("frame_id", 0),
                        }
                    )
            elif "0x" in var_value:
                # 指针变量
                pointer_vars.append(var)

                # 检查空指针
                if "0x0" in var_value or "NULL" in var_value:
                    stack_analysis["patterns"].append(
                        {
                            "type": "null_pointer",
                            "variable": var.get("name"),
                            "description": "空指针",
                            "frame_id": var.get("frame_id", 0),
                        }
                    )
            elif var_value.isdigit() or (var_value.startswith("-") and var_value[1:].isdigit()):
                # 整数变量
                integer_vars.append(var)

                # 检查边界值
                try:
                    int_value = int(var_value)
                    if int_value in [-1, 0, 1]:
                        stack_analysis["patterns"].append(
                            {
                                "type": "boundary_value",
                                "variable": var.get("name"),
                                "value": int_value,
                                "description": f"边界值 ({int_value})",
                                "frame_id": var.get("frame_id", 0),
                            }
                        )
                except ValueError:
                    pass

        # 检查参数与返回值的关系
        if stack_analysis["frames"]:
            # 分析最顶层帧，查找函数返回值相关的模式
            top_frame = stack_analysis["frames"][0]
            if top_frame.get("function", "").startswith("malloc") or top_frame.get(
                "function", ""
            ).startswith("calloc"):
                stack_analysis["patterns"].append(
                    {
                        "type": "memory_allocation",
                        "function": top_frame.get("function", ""),
                        "description": "正在执行内存分配函数",
                        "frame_id": top_frame.get("frame_id", 0),
                    }
                )
            elif top_frame.get("function", "").startswith("free"):
                stack_analysis["patterns"].append(
                    {
                        "type": "memory_deallocation",
                        "function": top_frame.get("function", ""),
                        "description": "正在执行内存释放函数",
                        "frame_id": top_frame.get("frame_id", 0),
                    }
                )
            elif top_frame.get("function", "").startswith("strcpy") or top_frame.get(
                "function", ""
            ).startswith("strcat"):
                stack_analysis["patterns"].append(
                    {
                        "type": "string_operation",
                        "function": top_frame.get("function", ""),
                        "description": "正在执行字符串操作函数 (可能存在溢出风险)",
                        "frame_id": top_frame.get("frame_id", 0),
                    }
                )

    async def _analyze_allocations(self) -> Dict[str, Any]:
        """分析内存分配和释放模式

        Returns:
            内存分配分析结果字典
        """
        logger.info("开始内存分配分析")

        allocation_analysis = {
            "allocations": [],  # 内存分配记录
            "deallocations": [],  # 内存释放记录
            "potential_leaks": [],  # 潜在内存泄漏
            "statistics": {  # 统计信息
                "total_allocations": 0,
                "total_deallocations": 0,
                "active_allocations": 0,
                "potential_leaks": 0,
                "total_allocated_bytes": 0,
                "average_allocation_size": 0,
                "max_allocation_size": 0,
            },
        }

        try:
            # 首先尝试设置malloc钩子
            await self._setup_memory_hooks()

            # 运行程序一段时间来收集分配信息
            if self.gdb.is_attached:
                # 尝试运行程序一段时间
                await self.gdb.execute_command("continue", timeout=2.0)
                # 中断执行
                await self.gdb.execute_command("interrupt")

            # 收集内存分配历史
            malloc_history = await self.gdb.execute_command("info malloc-history")

            # 解析malloc历史
            await self._parse_malloc_history(malloc_history, allocation_analysis)

            # 如果没有历史数据，尝试使用堆分析结果推断分配
            if not allocation_analysis["allocations"] and hasattr(self, "_heap_analysis_result"):
                heap_analysis = getattr(self, "_heap_analysis_result", {})
                chunks = heap_analysis.get("chunks", [])

                # 从堆块推断内存分配
                for chunk in chunks:
                    if chunk.get("status", "") == "inuse":
                        address = chunk.get("address", "0x0")
                        size = chunk.get("size", 0)

                        allocation = {
                            "address": address,
                            "size": size,
                            "timestamp": time.time(),
                            "backtrace": [],
                            "is_active": True,
                        }

                        allocation_analysis["allocations"].append(allocation)
                        allocation_analysis["statistics"]["total_allocations"] += 1
                        allocation_analysis["statistics"]["active_allocations"] += 1
                        allocation_analysis["statistics"]["total_allocated_bytes"] += size

                        if size > allocation_analysis["statistics"]["max_allocation_size"]:
                            allocation_analysis["statistics"]["max_allocation_size"] = size

            # 查找潜在的内存泄漏
            await self._identify_potential_leaks(allocation_analysis)

            # 计算平均分配大小
            if allocation_analysis["statistics"]["total_allocations"] > 0:
                allocation_analysis["statistics"]["average_allocation_size"] = (
                    allocation_analysis["statistics"]["total_allocated_bytes"]
                    / allocation_analysis["statistics"]["total_allocations"]
                )

            # 更新统计信息
            self.stats.update(
                {
                    "total_allocations": allocation_analysis["statistics"]["total_allocations"],
                    "active_allocations": allocation_analysis["statistics"]["active_allocations"],
                    "potential_leaks": allocation_analysis["statistics"]["potential_leaks"],
                }
            )

            logger.info(
                f"内存分配分析完成: {allocation_analysis['statistics']['total_allocations']} 分配, "
                f"{allocation_analysis['statistics']['potential_leaks']} 潜在泄漏"
            )

            return allocation_analysis

        except Exception as e:
            logger.error(f"内存分配分析失败: {e}")
            return {
                "allocations": [],
                "deallocations": [],
                "potential_leaks": [],
                "statistics": {
                    "total_allocations": 0,
                    "total_deallocations": 0,
                    "active_allocations": 0,
                    "potential_leaks": 0,
                    "total_allocated_bytes": 0,
                    "average_allocation_size": 0,
                    "max_allocation_size": 0,
                },
                "error": str(e),
            }

    async def _setup_memory_hooks(self) -> bool:
        """设置内存分配/释放钩子

        Returns:
            设置是否成功
        """
        try:
            # 尝试设置malloc和free函数的断点
            mallocbp_result = await self.gdb.execute_command("break malloc")
            freebp_result = await self.gdb.execute_command("break free")

            # 检查是否成功设置断点
            malloc_success = "Breakpoint" in mallocbp_result and "No such" not in mallocbp_result
            free_success = "Breakpoint" in freebp_result and "No such" not in freebp_result

            if malloc_success or free_success:
                # 设置断点命令，记录信息
                if malloc_success:
                    await self.gdb.execute_command("command 1")
                    await self.gdb.execute_command("silent")
                    await self.gdb.execute_command('printf "MALLOC: %p size=%d\\n", $rdi')
                    await self.gdb.execute_command("backtrace 3")
                    await self.gdb.execute_command("continue")
                    await self.gdb.execute_command("end")

                if free_success:
                    await self.gdb.execute_command("command 2")
                    await self.gdb.execute_command("silent")
                    await self.gdb.execute_command('printf "FREE: %p\\n", $rdi')
                    await self.gdb.execute_command("backtrace 1")
                    await self.gdb.execute_command("continue")
                    await self.gdb.execute_command("end")

                logger.info(f"内存钩子设置成功 (malloc:{malloc_success}, free:{free_success})")
                return True
            logger.warning("无法设置内存钩子")
            return False

        except Exception as e:
            logger.error(f"设置内存钩子时出错: {e}")
            return False

    async def _parse_malloc_history(
        self, history_output: str, allocation_analysis: Dict[str, Any]
    ) -> None:
        """解析malloc历史记录

        Args:
            history_output: malloc历史输出
            allocation_analysis: 内存分配分析结果字典
        """
        # 示例行: "0x1234560: malloc(40) = 0x1234570"
        malloc_pattern = r"(0x[0-9a-f]+): malloc\((\d+)\) = (0x[0-9a-f]+)"
        free_pattern = r"(0x[0-9a-f]+): free\((0x[0-9a-f]+)\)"

        for line in history_output.splitlines():
            # 解析malloc调用
            malloc_match = re.search(malloc_pattern, line)
            if malloc_match:
                call_addr = malloc_match.group(1)
                size = int(malloc_match.group(2))
                result_addr = malloc_match.group(3)

                allocation = {
                    "address": result_addr,
                    "size": size,
                    "call_site": call_addr,
                    "timestamp": time.time(),
                    "is_active": True,
                }

                allocation_analysis["allocations"].append(allocation)
                allocation_analysis["statistics"]["total_allocations"] += 1
                allocation_analysis["statistics"]["active_allocations"] += 1
                allocation_analysis["statistics"]["total_allocated_bytes"] += size

                if size > allocation_analysis["statistics"]["max_allocation_size"]:
                    allocation_analysis["statistics"]["max_allocation_size"] = size

                # 记录到内部映射
                self.allocations[result_addr] = MemoryAllocation(
                    address=result_addr,
                    size=size,
                    backtrace=[{"address": call_addr}],
                    timestamp=time.time(),
                )

                continue

            # 解析free调用
            free_match = re.search(free_pattern, line)
            if free_match:
                call_addr = free_match.group(1)
                addr = free_match.group(2)

                deallocation = {"address": addr, "call_site": call_addr, "timestamp": time.time()}

                allocation_analysis["deallocations"].append(deallocation)
                allocation_analysis["statistics"]["total_deallocations"] += 1

                # 如果找到之前的分配记录，标记为已释放
                for alloc in allocation_analysis["allocations"]:
                    if alloc["address"] == addr and alloc.get("is_active", False):
                        alloc["is_active"] = False
                        allocation_analysis["statistics"]["active_allocations"] -= 1
                        break

                # 更新内部映射
                if addr in self.allocations:
                    alloc = self.allocations[addr]
                    alloc.deallocated = True
                    alloc.free_backtrace = [{"address": call_addr}]
                    alloc.free_timestamp = time.time()

    async def _identify_potential_leaks(self, allocation_analysis: Dict[str, Any]) -> None:
        """识别潜在的内存泄漏

        Args:
            allocation_analysis: 内存分配分析结果字典
        """
        # 查找活跃分配中可能的泄漏
        for allocation in allocation_analysis["allocations"]:
            if allocation.get("is_active", False):
                addr = allocation.get("address", "0x0")
                size = allocation.get("size", 0)
                call_site = allocation.get("call_site", "unknown")

                # 尝试获取更多关于调用点的信息
                call_info = await self.gdb.execute_command(f"info symbol {call_site}")

                leak = {
                    "address": addr,
                    "size": size,
                    "call_site": call_site,
                    "call_info": call_info.strip() if call_info else "unknown",
                }

                allocation_analysis["potential_leaks"].append(leak)

        # 更新统计信息
        allocation_analysis["statistics"]["potential_leaks"] = len(
            allocation_analysis["potential_leaks"]
        )

        # 记录到内存问题列表
        for leak in allocation_analysis["potential_leaks"]:
            self.memory_issues.append(
                {
                    "type": MemoryIssueType.LEAK.value,
                    "address": leak["address"],
                    "size": leak["size"],
                    "call_site": leak["call_site"],
                    "description": f"潜在内存泄漏: {leak['size']} 字节在 {leak['call_info']}",
                    "severity": "medium",
                }
            )

    async def _scan_for_sensitive_data(self, memory_regions: List[Dict[str, Any]]) -> None:
        """扫描内存中的敏感数据

        Args:
            memory_regions: 内存区域列表
        """
        if not self.pattern_search:
            logger.info("模式搜索已禁用，跳过敏感数据扫描")
            return

        logger.info("开始扫描敏感数据")

        # 定义敏感数据模式
        patterns = {
            # 密码相关
            "password": re.compile(r'(?i)passw[o0]rd\s*[=:]\s*["\'](.*?)["\']'),
            "api_key": re.compile(r'(?i)api[_\s]*key\s*[=:]\s*["\'](.*?)["\']'),
            "secret_key": re.compile(r'(?i)secret[_\s]*key\s*[=:]\s*["\'](.*?)["\']'),
            "access_token": re.compile(r'(?i)access[_\s]*token\s*[=:]\s*["\'](.*?)["\']'),
            # 信用卡
            "credit_card": re.compile(r"\b(?:\d{4}[- ]?){3}\d{4}\b"),
            # 邮箱
            "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"),
            # 社会安全号
            "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
            # 私钥格式
            "private_key": re.compile(r"-----BEGIN (?:RSA )?PRIVATE KEY-----"),
            # 潜在的加密密钥（16/24/32字节的十六进制字符串）
            "hex_key": re.compile(r"\b(?:[0-9A-Fa-f]{2}){16,32}\b"),
        }

        # 扫描内存区域
        for region in memory_regions:
            # 如果不可读则跳过
            if "perms" in region and "r" not in region["perms"]:
                continue

            # 获取区域地址
            start_addr = region["start"]
            end_addr = region["end"]

            # 计算区域大小
            start_int = int(start_addr, 16) if isinstance(start_addr, str) else start_addr
            end_int = int(end_addr, 16) if isinstance(end_addr, str) else end_addr
            size = end_int - start_int

            # 对于大区域，分块扫描
            block_size = 4096  # 4KB块

            for offset in range(0, size, block_size):
                if offset + start_int >= end_int:
                    break

                current_addr = start_int + offset
                block_size_actual = min(block_size, end_int - current_addr)

                # 读取内存块
                mem_data = await self.gdb.execute_command(
                    f"x/{block_size_actual}c 0x{current_addr:x}"
                )

                # 将内存数据转换为字符串
                mem_str = ""
                char_pattern = r"'(.)'|\"(.)\""
                for line in mem_data.splitlines():
                    for match in re.finditer(char_pattern, line):
                        char = match.group(1) or match.group(2)
                        if char:
                            mem_str += char

                # 如果不是可打印字符串则跳过
                if not mem_str or len(mem_str.strip()) < 4:
                    continue

                # 扫描敏感数据模式
                for pattern_name, pattern in patterns.items():
                    for match in pattern.finditer(mem_str):
                        sensitive_data = match.group(0)

                        # 记录敏感数据
                        sensitive_item = {
                            "type": pattern_name,
                            "address": f"0x{current_addr + match.start():x}",
                            "data": sensitive_data[:20]
                            + ("..." if len(sensitive_data) > 20 else ""),
                            "region": f"{start_addr}-{end_addr}",
                            "region_type": region.get("type", "unknown"),
                        }

                        self.sensitive_data.append(sensitive_item)

        logger.info(f"敏感数据扫描完成，找到 {len(self.sensitive_data)} 项")

    async def _perform_security_checks(self) -> None:
        """执行内存安全检查"""
        if not self.security_check:
            logger.info("安全检查已禁用，跳过")
            return

        logger.info("开始内存安全检查")

        try:
            # 检查野指针和空指针问题
            await self._check_pointer_issues()

            # 检查栈保护
            await self._check_stack_protection()

            # 检查双重释放和释放后使用
            await self._check_double_free_and_use_after_free()

            # 检查缓冲区溢出
            await self._check_buffer_overflow()

            logger.info(f"内存安全检查完成，发现 {len(self.memory_issues)} 个问题")

        except Exception as e:
            logger.error(f"执行安全检查时出错: {e}")
            self.memory_issues.append(
                {"type": "error", "description": f"执行安全检查时出错: {e!s}", "severity": "low"}
            )

    async def _check_pointer_issues(self) -> None:
        """检查指针相关问题"""
        # 获取寄存器状态
        registers = await self.gdb.get_registers()

        # 检查寄存器中是否有空指针或野指针
        for reg_name, reg_value in registers.items():
            # 检查空指针
            if reg_value == "0x0":
                # 检查是否被使用
                dereference_output = await self.gdb.execute_command(f"x/x ${reg_name}")
                if "Cannot access memory" in dereference_output:
                    self.memory_issues.append(
                        {
                            "type": MemoryIssueType.NULL_POINTER.value,
                            "register": reg_name,
                            "value": reg_value,
                            "description": f"寄存器 {reg_name} 包含空指针并尝试解引用",
                            "severity": "high",
                        }
                    )

            # 检查野指针（指向无效区域）
            elif reg_value != "0x0":
                # 检查指针是否指向有效内存
                dereference_output = await self.gdb.execute_command(f"x/x {reg_value}")
                if "Cannot access memory" in dereference_output:
                    self.memory_issues.append(
                        {
                            "type": MemoryIssueType.WILD_POINTER.value,
                            "register": reg_name,
                            "value": reg_value,
                            "description": f"寄存器 {reg_name} 包含野指针 {reg_value}",
                            "severity": "high",
                        }
                    )

    async def _check_stack_protection(self) -> None:
        """检查栈保护机制"""
        # 检查栈金丝雀（Stack Canary）
        symbols_output = await self.gdb.execute_command("info functions __stack_chk_fail")

        if "__stack_chk_fail" not in symbols_output:
            self.memory_issues.append(
                {
                    "type": "security_issue",
                    "description": "未检测到栈保护（Stack Canary），容易受到栈溢出攻击",
                    "severity": "medium",
                }
            )
        else:
            # 检查栈金丝雀是否已被修改
            # 查找栈金丝雀变量
            canary_output = await self.gdb.execute_command("p *(long*)($rbp-8)")

            # 如果能找到栈金丝雀
            if "Cannot access memory" not in canary_output and "No symbol" not in canary_output:
                canary_pattern = r"= (\d+)"
                match = re.search(canary_pattern, canary_output)

                if match:
                    canary_value = int(match.group(1))

                    # 检查是否为有效的栈金丝雀（通常最低字节为0x00）
                    if canary_value & 0xFF != 0:
                        self.memory_issues.append(
                            {
                                "type": "security_issue",
                                "description": "栈金丝雀(Stack Canary)可能已被修改",
                                "value": f"0x{canary_value:x}",
                                "severity": "critical",
                            }
                        )

    async def _check_double_free_and_use_after_free(self) -> None:
        """检查双重释放和释放后使用问题"""
        # 检查双重释放
        for addr, alloc in self.allocations.items():
            # 如果已释放但在之后又尝试释放
            if alloc.deallocated and alloc.free_backtrace:
                # 检查是否有多个释放调用栈
                free_operations = [
                    a
                    for a in self.memory_accesses
                    if a.get("address") == addr and a.get("type") == MemoryAccessType.FREE.value
                ]

                if len(free_operations) > 1:
                    self.memory_issues.append(
                        {
                            "type": MemoryIssueType.DOUBLE_FREE.value,
                            "address": addr,
                            "description": f"内存地址 {addr} 被释放多次",
                            "severity": "critical",
                        }
                    )

        # 检查释放后使用
        for addr, alloc in self.allocations.items():
            if alloc.deallocated and alloc.free_timestamp:
                # 查找释放后的内存访问
                post_free_accesses = [
                    a
                    for a in self.memory_accesses
                    if a.get("address") == addr
                    and a.get("type") in [MemoryAccessType.READ.value, MemoryAccessType.WRITE.value]
                    and a.get("timestamp", 0) > alloc.free_timestamp
                ]

                if post_free_accesses:
                    self.memory_issues.append(
                        {
                            "type": MemoryIssueType.USE_AFTER_FREE.value,
                            "address": addr,
                            "description": f"内存地址 {addr} 在释放后仍被访问",
                            "accesses": len(post_free_accesses),
                            "severity": "critical",
                        }
                    )

    async def _check_buffer_overflow(self) -> None:
        """检查缓冲区溢出问题"""
        # 检查字符串函数的使用
        backtrace = await self.gdb.get_backtrace()

        # 查找危险函数
        dangerous_functions = ["strcpy", "strcat", "sprintf", "gets", "scanf"]

        for frame in backtrace:
            function = frame.get("function", "")

            # 如果调用了危险函数
            if any(func in function for func in dangerous_functions):
                # 尝试获取参数
                frame_id = frame.get("frame_id", 0)
                args_output = await self.gdb.execute_command(f"frame {frame_id}")

                self.memory_issues.append(
                    {
                        "type": MemoryIssueType.BUFFER_OVERFLOW.value,
                        "function": function,
                        "frame_id": frame_id,
                        "description": f"使用了不安全的函数 {function}，可能导致缓冲区溢出",
                        "severity": "high",
                    }
                )
