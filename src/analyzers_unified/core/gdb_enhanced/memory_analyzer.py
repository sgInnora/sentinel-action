"""
高级内存分析器
=============

提供深度内存分析功能，包括堆模式分析、内存追踪和漏洞检测。

主要功能:
- 堆内存布局分析
- 内存操作追踪
- 内存漏洞模式检测
- 内存访问模式分析
"""

import asyncio
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


class MemoryRegionType(Enum):
    """内存区域类型"""

    HEAP = "heap"
    STACK = "stack"
    CODE = "code"
    DATA = "data"
    BSS = "bss"
    LIBRARY = "library"
    UNKNOWN = "unknown"


class MemoryOperationType(Enum):
    """内存操作类型"""

    ALLOCATION = "allocation"
    DEALLOCATION = "deallocation"
    READ = "read"
    WRITE = "write"
    EXECUTE = "execute"


@dataclass
class HeapChunk:
    """堆块信息"""

    address: str
    size: int
    status: str  # allocated, free, corrupted
    prev_size: int = 0
    flags: List[str] = field(default_factory=list)
    user_data_size: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class MemoryOperation:
    """内存操作记录"""

    operation_id: str
    op_type: MemoryOperationType
    address: str
    size: int
    timestamp: datetime = field(default_factory=datetime.now)
    thread_id: Optional[str] = None
    stack_trace: List[str] = field(default_factory=list)
    data_content: Optional[str] = None
    context: Dict[str, Any] = field(default_factory=dict)


@dataclass
class MemoryPattern:
    """内存模式"""

    pattern_type: str
    description: str
    severity: str  # low, medium, high, critical
    addresses: List[str] = field(default_factory=list)
    evidence: Dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.0


class AdvancedMemoryAnalyzer:
    """高级内存分析器"""

    def __init__(self, gdb_manager: Any) -> None:
        """
        初始化高级内存分析器

        Args:
            gdb_manager: GDB管理器实例
        """
        self.gdb_manager = gdb_manager
        self.memory_operations: List[MemoryOperation] = []
        self.detected_patterns: List[MemoryPattern] = []

        # 内存漏洞检测规则
        self.vulnerability_patterns = {
            "heap_overflow": {
                "description": "堆缓冲区溢出",
                "indicators": [
                    "chunk_size_mismatch",
                    "metadata_corruption",
                    "adjacent_chunk_overflow",
                ],
                "severity": "high",
            },
            "use_after_free": {
                "description": "释放后使用",
                "indicators": ["freed_chunk_access", "dangling_pointer", "double_free"],
                "severity": "critical",
            },
            "double_free": {
                "description": "双重释放",
                "indicators": ["duplicate_free", "corrupted_free_list"],
                "severity": "high",
            },
            "memory_leak": {
                "description": "内存泄漏",
                "indicators": ["unreferenced_allocation", "growing_heap"],
                "severity": "medium",
            },
            "stack_overflow": {
                "description": "栈溢出",
                "indicators": ["stack_guard_corruption", "return_address_overwrite"],
                "severity": "critical",
            },
        }

        logger.info("高级内存分析器初始化完成")

    async def analyze_heap_patterns(self, session: Any) -> Dict[str, Any]:
        """
        分析堆内存模式

        Args:
            session: GDB会话对象

        Returns:
            堆分析结果
        """
        try:
            # 获取堆信息
            heap_info = await self._get_heap_info(session)

            # 解析堆块
            heap_chunks = await self._parse_heap_chunks(heap_info)

            # 检测漏洞模式
            vulnerability_patterns = await self._detect_heap_vulnerability_patterns(heap_chunks)

            # 分析堆布局
            heap_layout = await self._analyze_heap_layout(heap_chunks)

            # 生成建议
            recommendations = self._generate_heap_recommendations(
                heap_chunks, vulnerability_patterns
            )

            result = {
                "success": True,
                "session_id": session.session_id,
                "heap_info": {
                    "total_chunks": len(heap_chunks),
                    "allocated_chunks": len([c for c in heap_chunks if c.status == "allocated"]),
                    "free_chunks": len([c for c in heap_chunks if c.status == "free"]),
                    "corrupted_chunks": len([c for c in heap_chunks if c.status == "corrupted"]),
                    "total_size": sum(c.size for c in heap_chunks),
                    "allocated_size": sum(c.size for c in heap_chunks if c.status == "allocated"),
                },
                "heap_chunks": [
                    {
                        "address": chunk.address,
                        "size": chunk.size,
                        "status": chunk.status,
                        "flags": chunk.flags,
                        "user_data_size": chunk.user_data_size,
                    }
                    for chunk in heap_chunks[:100]  # 限制返回数量
                ],
                "vulnerability_patterns": [
                    {
                        "type": pattern.pattern_type,
                        "description": pattern.description,
                        "severity": pattern.severity,
                        "confidence": pattern.confidence,
                        "addresses": pattern.addresses,
                        "evidence": pattern.evidence,
                    }
                    for pattern in vulnerability_patterns
                ],
                "heap_layout": heap_layout,
                "recommendations": recommendations,
                "timestamp": datetime.now().isoformat(),
            }

            logger.info(
                f"堆内存分析完成: {len(heap_chunks)}个块，{len(vulnerability_patterns)}个模式"
            )
            return result

        except Exception as e:
            logger.error(f"堆内存分析失败: {e}")
            return {"success": False, "error": str(e)}

    async def _get_heap_info(self, session: Any) -> str:
        """获取堆信息"""
        try:
            # 尝试使用不同的堆信息命令
            heap_commands = ["info heap", "heap", "maintenance info sections", "info proc mappings"]

            heap_info = ""
            for cmd in heap_commands:
                try:
                    result = await self.gdb_manager.execute_gdb_command(
                        session.session_id, cmd, timeout=10.0
                    )
                    if result.get("success") and result["response"]:
                        heap_info += f"=== {cmd} ===\n{result['response']}\n\n"
                except Exception as e:
                    logger.debug(f"命令{cmd}执行失败: {e}")
                    continue

            # 如果没有专门的堆命令，使用内存映射
            if not heap_info:
                result = await self.gdb_manager.execute_gdb_command(
                    session.session_id, "info proc mappings", timeout=15.0
                )
                if result.get("success"):
                    heap_info = result["response"]

            return heap_info

        except Exception as e:
            logger.error(f"获取堆信息失败: {e}")
            return ""

    async def _parse_heap_chunks(self, heap_info: str) -> List[HeapChunk]:
        """解析堆块信息"""
        chunks = []

        try:
            # 解析不同格式的堆信息
            if "chunk" in heap_info.lower():
                chunks.extend(self._parse_glibc_heap_chunks(heap_info))
            else:
                chunks.extend(self._parse_memory_mappings(heap_info))

        except Exception as e:
            logger.warning(f"解析堆块失败: {e}")

        return chunks

    def _parse_glibc_heap_chunks(self, heap_info: str) -> List[HeapChunk]:
        """解析glibc堆块信息"""
        chunks = []

        # 简化的堆块解析（实际实现会更复杂）
        chunk_pattern = r"chunk\s+at\s+0x([0-9a-fA-F]+).*?size\s+([0-9]+)"
        matches = re.findall(chunk_pattern, heap_info, re.IGNORECASE)

        for match in matches:
            address, size = match
            chunk = HeapChunk(
                address=f"0x{address}",
                size=int(size),
                status="allocated",  # 需要进一步判断
            )
            chunks.append(chunk)

        return chunks

    def _parse_memory_mappings(self, heap_info: str) -> List[HeapChunk]:
        """解析内存映射信息"""
        chunks = []

        # 查找堆相关的映射
        lines = heap_info.split("\n")
        for line in lines:
            if "[heap]" in line or "heap" in line.lower():
                # 解析地址范围
                parts = line.split()
                if len(parts) >= 2:
                    address_range = parts[0]
                    if "-" in address_range:
                        start_addr, end_addr = address_range.split("-")
                        try:
                            start = int(start_addr, 16)
                            end = int(end_addr, 16)
                            size = end - start

                            chunk = HeapChunk(
                                address=f"0x{start_addr}",
                                size=size,
                                status="allocated",
                                metadata={"type": "heap_mapping", "end_address": f"0x{end_addr}"},
                            )
                            chunks.append(chunk)
                        except ValueError:
                            continue

        return chunks

    async def _detect_heap_vulnerability_patterns(
        self, heap_chunks: List[HeapChunk]
    ) -> List[MemoryPattern]:
        """检测堆漏洞模式"""
        patterns = []

        # 检测相邻块溢出
        patterns.extend(self._check_adjacent_chunk_overflow(heap_chunks))

        # 检测双重释放模式
        patterns.extend(self._check_double_free_patterns(heap_chunks))

        # 检测元数据损坏
        patterns.extend(self._check_metadata_corruption(heap_chunks))

        # 检测异常大小的块
        patterns.extend(self._check_unusual_chunk_sizes(heap_chunks))

        return patterns

    def _check_adjacent_chunk_overflow(self, heap_chunks: List[HeapChunk]) -> List[MemoryPattern]:
        """检查相邻块溢出"""
        patterns = []

        # 排序块以检查相邻关系
        sorted_chunks = sorted(heap_chunks, key=lambda x: int(x.address, 16))

        for i in range(len(sorted_chunks) - 1):
            current = sorted_chunks[i]
            next_chunk = sorted_chunks[i + 1]

            current_addr = int(current.address, 16)
            next_addr = int(next_chunk.address, 16)

            # 检查是否有重叠或异常间隙
            expected_next_addr = current_addr + current.size
            if next_addr < expected_next_addr:
                pattern = MemoryPattern(
                    pattern_type="adjacent_chunk_overflow",
                    description="检测到相邻堆块重叠，可能存在溢出",
                    severity="high",
                    addresses=[current.address, next_chunk.address],
                    evidence={
                        "current_chunk": current.address,
                        "current_size": current.size,
                        "next_chunk": next_chunk.address,
                        "overlap_bytes": expected_next_addr - next_addr,
                    },
                    confidence=0.8,
                )
                patterns.append(pattern)

        return patterns

    def _check_double_free_patterns(self, heap_chunks: List[HeapChunk]) -> List[MemoryPattern]:
        """检查双重释放模式"""
        patterns = []

        # 检查重复的释放块
        free_chunks = [chunk for chunk in heap_chunks if chunk.status == "free"]
        addresses = [chunk.address for chunk in free_chunks]

        # 查找重复地址
        seen = set()
        duplicates = set()
        for addr in addresses:
            if addr in seen:
                duplicates.add(addr)
            seen.add(addr)

        for addr in duplicates:
            pattern = MemoryPattern(
                pattern_type="double_free",
                description="检测到双重释放的内存块",
                severity="critical",
                addresses=[addr],
                evidence={"duplicate_address": addr},
                confidence=0.9,
            )
            patterns.append(pattern)

        return patterns

    def _check_metadata_corruption(self, heap_chunks: List[HeapChunk]) -> List[MemoryPattern]:
        """检查元数据损坏"""
        patterns = []

        for chunk in heap_chunks:
            # 检查异常的大小值
            if chunk.size <= 0 or chunk.size > 0x7FFFFFFF:
                pattern = MemoryPattern(
                    pattern_type="metadata_corruption",
                    description="检测到损坏的堆块元数据",
                    severity="high",
                    addresses=[chunk.address],
                    evidence={
                        "chunk_address": chunk.address,
                        "invalid_size": chunk.size,
                        "status": chunk.status,
                    },
                    confidence=0.7,
                )
                patterns.append(pattern)

        return patterns

    def _check_unusual_chunk_sizes(self, heap_chunks: List[HeapChunk]) -> List[MemoryPattern]:
        """检查异常大小的块"""
        patterns = []

        if not heap_chunks:
            return patterns

        # 计算平均大小和标准差
        sizes = [chunk.size for chunk in heap_chunks if chunk.size > 0]
        if not sizes:
            return patterns

        avg_size = sum(sizes) / len(sizes)

        # 检查异常大的块
        for chunk in heap_chunks:
            if chunk.size > avg_size * 100:  # 超过平均大小100倍
                pattern = MemoryPattern(
                    pattern_type="unusual_chunk_size",
                    description="检测到异常大的堆块",
                    severity="medium",
                    addresses=[chunk.address],
                    evidence={
                        "chunk_size": chunk.size,
                        "average_size": avg_size,
                        "size_ratio": chunk.size / avg_size,
                    },
                    confidence=0.6,
                )
                patterns.append(pattern)

        return patterns

    async def _analyze_heap_layout(self, heap_chunks: List[HeapChunk]) -> Dict[str, Any]:
        """分析堆布局"""
        if not heap_chunks:
            return {}

        # 按地址排序
        sorted_chunks = sorted(heap_chunks, key=lambda x: int(x.address, 16))

        # 计算统计信息
        total_size = sum(chunk.size for chunk in heap_chunks)
        allocated_size = sum(chunk.size for chunk in heap_chunks if chunk.status == "allocated")
        free_size = sum(chunk.size for chunk in heap_chunks if chunk.status == "free")

        # 分析碎片化
        fragmentation_ratio = 0.0
        if total_size > 0:
            fragmentation_ratio = free_size / total_size

        # 找到最大的连续空闲区域
        max_free_block = 0
        current_free_size = 0

        for chunk in sorted_chunks:
            if chunk.status == "free":
                current_free_size += chunk.size
            else:
                max_free_block = max(max_free_block, current_free_size)
                current_free_size = 0
        max_free_block = max(max_free_block, current_free_size)

        return {
            "total_chunks": len(heap_chunks),
            "total_size": total_size,
            "allocated_size": allocated_size,
            "free_size": free_size,
            "fragmentation_ratio": fragmentation_ratio,
            "max_free_block": max_free_block,
            "address_range": {
                "start": sorted_chunks[0].address if sorted_chunks else "0x0",
                "end": sorted_chunks[-1].address if sorted_chunks else "0x0",
            },
        }

    def _generate_heap_recommendations(
        self, heap_chunks: List[HeapChunk], patterns: List[MemoryPattern]
    ) -> List[str]:
        """生成堆分析建议"""
        recommendations = []

        # 基于检测到的模式生成建议
        pattern_types = set(pattern.pattern_type for pattern in patterns)

        if "adjacent_chunk_overflow" in pattern_types:
            recommendations.append("检查缓冲区边界验证，防止堆溢出")
            recommendations.append("使用内存安全工具进行进一步分析")

        if "double_free" in pattern_types:
            recommendations.append("检查内存释放逻辑，避免双重释放")
            recommendations.append("考虑使用智能指针或RAII模式")

        if "metadata_corruption" in pattern_types:
            recommendations.append("检查是否存在内存损坏问题")
            recommendations.append("验证堆管理器的完整性")

        # 基于堆状态的建议
        if len(heap_chunks) > 1000:
            recommendations.append("堆块数量较多，可能存在内存泄漏")

        # 通用建议
        recommendations.extend(
            ["定期检查内存分配和释放的平衡性", "使用内存调试工具进行深度分析", "考虑实施堆保护机制"]
        )

        return recommendations

    async def trace_memory_operations(
        self, session: Any, target_addresses: List[str], duration: int = 60
    ) -> Dict[str, Any]:
        """
        追踪内存操作

        Args:
            session: GDB会话对象
            target_addresses: 目标地址列表
            duration: 追踪持续时间（秒）

        Returns:
            内存操作追踪结果
        """
        try:
            # 设置内存观察点
            watchpoints = []
            for addr in target_addresses:
                wp_result = await self._set_memory_watchpoint(session, addr)
                if wp_result:
                    watchpoints.append(wp_result)

            # 收集内存操作
            operations = await self._collect_memory_operations(session, watchpoints, duration)

            # 分析操作模式
            patterns = self._analyze_memory_operation_patterns(operations)

            # 清理观察点
            await self._cleanup_watchpoints(session, watchpoints)

            result = {
                "success": True,
                "session_id": session.session_id,
                "target_addresses": target_addresses,
                "trace_duration": duration,
                "watchpoints_set": len(watchpoints),
                "operations_recorded": len(operations),
                "operations": [
                    {
                        "type": op.op_type.value,
                        "address": op.address,
                        "size": op.size,
                        "timestamp": op.timestamp.isoformat(),
                        "thread_id": op.thread_id,
                    }
                    for op in operations[:500]  # 限制返回数量
                ],
                "patterns": [
                    {
                        "type": pattern.pattern_type,
                        "description": pattern.description,
                        "severity": pattern.severity,
                        "confidence": pattern.confidence,
                    }
                    for pattern in patterns
                ],
                "recommendations": self._generate_memory_trace_recommendations(
                    operations, patterns
                ),
            }

            logger.info(f"内存操作追踪完成: {len(operations)}个操作")
            return result

        except Exception as e:
            logger.error(f"内存操作追踪失败: {e}")
            return {"success": False, "error": str(e)}

    async def _set_memory_watchpoint(self, session: Any, address: str) -> Optional[Dict[str, Any]]:
        """设置内存观察点"""
        try:
            # 设置读写观察点
            cmd = f"watch *((void*){address})"
            result = await self.gdb_manager.execute_gdb_command(
                session.session_id, cmd, timeout=5.0
            )

            if result.get("success"):
                return {"address": address, "type": "rw", "command": cmd}

            return None

        except Exception as e:
            logger.warning(f"设置观察点失败 {address}: {e}")
            return None

    async def _collect_memory_operations(
        self, session: Any, watchpoints: List[Dict[str, Any]], duration: int
    ) -> List[MemoryOperation]:
        """收集内存操作"""
        operations = []

        # 简化实现：实际需要处理GDB的观察点命中事件
        # 这里返回模拟数据结构

        return operations

    def _analyze_memory_operation_patterns(
        self, operations: List[MemoryOperation]
    ) -> List[MemoryPattern]:
        """分析内存操作模式"""
        patterns = []

        # 检测频繁访问模式
        if len(operations) > 100:
            pattern = MemoryPattern(
                pattern_type="frequent_access",
                description="检测到频繁的内存访问",
                severity="low",
                confidence=0.8,
            )
            patterns.append(pattern)

        return patterns

    def _generate_memory_trace_recommendations(
        self, operations: List[MemoryOperation], patterns: List[MemoryPattern]
    ) -> List[str]:
        """生成内存追踪建议"""
        recommendations = [
            "分析内存访问模式以识别异常行为",
            "检查内存访问的时序和频率",
            "验证内存访问的合法性",
        ]

        if any(p.pattern_type == "frequent_access" for p in patterns):
            recommendations.append("优化频繁访问的内存区域")

        return recommendations

    async def _cleanup_watchpoints(self, session: Any, watchpoints: List[Dict[str, Any]]) -> None:
        """清理观察点"""
        for wp in watchpoints:
            try:
                cmd = "delete"  # 删除所有断点/观察点
                await self.gdb_manager.execute_gdb_command(session.session_id, cmd, timeout=5.0)
            except Exception as e:
                logger.warning(f"清理观察点失败: {e}")

    def get_analyzer_stats(self) -> Dict[str, Any]:
        """获取分析器统计信息"""
        return {
            "memory_operations_recorded": len(self.memory_operations),
            "patterns_detected": len(self.detected_patterns),
            "vulnerability_patterns_available": len(self.vulnerability_patterns),
        }
