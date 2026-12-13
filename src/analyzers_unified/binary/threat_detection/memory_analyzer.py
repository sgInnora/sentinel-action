#!/usr/bin/env python3

"""
内存分析模块

此模块实现内存分析功能，可以扫描内存数据以识别shellcode、恶意代码模式、
堆栈溢出等威胁。支持静态内存转储分析和动态内存区域分析。

作者: Claude
日期: 2025-04-12
"""

import logging
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, BinaryIO, Dict, List, Optional, Set, Tuple, Union

# 导入威胁类型（避免循环导入）
from .threat_types import (  # canonical source, not the threat_detector re-export (breaks cycle, H2)
    ThreatSeverity,
    ThreatType,
)


logger = logging.getLogger("binary_analysis.threat_detection.memory_analyzer")


@dataclass
class MemoryPattern:
    """内存模式"""

    name: str  # 模式名称
    pattern: bytes  # 二进制模式
    description: str = ""  # 模式描述
    threat_type: ThreatType = ThreatType.SUSPICIOUS_BEHAVIOR  # 威胁类型
    severity: ThreatSeverity = ThreatSeverity.MEDIUM  # 严重性
    metadata: Dict[str, Any] = field(default_factory=dict)  # 元数据


@dataclass
class MemoryRegion:
    """内存区域"""

    address: int  # 起始地址
    size: int  # 区域大小
    permissions: str = "rwx"  # 内存权限 (r, w, x)
    content: Optional[bytes] = None  # 区域内容
    metadata: Dict[str, Any] = field(default_factory=dict)  # 元数据


@dataclass
class PatternMatch:
    """模式匹配结果"""

    pattern_name: str  # 模式名称
    description: str  # 模式描述
    offset: int  # 匹配偏移
    region_metadata: Dict[str, Any] = field(default_factory=dict)  # 区域元数据
    threat_type: ThreatType = ThreatType.SUSPICIOUS_BEHAVIOR  # 威胁类型
    severity: ThreatSeverity = ThreatSeverity.MEDIUM  # 严重性


@dataclass
class MemoryScanResult:
    """内存扫描结果"""

    scan_time: float = field(default_factory=time.time)  # 扫描时间
    matches: List[PatternMatch] = field(default_factory=list)  # 匹配列表
    metadata: Dict[str, Any] = field(default_factory=dict)  # 元数据


class MemoryAnalyzer:
    """内存分析器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化内存分析器

        Args:
            config: 配置参数
        """
        self.config = config or {}
        self.patterns: Dict[str, MemoryPattern] = {}  # 模式字典

        # 从配置中加载模式
        self._load_patterns_from_config()

        # 加载内置模式
        self._load_builtin_patterns()

    def _load_patterns_from_config(self) -> None:
        """从配置中加载内存模式"""
        patterns_config = self.config.get("patterns", [])

        for pattern_config in patterns_config:
            try:
                # 获取模式参数
                name = pattern_config.get("name")
                pattern_hex = pattern_config.get("pattern")
                description = pattern_config.get("description", "")

                # 检查必要参数
                if not all([name, pattern_hex]):
                    logger.warning(f"模式配置缺少必要参数: {pattern_config}")
                    continue

                # 将十六进制字符串转换为字节序列
                try:
                    pattern_bytes = bytes.fromhex(pattern_hex.replace("\\x", "").replace(" ", ""))
                except ValueError as e:
                    logger.error(f"无效的十六进制模式[{name}]: {e!s}")
                    continue

                # 获取威胁类型和严重性
                threat_type_name = pattern_config.get("threat_type", "SUSPICIOUS_BEHAVIOR")
                try:
                    threat_type = ThreatType[threat_type_name]
                except KeyError:
                    threat_type = ThreatType.SUSPICIOUS_BEHAVIOR
                    logger.warning(f"无效的威胁类型: {threat_type_name}，使用默认值")

                severity_name = pattern_config.get("severity", "MEDIUM")
                try:
                    severity = ThreatSeverity[severity_name]
                except KeyError:
                    severity = ThreatSeverity.MEDIUM
                    logger.warning(f"无效的严重性级别: {severity_name}，使用默认值")

                # 创建模式对象
                pattern = MemoryPattern(
                    name=name,
                    pattern=pattern_bytes,
                    description=description,
                    threat_type=threat_type,
                    severity=severity,
                    metadata=pattern_config.get("metadata", {}),
                )

                self.patterns[name] = pattern
                logger.info(f"加载内存模式: {name}")

            except Exception as e:
                logger.error(f"加载内存模式配置时出错: {e!s}")

    def _load_builtin_patterns(self) -> None:
        """加载内置内存模式"""
        # Shellcode特征
        self.add_pattern(
            "x86_shellcode_call_pop",
            b"\xe8\x00\x00\x00\x00\x5b",
            "x86 shellcode的call-pop序言，用于获取EIP",
        )

        self.add_pattern(
            "x86_shellcode_jmp_call_pop",
            b"\xeb\x03\x59\xeb\x05\xe8\xf8\xff\xff\xff",
            "x86 shellcode的jmp-call-pop序言，用于获取EIP",
        )

        self.add_pattern(
            "x86_stack_pivot",
            b"\x8d\xa4\x24",
            "x86栈转移技术，常用于ROP利用",  # lea esp, [esp+X]
        )

        # 堆喷射特征
        self.add_pattern(
            "heap_spray_nops", b"\x90\x90\x90\x90\x90\x90\x90\x90", "NOP滑板，常用于堆喷射"
        )

        # 字符串解码循环
        self.add_pattern(
            "string_decoder_loop",
            b"\x30\x31\x8a\x01\x80\xf2",
            "常见的字符串解码器循环，用于动态解密字符串",
        )

        # 权限提升检测
        self.add_pattern(
            "ntdll_pattern",
            b"NtAllocateVirtualMemory\x00",
            "NTDLL API字符串，常用于权限提升或注入技术",
        )

        # 反调试特征
        self.add_pattern(
            "anti_debug_pattern", b"IsDebuggerPresent\x00", "反调试API字符串，用于检测调试器"
        )

        self.add_pattern(
            "anti_vm_pattern",
            b"HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port 0\\Scsi Bus 0\\Target Id 0\\Logical Unit Id 0\x00",
            "检测虚拟机的注册表键，用于反虚拟机",
        )

        # 恶意URL模式
        self.add_pattern(
            "command_control_url",
            rb"http:\/\/[0-9a-z]{6,12}\.[a-z]{2,5}\/[a-z0-9]{3,8}\.php",
            "命令与控制服务器URL模式",
        )

    def add_pattern(
        self,
        name: str,
        pattern: bytes,
        description: str = "",
        threat_type: ThreatType = ThreatType.SUSPICIOUS_BEHAVIOR,
        severity: ThreatSeverity = ThreatSeverity.MEDIUM,
    ) -> None:
        """添加内存模式

        Args:
            name: 模式名称
            pattern: 二进制模式
            description: 模式描述
            threat_type: 威胁类型
            severity: 严重性
        """
        # 检查模式是否已存在
        if name in self.patterns:
            logger.warning(f"内存模式已存在: {name}")
            return

        memory_pattern = MemoryPattern(
            name=name,
            pattern=pattern,
            description=description,
            threat_type=threat_type,
            severity=severity,
        )

        self.patterns[name] = memory_pattern
        logger.info(f"添加内存模式: {name}")

    def remove_pattern(self, name: str) -> bool:
        """移除内存模式

        Args:
            name: 模式名称

        Returns:
            如果移除成功则返回True，否则返回False
        """
        if name in self.patterns:
            del self.patterns[name]
            logger.info(f"移除内存模式: {name}")
            return True

        logger.warning(f"内存模式不存在: {name}")
        return False

    def scan_memory(
        self, memory_data: bytes, metadata: Optional[Dict[str, Any]] = None
    ) -> MemoryScanResult:
        """扫描内存数据

        Args:
            memory_data: 内存数据
            metadata: 元数据

        Returns:
            扫描结果
        """
        result = MemoryScanResult()
        result.metadata = metadata or {}

        # 记录内存数据大小
        result.metadata["data_size"] = len(memory_data)

        # 扫描所有模式
        for pattern_name, pattern in self.patterns.items():
            # 搜索模式
            offset = 0
            while True:
                # 查找模式
                pos = memory_data.find(pattern.pattern, offset)
                if pos == -1:
                    break

                # 找到匹配
                match = PatternMatch(
                    pattern_name=pattern_name,
                    description=pattern.description,
                    offset=pos,
                    region_metadata=metadata or {},
                    threat_type=pattern.threat_type,
                    severity=pattern.severity,
                )

                result.matches.append(match)

                # 继续查找下一个匹配
                offset = pos + 1

        return result

    def scan_memory_region(self, region: MemoryRegion) -> MemoryScanResult:
        """扫描内存区域

        Args:
            region: 内存区域

        Returns:
            扫描结果
        """
        if not region.content:
            # 没有内容，返回空结果
            return MemoryScanResult(metadata=region.metadata)

        # 添加区域信息到元数据
        metadata = dict(region.metadata)
        metadata.update(
            {"address": region.address, "size": region.size, "permissions": region.permissions}
        )

        # 调用内存数据扫描函数
        return self.scan_memory(region.content, metadata)

    def scan_memory_regions(self, regions: List[MemoryRegion]) -> MemoryScanResult:
        """扫描多个内存区域

        Args:
            regions: 内存区域列表

        Returns:
            扫描结果
        """
        # 创建结果对象
        result = MemoryScanResult()
        result.metadata["region_count"] = len(regions)

        # 扫描每个区域
        for region in regions:
            region_result = self.scan_memory_region(region)
            result.matches.extend(region_result.matches)

        return result

    def scan_memory_dump(
        self, dump_file: Union[str, BinaryIO], chunk_size: int = 1024 * 1024
    ) -> MemoryScanResult:
        """扫描内存转储文件

        Args:
            dump_file: 内存转储文件路径或文件对象
            chunk_size: 数据块大小

        Returns:
            扫描结果
        """
        # 创建结果对象
        result = MemoryScanResult()

        # 打开文件（如果需要）
        file_obj = None
        need_close = False

        try:
            if isinstance(dump_file, str):
                file_obj = open(dump_file, "rb")
                need_close = True
                result.metadata["file_path"] = dump_file
            else:
                file_obj = dump_file

            # 读取并扫描文件
            offset = 0
            while True:
                # 读取数据块
                chunk = file_obj.read(chunk_size)
                if not chunk:
                    break

                # 扫描数据块
                chunk_metadata = {"offset": offset, "size": len(chunk)}
                chunk_result = self.scan_memory(chunk, chunk_metadata)

                # 调整匹配的偏移量
                for match in chunk_result.matches:
                    match.offset += offset

                # 收集匹配结果
                result.matches.extend(chunk_result.matches)

                # 更新偏移量
                offset += len(chunk)

            # 记录文件大小
            result.metadata["file_size"] = offset

        finally:
            # 关闭文件（如果需要）
            if need_close and file_obj:
                file_obj.close()

        return result

    def analyze_memory_mapping(self, mapping: Dict[int, bytes]) -> MemoryScanResult:
        """分析内存映射

        Args:
            mapping: 地址到内容的映射

        Returns:
            扫描结果
        """
        # 转换为内存区域列表
        regions = []
        for address, content in mapping.items():
            region = MemoryRegion(address=address, size=len(content), content=content)
            regions.append(region)

        # 扫描区域
        return self.scan_memory_regions(regions)

    def detect_code_injection(self, region: MemoryRegion) -> bool:
        """检测代码注入

        Args:
            region: 内存区域

        Returns:
            如果检测到代码注入则返回True，否则返回False
        """
        # 检查内存权限
        if "x" in region.permissions and region.content:
            # 只检查可执行内存
            scan_result = self.scan_memory_region(region)

            # 如果发现shellcode特征，判定为代码注入
            for match in scan_result.matches:
                if (
                    "shellcode" in match.pattern_name.lower()
                    or "stack_pivot" in match.pattern_name.lower()
                ):
                    return True

        return False

    def detect_heap_spray(self, regions: List[MemoryRegion]) -> bool:
        """检测堆喷射

        Args:
            regions: 内存区域列表

        Returns:
            如果检测到堆喷射则返回True，否则返回False
        """
        # 堆喷射特征：大量相似的内存块，每个块包含大量NOP或相同的数据
        nop_regions_count = 0

        for region in regions:
            if not region.content or len(region.content) < 1024:
                continue

            # 检查NOP滑板
            nop_count = region.content.count(b"\x90\x90\x90\x90")
            if nop_count > 10 and nop_count * 4 > len(region.content) * 0.5:
                nop_regions_count += 1

        # 如果有多个NOP区域，可能是堆喷射
        return nop_regions_count >= 3

    def detect_rop_gadgets(self, region: MemoryRegion) -> List[Dict[str, Any]]:
        """检测ROP小工具

        Args:
            region: 内存区域

        Returns:
            检测到的ROP小工具列表
        """
        gadgets = []

        if not region.content or "x" not in region.permissions:
            return gadgets

        # 常见的ROP小工具模式
        rop_patterns = [
            # ret
            (b"\xc3", "ret"),
            # pop rax; ret
            (b"\x58\xc3", "pop rax; ret"),
            # pop rbx; ret
            (b"\x5b\xc3", "pop rbx; ret"),
            # pop rcx; ret
            (b"\x59\xc3", "pop rcx; ret"),
            # pop rdx; ret
            (b"\x5a\xc3", "pop rdx; ret"),
            # pop rsp; ret - stack pivot
            (b"\x5c\xc3", "pop rsp; ret"),
            # syscall; ret
            (b"\x0f\x05\xc3", "syscall; ret"),
        ]

        for pattern, description in rop_patterns:
            offset = 0
            while True:
                pos = region.content.find(pattern, offset)
                if pos == -1:
                    break

                gadgets.append(
                    {
                        "address": hex(region.address + pos),
                        "bytes": pattern.hex(),
                        "description": description,
                    }
                )

                offset = pos + 1

        return gadgets

    def get_string_references(self, region: MemoryRegion) -> List[Dict[str, Any]]:
        """获取区域中的字符串引用

        Args:
            region: 内存区域

        Returns:
            字符串引用列表
        """
        strings = []

        if not region.content:
            return strings

        # 查找ASCII和Unicode字符串
        current_str = bytearray()
        str_start = -1

        for i, b in enumerate(region.content):
            # 可打印ASCII字符
            if 32 <= b <= 126:
                if str_start == -1:
                    str_start = i
                current_str.append(b)
            else:
                # 字符串结束或以NULL终止
                if b == 0 and str_start != -1 and len(current_str) >= 4:
                    # 记录字符串
                    strings.append(
                        {
                            "offset": str_start,
                            "address": hex(region.address + str_start),
                            "string": current_str.decode("ascii", errors="replace"),
                            "type": "ascii",
                        }
                    )

                # 重置字符串收集器
                current_str = bytearray()
                str_start = -1

        return strings

    def get_high_entropy_regions(
        self, regions: List[MemoryRegion], threshold: float = 7.0
    ) -> List[Dict[str, Any]]:
        """获取高熵区域

        Args:
            regions: 内存区域列表
            threshold: 熵值阈值

        Returns:
            高熵区域列表
        """
        high_entropy_regions = []

        for region in regions:
            if not region.content or len(region.content) < 256:
                continue

            # 计算熵值
            entropy = self._calculate_entropy(region.content)

            # 如果熵值超过阈值，记录该区域
            if entropy > threshold:
                high_entropy_regions.append(
                    {
                        "address": hex(region.address),
                        "size": region.size,
                        "entropy": entropy,
                        "permissions": region.permissions,
                    }
                )

        return high_entropy_regions

    def _calculate_entropy(self, data: bytes) -> float:
        """计算数据的熵值

        Args:
            data: 二进制数据

        Returns:
            熵值(0-8)
        """
        import math

        if not data:
            return 0.0

        # 计算每个字节的频率
        byte_counts = {}
        for byte in data:
            if byte not in byte_counts:
                byte_counts[byte] = 0
            byte_counts[byte] += 1

        # 计算熵值
        entropy = 0.0
        for count in byte_counts.values():
            probability = count / len(data)
            entropy -= probability * math.log2(probability)

        return entropy
