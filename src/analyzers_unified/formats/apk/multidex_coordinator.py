#!/usr/bin/env python3
"""
MultiDex 分析协调器
==================

处理包含多个 classes.dex / classes2.dex / ... 的APK文件。
协调跨DEX分析、合并结果、检测跨DEX引用。
"""

import logging
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from src.analyzers_unified.formats.apk.smali_disassembler import (
    DexParser,
    SmaliClass,
    SmaliDisassembler,
    SmaliMethod,
)


logger = logging.getLogger(__name__)


@dataclass
class DexInfo:
    """单个DEX文件信息"""

    name: str
    size: int
    classes_count: int
    methods_count: int
    strings_count: int
    classes: List[SmaliClass] = field(default_factory=list)


@dataclass
class CrossDexReference:
    """跨DEX引用"""

    source_dex: str
    source_class: str
    source_method: str
    target_class: str
    target_dex: Optional[str] = None
    ref_type: str = "method_call"  # method_call, field_access, type_ref


@dataclass
class MultiDexResult:
    """MultiDex分析结果"""

    dex_files: List[DexInfo] = field(default_factory=list)
    total_classes: int = 0
    total_methods: int = 0
    total_strings: int = 0
    cross_dex_refs: List[CrossDexReference] = field(default_factory=list)
    class_to_dex: Dict[str, str] = field(default_factory=dict)
    duplicate_classes: List[str] = field(default_factory=list)


class MultiDexCoordinator:
    """MultiDex分析协调器"""

    def __init__(self) -> None:
        self.disassembler = SmaliDisassembler()
        self._class_to_dex: Dict[str, str] = {}
        self._all_classes: Dict[str, SmaliClass] = {}

    def analyze_apk(self, apk_path: str) -> MultiDexResult:
        """分析APK中的所有DEX文件

        Args:
            apk_path: APK文件路径

        Returns:
            MultiDex分析结果
        """
        result = MultiDexResult()

        dex_entries = self._extract_dex_list(apk_path)
        if not dex_entries:
            logger.warning(f"APK中未找到DEX文件: {apk_path}")
            return result

        logger.info(f"发现 {len(dex_entries)} 个DEX文件")

        with zipfile.ZipFile(apk_path, "r") as zf:
            for dex_name in dex_entries:
                dex_data = zf.read(dex_name)
                dex_info = self._analyze_single_dex(dex_name, dex_data)
                if dex_info:
                    result.dex_files.append(dex_info)

        # 汇总
        result.total_classes = sum(d.classes_count for d in result.dex_files)
        result.total_methods = sum(d.methods_count for d in result.dex_files)
        result.total_strings = sum(d.strings_count for d in result.dex_files)
        result.class_to_dex = dict(self._class_to_dex)

        # 检测重复类
        result.duplicate_classes = self._find_duplicate_classes(result.dex_files)

        # 分析跨DEX引用
        if len(result.dex_files) > 1:
            result.cross_dex_refs = self._find_cross_dex_refs()

        return result

    def analyze_dex_files(self, dex_data_map: Dict[str, bytes]) -> MultiDexResult:
        """直接分析DEX数据映射

        Args:
            dex_data_map: {dex名称: dex二进制数据}

        Returns:
            MultiDex分析结果
        """
        result = MultiDexResult()

        for dex_name, dex_data in sorted(dex_data_map.items()):
            dex_info = self._analyze_single_dex(dex_name, dex_data)
            if dex_info:
                result.dex_files.append(dex_info)

        result.total_classes = sum(d.classes_count for d in result.dex_files)
        result.total_methods = sum(d.methods_count for d in result.dex_files)
        result.total_strings = sum(d.strings_count for d in result.dex_files)
        result.class_to_dex = dict(self._class_to_dex)
        result.duplicate_classes = self._find_duplicate_classes(result.dex_files)

        if len(result.dex_files) > 1:
            result.cross_dex_refs = self._find_cross_dex_refs()

        return result

    def get_class_distribution(self, result: MultiDexResult) -> Dict[str, List[str]]:
        """获取类在各DEX中的分布

        Returns:
            {dex名称: [类名列表]}
        """
        dist: Dict[str, List[str]] = {}
        for cls_name, dex_name in result.class_to_dex.items():
            dist.setdefault(dex_name, []).append(cls_name)
        return dist

    def find_class(self, class_name: str) -> Optional[str]:
        """查找类所在的DEX文件

        Args:
            class_name: 类名 (如 Lcom/example/Foo;)

        Returns:
            DEX文件名，未找到返回None
        """
        return self._class_to_dex.get(class_name)

    # ─── 内部方法 ─────────────────────────────────────────────────

    def _extract_dex_list(self, apk_path: str) -> List[str]:
        """从APK中提取所有DEX文件名"""
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                dex_files = [n for n in zf.namelist() if n.endswith(".dex") and "/" not in n]
                # 按名称排序: classes.dex, classes2.dex, classes3.dex, ...
                return sorted(dex_files, key=self._dex_sort_key)
        except Exception as e:
            logger.error(f"读取APK失败: {e}")
            return []

    @staticmethod
    def _dex_sort_key(name: str) -> int:
        """DEX文件排序键: classes.dex=0, classes2.dex=2, ..."""
        if name == "classes.dex":
            return 0
        try:
            num = int(name.replace("classes", "").replace(".dex", ""))
            return num
        except ValueError:
            return 999

    def _analyze_single_dex(self, dex_name: str, dex_data: bytes) -> Optional[DexInfo]:
        """分析单个DEX"""
        parser = DexParser(dex_data)
        if not parser.parse():
            logger.warning(f"解析DEX失败: {dex_name}")
            return None

        methods_count = sum(len(c.direct_methods) + len(c.virtual_methods) for c in parser.classes)

        for cls in parser.classes:
            self._class_to_dex[cls.name] = dex_name
            self._all_classes[cls.name] = cls

        return DexInfo(
            name=dex_name,
            size=len(dex_data),
            classes_count=len(parser.classes),
            methods_count=methods_count,
            strings_count=len(parser.strings),
            classes=parser.classes,
        )

    def _find_duplicate_classes(self, dex_files: List[DexInfo]) -> List[str]:
        """查找跨DEX重复定义的类"""
        seen: Dict[str, str] = {}
        duplicates = []
        for dex in dex_files:
            for cls in dex.classes:
                if cls.name in seen:
                    if cls.name not in duplicates:
                        duplicates.append(cls.name)
                else:
                    seen[cls.name] = dex.name
        return duplicates

    def _find_cross_dex_refs(self) -> List[CrossDexReference]:
        """查找跨DEX方法调用引用"""
        refs = []
        for cls_name, cls in self._all_classes.items():
            src_dex = self._class_to_dex.get(cls_name, "")
            all_methods = cls.direct_methods + cls.virtual_methods
            for method in all_methods:
                for insn in method.instructions:
                    if "invoke" in insn.mnemonic and "->" in insn.operands:
                        # 提取目标类名
                        target = self._extract_target_class(insn.operands)
                        if target and target in self._class_to_dex:
                            target_dex = self._class_to_dex[target]
                            if target_dex != src_dex:
                                refs.append(
                                    CrossDexReference(
                                        source_dex=src_dex,
                                        source_class=cls_name,
                                        source_method=method.name,
                                        target_class=target,
                                        target_dex=target_dex,
                                    )
                                )
        return refs

    @staticmethod
    def _extract_target_class(operands: str) -> Optional[str]:
        """从invoke指令操作数中提取目标类名"""
        # 格式: {v0, v1}, Lcom/example/Foo;->method(...)V
        if "->" not in operands:
            return None
        # 找到 L...;-> 模式
        parts = operands.split("->")
        if not parts:
            return None
        # 从最后一个逗号后或花括号后提取
        class_part = parts[0].strip()
        # 去掉寄存器列表
        if "," in class_part:
            class_part = class_part.rsplit(",", 1)[-1].strip()
        if "}" in class_part:
            class_part = class_part.split("}")[-1].strip()
        class_part = class_part.strip(", ")
        if class_part.startswith("L") and class_part.endswith(";"):
            return class_part
        return None
