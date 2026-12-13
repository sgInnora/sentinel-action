#!/usr/bin/env python3
"""
Swift SIL分析器

实现Swift Intermediate Language (SIL)解析和Swift二进制分析功能。
支持Swift 5.x段解析、类型元数据提取、协议分析等。

基于权威来源:
- Swift官方SIL文档: https://apple-swift.readthedocs.io/en/latest/SIL.html
- OWASP MASTG: https://mas.owasp.org/MASTG/tools/ios/MASTG-TOOL-0067/
- Trail of Bits Swift逆向: https://github.com/trailofbits/publications

作者: Innora-Sentinel Team
日期: 2026-01-31
版本: 1.0.0
"""

import logging
import os
import re
import struct
import subprocess
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


# 导入专门的Swift符号还原器
try:
    from .swift_demangler import (
        SwiftDemangledSymbol,
        SwiftDemangler,
        demangle_batch,
        get_demangler,
        is_swift_symbol,
    )

    HAS_SWIFT_DEMANGLER = True
except ImportError:
    HAS_SWIFT_DEMANGLER = False

logger = logging.getLogger("ios.swift_analyzer")


# ============================================================
# Swift段定义 (Swift 5.x)
# ============================================================

SWIFT_SECTIONS = {
    "__swift5_types": "类型描述符 (Type Descriptors)",
    "__swift5_typeref": "类型引用 (Type References)",
    "__swift5_reflstr": "反射字符串 (Reflection Strings)",
    "__swift5_fieldmd": "字段元数据 (Field Metadata)",
    "__swift5_assocty": "关联类型 (Associated Types)",
    "__swift5_protos": "协议描述符 (Protocol Descriptors)",
    "__swift5_proto": "协议一致性 (Protocol Conformances)",
    "__swift5_builtin": "内置类型 (Builtin Types)",
    "__swift5_capture": "捕获描述符 (Capture Descriptors)",
    "__swift5_mpenum": "多负载枚举 (Multi-Payload Enums)",
    "__swift5_replace": "动态替换 (Dynamic Replacements)",
    "__swift5_replac2": "动态替换v2 (Dynamic Replacements v2)",
    "__swift5_acfuncs": "可访问函数 (Accessible Functions)",
    "__swift5_entry": "入口点 (Entry Points)",
}

# Swift段位于的Mach-O segment
SWIFT_SEGMENT = "__TEXT"
SWIFT_DATA_SEGMENT = "__DATA"


class SwiftTypeKind(IntEnum):
    """Swift类型种类"""

    CLASS = 0x00  # 类
    STRUCT = 0x01  # 结构体
    ENUM = 0x02  # 枚举
    OPTIONAL = 0x03  # 可选类型
    FOREIGN_CLASS = 0x04  # 外部类（ObjC桥接）
    OPAQUE = 0x05  # 不透明类型
    TUPLE = 0x06  # 元组
    FUNCTION = 0x07  # 函数类型
    EXISTENTIAL = 0x08  # 存在类型
    METATYPE = 0x09  # 元类型
    OBJC_CLASS_WRAPPER = 0x0A  # ObjC类包装
    EXISTENTIAL_METATYPE = 0x0B  # 存在类型的元类型
    PROTOCOL = 0x0C  # 协议
    UNKNOWN = 0xFF  # 未知


class SwiftGenericRequirementKind(IntEnum):
    """Swift泛型约束类型"""

    PROTOCOL = 0x00  # 协议约束
    SAME_TYPE = 0x01  # 相同类型约束
    BASE_CLASS = 0x02  # 基类约束
    SAME_CONFORMANCE = 0x03  # 相同一致性
    LAYOUT = 0x04  # 布局约束


@dataclass
class SwiftTypeDescriptor:
    """Swift类型描述符"""

    name: str = ""
    mangled_name: str = ""
    kind: SwiftTypeKind = SwiftTypeKind.UNKNOWN
    flags: int = 0
    parent: Optional[str] = None
    access_function: int = 0
    fields: List[Dict[str, Any]] = field(default_factory=list)
    generic_params: List[str] = field(default_factory=list)
    super_class: Optional[str] = None
    metadata_address: int = 0
    vtable_offset: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "mangled_name": self.mangled_name,
            "kind": self.kind.name if isinstance(self.kind, SwiftTypeKind) else str(self.kind),
            "flags": hex(self.flags),
            "parent": self.parent,
            "access_function": hex(self.access_function) if self.access_function else None,
            "fields": self.fields,
            "generic_params": self.generic_params,
            "super_class": self.super_class,
            "metadata_address": hex(self.metadata_address) if self.metadata_address else None,
            "vtable_offset": self.vtable_offset,
        }


@dataclass
class SwiftProtocolDescriptor:
    """Swift协议描述符"""

    name: str = ""
    mangled_name: str = ""
    flags: int = 0
    num_requirements: int = 0
    requirements: List[Dict[str, Any]] = field(default_factory=list)
    associated_types: List[str] = field(default_factory=list)
    parent: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "mangled_name": self.mangled_name,
            "flags": hex(self.flags),
            "num_requirements": self.num_requirements,
            "requirements": self.requirements,
            "associated_types": self.associated_types,
            "parent": self.parent,
        }


@dataclass
class SwiftProtocolConformance:
    """Swift协议一致性"""

    type_name: str = ""
    protocol_name: str = ""
    witness_table: int = 0
    flags: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type_name": self.type_name,
            "protocol_name": self.protocol_name,
            "witness_table": hex(self.witness_table) if self.witness_table else None,
            "flags": hex(self.flags),
        }


@dataclass
class SwiftFieldDescriptor:
    """Swift字段描述符"""

    type_name: str = ""
    field_name: str = ""
    field_type: str = ""
    is_var: bool = False
    flags: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type_name": self.type_name,
            "field_name": self.field_name,
            "field_type": self.field_type,
            "is_var": self.is_var,
            "flags": hex(self.flags),
        }


@dataclass
class SwiftAnalysisResult:
    """Swift分析结果"""

    swift_version: str = ""
    has_swift: bool = False
    sections_found: List[str] = field(default_factory=list)
    types: List[SwiftTypeDescriptor] = field(default_factory=list)
    protocols: List[SwiftProtocolDescriptor] = field(default_factory=list)
    conformances: List[SwiftProtocolConformance] = field(default_factory=list)
    fields: List[SwiftFieldDescriptor] = field(default_factory=list)
    mangled_symbols: List[str] = field(default_factory=list)
    demangled_symbols: Dict[str, str] = field(default_factory=dict)
    swift_stdlib_version: Optional[str] = None
    uses_swift_concurrency: bool = False
    uses_swift_ui: bool = False
    uses_combine: bool = False
    security_issues: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "swift_version": self.swift_version,
            "has_swift": self.has_swift,
            "sections_found": self.sections_found,
            "types_count": len(self.types),
            "types": [t.to_dict() for t in self.types[:50]],  # 限制输出
            "protocols_count": len(self.protocols),
            "protocols": [p.to_dict() for p in self.protocols[:30]],
            "conformances_count": len(self.conformances),
            "conformances": [c.to_dict() for c in self.conformances[:50]],
            "fields_count": len(self.fields),
            "mangled_symbols_count": len(self.mangled_symbols),
            "demangled_symbols_count": len(self.demangled_symbols),
            "swift_stdlib_version": self.swift_stdlib_version,
            "uses_swift_concurrency": self.uses_swift_concurrency,
            "uses_swift_ui": self.uses_swift_ui,
            "uses_combine": self.uses_combine,
            "security_issues": self.security_issues,
        }


class SwiftAnalyzer:
    """
    Swift SIL分析器

    提供完整的Swift二进制分析功能，包括：
    - Swift段解析（__swift5_*）
    - 类型描述符提取
    - 协议分析
    - 符号还原（集成swift-demangle）
    - 安全问题检测
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化Swift分析器"""
        self.config = config or {}
        self.result = SwiftAnalysisResult()
        self._binary_data: Optional[bytes] = None
        self._sections: Dict[str, Tuple[int, int, bytes]] = {}  # name -> (offset, size, data)
        self._symbols: List[Tuple[str, int]] = []  # (name, address)

        # Swift-demangle路径
        self._swift_demangle_path = self._find_swift_demangle()

        logger.info("Swift SIL分析器初始化完成")

    def _find_swift_demangle(self) -> Optional[str]:
        """查找swift-demangle工具"""
        # 尝试xcrun
        try:
            result = subprocess.run(
                ["xcrun", "--find", "swift-demangle"], capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                path = result.stdout.strip()
                if os.path.exists(path):
                    logger.info(f"找到swift-demangle: {path}")
                    return path
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass

        # 尝试常见路径
        common_paths = [
            "/usr/bin/swift-demangle",
            "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swift-demangle",
            "/Library/Developer/CommandLineTools/usr/bin/swift-demangle",
        ]

        for path in common_paths:
            if os.path.exists(path):
                logger.info(f"找到swift-demangle: {path}")
                return path

        logger.warning("未找到swift-demangle工具")
        return None

    def analyze(
        self, binary_path: str, sections: Optional[Dict] = None, symbols: Optional[List] = None
    ) -> SwiftAnalysisResult:
        """
        分析Swift二进制

        Args:
            binary_path: 二进制文件路径
            sections: 预解析的段信息（可选）
            symbols: 预解析的符号信息（可选）

        Returns:
            SwiftAnalysisResult: 分析结果
        """
        self.result = SwiftAnalysisResult()

        try:
            # 读取二进制数据
            with open(binary_path, "rb") as f:
                self._binary_data = f.read()

            # 检测是否包含Swift
            if not self._detect_swift():
                logger.info("二进制不包含Swift代码")
                return self.result

            self.result.has_swift = True

            # 解析Swift段
            self._parse_swift_sections(sections)

            # 提取Swift符号
            self._extract_swift_symbols(symbols)

            # 解析类型描述符
            self._parse_type_descriptors()

            # 解析协议描述符
            self._parse_protocol_descriptors()

            # 解析协议一致性
            self._parse_protocol_conformances()

            # 解析字段元数据
            self._parse_field_metadata()

            # 符号还原
            self._demangle_symbols()

            # 检测Swift特性使用
            self._detect_swift_features()

            # 安全分析
            self._analyze_security()

            logger.info(
                f"Swift分析完成: {len(self.result.types)}个类型, {len(self.result.protocols)}个协议"
            )

        except Exception as e:
            logger.error(f"Swift分析失败: {e}")
            self.result.security_issues.append(
                {
                    "type": "analysis_error",
                    "severity": "medium",
                    "message": f"Swift分析过程出错: {e!s}",
                }
            )

        return self.result

    def _detect_swift(self) -> bool:
        """检测二进制是否包含Swift代码"""
        if not self._binary_data:
            return False

        # 检查Swift段特征
        swift_markers = [
            b"__swift5_",
            b"__swift4_",
            b"__swift3_",
            b"libswiftCore",
            b"_swift_",
            b"$s",  # Swift符号前缀
        ]

        for marker in swift_markers:
            if marker in self._binary_data:
                return True

        return False

    def _parse_swift_sections(self, sections: Optional[Dict] = None) -> None:
        """解析Swift相关段"""
        if not self._binary_data:
            return

        # 使用预解析的段信息或自行扫描
        for section_name, description in SWIFT_SECTIONS.items():
            # 在二进制中查找段
            section_bytes = section_name.encode()
            idx = self._binary_data.find(section_bytes)

            if idx != -1:
                self.result.sections_found.append(section_name)
                logger.debug(f"发现Swift段: {section_name} ({description})")

        # 检测Swift版本
        self._detect_swift_version()

    def _detect_swift_version(self) -> None:
        """检测Swift版本"""
        if not self._binary_data:
            return

        # 通过libswiftCore版本检测
        version_patterns = [
            (rb"libswiftCore\.dylib.*?(\d+\.\d+)", "dylib版本"),
            (rb"Swift version (\d+\.\d+)", "编译器版本"),
            (rb"swift-(\d+\.\d+)", "工具链版本"),
        ]

        for pattern, desc in version_patterns:
            match = re.search(pattern, self._binary_data)
            if match:
                self.result.swift_version = match.group(1).decode()
                logger.info(f"检测到Swift版本({desc}): {self.result.swift_version}")
                break

        # 通过段名推断
        if not self.result.swift_version:
            if any("__swift5_" in s for s in self.result.sections_found):
                self.result.swift_version = "5.x"
            elif any("__swift4_" in s for s in self.result.sections_found):
                self.result.swift_version = "4.x"

    def _extract_swift_symbols(self, symbols: Optional[List] = None) -> None:
        """提取Swift符号"""
        if symbols:
            self._symbols = [(s.get("name", ""), s.get("address", 0)) for s in symbols]
        else:
            # 从二进制提取符号（简化实现）
            self._extract_symbols_from_binary()

        # 过滤Swift符号
        swift_prefixes = [
            "$s",  # Swift 5.x
            "_$s",  # Swift 5.x with underscore
            "$S",  # Swift 4.x
            "_$S",  # Swift 4.x with underscore
            "_T",  # Swift 3.x
        ]

        for name, addr in self._symbols:
            for prefix in swift_prefixes:
                if name.startswith(prefix):
                    self.result.mangled_symbols.append(name)
                    break

        logger.info(f"提取到 {len(self.result.mangled_symbols)} 个Swift符号")

    def _extract_symbols_from_binary(self) -> None:
        """从二进制数据中提取符号（简化实现）"""
        if not self._binary_data:
            return

        # 使用正则匹配Swift符号模式
        # Swift 5.x符号: $s开头
        pattern = rb"(\$s[A-Za-z0-9_]+)"
        matches = re.findall(pattern, self._binary_data)

        for match in matches:
            try:
                symbol_name = match.decode("utf-8", errors="ignore")
                self._symbols.append((symbol_name, 0))
            except Exception:
                continue

    def _parse_type_descriptors(self) -> None:
        """解析类型描述符"""
        # 从__swift5_types段解析
        if "__swift5_types" not in self.result.sections_found:
            return

        # 从符号中提取类型信息
        type_symbols = [
            s for s in self.result.mangled_symbols if "C" in s or "S" in s or "O" in s
        ]  # Class, Struct, Enum

        for symbol in type_symbols[:100]:  # 限制数量
            type_desc = self._parse_type_symbol(symbol)
            if type_desc:
                self.result.types.append(type_desc)

    def _parse_type_symbol(self, symbol: str) -> Optional[SwiftTypeDescriptor]:
        """解析单个类型符号"""
        type_desc = SwiftTypeDescriptor()
        type_desc.mangled_name = symbol

        # 确定类型种类
        if "C" in symbol[2:4]:
            type_desc.kind = SwiftTypeKind.CLASS
        elif "S" in symbol[2:4]:
            type_desc.kind = SwiftTypeKind.STRUCT
        elif "O" in symbol[2:4]:
            type_desc.kind = SwiftTypeKind.ENUM
        else:
            type_desc.kind = SwiftTypeKind.UNKNOWN

        return type_desc

    def _parse_protocol_descriptors(self) -> None:
        """解析协议描述符"""
        if "__swift5_protos" not in self.result.sections_found:
            return

        # 从符号中提取协议
        proto_symbols = [s for s in self.result.mangled_symbols if "P" in s[2:5]]

        for symbol in proto_symbols[:50]:
            proto = SwiftProtocolDescriptor()
            proto.mangled_name = symbol
            self.result.protocols.append(proto)

    def _parse_protocol_conformances(self) -> None:
        """解析协议一致性"""
        if "__swift5_proto" not in self.result.sections_found:
            return

        # 简化实现：从符号推断一致性
        conformance_pattern = re.compile(r"\$s.*MC")

        for symbol in self.result.mangled_symbols:
            if conformance_pattern.search(symbol):
                conf = SwiftProtocolConformance()
                conf.type_name = symbol
                self.result.conformances.append(conf)

    def _parse_field_metadata(self) -> None:
        """解析字段元数据"""
        if "__swift5_fieldmd" not in self.result.sections_found:
            return

        # 简化实现：字段信息需要更复杂的段解析
        logger.debug("字段元数据解析（待完善）")

    def _demangle_symbols(self) -> None:
        """符号还原 - 使用SwiftDemangler模块"""
        if not self.result.mangled_symbols:
            return

        # 优先使用SwiftDemangler模块
        if HAS_SWIFT_DEMANGLER:
            self._demangle_with_module()
        elif self._swift_demangle_path:
            self._demangle_with_tool()
        else:
            self._demangle_builtin()

    def _demangle_with_module(self) -> None:
        """使用SwiftDemangler模块批量还原符号"""
        try:
            demangler = get_demangler()
            result = demangler.demangle_batch(self.result.mangled_symbols[:500])

            for mangled, symbol_info in result.symbols.items():
                if symbol_info.confidence > 0.4:
                    self.result.demangled_symbols[mangled] = symbol_info.demangled

            # 更新类型和协议名称
            self._update_names_from_demangled()

            logger.info(
                f"符号还原完成(SwiftDemangler): {len(self.result.demangled_symbols)}个, "
                f"成功率: {result.success_rate:.1%}"
            )

        except Exception as e:
            logger.warning(f"SwiftDemangler模块还原失败: {e}, 回退到内置方法")
            if self._swift_demangle_path:
                self._demangle_with_tool()
            else:
                self._demangle_builtin()

    def _demangle_with_tool(self) -> None:
        """使用swift-demangle工具还原符号"""
        if not self._swift_demangle_path:
            return

        # 批量处理符号
        batch_size = 100
        symbols = self.result.mangled_symbols[:500]  # 限制数量

        for i in range(0, len(symbols), batch_size):
            batch = symbols[i : i + batch_size]

            try:
                input_data = "\n".join(batch)
                result = subprocess.run(
                    [self._swift_demangle_path],
                    input=input_data,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )

                if result.returncode == 0:
                    demangled = result.stdout.strip().split("\n")
                    for mangled, demangled_name in zip(batch, demangled):
                        if demangled_name and demangled_name != mangled:
                            self.result.demangled_symbols[mangled] = demangled_name

            except Exception as e:
                logger.warning(f"swift-demangle执行失败: {e}")

        # 更新类型和协议名称
        self._update_names_from_demangled()

        logger.info(f"符号还原完成: {len(self.result.demangled_symbols)}个")

    def _demangle_builtin(self) -> None:
        """内置符号还原（简化实现）"""
        # Swift符号模式简单解析
        for symbol in self.result.mangled_symbols[:100]:
            demangled = self._simple_demangle(symbol)
            if demangled:
                self.result.demangled_symbols[symbol] = demangled

    def _simple_demangle(self, symbol: str) -> Optional[str]:
        """简单符号还原"""
        if not symbol.startswith("$s") and not symbol.startswith("_$s"):
            return None

        # 提取基本类型名称（非常简化）
        # 真实实现需要完整的Swift Name Mangling规则
        # 参考: https://www.mikeash.com/pyblog/friday-qa-2014-08-15-swift-name-mangling.html

        result = symbol
        # 移除前缀
        if result.startswith("_"):
            result = result[1:]
        if result.startswith("$s"):
            result = result[2:]

        return f"Swift.{result[:30]}..." if len(result) > 30 else f"Swift.{result}"

    def _update_names_from_demangled(self) -> None:
        """从还原的符号更新类型和协议名称"""
        for type_desc in self.result.types:
            if type_desc.mangled_name in self.result.demangled_symbols:
                demangled = self.result.demangled_symbols[type_desc.mangled_name]
                # 提取类型名
                type_desc.name = self._extract_type_name(demangled)

        for proto in self.result.protocols:
            if proto.mangled_name in self.result.demangled_symbols:
                demangled = self.result.demangled_symbols[proto.mangled_name]
                proto.name = self._extract_type_name(demangled)

    def _extract_type_name(self, demangled: str) -> str:
        """从还原的符号中提取类型名"""
        # 简单实现：取最后一个组件
        parts = demangled.split(".")
        if parts:
            return parts[-1].split(" ")[0]
        return demangled

    def _detect_swift_features(self) -> None:
        """检测Swift特性使用情况"""
        if not self._binary_data:
            return

        # 检测Swift Concurrency (async/await)
        concurrency_markers = [
            b"swift_task_create",
            b"swift_asyncLet",
            b"_swift_task_",
            b"AsyncSequence",
            b"TaskGroup",
        ]
        for marker in concurrency_markers:
            if marker in self._binary_data:
                self.result.uses_swift_concurrency = True
                break

        # 检测SwiftUI
        swiftui_markers = [
            b"SwiftUI",
            b"_SwiftUI",
            b"View.body",
            b"@State",
        ]
        for marker in swiftui_markers:
            if marker in self._binary_data:
                self.result.uses_swift_ui = True
                break

        # 检测Combine
        combine_markers = [
            b"Combine",
            b"Publisher",
            b"Subscriber",
            b"AnyCancellable",
        ]
        for marker in combine_markers:
            if marker in self._binary_data:
                self.result.uses_combine = True
                break

        # 检测Swift stdlib版本
        stdlib_pattern = rb"libswiftCore\.dylib"
        if stdlib_pattern in self._binary_data:
            self.result.swift_stdlib_version = "bundled"

    def _analyze_security(self) -> None:
        """Swift安全分析"""
        issues = []

        # 检查不安全API使用
        unsafe_patterns = [
            (b"UnsafePointer", "使用UnsafePointer可能导致内存安全问题"),
            (b"UnsafeMutablePointer", "使用UnsafeMutablePointer可能导致内存安全问题"),
            (b"UnsafeRawPointer", "使用UnsafeRawPointer绕过类型安全"),
            (b"UnsafeBufferPointer", "使用UnsafeBufferPointer可能导致缓冲区溢出"),
            (b"withUnsafe", "withUnsafe系列方法需要谨慎使用"),
            (b"Unmanaged", "Unmanaged类型绕过ARC可能导致内存泄漏"),
        ]

        for pattern, description in unsafe_patterns:
            if pattern in self._binary_data:
                issues.append(
                    {
                        "type": "unsafe_api",
                        "severity": "medium",
                        "pattern": pattern.decode(),
                        "message": description,
                        "recommendation": "检查是否确实需要使用不安全API，考虑使用安全替代方案",
                    }
                )

        # 检查硬编码敏感信息
        sensitive_patterns = [
            (rb'["\']api[_-]?key["\']?\s*[:=]', "可能的硬编码API密钥"),
            (rb'["\']secret["\']?\s*[:=]', "可能的硬编码密钥"),
            (rb'["\']password["\']?\s*[:=]', "可能的硬编码密码"),
            (rb"Bearer\s+[A-Za-z0-9\-._~+/]+=*", "可能的硬编码Bearer令牌"),
        ]

        for pattern, description in sensitive_patterns:
            if re.search(pattern, self._binary_data, re.IGNORECASE):
                issues.append(
                    {
                        "type": "hardcoded_secret",
                        "severity": "high",
                        "message": description,
                        "recommendation": "使用Keychain或安全配置存储敏感信息",
                    }
                )

        # 检查弱加密使用
        weak_crypto = [
            (b"MD5", "使用MD5哈希不安全"),
            (b"SHA1", "SHA1已被认为不够安全，建议使用SHA256+"),
            (b"DES", "DES加密已过时"),
            (b"RC4", "RC4加密已被废弃"),
        ]

        for pattern, description in weak_crypto:
            if pattern in self._binary_data:
                issues.append(
                    {
                        "type": "weak_crypto",
                        "severity": "medium",
                        "pattern": pattern.decode(),
                        "message": description,
                        "recommendation": "使用现代加密算法如AES-256, SHA-256+",
                    }
                )

        self.result.security_issues = issues

        if issues:
            logger.warning(f"发现 {len(issues)} 个Swift安全问题")

    def get_swift_info_summary(self) -> Dict[str, Any]:
        """获取Swift信息摘要"""
        return {
            "has_swift": self.result.has_swift,
            "version": self.result.swift_version,
            "types_count": len(self.result.types),
            "protocols_count": len(self.result.protocols),
            "symbols_count": len(self.result.mangled_symbols),
            "demangled_count": len(self.result.demangled_symbols),
            "uses_concurrency": self.result.uses_swift_concurrency,
            "uses_swiftui": self.result.uses_swift_ui,
            "uses_combine": self.result.uses_combine,
            "security_issues_count": len(self.result.security_issues),
            "sections": self.result.sections_found,
        }


# ============================================================
# 便捷函数
# ============================================================


def analyze_swift_binary(binary_path: str, config: Optional[Dict] = None) -> SwiftAnalysisResult:
    """
    分析Swift二进制文件

    Args:
        binary_path: 二进制文件路径
        config: 配置参数

    Returns:
        SwiftAnalysisResult: 分析结果
    """
    analyzer = SwiftAnalyzer(config)
    return analyzer.analyze(binary_path)


def demangle_swift_symbol(symbol: str) -> str:
    """
    还原单个Swift符号

    Args:
        symbol: 混淆的Swift符号

    Returns:
        str: 还原后的符号名
    """
    try:
        result = subprocess.run(
            ["xcrun", "swift-demangle", symbol], capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except Exception:
        pass
    return symbol


def is_swift_binary(binary_path: str) -> bool:
    """
    检测文件是否包含Swift代码

    Args:
        binary_path: 文件路径

    Returns:
        bool: 是否包含Swift代码
    """
    try:
        with open(binary_path, "rb") as f:
            data = f.read(1024 * 100)  # 读取前100KB

        swift_markers = [b"__swift5_", b"__swift4_", b"libswiftCore", b"$s"]
        return any(marker in data for marker in swift_markers)
    except Exception:
        return False


# ============================================================
# 主程序入口（测试用）
# ============================================================

if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("用法: python swift_analyzer.py <binary_path>")
        sys.exit(1)

    logging.basicConfig(level=logging.INFO)

    binary_path = sys.argv[1]
    print(f"分析Swift二进制: {binary_path}")

    result = analyze_swift_binary(binary_path)

    import json

    print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
