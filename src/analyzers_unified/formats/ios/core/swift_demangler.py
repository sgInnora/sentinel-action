"""
Swift Name Demangler - Swift符号还原器

完整实现Swift 5.x Name Mangling规范的符号还原功能。
支持类型、函数、协议、泛型等各种Swift符号的解析和还原。

参考文档:
- https://github.com/apple/swift/blob/main/docs/ABI/Mangling.rst
- https://www.mikeash.com/pyblog/friday-qa-2014-08-15-swift-name-mangling.html
- https://github.com/nicoster/swift-demangle

Author: Innora-Sentinel Team
Version: 1.0.0
"""

import hashlib
import logging
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from functools import lru_cache
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ===========================
# Swift Mangling 常量定义
# ===========================


class SwiftManglingPrefix(Enum):
    """Swift符号前缀"""

    SWIFT5 = "$s"  # Swift 5.x
    SWIFT5_UNDERSCORE = "_$s"
    SWIFT4 = "$S"  # Swift 4.x
    SWIFT4_UNDERSCORE = "_$S"
    SWIFT3 = "_T"  # Swift 3.x (legacy)
    SWIFT3_FUNC = "_TF"  # Swift 3 function


class SwiftSymbolKind(Enum):
    """Swift符号类型"""

    UNKNOWN = "unknown"
    FUNCTION = "function"
    METHOD = "method"
    GETTER = "getter"
    SETTER = "setter"
    INITIALIZER = "initializer"
    DEINITIALIZER = "deinitializer"
    TYPE = "type"
    CLASS = "class"
    STRUCT = "struct"
    ENUM = "enum"
    PROTOCOL = "protocol"
    EXTENSION = "extension"
    VARIABLE = "variable"
    PROPERTY = "property"
    SUBSCRIPT = "subscript"
    OPERATOR = "operator"
    GENERIC = "generic"
    WITNESS_TABLE = "witness_table"
    TYPE_METADATA = "type_metadata"
    PROTOCOL_CONFORMANCE = "protocol_conformance"
    REFLECTION = "reflection"
    THUNK = "thunk"


class SwiftTypeKind(IntEnum):
    """Swift基本类型编码"""

    CLASS = 0x00
    STRUCT = 0x01
    ENUM = 0x02
    OPTIONAL = 0x03
    FOREIGN_CLASS = 0x04
    OPAQUE = 0x05
    TUPLE = 0x06
    FUNCTION = 0x07
    EXISTENTIAL = 0x08
    METATYPE = 0x09
    OBJC_CLASS_WRAPPER = 0x0A
    EXISTENTIAL_METATYPE = 0x0B
    PROTOCOL = 0x0C
    GENERIC = 0x0D


# Swift标准库类型映射
SWIFT_STDLIB_TYPES = {
    "S": "Swift",
    "s": "Swift",
    "SS": "Swift.String",
    "Si": "Swift.Int",
    "Sf": "Swift.Float",
    "Sd": "Swift.Double",
    "Sb": "Swift.Bool",
    "SV": "Swift.Void",
    "Su": "Swift.UInt",
    "Sa": "Swift.Array",
    "SD": "Swift.Dictionary",
    "Sq": "Swift.Optional",
    "SO": "ObjectiveC",
    "SC": "C",
}

# 操作符符号映射
SWIFT_OPERATORS = {
    "oi": "infix",
    "op": "prefix",
    "oP": "postfix",
    "ss": "subscript",
    "fs": "free subscript",
    "g": "getter",
    "s": "setter",
    "m": "modify",
    "r": "read",
    "a": "addressor",
    "l": "mutableAddressor",
    "p": "getter",
}


# ===========================
# 数据结构定义
# ===========================


@dataclass
class SwiftDemangledSymbol:
    """还原后的Swift符号信息"""

    mangled: str = ""  # 原始mangled符号
    demangled: str = ""  # 还原后的名称
    kind: SwiftSymbolKind = SwiftSymbolKind.UNKNOWN
    module: str = ""  # 所属模块
    type_name: str = ""  # 类型名
    function_name: str = ""  # 函数名
    return_type: str = ""  # 返回类型
    parameters: List[str] = field(default_factory=list)  # 参数列表
    generic_params: List[str] = field(default_factory=list)  # 泛型参数
    is_protocol_witness: bool = False  # 是否是协议见证
    is_thunk: bool = False  # 是否是thunk
    is_generic: bool = False  # 是否是泛型
    confidence: float = 1.0  # 还原置信度
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DemangleResult:
    """批量解mangling结果"""

    total_symbols: int = 0
    demangled_count: int = 0
    failed_count: int = 0
    tool_used: str = ""  # "swift-demangle" or "builtin"
    symbols: Dict[str, SwiftDemangledSymbol] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)

    @property
    def success_rate(self) -> float:
        """计算成功率"""
        if self.total_symbols == 0:
            return 0.0
        return self.demangled_count / self.total_symbols


# ===========================
# Swift Demangler 核心类
# ===========================


class SwiftDemangler:
    """
    Swift符号还原器

    提供完整的Swift Name Mangling解析和还原功能。
    支持使用外部swift-demangle工具和内置解析器。

    使用示例:
        demangler = SwiftDemangler()
        result = demangler.demangle("$s4main5HelloC5greetyyF")
        print(result.demangled)  # main.Hello.greet() -> ()
    """

    def __init__(
        self,
        swift_demangle_path: Optional[str] = None,
        use_cache: bool = True,
        cache_size: int = 10000,
        batch_size: int = 100,
        timeout: int = 30,
    ):
        """
        初始化Swift符号还原器

        Args:
            swift_demangle_path: swift-demangle工具路径，None时自动检测
            use_cache: 是否使用缓存
            cache_size: 缓存大小
            batch_size: 批量处理大小
            timeout: 外部工具超时时间（秒）
        """
        self._swift_demangle_path = swift_demangle_path or self._find_swift_demangle()
        self._use_cache = use_cache
        self._cache_size = cache_size
        self._batch_size = batch_size
        self._timeout = timeout

        # 符号缓存
        self._cache: Dict[str, SwiftDemangledSymbol] = {}

        logger.info(
            f"SwiftDemangler初始化: tool={self._swift_demangle_path or 'builtin'}, "
            f"cache={use_cache}"
        )

    @staticmethod
    def _find_swift_demangle() -> Optional[str]:
        """查找swift-demangle工具"""
        # 常见路径
        paths = [
            "swift-demangle",  # PATH中
            "/usr/bin/swift-demangle",
            "/Library/Developer/CommandLineTools/usr/bin/swift-demangle",
        ]

        # Xcode工具链路径
        xcode_paths = [
            "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swift-demangle",
            "/Applications/Xcode-beta.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swift-demangle",
        ]
        paths.extend(xcode_paths)

        for path in paths:
            if shutil.which(path):
                logger.info(f"找到swift-demangle: {path}")
                return path

        logger.warning("未找到swift-demangle工具，将使用内置解析器")
        return None

    @property
    def has_tool(self) -> bool:
        """是否有外部工具可用"""
        return self._swift_demangle_path is not None

    def demangle(self, symbol: str) -> SwiftDemangledSymbol:
        """
        还原单个Swift符号

        Args:
            symbol: Mangled符号

        Returns:
            SwiftDemangledSymbol: 还原后的符号信息
        """
        # 检查缓存
        if self._use_cache and symbol in self._cache:
            return self._cache[symbol]

        # 验证是否是Swift符号
        if not self.is_swift_symbol(symbol):
            result = SwiftDemangledSymbol(
                mangled=symbol, demangled=symbol, kind=SwiftSymbolKind.UNKNOWN, confidence=0.0
            )
            return result

        # 使用工具还原
        if self._swift_demangle_path:
            result = self._demangle_with_tool(symbol)
        else:
            result = self._demangle_builtin(symbol)

        # 缓存结果
        if self._use_cache:
            self._add_to_cache(symbol, result)

        return result

    def demangle_batch(self, symbols: List[str], max_workers: int = 4) -> DemangleResult:
        """
        批量还原Swift符号

        Args:
            symbols: 符号列表
            max_workers: 并行工作线程数

        Returns:
            DemangleResult: 批量还原结果
        """
        result = DemangleResult(
            total_symbols=len(symbols), tool_used=self._swift_demangle_path or "builtin"
        )

        if not symbols:
            return result

        # 过滤非Swift符号
        swift_symbols = [s for s in symbols if self.is_swift_symbol(s)]
        non_swift = set(symbols) - set(swift_symbols)

        for symbol in non_swift:
            result.symbols[symbol] = SwiftDemangledSymbol(
                mangled=symbol, demangled=symbol, kind=SwiftSymbolKind.UNKNOWN, confidence=0.0
            )

        # 检查缓存命中
        uncached_symbols = []
        for symbol in swift_symbols:
            if self._use_cache and symbol in self._cache:
                result.symbols[symbol] = self._cache[symbol]
                result.demangled_count += 1
            else:
                uncached_symbols.append(symbol)

        # 批量处理未缓存的符号
        if uncached_symbols:
            if self._swift_demangle_path:
                self._batch_demangle_with_tool(uncached_symbols, result)
            else:
                self._batch_demangle_builtin(uncached_symbols, result, max_workers)

        result.failed_count = result.total_symbols - result.demangled_count
        return result

    @staticmethod
    def is_swift_symbol(symbol: str) -> bool:
        """
        检查是否是Swift符号

        Args:
            symbol: 符号名称

        Returns:
            bool: 是否是Swift符号
        """
        prefixes = [
            "$s",
            "_$s",  # Swift 5.x
            "$S",
            "_$S",  # Swift 4.x
            "_T",
            "_TF",
            "_TW",  # Swift 3.x
        ]
        return any(symbol.startswith(p) for p in prefixes)

    @staticmethod
    def get_swift_version(symbol: str) -> Optional[str]:
        """
        根据符号推断Swift版本

        Args:
            symbol: 符号名称

        Returns:
            Optional[str]: Swift版本（如"5.x", "4.x", "3.x"）
        """
        if symbol.startswith("$s") or symbol.startswith("_$s"):
            return "5.x"
        if symbol.startswith("$S") or symbol.startswith("_$S"):
            return "4.x"
        if symbol.startswith("_T"):
            return "3.x"
        return None

    # ===========================
    # 内部方法：工具还原
    # ===========================

    def _demangle_with_tool(self, symbol: str) -> SwiftDemangledSymbol:
        """使用swift-demangle工具还原单个符号"""
        try:
            proc = subprocess.run(
                [self._swift_demangle_path],
                input=symbol,
                capture_output=True,
                text=True,
                timeout=self._timeout,
            )

            if proc.returncode == 0:
                demangled = proc.stdout.strip()
                result = SwiftDemangledSymbol(
                    mangled=symbol,
                    demangled=demangled if demangled != symbol else symbol,
                    confidence=1.0 if demangled != symbol else 0.5,
                )
                self._parse_demangled_info(result)
                return result

        except subprocess.TimeoutExpired:
            logger.warning(f"swift-demangle超时: {symbol[:50]}")
        except Exception as e:
            logger.error(f"swift-demangle执行失败: {e}")

        # 回退到内置解析
        return self._demangle_builtin(symbol)

    def _batch_demangle_with_tool(self, symbols: List[str], result: DemangleResult) -> None:
        """使用工具批量还原符号"""
        for i in range(0, len(symbols), self._batch_size):
            batch = symbols[i : i + self._batch_size]

            try:
                input_data = "\n".join(batch)
                proc = subprocess.run(
                    [self._swift_demangle_path],
                    input=input_data,
                    capture_output=True,
                    text=True,
                    timeout=self._timeout * 2,
                )

                if proc.returncode == 0:
                    demangled_list = proc.stdout.strip().split("\n")

                    for mangled, demangled in zip(batch, demangled_list):
                        symbol_result = SwiftDemangledSymbol(
                            mangled=mangled,
                            demangled=demangled if demangled != mangled else mangled,
                            confidence=1.0 if demangled != mangled else 0.5,
                        )
                        self._parse_demangled_info(symbol_result)
                        result.symbols[mangled] = symbol_result

                        if demangled != mangled:
                            result.demangled_count += 1

                        if self._use_cache:
                            self._add_to_cache(mangled, symbol_result)
                else:
                    result.errors.append(f"swift-demangle failed: {proc.stderr}")
                    # 回退到内置解析
                    for symbol in batch:
                        builtin_result = self._demangle_builtin(symbol)
                        result.symbols[symbol] = builtin_result
                        if builtin_result.confidence > 0.5:
                            result.demangled_count += 1

            except Exception as e:
                result.errors.append(f"Batch demangle error: {e}")
                for symbol in batch:
                    result.symbols[symbol] = self._demangle_builtin(symbol)

    # ===========================
    # 内部方法：内置解析器
    # ===========================

    def _demangle_builtin(self, symbol: str) -> SwiftDemangledSymbol:
        """内置符号还原实现"""
        result = SwiftDemangledSymbol(mangled=symbol)

        # 移除前导下划线
        working = symbol
        if working.startswith("_"):
            working = working[1:]

        # 移除Swift前缀
        if working.startswith("$s"):
            working = working[2:]
            result.metadata["swift_version"] = "5.x"
        elif working.startswith("$S"):
            working = working[2:]
            result.metadata["swift_version"] = "4.x"
        elif working.startswith("T"):
            working = working[1:]
            result.metadata["swift_version"] = "3.x"

        # 解析符号结构
        try:
            parsed = self._parse_mangled_name(working)
            result.demangled = parsed.get("full_name", symbol)
            result.module = parsed.get("module", "")
            result.type_name = parsed.get("type", "")
            result.function_name = parsed.get("function", "")
            result.return_type = parsed.get("return_type", "")
            result.parameters = parsed.get("parameters", [])
            result.generic_params = parsed.get("generics", [])
            result.confidence = parsed.get("confidence", 0.5)

            # 确定符号类型
            result.kind = self._determine_symbol_kind(parsed)

        except Exception as e:
            logger.debug(f"内置解析失败 {symbol[:30]}: {e}")
            result.demangled = (
                f"Swift.{working[:40]}..." if len(working) > 40 else f"Swift.{working}"
            )
            result.confidence = 0.3

        return result

    def _batch_demangle_builtin(
        self, symbols: List[str], result: DemangleResult, max_workers: int
    ) -> Any:
        """使用内置解析器批量还原"""

        def process_symbol(symbol: str) -> Tuple[str, SwiftDemangledSymbol]:
            return symbol, self._demangle_builtin(symbol)

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(process_symbol, s): s for s in symbols}

            for future in futures:
                try:
                    mangled, symbol_result = future.result(timeout=5)
                    result.symbols[mangled] = symbol_result

                    if symbol_result.confidence > 0.5:
                        result.demangled_count += 1

                    if self._use_cache:
                        self._add_to_cache(mangled, symbol_result)

                except Exception as e:
                    symbol = futures[future]
                    result.errors.append(f"Failed to demangle {symbol[:30]}: {e}")

    def _parse_mangled_name(self, name: str) -> Dict[str, Any]:
        """
        解析Mangled名称结构

        Swift 5.x Name Mangling格式:
        - 模块名: 数字+名称 (如 "4main" = "main")
        - 类型名: 数字+名称+类型标识符
        - 函数名: 数字+名称+函数签名
        """
        result = {
            "full_name": "",
            "module": "",
            "type": "",
            "function": "",
            "return_type": "",
            "parameters": [],
            "generics": [],
            "confidence": 0.5,
        }

        pos = 0
        components = []

        # 解析名称组件
        while pos < len(name):
            # 检查长度前缀
            length_match = re.match(r"(\d+)", name[pos:])
            if length_match:
                length = int(length_match.group(1))
                pos += len(length_match.group(1))

                if pos + length <= len(name):
                    component = name[pos : pos + length]
                    components.append(component)
                    pos += length
                else:
                    break

            # 检查标准库类型
            elif name[pos : pos + 2] in SWIFT_STDLIB_TYPES:
                components.append(SWIFT_STDLIB_TYPES[name[pos : pos + 2]])
                pos += 2
            elif name[pos] in SWIFT_STDLIB_TYPES:
                components.append(SWIFT_STDLIB_TYPES[name[pos]])
                pos += 1

            # 检查特殊标识符
            elif name[pos] == "C":  # Class
                result["kind_hint"] = "class"
                pos += 1
            elif name[pos] == "V":  # Struct
                result["kind_hint"] = "struct"
                pos += 1
            elif name[pos] == "O":  # Enum
                result["kind_hint"] = "enum"
                pos += 1
            elif name[pos] == "P":  # Protocol
                result["kind_hint"] = "protocol"
                pos += 1
            elif name[pos] == "F":  # Function
                result["kind_hint"] = "function"
                pos += 1
            elif name[pos] == "f":  # Function body
                pos += 1
            elif name[pos] == "i":  # Initializer
                result["kind_hint"] = "initializer"
                pos += 1
            elif name[pos] == "g":  # Getter
                result["kind_hint"] = "getter"
                pos += 1
            elif name[pos] == "s":  # Setter
                result["kind_hint"] = "setter"
                pos += 1
            elif name[pos] == "y":  # 参数开始
                pos += 1
                # 解析参数
                result["parameters"] = self._parse_parameters(name[pos:])
                break
            else:
                pos += 1

        # 构建完整名称
        if components:
            result["module"] = components[0] if len(components) > 0 else ""
            result["type"] = components[1] if len(components) > 1 else ""
            result["function"] = components[2] if len(components) > 2 else ""

            # 构建全名
            full_parts = [c for c in components if c]
            result["full_name"] = ".".join(full_parts)
            result["confidence"] = min(0.8, 0.5 + 0.1 * len(components))

        return result

    def _parse_parameters(self, param_str: str) -> List[str]:
        """解析函数参数"""
        params = []
        pos = 0

        while pos < len(param_str):
            if param_str[pos] == "y":
                pos += 1
                continue
            elif param_str[pos] == "S":
                # Swift类型
                if param_str[pos : pos + 2] in SWIFT_STDLIB_TYPES:
                    params.append(SWIFT_STDLIB_TYPES[param_str[pos : pos + 2]])
                    pos += 2
                else:
                    params.append("Swift.Type")
                    pos += 1
            elif param_str[pos].isdigit():
                # 长度前缀的类型名
                match = re.match(r"(\d+)", param_str[pos:])
                if match:
                    length = int(match.group(1))
                    pos += len(match.group(1))
                    if pos + length <= len(param_str):
                        params.append(param_str[pos : pos + length])
                        pos += length
                    else:
                        break
            elif param_str[pos] in "CVOP":
                # 类型标识符
                pos += 1
            else:
                pos += 1

        return params

    def _determine_symbol_kind(self, parsed: Dict[str, Any]) -> SwiftSymbolKind:
        """根据解析结果确定符号类型"""
        kind_hint = parsed.get("kind_hint", "")

        kind_map = {
            "class": SwiftSymbolKind.CLASS,
            "struct": SwiftSymbolKind.STRUCT,
            "enum": SwiftSymbolKind.ENUM,
            "protocol": SwiftSymbolKind.PROTOCOL,
            "function": SwiftSymbolKind.FUNCTION,
            "initializer": SwiftSymbolKind.INITIALIZER,
            "getter": SwiftSymbolKind.GETTER,
            "setter": SwiftSymbolKind.SETTER,
        }

        if kind_hint in kind_map:
            return kind_map[kind_hint]

        # 根据名称推断
        if parsed.get("function"):
            return SwiftSymbolKind.METHOD
        if parsed.get("type"):
            return SwiftSymbolKind.TYPE

        return SwiftSymbolKind.UNKNOWN

    def _parse_demangled_info(self, result: SwiftDemangledSymbol) -> None:
        """从工具还原的字符串中解析详细信息"""
        demangled = result.demangled

        # 解析模块名
        if "." in demangled:
            parts = demangled.split(".")
            result.module = parts[0]

        # 检测符号类型
        if "protocol witness" in demangled.lower():
            result.is_protocol_witness = True
            result.kind = SwiftSymbolKind.WITNESS_TABLE
        elif "type metadata" in demangled.lower():
            result.kind = SwiftSymbolKind.TYPE_METADATA
        elif "thunk" in demangled.lower():
            result.is_thunk = True
            result.kind = SwiftSymbolKind.THUNK
        elif ".init" in demangled or ".__allocating_init" in demangled:
            result.kind = SwiftSymbolKind.INITIALIZER
        elif ".deinit" in demangled:
            result.kind = SwiftSymbolKind.DEINITIALIZER
        elif "getter" in demangled.lower():
            result.kind = SwiftSymbolKind.GETTER
        elif "setter" in demangled.lower():
            result.kind = SwiftSymbolKind.SETTER
        elif "(" in demangled and ")" in demangled:
            result.kind = SwiftSymbolKind.FUNCTION

        # 检测泛型
        if "<" in demangled and ">" in demangled:
            result.is_generic = True
            # 提取泛型参数
            generic_match = re.search(r"<([^>]+)>", demangled)
            if generic_match:
                result.generic_params = [p.strip() for p in generic_match.group(1).split(",")]

        # 解析函数签名
        func_match = re.match(r"(.+?)\((.*?)\)\s*(?:->(.+))?$", demangled)
        if func_match:
            result.function_name = func_match.group(1).split(".")[-1]
            params = func_match.group(2)
            if params:
                result.parameters = [p.strip() for p in params.split(",") if p.strip()]
            if func_match.group(3):
                result.return_type = func_match.group(3).strip()

    # ===========================
    # 缓存管理
    # ===========================

    def _add_to_cache(self, symbol: str, result: SwiftDemangledSymbol) -> None:
        """添加到缓存"""
        if len(self._cache) >= self._cache_size:
            # LRU简单实现：删除前10%
            keys_to_remove = list(self._cache.keys())[: self._cache_size // 10]
            for key in keys_to_remove:
                del self._cache[key]

        self._cache[symbol] = result

    def clear_cache(self) -> None:
        """清空缓存"""
        self._cache.clear()
        logger.info("SwiftDemangler缓存已清空")

    def get_cache_stats(self) -> Dict[str, Any]:
        """获取缓存统计信息"""
        return {
            "cached_symbols": len(self._cache),
            "cache_size_limit": self._cache_size,
            "cache_utilization": len(self._cache) / self._cache_size if self._cache_size > 0 else 0,
        }


# ===========================
# 便捷函数
# ===========================

# 全局单例
_global_demangler: Optional[SwiftDemangler] = None


def get_demangler() -> SwiftDemangler:
    """获取全局SwiftDemangler实例"""
    global _global_demangler
    if _global_demangler is None:
        _global_demangler = SwiftDemangler()
    return _global_demangler


def demangle(symbol: str) -> str:
    """
    便捷函数：还原单个Swift符号

    Args:
        symbol: Mangled符号

    Returns:
        str: 还原后的名称
    """
    demangler = get_demangler()
    result = demangler.demangle(symbol)
    return result.demangled


def demangle_batch(symbols: List[str]) -> Dict[str, str]:
    """
    便捷函数：批量还原Swift符号

    Args:
        symbols: 符号列表

    Returns:
        Dict[str, str]: 原始符号 -> 还原后名称的映射
    """
    demangler = get_demangler()
    result = demangler.demangle_batch(symbols)
    return {s: r.demangled for s, r in result.symbols.items()}


def is_swift_symbol(symbol: str) -> bool:
    """
    便捷函数：检查是否是Swift符号
    """
    return SwiftDemangler.is_swift_symbol(symbol)


# ===========================
# 命令行支持
# ===========================


def main() -> None:
    """命令行入口"""
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Swift Symbol Demangler")
    parser.add_argument("symbols", nargs="*", help="Symbols to demangle")
    parser.add_argument("-f", "--file", help="File containing symbols (one per line)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    parser.add_argument("--no-cache", action="store_true", help="Disable caching")
    parser.add_argument("--stats", action="store_true", help="Show statistics")

    args = parser.parse_args()

    # 设置日志级别
    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)
    else:
        logging.basicConfig(level=logging.INFO)

    demangler = SwiftDemangler(use_cache=not args.no_cache)

    symbols = list(args.symbols)

    # 从文件读取
    if args.file:
        try:
            with open(args.file) as f:
                symbols.extend(line.strip() for line in f if line.strip())
        except Exception as e:
            print(f"Error reading file: {e}", file=sys.stderr)
            sys.exit(1)

    # 从stdin读取
    if not symbols and not sys.stdin.isatty():
        symbols.extend(line.strip() for line in sys.stdin if line.strip())

    if not symbols:
        parser.print_help()
        sys.exit(0)

    # 执行解mangling
    result = demangler.demangle_batch(symbols)

    # 输出结果
    for symbol in symbols:
        if symbol in result.symbols:
            info = result.symbols[symbol]
            if args.verbose:
                print(f"{symbol}")
                print(f"  -> {info.demangled}")
                print(f"     Kind: {info.kind.value}")
                print(f"     Module: {info.module}")
                print(f"     Confidence: {info.confidence:.2f}")
            else:
                print(info.demangled)

    # 输出统计
    if args.stats:
        print("\n=== Statistics ===")
        print(f"Total symbols: {result.total_symbols}")
        print(f"Demangled: {result.demangled_count}")
        print(f"Failed: {result.failed_count}")
        print(f"Success rate: {result.success_rate:.1%}")
        print(f"Tool used: {result.tool_used}")


if __name__ == "__main__":
    main()
