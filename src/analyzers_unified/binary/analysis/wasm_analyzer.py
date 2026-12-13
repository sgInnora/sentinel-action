"""
WebAssembly安全分析引擎
======================

专业级WASM二进制分析能力。

功能:
- WASM模块解析
- 恶意代码检测
- 漏洞模式识别
- 混淆分析
"""

import logging
import os
import struct
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class WASMSection(Enum):
    """WASM节类型"""

    CUSTOM = 0
    TYPE = 1
    IMPORT = 2
    FUNCTION = 3
    TABLE = 4
    MEMORY = 5
    GLOBAL = 6
    EXPORT = 7
    START = 8
    ELEMENT = 9
    CODE = 10
    DATA = 11


@dataclass
class WASMFunction:
    """WASM函数"""

    index: int
    name: Optional[str]
    signature_idx: int
    local_count: int
    code_offset: int
    code_size: int


@dataclass
class WASMImport:
    """WASM导入"""

    module: str
    name: str
    kind: str
    type_idx: int


@dataclass
class WASMExport:
    """WASM导出"""

    name: str
    kind: str
    index: int


@dataclass
class WASMAnalysis:
    """WASM分析结果"""

    version: str
    functions: List[WASMFunction]
    imports: List[WASMImport]
    exports: List[WASMExport]
    memory_pages: int
    suspicious_patterns: List[Dict]
    vulnerabilities: List[Dict]


class WASMParser:
    """WASM解析器"""

    def __init__(self) -> None:
        self.offset = 0
        self.data = b""

    def parse(self, data: bytes) -> Dict:
        """解析WASM模块"""
        self.data = data
        self.offset = 0

        # 检查魔数
        magic = self.read_bytes(4)
        if magic != b"\\x00asm":
            return {"error": "Invalid WASM magic"}

        # 版本
        version = self.read_uint32()

        sections = {}
        while self.offset < len(data):
            section_id = self.read_byte()
            section_size = self.read_varuint()

            if section_id == 0:  # Custom
                sections["custom"] = self.read_bytes(section_size)
            elif section_id == 1:  # Type
                sections["type"] = self._parse_type_section(section_size)
            elif section_id == 2:  # Import
                sections["import"] = self._parse_import_section(section_size)
            elif section_id == 3:  # Function
                sections["function"] = self._parse_function_section(section_size)
            elif section_id == 6:  # Export
                sections["export"] = self._parse_export_section(section_size)
            elif section_id == 10:  # Code
                sections["code"] = self._parse_code_section(section_size)
            else:
                self.offset += section_size

        return {"version": version, "sections": sections}

    def read_bytes(self, n: int) -> bytes:
        """读取字节"""
        result = self.data[self.offset : self.offset + n]
        self.offset += n
        return result

    def read_byte(self) -> int:
        """读取单字节"""
        b = self.data[self.offset]
        self.offset += 1
        return b

    def read_uint32(self) -> int:
        """读取32位无符号整数"""
        return struct.unpack("<I", self.read_bytes(4))[0]

    def read_varuint(self) -> int:
        """读取可变长无符号整数"""
        result = 0
        shift = 0
        while True:
            b = self.read_byte()
            result |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                break
            shift += 7
        return result

    def _parse_type_section(self, size: int) -> List[Dict]:
        """解析类型节"""
        count = self.read_varuint()
        types = []
        for _ in range(count):
            form = self.read_varuint()  # Should be 0x60 (func)
            param_count = self.read_varuint()
            params = [self.read_varuint() for _ in range(param_count)]
            return_count = self.read_varuint()
            returns = [self.read_varuint() for _ in range(return_count)]
            types.append({"params": params, "returns": returns})
        return types

    def _parse_import_section(self, size: int) -> List[Dict]:
        """解析导入节"""
        count = self.read_varuint()
        imports = []
        for _ in range(count):
            module_len = self.read_varuint()
            module = self.read_bytes(module_len).decode()
            name_len = self.read_varuint()
            name = self.read_bytes(name_len).decode()
            kind = self.read_byte()
            type_idx = self.read_varuint()
            imports.append({"module": module, "name": name, "kind": kind, "type_idx": type_idx})
        return imports

    def _parse_function_section(self, size: int) -> List[int]:
        """解析函数节"""
        count = self.read_varuint()
        return [self.read_varuint() for _ in range(count)]

    def _parse_export_section(self, size: int) -> List[Dict]:
        """解析导出节"""
        count = self.read_varuint()
        exports = []
        for _ in range(count):
            name_len = self.read_varuint()
            name = self.read_bytes(name_len).decode()
            kind = self.read_byte()
            index = self.read_varuint()
            exports.append({"name": name, "kind": kind, "index": index})
        return exports

    def _parse_code_section(self, size: int) -> List[Dict]:
        """解析代码节"""
        count = self.read_varuint()
        codes = []
        for _ in range(count):
            body_size = self.read_varuint()
            codes.append({"size": body_size})
        return codes


class WASMSecurityAnalyzer:
    """WASM安全分析器"""

    # 可疑模式
    SUSPICIOUS_PATTERNS = {
        "crypto": ["encrypt", "decrypt", "cipher", "aes", "rsa", "crypto"],
        "network": ["fetch", "xmlhttprequest", "websocket", "connect", "send", "recv"],
        "file": ["readfile", "writefile", "fs", "path", "readdir"],
        "eval": ["eval", "function", "constructor", "call"],
        "obfuscation": ["obfuscate", "encode", "base64", "hex", "cipher"],
    }

    # 漏洞模式
    VULNERABILITY_PATTERNS = {
        "buffer_overflow": ["memory.grow", "load", "store"],
        "type_confusion": ["anyfunc", "funcref"],
        " injection": ["call_indirect", "table.get"],
        "crypto_weak": ["xor", "rc4", "des"],
    }

    def __init__(self) -> None:
        self.parser = WASMParser()

    def analyze(self, wasm_data: bytes) -> WASMAnalysis:
        """分析WASM模块"""
        # 解析模块
        module = self.parser.parse(wasm_data)

        if "error" in module:
            return WASMAnalysis(
                version="unknown",
                functions=[],
                imports=[],
                exports=[],
                memory_pages=0,
                suspicious_patterns=[],
                vulnerabilities=[],
            )

        # 提取字符串
        strings = self._extract_strings(wasm_data)

        # 检测可疑模式
        suspicious = self._detect_suspicious_patterns(strings)

        # 检测漏洞
        vulnerabilities = self._detect_vulnerabilities(strings, module)

        return WASMAnalysis(
            version=str(module.get("version", "unknown")),
            functions=[],
            imports=module.get("sections", {}).get("import", []),
            exports=module.get("sections", {}).get("export", []),
            memory_pages=0,
            suspicious_patterns=suspicious,
            vulnerabilities=vulnerabilities,
        )

    def _extract_strings(self, data: bytes) -> List[str]:
        """提取字符串"""
        strings = []
        current = []

        for byte in data:
            if 32 <= byte < 127:
                current.append(chr(byte))
            else:
                if len(current) >= 4:
                    strings.append("".join(current))
                current = []

        return strings

    def _detect_suspicious_patterns(self, strings: List[str]) -> List[Dict]:
        """检测可疑模式"""
        findings = []
        full_text = " ".join(strings).lower()

        for category, patterns in self.SUSPICIOUS_PATTERNS.items():
            for pattern in patterns:
                if pattern.lower() in full_text:
                    findings.append(
                        {"category": category, "pattern": pattern, "severity": "medium"}
                    )

        return findings

    def _detect_vulnerabilities(self, strings: List[str], module: Dict) -> List[Dict]:
        """检测漏洞"""
        vulnerabilities = []
        full_text = " ".join(strings).lower()

        # 检查弱加密
        for pattern, description in self.VULNERABILITY_PATTERNS.items():
            if pattern.lower() in full_text:
                vulnerabilities.append(
                    {
                        "type": description[0] if description else pattern,
                        "severity": "high",
                        "description": f"Potential {pattern} vulnerability detected",
                    }
                )

        # 检查导入危险函数
        imports = module.get("sections", {}).get("import", [])
        dangerous_imports = ["eval", "fs", "net", "child_process"]

        for imp in imports:
            if any(d in imp.get("name", "").lower() for d in dangerous_imports):
                vulnerabilities.append(
                    {
                        "type": "dangerous_import",
                        "severity": "critical",
                        "description": f"Dangerous import: {imp.get('module')}.{imp.get('name')}",
                    }
                )

        return vulnerabilities


class WASMDeobfuscator:
    """WASM反混淆器"""

    def detect_obfuscation(self, wasm_data: bytes) -> Dict:
        """检测混淆"""
        strings = self._extract_strings(wasm_data)

        indicators = []

        # 检测大量无意义字符串
        if len(strings) > 1000:
            indicators.append("Excessive string count - possible obfuscation")

        # 检测空函数
        code_sections = self._count_nop_like_instructions(wasm_data)
        if code_sections > 100:
            indicators.append("Many NOP-like instructions - possible obfuscation")

        # 检测间接调用
        if b"call_indirect" in wasm_data:
            indicators.append("Indirect calls detected")

        return {
            "is_obfuscated": len(indicators) > 0,
            "indicators": indicators,
            "confidence": min(1.0, len(indicators) / 3),
        }

    def _extract_strings(self, data: bytes) -> List[str]:
        """提取字符串"""
        strings = []
        current = []
        for byte in data:
            if 32 <= byte < 127:
                current.append(chr(byte))
            else:
                if len(current) >= 4:
                    strings.append("".join(current))
                current = []
        return strings

    def _count_nop_like_instructions(self, data: bytes) -> int:
        """计算NOP类指令"""
        # WASM nop opcode is 0x01
        return data.count(b"\\x01")


# 便捷函数
def analyze_wasm(wasm_data: bytes) -> WASMAnalysis:
    """便捷函数: 分析WASM模块"""
    analyzer = WASMSecurityAnalyzer()
    return analyzer.analyze(wasm_data)


def detect_wasm_obfuscation(wasm_data: bytes) -> Dict:
    """便捷函数: 检测WASM混淆"""
    deobfuscator = WASMDeobfuscator()
    return deobfuscator.detect_obfuscation(wasm_data)


__all__ = [
    "WASMSection",
    "WASMFunction",
    "WASMImport",
    "WASMExport",
    "WASMAnalysis",
    "WASMParser",
    "WASMSecurityAnalyzer",
    "WASMDeobfuscator",
    "analyze_wasm",
    "detect_wasm_obfuscation",
]
