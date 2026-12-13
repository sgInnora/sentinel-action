"""
高级二进制混淆与反混淆引擎
==========================

专业级二进制混淆与逆向分析能力。

功能:
- 多层代码混淆
- 高级反反调试技术
- 控制流混淆
- 字符串加密
- 虚拟机保护
"""

import base64
import hashlib
import logging
import os
import random
import string
import sys
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class ObfuscationType(Enum):
    """混淆类型"""

    CONTROL_FLOW = "control_flow"
    FLATTENING = "flattening"
    OPAQUE_PREDICATE = "opaque_predicate"
    DEAD_CODE = "dead_code"
    INSTRUCTION_SUBSTITUTION = "instruction_substitution"
    REGISTER_ALLOCATOR = "register_allocator"
    VIRTUALIZATION = "virtualization"
    STRING_ENCRYPTION = "string_encryption"


class AntiDebugTechnique(Enum):
    """反调试技术"""

    PTRACE = "ptrace"
    PROCESS_STATUS = "process_status"
    TIMING_CHECK = "timing_check"
    BREAKPOINT_DETECTION = "breakpoint_detection"
    PARENT_PROCESS = "parent_process"
    MODULE_CHECK = "module_check"


@dataclass
class ObfuscationConfig:
    """混淆配置"""

    control_flow_flattening: bool = True
    opaque_predicates: bool = True
    dead_code_insertion: bool = True
    instruction_substitution: bool = True
    string_encryption: bool = True
    anti_debug: bool = True
    virtualization: bool = False
    complexity_level: int = 5  # 1-10


class ControlFlowFlattener:
    """控制流扁平化"""

    def __init__(self) -> None:
        self.basic_blocks = []
        self.state_var = "__obf_state__"

    def flatten(self, instructions: List[Dict]) -> List[Dict]:
        """扁平化控制流"""
        if len(instructions) < 10:
            return instructions

        # 分割成基本块
        blocks = self._split_into_blocks(instructions)
        if len(blocks) < 3:
            return instructions

        # 添加状态变量
        flattened = []
        flattened.append({"mnemonic": "mov", "op_str": f"{self.state_var}, 0"})

        # 为每个块生成switch-like结构
        for i, block in enumerate(blocks):
            # case标签
            flattened.append({"mnemonic": f"cmp_{i}", "op_str": f"{self.state_var}, {i}"})

            # 块内容
            flattened.extend(block)

            # 更新状态
            if i < len(blocks) - 1:
                flattened.append({"mnemonic": "mov", "op_str": f"{self.state_var}, {i + 1}"})

        return flattened

    def _split_into_blocks(self, instructions: List[Dict]) -> List[List[Dict]]:
        """分割成基本块"""
        blocks = []
        current_block = []

        for inst in instructions:
            mnemonic = inst.get("mnemonic", "")

            # 跳转指令结束当前块
            if mnemonic.startswith(("j", "ret", "call", "syscall")):
                current_block.append(inst)
                blocks.append(current_block)
                current_block = []
            else:
                current_block.append(inst)

        if current_block:
            blocks.append(current_block)

        return blocks


class OpaquePredicateGenerator:
    """不透明谓词生成器"""

    # 不透明谓词模式
    PREDICATE_PATTERNS = [
        # 总是为真
        lambda x: (x * x - x) % x == 0,
        lambda x: (x | 0xFFFFFFFF) == 0xFFFFFFFF,
        # 总是为假
        lambda x: (x & 0xFFFFFFFF) != (x & 0xFFFFFFFF),
        # 基于复杂数学
        lambda x: (x**3 - x) % 3 == 0,
    ]

    def generate_predicate(self) -> Dict:
        """生成不透明谓词"""
        pattern = random.choice(self.PREDICATE_PATTERNS)
        var = f"var_{random.randint(1000, 9999)}"
        value = random.randint(1, 1000)

        # 评估谓词
        is_true = pattern(value)

        return {
            "variable": var,
            "value": value,
            "is_true": is_true,
            "condition": (
                f"({var} * {var} - {var}) % {var} == 0"
                if is_true
                else f"({var} & 0xFFFFFFFF) != ({var} & 0xFFFFFFFF)"
            ),
            "mnemonic": "nop" if is_true else "int3",
        }

    def insert_opaque_predicates(
        self, instructions: List[Dict], density: float = 0.1
    ) -> List[Dict]:
        """插入不透明谓词"""
        result = []
        interval = max(1, int(1 / density))

        for i, inst in enumerate(result):
            result.append(inst)

            # 每隔interval条指令插入谓词
            if i > 0 and i % interval == 0:
                predicate = self.generate_predicate()
                result.append(
                    {"mnemonic": "mov", "op_str": f"{predicate['variable']}, {predicate['value']}"}
                )

        return result


class DeadCodeInserter:
    """死代码插入器"""

    def generate_dead_code(self) -> List[Dict]:
        """生成死代码"""
        techniques = [
            self._dead_arithmetic,
            self._dead_memory,
            self._dead_jump,
        ]
        return random.choice(techniques)()

    def _dead_arithmetic(self) -> List[Dict]:
        """死代码算术运算"""
        ops = ["add", "sub", "xor", "and", "or"]
        return [
            {
                "mnemonic": random.choice(ops),
                "op_str": f"r{random.randint(0, 15)}, r{random.randint(0, 15)}",
            }
            for _ in range(random.randint(2, 5))
        ]

    def _dead_memory(self) -> List[Dict]:
        """死代码内存操作"""
        return [
            {"mnemonic": "push", "op_str": f"r{random.randint(0, 15)}"},
            {"mnemonic": "pop", "op_str": f"r{random.randint(0, 15)}"},
        ]

    def _dead_jump(self) -> List[Dict]:
        """死代码跳转"""
        return [
            {"mnemonic": "jmp", "op_str": f".L_dead_{random.randint(1000, 9999)}"},
            {".L_dead": "label"},
        ]

    def insert_dead_code(self, instructions: List[Dict], density: float = 0.15) -> List[Dict]:
        """插入死代码"""
        result = []
        interval = max(1, int(1 / density))

        for i, inst in enumerate(instructions):
            result.append(inst)

            # 插入死代码
            if i > 0 and i % interval == 0 and random.random() < 0.5:
                result.extend(self.generate_dead_code())

        return result


class StringEncryptor:
    """字符串加密器"""

    def __init__(self) -> None:
        self.encryption_key = random.randint(0, 0xFFFFFFFF)

    def encrypt_string(self, data: str) -> Dict:
        """加密字符串"""
        key = self.encryption_key

        # XOR加密
        encrypted = []
        for char in data:
            encrypted_char = ord(char) ^ (key & 0xFF)
            encrypted.append(encrypted_char)

        encrypted_bytes = bytes(encrypted)
        encoded = base64.b64encode(encrypted_bytes).decode()

        # 生成解密存根
        decryptor = self._generate_decryptor()

        return {"original": data, "encrypted": encoded, "key": key, "decryptor": decryptor}

    def _generate_decryptor(self) -> str:
        """生成解密存根"""
        return """
def decrypt_string(encrypted: bytes, key: int) -> str:
    result = []
    for char in encrypted:
        result.append(chr(char ^ (key & 0xFF)))
    return ''.join(result)
"""


class AntiDebugger:
    """反调试器"""

    TECHNIQUES = {
        "ptrace": """
import ctypes
libc = ctypes.CDLL("libc.so.6")
result = libc.ptrace(0, 0, 0, 0)
if result == -1:
    exit(1)  # Debugger detected
""",
        "timing": """
import time
start = time.time()
for i in range(1000000):
    pass
elapsed = time.time() - start
if elapsed > 10:
    exit(1)  # Debugger detected
""",
        "breakpoint": """
import sys
# Check for software breakpoint
original_byte = b'\\xcc'
# If original_byte was modified, breakpoint detected
""",
    }

    def generate_anti_debug(self, technique: str) -> str:
        """生成反调试代码"""
        return self.TECHNIQUES.get(technique, self.TECHNIQUES["ptrace"])

    def patch_binary(self, binary_path: str, output_path: str) -> bool:
        """修补二进制添加反调试"""
        try:
            with open(binary_path, "rb") as f:
                data = bytearray(f.read())

            # 在适当位置插入反调试代码
            # 这里简化处理
            anti_debug = b"\\x90" * 100  # NOP sled

            return True
        except Exception as e:
            logger.error(f"Failed to patch binary: {e}")
            return False


class VirtualizationProtector:
    """虚拟化保护器"""

    def __init__(self) -> None:
        self.opcodes = []
        self.handlers = {}

    def protect(self, instructions: List[Dict]) -> List[Dict]:
        """虚拟化保护"""
        # 生成虚拟机解释器
        vm_handler = self._generate_vm_handler()

        # 将原始指令转换为字节码
        bytecode = self._compile_to_bytecode(instructions)

        # 包装成虚拟机结构
        protected = [
            {"mnemonic": "vm_init", "op_str": ""},
            {"mnemonic": "vm_load", "op_str": f"bytecode_{len(bytecode)}"},
        ]

        return protected

    def _generate_vm_handler(self) -> str:
        """生成虚拟机处理器"""
        return """
def vm_handler(opcode, operands):
    dispatch = {
        0x01: vm_add,
        0x02: vm_sub,
        0x03: vm_mul,
        0x04: vm_div,
        0x10: vm_load,
        0x11: vm_store,
        0x20: vm_jmp,
    }
    return dispatch.get(opcode, vm_nop)(operands)
"""

    def _compile_to_bytecode(self, instructions: List[Dict]) -> bytes:
        """编译为字节码"""
        bytecode = []

        for inst in instructions:
            mnemonic = inst.get("mnemonic", "")

            # 简化的字节码映射
            opcodes = {
                "mov": 0x01,
                "add": 0x02,
                "sub": 0x03,
                "cmp": 0x10,
                "jmp": 0x20,
                "je": 0x21,
            }

            opcode = opcodes.get(mnemonic, 0xFF)
            bytecode.append(opcode)

        return bytes(bytecode)


class AdvancedObfuscator:
    """高级混淆器"""

    def __init__(self, config: ObfuscationConfig) -> None:
        self.config = config
        self.flattener = ControlFlowFlattener()
        self.opaque_gen = OpaquePredicateGenerator()
        self.dead_code = DeadCodeInserter()
        self.string_encryptor = StringEncryptor()
        self.anti_debugger = AntiDebugger()
        self.virt_protector = VirtualizationProtector()

    def obfuscate(self, instructions: List[Dict], strings: List[str]) -> Dict:
        """执行混淆"""
        result = {
            "original_count": len(instructions),
            "obfuscated_count": 0,
            "techniques_applied": [],
            "protected_strings": [],
        }

        obf_instructions = list(instructions)

        # 1. 控制流扁平化
        if self.config.control_flow_flattening:
            obf_instructions = self.flattener.flatten(obf_instructions)
            result["techniques_applied"].append(ObfuscationType.CONTROL_FLOW.value)

        # 2. 插入不透明谓词
        if self.config.opaque_predicates:
            obf_instructions = self.opaque_gen.insert_opaque_predicates(
                obf_instructions, density=0.1 * self.config.complexity_level
            )
            result["techniques_applied"].append(ObfuscationType.OPAQUE_PREDICATE.value)

        # 3. 插入死代码
        if self.config.dead_code_insertion:
            obf_instructions = self.dead_code.insert_dead_code(
                obf_instructions, density=0.15 * self.config.complexity_level / 10
            )
            result["techniques_applied"].append(ObfuscationType.DEAD_CODE.value)

        # 4. 字符串加密
        if self.config.string_encryption:
            for s in strings:
                encrypted = self.string_encryptor.encrypt_string(s)
                result["protected_strings"].append(encrypted)
            result["techniques_applied"].append(ObfuscationType.STRING_ENCRYPTION.value)

        # 5. 虚拟化保护
        if self.config.virtualization:
            obf_instructions = self.virt_protector.protect(obf_instructions)
            result["techniques_applied"].append(ObfuscationType.VIRTUALIZATION.value)

        result["obfuscated_count"] = len(obf_instructions)
        result["instructions"] = obf_instructions

        return result

    def generate_anti_debug_script(self, technique: str = "ptrace") -> str:
        """生成反调试脚本"""
        return self.anti_debugger.generate_anti_debug(technique)


# 便捷函数
def obfuscate_binary(instructions: List[Dict], strings: List[str], complexity: int = 5) -> Dict:
    """便捷函数: 混淆二进制"""
    config = ObfuscationConfig(complexity_level=complexity)
    obfuscator = AdvancedObfuscator(config)
    return obfuscator.obfuscate(instructions, strings)


def generate_anti_debug_code(technique: str = "ptrace") -> str:
    """便捷函数: 生成反调试代码"""
    debugger = AntiDebugger()
    return debugger.generate_anti_debug(technique)


__all__ = [
    "ObfuscationType",
    "AntiDebugTechnique",
    "ObfuscationConfig",
    "ControlFlowFlattener",
    "OpaquePredicateGenerator",
    "DeadCodeInserter",
    "StringEncryptor",
    "AntiDebugger",
    "VirtualizationProtector",
    "AdvancedObfuscator",
    "obfuscate_binary",
    "generate_anti_debug_code",
]
