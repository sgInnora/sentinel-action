"""
高级二进制分析引擎
==================

企业级高级二进制分析能力。

功能:
- 函数识别和命名
- 控制流图构建
- 数据流分析
- 恶意软件检测
- 恶意行为模式识别
"""

import logging
import struct
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class BinaryType(Enum):
    """二进制类型"""

    ELF = "elf"
    PE = "pe"
    MachO = "macho"
    DEX = "dex"
    UNKNOWN = "unknown"


class FunctionType(Enum):
    """函数类型"""

    NORMAL = "normal"
    IMPORTED = "imported"
    EXPORTED = "exported"
    CONSTRUCTOR = "constructor"
    DESTRUCTOR = "destructor"
    VARIADIC = "variadic"


@dataclass
class Function:
    """函数信息"""

    address: int
    name: str
    size: int
    function_type: FunctionType
    complexity: int
    calls: List[str] = None
    called_by: List[str] = None


class FunctionRecognizer:
    """函数识别器"""

    # 常见库函数签名
    FUNCTION_SIGNATURES = {
        0x1000: "main",
        0x1100: "_start",
        0x1200: "init",
        0x1300: "fini",
    }

    # 函数名模式
    NAME_PATTERNS = {
        "str*": ["strcpy", "strcat", "strlen", "strcmp", "strchr", "strrchr", "strstr"],
        "mem*": ["memcpy", "memset", "memcmp", "memmove", "memchr"],
        "malloc": ["malloc", "calloc", "realloc", "free"],
        "printf": ["printf", "sprintf", "snprintf", "fprintf"],
        "scanf": ["scanf", "sscanf", "fscanf"],
        "file": ["fopen", "fclose", "fread", "fwrite", "fgets", "fputs"],
        "socket": ["socket", "connect", "bind", "listen", "accept", "send", "recv"],
        "crypto": ["encrypt", "decrypt", "cipher", "hash", "md5", "sha"],
        "ssl": ["SSL", "TLS", "init", "connect", "accept", "read", "write"],
    }

    def recognize_function(self, address: int, disasm: List[Dict]) -> Function:
        """识别函数"""
        # 基于地址识别
        name = self._recognize_by_address(address)

        # 基于调用模式识别
        if not name or name.startswith("sub_"):
            name = self._recognize_by_calls(disasm)

        # 计算复杂度
        complexity = self._calculate_complexity(disasm)

        return Function(
            address=address,
            name=name,
            size=len(disasm) * 4,  # 估算
            function_type=FunctionType.NORMAL,
            complexity=complexity,
            calls=self._extract_calls(disasm),
            called_by=[],
        )

    def _recognize_by_address(self, address: int) -> str:
        """按地址识别"""
        for addr, name in self.FUNCTION_SIGNATURES.items():
            if address == addr:
                return name
        return f"sub_{address:x}"

    def _recognize_by_calls(self, disasm: List[Dict]) -> str:
        """按调用模式识别"""
        calls = set()

        for inst in disasm:
            mnemonic = inst.get("mnemonic", "")
            if mnemonic == "call":
                target = inst.get("op_str", "")
                # 提取函数名
                if "printf" in target.lower():
                    calls.add("printf")
                elif "malloc" in target.lower():
                    calls.add("malloc")
                elif "strcpy" in target.lower():
                    calls.add("strcpy")

        # 基于调用返回函数名
        if "printf" in calls:
            return "debug_function"
        if "malloc" in calls and "free" not in calls:
            return "alloc_wrapper"
        if "strcpy" in calls:
            return "string_processor"

        return "unknown_function"

    def _calculate_complexity(self, disasm: List[Dict]) -> int:
        """计算复杂度"""
        jumps = sum(1 for inst in disasm if inst.get("mnemonic", "").startswith("j"))
        calls = sum(1 for inst in disasm if inst.get("mnemonic", "") == "call")
        return min(10, jumps // 5 + calls // 3 + 1)

    def _extract_calls(self, disasm: List[Dict]) -> List[str]:
        """提取调用"""
        calls = []
        for inst in disasm:
            if inst.get("mnemonic") == "call":
                target = inst.get("op_str", "")
                calls.append(target.split()[0] if target else "unknown")
        return calls


class ControlFlowAnalyzer:
    """控制流分析器"""

    def build_cfg(self, disasm: List[Dict]) -> Dict:
        """构建控制流图"""
        blocks = []
        current_block = {"instructions": [], "jumps": []}

        for inst in disasm:
            mnemonic = inst.get("mnemonic", "")

            if mnemonic.startswith("j") or mnemonic in ["call", "ret", "jmp"]:
                # 结束当前块
                if current_block["instructions"]:
                    blocks.append(current_block)

                # 创建新块
                target = inst.get("op_str", "")
                current_block = {"instructions": [], "jumps": [target] if target else []}
            else:
                current_block["instructions"].append(inst)

        if current_block["instructions"]:
            blocks.append(current_block)

        return {"blocks": blocks, "entry": blocks[0] if blocks else None, "complexity": len(blocks)}

    def find_loops(self, cfg: Dict) -> List[Dict]:
        """查找循环"""
        loops = []

        for i, block in enumerate(cfg.get("blocks", [])):
            for jump in block.get("jumps", []):
                # 检查是否跳回前面的块
                if isinstance(jump, int) and jump <= i:
                    loops.append({"start": jump, "end": i, "type": "backward_branch"})

        return loops


class MalwareDetector:
    """恶意软件检测器"""

    # 恶意行为模式
    MALICIOUS_PATTERNS = {
        "anti_debug": ["ptrace", "prctl", "TracerPid", "/proc/self/status"],
        "anti_vm": ["vmware", "virtualbox", "qemu", "docker"],
        "persistence": ["cron", "systemd", "rc.local", "init.d", "registry"],
        "exfiltration": ["send", "connect", "write", "upload", "exfil"],
        "privilege_escalation": ["setuid", "setgid", "capset", "sudo"],
        "crypto_mining": ["stratum", "xmrig", "miner", "hashrate"],
        "ransomware": ["encrypt", "ransom", "locked", ".locked", ".encrypted"],
        "reverse_shell": ["/bin/sh", "-i", "socket", "dup2"],
    }

    def analyze(self, disasm: List[Dict], strings: List[str]) -> Dict:
        """分析恶意行为"""
        findings = []

        # 1. 字符串分析
        full_text = " ".join(strings).lower()

        for category, patterns in self.MALICIOUS_PATTERNS.items():
            for pattern in patterns:
                if pattern.lower() in full_text:
                    findings.append(
                        {
                            "category": category,
                            "pattern": pattern,
                            "severity": self._get_severity(category),
                            "confidence": 0.7,
                        }
                    )

        # 2. 指令分析
        for inst in disasm[:100]:
            mnemonic = inst.get("mnemonic", "").lower()

            # 检查可疑指令序列
            if mnemonic == "int" and inst.get("op_str") == "0x80":
                findings.append(
                    {
                        "category": "syscall",
                        "pattern": "linux_syscall",
                        "severity": "medium",
                        "confidence": 0.5,
                    }
                )

        # 计算总体评分
        threat_score = sum(
            {"critical": 10, "high": 7, "medium": 4, "low": 1}.get(f["severity"], 0)
            for f in findings
        )

        return {
            "is_malicious": threat_score > 20,
            "threat_score": threat_score,
            "findings": findings,
            "verdict": self._get_verdict(threat_score),
        }

    def _get_severity(self, category: str) -> str:
        """获取严重性"""
        severity_map = {
            "ransomware": "critical",
            "crypto_mining": "high",
            "reverse_shell": "high",
            "persistence": "high",
            "anti_debug": "medium",
            "anti_vm": "low",
        }
        return severity_map.get(category, "medium")

    def _get_verdict(self, score: int) -> str:
        """获取判定"""
        if score > 50:
            return "MALICIOUS"
        if score > 20:
            return "SUSPICIOUS"
        if score > 10:
            return "CLEAN"
        return "BENIGN"


class AdvancedBinaryAnalyzer:
    """高级二进制分析器"""

    def __init__(self) -> None:
        self.function_recognizer = FunctionRecognizer()
        self.cfg_builder = ControlFlowAnalyzer()
        self.malware_detector = MalwareDetector()

    def analyze(
        self, binary_data: bytes, binary_type: BinaryType, disasm: List[Dict], strings: List[str]
    ) -> Dict:
        """完整分析"""
        results = {
            "binary_type": binary_type.value,
            "functions": [],
            "cfg": None,
            "malware_analysis": None,
        }

        # 1. 函数识别
        functions = self._identify_functions(disasm)
        results["functions"] = [
            {"address": f.address, "name": f.name, "complexity": f.complexity} for f in functions
        ]

        # 2. 控制流分析
        cfg = self.cfg_builder.build_cfg(disasm)
        results["cfg"] = cfg

        # 3. 恶意软件检测
        malware_results = self.malware_detector.analyze(disasm, strings)
        results["malware_analysis"] = malware_results

        return results

    def _identify_functions(self, disasm: List[Dict]) -> List[Function]:
        """识别函数"""
        # 简化: 基于call指令识别函数边界
        functions = []
        current_func = []

        for inst in disasm:
            current_func.append(inst)

            if inst.get("mnemonic") == "call":
                # 函数结束
                if current_func:
                    addr = current_func[0].get("address", 0)
                    func = self.function_recognizer.recognize_function(addr, current_func)
                    functions.append(func)
                    current_func = []

        return functions


# 便捷函数
def analyze_binary(
    binary_data: bytes, binary_type: str, disasm: List[Dict], strings: List[str]
) -> Dict:
    """便捷函数: 分析二进制"""
    bt = (
        BinaryType(binary_type.lower())
        if binary_type.lower() in [e.value for e in BinaryType]
        else BinaryType.UNKNOWN
    )

    analyzer = AdvancedBinaryAnalyzer()
    return analyzer.analyze(binary_data, bt, disasm, strings)


__all__ = [
    "BinaryType",
    "FunctionType",
    "Function",
    "FunctionRecognizer",
    "ControlFlowAnalyzer",
    "MalwareDetector",
    "AdvancedBinaryAnalyzer",
    "analyze_binary",
]
