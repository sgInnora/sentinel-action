"""absorption #34: BAP BIL IR + pass 架构模式吸收 (B 口径)

BAP (Binary Analysis Platform, MIT) — 二进制分析框架
环境阻塞: macOS 构建失败 + Docker amd64 拉取超时 → 模式吸收
模式: BIL IR (中间表示) + KB 事实 + pass 管线 + Primus 模拟
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


@dataclass
class BILInstruction:
    """BIL 指令 (Binary Intermediate Language)"""

    op: str  # 操作 (mov/add/sub/load/store/jmp/call/ret)
    dst: str = ""  # 目标 (寄存器/内存)
    src: str = ""  # 源 (寄存器/立即数)
    addr: int = 0  # 指令地址


@dataclass
class BILFunction:
    """BIL 函数"""

    name: str
    entry: int
    instructions: List[BILInstruction] = field(default_factory=list)


@dataclass
class KBFact:
    """KB 事实 (Knowledge Base)"""

    predicate: str  # 谓词 (如 "loads_from", "calls")
    subject: str  # 主体 (函数/变量)
    obj: str  # 客体
    source: str = "analysis"  # 来源


class BILTranslator:
    """BIL 翻译器 (BAP 模式 — clean-room).

    模式吸收要点:
    1. 指令级 IR: 机器码 → BIL 中间表示
    2. 类型化: 操作+目标+源+地址
    """

    # 机器码助记符 → BIL 操作映射
    MNEMONIC_MAP = {
        "mov": "mov",
        "ldr": "load",
        "str": "store",
        "add": "add",
        "sub": "sub",
        "mul": "mul",
        "and": "and",
        "or": "or",
        "xor": "xor",
        "cmp": "cmp",
        "b": "jmp",
        "bl": "call",
        "call": "call",
        "jmp": "jmp",
        "push": "push",
        "pop": "pop",
        "lea": "lea",
        "test": "cmp",
        "ret": "ret",
        "nop": "nop",
    }

    def translate(self, mnemonic: str, operands: List[str], addr: int = 0) -> BILInstruction:
        """翻译单条指令到 BIL."""
        bil_op = self.MNEMONIC_MAP.get(mnemonic.lower(), "unknown")
        dst = operands[0] if operands else ""
        src = operands[1] if len(operands) > 1 else ""
        return BILInstruction(op=bil_op, dst=dst, src=src, addr=addr)

    def translate_function(self, name: str, instructions: List[Dict[str, Any]]) -> BILFunction:
        """翻译函数体到 BIL."""
        func = BILFunction(name=name, entry=instructions[0].get("addr", 0) if instructions else 0)
        for inst in instructions:
            bil = self.translate(
                inst.get("mnemonic", ""),
                inst.get("operands", []),
                inst.get("addr", 0),
            )
            func.instructions.append(bil)
        return func


class KnowledgeBase:
    """知识库 (BAP KB 模式 — clean-room).

    模式吸收要点:
    1. 事实存储: 谓词(主体, 客体) 三元组
    2. 查询: 按谓词/主体检索
    3. 来源追踪: 每个事实标注来源
    """

    def __init__(self) -> None:
        self._facts: List[KBFact] = []

    def add_fact(self, predicate: str, subject: str, obj: str, source: str = "analysis") -> None:
        """添加事实."""
        self._facts.append(KBFact(predicate=predicate, subject=subject, obj=obj, source=source))

    def query(self, predicate: Optional[str] = None, subject: Optional[str] = None) -> List[KBFact]:
        """查询事实."""
        results = self._facts
        if predicate:
            results = [f for f in results if f.predicate == predicate]
        if subject:
            results = [f for f in results if f.subject == subject]
        return results

    def analyze_bil(self, func: BILFunction) -> List[KBFact]:
        """从 BIL 函数提取事实."""
        facts = []
        for inst in func.instructions:
            if inst.op == "call":
                facts.append(KBFact("calls", func.name, inst.src, "bil_analysis"))
            elif inst.op == "load":
                facts.append(KBFact("loads_from", func.name, inst.src, "bil_analysis"))
            elif inst.op == "store":
                facts.append(KBFact("stores_to", func.name, inst.dst, "bil_analysis"))
        self._facts.extend(facts)
        return facts


class PassPipeline:
    """pass 管线 (BAP pass 架构 — clean-room).

    模式吸收要点:
    1. 顺序执行: 多个 pass 按序运行
    2. 数据流: 每个 pass 消费/产出 BIL 函数
    3. 可组合: pass 可插拔
    """

    def __init__(self) -> None:
        self._passes: List[Callable[[BILFunction], BILFunction]] = []

    def register_pass(self, name: str, pass_func: Callable[[BILFunction], BILFunction]) -> None:
        """注册 pass."""
        self._passes.append(pass_func)

    def run(self, func: BILFunction) -> BILFunction:
        """运行所有 pass."""
        result = func
        for pass_func in self._passes:
            result = pass_func(result)
        return result


# 内置 pass: 死代码消除
def dead_code_elimination(func: BILFunction) -> BILFunction:
    """消除 nop 指令."""
    func.instructions = [i for i in func.instructions if i.op != "nop"]
    return func


# 内置 pass: 常量折叠
def constant_folding(func: BILFunction) -> BILFunction:
    """折叠 mov reg, imm 后续使用."""
    # 简化: 标记可优化
    for inst in func.instructions:
        if inst.op == "mov" and inst.src.isdigit():
            inst.op = "mov_const"
    return func


__all__ = [
    "BILInstruction",
    "BILFunction",
    "KBFact",
    "BILTranslator",
    "KnowledgeBase",
    "PassPipeline",
    "dead_code_elimination",
    "constant_folding",
]
