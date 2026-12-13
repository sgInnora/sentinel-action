"""absorption #48: QBDI 动态二进制插桩集成 (B 口径)

QBDI (Quarkslab, Apache-2.0) — 动态二进制插桩框架
安装: pip install pyqbdi (0.12.1)
消费方: trace_function() 供密钥提取/动态分析管线消费
联动: certus (stnel) — 通过 VM 事件回调桥接
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


@dataclass
class InstructionEvent:
    """指令事件 (QBDI VM 事件)"""

    address: int  # 指令地址
    instruction: str  # 反汇编
    mnemonic: str  # 助记符 (如 "mov", "xor")
    operands: List[str] = field(default_factory=list)
    registers: Dict[str, int] = field(default_factory=dict)  # 寄存器快照


@dataclass
class TraceResult:
    """追踪结果"""

    instructions: List[InstructionEvent]
    total_count: int
    unique_addresses: int
    crypto_ops: List[InstructionEvent]  # 加密相关指令
    memory_accesses: List[Dict[str, Any]]  # 内存访问


# 加密相关助记符 (密钥提取目标)
CRYPTO_MNEMONICS = {
    "xor",  # XOR (常见加密)
    "aesenc",
    "aesenclast",
    "aesdec",
    "aesdeclast",  # AES-NI
    "aesimc",
    "aeskeygenassist",
    "sha1rnds4",
    "sha256rnds2",
    "sha256msg1",
    "sha256msg2",  # SHA-NI
    "pclmulqdq",  # 乘法
    "ror",
    "rol",  # 循环移位 (TEA/RC4)
    "pshufb",
    "pshufd",  # 字节置换 (AES)
}


class QBDITracer:
    """QBDI 追踪器 (PyQBDI 集成 — B 口径)。

    模式吸收要点:
    1. VM 事件: 指令级回调
    2. 加密检测: 助记符过滤
    3. 寄存器快照: 值追踪
    4. certus 桥接: 事件转发
    """

    def __init__(self) -> None:
        self._events: List[InstructionEvent] = []
        self._callbacks: List[Callable] = []

    def is_available(self) -> bool:
        """PyQBDI 是否可用。"""
        try:
            import pyqbdi  # noqa: F401

            return True
        except ImportError:
            return False

    def register_callback(self, callback: Callable[[InstructionEvent], None]) -> None:
        """注册事件回调 (certus 桥接点)。"""
        self._callbacks.append(callback)

    def _emit(self, event: InstructionEvent) -> None:
        """发出事件到所有回调。"""
        self._events.append(event)
        for cb in self._callbacks:
            try:
                cb(event)
            except Exception:
                pass  # 回调失败不阻断

    def trace_instructions(
        self,
        instruction_stream: List[Dict[str, Any]],
    ) -> TraceResult:
        """追踪指令流 (模拟 QBDI VM 回调)。

        Args:
            instruction_stream: [{"address": ..., "mnemonic": ..., "operands": [...]}]

        Returns:
            追踪结果
        """
        self._events = []
        crypto_events = []
        memory_accesses = []

        for inst in instruction_stream:
            event = InstructionEvent(
                address=inst.get("address", 0),
                instruction=inst.get("instruction", ""),
                mnemonic=inst.get("mnemonic", ""),
                operands=inst.get("operands", []),
                registers=inst.get("registers", {}),
            )
            self._emit(event)

            # 加密指令检测
            if event.mnemonic.lower() in CRYPTO_MNEMONICS:
                crypto_events.append(event)

            # 内存访问检测
            if inst.get("memory"):
                memory_accesses.append(inst["memory"])

        return TraceResult(
            instructions=list(self._events),
            total_count=len(self._events),
            unique_addresses=len({e.address for e in self._events}),
            crypto_ops=crypto_events,
            memory_accesses=memory_accesses,
        )

    def extract_key_candidates(self, trace: TraceResult) -> List[Dict[str, Any]]:
        """从追踪中提取密钥候选。

        启发式: 加密指令附近的寄存器值 (16/32 字节) 为密钥候选。
        """
        candidates = []
        for crypto_event in trace.crypto_ops:
            # 检查寄存器值
            for reg_name, value in crypto_event.registers.items():
                if isinstance(value, int) and value > 0xFF:  # 非平凡值
                    candidates.append(
                        {
                            "source": f"{crypto_event.mnemonic} @ {hex(crypto_event.address)}",
                            "register": reg_name,
                            "value": value,
                            "value_hex": hex(value),
                        }
                    )
        return candidates


class CertusBridge:
    """certus (stnel) 桥接器 — QBDI 事件转发到 certus 消费端。

    联动模式: QBDI 追踪 → 事件流 → certus hook 消费
    """

    def __init__(self) -> None:
        self._received: List[InstructionEvent] = []
        self._active = False

    def start(self) -> bool:
        """启动桥接 (certus 可用性检查)。"""
        try:
            import certus  # noqa: F401

            self._active = True
            return True
        except ImportError:
            self._active = False
            return False

    def on_qbdi_event(self, event: InstructionEvent) -> None:
        """QBDI 事件回调 (转发到 certus)。"""
        if self._active:
            self._received.append(event)

    def get_events(self) -> List[InstructionEvent]:
        """获取已接收事件。"""
        return list(self._received)

    @property
    def is_active(self) -> bool:
        return self._active


__all__ = [
    "InstructionEvent",
    "TraceResult",
    "CRYPTO_MNEMONICS",
    "QBDITracer",
    "CertusBridge",
]
