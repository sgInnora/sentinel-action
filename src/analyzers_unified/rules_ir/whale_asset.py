"""absorption #22: Whale Hooking JNI Trampoline 模式吸收 (B 口径)

Whale Hooking (直取待验) — JNI trampoline + Hidden API 绕过
模式吸收: JNI 函数表 hook + trampoline 生成 + Hidden API 策略
消费方: hook_jni_function() 供 native 层分析管线消费
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple


@dataclass
class JNIFunctionEntry:
    """JNI 函数表条目 (JNINativeInterface 结构)"""

    index: int  # 函数表索引 (如 169 = RegisterNatives)
    name: str  # 函数名
    signature: str  # JNI 签名 (如 "(Ljava/lang/Class;[LNativeMethod;)I")
    description: str = ""


# 常用 JNI 函数 (JNINativeInterface 索引)
JNI_FUNCTIONS: List[JNIFunctionEntry] = [
    JNIFunctionEntry(4, "GetVersion", "()I", "JNI version"),
    JNIFunctionEntry(
        5, "DefineClass", "(Ljava/lang/String;Ljava/lang/ClassLoader;[B)Ljava/lang/Class;"
    ),
    JNIFunctionEntry(6, "FindClass", "(Ljava/lang/String;)Ljava/lang/Class;", "Class lookup"),
    JNIFunctionEntry(26, "GetSuperclass", "(Ljava/lang/Class;)Ljava/lang/Class;"),
    JNIFunctionEntry(31, "Throw", "(Ljava/lang/Throwable;)I", "Exception throw"),
    JNIFunctionEntry(
        113, "NewStringUTF", "(Ljava/lang/String;)Ljava/lang/String;", "String creation"
    ),
    JNIFunctionEntry(
        169, "RegisterNatives", "(Ljava/lang/Class;[LNativeMethod;I)I", "Native method registration"
    ),
    JNIFunctionEntry(170, "UnregisterNatives", "(Ljava/lang/Class;)I"),
    JNIFunctionEntry(171, "MonitorEnter", "(Ljava/lang/Object;)I"),
    JNIFunctionEntry(172, "MonitorExit", "(Ljava/lang/Object;)I"),
    JNIFunctionEntry(
        217, "GetDirectBufferAddress", "(Ljava/lang/Object;)J", "Direct buffer access"
    ),
]


@dataclass
class TrampolineTemplate:
    """trampoline 模板 (arm64)"""

    name: str
    instructions: List[int]  # ARM64 指令序列
    description: str


# ARM64 trampoline 模式 (简化示意)
TRAMPOLINE_PATTERNS: List[TrampolineTemplate] = [
    TrampolineTemplate(
        name="save_registers",
        instructions=[0xA9BF7BFD, 0xA9BF77F6],  # stp x29, x30; stp x22, x23
        description="Save callee-saved registers",
    ),
    TrampolineTemplate(
        name="load_hook_addr",
        instructions=[0x580000A0],  # ldr x0, [pc, #offset]
        description="Load hook function address",
    ),
    TrampolineTemplate(
        name="call_hook",
        instructions=[0xD63F0000],  # blr x0
        description="Branch to hook function",
    ),
    TrampolineTemplate(
        name="restore_registers",
        instructions=[0xA8C177F6, 0xA8C17BFD],  # ldp x22, x23; ldp x29, x30
        description="Restore callee-saved registers",
    ),
    TrampolineTemplate(
        name="jump_original",
        instructions=[0x14000000],  # b <original>
        description="Jump to original function",
    ),
]


class HiddenAPIPolicy:
    """Hidden API 访问策略 (Whale 模式)。

    Android P+ 限制非 SDK 接口访问, Whale 通过反射绕过。
    """

    # Hidden API 级别
    WHITELIST = "whitelist"  # 允许
    GREYLIST = "greylist"  # 警告但允许
    GREYLIST_MAX_O = "greylist-max-o"  # 仅 O 以下
    BLACKLIST = "blacklist"  # 禁止

    def __init__(self) -> None:
        self._bypassed: Dict[str, str] = {}  # method → policy

    def check_access(self, method_signature: str) -> str:
        """检查方法签名是否为 hidden API。"""
        # 常见 hidden API 模式
        hidden_patterns = [
            "android.os.SystemProperties",
            "android.app.ActivityThread",
            "android.view.IWindowManager",
            "libcore.io.",
            "com.android.internal.",
        ]
        for pattern in hidden_patterns:
            if pattern in method_signature:
                return self.GREYLIST
        return self.WHITELIST

    def bypass(self, method_signature: str) -> bool:
        """绕过 hidden API 限制 (记录 bypass)。"""
        policy = self.check_access(method_signature)
        if policy != self.WHITELIST:
            self._bypassed[method_signature] = policy
            return True
        return False

    def get_bypassed(self) -> Dict[str, str]:
        """获取已 bypass 的方法。"""
        return dict(self._bypassed)


class JNITrampolineBuilder:
    """JNI trampoline 构建器 (Whale 模式 — clean-room 实现)。

    模式吸收要点:
    1. JNI 函数表 hook: 通过索引定位函数
    2. trampoline 生成: 保存寄存器→调用 hook→恢复→跳原函数
    3. Hidden API 绕过: 策略检查+bypass 记录
    """

    def __init__(self) -> None:
        self._hooks: Dict[int, Callable] = {}  # JNI index → hook function
        self._trampolines: Dict[int, List[int]] = {}  # JNI index → instructions

    def hook_jni_function(self, jni_index: int, hook_func: Callable) -> bool:
        """hook JNI 函数表条目。"""
        # 验证索引有效
        valid_indices = {f.index for f in JNI_FUNCTIONS}
        if jni_index not in valid_indices:
            return False

        self._hooks[jni_index] = hook_func
        # 生成 trampoline
        self._trampolines[jni_index] = self._build_trampoline()
        return True

    def _build_trampoline(self) -> List[int]:
        """构建标准 trampoline 指令序列。"""
        instructions = []
        for template in TRAMPOLINE_PATTERNS:
            instructions.extend(template.instructions)
        return instructions

    def get_trampoline(self, jni_index: int) -> Optional[List[int]]:
        """获取指定函数的 trampoline。"""
        return self._trampolines.get(jni_index)

    def invoke_hook(self, jni_index: int, *args: Any) -> Any:
        """调用 hook (模拟 trampoline 执行)。"""
        hook = self._hooks.get(jni_index)
        if hook is None:
            return None
        return hook(*args)

    def get_hooked_functions(self) -> List[int]:
        """获取已 hook 的函数索引。"""
        return list(self._hooks.keys())

    def get_function_info(self, jni_index: int) -> Optional[JNIFunctionEntry]:
        """获取函数信息。"""
        for f in JNI_FUNCTIONS:
            if f.index == jni_index:
                return f
        return None


__all__ = [
    "JNIFunctionEntry",
    "JNI_FUNCTIONS",
    "TrampolineTemplate",
    "TRAMPOLINE_PATTERNS",
    "HiddenAPIPolicy",
    "JNITrampolineBuilder",
]
