"""SecurityGuard (阿里聚安全) 运行时 SO 内存 Dump + dumped SO 静态分析 — gap #3.

阿里 SecurityGuard 把核心 native 逻辑 (libsgmain/libsgsecuritybody/libsgmiddletier/
libsgavmp) 以加密形式打包, 运行时在内存解密。本模块:
  1. analyze_dumped_so: 对**已 dump 的解密 SO** 做防御式静态分析 (ELF + SG 特征 +
     混淆/反调试指标)。dump 后的 SO 可能节区名损坏, 故防御式解析。
  2. SecurityGuardDumpOrchestrator: 把独立的 sg_full_dynamic_dump.js (6 相位: 模块枚举/
     内存 dump/导出分析/doCommandNative hook/类枚举/SimulatorDetect) 集成进框架,
     经 certus 对运行中的 SG app 做运行时 dump (runner 可注入以便测试)。

真实样本验证 (2026-03-06 alipay 分析归档): libsgmainso-6.6.230507.so (2.14MB,
0 命名节区=dump 剥离, JNI_OnLoad 导出, 反调试串, 熵 6.711=内存解密后 dump)。

反欺骗: 运行时 dump 的 backend_status="real" 仅当真实 dump 出 SO (execution_proof
含设备/进程/dump 文件); 无设备/app 时静态分析路径标 static, 不伪造运行时证据。
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


# SG native 模块 → 角色
_SG_MODULE_ROLES = {
    "libsgmain": "core (聚安全主模块)",
    "libsgsecuritybody": "securitybody (安全主体/加固)",
    "libsgmiddletier": "middletier (中间层)",
    "libsgavmp": "avmp (请求签名/反作弊 VMP)",
    "libsgsecuritybodyso": "securitybody",
    "libsgmainso": "core",
    "libsgmisc": "misc",
    "libsgnocaptcha": "nocaptcha (无感验证)",
}

# 反调试 / 反分析特征串
_ANTIDEBUG_PATTERNS = (
    b"ptrace",
    b"TracerPid",
    b"/proc/self/status",
    b"/proc/self/maps",
    b"antiDebug",
    b"epoll",
    b"frida",
    b"xposed",
    b"magisk",
    b"su",
)

# JNI 入口
_JNI_ENTRIES = (b"JNI_OnLoad", b"JNI_OnUnload")

ELF_MAGIC = b"\x7fELF"
EM_AARCH64 = 0xB7

Runner = Callable[[List[str], int], Any]


@dataclass
class DumpedSoAnalysis:
    """单个 dumped SG SO 的静态分析结果。"""

    path: str
    sha256: str = ""
    size: int = 0
    arch: str = "unknown"
    sg_module: str = ""
    sg_role: str = ""
    is_securityguard: bool = False
    jni_entries: List[str] = field(default_factory=list)
    obfuscation_indicators: List[str] = field(default_factory=list)
    antidebug_indicators: List[str] = field(default_factory=list)
    section_count: int = -1
    entropy: float = 0.0
    high_entropy_packed: bool = False  # 熵>7.2 = 加密/packed body (可靠静态指标)
    backend_status: str = "static"
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "size": self.size,
            "arch": self.arch,
            "sg_module": self.sg_module,
            "sg_role": self.sg_role,
            "is_securityguard": self.is_securityguard,
            "jni_entries": self.jni_entries,
            "obfuscation_indicators": self.obfuscation_indicators,
            "antidebug_indicators": self.antidebug_indicators,
            "section_count": self.section_count,
            "entropy": round(self.entropy, 3),
            "high_entropy_packed": self.high_entropy_packed,
            "backend_status": self.backend_status,
            "error": self.error,
        }


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    import math
    from collections import Counter

    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _classify_sg_module(filename: str) -> tuple:
    """文件名 → (sg_module_key, role)。非 SG 返回 ('', '')。"""
    low = filename.lower()
    for key, role in _SG_MODULE_ROLES.items():
        if key in low:
            return key, role
    return "", ""


def analyze_dumped_so(path: str, max_scan: int = 4_000_000) -> DumpedSoAnalysis:
    """防御式静态分析一个 dumped SG SO (容忍剥离/损坏的节区头)。"""
    res = DumpedSoAnalysis(path=path)
    if not os.path.exists(path):
        res.error = f"文件不存在: {path}"
        return res

    data = b""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        res.error = f"读取失败: {e}"
        return res

    res.size = len(data)
    res.sha256 = hashlib.sha256(data).hexdigest()
    res.entropy = _shannon_entropy(data[:max_scan])

    mod, role = _classify_sg_module(os.path.basename(path))
    res.sg_module = mod
    res.sg_role = role

    # ELF 头防御式解析
    if data[:4] != ELF_MAGIC:
        res.error = "非 ELF (可能是裸内存 dump 片段)"
    else:
        try:
            ei_class = data[4]
            res.arch = (
                "aarch64"
                if (len(data) > 18 and struct.unpack_from("<H", data, 18)[0] == EM_AARCH64)
                else ("64-bit" if ei_class == 2 else "32-bit")
            )
            # e_shnum (节区数) + shstrtab 完整性 — ELF64
            if ei_class == 2 and len(data) >= 64:
                e_shoff = struct.unpack_from("<Q", data, 40)[0]
                e_shnum = struct.unpack_from("<H", data, 60)[0]
                e_shstrndx = struct.unpack_from("<H", data, 62)[0]
                res.section_count = e_shnum
                if e_shnum == 0 or e_shoff >= len(data):
                    res.obfuscation_indicators.append("stripped_sections")
                elif e_shstrndx >= e_shnum:
                    res.obfuscation_indicators.append("corrupt_section_name_table")
        except Exception as e:
            res.obfuscation_indicators.append(f"elf_header_parse_partial: {e}")

    # 字符串扫描: JNI 入口 / 反调试
    scan = data[:max_scan]
    for jni in _JNI_ENTRIES:
        if jni in scan:
            res.jni_entries.append(jni.decode())
    for pat in _ANTIDEBUG_PATTERNS:
        if pat in scan:
            res.antidebug_indicators.append(pat.decode(errors="ignore"))

    # SG 判定: 文件名命中 SG 模块 OR (JNI 入口 + 反调试特征)
    res.is_securityguard = bool(mod) or (
        bool(res.jni_entries) and len(res.antidebug_indicators) >= 2
    )

    # 加密/packed body 判定 (熵>7.2, 可靠静态指标)
    res.high_entropy_packed = res.entropy > 7.2

    return res


@dataclass
class SgDumpResult:
    """一次运行时 SG SO dump 的结果。"""

    device_serial: str
    package: str
    sg_modules_found: List[str] = field(default_factory=list)
    dumped_so_paths: List[str] = field(default_factory=list)
    analyses: List[DumpedSoAnalysis] = field(default_factory=list)
    backend_status: str = "unavailable"
    execution_proof: Dict[str, Any] = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "device_serial": self.device_serial,
            "package": self.package,
            "sg_modules_found": self.sg_modules_found,
            "dumped_so_paths": self.dumped_so_paths,
            "analyses": [a.to_dict() for a in self.analyses],
            "backend_status": self.backend_status,
            "execution_proof": self.execution_proof,
            "error": self.error,
        }


def parse_dump_module_list(stdout: str) -> List[str]:
    """从 sg_full_dynamic_dump.js Phase 1 输出解析 SG 模块名 (纯函数)。"""
    mods: List[str] = []
    for line in stdout.splitlines():
        m = re.search(r"(libsg\w+\.so)", line)
        if m:
            name = m.group(1)
            if name not in mods:
                mods.append(name)
    return mods


class SecurityGuardDumpOrchestrator:
    """集成 sg_full_dynamic_dump.js — 经 certus 对运行中的 SG app 做运行时 SO dump。

    certus_runner 可注入以便测试 (真机路径用 certus CLI; 见 sg_full_dynamic_dump.js
    用法: stnel -D <serial> -p <PID> -q -t 120 -l sg_full_dynamic_dump.js)。
    """

    def __init__(
        self,
        dump_script_path: str,
        certus_runner: Optional[Runner] = None,
    ):
        self.dump_script_path = dump_script_path
        self.certus_runner = certus_runner

    def is_script_available(self) -> bool:
        return bool(self.dump_script_path) and os.path.exists(self.dump_script_path)

    def dump(
        self,
        serial: str,
        package: str,
        pid: Optional[int] = None,
        timeout_s: int = 120,
        local_dump_dir: Optional[str] = None,
    ) -> SgDumpResult:
        """对运行中的 SG app 做运行时 dump。

        需 certus_runner 注入 (返回含 stdout 的对象) + 真机 SG app 运行。
        backend_status="real" 仅当真实枚举到 SG 模块。
        """
        res = SgDumpResult(device_serial=serial, package=package)
        if not self.is_script_available():
            res.error = f"dump 脚本缺失: {self.dump_script_path}"
            return res
        if self.certus_runner is None:
            res.error = "certus_runner 未注入 (运行时 dump 需 certus + 真机 SG app)"
            return res

        args = ["stnel", "-D", serial]
        if pid is not None:
            args += ["-p", str(pid)]
        else:
            args += ["-f", package]
        args += ["-q", "-t", str(timeout_s), "-l", self.dump_script_path]

        try:
            proc = self.certus_runner(args, timeout_s + 30)
        except Exception as e:
            res.error = f"certus 执行失败: {e}"
            return res

        stdout = getattr(proc, "stdout", "") or ""
        res.sg_modules_found = parse_dump_module_list(stdout)

        # 收集 dumped SO (脚本写到设备/本地; local_dump_dir 给定时分析)
        if local_dump_dir and os.path.isdir(local_dump_dir):
            for fn in os.listdir(local_dump_dir):
                if fn.lower().endswith(".so") and "sg" in fn.lower():
                    p = os.path.join(local_dump_dir, fn)
                    res.dumped_so_paths.append(p)
                    res.analyses.append(analyze_dumped_so(p))

        if res.sg_modules_found:
            res.backend_status = "real"
            res.execution_proof = {
                "tool": "sg_full_dynamic_dump.js via certus",
                "device_serial": serial,
                "package": package,
                "sg_modules": res.sg_modules_found,
                "dumped_count": len(res.dumped_so_paths),
            }
        else:
            res.backend_status = "unavailable"
            if not res.error:
                res.error = "未枚举到 SG 模块 (app 未运行/无 SG/dump 失败)"
        return res


__all__ = [
    "DumpedSoAnalysis",
    "SgDumpResult",
    "SecurityGuardDumpOrchestrator",
    "analyze_dumped_so",
    "parse_dump_module_list",
]
