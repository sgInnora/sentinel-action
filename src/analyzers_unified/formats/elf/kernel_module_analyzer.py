#!/usr/bin/env python3
"""
Linux 内核模块 (.ko) 分析器
============================

分析 Linux 内核模块的安全属性。

分析能力:
- .modinfo 段解析 (license/author/description/vermagic/depends)
- 内核符号检测 (module_init/module_exit/EXPORT_SYMBOL)
- 可疑内核钩子检测 (syscall table/netfilter/kprobe/ftrace)
- GPL/许可证合规检测
- 内核模块签名验证
- 危险内核API使用检测
"""

import logging
import re
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ─── 数据模型 ─────────────────────────────────────────────────────


@dataclass
class ModInfo:
    """模块元数据"""

    license: str = ""
    author: str = ""
    description: str = ""
    version: str = ""
    vermagic: str = ""
    depends: List[str] = field(default_factory=list)
    alias: List[str] = field(default_factory=list)
    srcversion: str = ""
    retpoline: bool = False
    intree: bool = False
    name: str = ""
    all_fields: Dict[str, str] = field(default_factory=dict)


@dataclass
class KernelSymbol:
    """内核符号"""

    name: str
    type: str = ""  # init/exit/export/import
    is_gpl: bool = False
    is_dangerous: bool = False


@dataclass
class SuspiciousHook:
    """可疑内核钩子"""

    name: str
    category: str  # syscall_table/netfilter/kprobe/ftrace/vfs
    risk: str  # low/medium/high/critical
    description: str
    evidence: str = ""


@dataclass
class KernelModuleAnalysis:
    """内核模块分析结果"""

    is_kernel_module: bool = False
    modinfo: ModInfo = field(default_factory=ModInfo)
    symbols: List[KernelSymbol] = field(default_factory=list)
    hooks: List[SuspiciousHook] = field(default_factory=list)
    is_signed: bool = False
    is_gpl: bool = False
    is_tainted: bool = False
    risk_score: float = 0.0
    warnings: List[str] = field(default_factory=list)


# ─── 检测模式 ─────────────────────────────────────────────────────

GPL_LICENSES = {
    "GPL",
    "GPL v2",
    "GPLv2",
    "GPL and additional rights",
    "Dual MIT/GPL",
    "Dual BSD/GPL",
    "Dual MPL/GPL",
}

PROPRIETARY_LICENSES = {
    "Proprietary",
    "proprietary",
    "",
}

# 危险内核 API
DANGEROUS_KERNEL_APIS: Dict[str, Tuple[str, str]] = {
    # (category, risk)
    "sys_call_table": ("syscall_table", "critical"),
    "ia32_sys_call_table": ("syscall_table", "critical"),
    "change_page_attr": ("memory", "critical"),
    "set_memory_rw": ("memory", "critical"),
    "set_memory_x": ("memory", "high"),
    "lookup_address": ("memory", "high"),
    "kallsyms_lookup_name": ("symbol_resolution", "high"),
    "kprobe_register": ("kprobe", "high"),
    "register_kprobe": ("kprobe", "high"),
    "register_kretprobe": ("kprobe", "high"),
    "ftrace_set_filter": ("ftrace", "high"),
    "register_ftrace_function": ("ftrace", "high"),
    "nf_register_hook": ("netfilter", "high"),
    "nf_register_net_hook": ("netfilter", "high"),
    "nf_register_net_hooks": ("netfilter", "high"),
    "register_netfilter_hooks": ("netfilter", "high"),
    "register_filesystem": ("vfs", "medium"),
    "security_add_hooks": ("lsm", "critical"),
    "register_security": ("lsm", "critical"),
    "copy_from_user": ("data_transfer", "low"),
    "copy_to_user": ("data_transfer", "low"),
    "__vmalloc": ("memory", "medium"),
    "vmalloc_exec": ("memory", "critical"),
    "filp_open": ("file_ops", "medium"),
    "kernel_read": ("file_ops", "medium"),
    "kernel_write": ("file_ops", "high"),
    "call_usermodehelper": ("usermode", "critical"),
    "create_proc_entry": ("proc", "medium"),
    "proc_create": ("proc", "low"),
    "register_chrdev": ("device", "medium"),
    "alloc_chrdev_region": ("device", "low"),
    "cdev_add": ("device", "low"),
    "hide_module": ("rootkit", "critical"),
    "list_del": ("rootkit", "high"),  # 常见 rootkit 技术
}

# 已知可疑内核钩子模式
HOOK_PATTERNS: List[Dict[str, Any]] = [
    {
        "pattern": r"sys_call_table|ia32_sys_call_table",
        "category": "syscall_table",
        "risk": "critical",
        "description": "Syscall table 修改 - 可能为 rootkit",
    },
    {
        "pattern": r"nf_register.*hook|netfilter",
        "category": "netfilter",
        "risk": "high",
        "description": "Netfilter hook 注册 - 网络流量拦截",
    },
    {
        "pattern": r"register_kprobe|register_kretprobe|kprobe",
        "category": "kprobe",
        "risk": "high",
        "description": "Kprobe 注册 - 内核函数探测",
    },
    {
        "pattern": r"register_ftrace|ftrace_set_filter",
        "category": "ftrace",
        "risk": "high",
        "description": "Ftrace hook 注册 - 内核函数跟踪/拦截",
    },
    {
        "pattern": r"security_add_hooks|register_security",
        "category": "lsm",
        "risk": "critical",
        "description": "LSM hook 注册 - 安全模块级别控制",
    },
    {
        "pattern": r"call_usermodehelper",
        "category": "usermode",
        "risk": "critical",
        "description": "从内核执行用户态程序",
    },
    {
        "pattern": r"hide_module|list_del.*THIS_MODULE",
        "category": "rootkit",
        "risk": "critical",
        "description": "模块隐藏 - rootkit 行为",
    },
]

# 内核模块签名 magic
MODULE_SIG_STRING = b"~Module signature appended~\n"


# ─── 分析引擎 ─────────────────────────────────────────────────────


class KernelModuleAnalyzer:
    """Linux 内核模块分析器"""

    def __init__(self) -> None:
        self._data: bytes = b""
        self._strings: List[str] = []

    def analyze(self, data: bytes) -> KernelModuleAnalysis:
        """分析内核模块

        Args:
            data: .ko 文件的完整二进制数据

        Returns:
            分析结果
        """
        self._data = data
        result = KernelModuleAnalysis()

        # 验证是否为 ELF
        if not data or data[:4] != b"\x7fELF":
            return result

        # 检查是否为可重定位文件 (ET_REL = 1)
        if len(data) >= 18:
            e_type = struct.unpack_from("<H", data, 16)[0]
            if e_type == 1:  # ET_REL
                result.is_kernel_module = True

        # 提取字符串
        self._strings = self._extract_strings(data)

        # 解析 .modinfo
        modinfo_data = self._find_modinfo_section(data)
        if modinfo_data:
            result.modinfo = self._parse_modinfo(modinfo_data)
            result.is_kernel_module = True

        # 检查签名
        result.is_signed = self._check_signature(data)

        # 检查 GPL 合规
        result.is_gpl = result.modinfo.license in GPL_LICENSES
        result.is_tainted = result.modinfo.license in PROPRIETARY_LICENSES

        # 分析符号
        result.symbols = self._analyze_symbols()

        # 检测可疑钩子
        result.hooks = self._detect_hooks()

        # 生成警告
        result.warnings = self._generate_warnings(result)

        # 计算风险分数
        result.risk_score = self._calculate_risk(result)

        return result

    def analyze_file(self, file_path: str) -> KernelModuleAnalysis:
        """分析内核模块文件"""
        try:
            with open(file_path, "rb") as f:
                data = f.read()
            return self.analyze(data)
        except Exception as e:
            logger.error(f"读取文件失败: {e}")
            return KernelModuleAnalysis()

    def get_summary(self, result: KernelModuleAnalysis) -> Dict[str, Any]:
        """获取分析摘要"""
        return {
            "is_kernel_module": result.is_kernel_module,
            "name": result.modinfo.name,
            "license": result.modinfo.license,
            "is_gpl": result.is_gpl,
            "is_signed": result.is_signed,
            "is_tainted": result.is_tainted,
            "vermagic": result.modinfo.vermagic,
            "depends": result.modinfo.depends,
            "symbols_count": len(result.symbols),
            "hooks_count": len(result.hooks),
            "warnings_count": len(result.warnings),
            "risk_score": round(result.risk_score, 2),
            "hooks": [
                {
                    "name": h.name,
                    "category": h.category,
                    "risk": h.risk,
                }
                for h in result.hooks
            ],
        }

    # ─── 内部方法 ──────────────────────────────────────────────

    def _find_modinfo_section(self, data: bytes) -> Optional[bytes]:
        """查找 .modinfo 段"""
        # ELF 段头表查找
        if len(data) < 64:
            return None

        ei_class = data[4]
        if ei_class == 1:  # 32-bit
            e_shoff = struct.unpack_from("<I", data, 32)[0]
            e_shentsize = struct.unpack_from("<H", data, 46)[0]
            e_shnum = struct.unpack_from("<H", data, 48)[0]
            e_shstrndx = struct.unpack_from("<H", data, 50)[0]
        elif ei_class == 2:  # 64-bit
            e_shoff = struct.unpack_from("<Q", data, 40)[0]
            e_shentsize = struct.unpack_from("<H", data, 58)[0]
            e_shnum = struct.unpack_from("<H", data, 60)[0]
            e_shstrndx = struct.unpack_from("<H", data, 62)[0]
        else:
            return None

        if e_shoff == 0 or e_shnum == 0:
            return None

        # 获取段名字符串表
        if e_shstrndx >= e_shnum:
            return None

        if ei_class == 1:
            strtab_off = struct.unpack_from("<I", data, e_shoff + e_shstrndx * e_shentsize + 16)[0]
            strtab_sz = struct.unpack_from("<I", data, e_shoff + e_shstrndx * e_shentsize + 20)[0]
        else:
            strtab_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
            strtab_sz = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 32)[0]

        if strtab_off + strtab_sz > len(data):
            return None

        strtab = data[strtab_off : strtab_off + strtab_sz]

        # 遍历段查找 .modinfo
        for i in range(e_shnum):
            sh_offset = e_shoff + i * e_shentsize
            if sh_offset + e_shentsize > len(data):
                break

            if ei_class == 1:
                sh_name = struct.unpack_from("<I", data, sh_offset)[0]
                sh_off = struct.unpack_from("<I", data, sh_offset + 16)[0]
                sh_size = struct.unpack_from("<I", data, sh_offset + 20)[0]
            else:
                sh_name = struct.unpack_from("<I", data, sh_offset)[0]
                sh_off = struct.unpack_from("<Q", data, sh_offset + 24)[0]
                sh_size = struct.unpack_from("<Q", data, sh_offset + 32)[0]

            if sh_name < len(strtab):
                name_end = (
                    strtab.index(b"\x00", sh_name) if b"\x00" in strtab[sh_name:] else len(strtab)
                )
                section_name = strtab[sh_name:name_end].decode("ascii", errors="ignore")

                if section_name == ".modinfo":
                    if sh_off + sh_size <= len(data):
                        return data[sh_off : sh_off + sh_size]

        # Fallback: 在数据中搜索 modinfo 标记
        for marker in [b"license=", b"vermagic=", b"author="]:
            idx = data.find(marker)
            if idx >= 0:
                # 回溯到段开始并截取合理范围
                start = max(0, idx - 512)
                end = min(len(data), idx + 4096)
                return data[start:end]

        return None

    def _parse_modinfo(self, modinfo_data: bytes) -> ModInfo:
        """解析 .modinfo 段"""
        info = ModInfo()

        # modinfo 是以 null 结尾的 key=value 对
        entries = modinfo_data.split(b"\x00")
        for entry in entries:
            try:
                text = entry.decode("ascii", errors="ignore").strip()
            except Exception:
                continue

            if "=" not in text:
                continue

            key, _, value = text.partition("=")
            key = key.strip()
            value = value.strip()

            info.all_fields[key] = value

            if key == "license":
                info.license = value
            elif key == "author":
                info.author = value
            elif key == "description":
                info.description = value
            elif key == "version":
                info.version = value
            elif key == "vermagic":
                info.vermagic = value
            elif key == "depends":
                info.depends = [d.strip() for d in value.split(",") if d.strip()]
            elif key == "alias":
                info.alias.append(value)
            elif key == "srcversion":
                info.srcversion = value
            elif key == "retpoline":
                info.retpoline = value == "Y"
            elif key == "intree":
                info.intree = value == "Y"
            elif key == "name":
                info.name = value

        return info

    def _check_signature(self, data: bytes) -> bool:
        """检查模块签名"""
        return (
            data.rstrip(b"\x00").endswith(MODULE_SIG_STRING.rstrip(b"\n"))
            or MODULE_SIG_STRING in data
        )

    def _analyze_symbols(self) -> List[KernelSymbol]:
        """分析内核符号"""
        symbols = []
        seen = set()

        for s in self._strings:
            # 检测 module_init/module_exit
            if s.startswith("init_module") or s.startswith("cleanup_module"):
                if s not in seen:
                    symbols.append(KernelSymbol(name=s, type="init" if "init" in s else "exit"))
                    seen.add(s)

            # 检测 EXPORT_SYMBOL
            if s.startswith("__ksymtab_") or s.startswith("__kstrtab_"):
                clean = s.replace("__ksymtab_", "").replace("__kstrtab_", "")
                if clean not in seen:
                    is_gpl = "_gpl" in s
                    symbols.append(
                        KernelSymbol(
                            name=clean,
                            type="export",
                            is_gpl=is_gpl,
                        )
                    )
                    seen.add(clean)

            # 检测危险 API
            if s in DANGEROUS_KERNEL_APIS:
                if s not in seen:
                    cat, risk = DANGEROUS_KERNEL_APIS[s]
                    symbols.append(
                        KernelSymbol(
                            name=s,
                            type="import",
                            is_dangerous=True,
                        )
                    )
                    seen.add(s)

        return symbols

    def _detect_hooks(self) -> List[SuspiciousHook]:
        """检测可疑内核钩子"""
        hooks = []
        combined = " ".join(self._strings)

        for pattern_def in HOOK_PATTERNS:
            matches = re.findall(pattern_def["pattern"], combined, re.IGNORECASE)
            if matches:
                hooks.append(
                    SuspiciousHook(
                        name=pattern_def["pattern"].split("|")[0],
                        category=pattern_def["category"],
                        risk=pattern_def["risk"],
                        description=pattern_def["description"],
                        evidence=f"匹配: {matches[0]}",
                    )
                )

        return hooks

    def _generate_warnings(self, result: KernelModuleAnalysis) -> List[str]:
        """生成安全警告"""
        warnings = []

        if result.is_tainted:
            warnings.append("模块使用非GPL许可证，将导致内核 taint")

        if not result.is_signed:
            warnings.append("模块未签名，可能被篡改")

        for hook in result.hooks:
            if hook.risk == "critical":
                warnings.append(f"检测到高危内核钩子: {hook.description}")

        dangerous_count = sum(1 for s in result.symbols if s.is_dangerous)
        if dangerous_count > 5:
            warnings.append(f"使用了 {dangerous_count} 个危险内核API")

        if not result.modinfo.vermagic:
            warnings.append("缺少 vermagic 信息")

        return warnings

    def _calculate_risk(self, result: KernelModuleAnalysis) -> float:
        """计算风险分数 (0.0-10.0)"""
        score = 0.0

        # 钩子风险
        risk_weights = {"critical": 3.0, "high": 2.0, "medium": 1.0, "low": 0.5}
        for hook in result.hooks:
            score += risk_weights.get(hook.risk, 0)

        # 危险符号
        for sym in result.symbols:
            if sym.is_dangerous:
                score += 0.5

        # 未签名
        if not result.is_signed:
            score += 1.0

        # 非 GPL
        if result.is_tainted:
            score += 1.0

        return min(10.0, score)

    @staticmethod
    def _extract_strings(data: bytes, min_length: int = 4) -> List[str]:
        """从二进制数据中提取 ASCII 字符串"""
        strings = []
        current = []
        for byte in data:
            if 32 <= byte < 127:
                current.append(chr(byte))
            else:
                if len(current) >= min_length:
                    strings.append("".join(current))
                current = []
        if len(current) >= min_length:
            strings.append("".join(current))
        return strings
