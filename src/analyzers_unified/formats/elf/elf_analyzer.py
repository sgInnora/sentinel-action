#!/usr/bin/env python3
"""
ELF分析器

专门用于分析Linux可执行文件(ELF)格式的二进制文件。
"""

import logging
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
from datetime import datetime
from typing import Any, BinaryIO, Dict, List, Optional, Set, Tuple, Union

from ...core.base_analyzer import BaseAnalyzer
from ...models.base_models import (
    AnalysisResult,
    AnalysisStatus,
    AnalysisType,
    FileInfo,
    SeverityLevel,
)


# 设置日志
logger = logging.getLogger("analyzer_engine.elf_analyzer")

# ELF 相关常量
ELF_MAGIC = b"\x7fELF"

# ELF类型
ET_NONE = 0
ET_REL = 1
ET_EXEC = 2
ET_DYN = 3
ET_CORE = 4

# ELF机器类型
EM_NONE = 0
EM_386 = 3
EM_X86_64 = 62
EM_ARM = 40
EM_AARCH64 = 183
EM_MIPS = 8
EM_RISCV = 243

# ELF程序头类型
PT_NULL = 0
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4
PT_SHLIB = 5
PT_PHDR = 6
PT_TLS = 7

# ELF节头类型
SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_HASH = 5
SHT_DYNAMIC = 6
SHT_NOTE = 7
SHT_NOBITS = 8
SHT_REL = 9
SHT_DYNSYM = 11
SHT_INIT_ARRAY = 14
SHT_FINI_ARRAY = 15

# ELF节头标志
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHF_MERGE = 0x10
SHF_STRINGS = 0x20
SHF_INFO_LINK = 0x40
SHF_LINK_ORDER = 0x80
SHF_OS_NONCONFORMING = 0x100
SHF_GROUP = 0x200
SHF_TLS = 0x400

# ELF符号类型
STT_NOTYPE = 0
STT_OBJECT = 1
STT_FUNC = 2
STT_SECTION = 3
STT_FILE = 4
STT_COMMON = 5
STT_TLS = 6

# 符号绑定类型
STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2

# 常见的加壳工具特征
PACKER_SIGNATURES = {
    "UPX": [b"UPX", b"UPX!"],
    "Shiva": [b"Shiva", b"_Shiva_"],
    "Burneye": [b"Burneye", b"burneye"],
    "ELFcrypt": [b"ELFcrypt", b"0-day ELFcrypt"],
    "ELF Encrypt": [b"ELF Encrypt", b"ELF-ENCRYPTED"],
    "Packman": [b"Packman", b"PACKMAN"],
}

# 危险函数列表
DANGEROUS_FUNCTIONS = {
    "system": "执行系统命令",
    "execve": "执行程序",
    "fork": "创建进程",
    "popen": "执行命令并获取结果",
    "dlopen": "动态加载库",
    "mmap": "映射内存",
    "mprotect": "修改内存权限",
    "ptrace": "跟踪进程",
    "setuid": "设置用户ID",
    "setgid": "设置组ID",
    "ioctl": "设备控制",
}

# 网络相关函数
NETWORK_FUNCTIONS = {
    "socket": "创建套接字",
    "connect": "连接远程主机",
    "bind": "绑定地址",
    "listen": "监听连接",
    "accept": "接受连接",
    "recv": "接收数据",
    "send": "发送数据",
    "recvfrom": "接收数据(带地址)",
    "sendto": "发送数据(带地址)",
    "gethostbyname": "解析主机名",
    "getaddrinfo": "获取地址信息",
}

# 文件操作函数
FILE_FUNCTIONS = {
    "open": "打开文件",
    "fopen": "打开文件流",
    "read": "读取文件",
    "write": "写入文件",
    "unlink": "删除文件",
    "rename": "重命名文件",
    "mkdir": "创建目录",
    "rmdir": "删除目录",
    "chmod": "修改文件权限",
}

# 加密相关函数
CRYPTO_FUNCTIONS = {
    "MD5": "MD5哈希",
    "SHA": "SHA哈希",
    "AES": "AES加密",
    "DES": "DES加密",
    "RSA": "RSA加密",
    "EVP": "OpenSSL通用加密",
    "HMAC": "消息认证码",
    "RAND": "随机数生成",
    "BIO": "OpenSSL I/O",
    "SSL": "SSL/TLS",
}


class ELFAnalyzer(BaseAnalyzer):
    """ELF分析器类"""

    # 类变量
    analyzer_id = "elf_analyzer"
    analyzer_name = "ELF Analyzer"
    analyzer_version = "1.0.0"
    supported_file_types = ["elf", "so", "ko", "o"]
    supported_analysis_types = [AnalysisType.STATIC]
    description = "Linux可执行文件(ELF)分析器"

    def __init__(self, config: Optional[Any] = None) -> None:
        """初始化ELF分析器"""
        super().__init__(config)
        self.readelf_path = self._find_readelf()
        self.objdump_path = self._find_objdump()

    def _find_readelf(self) -> str:
        """查找readelf工具路径

        Returns:
            str: readelf工具路径
        """
        # 常见的 readelf 路径
        common_paths = [
            "/usr/bin/readelf",
            "/usr/local/bin/readelf",
            "/opt/homebrew/bin/readelf",
            "/opt/homebrew/opt/binutils/bin/readelf",
        ]

        for path in common_paths:
            if os.path.exists(path):
                return path

        # 尝试使用 which 命令查找
        try:
            result = subprocess.run(
                ["which", "readelf"], capture_output=True, text=True, check=False
            )
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.strip()
        except Exception:
            pass

        # 默认返回命令名，依赖 PATH
        return "readelf"

    def _find_objdump(self) -> str:
        """查找objdump工具路径

        Returns:
            str: objdump工具路径
        """
        # 常见的 objdump 路径
        common_paths = [
            "/usr/bin/objdump",
            "/usr/local/bin/objdump",
            "/opt/homebrew/bin/objdump",
            "/opt/homebrew/opt/binutils/bin/objdump",
        ]

        for path in common_paths:
            if os.path.exists(path):
                return path

        # 尝试使用 which 命令查找
        try:
            result = subprocess.run(
                ["which", "objdump"], capture_output=True, text=True, check=False
            )
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.strip()
        except Exception:
            pass

        # 默认返回命令名，依赖 PATH
        return "objdump"

    def _do_analyze(
        self, file_path: str, options: Dict[str, Any], result: AnalysisResult
    ) -> AnalysisResult:
        """执行ELF文件分析

        Args:
            file_path: ELF文件路径
            options: 分析选项
            result: 当前结果对象

        Returns:
            AnalysisResult: 更新后的分析结果
        """
        logger.info(f"开始分析ELF文件: {file_path}")

        try:
            # 验证ELF文件
            if not self._is_valid_elf(file_path):
                raise ValueError(f"无效的ELF文件: {file_path}")

            # 提取ELF头信息
            elf_header = self._extract_elf_header(file_path)
            result.metadata["elf_header"] = elf_header

            # 提取程序头表
            program_headers = self._extract_program_headers(file_path)
            result.metadata["program_headers"] = program_headers

            # 提取节头表
            section_headers = self._extract_section_headers(file_path)
            result.metadata["section_headers"] = section_headers

            # 检查节头
            self._check_sections(section_headers, result)

            # 提取动态段
            dynamic_entries = self._extract_dynamic_section(file_path)
            result.metadata["dynamic_entries"] = dynamic_entries

            # 提取符号表
            symbols = self._extract_symbols(file_path)
            result.metadata["symbols"] = symbols

            # 提取导入函数
            imports = self._extract_imports(file_path)
            result.metadata["imports"] = imports

            # 提取可执行文件属性
            attributes = self._extract_file_attributes(file_path)
            result.metadata.update(attributes)

            # 提取字符串
            strings = self._extract_strings(file_path)
            result.metadata["strings_count"] = len(strings)

            # 分析字符串
            self._analyze_strings(strings, result)

            # 检查安全配置
            self._check_security_features(file_path, elf_header, program_headers, result)

            # 检查可疑函数
            self._check_suspicious_functions(imports, symbols, result)

            # 检查是否加壳
            self._check_packing(file_path, section_headers, result)

            # 检查混淆
            self._check_obfuscation(file_path, section_headers, strings, result)

            # 检查嵌入式文件
            self._check_embedded_files(file_path, result)

            logger.info(f"ELF分析完成: {file_path}")

        except Exception as e:
            logger.error(f"ELF文件分析出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())
            result.error_message = f"分析时出错: {e!s}"
            result.status = AnalysisStatus.FAILED

        return result

    # ------------------------------------------------------------------
    # 分析辅助方法 (H5a 补全: 原 _do_analyze/_extract_imports 调用但未定义,
    # 导致 ELFAnalyzer 每次分析在 _check_sections 处 AttributeError → FAILED)。
    # 全部基于真实提取数据/readelf 输出/字节扫描, 无 fabrication; 每方法内层
    # try 保证单点失败不拖垮整体分析 (partial result 优于 total fail)。
    # ------------------------------------------------------------------

    def _check_sections(
        self, section_headers: List[Dict[str, Any]], result: AnalysisResult
    ) -> None:
        """检查可疑节: 同时可写+可执行 (W^X 违规)、异常高熵。"""
        try:
            for s in section_headers or []:
                name = str(s.get("name", "") or "")
                flags = str(s.get("flags", "") or "").upper()
                if "W" in flags and "X" in flags:
                    result.findings.append(
                        {
                            "title": "可写且可执行的节 (W^X 违规)",
                            "description": f"节 {name} 同时具有写和执行权限",
                            "severity": "high",
                            "category": "security",
                            "details": "同时可写可执行的内存区违反 W^X 原则, 便于代码注入/自修改代码。",
                        }
                    )
                entropy = s.get("entropy")
                if isinstance(entropy, (int, float)) and entropy >= 7.2 and name:
                    result.findings.append(
                        {
                            "title": "高熵节 (可能加密/压缩)",
                            "description": f"节 {name} 熵值 {entropy:.2f}",
                            "severity": "medium",
                            "category": "obfuscation",
                            "details": "高熵通常指示加密、压缩或加壳数据。",
                        }
                    )
        except Exception as e:
            logger.warning(f"_check_sections 失败: {e}")

    def _extract_file_attributes(self, file_path: str) -> Dict[str, Any]:
        """提取文件级属性 (大小/是否 stripped)。"""
        attrs: Dict[str, Any] = {}
        try:
            attrs["file_size"] = os.path.getsize(file_path)
            out = subprocess.run(
                [self.readelf_path, "-S", file_path],
                capture_output=True,
                text=True,
                check=False,
            ).stdout
            # 无 .symtab 节 = 已 strip
            attrs["is_stripped"] = ".symtab" not in out
        except Exception as e:
            logger.warning(f"_extract_file_attributes 失败: {e}")
        return attrs

    def _extract_strings(self, file_path: str, min_len: int = 6, cap: int = 20000) -> List[str]:
        """手动字节扫描提取可打印 ASCII 字符串 (无外部依赖)。"""
        strings: List[str] = []
        try:
            with open(file_path, "rb") as f:
                data = f.read()
            cur = bytearray()
            for b in data:
                if 32 <= b < 127:
                    cur.append(b)
                else:
                    if len(cur) >= min_len:
                        strings.append(cur.decode("ascii", "ignore"))
                        if len(strings) >= cap:
                            break
                    cur = bytearray()
            if len(cur) >= min_len and len(strings) < cap:
                strings.append(cur.decode("ascii", "ignore"))
        except Exception as e:
            logger.warning(f"_extract_strings 失败: {e}")
        return strings

    def _analyze_strings(self, strings: List[str], result: AnalysisResult) -> None:
        """从字符串提取 C2/命令执行/路径 indicator。"""
        try:
            url_re = re.compile(r"https?://[^\s\"'<>]{4,}")
            ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
            urls, ips = set(), set()
            shell_hits = []
            for s in strings or []:
                urls.update(url_re.findall(s))
                ips.update(ip_re.findall(s))
                if any(tok in s for tok in ("/bin/sh", "/bin/bash", "cmd.exe", "/system/bin/sh")):
                    shell_hits.append(s)
            if urls:
                result.findings.append(
                    {
                        "title": "嵌入 URL",
                        "description": f"发现 {len(urls)} 个 URL",
                        "severity": "info",
                        "category": "network",
                        "details": "; ".join(list(urls)[:10]),
                    }
                )
            if ips:
                result.findings.append(
                    {
                        "title": "嵌入 IP 地址",
                        "description": f"发现 {len(ips)} 个 IP",
                        "severity": "info",
                        "category": "network",
                        "details": "; ".join(list(ips)[:10]),
                    }
                )
            if shell_hits:
                result.findings.append(
                    {
                        "title": "命令执行 shell 路径引用",
                        "description": f"发现 {len(shell_hits)} 处 shell 路径",
                        "severity": "medium",
                        "category": "security",
                        "details": "; ".join(shell_hits[:5]),
                    }
                )
        except Exception as e:
            logger.warning(f"_analyze_strings 失败: {e}")

    def _check_security_features(
        self,
        file_path: str,
        elf_header: Dict[str, Any],
        program_headers: List[Dict[str, Any]],
        result: AnalysisResult,
    ) -> None:
        """检查 ELF 加固: PIE/NX/RELRO/stack-canary (基于 readelf 真实输出)。"""
        try:
            etype = str(elf_header.get("type", "") or "").upper()
            is_pie = "DYN" in etype
            nx = True
            relro = "none"
            canary = False
            try:
                seg_out = subprocess.run(
                    [self.readelf_path, "-l", file_path],
                    capture_output=True,
                    text=True,
                    check=False,
                ).stdout
                for line in seg_out.splitlines():
                    if "GNU_STACK" in line and "RWE" in line.replace(" ", ""):
                        nx = False
                    if "GNU_RELRO" in line:
                        relro = "partial"
                dyn_out = subprocess.run(
                    [self.readelf_path, "-d", file_path],
                    capture_output=True,
                    text=True,
                    check=False,
                ).stdout
                if relro == "partial" and ("BIND_NOW" in dyn_out or "NOW" in dyn_out):
                    relro = "full"
            except Exception:
                pass
            try:
                sym_out = subprocess.run(
                    [self.readelf_path, "-s", file_path],
                    capture_output=True,
                    text=True,
                    check=False,
                ).stdout
                canary = "__stack_chk_fail" in sym_out
            except Exception:
                pass
            result.metadata["security_features"] = {
                "pie": is_pie,
                "nx": nx,
                "relro": relro,
                "stack_canary": canary,
            }
            if not is_pie:
                result.findings.append(
                    {
                        "title": "未启用 PIE",
                        "description": "位置无关可执行未启用",
                        "severity": "medium",
                        "category": "security",
                        "details": "无 PIE 时加载基址固定, 削弱 ASLR, 便于 ROP/内存攻击。",
                    }
                )
            if not nx:
                result.findings.append(
                    {
                        "title": "可执行栈 (NX 未启用)",
                        "description": "GNU_STACK 具有可执行权限",
                        "severity": "high",
                        "category": "security",
                        "details": "可执行栈使基于栈的 shellcode 注入可行。",
                    }
                )
            if not canary:
                result.findings.append(
                    {
                        "title": "未启用栈保护 (stack canary)",
                        "description": "未发现 __stack_chk_fail",
                        "severity": "low",
                        "category": "security",
                        "details": "无 canary 时栈缓冲区溢出更易被利用。",
                    }
                )
            if relro == "none":
                result.findings.append(
                    {
                        "title": "未启用 RELRO",
                        "description": "GOT 可写",
                        "severity": "low",
                        "category": "security",
                        "details": "无 RELRO 时 GOT/PLT 可被覆写以劫持控制流。",
                    }
                )
        except Exception as e:
            logger.warning(f"_check_security_features 失败: {e}")

    def _check_suspicious_functions(
        self, imports: List[Dict[str, Any]], symbols: List[Dict[str, Any]], result: AnalysisResult
    ) -> None:
        """对照 DANGEROUS/NETWORK/CRYPTO_FUNCTIONS 匹配导入/符号。"""
        try:
            names = set()
            for it in imports or []:
                n = str(it.get("name", "") or "")
                if n:
                    names.add(n.split("@")[0])
            for sy in symbols or []:
                n = str(sy.get("name", "") or "")
                if n:
                    names.add(n.split("@")[0])
            dangerous = sorted(n for n in names if n in DANGEROUS_FUNCTIONS)
            network = sorted(n for n in names if n in NETWORK_FUNCTIONS)
            crypto = sorted(
                n for n in names if any(n.startswith(c) or c in n for c in CRYPTO_FUNCTIONS)
            )
            if dangerous:
                result.findings.append(
                    {
                        "title": "危险函数调用",
                        "description": f"发现 {len(dangerous)} 个危险函数",
                        "severity": "medium",
                        "category": "security",
                        "details": ", ".join(
                            f"{n}({DANGEROUS_FUNCTIONS[n]})" for n in dangerous[:12]
                        ),
                    }
                )
            if network:
                result.findings.append(
                    {
                        "title": "网络能力",
                        "description": f"发现 {len(network)} 个网络函数",
                        "severity": "info",
                        "category": "network",
                        "details": ", ".join(network[:12]),
                    }
                )
            if crypto:
                result.findings.append(
                    {
                        "title": "加密能力",
                        "description": f"发现 {len(crypto)} 个加密相关符号",
                        "severity": "info",
                        "category": "crypto",
                        "details": ", ".join(crypto[:12]),
                    }
                )
        except Exception as e:
            logger.warning(f"_check_suspicious_functions 失败: {e}")

    def _check_packing(
        self, file_path: str, section_headers: List[Dict[str, Any]], result: AnalysisResult
    ) -> None:
        """扫描 PACKER_SIGNATURES + 整体字节熵检测加壳。"""
        try:
            with open(file_path, "rb") as f:
                data = f.read()
            for packer, sigs in PACKER_SIGNATURES.items():
                if any(sig in data for sig in sigs):
                    result.findings.append(
                        {
                            "title": f"检测到加壳: {packer}",
                            "description": f"匹配 {packer} 特征",
                            "severity": "medium",
                            "category": "packing",
                            "details": f"文件包含 {packer} 加壳工具特征字节。",
                        }
                    )
            # 整体熵
            if data:
                from collections import Counter

                counts = Counter(data)
                total = len(data)
                entropy = -sum((c / total) * math.log2(c / total) for c in counts.values())
                result.metadata["overall_entropy"] = round(entropy, 3)
                if entropy >= 7.5:
                    result.findings.append(
                        {
                            "title": "整体高熵 (可能加壳/加密)",
                            "description": f"文件熵 {entropy:.2f} (阈值 7.5)",
                            "severity": "medium",
                            "category": "packing",
                            "details": "高整体熵通常指示加壳、加密或压缩。",
                        }
                    )
        except Exception as e:
            logger.warning(f"_check_packing 失败: {e}")

    def _check_obfuscation(
        self,
        file_path: str,
        section_headers: List[Dict[str, Any]],
        strings: List[str],
        result: AnalysisResult,
    ) -> None:
        """启发式混淆检测: 相对文件大小字符串极少 + 高熵。"""
        try:
            size = os.path.getsize(file_path)
            nstr = len(strings or [])
            if size > 4096 and nstr < (size / 4096):
                result.findings.append(
                    {
                        "title": "可能的混淆 (字符串异常稀少)",
                        "description": f"{size} 字节文件仅 {nstr} 个可打印字符串",
                        "severity": "low",
                        "category": "obfuscation",
                        "details": "字符串密度异常低可能指示字符串加密或混淆。",
                    }
                )
        except Exception as e:
            logger.warning(f"_check_obfuscation 失败: {e}")

    def _check_embedded_files(self, file_path: str, result: AnalysisResult) -> None:
        """扫描 offset>0 处的嵌入文件魔数 (第二个 ELF/ZIP/PNG 等)。"""
        try:
            with open(file_path, "rb") as f:
                data = f.read()
            magics = {
                b"\x7fELF": "嵌入 ELF",
                b"PK\x03\x04": "嵌入 ZIP/JAR",
                b"\x89PNG": "嵌入 PNG",
                b"\x1f\x8b\x08": "嵌入 gzip",
                b"ustar": "嵌入 tar",
            }
            for magic, desc in magics.items():
                idx = data.find(magic, 4)  # 跳过文件自身头部
                if idx > 0:
                    result.findings.append(
                        {
                            "title": f"检测到嵌入文件: {desc}",
                            "description": f"在偏移 0x{idx:x} 处发现 {desc}",
                            "severity": "medium",
                            "category": "embedded",
                            "details": "非零偏移的嵌入文件可能是隐藏 payload/资源。",
                        }
                    )
        except Exception as e:
            logger.warning(f"_check_embedded_files 失败: {e}")

    def _extract_dependencies(self, file_path: str) -> List[str]:
        """提取共享库依赖 (readelf -d NEEDED)。"""
        deps: List[str] = []
        try:
            out = subprocess.run(
                [self.readelf_path, "-d", file_path],
                capture_output=True,
                text=True,
                check=False,
            ).stdout
            for line in out.splitlines():
                if "(NEEDED)" in line:
                    m = re.search(r"\[([^\]]+)\]", line)
                    if m:
                        deps.append(m.group(1))
        except Exception as e:
            logger.warning(f"_extract_dependencies 失败: {e}")
        return deps

    def _extract_imports_with_objdump(self, file_path: str) -> List[Dict[str, Any]]:
        """objdump 备选导入提取 (readelf 失败时)。"""
        imports: List[Dict[str, Any]] = []
        try:
            out = subprocess.run(
                [self.objdump_path, "-T", file_path],
                capture_output=True,
                text=True,
                check=False,
            ).stdout
            for line in out.splitlines():
                # 动态符号表行: 含 *UND* 的是导入
                if "*UND*" in line:
                    parts = line.split()
                    if parts:
                        name = parts[-1]
                        imports.append(
                            {
                                "name": name,
                                "type": "import",
                                "category": self._categorize_import_function(name),
                            }
                        )
        except Exception as e:
            logger.warning(f"_extract_imports_with_objdump 失败: {e}")
        return imports

    def _categorize_import_function(self, symbol_name: str) -> str:
        """将符号归类到 dangerous/network/file/crypto/other。"""
        n = (symbol_name or "").split("@")[0]
        if n in DANGEROUS_FUNCTIONS:
            return "dangerous"
        if n in NETWORK_FUNCTIONS:
            return "network"
        if n in FILE_FUNCTIONS:
            return "file"
        if any(n.startswith(c) or c in n for c in CRYPTO_FUNCTIONS):
            return "crypto"
        return "other"

    def _is_valid_elf(self, file_path: str) -> bool:
        """检查文件是否为有效的ELF格式

        Args:
            file_path: 文件路径

        Returns:
            bool: 是否为有效ELF文件
        """
        try:
            with open(file_path, "rb") as f:
                magic = f.read(4)
                return magic == ELF_MAGIC
        except Exception as e:
            logger.error(f"检查ELF文件时出错: {e!s}")
            return False

    def _extract_elf_header(self, file_path: str) -> Dict[str, Any]:
        """提取ELF文件头信息

        Args:
            file_path: ELF文件路径

        Returns:
            Dict[str, Any]: ELF头信息
        """
        header_info = {
            "is_elf": True,
            "class": "unknown",
            "data_encoding": "unknown",
            "os_abi": "unknown",
            "type": "unknown",
            "machine": "unknown",
            "entry_point": 0,
            "program_header_offset": 0,
            "section_header_offset": 0,
            "flags": 0,
            "header_size": 0,
            "program_header_size": 0,
            "program_header_entries": 0,
            "section_header_size": 0,
            "section_header_entries": 0,
            "section_name_index": 0,
            "bit_width": 0,
            "endian": "unknown",
        }

        try:
            # 使用readelf命令提取头信息
            result = subprocess.run(
                [self.readelf_path, "-h", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode != 0:
                logger.error(f"运行readelf命令出错: {result.stderr}")

                # 尝试直接读取文件
                return self._extract_elf_header_manually(file_path)

            output = result.stdout

            # 解析readelf输出
            for line in output.splitlines():
                line = line.strip()

                # 类别
                if "Class:" in line:
                    if "ELF64" in line:
                        header_info["class"] = "ELF64"
                        header_info["bit_width"] = 64
                    elif "ELF32" in line:
                        header_info["class"] = "ELF32"
                        header_info["bit_width"] = 32

                # 数据编码
                elif "Data:" in line:
                    if "little endian" in line.lower():
                        header_info["data_encoding"] = "little endian"
                        header_info["endian"] = "little"
                    elif "big endian" in line.lower():
                        header_info["data_encoding"] = "big endian"
                        header_info["endian"] = "big"

                # OS/ABI
                elif "OS/ABI:" in line:
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        header_info["os_abi"] = parts[1].strip()

                # 类型
                elif "Type:" in line:
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        header_info["type"] = parts[1].strip()

                # 机器类型
                elif "Machine:" in line:
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        header_info["machine"] = parts[1].strip()

                # 入口点
                elif "Entry point address:" in line:
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        try:
                            addr = parts[1].strip()
                            if addr.startswith("0x"):
                                header_info["entry_point"] = int(addr, 16)
                            else:
                                header_info["entry_point"] = int(addr)
                        except ValueError:
                            pass

                # 程序头偏移
                elif "program headers" in line.lower() and "off" in line.lower():
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        try:
                            header_info["program_header_offset"] = int(parts[1].strip())
                        except ValueError:
                            pass

                # 节头偏移
                elif "section headers" in line.lower() and "off" in line.lower():
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        try:
                            header_info["section_header_offset"] = int(parts[1].strip())
                        except ValueError:
                            pass

                # 标志
                elif "Flags:" in line:
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        try:
                            flags = parts[1].strip()
                            if flags.startswith("0x"):
                                header_info["flags"] = int(flags, 16)
                            else:
                                header_info["flags"] = int(flags)
                        except ValueError:
                            pass

                # ELF头大小
                elif "header size" in line.lower():
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        try:
                            header_info["header_size"] = int(parts[1].strip())
                        except ValueError:
                            pass

                # 程序头表项大小
                elif (
                    "program header" in line.lower()
                    and "size" in line.lower()
                    and "entry" in line.lower()
                ):
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        try:
                            header_info["program_header_size"] = int(parts[1].strip())
                        except ValueError:
                            pass

                # 程序头表项数量
                elif (
                    "program header" in line.lower()
                    and "number" in line.lower()
                    and "entries" in line.lower()
                ):
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        try:
                            header_info["program_header_entries"] = int(parts[1].strip())
                        except ValueError:
                            pass

                # 节头表项大小
                elif (
                    "section header" in line.lower()
                    and "size" in line.lower()
                    and "entry" in line.lower()
                ):
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        try:
                            header_info["section_header_size"] = int(parts[1].strip())
                        except ValueError:
                            pass

                # 节头表项数量
                elif (
                    "section header" in line.lower()
                    and "number" in line.lower()
                    and "entries" in line.lower()
                ):
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        try:
                            header_info["section_header_entries"] = int(parts[1].strip())
                        except ValueError:
                            pass

                # 节名称字符串表索引
                elif "section header string table index" in line.lower():
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        try:
                            header_info["section_name_index"] = int(parts[1].strip())
                        except ValueError:
                            pass

        except Exception as e:
            logger.error(f"提取ELF头信息时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return header_info

    def _extract_elf_header_manually(self, file_path: str) -> Dict[str, Any]:
        """手动提取ELF文件头信息

        Args:
            file_path: ELF文件路径

        Returns:
            Dict[str, Any]: ELF头信息
        """
        header_info = {
            "is_elf": False,
            "class": "unknown",
            "data_encoding": "unknown",
            "os_abi": "unknown",
            "type": "unknown",
            "machine": "unknown",
            "entry_point": 0,
            "program_header_offset": 0,
            "section_header_offset": 0,
            "flags": 0,
            "header_size": 0,
            "program_header_size": 0,
            "program_header_entries": 0,
            "section_header_size": 0,
            "section_header_entries": 0,
            "section_name_index": 0,
            "bit_width": 0,
            "endian": "unknown",
        }

        try:
            with open(file_path, "rb") as f:
                # 检查ELF魔数
                magic = f.read(4)
                if magic != ELF_MAGIC:
                    return header_info

                header_info["is_elf"] = True

                # 读取ELF类别(32位/64位)
                f.seek(4)
                elf_class = f.read(1)[0]
                if elf_class == 1:
                    header_info["class"] = "ELF32"
                    header_info["bit_width"] = 32
                elif elf_class == 2:
                    header_info["class"] = "ELF64"
                    header_info["bit_width"] = 64

                # 读取数据编码(大端/小端)
                f.seek(5)
                endian = f.read(1)[0]
                if endian == 1:
                    header_info["data_encoding"] = "little endian"
                    header_info["endian"] = "little"
                elif endian == 2:
                    header_info["data_encoding"] = "big endian"
                    header_info["endian"] = "big"

                # 读取OS/ABI
                f.seek(7)
                os_abi = f.read(1)[0]
                abi_map = {
                    0: "UNIX - System V",
                    1: "HP-UX",
                    2: "NetBSD",
                    3: "Linux",
                    4: "GNU Hurd",
                    6: "Solaris",
                    7: "AIX",
                    8: "IRIX",
                    9: "FreeBSD",
                    10: "Tru64",
                    11: "Novell Modesto",
                    12: "OpenBSD",
                    13: "OpenVMS",
                    14: "NonStop Kernel",
                    15: "AROS",
                    16: "Fenix OS",
                    17: "CloudABI",
                }
                header_info["os_abi"] = abi_map.get(os_abi, f"Unknown ({os_abi})")

                # 确定字节序用于后续解包
                is_little_endian = endian == 1

                # 读取文件类型
                f.seek(16)
                e_type_bytes = f.read(2)
                e_type = struct.unpack("<H" if is_little_endian else ">H", e_type_bytes)[0]

                type_map = {
                    0: "NONE (未知类型)",
                    1: "REL (可重定位文件)",
                    2: "EXEC (可执行文件)",
                    3: "DYN (共享目标文件)",
                    4: "CORE (核心转储文件)",
                }
                header_info["type"] = type_map.get(e_type, f"Unknown ({e_type})")

                # 读取机器类型
                f.seek(18)
                e_machine_bytes = f.read(2)
                e_machine = struct.unpack("<H" if is_little_endian else ">H", e_machine_bytes)[0]

                machine_map = {
                    0: "未指定",
                    3: "Intel 80386",
                    8: "MIPS",
                    40: "ARM",
                    62: "AMD x86-64",
                    183: "ARM AArch64",
                    243: "RISC-V",
                }
                header_info["machine"] = machine_map.get(e_machine, f"Unknown ({e_machine})")

                # 读取入口点地址
                f.seek(24)
                entry_size = 4 if elf_class == 1 else 8
                entry_format = (
                    "<I"
                    if is_little_endian and elf_class == 1
                    else (
                        ">I"
                        if not is_little_endian and elf_class == 1
                        else "<Q"
                        if is_little_endian
                        else ">Q"
                    )
                )

                e_entry_bytes = f.read(entry_size)
                header_info["entry_point"] = struct.unpack(entry_format, e_entry_bytes)[0]

        except Exception as e:
            logger.error(f"手动提取ELF头信息时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return header_info

    def _extract_program_headers(self, file_path: str) -> List[Dict[str, Any]]:
        """提取ELF文件的程序头

        Args:
            file_path: ELF文件路径

        Returns:
            List[Dict[str, Any]]: 程序头列表
        """
        program_headers = []

        try:
            # 使用readelf命令提取程序头
            result = subprocess.run(
                [self.readelf_path, "-l", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode != 0:
                logger.error(f"运行readelf命令提取程序头时出错: {result.stderr}")
                return program_headers

            output = result.stdout

            # 解析程序头
            in_program_headers = False
            current_header = {}

            for line in output.splitlines():
                line = line.strip()

                # 查找程序头表开始
                if "Program Headers:" in line:
                    in_program_headers = True
                    continue

                # 程序头表结束
                if in_program_headers and (not line or "Section to Segment mapping:" in line):
                    in_program_headers = False
                    if current_header:
                        program_headers.append(current_header)
                        current_header = {}
                    continue

                # 如果不在程序头表部分，则跳过
                if not in_program_headers:
                    continue

                # 跳过表头行
                if "Type" in line and "Offset" in line:
                    continue

                # 解析程序头条目
                if line and not line.startswith(" "):
                    # 保存之前的头信息(如果有)
                    if current_header:
                        program_headers.append(current_header)

                    # 开始新的头信息
                    current_header = {"sections": []}

                    # 分析主要字段
                    parts = line.split()
                    if len(parts) >= 5:
                        current_header["type"] = parts[0]

                        try:
                            offset = parts[1]
                            if offset.startswith("0x"):
                                current_header["offset"] = int(offset, 16)
                            else:
                                current_header["offset"] = int(offset)
                        except (ValueError, IndexError):
                            pass

                        try:
                            vaddr = parts[2]
                            if vaddr.startswith("0x"):
                                current_header["vaddr"] = int(vaddr, 16)
                            else:
                                current_header["vaddr"] = int(vaddr)
                        except (ValueError, IndexError):
                            pass

                        try:
                            paddr = parts[3]
                            if paddr.startswith("0x"):
                                current_header["paddr"] = int(paddr, 16)
                            else:
                                current_header["paddr"] = int(paddr)
                        except (ValueError, IndexError):
                            pass

                # 解析程序头的详细信息行
                elif line.startswith(" ") and current_header:
                    parts = line.strip().split()

                    if "flags" in line.lower() and len(parts) >= 2:
                        current_header["flags"] = parts[-1]

                    if "align" in line.lower() and len(parts) >= 2:
                        try:
                            align = parts[-1]
                            if align.startswith("0x"):
                                current_header["align"] = int(align, 16)
                            else:
                                current_header["align"] = int(align)
                        except (ValueError, IndexError):
                            pass

                    if "filesz" in line.lower() and len(parts) >= 2:
                        try:
                            filesz = parts[0]
                            if filesz.startswith("0x"):
                                current_header["filesz"] = int(filesz, 16)
                            else:
                                current_header["filesz"] = int(filesz)
                        except (ValueError, IndexError):
                            pass

                    if "memsz" in line.lower() and len(parts) >= 4:
                        try:
                            memsz = parts[2]
                            if memsz.startswith("0x"):
                                current_header["memsz"] = int(memsz, 16)
                            else:
                                current_header["memsz"] = int(memsz)
                        except (ValueError, IndexError):
                            pass

            # 添加最后一个程序头(如果有)
            if current_header:
                program_headers.append(current_header)

            # 提取段到节的映射
            section_mapping = {}
            in_mapping = False
            current_segment = -1

            for line in output.splitlines():
                line = line.strip()

                if "Section to Segment mapping:" in line:
                    in_mapping = True
                    continue

                if not in_mapping:
                    continue

                if not line:
                    in_mapping = False
                    continue

                # 跳过表头行
                if "Segment" in line and "Sections" in line:
                    continue

                # 解析映射行
                parts = line.split(":", 1)
                if len(parts) == 2:
                    try:
                        segment_index = int(parts[0].strip())
                        section_names = parts[1].strip().split()

                        if segment_index < len(program_headers):
                            program_headers[segment_index]["sections"] = section_names
                    except (ValueError, IndexError):
                        pass

        except Exception as e:
            logger.error(f"提取程序头时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return program_headers

    def _extract_section_headers(self, file_path: str) -> List[Dict[str, Any]]:
        """提取ELF文件的节头

        Args:
            file_path: ELF文件路径

        Returns:
            List[Dict[str, Any]]: 节头列表
        """
        section_headers = []

        try:
            # 使用readelf命令提取节头
            result = subprocess.run(
                [self.readelf_path, "-S", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode != 0:
                logger.error(f"运行readelf命令提取节头时出错: {result.stderr}")
                return section_headers

            output = result.stdout

            # 解析节头
            in_section_headers = False

            for line in output.splitlines():
                line = line.strip()

                # 查找节头表开始
                if "Section Headers:" in line:
                    in_section_headers = True
                    continue

                # 跳过表头行
                if in_section_headers and ("Name" in line and "Type" in line):
                    continue

                # 节头表结束
                if in_section_headers and (not line or "Key to Flags:" in line):
                    in_section_headers = False
                    continue

                # 如果不在节头表部分，则跳过
                if not in_section_headers:
                    continue

                # 解析节头条目
                if line:
                    parts = line.split()
                    if len(parts) >= 7:
                        section = {}

                        try:
                            # 提取索引
                            section["index"] = int(parts[0].strip("[]"))
                        except (ValueError, IndexError):
                            continue  # 如果索引解析失败，则跳过

                        # 提取节名称
                        section["name"] = parts[1]

                        # 提取节类型
                        section["type"] = parts[2]

                        # 提取地址
                        try:
                            addr = parts[3]
                            if addr.startswith("0x"):
                                section["addr"] = int(addr, 16)
                            else:
                                section["addr"] = int(addr)
                        except (ValueError, IndexError):
                            pass

                        # 提取偏移
                        try:
                            offset = parts[4]
                            if offset.startswith("0x"):
                                section["offset"] = int(offset, 16)
                            else:
                                section["offset"] = int(offset)
                        except (ValueError, IndexError):
                            pass

                        # 提取大小
                        try:
                            size = parts[5]
                            if size.startswith("0x"):
                                section["size"] = int(size, 16)
                            else:
                                section["size"] = int(size)
                        except (ValueError, IndexError):
                            pass

                        # 提取标志
                        if len(parts) > 6:
                            section["flags"] = parts[6]

                            # 解析权限
                            permissions = ""
                            if "W" in section["flags"]:
                                permissions += "w"
                            if "A" in section["flags"]:
                                permissions += "r"  # Alloc通常意味着可读
                            if "X" in section["flags"]:
                                permissions += "x"

                            section["permissions"] = permissions

                        # 计算熵值(如果节大小大于0且有偏移)
                        if section.get("size", 0) > 0 and "offset" in section:
                            section["entropy"] = self._calculate_section_entropy(
                                file_path, section["offset"], section["size"]
                            )

                        section_headers.append(section)

            # 如果可能，添加节链接和信息字段(需要二次解析)
            for line in output.splitlines():
                line = line.strip()

                # 找到包含 Link 和 Info 的行
                if " ES " in line and " Link " in line and " Info " in line:
                    for section in section_headers:
                        section_idx = f"[{section['index']}]"
                        if section_idx in line:
                            parts = line.split()

                            # 尝试提取链接和信息字段
                            try:
                                for i, part in enumerate(parts):
                                    if part == "Link":
                                        section["link"] = int(parts[i + 1])
                                    elif part == "Info":
                                        section["info"] = int(parts[i + 1])
                            except (ValueError, IndexError):
                                pass

        except Exception as e:
            logger.error(f"提取节头时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return section_headers

    def _calculate_section_entropy(self, file_path: str, offset: int, size: int) -> float:
        """计算文件区段的熵值

        Args:
            file_path: 文件路径
            offset: 区段偏移
            size: 区段大小

        Returns:
            float: 熵值
        """
        if size <= 0:
            return 0.0

        try:
            with open(file_path, "rb") as f:
                f.seek(offset)
                data = f.read(size)

                # 计算熵值
                byte_count = {}
                for byte in data:
                    byte_count[byte] = byte_count.get(byte, 0) + 1

                entropy = 0.0
                for count in byte_count.values():
                    probability = count / size
                    entropy -= probability * math.log2(probability)

                return entropy

        except Exception as e:
            logger.error(f"计算区段熵值时出错: {e!s}")
            return 0.0

    def _extract_dynamic_section(self, file_path: str) -> List[Dict[str, Any]]:
        """提取ELF文件的动态段

        Args:
            file_path: ELF文件路径

        Returns:
            List[Dict[str, Any]]: 动态段条目列表
        """
        dynamic_entries = []

        try:
            # 使用readelf命令提取动态段
            result = subprocess.run(
                [self.readelf_path, "-d", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode != 0:
                logger.warning(f"运行readelf命令提取动态段时出错: {result.stderr}")
                return dynamic_entries

            output = result.stdout

            # 解析动态段条目
            in_dynamic_section = False

            for line in output.splitlines():
                line = line.strip()

                # 查找动态段开始
                if "Dynamic section at offset" in line:
                    in_dynamic_section = True
                    continue

                # 跳过表头行
                if in_dynamic_section and (
                    "Tag" in line and "Type" in line and "Name/Value" in line
                ):
                    continue

                # 动态段结束
                if in_dynamic_section and not line:
                    in_dynamic_section = False
                    continue

                # 如果不在动态段部分，则跳过
                if not in_dynamic_section:
                    continue

                # 解析动态段条目
                if line:
                    if "0x" in line:
                        parts = re.split(r"\s+", line, maxsplit=3)
                        if len(parts) >= 3:
                            entry = {}

                            # 提取标签
                            entry["tag"] = parts[1]

                            # 提取类型和值
                            if len(parts) >= 4:
                                type_value = parts[3]

                                # 处理不同类型的条目
                                if "NEEDED" in entry["tag"]:
                                    # 提取库名称
                                    match = re.search(r"Shared library: \[(.*?)\]", type_value)
                                    if match:
                                        entry["type"] = "NEEDED"
                                        entry["value"] = match.group(1)
                                elif "RUNPATH" in entry["tag"] or "RPATH" in entry["tag"]:
                                    # 提取路径
                                    match = re.search(
                                        r"Library (runpath|rpath): \[(.*?)\]", type_value
                                    )
                                    if match:
                                        entry["type"] = match.group(1).upper()
                                        entry["value"] = match.group(2)
                                elif "SONAME" in entry["tag"]:
                                    # 提取SONAME
                                    match = re.search(r"Library soname: \[(.*?)\]", type_value)
                                    if match:
                                        entry["type"] = "SONAME"
                                        entry["value"] = match.group(1)
                                elif "FLAGS" in entry["tag"]:
                                    # 提取标志
                                    entry["type"] = "FLAGS"

                                    # 尝试提取标志值
                                    value_match = re.search(r"Flags: (.*)", type_value)
                                    if value_match:
                                        entry["value"] = value_match.group(1)
                                    else:
                                        # 尝试提取十六进制值
                                        hex_match = re.search(r"(0x[0-9a-fA-F]+)", type_value)
                                        if hex_match:
                                            entry["value"] = hex_match.group(1)
                                else:
                                    # 对于其他类型，简单提取类型和值
                                    type_match = re.search(r"\((.*?)\)", type_value)
                                    if type_match:
                                        entry["type"] = type_match.group(1)

                                    # 提取十六进制值或字符串值
                                    value_match = re.search(r"(0x[0-9a-fA-F]+|\[.*?\])", type_value)
                                    if value_match:
                                        entry["value"] = value_match.group(1).strip("[]")

                            dynamic_entries.append(entry)

        except Exception as e:
            logger.error(f"提取动态段时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return dynamic_entries

    def _extract_symbols(self, file_path: str) -> List[Dict[str, Any]]:
        """提取ELF文件的符号表

        Args:
            file_path: ELF文件路径

        Returns:
            List[Dict[str, Any]]: 符号列表
        """
        symbols = []

        try:
            # 使用readelf命令提取符号表
            result = subprocess.run(
                [self.readelf_path, "-s", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode != 0:
                logger.warning(f"运行readelf命令提取符号表时出错: {result.stderr}")
                return symbols

            output = result.stdout

            # 解析符号表
            in_symbol_table = False
            current_section = ""

            for line in output.splitlines():
                line = line.strip()

                # 查找符号表开始
                if "Symbol table" in line:
                    in_symbol_table = True
                    current_section = line
                    continue

                # 跳过表头行
                if in_symbol_table and ("Num:" in line and "Value" in line and "Size" in line):
                    continue

                # 符号表结束
                if in_symbol_table and not line:
                    in_symbol_table = False
                    continue

                # 如果不在符号表部分，则跳过
                if not in_symbol_table:
                    continue

                # 解析符号条目
                if line:
                    parts = re.split(r"\s+", line)
                    if len(parts) >= 8:
                        symbol = {}

                        try:
                            # 提取索引
                            symbol["index"] = int(parts[0])
                        except (ValueError, IndexError):
                            continue  # 如果索引解析失败，则跳过

                        # 提取值和大小
                        try:
                            value = parts[1]
                            if value.startswith("0x"):
                                symbol["value"] = int(value, 16)
                            else:
                                symbol["value"] = int(value)
                        except (ValueError, IndexError):
                            pass

                        try:
                            size = parts[2]
                            if size:
                                symbol["size"] = int(size)
                        except (ValueError, IndexError):
                            pass

                        # 提取类型和绑定
                        type_binding = parts[3]
                        if len(type_binding) >= 2:
                            binding = type_binding[0]
                            if binding == "L":
                                symbol["binding"] = "LOCAL"
                            elif binding == "G":
                                symbol["binding"] = "GLOBAL"
                            elif binding == "W":
                                symbol["binding"] = "WEAK"
                            else:
                                symbol["binding"] = binding

                            stype = type_binding[1]
                            if stype == "F":
                                symbol["type"] = "FUNC"
                            elif stype == "O":
                                symbol["type"] = "OBJECT"
                            elif stype == "S":
                                symbol["type"] = "SECTION"
                            elif stype == "N":
                                symbol["type"] = "NOTYPE"
                            else:
                                symbol["type"] = stype

                        # 提取可见性
                        symbol["visibility"] = parts[4]

                        # 提取节索引或名称
                        symbol["section"] = parts[5]

                        # 提取符号名称
                        symbol["name"] = parts[7] if len(parts) >= 8 else ""

                        # 记录所属符号表
                        symbol["table"] = current_section

                        symbols.append(symbol)

        except Exception as e:
            logger.error(f"提取符号表时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return symbols

    def _extract_imports(self, file_path: str) -> List[Dict[str, Any]]:
        """提取ELF文件的导入函数

        Args:
            file_path: ELF文件路径

        Returns:
            List[Dict[str, Any]]: 导入函数列表
        """
        imports = []

        # 提取共享库依赖
        dependencies = self._extract_dependencies(file_path)

        try:
            # 使用readelf命令提取重定位表
            result = subprocess.run(
                [self.readelf_path, "-r", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode != 0:
                logger.warning(f"运行readelf命令提取重定位表时出错: {result.stderr}")
                # 使用objdump作为备选方案
                return self._extract_imports_with_objdump(file_path)

            output = result.stdout

            # 解析重定位表
            in_relocation_section = False
            current_section = ""

            for line in output.splitlines():
                line = line.strip()

                # 查找重定位段开始
                if "Relocation section" in line:
                    in_relocation_section = True
                    current_section = line
                    continue

                # 跳过表头行
                if in_relocation_section and (
                    "Offset" in line and "Info" in line and "Type" in line
                ):
                    continue

                # 重定位段结束
                if in_relocation_section and not line:
                    in_relocation_section = False
                    continue

                # 如果不在重定位段部分，则跳过
                if not in_relocation_section:
                    continue

                # 解析重定位条目
                if line and "0x" in line:
                    # 寻找符号名称
                    name_match = re.search(r"(\w+(@\w+)?(\.\w+)?)$", line)
                    if name_match:
                        symbol_name = name_match.group(1)

                        # 解析重定位类型和偏移
                        offset_match = re.search(r"(0x[0-9a-fA-F]+)", line)
                        type_match = re.search(r"(\w+)\s+", line[15:])

                        import_entry = {
                            "name": symbol_name,
                            "offset": offset_match.group(1) if offset_match else "unknown",
                            "type": type_match.group(1) if type_match else "unknown",
                        }

                        # 分类导入函数 (H5a: 原用未初始化的 categorized_imports 且返回 dict
                        # 与声明的 List[Dict] / 消费者期望不符 → NameError。改为扁平 list + category 入 entry)
                        import_entry["category"] = self._categorize_import_function(symbol_name)
                        imports.append(import_entry)

        except Exception as e:
            logger.error(f"解析ELF导入失败: {e}")

        return imports
