#!/usr/bin/env python3
"""
PE分析器

专门用于分析Windows可执行文件(PE)格式的二进制文件。
"""

import logging
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
from datetime import UTC, datetime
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
logger = logging.getLogger("analyzer_engine.pe_analyzer")

# PE 相关常量
PE_MAGIC = b"MZ"
PE_SIGNATURE = b"PE\0\0"

# PE 机器类型
IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_IA64 = 0x0200
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM = 0x01C0
IMAGE_FILE_MACHINE_ARM64 = 0xAA64
IMAGE_FILE_MACHINE_THUMB = 0x01C2

# PE 特性
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_DLL = 0x2000
IMAGE_FILE_SYSTEM = 0x1000
IMAGE_FILE_RELOCS_STRIPPED = 0x0001

# PE 子系统
IMAGE_SUBSYSTEM_NATIVE = 1
IMAGE_SUBSYSTEM_WINDOWS_GUI = 2
IMAGE_SUBSYSTEM_WINDOWS_CUI = 3
IMAGE_SUBSYSTEM_OS2_CUI = 5
IMAGE_SUBSYSTEM_POSIX_CUI = 7
IMAGE_SUBSYSTEM_WINDOWS_CE_GUI = 9
IMAGE_SUBSYSTEM_EFI_APPLICATION = 10
IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER = 11
IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER = 12
IMAGE_SUBSYSTEM_EFI_ROM = 13
IMAGE_SUBSYSTEM_XBOX = 14

# PE 区段特性
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

# PE 数据目录下标
IMAGE_DIRECTORY_ENTRY_EXPORT = 0
IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_RESOURCE = 2
IMAGE_DIRECTORY_ENTRY_SECURITY = 4
IMAGE_DIRECTORY_ENTRY_BASERELOC = 5
IMAGE_DIRECTORY_ENTRY_DEBUG = 6
IMAGE_DIRECTORY_ENTRY_TLS = 9
IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG = 10

# 常见打包器签名
PACKER_SIGNATURES = {
    "UPX": [b"UPX", b"UPX!"],
    "ASPack": [b"ASPack", b"_ASPack"],
    "PECompact": [b"PEC2", b"PECompact2"],
    "MPRESS": [b"MPRESS", b"MPRESS1", b"MPRESS2"],
    "Themida": [b"Themida", b"WinLicense"],
    "VMProtect": [b"VMProtect", b"VMP"],
    "Enigma": [b"Enigma"],
    "eXPressor": [b"eXPr", b"eXPressor"],
    "MoleBox": [b"MoleBox"],
    "Armadillo": [b"Armadillo"],
    "PELock": [b"PELock"],
    "Pe-Shield": [b"Pe-Shield"],
    "NeoLite": [b"NeoLite"],
    "ASProtect": [b"ASProtect"],
    "Obsidium": [b"Obsidium"],
}


class PEAnalyzer(BaseAnalyzer):
    """PE分析器类"""

    # 类变量
    analyzer_id = "pe_analyzer"
    analyzer_name = "PE Analyzer"
    analyzer_version = "1.0.0"
    supported_file_types = ["pe", "exe", "dll", "sys", "ocx", "scr"]
    supported_analysis_types = [AnalysisType.STATIC]
    description = "Windows可执行文件(PE)分析器"

    def __init__(self, config: Optional[Any] = None) -> None:
        """初始化PE分析器"""
        super().__init__(config)
        self.objdump_path = self._find_objdump()

    def _find_objdump(self) -> str:
        """查找objdump工具的路径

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
        """执行PE文件分析

        Args:
            file_path: PE文件路径
            options: 分析选项
            result: 当前结果对象

        Returns:
            AnalysisResult: 更新后的分析结果
        """
        logger.info(f"开始分析PE文件: {file_path}")

        try:
            # 读取PE文件头信息
            pe_header_info = self._extract_pe_header(file_path)

            # 添加PE特定信息
            result.metadata["pe_info"] = pe_header_info

            # 提取区段信息
            sections = self._extract_sections(file_path)
            result.metadata["sections"] = sections

            # 检查可执行区段是否可写
            self._check_executable_writable_sections(sections, result)

            # 提取导入和导出表
            imports = self._extract_imports(file_path)
            exports = self._extract_exports(file_path)
            result.metadata["imports"] = imports
            result.metadata["exports"] = exports

            # 检查可疑的导入函数
            self._check_suspicious_imports(imports, result)

            # 提取字符串并检查敏感内容
            strings = self._extract_strings(file_path)
            result.metadata["strings_count"] = len(strings)
            self._analyze_strings(strings, result)

            # 检查打包和混淆
            self._check_packing(file_path, pe_header_info, sections, result)

            # 检查安全特性
            self._check_security_features(pe_header_info, result)

            # 检查反调试技术
            self._check_anti_debugging(imports, strings, result)

            logger.info(f"PE文件分析完成: {file_path}")

        except Exception as e:
            logger.error(f"PE文件分析时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())
            result.error_message = f"分析时出错: {e!s}"
            result.status = AnalysisStatus.FAILED

        return result

    def _extract_pe_header(self, file_path: str) -> Dict[str, Any]:
        """提取PE文件头信息

        Args:
            file_path: PE文件路径

        Returns:
            Dict[str, Any]: PE头信息
        """
        pe_info = {
            "is_pe": False,
            "is_dll": False,
            "is_exe": False,
            "is_driver": False,
            "is_gui": False,
            "is_console": False,
            "is_dotnet": False,
            "machine_type": "unknown",
            "subsystem": "unknown",
            "timestamp": 0,
            "compile_time": None,
            "section_count": 0,
            "characteristics": 0,
            "image_base": 0,
            "entry_point": 0,
            "bit_width": 0,
            "security_features": {
                "aslr": False,
                "dep": False,
                "cfg": False,
                "isolation": False,
                "signed": False,
                "has_authenticode": False,
            },
        }

        try:
            with open(file_path, "rb") as f:
                # 检查MZ头
                dos_header = f.read(64)
                if len(dos_header) < 64 or dos_header[:2] != PE_MAGIC:
                    return pe_info

                pe_info["is_pe"] = True

                # 读取PE头偏移
                pe_offset = struct.unpack("<I", dos_header[0x3C:0x40])[0]

                # 跳转到PE头
                f.seek(pe_offset)
                pe_signature = f.read(4)

                if pe_signature != PE_SIGNATURE:
                    return pe_info

                # 读取文件头
                coff_header = f.read(20)
                if len(coff_header) < 20:
                    return pe_info

                machine = struct.unpack("<H", coff_header[0:2])[0]
                pe_info["section_count"] = struct.unpack("<H", coff_header[2:4])[0]
                pe_info["timestamp"] = struct.unpack("<I", coff_header[4:8])[0]
                pe_info["characteristics"] = struct.unpack("<H", coff_header[18:20])[0]

                # 设置时间戳
                if pe_info["timestamp"] != 0:
                    pe_info["compile_time"] = datetime.fromtimestamp(
                        pe_info["timestamp"]
                    ).isoformat()

                # 设置架构
                if machine == IMAGE_FILE_MACHINE_I386:
                    pe_info["machine_type"] = "x86"
                    pe_info["bit_width"] = 32
                elif machine == IMAGE_FILE_MACHINE_AMD64:
                    pe_info["machine_type"] = "x86_64"
                    pe_info["bit_width"] = 64
                elif machine == IMAGE_FILE_MACHINE_ARM:
                    pe_info["machine_type"] = "ARM"
                    pe_info["bit_width"] = 32
                elif machine == IMAGE_FILE_MACHINE_ARM64:
                    pe_info["machine_type"] = "ARM64"
                    pe_info["bit_width"] = 64
                elif machine == IMAGE_FILE_MACHINE_IA64:
                    pe_info["machine_type"] = "IA64"
                    pe_info["bit_width"] = 64

                # 设置特性
                pe_info["is_dll"] = bool(pe_info["characteristics"] & IMAGE_FILE_DLL)
                pe_info["is_exe"] = (
                    bool(pe_info["characteristics"] & IMAGE_FILE_EXECUTABLE_IMAGE)
                    and not pe_info["is_dll"]
                )
                pe_info["relocs_stripped"] = bool(
                    pe_info["characteristics"] & IMAGE_FILE_RELOCS_STRIPPED
                )

                # 读取可选头
                optional_header_size = struct.unpack("<H", coff_header[16:18])[0]

                # 判断是否是 PE32+ (64位)
                # 读取完整可选头 (含 16 个数据目录): PE32+=240B / PE32=224B。
                # 旧实现只读 128B → 安全/.NET/资源/调试/TLS 目录(偏移>128)全部漏检。
                optional_header = f.read(min(512, optional_header_size))
                if len(optional_header) < 24:
                    return pe_info

                magic = struct.unpack("<H", optional_header[0:2])[0]
                is_pe32_plus = magic == 0x20B  # 0x10b is PE32, 0x20b is PE32+

                pe_info["bit_width"] = 64 if is_pe32_plus else 32

                # 读取入口点
                pe_info["entry_point"] = struct.unpack("<I", optional_header[16:20])[0]

                # 读取镜像基址
                image_base_offset = 24 if not is_pe32_plus else 16
                image_base_size = 4 if not is_pe32_plus else 8
                image_base_bytes = optional_header[
                    image_base_offset : image_base_offset + image_base_size
                ]

                if len(image_base_bytes) == image_base_size:
                    if is_pe32_plus:
                        pe_info["image_base"] = struct.unpack("<Q", image_base_bytes)[0]
                    else:
                        pe_info["image_base"] = struct.unpack("<I", image_base_bytes)[0]

                # 读取子系统
                subsystem_offset = 68 if not is_pe32_plus else 68
                if len(optional_header) >= subsystem_offset + 2:
                    subsystem = struct.unpack(
                        "<H", optional_header[subsystem_offset : subsystem_offset + 2]
                    )[0]

                    # 设置子系统
                    if subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI:
                        pe_info["subsystem"] = "GUI"
                        pe_info["is_gui"] = True
                    elif subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI:
                        pe_info["subsystem"] = "Console"
                        pe_info["is_console"] = True
                    elif subsystem == IMAGE_SUBSYSTEM_NATIVE:
                        pe_info["subsystem"] = "Native"
                        pe_info["is_driver"] = True
                    elif subsystem in [
                        IMAGE_SUBSYSTEM_EFI_APPLICATION,
                        IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER,
                        IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER,
                    ]:
                        pe_info["subsystem"] = "EFI"
                        pe_info["is_boot"] = True
                    else:
                        pe_info["subsystem"] = f"Unknown ({subsystem})"

                # 读取 DLL 特性
                dll_characteristics_offset = 70 if not is_pe32_plus else 70
                if len(optional_header) >= dll_characteristics_offset + 2:
                    dll_characteristics = struct.unpack(
                        "<H",
                        optional_header[
                            dll_characteristics_offset : dll_characteristics_offset + 2
                        ],
                    )[0]

                    # 设置安全特性
                    pe_info["security_features"]["aslr"] = bool(
                        dll_characteristics & 0x0040
                    )  # IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
                    pe_info["security_features"]["dep"] = bool(
                        dll_characteristics & 0x0100
                    )  # IMAGE_DLLCHARACTERISTICS_NX_COMPAT
                    pe_info["security_features"]["cfg"] = bool(
                        dll_characteristics & 0x4000
                    )  # IMAGE_DLLCHARACTERISTICS_GUARD_CF
                    pe_info["security_features"]["isolation"] = bool(
                        dll_characteristics & 0x0200
                    )  # IMAGE_DLLCHARACTERISTICS_NO_ISOLATION

                # 检测 .NET 程序
                data_directory_offset = 96 if not is_pe32_plus else 112
                if len(optional_header) >= data_directory_offset + 128:  # 16 个目录项，每个 8 字节
                    com_descriptor_rva = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 14 * 8 : data_directory_offset + 14 * 8 + 4
                        ],
                    )[0]
                    com_descriptor_size = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 14 * 8 + 4 : data_directory_offset + 14 * 8 + 8
                        ],
                    )[0]

                    pe_info["is_dotnet"] = com_descriptor_rva != 0 and com_descriptor_size != 0

                # 检查是否有数字签名
                if (
                    len(optional_header) >= data_directory_offset + 40
                ):  # 安全目录是第 5 个（下标 4）
                    security_rva = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 4 * 8 : data_directory_offset + 4 * 8 + 4
                        ],
                    )[0]
                    security_size = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 4 * 8 + 4 : data_directory_offset + 4 * 8 + 8
                        ],
                    )[0]

                    pe_info["security_features"]["signed"] = (
                        security_rva != 0 and security_size != 0
                    )
                    pe_info["security_features"]["has_authenticode"] = pe_info["security_features"][
                        "signed"
                    ]

                    # 深度解析 Authenticode 证书链 (安全目录 RVA 实为文件偏移)
                    if pe_info["security_features"]["signed"]:
                        pe_info["authenticode"] = self._extract_authenticode_info(
                            file_path, security_rva, security_size
                        )

                # 检查是否有资源
                if (
                    len(optional_header) >= data_directory_offset + 24
                ):  # 资源目录是第 3 个（下标 2）
                    resource_rva = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 2 * 8 : data_directory_offset + 2 * 8 + 4
                        ],
                    )[0]
                    resource_size = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 2 * 8 + 4 : data_directory_offset + 2 * 8 + 8
                        ],
                    )[0]

                    pe_info["has_resources"] = resource_rva != 0 and resource_size != 0

                # 检查是否有调试信息
                if (
                    len(optional_header) >= data_directory_offset + 56
                ):  # 调试目录是第 7 个（下标 6）
                    debug_rva = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 6 * 8 : data_directory_offset + 6 * 8 + 4
                        ],
                    )[0]
                    debug_size = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 6 * 8 + 4 : data_directory_offset + 6 * 8 + 8
                        ],
                    )[0]

                    pe_info["has_debug_info"] = debug_rva != 0 and debug_size != 0

                # 检查是否有 TLS
                if (
                    len(optional_header) >= data_directory_offset + 88
                ):  # TLS 目录是第 10 个（下标 9）
                    tls_rva = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 9 * 8 : data_directory_offset + 9 * 8 + 4
                        ],
                    )[0]
                    tls_size = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 9 * 8 + 4 : data_directory_offset + 9 * 8 + 8
                        ],
                    )[0]

                    pe_info["has_tls"] = tls_rva != 0 and tls_size != 0

                # 检查是否有 Rich 头
                if pe_offset > 0x80:
                    f.seek(0x80)  # Rich 头通常在 DOS stub 之后，PE 头之前
                    rich_header_data = f.read(pe_offset - 0x80)
                    pe_info["has_rich_header"] = b"Rich" in rich_header_data

        except Exception as e:
            logger.error(f"提取PE头信息时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return pe_info

    def _extract_authenticode_info(
        self, file_path: str, sec_offset: int, sec_size: int
    ) -> Dict[str, Any]:
        """解析 PE Authenticode 签名块的证书链 (静态)。

        安全目录条目的 "RVA" 字段对 Authenticode 而言实际是**文件偏移**,
        指向 WIN_CERTIFICATE 结构:
            dwLength(4) + wRevision(2) + wCertificateType(2) + bCertificate[]
        bCertificate 为 PKCS#7 SignedData (DER)。用 cryptography 提取嵌入证书,
        报告 subject/issuer/有效期/sha256 指纹/签名算法, 并标记弱算法/过期/自签名。

        诚实边界: 仅做证书内容静态提取与有效期检查; **不**校验证书链可信度、
        吊销状态(CRL/OCSP)、时间戳反签名, 也不重算 PE 摘要验证签名匹配。
        backend_status=static, verified=False。
        """
        info: Dict[str, Any] = {
            "present": False,
            "backend_status": "static",
            "verified": False,
            "certificate_count": 0,
            "certificates": [],
            "weak_signature_algorithms": [],
            "has_expired_cert": False,
            "has_self_signed": False,
            "limitations": "证书链可信度/吊销/时间戳/PE摘要匹配未校验 (静态提取)",
        }
        try:
            with open(file_path, "rb") as f:
                f.seek(sec_offset)
                cert_blob = f.read(sec_size)
            if len(cert_blob) < 8:
                info["error"] = "WIN_CERTIFICATE 头不完整"
                return info
            dw_length, w_revision, w_cert_type = struct.unpack("<IHH", cert_blob[:8])
            info["revision"] = f"0x{w_revision:04x}"
            info["certificate_type"] = w_cert_type  # 0x0002 = WIN_CERT_TYPE_PKCS_SIGNED_DATA
            # bCertificate 实际长度受 dwLength 约束 (含 8 字节头)
            pkcs7_der = cert_blob[8 : min(dw_length, len(cert_blob))]
            if not pkcs7_der:
                info["error"] = "空 PKCS#7 数据"
                return info

            try:
                from cryptography.hazmat.primitives.serialization import pkcs7
            except ImportError:
                info["backend_status"] = "unavailable"
                info["error"] = "cryptography 未安装, 仅检测到签名存在"
                info["present"] = True
                return info

            certs = pkcs7.load_der_pkcs7_certificates(pkcs7_der)
            info["present"] = True
            info["certificate_count"] = len(certs)

            for cert in certs:
                entry = self._summarize_certificate(cert)
                info["certificates"].append(entry)
                if entry.get("weak_signature_algorithm"):
                    info["weak_signature_algorithms"].append(entry["signature_algorithm"])
                if entry.get("expired"):
                    info["has_expired_cert"] = True
                if entry.get("self_signed"):
                    info["has_self_signed"] = True
        except Exception as e:
            info["error"] = f"Authenticode 解析失败: {e}"
            logger.debug(f"Authenticode 解析异常: {e}")
        return info

    @staticmethod
    def _summarize_certificate(cert: Any) -> Dict[str, Any]:
        """提取单张 X.509 证书的关键字段 (用于 Authenticode 报告)。"""
        from cryptography.hazmat.primitives import hashes as _crypto_hashes

        def _cn(name: Any) -> str:
            try:
                from cryptography.x509.oid import NameOID

                attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
                if attrs:
                    return attrs[0].value
            except Exception:
                pass
            return name.rfc4514_string()

        entry: Dict[str, Any] = {}
        try:
            entry["subject"] = _cn(cert.subject)
            entry["issuer"] = _cn(cert.issuer)
            entry["serial_number"] = format(cert.serial_number, "x")
            # cryptography 42+ 提供 *_utc; 兼容旧属性
            nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
            na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
            entry["not_valid_before"] = nb.isoformat()
            entry["not_valid_after"] = na.isoformat()
            entry["sha256_fingerprint"] = cert.fingerprint(_crypto_hashes.SHA256()).hex()
            sig_algo = "unknown"
            try:
                if cert.signature_hash_algorithm is not None:
                    sig_algo = cert.signature_hash_algorithm.name
            except Exception:
                pass
            entry["signature_algorithm"] = sig_algo
            entry["weak_signature_algorithm"] = sig_algo.lower() in ("md5", "sha1", "md2", "md4")
            entry["self_signed"] = cert.subject == cert.issuer
            # 有效期检查 (UTC, 不做链/吊销校验)
            try:
                from datetime import datetime, timezone

                now = datetime.now(UTC)
                na_cmp = na if na.tzinfo else na.replace(tzinfo=UTC)
                entry["expired"] = na_cmp < now
            except Exception:
                entry["expired"] = False
        except Exception as e:
            entry["error"] = f"证书字段提取失败: {e}"
        return entry

    def _extract_sections(self, file_path: str) -> List[Dict[str, Any]]:
        """提取PE文件的区段信息

        Args:
            file_path: PE文件路径

        Returns:
            List[Dict[str, Any]]: 区段信息列表
        """
        sections = []

        try:
            with open(file_path, "rb") as f:
                # 跳到 PE 头
                f.seek(0x3C)
                pe_offset = struct.unpack("<I", f.read(4))[0]

                f.seek(pe_offset)
                if f.read(4) != PE_SIGNATURE:
                    return sections

                # 读取 COFF 头
                machine = struct.unpack("<H", f.read(2))[0]
                num_sections = struct.unpack("<H", f.read(2))[0]

                # 跳过时间戳、符号表指针和符号数量
                f.seek(12, 1)

                # 读取可选头大小
                optional_header_size = struct.unpack("<H", f.read(2))[0]

                # 跳过可选头
                f.seek(optional_header_size, 1)

                # 读取区段表
                for i in range(num_sections):
                    section_header = f.read(40)  # 区段头大小固定为 40 字节

                    if len(section_header) < 40:
                        break

                    # 读取区段名称 (前 8 字节)
                    name = section_header[:8].rstrip(b"\0").decode("utf-8", errors="ignore")

                    # 读取区段大小和地址
                    virtual_size = struct.unpack("<I", section_header[8:12])[0]
                    virtual_address = struct.unpack("<I", section_header[12:16])[0]
                    raw_size = struct.unpack("<I", section_header[16:20])[0]
                    raw_address = struct.unpack("<I", section_header[20:24])[0]

                    # 跳过其他信息
                    characteristics = struct.unpack("<I", section_header[36:40])[0]

                    # 解析权限
                    permissions = ""
                    if characteristics & IMAGE_SCN_MEM_READ:
                        permissions += "r"
                    if characteristics & IMAGE_SCN_MEM_WRITE:
                        permissions += "w"
                    if characteristics & IMAGE_SCN_MEM_EXECUTE:
                        permissions += "x"

                    # 计算区段熵值
                    entropy = self._calculate_section_entropy(file_path, raw_address, raw_size)

                    # 创建区段信息
                    section = {
                        "name": name,
                        "virtual_address": virtual_address,
                        "virtual_size": virtual_size,
                        "raw_size": raw_size,
                        "raw_address": raw_address,
                        "permissions": permissions,
                        "characteristics": characteristics,
                        "entropy": entropy,
                    }

                    sections.append(section)

        except Exception as e:
            logger.error(f"提取区段信息时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return sections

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

    def _check_executable_writable_sections(
        self, sections: List[Dict[str, Any]], result: AnalysisResult
    ) -> None:
        """检查可执行且可写的区段

        Args:
            sections: 区段信息列表
            result: 分析结果
        """
        for section in sections:
            if "x" in section["permissions"] and "w" in section["permissions"]:
                result.findings.append(
                    {
                        "title": f"可执行且可写区段: {section['name']}",
                        "description": "区段同时具有执行和写入权限，可能导致代码注入攻击",
                        "severity": "high",
                        "category": "security",
                        "details": f"区段 {section['name']} 同时具有执行和写入权限。这违反了安全最佳实践，可能允许攻击者修改执行代码。",
                    }
                )

    def _extract_imports(self, file_path: str) -> List[Dict[str, Any]]:
        """提取PE文件的导入表

        Args:
            file_path: PE文件路径

        Returns:
            List[Dict[str, Any]]: 导入函数列表
        """
        imports = []

        try:
            result = subprocess.run(
                [self.objdump_path, "-p", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode != 0:
                logger.error(f"运行objdump命令出错: {result.stderr}")
                return imports

            output = result.stdout

            # 解析导入表
            current_dll = None
            in_imports = False

            for line in output.splitlines():
                line = line.strip()

                if "DLL Name:" in line:
                    current_dll = line.split("DLL Name:")[-1].strip()
                    continue

                if "Import Address Table" in line or "Import Name Table" in line:
                    in_imports = True
                    continue

                if not in_imports or not current_dll:
                    continue

                if not line or line.startswith("The Import "):
                    in_imports = False
                    continue

                # 解析导入行
                parts = line.split()
                if len(parts) < 2:
                    continue

                try:
                    # 格式: [地址] [名称]
                    address = int(parts[0], 16)
                    name = parts[1]

                    imports.append({"name": name, "library": current_dll, "address": address})

                except (ValueError, IndexError):
                    continue

        except Exception as e:
            logger.error(f"提取导入表时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return imports

    def _extract_exports(self, file_path: str) -> List[Dict[str, Any]]:
        """提取PE文件的导出表

        Args:
            file_path: PE文件路径

        Returns:
            List[Dict[str, Any]]: 导出函数列表
        """
        exports = []

        try:
            result = subprocess.run(
                [self.objdump_path, "-p", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode != 0:
                logger.error(f"运行objdump命令出错: {result.stderr}")
                return exports

            output = result.stdout

            # 解析导出表
            in_exports = False

            for line in output.splitlines():
                line = line.strip()

                if "Export Address Table" in line:
                    in_exports = True
                    continue

                if not in_exports:
                    continue

                if not line or line.startswith("The Export "):
                    in_exports = False
                    continue

                # 解析导出行
                parts = line.split()
                if len(parts) < 3:
                    continue

                try:
                    # 格式: [地址] [序号] [名称]
                    address = int(parts[0], 16)
                    ordinal = int(parts[1])
                    name = parts[2]

                    exports.append({"name": name, "address": address, "ordinal": ordinal})

                except (ValueError, IndexError):
                    continue

        except Exception as e:
            logger.error(f"提取导出表时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return exports

    def _extract_strings(self, file_path: str) -> List[str]:
        """提取PE文件中的字符串

        Args:
            file_path: PE文件路径

        Returns:
            List[str]: 字符串列表
        """
        strings = []

        try:
            # 提取ASCII字符串
            result = subprocess.run(
                ["strings", "-n", "8", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode == 0:
                strings.extend(result.stdout.splitlines())

            # 提取Unicode字符串
            result = subprocess.run(
                ["strings", "-n", "8", "-e", "l", file_path],
                capture_output=True,
                text=True,
                check=False,
            )

            if result.returncode == 0:
                strings.extend(result.stdout.splitlines())

            # 去重
            strings = list(set(strings))

        except Exception as e:
            logger.error(f"提取字符串时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return strings

    def _analyze_strings(self, strings: List[str], result: AnalysisResult) -> None:
        """分析字符串中的敏感内容

        Args:
            strings: 字符串列表
            result: 分析结果
        """
        # 敏感字符串模式
        patterns = {
            "网络URL": [
                (r"https?://[^\s/$.?#].[^\s]*", "medium"),
                (r"ftp://[^\s/$.?#].[^\s]*", "low"),
            ],
            "IP地址": [
                (r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "low"),
            ],
            "邮箱地址": [
                (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", "low"),
            ],
            "密钥或令牌": [
                (r'api[_-]?key.*?[=:][\'"]?\w{16,}[\'"]?', "high"),
                (r'secret.*?[=:][\'"]?\w{16,}[\'"]?', "high"),
                (r'password.*?[=:][\'"]?\w{8,}[\'"]?', "high"),
                (r'pass.*?[=:][\'"]?\w{8,}[\'"]?', "medium"),
                (r'token.*?[=:][\'"]?\w{16,}[\'"]?', "high"),
                (r"bearer\s+\w{16,}", "high"),
            ],
            "加密相关": [
                (r"-----BEGIN\s+[A-Z\s]+PRIVATE\s+KEY-----", "critical"),
                (r"-----BEGIN\s+CERTIFICATE-----", "medium"),
                (r"encrypted", "low"),
                (r"decrypt", "low"),
                (r"aes", "low"),
                (r"rsa", "low"),
                (r"hash", "low"),
                (r"sha(\d+)?", "low"),
                (r"md5", "low"),
            ],
            "命令执行": [
                (r"cmd\.exe", "high"),
                (r"powershell", "high"),
                (r"exec\(", "high"),
                (r"system\(", "high"),
                (r"eval\(", "high"),
                (r"wscript", "medium"),
                (r"cscript", "medium"),
                (r"wget ", "medium"),
                (r"curl ", "medium"),
            ],
            "反调试": [
                (r"isDebuggerPresent", "high"),
                (r"CheckRemoteDebuggerPresent", "high"),
                (r"debugger", "medium"),
                (r"Debugger Detected", "high"),
                (r"anti[-\s]debug", "high"),
                (r"ollydbg", "medium"),
                (r"x64dbg", "medium"),
                (r"immunity", "medium"),
                (r"ida", "medium"),
                (r"process explorer", "medium"),
                (r"process monitor", "medium"),
                (r"wireshark", "medium"),
            ],
            "注入": [
                (r"WriteProcessMemory", "high"),
                (r"VirtualAlloc", "medium"),
                (r"VirtualProtect", "medium"),
                (r"CreateRemoteThread", "high"),
                (r"RtlCreateUserThread", "high"),
                (r"LoadLibrary", "medium"),
                (r"GetProcAddress", "medium"),
                (r"reflective", "medium"),
                (r"DLL\s+inject", "high"),
                (r"code\s+inject", "high"),
            ],
            "恶意相关": [
                (r"backdoor", "high"),
                (r"trojan", "high"),
                (r"malware", "high"),
                (r"keylogger", "high"),
                (r"spyware", "high"),
                (r"rootkit", "high"),
                (r"payload", "medium"),
                (r"exploit", "medium"),
                (r"shellcode", "high"),
            ],
        }

        # 为每个类别创建找到的字符串列表
        found_strings = {category: set() for category in patterns}

        # 检查每个字符串
        for string in strings:
            for category, pattern_list in patterns.items():
                for pattern, severity in pattern_list:
                    if re.search(pattern, string, re.IGNORECASE):
                        found_strings[category].add(string)
                        break  # 找到第一个匹配就停止，避免重复

        # 添加发现
        for category, string_set in found_strings.items():
            if string_set:
                # 限制每个类别报告的字符串数量
                strings_to_report = list(string_set)[:5]
                more_count = len(string_set) - len(strings_to_report)

                # 找出该类别的最高严重性
                highest_severity = "low"
                for pattern, severity in patterns[category]:
                    if severity in ["critical", "high"] and any(
                        re.search(pattern, s, re.IGNORECASE) for s in string_set
                    ):
                        highest_severity = severity
                        break

                # 添加发现
                result.findings.append(
                    {
                        "title": f"发现{category}相关字符串",
                        "description": f"检测到{len(string_set)}个与{category}相关的字符串",
                        "severity": highest_severity,
                        "category": "strings",
                        "details": (
                            "样例: "
                            + ", ".join(['"' + s + '"' for s in strings_to_report])
                            + (f" 和其他{more_count}个" if more_count > 0 else "")
                        ),
                    }
                )

    def _check_suspicious_imports(
        self, imports: List[Dict[str, Any]], result: AnalysisResult
    ) -> None:
        """检查可疑的导入函数

        Args:
            imports: 导入函数列表
            result: 分析结果
        """
        # 可疑导入函数分类
        suspicious_imports = {
            "进程操作": [
                ("CreateProcess", "medium"),
                ("CreateProcessA", "medium"),
                ("CreateProcessW", "medium"),
                ("CreateProcessAsUser", "medium"),
                ("ShellExecute", "medium"),
                ("ShellExecuteEx", "medium"),
                ("WinExec", "medium"),
                ("OpenProcess", "medium"),
                ("TerminateProcess", "medium"),
                ("CreateRemoteThread", "high"),
                ("VirtualAllocEx", "high"),
                ("WriteProcessMemory", "high"),
                ("ReadProcessMemory", "medium"),
            ],
            "键盘钩子": [
                ("SetWindowsHookEx", "high"),
                ("SetWindowsHookExA", "high"),
                ("SetWindowsHookExW", "high"),
                ("GetAsyncKeyState", "medium"),
                ("GetKeyState", "low"),
                ("RegisterHotKey", "low"),
            ],
            "代码注入": [
                ("VirtualAlloc", "medium"),
                ("VirtualAllocEx", "high"),
                ("VirtualProtect", "medium"),
                ("VirtualProtectEx", "medium"),
                ("WriteProcessMemory", "high"),
                ("CreateRemoteThread", "high"),
                ("QueueUserAPC", "high"),
                ("SetThreadContext", "high"),
                ("LoadLibrary", "low"),
                ("LoadLibraryA", "low"),
                ("LoadLibraryW", "low"),
                ("FreeLibrary", "low"),
            ],
            "网络通信": [
                ("socket", "low"),
                ("connect", "low"),
                ("bind", "low"),
                ("listen", "low"),
                ("accept", "low"),
                ("send", "low"),
                ("recv", "low"),
                ("URLDownloadToFile", "medium"),
                ("HttpOpenRequest", "low"),
                ("InternetOpen", "low"),
                ("InternetConnect", "low"),
                ("InternetOpenUrl", "low"),
                ("WinHttpOpen", "low"),
                ("WinHttpConnect", "low"),
                ("WinHttpOpenRequest", "low"),
            ],
            "反调试": [
                ("IsDebuggerPresent", "high"),
                ("CheckRemoteDebuggerPresent", "high"),
                ("OutputDebugString", "medium"),
                ("NtQueryInformationProcess", "high"),
                ("GetTickCount", "low"),
                ("QueryPerformanceCounter", "low"),
                ("FindWindow", "medium"),
                ("FindWindowEx", "medium"),
                ("GetWindowThreadProcessId", "medium"),
            ],
            "注册表操作": [
                ("RegOpenKey", "medium"),
                ("RegOpenKeyEx", "medium"),
                ("RegCreateKey", "medium"),
                ("RegCreateKeyEx", "medium"),
                ("RegSetValue", "medium"),
                ("RegSetValueEx", "medium"),
                ("RegQueryValue", "low"),
                ("RegQueryValueEx", "low"),
            ],
            "加密功能": [
                ("CryptEncrypt", "low"),
                ("CryptDecrypt", "low"),
                ("CryptGenKey", "low"),
                ("CryptHashData", "low"),
                ("CryptAcquireContext", "low"),
                ("CryptProtectData", "low"),
                ("CryptUnprotectData", "low"),
                ("BCryptEncrypt", "low"),
                ("BCryptDecrypt", "low"),
                ("NCryptEncrypt", "low"),
                ("NCryptDecrypt", "low"),
            ],
        }

        # 检查导入
        found_imports = {category: [] for category in suspicious_imports}

        for imp in imports:
            for category, import_list in suspicious_imports.items():
                for import_name, severity in import_list:
                    if import_name.lower() in imp["name"].lower():
                        found_imports[category].append((imp, severity))
                        break  # 找到第一个匹配就停止，避免重复

        # 添加发现
        for category, import_list in found_imports.items():
            if import_list:
                # 找出最高严重性
                highest_severity = "low"
                for _, severity in import_list:
                    if severity in ["critical", "high"]:
                        highest_severity = severity
                        break
                    elif severity == "medium" and highest_severity == "low":
                        highest_severity = "medium"

                # 生成导入函数列表
                import_names = [
                    f"{imp['name']} (从 {imp['library']})" for imp, _ in import_list[:5]
                ]
                more_count = len(import_list) - len(import_names)

                # 添加发现
                result.findings.append(
                    {
                        "title": f"可疑的{category}相关导入",
                        "description": f"检测到{len(import_list)}个与{category}相关的导入函数",
                        "severity": highest_severity,
                        "category": "imports",
                        "details": (
                            f"样例: {', '.join(import_names)}"
                            + (f" 和其他{more_count}个" if more_count > 0 else "")
                        ),
                    }
                )

    def _check_packing(
        self,
        file_path: str,
        pe_info: Dict[str, Any],
        sections: List[Dict[str, Any]],
        result: AnalysisResult,
    ) -> None:
        """检查PE文件是否被打包或混淆

        Args:
            file_path: PE文件路径
            pe_info: PE头信息
            sections: 区段信息
            result: 分析结果
        """
        # 通过区段名检测打包器
        suspicious_section_names = [".ndata", "UPX", ".packed", "pebundle", ".MPRESS", ".adata"]
        packer_detected = False
        detected_packer = "未知"

        # 检查区段名
        for section in sections:
            # 检查是否有可疑区段名称
            for packer_name, signatures in PACKER_SIGNATURES.items():
                for sig in signatures:
                    sig_str = sig.decode("utf-8", errors="ignore")
                    if sig_str in section["name"]:
                        packer_detected = True
                        detected_packer = packer_name
                        break
                if packer_detected:
                    break

            if packer_detected:
                break

            # 检查已知的可疑区段名称
            for name in suspicious_section_names:
                if name in section["name"]:
                    packer_detected = True
                    break

            if packer_detected:
                break

            # 检查区段熵值
            if section["entropy"] > 7.0 and "x" in section["permissions"]:
                # 可执行区段的熵值很高，可能是打包或加密
                packer_detected = True
                break

        # 如果未通过区段检测到打包器，检查文件内容
        if not packer_detected:
            try:
                with open(file_path, "rb") as f:
                    data = f.read()

                    for packer_name, signatures in PACKER_SIGNATURES.items():
                        for sig in signatures:
                            if sig in data:
                                packer_detected = True
                                detected_packer = packer_name
                                break
                        if packer_detected:
                            break
            except Exception as e:
                logger.error(f"读取文件内容出错: {e!s}")

        # 如果检测到打包器，添加发现
        if packer_detected:
            result.findings.append(
                {
                    "title": f"检测到打包器: {detected_packer}",
                    "description": "二进制文件可能被打包或混淆",
                    "severity": "medium",
                    "category": "packing",
                    "details": "打包的二进制文件通常用于隐藏恶意代码、规避反病毒检测或保护知识产权。然而，这也使二进制分析变得更加困难，并可能用于掩盖恶意行为。",
                }
            )

    def _check_security_features(self, pe_info: Dict[str, Any], result: AnalysisResult) -> None:
        """检查PE文件的安全特性

        Args:
            pe_info: PE头信息
            result: 分析结果
        """
        # 检查ASLR
        if not pe_info["security_features"]["aslr"]:
            result.findings.append(
                {
                    "title": "未启用ASLR",
                    "description": "地址空间布局随机化未启用",
                    "severity": "medium",
                    "category": "security",
                    "details": "地址空间布局随机化(ASLR)是一种安全功能，通过随机化内存地址来防止某些类型的攻击，如返回导向编程(ROP)攻击。未启用ASLR使二进制文件更容易受到这类攻击。",
                }
            )

        # 检查DEP
        if not pe_info["security_features"]["dep"]:
            result.findings.append(
                {
                    "title": "未启用DEP",
                    "description": "数据执行保护未启用",
                    "severity": "medium",
                    "category": "security",
                    "details": "数据执行保护(DEP)通过将内存页标记为不可执行来防止代码注入攻击。未启用DEP使二进制文件更容易受到缓冲区溢出等攻击。",
                }
            )

        # 检查CFG
        if not pe_info["security_features"]["cfg"]:
            result.findings.append(
                {
                    "title": "未启用CFG",
                    "description": "控制流保护未启用",
                    "severity": "low",
                    "category": "security",
                    "details": "控制流防护(CFG)是一种微软开发的安全功能，通过验证间接调用的目标地址来防止控制流劫持攻击。未启用CFG使二进制文件更容易受到某些类型的代码重用攻击。",
                }
            )

        # 检查是否为调试版本
        if "has_debug_info" in pe_info and pe_info["has_debug_info"]:
            result.findings.append(
                {
                    "title": "包含调试信息",
                    "description": "二进制文件包含调试信息",
                    "severity": "low",
                    "category": "security",
                    "details": "包含调试信息的二进制文件可能泄露源代码结构、变量名和其他有助于分析的信息。发布版本通常应移除调试信息，以减小文件大小并防止信息泄露。",
                }
            )

    def _check_anti_debugging(
        self, imports: List[Dict[str, Any]], strings: List[str], result: AnalysisResult
    ) -> None:
        """检查反调试技术

        Args:
            imports: 导入函数列表
            strings: 字符串列表
            result: 分析结果
        """
        # 检查有无TLS回调
        if (
            "has_tls" in result.metadata.get("pe_info", {})
            and result.metadata["pe_info"]["has_tls"]
        ):
            result.findings.append(
                {
                    "title": "可能的反调试技术: TLS回调",
                    "description": "检测到TLS回调存在",
                    "severity": "medium",
                    "category": "anti_debugging",
                    "details": "线程本地存储(TLS)回调可以在程序入口点之前执行，这是一种常见的反调试技术，可以用来检测调试器或执行其他反分析行为。",
                }
            )

        # 通过字符串检查反调试
        anti_debug_strings = [
            "isDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "ProcessDebugPort",
            "ProcessDebugObjectHandle",
            "ProcessDebugFlags",
            "NtQueryInformationProcess",
            "ZwQueryInformationProcess",
            "HideThreadFromDebugger",
            "DebugActiveProcess",
            "OutputDebugString",
            "debugger detected",
            "anti-debug",
            "ollydbg",
            "immunity debugger",
            "x64dbg",
            "ida pro",
            "process explorer",
            "process monitor",
            "procmon",
            "wireshark",
            "fiddler",
        ]

        anti_debug_found = False
        for s in strings:
            if any(ad.lower() in s.lower() for ad in anti_debug_strings):
                anti_debug_found = True
                break

        if anti_debug_found:
            result.findings.append(
                {
                    "title": "可能的反调试技术: 字符串",
                    "description": "检测到与反调试相关的字符串",
                    "severity": "medium",
                    "category": "anti_debugging",
                    "details": "二进制文件中存在与反调试技术相关的字符串，表明可能实现了反分析机制。这些机制被用来阻止逆向工程和恶意代码分析。",
                }
            )


# 注册到工厂 - 暂时注释掉，使用统一的导入机制
# from ..core.analyzer_factory import AnalyzerFactory
# AnalyzerFactory.register_analyzer(PEAnalyzer, "pe")
# AnalyzerFactory.register_analyzer(PEAnalyzer, "exe")
# AnalyzerFactory.register_analyzer(PEAnalyzer, "dll")
