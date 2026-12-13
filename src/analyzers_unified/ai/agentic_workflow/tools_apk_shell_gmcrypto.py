#!/usr/bin/env python3
"""
APK壳检测 / 国密算法 / 安全SDK / ART Hook框架 / Native加固审计 (Alipay APK分析系列)
===================================================================================

5 tools:
  - detect_apk_in_so_shell:       检测APK-in-SO壳打包技术（.so文件实为ZIP/APK伪装）
  - detect_gm_crypto_usage:       检测国密算法使用（SM2/SM3/SM4/BabaSSL/NTLS协议）
  - detect_security_sdk:          检测商业安全SDK嵌入（SecurityGuard/DexGuard/梆梆/
                                  爱加密/腾讯乐固/360加固等）
  - detect_runtime_hook_framework: 检测ART级运行时Hook框架（DexAOP/Xposed/Epic/
                                   SandHook/YAHFA/Pine/LSPlant）
  - audit_native_binary_hardening: 审计所有Native .so文件安全加固状态（Stack
                                   Canary/RELRO/NX/PIE/FORTIFY_SOURCE）
"""

import logging
import os
import re
import struct
import zipfile
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: str = "", **kwargs: Any):  # type -> Any: ignore[misc]
        def _wrap(fn: Any) -> Any:
            fn.tool_name = name
            return fn

        return _wrap


# ──────────────────────────────────────────────────────────────
# ELF 常量与解析辅助
# ──────────────────────────────────────────────────────────────

ELF_MAGIC = b"\x7fELF"
PK_MAGIC = b"PK\x03\x04"

# ELF e_type
ET_DYN = 3

# ELF program header p_type
PT_NULL = 0
PT_LOAD = 1
PT_DYNAMIC = 2
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

# PT_DYNAMIC d_tag
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DT_BIND_NOW = 24

# ELF flags
PF_X = 0x1  # Execute
PF_W = 0x2  # Write
PF_R = 0x4  # Read

# ELF class (EI_CLASS byte at offset 4)
ELFCLASS32 = 1
ELFCLASS64 = 2


def _parse_elf_headers(data: bytes) -> Optional[Dict[str, Any]]:
    """
    最小化ELF头解析——不依赖外部库。
    返回: {elf_class, e_type, ph_list: [{p_type, p_flags}], dyn_tags: [int]}
    解析失败返回 None。
    """
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        return None

    elf_class = data[4]  # 1=32bit, 2=64bit
    endian = data[5]  # 1=LE, 2=BE
    end_char = "<" if endian == 1 else ">"

    try:
        if elf_class == ELFCLASS32:
            # 32-bit ELF header: e_type at 16, e_phoff at 28, e_phentsize at 42, e_phnum at 44
            (e_type,) = struct.unpack_from(f"{end_char}H", data, 16)
            (e_phoff,) = struct.unpack_from(f"{end_char}I", data, 28)
            (e_phentsize,) = struct.unpack_from(f"{end_char}H", data, 42)
            (e_phnum,) = struct.unpack_from(f"{end_char}H", data, 44)
            ph_fmt = f"{end_char}IIIIIIII"  # 32-bit phdr
            ph_size = 32
        else:
            # 64-bit ELF header
            (e_type,) = struct.unpack_from(f"{end_char}H", data, 16)
            (e_phoff,) = struct.unpack_from(f"{end_char}Q", data, 32)
            (e_phentsize,) = struct.unpack_from(f"{end_char}H", data, 54)
            (e_phnum,) = struct.unpack_from(f"{end_char}H", data, 56)
            ph_fmt = f"{end_char}IIQQQQQQ"  # 64-bit phdr (type, flags, offset, vaddr, paddr, filesz, memsz, align)
            ph_size = 56

        ph_list: List[Dict[str, Any]] = []
        dyn_tags: List[int] = []

        for i in range(min(e_phnum, 64)):  # max 64 segments
            off = e_phoff + i * e_phentsize
            if off + ph_size > len(data):
                break
            raw = struct.unpack_from(ph_fmt, data, off)
            if elf_class == ELFCLASS32:
                p_type, p_offset, _p_vaddr, _p_paddr, p_filesz, _p_memsz, p_flags, _p_align = raw
            else:
                p_type, p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = raw

            ph_list.append({"p_type": p_type, "p_flags": p_flags})

            # Parse DYNAMIC segment for DT_FLAGS / DT_BIND_NOW
            if p_type == PT_DYNAMIC and p_filesz > 0:
                dyn_off = p_offset
                if elf_class == ELFCLASS32:
                    entry_size = 8
                    dyn_fmt = f"{end_char}Ii"
                else:
                    entry_size = 16
                    dyn_fmt = f"{end_char}Qq"
                dyn_end = dyn_off + p_filesz
                pos = dyn_off
                while pos + entry_size <= min(dyn_end, len(data)):
                    d_tag, d_val = struct.unpack_from(dyn_fmt, data, pos)
                    if d_tag == 0:  # DT_NULL — end of table
                        break
                    dyn_tags.append(d_tag)
                    pos += entry_size

        return {
            "elf_class": elf_class,
            "e_type": e_type,
            "ph_list": ph_list,
            "dyn_tags": dyn_tags,
        }
    except struct.error:
        return None


def _extract_symbol_strings(data: bytes, max_bytes: int = 2 * 1024 * 1024) -> bytes:
    """Return a byte slice suitable for symbol scanning (limit large binaries)."""
    return data[:max_bytes]


# ──────────────────────────────────────────────────────────────
# Tool 1: detect_apk_in_so_shell
# ──────────────────────────────────────────────────────────────


class DetectApkInSoShellInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_apk_in_so_shell", args_schema=DetectApkInSoShellInput)
@standardize_tool_output
def detect_apk_in_so_shell(apk_path: str) -> Dict[str, Any]:
    """检测APK-in-SO壳打包技术：识别被伪装成Native库（.so）的ZIP/APK归档文件。
    常见于支付宝、微信等使用自研加固方案的超级APP（如UCB/VMP壳）。
    分析内嵌DEX/SO文件、SecurityGuard版本特征及UCB伴生文件。

    对应 CWE-494 (Download of Code Without Integrity Check) /
    CWE-506 (Embedded Malicious Code)。
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    packed_so_files: List[Dict[str, Any]] = []
    normal_so_files: List[str] = []
    ucb_files: List[str] = []
    findings: List[Dict[str, Any]] = []

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            all_names = set(zf.namelist())

            for name in all_names:
                if not (name.startswith("lib/") and name.endswith(".so")):
                    continue

                # Check for UCB companion pattern (libXXX.ucb.so / libXXX.version.so)
                basename = os.path.basename(name)
                if re.search(r"\.(ucb|ucbc|version|stub|wrap)\.so$", basename, re.IGNORECASE):
                    ucb_files.append(name)
                    continue

                try:
                    header = zf.read(name)[:4]
                except Exception:
                    continue

                if header == ELF_MAGIC:
                    normal_so_files.append(name)
                elif header[:2] == b"PK":
                    # APK-in-SO shell detected — treat as embedded ZIP
                    entry: Dict[str, Any] = {
                        "path": name,
                        "magic": header.hex(),
                        "inner_dex_count": 0,
                        "inner_so_count": 0,
                        "inner_files": [],
                        "security_guard_version": None,
                    }
                    try:
                        raw = zf.read(name)
                        with zipfile.ZipFile(__import__("io").BytesIO(raw), "r") as inner_zf:
                            inner_names = inner_zf.namelist()
                            entry["inner_files"] = inner_names[:50]  # cap listing
                            entry["inner_dex_count"] = sum(
                                1 for n in inner_names if n.endswith(".dex")
                            )
                            entry["inner_so_count"] = sum(
                                1 for n in inner_names if n.endswith(".so")
                            )

                            # Look for SecurityGuard version string in inner content
                            for iname in inner_names:
                                if "version" in iname.lower() or "sgmain" in iname.lower():
                                    try:
                                        sample = inner_zf.read(iname)[:4096]
                                        m = re.search(
                                            rb"SecurityGuard[^\x00]{0,30}(\d+\.\d+[\.\d]*)", sample
                                        )
                                        if m:
                                            entry["security_guard_version"] = m.group(1).decode(
                                                "utf-8", errors="replace"
                                            )
                                            break
                                    except Exception:
                                        pass
                    except Exception:
                        entry["inner_parse_error"] = True

                    packed_so_files.append(entry)

                    findings.append(
                        {
                            "vulnerability": "apk_in_so_shell_detected",
                            "severity": "high",
                            "cwe": "CWE-494",
                            "path": name,
                            "description": (
                                f"APK-in-SO壳: {name} 的magic为PK ZIP而非ELF；"
                                "内嵌代码在运行时动态解密释放，规避静态分析和签名验证。"
                            ),
                        }
                    )
                # else: skip unknown magic (could be compressed or encrypted)

    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    # UCB files imply advanced shell
    if ucb_files:
        findings.append(
            {
                "vulnerability": "ucb_companion_files_detected",
                "severity": "medium",
                "cwe": "CWE-506",
                "files": ucb_files,
                "description": (
                    f"发现 {len(ucb_files)} 个UCB/VMP伴生文件（.ucb.so/.version.so等），"
                    "表明使用了VMP(虚拟机保护)或UCB(统一代码打包)方案。"
                ),
            }
        )

    total_so = len(packed_so_files) + len(normal_so_files) + len(ucb_files)
    pack_ratio = len(packed_so_files) / total_so if total_so > 0 else 0.0

    if pack_ratio >= 0.5 and packed_so_files:
        risk_level = "critical"
    elif packed_so_files:
        risk_level = "high"
    elif ucb_files:
        risk_level = "medium"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_apk_in_so_shell",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "packed_so_files": packed_so_files,
        "normal_so_count": len(normal_so_files),
        "ucb_files": ucb_files,
        "findings": findings,
        "stats": {
            "total_so_files": total_so,
            "packed_so_count": len(packed_so_files),
            "ucb_count": len(ucb_files),
            "pack_ratio": round(pack_ratio, 3),
        },
        "remediation": [
            "APK-in-SO壳使静态分析工具（JADX/apktool）无法直接逆向内嵌代码；"
            "需先执行APK运行时内存转储（MemDump）或手动解压内层ZIP以获得真实DEX。",
            "建议结合动态分析（stnel/Frida内存钩挂）在libsgmain.so初始化后拦截ClassLoader以枚举运行时类。",
        ],
    }

    ArtifactRegistry.register("detect_apk_in_so_shell", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 2: detect_gm_crypto_usage
# ──────────────────────────────────────────────────────────────


class DetectGmCryptoInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


# Binary patterns for GM crypto detection
_GM_PATTERNS: Dict[str, List[bytes]] = {
    "SM2": [b"SM2", b"sm2_", b"AntGM", b"BabaSSL", b"Tongsuo", b"ossl_sm2", b"sm2_compute_z"],
    "SM3": [b"SM3", b"sm3_", b"HMAC-SM3", b"sm3_update", b"sm3_final"],
    "SM4": [b"SM4", b"sm4_", b"SM4-GCM", b"SM4-CBC", b"SM4-ECB", b"sm4_set_key", b"sm4_encrypt"],
    "NTLS": [
        b"NTLS_client",
        b"NTLS_server",
        b"ntls_construct",
        b"ntls_process",
        b"NTLS_METHOD",
        b"TLS_SM4",
        b"TLS_ECC_SM4",
    ],
    "BabaSSL": [b"BabaSSL", b"Tongsuo", b"BabaSSL 8.", b"BabaSSL/8"],
    "GM_Certificate": [b"SM2-with-SM3", b"ECC-SM2-SM4", b"OID_SM2", b"1.2.156.10197"],
}

_GM_JAVA_PATTERNS: List[bytes] = [
    b"org/bouncycastle/jcajce/provider/asymmetric/SM2",
    b"com/alibaba/wireless/security/open/SM",
    b"org/spongycastle/crypto/engines/SM4Engine",
    b"SM4Cipher",
    b"SM3Digest",
    b"SM2Signer",
    b"GmProvider",
    b"BcGMProvider",
]

_GM_CIPHER_SUITES: List[bytes] = [
    b"ECC-SM4-CBC-SM3",
    b"ECC-SM4-GCM-SM3",
    b"ECDHE-SM4-CBC-SM3",
    b"ECDHE-SM4-GCM-SM3",
    b"RSA-SM4-CBC-SM3",
    b"RSA-SM4-GCM-SM3",
]


def _scan_bytes_for_patterns(data: bytes, patterns: List[bytes]) -> List[str]:
    """Return list of matched pattern strings found in data."""
    found = []
    for pat in patterns:
        if pat in data:
            found.append(pat.decode("utf-8", errors="replace"))
    return found


@tool("detect_gm_crypto_usage", args_schema=DetectGmCryptoInput)
@standardize_tool_output
def detect_gm_crypto_usage(apk_path: str) -> Dict[str, Any]:
    """检测中国国密算法使用情况：SM2非对称加密、SM3哈希、SM4对称加密、
    BabaSSL/Tongsuo密码库及NTLS（国密TLS）协议。
    扫描Native SO文件的二进制符号及DEX的Java调用链，
    输出合规状态和算法使用证据。

    对应 MASVS-CRYPTO-1 / GB/T 32918 / GM/T 0024。
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    gm_algorithms_detected: Dict[str, Any] = {}
    libraries_with_gm: List[Dict[str, Any]] = []
    cipher_suites_found: List[str] = []
    java_gm_evidence: List[str] = []

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            all_names = zf.namelist()

            # --- Scan native SO files ---
            for name in all_names:
                if not (name.startswith("lib/") and name.endswith(".so")):
                    continue
                try:
                    raw = zf.read(name)
                except Exception:
                    continue

                # Skip APK-in-SO shells (PK magic)
                if raw[:2] == b"PK":
                    continue

                scan_data = _extract_symbol_strings(raw)
                lib_hits: Dict[str, List[str]] = {}

                for algo, patterns in _GM_PATTERNS.items():
                    matches = _scan_bytes_for_patterns(scan_data, patterns)
                    if matches:
                        lib_hits[algo] = matches
                        if algo not in gm_algorithms_detected:
                            gm_algorithms_detected[algo] = []
                        gm_algorithms_detected[algo].append(os.path.basename(name))

                # Check for GM cipher suites
                cs_found = _scan_bytes_for_patterns(scan_data, _GM_CIPHER_SUITES)
                if cs_found:
                    cipher_suites_found.extend(cs_found)
                    lib_hits["cipher_suites"] = cs_found

                if lib_hits:
                    libraries_with_gm.append(
                        {
                            "library": name,
                            "algorithms": lib_hits,
                        }
                    )

            # --- Scan DEX files for Java-level GM usage ---
            dex_data = b""
            for name in all_names:
                if name.endswith(".dex"):
                    try:
                        dex_data += zf.read(name)
                    except Exception:
                        pass

            for jpat in _GM_JAVA_PATTERNS:
                if jpat in dex_data:
                    java_gm_evidence.append(jpat.decode("utf-8", errors="replace"))

    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    # Determine compliance status
    has_sm2 = "SM2" in gm_algorithms_detected
    has_sm3 = "SM3" in gm_algorithms_detected
    has_sm4 = "SM4" in gm_algorithms_detected
    has_ntls = "NTLS" in gm_algorithms_detected
    has_babsssl = "BabaSSL" in gm_algorithms_detected

    compliance_status = {
        "gb_t_32918_sm2": "compliant" if has_sm2 else "not_detected",
        "gm_t_0004_sm3": "compliant" if has_sm3 else "not_detected",
        "gm_t_0002_sm4": "compliant" if has_sm4 else "not_detected",
        "gm_t_0024_ssl_tls": "compliant" if has_ntls else "not_detected",
        "overall": "compliant" if (has_sm2 or has_sm3 or has_sm4) else "no_gm_detected",
    }

    risk_level = "info"
    findings: List[Dict[str, Any]] = []

    if gm_algorithms_detected or java_gm_evidence:
        risk_level = "info"
        findings.append(
            {
                "finding": "gm_crypto_detected",
                "severity": "info",
                "description": (
                    f"检测到国密算法使用: {list(gm_algorithms_detected.keys())}；"
                    "符合中国商用密码合规要求（等保2.0/MLPS 2.0）。"
                ),
            }
        )
        if has_ntls:
            findings.append(
                {
                    "finding": "ntls_protocol_detected",
                    "severity": "info",
                    "description": "检测到NTLS国密TLS协议，支持双证书体系（签名证书+加密证书）。",
                }
            )
        if has_babsssl:
            findings.append(
                {
                    "finding": "babsssl_detected",
                    "severity": "info",
                    "description": (
                        "检测到BabaSSL/Tongsuo密码库（阿里巴巴开源，蚂蚁集团维护），"
                        "版本信息可从libssl.so中提取。"
                    ),
                }
            )
    else:
        risk_level = "info"
        findings.append(
            {
                "finding": "no_gm_crypto_detected",
                "severity": "info",
                "description": "未检测到国密算法；如应用面向中国市场，建议确认是否需要国密合规。",
            }
        )

    result = {
        "tool": "detect_gm_crypto_usage",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "gm_algorithms_detected": gm_algorithms_detected,
        "libraries_with_gm": libraries_with_gm,
        "cipher_suites_found": list(set(cipher_suites_found)),
        "java_gm_evidence": java_gm_evidence,
        "compliance_status": compliance_status,
        "findings": findings,
        "stats": {
            "libraries_scanned": len(libraries_with_gm),
            "algorithms_found": len(gm_algorithms_detected),
            "cipher_suites_count": len(set(cipher_suites_found)),
            "java_evidence_count": len(java_gm_evidence),
        },
    }

    ArtifactRegistry.register("detect_gm_crypto_usage", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 3: detect_security_sdk
# ──────────────────────────────────────────────────────────────


class DetectSecuritySdkInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


SDK_SIGNATURES: Dict[str, Dict[str, Any]] = {
    "SecurityGuard": {
        "files": [
            "libsgmain.so",
            "libsgsecuritybody.so",
            "libsgmiddletier.so",
            "libsgavmp.so",
            "libsgavmpx.so",
        ],
        "packages": [
            b"com/alibaba/wireless/security",
            b"com/taobao/wireless/security",
            b"com/alipay/mobile/security",
        ],
        "version_pattern": rb"SecurityGuard[_\-\s]*(\d+\.\d+[\.\d]*)",
        "vendor": "Alibaba/Ant Group",
        "description": "阿里巴巴SecurityGuard安全SDK（含VMP/反调试/设备指纹/风险识别）",
    },
    "DexGuard": {
        "files": ["libdexguard.so", "libdexguard-ultra.so"],
        "packages": [b"com/guardsquare", b"dexguard"],
        "version_pattern": rb"DexGuard[_\-\s]*(\d+\.\d+[\.\d]*)",
        "vendor": "Guardsquare",
        "description": "Guardsquare DexGuard商业APK加固（含DEX/资源加密/字符串混淆）",
    },
    "Bangcle": {
        "files": ["libsecexe.so", "libSecShell.so", "libddog.so"],
        "packages": [b"com/secneo", b"com/bangcle"],
        "version_pattern": None,
        "vendor": "梆梆安全",
        "description": "梆梆安全加固方案（含DEX加密/SO保护/防调试）",
    },
    "iJiami": {
        "files": ["libexec.so", "libexecmain.so", "ijiami.ajm"],
        "packages": [b"com/ijiami", b"com/shell"],
        "version_pattern": None,
        "vendor": "爱加密",
        "description": "爱加密商业APK加固（DEX整体加固/SO文件加密）",
    },
    "Tencent_Legu": {
        "files": ["libshell-super.2019.so", "libshella-2.10.0.so", "libshellx-super.so"],
        "packages": [b"com/tencent/StubShell", b"com/tencent/legu"],
        "version_pattern": rb"(?:legu|StubShell)[^\x00]{0,20}(\d+\.\d+[\.\d]*)",
        "vendor": "Tencent",
        "description": "腾讯乐固加固方案（含DEX加固/内存保护/反注入）",
    },
    "Qihoo360": {
        "files": ["libjiagu.so", "libjiagu_a.so", "libjiagu_x.so", "jiagu_verify.dat"],
        "packages": [b"com/stub/StubApp", b"com/qihoo360"],
        "version_pattern": None,
        "vendor": "360加固",
        "description": "360加固保方案（含DEX加密/Anti-Debug/内存混淆）",
    },
    "Baidu": {
        "files": ["libbaiduprotect.so", "libbaiduprotect_safe.so"],
        "packages": [b"com/baidu/protect", b"com/baidu/encrypt"],
        "version_pattern": None,
        "vendor": "百度加固",
        "description": "百度移动安全加固（DEX保护/反调试）",
    },
    "NetEase": {
        "files": ["libnesec.so"],
        "packages": [b"com/netease/nis"],
        "version_pattern": None,
        "vendor": "网易易盾",
        "description": "网易易盾安全加固",
    },
    "AppSealing": {
        "files": ["libAppSealing.so"],
        "packages": [b"com/inka/appsealing"],
        "version_pattern": None,
        "vendor": "INKA Entworks",
        "description": "AppSealing韩国商业加固方案",
    },
}

OBFUSCATOR_PATTERNS: Dict[str, bytes] = {
    "ProGuard": rb"(?:proguard|ProGuard)[_\-](?:obfuscated|map|mapping)",
    "R8": rb"(?:com/android/tools/r8|r8\..*dexlayout|R8 version)",
    "DexGuard_Obfus": rb"(?:DexGuard|com/guardsquare)[^\x00]{0,50}(?:obfuscat|encrypt|protect)",
    "Allatori": rb"Allatori",
}

RUNTIME_PROTECTION_PATTERNS: Dict[str, bytes] = {
    "root_detection": rb"(?:isRooted|checkRoot|detectRoot|SuperUser|su.*binary|/system/xbin/su)",
    "debugger_detection": rb"(?:isDebuggerConnected|TracerPid|ptrace.*detect|JDWP.*detect|anti.*debug)",
    "emulator_detection": rb"(?:isEmulator|goldfish|ranchu|generic.*product|android.*emulator|QEMU|Genymotion)",
    "hook_detection": rb"(?:detectHook|isHooked|xposed.*detect|frida.*detect|substrate.*detect|anti.*hook)",
    "tamper_detection": rb"(?:checkSignature|verifySign|signatureVerif|tamper.*detect|integrity.*check)",
    "ssl_pinning": rb"(?:CertificatePinner|checkServerTrusted|pinnedCerts|trustKit|SSLPinning)",
}


@tool("detect_security_sdk", args_schema=DetectSecuritySdkInput)
@standardize_tool_output
def detect_security_sdk(apk_path: str) -> Dict[str, Any]:
    """检测APK中嵌入的商业安全SDK（SecurityGuard/DexGuard/梆梆/爱加密/
    腾讯乐固/360加固/百度加固等）及混淆器（ProGuard/R8/Allatori）。
    同时识别运行时保护特性：Root检测、反调试、模拟器检测、Hook检测、
    完整性校验、SSL Pinning。输出整体保护强度评级。

    对应 MASVS-RESILIENCE-1/2/3/4。
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    detected_sdks: List[Dict[str, Any]] = []
    obfuscators: List[str] = []
    runtime_protections: List[str] = []

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            all_names_set = set(zf.namelist())

            # --- Check SDK file presence ---
            for sdk_name, sig in SDK_SIGNATURES.items():
                hits: List[str] = []
                for fname in sig["files"]:
                    # Check all arches
                    for arch in ("arm64-v8a", "armeabi-v7a", "x86_64", "x86", ""):
                        candidate = f"lib/{arch}/{fname}" if arch else f"lib/{fname}"
                        # Also check root level
                        if candidate in all_names_set or fname in all_names_set:
                            hits.append(fname)
                            break

                # Also check package name patterns in DEX
                pkg_hits: List[str] = []
                dex_sample = b""
                if not hits:
                    for name in all_names_set:
                        if name.endswith(".dex"):
                            try:
                                dex_sample += zf.read(name)[:65536]  # 64KB sample
                            except Exception:
                                pass
                            if len(dex_sample) > 65536 * 4:
                                break
                    for pkg_pat in sig["packages"]:
                        if pkg_pat in dex_sample:
                            pkg_hits.append(pkg_pat.decode("utf-8", errors="replace"))

                if hits or pkg_hits:
                    sdk_entry: Dict[str, Any] = {
                        "sdk": sdk_name,
                        "vendor": sig["vendor"],
                        "description": sig["description"],
                        "detected_files": hits,
                        "detected_packages": pkg_hits,
                        "version": None,
                    }
                    # Try version detection from .so binary
                    if hits and sig.get("version_pattern"):
                        for fname in hits:
                            for arch in ("arm64-v8a", "armeabi-v7a", "x86_64", "x86"):
                                candidate = f"lib/{arch}/{fname}"
                                if candidate in all_names_set:
                                    try:
                                        raw = zf.read(candidate)[:65536]
                                        m = re.search(sig["version_pattern"], raw)
                                        if m:
                                            sdk_entry["version"] = m.group(1).decode(
                                                "utf-8", errors="replace"
                                            )
                                            break
                                    except Exception:
                                        pass
                            if sdk_entry["version"]:
                                break
                    detected_sdks.append(sdk_entry)

            # --- Check obfuscators in DEX ---
            dex_data = b""
            for name in all_names_set:
                if name.endswith(".dex"):
                    try:
                        dex_data += zf.read(name)
                    except Exception:
                        pass

            for obf_name, pattern in OBFUSCATOR_PATTERNS.items():
                if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
                    obfuscators.append(obf_name)

            # --- Check runtime protection patterns ---
            scan_data = dex_data[: 4 * 1024 * 1024]  # 4MB cap
            for prot_name, pattern in RUNTIME_PROTECTION_PATTERNS.items():
                if re.search(pattern, scan_data, re.DOTALL | re.IGNORECASE):
                    runtime_protections.append(prot_name)

    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    # Compute protection level
    num_sdks = len(detected_sdks)
    num_prot = len(runtime_protections)

    if num_sdks >= 2 and num_prot >= 4:
        protection_level = "MILITARY"
    elif (num_sdks >= 1 and "SecurityGuard" in [s["sdk"] for s in detected_sdks]) or num_prot >= 4:
        protection_level = "ADVANCED"
    elif num_sdks >= 1 or num_prot >= 2:
        protection_level = "BASIC"
    else:
        protection_level = "NONE"

    findings: List[Dict[str, Any]] = []
    for sdk in detected_sdks:
        findings.append(
            {
                "finding": f"security_sdk_{sdk['sdk'].lower()}",
                "severity": "info",
                "description": f"检测到{sdk['vendor']} {sdk['sdk']}: {sdk['description']}",
            }
        )
    if obfuscators:
        findings.append(
            {
                "finding": "code_obfuscation_detected",
                "severity": "info",
                "description": f"检测到代码混淆器: {obfuscators}",
            }
        )

    result = {
        "tool": "detect_security_sdk",
        "apk_path": apk_path,
        "risk_level": "info",
        "protection_level": protection_level,
        "detected_sdks": detected_sdks,
        "obfuscators": obfuscators,
        "runtime_protections": runtime_protections,
        "findings": findings,
        "stats": {
            "sdk_count": num_sdks,
            "obfuscator_count": len(obfuscators),
            "runtime_protection_count": num_prot,
        },
        "notes": [
            f"保护强度: {protection_level}",
            "MILITARY级保护（≥2个SDK + ≥4项运行时保护）需要高级动态分析绕过。",
            "建议使用stnel配合AVD反检测hook脚本进行动态逆向。",
        ],
    }

    ArtifactRegistry.register("detect_security_sdk", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 4: detect_runtime_hook_framework
# ──────────────────────────────────────────────────────────────


class DetectRuntimeHookFrameworkInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


HOOK_FRAMEWORKS: Dict[str, Dict[str, Any]] = {
    "DexAOP_Athena": {
        "libs": ["libathena.so", "libdexaop.so"],
        "exports": [
            b"hookMethod",
            b"compileMethod",
            b"deCompileMethod",
            b"setHookMode",
            b"stopJit",
            b"startJit",
            b"AthenaHook",
        ],
        "java_patterns": [b"com/meituan/robust", b"com/alibaba/dexaop", b"Athena"],
        "description": "美团Robust/阿里DexAOP/雅典娜 — ART方法替换Hook框架，用于热更新和运行时补丁",
        "capabilities": ["method_replacement", "jit_control", "hot_patch"],
    },
    "Xposed": {
        "libs": ["libxposed_art.so", "libxposed.so"],
        "exports": [b"xposedCallHandler", b"XposedBridge", b"de.robv.android.xposed"],
        "java_patterns": [b"de/robv/android/xposed", b"XposedBridge", b"XC_MethodHook"],
        "description": "Xposed Framework — 经典ART Hook框架，支持模块化方法拦截",
        "capabilities": ["method_hook", "before_after_hook", "module_system"],
    },
    "Epic": {
        "libs": ["libepic.so"],
        "exports": [b"art_quick_to_interpreter", b"EpicNative", b"epic_hook"],
        "java_patterns": [b"me/weishu/epic", b"EpicHook", b"VirtualXposed"],
        "description": "Epic — 基于DEX方法JIT编译控制的Hook框架（VirtualXposed使用）",
        "capabilities": ["jit_manipulation", "method_intercept"],
    },
    "SandHook": {
        "libs": ["libsandhook.so", "libsandhook-native.so"],
        "exports": [b"SandHook", b"sand_hook_", b"art_jit_code_cache"],
        "java_patterns": [b"com/swift/sandhook", b"SandHookMethod"],
        "description": "SandHook — Android ART Hook框架，支持ARM32/64",
        "capabilities": ["inline_hook", "method_hook"],
    },
    "YAHFA": {
        "libs": ["libyahfa.so"],
        "exports": [b"YAHFA", b"yahfa_hook", b"hookFunction"],
        "java_patterns": [b"lab/sdya/yahfa", b"HookMain"],
        "description": "YAHFA — Yet Another Hook Framework for Android（基于指令替换）",
        "capabilities": ["instruction_replacement", "method_hook"],
    },
    "Pine": {
        "libs": ["libpine.so"],
        "exports": [b"PineConfig", b"Pine_hook", b"pine_art_"],
        "java_patterns": [b"top/canyie/pine", b"PineHook"],
        "description": "Pine — 现代ART Hook框架，支持Android 5-14",
        "capabilities": ["method_hook", "inline_hook"],
    },
    "LSPlant": {
        "libs": ["liblsplant.so"],
        "exports": [b"lsplant", b"LSPlant", b"lsplant_hook_"],
        "java_patterns": [b"org/lsposed/lsplant", b"LSPlantHook"],
        "description": "LSPlant — LSPosed团队维护的新一代ART Hook实现",
        "capabilities": ["art_hook", "method_replacement"],
    },
}

_ART_MANIPULATION_PATTERNS: Dict[str, bytes] = {
    "jit_code_cache_access": rb"JitCodeCache|jit_code_cache|kJitMinThreshold",
    "oat_file_manipulation": rb"OatFile|OatHeader|oat_header|\.oat",
    "dex_file_injection": rb"DexFile.*Load|loadDex|InMemoryDex|MultiDex.*inject",
    "class_linker_hook": rb"ClassLinker|FindClass.*hook|DefineClass.*intercept",
    "method_compiler_control": rb"CompileMethod|JitCompileTask|compiler_driver",
}


@tool("detect_runtime_hook_framework", args_schema=DetectRuntimeHookFrameworkInput)
@standardize_tool_output
def detect_runtime_hook_framework(apk_path: str) -> Dict[str, Any]:
    """检测APK中嵌入的ART运行时Hook框架：DexAOP/雅典娜、Xposed、
    Epic/VirtualXposed、SandHook、YAHFA、Pine、LSPlant。
    扫描Native导出符号特征及DEX中的Java调用模式，
    分析ART操控能力（JIT控制/方法编译控制/ClassLinker钩挂）。

    对应 MASVS-RESILIENCE-2/3/4。
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    detected_frameworks: List[Dict[str, Any]] = []
    art_manipulation_features: List[str] = []

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            all_names_set = set(zf.namelist())

            # Cache DEX data for Java pattern scanning
            dex_data = b""
            for name in all_names_set:
                if name.endswith(".dex"):
                    try:
                        dex_data += zf.read(name)
                    except Exception:
                        pass

            for fw_name, fw_sig in HOOK_FRAMEWORKS.items():
                so_hits: List[str] = []
                export_hits: List[str] = []
                java_hits: List[str] = []

                # Check .so presence
                for lib in fw_sig["libs"]:
                    for arch in ("arm64-v8a", "armeabi-v7a", "x86_64", "x86"):
                        candidate = f"lib/{arch}/{lib}"
                        if candidate in all_names_set:
                            so_hits.append(candidate)

                # Scan .so exports for hook-specific symbols
                for so_path in so_hits:
                    try:
                        raw = zf.read(so_path)
                    except Exception:
                        continue
                    scan = _extract_symbol_strings(raw)
                    for export_pat in fw_sig["exports"]:
                        if export_pat in scan:
                            export_hits.append(export_pat.decode("utf-8", errors="replace"))

                # Also scan all SOs even if library name doesn't match (embedded/renamed)
                if not so_hits:
                    for name in all_names_set:
                        if not (name.startswith("lib/") and name.endswith(".so")):
                            continue
                        try:
                            raw = zf.read(name)
                        except Exception:
                            continue
                        if raw[:2] == b"PK":
                            continue
                        scan = _extract_symbol_strings(raw, 1024 * 1024)
                        for export_pat in fw_sig["exports"]:
                            if export_pat in scan and name not in so_hits:
                                export_hits.append(
                                    f"{export_pat.decode('utf-8', errors='replace')} (in {name})"
                                )

                # Java-level checks
                for jpat in fw_sig["java_patterns"]:
                    if jpat in dex_data:
                        java_hits.append(jpat.decode("utf-8", errors="replace"))

                if so_hits or export_hits or java_hits:
                    detected_frameworks.append(
                        {
                            "framework": fw_name,
                            "description": fw_sig["description"],
                            "capabilities": fw_sig["capabilities"],
                            "detected_libs": so_hits,
                            "export_signatures": list(set(export_hits))[:10],
                            "java_patterns": java_hits,
                            "confidence": (
                                "high"
                                if (so_hits and export_hits)
                                else "medium"
                                if (so_hits or java_hits)
                                else "low"
                            ),
                        }
                    )

            # ART manipulation feature scan
            all_so_data = b""
            for name in all_names_set:
                if name.startswith("lib/") and name.endswith(".so"):
                    try:
                        raw = zf.read(name)
                        if raw[:4] == ELF_MAGIC:
                            all_so_data += raw[: 512 * 1024]  # 512KB per lib
                    except Exception:
                        pass
                    if len(all_so_data) > 16 * 1024 * 1024:
                        break

            for feat_name, pattern in _ART_MANIPULATION_PATTERNS.items():
                if re.search(pattern, all_so_data + dex_data, re.DOTALL | re.IGNORECASE):
                    art_manipulation_features.append(feat_name)

    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    findings: List[Dict[str, Any]] = []
    for fw in detected_frameworks:
        severity = "high" if fw["confidence"] == "high" else "medium"
        findings.append(
            {
                "finding": f"hook_framework_{fw['framework'].lower()}",
                "severity": severity,
                "description": (
                    f"检测到ART Hook框架 {fw['framework']} (置信度: {fw['confidence']}): "
                    f"{fw['description']}"
                ),
            }
        )

    risk_level = "info"
    if any(f["severity"] == "high" for f in findings):
        risk_level = "high"
    elif findings:
        risk_level = "medium"

    result = {
        "tool": "detect_runtime_hook_framework",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "detected_frameworks": detected_frameworks,
        "art_manipulation_features": art_manipulation_features,
        "findings": findings,
        "stats": {
            "frameworks_detected": len(detected_frameworks),
            "art_features_count": len(art_manipulation_features),
            "high_confidence_count": sum(
                1 for f in detected_frameworks if f["confidence"] == "high"
            ),
        },
        "notes": [
            "Hook框架的存在可能表示：(1)APK自身使用热更新/补丁机制；"
            "(2)第三方安全SDK使用Hook进行监控；"
            "(3)恶意代码注入（需结合行为分析确认）。",
            "高置信度检测（.so文件+导出符号均匹配）更可靠；低置信度（仅字符串匹配）可能误报。",
        ],
    }

    ArtifactRegistry.register("detect_runtime_hook_framework", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 5: audit_native_binary_hardening
# ──────────────────────────────────────────────────────────────


class AuditNativeBinaryHardeningInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


def _check_elf_hardening(data: bytes) -> Dict[str, Any]:
    """
    检查单个ELF文件的二进制安全加固特性。
    返回: {nx, pie, relro, full_relro, stack_canary, fortify, arch}
    """
    result: Dict[str, Any] = {
        "nx": False,
        "pie": False,
        "relro": False,
        "full_relro": False,
        "stack_canary": False,
        "fortify": False,
        "arch": "unknown",
        "parse_error": None,
    }

    parsed = _parse_elf_headers(data)
    if parsed is None:
        result["parse_error"] = "ELF parse failed"
        return result

    # Architecture from e_machine (byte 18-19)
    try:
        elf_class = data[4]
        end_char = "<" if data[5] == 1 else ">"
        (e_machine,) = struct.unpack_from(f"{end_char}H", data, 18)
        arch_map = {0x28: "arm32", 0xB7: "arm64", 0x03: "x86", 0x3E: "x86_64"}
        result["arch"] = arch_map.get(e_machine, f"e_machine=0x{e_machine:x}")
    except Exception:
        pass

    # PIE: ET_DYN in e_type
    result["pie"] = parsed["e_type"] == ET_DYN

    # NX, RELRO from program headers
    has_gnu_stack = False
    has_gnu_relro = False
    nx_stack = False

    for ph in parsed["ph_list"]:
        p_type = ph["p_type"]
        p_flags = ph["p_flags"]

        if p_type == PT_GNU_STACK:
            has_gnu_stack = True
            # NX: stack should NOT be executable
            nx_stack = not bool(p_flags & PF_X)

        if p_type == PT_GNU_RELRO:
            has_gnu_relro = True

    result["nx"] = (
        nx_stack if has_gnu_stack else False
    )  # Absent PT_GNU_STACK = NX disabled by default assumption
    result["relro"] = has_gnu_relro

    # Full RELRO: needs both PT_GNU_RELRO and DT_BIND_NOW (or DT_FLAGS with BIND_NOW bit)
    has_bind_now = DT_BIND_NOW in parsed["dyn_tags"]
    # DT_FLAGS with DF_BIND_NOW bit (0x8)
    if not has_bind_now:
        # We'd need to read the d_val for DT_FLAGS — the simple tag scan doesn't track values,
        # so approximate: full RELRO requires DT_BIND_NOW tag present
        pass
    result["full_relro"] = has_gnu_relro and has_bind_now

    # Stack Canary: look for __stack_chk_fail or __stack_chk_guard in symbol strings
    sym_data = _extract_symbol_strings(data)
    result["stack_canary"] = b"__stack_chk_fail" in sym_data or b"__stack_chk_guard" in sym_data

    # FORTIFY: look for __*_chk functions
    fortify_patterns = [
        b"__memcpy_chk",
        b"__memmove_chk",
        b"__memset_chk",
        b"__strcpy_chk",
        b"__strcat_chk",
        b"__sprintf_chk",
        b"__snprintf_chk",
        b"__vsprintf_chk",
        b"__read_chk",
        b"__fgets_chk",
        b"__strncat_chk",
    ]
    result["fortify"] = any(p in sym_data for p in fortify_patterns)

    return result


def _classify_hardening_risk(info: Dict[str, Any], size_bytes: int) -> Tuple[str, List[str]]:
    """
    Categorize hardening deficiencies into risk levels.
    Returns: (risk_level, [missing_features])
    """
    missing = []
    if not info["stack_canary"]:
        missing.append("stack_canary")
    if not info["relro"]:
        missing.append("relro")
    if not info["nx"]:
        missing.append("nx")
    if not info["pie"]:
        missing.append("pie")
    if not info["fortify"]:
        missing.append("fortify")
    if info["relro"] and not info["full_relro"]:
        missing.append("full_relro(partial_only)")

    large = size_bytes > 100 * 1024  # > 100KB
    no_canary = not info["stack_canary"]
    no_relro = not info["relro"]

    if no_canary and no_relro and large:
        risk = "CRITICAL"
    elif no_canary and large:
        risk = "HIGH"
    elif no_relro or (not info["nx"]):
        risk = "MEDIUM"
    elif missing:
        risk = "LOW"
    else:
        risk = "PASS"

    return risk, missing


@tool("audit_native_binary_hardening", args_schema=AuditNativeBinaryHardeningInput)
@standardize_tool_output
def audit_native_binary_hardening(apk_path: str) -> Dict[str, Any]:
    """全面审计APK中所有Native .so文件的二进制安全加固状态：
    Stack Canary（栈溢出保护）、RELRO（重定向表只读）、
    NX（不可执行栈）、PIE（位置无关代码）、FORTIFY_SOURCE（缓冲区函数检查）。
    跳过APK-in-SO壳文件（PK magic），仅分析真实ELF。
    输出每个库的加固状态及整体风险统计，标注CRITICAL/HIGH/MEDIUM/LOW/PASS。

    对应 MASVS-CODE-4 / CWE-121/122 (Stack/Heap Buffer Overflow) /
    CWE-676 (Use of Potentially Dangerous Function)。
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    library_results: List[Dict[str, Any]] = []
    skipped_non_elf: List[str] = []

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            all_names = zf.namelist()
            so_names = [n for n in all_names if n.startswith("lib/") and n.endswith(".so")]

            for name in so_names:
                # Skip UCB/companion files
                basename = os.path.basename(name)
                if re.search(r"\.(ucb|ucbc|version|stub|wrap)\.so$", basename, re.IGNORECASE):
                    skipped_non_elf.append(name)
                    continue

                try:
                    raw = zf.read(name)
                except Exception:
                    continue

                size_bytes = len(raw)

                # Skip APK-in-SO shells
                if raw[:4] != ELF_MAGIC:
                    skipped_non_elf.append(name)
                    continue

                hardening = _check_elf_hardening(raw)
                risk_level, missing_features = _classify_hardening_risk(hardening, size_bytes)

                library_results.append(
                    {
                        "library": name,
                        "size_bytes": size_bytes,
                        "arch": hardening["arch"],
                        "stack_canary": hardening["stack_canary"],
                        "nx": hardening["nx"],
                        "pie": hardening["pie"],
                        "relro": hardening["relro"],
                        "full_relro": hardening["full_relro"],
                        "fortify": hardening["fortify"],
                        "risk": risk_level,
                        "missing_features": missing_features,
                        "parse_error": hardening.get("parse_error"),
                    }
                )

    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    # Statistics
    total = len(library_results)
    risk_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "PASS": 0}
    for lr in library_results:
        risk_counts[lr["risk"]] = risk_counts.get(lr["risk"], 0) + 1

    feature_stats = {
        "stack_canary_pct": round(
            sum(1 for r in library_results if r["stack_canary"]) / max(total, 1) * 100, 1
        ),
        "nx_pct": round(sum(1 for r in library_results if r["nx"]) / max(total, 1) * 100, 1),
        "pie_pct": round(sum(1 for r in library_results if r["pie"]) / max(total, 1) * 100, 1),
        "relro_pct": round(sum(1 for r in library_results if r["relro"]) / max(total, 1) * 100, 1),
        "full_relro_pct": round(
            sum(1 for r in library_results if r["full_relro"]) / max(total, 1) * 100, 1
        ),
        "fortify_pct": round(
            sum(1 for r in library_results if r["fortify"]) / max(total, 1) * 100, 1
        ),
    }

    # Overall risk
    if risk_counts["CRITICAL"] >= 1:
        overall_risk = "CRITICAL"
    elif risk_counts["HIGH"] >= 3:
        overall_risk = "HIGH"
    elif risk_counts["HIGH"] >= 1:
        overall_risk = "MEDIUM"
    elif risk_counts["MEDIUM"] >= 1:
        overall_risk = "LOW"
    else:
        overall_risk = "PASS"

    # Build findings for worst offenders
    findings: List[Dict[str, Any]] = []
    for lr in sorted(
        library_results,
        key=lambda x: ["PASS", "LOW", "MEDIUM", "HIGH", "CRITICAL"].index(x["risk"]),
        reverse=True,
    ):
        if lr["risk"] in ("CRITICAL", "HIGH"):
            findings.append(
                {
                    "finding": "native_hardening_deficiency",
                    "severity": lr["risk"].lower(),
                    "library": lr["library"],
                    "cwe": "CWE-121" if not lr["stack_canary"] else "CWE-676",
                    "missing_features": lr["missing_features"],
                    "description": (
                        f"{lr['library']} ({lr['arch']}, {lr['size_bytes'] // 1024}KB) 缺少加固特性: "
                        f"{', '.join(lr['missing_features'])}。"
                        f"{'无Stack Canary的大型库存在栈溢出漏洞利用风险。' if not lr['stack_canary'] else ''}"
                        f"{'无RELRO时GOT/PLT可被写入，存在函数指针劫持风险。' if not lr['relro'] else ''}"
                    ),
                }
            )

    result = {
        "tool": "audit_native_binary_hardening",
        "apk_path": apk_path,
        "risk_level": overall_risk.lower() if overall_risk != "PASS" else "info",
        "overall_risk": overall_risk,
        "library_results": library_results,
        "skipped_non_elf": skipped_non_elf,
        "findings": findings,
        "risk_summary": risk_counts,
        "feature_coverage": feature_stats,
        "stats": {
            "total_elf_so": total,
            "skipped_count": len(skipped_non_elf),
            "critical_count": risk_counts["CRITICAL"],
            "high_count": risk_counts["HIGH"],
            "pass_count": risk_counts["PASS"],
        },
        "remediation": [],
    }

    if risk_counts["CRITICAL"] > 0 or risk_counts["HIGH"] > 0:
        result["remediation"].append(
            "在Android.mk/CMakeLists.txt中启用: "
            "-fstack-protector-all (Stack Canary), "
            "-z,relro -z,now (Full RELRO), "
            "-fPIE -pie (PIE), "
            "-D_FORTIFY_SOURCE=2 (FORTIFY)。"
        )
    if feature_stats["nx_pct"] < 100:
        result["remediation"].append(
            "确保所有.so不包含可执行栈；检查是否有内联汇编使用PROT_EXEC mmap。"
        )
    if feature_stats["full_relro_pct"] < 50:
        result["remediation"].append(
            "在链接器标志中添加 -Wl,-z,now 启用Full RELRO（BIND_NOW），"
            "防止GOT overwrite攻击（如ret2plt/ROP链构建）。"
        )

    ArtifactRegistry.register("audit_native_binary_hardening", result)
    return result
