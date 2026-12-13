#!/usr/bin/env python3
"""
Generic Binary Analysis Tools (ELF/PE/Mach-O)
===============================================
iter38 A2: 全格式Agent工具集 — 通用二进制分析(非APK)。

提供与APK工具对等的初始化和头部分析能力，使LangGraph Agent
能够分析ELF、PE、Mach-O格式的二进制文件。
"""

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


logger = logging.getLogger(__name__)

# Backend integration: binary analysis engines
try:
    from src.analyzers_unified.binary.enhanced_binary_analyzer import EnhancedBinaryAnalyzer

    _HAS_ENHANCED_BINARY = True
except ImportError:
    _HAS_ENHANCED_BINARY = False

try:
    from src.analyzers_unified.binary.debug_info_extractor import DebugInfoExtractor

    _HAS_DEBUG_EXTRACTOR = True
except ImportError:
    _HAS_DEBUG_EXTRACTOR = False

try:
    from langchain_core.tools import tool
except ImportError:

    def tool(name: str = None, **kwargs: Any) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        return decorator


from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    ToolResultCache,
    standardize_tool_output,
)


# =============================================================================
# 文件格式检测
# =============================================================================

# Magic bytes → format mapping
_MAGIC_SIGNATURES = {
    b"\x7fELF": "elf",
    b"MZ": "pe",
    b"\xcf\xfa\xed\xfe": "macho",  # Mach-O 64-bit
    b"\xce\xfa\xed\xfe": "macho",  # Mach-O 32-bit
    b"\xca\xfe\xba\xbe": "macho_fat",  # Mach-O universal/fat
    b"PK": "apk_or_zip",  # ZIP (APK/JAR)
    # Firmware formats
    b"\x27\x05\x19\x56": "firmware_uimage",  # U-Boot uImage header
    b"hsqs": "firmware_squashfs",  # SquashFS little-endian
    b"sqsh": "firmware_squashfs",  # SquashFS big-endian
    b"\x85\x19\x01\xe0": "firmware_cramfs",  # CramFS
}


def detect_binary_format(file_path: str) -> str:
    """检测二进制文件格式。返回: elf/pe/macho/macho_fat/apk/unknown"""
    if not file_path or not os.path.exists(file_path):
        return "unknown"

    # 基于magic bytes
    try:
        with open(file_path, "rb") as f:
            header = f.read(16)
    except Exception:
        return "unknown"

    for magic, fmt in _MAGIC_SIGNATURES.items():
        if header[: len(magic)] == magic:
            if fmt == "apk_or_zip":
                # 区分APK和普通ZIP
                return "apk" if file_path.endswith(".apk") else "zip"
            return fmt

    # 扩展名降级
    ext = os.path.splitext(file_path)[1].lower()
    ext_map = {
        ".elf": "elf",
        ".so": "elf",
        ".o": "elf",
        ".exe": "pe",
        ".dll": "pe",
        ".sys": "pe",
        ".dylib": "macho",
        ".bundle": "macho",
        ".apk": "apk",
        # Firmware formats
        ".bin": "firmware",
        ".img": "firmware",
        ".hex": "firmware",
        ".trx": "firmware",
        ".chk": "firmware",
        # Router config backup formats
        ".rsc": "router_config",
        ".cfg": "router_config",
        ".backup": "router_config",
    }
    return ext_map.get(ext, "unknown")


# =============================================================================
# Input Schemas
# =============================================================================


class InitBinaryWorkspaceInput(BaseModel):
    """二进制工作区初始化输入"""

    file_path: str = Field(description="二进制文件路径 (ELF/PE/Mach-O)")
    task_id: Optional[str] = Field(default=None, description="任务ID")


class AnalyzeBinaryHeadersInput(BaseModel):
    """二进制头部分析输入"""

    file_path: str = Field(description="二进制文件路径")
    workspace_path: Optional[str] = Field(default=None, description="工作区路径")


class ScanBinaryStringsInput(BaseModel):
    """二进制字符串扫描输入"""

    file_path: Optional[str] = Field(
        default=None, description="二进制文件路径(可空，自动从workspace获取)"
    )
    min_length: int = Field(default=6, description="最小字符串长度")


# =============================================================================
# Tools
# =============================================================================


@tool("init_binary_workspace", args_schema=InitBinaryWorkspaceInput)
@standardize_tool_output
def init_binary_workspace(
    file_path: str,
    task_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    初始化二进制分析工作区 (ELF/PE/Mach-O)。
    创建标准化目录结构，检测文件格式，提取基础元信息。
    返回工作区路径、文件格式和基础信息摘要。
    """
    if not file_path or not os.path.exists(file_path):
        return {"success": False, "error": f"文件不存在: {file_path}"}

    file_size = os.path.getsize(file_path)
    if file_size < 64:
        return {"success": False, "error": f"文件过小({file_size}B)，可能损坏"}

    # 1. 检测格式
    fmt = detect_binary_format(file_path)
    if fmt in ("unknown", "apk", "zip"):
        return {
            "success": False,
            "error": f"非二进制格式(检测为{fmt}), 请使用init_workspace处理APK",
        }

    # 2. SHA256
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            hasher.update(chunk)
    file_hash = hasher.hexdigest()

    # 3. 创建工作区
    ws_path = os.path.join(tempfile.gettempdir(), f"sentinel_bin_{file_hash}")
    os.makedirs(ws_path, exist_ok=True)
    os.makedirs(os.path.join(ws_path, "artifacts"), exist_ok=True)
    os.makedirs(os.path.join(ws_path, "reports"), exist_ok=True)
    os.makedirs(os.path.join(ws_path, "disasm"), exist_ok=True)

    # 4. 创建符号链接或复制文件到工作区
    target_link = os.path.join(ws_path, os.path.basename(file_path)) if ws_path else None
    if not target_link or not os.path.exists(target_link):
        try:
            os.symlink(os.path.abspath(file_path), target_link)
        except OSError:
            shutil.copy2(file_path, target_link)

    # 5. 基础信息提取
    info: Dict[str, Any] = {
        "format": fmt,
        "file_size": file_size,
        "sha256": file_hash,
        "file_name": os.path.basename(file_path),
    }

    # file命令获取描述
    file_bin = shutil.which("file")
    if file_bin:
        try:
            result = subprocess.run(
                [file_bin, "-b", file_path], capture_output=True, text=True, timeout=10
            )
            info["file_description"] = result.stdout.strip()[:200]
        except Exception:
            pass

    # 架构检测
    if fmt == "elf":
        info.update(_elf_basic_info(file_path))
    elif fmt == "pe":
        info.update(_pe_basic_info(file_path))
    elif fmt in ("macho", "macho_fat"):
        info.update(_macho_basic_info(file_path))

    logger.info(f"Binary workspace initialized: {ws_path} ({fmt})")

    return {
        "success": True,
        "file_path": file_path,
        "workspace_path": ws_path,
        "binary_info": info,
        "format": fmt,
        "summary": {
            "format": fmt,
            "size_mb": round(file_size / (1024 * 1024), 2),
            "arch": info.get("arch", "unknown"),
        },
    }


@tool("analyze_binary_headers", args_schema=AnalyzeBinaryHeadersInput)
@standardize_tool_output
def analyze_binary_headers(
    file_path: str,
    workspace_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    分析二进制文件头部结构 (ELF sections/PE imports/Mach-O load commands)。
    提取安全相关属性: 保护机制(NX/PIE/ASLR/Canary)、导入导出、段信息。
    返回格式化的头部分析结果和安全评估。支持增量缓存(iter40)。
    """
    if not file_path or not os.path.exists(file_path):
        return {"success": False, "error": f"文件不存在: {file_path}"}

    # iter40: 增量缓存 — 同一文件重复分析秒级返回
    file_hash = _file_hash(file_path)
    cached = ToolResultCache.get(file_hash, "analyze_binary_headers")
    if cached is not None:
        return json.loads(cached) if isinstance(cached, str) else cached

    fmt = detect_binary_format(file_path)
    result: Dict[str, Any] = {
        "format": fmt,
        "file_name": os.path.basename(file_path),
        "protections": {},
        "sections": [],
        "imports": [],
        "exports": [],
        "security_findings": [],
    }

    # Backend integration: Try enhanced binary analyzer first
    if _HAS_ENHANCED_BINARY and _HAS_DEBUG_EXTRACTOR:
        try:
            analyzer = EnhancedBinaryAnalyzer()
            metadata = analyzer.analyze(file_path)
            if metadata:
                result["protections"].update(metadata.protections or {})
                if hasattr(metadata, "imports"):
                    result["imports"] = metadata.imports or []
                if hasattr(metadata, "exports"):
                    result["exports"] = metadata.exports or []
        except Exception as e:
            logger.debug(f"EnhancedBinaryAnalyzer failed: {e}, falling back to regex")

    if fmt == "elf":
        _analyze_elf_headers(file_path, result)
    elif fmt == "pe":
        _analyze_pe_headers(file_path, result)
    elif fmt in ("macho", "macho_fat"):
        _analyze_macho_headers(file_path, result)
    else:
        return {"success": False, "error": f"不支持的格式: {fmt}"}

    final = {"success": True, **result}
    # iter40: 写入缓存
    ToolResultCache.put(file_hash, "analyze_binary_headers", json.dumps(final, default=str))
    return final


@tool("scan_binary_strings", args_schema=ScanBinaryStringsInput)
@standardize_tool_output
def scan_binary_strings(
    file_path: Optional[str] = None,
    min_length: int = 6,
) -> Dict[str, Any]:
    """
    扫描二进制文件中的可打印字符串，检测敏感信息。
    识别: URL/IP地址/邮箱/文件路径/API密钥/加密常量/调试信息。
    返回分类后的字符串列表和安全发现。支持增量缓存(iter40)。
    """
    # 自动从ArtifactRegistry/workspace获取file_path
    if not file_path:
        file_path = ArtifactRegistry.find("apk_path") or ArtifactRegistry.find("binary_path")
        if not file_path:
            # 尝试从workspace获取
            ws = ArtifactRegistry.find("workspace_path")
            if ws:
                for ext in ("*.so", "*.elf", "*.dll", "*.exe", "*.dylib", "*.apk"):
                    import glob as _glob

                    matches = _glob.glob(os.path.join(ws, "**", ext), recursive=True)
                    if matches:
                        file_path = matches[0]
                        break
    if not file_path or not os.path.exists(file_path):
        return {"success": False, "error": f"文件不存在: {file_path}"}

    # iter40: 增量缓存
    file_hash = _file_hash(file_path)
    cache_key = f"scan_binary_strings_min{min_length}"
    cached = ToolResultCache.get(file_hash, cache_key)
    if cached is not None:
        return json.loads(cached) if isinstance(cached, str) else cached

    strings_bin = shutil.which("strings")
    if not strings_bin:
        return {"success": False, "error": "strings命令不可用"}

    try:
        result = subprocess.run(
            [strings_bin, f"-n{min_length}", file_path], capture_output=True, text=True, timeout=30
        )
        all_strings = result.stdout.splitlines()
    except Exception as e:
        return {"success": False, "error": f"strings执行失败: {e}"}

    # 分类
    urls = []
    ips = []
    paths = []
    keys_and_secrets = []
    crypto_constants = []
    debug_info = []
    findings = []

    url_re = re.compile(r'https?://[^\s"\'<>]+')
    ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    path_re = re.compile(r"(?:/[a-zA-Z0-9._-]+){3,}")
    key_re = re.compile(r"(?i)(api[_-]?key|secret|token|password|auth)[=:]\s*\S+")
    crypto_re = re.compile(
        r"(?i)(AES|RSA|SHA[0-9]*|HMAC|DES|Blowfish|ECDSA|curve25519)", re.IGNORECASE
    )
    debug_re = re.compile(r"(?i)(debug|assert|log|trace|error|warning|panic|abort)")

    for s in all_strings[:10000]:  # 限制10K条
        if url_re.search(s):
            urls.append(s[:200])
        if ip_re.search(s) and not s.startswith("0.0."):
            ips.append(s[:100])
        if path_re.search(s):
            paths.append(s[:200])
        if key_re.search(s):
            keys_and_secrets.append(s[:200])
            findings.append(
                {
                    "title": "Potential Hardcoded Secret",
                    "description": f"Possible secret in binary: {s[:80]}...",
                    "severity": "high",
                    "masvs_category": "MASVS-STORAGE",
                }
            )
        if crypto_re.search(s):
            crypto_constants.append(s[:100])
        if debug_re.search(s):
            debug_info.append(s[:100])

    # IP地址发现
    unique_ips = list(set(ips))[:20]
    if unique_ips:
        findings.append(
            {
                "title": "Embedded IP Addresses",
                "description": f"Found {len(unique_ips)} unique IPs: {', '.join(unique_ips[:5])}",
                "severity": "medium",
                "masvs_category": "MASVS-NETWORK",
            }
        )

    final = {
        "success": True,
        "total_strings": len(all_strings),
        "classified": {
            "urls": urls[:50],
            "ip_addresses": unique_ips,
            "file_paths": paths[:30],
            "secrets": keys_and_secrets[:20],
            "crypto_references": list(set(crypto_constants))[:30],
            "debug_strings": debug_info[:30],
        },
        "security_findings": findings,
        "summary": {
            "total": len(all_strings),
            "urls": len(urls),
            "ips": len(unique_ips),
            "secrets": len(keys_and_secrets),
            "crypto": len(set(crypto_constants)),
        },
    }

    # === R36 Backend Enrichment: DebugInfoExtractor调试信息提取 ===
    if _HAS_DEBUG_EXTRACTOR:
        try:
            extractor = DebugInfoExtractor()
            debug_info_extracted = extractor.extract_debug_info(file_path)
            if debug_info_extracted:
                final["debug_extractor_enrichment"] = {
                    "available": True,
                    "debug_data": (
                        debug_info_extracted
                        if isinstance(debug_info_extracted, (dict, list))
                        else str(debug_info_extracted)[:500]
                    ),
                }
        except Exception as e:
            logger.debug(f"DebugInfoExtractor enrichment failed: {e}")

    # iter40: 写入缓存
    ToolResultCache.put(file_hash, cache_key, json.dumps(final, default=str))
    return final


# =============================================================================
# Helpers
# =============================================================================


def _file_hash(file_path: str) -> str:
    """快速计算文件SHA256"""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# =============================================================================
# Format-specific helpers
# =============================================================================


def _elf_basic_info(file_path: str) -> Dict[str, Any]:
    """ELF基础信息提取"""
    info: Dict[str, Any] = {}
    readelf = shutil.which("readelf")
    if not readelf:
        # macOS fallback
        file_bin = shutil.which("file")
        if file_bin:
            try:
                r = subprocess.run(
                    [file_bin, "-b", file_path], capture_output=True, text=True, timeout=5
                )
                desc = r.stdout.strip()
                if "ARM" in desc or "aarch64" in desc:
                    info["arch"] = "ARM64" if "64" in desc or "aarch64" in desc else "ARM"
                elif "x86-64" in desc or "x86_64" in desc:
                    info["arch"] = "x86_64"
                elif "Intel 80386" in desc or "i386" in desc:
                    info["arch"] = "x86"
                if "shared object" in desc:
                    info["type"] = "shared_object"
                elif "executable" in desc:
                    info["type"] = "executable"
            except Exception:
                pass
        return info

    try:
        r = subprocess.run([readelf, "-h", file_path], capture_output=True, text=True, timeout=10)
        for line in r.stdout.splitlines():
            if "Machine:" in line:
                info["arch"] = line.split(":")[-1].strip()
            elif "Type:" in line:
                info["type"] = line.split(":")[-1].strip()
            elif "Entry point" in line:
                info["entry_point"] = line.split(":")[-1].strip()
    except Exception:
        pass
    return info


def _pe_basic_info(file_path: str) -> Dict[str, Any]:
    """PE基础信息提取"""
    info: Dict[str, Any] = {}
    try:
        import pefile

        pe = pefile.PE(file_path, fast_load=True)
        info["arch"] = "x86_64" if pe.FILE_HEADER.Machine == 0x8664 else "x86"
        info["type"] = "DLL" if pe.is_dll() else "EXE"
        info["subsystem"] = pe.OPTIONAL_HEADER.Subsystem
        info["entry_point"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        info["timestamp"] = pe.FILE_HEADER.TimeDateStamp
        pe.close()
    except ImportError:
        # pefile不可用，使用file命令
        file_bin = shutil.which("file")
        if file_bin:
            try:
                r = subprocess.run(
                    [file_bin, "-b", file_path], capture_output=True, text=True, timeout=5
                )
                desc = r.stdout.strip()
                info["arch"] = "x86_64" if "x86-64" in desc else "x86"
                info["type"] = "DLL" if "DLL" in desc else "EXE"
            except Exception:
                pass
    except Exception:
        pass
    return info


def _macho_basic_info(file_path: str) -> Dict[str, Any]:
    """Mach-O基础信息提取"""
    info: Dict[str, Any] = {}
    otool = shutil.which("otool")
    if not otool:
        return info
    try:
        r = subprocess.run([otool, "-h", file_path], capture_output=True, text=True, timeout=10)
        for line in r.stdout.splitlines():
            line = line.strip()
            if "ARM64" in line.upper() or "AARCH64" in line.upper():
                info["arch"] = "ARM64"
            elif "X86_64" in line.upper():
                info["arch"] = "x86_64"
            if "EXECUTE" in line.upper():
                info["type"] = "executable"
            elif "DYLIB" in line.upper():
                info["type"] = "dynamic_library"
            elif "BUNDLE" in line.upper():
                info["type"] = "bundle"
    except Exception:
        pass
    return info


def _analyze_elf_headers(file_path: str, result: Dict[str, Any]) -> None:
    """ELF头部深度分析"""
    # 保护机制检查
    protections = result["protections"]

    # checksec等效检查
    readelf = shutil.which("readelf")
    nm_bin = shutil.which("nm")

    if readelf:
        try:
            # NX (No Execute)
            r = subprocess.run(
                [readelf, "-l", file_path], capture_output=True, text=True, timeout=10
            )
            protections["nx"] = "GNU_STACK" in r.stdout and "RWE" not in r.stdout
            # PIE
            protections["pie"] = "DYN (Position-Independent" in r.stdout or "Type: DYN" in r.stdout

            # RELRO
            if "GNU_RELRO" in r.stdout:
                r2 = subprocess.run(
                    [readelf, "-d", file_path], capture_output=True, text=True, timeout=10
                )
                protections["relro"] = "Full RELRO" if "BIND_NOW" in r2.stdout else "Partial RELRO"
            else:
                protections["relro"] = "No RELRO"

            # Sections
            r3 = subprocess.run(
                [readelf, "-S", file_path], capture_output=True, text=True, timeout=10
            )
            for line in r3.stdout.splitlines():
                if line.strip().startswith("["):
                    parts = line.split()
                    if len(parts) >= 7:
                        try:
                            name_idx = next(i for i, p in enumerate(parts) if p.startswith("."))
                            result["sections"].append(
                                {
                                    "name": parts[name_idx],
                                    "type": (
                                        parts[name_idx + 1] if name_idx + 1 < len(parts) else ""
                                    ),
                                }
                            )
                        except StopIteration:
                            pass

            # Stack Canary
            r4 = subprocess.run(
                [readelf, "-s", file_path], capture_output=True, text=True, timeout=10
            )
            protections["canary"] = "__stack_chk_fail" in r4.stdout

            # Fortify
            protections["fortify"] = "__fortify_fail" in r4.stdout or "_chk" in r4.stdout

        except Exception as e:
            logger.debug(f"readelf分析失败: {e}")
    else:
        # macOS: 使用nm和otool替代
        try:
            if nm_bin:
                r = subprocess.run(
                    [nm_bin, "-D", file_path], capture_output=True, text=True, timeout=10
                )
                protections["canary"] = "__stack_chk_fail" in r.stdout
                protections["fortify"] = "__fortify_fail" in r.stdout or "_chk" in r.stdout

                # 导入/导出
                for line in r.stdout.splitlines()[:100]:
                    parts = line.strip().split()
                    if len(parts) >= 2:
                        sym_type = parts[-2] if len(parts) >= 3 else ""
                        sym_name = parts[-1]
                        if sym_type == "U":
                            result["imports"].append(sym_name)
                        elif sym_type in ("T", "D", "B"):
                            result["exports"].append(sym_name)
        except Exception:
            pass

    # 安全发现
    findings = result["security_findings"]
    if not protections.get("nx"):
        findings.append(
            {
                "title": "NX (No Execute) Disabled",
                "description": "Executable stack segment found, enables stack-based code execution",
                "severity": "high",
                "masvs_category": "MASVS-CODE",
                "cwe": ["CWE-119"],
            }
        )
    if not protections.get("pie"):
        findings.append(
            {
                "title": "PIE (Position Independent Executable) Disabled",
                "description": "Binary not compiled as PIE, ASLR effectiveness reduced",
                "severity": "medium",
                "masvs_category": "MASVS-RESILIENCE",
            }
        )
    if not protections.get("canary"):
        findings.append(
            {
                "title": "Stack Canary Missing",
                "description": "No stack protector detected, vulnerable to buffer overflows",
                "severity": "high",
                "masvs_category": "MASVS-CODE",
                "cwe": ["CWE-120"],
            }
        )
    if protections.get("relro") == "No RELRO":
        findings.append(
            {
                "title": "RELRO Disabled",
                "description": "GOT entries writable, vulnerable to GOT overwrite attacks",
                "severity": "medium",
                "masvs_category": "MASVS-CODE",
            }
        )


def _analyze_pe_headers(file_path: str, result: Dict[str, Any]) -> None:
    """PE头部深度分析"""
    protections = result["protections"]
    findings = result["security_findings"]

    try:
        import pefile

        pe = pefile.PE(file_path)

        # 保护机制
        protections["aslr"] = bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0040)
        protections["dep"] = bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0100)
        protections["seh"] = not bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x0400)
        protections["cfg"] = bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x4000)
        protections["authenticode"] = hasattr(pe, "DIRECTORY_ENTRY_SECURITY")

        # Sections
        for section in pe.sections:
            name = section.Name.decode("utf-8", errors="replace").strip("\x00")
            result["sections"].append(
                {
                    "name": name,
                    "size": section.SizeOfRawData,
                    "entropy": round(section.get_entropy(), 2),
                    "writable_executable": bool(section.Characteristics & 0xC0000000 == 0xC0000000),
                }
            )
            if section.Characteristics & 0xC0000000 == 0xC0000000:
                findings.append(
                    {
                        "title": f"Section '{name}' is Write+Execute",
                        "description": "Section has both write and execute permissions, common in packed/malicious binaries",
                        "severity": "high",
                        "masvs_category": "MASVS-CODE",
                    }
                )

        # Imports
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("utf-8", errors="replace")
                for imp in entry.imports[:20]:
                    if imp.name:
                        result["imports"].append(
                            f"{dll_name}:{imp.name.decode('utf-8', errors='replace')}"
                        )

        # Exports
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols[:50]:
                if exp.name:
                    result["exports"].append(exp.name.decode("utf-8", errors="replace"))

        # 安全发现
        if not protections["aslr"]:
            findings.append(
                {
                    "title": "ASLR Disabled",
                    "description": "Binary does not have ASLR enabled (IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)",
                    "severity": "high",
                    "masvs_category": "MASVS-CODE",
                }
            )
        if not protections["dep"]:
            findings.append(
                {
                    "title": "DEP/NX Disabled",
                    "description": "Data Execution Prevention not enabled",
                    "severity": "high",
                    "masvs_category": "MASVS-CODE",
                }
            )

        pe.close()
    except ImportError:
        # pefile不可用
        result["security_findings"].append(
            {
                "title": "PE Analysis Limited",
                "description": "pefile library not installed, analysis limited to basic header parsing",
                "severity": "info",
                "masvs_category": "MASVS-CODE",
            }
        )
    except Exception as e:
        logger.debug(f"PE分析失败: {e}")


def _analyze_macho_headers(file_path: str, result: Dict[str, Any]) -> None:
    """Mach-O头部深度分析"""
    protections = result["protections"]
    findings = result["security_findings"]

    otool = shutil.which("otool")
    codesign = shutil.which("codesign")

    if otool:
        try:
            # Load commands
            r = subprocess.run([otool, "-l", file_path], capture_output=True, text=True, timeout=15)
            output = r.stdout

            # PIE
            protections["pie"] = "PIE" in output

            # NX (Stack)
            protections["nx"] = True  # macOS enforces by default

            # Sections
            current_segment = ""
            for line in output.splitlines():
                stripped = line.strip()
                if "segname" in stripped:
                    current_segment = stripped.split()[-1]
                elif "sectname" in stripped:
                    sect_name = stripped.split()[-1]
                    result["sections"].append(
                        {
                            "name": f"{current_segment}.{sect_name}",
                            "segment": current_segment,
                        }
                    )

            # Shared libraries
            r2 = subprocess.run(
                [otool, "-L", file_path], capture_output=True, text=True, timeout=10
            )
            for line in r2.stdout.splitlines()[1:]:
                lib = line.strip().split(" (")[0].strip()
                if lib:
                    result["imports"].append(lib)

        except Exception as e:
            logger.debug(f"otool分析失败: {e}")

    if codesign:
        try:
            r = subprocess.run(
                [codesign, "-dv", file_path], capture_output=True, text=True, timeout=10
            )
            combined = r.stdout + r.stderr
            protections["signed"] = "Signature=" in combined or "valid on disk" in combined
            protections["hardened_runtime"] = "runtime" in combined.lower()

            if not protections.get("signed"):
                findings.append(
                    {
                        "title": "Binary Not Code-Signed",
                        "description": "Mach-O binary lacks code signature, may be rejected by Gatekeeper",
                        "severity": "medium",
                        "masvs_category": "MASVS-RESILIENCE",
                    }
                )
        except Exception:
            pass

    if not protections.get("pie"):
        findings.append(
            {
                "title": "PIE Disabled",
                "description": "Mach-O binary not compiled as position-independent, ASLR less effective",
                "severity": "medium",
                "masvs_category": "MASVS-CODE",
            }
        )
