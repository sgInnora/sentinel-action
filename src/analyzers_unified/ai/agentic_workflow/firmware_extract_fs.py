"""固件提取 + 文件系统分析 + 凭据扫描 + 二进制清单 — 从 tools_firmware_analysis.py 拆分（T2，Cycle 2）。

原文件: tools_firmware_analysis.py（4619 行）→ 拆分为 6 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""
IoT Firmware Analysis Tools (Ultrathink Binary Hardening Phase)
===============================================================

6 tools:
  - firmware_extract: binwalk entropy + recursive extraction
  - firmware_fs_analyze: filesystem structure + metadata
  - firmware_credential_scan: hardcoded creds/backdoors/keys
  - firmware_binary_inventory: enumerate ELF/scripts in extracted FS
  - firmware_config_audit: config file security review
  - firmware_entropy_map: entropy visualization for crypto/compression detection

CIC consensus: Oracle R1 + Architect R2 (2026-03-04)
"""

import json
import logging
import os
import re
import socket
import ssl
import stat
import struct
import subprocess
import tempfile
import time
from pathlib import Path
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

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


try:
    import binwalk

    _HAS_BINWALK = True
except ImportError:
    _HAS_BINWALK = False

try:
    import yara

    _HAS_YARA = True
except ImportError:
    _HAS_YARA = False

try:
    import lief

    _HAS_LIEF = True
except ImportError:
    _HAS_LIEF = False


# --- Credential patterns ---
_CREDENTIAL_PATTERNS = [
    (r'(?i)password\s*[=:]\s*["\']?([^\s"\']+)', "password", "high"),
    (r'(?i)passwd\s*[=:]\s*["\']?([^\s"\']+)', "password", "high"),
    (r'(?i)secret\s*[=:]\s*["\']?([^\s"\']+)', "secret", "high"),
    (r'(?i)api[_-]?key\s*[=:]\s*["\']?([^\s"\']+)', "api_key", "high"),
    (r'(?i)token\s*[=:]\s*["\']?([^\s"\']+)', "token", "medium"),
    (r'(?i)private[_-]?key\s*[=:]\s*["\']?([^\s"\']+)', "private_key", "critical"),
    (
        r'(?i)(aws_access_key_id|aws_secret_access_key)\s*[=:]\s*["\']?([^\s"\']+)',
        "aws_key",
        "critical",
    ),
    (r'["\']([A-Za-z0-9+/]{40,}={0,2})["\']', "base64_blob", "medium"),
]

_BACKDOOR_INDICATORS = [
    "busybox telnetd",
    "/bin/sh -i",
    "nc -l -p",
    "ncat --listen",
    "/dev/tcp/",
    "wget http",
    "curl http",
    "tftp ",
    "dropbear",
    "sshd_config",
    "AllowRootLogin",
    "PermitRootLogin yes",
    "debug_shell",
    "factory_reset_backdoor",
    "admin:admin",
    "root:root",
    "root:toor",
    "default_password",
    "BACKDOOR",
    "reverse_shell",
]

_SENSITIVE_PATHS = [
    "etc/passwd",
    "etc/shadow",
    "etc/ssh/",
    ".ssh/id_rsa",
    ".ssh/authorized_keys",
    "etc/ssl/private/",
    "etc/pki/",
    "var/run/secrets/",
    "etc/wpa_supplicant",
]

# Known IoT firmware filesystem magics
_FS_SIGNATURES = {
    b"hsqs": "squashfs",
    b"sqsh": "squashfs",
    b"\x85\x19\x01\xe0": "cramfs",
    b"\x85\x19": "jffs2",
    b"\x27\x05\x19\x56": "uImage",
    b"\xd0\x0d\xfe\xed": "device_tree_blob",
    b"UBI#": "ubifs",
    b"\x31\x18\x00\x00": "ubifs_superblock",
}


class FirmwareExtractInput(BaseModel):
    firmware_path: str = Field(default="", description="Path to firmware binary")
    extraction_depth: int = Field(default=3, description="Recursive extraction depth")


@tool("firmware_extract", args_schema=FirmwareExtractInput)
@standardize_tool_output
def firmware_extract(firmware_path: str = "", extraction_depth: int = 3) -> str:
    """Extract and decompose IoT firmware using binwalk entropy analysis and recursive extraction.

    Supports: squashfs, cramfs, jffs2, UBIFS, CPIO, ext4, U-Boot, device tree blobs.
    Outputs extracted filesystem tree to ArtifactRegistry for downstream tools.
    """
    t0 = time.time()
    result = {
        "tool": "firmware_extract",
        "firmware_path": firmware_path,
        "extracted_files": 0,
        "fs_type": "unknown",
        "extraction_dir": "",
        "entropy_regions": [],
        "signatures_found": [],
        "findings": [],
        "error": None,
    }

    # Resolve firmware path
    fw_path = firmware_path
    if not fw_path:
        state_path = ArtifactRegistry.find("firmware_path")
        if state_path:
            fw_path = str(state_path)
        else:
            # Try target_binary as firmware
            tb = ArtifactRegistry.find("target_binary")
            if tb:
                fw_path = str(tb)

    if not fw_path or not os.path.isfile(fw_path):
        result["error"] = f"Firmware file not found: {fw_path}"
        return json.dumps(
            {
                "tool": "firmware_extract",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    # Create extraction directory
    extract_dir = tempfile.mkdtemp(prefix="sentinel_fw_")
    result["extraction_dir"] = extract_dir

    # Step 1: Signature scan
    try:
        with open(fw_path, "rb") as f:
            header = f.read(512)
        for magic, fs_name in _FS_SIGNATURES.items():
            if magic in header:
                result["signatures_found"].append(fs_name)
        if result["signatures_found"]:
            result["fs_type"] = result["signatures_found"][0]
    except Exception as e:
        logger.warning("[firmware_extract] Header read error: %s", e)

    # Step 2: binwalk extraction
    if _HAS_BINWALK:
        try:
            scan_results = binwalk.scan(
                fw_path,
                signature=True,
                quiet=True,
                extract=True,
                directory=extract_dir,
                matryoshka=True,
                depth=extraction_depth,
            )
            for module in scan_results:
                for entry in module.results:
                    result["entropy_regions"].append(
                        {
                            "offset": entry.offset,
                            "description": entry.description,
                        }
                    )
        except Exception as e:
            logger.warning("[firmware_extract] binwalk API failed: %s, trying CLI", e)
            _binwalk_cli_extract(fw_path, extract_dir, extraction_depth, result)
    else:
        _binwalk_cli_extract(fw_path, extract_dir, extraction_depth, result)

    # Step 3: Count extracted files
    file_count = 0
    file_tree = {}
    for root, dirs, files in os.walk(extract_dir):
        for fname in files:
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, extract_dir)
            try:
                fsize = os.path.getsize(fpath)
            except OSError:
                fsize = 0
            file_tree[rel] = {"size": fsize}
            file_count += 1
            if file_count > 10000:
                break
        if file_count > 10000:
            break

    result["extracted_files"] = file_count

    # Step 4: Identify filesystem type and extract SquashFS if needed
    if result["fs_type"] == "unknown":
        for rel in file_tree:
            if "squashfs-root" in rel:
                result["fs_type"] = "squashfs"
                break
            elif "cpio-root" in rel:
                result["fs_type"] = "cpio"
                break
            elif "jffs2-root" in rel:
                result["fs_type"] = "jffs2"
                break

    # Step 4b: If binwalk found SquashFS but didn't extract it, use unsquashfs
    sqfs_offset = None
    for region in result.get("entropy_regions", []):
        desc = region.get("description", "").lower()
        if "squashfs" in desc:
            sqfs_offset = region.get("offset", 0)
            result["fs_type"] = "squashfs"
            break

    if sqfs_offset is not None and not any("squashfs-root" in r for r in file_tree):
        # Extract SquashFS from firmware using dd + unsquashfs
        try:
            import shutil

            if shutil.which("unsquashfs"):
                sqfs_img = os.path.join(extract_dir, "squashfs.img")
                sqfs_root = os.path.join(extract_dir, "squashfs-root")
                # dd to extract SquashFS portion
                subprocess.run(
                    [
                        "dd",
                        f"if={fw_path}",
                        f"of={sqfs_img}",
                        "bs=1",
                        f"skip={sqfs_offset}",
                        "count=20000000",
                    ],
                    capture_output=True,
                    timeout=60,
                )
                if sqfs_img and os.path.isfile(sqfs_img) and os.path.getsize(sqfs_img) > 0:
                    proc = subprocess.run(
                        ["unsquashfs", "-d", sqfs_root, "-f", sqfs_img],
                        capture_output=True,
                        text=True,
                        timeout=120,
                    )
                    if proc.returncode == 0 and os.path.isdir(sqfs_root):
                        # Update extract_dir to squashfs-root for downstream tools
                        extract_dir = sqfs_root
                        # Re-walk to get full file tree
                        file_tree = {}
                        file_count = 0
                        for root, dirs, files in os.walk(extract_dir):
                            for fname in files:
                                fpath = os.path.join(root, fname)
                                rel = os.path.relpath(fpath, extract_dir)
                                try:
                                    fsize = os.path.getsize(fpath)
                                except OSError:
                                    fsize = 0
                                file_tree[rel] = {"size": fsize}
                                file_count += 1
                                if file_count > 10000:
                                    break
                            if file_count > 10000:
                                break
                        result["extracted_files"] = file_count
                        result["extraction_dir"] = extract_dir
                # Clean up intermediate squashfs image
                if sqfs_img and os.path.isfile(sqfs_img):
                    try:
                        os.unlink(sqfs_img)
                    except OSError:
                        pass
        except Exception as e:
            logger.warning(f"SquashFS extraction failed: {e}")

    # Register artifacts
    ArtifactRegistry.register("firmware_extracted_path", extract_dir)
    ArtifactRegistry.register("firmware_fs_type", result["fs_type"])
    ArtifactRegistry.register("firmware_file_tree", file_tree)
    ArtifactRegistry.register("firmware_binwalk_report", result["entropy_regions"])

    if file_count == 0:
        result["findings"].append(
            {
                "type": "extraction_failure",
                "severity": "high",
                "description": "Firmware extraction yielded 0 files - may be encrypted or unknown format",
            }
        )
    elif file_count > 0:
        result["findings"].append(
            {
                "type": "firmware_extracted",
                "severity": "info",
                "description": f"Extracted {file_count} files, filesystem: {result['fs_type']}",
            }
        )

    return json.dumps(
        {
            "tool": "firmware_extract",
            "status": "success",
            "data": result,
            "elapsed_seconds": round(time.time() - t0, 2),
        },
        ensure_ascii=False,
        default=str,
    )


def _binwalk_cli_extract(fw_path: str, extract_dir: str, depth: int, result: dict) -> None:
    """Fallback to binwalk CLI when Python API unavailable."""
    try:
        # binwalk 3.x removed --depth; use -e -M -C only
        cmd = ["binwalk", "-e", "-M", "-C", extract_dir, fw_path]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if line.strip() and not line.startswith("DECIMAL"):
                    parts = line.strip().split(None, 2)
                    if len(parts) >= 3:
                        try:
                            offset = int(parts[0])
                            result["entropy_regions"].append(
                                {
                                    "offset": offset,
                                    "description": parts[2],
                                }
                            )
                        except ValueError:
                            pass
        else:
            result["error"] = f"binwalk CLI failed: {proc.stderr[:200]}"
    except FileNotFoundError:
        result["error"] = "binwalk not installed"
    except subprocess.TimeoutExpired:
        result["error"] = "binwalk extraction timed out (120s)"


class FirmwareFsAnalyzeInput(BaseModel):
    focus_dirs: str = Field(default="", description="Comma-separated dirs to focus on")


@tool("firmware_fs_analyze", args_schema=FirmwareFsAnalyzeInput)
@standardize_tool_output
def firmware_fs_analyze(focus_dirs: str = "") -> str:
    """Analyze extracted firmware filesystem structure, identify key components.

    Categorizes files: ELF binaries, scripts, configs, libraries, web content.
    Detects architecture (ARM/MIPS/x86) and OS (Linux/RTOS/VxWorks).
    """
    t0 = time.time()
    result = {
        "tool": "firmware_fs_analyze",
        "architecture": "unknown",
        "os_type": "unknown",
        "components": {
            "elf_binaries": [],
            "shared_libs": [],
            "scripts": [],
            "configs": [],
            "web_content": [],
            "kernel_modules": [],
            "device_nodes": [],
        },
        "stats": {},
        "findings": [],
        "error": None,
    }

    extract_dir = ArtifactRegistry.find("firmware_extracted_path")
    if not extract_dir or not os.path.isdir(str(extract_dir)):
        result["error"] = "No extracted firmware - run firmware_extract first"
        return json.dumps(
            {
                "tool": "firmware_fs_analyze",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    extract_dir = str(extract_dir)
    elf_count = 0
    lib_count = 0
    script_count = 0
    config_count = 0
    web_count = 0
    ko_count = 0

    for root, dirs, files in os.walk(extract_dir):
        for fname in files:
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, extract_dir)

            try:
                fsize = os.path.getsize(fpath)
            except OSError:
                continue

            # Detect file type
            if fname.endswith(".ko"):
                ko_count += 1
                if ko_count <= 50:
                    result["components"]["kernel_modules"].append({"path": rel, "size": fsize})
            elif fname.endswith((".so", ".so.*")) or ".so." in fname:
                lib_count += 1
                if lib_count <= 100:
                    result["components"]["shared_libs"].append({"path": rel, "size": fsize})
            elif fname.endswith((".sh", ".py", ".lua", ".pl", ".cgi")):
                script_count += 1
                if script_count <= 50:
                    result["components"]["scripts"].append({"path": rel, "size": fsize})
            elif fname.endswith((".conf", ".cfg", ".ini", ".json", ".xml", ".yaml", ".yml")):
                config_count += 1
                if config_count <= 50:
                    result["components"]["configs"].append({"path": rel, "size": fsize})
            elif "etc/config/" in rel or "etc/default/" in rel or "etc/init.d/" in rel:
                # OpenWrt UCI configs and init scripts (no extension)
                if "etc/config/" in rel or "etc/default/" in rel:
                    config_count += 1
                    if config_count <= 50:
                        result["components"]["configs"].append({"path": rel, "size": fsize})
                elif "etc/init.d/" in rel:
                    script_count += 1
                    if script_count <= 50:
                        result["components"]["scripts"].append({"path": rel, "size": fsize})
            elif fname.endswith((".html", ".htm", ".js", ".css", ".php", ".asp")):
                web_count += 1
                if web_count <= 30:
                    result["components"]["web_content"].append({"path": rel, "size": fsize})
            elif fsize > 100:
                # Check ELF magic
                try:
                    with open(fpath, "rb") as f:
                        magic = f.read(4)
                    if magic == b"\x7fELF":
                        elf_count += 1
                        arch = _detect_elf_arch(fpath)
                        if result["architecture"] == "unknown" and arch:
                            result["architecture"] = arch
                        if elf_count <= 100:
                            result["components"]["elf_binaries"].append(
                                {
                                    "path": rel,
                                    "size": fsize,
                                    "arch": arch or "unknown",
                                }
                            )
                except (OSError, PermissionError):
                    pass

    result["stats"] = {
        "elf_binaries": elf_count,
        "shared_libs": lib_count,
        "scripts": script_count,
        "configs": config_count,
        "web_content": web_count,
        "kernel_modules": ko_count,
    }

    # OS detection
    for root, dirs, files in os.walk(extract_dir):
        rel_root = os.path.relpath(root, extract_dir)
        if "etc/init.d" in rel_root or "etc/rc.d" in rel_root:
            result["os_type"] = "linux"
            break
        elif "VxWorks" in rel_root or any("vxworks" in f.lower() for f in files):
            result["os_type"] = "vxworks"
            break
        elif any("freertos" in f.lower() for f in files):
            result["os_type"] = "freertos"
            break

    if result["os_type"] == "unknown" and (elf_count > 0 or ko_count > 0):
        result["os_type"] = "linux"

    ArtifactRegistry.register("firmware_arch", result["architecture"])
    ArtifactRegistry.register("firmware_os", result["os_type"])
    ArtifactRegistry.register("firmware_components", result["components"])

    if web_count > 0:
        result["findings"].append(
            {
                "type": "web_interface_found",
                "severity": "medium",
                "description": f"Found {web_count} web files - potential web management interface (common attack surface)",
            }
        )
    if ko_count > 0:
        result["findings"].append(
            {
                "type": "kernel_modules_found",
                "severity": "medium",
                "description": f"Found {ko_count} kernel modules - review for privilege escalation vectors",
            }
        )

    return json.dumps(
        {
            "tool": "firmware_fs_analyze",
            "status": "success",
            "data": result,
            "elapsed_seconds": round(time.time() - t0, 2),
        },
        ensure_ascii=False,
        default=str,
    )


def _detect_elf_arch(fpath: str) -> Optional[str]:
    """Detect ELF architecture from header."""
    try:
        with open(fpath, "rb") as f:
            f.seek(18)
            e_machine = struct.unpack("<H", f.read(2))[0]
        arch_map = {
            3: "x86",
            8: "mips",
            20: "ppc",
            40: "arm",
            62: "x86_64",
            183: "arm64",
            243: "riscv",
        }
        return arch_map.get(e_machine, f"unknown({e_machine})")
    except Exception:
        return None


class CredScanInput(BaseModel):
    scan_depth: str = Field(default="full", description="Scan depth: quick/full")


@tool("firmware_credential_scan", args_schema=CredScanInput)
@standardize_tool_output
def firmware_credential_scan(scan_depth: str = "full") -> str:
    """Scan extracted firmware for hardcoded credentials, backdoors, SSH keys, and debug interfaces.

    Uses regex patterns, entropy analysis, and YARA rules to identify security issues.
    """
    t0 = time.time()
    result = {
        "tool": "firmware_credential_scan",
        "credentials": [],
        "backdoor_indicators": [],
        "sensitive_files": [],
        "high_entropy_strings": [],
        "findings": [],
        "error": None,
    }

    extract_dir = ArtifactRegistry.find("firmware_extracted_path")
    if not extract_dir or not os.path.isdir(str(extract_dir)):
        result["error"] = "No extracted firmware"
        return json.dumps(
            {
                "tool": "firmware_credential_scan",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    extract_dir = str(extract_dir)
    max_files = 5000 if scan_depth == "full" else 500
    scanned = 0

    for root, dirs, files in os.walk(extract_dir):
        for fname in files:
            if scanned >= max_files:
                break
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, extract_dir)

            # Check sensitive paths
            for sp in _SENSITIVE_PATHS:
                if sp in rel:
                    try:
                        fsize = os.path.getsize(fpath)
                        result["sensitive_files"].append(
                            {
                                "path": rel,
                                "size": fsize,
                                "type": sp,
                            }
                        )
                    except OSError:
                        pass

            # Skip large/binary files for text scanning
            try:
                fsize = os.path.getsize(fpath)
            except OSError:
                continue
            if fsize > 1_000_000 or fsize == 0:
                continue

            # Check if text-ish
            try:
                with open(fpath, "rb") as f:
                    sample = f.read(512)
                if b"\x00" in sample[:256]:
                    # Binary file - use strings
                    _scan_binary_creds(fpath, rel, result)
                    scanned += 1
                    continue
                text = open(fpath, errors="ignore").read()
            except (OSError, PermissionError):
                continue

            scanned += 1

            # Credential regex scan
            for pattern, cred_type, severity in _CREDENTIAL_PATTERNS:
                for match in re.finditer(pattern, text):
                    value = match.group(1) if match.lastindex else match.group(0)
                    # Filter false positives
                    if len(value) < 4 or value in ("true", "false", "null", "none", "yes", "no"):
                        continue
                    result["credentials"].append(
                        {
                            "file": rel,
                            "type": cred_type,
                            "value_preview": value[:8] + "***" if len(value) > 8 else value,
                            "confidence": 0.8,
                            "severity": severity,
                        }
                    )

            # Backdoor indicator scan
            text_lower = text.lower()
            for indicator in _BACKDOOR_INDICATORS:
                if indicator.lower() in text_lower:
                    result["backdoor_indicators"].append(
                        {
                            "file": rel,
                            "indicator": indicator,
                            "severity": (
                                "critical"
                                if "shell" in indicator.lower() or "backdoor" in indicator.lower()
                                else "high"
                            ),
                        }
                    )

    # Deduplicate
    seen_creds = set()
    unique_creds = []
    for c in result["credentials"]:
        key = (c["file"], c["type"], c.get("value_preview", ""))
        if key not in seen_creds:
            seen_creds.add(key)
            unique_creds.append(c)
    result["credentials"] = unique_creds[:100]
    result["backdoor_indicators"] = result["backdoor_indicators"][:50]

    ArtifactRegistry.register("firmware_credentials", result["credentials"])
    ArtifactRegistry.register("firmware_backdoors", result["backdoor_indicators"])

    cred_count = len(result["credentials"])
    backdoor_count = len(result["backdoor_indicators"])
    if cred_count > 0:
        result["findings"].append(
            {
                "type": "hardcoded_credentials",
                "severity": "critical",
                "description": f"Found {cred_count} hardcoded credentials in firmware",
            }
        )
    if backdoor_count > 0:
        result["findings"].append(
            {
                "type": "backdoor_indicators",
                "severity": "critical",
                "description": f"Found {backdoor_count} potential backdoor indicators",
            }
        )
    if result["sensitive_files"]:
        result["findings"].append(
            {
                "type": "sensitive_files_exposed",
                "severity": "high",
                "description": f"Found {len(result['sensitive_files'])} sensitive files (passwd/shadow/keys)",
            }
        )

    return json.dumps(
        {
            "tool": "firmware_credential_scan",
            "status": "success",
            "data": result,
            "elapsed_seconds": round(time.time() - t0, 2),
        },
        ensure_ascii=False,
        default=str,
    )


def _scan_binary_creds(fpath: str, rel: str, result: dict) -> None:
    """Extract strings from binary and scan for credentials."""
    try:
        proc = subprocess.run(
            ["strings", "-n", "8", fpath],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            return
        for line in proc.stdout.splitlines()[:2000]:
            line_lower = line.lower()
            for indicator in _BACKDOOR_INDICATORS:
                if indicator.lower() in line_lower:
                    result["backdoor_indicators"].append(
                        {
                            "file": rel,
                            "indicator": indicator,
                            "severity": "high",
                        }
                    )
            # High entropy detection
            if len(line) >= 20:
                entropy = _shannon_entropy(line)
                if entropy > 4.5:
                    result["high_entropy_strings"].append(
                        {
                            "file": rel,
                            "string": line[:40] + "...",
                            "entropy": round(entropy, 2),
                        }
                    )
    except (subprocess.TimeoutExpired, Exception):
        pass


def _shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string (delegates to firmware_utils)."""
    from .firmware_utils import shannon_entropy

    return shannon_entropy(s)


class BinaryInventoryInput(BaseModel):
    target_arch: str = Field(default="", description="Filter by architecture")


@tool("firmware_binary_inventory", args_schema=BinaryInventoryInput)
@standardize_tool_output
def firmware_binary_inventory(target_arch: str = "") -> str:
    """Enumerate all ELF binaries in extracted firmware, detect protections and libraries.

    For each binary: architecture, protections (NX/PIE/Canary/RELRO), linked libraries, imports.
    """
    t0 = time.time()
    result = {
        "tool": "firmware_binary_inventory",
        "binaries": [],
        "protection_summary": {"nx": 0, "pie": 0, "canary": 0, "relro_full": 0, "stripped": 0},
        "weak_binaries": [],
        "findings": [],
        "error": None,
    }

    components = ArtifactRegistry.find("firmware_components")
    extract_dir = ArtifactRegistry.find("firmware_extracted_path")
    if not components or not extract_dir:
        result["error"] = "Run firmware_fs_analyze first"
        return json.dumps(
            {
                "tool": "firmware_binary_inventory",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    extract_dir = str(extract_dir)
    elf_list = components.get("elf_binaries", []) if isinstance(components, dict) else []

    for elf_info in elf_list[:100]:
        elf_path = os.path.join(extract_dir, elf_info.get("path", ""))
        if not elf_path or not os.path.isfile(elf_path):
            continue

        arch = elf_info.get("arch", "unknown")
        if target_arch and arch != target_arch:
            continue

        prot = _check_elf_protections(elf_path)
        bin_entry = {
            "path": elf_info["path"],
            "size": elf_info.get("size", 0),
            "arch": arch,
            "protections": prot,
        }
        result["binaries"].append(bin_entry)

        # Track protection stats
        if prot.get("nx"):
            result["protection_summary"]["nx"] += 1
        if prot.get("pie"):
            result["protection_summary"]["pie"] += 1
        if prot.get("canary"):
            result["protection_summary"]["canary"] += 1
        if prot.get("relro") == "full":
            result["protection_summary"]["relro_full"] += 1
        if prot.get("stripped"):
            result["protection_summary"]["stripped"] += 1

        # Weak binary detection
        if not prot.get("nx") or not prot.get("pie") or not prot.get("canary"):
            result["weak_binaries"].append(
                {
                    "path": elf_info["path"],
                    "missing": [k for k in ("nx", "pie", "canary") if not prot.get(k)],
                }
            )

    ArtifactRegistry.register("firmware_binary_inventory", result["binaries"])
    ArtifactRegistry.register("firmware_weak_binaries", result["weak_binaries"])

    total = len(result["binaries"])
    weak = len(result["weak_binaries"])
    if weak > 0:
        result["findings"].append(
            {
                "type": "weak_binary_protections",
                "severity": "high",
                "description": f"{weak}/{total} binaries lack basic protections (NX/PIE/Canary)",
            }
        )

    return json.dumps(
        {
            "tool": "firmware_binary_inventory",
            "status": "success",
            "data": result,
            "elapsed_seconds": round(time.time() - t0, 2),
        },
        ensure_ascii=False,
        default=str,
    )


def _check_elf_protections(fpath: str) -> dict:
    """Check ELF binary protections using LIEF or rabin2."""
    prot = {"nx": False, "pie": False, "canary": False, "relro": "none", "stripped": False}

    if _HAS_LIEF:
        try:
            binary = lief.parse(fpath)
            if binary is None:
                return prot
            # NX
            for seg in binary.segments:
                if seg.type == lief.ELF.Segment.TYPE.GNU_STACK:
                    prot["nx"] = not bool(seg.flags & lief.ELF.Segment.FLAGS.X)
            # PIE
            prot["pie"] = binary.is_pie
            # Canary
            for sym in binary.dynamic_symbols:
                if "__stack_chk_fail" in sym.name:
                    prot["canary"] = True
                    break
            # RELRO
            for seg in binary.segments:
                if seg.type == lief.ELF.Segment.TYPE.GNU_RELRO:
                    prot["relro"] = "partial"
                    # Check for BIND_NOW
                    try:
                        for entry in binary.dynamic_entries:
                            if entry.tag == lief.ELF.DynamicEntry.TAG.FLAGS and entry.value & 0x8:
                                prot["relro"] = "full"
                    except Exception:
                        pass
            # Stripped
            prot["stripped"] = len(list(binary.static_symbols)) < 5
            return prot
        except Exception:
            pass

    # Fallback: rabin2
    try:
        proc = subprocess.run(
            ["rabin2", "-I", fpath],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode == 0:
            out = proc.stdout
            prot["nx"] = "true" in out.split("nx")[1][:10] if "nx" in out else False
            prot["pie"] = "true" in out.split("pic")[1][:10] if "pic" in out else False
            prot["canary"] = "true" in out.split("canary")[1][:10] if "canary" in out else False
            if "relro" in out:
                prot["relro"] = "full" if "full" in out.split("relro")[1][:20] else "partial"
            prot["stripped"] = (
                "true" in out.split("stripped")[1][:10] if "stripped" in out else False
            )
    except Exception:
        pass

    return prot
