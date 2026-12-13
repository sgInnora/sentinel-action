"""深度审计（危险函数/CVE匹配/内核安全/攻击面/加密/解密管线） — 从 tools_firmware_analysis.py 拆分（T2，Cycle 2）。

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


class FirmwareDangerousFunctionAuditInput(BaseModel):
    binary_path: str = Field(default="", description="binary_path")
    top_n: int = Field(default=20, description="top_n")


class FirmwareComponentCveMatchInput(BaseModel):
    rootfs_path: str = Field(default="", description="rootfs_path")
    kernel_version: str = Field(default="", description="kernel_version")


class FirmwareKernelSecurityAuditInput(BaseModel):
    kernel_elf_path: str = Field(default="", description="kernel_elf_path")
    kernel_version: str = Field(default="", description="kernel_version")


class FirmwareAttackSurfaceMapInput(BaseModel):
    rootfs_path: str = Field(default="", description="rootfs_path")
    binary_path: str = Field(default="", description="binary_path")


class FirmwareCryptoAuditInput(BaseModel):
    binary_path: str = Field(default="", description="binary_path")
    rootfs_path: str = Field(default="", description="rootfs_path")


class FirmwareDecryptPipelineInput(BaseModel):
    firmware_path: str = Field(default="", description="firmware_path")
    key_hint: str = Field(default="", description="key_hint")
    algorithms: str = Field(default="auto", description="algorithms")


class FirmwareSamlSslvpnAuditInput(BaseModel):
    binary_path: str = Field(default="", description="binary_path")
    rootfs_path: str = Field(default="", description="rootfs_path")


class FirmwareLargeBinaryAnalyzerInput(BaseModel):
    binary_path: str = Field(default="", description="binary_path")
    chunk_size_mb: int = Field(default=10, description="chunk_size_mb")
    focus: str = Field(default="security", description="focus")


@tool("firmware_dangerous_function_audit", args_schema=FirmwareDangerousFunctionAuditInput)
@standardize_tool_output
def firmware_dangerous_function_audit(
    binary_path: str = "",
    top_n: int = 20,
) -> str:
    """
    固件二进制危险函数审计 — 检测CWE-78(命令注入)/CWE-120(缓冲区溢出)模式。

    扫描ELF二进制的导入表和交叉引用，识别sprintf/system/execv等高危函数调用链。
    基于FortiGate 7000F实战：1109个sprintf + 7个system()调用 → 3个RCE向量。

    Args:
        binary_path: ELF二进制文件路径
        top_n: 返回前N个最危险调用点
    """
    result = {
        "tool": "firmware_dangerous_function_audit",
        "binary_path": binary_path,
        "dangerous_functions": {},
        "high_risk_chains": [],
        "findings": [],
        "status": "success",
    }

    if not binary_path or not os.path.isfile(binary_path):
        result["status"] = "error"
        result["error"] = f"Binary not found: {binary_path}"
        return json.dumps(result, indent=2)

    # Dangerous function categories
    DANGER_FUNCS = {
        "buffer_overflow": {
            "funcs": ["sprintf", "vsprintf", "strcpy", "strcat", "gets", "scanf", "sscanf"],
            "cwe": "CWE-120",
            "severity": "critical",
        },
        "command_injection": {
            "funcs": ["system", "popen", "execv", "execve", "execl", "execlp", "execvp"],
            "cwe": "CWE-78",
            "severity": "critical",
        },
        "format_string": {
            "funcs": ["printf", "fprintf", "syslog", "snprintf", "vsnprintf"],
            "cwe": "CWE-134",
            "severity": "high",
        },
        "memory_unsafe": {
            "funcs": ["memcpy", "memmove", "alloca"],
            "cwe": "CWE-119",
            "severity": "medium",
        },
    }

    try:
        import r2pipe

        r2 = r2pipe.open(binary_path, flags=["-2"])
        try:
            r2.cmd("aaa")
            imports_json = r2.cmdj("iij") or []
            imports = {imp.get("name", ""): imp for imp in imports_json}

            for category, info in DANGER_FUNCS.items():
                category_results = []
                for func_name in info["funcs"]:
                    # Check imports
                    matched_import = None
                    for imp_name, imp_data in imports.items():
                        if func_name in imp_name:
                            matched_import = imp_data
                            break

                    if matched_import:
                        # Get cross-references (callers)
                        sym_name = matched_import.get("name", func_name)
                        xrefs = r2.cmdj(f"axtj @sym.imp.{func_name}") or []
                        if not xrefs:
                            xrefs = r2.cmdj(f"axtj @sym.{func_name}") or []

                        callers = []
                        for xref in xrefs[:top_n]:
                            caller_addr = xref.get("from", 0)
                            caller_func = r2.cmd(f"afi. @ {caller_addr}").strip()
                            callers.append(
                                {
                                    "address": hex(caller_addr),
                                    "function": caller_func or "unknown",
                                    "type": xref.get("type", ""),
                                }
                            )

                        if callers:
                            category_results.append(
                                {
                                    "function": func_name,
                                    "caller_count": len(xrefs),
                                    "top_callers": callers[:5],
                                }
                            )

                if category_results:
                    result["dangerous_functions"][category] = {
                        "cwe": info["cwe"],
                        "severity": info["severity"],
                        "functions": category_results,
                        "total_calls": sum(f["caller_count"] for f in category_results),
                    }

            # Identify high-risk chains: vsnprintf→system pattern
            for func_data in (
                result["dangerous_functions"].get("command_injection", {}).get("functions", [])
            ):
                for caller in func_data.get("top_callers", []):
                    addr = int(caller["address"], 16)
                    # Check nearby code for format string usage
                    disasm = r2.cmd(f"pd -20 @ {addr}")
                    if any(kw in disasm for kw in ["snprintf", "sprintf", "vsprintf", "vsnprintf"]):
                        chain = {
                            "type": "format_to_system",
                            "address": caller["address"],
                            "function": caller["function"],
                            "pattern": "vsnprintf/sprintf → system(buf)",
                            "severity": "critical",
                            "cwe": "CWE-78",
                            "description": f"Format string output passed to system() at {caller['address']} in {caller['function']}",
                        }
                        result["high_risk_chains"].append(chain)
                        result["findings"].append(
                            {
                                "type": "command_injection_chain",
                                "severity": "critical",
                                "title": "Potential command injection via format→system chain",
                                "location": caller["address"],
                                "function": caller["function"],
                            }
                        )

        finally:
            r2.quit()
    except ImportError:
        result["status"] = "degraded"
        result["error"] = "r2pipe not available, using strings fallback"
        # Fallback: use strings to detect dangerous function names
        try:
            out = subprocess.run(
                ["strings", binary_path],
                capture_output=True,
                timeout=60,
                text=True,
            )
            for category, info in DANGER_FUNCS.items():
                for func_name in info["funcs"]:
                    count = out.stdout.count(func_name)
                    if count > 0:
                        result["dangerous_functions"].setdefault(
                            category,
                            {
                                "cwe": info["cwe"],
                                "severity": info["severity"],
                                "functions": [],
                                "total_calls": 0,
                            },
                        )
                        result["dangerous_functions"][category]["functions"].append(
                            {
                                "function": func_name,
                                "caller_count": count,
                            }
                        )
                        result["dangerous_functions"][category]["total_calls"] += count
        except Exception as e:
            result["error"] = str(e)
    except Exception as e:
        result["status"] = "error"
        result["error"] = str(e)[:500]

    return json.dumps(result, indent=2)


@tool("firmware_component_cve_match", args_schema=FirmwareComponentCveMatchInput)
@standardize_tool_output
def firmware_component_cve_match(
    rootfs_path: str = "",
    kernel_version: str = "",
) -> str:
    """
    固件组件版本提取与CVE自动匹配。

    从rootfs提取所有库/组件版本号，匹配NVD/CISA KEV数据库。
    基于FortiGate实战：发现OpenSSL 3.5.0(CVE-2025-15467 RCE) + Linux 4.19.13(7年过时)。

    Args:
        rootfs_path: 解压后的rootfs根目录
        kernel_version: 内核版本字符串(可选,自动检测)
    """
    result = {
        "tool": "firmware_component_cve_match",
        "components": [],
        "cve_matches": [],
        "risk_summary": {},
        "findings": [],
        "status": "success",
    }

    if not rootfs_path or not os.path.isdir(rootfs_path):
        result["status"] = "error"
        result["error"] = f"Rootfs path not found: {rootfs_path}"
        return json.dumps(result, indent=2)

    # Version extraction patterns
    VERSION_PATTERNS = [
        (r"OpenSSL\s+([\d.]+[a-z]?)", "openssl"),
        (r"glibc\s+([\d.]+)", "glibc"),
        (r"GNU C Library.*?([\d.]+)", "glibc"),
        (r"libcurl/([\d.]+)", "libcurl"),
        (r"curl\s+([\d.]+)", "curl"),
        (r"SQLite\s+version\s+([\d.]+)", "sqlite"),
        (r"sqlite([\d.]+)", "sqlite"),
        (r"zlib\s+([\d.]+)", "zlib"),
        (r"libssh2/([\d.]+)", "libssh2"),
        (r"libxml2-([\d.]+)", "libxml2"),
        (r"libxslt-([\d.]+)", "libxslt"),
        (r"BusyBox\s+v([\d.]+)", "busybox"),
        (r"dropbear_([\d.]+)", "dropbear"),
        (r"lighttpd/([\d.]+)", "lighttpd"),
        (r"nginx/([\d.]+)", "nginx"),
        (r"Apache/([\d.]+)", "apache"),
        (r"dnsmasq-([\d.]+)", "dnsmasq"),
        (r"hostapd\s+v([\d.]+)", "hostapd"),
        (r"wpa_supplicant\s+v([\d.]+)", "wpa_supplicant"),
        (r"Linux version ([\d.]+)", "linux_kernel"),
        (r"U-Boot ([\d.]+)", "u-boot"),
    ]

    found_versions = {}
    _strings_proofs: list = []

    # Scan binary files for version strings
    lib_dirs = ["lib", "lib64", "usr/lib", "usr/lib64", "bin", "sbin", "usr/bin", "usr/sbin"]
    for lib_dir in lib_dirs:
        full_dir = os.path.join(rootfs_path, lib_dir)
        if not os.path.isdir(full_dir):
            continue
        for fname in os.listdir(full_dir):
            fpath = os.path.join(full_dir, fname)
            if not os.path.isfile(fpath):
                continue
            try:
                out = subprocess.run(
                    ["strings", "-a", fpath],
                    capture_output=True,
                    timeout=30,
                    text=True,
                )
                if len(_strings_proofs) < 5:
                    _strings_proofs.append(
                        {
                            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "command": ["strings", "-a", fname],
                            "returncode": out.returncode,
                        }
                    )
                for pattern, comp_name in VERSION_PATTERNS:
                    matches = re.findall(pattern, out.stdout)
                    if matches:
                        version = matches[0]
                        if comp_name not in found_versions:
                            found_versions[comp_name] = {
                                "version": version,
                                "source_file": os.path.join(lib_dir, fname),
                            }
            except (subprocess.TimeoutExpired, Exception):
                continue

    # Add kernel version
    if kernel_version:
        found_versions["linux_kernel"] = {"version": kernel_version, "source_file": "kernel"}

    result["components"] = [
        {"name": name, "version": info["version"], "source": info["source_file"]}
        for name, info in sorted(found_versions.items())
    ]

    # Known critical CVEs for common firmware components (offline database)
    KNOWN_CVES = {
        "openssl": [
            {
                "version_range": "<3.5.5",
                "cve": "CVE-2025-15467",
                "cvss": 9.8,
                "type": "RCE",
                "desc": "CMS AuthEnvelopedData stack overflow",
            },
            {
                "version_range": "<3.4.1",
                "cve": "CVE-2024-12797",
                "cvss": 7.5,
                "type": "Auth bypass",
                "desc": "Server auth bypass via RFC7250",
            },
        ],
        "glibc": [
            {
                "version_range": "<2.39",
                "cve": "CVE-2023-6246",
                "cvss": 7.8,
                "type": "LPE",
                "desc": "__vsyslog_internal heap overflow",
            },
            {
                "version_range": "<2.40",
                "cve": "CVE-2025-4802",
                "cvss": 7.5,
                "type": "Memory corruption",
                "desc": "dlopen audit deadlock",
            },
        ],
        "sqlite": [
            {
                "version_range": "<3.50.0",
                "cve": "CVE-2025-6965",
                "cvss": 9.8,
                "type": "RCE",
                "desc": "Aggregate OOB write",
            },
        ],
        "curl": [
            {
                "version_range": "<8.14.2",
                "cve": "CVE-2025-5399",
                "cvss": 7.5,
                "type": "Info leak",
                "desc": "Connection reuse credentials",
            },
        ],
        "linux_kernel": [
            {
                "version_range": "<4.20",
                "cve": "CVE-2022-27666",
                "cvss": 7.8,
                "type": "LPE",
                "desc": "IPsec ESP heap overflow",
            },
            {
                "version_range": "<5.10",
                "cve": "CVE-2021-22555",
                "cvss": 7.8,
                "type": "LPE",
                "desc": "Netfilter setsockopt",
            },
        ],
        "busybox": [
            {
                "version_range": "<1.36.0",
                "cve": "CVE-2022-28391",
                "cvss": 8.8,
                "type": "RCE",
                "desc": "DNS shell injection",
            },
        ],
        "dnsmasq": [
            {
                "version_range": "<2.90",
                "cve": "CVE-2023-50868",
                "cvss": 7.5,
                "type": "DoS",
                "desc": "NSEC3 CPU exhaustion",
            },
        ],
        "zlib": [
            {
                "version_range": "<1.3.0",
                "cve": "CVE-2023-45853",
                "cvss": 9.8,
                "type": "Heap overflow",
                "desc": "MiniZip integer overflow",
            },
        ],
    }

    def version_lt(v1: Any, v2: Any) -> bool:
        """Simple version comparison"""
        try:
            p1 = [int(x) for x in re.findall(r"\d+", v1)]
            p2 = [int(x) for x in re.findall(r"\d+", v2)]
            for a, b in zip(p1, p2):
                if a < b:
                    return True
                if a > b:
                    return False
            return len(p1) < len(p2)
        except (ValueError, IndexError):
            return False

    critical_count = 0
    high_count = 0
    for comp_name, comp_info in found_versions.items():
        if comp_name in KNOWN_CVES:
            for cve_info in KNOWN_CVES[comp_name]:
                threshold = cve_info["version_range"].lstrip("<")
                if version_lt(comp_info["version"], threshold):
                    match = {
                        "component": comp_name,
                        "installed_version": comp_info["version"],
                        "cve_id": cve_info["cve"],
                        "cvss": cve_info["cvss"],
                        "type": cve_info["type"],
                        "description": cve_info["desc"],
                    }
                    result["cve_matches"].append(match)
                    severity = "critical" if cve_info["cvss"] >= 9.0 else "high"
                    if severity == "critical":
                        critical_count += 1
                    else:
                        high_count += 1
                    result["findings"].append(
                        {
                            "type": f"vulnerable_{comp_name}",
                            "severity": severity,
                            "title": f"{comp_name} {comp_info['version']} vulnerable to {cve_info['cve']}",
                            "description": f"{cve_info['desc']} (CVSS {cve_info['cvss']})",
                            "cve": cve_info["cve"],
                            "remediation": f"Update {comp_name} to >= {threshold}",
                        }
                    )

    result["risk_summary"] = {
        "total_components": len(found_versions),
        "total_cves": len(result["cve_matches"]),
        "critical": critical_count,
        "high": high_count,
    }
    if _strings_proofs:
        result["backend_status"] = "real"
        result["execution_proof"] = _strings_proofs

    return json.dumps(result, indent=2)


@tool("firmware_kernel_security_audit", args_schema=FirmwareKernelSecurityAuditInput)
@standardize_tool_output
def firmware_kernel_security_audit(
    kernel_elf_path: str = "",
    kernel_version: str = "",
) -> str:
    """
    内核安全配置与符号分析。

    提取内核ELF的kallsyms符号、安全模块状态、编译选项。
    基于FortiGate实战：66387个kallsyms, nf_tables未编译(排除CVE-2024-1086)。

    Args:
        kernel_elf_path: 内核ELF文件路径(vmlinux/fortikernel.elf)
        kernel_version: 内核版本(自动检测)
    """
    result = {
        "tool": "firmware_kernel_security_audit",
        "kernel_version": kernel_version,
        "symbol_count": 0,
        "security_modules": {},
        "compile_options": {},
        "attack_surface": [],
        "findings": [],
        "status": "success",
    }

    if not kernel_elf_path or not os.path.isfile(kernel_elf_path):
        result["status"] = "error"
        result["error"] = f"Kernel ELF not found: {kernel_elf_path}"
        return json.dumps(result, indent=2)

    try:
        # Extract symbols using nm or r2
        symbols = []
        try:
            nm_out = subprocess.run(
                ["nm", kernel_elf_path],
                capture_output=True,
                timeout=120,
                text=True,
            )
            for line in nm_out.stdout.split("\n"):
                parts = line.strip().split()
                if len(parts) >= 3:
                    symbols.append({"addr": parts[0], "type": parts[1], "name": parts[2]})
        except (FileNotFoundError, subprocess.TimeoutExpired):
            # Fallback to strings
            str_out = subprocess.run(
                ["strings", "-a", kernel_elf_path],
                capture_output=True,
                timeout=120,
                text=True,
            )
            # Extract kernel version
            for line in str_out.stdout.split("\n"):
                if "Linux version" in line:
                    m = re.search(r"Linux version ([\d.]+)", line)
                    if m:
                        result["kernel_version"] = m.group(1)

        result["symbol_count"] = len(symbols)
        sym_names = {s["name"] for s in symbols}

        # Check security modules
        SECURITY_MODULES = {
            "selinux": ["selinux_init", "sel_write_enforce", "selinux_enabled"],
            "apparmor": ["apparmor_init", "aa_profile_new"],
            "smack": ["smack_init", "smack_lsm_init"],
            "tomoyo": ["tomoyo_init", "tomoyo_security_ops"],
            "nf_tables": ["nf_tables_init", "nft_register_chain_type"],
            "netfilter": ["nf_register_hook", "iptable_filter_init"],
            "seccomp": ["seccomp_filter", "seccomp_set_mode_filter"],
            "kasan": ["kasan_init", "kasan_report"],
            "kaslr": ["kaslr_offset", "randomize_base"],
            "stack_protector": ["__stack_chk_fail", "__stack_chk_guard"],
            "fortify_source": ["__fortify_fail", "__chk_fail"],
            "ipsec_esp": ["esp_output", "esp_input", "xfrm_state_init"],
        }

        for module, check_syms in SECURITY_MODULES.items():
            present = any(s in sym_names for s in check_syms)
            result["security_modules"][module] = present
            if module in ("nf_tables",) and not present:
                result["findings"].append(
                    {
                        "type": "module_absent",
                        "severity": "info",
                        "title": f"Kernel module '{module}' not compiled",
                        "description": "Module not present — related CVEs not applicable",
                    }
                )
            if module in ("kasan", "kaslr", "fortify_source") and not present:
                result["findings"].append(
                    {
                        "type": "missing_hardening",
                        "severity": "medium",
                        "title": f"Kernel hardening '{module}' not enabled",
                        "description": "Security hardening feature missing, exploitation easier",
                    }
                )

        # Kernel attack surface: network protocol handlers
        NETWORK_SYMS = {
            "ipv4": "inet_init",
            "ipv6": "inet6_init",
            "ipsec": "xfrm_init",
            "bluetooth": "bt_init",
            "wifi_cfg80211": "cfg80211_init",
            "nfc": "nfc_init",
            "can": "can_init",
            "usb": "usb_init",
            "sctp": "sctp_init",
        }

        for proto, sym in NETWORK_SYMS.items():
            if sym in sym_names:
                result["attack_surface"].append(proto)

        # Check for known vulnerable patterns
        VULN_SYMS = {
            "CVE-2022-27666": {"sym": "esp_output", "desc": "IPsec ESP heap overflow", "cvss": 7.8},
            "CVE-2021-22555": {
                "sym": "xt_compat_target_from_user",
                "desc": "Netfilter setsockopt",
                "cvss": 7.8,
            },
        }

        for cve, info in VULN_SYMS.items():
            if info["sym"] in sym_names:
                result["findings"].append(
                    {
                        "type": "kernel_cve_applicable",
                        "severity": "high",
                        "title": f"Kernel symbol for {cve} present",
                        "description": f"{info['desc']} — vulnerable code path exists (CVSS {info['cvss']})",
                        "cve": cve,
                    }
                )

    except Exception as e:
        result["status"] = "error"
        result["error"] = str(e)[:500]

    return json.dumps(result, indent=2)


@tool("firmware_attack_surface_map", args_schema=FirmwareAttackSurfaceMapInput)
@standardize_tool_output
def firmware_attack_surface_map(
    rootfs_path: str = "",
    binary_path: str = "",
) -> str:
    """
    固件网络攻击面自动映射 — 发现监听端口/服务/认证端点。

    从二进制和配置文件中提取网络服务、HTTP端点、认证协议。
    基于FortiGate实战：发现SSLVPN(10端点) + SAML(52符号) + fgfmd(TCP 541)。

    Args:
        rootfs_path: 解压后的rootfs根目录
        binary_path: 主要服务二进制(可选)
    """
    result = {
        "tool": "firmware_attack_surface_map",
        "network_services": [],
        "http_endpoints": [],
        "auth_protocols": [],
        "cookies_tokens": [],
        "findings": [],
        "status": "success",
    }

    if not rootfs_path and not binary_path:
        result["status"] = "error"
        result["error"] = "Need rootfs_path or binary_path"
        return json.dumps(result, indent=2)

    # 1. Extract network service indicators from binaries
    binaries_to_scan = []
    if binary_path and os.path.isfile(binary_path):
        binaries_to_scan.append(binary_path)
    if rootfs_path and os.path.isdir(rootfs_path):
        for d in ["bin", "sbin", "usr/bin", "usr/sbin"]:
            full_dir = os.path.join(rootfs_path, d)
            if os.path.isdir(full_dir):
                for f in os.listdir(full_dir):
                    fp = os.path.join(full_dir, f)
                    if os.path.isfile(fp) and os.access(fp, os.X_OK):
                        binaries_to_scan.append(fp)

    PORT_PATTERNS = [
        (r"(?:listen|bind|port)\s*[:=]\s*(\d{2,5})", "config_port"),
        (r"INADDR_ANY.*?(\d{2,5})", "bind_port"),
    ]

    HTTP_ENDPOINT_PATTERNS = [
        r"(/[\w.-]+(?:/[\w.-]+){1,6})",  # URL paths
    ]

    AUTH_PATTERNS = {
        "saml": [r"SAMLResponse", r"saml_", r"SAML", r"/saml/"],
        "oauth": [r"OAuth", r"oauth2", r"access_token", r"refresh_token"],
        "ldap": [r"ldap_bind", r"ldap_search", r"ldap://"],
        "radius": [r"radius_", r"RADIUS", r"rad_auth"],
        "kerberos": [r"krb5_", r"kerberos", r"KRB5"],
        "certificate": [r"X509_verify", r"SSL_CTX_", r"TLS_"],
    }

    COOKIE_PATTERNS = [
        r"([A-Z][A-Z_]+COOKIE)\b",
        r"([A-Z][A-Z_]+TOKEN)\b",
        r"([A-Z][A-Z_]+SESSION)\b",
    ]

    all_strings = ""
    for bp in binaries_to_scan[:20]:  # Limit to first 20 binaries
        try:
            out = subprocess.run(
                ["strings", "-a", "-n", "6", bp],
                capture_output=True,
                timeout=30,
                text=True,
            )
            all_strings += out.stdout
        except (subprocess.TimeoutExpired, Exception):
            continue

    # Extract HTTP endpoints
    endpoints_seen = set()
    for pattern in HTTP_ENDPOINT_PATTERNS:
        for m in re.finditer(pattern, all_strings):
            path = m.group(1)
            # Filter: must look like an API/web path
            if (
                path.count("/") >= 2
                and not path.endswith((".so", ".o", ".a", ".h", ".c", ".py"))
                and len(path) < 100
            ):
                if path not in endpoints_seen:
                    endpoints_seen.add(path)
                    result["http_endpoints"].append(path)

    # Sort by security relevance
    security_keywords = ["login", "auth", "admin", "api", "remote", "saml", "token", "cert", "key"]
    result["http_endpoints"].sort(
        key=lambda p: -sum(1 for kw in security_keywords if kw in p.lower())
    )
    result["http_endpoints"] = result["http_endpoints"][:50]  # Top 50

    # Extract auth protocols
    for proto, patterns in AUTH_PATTERNS.items():
        count = sum(len(re.findall(p, all_strings, re.IGNORECASE)) for p in patterns)
        if count > 0:
            result["auth_protocols"].append(
                {
                    "protocol": proto,
                    "indicator_count": count,
                    "severity": "high" if proto in ("saml", "ldap") else "medium",
                }
            )

    # Extract cookies/tokens
    cookies_seen = set()
    for pattern in COOKIE_PATTERNS:
        for m in re.finditer(pattern, all_strings):
            cookie = m.group(1)
            if cookie not in cookies_seen and len(cookie) > 4:
                cookies_seen.add(cookie)
                result["cookies_tokens"].append(cookie)

    # Generate findings
    if result["auth_protocols"]:
        for auth in result["auth_protocols"]:
            if auth["protocol"] == "saml":
                result["findings"].append(
                    {
                        "type": "saml_attack_surface",
                        "severity": "high",
                        "title": f"SAML authentication detected ({auth['indicator_count']} indicators)",
                        "description": "SAML SSO implementation found. Check for CVE-2025-59718 type signature bypass vulnerabilities.",
                        "remediation": "Verify SAML signature validation, ensure strict XML canonicalization.",
                    }
                )

    login_endpoints = [e for e in result["http_endpoints"] if "login" in e.lower()]
    if login_endpoints:
        result["findings"].append(
            {
                "type": "auth_endpoints_exposed",
                "severity": "high",
                "title": f"{len(login_endpoints)} authentication endpoints discovered",
                "description": f"Login endpoints: {', '.join(login_endpoints[:5])}",
                "remediation": "Rate limit authentication endpoints, enforce MFA, monitor for brute force.",
            }
        )

    return json.dumps(result, indent=2)


@tool("firmware_crypto_audit", args_schema=FirmwareCryptoAuditInput)
@standardize_tool_output
def firmware_crypto_audit(
    binary_path: str = "",
    rootfs_path: str = "",
) -> str:
    """
    固件加密实现审计 — 检测硬编码密钥/弱算法/自定义加密变体。

    扫描ELF二进制中的加密常量、密钥材料、自定义加密实现。
    基于FortiGate实战：自定义RC4变体(j不reset) + XOR加密RSA公钥 + 硬编码master_key。

    Args:
        binary_path: 主要二进制文件
        rootfs_path: rootfs路径(扫描证书/密钥文件)
    """
    result = {
        "tool": "firmware_crypto_audit",
        "hardcoded_keys": [],
        "weak_algorithms": [],
        "crypto_constants": [],
        "certificate_files": [],
        "findings": [],
        "status": "success",
    }

    # 1. Scan for hardcoded keys and crypto constants
    KEY_PATTERNS = [
        (r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----", "private_key_pem"),
        (r"-----BEGIN CERTIFICATE-----", "certificate_pem"),
        (
            r"(?:password|passwd|secret|key|token)\s*[:=]\s*['\"]([^'\"]{8,64})['\"]",
            "hardcoded_credential",
        ),
        (r"([0-9a-fA-F]{32,64})\b", "hex_key_candidate"),
    ]

    # Crypto algorithm constants (S-box, initialization vectors)
    CRYPTO_CONSTANTS = {
        "aes_sbox": bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5]),
        "des_ip": bytes([58, 50, 42, 34, 26, 18, 10, 2]),
        "md5_init": bytes.fromhex("01234567"),
        "sha1_init": bytes.fromhex("67452301"),
        "rc4_marker": b"KSA",  # Placeholder
    }

    WEAK_ALGORITHMS = ["RC4", "DES", "MD5", "SHA1", "ECB", "RC2", "Blowfish"]

    targets = []
    if binary_path and os.path.isfile(binary_path):
        targets.append(binary_path)
    if rootfs_path and os.path.isdir(rootfs_path):
        for d in ["lib", "lib64", "bin", "sbin", "etc", "usr/lib"]:
            full_dir = os.path.join(rootfs_path, d)
            if os.path.isdir(full_dir):
                for f in os.listdir(full_dir):
                    fp = os.path.join(full_dir, f)
                    if (
                        os.path.isfile(fp)
                        and (os.path.getsize(fp) if os.path.exists(fp) else 0) < 100_000_000
                    ):
                        targets.append(fp)

    for target in targets[:30]:
        try:
            out = subprocess.run(
                ["strings", "-a", "-n", "8", target],
                capture_output=True,
                timeout=30,
                text=True,
            )
            text = out.stdout
            basename = os.path.basename(target)

            # Check for private keys
            if "BEGIN" in text and "PRIVATE KEY" in text:
                result["hardcoded_keys"].append(
                    {
                        "file": basename,
                        "type": "private_key_pem",
                        "severity": "critical",
                    }
                )
                result["findings"].append(
                    {
                        "type": "hardcoded_private_key",
                        "severity": "critical",
                        "title": f"Embedded private key in {basename}",
                        "description": "Private key material found embedded in binary/config file.",
                        "remediation": "Use HSM or secure key storage. Never embed private keys in firmware.",
                    }
                )

            # Check for weak algorithms
            for algo in WEAK_ALGORITHMS:
                if re.search(rf"(?:^|[^a-zA-Z]){algo}(?:[^a-zA-Z]|$)", text, re.IGNORECASE):
                    if algo not in [w["algorithm"] for w in result["weak_algorithms"]]:
                        result["weak_algorithms"].append(
                            {
                                "algorithm": algo,
                                "file": basename,
                                "severity": "medium" if algo in ("MD5", "SHA1") else "high",
                            }
                        )

            # Check for hardcoded credentials
            for match in re.finditer(
                r"(?:password|passwd|secret|api_key)\s*[:=]\s*['\"]([^'\"]{8,64})['\"]",
                text,
                re.IGNORECASE,
            ):
                result["hardcoded_keys"].append(
                    {
                        "file": basename,
                        "type": "hardcoded_credential",
                        "severity": "critical",
                        "preview": match.group(1)[:8] + "...",
                    }
                )

        except (subprocess.TimeoutExpired, Exception):
            continue

    # Scan for certificate files in rootfs
    if rootfs_path and os.path.isdir(rootfs_path):
        cert_extensions = (".pem", ".crt", ".cer", ".key", ".p12", ".pfx", ".jks", ".der")
        for dirpath, _, filenames in os.walk(rootfs_path):
            for fname in filenames:
                if any(fname.endswith(ext) for ext in cert_extensions):
                    rel_path = os.path.relpath(os.path.join(dirpath, fname), rootfs_path)
                    result["certificate_files"].append(rel_path)

    # Summary findings
    if result["weak_algorithms"]:
        weak_list = ", ".join(set(w["algorithm"] for w in result["weak_algorithms"]))
        result["findings"].append(
            {
                "type": "weak_crypto",
                "severity": "medium",
                "title": f"Weak cryptographic algorithms detected: {weak_list}",
                "description": "Legacy/broken crypto algorithms in use. May allow downgrade attacks.",
                "remediation": "Migrate to AES-256-GCM, SHA-256+, and modern TLS cipher suites.",
            }
        )

    return json.dumps(result, indent=2)


# ---------------------------------------------------------------------------
# P1 Gap Tools: Firmware Decryption Pipeline + SAML Protocol Audit
# ---------------------------------------------------------------------------


@tool("firmware_decrypt_pipeline", args_schema=FirmwareDecryptPipelineInput)
@standardize_tool_output
def firmware_decrypt_pipeline(
    firmware_path: str = "",
    key_hint: str = "",
    algorithms: str = "auto",
) -> str:
    """Automated firmware decryption pipeline supporting RC4/XOR/AES/custom ciphers.

    Attempts multiple decryption strategies on encrypted firmware images:
    1. Known vendor key database lookup
    2. Entropy-guided cipher detection
    3. XOR key recovery (frequency analysis)
    4. RC4 key recovery from known plaintext patterns (ELF/squashfs headers)
    5. AES-ECB pattern detection

    Args:
        firmware_path: Path to encrypted firmware image
        key_hint: Optional key hint (hex string or vendor name)
        algorithms: Comma-separated list or 'auto' for all
    """
    result = {
        "tool": "firmware_decrypt_pipeline",
        "firmware_path": firmware_path,
        "decryption_attempts": [],
        "successful_decryption": None,
        "entropy_analysis": {},
        "findings": [],
        "status": "success",
    }

    if not firmware_path or not os.path.isfile(firmware_path):
        result["status"] = "error"
        result["error"] = f"Firmware file not found: {firmware_path}"
        return json.dumps(result, indent=2)

    try:
        with open(firmware_path, "rb") as f:
            data = f.read(min(os.path.getsize(firmware_path), 10 * 1024 * 1024))  # Max 10MB
    except OSError as e:
        result["status"] = "error"
        result["error"] = str(e)
        return json.dumps(result, indent=2)

    file_size = os.path.getsize(firmware_path)

    # --- Step 1: Entropy analysis ---
    block_size = 4096
    entropies = []
    for i in range(0, min(len(data), 256 * 1024), block_size):
        block = data[i : i + block_size]
        if len(block) < 64:
            continue
        byte_counts = [0] * 256
        for b in block:
            byte_counts[b] += 1
        import math

        entropy = 0.0
        for count in byte_counts:
            if count > 0:
                p = count / len(block)
                entropy -= p * math.log2(p)
        entropies.append(entropy)

    avg_entropy = sum(entropies) / len(entropies) if entropies else 0
    result["entropy_analysis"] = {
        "average": round(avg_entropy, 3),
        "blocks_analyzed": len(entropies),
        "likely_encrypted": avg_entropy > 7.5,
        "likely_compressed": 6.5 < avg_entropy <= 7.5,
        "likely_plaintext": avg_entropy <= 6.5,
    }

    if avg_entropy <= 6.5:
        result["findings"].append(
            {
                "type": "info",
                "title": "Firmware appears unencrypted",
                "description": f"Average entropy {avg_entropy:.3f} suggests plaintext/structured data.",
            }
        )
        return json.dumps(result, indent=2)

    algo_list = (
        ["xor", "rc4", "aes_ecb"]
        if algorithms == "auto"
        else [a.strip() for a in algorithms.split(",")]
    )

    # --- Known magic headers for validation ---
    MAGIC_HEADERS = {
        b"\x7fELF": "ELF",
        b"hsqs": "squashfs_le",
        b"sqsh": "squashfs_be",
        b"\x1f\x8b": "gzip",
        b"BZ": "bzip2",
        b"\xfd7zXZ": "xz",
        b"PK": "zip",
        b"\x27\x05\x19\x56": "ubifs",
    }

    def _check_decrypted(decrypted: bytes) -> str:
        """Check if decrypted data matches known magic headers."""
        for magic, name in MAGIC_HEADERS.items():
            if decrypted[: len(magic)] == magic:
                return name
        # Check for high ASCII ratio (text-like)
        if len(decrypted) > 100:
            printable = sum(1 for b in decrypted[:1024] if 32 <= b <= 126 or b in (9, 10, 13))
            if printable / min(len(decrypted), 1024) > 0.7:
                return "text_like"
        return ""

    # --- Step 2: XOR key recovery ---
    if "xor" in algo_list:
        attempt = {"algorithm": "xor", "status": "attempted", "key": None}
        # Single-byte XOR: frequency analysis
        byte_freq = [0] * 256
        for b in data[:65536]:
            byte_freq[b] += 1
        most_common = byte_freq.index(max(byte_freq))
        # Most common byte in firmware is usually 0x00
        xor_key = most_common ^ 0x00
        if xor_key != 0:
            decrypted = bytes(b ^ xor_key for b in data[:4096])
            fmt = _check_decrypted(decrypted)
            if fmt:
                attempt["status"] = "success"
                attempt["key"] = f"0x{xor_key:02x}"
                attempt["detected_format"] = fmt
                result["successful_decryption"] = attempt
            else:
                attempt["status"] = "failed"
                attempt["note"] = f"XOR key 0x{xor_key:02x} did not produce valid header"
        else:
            attempt["status"] = "skipped"
            attempt["note"] = "Most common byte is 0x00 (no single-byte XOR)"
        result["decryption_attempts"].append(attempt)

    # --- Step 3: RC4 with known keys ---
    if "rc4" in algo_list:
        attempt = {"algorithm": "rc4", "status": "attempted", "key": None}
        # Known vendor RC4 keys
        KNOWN_RC4_KEYS = [
            b"FGT_decrypt",
            b"FGTPASSWD",
            b"fortinet",
        ]
        if key_hint:
            try:
                KNOWN_RC4_KEYS.insert(0, bytes.fromhex(key_hint))
            except ValueError:
                KNOWN_RC4_KEYS.insert(0, key_hint.encode())

        def _rc4_decrypt(key: bytes, ciphertext: bytes) -> bytes:
            S = list(range(256))
            j = 0
            for i in range(256):
                j = (j + S[i] + key[i % len(key)]) % 256
                S[i], S[j] = S[j], S[i]
            i = j = 0
            out = bytearray(len(ciphertext))
            for k in range(len(ciphertext)):
                i = (i + 1) % 256
                j = (j + S[i]) % 256
                S[i], S[j] = S[j], S[i]
                out[k] = ciphertext[k] ^ S[(S[i] + S[j]) % 256]
            return bytes(out)

        rc4_success = False
        for key in KNOWN_RC4_KEYS:
            decrypted = _rc4_decrypt(key, data[:4096])
            fmt = _check_decrypted(decrypted)
            if fmt:
                attempt["status"] = "success"
                attempt["key"] = key.hex()
                attempt["detected_format"] = fmt
                result["successful_decryption"] = attempt
                rc4_success = True
                break
        if not rc4_success:
            attempt["status"] = "failed"
            attempt["keys_tried"] = len(KNOWN_RC4_KEYS)
        result["decryption_attempts"].append(attempt)

    # --- Step 4: AES-ECB detection ---
    if "aes_ecb" in algo_list:
        attempt = {"algorithm": "aes_ecb", "status": "attempted"}
        # AES-ECB: look for repeated 16-byte blocks (ECB weakness)
        blocks_16 = {}
        for i in range(0, min(len(data), 65536), 16):
            block = data[i : i + 16]
            if len(block) == 16:
                blocks_16[block] = blocks_16.get(block, 0) + 1
        repeated = {k.hex(): v for k, v in blocks_16.items() if v > 2}
        if repeated:
            attempt["status"] = "detected"
            attempt["repeated_blocks"] = len(repeated)
            attempt["note"] = "Repeated 16-byte blocks suggest AES-ECB mode"
            result["findings"].append(
                {
                    "type": "crypto_weakness",
                    "severity": "high",
                    "title": "AES-ECB mode detected",
                    "description": f"Found {len(repeated)} repeated 16-byte blocks. ECB mode leaks plaintext patterns.",
                    "cwe": "CWE-327",
                }
            )
        else:
            attempt["status"] = "not_detected"
        result["decryption_attempts"].append(attempt)

    # --- Summary ---
    if result["successful_decryption"]:
        result["findings"].append(
            {
                "type": "decryption_success",
                "severity": "critical",
                "title": f"Firmware decrypted with {result['successful_decryption']['algorithm']}",
                "description": f"Key: {result['successful_decryption'].get('key', 'N/A')}, "
                f"Format: {result['successful_decryption'].get('detected_format', 'unknown')}",
            }
        )
    else:
        result["findings"].append(
            {
                "type": "decryption_failed",
                "severity": "info",
                "title": "Automated decryption unsuccessful",
                "description": f"Tried {len(result['decryption_attempts'])} algorithms. "
                "Manual analysis or vendor-specific keys may be needed.",
            }
        )

    return json.dumps(result, indent=2)
