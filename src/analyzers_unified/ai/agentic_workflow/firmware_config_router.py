"""配置审计 + 熵图 + 路由器配置解析 — 从 tools_firmware_analysis.py 拆分（T2，Cycle 2）。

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


class ConfigAuditInput(BaseModel):
    focus_type: str = Field(default="all", description="Focus: all/network/auth/debug")


@tool("firmware_config_audit", args_schema=ConfigAuditInput)
@standardize_tool_output
def firmware_config_audit(focus_type: str = "all") -> str:
    """Audit firmware configuration files for security misconfigurations.

    Checks: debug interfaces enabled, default credentials, open ports, weak encryption settings.
    """
    t0 = time.time()
    result = {
        "tool": "firmware_config_audit",
        "misconfigurations": [],
        "network_services": [],
        "debug_interfaces": [],
        "findings": [],
        "error": None,
    }

    extract_dir = ArtifactRegistry.find("firmware_extracted_path")
    components = ArtifactRegistry.find("firmware_components")
    if not extract_dir or not components:
        result["error"] = "Run firmware_fs_analyze first"
        return json.dumps(
            {
                "tool": "firmware_config_audit",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    extract_dir = str(extract_dir)
    configs = components.get("configs", []) if isinstance(components, dict) else []
    scripts = components.get("scripts", []) if isinstance(components, dict) else []

    # Scan configs
    for cfg in configs[:100]:
        cfg_path = os.path.join(extract_dir, cfg.get("path", ""))
        if not cfg_path or not os.path.isfile(cfg_path):
            continue
        try:
            text = open(cfg_path, errors="ignore").read(50000)
        except (OSError, PermissionError):
            continue

        fname = os.path.basename(cfg.get("path", ""))
        text_lower = text.lower()

        # Network services
        if any(kw in fname.lower() for kw in ("httpd", "lighttpd", "nginx", "uhttpd", "boa")):
            result["network_services"].append(
                {
                    "file": cfg["path"],
                    "type": "web_server",
                }
            )
        if any(kw in fname.lower() for kw in ("sshd", "dropbear", "telnet")):
            result["network_services"].append(
                {
                    "file": cfg["path"],
                    "type": "remote_access",
                }
            )

        # Debug interfaces
        if "debug" in text_lower and ("enable" in text_lower or "true" in text_lower):
            result["debug_interfaces"].append(
                {
                    "file": cfg["path"],
                    "description": "Debug mode appears enabled",
                }
            )

        # Weak encryption
        if any(w in text_lower for w in ("wep", "des ", "rc4", "md5")):
            result["misconfigurations"].append(
                {
                    "file": cfg["path"],
                    "type": "weak_encryption",
                    "severity": "high",
                    "description": "Weak encryption algorithm referenced in config",
                }
            )

        # Open telnet
        if "telnetd" in text_lower and "disable" not in text_lower:
            result["misconfigurations"].append(
                {
                    "file": cfg["path"],
                    "type": "telnet_enabled",
                    "severity": "critical",
                    "description": "Telnet service enabled (cleartext credentials)",
                }
            )

        # OpenWrt UCI-specific checks
        if "dropbear" in fname.lower() or "dropbear" in text_lower:
            if "rootpasswordauth" in text_lower and ("on" in text_lower or "'on'" in text_lower):
                result["misconfigurations"].append(
                    {
                        "file": cfg["path"],
                        "type": "root_ssh_password",
                        "severity": "high",
                        "description": "Root SSH password auth enabled (Dropbear RootPasswordAuth=on)",
                    }
                )
            result["network_services"].append(
                {
                    "file": cfg["path"],
                    "type": "ssh_dropbear",
                }
            )

        # UPnP enabled
        if "upnp" in fname.lower() or "upnpd" in text_lower:
            if "enable" in text_lower and "0" not in text_lower.split("enable")[-1][:10]:
                result["misconfigurations"].append(
                    {
                        "file": cfg["path"],
                        "type": "upnp_enabled",
                        "severity": "medium",
                        "description": "UPnP enabled - potential NAT traversal vulnerability",
                    }
                )

        # Remote management / WAN access
        if any(kw in text_lower for kw in ("remote_manage", "remote_access", "wan_access")):
            if any(v in text_lower for v in ("enable", "true", "'on'", "'1'")):
                result["misconfigurations"].append(
                    {
                        "file": cfg["path"],
                        "type": "remote_management",
                        "severity": "critical",
                        "description": "Remote management enabled on WAN interface",
                    }
                )

        # SNMP community strings
        if "snmp" in text_lower and "community" in text_lower:
            if "public" in text_lower or "private" in text_lower:
                result["misconfigurations"].append(
                    {
                        "file": cfg["path"],
                        "type": "snmp_default_community",
                        "severity": "high",
                        "description": "Default SNMP community string (public/private)",
                    }
                )

        # DNS-over-HTTP/HTTPS not configured (plain DNS)
        if "dns" in fname.lower() and "dnssec" not in text_lower and "dns_over" not in text_lower:
            result["misconfigurations"].append(
                {
                    "file": cfg["path"],
                    "type": "plain_dns",
                    "severity": "low",
                    "description": "Plain DNS without DNSSEC/DoH/DoT",
                }
            )

    # Scan init scripts for auto-start services
    for scr in scripts[:50]:
        scr_path = os.path.join(extract_dir, scr.get("path", ""))
        if not scr_path or not os.path.isfile(scr_path):
            continue
        try:
            text = open(scr_path, errors="ignore").read(20000)
        except (OSError, PermissionError):
            continue
        text_lower = text.lower()
        if "telnetd" in text_lower:
            result["debug_interfaces"].append(
                {
                    "file": scr["path"],
                    "description": "telnetd started in init script",
                }
            )
        if "iptables" not in text_lower and ("httpd" in text_lower or "uhttpd" in text_lower):
            result["misconfigurations"].append(
                {
                    "file": scr["path"],
                    "type": "no_firewall",
                    "severity": "medium",
                    "description": "Web server started without firewall rules",
                }
            )

    ArtifactRegistry.register("firmware_misconfigurations", result["misconfigurations"])
    ArtifactRegistry.register("firmware_network_services", result["network_services"])

    if result["misconfigurations"]:
        result["findings"].append(
            {
                "type": "config_misconfigurations",
                "severity": "high",
                "description": f"Found {len(result['misconfigurations'])} security misconfigurations",
            }
        )
    if result["debug_interfaces"]:
        result["findings"].append(
            {
                "type": "debug_interfaces_enabled",
                "severity": "critical",
                "description": f"Found {len(result['debug_interfaces'])} debug interfaces enabled",
            }
        )

    return json.dumps(
        {
            "tool": "firmware_config_audit",
            "status": "success",
            "data": result,
            "elapsed_seconds": round(time.time() - t0, 2),
        },
        ensure_ascii=False,
        default=str,
    )


class EntropyMapInput(BaseModel):
    block_size: int = Field(default=4096, description="Entropy calculation block size")


@tool("firmware_entropy_map", args_schema=EntropyMapInput)
@standardize_tool_output
def firmware_entropy_map(block_size: int = 4096) -> str:
    """Generate entropy map of firmware binary to identify encrypted/compressed regions.

    High entropy (>7.0) indicates encryption or compression.
    Low entropy (<1.0) indicates padding/zeros.
    Entropy transitions reveal section boundaries.
    """
    t0 = time.time()
    import math

    result = {
        "tool": "firmware_entropy_map",
        "total_size": 0,
        "block_size": block_size,
        "regions": [],
        "high_entropy_regions": [],
        "low_entropy_regions": [],
        "findings": [],
        "error": None,
    }

    fw_path = ArtifactRegistry.find("firmware_path") or ArtifactRegistry.find("target_binary")
    if not fw_path or not os.path.isfile(str(fw_path)):
        result["error"] = "No firmware file found"
        return json.dumps(
            {
                "tool": "firmware_entropy_map",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    fw_path = str(fw_path)
    fsize = os.path.getsize(fw_path)
    result["total_size"] = fsize

    try:
        with open(fw_path, "rb") as f:
            offset = 0
            while offset < fsize:
                block = f.read(block_size)
                if not block:
                    break
                entropy = _block_entropy(block)
                region = {
                    "offset": offset,
                    "size": len(block),
                    "entropy": round(entropy, 3),
                }
                # Only store boundary/notable regions to save memory
                if entropy > 7.0:
                    result["high_entropy_regions"].append(region)
                elif entropy < 1.0 and len(block) == block_size:
                    result["low_entropy_regions"].append(region)

                # Sample regions for overview (every 64 blocks)
                if offset % (block_size * 64) == 0:
                    result["regions"].append(region)

                offset += len(block)
    except Exception as e:
        result["error"] = f"Entropy scan failed: {e}"
        return json.dumps(
            {
                "tool": "firmware_entropy_map",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    ArtifactRegistry.register(
        "firmware_entropy_map",
        {
            "high_entropy": result["high_entropy_regions"],
            "low_entropy": result["low_entropy_regions"],
        },
    )

    high_pct = len(result["high_entropy_regions"]) * block_size * 100.0 / max(fsize, 1)
    if high_pct > 50:
        result["findings"].append(
            {
                "type": "mostly_encrypted",
                "severity": "high",
                "description": f"~{high_pct:.0f}% of firmware has high entropy - likely encrypted",
            }
        )
    elif result["high_entropy_regions"]:
        result["findings"].append(
            {
                "type": "encrypted_regions",
                "severity": "medium",
                "description": f"Found {len(result['high_entropy_regions'])} high-entropy regions ({high_pct:.1f}%)",
            }
        )

    return json.dumps(
        {
            "tool": "firmware_entropy_map",
            "status": "success",
            "data": result,
            "elapsed_seconds": round(time.time() - t0, 2),
        },
        ensure_ascii=False,
        default=str,
    )


def _block_entropy(data: bytes) -> float:
    """Calculate Shannon entropy for a block of bytes (delegates to firmware_utils)."""
    from .firmware_utils import block_entropy

    return block_entropy(data)


# =============================================================================
# Tool 7: parse_router_config_backup — 路由器配置备份解析
# =============================================================================

# Common router default credentials for security audit
_ROUTER_DEFAULT_CREDS = {
    "admin:admin",
    "admin:password",
    "admin:1234",
    "admin:",
    "root:root",
    "root:admin",
    "root:toor",
    "root:",
    "user:user",
    "guest:guest",
    "support:support",
    "ubnt:ubnt",
    "cisco:cisco",
    "admin:Netgear1",
}

# Weak WiFi encryption methods
_WEAK_WIFI_ENCRYPTION = {"WEP", "NONE", "OPEN", "wep", "none", "open"}

# SNMP default communities
_SNMP_DEFAULT_COMMUNITIES = {"public", "private", "community", "snmp", "default"}

# Config security check patterns
_CONFIG_SECURITY_CHECKS = {
    "remote_mgmt_enabled": [
        re.compile(
            r"(?i)(remote[_-]?management|web[_-]?management|remote[_-]?access)\s*[=:]\s*(enable|true|1|on|yes)",
            re.IGNORECASE,
        ),
        re.compile(r"(?i)ip\s+service\s+.*\s+address\s+0\.0\.0\.0", re.IGNORECASE),
    ],
    "telnet_enabled": [
        re.compile(
            r"(?i)(telnet[_-]?enable|service\s+telnet)\s*[=:]\s*(enable|true|1|on|yes)",
            re.IGNORECASE,
        ),
        re.compile(r"(?i)/ip\s+service\s+.*telnet.*disabled=no", re.IGNORECASE),
    ],
    "upnp_enabled": [
        re.compile(
            r"(?i)(upnp[_-]?enable|enable[_-]?upnp)\s*[=:]\s*(enable|true|1|on|yes)", re.IGNORECASE
        ),
        re.compile(r"(?i)/ip\s+upnp\s+.*enabled=yes", re.IGNORECASE),
    ],
    "dns_unencrypted": [
        re.compile(
            r"(?i)dns[_-]?server\s*[=:]\s*(?!1\.1\.1\.1|8\.8\.8\.8|9\.9\.9\.9)", re.IGNORECASE
        ),
    ],
    "firewall_disabled": [
        re.compile(
            r"(?i)(firewall[_-]?enable|fw[_-]?enable)\s*[=:]\s*(disable|false|0|off|no)",
            re.IGNORECASE,
        ),
    ],
    "wps_enabled": [
        re.compile(
            r"(?i)(wps[_-]?enable|wps[_-]?status)\s*[=:]\s*(enable|true|1|on|yes)", re.IGNORECASE
        ),
    ],
}


class RouterConfigInput(BaseModel):
    config_path: str = Field(default="", description="Path to router config backup file")
    vendor_hint: str = Field(
        default="auto", description="Vendor hint: auto/mikrotik/tplink/netgear/openwrt/generic"
    )


@tool("parse_router_config_backup", args_schema=RouterConfigInput)
@standardize_tool_output
def parse_router_config_backup(config_path: str = "", vendor_hint: str = "auto") -> str:
    """Parse and audit router configuration backup files for security issues.

    Supports: Mikrotik .rsc, TP-Link .bin, Netgear .cfg, OpenWrt UCI, generic text configs.
    Detects: default/weak passwords, remote management, weak WiFi encryption, SNMP exposure,
    firewall gaps, telnet/UPnP enabled, insecure DNS, WPS enabled.
    """
    t0 = time.time()
    result = {
        "tool": "parse_router_config_backup",
        "vendor": "unknown",
        "findings": [],
        "credentials_found": [],
        "network_config": {},
        "firewall_rules": [],
        "wifi_config": [],
        "services_enabled": [],
        "security_score": 100,  # Start at 100, deduct for issues
    }

    # Resolve path
    cfg_path = config_path
    if not cfg_path:
        cfg_path = (
            ArtifactRegistry.find("firmware_path") or ArtifactRegistry.find("target_binary") or ""
        )
    if not cfg_path or not os.path.isfile(cfg_path):
        result["error"] = f"Config file not found: {cfg_path}"
        return json.dumps(
            {
                "tool": "parse_router_config_backup",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    # Detect vendor
    vendor = vendor_hint.lower()
    if vendor == "auto":
        vendor = _detect_config_vendor(cfg_path)
    result["vendor"] = vendor

    # Read content
    try:
        raw = Path(cfg_path).read_bytes()
    except Exception as e:
        result["error"] = f"Read failed: {e}"
        return json.dumps(
            {
                "tool": "parse_router_config_backup",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    # Decode based on vendor
    if vendor == "mikrotik":
        text = _parse_mikrotik_rsc(raw, result)
    elif vendor == "tplink":
        text = _parse_tplink_bin(raw, result)
    elif vendor == "netgear":
        text = _parse_netgear_cfg(raw, result)
    elif vendor == "openwrt":
        text = _parse_openwrt_uci(raw, result)
    else:
        text = raw.decode("utf-8", errors="replace")

    if not text:
        result["error"] = "Failed to decode config content"
        return json.dumps(
            {
                "tool": "parse_router_config_backup",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    # Universal security checks
    _check_credentials(text, result)
    _check_security_patterns(text, result)
    _check_wifi_security(text, result)
    _check_snmp(text, result)
    _extract_network_info(text, result)

    # Calculate score
    for f in result["findings"]:
        sev = f.get("severity", "info")
        if sev == "critical":
            result["security_score"] -= 25
        elif sev == "high":
            result["security_score"] -= 15
        elif sev == "medium":
            result["security_score"] -= 8
        elif sev == "low":
            result["security_score"] -= 3
    result["security_score"] = max(0, result["security_score"])

    ArtifactRegistry.register("parse_router_config_backup", result)
    ArtifactRegistry.register("router_config_findings", result["findings"])

    return json.dumps(
        {
            "tool": "parse_router_config_backup",
            "status": "success",
            "data": result,
            "elapsed_seconds": round(time.time() - t0, 2),
        },
        ensure_ascii=False,
        default=str,
    )


def _detect_config_vendor(fpath: str) -> str:
    """Auto-detect router config vendor from file content/extension."""
    ext = os.path.splitext(fpath)[1].lower()
    if ext == ".rsc":
        return "mikrotik"
    if ext == ".backup" and "mikrotik" in fpath.lower():
        return "mikrotik"

    try:
        with open(fpath, "rb") as f:
            head = f.read(512)
    except Exception:
        return "generic"

    # Mikrotik: starts with RouterOS commands
    if b"/ip " in head or b"/interface " in head or b"/system " in head:
        return "mikrotik"
    # OpenWrt: UCI format
    if b"config " in head and (b"option " in head or b"list " in head):
        return "openwrt"
    # TP-Link: binary with specific header patterns
    if head[:4] in (b"\x01\x00\x00\x00", b"TP-L"):
        return "tplink"
    # Netgear: often starts with specific markers
    if b"DNI_" in head or b"netgear" in head.lower():
        return "netgear"

    return "generic"


def _parse_mikrotik_rsc(raw: bytes, result: dict) -> str:
    """Parse Mikrotik .rsc (RouterOS export) — plaintext commands."""
    text = raw.decode("utf-8", errors="replace")
    result["vendor"] = "mikrotik"

    # Extract users
    for m in re.finditer(r"/user\s+add\s+.*?name=(\S+).*?password=(\S+)", text):
        result["credentials_found"].append(
            {"user": m.group(1), "password": m.group(2), "source": "mikrotik_user"}
        )

    # Extract firewall rules
    for m in re.finditer(r"/ip\s+firewall\s+filter\s+add\s+(.*)", text):
        result["firewall_rules"].append(m.group(1).strip())

    # Extract WiFi
    for m in re.finditer(
        r"/interface\s+wireless\s+security-profiles\s+.*?authentication-types=(\S+).*?wpa2?-pre-shared-key=(\S+)",
        text,
        re.DOTALL,
    ):
        result["wifi_config"].append({"auth": m.group(1), "key": m.group(2)})

    # Services
    for m in re.finditer(r"/ip\s+service\s+set\s+(\S+)\s+(.*)", text):
        svc = m.group(1)
        props = m.group(2)
        if "disabled=no" in props:
            result["services_enabled"].append(svc)

    return text


def _parse_tplink_bin(raw: bytes, result: dict) -> str:
    """Parse TP-Link config.bin — DES-ECB encrypted with known key."""
    result["vendor"] = "tplink"

    # TP-Link uses DES-ECB with known key for many models
    _TPLINK_DES_KEY = b"\x47\x8d\xa5\x0b\xf9\xe3\xd2\xcf"  # Well-known TP-Link config key

    try:
        from Crypto.Cipher import DES  # nosec B413

        cipher = DES.new(_TPLINK_DES_KEY, DES.MODE_ECB)  # noqa: S304  # nosec B304
        # Pad to 8-byte boundary
        padded = raw + b"\x00" * (8 - len(raw) % 8) if len(raw) % 8 else raw
        decrypted = cipher.decrypt(padded)
        # Try to find XML content
        xml_start = decrypted.find(b"<?xml")
        if xml_start >= 0:
            text = decrypted[xml_start:].decode("utf-8", errors="replace")
            text = text.split("\x00")[0]  # Trim at first null
            result["decrypted"] = True
            return text
    except ImportError:
        logger.debug("[parse_router_config] pycryptodome not available for TP-Link DES decryption")
    except Exception as e:
        logger.debug(f"[parse_router_config] TP-Link decrypt failed: {e}")

    # Fallback: try as plaintext or extract readable strings
    text = raw.decode("utf-8", errors="replace")
    result["decrypted"] = False
    return text


def _parse_netgear_cfg(raw: bytes, result: dict) -> str:
    """Parse Netgear .cfg — XOR/Base64 obfuscated."""
    result["vendor"] = "netgear"

    # Netgear configs are often XOR'd with a single byte or Base64
    import base64

    # Try Base64 first
    try:
        decoded = base64.b64decode(raw)
        if decoded[:5] in (b"<?xml", b"<conf", b"<devi"):
            return decoded.decode("utf-8", errors="replace")
    except Exception:
        pass

    # Try common XOR keys
    for xor_key in (0x55, 0xAA, 0xFF, 0x5A):
        decoded = bytes(b ^ xor_key for b in raw)
        try:
            text = decoded.decode("utf-8", errors="replace")
            if any(kw in text.lower() for kw in ("password", "admin", "ssid", "interface")):
                result["xor_key"] = hex(xor_key)
                return text
        except Exception:
            continue

    return raw.decode("utf-8", errors="replace")


def _parse_openwrt_uci(raw: bytes, result: dict) -> str:
    """Parse OpenWrt UCI config format."""
    result["vendor"] = "openwrt"
    text = raw.decode("utf-8", errors="replace")

    # Extract config sections
    current_section = None
    for line in text.split("\n"):
        line = line.strip()
        if line.startswith("config "):
            current_section = line
        elif line.startswith("option ") and current_section:
            parts = line.split(None, 2)
            if len(parts) >= 3:
                key = parts[1]
                val = parts[2].strip("'\"")
                if key in ("password", "key", "passwd", "secret"):
                    result["credentials_found"].append(
                        {
                            "key": key,
                            "value": val,
                            "section": current_section,
                            "source": "openwrt_uci",
                        }
                    )

    return text


def _check_credentials(text: str, result: dict) -> None:
    """Check for default/weak credentials in config text."""
    # Pattern-based credential extraction
    for pattern, cred_type, severity in _CREDENTIAL_PATTERNS:
        for m in re.finditer(pattern, text):
            cred_val = m.group(1) if m.lastindex else m.group(0)
            result["credentials_found"].append(
                {"type": cred_type, "value": cred_val[:50], "severity": severity}
            )

    # Check against known defaults
    for line in text.split("\n"):
        for default_cred in _ROUTER_DEFAULT_CREDS:
            if default_cred in line:
                user, pwd = default_cred.split(":", 1)
                result["findings"].append(
                    {
                        "type": "default_credential",
                        "severity": "critical",
                        "title": f"Default credential detected: {user}:{pwd}",
                        "description": f"Router uses factory default credentials ({user}:{pwd}). Change immediately.",
                        "remediation": "Set a strong, unique password for all accounts.",
                    }
                )
                result["security_score"] -= 5  # Extra penalty
                break


def _check_security_patterns(text: str, result: dict) -> None:
    """Check for insecure configuration patterns."""
    for check_name, patterns in _CONFIG_SECURITY_CHECKS.items():
        for pat in patterns:
            if pat.search(text):
                severity_map = {
                    "remote_mgmt_enabled": "high",
                    "telnet_enabled": "high",
                    "upnp_enabled": "medium",
                    "dns_unencrypted": "low",
                    "firewall_disabled": "critical",
                    "wps_enabled": "medium",
                }
                result["findings"].append(
                    {
                        "type": check_name,
                        "severity": severity_map.get(check_name, "medium"),
                        "title": f"Insecure config: {check_name.replace('_', ' ')}",
                        "description": f"Security check '{check_name}' triggered — review and harden.",
                    }
                )
                break


def _check_wifi_security(text: str, result: dict) -> None:
    """Check WiFi encryption strength."""
    # Extract WiFi encryption type
    for m in re.finditer(
        r'(?i)(encryption|security[_-]?mode|auth[_-]?type|wpa[_-]?mode)\s*[=:]\s*["\']?(\S+)', text
    ):
        enc_type = m.group(2).strip("'\"").upper()
        if enc_type in _WEAK_WIFI_ENCRYPTION or "WEP" in enc_type:
            result["findings"].append(
                {
                    "type": "weak_wifi_encryption",
                    "severity": "critical",
                    "title": f"Weak WiFi encryption: {enc_type}",
                    "description": f"WiFi uses {enc_type} which is cryptographically broken. Use WPA3 or WPA2-AES.",
                    "remediation": "Upgrade to WPA3-SAE or WPA2-AES with a strong passphrase (20+ characters).",
                }
            )

    # Check WiFi password strength
    for m in re.finditer(
        r'(?i)(wpa[_-]?(?:pre[_-]?shared[_-]?)?key|wifi[_-]?password|passphrase)\s*[=:]\s*["\']?(\S+)',
        text,
    ):
        pwd = m.group(2).strip("'\"")
        if len(pwd) < 12:
            result["findings"].append(
                {
                    "type": "weak_wifi_password",
                    "severity": "high",
                    "title": "Weak WiFi password (< 12 characters)",
                    "description": f"WiFi password is only {len(pwd)} characters. Minimum 12 recommended.",
                }
            )


def _check_snmp(text: str, result: dict) -> None:
    """Check for insecure SNMP configuration."""
    for m in re.finditer(r'(?i)(community|snmp[_-]?community)\s*[=:]\s*["\']?(\S+)', text):
        community = m.group(2).strip("'\"").lower()
        if community in _SNMP_DEFAULT_COMMUNITIES:
            result["findings"].append(
                {
                    "type": "snmp_default_community",
                    "severity": "high",
                    "title": f"SNMP default community string: {community}",
                    "description": f"SNMP uses default community '{community}'. Attacker can read/modify device config.",
                    "remediation": "Change SNMP community strings to unique values. Use SNMPv3 with authentication.",
                }
            )


def _extract_network_info(text: str, result: dict) -> None:
    """Extract network configuration details."""
    # IP addresses
    ips = set(re.findall(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", text))
    result["network_config"]["ip_addresses"] = sorted(ips)[:20]

    # Ports
    ports = set()
    for m in re.finditer(r"(?i)port\s*[=:]\s*(\d+)", text):
        ports.add(int(m.group(1)))
    result["network_config"]["configured_ports"] = sorted(ports)[:30]

    # DNS servers
    dns = set()
    for m in re.finditer(
        r"(?i)(?:dns|nameserver)\s*[=:]\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", text
    ):
        dns.add(m.group(1))
    result["network_config"]["dns_servers"] = sorted(dns)

    # VPN configs
    if re.search(r"(?i)(vpn|ipsec|l2tp|pptp|wireguard|openvpn)", text):
        result["network_config"]["vpn_detected"] = True


# =============================================================================
# Tool 8: iot_protocol_dynamic_test — IoT协议动态测试
# =============================================================================

# Default IoT service ports
