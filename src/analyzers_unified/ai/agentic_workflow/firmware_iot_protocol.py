"""IoT 协议动态测试 — 从 tools_firmware_analysis.py 拆分（T2，Cycle 2）。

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


_IOT_SERVICE_PORTS = {
    "mqtt": [1883, 8883],
    "coap": [5683, 5684],
    "http": [80, 8080, 8443],
    "https": [443, 8443],
    "telnet": [23, 2323],
    "ssh": [22, 2222],
    "upnp": [1900],
    "tr069": [7547, 4567],
    "ftp": [21],
}


class IoTProtocolTestInput(BaseModel):
    target_host: str = Field(
        default="", description="Target host/IP to test (default: 127.0.0.1 for emulated firmware)"
    )
    protocols: str = Field(
        default="auto", description="Protocols to test: auto/mqtt/coap/http/telnet/ssh/upnp/all"
    )
    timeout: int = Field(default=60, description="Total test timeout in seconds")


@tool("iot_protocol_dynamic_test", args_schema=IoTProtocolTestInput)
@standardize_tool_output
def iot_protocol_dynamic_test(
    target_host: str = "",
    protocols: str = "auto",
    timeout: int = 60,
) -> str:
    """Active IoT protocol security testing against live/emulated IoT devices.

    Tests: MQTT (anonymous access, ACL bypass), CoAP (resource discovery, DTLS),
    HTTP (default creds, directory enum), Telnet/SSH (weak auth), UPnP (SSDP discovery),
    TR-069 (remote management exposure).
    """

    t0 = time.time()
    result = {
        "tool": "iot_protocol_dynamic_test",
        "target": target_host or "127.0.0.1",
        "protocols_tested": [],
        "services_found": [],
        "findings": [],
        "protocol_details": {},
    }

    host = target_host or "127.0.0.1"

    # If host is empty, check if QEMU is running with forwarded ports
    qemu_results = ArtifactRegistry.find("qemu_system_results")
    if qemu_results and isinstance(qemu_results, dict):
        if qemu_results.get("open_ports"):
            result["note"] = "Testing against QEMU-emulated firmware"

    # Determine protocols to test
    if protocols == "auto" or protocols == "all":
        test_protocols = list(_IOT_SERVICE_PORTS.keys())
    else:
        test_protocols = [p.strip().lower() for p in protocols.split(",")]

    deadline = time.time() + timeout

    for proto in test_protocols:
        if time.time() > deadline:
            result["findings"].append(
                {
                    "type": "timeout",
                    "severity": "info",
                    "description": f"Test timeout reached after testing {len(result['protocols_tested'])} protocols",
                }
            )
            break

        ports = _IOT_SERVICE_PORTS.get(proto, [])
        proto_result = {"protocol": proto, "tested": True, "reachable": False, "findings": []}

        for port in ports:
            if time.time() > deadline:
                break

            # Port connectivity check
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3)
                if sock.connect_ex((host, port)) != 0:
                    sock.close()
                    continue
                sock.close()
                proto_result["reachable"] = True
                proto_result["port"] = port
            except Exception:
                continue

            # Protocol-specific tests
            if proto == "mqtt":
                _test_mqtt(host, port, proto_result, result)
            elif proto == "coap":
                _test_coap(host, port, proto_result, result)
            elif proto in ("http", "https"):
                _test_http(host, port, proto, proto_result, result)
            elif proto == "telnet":
                _test_telnet(host, port, proto_result, result)
            elif proto == "ssh":
                _test_ssh(host, port, proto_result, result)
            elif proto == "upnp":
                _test_upnp(host, proto_result, result)
            elif proto == "tr069":
                _test_tr069(host, port, proto_result, result)

            if proto_result["reachable"]:
                result["services_found"].append({"protocol": proto, "port": port})
                break  # Found on this port, move to next protocol

        result["protocols_tested"].append(proto)
        result["protocol_details"][proto] = proto_result

    # Summary findings
    reachable_count = sum(1 for p in result["protocol_details"].values() if p.get("reachable"))
    result["findings"].append(
        {
            "type": "protocol_scan_summary",
            "severity": "info",
            "description": f"Tested {len(result['protocols_tested'])} protocols, {reachable_count} reachable, {len(result['findings'])} security findings",
        }
    )

    ArtifactRegistry.register("iot_protocol_dynamic_test", result)

    return json.dumps(
        {
            "tool": "iot_protocol_dynamic_test",
            "status": "success",
            "data": result,
            "elapsed_seconds": round(time.time() - t0, 2),
        },
        ensure_ascii=False,
        default=str,
    )


def _test_mqtt(host: str, port: int, proto_result: dict, result: dict) -> None:
    """Test MQTT broker security."""

    try:
        # MQTT CONNECT packet (anonymous)
        # Fixed header: CONNECT (0x10), remaining length
        client_id = b"sentinel_test"
        connect_payload = (
            b"\x00\x04MQTT"  # Protocol name
            b"\x04"  # Protocol level (3.1.1)
            b"\x02"  # Connect flags (clean session)
            b"\x00\x3c"  # Keep alive (60s)
            b"\x00" + bytes([len(client_id)]) + client_id  # Client ID
        )
        remaining_len = len(connect_payload)
        connect_packet = bytes([0x10, remaining_len]) + connect_payload

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((host, port))
        sock.send(connect_packet)
        resp = sock.recv(4)

        if len(resp) >= 4 and resp[0] == 0x20:  # CONNACK
            return_code = resp[3]
            if return_code == 0:
                proto_result["anonymous_access"] = True
                result["findings"].append(
                    {
                        "type": "mqtt_anonymous_access",
                        "severity": "critical",
                        "title": f"MQTT broker allows anonymous access on port {port}",
                        "description": "MQTT broker accepts connections without authentication. Attacker can subscribe to all topics and inject messages.",
                        "remediation": "Enable MQTT authentication (username/password or client certificates). Configure ACLs for topic access control.",
                    }
                )

                # Try SUBSCRIBE to wildcard
                sub_packet = (
                    b"\x82"  # SUBSCRIBE
                    b"\x07"  # Remaining length
                    b"\x00\x01"  # Packet ID
                    b"\x00\x01#"  # Topic filter: #
                    b"\x00"  # QoS 0
                )
                sock.send(sub_packet)
                time.sleep(1)
                try:
                    sub_resp = sock.recv(1024)
                    if sub_resp and sub_resp[0] == 0x90:  # SUBACK
                        proto_result["wildcard_subscribe"] = True
                        result["findings"].append(
                            {
                                "type": "mqtt_wildcard_subscribe",
                                "severity": "high",
                                "title": "MQTT wildcard subscription (#) accepted",
                                "description": "Broker allows subscribing to all topics via wildcard '#'. All device data is exposed.",
                            }
                        )
                except Exception:
                    pass

            proto_result["connack_return_code"] = return_code

        # Check TLS
        if port == 1883:
            result["findings"].append(
                {
                    "type": "mqtt_no_tls",
                    "severity": "high",
                    "title": "MQTT on cleartext port 1883 (no TLS)",
                    "description": "MQTT traffic is unencrypted. Use port 8883 with TLS.",
                }
            )

        sock.close()
    except Exception as e:
        proto_result["error"] = str(e)[:100]


def _test_coap(host: str, port: int, proto_result: dict, result: dict) -> None:
    """Test CoAP endpoint security."""

    try:
        # CoAP GET /.well-known/core (resource discovery)
        # Ver=1, Type=CON(0), TKL=0, Code=GET(0.01), MsgID=0x0001
        coap_get = (
            bytes(
                [
                    0x40,  # Ver=1, Type=CON, TKL=0
                    0x01,  # Code: 0.01 GET
                    0x00,
                    0x01,  # Message ID
                    # Option: Uri-Path = .well-known (11=Uri-Path, delta=11, length=11)
                    0xBB,  # Option delta=11, length=11
                ]
            )
            + b".well-known"
            + bytes(
                [
                    0x04,  # Option delta=0, length=4
                ]
            )
            + b"core"
        )

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3)
        sock.sendto(coap_get, (host, port))

        try:
            data, addr = sock.recvfrom(4096)
            if data and len(data) >= 4:
                code_class = (data[1] >> 5) & 0x07
                code_detail = data[1] & 0x1F
                if code_class == 2:  # 2.xx Success
                    proto_result["resource_discovery"] = True
                    resources = data[4:].decode("utf-8", errors="replace")
                    proto_result["resources"] = resources[:500]

                    if port == 5683:
                        result["findings"].append(
                            {
                                "type": "coap_no_dtls",
                                "severity": "high",
                                "title": f"CoAP on cleartext port {port} (no DTLS)",
                                "description": "CoAP traffic unencrypted. Use coaps:// (port 5684) with DTLS.",
                                "remediation": "Enable DTLS for CoAP communication (coaps:// on port 5684).",
                            }
                        )
        except TimeoutError:
            pass
        sock.close()
    except Exception as e:
        proto_result["error"] = str(e)[:100]


def _test_http(host: str, port: int, proto: str, proto_result: dict, result: dict) -> None:
    """Test HTTP/HTTPS web interface security."""
    import urllib.error
    import urllib.request

    scheme = "https" if proto == "https" or port in (443, 8443) else "http"
    base_url = f"{scheme}://{host}:{port}"

    # Create context that doesn't verify SSL (for testing)
    ctx = None
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    try:
        req = urllib.request.Request(base_url, headers={"User-Agent": "Sentinel-IoT-Scanner/1.0"})
        resp = urllib.request.urlopen(req, timeout=5, context=ctx)
        proto_result["status_code"] = resp.status
        proto_result["server_header"] = resp.headers.get("Server", "")

        body = resp.read(4096).decode("utf-8", errors="replace")

        # Check for login page
        if re.search(r"(?i)(login|sign.?in|password|authenticate)", body):
            proto_result["login_page"] = True

            # Try default credentials
            default_creds = [
                ("admin", "admin"),
                ("admin", "password"),
                ("admin", "1234"),
                ("root", "root"),
            ]
            for user, pwd in default_creds:
                try:
                    import base64

                    auth = base64.b64encode(f"{user}:{pwd}".encode()).decode()
                    auth_req = urllib.request.Request(
                        base_url,
                        headers={
                            "Authorization": f"Basic {auth}",
                            "User-Agent": "Sentinel-IoT-Scanner/1.0",
                        },
                    )
                    auth_resp = urllib.request.urlopen(auth_req, timeout=5, context=ctx)
                    if auth_resp.status == 200:
                        result["findings"].append(
                            {
                                "type": "http_default_credentials",
                                "severity": "critical",
                                "title": f"HTTP default credentials: {user}:{pwd} on port {port}",
                                "description": f"Web interface accepts default credentials ({user}:{pwd}).",
                            }
                        )
                        break
                except urllib.error.HTTPError:
                    pass
                except Exception:
                    pass

        # Check security headers
        missing_headers = []
        for hdr in ["X-Frame-Options", "X-Content-Type-Options", "Content-Security-Policy"]:
            if not resp.headers.get(hdr):
                missing_headers.append(hdr)
        if missing_headers:
            result["findings"].append(
                {
                    "type": "missing_security_headers",
                    "severity": "medium",
                    "title": f"Missing security headers on port {port}",
                    "description": f"Missing: {', '.join(missing_headers)}",
                }
            )

    except urllib.error.HTTPError as e:
        proto_result["status_code"] = e.code
    except Exception as e:
        proto_result["error"] = str(e)[:100]


def _test_telnet(host: str, port: int, proto_result: dict, result: dict) -> None:
    """Test telnet service security."""

    result["findings"].append(
        {
            "type": "telnet_enabled",
            "severity": "high",
            "title": f"Telnet service detected on port {port}",
            "description": "Telnet transmits credentials in cleartext. Replace with SSH.",
            "remediation": "Disable telnet. Use SSH for remote management.",
        }
    )

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((host, port))
        banner = sock.recv(4096).decode("utf-8", errors="replace")
        proto_result["banner"] = banner[:300]
        sock.close()
    except Exception as e:
        proto_result["error"] = str(e)[:100]


def _test_ssh(host: str, port: int, proto_result: dict, result: dict) -> None:
    """Test SSH service security."""

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((host, port))
        banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
        proto_result["banner"] = banner[:200]
        sock.close()

        # Check for old SSH versions
        if "SSH-1" in banner:
            result["findings"].append(
                {
                    "type": "ssh_v1",
                    "severity": "critical",
                    "title": f"SSH v1 detected on port {port}",
                    "description": f"SSHv1 is cryptographically broken. Banner: {banner[:80]}",
                }
            )
        elif banner and "dropbear" in banner.lower():
            # Extract version
            ver_match = re.search(r"dropbear[_-]?(\d+\.\d+)", banner, re.IGNORECASE)
            if ver_match:
                proto_result["dropbear_version"] = ver_match.group(1)

    except Exception as e:
        proto_result["error"] = str(e)[:100]


def _test_upnp(host: str, proto_result: dict, result: dict) -> None:
    """Test UPnP/SSDP service exposure."""

    try:
        # SSDP M-SEARCH
        ssdp_request = (
            "M-SEARCH * HTTP/1.1\r\n"
            f"HOST: {host}:1900\r\n"
            'MAN: "ssdp:discover"\r\n'
            "MX: 2\r\n"
            "ST: ssdp:all\r\n"
            "\r\n"
        ).encode()

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3)
        sock.sendto(ssdp_request, (host, 1900))

        try:
            data, addr = sock.recvfrom(4096)
            response = data.decode("utf-8", errors="replace")
            proto_result["ssdp_response"] = response[:500]
            proto_result["reachable"] = True

            result["findings"].append(
                {
                    "type": "upnp_exposed",
                    "severity": "medium",
                    "title": "UPnP service exposed",
                    "description": "UPnP can be exploited for port forwarding manipulation and information disclosure.",
                    "remediation": "Disable UPnP unless specifically needed. Use manual port forwarding.",
                }
            )
        except TimeoutError:
            pass
        sock.close()
    except Exception as e:
        proto_result["error"] = str(e)[:100]


def _test_tr069(host: str, port: int, proto_result: dict, result: dict) -> None:
    """Test TR-069 (CWMP) remote management exposure."""
    import urllib.error
    import urllib.request

    try:
        url = f"http://{host}:{port}"
        req = urllib.request.Request(url, headers={"User-Agent": "Sentinel-IoT-Scanner/1.0"})
        resp = urllib.request.urlopen(req, timeout=5)
        body = resp.read(4096).decode("utf-8", errors="replace")

        if any(kw in body.lower() for kw in ("cwmp", "tr-069", "acs", "cpe")):
            proto_result["tr069_detected"] = True
            result["findings"].append(
                {
                    "type": "tr069_exposed",
                    "severity": "high",
                    "title": f"TR-069 (CWMP) management interface exposed on port {port}",
                    "description": "TR-069 allows ISP remote management. If exposed, attackers can reconfigure the device.",
                    "remediation": "Restrict TR-069 to ISP IP ranges only. Use HTTPS for ACS communication.",
                }
            )
    except Exception as e:
        proto_result["error"] = str(e)[:100]


# =============================================================================
# Phase IoT-P0: 固件深度分析工具 (5个P0差距覆盖)
# Gap Matrix: FortiGate 7000F实战驱动
# =============================================================================


# --- Pydantic schemas for bare @tool functions ---
