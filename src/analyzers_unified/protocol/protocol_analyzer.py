"""
协议破解与逆向工具集
====================

提供协议逆向、破解和分析的完整工具集。
"""

import logging
import re
import struct
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


class ProtocolCategory(Enum):
    HTTP = "http"
    WEBSOCKET = "websocket"
    TCP_RAW = "tcp_raw"
    UDP_DATAGRAM = "udp_datagram"
    BINARY_CUSTOM = "binary_custom"
    SERIAL = "serial"
    APT_V50 = "apt_v50"
    UNKNOWN = "unknown"


class MessageDirection(Enum):
    CLIENT_TO_SERVER = "c2s"
    SERVER_TO_CLIENT = "s2c"
    UNKNOWN = "unknown"


@dataclass
class ProtocolMessage:
    direction: MessageDirection
    timestamp: float
    raw_data: bytes
    parsed_data: Optional[Dict] = None
    sequence_number: Optional[int] = None
    credentials: List[Dict] = field(default_factory=list)


@dataclass
class FieldSpec:
    name: str
    offset: int
    size: int
    field_type: str = "bytes"
    endian: str = "little"
    description: str = ""


@dataclass
class ProtocolDef:
    name: str
    category: ProtocolCategory
    fields: List[FieldSpec] = field(default_factory=list)
    delimiter: Optional[bytes] = None
    length_field: Optional[str] = None


class CredentialScanner:
    """凭证扫描器 - 自动从原始数据中提取敏感凭证"""

    CREDENTIAL_PATTERNS = {
        "Password": re.compile(
            rb'(?i)(password|passwd|pwd|secret|key)[:=]\s*["\']?([^"\'&\s\r\n]{3,64})["\']?'
        ),
        "Authorization": re.compile(
            rb"(?i)Authorization:\s*(Bearer|Basic)\s+([a-zA-Z0-9._~+/-]+=*)"
        ),
        "Cookie": re.compile(rb"(?i)Cookie:\s*([^;\r\n]+)"),
        "API_Key": re.compile(
            rb'(?i)(api[_-]?key|token|auth[_-]?token)[:=]\s*["\']?([a-zA-Z0-9\-_]{16,128})["\']?'
        ),
        "APT_v50_Identity": re.compile(
            rb'(?i)(v50_auth|node_id|session_handle)[:=]\s*["\']?([a-zA-Z0-9\-_]{8,128})["\']?'
        ),
    }

    def scan(self, data: bytes) -> List[Dict[str, Any]]:
        findings = []
        for cred_type, pattern in self.CREDENTIAL_PATTERNS.items():
            for match in pattern.finditer(data):
                findings.append(
                    {
                        "type": cred_type,
                        "value": match.group(2).decode("utf-8", errors="ignore"),
                        "confidence": 0.9 if cred_type.startswith("APT") else 0.7,
                    }
                )
        return findings


class ProtocolIdentifier:
    """协议自动识别器"""

    KNOWN_PROTOCOLS = {
        "HTTP": {"patterns": [b"GET ", b"POST ", b"HTTP/1", b"Host:"]},
        "HTTPS": {"patterns": [b"\x16\x03"]},
        "WebSocket": {"patterns": [b"Upgrade:", b"Sec-WebSocket"]},
        "SSH": {"patterns": [b"SSH-2.0"]},
        "FTP": {"patterns": [b"220 ", b"USER "]},
        "APT_V50": {"patterns": [b"v50_", b"NORA_", b"STUID_"]},
    }

    def identify(self, data: bytes, port: Optional[int] = None) -> str:
        # Prioritize APT_V50 checks as they are more specific
        if "APT_V50" in self.KNOWN_PROTOCOLS:
            for pattern in self.KNOWN_PROTOCOLS["APT_V50"]["patterns"]:
                if pattern in data:
                    return "APT_V50"

        for proto_name, proto_info in self.KNOWN_PROTOCOLS.items():
            if proto_name == "APT_V50":
                continue
            for pattern in proto_info["patterns"]:
                if pattern in data:
                    return proto_name
        if len(data) > 5 and data[0] == 0x16 and data[1] == 0x03:
            return "TLS"
        return "UNKNOWN"


class TrafficAnalyzer:
    """流量分析器"""

    def __init__(self) -> None:
        self.messages: List[ProtocolMessage] = []
        self.client_messages: List[ProtocolMessage] = []
        self.server_messages: List[ProtocolMessage] = []
        self.cred_scanner = CredentialScanner()

    def add_message(self, data: bytes, direction: MessageDirection, timestamp: float = 0.0) -> None:
        credentials = self.cred_scanner.scan(data)
        msg = ProtocolMessage(
            direction=direction, timestamp=timestamp, raw_data=data, credentials=credentials
        )
        self.messages.append(msg)
        if direction == MessageDirection.CLIENT_TO_SERVER:
            self.client_messages.append(msg)
        else:
            self.server_messages.append(msg)

    def analyze(self) -> Dict[str, Any]:
        if not self.messages:
            return {"error": "No messages"}

        identifier = ProtocolIdentifier()
        protocol = identifier.identify(self.messages[0].raw_data)

        all_creds = []
        for m in self.messages:
            all_creds.extend(m.credentials)

        return {
            "total_messages": len(self.messages),
            "client_messages": len(self.client_messages),
            "server_messages": len(self.server_messages),
            "protocol": protocol,
            "captured_credentials": all_creds,
            "patterns": self._find_patterns(),
        }

    def _find_patterns(self) -> List[Dict]:
        patterns = []
        if len(self.messages) > 1:
            data_list = [m.raw_data for m in self.messages[:10]]
            prefix = self._common_prefix(data_list)
            if prefix:
                patterns.append({"type": "common_prefix", "data": prefix.hex()})
        return patterns

    def _common_prefix(self, data_list: List[bytes]) -> bytes:
        if not data_list:
            return b""
        prefix = data_list[0]
        for data in data_list[1:]:
            while prefix and not data.startswith(prefix):
                prefix = prefix[:-1]
            if not prefix:
                break
        return prefix


class ProtocolParser:
    """协议解析器"""

    def __init__(self, protocol_def: ProtocolDef) -> None:
        self.protocol_def = protocol_def

    def parse(self, data: bytes) -> Optional[Dict]:
        result = {}
        for field in self.protocol_def.fields:
            if field.offset + field.size > len(data):
                return None
            value = data[field.offset : field.offset + field.size]
            result[field.name] = self._parse_value(value, field)
        return result

    def _parse_value(self, data: bytes, field: FieldSpec) -> Any:
        endian = "<" if field.endian == "little" else ">"
        try:
            if field.field_type == "uint8":
                return struct.unpack("B", data)[0]
            if field.field_type == "uint16":
                return struct.unpack(f"{endian}H", data)[0]
            if field.field_type == "uint32":
                return struct.unpack(f"{endian}I", data)[0]
            if field.field_type == "string":
                return data.rstrip(b"\x00").decode("utf-8", errors="ignore")
        except Exception:
            pass
        return data.hex()

    def build(self, data: Dict) -> bytes:
        packet = bytearray()
        for field in self.protocol_def.fields:
            value = data.get(field.name, 0)
            packet.extend(self._serialize_value(value, field))
        return bytes(packet)

    def _serialize_value(self, value: Any, field: FieldSpec) -> bytes:
        endian = "<" if field.endian == "little" else ">"
        try:
            if field.field_type == "uint8":
                return struct.pack("B", value)
            if field.field_type == "uint16":
                return struct.pack(f"{endian}H", value)
            if field.field_type == "uint32":
                return struct.pack(f"{endian}I", value)
            if field.field_type == "string":
                return value.encode("utf-8") + b"\x00"
        except Exception:
            pass
        return b""


class ProtocolVulnerabilityScanner:
    """协议漏洞扫描器"""

    VULNERABILITY_PATTERNS = {
        "buffer_overflow": [b"A" * 1000, b"\x00" * 500],
        "format_string": [b"%s%s%s%s", b"%x%x%x%x"],
        "injection": [b"\r\n", b"\n\n", b";", b"|"],
    }

    def scan(self, protocol_name: str, sample_data: bytes) -> List[Dict]:
        findings = []
        for vuln_type, payloads in self.VULNERABILITY_PATTERNS.items():
            for payload in payloads:
                if payload in sample_data:
                    findings.append(
                        {
                            "type": vuln_type,
                            "severity": "high",
                            "description": f"Potential {vuln_type} in {protocol_name}",
                        }
                    )
        return findings


def analyze_protocol(messages: List[Tuple[bytes, str]]) -> Dict[str, Any]:
    """便捷函数: 分析协议"""
    analyzer = TrafficAnalyzer()
    for data, direction in messages:
        dir_enum = (
            MessageDirection.CLIENT_TO_SERVER
            if direction == "c2s"
            else MessageDirection.SERVER_TO_CLIENT
        )
        analyzer.add_message(data, dir_enum)
    return analyzer.analyze()


__all__ = [
    "ProtocolCategory",
    "MessageDirection",
    "ProtocolMessage",
    "FieldSpec",
    "ProtocolDef",
    "ProtocolIdentifier",
    "TrafficAnalyzer",
    "ProtocolParser",
    "ProtocolVulnerabilityScanner",
    "analyze_protocol",
]
