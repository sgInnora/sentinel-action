"""
C2ProtocolAnalyzer — Phase 26.2
C2协议分析: 协议识别 + 加密解密 + 会话重放

CIC共识(5-LLM 8轮):
- 5种协议(HTTP/TCP/WebSocket/DNS/Custom)
- 7种加密(AES-ECB/CBC/GCM/RSA/XOR/RC4/NONE)
- 3阶段分析(DISCOVER → DECRYPT → REPLAY)
- CryptoAnalyzer + ProtocolDecoder + SessionReplayer
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Tuple


# ============================================================
# 枚举
# ============================================================


class C2Protocol(StrEnum):
    HTTP = "http"
    TCP = "tcp"
    WEBSOCKET = "websocket"
    DNS = "dns"
    CUSTOM = "custom"


class EncryptionType(StrEnum):
    AES_ECB = "aes_ecb"
    AES_CBC = "aes_cbc"
    AES_GCM = "aes_gcm"
    RSA = "rsa"
    XOR = "xor"
    RC4 = "rc4"
    NONE = "none"


class AnalysisPhase(StrEnum):
    DISCOVER = "discover"
    DECRYPT = "decrypt"
    REPLAY = "replay"
    VERIFY = "verify"


class SessionState(StrEnum):
    ACTIVE = "active"
    CLOSED = "closed"
    TIMEOUT = "timeout"
    ERROR = "error"


# ============================================================
# 数据模型
# ============================================================


@dataclass
class C2Endpoint:
    host: str = ""
    port: int = 0
    protocol: C2Protocol = C2Protocol.HTTP
    path: str = ""
    is_active: bool = True
    first_seen: str = ""
    last_seen: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        now = datetime.now(UTC).isoformat(timespec="seconds")
        if not self.first_seen:
            self.first_seen = now
        if not self.last_seen:
            self.last_seen = now

    @property
    def address(self) -> str:
        base = f"{self.host}:{self.port}"
        if self.path:
            return f"{base}{self.path}"
        return base

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol.value,
            "path": self.path,
            "is_active": self.is_active,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "address": self.address,
            "metadata": self.metadata,
        }


@dataclass
class C2Session:
    session_id: str = ""
    endpoint: Optional[C2Endpoint] = None
    state: SessionState = SessionState.ACTIVE
    encryption: EncryptionType = EncryptionType.NONE
    packets: List[Dict[str, Any]] = field(default_factory=list)
    beacon_interval: float = 0.0
    jitter: float = 0.0
    created_at: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.session_id:
            self.session_id = f"SES-{uuid.uuid4().hex[:8].upper()}"
        if not self.created_at:
            self.created_at = datetime.now(UTC).isoformat(timespec="seconds")

    @property
    def packet_count(self) -> int:
        return len(self.packets)

    def add_packet(self, direction: str, data: bytes, timestamp: str = "") -> None:
        if not timestamp:
            timestamp = datetime.now(UTC).isoformat(timespec="seconds")
        self.packets.append(
            {
                "direction": direction,
                "data_hex": data.hex(),
                "size": len(data),
                "timestamp": timestamp,
            }
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "endpoint": self.endpoint.to_dict() if self.endpoint else None,
            "state": self.state.value,
            "encryption": self.encryption.value,
            "packet_count": self.packet_count,
            "beacon_interval": self.beacon_interval,
            "jitter": self.jitter,
            "created_at": self.created_at,
            "metadata": self.metadata,
        }


@dataclass
class DecryptedPayload:
    original_hex: str = ""
    decrypted_data: bytes = b""
    encryption_type: EncryptionType = EncryptionType.NONE
    key_hex: str = ""
    confidence: float = 0.0
    plaintext: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.decrypted_data and not self.plaintext:
            try:
                self.plaintext = self.decrypted_data.decode("utf-8", errors="replace")
            except Exception:
                self.plaintext = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "original_hex": self.original_hex,
            "decrypted_hex": self.decrypted_data.hex() if self.decrypted_data else "",
            "encryption_type": self.encryption_type.value,
            "key_hex": self.key_hex,
            "confidence": self.confidence,
            "plaintext_preview": self.plaintext[:200] if self.plaintext else "",
            "metadata": self.metadata,
        }


@dataclass
class C2Config:
    endpoints: List[C2Endpoint] = field(default_factory=list)
    encryption: EncryptionType = EncryptionType.NONE
    key: bytes = b""
    beacon_interval: float = 60.0
    jitter: float = 0.1
    user_agent: str = ""
    custom_headers: Dict[str, str] = field(default_factory=dict)
    kill_date: str = ""
    sleep_time: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "endpoints": [e.to_dict() for e in self.endpoints],
            "encryption": self.encryption.value,
            "key_hex": self.key.hex() if self.key else "",
            "beacon_interval": self.beacon_interval,
            "jitter": self.jitter,
            "user_agent": self.user_agent,
            "custom_headers": self.custom_headers,
            "kill_date": self.kill_date,
            "sleep_time": self.sleep_time,
        }


@dataclass
class C2AnalysisResult:
    analysis_id: str = ""
    phase: AnalysisPhase = AnalysisPhase.DISCOVER
    config: Optional[C2Config] = None
    sessions: List[C2Session] = field(default_factory=list)
    decrypted_payloads: List[DecryptedPayload] = field(default_factory=list)
    indicators: List[Dict[str, Any]] = field(default_factory=list)
    findings: List[str] = field(default_factory=list)
    confidence: float = 0.0
    created_at: str = ""

    def __post_init__(self) -> None:
        if not self.analysis_id:
            self.analysis_id = f"C2A-{uuid.uuid4().hex[:8].upper()}"
        if not self.created_at:
            self.created_at = datetime.now(UTC).isoformat(timespec="seconds")

    @property
    def summary(self) -> str:
        return (
            f"[{self.analysis_id}] Phase:{self.phase.value} "
            f"Sessions:{len(self.sessions)} "
            f"Decrypted:{len(self.decrypted_payloads)} "
            f"Confidence:{self.confidence:.0%}"
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "analysis_id": self.analysis_id,
            "phase": self.phase.value,
            "config": self.config.to_dict() if self.config else None,
            "sessions": [s.to_dict() for s in self.sessions],
            "decrypted_count": len(self.decrypted_payloads),
            "indicators": self.indicators,
            "findings": self.findings,
            "confidence": self.confidence,
            "created_at": self.created_at,
        }


# ============================================================
# CryptoAnalyzer
# ============================================================


class CryptoAnalyzer:
    """加密分析器: 检测加密类型 + 解密"""

    # 常见密钥模式
    _KEY_PATTERNS = [
        (re.compile(rb"[\x00-\xff]{16}"), 16, "AES-128"),
        (re.compile(rb"[\x00-\xff]{32}"), 32, "AES-256"),
    ]

    def detect_encryption(self, data: bytes) -> EncryptionType:
        """检测数据使用的加密类型"""
        if not data:
            return EncryptionType.NONE

        entropy = self._calculate_entropy(data)

        if entropy < 3.0:
            return EncryptionType.NONE

        if self._is_xor_encrypted(data):
            return EncryptionType.XOR

        if len(data) % 16 == 0 and entropy > 7.5:
            if self._has_ecb_pattern(data):
                return EncryptionType.AES_ECB
            return EncryptionType.AES_CBC

        if entropy > 7.0 and len(data) >= 12:
            if len(data) % 16 == 12:
                return EncryptionType.AES_GCM

        if self._is_rc4_like(data):
            return EncryptionType.RC4

        if entropy > 7.5:
            return EncryptionType.AES_CBC

        return EncryptionType.NONE

    def decrypt_xor(self, data: bytes, key: bytes) -> DecryptedPayload:
        """XOR解密"""
        if not key:
            return DecryptedPayload(
                original_hex=data.hex(),
                encryption_type=EncryptionType.XOR,
                confidence=0.0,
            )
        decrypted = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
        return DecryptedPayload(
            original_hex=data.hex(),
            decrypted_data=decrypted,
            encryption_type=EncryptionType.XOR,
            key_hex=key.hex(),
            confidence=0.85,
        )

    def decrypt_rc4(self, data: bytes, key: bytes) -> DecryptedPayload:
        """RC4解密"""
        S = list(range(256))
        j = 0
        for i in range(256):
            j = (j + S[i] + key[i % len(key)]) % 256
            S[i], S[j] = S[j], S[i]
        i = j = 0
        result = bytearray()
        for byte in data:
            i = (i + 1) % 256
            j = (j + S[i]) % 256
            S[i], S[j] = S[j], S[i]
            result.append(byte ^ S[(S[i] + S[j]) % 256])
        return DecryptedPayload(
            original_hex=data.hex(),
            decrypted_data=bytes(result),
            encryption_type=EncryptionType.RC4,
            key_hex=key.hex(),
            confidence=0.80,
        )

    def brute_xor_single_byte(self, data: bytes) -> List[DecryptedPayload]:
        """单字节XOR暴力破解"""
        results: List[DecryptedPayload] = []
        for key_byte in range(256):
            decrypted = bytes(b ^ key_byte for b in data)
            score = self._printable_ratio(decrypted)
            if score > 0.7:
                results.append(
                    DecryptedPayload(
                        original_hex=data.hex(),
                        decrypted_data=decrypted,
                        encryption_type=EncryptionType.XOR,
                        key_hex=f"{key_byte:02x}",
                        confidence=score,
                    )
                )
        results.sort(key=lambda x: x.confidence, reverse=True)
        return results[:5]

    def extract_keys(self, binary_data: bytes) -> List[Tuple[bytes, str]]:
        """从二进制数据中提取可能的密钥"""
        keys: List[Tuple[bytes, str]] = []
        for i in range(len(binary_data) - 16):
            block = binary_data[i : i + 16]
            entropy = self._calculate_entropy(block)
            if 4.0 < entropy < 7.5:
                keys.append((block, f"offset_{i}"))
            if i + 32 <= len(binary_data):
                block32 = binary_data[i : i + 32]
                e32 = self._calculate_entropy(block32)
                if 4.0 < e32 < 7.5:
                    keys.append((block32, f"offset_{i}_256"))
        return keys[:20]

    @staticmethod
    def _calculate_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        freq: Dict[int, int] = {}
        for b in data:
            freq[b] = freq.get(b, 0) + 1
        length = len(data)
        entropy = 0.0
        import math

        for count in freq.values():
            p = count / length
            if p > 0:
                entropy -= p * math.log2(p)
        return entropy

    @staticmethod
    def _is_xor_encrypted(data: bytes) -> bool:
        if len(data) < 8:
            return False
        freq: Dict[int, int] = {}
        for b in data:
            freq[b] = freq.get(b, 0) + 1
        most_common = max(freq.values())
        if most_common > len(data) * 0.3:
            return True
        return False

    @staticmethod
    def _has_ecb_pattern(data: bytes) -> bool:
        if len(data) < 32:
            return False
        blocks = [data[i : i + 16] for i in range(0, len(data) - 15, 16)]
        unique = len(set(blocks))
        return unique < len(blocks)

    @staticmethod
    def _is_rc4_like(data: bytes) -> bool:
        if len(data) < 16:
            return False
        freq: Dict[int, int] = {}
        for b in data:
            freq[b] = freq.get(b, 0) + 1
        return len(freq) > 200

    @staticmethod
    def _printable_ratio(data: bytes) -> float:
        if not data:
            return 0.0
        printable = sum(1 for b in data if 0x20 <= b <= 0x7E or b in (0x0A, 0x0D, 0x09))
        return printable / len(data)


# ============================================================
# ProtocolDecoder
# ============================================================


class ProtocolDecoder:
    """协议解码器: 从网络数据识别C2协议"""

    # HTTP方法
    _HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"PATCH ", b"OPTIONS ")

    def detect_protocol(self, data: bytes) -> C2Protocol:
        """检测数据中的C2协议类型"""
        if not data:
            return C2Protocol.CUSTOM

        if any(data.startswith(m) for m in self._HTTP_METHODS):
            return C2Protocol.HTTP
        if data.startswith(b"HTTP/"):
            return C2Protocol.HTTP

        if self._is_websocket(data):
            return C2Protocol.WEBSOCKET

        if self._is_dns(data):
            return C2Protocol.DNS

        if self._is_tcp_stream(data):
            return C2Protocol.TCP

        return C2Protocol.CUSTOM

    def decode_http(self, data: bytes) -> Dict[str, Any]:
        """解码HTTP请求/响应"""
        try:
            text = data.decode("utf-8", errors="replace")
        except Exception:
            return {"error": "decode_failed"}

        lines = text.split("\r\n")
        if not lines:
            return {}

        result: Dict[str, Any] = {"raw_first_line": lines[0]}

        parts = lines[0].split(" ", 2)
        if len(parts) >= 2:
            if parts[0] in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
                result["method"] = parts[0]
                result["path"] = parts[1]
                result["type"] = "request"
            elif parts[0].startswith("HTTP/"):
                result["version"] = parts[0]
                result["status_code"] = int(parts[1]) if parts[1].isdigit() else 0
                result["type"] = "response"

        headers: Dict[str, str] = {}
        body_start = 0
        for i, line in enumerate(lines[1:], 1):
            if line == "":
                body_start = i + 1
                break
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip()] = v.strip()
        result["headers"] = headers

        if body_start < len(lines):
            result["body"] = "\r\n".join(lines[body_start:])

        return result

    def decode_dns(self, data: bytes) -> Dict[str, Any]:
        """解码DNS查询(简化版)"""
        if len(data) < 12:
            return {"error": "too_short"}

        header = struct.unpack(">HHHHHH", data[:12])
        result: Dict[str, Any] = {
            "transaction_id": header[0],
            "flags": header[1],
            "questions": header[2],
            "answers": header[3],
            "is_response": bool(header[1] & 0x8000),
        }

        offset = 12
        labels: List[str] = []
        while offset < len(data):
            length = data[offset]
            if length == 0:
                offset += 1
                break
            if length > 63:
                break
            offset += 1
            if offset + length <= len(data):
                labels.append(data[offset : offset + length].decode("ascii", errors="replace"))
            offset += length

        result["query_name"] = ".".join(labels) if labels else ""

        if offset + 4 <= len(data):
            qtype, qclass = struct.unpack(">HH", data[offset : offset + 4])
            result["query_type"] = qtype
            result["query_class"] = qclass

        return result

    def extract_c2_indicators(self, data: bytes, protocol: C2Protocol) -> List[Dict[str, Any]]:
        """从协议数据提取C2指标"""
        indicators: List[Dict[str, Any]] = []

        if protocol == C2Protocol.HTTP:
            decoded = self.decode_http(data)
            ua = decoded.get("headers", {}).get("User-Agent", "")
            if ua:
                indicators.append(
                    {
                        "type": "user_agent",
                        "value": ua,
                        "suspicious": self._is_suspicious_ua(ua),
                    }
                )
            path = decoded.get("path", "")
            if path:
                indicators.append(
                    {
                        "type": "uri_path",
                        "value": path,
                    }
                )

        elif protocol == C2Protocol.DNS:
            decoded = self.decode_dns(data)
            qname = decoded.get("query_name", "")
            if qname:
                indicators.append(
                    {
                        "type": "dns_query",
                        "value": qname,
                        "suspicious": len(qname) > 50,
                    }
                )

        return indicators

    @staticmethod
    def _is_websocket(data: bytes) -> bool:
        if len(data) < 2:
            return False
        if data[:4] == b"\x81\x85" or (data[0] & 0x80 and data[0] & 0x0F in (1, 2)):
            return True
        if b"Upgrade: websocket" in data:
            return True
        return False

    @staticmethod
    def _is_dns(data: bytes) -> bool:
        if len(data) < 12:
            return False
        try:
            header = struct.unpack(">HHHHHH", data[:12])
            questions = header[2]
            if 0 < questions <= 10:
                return True
        except struct.error:
            pass
        return False

    @staticmethod
    def _is_tcp_stream(data: bytes) -> bool:
        if len(data) < 4:
            return False
        if data[:4] in (b"\x00\x00\x00\x00", b"\xff\xff\xff\xff"):
            return False
        try:
            length = struct.unpack(">I", data[:4])[0]
            if 4 < length < 1048576 and length <= len(data):
                return True
        except struct.error:
            pass
        return False

    @staticmethod
    def _is_suspicious_ua(ua: str) -> bool:
        suspicious_patterns = [
            "python-requests",
            "curl/",
            "wget/",
            "powershell",
            "go-http-client",
            "java/",
            "httpbot",
        ]
        ua_lower = ua.lower()
        return any(p in ua_lower for p in suspicious_patterns)


# ============================================================
# SessionReplayer
# ============================================================


class SessionReplayer:
    """会话重放器: 从pcap/流量重建C2会话"""

    def __init__(self) -> None:
        self._decoder = ProtocolDecoder()
        self._crypto = CryptoAnalyzer()

    def build_session(
        self,
        packets: List[Dict[str, Any]],
        endpoint: Optional[C2Endpoint] = None,
    ) -> C2Session:
        """从数据包列表构建会话"""
        session = C2Session(endpoint=endpoint)

        for pkt in packets:
            direction = pkt.get("direction", "outbound")
            data_hex = pkt.get("data", "")
            timestamp = pkt.get("timestamp", "")
            try:
                data = bytes.fromhex(data_hex)
            except ValueError:
                data = data_hex.encode() if isinstance(data_hex, str) else b""
            session.add_packet(direction, data, timestamp)

        if session.packets:
            first_data = bytes.fromhex(session.packets[0].get("data_hex", ""))
            if first_data:
                session.encryption = self._crypto.detect_encryption(first_data)

        self._estimate_beacon(session)
        return session

    def replay_session(
        self, session: C2Session, key: Optional[bytes] = None
    ) -> List[DecryptedPayload]:
        """重放会话,解密所有数据包"""
        results: List[DecryptedPayload] = []

        for pkt in session.packets:
            data = bytes.fromhex(pkt.get("data_hex", ""))
            if not data:
                continue

            if session.encryption == EncryptionType.NONE:
                results.append(
                    DecryptedPayload(
                        original_hex=data.hex(),
                        decrypted_data=data,
                        encryption_type=EncryptionType.NONE,
                        confidence=1.0,
                    )
                )
            elif session.encryption == EncryptionType.XOR and key:
                results.append(self._crypto.decrypt_xor(data, key))
            elif session.encryption == EncryptionType.RC4 and key:
                results.append(self._crypto.decrypt_rc4(data, key))
            else:
                results.append(
                    DecryptedPayload(
                        original_hex=data.hex(),
                        encryption_type=session.encryption,
                        confidence=0.0,
                        metadata={"status": "key_required"},
                    )
                )

        return results

    def extract_commands(self, payloads: List[DecryptedPayload]) -> List[Dict[str, Any]]:
        """从解密的payload中提取C2命令"""
        commands: List[Dict[str, Any]] = []
        for payload in payloads:
            if not payload.plaintext:
                continue
            text = payload.plaintext.strip()

            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    commands.append(
                        {
                            "type": "json_command",
                            "data": parsed,
                            "confidence": payload.confidence,
                        }
                    )
                continue
            except (json.JSONDecodeError, ValueError):
                pass

            if any(
                text.startswith(cmd)
                for cmd in (
                    "cmd ",
                    "exec ",
                    "shell ",
                    "download ",
                    "upload ",
                    "sleep ",
                    "exit",
                    "whoami",
                    "dir ",
                    "ls ",
                )
            ):
                commands.append(
                    {
                        "type": "shell_command",
                        "command": text,
                        "confidence": payload.confidence,
                    }
                )
            elif "|" in text or ";" in text:
                commands.append(
                    {
                        "type": "piped_command",
                        "command": text,
                        "confidence": payload.confidence * 0.8,
                    }
                )

        return commands

    @staticmethod
    def _estimate_beacon(session: C2Session) -> None:
        """估算beacon间隔和jitter"""
        if len(session.packets) < 3:
            return
        timestamps: List[float] = []
        for pkt in session.packets:
            ts = pkt.get("timestamp", "")
            if ts:
                try:
                    dt = datetime.fromisoformat(ts)
                    timestamps.append(dt.timestamp())
                except (ValueError, TypeError):
                    pass
        if len(timestamps) < 3:
            return

        deltas = [
            timestamps[i + 1] - timestamps[i]
            for i in range(len(timestamps) - 1)
            if timestamps[i + 1] > timestamps[i]
        ]
        if not deltas:
            return

        avg = sum(deltas) / len(deltas)
        session.beacon_interval = round(avg, 2)
        if avg > 0 and len(deltas) > 1:
            variance = sum((d - avg) ** 2 for d in deltas) / len(deltas)
            session.jitter = round(variance**0.5 / avg, 4)


# ============================================================
# C2ProtocolAnalyzer (编排器)
# ============================================================


class C2ProtocolAnalyzer:
    """C2协议分析器: 完整分析流水线"""

    def __init__(self) -> None:
        self.crypto = CryptoAnalyzer()
        self.decoder = ProtocolDecoder()
        self.replayer = SessionReplayer()

    def analyze(
        self,
        traffic_data: Dict[str, Any],
        key: Optional[bytes] = None,
    ) -> C2AnalysisResult:
        """完整C2分析流水线"""
        result = C2AnalysisResult()

        # Phase 1: DISCOVER
        result.phase = AnalysisPhase.DISCOVER
        endpoints = self._discover_endpoints(traffic_data)
        sessions = self._build_sessions(traffic_data, endpoints)
        result.sessions = sessions

        config = self._extract_config(traffic_data, endpoints, sessions)
        result.config = config

        for session in sessions:
            for pkt in session.packets:
                data = bytes.fromhex(pkt.get("data_hex", ""))
                if data:
                    protocol = self.decoder.detect_protocol(data)
                    indicators = self.decoder.extract_c2_indicators(data, protocol)
                    result.indicators.extend(indicators)

        # Phase 2: DECRYPT
        result.phase = AnalysisPhase.DECRYPT
        for session in sessions:
            payloads = self.replayer.replay_session(session, key)
            result.decrypted_payloads.extend(payloads)

        # Phase 3: REPLAY
        result.phase = AnalysisPhase.REPLAY
        commands = self.replayer.extract_commands(result.decrypted_payloads)
        for cmd in commands:
            result.findings.append(
                f"C2 Command: {cmd.get('type')}: "
                f"{json.dumps(cmd.get('data', cmd.get('command', '')), default=str)[:100]}"
            )

        # Phase 4: VERIFY
        result.phase = AnalysisPhase.VERIFY
        result.confidence = self._calculate_confidence(result)

        return result

    def analyze_binary(self, binary_data: bytes) -> C2AnalysisResult:
        """从二进制样本分析C2配置"""
        result = C2AnalysisResult()
        result.phase = AnalysisPhase.DISCOVER

        config = self._extract_config_from_binary(binary_data)
        result.config = config

        keys = self.crypto.extract_keys(binary_data)
        for key_bytes, location in keys:
            result.indicators.append(
                {
                    "type": "potential_key",
                    "location": location,
                    "key_hex": key_bytes.hex(),
                    "key_length": len(key_bytes),
                }
            )

        if config.endpoints:
            result.findings.append(f"Found {len(config.endpoints)} C2 endpoint(s)")
        if keys:
            result.findings.append(f"Found {len(keys)} potential encryption key(s)")

        result.confidence = min(0.3 + 0.1 * len(config.endpoints) + 0.05 * len(keys), 1.0)
        return result

    def _discover_endpoints(self, traffic_data: Dict[str, Any]) -> List[C2Endpoint]:
        """从流量数据发现C2端点"""
        endpoints: List[C2Endpoint] = []
        for ep_data in traffic_data.get("endpoints", []):
            endpoints.append(
                C2Endpoint(
                    host=ep_data.get("host", ""),
                    port=ep_data.get("port", 0),
                    protocol=C2Protocol(ep_data.get("protocol", "http")),
                    path=ep_data.get("path", ""),
                )
            )
        return endpoints

    def _build_sessions(
        self,
        traffic_data: Dict[str, Any],
        endpoints: List[C2Endpoint],
    ) -> List[C2Session]:
        """构建C2会话"""
        sessions: List[C2Session] = []
        for sess_data in traffic_data.get("sessions", []):
            ep_idx = sess_data.get("endpoint_index", 0)
            endpoint = endpoints[ep_idx] if ep_idx < len(endpoints) else None
            packets = sess_data.get("packets", [])
            session = self.replayer.build_session(packets, endpoint)
            sessions.append(session)
        return sessions

    def _extract_config(
        self,
        traffic_data: Dict[str, Any],
        endpoints: List[C2Endpoint],
        sessions: List[C2Session],
    ) -> C2Config:
        """提取C2配置"""
        config = C2Config(endpoints=endpoints)

        if sessions:
            enc_types = [s.encryption for s in sessions if s.encryption != EncryptionType.NONE]
            if enc_types:
                config.encryption = enc_types[0]

            intervals = [s.beacon_interval for s in sessions if s.beacon_interval > 0]
            if intervals:
                config.beacon_interval = sum(intervals) / len(intervals)

        raw_config = traffic_data.get("config", {})
        if raw_config:
            config.user_agent = raw_config.get("user_agent", "")
            config.custom_headers = raw_config.get("headers", {})
            config.kill_date = raw_config.get("kill_date", "")

        return config

    def _extract_config_from_binary(self, binary_data: bytes) -> C2Config:
        """从二进制数据提取C2配置"""
        config = C2Config()

        ip_re = re.compile(
            rb"(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}" rb"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)"
        )
        for match in ip_re.finditer(binary_data):
            ip = match.group().decode("ascii")
            if not ip.startswith(("0.", "127.", "255.")):
                config.endpoints.append(
                    C2Endpoint(
                        host=ip,
                        protocol=C2Protocol.HTTP,
                    )
                )

        url_re = re.compile(rb"https?://[^\x00\s]{5,100}")
        for match in url_re.finditer(binary_data):
            try:
                url = match.group().decode("ascii")
                host = url.split("://")[1].split("/")[0].split(":")[0]
                path = (
                    "/" + "/".join(url.split("://")[1].split("/")[1:])
                    if "/" in url.split("://")[1]
                    else ""
                )
                port = 443 if url.startswith("https") else 80
                config.endpoints.append(
                    C2Endpoint(
                        host=host,
                        port=port,
                        protocol=C2Protocol.HTTP,
                        path=path,
                    )
                )
            except (IndexError, UnicodeDecodeError):
                pass

        return config

    @staticmethod
    def _calculate_confidence(result: C2AnalysisResult) -> float:
        """计算分析置信度"""
        score = 0.0
        if result.config and result.config.endpoints:
            score += 0.2
        if result.sessions:
            score += 0.2
        decrypted = [p for p in result.decrypted_payloads if p.confidence > 0.5]
        if decrypted:
            score += 0.3
        if result.findings:
            score += 0.1
        if result.indicators:
            score += 0.1
        return min(score, 1.0)


# ============================================================
# 便捷函数
# ============================================================


def analyze_c2(
    traffic_data: Dict[str, Any],
    key: Optional[bytes] = None,
) -> C2AnalysisResult:
    """分析C2流量"""
    return C2ProtocolAnalyzer().analyze(traffic_data, key)


def extract_c2_config(binary_data: bytes) -> C2Config:
    """从二进制数据提取C2配置"""
    result = C2ProtocolAnalyzer().analyze_binary(binary_data)
    return result.config or C2Config()


def decrypt_traffic(
    data: bytes,
    encryption: str = "xor",
    key: bytes = b"",
) -> DecryptedPayload:
    """解密流量数据"""
    crypto = CryptoAnalyzer()
    enc_type = EncryptionType(encryption.lower())
    if enc_type == EncryptionType.XOR:
        return crypto.decrypt_xor(data, key)
    if enc_type == EncryptionType.RC4:
        return crypto.decrypt_rc4(data, key)
    return DecryptedPayload(
        original_hex=data.hex(),
        encryption_type=enc_type,
        confidence=0.0,
    )
