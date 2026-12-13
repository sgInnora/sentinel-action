#!/usr/bin/env python3
"""
Deep Protocol Analysis Tools (Phase 14)
=========================================

4 tools for advanced protocol and crypto key analysis:
  - analyze_websocket_deep: WebSocket frame analysis + secret extraction
  - identify_protocol_by_traffic: Statistical protocol identification
  - reconstruct_protocol_session: Session state machine reconstruction
  - analyze_key_derivation: KDF analysis + weakness detection

Backends: WebSocketAnalyzer, TrafficPatternDetector, ProtocolSessionManager,
          KeyDerivationAnalyzer
"""

import json
import logging
import os
import re
import subprocess
import time
from typing import Any, Dict, List, Optional, Protocol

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


# Backend imports
try:
    from src.analyzers_unified.core.protocol.websocket_analyzer import WebSocketAnalyzer

    _HAS_WS_ANALYZER = True
except Exception:
    _HAS_WS_ANALYZER = False

try:
    from src.analyzers_unified.core.protocol.encrypted_channel_analyzer import (
        TrafficPatternDetector,
    )

    _HAS_TRAFFIC_DETECTOR = True
except Exception:
    _HAS_TRAFFIC_DETECTOR = False

try:
    from src.analyzers_unified.core.protocol.protocol_state_machine import ProtocolSessionManager

    _HAS_SESSION_MANAGER = True
except Exception:
    _HAS_SESSION_MANAGER = False

try:
    from src.analyzers_unified.binary.crypto_hacking.crypto_hacking_suite import (
        KeyDerivationAnalyzer,
    )

    _HAS_KDF_ANALYZER = True
except Exception:
    _HAS_KDF_ANALYZER = False

try:
    from src.analyzers_unified.core.protocol.realtime_protocol_adapter import (
        HeuristicProtocolDetector,
        StatisticalProtocolDetector,
    )

    _HAS_PROTOCOL_DETECTORS = True
except Exception:
    _HAS_PROTOCOL_DETECTORS = False

try:
    import lief

    _HAS_LIEF = True
except Exception:
    _HAS_LIEF = False


# ===================================================================
# Input Schemas
# ===================================================================
class WebSocketAnalysisInput(BaseModel):
    """Input for WebSocket analysis."""

    data_source: str = Field(description="PCAP file path or hex-encoded WebSocket data")
    session_id: str = Field(default="default", description="Session identifier")


class ProtocolIdentifyInput(BaseModel):
    """Input for protocol identification."""

    data_source: str = Field(description="PCAP file path or hex-encoded traffic data")
    min_confidence: float = Field(default=0.5, description="Minimum confidence threshold (0.0-1.0)")


class SessionReconstructInput(BaseModel):
    """Input for session reconstruction."""

    data_source: str = Field(description="PCAP file path or hex-encoded session data")
    port: int = Field(default=0, description="L4 port filter (0=auto-detect)")
    protocol_hint: str = Field(default="", description="Protocol hint: http/ws/grpc/binary")


class KeyDerivationInput(BaseModel):
    """Input for key derivation analysis."""

    binary_path: str = Field(description="Path to binary containing KDF implementation")
    search_scope: str = Field(default="all", description="Scope: all/imports/strings/constants")


# ===================================================================
# Tool 1: WebSocket Deep Analysis
# ===================================================================
@tool(args_schema=WebSocketAnalysisInput)
@standardize_tool_output
def analyze_websocket_deep(
    data_source: str,
    session_id: str = "default",
) -> Dict[str, Any]:
    """Deep analysis of WebSocket protocol traffic — frame parsing, message
    reconstruction, and security assessment.

    Analyzes:
    - WebSocket handshake validation (Sec-WebSocket-Key/Accept)
    - Frame opcode distribution (text/binary/ping/pong/close)
    - Message fragmentation and reassembly
    - Masking compliance (RFC 6455 client→server masking)
    - Potential data exfiltration via binary frames
    - Compression (permessage-deflate) analysis

    FULL_PENTEST M31 / protocol analysis integration.
    """
    start = time.time()

    results = {
        "data_source": data_source,
        "session_id": session_id,
        "handshake": {},
        "frame_stats": {},
        "messages": [],
        "security_findings": [],
    }

    if _HAS_WS_ANALYZER:
        try:
            analyzer = WebSocketAnalyzer()

            # Read data
            raw_data = b""
            if data_source and os.path.isfile(data_source):
                with open(data_source, "rb") as f:
                    raw_data = f.read()
            else:
                try:
                    raw_data = bytes.fromhex(data_source.replace(" ", ""))
                except ValueError:
                    raw_data = data_source.encode()

            if raw_data:
                frames = analyzer.process_data(session_id, raw_data, "client")
                results["frame_stats"] = {
                    "total_frames": len(frames),
                    "session_stats": analyzer.global_stats,
                }

                # Extract messages
                for frame in frames[:20]:
                    msg = {
                        "opcode": getattr(frame, "opcode", 0),
                        "length": getattr(frame, "payload_length", 0),
                        "masked": getattr(frame, "masked", False),
                        "fin": getattr(frame, "fin", True),
                    }
                    payload = getattr(frame, "payload", b"")
                    if payload:
                        try:
                            msg["preview"] = payload[:200].decode("utf-8", errors="replace")
                        except Exception:
                            msg["preview"] = payload[:100].hex()
                    results["messages"].append(msg)

                # Security checks
                unmasked_client = sum(1 for f in frames if not getattr(f, "masked", True))
                if unmasked_client > 0:
                    results["security_findings"].append(
                        {
                            "type": "unmasked_client_frames",
                            "count": unmasked_client,
                            "severity": "medium",
                            "cwe_id": 319,
                            "description": "Client frames without masking violate RFC 6455",
                        }
                    )

                binary_frames = sum(1 for f in frames if getattr(f, "opcode", 0) == 2)
                if binary_frames > len(frames) * 0.5 and binary_frames > 5:
                    results["security_findings"].append(
                        {
                            "type": "high_binary_ratio",
                            "count": binary_frames,
                            "severity": "info",
                            "description": "High ratio of binary frames may indicate data exfiltration",
                        }
                    )

        except Exception as e:
            results["error"] = str(e)
            results["method"] = "fallback"
    else:
        # Fallback: basic hex analysis
        results["method"] = "fallback"
        results["note"] = "WebSocketAnalyzer not available, basic analysis only"

        raw_data = b""
        if data_source and os.path.isfile(data_source):
            with open(data_source, "rb") as f:
                raw_data = f.read(65536)
        else:
            try:
                raw_data = bytes.fromhex(data_source.replace(" ", ""))
            except ValueError:
                raw_data = data_source.encode()

        # Check for WebSocket upgrade
        text = raw_data.decode("latin-1", errors="ignore")
        if "Upgrade: websocket" in text or "Sec-WebSocket" in text:
            results["handshake"]["detected"] = True
            key_match = re.search(r"Sec-WebSocket-Key:\s*(\S+)", text)
            if key_match:
                results["handshake"]["key"] = key_match.group(1)
        else:
            results["handshake"]["detected"] = False

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("analyze_websocket_deep", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 2: Statistical Protocol Identification
# ===================================================================
@tool(args_schema=ProtocolIdentifyInput)
@standardize_tool_output
def identify_protocol_by_traffic(
    data_source: str,
    min_confidence: float = 0.5,
) -> Dict[str, Any]:
    """Identify network protocols using statistical traffic pattern analysis.

    Uses multiple detection methods:
    1. Heuristic: Magic bytes, header patterns, port-based detection
    2. Statistical: Byte frequency distribution, entropy analysis, packet size
    3. Machine learning features: N-gram analysis, inter-arrival time patterns

    Supports: HTTP/1.1, HTTP/2, gRPC, WebSocket, MQTT, AMQP, CoAP,
    DNS, TLS/DTLS, SSH, custom binary protocols.

    FULL_PENTEST M31 integration — feeds into reverse_protocol and replay_c2_protocol.
    """
    start = time.time()

    results = {
        "data_source": data_source,
        "protocols_detected": [],
        "confidence_map": {},
        "method": "backend" if _HAS_PROTOCOL_DETECTORS else "heuristic",
    }

    # Read data
    raw_data = b""
    if data_source and os.path.isfile(data_source):
        with open(data_source, "rb") as f:
            raw_data = f.read(262144)  # 256KB max
    else:
        try:
            raw_data = bytes.fromhex(data_source.replace(" ", ""))
        except ValueError:
            raw_data = data_source.encode()

    if not raw_data:
        return json.dumps({"error": "No data to analyze"}, indent=2)

    if _HAS_PROTOCOL_DETECTORS:
        try:
            heuristic = HeuristicProtocolDetector()
            statistical = StatisticalProtocolDetector()

            # Run both detectors
            h_result = heuristic.detect(raw_data) if hasattr(heuristic, "detect") else {}
            s_result = statistical.detect(raw_data) if hasattr(statistical, "detect") else {}

            # Merge results
            all_protocols = {}
            for proto, conf in (h_result if isinstance(h_result, dict) else {}).items():
                all_protocols[proto] = max(all_protocols.get(proto, 0), float(conf))
            for proto, conf in (s_result if isinstance(s_result, dict) else {}).items():
                all_protocols[proto] = max(all_protocols.get(proto, 0), float(conf))

            results["confidence_map"] = {
                k: round(v, 3) for k, v in sorted(all_protocols.items(), key=lambda x: -x[1])
            }
            results["protocols_detected"] = [
                k for k, v in results["confidence_map"].items() if v >= min_confidence
            ]
        except Exception as e:
            results["backend_error"] = str(e)
            results["method"] = "fallback"

    if results["method"] != "backend" or not results["protocols_detected"]:
        # Fallback: heuristic magic byte detection
        results["method"] = "heuristic"
        text = raw_data[:4096].decode("latin-1", errors="ignore")
        confidence_map = {}

        if text.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "HTTP/")):
            confidence_map["HTTP/1.x"] = 0.95
        if b"\x50\x52\x49\x20\x2a\x20\x48\x54\x54\x50" in raw_data[:24]:
            confidence_map["HTTP/2"] = 0.90
        if b"\x16\x03" in raw_data[:3]:
            confidence_map["TLS"] = 0.90
        if "Upgrade: websocket" in text:
            confidence_map["WebSocket"] = 0.95
        if b"\x10" in raw_data[:1] and len(raw_data) > 4:
            confidence_map["MQTT"] = 0.4
        if raw_data[:4] == b"AMQP":
            confidence_map["AMQP"] = 0.95
        if b"\x53\x53\x48\x2d" in raw_data[:4]:
            confidence_map["SSH"] = 0.95
        if raw_data[:2] == b"\x00\x00" and len(raw_data) > 12:
            confidence_map["DNS"] = 0.3
        if b"grpc" in raw_data[:100].lower():
            confidence_map["gRPC"] = 0.7

        # Entropy-based classification
        import math
        from collections import Counter

        byte_counts = Counter(raw_data[:4096])
        entropy = -sum(
            (c / len(raw_data[:4096])) * math.log2(c / len(raw_data[:4096]))
            for c in byte_counts.values()
            if c > 0
        )
        if entropy > 7.5 and not confidence_map:
            confidence_map["encrypted_unknown"] = 0.7

        results["confidence_map"] = {
            k: round(v, 3) for k, v in sorted(confidence_map.items(), key=lambda x: -x[1])
        }
        results["protocols_detected"] = [
            k for k, v in confidence_map.items() if v >= min_confidence
        ]
        results["entropy"] = round(entropy, 3)

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("identify_protocol_by_traffic", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 3: Protocol Session Reconstruction
# ===================================================================
@tool(args_schema=SessionReconstructInput)
@standardize_tool_output
def reconstruct_protocol_session(
    data_source: str,
    port: int = 0,
    protocol_hint: str = "",
) -> Dict[str, Any]:
    """Reconstruct protocol session state machines from captured traffic.

    Rebuilds the full conversation flow including:
    - Handshake/negotiation phases
    - Authentication exchanges
    - Data transfer sequences
    - Session teardown/error handling
    - State transition graph (JSON-serializable)

    FULL_PENTEST M31 — feeds into replay_c2_protocol for replay attacks.
    """
    start = time.time()

    results = {
        "data_source": data_source,
        "port_filter": port,
        "protocol_hint": protocol_hint,
        "sessions": [],
        "state_transitions": [],
        "total_messages": 0,
    }

    raw_data = b""
    if data_source and os.path.isfile(data_source):
        with open(data_source, "rb") as f:
            raw_data = f.read(1048576)  # 1MB max
    else:
        try:
            raw_data = bytes.fromhex(data_source.replace(" ", ""))
        except ValueError:
            raw_data = data_source.encode()

    if _HAS_SESSION_MANAGER:
        try:
            manager = ProtocolSessionManager()

            # Process data through session manager
            if hasattr(manager, "process_packet"):
                manager.process_packet(raw_data, port=port)
            elif hasattr(manager, "feed_data"):
                manager.feed_data(raw_data)

            # Extract session state
            if hasattr(manager, "get_sessions"):
                sessions = manager.get_sessions()
                for sid, session in sessions.items() if isinstance(sessions, dict) else []:
                    results["sessions"].append(
                        {
                            "session_id": str(sid),
                            "state": str(getattr(session, "state", "unknown")),
                            "message_count": getattr(session, "message_count", 0),
                            "duration_ms": getattr(session, "duration_ms", 0),
                        }
                    )

            if hasattr(manager, "get_transitions"):
                transitions = manager.get_transitions()
                results["state_transitions"] = [
                    {
                        "from": str(t.get("from", "")),
                        "to": str(t.get("to", "")),
                        "trigger": str(t.get("trigger", "")),
                    }
                    for t in (transitions if isinstance(transitions, list) else [])
                ][:50]

        except Exception as e:
            results["backend_error"] = str(e)
            results["method"] = "fallback"

    if not results["sessions"]:
        # Fallback: basic request/response pairing
        results["method"] = "heuristic"
        text = raw_data.decode("latin-1", errors="ignore")

        # Try to identify request/response pairs
        req_patterns = re.findall(r"(GET|POST|PUT|DELETE|HEAD)\s+(\S+)\s+HTTP", text)
        resp_patterns = re.findall(r"HTTP/\d\.\d\s+(\d{3})", text)

        messages = []
        for method, path in req_patterns[:20]:
            messages.append({"direction": "request", "method": method, "path": path[:100]})
        for code in resp_patterns[:20]:
            messages.append({"direction": "response", "status": int(code)})

        results["total_messages"] = len(messages)
        if messages:
            results["sessions"].append(
                {
                    "session_id": "reconstructed_0",
                    "state": "active",
                    "message_count": len(messages),
                    "messages_preview": messages[:10],
                }
            )

            # Build basic state machine
            states = ["init"]
            for msg in messages:
                if msg["direction"] == "request":
                    states.append(f"req_{msg.get('method', 'UNK')}")
                else:
                    states.append(f"resp_{msg.get('status', 0)}")

            for i in range(len(states) - 1):
                results["state_transitions"].append(
                    {"from": states[i], "to": states[i + 1], "trigger": "message"}
                )

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("reconstruct_protocol_session", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 4: Key Derivation Analysis
# ===================================================================
@tool(args_schema=KeyDerivationInput)
@standardize_tool_output
def analyze_key_derivation(
    binary_path: str,
    search_scope: str = "all",
) -> Dict[str, Any]:
    """Analyze key derivation function (KDF) implementations in binaries.

    Detects and evaluates:
    - PBKDF2 usage and iteration count (minimum 100K recommended)
    - bcrypt cost factor analysis (minimum 10 recommended)
    - Argon2 memory/iteration/parallelism parameters
    - scrypt N/r/p parameters
    - Custom/weak KDF implementations (MD5/SHA1-based)
    - Hardcoded salt detection
    - Key stretching absence

    CWE-916 (insufficiently protected credentials) coverage.
    FULL_PENTEST M31 / crypto analysis integration.
    """
    start = time.time()

    if not binary_path or not os.path.isfile(binary_path):
        return json.dumps({"error": f"Binary not found: {binary_path}"}, indent=2)

    results = {
        "binary_path": binary_path,
        "kdf_detected": [],
        "weaknesses": [],
        "recommendations": [],
    }

    if _HAS_KDF_ANALYZER:
        try:
            analyzer = KeyDerivationAnalyzer()
            with open(binary_path, "rb") as f:
                data = f.read()
            findings = analyzer.analyze_kdf(data)

            for finding in findings if isinstance(findings, list) else []:
                kdf_info = {
                    "algorithm": str(getattr(finding, "algorithm", "unknown")),
                    "weakness": str(getattr(finding, "weakness", "")),
                    "severity": str(getattr(finding, "severity", "info")),
                    "description": str(getattr(finding, "description", "")),
                    "recommendation": str(getattr(finding, "recommendation", "")),
                }
                results["kdf_detected"].append(kdf_info)
                if kdf_info["severity"] in ("high", "critical"):
                    results["weaknesses"].append(kdf_info)

        except Exception as e:
            results["backend_error"] = str(e)

    # Always do string-based analysis (supplements backend)
    try:
        with open(binary_path, "rb") as f:
            data = f.read()
        text = data.decode("latin-1", errors="ignore")

        # KDF string patterns
        kdf_patterns = {
            "PBKDF2": (r"PBKDF2|pbkdf2|PKCS5S2", "CWE-916"),
            "bcrypt": (r"\$2[aby]?\$\d{2}\$|bcrypt", "CWE-916"),
            "Argon2": (r"argon2[id]?|Argon2", "CWE-916"),
            "scrypt": (r"scrypt|SCrypt", "CWE-916"),
            "MD5_KDF": (r"md5\s*\(\s*password|MD5.*key|MessageDigest.*MD5", "CWE-327"),
            "SHA1_KDF": (r"sha1\s*\(\s*password|SHA1.*key|MessageDigest.*SHA-1", "CWE-327"),
        }

        for kdf_name, (pattern, cwe) in kdf_patterns.items():
            matches = re.findall(pattern, text[:500000], re.IGNORECASE)
            if matches:
                entry = {
                    "algorithm": kdf_name,
                    "match_count": len(matches),
                    "cwe_id": cwe,
                    "source": "string_analysis",
                }

                # Check for weak parameters
                if kdf_name == "PBKDF2":
                    iter_matches = re.findall(
                        r"iterations?\s*[=:]\s*(\d+)", text[:500000], re.IGNORECASE
                    )
                    if iter_matches:
                        min_iter = min(int(x) for x in iter_matches)
                        entry["iterations_found"] = min_iter
                        if min_iter < 100000:
                            entry["weakness"] = (
                                f"Low iteration count: {min_iter} (recommended ≥100000)"
                            )
                            entry["severity"] = "high"
                            results["weaknesses"].append(entry)

                if kdf_name in ("MD5_KDF", "SHA1_KDF"):
                    entry["weakness"] = f"Weak hash ({kdf_name}) used for key derivation"
                    entry["severity"] = "critical"
                    results["weaknesses"].append(entry)

                results["kdf_detected"].append(entry)

        # Check for hardcoded salts
        salt_patterns = re.findall(
            r'salt\s*[=:]\s*["\']([^"\']{4,32})["\']|SALT\s*=\s*["\']([^"\']+)["\']', text[:500000]
        )
        if salt_patterns:
            results["weaknesses"].append(
                {
                    "type": "hardcoded_salt",
                    "count": len(salt_patterns),
                    "severity": "high",
                    "cwe_id": "CWE-798",
                    "description": "Hardcoded cryptographic salt detected",
                }
            )

    except Exception as e:
        results["string_analysis_error"] = str(e)

    # Recommendations
    if results["weaknesses"]:
        results["recommendations"] = [
            "Use Argon2id with ≥64MB memory, ≥3 iterations for password hashing",
            "Use PBKDF2 with ≥100,000 iterations and SHA-256/SHA-512",
            "Never use MD5/SHA1 for key derivation",
            "Generate random salts per-user, never hardcode",
        ]

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("analyze_key_derivation", results)
    return json.dumps(results, indent=2)
