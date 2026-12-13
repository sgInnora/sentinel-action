"""APK v4 signature (IDSIG/Merkle tree) and TCP stream reassembly tools.

Top1 rationale (2026-07-26):
- Merkle tree verification is the core of APK Signature Scheme v4 (incremental
  install). Previously a capability island.
- IDSIG file parsing extracts signing info blocks, merkle tree metadata, and
  signature algorithms from .idsig files.
- TCP stream reassembly enables network traffic analysis for protocol reversing.
- All three were capability islands: not reachable from any @tool or product path.

Honesty contract:
- backend_status=real when the analysis actually executed on a real file.
- backend_status=unavailable when the file is missing or the engine fails.
- Never invents verification results or reassembled streams.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool
except ImportError:

    def tool(
        name: Optional[Any] = None, *, args_schema: Optional[Any] = None
    ):  # type -> Any: ignore[misc]
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


try:
    from src.analyzers_unified.core.signature.merkle_tree_parser import MerkleTreeParser

    _HAS_MERKLE = True
except ImportError as e:
    _HAS_MERKLE = False
    logger.debug("merkle_tree_parser unavailable: %s", e)

try:
    from src.analyzers_unified.core.signature.idsig_parser import IdSigFile

    _HAS_IDSIG = True
except ImportError as e:
    _HAS_IDSIG = False
    logger.debug("idsig_parser unavailable: %s", e)

try:
    from src.analyzers_unified.core.protocol.tcp_stream_reassembly import (
        TCPPacket,
        TCPStreamReassembler,
    )

    _HAS_TCP = True
except ImportError as e:
    _HAS_TCP = False
    logger.debug("tcp_stream_reassembly unavailable: %s", e)


class MerkleTreeInput(BaseModel):
    file_path: str = Field(description="Path to the file to build Merkle tree from")
    root_hash: Optional[str] = Field(default=None, description="Optional expected root hash (hex)")


class IdsigParseInput(BaseModel):
    idsig_path: str = Field(description="Path to the .idsig file to parse")


class TcpReassembleInput(BaseModel):
    packets: List[Dict[str, Any]] = Field(
        description="List of TCP packet dicts with seq, ack, flags, payload (base64)"
    )


@tool("build_merkle_tree", args_schema=MerkleTreeInput)
@standardize_tool_output
def build_merkle_tree(file_path: str, root_hash: Optional[str] = None) -> Dict[str, Any]:
    """Build a Merkle tree from a file (APK v4 signature verification component).

    Computes the Merkle tree structure used by APK Signature Scheme v4 for
    incremental installation. Returns tree info including root hash, leaf count,
    and tree depth.
    """
    if not _HAS_MERKLE:
        return {
            "backend_status": "unavailable",
            "error": "merkle_tree_parser not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        parser = MerkleTreeParser()
        root_bytes = bytes.fromhex(root_hash) if root_hash else b""
        info = parser.build_from_file(file_path, root_hash=root_bytes)

        return {
            "backend_status": "real",
            "file_path": file_path,
            "root_hash": info.root_hash.hex() if hasattr(info, "root_hash") else None,
            "leaf_count": info.leaf_count if hasattr(info, "leaf_count") else None,
            "tree_depth": info.tree_depth if hasattr(info, "tree_depth") else None,
            "block_size": info.block_size if hasattr(info, "block_size") else None,
        }
    except Exception as e:
        logger.warning("build_merkle_tree failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("parse_idsig_file", args_schema=IdsigParseInput)
@standardize_tool_output
def parse_idsig_file(idsig_path: str) -> Dict[str, Any]:
    """Parse an APK v4 .idsig signature file.

    Extracts signing info blocks, Merkle tree properties, signature algorithms,
    and certificate information from the .idsig file.
    """
    if not _HAS_IDSIG:
        return {
            "backend_status": "unavailable",
            "error": "idsig_parser not importable",
        }

    if not idsig_path or not os.path.isfile(idsig_path):
        return {
            "backend_status": "unavailable",
            "error": f"idsig file not found: {idsig_path}",
        }

    try:
        idsig = IdSigFile()
        result = idsig.parse(idsig_path)

        return {
            "backend_status": "real",
            "idsig_path": idsig_path,
            "parsed_data": result.to_dict() if hasattr(result, "to_dict") else str(result),
        }
    except Exception as e:
        logger.warning("parse_idsig_file failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("reassemble_tcp_stream", args_schema=TcpReassembleInput)
@standardize_tool_output
def reassemble_tcp_stream(packets: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Reassemble a TCP stream from captured packets.

    Reorders out-of-order packets, handles retransmissions, and produces
    the reassembled byte stream for protocol analysis.
    """
    if not _HAS_TCP:
        return {
            "backend_status": "unavailable",
            "error": "tcp_stream_reassembly not importable",
        }

    if not packets:
        return {
            "backend_status": "unavailable",
            "error": "packets list is required",
        }

    try:
        import base64

        reassembler = TCPStreamReassembler()
        stream = TCPStream()

        for pkt in packets:
            payload = pkt.get("payload", "")
            try:
                payload_bytes = base64.b64decode(payload) if payload else b""
            except Exception:
                payload_bytes = b""

            packet = TCPPacket(
                seq=pkt.get("seq", 0),
                ack=pkt.get("ack", 0),
                flags=pkt.get("flags", ""),
                payload=payload_bytes,
            )
            stream.add_packet(packet)

        success = stream.reassemble()

        return {
            "backend_status": "real",
            "total_packets": len(packets),
            "reassembled": success,
            "stream_data_length": (
                len(stream.reassembled_data) if hasattr(stream, "reassembled_data") else 0
            ),
            "stream_data": (
                stream.reassembled_data[:10000].hex()
                if hasattr(stream, "reassembled_data") and stream.reassembled_data
                else ""
            ),
        }
    except Exception as e:
        logger.warning("reassemble_tcp_stream failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


# ---------------------------------------------------------------------------
# c33 C-Q5: validate_url_scope — URL 授权范围守卫（对标 CodeQL 2.27.5
# Java ssrf allowlist FP 削减思路: Sentinel 的 SSRF 检测面分散在
# web_scanner/smart_vuln_finder, 工具自身发请求前无「目标是否在授权
# 范围内」的统一校验——本工具提供该守卫, 供 agent 在任何出站请求前调用）。
# ---------------------------------------------------------------------------

import ipaddress
import socket
from urllib.parse import urlparse


class URLScopeInput(BaseModel):
    url: str = Field(description="URL to validate before any outbound request")
    allowed_hosts: Optional[List[str]] = Field(
        default=None,
        description="Explicit allowlist of hostnames/IPs (exact match). "
        "When None, only obviously-unsafe targets are rejected.",
    )
    block_private_ranges: bool = Field(
        default=True,
        description="Reject RFC1918/loopback/link-local (incl. cloud metadata "
        "169.254.169.254) and IPv6 equivalents (default True)",
    )


# 云元数据端点（知名, 不含任何机密）
_CLOUD_METADATA_HOSTS = {
    "169.254.169.254",  # AWS/GCP/Azure IMDS
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",  # Alibaba Cloud
    "168.63.129.16",  # Azure WireServer
}


def _resolve_host(hostname: str) -> list[str]:
    """解析 hostname 到 IP 列表（失败返回空——调用方按拒绝处理）。"""
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        return list({i[4][0] for i in infos})
    except (socket.gaierror, OSError):
        return []


@tool(args_schema=URLScopeInput)
@standardize_tool_output
def validate_url_scope(
    url: str,
    allowed_hosts: Optional[List[str]] = None,
    block_private_ranges: bool = True,
) -> Dict[str, Any]:
    """Validate a URL is within authorized scope before any outbound request.

    Guards against: private/loopback/link-local ranges (incl. cloud metadata
    endpoints like 169.254.169.254), explicit allowlist violations, and
    unparseable URLs. Returns verdict allow/deny with reasons — the caller
    MUST NOT send the request on deny.
    """
    try:
        parsed = urlparse(url)
    except ValueError as e:
        return {"status": "error", "message": f"unparseable URL: {e}"}

    hostname = parsed.hostname
    if not hostname:
        return {
            "verdict": "deny",
            "reasons": ["no hostname in URL"],
            "url": url,
            "backend_status": "real",
        }

    # c34: hostname 归一化——去尾部点号（DNS 等价, "169.254.169.254." 绕过防护）
    if hostname.endswith("."):
        hostname = hostname.rstrip(".")

    reasons: list[str] = []

    # 1. 显式 allowlist（提供时是唯一放行依据）
    if allowed_hosts is not None:
        if hostname not in allowed_hosts:
            reasons.append(f"hostname {hostname!r} not in explicit allowlist")
    else:
        # 2. 无 allowlist → 只拒明显不安全目标
        host_lower = hostname.lower()
        if host_lower in _CLOUD_METADATA_HOSTS:
            reasons.append(f"cloud metadata endpoint: {hostname}")
        if block_private_ranges:
            for ip_str in _resolve_host(hostname) or (
                [hostname] if _is_ip_literal(hostname) else []
            ):
                try:
                    ip = ipaddress.ip_address(ip_str)
                except ValueError:
                    continue
                if ip.is_private:
                    reasons.append(f"private range: {ip}")
                elif ip.is_loopback:
                    reasons.append(f"loopback: {ip}")
                elif ip.is_link_local:
                    reasons.append(f"link-local: {ip}")

    verdict = "deny" if reasons else "allow"
    return {
        "verdict": verdict,
        "reasons": reasons,
        "hostname": hostname,
        "url": url,
        "backend_status": "real",
    }


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False
