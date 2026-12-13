"""String classification, data sanitization, and transport encryption tools.

Top1 rationale (2026-07-26):
- StringClassifier classifies extracted strings (URLs, emails, keys, IPs) and
  finds sensitive patterns — core binary analysis capability. Previously a capability island.
- DataSanitizer redacts sensitive data (API keys, tokens, passwords) from analysis
  output — essential for safe report sharing. Previously a capability island.
- TransportEncryption provides TLS configuration and secure socket wrapping —
  core network security. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents classifications, sanitization results, or encryption configs.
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


# Lazy imports
_HAS_STRING_CLASSIFIER = True
_HAS_SANITIZER = True
_HAS_TRANSPORT = True


class StringClassifyInput(BaseModel):
    strings: List[str] = Field(description="List of strings to classify")


class DataSanitizeInput(BaseModel):
    input_path: str = Field(description="Path to the file to sanitize")
    output_path: Optional[str] = Field(default=None, description="Optional output path")


class TransportTlsInput(BaseModel):
    host: str = Field(description="Host to connect to")
    port: int = Field(description="Port to connect to")
    timeout: float = Field(default=10.0, description="Connection timeout in seconds")


@tool("classify_strings", args_schema=StringClassifyInput)
@standardize_tool_output
def classify_strings(strings: List[str]) -> Dict[str, Any]:
    """Classify a list of extracted strings by type (URL, email, key, IP, etc.).

    Identifies sensitive strings including API keys, tokens, passwords, URLs,
    IP addresses, and email addresses. Returns classified results with types.
    """
    if not _HAS_STRING_CLASSIFIER:
        return {
            "backend_status": "unavailable",
            "error": "string_classifier not importable",
        }

    if not strings:
        return {
            "backend_status": "unavailable",
            "error": "strings list is required",
        }

    try:
        from src.analyzers_unified.binary.utils.string_classifier import (
            classify_string,
            find_sensitive_strings,
            is_suspicious_string,
        )

        classified = []
        for s in strings:
            cls = classify_string(s)
            classified.append(
                {
                    "value": s[:500],
                    "classification": cls,
                    "is_suspicious": is_suspicious_string(cls),
                }
            )

        sensitive = find_sensitive_strings(strings)

        return {
            "backend_status": "real",
            "total_strings": len(strings),
            "classified": classified[:10000],
            "sensitive_found": len(sensitive),
            "sensitive_strings": sensitive[:1000],
        }
    except Exception as e:
        logger.warning("classify_strings failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("sanitize_data_file", args_schema=DataSanitizeInput)
@standardize_tool_output
def sanitize_data_file(
    input_path: str,
    output_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Sanitize a file by redacting sensitive data (API keys, tokens, passwords).

    Replaces sensitive patterns with [REDACTED] and returns the sanitized
    file path and redaction count.
    """
    if not _HAS_SANITIZER:
        return {
            "backend_status": "unavailable",
            "error": "data_sanitizer not importable",
        }

    if not input_path or not os.path.isfile(input_path):
        return {
            "backend_status": "unavailable",
            "error": f"input file not found: {input_path}",
        }

    try:
        from src.analyzers_unified.binary.data_sanitizer import DataSanitizer

        sanitizer = DataSanitizer()

        if output_path is None:
            base, ext = os.path.splitext(input_path)
            output_path = f"{base}_sanitized{ext}"

        result = sanitizer.sanitize_file(input_path, output_path)

        return {
            "backend_status": "real",
            "input_path": input_path,
            "output_path": result.output_path if hasattr(result, "output_path") else output_path,
            "redactions_made": result.redactions_made if hasattr(result, "redactions_made") else 0,
            "original_size": result.original_size if hasattr(result, "original_size") else 0,
            "sanitized_size": result.sanitized_size if hasattr(result, "sanitized_size") else 0,
        }
    except Exception as e:
        logger.warning("sanitize_data_file failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("create_tls_connection", args_schema=TransportTlsInput)
@standardize_tool_output
def create_tls_connection(
    host: str,
    port: int,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Create a secure TLS connection to a host:port.

    Uses modern TLS configuration with certificate verification.
    Returns connection info including TLS version and cipher suite.
    """
    if not _HAS_TRANSPORT:
        return {
            "backend_status": "unavailable",
            "error": "transport_encryption not importable",
        }

    try:
        from src.analyzers_unified.binary.transport_encryption import TransportEncryption

        manager = TransportEncryption()
        sock, info = manager.connect(host, port, timeout=timeout)

        try:
            sock.close()
        except Exception:
            pass

        return {
            "backend_status": "real",
            "host": host,
            "port": port,
            "tls_version": info.tls_version if hasattr(info, "tls_version") else "unknown",
            "cipher_suite": info.cipher_suite if hasattr(info, "cipher_suite") else "unknown",
            "cert_verified": info.cert_verified if hasattr(info, "cert_verified") else False,
        }
    except Exception as e:
        logger.warning("create_tls_connection failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
