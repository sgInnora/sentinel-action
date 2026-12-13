"""APK signature scheme verification and binary protocol fuzzing tools.

Top1 rationale (2026-07-26):
- APK signature scheme detection (v1/v2/v3/v3.1/v4 + Janus vulnerability) is a
  core mobile security capability that was a capability island.
- Binary protocol fuzzing (BinaryProtocolFuzzer) enables runtime protocol
  mutation testing — a key differentiator for IoT/firmware analysis.
- Both modules existed but were not reachable from any @tool or product path.

Honesty contract:
- backend_status=real when the analysis actually executed on a real file.
- backend_status=unavailable when the file is missing or the engine fails.
- Never invents signature schemes or fuzzing results.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, Optional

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


# Signature verifier
try:
    from src.analyzers_unified.core.signature.signature_verifier import detect_signature_schemes

    _HAS_SIG_ENGINE = True
except ImportError as e:
    _HAS_SIG_ENGINE = False
    logger.debug("signature_verifier engine unavailable: %s", e)

# Binary fuzzer
try:
    from src.analyzers_unified.fuzzing.binary_fuzzer import (
        BinaryProtocolFuzzer,
        FieldType,
        ProtocolField,
        ProtocolTemplate,
        ProtocolType,
        create_tcp_fuzzer,
    )

    _HAS_FUZZER_ENGINE = True
except ImportError as e:
    _HAS_FUZZER_ENGINE = False
    logger.debug("binary_fuzzer engine unavailable: %s", e)


class ApkSignatureInput(BaseModel):
    apk_path: str = Field(description="Path to the APK file to analyze")


class ProtocolFuzzInput(BaseModel):
    host: str = Field(description="Target host for fuzzing")
    port: int = Field(description="Target port")
    protocol_def: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Optional protocol definition dict with 'name', 'type', 'fields'",
    )
    iterations: int = Field(
        default=100,
        description="Number of fuzzing iterations",
    )


class ProtocolAnalyzeInput(BaseModel):
    sample_data: str = Field(
        description="Base64-encoded sample protocol data to analyze",
    )
    host: str = Field(default="127.0.0.1", description="Target host (for template)")
    port: int = Field(default=0, description="Target port (for template)")


@tool("detect_apk_signature_schemes", args_schema=ApkSignatureInput)
@standardize_tool_output
def detect_apk_signature_schemes_tool(apk_path: str) -> Dict[str, Any]:
    """Detect APK signing schemes (v1/v2/v3/v3.1/v4) and Janus vulnerability.

    Analyzes the APK's signing block and META-INF to determine which signature
    schemes are present, whether the Janus vulnerability (CVE-2017-13156) applies,
    and provides severity/CVE information.
    """
    if not _HAS_SIG_ENGINE:
        return {
            "backend_status": "unavailable",
            "error": "signature_verifier engine not importable",
        }

    if not apk_path or not os.path.isfile(apk_path):
        return {
            "backend_status": "unavailable",
            "error": f"APK not found: {apk_path}",
        }

    try:
        result = detect_signature_schemes(apk_path)
        return {
            "backend_status": "real",
            "apk_path": apk_path,
            "schemes": result.schemes,
            "has_v1": result.has_v1,
            "has_v2": result.has_v2,
            "has_v3": result.has_v3,
            "has_v31": result.has_v31,
            "has_v4": result.has_v4,
            "v1_signers": result.v1_signers,
            "signing_block_ids": list(result.signing_block_ids),
            "janus_vulnerable": result.janus_vulnerable,
            "severity": result.severity,
            "cve": result.cve,
            "details": result.details,
        }
    except Exception as e:
        logger.warning("detect_apk_signature_schemes failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("fuzz_binary_protocol", args_schema=ProtocolFuzzInput)
@standardize_tool_output
def fuzz_binary_protocol(
    host: str,
    port: int,
    protocol_def: Optional[Dict[str, Any]] = None,
    iterations: int = 100,
) -> Dict[str, Any]:
    """Fuzz a binary protocol endpoint with mutation-based testing.

    Sends mutated protocol packets to the target and collects crash/anomaly
    results. Use only against systems you own or have permission to test.
    """
    if not _HAS_FUZZER_ENGINE:
        return {
            "backend_status": "unavailable",
            "error": "binary_fuzzer engine not importable",
            "crashes": [],
        }

    try:
        if protocol_def:
            fuzzer = create_tcp_fuzzer(protocol_def, host, port)
        else:
            # Default raw TCP template with no structured fields
            template = ProtocolTemplate(
                name="raw_tcp",
                protocol_type=ProtocolType.RAW,
                fields=[],
            )
            fuzzer = BinaryProtocolFuzzer(template, host, port)

        results = fuzzer.fuzz(iterations=iterations)

        crashes = [r for r in results if r.get("is_crash")]
        anomalies = [r for r in results if r.get("is_anomaly") and not r.get("is_crash")]

        return {
            "backend_status": "real",
            "host": host,
            "port": port,
            "iterations": len(results),
            "crashes_found": len(crashes),
            "anomalies_found": len(anomalies),
            "crash_details": crashes[:10],
            "anomaly_details": anomalies[:10],
        }
    except Exception as e:
        logger.warning("fuzz_binary_protocol failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "crashes": [],
        }


@tool("analyze_protocol_samples", args_schema=ProtocolAnalyzeInput)
@standardize_tool_output
def analyze_protocol_samples(
    sample_data: str,
    host: str = "127.0.0.1",
    port: int = 0,
) -> Dict[str, Any]:
    """Analyze protocol samples to infer field structure and message format.

    Uses the BinaryProtocolFuzzer's analysis mode to reverse-engineer
    protocol fields from captured sample data without sending traffic.
    """
    if not _HAS_FUZZER_ENGINE:
        return {
            "backend_status": "unavailable",
            "error": "binary_fuzzer engine not importable",
        }

    if not sample_data:
        return {
            "backend_status": "unavailable",
            "error": "sample_data is required for protocol analysis",
        }

    try:
        import base64

        decoded = base64.b64decode(sample_data)

        template = ProtocolTemplate(
            name="analysis",
            protocol_type=ProtocolType.RAW,
            fields=[],
        )
        fuzzer = BinaryProtocolFuzzer(template, host, port)
        fuzzer.add_sample(decoded)
        analysis = fuzzer.analyze()

        return {
            "backend_status": "real",
            "host": host,
            "port": port,
            "analysis": analysis,
        }
    except Exception as e:
        logger.warning("analyze_protocol_samples failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
