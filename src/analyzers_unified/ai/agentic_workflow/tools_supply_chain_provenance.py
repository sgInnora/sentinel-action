"""Supply-chain build provenance tools — SLSA attestation verification.

Top1 rationale (2026-07-26):
- EO 14028 + SLSA framework make build provenance verification a market table-stake.
- BuildProvenanceVerifier (build_provenance.py) parses SLSA v0.2 + v1.0 in-toto
  attestations, verifies binary digests, and detects SolarWinds-style build tampering.
- Previously a capability island: not reachable from any @tool or product path.

Honesty contract:
- backend_status=real when the attestation was parsed and the binary hash was compared.
- backend_status=unavailable when the binary or attestation is missing/invalid.
- Never invent verification results — a failed parse returns honest unavailable.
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


try:
    from src.analyzers_unified.external.build_provenance import (
        BuildProvenanceVerifier,
        TrustedBuildLedger,
        sha256_file,
    )

    _HAS_PROVENANCE_ENGINE = True
except ImportError as e:
    _HAS_PROVENANCE_ENGINE = False
    logger.debug("build_provenance engine unavailable: %s", e)


class ProvenanceVerifyInput(BaseModel):
    binary_path: str = Field(description="Path to the binary to verify")
    attestation: str = Field(
        description="SLSA provenance attestation: JSON string or path to JSON file"
    )
    trusted_builders: Optional[list] = Field(
        default=None,
        description="Optional list of trusted builder ID substrings",
    )


class ProvenanceLedgerInput(BaseModel):
    binary_path: str = Field(description="Path to the binary to look up in the ledger")


@tool("verify_build_provenance", args_schema=ProvenanceVerifyInput)
@standardize_tool_output
def verify_build_provenance(
    binary_path: str,
    attestation: str,
    trusted_builders: Optional[list] = None,
) -> Dict[str, Any]:
    """Verify a binary against its SLSA build provenance attestation.

    Detects SolarWinds-style build tampering by comparing the binary's actual
    SHA-256 against the attested subject digest.
    """
    if not _HAS_PROVENANCE_ENGINE:
        return {
            "backend_status": "unavailable",
            "error": "build_provenance engine not importable",
            "verified": False,
        }

    if not os.path.isfile(binary_path):
        return {
            "backend_status": "unavailable",
            "error": f"binary not found: {binary_path}",
            "verified": False,
        }

    try:
        verifier = BuildProvenanceVerifier(trusted_builders=trusted_builders)
        result = verifier.verify_binary(binary_path, attestation)
        return {
            "backend_status": "real",
            "verified": result.verified,
            "reason": result.reason,
            "binary_sha256": result.binary_sha256,
            "expected_sha256": result.expected_sha256,
            "source_commit": result.source_commit,
            "builder_id": result.builder_id,
            "builder_trusted": result.builder_trusted,
            "checks": result.checks,
        }
    except Exception as e:
        logger.warning("verify_build_provenance failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "verified": False,
        }


@tool("parse_slsa_attestation", args_schema=ProvenanceVerifyInput)
@standardize_tool_output
def parse_slsa_attestation(
    attestation: str,
    binary_path: str = "",
    trusted_builders: Optional[list] = None,
) -> Dict[str, Any]:
    """Parse a SLSA provenance attestation without verifying a binary.

    Extracts subject digests, builder identity, build type, and source reference
    from SLSA v0.2 or v1.0 in-toto statements.
    """
    if not _HAS_PROVENANCE_ENGINE:
        return {
            "backend_status": "unavailable",
            "error": "build_provenance engine not importable",
        }

    try:
        verifier = BuildProvenanceVerifier(trusted_builders=trusted_builders)
        record = verifier.parse_attestation(attestation)
        return {
            "backend_status": "real",
            "predicate_type": record.predicate_type,
            "slsa_version": record.slsa_version,
            "subjects": record.subjects,
            "builder_id": record.builder_id,
            "build_type": record.build_type,
            "source": record.source.to_dict() if record.source else None,
            "subject_sha256": record.subject_sha256(),
        }
    except Exception as e:
        logger.warning("parse_slsa_attestation failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("verify_binary_against_ledger", args_schema=ProvenanceLedgerInput)
@standardize_tool_output
def verify_binary_against_ledger(binary_path: str) -> Dict[str, Any]:
    """Verify a binary by looking its SHA-256 up in the trusted build ledger."""
    if not _HAS_PROVENANCE_ENGINE:
        return {
            "backend_status": "unavailable",
            "error": "build_provenance engine not importable",
            "verified": False,
        }

    if not os.path.isfile(binary_path):
        return {
            "backend_status": "unavailable",
            "error": f"binary not found: {binary_path}",
            "verified": False,
        }

    try:
        verifier = BuildProvenanceVerifier()
        result = verifier.verify_against_ledger(binary_path)
        return {
            "backend_status": "real",
            "verified": result.verified,
            "reason": result.reason,
            "binary_sha256": result.binary_sha256,
            "checks": result.checks,
        }
    except Exception as e:
        logger.warning("verify_binary_against_ledger failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "verified": False,
        }
