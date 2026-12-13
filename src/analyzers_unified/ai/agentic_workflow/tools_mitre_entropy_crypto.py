"""MITRE ATT&CK mapping, PE entropy analysis, and storage encryption tools.

Top1 rationale (2026-07-26):
- MitreAttackMapper maps PE analysis findings to MITRE ATT&CK techniques with
  mitigations — a core threat intelligence capability. Previously a capability island.
- EntropyAnalyzer detects packers, encryption, and obfuscation in PE files —
  essential for malware analysis. Previously a capability island.
- StorageEncryption provides AES-256-GCM encryption for secure file storage —
  a core data protection capability. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed on a real file.
- backend_status=unavailable when the file is missing or the engine fails.
- Never invents MITRE mappings, entropy findings, or encryption results.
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
    from src.analyzers_unified.binary.formats.pe.plugins.mitre_mapping import MitreAttackMapper

    _HAS_MITRE = True
except ImportError as e:
    _HAS_MITRE = False
    logger.debug("mitre_mapping unavailable: %s", e)

try:
    from src.analyzers_unified.binary.formats.pe.plugins.anti_entropy_analysis import (
        EntropyAnalyzer,
    )

    _HAS_ENTROPY = True
except ImportError as e:
    _HAS_ENTROPY = False
    logger.debug("anti_entropy_analysis unavailable: %s", e)

try:
    from src.analyzers_unified.binary.storage_encryption import StorageEncryption

    _HAS_STORAGE_ENC = True
except ImportError as e:
    _HAS_STORAGE_ENC = False
    logger.debug("storage_encryption unavailable: %s", e)


class MitreMapInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(
        description="List of finding dicts to map to MITRE ATT&CK"
    )


class MitreMitigationsInput(BaseModel):
    technique_ids: List[str] = Field(
        description="MITRE ATT&CK technique IDs, e.g. ['T1027', 'T1497']"
    )


class EntropyAnalyzeInput(BaseModel):
    pe_file: str = Field(description="Path to the PE file to analyze")


class StorageEncryptInput(BaseModel):
    input_path: str = Field(description="Path to the file to encrypt")
    output_path: Optional[str] = Field(default=None, description="Optional output path")


class StorageDecryptInput(BaseModel):
    input_path: str = Field(description="Path to the encrypted file to decrypt")
    output_path: Optional[str] = Field(default=None, description="Optional output path")


@tool("map_findings_to_mitre", args_schema=MitreMapInput)
@standardize_tool_output
def map_findings_to_mitre(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Map analysis findings to MITRE ATT&CK techniques.

    Maps threat categories (anti_debugging, packer_detected, network_api_usage, etc.)
    to MITRE ATT&CK technique IDs with descriptions and mitigations.
    """
    if not _HAS_MITRE:
        return {
            "backend_status": "unavailable",
            "error": "mitre_mapping not importable",
        }

    if not findings:
        return {
            "backend_status": "unavailable",
            "error": "findings list is required",
        }

    try:
        mapper = MitreAttackMapper()
        mapped = mapper.map_findings(findings)
        report = mapper.generate_mitre_report(findings)

        return {
            "backend_status": "real",
            "total_findings": len(findings),
            "mapped_findings": len(mapped),
            "mapped_techniques": mapped,
            "report": report,
        }
    except Exception as e:
        logger.warning("map_findings_to_mitre failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_mitre_mitigations", args_schema=MitreMitigationsInput)
@standardize_tool_output
def get_mitre_mitigations(technique_ids: List[str]) -> Dict[str, Any]:
    """Get MITRE ATT&CK mitigations for a list of technique IDs.

    Returns recommended mitigations for each technique, useful for
    generating remediation guidance in security reports.
    """
    if not _HAS_MITRE:
        return {
            "backend_status": "unavailable",
            "error": "mitre_mapping not importable",
        }

    if not technique_ids:
        return {
            "backend_status": "unavailable",
            "error": "technique_ids list is required",
        }

    try:
        mapper = MitreAttackMapper()
        mitigations = mapper.get_mitigations(technique_ids)

        return {
            "backend_status": "real",
            "technique_ids": technique_ids,
            "mitigations": mitigations,
        }
    except Exception as e:
        logger.warning("get_mitre_mitigations failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_pe_entropy", args_schema=EntropyAnalyzeInput)
@standardize_tool_output
def analyze_pe_entropy(pe_file: str) -> Dict[str, Any]:
    """Analyze entropy in a PE file to detect packers, encryption, and obfuscation.

    Detects known packers (UPX, MPRESS, ASPack, Themida, VMProtect, Enigma, etc.),
    high-entropy sections, and encryption algorithm signatures.
    """
    if not _HAS_ENTROPY:
        return {
            "backend_status": "unavailable",
            "error": "anti_entropy_analysis not importable",
        }

    if not pe_file or not os.path.isfile(pe_file):
        return {
            "backend_status": "unavailable",
            "error": f"PE file not found: {pe_file}",
        }

    try:
        analyzer = EntropyAnalyzer()
        findings = analyzer.analyze(pe_file)

        return {
            "backend_status": "real",
            "pe_file": pe_file,
            "findings_count": len(findings),
            "findings": findings,
        }
    except Exception as e:
        logger.warning("analyze_pe_entropy failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("encrypt_file_storage", args_schema=StorageEncryptInput)
@standardize_tool_output
def encrypt_file_storage(
    input_path: str,
    output_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Encrypt a file using AES-256-GCM for secure storage.

    Uses PBKDF2 key derivation and AES-256-GCM authenticated encryption.
    Returns the encrypted file path and key metadata (never the key itself).
    """
    if not _HAS_STORAGE_ENC:
        return {
            "backend_status": "unavailable",
            "error": "storage_encryption not importable",
        }

    if not input_path or not os.path.isfile(input_path):
        return {
            "backend_status": "unavailable",
            "error": f"input file not found: {input_path}",
        }

    try:
        enc = StorageEncryption()
        result_path = enc.encrypt_file(input_path, output_path)

        return {
            "backend_status": "real",
            "input_path": input_path,
            "output_path": result_path,
            "key_id": enc.get_key_id(),
            "algorithm": "AES-256-GCM",
            "kdf": "PBKDF2",
        }
    except Exception as e:
        logger.warning("encrypt_file_storage failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("decrypt_file_storage", args_schema=StorageDecryptInput)
@standardize_tool_output
def decrypt_file_storage(
    input_path: str,
    output_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Decrypt a file that was encrypted with AES-256-GCM storage encryption.

    Requires the same key configuration that was used for encryption.
    """
    if not _HAS_STORAGE_ENC:
        return {
            "backend_status": "unavailable",
            "error": "storage_encryption not importable",
        }

    if not input_path or not os.path.isfile(input_path):
        return {
            "backend_status": "unavailable",
            "error": f"input file not found: {input_path}",
        }

    try:
        enc = StorageEncryption()
        result_path = enc.decrypt_file(input_path, output_path)

        return {
            "backend_status": "real",
            "input_path": input_path,
            "output_path": result_path,
        }
    except Exception as e:
        logger.warning("decrypt_file_storage failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
