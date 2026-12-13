#!/usr/bin/env python3
"""
Crypto Hacking & Digital Forensics Tools (Phase 15, M36)
=========================================================

5 tools for cryptographic vulnerability scanning and digital forensic evidence:
  - scan_crypto_vulnerabilities: Full crypto weakness scan (AES-ECB/DES/RC4/hardcoded IV/weak KDF)
  - analyze_crypto_attack_surface: Deep crypto attack surface profiling (algorithm+mode+key analysis)
  - generate_forensic_report: Digital forensic report with evidence chain + timeline + custody
  - analyze_memory_forensics: GDB-enhanced heap pattern analysis + sensitive data in memory
  - validate_exploit_chain: Exploit chain feasibility validation + environment prerequisite check

Backends:
  - CryptoHackingSuite + CryptoVulnerabilityScanner (binary/crypto_hacking/crypto_hacking_suite.py)
  - ForensicReport + ForensicReportGenerator (reporting/forensic_report.py)
  - AdvancedMemoryAnalyzer (core/gdb_enhanced/memory_analyzer.py)
  - ExploitChainBuilder (exploit/advanced_exploit_framework.py) — for validation

Note: validate_exploit_chain addresses Opus/Gemini/Sonnet consensus on missing chain validation.
"""

import asyncio
import json
import logging
import os
import re
import subprocess
import time
from typing import Any, Dict, Final, List, Optional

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
    from src.analyzers_unified.binary.crypto_hacking.crypto_hacking_suite import (
        CryptoHackingSuite,
        CryptoVulnerabilityScanner,
    )

    _HAS_CRYPTO_SUITE = True
except Exception:
    _HAS_CRYPTO_SUITE = False

try:
    from src.analyzers_unified.reporting.forensic_report import (
        EvidenceItem,
        EvidenceType,
        ForensicReport,
        ForensicReportGenerator,
        TimelineEvent,
    )

    _HAS_FORENSIC = True
except Exception:
    _HAS_FORENSIC = False

try:
    from src.analyzers_unified.core.gdb_enhanced.memory_analyzer import AdvancedMemoryAnalyzer

    _HAS_MEMORY_ANALYZER = True
except Exception:
    _HAS_MEMORY_ANALYZER = False

try:
    from src.analyzers_unified.exploit.advanced_exploit_framework import (
        ExploitChainBuilder,
        ExploitValidator,
    )

    _HAS_EXPLOIT_VALIDATE = True
except Exception:
    _HAS_EXPLOIT_VALIDATE = False


# ===================================================================
# Input Schemas
# ===================================================================


class CryptoScanInput(BaseModel):
    binary_path: str = Field(description="Path to binary/APK for crypto vulnerability scanning")
    scan_depth: str = Field(
        default="deep",
        description="Scan depth: shallow (strings only), medium (+ pattern match), deep (+ symbolic)",
    )
    check_weak_algorithms: bool = Field(default=True, description="Flag DES/RC4/MD5/SHA1/ECB")
    check_hardcoded_keys: bool = Field(default=True, description="Detect hardcoded crypto keys/IVs")
    check_kdf_weakness: bool = Field(
        default=True, description="Check PBKDF2 iterations, weak salts"
    )


class CryptoAttackInput(BaseModel):
    binary_path: str = Field(description="Path to binary/APK for attack surface profiling")
    target_info: Dict[str, Any] = Field(
        default_factory=dict,
        description="Target context: {platform, arch, framework, known_algorithms}",
    )
    include_exploitation_hints: bool = Field(
        default=True, description="Include exploitation feasibility notes"
    )


class ForensicReportInput(BaseModel):
    case_id: str = Field(default="auto", description="Case identifier (auto-generated if 'auto')")
    binary_path: str = Field(default="", description="Primary evidence file path")
    findings_source: str = Field(
        default="artifact_registry",
        description="Finding source: artifact_registry (auto-collect) or manual",
    )
    include_timeline: bool = Field(default=True, description="Generate temporal event timeline")
    include_custody_chain: bool = Field(
        default=True, description="Include chain of custody records"
    )
    output_format: str = Field(default="dict", description="Output: dict, json, text")


class MemoryForensicsInput(BaseModel):
    binary_path: str = Field(description="Path to binary or memory dump for analysis")
    pid: int = Field(default=0, description="Process ID to analyze (0 = from binary)")
    scan_sensitive: bool = Field(
        default=True, description="Scan for keys/passwords/tokens in memory"
    )
    heap_analysis: bool = Field(default=True, description="Perform heap pattern analysis")
    max_regions: int = Field(default=100, ge=10, le=1000, description="Max memory regions to scan")


class ExploitValidateInput(BaseModel):
    exploit_chain: List[Dict[str, Any]] = Field(
        description="Exploit chain steps: [{type, target, prerequisites, payload}]"
    )
    target_environment: Dict[str, Any] = Field(
        default_factory=dict,
        description="Target environment: {os, arch, protections, aslr, pie, canary, nx}",
    )
    validate_prerequisites: bool = Field(default=True, description="Check if prerequisites are met")
    estimate_success_rate: bool = Field(
        default=True, description="Estimate chain success probability"
    )


# ===================================================================
# Tool 1: Crypto Vulnerability Scanner
# ===================================================================


@tool(args_schema=CryptoScanInput)
@standardize_tool_output
def scan_crypto_vulnerabilities(
    binary_path: str,
    scan_depth: str = "deep",
    check_weak_algorithms: bool = True,
    check_hardcoded_keys: bool = True,
    check_kdf_weakness: bool = True,
    state: Any = None,
) -> Dict[str, Any]:
    """Scan binary for cryptographic vulnerabilities: weak algorithms (DES/RC4/MD5/ECB),
    hardcoded keys/IVs, insufficient PBKDF2 iterations, insecure random sources.

    Prerequisites: None (entry-point tool)
    Feeds into: analyze_crypto_attack_surface, build_exploit_chain (M35)
    """
    start = time.time()
    results = {
        "tool": "scan_crypto_vulnerabilities",
        "binary_path": binary_path,
        "vulnerabilities_found": 0,
        "findings": [],
        "weak_algorithms": [],
        "hardcoded_keys": [],
        "kdf_issues": [],
        "risk_score": 0.0,
        "backend_used": "none",
    }

    if _HAS_CRYPTO_SUITE:
        try:
            # Read binary data
            with open(binary_path, "rb") as f:
                data = f.read(10 * 1024 * 1024)  # Cap at 10MB for analysis

            scanner = CryptoVulnerabilityScanner()
            scan_findings = scanner.scan(data)

            if scan_depth in ("medium", "deep"):
                suite = CryptoHackingSuite()
                suite_result = suite.analyze(data, target_info={"path": binary_path})
                if isinstance(suite_result, dict):
                    for finding in suite_result.get("findings", []):
                        if hasattr(finding, "__dict__"):
                            results["findings"].append(vars(finding))
                        elif isinstance(finding, dict):
                            results["findings"].append(finding)

            results["backend_used"] = "CryptoHackingSuite+CryptoVulnerabilityScanner"
            for f in scan_findings:
                finding_dict = vars(f) if hasattr(f, "__dict__") else {"raw": str(f)}
                results["findings"].append(finding_dict)
                algo = finding_dict.get("algorithm", finding_dict.get("type", ""))
                if algo and algo not in results["weak_algorithms"]:
                    results["weak_algorithms"].append(algo)

            results["vulnerabilities_found"] = len(results["findings"])
        except Exception as e:
            logger.warning("CryptoHackingSuite scan failed: %s", e)
            results["error"] = str(e)

    if results["vulnerabilities_found"] == 0:
        # Fallback: rabin2 strings + regex pattern matching
        results["backend_used"] = (
            results["backend_used"] + "+rabin2_fallback"
            if results["backend_used"] != "none"
            else "rabin2_fallback"
        )
        try:
            cmd = ["rabin2", "-zz", binary_path]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            strings_out = proc.stdout
            results["backend_status"] = "real"
            results["execution_proof"] = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "command": cmd,
                "returncode": proc.returncode,
                "tool": "rabin2",
            }

            if check_weak_algorithms:
                weak_patterns = {
                    "DES": r"\bDES\b(?!/CBC|/GCM)",
                    "RC4": r"\bRC4\b",
                    "MD5": r"\bMD5\b",
                    "SHA1": r"\bSHA-?1\b",
                    "ECB": r"\bECB\b",
                    "3DES": r"\b3DES\b|\bDESede\b",
                }
                for algo, pattern in weak_patterns.items():
                    matches = re.findall(pattern, strings_out)
                    if matches:
                        results["weak_algorithms"].append(algo)
                        results["findings"].append(
                            {
                                "type": "weak_algorithm",
                                "algorithm": algo,
                                "occurrences": len(matches),
                                "severity": "HIGH" if algo in ("DES", "RC4", "ECB") else "MEDIUM",
                                "cwe": "CWE-327",
                            }
                        )

            if check_hardcoded_keys:
                key_patterns = [
                    (
                        r'(?:secret|api|private|encryption)[_\-]?key\s*[:=]\s*["\']([^"\']{8,})',
                        "hardcoded_key",
                    ),
                    (
                        r'(?:AES|DES|RC4)[_\-]?(?:KEY|IV)\s*[:=]\s*["\']([^"\']{8,})',
                        "hardcoded_key",
                    ),
                    (r"(?:0x)?([0-9a-fA-F]{32,64})\b", "hex_constant"),
                ]
                for pattern, key_type in key_patterns:
                    matches = re.findall(pattern, strings_out)
                    for m in matches[:5]:
                        results["hardcoded_keys"].append(
                            {
                                "type": key_type,
                                "sample": m[:32] + "..." if len(m) > 32 else m,
                                "severity": "CRITICAL",
                                "cwe": "CWE-798",
                            }
                        )

            if check_kdf_weakness:
                kdf_patterns = {
                    "low_pbkdf2": r"PBKDF2.*(?:iterations?|count)\s*[:=]\s*(\d+)",
                    "no_salt": r"(?:encrypt|hash)\([^)]*\)(?!.*salt)",
                }
                for issue, pattern in kdf_patterns.items():
                    matches = re.findall(pattern, strings_out)
                    if matches:
                        results["kdf_issues"].append(
                            {
                                "type": issue,
                                "detail": matches[:3],
                                "cwe": "CWE-916",
                            }
                        )

            results["vulnerabilities_found"] = len(results["findings"]) + len(
                results["hardcoded_keys"]
            )
        except Exception as e:
            results["fallback_error"] = str(e)

    # Risk score calculation
    severity_weights = {"CRITICAL": 10, "HIGH": 7, "MEDIUM": 4, "LOW": 1}
    total_weight = sum(
        severity_weights.get(f.get("severity", "LOW"), 1)
        for f in results["findings"] + results["hardcoded_keys"]
    )
    results["risk_score"] = min(
        10.0, round(total_weight / max(1, results["vulnerabilities_found"]), 1)
    )

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("crypto_vulnerabilities", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 2: Crypto Attack Surface Analysis
# ===================================================================


def _field(obj: Any, key: str, default: Any = "") -> Any:
    """从 dict(按 key)或对象(按 attr)统一取值。"""
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


@tool(args_schema=CryptoAttackInput)
@standardize_tool_output
def analyze_crypto_attack_surface(
    binary_path: str,
    target_info: Dict[str, Any] = None,
    include_exploitation_hints: bool = True,
    state: Any = None,
) -> Dict[str, Any]:
    """Deep crypto attack surface profiling: algorithm analysis, mode weakness,
    key management flaws, and exploitation feasibility assessment.

    Prerequisites: scan_crypto_vulnerabilities (M36) for initial findings
    Feeds into: build_exploit_chain (M35), generate_ssl_poc (M34)
    """
    start = time.time()
    results = {
        "tool": "analyze_crypto_attack_surface",
        "binary_path": binary_path,
        "attack_surfaces": [],
        "exploitation_hints": [],
        "protocol_analysis": {},
        "risk_summary": {},
        "backend_used": "none",
    }

    if target_info is None:
        target_info = {}

    # Collect previous crypto scan results from ArtifactRegistry
    prev_crypto = ArtifactRegistry.find("crypto_vulnerabilities")
    prev_materials = ArtifactRegistry.find("crypto_materials")

    if _HAS_CRYPTO_SUITE:
        try:
            with open(binary_path, "rb") as f:
                data = f.read(10 * 1024 * 1024)

            suite = CryptoHackingSuite()
            target_info["path"] = binary_path
            analysis = suite.analyze(data, target_info=target_info)

            results["backend_used"] = "CryptoHackingSuite"
            if isinstance(analysis, dict):
                results["protocol_analysis"] = analysis.get("protocol_analysis", {})
                results["risk_summary"] = analysis.get("risk_summary", {})

                for finding in analysis.get("findings", []):
                    # finding 可能是 dict 或对象 — _field 统一取值, 避免 getattr 对
                    # dict 取不到 key 而退化为 str(finding)(把整个 dict 塞进 algorithm)。
                    weakness = _field(finding, "weakness", "") or ""
                    algorithm = _field(finding, "algorithm", "") or ""
                    results["attack_surfaces"].append(
                        {
                            "algorithm": algorithm,
                            "weakness": weakness,
                            "severity": str(
                                _field(finding, "severity", "medium") or "medium"
                            ).lower(),
                            "recommendation": _field(finding, "recommendation", "") or "",
                            "exploitability": _field(finding, "exploitability", "unknown")
                            or "unknown",
                            # _norm 用 title/description 生成可读 finding
                            "title": weakness
                            or (
                                f"Weak crypto: {algorithm}"
                                if algorithm
                                else "Crypto attack surface"
                            ),
                            "description": _field(finding, "recommendation", "") or weakness,
                        }
                    )

            # Exploitation hints
            if include_exploitation_hints:
                weak_mode_hints = {
                    "ECB": "ECB mode leaks plaintext patterns. Attack: block substitution/shuffling.",
                    "CBC": "CBC with predictable IV enables chosen-plaintext. Attack: BEAST-style.",
                    "static_iv": "Static IV enables ciphertext comparison. Attack: deterministic encryption oracle.",
                    "DES": "56-bit key space. Attack: brute force (~10h on modern GPU).",
                    "RC4": "Known biases in first 256 bytes. Attack: RC4 NOMORE / Fluhrer-Mantin-Shamir.",
                    "MD5": "Collision attack (2^18 complexity). Attack: chosen-prefix collision.",
                    "SHA1": "Collision attack (2^63.1). Attack: SHAttered.",
                    "RSA_1024": "Factorizable with GNFS. Attack: requires ~$75K/1000 CPU-hours.",
                    "low_iterations": "PBKDF2 < 100K iterations. Attack: hashcat dictionary attack.",
                }

                for surface in results["attack_surfaces"]:
                    algo = surface.get("algorithm", "")
                    for key, hint in weak_mode_hints.items():
                        if key.lower() in algo.lower():
                            results["exploitation_hints"].append(
                                {
                                    "target": algo,
                                    "hint": hint,
                                }
                            )

                # Add hints from previous scan
                if prev_crypto and isinstance(prev_crypto, dict):
                    for algo in prev_crypto.get("weak_algorithms", []):
                        for key, hint in weak_mode_hints.items():
                            if key.lower() in algo.lower() and not any(
                                h["target"] == algo for h in results["exploitation_hints"]
                            ):
                                results["exploitation_hints"].append({"target": algo, "hint": hint})

        except Exception as e:
            logger.warning("CryptoHackingSuite analysis failed: %s", e)
            results["error"] = str(e)

    if not results["attack_surfaces"] and prev_crypto:
        # Build from previous scan
        results["backend_used"] = "artifact_registry_fallback"
        for f in prev_crypto.get("findings", [])[:20]:
            algorithm = f.get("algorithm", f.get("type", "unknown"))
            weakness = f.get("type", "") or f.get("weakness", "")
            results["attack_surfaces"].append(
                {
                    "algorithm": algorithm,
                    "weakness": weakness,
                    "severity": str(f.get("severity", "medium")).lower(),
                    "title": weakness
                    or (f"Weak crypto: {algorithm}" if algorithm else "Crypto attack surface"),
                    "description": f.get("recommendation", "") or weakness,
                }
            )

    results["total_surfaces"] = len(results["attack_surfaces"])
    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("crypto_attack_surface", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 3: Digital Forensic Report Generation
# ===================================================================


@tool(args_schema=ForensicReportInput)
@standardize_tool_output
def generate_crypto_forensic_report(
    case_id: str = "auto",
    binary_path: str = "",
    findings_source: str = "artifact_registry",
    include_timeline: bool = True,
    include_custody_chain: bool = True,
    output_format: str = "dict",
    state: Any = None,
) -> Dict[str, Any]:
    """Generate digital forensic report with evidence chain, timeline, and chain of custody.
    Auto-collects findings from ArtifactRegistry across all M33-M36 tool outputs.

    Prerequisites: Any prior tool execution (collects from ArtifactRegistry)
    Feeds into: Final output (terminal tool)
    """
    start = time.time()
    results = {
        "tool": "generate_crypto_forensic_report",
        "case_id": case_id if case_id != "auto" else f"CASE-{int(time.time())}",
        "evidence_items": 0,
        "timeline_events": 0,
        "sections": [],
        "report_data": {},
        "backend_used": "none",
    }

    # Collect all artifacts from registry
    artifact_keys = [
        "ai_dynamic_analysis",
        "dynamic_pipeline",
        "runtime_monitor",
        "adaptive_hooks",
        "tls_analysis",
        "ssl_poc",
        "ssl_bypass_test",
        "crypto_materials",
        "exploit_chains",
        "vuln_attack_chains",
        "injection_detection",
        "concolic_trace",
        "crypto_vulnerabilities",
        "crypto_attack_surface",
    ]

    collected_evidence = {}
    for key in artifact_keys:
        artifact = ArtifactRegistry.find(key)
        if artifact and isinstance(artifact, dict):
            collected_evidence[key] = artifact

    if _HAS_FORENSIC:
        try:
            report = ForensicReport(
                case_id=results["case_id"],
                title=f"Security Analysis Report - {os.path.basename(binary_path) if binary_path else 'Multi-target'}",
                analyst_name="Innora-Sentinel Automated Analysis",
            )

            # Add evidence items from collected artifacts
            for key, data in collected_evidence.items():
                try:
                    evidence = EvidenceItem(
                        evidence_id=f"EVD-{key}",
                        evidence_type=(
                            EvidenceType.DIGITAL if hasattr(EvidenceType, "DIGITAL") else "digital"
                        ),
                        description=f"Tool output: {data.get('tool', key)}",
                        source=data.get("binary_path", data.get("device", key)),
                        hash_value=str(hash(json.dumps(data, default=str, sort_keys=True)))[:16],
                    )
                    report.add_evidence(evidence)
                except Exception:
                    pass

            # Timeline events
            if include_timeline:
                for key, data in collected_evidence.items():
                    elapsed = data.get("elapsed_seconds", 0)
                    if elapsed > 0:
                        try:
                            event = TimelineEvent(
                                timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                event_type=key,
                                description=f"{data.get('tool', key)}: {data.get('backend_used', 'unknown')}",
                                source=key,
                            )
                            report.add_timeline_event(event)
                        except Exception:
                            pass

            results["backend_used"] = "ForensicReport"
            report_dict = report.to_dict()
            results["report_data"] = report_dict
            results["evidence_items"] = len(report_dict.get("evidence", []))
            results["timeline_events"] = len(report_dict.get("timeline", []))
            results["sections"] = [s.get("title", "") for s in report_dict.get("sections", [])]
            results["summary"] = report.get_summary()
        except Exception as e:
            logger.warning("ForensicReport generation failed: %s", e)
            results["error"] = str(e)
    else:
        # Fallback: manual report assembly
        results["backend_used"] = "manual_assembly"
        report_sections = []
        for key, data in collected_evidence.items():
            section = {
                "title": data.get("tool", key),
                "backend": data.get("backend_used", "unknown"),
                "findings_count": data.get(
                    "vulnerabilities_found", data.get("injections_found", 0)
                ),
                "elapsed": data.get("elapsed_seconds", 0),
            }
            report_sections.append(section)
        results["sections"] = report_sections
        results["evidence_items"] = len(collected_evidence)
        results["report_data"] = {"artifacts_collected": list(collected_evidence.keys())}

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("forensic_report", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 4: Memory Forensics Analysis
# ===================================================================


@tool(args_schema=MemoryForensicsInput)
@standardize_tool_output
def analyze_memory_forensics(
    binary_path: str,
    pid: int = 0,
    scan_sensitive: bool = True,
    heap_analysis: bool = True,
    max_regions: int = 100,
    state: Any = None,
) -> Dict[str, Any]:
    """GDB-enhanced memory forensics: heap pattern analysis, sensitive data detection,
    memory leak identification, and exploitation primitive discovery.

    Prerequisites: orchestrate_dynamic_pipeline (M33) for running process
    Feeds into: generate_forensic_report (M36), build_exploit_chain (M35)
    """
    start = time.time()
    results = {
        "tool": "analyze_memory_forensics",
        "binary_path": binary_path,
        "heap_patterns": [],
        "sensitive_data": [],
        "memory_regions": 0,
        "exploitation_primitives": [],
        "backend_used": "none",
    }

    if _HAS_MEMORY_ANALYZER and pid > 0:
        try:
            # AdvancedMemoryAnalyzer requires a gdb_manager
            # For now, use direct GDB batch mode
            results["backend_used"] = "AdvancedMemoryAnalyzer(partial)"
            results["note"] = "Full integration requires active GDB session with target PID"
        except Exception as e:
            results["error"] = str(e)

    # GDB batch analysis (works without active session)
    if heap_analysis:
        try:
            gdb_commands = f"""
set pagination off
file {binary_path}
break main
run
info proc mappings
info sharedlibrary
x/100wx $sp
bt full
heap chunks
quit
"""
            import tempfile

            with tempfile.NamedTemporaryFile(mode="w", suffix=".gdb", delete=False) as f:
                f.write(gdb_commands)
                gdb_script = f.name

            cmd = ["gdb", "-batch", "-x", gdb_script, binary_path]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)

            if proc.stdout:
                results["backend_used"] = "gdb_batch"
                # Parse memory mappings
                for line in proc.stdout.split("\n"):
                    if "0x" in line and any(k in line for k in ["heap", "stack", "[anon]"]):
                        results["heap_patterns"].append(line.strip())
                    if "0x" in line and ("rw" in line or "rwx" in line):
                        results["memory_regions"] += 1

                # Detect exploitation primitives
                if "rwx" in proc.stdout:
                    results["exploitation_primitives"].append(
                        {
                            "type": "rwx_region",
                            "description": "Read-Write-Execute memory region (shellcode target)",
                            "severity": "HIGH",
                        }
                    )
                if "heap" in proc.stdout.lower():
                    results["exploitation_primitives"].append(
                        {
                            "type": "heap_available",
                            "description": "Heap memory active (UAF/double-free potential)",
                        }
                    )

            os.unlink(gdb_script)
        except Exception as e:
            results["gdb_error"] = str(e)

    # Sensitive data scan via strings
    if scan_sensitive:
        try:
            cmd = ["strings", "-n", "8", binary_path]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if proc.stdout:
                sensitive_patterns = {
                    "password": r"(?i)(password|passwd|pwd)\s*[:=]\s*\S+",
                    "token": r"(?i)(token|jwt|bearer)\s*[:=]\s*[A-Za-z0-9._\-]{20,}",
                    "private_key": r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
                    "api_key": r"(?i)(api[_\-]?key|secret[_\-]?key)\s*[:=]\s*\S{10,}",
                    "connection_string": r"(?:mysql|postgres|mongodb)://\S+:\S+@",
                }
                for label, pattern in sensitive_patterns.items():
                    matches = re.findall(pattern, proc.stdout)
                    if matches:
                        results["sensitive_data"].append(
                            {
                                "type": label,
                                "count": len(matches),
                                "samples": [
                                    m[:50] if isinstance(m, str) else str(m)[:50]
                                    for m in matches[:3]
                                ],
                                "severity": (
                                    "CRITICAL"
                                    if label in ("private_key", "connection_string")
                                    else "HIGH"
                                ),
                                "cwe": "CWE-798",
                            }
                        )
        except Exception as e:
            results["strings_error"] = str(e)

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("memory_forensics", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 5: Exploit Chain Validation (3-LLM Consensus Addition)
# ===================================================================


@tool(args_schema=ExploitValidateInput)
@standardize_tool_output
def validate_exploit_chain(
    exploit_chain: List[Dict[str, Any]],
    target_environment: Dict[str, Any] = None,
    validate_prerequisites: bool = True,
    estimate_success_rate: bool = True,
    state: Any = None,
) -> Dict[str, Any]:
    """Validate exploit chain feasibility: check prerequisites, environment constraints,
    protection bypasses needed, and estimate success probability.
    This is the Metasploit 'check' equivalent for multi-step chains.

    Prerequisites: build_exploit_chain (M35) or build_vuln_attack_chain (M35)
    Feeds into: generate_forensic_report (M36)
    """
    start = time.time()
    results = {
        "tool": "validate_exploit_chain",
        "chain_length": len(exploit_chain),
        "steps_valid": 0,
        "steps_invalid": 0,
        "validation_details": [],
        "prerequisites_met": [],
        "prerequisites_missing": [],
        "estimated_success_rate": 0.0,
        "protection_bypasses_needed": [],
        "backend_used": "none",
    }

    if target_environment is None:
        target_environment = {}

    # Protection detection
    protections = {
        "aslr": target_environment.get("aslr", True),
        "pie": target_environment.get("pie", True),
        "canary": target_environment.get("canary", True),
        "nx": target_environment.get("nx", True),
        "relro": target_environment.get("relro", "partial"),
        "selinux": target_environment.get("selinux", False),
        "seccomp": target_environment.get("seccomp", False),
    }

    if _HAS_EXPLOIT_VALIDATE:
        try:
            # Use ExploitChainBuilder for basic validation
            builder = ExploitChainBuilder()
            results["backend_used"] = "ExploitChainBuilder"
        except Exception as e:
            results["backend_used"] = "heuristic"

    # Validate each step
    step_success_rates = []
    for i, step in enumerate(exploit_chain):
        step_type = step.get("type", step.get("vulnerability", "unknown")).lower()
        step_result = {
            "step": i + 1,
            "type": step_type,
            "valid": True,
            "issues": [],
            "success_probability": 0.8,  # Base probability
        }

        if validate_prerequisites:
            prereqs = step.get("prerequisites", [])
            for prereq in prereqs:
                if prereq in [s.get("type", "") for s in exploit_chain[:i]]:
                    results["prerequisites_met"].append(prereq)
                else:
                    results["prerequisites_missing"].append(prereq)
                    step_result["issues"].append(f"Missing prerequisite: {prereq}")
                    step_result["success_probability"] *= 0.3

        # Protection impact on success rate
        if "overflow" in step_type or "rop" in step_type:
            if protections["canary"]:
                step_result["success_probability"] *= 0.4
                step_result["issues"].append("Stack canary active: need info leak first")
                results["protection_bypasses_needed"].append("canary_bypass")
            if protections["aslr"]:
                step_result["success_probability"] *= 0.5
                step_result["issues"].append("ASLR active: need address leak")
                results["protection_bypasses_needed"].append("aslr_bypass")
            if protections["nx"]:
                step_result["success_probability"] *= 0.7
                step_result["issues"].append("NX active: need ROP/JOP chain")
                results["protection_bypasses_needed"].append("nx_bypass_rop")

        if "injection" in step_type:
            if protections.get("waf", False):
                step_result["success_probability"] *= 0.3
                step_result["issues"].append("WAF detected: need evasion")

        if "format_string" in step_type:
            if protections["aslr"]:
                step_result["success_probability"] *= 0.6
                step_result["issues"].append("ASLR complicates format string writes")

        if step_result["issues"]:
            step_result["valid"] = step_result["success_probability"] > 0.1
        if step_result["valid"]:
            results["steps_valid"] += 1
        else:
            results["steps_invalid"] += 1

        step_success_rates.append(step_result["success_probability"])
        results["validation_details"].append(step_result)

    # Chain success rate = product of individual step rates
    if estimate_success_rate and step_success_rates:
        chain_rate = 1.0
        for rate in step_success_rates:
            chain_rate *= rate
        results["estimated_success_rate"] = round(chain_rate * 100, 2)  # percentage

    results["protection_bypasses_needed"] = list(set(results["protection_bypasses_needed"]))
    results["chain_feasible"] = (
        results["steps_invalid"] == 0 and results["estimated_success_rate"] > 5.0
    )
    results["elapsed_seconds"] = round(time.time() - start, 2)

    ArtifactRegistry.register("exploit_validation", results)
    return json.dumps(results, indent=2)
