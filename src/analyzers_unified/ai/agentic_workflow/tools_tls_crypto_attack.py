#!/usr/bin/env python3
"""
TLS/Crypto Attack Tools (Phase 15, M34)
=========================================

4 tools for TLS interception and cryptographic material extraction:
  - parse_tls_records: TLS record parsing + handshake analysis + cipher suite audit
  - generate_ssl_poc: SSL/TLS vulnerability PoC generation
  - test_ssl_bypass: SSL Pinning bypass testing (OkHttp/Flutter/custom)
  - extract_crypto_materials: Automated cryptographic material extraction + risk assessment

Backends:
  - TLSRecordParser + TLSHandshakeParser (core/protocol/tls_handshake_analyzer.py)
  - SSLPoCGenerator (core/poc_generator.py)
  - SSLBypassTester (core/poc_generator.py)
  - CryptoExtractionOrchestrator (ai/crypto_orchestrator.py)
"""

import asyncio
import json
import logging
import os
import re
import subprocess
import time
from typing import Any, Dict, List, Optional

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
    from src.analyzers_unified.core.protocol.tls_handshake_analyzer import (
        TLSHandshakeParser,
        TLSHandshakeSession,
        TLSRecordParser,
    )

    _HAS_TLS_PARSER = True
except Exception:
    _HAS_TLS_PARSER = False

try:
    from src.analyzers_unified.core.poc_generator import SSLBypassTester, SSLPoCGenerator

    _HAS_SSL_POC = True
except Exception:
    _HAS_SSL_POC = False

try:
    from src.analyzers_unified.ai.crypto_orchestrator import CryptoExtractionOrchestrator

    _HAS_CRYPTO_ORCH = True
except Exception:
    _HAS_CRYPTO_ORCH = False


# ===================================================================
# Input Schemas
# ===================================================================


class TLSParseInput(BaseModel):
    pcap_path: str = Field(default="", description="Path to PCAP file with TLS traffic")
    raw_data_hex: str = Field(default="", description="Raw TLS record data (hex-encoded)")
    extract_certificates: bool = Field(default=True, description="Extract and analyze certificates")
    check_weak_ciphers: bool = Field(default=True, description="Flag weak cipher suites")


class SSLPoCInput(BaseModel):
    rule_id: str = Field(
        description="Vulnerability rule ID (e.g., SSL_PINNING_BYPASS, WEAK_CIPHER, CERT_VALIDATION)"
    )
    finding_details: Dict[str, Any] = Field(
        default_factory=dict,
        description="Finding details: target_host, port, framework, vulnerability_type",
    )


class SSLBypassInput(BaseModel):
    binary_path: str = Field(description="Path to APK/binary for SSL bypass testing")
    bypass_techniques: List[str] = Field(
        default_factory=lambda: ["okhttp", "flutter", "webview", "custom_trustmanager"],
        description="Bypass techniques to test",
    )
    device_serial: str = Field(default="emulator-5554", description="Android device serial")


class CryptoExtractInput(BaseModel):
    binary_path: str = Field(description="Path to binary/APK for crypto material extraction")
    scan_types: List[str] = Field(
        default_factory=lambda: ["symmetric", "asymmetric", "hash", "kdf"],
        description="Crypto types: symmetric, asymmetric, hash, kdf, certificate",
    )
    validate_materials: bool = Field(default=True, description="Validate extracted materials")
    assess_risks: bool = Field(default=True, description="Risk assessment for found materials")


# ===================================================================
# Tool 1: TLS Record Parsing
# ===================================================================


@tool(args_schema=TLSParseInput)
@standardize_tool_output
def parse_tls_records(
    pcap_path: str = "",
    raw_data_hex: str = "",
    extract_certificates: bool = True,
    check_weak_ciphers: bool = True,
    state: Any = None,
) -> Dict[str, Any]:
    """Parse TLS records from PCAP or raw data. Analyzes handshake, cipher suites,
    certificates, and flags weak configurations (SSLv3, TLS 1.0/1.1, RC4, DES, etc.)."""
    start = time.time()
    results = {
        "tool": "parse_tls_records",
        "records_parsed": 0,
        "handshakes": [],
        "certificates": [],
        "weak_ciphers": [],
        "alerts": [],
        "backend_used": "none",
    }

    raw_bytes = None
    if raw_data_hex:
        try:
            raw_bytes = bytes.fromhex(raw_data_hex.replace(" ", "").replace(":", ""))
        except ValueError:
            results["error"] = "Invalid hex data"
            return json.dumps({"status": "error", "results": results}, indent=2)
    elif pcap_path and os.path.isfile(pcap_path):
        # Extract TLS records from PCAP via tshark
        try:
            cmd = ["tshark", "-r", pcap_path, "-Y", "tls", "-T", "json", "-c", "200"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if proc.returncode == 0 and proc.stdout:
                tls_data = json.loads(proc.stdout)
                results["records_parsed"] = len(tls_data)
                results["backend_used"] = "tshark"
                # Extract cipher suite and version info
                for pkt in tls_data[:50]:
                    layers = pkt.get("_source", {}).get("layers", {})
                    tls_layer = layers.get("tls", {})
                    if "tls.handshake.type" in tls_layer:
                        results["handshakes"].append(
                            {
                                "type": tls_layer.get("tls.handshake.type"),
                                "version": tls_layer.get("tls.handshake.version"),
                            }
                        )
        except FileNotFoundError:
            results["note"] = "tshark not available"
        except Exception as e:
            results["error"] = str(e)

    if raw_bytes and _HAS_TLS_PARSER:
        try:
            records = TLSRecordParser.parse_multiple_records(raw_bytes)
            results["backend_used"] = "TLSRecordParser"
            results["records_parsed"] = len(records)
            for rec in records:
                rec_info = {
                    "content_type": (
                        rec.content_type.name
                        if hasattr(rec.content_type, "name")
                        else str(rec.content_type)
                    ),
                    "version": str(rec.version) if hasattr(rec, "version") else "unknown",
                    "length": (
                        rec.length
                        if hasattr(rec, "length")
                        else len(rec.data)
                        if hasattr(rec, "data")
                        else 0
                    ),
                }
                results["handshakes"].append(rec_info)

            # Weak cipher check
            if check_weak_ciphers:
                weak_patterns = ["RC4", "DES", "MD5", "NULL", "EXPORT", "anon"]
                for rec in records:
                    data_str = str(rec)
                    for wp in weak_patterns:
                        if wp in data_str:
                            results["weak_ciphers"].append(wp)
                results["weak_ciphers"] = list(set(results["weak_ciphers"]))
        except Exception as e:
            logger.warning("TLSRecordParser failed: %s", e)
            results["error"] = str(e)

    if not raw_bytes and not pcap_path:
        # Check ArtifactRegistry for previous traffic captures
        prev = ArtifactRegistry.find("network_capture") or ArtifactRegistry.find("runtime_monitor")
        if prev and isinstance(prev, dict):
            results["note"] = "No direct input; found previous network capture artifact"
            results["artifact_reference"] = True

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("tls_analysis", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 2: SSL PoC Generation
# ===================================================================


@tool(args_schema=SSLPoCInput)
@standardize_tool_output
def generate_ssl_poc(
    rule_id: str,
    finding_details: Dict[str, Any] = None,
    state: Any = None,
) -> Dict[str, Any]:
    """Generate SSL/TLS vulnerability PoC scripts.
    Supports: SSL_PINNING_BYPASS, WEAK_CIPHER, CERT_VALIDATION, TLS_DOWNGRADE, etc."""
    start = time.time()
    results = {
        "tool": "generate_ssl_poc",
        "rule_id": rule_id,
        "poc_generated": False,
        "poc_code": "",
        "poc_type": "",
        "backend_used": "none",
    }

    if finding_details is None:
        finding_details = {}

    if _HAS_SSL_POC:
        try:
            generator = SSLPoCGenerator()
            supported = generator.get_supported_rules()
            results["supported_rules"] = supported

            poc = generator.generate_poc(rule_id, finding_details)
            if poc:
                results["backend_used"] = "SSLPoCGenerator"
                results["poc_generated"] = True
                results["poc_code"] = str(poc)[:5000]
                results["poc_type"] = getattr(poc, "poc_type", "script")
            else:
                results["note"] = f"Rule '{rule_id}' not supported or no PoC generated"
        except Exception as e:
            logger.warning("SSLPoCGenerator failed: %s", e)
            results["error"] = str(e)
    else:
        # Fallback: template-based PoC
        results["backend_used"] = "template_fallback"
        templates = {
            "SSL_PINNING_BYPASS": (
                "# Frida SSL Pinning Bypass\n"
                "Java.perform(function() {\n"
                "  var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');\n"
                "  TrustManagerImpl.verifyChain.implementation = function() {\n"
                "    return Java.use('java.util.ArrayList').$new();\n"
                "  };\n"
                "});\n"
            ),
            "WEAK_CIPHER": (
                "# OpenSSL weak cipher test\n"
                "import ssl, socket\n"
                "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n"
                "ctx.set_ciphers('RC4:DES:3DES')\n"
                "# If connection succeeds, weak ciphers accepted\n"
            ),
            "CERT_VALIDATION": (
                "# Certificate validation bypass test\n"
                "import ssl, socket\n"
                "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n"
                "ctx.check_hostname = False\n"
                "ctx.verify_mode = ssl.CERT_NONE\n"
            ),
        }
        if rule_id in templates:
            results["poc_generated"] = True
            results["poc_code"] = templates[rule_id]
            results["poc_type"] = "template"
        else:
            results["note"] = f"No template for rule '{rule_id}'"

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("ssl_poc", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 3: SSL Bypass Testing
# ===================================================================


@tool(args_schema=SSLBypassInput)
@standardize_tool_output
def test_ssl_bypass(
    binary_path: str,
    bypass_techniques: List[str] = None,
    device_serial: str = "emulator-5554",
    state: Any = None,
) -> Dict[str, Any]:
    """Test SSL Pinning bypass techniques against target APK.
    Covers OkHttp, Flutter, WebView, custom TrustManager, and network_security_config."""
    start = time.time()
    results = {
        "tool": "test_ssl_bypass",
        "binary_path": binary_path,
        "techniques_tested": [],
        "techniques_successful": [],
        "techniques_failed": [],
        "pinning_detected": False,
        "pinning_methods": [],
        "backend_used": "none",
    }

    if bypass_techniques is None:
        bypass_techniques = ["okhttp", "flutter", "webview", "custom_trustmanager"]

    if _HAS_SSL_POC:
        try:
            tester = SSLBypassTester()
            # Use SSLBypassTester for each technique
            for tech in bypass_techniques:
                finding = {
                    "bypass_technique": tech,
                    "binary_path": binary_path,
                    "device": device_serial,
                }
                poc = tester.generate_poc(f"SSL_BYPASS_{tech.upper()}", finding)
                if poc:
                    results["techniques_tested"].append(tech)
                    results["techniques_successful"].append(tech)
                else:
                    results["techniques_tested"].append(tech)
                    results["techniques_failed"].append(tech)
            results["backend_used"] = "SSLBypassTester"
        except Exception as e:
            logger.warning("SSLBypassTester failed: %s", e)
            results["error"] = str(e)

    if results["backend_used"] == "none":
        # Fallback: static analysis for pinning patterns
        results["backend_used"] = "static_pattern_scan"
        try:
            # Check for pinning indicators in APK
            if binary_path.endswith(".apk"):
                cmd = ["aapt", "dump", "xmltree", binary_path, "AndroidManifest.xml"]
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                manifest = proc.stdout

                # network_security_config detection
                if "network_security_config" in manifest or "networkSecurityConfig" in manifest:
                    results["pinning_detected"] = True
                    results["pinning_methods"].append("network_security_config")

            # String scan for pinning libraries
            cmd2 = ["strings", binary_path]
            proc2 = subprocess.run(cmd2, capture_output=True, text=True, timeout=30)
            strings_out = proc2.stdout

            pinning_libs = {
                "okhttp3.CertificatePinner": "okhttp",
                "TrustManagerFactory": "custom_trustmanager",
                "ssl_pinning": "generic_pinning",
                "flutter_secure": "flutter",
                "io.flutter": "flutter",
            }
            for pattern, method in pinning_libs.items():
                if pattern in strings_out:
                    results["pinning_detected"] = True
                    if method not in results["pinning_methods"]:
                        results["pinning_methods"].append(method)

            for tech in bypass_techniques:
                results["techniques_tested"].append(tech)
                if tech in results["pinning_methods"]:
                    results["techniques_successful"].append(tech)
                    results["note"] = "Static detection only; runtime bypass not tested"
        except Exception as e:
            results["error"] = str(e)

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("ssl_bypass_test", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 4: Crypto Material Extraction
# ===================================================================


@tool(args_schema=CryptoExtractInput)
@standardize_tool_output
def extract_crypto_materials_tls(
    binary_path: str,
    scan_types: List[str] = None,
    validate_materials: bool = True,
    assess_risks: bool = True,
    state: Any = None,
) -> Dict[str, Any]:
    """Extract cryptographic materials from binary/APK: keys, IVs, salts, certificates.
    Uses CryptoExtractionOrchestrator with triple-check validation and risk assessment."""
    start = time.time()
    results = {
        "tool": "extract_crypto_materials_tls",
        "binary_path": binary_path,
        "materials_found": 0,
        "materials": [],
        "risk_assessment": {},
        "weak_algorithms": [],
        "backend_used": "none",
    }

    if scan_types is None:
        scan_types = ["symmetric", "asymmetric", "hash", "kdf"]

    if _HAS_CRYPTO_ORCH:
        try:
            orchestrator = CryptoExtractionOrchestrator()
            loop = asyncio.new_event_loop()
            try:
                analysis = loop.run_until_complete(
                    asyncio.wait_for(
                        orchestrator.analyze(binary_path),
                        timeout=120,
                    )
                )
            finally:
                loop.close()

            results["backend_used"] = "CryptoExtractionOrchestrator"
            if analysis:
                if hasattr(analysis, "to_dict"):
                    data = analysis.to_dict()
                elif isinstance(analysis, dict):
                    data = analysis
                else:
                    data = {"raw": str(analysis)[:3000]}

                results["materials"] = data.get("materials", [])[:50]
                results["materials_found"] = len(results["materials"])
                results["risk_assessment"] = data.get("risk_assessment", {})
                results["weak_algorithms"] = data.get("weak_algorithms", [])
                results["stats"] = data.get("stats", {})
        except TimeoutError:
            results["error"] = "Crypto extraction timed out"
        except Exception as e:
            logger.warning("CryptoExtractionOrchestrator failed: %s", e)
            results["error"] = str(e)

    if results["backend_used"] == "none" or results["materials_found"] == 0:
        # Fallback: rabin2 + string scan for crypto constants
        prev_backend = results["backend_used"]
        results["backend_used"] = (
            f"{prev_backend}+rabin2_fallback" if prev_backend != "none" else "rabin2_fallback"
        )
        try:
            # rabin2 strings scan for crypto patterns
            cmd = ["rabin2", "-zz", binary_path]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            strings_output = proc.stdout

            crypto_patterns = {
                "AES": r"(?i)\bAES[/-]?(128|192|256|ECB|CBC|GCM|CTR)\b",
                "RSA": r"(?i)\bRSA[/-]?(1024|2048|4096|OAEP|PKCS)\b",
                "DES": r"(?i)\b(3DES|DESede|DES[/-]ECB)\b",
                "MD5": r"(?i)\bMD5\b",
                "SHA1": r"(?i)\bSHA-?1\b",
                "RC4": r"(?i)\bRC4\b",
                "hardcoded_key": r"(?i)(secret.?key|api.?key|private.?key|encryption.?key)\s*[:=]",
                "base64_key": r"[A-Za-z0-9+/]{32,}={0,2}",
            }

            weak_algos = {"DES", "MD5", "SHA1", "RC4"}
            for algo_name, pattern in crypto_patterns.items():
                matches = re.findall(pattern, strings_output)
                if matches:
                    results["materials"].append(
                        {
                            "type": algo_name,
                            "occurrences": len(matches),
                            "samples": matches[:5],
                        }
                    )
                    if algo_name in weak_algos:
                        results["weak_algorithms"].append(algo_name)

            results["materials_found"] = len(results["materials"])
        except Exception as e:
            results["fallback_error"] = str(e)

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("crypto_materials", results)
    return json.dumps(results, indent=2)
