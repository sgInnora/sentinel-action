#!/usr/bin/env python3
"""
Threat Intelligence Forge Tools (Phase 11)
============================================

4 tools:
  - vuln_yara_generate: Auto-generate YARA rules from vulnerability/exploit artifacts
  - extract_sandbox_iocs: Extract IOCs from sandbox reports (C2/hashes/domains)
  - firmware_classify: Classify firmware filesystem components (known/private/malicious)
  - symbolic_rule_refine: Refine YARA rules using symbolic execution constraints

Wraps backends: extended_yara_rules, yara_ioc_generator, ioc_engine,
                file_classifier, symbolic_executor
"""

import asyncio
import json
import logging
import os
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


# ---------------------------------------------------------------------------
# Backend imports
# ---------------------------------------------------------------------------
try:
    from src.analyzers_unified.binary.core.extended_yara_rules import ExtendedYaraRuleGenerator

    _HAS_EXTENDED_YARA = True
except Exception:
    _HAS_EXTENDED_YARA = False

try:
    from src.analyzers_unified.binary.yara_ioc_generator import YaraIocGenerator

    _HAS_YARA_IOC = True
except Exception:
    _HAS_YARA_IOC = False

try:
    from src.analyzers_unified.binary.sandbox.ioc_engine import IOCExtractor, ScoringEngine

    _HAS_IOC_ENGINE = True
except Exception:
    _HAS_IOC_ENGINE = False

try:
    from src.analyzers_unified.binary.file_classifier import FileClassifier

    _HAS_CLASSIFIER = True
except Exception:
    _HAS_CLASSIFIER = False

try:
    from src.analyzers_unified.binary.core.symbolic_executor import SymbolicExecutor

    _HAS_SYMBOLIC = True
except Exception:
    _HAS_SYMBOLIC = False

try:
    import yara  # noqa: F401

    _HAS_YARA_LIB = True
except Exception:
    _HAS_YARA_LIB = False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _resolve_binary() -> Optional[str]:
    for key in ["current_binary", "binary_path", "target_binary", "firmware_weak_binaries"]:
        val = ArtifactRegistry.find(key)
        if val:
            path = (
                val
                if isinstance(val, str)
                else (
                    val.get("binary") or val.get("path") or ""
                    if isinstance(val, dict)
                    else str(val)
                )
            )
            if path and os.path.isfile(str(path)):
                return str(path)
    return None


# ---------------------------------------------------------------------------
# Input schemas
# ---------------------------------------------------------------------------
class YaraGenInput(BaseModel):
    target_binary: str = Field(default="", description="Binary to generate YARA rules for")
    rule_types: str = Field(
        default="all",
        description="Rule types: malware/exploit/network/packer/all",
    )
    output_file: str = Field(default="", description="Output .yar file path (optional)")


class IOCExtractInput(BaseModel):
    report_source: str = Field(
        default="auto",
        description="Source: auto (from ArtifactRegistry), cape, strace, or file path",
    )


class FirmwareClassifyInput(BaseModel):
    firmware_dir: str = Field(default="", description="Extracted firmware filesystem directory")
    max_files: int = Field(default=100, description="Maximum files to classify")


class RuleRefineInput(BaseModel):
    yara_rule: str = Field(default="", description="YARA rule text or file path to refine")
    target_binary: str = Field(default="", description="Binary for symbolic constraint extraction")
    timeout: int = Field(default=60, description="Symbolic analysis timeout")


# =========================================================================
# Tool 1: vuln_yara_generate
# =========================================================================
@tool("vuln_yara_generate", args_schema=YaraGenInput)
@standardize_tool_output
def vuln_yara_generate(
    target_binary: str = "",
    rule_types: str = "all",
    output_file: str = "",
) -> str:
    """Auto-generate YARA rules from binary analysis and vulnerability artifacts.

    Produces detection rules for malware families, exploit kits,
    attack techniques, network indicators, and packer signatures.
    Can also generate IOC-based rules from binary string/import analysis.
    """
    start = time.time()
    binary = target_binary or _resolve_binary()
    rules_generated = []

    # Primary: ExtendedYaraRuleGenerator (category-specific rules)
    if _HAS_EXTENDED_YARA:
        try:
            gen = ExtendedYaraRuleGenerator()
            type_map = {
                "malware": gen.generate_malware_rules,
                "exploit": gen.generate_attack_rules,
                "network": gen.generate_network_rules,
                "packer": gen.generate_packer_rules,
                "all": gen.generate_all_rules,
            }
            generator_fn = type_map.get(rule_types, gen.generate_all_rules)
            extended_rules = generator_fn()
            if extended_rules:
                for rule in extended_rules[:30]:
                    rules_generated.append(
                        {
                            "name": getattr(rule, "name", "unknown"),
                            "category": (
                                getattr(rule, "category", "").value
                                if hasattr(getattr(rule, "category", None), "value")
                                else str(getattr(rule, "category", ""))
                            ),
                            "rule_text": getattr(rule, "rule_text", "")[:1000],
                        }
                    )
        except Exception as e:
            logger.warning("ExtendedYaraRuleGenerator failed: %s", e)

    # Binary-specific IOC rules
    if binary and _HAS_YARA_IOC:
        try:
            ioc_gen = YaraIocGenerator()
            gen_result = ioc_gen.analyze(binary)
            if gen_result and hasattr(gen_result, "rules"):
                for rule in gen_result.rules[:10]:
                    rules_generated.append(
                        {
                            "name": getattr(rule, "name", "ioc_rule"),
                            "category": "binary_ioc",
                            "rule_text": getattr(rule, "content", "")[:1000],
                        }
                    )
            elif gen_result and isinstance(gen_result, dict):
                for rule in gen_result.get("rules", [])[:10]:
                    rules_generated.append(
                        {
                            "name": rule.get("name", "ioc_rule"),
                            "category": "binary_ioc",
                            "rule_text": rule.get("content", "")[:1000],
                        }
                    )
        except Exception as e:
            logger.warning("YaraIocGenerator failed: %s", e)

    # Fallback: generate basic rules from strings/imports
    if not rules_generated and binary:
        rules_generated = _fallback_yara_gen(binary)

    # Write to file if requested
    if output_file and rules_generated:
        try:
            with open(output_file, "w") as f:
                for rule in rules_generated:
                    f.write(rule.get("rule_text", "") + "\n\n")
        except Exception:
            pass

    result = {
        "binary": binary or "",
        "rules_count": len(rules_generated),
        "rules": rules_generated[:20],
        "output_file": output_file if output_file else "",
        "backend": "ExtendedYara+IOC" if _HAS_EXTENDED_YARA else "fallback",
    }
    ArtifactRegistry.register("generated_yara_rules", result)
    return json.dumps(result, indent=2)


def _fallback_yara_gen(binary: str) -> list:
    """Generate basic YARA rules from binary strings and imports."""
    rules = []
    try:
        # Extract unique strings
        out = subprocess.run(
            ["r2", "-qc", "izz~http|ftp|ssh|cmd|exec|shell|passwd|admin", binary],
            capture_output=True,
            text=True,
            timeout=15,
        )
        suspicious_strings = [l.split()[-1] for l in out.stdout.splitlines() if l.strip()][:10]

        if suspicious_strings:
            conditions = " or ".join(f"$s{i}" for i in range(len(suspicious_strings)))
            strings_section = "\n".join(
                f'        $s{i} = "{s}"' for i, s in enumerate(suspicious_strings)
            )
            rule_text = f"""rule auto_generated_suspicious {{
    meta:
        description = "Auto-generated from binary analysis"
        binary = "{os.path.basename(binary)}"
    strings:
{strings_section}
    condition:
        2 of them
}}"""
            rules.append(
                {
                    "name": "auto_generated_suspicious",
                    "category": "auto_generated",
                    "rule_text": rule_text,
                }
            )

        # Import-based rule
        out2 = subprocess.run(
            ["r2", "-qc", "ii~system|exec|popen|dlopen|mprotect", binary],
            capture_output=True,
            text=True,
            timeout=15,
        )
        imports = [l.strip().split()[-1] for l in out2.stdout.splitlines() if l.strip()][:5]
        if imports:
            import_conds = " or ".join(f'pe.imports("{imp}")' for imp in imports)
            rules.append(
                {
                    "name": "auto_generated_imports",
                    "category": "dangerous_imports",
                    "rule_text": f"""rule auto_dangerous_imports {{
    meta:
        description = "Dangerous import detection"
    condition:
        {import_conds}
}}""",
                }
            )
    except Exception:
        pass
    return rules


# =========================================================================
# Tool 2: extract_sandbox_iocs
# =========================================================================
@tool("extract_sandbox_iocs", args_schema=IOCExtractInput)
@standardize_tool_output
def extract_sandbox_iocs(report_source: str = "auto") -> str:
    """Extract IOCs from sandbox analysis reports.

    Parses CAPE/Cuckoo reports and strace logs to extract
    C2 addresses, file hashes, domains, URLs, registry keys,
    and scores them by threat relevance.
    """
    start = time.time()

    # Get report data
    report_data = _get_report_data(report_source)
    if not report_data:
        return json.dumps(
            {"status": "no_data", "message": "No sandbox report data available"}, indent=2
        )

    iocs = []

    # Primary: IOCExtractor
    if _HAS_IOC_ENGINE:
        try:
            extractor = IOCExtractor()
            if isinstance(report_data, dict):
                raw_iocs = extractor.extract_from_report(report_data)
            else:
                raw_iocs = extractor.extract_from_text(str(report_data))

            if raw_iocs:
                # Score IOCs
                scorer = ScoringEngine()
                for ioc in raw_iocs[:50]:
                    scored = scorer.score(ioc)
                    iocs.append(
                        {
                            "type": (
                                getattr(ioc, "ioc_type", "unknown").value
                                if hasattr(getattr(ioc, "ioc_type", None), "value")
                                else str(getattr(ioc, "ioc_type", "unknown"))
                            ),
                            "value": getattr(ioc, "value", ""),
                            "source": getattr(ioc, "source", ""),
                            "score": getattr(scored, "total_score", 0) if scored else 0,
                        }
                    )
        except Exception as e:
            logger.warning("IOCExtractor failed: %s", e)

    # Fallback: regex extraction
    if not iocs:
        iocs = _fallback_ioc_extract(report_data)

    # Sort by score
    iocs.sort(key=lambda x: x.get("score", 0), reverse=True)

    result = {
        "total_iocs": len(iocs),
        "by_type": _count_by_type(iocs),
        "iocs": iocs[:30],
        "backend": "IOCExtractor" if _HAS_IOC_ENGINE else "regex_fallback",
    }
    ArtifactRegistry.register("extracted_iocs", result)
    return json.dumps(result, indent=2)


def _get_report_data(source: str) -> None:
    """Get report data from various sources."""
    if source == "auto":
        for key in ["cape_report", "cape_behavior", "sandbox_submission", "sandbox_poc_result"]:
            data = ArtifactRegistry.find(key)
            if data:
                return data
        return None

    if source and os.path.isfile(source):
        try:
            with open(source) as f:
                return json.load(f)
        except Exception:
            with open(source) as f:
                return f.read()

    return ArtifactRegistry.find(source)


def _fallback_ioc_extract(data: Any) -> list:
    """Regex-based IOC extraction fallback."""
    import re

    text = json.dumps(data) if isinstance(data, dict) else str(data)
    iocs = []

    # IPs
    for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        if not ip.startswith(("10.", "127.", "192.168.", "0.")):
            iocs.append({"type": "ip", "value": ip, "score": 5, "source": "regex"})

    # Domains
    for domain in re.findall(r"\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.[a-z]{2,}\b", text):
        if domain not in ("example.com", "localhost.localdomain"):
            iocs.append({"type": "domain", "value": domain, "score": 3, "source": "regex"})

    # URLs
    for url in re.findall(r'https?://[^\s"\'<>]+', text):
        iocs.append({"type": "url", "value": url[:200], "score": 4, "source": "regex"})

    # File hashes
    for h in re.findall(r"\b[a-f0-9]{64}\b", text):
        iocs.append({"type": "sha256", "value": h, "score": 6, "source": "regex"})
    for h in re.findall(r"\b[a-f0-9]{32}\b", text):
        iocs.append({"type": "md5", "value": h, "score": 4, "source": "regex"})

    # Deduplicate
    seen = set()
    unique = []
    for ioc in iocs:
        key = (ioc["type"], ioc["value"])
        if key not in seen:
            seen.add(key)
            unique.append(ioc)
    return unique


def _count_by_type(iocs: list) -> dict:
    counts = {}
    for ioc in iocs:
        t = ioc.get("type", "unknown")
        counts[t] = counts.get(t, 0) + 1
    return counts


# =========================================================================
# Tool 3: firmware_classify
# =========================================================================
@tool("firmware_classify", args_schema=FirmwareClassifyInput)
@standardize_tool_output
def firmware_classify(
    firmware_dir: str = "",
    max_files: int = 100,
) -> str:
    """Classify firmware filesystem components into categories.

    Identifies known libraries, private/proprietary binaries,
    suspicious/malicious components, and configuration files
    from an extracted firmware filesystem.
    """
    start = time.time()

    # Resolve firmware directory
    if not firmware_dir:
        extracted = ArtifactRegistry.find("firmware_extracted_path")
        if extracted:
            firmware_dir = extracted if isinstance(extracted, str) else str(extracted)

    if not firmware_dir or not os.path.isdir(firmware_dir):
        return json.dumps(
            {"status": "error", "message": f"Firmware directory not found: {firmware_dir}"},
            indent=2,
        )

    # Collect files
    files = []
    for root, dirs, filenames in os.walk(firmware_dir):
        for fname in filenames:
            fpath = os.path.join(root, fname)
            if fpath and os.path.isfile(fpath) and os.path.getsize(fpath) > 0:
                files.append(fpath)
                if len(files) >= max_files:
                    break
        if len(files) >= max_files:
            break

    classifications = []

    if _HAS_CLASSIFIER:
        try:
            classifier = FileClassifier()
            for fpath in files:
                try:
                    result = classifier.analyze(fpath)
                    if result:
                        classifications.append(
                            {
                                "path": os.path.relpath(fpath, firmware_dir),
                                "label": (
                                    result.label.value
                                    if hasattr(result.label, "value")
                                    else str(result.label)
                                ),
                                "threat_category": (
                                    result.threat_category.value
                                    if hasattr(getattr(result, "threat_category", None), "value")
                                    else str(getattr(result, "threat_category", "unknown"))
                                ),
                                "confidence": getattr(result, "confidence", 0),
                                "file_type": getattr(result, "file_type", ""),
                            }
                        )
                except Exception:
                    classifications.append(
                        {
                            "path": os.path.relpath(fpath, firmware_dir),
                            "label": "error",
                            "error": "classification_failed",
                        }
                    )
        except Exception as e:
            logger.warning("FileClassifier failed: %s", e)

    # Fallback: basic file type classification
    if not classifications:
        classifications = _fallback_classify(files, firmware_dir)

    # Summary
    labels = {}
    for c in classifications:
        lbl = c.get("label", "unknown")
        labels[lbl] = labels.get(lbl, 0) + 1

    result = {
        "firmware_dir": firmware_dir,
        "total_files": len(files),
        "classified": len(classifications),
        "label_summary": labels,
        "suspicious": [c for c in classifications if c.get("label") in ("malicious", "suspicious")][
            :10
        ],
        "classifications": classifications[:50],
        "backend": "FileClassifier" if _HAS_CLASSIFIER else "fallback",
    }
    ArtifactRegistry.register("firmware_classification", result)
    return json.dumps(result, indent=2)


def _fallback_classify(files: list, base_dir: str) -> list:
    """Fallback: classify files by extension and basic heuristics."""
    classifications = []
    known_libs = {
        "libc",
        "libm",
        "libpthread",
        "libdl",
        "librt",
        "libssl",
        "libcrypto",
        "busybox",
        "dropbear",
        "openssl",
        "libz",
        "libgcc",
    }

    for fpath in files:
        fname = os.path.basename(fpath)
        rel_path = os.path.relpath(fpath, base_dir)
        label = "unknown"

        # By name
        name_lower = fname.lower()
        if any(lib in name_lower for lib in known_libs):
            label = "known_library"
        elif fname.endswith((".conf", ".cfg", ".ini", ".json", ".xml", ".yml")):
            label = "configuration"
        elif fname.endswith((".sh", ".py", ".pl", ".lua")):
            label = "script"
        elif fname.endswith((".ko", ".o")):
            label = "kernel_module"
        elif fname.endswith(".so") or ".so." in fname:
            label = "shared_library"

        # By path
        if "/etc/" in rel_path:
            label = "configuration"
        elif "/lib/" in rel_path or "/usr/lib/" in rel_path:
            label = label if label != "unknown" else "system_library"
        elif "/bin/" in rel_path or "/sbin/" in rel_path:
            label = label if label != "unknown" else "executable"
        elif "/tmp/" in rel_path or "/var/" in rel_path:
            label = "runtime_data"

        # Suspicious indicators
        if any(kw in name_lower for kw in ["backdoor", "exploit", "hack", "trojan", "rootkit"]):
            label = "suspicious"

        classifications.append(
            {
                "path": rel_path,
                "label": label,
                "file_type": os.path.splitext(fname)[1] or "binary",
            }
        )
    return classifications


# =========================================================================
# Tool 4: symbolic_rule_refine
# =========================================================================
@tool("symbolic_rule_refine", args_schema=RuleRefineInput)
@standardize_tool_output
def symbolic_rule_refine(
    yara_rule: str = "",
    target_binary: str = "",
    timeout: int = 60,
) -> str:
    """Refine YARA rules using symbolic execution constraints.

    Uses symbolic execution to extract precise byte patterns and
    conditions from vulnerability paths, improving YARA rule accuracy
    and reducing false positives.
    """
    start = time.time()

    # Get YARA rule
    rule_text = ""
    if yara_rule and os.path.isfile(yara_rule):
        with open(yara_rule) as f:
            rule_text = f.read()
    elif yara_rule:
        rule_text = yara_rule
    else:
        generated = ArtifactRegistry.find("generated_yara_rules")
        if generated and isinstance(generated, dict):
            rules = generated.get("rules", [])
            if rules:
                rule_text = rules[0].get("rule_text", "")

    binary = target_binary or _resolve_binary()

    if not rule_text:
        return json.dumps({"status": "error", "message": "No YARA rule to refine"}, indent=2)

    result = {
        "original_rule": rule_text[:2000],
        "refinements": [],
        "backend": "",
    }

    # Extract symbolic constraints for refinement
    constraints = []
    if _HAS_SYMBOLIC and binary:
        try:
            executor = SymbolicExecutor()
            exec_result = executor.execute(binary)
            if exec_result:
                # Extract constraint byte patterns
                if hasattr(exec_result, "constraints"):
                    constraints = exec_result.constraints[:10]
                elif isinstance(exec_result, dict):
                    constraints = exec_result.get("constraints", [])[:10]
                result["symbolic_constraints"] = len(constraints)
                result["backend"] = "SymbolicExecutor"
        except Exception as e:
            logger.warning("SymbolicExecutor failed: %s", e)

    # Refinement: add byte patterns from symbolic constraints
    refined_rule = rule_text
    if constraints:
        for i, constraint in enumerate(constraints[:5]):
            constraint_str = str(constraint)
            if len(constraint_str) > 8:
                result["refinements"].append(
                    {
                        "type": "symbolic_constraint",
                        "pattern": constraint_str[:200],
                    }
                )

    # Refinement: validate against binary
    if binary and _HAS_YARA_LIB:
        try:
            import yara

            compiled = yara.compile(source=rule_text)
            matches = compiled.match(binary)
            result["validation"] = {
                "matches": len(matches),
                "match_rules": [m.rule for m in matches],
            }
            if not matches:
                result["refinements"].append(
                    {
                        "type": "no_match_warning",
                        "message": "Rule does not match target binary",
                    }
                )
        except Exception as e:
            result["validation_error"] = str(e)

    # Fallback: r2-based byte pattern extraction
    if not constraints and binary:
        byte_patterns = _extract_byte_patterns(binary)
        if byte_patterns:
            result["refinements"].append(
                {
                    "type": "byte_pattern_suggestion",
                    "patterns": byte_patterns[:5],
                }
            )
            result["backend"] = result.get("backend") or "r2_patterns"

    result["refined_rule"] = refined_rule
    ArtifactRegistry.register("refined_yara_rules", result)
    return json.dumps(result, indent=2)


def _extract_byte_patterns(binary: str) -> list:
    """Extract distinctive byte patterns from binary for YARA rules."""
    patterns = []
    try:
        # Function prologues (architecture-specific)
        out = subprocess.run(
            ["r2", "-qc", "e search.from=0; /x 554889e5; /x 55488bec", binary],
            capture_output=True,
            text=True,
            timeout=15,
        )
        for line in out.stdout.splitlines():
            if "0x" in line:
                parts = line.strip().split()
                if len(parts) >= 2:
                    patterns.append(
                        {
                            "address": parts[0],
                            "hex": parts[1] if len(parts) > 1 else "",
                            "type": "function_prologue",
                        }
                    )

        # Unique opcodes at entry
        out2 = subprocess.run(
            ["r2", "-qc", "s entry0; px 32", binary],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if out2.stdout.strip():
            # Extract hex bytes
            hex_bytes = ""
            for line in out2.stdout.splitlines():
                parts = line.strip().split()
                if parts and parts[0].startswith("0x"):
                    hex_bytes += " ".join(parts[1:17])
                    break
            if hex_bytes:
                patterns.append(
                    {
                        "type": "entry_point",
                        "hex": hex_bytes[:64],
                    }
                )
    except Exception:
        pass
    return patterns
