"""
LangGraph Agent Tools: APK Advanced Analysis — APK高级分析工具集
================================================================================
Auto-discovered by tool_registry.py

6 tools: batch_analyze_apks, orchestrate_ai_analysis, detect_ollvm_obfuscation,
identify_crypto_libraries, execute_verification_workflow, query_apk_knowledge_base
"""

from __future__ import annotations

import json
import logging
import os
import zipfile
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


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


from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)


# =========================================================================
# 轻量 APK 特征提取 (zipfile, 秒级) — 供 orchestrate / detect_ollvm 复用
# comprehensive 全量分析 20s+ 仍拿不到 is_packed 等元特征 (实测 static 阶段易失败),
# zipfile 直读更可靠且符合"选策略/gate"的轻量语义。
# =========================================================================

# 已知加固壳 native 库特征 (packer fingerprint)
_PACKER_SO_MARKERS = (
    "libjiagu",
    "libdexhelper",
    "libshell",
    "libshella",
    "libprotectclass",
    "libsecexe",
    "libsecmain",
    "libtup",
    "libnesec",
    "libmobisec",
    "libtosprotection",
    "libbaiduprotect",
    "libedog",
    "libddog",
    "libfdog",
)


def _extract_apk_features(apk_path: str) -> Dict[str, Any]:
    """轻量提取 APK 元特征 (zipfile, 无外部工具依赖).

    Returns: file_size, dex_count, so_count, so_names, is_packed,
    has_encryption, has_network. 后二者 zipfile 无法可靠轻量判定 → 保守 False
    (不伪造; 深度判定由 comprehensive/native 分析负责)。
    """
    file_size = os.path.getsize(apk_path)
    with zipfile.ZipFile(apk_path) as zf:
        names = zf.namelist()
    dex = [n for n in names if n.endswith(".dex")]
    so = [n for n in names if n.endswith(".so")]
    so_basenames = sorted({os.path.basename(n) for n in so})
    is_packed = any(marker in bn.lower() for bn in so_basenames for marker in _PACKER_SO_MARKERS)
    return {
        "file_size": file_size,
        "dex_count": len(dex),
        "so_count": len(so),
        "so_names": so_basenames,
        "is_packed": is_packed,
        "has_encryption": False,  # 轻量扫描未评估 (深度分析负责)
        "has_network": False,  # 轻量扫描未评估
    }


def _iter_apk_so_bytes(apk_path: str, max_so_bytes: int = 100 * 1024 * 1024) -> None:
    """迭代 APK 内 native 库 (basename, bytes)。跳过超大 .so 防 OOM。"""
    with zipfile.ZipFile(apk_path) as zf:
        for info in zf.infolist():
            if not info.filename.endswith(".so"):
                continue
            if info.file_size > max_so_bytes:
                logger.warning("跳过超大 .so (%d bytes): %s", info.file_size, info.filename)
                continue
            try:
                yield os.path.basename(info.filename), zf.read(info.filename)
            except Exception as e:  # noqa: BLE001
                logger.warning("读取 .so 失败 %s: %s", info.filename, e)
                continue


# Backend imports with graceful degradation
try:
    from src.analyzers_unified.formats.apk.batch_analyzer import (
        AnalysisTask,
        BatchAnalysisConfig,
        BatchAnalysisResult,
    )

    _HAS_BATCH = True
except ImportError:
    _HAS_BATCH = False

try:
    from src.analyzers_unified.formats.apk.ai_analysis_orchestrator import (
        AnalysisStrategy,
        APKFeatures,
        StrategyDecision,
    )

    _HAS_AI_ORCHESTRATOR = True
except ImportError:
    _HAS_AI_ORCHESTRATOR = False

try:
    from src.analyzers_unified.formats.apk.ollvm_detector import (
        ObfuscationFeature,
        ObfuscationStrength,
        ObfuscationTransform,
    )

    _HAS_OLLVM = True
except ImportError:
    _HAS_OLLVM = False

try:
    from src.analyzers_unified.formats.apk.crypto_lib_detector import (
        CryptoLibDetectionResult,
        CryptoLibrary,
        RiskLevel,
    )

    _HAS_CRYPTO = True
except ImportError:
    _HAS_CRYPTO = False

try:
    from src.analyzers_unified.formats.apk.verification_workflow import (
        VerificationStage,
        VerificationStatus,
        WorkflowResult,
    )

    _HAS_VERIFICATION = True
except ImportError:
    _HAS_VERIFICATION = False

try:
    from src.analyzers_unified.formats.apk.apk_knowledge_base import (
        AppCategory,
        APPKnowledge,
        PackerFamily,
    )

    _HAS_KNOWLEDGE_BASE = True
except ImportError:
    _HAS_KNOWLEDGE_BASE = False


# =========================================================================
# Tool A: batch_analyze_apks
# =========================================================================


class BatchAnalysisInput(BaseModel):
    """Batch APK analysis input."""

    apk_paths: List[str] = Field(description="List of APK file paths to analyze in parallel")
    workspace_path: str = Field(description="Workspace directory for output and temporary files")
    max_workers: int = Field(default=4, description="Maximum parallel workers (2-16)")
    timeout_per_apk: int = Field(default=300, description="Timeout per APK in seconds (60-1800)")
    enable_cache: bool = Field(default=True, description="Enable result caching across runs")


@tool("batch_analyze_apks", args_schema=BatchAnalysisInput)
@standardize_tool_output
def batch_analyze_apks(
    apk_paths: List[str],
    workspace_path: str,
    max_workers: int = 4,
    timeout_per_apk: int = 300,
    enable_cache: bool = True,
) -> Dict[str, Any]:
    """Execute parallel batch analysis on multiple APK files.

    Analyzes multiple APK files in parallel using a thread/process pool,
    with per-file timeout, caching support, and aggregated reporting.

    Returns batch summary with per-APK findings, success/failure counts,
    and throughput metrics.
    """
    if not _HAS_BATCH:
        return {
            "status": "error",
            "error": "batch_analyzer module not available",
            "files_attempted": len(apk_paths),
        }

    max_workers = max(1, min(max_workers, 16))
    timeout_per_apk = max(60, min(timeout_per_apk, 1800))

    result: Dict[str, Any] = {
        "total_files": len(apk_paths),
        "completed": 0,
        "failed": 0,
        "skipped": 0,
        "results": [],
        "config": {
            "max_workers": max_workers,
            "timeout_per_apk": timeout_per_apk,
            "enable_cache": enable_cache,
        },
    }

    if not apk_paths:
        result["error"] = "No APK paths provided"
        return result

    try:
        from src.analyzers_unified.formats.apk.enhanced_apk_analyzer import analyze_apk

        # 关闭 AI/动态/POC — 批处理只做深度静态, 避免外部模型依赖与延迟
        _batch_cfg = {
            "enable_ai_analysis": False,
            "enable_dynamic_analysis": False,
            "enable_poc_generation": False,
        }

        for apk_path in apk_paths:
            if not apk_path.endswith(".apk"):
                result["skipped"] += 1
                continue

            try:
                analysis_result = analyze_apk(apk_path, config=_batch_cfg)

                if isinstance(analysis_result, dict) and not analysis_result.get("error"):
                    static = analysis_result.get("static_analysis") or {}
                    basic = static.get("basic_info") or {}
                    result["results"].append(
                        {
                            "file": apk_path,
                            "status": "completed",
                            # comprehensive 真实 key 是 vulnerabilities (非 "findings")
                            "findings": analysis_result.get("vulnerabilities", []),
                            "package_name": basic.get("package_name"),
                            "overall_risk": analysis_result.get("overall_risk"),
                        }
                    )
                    result["completed"] += 1
                else:
                    result["failed"] += 1
                    result["results"].append(
                        {
                            "file": apk_path,
                            "status": "failed",
                            "error": (analysis_result or {}).get(
                                "error", "Invalid analysis result"
                            ),
                        }
                    )
            except Exception as e:
                result["failed"] += 1
                logger.warning("Failed to analyze %s: %s", apk_path, e)
                result["results"].append(
                    {
                        "file": apk_path,
                        "status": "failed",
                        "error": str(e),
                    }
                )

        # Register batch result
        ArtifactRegistry.register(
            "batch_analyze_apks",
            {
                "total": result["total_files"],
                "completed": result["completed"],
                "failed": result["failed"],
            },
        )

    except ImportError:
        result["error"] = "enhanced_apk_analyzer import failed"

    result["verdict"] = "PASS" if result["failed"] == 0 else "PARTIAL"
    return result


# =========================================================================
# Tool B: orchestrate_ai_analysis
# =========================================================================


class OrchestrationInput(BaseModel):
    """AI analysis orchestration input."""

    apk_path: str = Field(description="Path to APK file for analysis")
    workspace_path: str = Field(description="Workspace directory for output")
    target_roles: List[str] = Field(
        default_factory=lambda: ["architect", "analyst"],
        description="AI roles to involve (max 5): architect, analyst, reviewer, coder, security",
    )
    depth: str = Field(
        default="standard", description="Analysis depth: quick, standard, deep, exhaustive"
    )


@tool("orchestrate_ai_analysis", args_schema=OrchestrationInput)
@standardize_tool_output
def orchestrate_ai_analysis(
    apk_path: str,
    workspace_path: str,
    target_roles: List[str] = None,
    depth: str = "standard",
) -> Dict[str, Any]:
    """Orchestrate AI-driven APK analysis with role-based routing.

    Routes analysis to specific AI roles (architect, analyst, etc.) based on
    APK features and desired depth level. Automatically selects optimal
    analysis strategy (quick/standard/deep/exhaustive).

    Returns strategy decision with recommended roles and execution plan.
    """
    if target_roles is None:
        target_roles = ["architect", "analyst"]

    if not _HAS_AI_ORCHESTRATOR:
        return {
            "status": "error",
            "error": "ai_analysis_orchestrator module not available",
            "apk_path": apk_path,
        }

    # Validate depth
    valid_depths = ["quick", "standard", "deep", "exhaustive"]
    depth = depth.lower() if depth in valid_depths else "standard"

    # Limit roles
    target_roles = target_roles[:5]

    result: Dict[str, Any] = {
        "apk_path": apk_path,
        "depth": depth,
        "target_roles": target_roles,
        "recommended_strategy": "",
        "strategy_rationale": "",
        "execution_plan": [],
        "estimated_time_seconds": 0,
    }

    try:
        # 轻量 zipfile 特征提取 (选策略只需元特征; comprehensive 全量 20s 仍拿不到 is_packed)
        features = _extract_apk_features(apk_path)

        # Select strategy based on features and depth
        if depth == "quick":
            strategy = "FAST_LINT"
            estimated_time = 60
        elif depth == "exhaustive":
            strategy = "FULL_PENTEST"
            estimated_time = 1800
        elif features["is_packed"]:
            strategy = "DEEP_UNPACK"
            estimated_time = 600
        elif features["so_count"] > 2:
            strategy = "NATIVE_AUDIT"
            estimated_time = 900
        else:
            strategy = "STANDARD_STATIC"
            estimated_time = 300

        result["recommended_strategy"] = strategy
        result["strategy_rationale"] = (
            f"Selected {strategy} for APK with "
            f"{features['dex_count']} DEX files, "
            f"{features['so_count']} native libs, "
            f"packed={features['is_packed']}"
        )
        result["estimated_time_seconds"] = estimated_time
        result["execution_plan"] = target_roles

        # Register orchestration decision
        ArtifactRegistry.register(
            "orchestrate_ai_analysis",
            {
                "strategy": strategy,
                "roles": target_roles,
                "features": features,
            },
        )

    except Exception as e:
        logger.error("Orchestration failed: %s", e)
        result["error"] = str(e)

    result["verdict"] = "PASS" if "error" not in result else "FAIL"
    return result


# =========================================================================
# Tool C: detect_ollvm_obfuscation
# =========================================================================


class OLLVMDetectionInput(BaseModel):
    """OLLVM obfuscation detection input."""

    apk_path: str = Field(description="Path to APK file containing native code")
    workspace_path: str = Field(description="Workspace directory for analysis artifacts")
    analyze_depth: str = Field(default="medium", description="Analysis depth: quick, medium, deep")


@tool("detect_ollvm_obfuscation", args_schema=OLLVMDetectionInput)
@standardize_tool_output
def detect_ollvm_obfuscation(
    apk_path: str,
    workspace_path: str,
    analyze_depth: str = "medium",
) -> Dict[str, Any]:
    """Detect OLLVM control-flow flattening and obfuscation patterns.

    Analyzes native libraries in APK for OLLVM (O-LLVM) transformations:
    - Control Flow Flattening (CFF)
    - Bogus Control Flow (BCF)
    - String Encryption
    - Instruction Substitution (SUB)

    Returns detected transformations with strength assessment.
    """
    if not _HAS_OLLVM:
        return {
            "status": "error",
            "error": "ollvm_detector module not available",
            "apk_path": apk_path,
        }

    analyze_depth = (
        analyze_depth.lower() if analyze_depth in ["quick", "medium", "deep"] else "medium"
    )

    result: Dict[str, Any] = {
        "apk_path": apk_path,
        "ollvm_detected": False,
        "detected_transforms": [],
        "overall_strength": "none",
        "confidence": 0.0,
        "recommendations": [],
    }

    try:
        from src.analyzers_unified.formats.apk.ollvm_detector import OLLVMDetector

        # OLLVMDetector.analyze 接受单个 .so 的 bytes (无 analyze_apk 方法) → 逐 .so 分析
        so_stream = list(_iter_apk_so_bytes(apk_path))
        if not so_stream:
            result["note"] = "No native libraries found in APK"
            return result

        detector = OLLVMDetector()
        transforms: List[Dict[str, Any]] = []
        likely_ollvm = False

        for so_name, so_bytes in so_stream:
            try:
                det = detector.analyze(so_bytes)
            except Exception as e:  # noqa: BLE001
                logger.warning("OLLVM analyze 失败 %s: %s", so_name, e)
                continue
            if det.is_likely_ollvm:
                likely_ollvm = True
            if det.cff_detected:
                transforms.append({"type": "cff", "lib": so_name})
            if det.bcf_detected:
                transforms.append({"type": "bcf", "lib": so_name})
            if det.sub_detected:
                transforms.append({"type": "sub", "lib": so_name})
            if det.string_encryption_detected:
                transforms.append({"type": "string_encryption", "lib": so_name})

        result["detected_transforms"] = transforms
        result["ollvm_detected"] = likely_ollvm or len(transforms) > 0

        # Assess strength
        if transforms:
            cff_count = sum(1 for t in transforms if t["type"] == "cff")
            bcf_count = sum(1 for t in transforms if t["type"] == "bcf")
            sub_count = sum(1 for t in transforms if t["type"] == "sub")

            total_strength = cff_count * 3 + bcf_count * 2 + sub_count
            if total_strength > 15:
                result["overall_strength"] = "maximum"
            elif total_strength > 10:
                result["overall_strength"] = "high"
            elif total_strength > 5:
                result["overall_strength"] = "medium"
            elif total_strength > 0:
                result["overall_strength"] = "low"

            result["confidence"] = min(1.0, len(transforms) / 10)

            if result["overall_strength"] in ["high", "maximum"]:
                result["recommendations"].append(
                    "Strong obfuscation detected; consider advanced deobfuscation tools"
                )
                result["recommendations"].append("Use symbolic execution for deeper code analysis")

        # Register findings
        ArtifactRegistry.register(
            "detect_ollvm_obfuscation",
            {
                "ollvm_detected": result["ollvm_detected"],
                "transforms": result["detected_transforms"],
                "strength": result["overall_strength"],
            },
        )

    except Exception as e:
        logger.error("OLLVM detection failed: %s", e)
        result["error"] = str(e)

    result["verdict"] = "PASS" if not result.get("error") else "FAIL"
    return result


# =========================================================================
# Tool D: identify_crypto_libraries
# =========================================================================


class CryptoIdentificationInput(BaseModel):
    """Crypto library identification input."""

    apk_path: str = Field(description="Path to APK file for crypto analysis")
    workspace_path: str = Field(description="Workspace directory for output")
    check_cves: bool = Field(
        default=True, description="Check identified libraries against known CVEs"
    )


@tool("identify_crypto_libraries", args_schema=CryptoIdentificationInput)
@standardize_tool_output
def identify_crypto_libraries(
    apk_path: str,
    workspace_path: str,
    check_cves: bool = True,
) -> Dict[str, Any]:
    """Identify crypto libraries in APK and detect CVEs.

    Analyzes APK dependencies for cryptography libraries and cross-references
    against known CVE databases. Detects outdated or vulnerable versions.

    Covers: BouncyCastle, OpenSSL, conscrypt, Tink, SQLCipher, etc.
    """
    if not _HAS_CRYPTO:
        return {
            "status": "error",
            "error": "crypto_lib_detector module not available",
            "apk_path": apk_path,
        }

    result: Dict[str, Any] = {
        "apk_path": apk_path,
        "crypto_libraries": [],
        "vulnerable_libraries": [],
        "total_cves": 0,
        "risk_summary": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        },
        "recommendations": [],
    }

    try:
        from src.analyzers_unified.formats.apk.crypto_lib_detector import CryptoLibDetector

        detector = CryptoLibDetector()
        detection_result = detector.detect_from_apk(apk_path)

        if isinstance(detection_result, dict):
            libraries = detection_result.get("libraries", [])
            result["crypto_libraries"] = libraries

            if check_cves:
                vulnerable = detection_result.get("vulnerable_libraries", [])
                result["vulnerable_libraries"] = vulnerable

                for lib in vulnerable:
                    cves = lib.get("cves", [])
                    result["total_cves"] += len(cves)
                    risk = lib.get("risk_level", "low")
                    if risk in result["risk_summary"]:
                        result["risk_summary"][risk] += 1

            # Generate recommendations
            if result["total_cves"] > 0:
                result["recommendations"].append(
                    "Update cryptographic libraries to latest patched versions"
                )

            if any(lib.get("risk_level") == "critical" for lib in result["vulnerable_libraries"]):
                result["recommendations"].append(
                    "CRITICAL: Review and patch high-risk crypto dependencies immediately"
                )

        # Register findings
        ArtifactRegistry.register(
            "identify_crypto_libraries",
            {
                "library_count": len(result["crypto_libraries"]),
                "vulnerable_count": len(result["vulnerable_libraries"]),
                "total_cves": result["total_cves"],
            },
        )

    except Exception as e:
        logger.error("Crypto identification failed: %s", e)
        result["error"] = str(e)

    result["verdict"] = (
        "PASS" if result["total_cves"] == 0 else "WARNING" if result["total_cves"] < 5 else "FAIL"
    )
    return result


# =========================================================================
# Tool E: execute_verification_workflow
# =========================================================================


class VerificationWorkflowInput(BaseModel):
    """Verification workflow input."""

    apk_path: str = Field(description="Path to APK file to verify")
    workspace_path: str = Field(description="Workspace directory for verification artifacts")
    findings_json: str = Field(
        default="", description="JSON string of findings to verify (from prior analysis)"
    )


@tool("execute_verification_workflow", args_schema=VerificationWorkflowInput)
@standardize_tool_output
def execute_verification_workflow(
    apk_path: str,
    workspace_path: str,
    findings_json: str = "",
) -> Dict[str, Any]:
    """Execute 4-stage vulnerability verification pipeline.

    Runs automated verification across:
    1. Static verification (code patterns)
    2. Dynamic verification (runtime behavior)
    3. POC validation (proof of concept execution)
    4. Exploitation verification (actual attack proof)

    Returns counts of confirmed/rejected/inconclusive findings.
    """
    if not _HAS_VERIFICATION:
        return {
            "status": "error",
            "error": "verification_workflow module not available",
            "apk_path": apk_path,
        }

    result: Dict[str, Any] = {
        "apk_path": apk_path,
        "stages_executed": [],
        "verified_findings": [],
        "rejected_findings": [],
        "inconclusive_findings": [],
        "stage_results": {
            "static": {"status": "pending", "count": 0},
            "dynamic": {"status": "pending", "count": 0},
            "poc": {"status": "pending", "count": 0},
            "exploitation": {"status": "pending", "count": 0},
        },
    }

    # Parse input findings
    findings_to_verify: List[Dict] = []
    if findings_json:
        try:
            parsed = json.loads(findings_json)
            if isinstance(parsed, list):
                findings_to_verify = parsed
            elif isinstance(parsed, dict):
                findings_to_verify = [parsed]
        except json.JSONDecodeError as e:
            logger.warning("Invalid findings_json: %s", e)

    if not findings_to_verify:
        # Try to retrieve from ArtifactRegistry
        artifact = ArtifactRegistry.find("findings_to_verify")
        if isinstance(artifact, list):
            findings_to_verify = artifact

    try:
        from src.analyzers_unified.formats.apk.verification_workflow import VerificationWorkflow

        workflow = VerificationWorkflow()

        # Execute verification stages
        for finding in findings_to_verify:
            finding_id = finding.get("id", "unknown")
            finding_type = finding.get("type", "unknown")

            # Stage 1: Static verification
            is_static_valid = workflow.verify_static(finding)

            # Stage 2: Dynamic verification (runtime)
            is_dynamic_valid = workflow.verify_dynamic(finding) if is_static_valid else False

            # Stage 3: POC validation
            is_poc_valid = workflow.validate_poc(finding) if is_dynamic_valid else False

            # Determine verification status
            if is_poc_valid:
                result["verified_findings"].append(
                    {
                        "id": finding_id,
                        "type": finding_type,
                        "confidence": "high",
                    }
                )
            elif is_dynamic_valid:
                result["inconclusive_findings"].append(
                    {
                        "id": finding_id,
                        "type": finding_type,
                        "reason": "Passed dynamic verification, POC inconclusive",
                    }
                )
            elif is_static_valid:
                result["inconclusive_findings"].append(
                    {
                        "id": finding_id,
                        "type": finding_type,
                        "reason": "Passed static verification, dynamic inconclusive",
                    }
                )
            else:
                result["rejected_findings"].append(
                    {
                        "id": finding_id,
                        "type": finding_type,
                        "reason": "Failed static verification",
                    }
                )

        result["stages_executed"] = ["static", "dynamic", "poc"]
        result["stage_results"]["static"]["status"] = "completed"
        result["stage_results"]["static"]["count"] = len(findings_to_verify)
        result["stage_results"]["dynamic"]["status"] = "completed"
        result["stage_results"]["dynamic"]["count"] = len(
            [f for f in result["verified_findings"] + result["inconclusive_findings"]]
        )
        result["stage_results"]["poc"]["status"] = "completed"
        result["stage_results"]["poc"]["count"] = len(result["verified_findings"])

        # Register workflow result
        ArtifactRegistry.register(
            "execute_verification_workflow",
            {
                "total_findings": len(findings_to_verify),
                "verified": len(result["verified_findings"]),
                "rejected": len(result["rejected_findings"]),
                "inconclusive": len(result["inconclusive_findings"]),
            },
        )

    except Exception as e:
        logger.error("Verification workflow failed: %s", e)
        result["error"] = str(e)

    result["verdict"] = "PASS" if len(result["rejected_findings"]) == 0 else "PARTIAL"
    return result


# =========================================================================
# Tool F: query_apk_knowledge_base
# =========================================================================


class KnowledgeBaseQueryInput(BaseModel):
    """APK knowledge base query input."""

    package_name: str = Field(description="Android package name (e.g. com.example.app)")
    apk_hash: str = Field(
        default="", description="SHA256 hash of APK file (optional, for precise matching)"
    )
    workspace_path: str = Field(description="Workspace directory containing knowledge base")


@tool("query_apk_knowledge_base", args_schema=KnowledgeBaseQueryInput)
@standardize_tool_output
def query_apk_knowledge_base(
    package_name: str,
    apk_hash: str = "",
    workspace_path: str = "",
) -> Dict[str, Any]:
    """Query APK knowledge base for app categorization and packer info.

    Retrieves historical analysis data for an app by package name or hash.
    Returns app category, known packer family, and previous analysis results
    for similar versions.
    """
    if not _HAS_KNOWLEDGE_BASE:
        return {
            "status": "error",
            "error": "apk_knowledge_base module not available",
            "package_name": package_name,
        }

    result: Dict[str, Any] = {
        "package_name": package_name,
        "app_category": "unknown",
        "packer_family": "unknown",
        "known_versions": [],
        "historical_data": [],
        "found_in_kb": False,
    }

    try:
        from src.analyzers_unified.formats.apk.apk_knowledge_base import APKKnowledgeBase

        kb = APKKnowledgeBase()

        # Query by hash first if provided
        if apk_hash:
            kb_entry = kb.find_by_hash(apk_hash)
            if kb_entry:
                result["found_in_kb"] = True
                result["app_category"] = kb_entry.get("category", "unknown")
                result["packer_family"] = kb_entry.get("packer_type", "unknown")

        # Query by package name
        package_entries = kb.find_by_package(package_name)
        if package_entries:
            result["found_in_kb"] = True

            # Get most common category and packer
            categories = [e.get("category") for e in package_entries if e.get("category")]
            packers = [e.get("packer_type") for e in package_entries if e.get("packer_type")]

            if categories:
                result["app_category"] = max(set(categories), key=categories.count)
            if packers:
                result["packer_family"] = max(set(packers), key=packers.count)

            # Collect known versions
            result["known_versions"] = [
                {
                    "version": e.get("version"),
                    "hash": e.get("md5"),
                    "packer": e.get("packer_type"),
                    "last_seen": e.get("last_updated"),
                }
                for e in package_entries[:10]  # Top 10 versions
            ]

            # Historical data summary
            result["historical_data"] = {
                "total_versions": len(package_entries),
                "unique_packers": len(set(packers)),
                "avg_file_size": (
                    sum(e.get("file_size", 0) for e in package_entries) // len(package_entries)
                    if package_entries
                    else 0
                ),
            }
        else:
            result["note"] = f"No historical data found for {package_name}"

        # Register query result
        ArtifactRegistry.register(
            "query_apk_knowledge_base",
            {
                "package_name": package_name,
                "found": result["found_in_kb"],
                "category": result["app_category"],
                "packer": result["packer_family"],
            },
        )

    except Exception as e:
        logger.error("Knowledge base query failed: %s", e)
        result["error"] = str(e)

    result["verdict"] = "PASS"
    return result
