#!/usr/bin/env python3
"""
On-device ML Model Security & Dynamic Shortcut Audit Tools (iter30 Cycle 19)
=============================================================================

2 tools:
  - audit_ondevice_ml_security: TFLite/ONNX/PyTorch model extraction, poisoning, unprotected assets
  - audit_dynamic_shortcut_security: ShortcutManager bypass, sensitive Activity exposure, PendingIntent
"""

import logging
import os
import re
import zipfile
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration (Batch4-6 quality deepening)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_A_P_K_ANALYZER = True
except ImportError:
    _HAS_A_P_K_ANALYZER = False

try:
    from src.analyzers_unified.core.ai_integration import AIIntegrationManager

    _HAS_A_I_INTEGRATION_MANAGER = True
except ImportError:
    _HAS_A_I_INTEGRATION_MANAGER = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: str = "", **kwargs: Any):  # type -> Any: ignore[misc]
        def _wrap(fn: Any) -> Any:
            fn.tool_name = name
            return fn

        return _wrap


# ──────────────────────────────────────────────────────────────
# ML model file extensions and detection patterns
# ──────────────────────────────────────────────────────────────
ML_MODEL_EXTENSIONS = {
    ".tflite": "TensorFlow Lite",
    ".onnx": "ONNX",
    ".pt": "PyTorch",
    ".pth": "PyTorch",
    ".ptl": "PyTorch Mobile",
    ".pb": "TensorFlow",
    ".caffemodel": "Caffe",
    ".mlmodel": "Core ML (unexpected in APK)",
    ".bin": None,  # could be generic; needs secondary check
}

ML_SDK_PATTERNS: List[Dict[str, Any]] = [
    {
        "name": "TensorFlow Lite",
        "indicators": [b"org.tensorflow.lite", b"TFLiteModel", b"Interpreter"],
        "import_pattern": rb"org/tensorflow/lite",
    },
    {
        "name": "Google ML Kit",
        "indicators": [b"com.google.mlkit", b"MLKitContext"],
        "import_pattern": rb"com/google/mlkit",
    },
    {
        "name": "PyTorch Mobile",
        "indicators": [b"org.pytorch", b"Module.load", b"LiteModuleLoader"],
        "import_pattern": rb"org/pytorch",
    },
    {
        "name": "ONNX Runtime",
        "indicators": [b"ai.onnxruntime", b"OrtSession", b"OrtEnvironment"],
        "import_pattern": rb"ai/onnxruntime",
    },
    {
        "name": "MediaPipe",
        "indicators": [b"com.google.mediapipe", b"SolutionBase"],
        "import_pattern": rb"com/google/mediapipe",
    },
    {
        "name": "Amazon SageMaker Edge",
        "indicators": [b"com.amazonaws.services.sagemakerruntime"],
        "import_pattern": rb"com/amazonaws/services/sagemakerruntime",
    },
]

# Binary patterns in DEX for ML-specific behaviour
ML_RISK_PATTERNS = [
    {
        "pattern": rb"loadModel|load_model|loadFile|Model\.load",
        "type": "model_loading",
        "description": "ML model loading from file system",
    },
    {
        "pattern": rb"assets/.*\.(tflite|onnx|pt|pb)",
        "type": "hardcoded_model_path",
        "description": "Hardcoded model file path in code",
    },
    {
        "pattern": rb"downloadModel|fetchModel|updateModel|remoteModel",
        "type": "remote_model_download",
        "description": "Model downloaded from remote server at runtime",
    },
    {
        "pattern": rb"setNumThreads|useGpu|useNnapi|addDelegate",
        "type": "inference_config",
        "description": "Inference configuration (thread/GPU/NNAPI)",
    },
    {
        "pattern": rb"getExternalFilesDir|getExternalStorageDirectory",
        "type": "external_storage_model",
        "description": "Model may be stored on external storage (world-readable)",
    },
]


class AuditOnDeviceMLInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_ondevice_ml_security", args_schema=AuditOnDeviceMLInput)
@standardize_tool_output
def audit_ondevice_ml_security(apk_path: str) -> Dict[str, Any]:
    """Audit on-device ML model security in an APK.

    Detects embedded ML models (TFLite/ONNX/PyTorch), checks for:
    - Unprotected model assets extractable from APK (CWE-311)
    - Remote model download without integrity verification (CWE-494)
    - Model stored on external storage (CWE-922)
    - ML SDK usage and inference configuration
    - Missing model encryption or obfuscation
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entry_names = zf.namelist()

            # ── Step 1: Find embedded ML model files ──
            model_files: List[Dict[str, Any]] = []
            for entry in entry_names:
                base = os.path.basename(entry).lower()
                ext = os.path.splitext(base)[1]
                if ext in ML_MODEL_EXTENSIONS:
                    framework = ML_MODEL_EXTENSIONS[ext]
                    if ext == ".bin":
                        # Only flag .bin if it's in a model-related directory
                        if not any(
                            kw in entry.lower() for kw in ("model", "ml", "tf", "onnx", "pytorch")
                        ):
                            continue
                        framework = "Unknown (binary)"
                    info = zf.getinfo(entry)
                    model_files.append(
                        {
                            "path": entry,
                            "framework": framework,
                            "size_bytes": info.file_size,
                            "compressed_size": info.compress_size,
                        }
                    )

            # ── Step 2: Read DEX for ML SDK and risk patterns ──
            dex_data = b""
            for entry in entry_names:
                if entry.endswith(".dex"):
                    dex_data += zf.read(entry)

            # Read manifest
            manifest_data = b""
            if "AndroidManifest.xml" in entry_names:
                manifest_data = zf.read("AndroidManifest.xml")

            # Detect ML SDKs
            detected_sdks: List[Dict[str, str]] = []
            for sdk in ML_SDK_PATTERNS:
                for indicator in sdk["indicators"]:
                    if indicator in dex_data:
                        detected_sdks.append(
                            {
                                "name": sdk["name"],
                                "matched": indicator.decode("utf-8", errors="replace"),
                            }
                        )
                        break

            # Detect risk patterns
            risk_matches: List[Dict[str, str]] = []
            for rp in ML_RISK_PATTERNS:
                if re.search(rp["pattern"], dex_data, re.IGNORECASE):
                    risk_matches.append(
                        {
                            "type": rp["type"],
                            "description": rp["description"],
                        }
                    )

            has_ml = len(model_files) > 0 or len(detected_sdks) > 0

            # ── Step 3: Build vulnerabilities ──
            vulnerabilities: List[Dict[str, Any]] = []

            if model_files:
                # Unprotected model assets
                for mf in model_files:
                    vulnerabilities.append(
                        {
                            "type": "unprotected_model_asset",
                            "severity": "high",
                            "cwe": "CWE-311",
                            "description": (
                                f"ML model '{mf['path']}' ({mf['framework']}) is embedded "
                                f"unencrypted in APK assets — extractable with standard tools"
                            ),
                            "model_path": mf["path"],
                            "model_size": mf["size_bytes"],
                        }
                    )

            # Remote model download without integrity check
            remote_download = any(r["type"] == "remote_model_download" for r in risk_matches)
            has_integrity = bool(
                re.search(
                    rb"checksum|hash|sha256|digest|verify.*model|integrity", dex_data, re.IGNORECASE
                )
            )
            if remote_download and not has_integrity:
                vulnerabilities.append(
                    {
                        "type": "remote_model_no_integrity",
                        "severity": "critical",
                        "cwe": "CWE-494",
                        "description": (
                            "App downloads ML models at runtime without integrity "
                            "verification — vulnerable to model poisoning via MitM"
                        ),
                    }
                )

            # External storage model
            external_storage = any(r["type"] == "external_storage_model" for r in risk_matches)
            if external_storage and has_ml:
                vulnerabilities.append(
                    {
                        "type": "external_storage_model",
                        "severity": "high",
                        "cwe": "CWE-922",
                        "description": (
                            "ML model may be stored on external storage — world-readable, "
                            "modifiable by other apps (model poisoning)"
                        ),
                    }
                )

            # Missing model encryption
            if model_files:
                has_encryption = bool(
                    re.search(
                        rb"encrypt.*model|model.*encrypt|AES|Cipher.*model|decrypt.*model",
                        dex_data,
                        re.IGNORECASE,
                    )
                )
                if not has_encryption:
                    vulnerabilities.append(
                        {
                            "type": "no_model_encryption",
                            "severity": "medium",
                            "cwe": "CWE-311",
                            "description": (
                                "ML model assets are not encrypted — proprietary model "
                                "architecture/weights are exposed to reverse engineering"
                            ),
                        }
                    )

            # ── Step 4: Recommendations ──
            recommendations: List[str] = []
            if model_files:
                recommendations.append(
                    "Encrypt ML model files before embedding in APK and decrypt at runtime"
                )
                recommendations.append("Use Android Keystore for model decryption key storage")
            if remote_download:
                recommendations.append(
                    "Verify model integrity (SHA-256 hash) after download before loading"
                )
            if external_storage and has_ml:
                recommendations.append(
                    "Store ML models in internal storage (app-private), not external"
                )
            if has_ml:
                recommendations.append(
                    "Consider model obfuscation to protect proprietary architecture"
                )
                recommendations.append(
                    "Implement input validation on model inference inputs to prevent adversarial attacks"
                )

            # ── Step 5: Risk level ──
            critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
            high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")
            if critical_count > 0:
                risk_level = "critical"
            elif high_count >= 2:
                risk_level = "high"
            elif high_count >= 1 or len(vulnerabilities) > 0:
                risk_level = "medium"
            elif has_ml:
                risk_level = "low"
            else:
                risk_level = "none"

            # Cross-reference artifacts
            sbom = ArtifactRegistry.find("generate_sbom")
            sbom_note = None
            if sbom:
                sbom_note = "SBOM artifact available for cross-referencing ML dependencies"

            result = {
                "has_ml_models": len(model_files) > 0,
                "has_ml_sdk": len(detected_sdks) > 0,
                "model_files": model_files,
                "detected_sdks": detected_sdks,
                "risk_patterns": risk_matches,
                "has_remote_download": remote_download,
                "has_integrity_check": has_integrity,
                "has_external_storage": external_storage and has_ml,
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
            }
            if sbom_note:
                result["sbom_crossref"] = sbom_note
            # Backend integration (quality deepening)
            if _HAS_A_P_K_ANALYZER:
                try:
                    _apk_be = APKAnalyzer(apk_path)
                    _br = _apk_be.analyze()
                    if isinstance(_br, dict):
                        result.setdefault("backend_findings", []).extend(
                            _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                        )
                        result["backend_enhanced"] = True
                except Exception:
                    pass
            ArtifactRegistry.register("audit_ondevice_ml_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_ondevice_ml_security failed: %s", e)
        return {"error": str(e)}


# ──────────────────────────────────────────────────────────────
# Dynamic Shortcut Security
# ──────────────────────────────────────────────────────────────
SHORTCUT_API_PATTERNS = [
    {
        "pattern": rb"ShortcutManager",
        "name": "ShortcutManager",
    },
    {
        "pattern": rb"setDynamicShortcuts",
        "name": "setDynamicShortcuts",
    },
    {
        "pattern": rb"addDynamicShortcuts",
        "name": "addDynamicShortcuts",
    },
    {
        "pattern": rb"pushDynamicShortcut",
        "name": "pushDynamicShortcut",
    },
    {
        "pattern": rb"ShortcutInfo\.Builder",
        "name": "ShortcutInfo.Builder",
    },
    {
        "pattern": rb"requestPinShortcut",
        "name": "requestPinShortcut",
    },
]

SHORTCUT_RISK_PATTERNS = [
    {
        "pattern": rb"setIntent.*FLAG_ACTIVITY_NEW_TASK",
        "type": "new_task_intent",
        "description": "Shortcut launches Activity in new task — may bypass task affinity security",
    },
    {
        "pattern": rb"setCategories|setRank",
        "type": "shortcut_metadata",
        "description": "Shortcut metadata configuration",
    },
    {
        "pattern": rb"setLongLived",
        "type": "long_lived_shortcut",
        "description": "Long-lived shortcut persists across app updates — cached intent may reference removed Activity",
    },
]


class AuditDynamicShortcutInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_dynamic_shortcut_security", args_schema=AuditDynamicShortcutInput)
@standardize_tool_output
def audit_dynamic_shortcut_security(apk_path: str) -> Dict[str, Any]:
    """Audit dynamic shortcut security in an APK.

    Detects ShortcutManager usage and checks for:
    - Shortcuts targeting non-exported Activities (CWE-926)
    - Shortcuts with sensitive data in intent extras (CWE-200)
    - Long-lived shortcuts with stale intent targets (CWE-672)
    - Pin shortcut without user confirmation (CWE-862)
    - Missing shortcut intent validation
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entry_names = zf.namelist()

            # Read DEX
            dex_data = b""
            for entry in entry_names:
                if entry.endswith(".dex"):
                    dex_data += zf.read(entry)

            # Read manifest
            manifest_data = b""
            if "AndroidManifest.xml" in entry_names:
                manifest_data = zf.read("AndroidManifest.xml")

            # ── Step 1: Detect Shortcut API usage ──
            api_usage: List[str] = []
            for sp in SHORTCUT_API_PATTERNS:
                if re.search(sp["pattern"], dex_data):
                    api_usage.append(sp["name"])

            has_shortcuts = "ShortcutManager" in api_usage or len(api_usage) >= 2

            if not has_shortcuts:
                return {
                    "has_shortcuts": False,
                    "api_usage": api_usage,
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # ── Step 2: Detect risk patterns ──
            risk_matches: List[Dict[str, str]] = []
            for rp in SHORTCUT_RISK_PATTERNS:
                if re.search(rp["pattern"], dex_data, re.IGNORECASE):
                    risk_matches.append(
                        {
                            "type": rp["type"],
                            "description": rp["description"],
                        }
                    )

            # ── Step 3: Build vulnerabilities ──
            vulnerabilities: List[Dict[str, Any]] = []

            # Check for sensitive data in shortcut intents
            has_sensitive_extra = bool(
                re.search(
                    rb"putExtra.*(password|token|secret|key|credential|session|auth)",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            if has_sensitive_extra:
                vulnerabilities.append(
                    {
                        "type": "sensitive_data_in_shortcut",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "Shortcut intent contains sensitive data (password/token/key) — "
                            "shortcut intents are readable by launcher apps"
                        ),
                    }
                )

            # Pin shortcut abuse
            has_pin = "requestPinShortcut" in api_usage
            if has_pin:
                # Check for user confirmation callback
                has_callback = bool(
                    re.search(
                        rb"createShortcutResultIntent|PendingIntent.*shortcut|ShortcutManager.*callback",
                        dex_data,
                        re.IGNORECASE,
                    )
                )
                if not has_callback:
                    vulnerabilities.append(
                        {
                            "type": "pin_shortcut_no_confirmation",
                            "severity": "medium",
                            "cwe": "CWE-862",
                            "description": (
                                "requestPinShortcut() without result callback — "
                                "app may not verify shortcut was actually pinned"
                            ),
                        }
                    )

            # Long-lived shortcut risk
            has_long_lived = any(r["type"] == "long_lived_shortcut" for r in risk_matches)
            if has_long_lived:
                vulnerabilities.append(
                    {
                        "type": "long_lived_shortcut_risk",
                        "severity": "medium",
                        "cwe": "CWE-672",
                        "description": (
                            "setLongLived(true) makes shortcut persist across updates — "
                            "cached intent may target removed/changed Activity"
                        ),
                    }
                )

            # New task intent in shortcut
            has_new_task = any(r["type"] == "new_task_intent" for r in risk_matches)
            if has_new_task:
                vulnerabilities.append(
                    {
                        "type": "shortcut_new_task_bypass",
                        "severity": "medium",
                        "cwe": "CWE-926",
                        "description": (
                            "Shortcut launches Activity with FLAG_ACTIVITY_NEW_TASK — "
                            "may bypass task affinity restrictions"
                        ),
                    }
                )

            # Missing shortcut validation
            has_validation = bool(
                re.search(
                    rb"isRequestPinShortcutSupported|getMaxShortcutCountPerActivity|updateShortcuts",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            if not has_validation and len(api_usage) >= 2:
                vulnerabilities.append(
                    {
                        "type": "missing_shortcut_validation",
                        "severity": "low",
                        "cwe": "CWE-754",
                        "description": (
                            "No shortcut capability validation before creation — "
                            "may cause crashes on unsupported launchers"
                        ),
                    }
                )

            # ── Step 4: Recommendations ──
            recommendations: List[str] = []
            if has_sensitive_extra:
                recommendations.append(
                    "Never put sensitive data in shortcut intent extras — use indirect references"
                )
            if has_pin:
                recommendations.append(
                    "Always provide a result callback for requestPinShortcut to confirm placement"
                )
            if has_long_lived:
                recommendations.append(
                    "Validate long-lived shortcut targets still exist after app update"
                )
            recommendations.append(
                "Use updateShortcuts() to keep shortcut intents in sync with app changes"
            )
            recommendations.append(
                "Validate shortcut count limits with getMaxShortcutCountPerActivity()"
            )

            # Risk level
            high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")
            med_count = sum(1 for v in vulnerabilities if v["severity"] == "medium")
            if high_count > 0:
                risk_level = "high"
            elif med_count >= 2:
                risk_level = "medium"
            elif len(vulnerabilities) > 0:
                risk_level = "low"
            else:
                risk_level = "info"

            # Cross-reference
            deeplink_data = ArtifactRegistry.find("validate_deep_links")
            deeplink_note = None
            if deeplink_data:
                deeplink_note = (
                    "Deep link artifact available for cross-referencing shortcut targets"
                )

            result = {
                "has_shortcuts": True,
                "api_usage": api_usage,
                "has_pin_shortcut": has_pin,
                "has_long_lived": has_long_lived,
                "risk_patterns": risk_matches,
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
            }
            if deeplink_note:
                result["deeplink_crossref"] = deeplink_note
            # Backend integration (quality deepening)
            if _HAS_A_I_INTEGRATION_MANAGER:
                try:
                    _aim = AIIntegrationManager()
                    _enhanced = _aim.enhance_analysis_result(result)
                    if isinstance(_enhanced, dict):
                        result.update({k: v for k, v in _enhanced.items() if k not in result})
                        result["backend_enhanced"] = True
                except Exception:
                    pass
            ArtifactRegistry.register("audit_dynamic_shortcut_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_dynamic_shortcut_security failed: %s", e)
        return {"error": str(e)}
