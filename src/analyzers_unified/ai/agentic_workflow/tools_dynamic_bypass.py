"""
LangGraph Agent Tools: Dynamic Bypass — 动态分析与反检测绕过工具集
================================================================
Auto-discovered by tool_registry.py

5 tools:
- bypass_vm_detection: VM/模拟器检测绕过
- analyze_keygen_mechanism: 密钥生成机制分析
- analyze_wasm_binary: WASM二进制分析
- decrypt_with_ai: AI增强解密分析
- detect_tapjacking: Tapjacking/覆盖攻击检测
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from langchain_core.tools import tool
from pydantic import BaseModel, Field

from .tool_output import ArtifactRegistry, standardize_tool_output


logger = logging.getLogger(__name__)

# ============================================================================
# Backend imports
# ============================================================================

try:
    from src.analyzers_unified.dynamic_analyzer.vm_detection_bypass import VMDetectionBypass

    _HAS_VM_BYPASS = True
except ImportError:
    _HAS_VM_BYPASS = False

try:
    from src.analyzers_unified.dynamic_analyzer.keygen import KeygenAnalyzer

    _HAS_KEYGEN = True
except ImportError:
    _HAS_KEYGEN = False

try:
    from src.analyzers_unified.dynamic_analyzer.wasm_analyzer import WASMAnalyzer

    _HAS_WASM = True
except ImportError:
    _HAS_WASM = False

try:
    from src.analyzers_unified.deobfuscation.ai_enhanced_decryption import AIEnhancedDecryptor

    _HAS_AI_DECRYPT = True
except ImportError:
    _HAS_AI_DECRYPT = False

try:
    from src.analyzers_unified.formats.apk.tapjacking_detector import TapjackingDetector

    _HAS_TAPJACKING = True
except ImportError:
    _HAS_TAPJACKING = False


# ============================================================================
# Input Schemas
# ============================================================================


class VMBypassInput(BaseModel):
    apk_path: str = Field(description="APK文件路径")
    device_id: str = Field(default="", description="目标设备ID")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class KeygenInput(BaseModel):
    binary_path: str = Field(description="二进制文件路径")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class WASMInput(BaseModel):
    wasm_path: str = Field(description="WASM文件路径")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class AIDecryptInput(BaseModel):
    encrypted_data: str = Field(description="加密数据(hex/base64)")
    context: Dict[str, Any] = Field(default={}, description="上下文信息(算法提示/密钥线索)")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


class TapjackingInput(BaseModel):
    apk_path: str = Field(description="APK文件路径")
    workspace_dir: str = Field(default="/tmp", description="工作目录")


# ============================================================================
# Tools
# ============================================================================


@tool("bypass_vm_detection", args_schema=VMBypassInput)
@standardize_tool_output
def bypass_vm_detection(
    apk_path: str,
    device_id: str = "",
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """检测并绕过VM/模拟器检测机制 — 识别9+种反调试技术并生成bypass方案。"""
    if not _HAS_VM_BYPASS:
        return {"success": False, "error": "VMDetectionBypass not available", "status": "error"}
    try:
        bypasser = VMDetectionBypass()
        result = bypasser.analyze(apk_path, device_id=device_id or None)
        detections = (
            result.get("detections", [])
            if isinstance(result, dict)
            else getattr(result, "detections", [])
        )
        bypasses = (
            result.get("bypasses", [])
            if isinstance(result, dict)
            else getattr(result, "bypasses", [])
        )
        output = {
            "detections_found": len(detections),
            "bypasses_generated": len(bypasses),
            "detections": detections[:30],
            "bypasses": bypasses[:20],
            "apk_path": apk_path,
        }
        ArtifactRegistry.register("bypass_vm_detection", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("VM detection bypass failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("analyze_keygen_mechanism", args_schema=KeygenInput)
@standardize_tool_output
def analyze_keygen_mechanism(
    binary_path: str,
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """分析密钥生成与许可证验证机制 — 识别密钥派生算法和验证逻辑。"""
    if not _HAS_KEYGEN:
        return {"success": False, "error": "KeygenAnalyzer not available", "status": "error"}
    try:
        analyzer = KeygenAnalyzer()
        result = analyzer.analyze(binary_path)
        algorithms = (
            result.get("algorithms", [])
            if isinstance(result, dict)
            else getattr(result, "algorithms", [])
        )
        validation_logic = (
            result.get("validation_logic", {})
            if isinstance(result, dict)
            else getattr(result, "validation_logic", {})
        )
        output = {
            "algorithms_found": len(algorithms),
            "algorithms": algorithms[:20],
            "validation_logic": validation_logic,
            "binary_path": binary_path,
        }
        ArtifactRegistry.register("analyze_keygen_mechanism", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Keygen analysis failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("analyze_wasm_binary", args_schema=WASMInput)
@standardize_tool_output
def analyze_wasm_binary(
    wasm_path: str,
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """分析WebAssembly二进制安全性 — 函数导入导出/内存安全/密码学使用检查。"""
    if not _HAS_WASM:
        return {"success": False, "error": "WASMAnalyzer not available", "status": "error"}
    try:
        analyzer = WASMAnalyzer()
        result = analyzer.analyze(wasm_path)
        functions = (
            result.get("functions", [])
            if isinstance(result, dict)
            else getattr(result, "functions", [])
        )
        vulnerabilities = (
            result.get("vulnerabilities", [])
            if isinstance(result, dict)
            else getattr(result, "vulnerabilities", [])
        )
        output = {
            "functions_count": len(functions),
            "vulnerabilities_found": len(vulnerabilities),
            "functions": functions[:50],
            "vulnerabilities": vulnerabilities[:30],
            "wasm_path": wasm_path,
        }
        ArtifactRegistry.register("analyze_wasm_binary", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("WASM analysis failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("decrypt_with_ai", args_schema=AIDecryptInput)
@standardize_tool_output
def decrypt_with_ai(
    encrypted_data: str,
    context: Optional[Dict[str, Any]] = None,
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """AI增强解密分析 — 利用模式识别推断加密算法并尝试解密。"""
    if not _HAS_AI_DECRYPT:
        return {"success": False, "error": "AIEnhancedDecryptor not available", "status": "error"}
    try:
        decryptor = AIEnhancedDecryptor()
        result = decryptor.analyze(encrypted_data, context=context or {})
        algorithm = (
            result.get("algorithm", "unknown")
            if isinstance(result, dict)
            else getattr(result, "algorithm", "unknown")
        )
        confidence = (
            result.get("confidence", 0.0)
            if isinstance(result, dict)
            else getattr(result, "confidence", 0.0)
        )
        decrypted = (
            result.get("decrypted", None)
            if isinstance(result, dict)
            else getattr(result, "decrypted", None)
        )
        output = {
            "detected_algorithm": algorithm,
            "confidence": float(confidence),
            "decrypted": bool(decrypted),
            "decrypted_preview": str(decrypted)[:200] if decrypted else None,
        }
        ArtifactRegistry.register("decrypt_with_ai", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("AI decryption failed")
        return {"success": False, "error": str(e), "status": "error"}


@tool("detect_tapjacking", args_schema=TapjackingInput)
@standardize_tool_output
def detect_tapjacking(
    apk_path: str,
    workspace_dir: str = "/tmp",
) -> Dict[str, Any]:
    """检测Tapjacking/覆盖攻击漏洞 — 分析Activity的filterTouchesWhenObscured和FLAG_SECURE设置。"""
    if not _HAS_TAPJACKING:
        return {"success": False, "error": "TapjackingDetector not available", "status": "error"}
    try:
        detector = TapjackingDetector()
        # TapjackingDetector.analyze() takes apk_info dict, not file path
        apk_info = {"manifest": {}, "activities": [], "webviews": []}
        try:
            from androguard.core.apk import APK

            a = APK(apk_path)
            apk_info["manifest"] = (
                a.get_android_manifest_xml().toxml()
                if hasattr(a, "get_android_manifest_xml")
                else {}
            )
            apk_info["activities"] = a.get_activities() or []
        except Exception:
            pass  # Fallback to empty info, detector handles gracefully
        result = detector.analyze(apk_info)
        # TapjackingResult has .findings, .risk_score, .vulnerable_activities
        if hasattr(result, "findings"):
            vulnerabilities = result.findings
            risk_level = (
                f"score:{result.risk_score}" if hasattr(result, "risk_score") else "unknown"
            )
        elif isinstance(result, dict):
            vulnerabilities = result.get("findings", result.get("vulnerabilities", []))
            risk_level = result.get("risk_level", "unknown")
        else:
            vulnerabilities = []
            risk_level = "unknown"
        output = {
            "vulnerabilities_found": len(vulnerabilities),
            "risk_level": risk_level,
            "vulnerabilities": vulnerabilities[:30],
            "apk_path": apk_path,
        }
        ArtifactRegistry.register("detect_tapjacking", output)
        return {"success": True, "status": "completed", **output}
    except Exception as e:
        logger.exception("Tapjacking detection failed")
        return {"success": False, "error": str(e), "status": "error"}
