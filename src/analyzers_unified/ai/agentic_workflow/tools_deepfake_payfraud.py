#!/usr/bin/env python3
"""
Deepfake / AI Content Detection & Payment Fraud / Transaction Tampering (iter30 C106)
=====================================================================================

2 tools:
  - detect_deepfake_ai_content_risks: Detect missing liveness detection
    for biometric auth, no synthetic media verification, vulnerable
    face/voice recognition, camera feed injection susceptibility, and
    AI-generated document acceptance.
  - detect_payment_fraud_risks: Detect client-side price manipulation,
    unsigned transaction payloads, missing payment receipt verification,
    order amount tampering via proxy, and currency/quantity overflow.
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

# Backend integration (quality deepening)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_A_P_K_ANALYZER = True
except ImportError:
    _HAS_A_P_K_ANALYZER = False

try:
    from src.analyzers_unified.core.security_rules import SecurityRulesEngine

    _HAS_SECURITY_RULES_ENGINE = True
except ImportError:
    _HAS_SECURITY_RULES_ENGINE = False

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
# Deepfake / AI-Generated Content Patterns
# ──────────────────────────────────────────────────────────────

DEEPFAKE_DEX_PATTERNS = {
    "no_liveness_detection": {
        "pattern": rb"(?:FaceDetector|FaceRecognition|BiometricPrompt|faceAuth|faceVerify|facialRecognition)[^\x00]{0,300}(?:verify|authenticate|match|compare|identify)[^\x00]{0,200}(?!liveness|livenessCheck|antiSpoof|blinkDetect|depthMap|3D|challenge|action)",
        "severity": "high",
        "cwe": "CWE-287",
        "description": "No liveness detection for face auth (facial recognition without anti-spoofing; vulnerable to photo/video/mask replay attacks)",
    },
    "no_synthetic_media_check": {
        "pattern": rb"(?:MediaRecorder|camera|video|image|photo|capture|MediaStore)[^\x00]{0,300}(?:upload|send|submit|verify|process|analyze)[^\x00]{0,200}(?!deepfake|synthetic|aiGenerated|manipulated|authenticity|c2pa|metadata|exif|integrity)",
        "severity": "medium",
        "cwe": "CWE-345",
        "description": "No synthetic media verification (uploaded media not checked for AI generation/manipulation; deepfake content accepted as genuine)",
    },
    "vulnerable_voice_recognition": {
        "pattern": rb"(?:SpeechRecognizer|voiceAuth|voicePrint|speakerVerification|voiceId|voiceBiometric)[^\x00]{0,300}(?:verify|authenticate|match|identify)[^\x00]{0,200}(?!liveness|challenge|anti\s*spoof|replay\s*detect|noise|freshness|nonce)",
        "severity": "high",
        "cwe": "CWE-287",
        "description": "Vulnerable voice recognition (voice biometric without replay/synthesis detection; AI voice cloning can bypass authentication)",
    },
    "camera_feed_injection": {
        "pattern": rb"(?:CameraManager|Camera2|CameraX|SurfaceTexture|Preview)[^\x00]{0,300}(?:open|start|capture|preview|frame)[^\x00]{0,200}(?!integrity|secure|virtual\s*camera\s*detect|mock\s*camera|isVirtualCamera|checkCamera)",
        "severity": "high",
        "cwe": "CWE-290",
        "description": "Camera feed injection susceptible (camera API used without virtual camera detection; attackers can inject pre-recorded video feeds)",
    },
    "ai_document_acceptance": {
        "pattern": rb"(?:OCR|documentScan|idVerification|kycCheck|passportScan|licenseScan|documentCapture)[^\x00]{0,300}(?:verify|validate|process|submit|accept)[^\x00]{0,200}(?!tamper|forgery|synthetic|aiGenerated|nfc|chip|hologram|watermark)",
        "severity": "high",
        "cwe": "CWE-345",
        "description": "AI-generated document acceptance (document verification without forgery/tamper detection; AI-generated fake IDs may pass validation)",
    },
}

DEEPFAKE_SAFE_PATTERNS = {
    "liveness_detection": rb"(?:livenessCheck|antiSpoofing|blinkDetection|depthMap|3DFace|challengeResponse|faceLiveness|iProov|FaceTec|BioID)[^\x00]{0,200}(?:detect|check|verify|enforce|require|pass)",
    "media_authenticity": rb"(?:C2PA|contentCredentials|contentAuthenticity|exifVerify|metadataCheck|deepfakeDetect|syntheticDetect)[^\x00]{0,200}(?:verify|check|validate|detect|analyze|scan)",
    "replay_protection": rb"(?:replayProtection|nonce|challenge|freshness|timestamp\s*verify|one\s*time|antireplay)[^\x00]{0,200}(?:voice|face|biometric|auth|verify|check)",
}


class DetectDeepfakeInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectPayFraudInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_deepfake_ai_content_risks", args_schema=DetectDeepfakeInput)
@standardize_tool_output
def detect_deepfake_ai_content_risks(apk_path: str) -> Dict[str, Any]:
    """Detect deepfake and AI-generated content vulnerabilities. Finds
    missing liveness detection for biometric auth, absent synthetic media
    verification, vulnerable voice recognition, camera feed injection
    susceptibility, and AI-generated document acceptance.

    Maps to CWE-287 (Improper Authentication), CWE-345 (Insufficient
    Verification of Data Authenticity), CWE-290 (Authentication Bypass
    by Spoofing).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in DEEPFAKE_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in DEEPFAKE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_liveness = any(s["pattern"] == "liveness_detection" for s in safe_patterns)
    has_media_auth = any(s["pattern"] == "media_authenticity" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_deepfake_ai_content_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_liveness": has_liveness,
        "has_media_auth": has_media_auth,
        "vulnerabilities": vulnerabilities,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "vulnerabilities": len(vulnerabilities),
            "safe_patterns": len(safe_patterns),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(v["vulnerability"] == "no_liveness_detection" for v in vulnerabilities):
        result["remediation"].append(
            "Add liveness detection (blink/nod/depth) before accepting facial biometric; use certified SDK like iProov/FaceTec"
        )
    if any(v["vulnerability"] == "no_synthetic_media_check" for v in vulnerabilities):
        result["remediation"].append(
            "Verify uploaded media authenticity via C2PA/EXIF metadata; implement AI-based deepfake detection for critical content"
        )
    if any(v["vulnerability"] == "vulnerable_voice_recognition" for v in vulnerabilities):
        result["remediation"].append(
            "Add challenge-response and replay protection for voice auth; use nonce-based phrases; detect synthesized audio patterns"
        )
    if any(v["vulnerability"] == "camera_feed_injection" for v in vulnerabilities):
        result["remediation"].append(
            "Detect virtual camera apps and camera API hooks; verify camera hardware ID; reject injected video feeds"
        )
    if any(v["vulnerability"] == "ai_document_acceptance" for v in vulnerabilities):
        result["remediation"].append(
            "Implement document tamper detection with NFC chip reading for passports; check hologram/watermark presence; use certified eKYC"
        )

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
    ArtifactRegistry.register("detect_deepfake_ai_content_risks", result)
    return result


# ──────────────────────────────────────────────────────────────
# Payment Fraud / Transaction Tampering Patterns
# ──────────────────────────────────────────────────────────────

PAYFRAUD_DEX_PATTERNS = {
    "client_side_price": {
        "pattern": rb"(?:price|amount|total|cost|fee|charge|subtotal)[^\x00]{0,300}(?:TextView|EditText|Intent|putExtra|SharedPreferences|Bundle|param)[^\x00]{0,200}(?:send|submit|checkout|pay|purchase|order)[^\x00]{0,200}(?!server|api|backend|verify|validate|sign|hash)",
        "severity": "critical",
        "cwe": "CWE-602",
        "description": "Client-side price manipulation (transaction amount sourced from UI/local storage; attackers can modify price before submission)",
    },
    "unsigned_transaction": {
        "pattern": rb"(?:transaction|payment|order|transfer|checkout)[^\x00]{0,300}(?:send|submit|post|request|execute)[^\x00]{0,200}(?:amount|price|quantity|total|currency)[^\x00]{0,200}(?!sign|hmac|hash|signature|token|nonce|encrypt|verify)",
        "severity": "critical",
        "cwe": "CWE-345",
        "description": "Unsigned transaction payload (payment data sent without cryptographic signature; man-in-the-middle can modify amounts)",
    },
    "no_receipt_verification": {
        "pattern": rb"(?:BillingClient|InAppPurchase|purchaseToken|orderId|receipt)[^\x00]{0,300}(?:acknowledge|consume|complete|finish)[^\x00]{0,200}(?!verify|validate|server|backend|api|check|receipt\s*verify)",
        "severity": "high",
        "cwe": "CWE-345",
        "description": "No payment receipt verification (in-app purchase completed without server-side receipt validation; vulnerable to fake purchase exploits)",
    },
    "amount_overflow_risk": {
        "pattern": rb"(?:parseInt|parseLong|parseFloat|parseDouble|Integer\.valueOf|Long\.valueOf)[^\x00]{0,300}(?:amount|price|quantity|total|count|balance|credit)[^\x00]{0,200}(?!max|min|range|bound|limit|overflow|check|validate|clamp)",
        "severity": "high",
        "cwe": "CWE-190",
        "description": "Amount overflow risk (payment amounts parsed without bounds checking; integer overflow can result in negative prices or huge quantities)",
    },
    "discount_code_bruteforce": {
        "pattern": rb"(?:coupon|discount|promo|voucher|referral|gift\s*code)[^\x00]{0,300}(?:apply|redeem|validate|check|submit)[^\x00]{0,200}(?!rateLimit|throttle|lockout|captcha|maxAttempts|cooldown|delay|backoff)",
        "severity": "medium",
        "cwe": "CWE-799",
        "description": "Discount code brute-force vulnerable (coupon/promo validation without rate limiting; attackers can enumerate valid codes)",
    },
}

PAYFRAUD_SAFE_PATTERNS = {
    "server_side_pricing": rb"(?:server|api|backend)[^\x00]{0,200}(?:price|amount|total|calculate|verify)[^\x00]{0,200}(?:order|transaction|payment|checkout|purchase)",
    "transaction_signing": rb"(?:sign|hmac|hash|signature|nonce)[^\x00]{0,200}(?:transaction|payment|order|transfer|amount|request)[^\x00]{0,200}(?:verify|validate|check|create|generate)",
    "receipt_validation": rb"(?:verifyReceipt|receiptVerification|serverVerify|validatePurchase|verifyPurchase)[^\x00]{0,200}(?:server|api|backend|google|apple|play|store)",
}


@tool("detect_payment_fraud_risks", args_schema=DetectPayFraudInput)
@standardize_tool_output
def detect_payment_fraud_risks(apk_path: str) -> Dict[str, Any]:
    """Detect payment fraud and transaction tampering vulnerabilities.
    Finds client-side price manipulation, unsigned transaction payloads,
    missing receipt verification, amount overflow risks, and discount
    code brute-force susceptibility.

    Maps to CWE-602 (Client-Side Enforcement of Server-Side Security),
    CWE-345 (Insufficient Verification), CWE-190 (Integer Overflow),
    CWE-799 (Improper Control of Interaction Frequency).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in PAYFRAUD_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in PAYFRAUD_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_server_pricing = any(s["pattern"] == "server_side_pricing" for s in safe_patterns)
    has_tx_signing = any(s["pattern"] == "transaction_signing" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_payment_fraud_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_server_pricing": has_server_pricing,
        "has_tx_signing": has_tx_signing,
        "vulnerabilities": vulnerabilities,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "vulnerabilities": len(vulnerabilities),
            "safe_patterns": len(safe_patterns),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(v["vulnerability"] == "client_side_price" for v in vulnerabilities):
        result["remediation"].append(
            "Calculate all prices server-side; never trust client-submitted amounts; use product IDs instead of prices in checkout"
        )
    if any(v["vulnerability"] == "unsigned_transaction" for v in vulnerabilities):
        result["remediation"].append(
            "Sign all transaction payloads with HMAC/RSA; include nonce and timestamp; verify signature server-side before processing"
        )
    if any(v["vulnerability"] == "no_receipt_verification" for v in vulnerabilities):
        result["remediation"].append(
            "Verify all purchase receipts server-side via Google Play/Apple Store APIs; never grant entitlements based on client-only validation"
        )
    if any(v["vulnerability"] == "amount_overflow_risk" for v in vulnerabilities):
        result["remediation"].append(
            "Validate all numeric amounts with bounds checking; use BigDecimal for monetary values; reject negative/overflow values"
        )
    if any(v["vulnerability"] == "discount_code_bruteforce" for v in vulnerabilities):
        result["remediation"].append(
            "Rate-limit coupon/promo code validation; implement CAPTCHA after failed attempts; use cryptographically random codes"
        )

    # Backend integration (quality deepening)
    if _HAS_SECURITY_RULES_ENGINE:
        try:
            _be = SecurityRulesEngine()
            _br = _be.scan_apk(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("detect_payment_fraud_risks", result)
    return result
