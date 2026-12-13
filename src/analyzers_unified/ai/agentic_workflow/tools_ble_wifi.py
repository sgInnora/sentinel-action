#!/usr/bin/env python3
"""
Bluetooth/BLE Security & WiFi Security (iter30 C92)
====================================================

2 tools:
  - audit_bluetooth_ble_security: Detect BLE cleartext data transmission,
    weak pairing modes (JustWorks/no MITM protection), GATT sensitive
    attribute exposure, Bluetooth device info leakage, and insecure
    Bluetooth socket communication.
  - detect_wifi_security_risks: Find WiFi Direct P2P security issues,
    hotspot credential leakage, cleartext WiFi password storage,
    SSID/BSSID tracking, and open WiFi auto-connect without validation.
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
# Bluetooth / BLE Security Patterns
# ──────────────────────────────────────────────────────────────

BLE_DEX_PATTERNS = {
    "ble_cleartext_data": {
        "pattern": rb"(?:BluetoothGatt|writeCharacteristic|readCharacteristic|BluetoothGattCallback)[^\x00]{0,300}(?:password|token|credential|key|secret|pin|ssn|card)[^\x00]{0,200}(?!encrypt|cipher|AES|SecretKey)",
        "severity": "critical",
        "cwe": "CWE-319",
        "description": "Sensitive data transmitted over BLE in cleartext (passwords/tokens sent via GATT characteristics without encryption)",
    },
    "weak_pairing_mode": {
        "pattern": rb"(?:BluetoothDevice|createBond|createInsecureRfcommSocket|BOND_BONDING)[^\x00]{0,300}(?:JustWorks|NO_MITM|TRANSPORT_LE|createInsecure|listenUsingInsecureRfcomm)",
        "severity": "high",
        "cwe": "CWE-287",
        "description": "Weak Bluetooth pairing mode (JustWorks/no MITM protection enables eavesdropping and MITM attacks)",
    },
    "gatt_sensitive_exposure": {
        "pattern": rb"(?:BluetoothGattService|addCharacteristic|BluetoothGattCharacteristic)[^\x00]{0,300}(?:PROPERTY_READ|PERMISSION_READ|PROPERTY_WRITE)[^\x00]{0,200}(?:health|heart|glucose|medical|biometric|location|identity)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "GATT service exposes sensitive health/biometric data (medical or identity data readable via BLE characteristics)",
    },
    "bt_device_info_leak": {
        "pattern": rb"(?:BluetoothAdapter|getAddress|getName|getRemoteDevice|getBondedDevices)[^\x00]{0,300}(?:Log\.|broadcast|Intent|putExtra|SharedPreferences|send|transmit)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Bluetooth device info leaked (MAC address/device name logged or broadcast to other apps)",
    },
    "insecure_bt_socket": {
        "pattern": rb"(?:createInsecureRfcommSocketToServiceRecord|listenUsingInsecureRfcommWithServiceRecord|createInsecureL2capChannel)[^\x00]{0,300}(?:connect|accept|getInputStream|getOutputStream)",
        "severity": "high",
        "cwe": "CWE-319",
        "description": "Insecure Bluetooth socket without encryption (RFCOMM/L2CAP channel allows MITM interception)",
    },
}

BLE_SAFE_PATTERNS = {
    "secure_pairing": rb"(?:createRfcommSocketToServiceRecord|listenUsingRfcommWithServiceRecord|TRANSPORT_BREDR|createBond)[^\x00]{0,200}(?:secure|encrypt|MITM|authenticated)",
    "ble_encryption": rb"(?:BluetoothGatt|writeCharacteristic|readCharacteristic)[^\x00]{0,200}(?:encrypt|cipher|AES|SecretKey|KeyStore)",
    "bt_permission_check": rb"(?:BLUETOOTH_CONNECT|BLUETOOTH_SCAN|checkSelfPermission|requestPermissions)[^\x00]{0,200}(?:bluetooth|BLE|BLUETOOTH)",
}


class AuditBleInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectWifiInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_bluetooth_ble_security", args_schema=AuditBleInput)
@standardize_tool_output
def audit_bluetooth_ble_security(apk_path: str) -> Dict[str, Any]:
    """Audit Bluetooth and BLE security vulnerabilities. Detects cleartext
    BLE data transmission, weak pairing modes, GATT sensitive attribute
    exposure, Bluetooth device info leakage, and insecure RFCOMM/L2CAP
    socket communication.

    Maps to CWE-319 (Cleartext Transmission), CWE-287 (Improper Auth),
    CWE-200 (Info Exposure).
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
    for name, info in BLE_DEX_PATTERNS.items():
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
    for name, pattern in BLE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_secure_pairing = any(s["pattern"] == "secure_pairing" for s in safe_patterns)
    has_ble_encryption = any(s["pattern"] == "ble_encryption" for s in safe_patterns)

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
        "tool": "audit_bluetooth_ble_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_secure_pairing": has_secure_pairing,
        "has_ble_encryption": has_ble_encryption,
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

    if any(v["vulnerability"] == "ble_cleartext_data" for v in vulnerabilities):
        result["remediation"].append(
            "Encrypt all sensitive data before BLE transmission; use AES-CCM or application-layer encryption over GATT characteristics"
        )
    if any(v["vulnerability"] == "weak_pairing_mode" for v in vulnerabilities):
        result["remediation"].append(
            "Use Secure Connections pairing with MITM protection; avoid JustWorks and createInsecureRfcommSocket"
        )
    if any(v["vulnerability"] == "insecure_bt_socket" for v in vulnerabilities):
        result["remediation"].append(
            "Replace createInsecureRfcommSocket with createRfcommSocketToServiceRecord for encrypted RFCOMM channels"
        )
    if any(v["vulnerability"] == "gatt_sensitive_exposure" for v in vulnerabilities):
        result["remediation"].append(
            "Require authentication for GATT characteristics exposing health/biometric data; use PERMISSION_READ_ENCRYPTED"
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
    ArtifactRegistry.register("audit_bluetooth_ble_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# WiFi Security / WiFi Direct Patterns
# ──────────────────────────────────────────────────────────────

WIFI_DEX_PATTERNS = {
    "wifi_direct_no_auth": {
        "pattern": rb"(?:WifiP2pManager|createGroup|connect|discoverPeers|WifiP2pConfig)[^\x00]{0,300}(?:WIFI_P2P|p2p|direct|group|peer)[^\x00]{0,200}(?!password|passphrase|WPS_PBC|authenticate|verify)",
        "severity": "high",
        "cwe": "CWE-306",
        "description": "WiFi Direct group without authentication (P2P connection established without password/WPS verification)",
    },
    "wifi_credential_plaintext": {
        "pattern": rb"(?:WifiConfiguration|WifiManager|addNetwork|updateNetwork)[^\x00]{0,300}(?:preSharedKey|wepKeys|password|passphrase|SSID)[^\x00]{0,200}(?:SharedPreferences|putString|SQLite|Log\.|print)",
        "severity": "critical",
        "cwe": "CWE-312",
        "description": "WiFi credentials stored in plaintext (SSID/password saved to SharedPreferences or logged)",
    },
    "hotspot_credential_leak": {
        "pattern": rb"(?:WifiManager|startLocalOnlyHotspot|setWifiApConfiguration|SoftApConfiguration)[^\x00]{0,300}(?:password|passphrase|key|SSID)[^\x00]{0,200}(?:Log\.|broadcast|Intent|putExtra|send)",
        "severity": "high",
        "cwe": "CWE-532",
        "description": "Hotspot credentials leaked (AP password/SSID logged or broadcast to other components)",
    },
    "ssid_bssid_tracking": {
        "pattern": rb"(?:WifiInfo|getSSID|getBSSID|getScanResults|WifiManager)[^\x00]{0,300}(?:collect|track|send|upload|analytics|server|http|api|POST)",
        "severity": "high",
        "cwe": "CWE-359",
        "description": "WiFi SSID/BSSID used for tracking (network identifiers collected and sent to remote servers)",
    },
    "open_wifi_autoconnect": {
        "pattern": rb"(?:WifiConfiguration|WifiManager|addNetwork|enableNetwork)[^\x00]{0,300}(?:OPEN|KeyMgmt\.NONE|allowedKeyManagement)[^\x00]{0,200}(?:auto|connect|enable|reconnect)",
        "severity": "high",
        "cwe": "CWE-295",
        "description": "Auto-connect to open WiFi networks (device automatically joins unencrypted networks without user consent)",
    },
}

WIFI_SAFE_PATTERNS = {
    "wifi_encrypted_storage": rb"(?:WifiConfiguration|preSharedKey|password|passphrase)[^\x00]{0,200}(?:EncryptedSharedPreferences|KeyStore|encrypt|cipher|AES)",
    "wifi_certificate_validation": rb"(?:WifiEnterpriseConfig|setCaCertificate|setClientCertificate|TLS|EAP)[^\x00]{0,200}(?:verify|validate|certificate|cert)",
    "wifi_permission_check": rb"(?:ACCESS_FINE_LOCATION|ACCESS_WIFI_STATE|CHANGE_WIFI_STATE|checkSelfPermission)[^\x00]{0,200}(?:wifi|WIFI|network)",
}


@tool("detect_wifi_security_risks", args_schema=DetectWifiInput)
@standardize_tool_output
def detect_wifi_security_risks(apk_path: str) -> Dict[str, Any]:
    """Detect WiFi and WiFi Direct security risks. Finds WiFi Direct
    groups without authentication, plaintext WiFi credential storage,
    hotspot credential leakage, SSID/BSSID tracking, and open WiFi
    auto-connect without validation.

    Maps to CWE-306 (Missing Auth), CWE-312 (Cleartext Storage),
    CWE-532 (Log Exposure), CWE-359 (Privacy Violation), CWE-295 (Cert).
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
    for name, info in WIFI_DEX_PATTERNS.items():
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
    for name, pattern in WIFI_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_encrypted_storage = any(s["pattern"] == "wifi_encrypted_storage" for s in safe_patterns)
    has_cert_validation = any(s["pattern"] == "wifi_certificate_validation" for s in safe_patterns)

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
        "tool": "detect_wifi_security_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_encrypted_storage": has_encrypted_storage,
        "has_cert_validation": has_cert_validation,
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

    if any(v["vulnerability"] == "wifi_credential_plaintext" for v in vulnerabilities):
        result["remediation"].append(
            "Store WiFi credentials in EncryptedSharedPreferences or Android Keystore; never log or save passwords in plaintext"
        )
    if any(v["vulnerability"] == "wifi_direct_no_auth" for v in vulnerabilities):
        result["remediation"].append(
            "Require WPS or custom authentication for WiFi Direct groups; validate peer identity before data exchange"
        )
    if any(v["vulnerability"] == "ssid_bssid_tracking" for v in vulnerabilities):
        result["remediation"].append(
            "Do not collect or transmit SSID/BSSID for tracking; use randomized identifiers per Android 10+ privacy guidelines"
        )
    if any(v["vulnerability"] == "open_wifi_autoconnect" for v in vulnerabilities):
        result["remediation"].append(
            "Never auto-connect to open WiFi; require WPA2/WPA3 and validate network certificates before connecting"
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
    ArtifactRegistry.register("detect_wifi_security_risks", result)
    return result
