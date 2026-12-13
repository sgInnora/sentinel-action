#!/usr/bin/env python3
"""
BLE Hardware Wallet Security Analysis
======================================

5 tools for auditing BLE communication security in hardware wallet apps
(imKey/Ledger/Trezor/OneKey/CoolWallet):

  - audit_ble_hw_wallet_binding: BLE binding flow security audit
  - analyze_ble_gatt_protocol: GATT service/characteristic protocol analysis
  - assess_ble_attack_surface: Known BLE attack vector assessment
  - generate_ble_frida_hooks: Dynamic Frida hook script generation
  - detect_hw_wallet_crypto_flaws: Hardware wallet cryptographic flaw detection
"""

import logging
import math
import os
import re
import zipfile
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration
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
# Known Hardware Wallet BLE Identifiers
# ──────────────────────────────────────────────────────────────

HW_WALLET_SIGNATURES = {
    "imkey": {
        "packages": [
            "im.imkey",
            "com.mk.imkeylibrary",
            "im.token",
            "token.im",
        ],
        "ble_prefixes": ["imKey", "imkey", "IMKEY"],
        "se_chip": "Infineon SLE78 (CC EAL6+)",
        "binding_mechanism": "binding_code + pin",
    },
    "ledger": {
        "packages": [
            "com.ledger",
            "co.ledger",
            "com.btchip",
        ],
        "ble_prefixes": ["Nano X", "Ledger", "Nano S Plus"],
        "se_chip": "ST33J2M0 (CC EAL5+)",
        "binding_mechanism": "numeric_comparison",
    },
    "trezor": {
        "packages": ["io.trezor", "com.trezor"],
        "ble_prefixes": ["Trezor"],
        "se_chip": "ATECC608A (no CC)",
        "binding_mechanism": "usb_only_or_ble_passkey",
    },
    "onekey": {
        "packages": ["so.onekey", "com.bixin"],
        "ble_prefixes": ["OneKey", "Bixin"],
        "se_chip": "SE variant",
        "binding_mechanism": "numeric_comparison",
    },
    "coolwallet": {
        "packages": ["com.coolbitx"],
        "ble_prefixes": ["CoolWallet"],
        "se_chip": "CC EAL5+",
        "binding_mechanism": "numeric_comparison",
    },
}

# ──────────────────────────────────────────────────────────────
# BLE Binding Security Patterns (DEX-level)
# ──────────────────────────────────────────────────────────────

BLE_BINDING_PATTERNS = {
    "weak_binding_code_storage": {
        "pattern": rb"(?:binding[_\-]?code|bindCode|pairingCode|device[_\-]?code)"
        rb"[^\x00]{0,300}"
        rb"(?:SharedPreferences|putString|getSharedPreferences|"
        rb"SQLiteDatabase|insert|ContentValues)",
        "severity": "critical",
        "cwe": "CWE-312",
        "description": (
            "Binding code stored in plaintext (SharedPreferences/SQLite "
            "without encryption enables extraction on rooted devices)"
        ),
    },
    "justworks_pairing": {
        "pattern": rb"(?:TRANSPORT_LE|createBond|BluetoothDevice)"
        rb"[^\x00]{0,300}"
        rb"(?:JustWorks|NO_MITM|PAIRING_VARIANT_CONSENT|"
        rb"createInsecureRfcomm|listenUsingInsecure)",
        "severity": "critical",
        "cwe": "CWE-287",
        "description": (
            "JustWorks/NO_MITM pairing mode detected "
            "(no user confirmation, vulnerable to passive eavesdropping "
            "and MITM attacks)"
        ),
    },
    "numeric_comparison_present": {
        "pattern": rb"(?:PAIRING_VARIANT_PASSKEY_CONFIRMATION|"
        rb"ACTION_PAIRING_REQUEST|EXTRA_PAIRING_VARIANT|"
        rb"setPairingConfirmation|setPin|"
        rb"NumericComparison|PAIRING_VARIANT_DISPLAY)",
        "severity": "info",
        "cwe": "",
        "description": (
            "Numeric Comparison pairing detected (secure against MITM when properly implemented)"
        ),
    },
    "binding_code_cleartext_tx": {
        "pattern": rb"(?:binding[_\-]?code|bindCode|pairingCode)"
        rb"[^\x00]{0,200}"
        rb"(?:writeCharacteristic|BluetoothGatt\.write|"
        rb"getBytes|toByteArray)"
        rb"[^\x00]{0,200}"
        rb"(?!encrypt|cipher|AES|SecretKey|Cipher\.getInstance)",
        "severity": "high",
        "cwe": "CWE-319",
        "description": (
            "Binding code transmitted over BLE without application-layer "
            "encryption (relies solely on BLE link-layer encryption)"
        ),
    },
    "ecdh_key_exchange": {
        "pattern": rb"(?:KeyAgreement|ECDH|ECDHKeyAgreement|"
        rb"Curve25519|X25519|generateSecret|"
        rb"ECPublicKey|ECPrivateKey|KeyPairGenerator\.EC)",
        "severity": "info",
        "cwe": "",
        "description": (
            "ECDH key exchange detected (application-layer key agreement for session encryption)"
        ),
    },
    "missing_pubkey_validation": {
        "pattern": rb"(?:KeyAgreement|generateSecret|doPhase)"
        rb"[^\x00]{0,500}"
        rb"(?!verify|validatePublicKey|checkPoint|isOnCurve|"
        rb"InvalidKeyException)",
        "severity": "high",
        "cwe": "CWE-295",
        "description": ("ECDH without public key validation (vulnerable to invalid curve attacks)"),
    },
    "ota_firmware_update": {
        "pattern": rb"(?:firmware[_\-]?update|OTA|DFU|"
        rb"DfuService|NordicDFU|FirmwareUpgrade)"
        rb"[^\x00]{0,300}"
        rb"(?:download|http|https|URL|InputStream)",
        "severity": "medium",
        "cwe": "CWE-494",
        "description": (
            "OTA/DFU firmware update channel detected "
            "(check signature verification of firmware images)"
        ),
    },
    "ota_signature_verify": {
        "pattern": rb"(?:firmware|DFU|OTA)[^\x00]{0,300}"
        rb"(?:Signature\.verify|verifySignature|"
        rb"checkSignature|ECDSA|Ed25519|RSA)",
        "severity": "info",
        "cwe": "",
        "description": (
            "Firmware signature verification present "
            "(protects against malicious firmware injection)"
        ),
    },
    "se_communication_pattern": {
        "pattern": rb"(?:APDU|SecureChannel|SecureElement|"
        rb"sendAPDU|transmitApdu|ISO7816|"
        rb"SELECT|GET_DATA|INTERNAL_AUTHENTICATE)",
        "severity": "info",
        "cwe": "",
        "description": (
            "Secure Element APDU communication detected (SE handles cryptographic operations)"
        ),
    },
}

# ──────────────────────────────────────────────────────────────
# GATT Protocol Patterns
# ──────────────────────────────────────────────────────────────

GATT_PATTERNS = {
    "custom_service_uuid": {
        "pattern": rb"(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
        rb"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
        "description": "Custom GATT Service/Characteristic UUID",
    },
    "write_no_response": {
        "pattern": rb"(?:WRITE_TYPE_NO_RESPONSE|writeType\s*=\s*1|" rb"PROPERTY_WRITE_NO_RESPONSE)",
        "severity": "medium",
        "cwe": "CWE-345",
        "description": (
            "Write Without Response characteristic (no delivery confirmation, data loss possible)"
        ),
    },
    "notify_indicate": {
        "pattern": rb"(?:PROPERTY_NOTIFY|PROPERTY_INDICATE|"
        rb"setCharacteristicNotification|enableNotification|"
        rb"CLIENT_CHARACTERISTIC_CONFIG)",
        "severity": "info",
        "description": (
            "Notification/Indication enabled (bidirectional communication established)"
        ),
    },
    "mtu_negotiation": {
        "pattern": rb"(?:requestMtu|onMtuChanged|MTU|setPreferredMtu)",
        "severity": "info",
        "description": "MTU negotiation detected (larger packets, fewer fragments)",
    },
    "protobuf_encoding": {
        "pattern": rb"(?:com\.google\.protobuf|GeneratedMessageV3|"
        rb"parseFrom|toByteString|writeTo\(|"
        rb"\.proto\b|ProtocolBuffer)",
        "severity": "info",
        "description": "Protobuf encoding used for BLE data serialization",
    },
    "app_layer_encryption": {
        "pattern": rb"(?:writeCharacteristic|readCharacteristic)"
        rb"[^\x00]{0,300}"
        rb"(?:Cipher\.getInstance|AES|ChaCha|encrypt|decrypt|"
        rb"SecretKeySpec|GCMParameterSpec)",
        "severity": "info",
        "description": (
            "Application-layer encryption over BLE "
            "(additional protection beyond BLE link encryption)"
        ),
    },
}

# ──────────────────────────────────────────────────────────────
# BLE Attack Vectors Database
# ──────────────────────────────────────────────────────────────

BLE_ATTACK_VECTORS = [
    {
        "id": "KNOB",
        "name": "Key Negotiation of Bluetooth",
        "cve": "CVE-2019-9506",
        "affected_versions": "BT 1.0 – 5.0",
        "description": (
            "Forces encryption key entropy to 1 byte, "
            "enabling real-time brute-force of session keys"
        ),
        "impact": "Session key compromise, traffic decryption",
        "mitigation": "Enforce minimum 7-byte key entropy, BT 5.1+ patches",
        "applicable_when": ["any_ble"],
    },
    {
        "id": "BLUFFS",
        "name": "Bluetooth Forward and Future Secrecy",
        "cve": "CVE-2023-24023",
        "affected_versions": "BT 4.2 – 5.4",
        "description": (
            "Breaks forward and future secrecy of BLE sessions "
            "by exploiting session key derivation flaws"
        ),
        "impact": "Past and future session decryption",
        "mitigation": "BT 5.4+ with SC mode enforced",
        "applicable_when": ["any_ble"],
    },
    {
        "id": "BIAS",
        "name": "Bluetooth Impersonation Attacks",
        "cve": "CVE-2020-10135",
        "affected_versions": "BT 2.1 – 5.2",
        "description": (
            "Bypasses authentication to impersonate previously "
            "paired devices without knowing the long-term key"
        ),
        "impact": "Device impersonation, unauthorized access",
        "mitigation": "Mutual authentication enforcement, BT 5.3+",
        "applicable_when": ["any_ble"],
    },
    {
        "id": "BLE_RELAY",
        "name": "BLE Relay/Proxy Attack",
        "cve": "",
        "affected_versions": "All BLE",
        "description": (
            "Relays BLE communication between victim device and "
            "attacker's proxy, extending effective range"
        ),
        "impact": "Unauthorized transaction signing at distance",
        "mitigation": ("Distance bounding, timing checks, user confirmation on device screen"),
        "applicable_when": ["hardware_wallet"],
    },
    {
        "id": "BLE_REPLAY",
        "name": "BLE Command Replay",
        "cve": "",
        "affected_versions": "All BLE (when no nonce/sequence)",
        "description": ("Captures and replays BLE GATT write commands to trigger repeated actions"),
        "impact": "Duplicate transaction signing requests",
        "mitigation": "Session nonces, sequence counters, HMAC",
        "applicable_when": ["no_app_layer_encryption"],
    },
    {
        "id": "PASSIVE_SNIFF",
        "name": "BLE Passive Eavesdropping",
        "cve": "",
        "affected_versions": "BLE 4.0-4.1 (Legacy Pairing)",
        "description": (
            "Captures BLE pairing exchange and derives session key "
            "when JustWorks or static passkey is used"
        ),
        "impact": "Full session key recovery, traffic decryption",
        "mitigation": "Use Secure Connections (BLE 4.2+) with Numeric Comparison",
        "applicable_when": ["justworks_pairing", "legacy_pairing"],
    },
    {
        "id": "INVALID_CURVE",
        "name": "Invalid Curve Attack on ECDH",
        "cve": "",
        "affected_versions": "Implementations without point validation",
        "description": (
            "Sends crafted public key not on the expected curve, "
            "leaking bits of the private key per exchange"
        ),
        "impact": "Private key recovery after multiple exchanges",
        "mitigation": "Validate public key is on curve before ECDH",
        "applicable_when": ["ecdh_no_validation"],
    },
]

# ──────────────────────────────────────────────────────────────
# Frida Hook Templates
# ──────────────────────────────────────────────────────────────

FRIDA_BLE_HOOKS = {
    "gatt_write": """
// Hook BluetoothGatt.writeCharacteristic — intercept data sent to HW wallet
var BluetoothGatt = Java.use('android.bluetooth.BluetoothGatt');
var methods = BluetoothGatt.writeCharacteristic.overloads;
methods.forEach(function(m) {
    m.implementation = function() {
        var char = arguments[0];
        var uuid = char.getUuid().toString();
        var value = char.getValue();
        var hex = '';
        if (value) {
            for (var i = 0; i < value.length; i++) {
                hex += ('0' + (value[i] & 0xff).toString(16)).slice(-2) + ' ';
            }
        }
        console.log('[BLE-TX] UUID=' + uuid + ' Data=' + hex.trim() +
                     ' Len=' + (value ? value.length : 0));
        return m.apply(this, arguments);
    };
});""",
    "gatt_read_callback": """
// Hook BluetoothGattCallback.onCharacteristicChanged — intercept HW wallet responses
var GattCallback = Java.use('android.bluetooth.BluetoothGattCallback');
GattCallback.onCharacteristicChanged.overload(
    'android.bluetooth.BluetoothGatt',
    'android.bluetooth.BluetoothGattCharacteristic'
).implementation = function(gatt, char) {
    var uuid = char.getUuid().toString();
    var value = char.getValue();
    var hex = '';
    if (value) {
        for (var i = 0; i < value.length; i++) {
            hex += ('0' + (value[i] & 0xff).toString(16)).slice(-2) + ' ';
        }
    }
    console.log('[BLE-RX] UUID=' + uuid + ' Data=' + hex.trim() +
                 ' Len=' + (value ? value.length : 0));
    this.onCharacteristicChanged(gatt, char);
};""",
    "bond_intercept": """
// Hook BluetoothDevice.createBond — intercept pairing initiation
var BluetoothDevice = Java.use('android.bluetooth.BluetoothDevice');
BluetoothDevice.createBond.overload().implementation = function() {
    var name = this.getName();
    var addr = this.getAddress();
    var type = this.getType();
    console.log('[BLE-BOND] Device=' + name + ' MAC=' + addr +
                ' Type=' + type);
    return this.createBond();
};""",
    "services_discovered": """
// Hook onServicesDiscovered — enumerate GATT services
var GattCallback = Java.use('android.bluetooth.BluetoothGattCallback');
GattCallback.onServicesDiscovered.implementation = function(gatt, status) {
    console.log('[BLE-SVC] Services discovered, status=' + status);
    var services = gatt.getServices();
    var iter = services.iterator();
    while (iter.hasNext()) {
        var svc = iter.next();
        console.log('  Service: ' + svc.getUuid().toString());
        var chars = svc.getCharacteristics().iterator();
        while (chars.hasNext()) {
            var c = chars.next();
            console.log('    Char: ' + c.getUuid().toString() +
                         ' Props=' + c.getProperties());
        }
    }
    this.onServicesDiscovered(gatt, status);
};""",
    "ecdh_key_agreement": """
// Hook KeyAgreement.generateSecret — intercept ECDH shared secret
var KeyAgreement = Java.use('javax.crypto.KeyAgreement');
KeyAgreement.generateSecret.overload('[B').implementation = function(buf) {
    var result = this.generateSecret(buf);
    var hex = '';
    for (var i = 0; i < buf.length; i++) {
        hex += ('0' + (buf[i] & 0xff).toString(16)).slice(-2) + ' ';
    }
    console.log('[ECDH] SharedSecret=' + hex.trim().substring(0, 48) + '...');
    return result;
};
KeyAgreement.generateSecret.overload().implementation = function() {
    var result = this.generateSecret();
    var hex = '';
    for (var i = 0; i < result.length; i++) {
        hex += ('0' + (result[i] & 0xff).toString(16)).slice(-2) + ' ';
    }
    console.log('[ECDH] SharedSecret=' + hex.trim().substring(0, 48) + '...');
    return result;
};""",
    "cipher_intercept": """
// Hook Cipher.doFinal — intercept encryption/decryption of BLE payloads
var Cipher = Java.use('javax.crypto.Cipher');
Cipher.doFinal.overload('[B').implementation = function(input) {
    var mode = this.getOpmode ? 'unknown' : '';
    try { mode = this.getOpmode() == 1 ? 'ENCRYPT' : 'DECRYPT'; } catch(e) {}
    var result = this.doFinal(input);
    var inHex = '', outHex = '';
    for (var i = 0; i < Math.min(input.length, 32); i++) {
        inHex += ('0' + (input[i] & 0xff).toString(16)).slice(-2) + ' ';
    }
    for (var i = 0; i < Math.min(result.length, 32); i++) {
        outHex += ('0' + (result[i] & 0xff).toString(16)).slice(-2) + ' ';
    }
    console.log('[CIPHER] ' + mode + ' In=' + inHex.trim() +
                 (input.length > 32 ? '...' : '') +
                 ' Out=' + outHex.trim() +
                 (result.length > 32 ? '...' : ''));
    return result;
};""",
}

# ──────────────────────────────────────────────────────────────
# Crypto Flaw Patterns (HW Wallet specific)
# ──────────────────────────────────────────────────────────────

HW_WALLET_CRYPTO_PATTERNS = {
    "weak_kdf_for_binding": {
        "pattern": rb"(?:binding[_\-]?code|pairingCode|deviceCode)"
        rb"[^\x00]{0,300}"
        rb"(?:MessageDigest\.getInstance\(\"SHA-256\"\)|"
        rb"MessageDigest\.getInstance\(\"MD5\"\)|"
        rb"\.digest\(\))",
        "severity": "high",
        "cwe": "CWE-916",
        "description": (
            "Weak KDF for binding code derivation "
            "(SHA-256/MD5 without salt/iterations, should use PBKDF2/Argon2)"
        ),
    },
    "strong_kdf_present": {
        "pattern": rb"(?:PBKDF2|Argon2|scrypt|bcrypt|"
        rb"SecretKeyFactory\.getInstance\(\"PBKDF2)"
        rb"[^\x00]{0,200}"
        rb"(?:binding|pairing|code|key)",
        "severity": "info",
        "cwe": "",
        "description": "Strong KDF used for binding/pairing key derivation",
    },
    "no_forward_secrecy": {
        "pattern": rb"(?:AES/ECB|DES|Blowfish|RC4)"
        rb"[^\x00]{0,200}"
        rb"(?:bluetooth|BLE|ble|gatt|characteristic)",
        "severity": "high",
        "cwe": "CWE-327",
        "description": (
            "Weak/static cipher for BLE session "
            "(no forward secrecy, same key reused across sessions)"
        ),
    },
    "session_key_rotation": {
        "pattern": rb"(?:session[_\-]?key|sessionKey|ephemeral)"
        rb"[^\x00]{0,200}"
        rb"(?:KeyPairGenerator|generateKeyPair|SecureRandom|"
        rb"KeyAgreement)",
        "severity": "info",
        "cwe": "",
        "description": (
            "Per-session ephemeral key generation detected (forward secrecy for BLE sessions)"
        ),
    },
    "cert_pinning_firmware": {
        "pattern": rb"(?:firmware|update|OTA|DFU)"
        rb"[^\x00]{0,300}"
        rb"(?:CertificatePinner|sha256/|X509TrustManager|"
        rb"checkServerTrusted|NetworkSecurityConfig)",
        "severity": "info",
        "cwe": "",
        "description": (
            "Certificate pinning for firmware update server (protects firmware download channel)"
        ),
    },
    "weak_random_pairing": {
        "pattern": rb"(?:Random\(\)|java\.util\.Random|Math\.random)"
        rb"[^\x00]{0,200}"
        rb"(?:pair|bind|code|nonce|token|challenge)",
        "severity": "critical",
        "cwe": "CWE-338",
        "description": (
            "Weak PRNG for pairing/binding values "
            "(java.util.Random is predictable, use SecureRandom)"
        ),
    },
    "secure_random_present": {
        "pattern": rb"(?:SecureRandom|getInstanceStrong)"
        rb"[^\x00]{0,200}"
        rb"(?:pair|bind|code|nonce|token|challenge|iv|salt)",
        "severity": "info",
        "cwe": "",
        "description": "SecureRandom used for pairing/binding values",
    },
    "private_key_export_risk": {
        "pattern": rb"(?:getPrivateKey|getEncoded|PKCS8|"
        rb"PrivateKey\.getEncoded)"
        rb"[^\x00]{0,300}"
        rb"(?:bluetooth|BLE|ble|send|write|transmit|"
        rb"characteristic|socket)",
        "severity": "critical",
        "cwe": "CWE-311",
        "description": (
            "Private key material potentially sent over BLE "
            "(keys should never leave the Secure Element)"
        ),
    },
}


# ──────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────


def _extract_dex_bytes(apk_path: str) -> bytes:
    """Extract concatenated DEX content from APK."""
    combined = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in sorted(zf.namelist()):
                if name.endswith(".dex"):
                    combined += zf.read(name)
    except Exception as exc:
        logger.warning("Failed to extract DEX from %s: %s", apk_path, exc)
    return combined


def _extract_uuids(data: bytes) -> List[str]:
    """Extract 128-bit UUIDs from binary data."""
    uuid_re = re.compile(
        rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-" rb"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    )
    found = set()
    for match in uuid_re.finditer(data):
        uuid_str = match.group().decode("ascii", errors="ignore")
        # Skip well-known standard UUIDs
        if not uuid_str.startswith("0000"):
            found.add(uuid_str)
    return sorted(found)


def _detect_hw_wallet_type(
    dex_data: bytes,
    apk_path: str,
) -> Optional[Dict[str, Any]]:
    """Detect which hardware wallet the APK communicates with."""
    apk_lower = apk_path.lower()
    for wallet_id, info in HW_WALLET_SIGNATURES.items():
        for pkg in info["packages"]:
            if pkg.encode() in dex_data or pkg in apk_lower:
                return {"wallet_id": wallet_id, **info}
    return None


def _scan_patterns(
    dex_data: bytes,
    patterns: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Scan DEX data against a set of regex patterns."""
    findings: List[Dict[str, Any]] = []
    for pattern_id, info in patterns.items():
        regex = info.get("pattern")
        if not regex:
            continue
        matches = list(re.finditer(regex, dex_data))
        if matches:
            findings.append(
                {
                    "id": pattern_id,
                    "severity": info.get("severity", "info"),
                    "cwe": info.get("cwe", ""),
                    "description": info.get("description", ""),
                    "match_count": len(matches),
                    "sample_offset": matches[0].start(),
                }
            )
    return findings


def _shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


# ──────────────────────────────────────────────────────────────
# Tool 1: BLE HW Wallet Binding Security Audit
# ──────────────────────────────────────────────────────────────


class AuditBleBindingInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_ble_hw_wallet_binding", args_schema=AuditBleBindingInput)
@standardize_tool_output
def audit_ble_hw_wallet_binding(apk_path: str) -> Dict[str, Any]:
    """Audit BLE binding flow security for hardware wallet apps.
    Analyzes binding code security, pairing mode, SE communication,
    firmware update channel, and key exchange mechanism.

    Maps to CWE-287 (Improper Auth), CWE-312 (Cleartext Storage),
    CWE-319 (Cleartext Transmission), CWE-295 (Improper Cert Validation).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}", "findings": []}

    dex_data = _extract_dex_bytes(apk_path)
    if not dex_data:
        return {"error": "No DEX data extracted", "findings": []}

    # Detect hardware wallet type
    hw_wallet = _detect_hw_wallet_type(dex_data, apk_path)

    # Scan binding patterns
    findings = _scan_patterns(dex_data, BLE_BINDING_PATTERNS)

    # Classify binding security level
    has_justworks = any(f["id"] == "justworks_pairing" for f in findings)
    has_numeric = any(f["id"] == "numeric_comparison_present" for f in findings)
    has_ecdh = any(f["id"] == "ecdh_key_exchange" for f in findings)
    has_se = any(f["id"] == "se_communication_pattern" for f in findings)
    has_ota_verify = any(f["id"] == "ota_signature_verify" for f in findings)

    # Calculate binding security rating
    score = 50  # baseline
    if has_numeric and not has_justworks:
        score += 20
    elif has_justworks:
        score -= 30
    if has_ecdh:
        score += 15
    if has_se:
        score += 10
    if has_ota_verify:
        score += 5
    if any(f["id"] == "missing_pubkey_validation" for f in findings):
        score -= 20
    if any(f["id"] == "weak_binding_code_storage" for f in findings):
        score -= 15
    if any(f["id"] == "binding_code_cleartext_tx" for f in findings):
        score -= 10

    score = max(0, min(100, score))

    if score >= 80:
        rating = "STRONG"
    elif score >= 60:
        rating = "MODERATE"
    elif score >= 40:
        rating = "WEAK"
    else:
        rating = "CRITICAL"

    result = {
        "hw_wallet": hw_wallet,
        "binding_security_rating": rating,
        "binding_security_score": score,
        "pairing_mode": (
            "numeric_comparison" if has_numeric else "justworks" if has_justworks else "unknown"
        ),
        "has_ecdh_key_exchange": has_ecdh,
        "has_secure_element": has_se,
        "has_ota_signature_verify": has_ota_verify,
        "findings": findings,
        "total_findings": len(findings),
        "critical_findings": sum(1 for f in findings if f["severity"] == "critical"),
    }

    ArtifactRegistry.register("ble_hw_wallet_binding_audit", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 2: BLE GATT Protocol Analysis
# ──────────────────────────────────────────────────────────────


class AnalyzeGattInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("analyze_ble_gatt_protocol", args_schema=AnalyzeGattInput)
@standardize_tool_output
def analyze_ble_gatt_protocol(apk_path: str) -> Dict[str, Any]:
    """Analyze BLE GATT service and characteristic protocol used by
    hardware wallet apps. Extracts custom UUIDs, detects data encoding
    format, and identifies security properties of GATT communication.

    Maps to CWE-345 (Insufficient Verification), CWE-319 (Cleartext).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}", "findings": []}

    dex_data = _extract_dex_bytes(apk_path)
    if not dex_data:
        return {"error": "No DEX data extracted", "findings": []}

    # Extract custom UUIDs
    custom_uuids = _extract_uuids(dex_data)

    # Scan GATT patterns
    findings = _scan_patterns(dex_data, GATT_PATTERNS)

    # Detect encoding
    has_protobuf = any(f["id"] == "protobuf_encoding" for f in findings)
    has_app_encrypt = any(f["id"] == "app_layer_encryption" for f in findings)
    has_notify = any(f["id"] == "notify_indicate" for f in findings)
    has_mtu = any(f["id"] == "mtu_negotiation" for f in findings)

    # Assess protocol quality
    protocol_issues: List[str] = []
    if not has_app_encrypt:
        protocol_issues.append(
            "No application-layer encryption over BLE (relies solely on BLE link-layer encryption)"
        )
    if any(f["id"] == "write_no_response" for f in findings):
        protocol_issues.append(
            "Write Without Response used (no delivery confirmation for commands)"
        )
    if not has_notify:
        protocol_issues.append(
            "No Notification/Indication detected (may use polling, less efficient)"
        )

    result = {
        "custom_uuids": custom_uuids,
        "total_custom_uuids": len(custom_uuids),
        "has_protobuf": has_protobuf,
        "has_app_layer_encryption": has_app_encrypt,
        "has_notification": has_notify,
        "has_mtu_negotiation": has_mtu,
        "data_encoding": ("protobuf" if has_protobuf else "binary/custom"),
        "protocol_issues": protocol_issues,
        "findings": findings,
    }

    ArtifactRegistry.register("ble_gatt_protocol_analysis", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 3: BLE Attack Surface Assessment
# ──────────────────────────────────────────────────────────────


class AssessAttackSurfaceInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("assess_ble_attack_surface", args_schema=AssessAttackSurfaceInput)
@standardize_tool_output
def assess_ble_attack_surface(apk_path: str) -> Dict[str, Any]:
    """Assess BLE attack surface for hardware wallet apps against
    known attack vectors (KNOB, BLUFFS, BIAS, Relay, Replay,
    Passive Sniffing, Invalid Curve).

    Each attack is assessed for applicability based on the app's
    BLE implementation patterns.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}", "findings": []}

    dex_data = _extract_dex_bytes(apk_path)
    if not dex_data:
        return {"error": "No DEX data extracted", "findings": []}

    # Gather context from binding + GATT patterns
    binding_findings = _scan_patterns(dex_data, BLE_BINDING_PATTERNS)
    gatt_findings = _scan_patterns(dex_data, GATT_PATTERNS)

    has_justworks = any(f["id"] == "justworks_pairing" for f in binding_findings)
    has_ecdh = any(f["id"] == "ecdh_key_exchange" for f in binding_findings)
    has_ecdh_no_val = any(f["id"] == "missing_pubkey_validation" for f in binding_findings)
    has_app_encrypt = any(f["id"] == "app_layer_encryption" for f in gatt_findings)

    # Build condition set
    conditions = {"any_ble", "hardware_wallet"}
    if has_justworks:
        conditions.add("justworks_pairing")
        conditions.add("legacy_pairing")
    if not has_app_encrypt:
        conditions.add("no_app_layer_encryption")
    if has_ecdh_no_val:
        conditions.add("ecdh_no_validation")

    # Assess each attack vector
    applicable_attacks: List[Dict[str, Any]] = []
    mitigated_attacks: List[Dict[str, Any]] = []

    for attack in BLE_ATTACK_VECTORS:
        required = set(attack["applicable_when"])
        if required & conditions:
            risk = "HIGH" if has_justworks else "MEDIUM"
            applicable_attacks.append(
                {
                    **attack,
                    "risk_level": risk,
                    "matched_conditions": sorted(required & conditions),
                }
            )
        else:
            mitigated_attacks.append(
                {
                    "id": attack["id"],
                    "name": attack["name"],
                    "status": "MITIGATED",
                    "reason": (f"Required conditions {sorted(required)} not met"),
                }
            )

    result = {
        "total_attack_vectors": len(BLE_ATTACK_VECTORS),
        "applicable_attacks": len(applicable_attacks),
        "mitigated_attacks": len(mitigated_attacks),
        "risk_summary": (
            "CRITICAL"
            if any(a["risk_level"] == "HIGH" for a in applicable_attacks)
            else "MODERATE"
            if applicable_attacks
            else "LOW"
        ),
        "attacks": applicable_attacks,
        "mitigated": mitigated_attacks,
        "context": {
            "has_justworks": has_justworks,
            "has_ecdh": has_ecdh,
            "has_app_layer_encryption": has_app_encrypt,
            "conditions_detected": sorted(conditions),
        },
    }

    ArtifactRegistry.register("ble_attack_surface_assessment", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 4: BLE Frida Hook Generation
# ──────────────────────────────────────────────────────────────


class GenerateFridaInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file (for context detection)")
    hooks: List[str] = Field(
        default_factory=lambda: [
            "gatt_write",
            "gatt_read_callback",
            "bond_intercept",
            "services_discovered",
        ],
        description=(
            "Hook types to include: gatt_write, gatt_read_callback, "
            "bond_intercept, services_discovered, ecdh_key_agreement, "
            "cipher_intercept"
        ),
    )


@tool("generate_ble_frida_hooks", args_schema=GenerateFridaInput)
@standardize_tool_output
def generate_ble_frida_hooks(
    apk_path: str,
    hooks: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Generate Frida hook scripts for intercepting BLE communication
    between a mobile app and hardware wallet device. Supports hooking
    GATT read/write, pairing, service discovery, ECDH, and cipher ops.
    """
    if hooks is None:
        hooks = [
            "gatt_write",
            "gatt_read_callback",
            "bond_intercept",
            "services_discovered",
        ]

    # Detect wallet type for context
    hw_wallet = None
    if apk_path and os.path.isfile(apk_path):
        dex_data = _extract_dex_bytes(apk_path)
        if dex_data:
            hw_wallet = _detect_hw_wallet_type(dex_data, apk_path)

    # Build composite script
    script_parts = [
        "// BLE Hardware Wallet Monitor — Generated by Innora-Sentinel",
        "// Target: " + (hw_wallet["wallet_id"] if hw_wallet else "generic"),
        "'use strict';",
        "",
        "Java.perform(function() {",
        "    console.log('[Sentinel] BLE HW Wallet hooks loaded');",
    ]

    included_hooks: List[str] = []
    for hook_name in hooks:
        template = FRIDA_BLE_HOOKS.get(hook_name)
        if template:
            script_parts.append("")
            script_parts.append(f"    // === {hook_name} ===")
            # Indent template
            for line in template.strip().split("\n"):
                script_parts.append("    " + line)
            included_hooks.append(hook_name)

    script_parts.append("});")
    full_script = "\n".join(script_parts)

    result = {
        "hw_wallet": hw_wallet,
        "included_hooks": included_hooks,
        "total_hooks": len(included_hooks),
        "available_hooks": sorted(FRIDA_BLE_HOOKS.keys()),
        "script": full_script,
        "script_size_bytes": len(full_script),
        "usage": (
            f"frida -U -l ble_monitor.js "
            f"-f {hw_wallet['packages'][0] if hw_wallet else 'com.target.app'}"
        ),
    }

    ArtifactRegistry.register("ble_frida_hooks", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 5: HW Wallet Cryptographic Flaw Detection
# ──────────────────────────────────────────────────────────────


class DetectCryptoFlawsInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool(
    "detect_hw_wallet_crypto_flaws",
    args_schema=DetectCryptoFlawsInput,
)
@standardize_tool_output
def detect_hw_wallet_crypto_flaws(apk_path: str) -> Dict[str, Any]:
    """Detect cryptographic flaws specific to hardware wallet BLE
    communication. Checks KDF strength for binding codes, session key
    rotation, PRNG quality, certificate pinning for firmware updates,
    and private key export risks.

    Maps to CWE-916 (Weak KDF), CWE-327 (Broken Crypto),
    CWE-338 (Weak PRNG), CWE-311 (Missing Encryption).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}", "findings": []}

    dex_data = _extract_dex_bytes(apk_path)
    if not dex_data:
        return {"error": "No DEX data extracted", "findings": []}

    hw_wallet = _detect_hw_wallet_type(dex_data, apk_path)
    findings = _scan_patterns(dex_data, HW_WALLET_CRYPTO_PATTERNS)

    # Categorize
    vulnerabilities = [f for f in findings if f["severity"] in ("critical", "high")]
    good_practices = [f for f in findings if f["severity"] == "info"]
    medium_issues = [f for f in findings if f["severity"] == "medium"]

    # Crypto health assessment
    has_strong_kdf = any(f["id"] == "strong_kdf_present" for f in findings)
    has_session_rotation = any(f["id"] == "session_key_rotation" for f in findings)
    has_secure_random = any(f["id"] == "secure_random_present" for f in findings)
    has_cert_pin = any(f["id"] == "cert_pinning_firmware" for f in findings)
    has_key_export_risk = any(f["id"] == "private_key_export_risk" for f in findings)

    crypto_score = 50
    if has_strong_kdf:
        crypto_score += 15
    if has_session_rotation:
        crypto_score += 15
    if has_secure_random:
        crypto_score += 10
    if has_cert_pin:
        crypto_score += 10
    if has_key_export_risk:
        crypto_score -= 30
    if any(f["id"] == "weak_random_pairing" for f in findings):
        crypto_score -= 25
    if any(f["id"] == "weak_kdf_for_binding" for f in findings):
        crypto_score -= 15
    if any(f["id"] == "no_forward_secrecy" for f in findings):
        crypto_score -= 15

    crypto_score = max(0, min(100, crypto_score))

    result = {
        "hw_wallet": hw_wallet,
        "crypto_health_score": crypto_score,
        "crypto_health_rating": (
            "STRONG"
            if crypto_score >= 80
            else "MODERATE"
            if crypto_score >= 60
            else "WEAK"
            if crypto_score >= 40
            else "CRITICAL"
        ),
        "has_strong_kdf": has_strong_kdf,
        "has_session_key_rotation": has_session_rotation,
        "has_secure_random": has_secure_random,
        "has_firmware_cert_pinning": has_cert_pin,
        "has_private_key_export_risk": has_key_export_risk,
        "vulnerabilities": vulnerabilities,
        "medium_issues": medium_issues,
        "good_practices": good_practices,
        "findings": findings,
        "total_findings": len(findings),
    }

    ArtifactRegistry.register("hw_wallet_crypto_flaw_detection", result)
    return result
