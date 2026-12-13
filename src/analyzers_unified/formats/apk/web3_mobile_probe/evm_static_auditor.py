"""EVMStaticAuditor — static heuristics for EVM/WalletConnect/EIP-7702/Token-2022 findings.

Companion to Web3Probe: handles EVM-specific checks that the Solana-focused auditors
do not cover.  All findings are static (``backend_status="static"``, ``verified=False``).

Supported detectors:
  • detect_evm_target       — decide whether sources reference EVM artefacts
  • detect_walletconnect    — WalletConnect SDK + wc:// scheme auditing
  • detect_eip712_blind_sign — blind EIP-712 signing without human-readable display
  • detect_eip7702_delegation — EIP-7702 SetCode delegation without allowlist
  • detect_token2022_hook   — SPL Token-2022 transferHook without guard
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List


# ---------------------------------------------------------------------------
# EVMDetection
# ---------------------------------------------------------------------------


@dataclass
class EVMDetection:
    """Result of EVM-target detection."""

    is_evm_target: bool = False
    evm_type: str = ""
    walletconnect_sdk: bool = False
    walletconnect_scheme: bool = False


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

# EVM address pattern: 0x followed by 4–42 hex chars (simplified heuristic).
_EVM_ADDR_RE = re.compile(r"\b0x[0-9a-fA-F]{4,42}\b")

# EVM SDK / protocol strings (lowercase for case-insensitive matching).
_EVM_SIGNALS = (
    "eip155",
    "com.walletconnect",
    "com.reown",
    "web3wallet",
    "walletconnect",
)

# WalletConnect-specific SDK class / dependency strings.
_WC_SDK_STRINGS = (
    "com.walletconnect:android-core",
    "web3wallet",
    "com.reown.",
)

# Raw signing method names that elevate WalletConnect risk.
_RAW_SIGN_METHODS = (
    "eth_sign",
    "signMessage",
    "personal_sign",
)

# EIP-7702 authorization delegation strings.
_EIP7702_PRIMARY_TRIGGERS = (
    "authorizationList",
    "SetCodeTx",
    "0xef0100",
)
_EIP7702_SDK_TRIGGERS = ("signSetCode",)
_EIP7702_SAFE_GUARD = (
    "allowedDelegates",
    "trustedContracts",
)

# Token-2022 / SPL hook strings.
_TOKEN2022_TRIGGER = (
    "TOKEN_2022_PROGRAM_ID",
    "token_2022_program",
)


def _join_sources(sources: List[str]) -> str:
    """Concatenate all source strings into one blob for multi-file searching."""
    return "\n".join(sources)


# ---------------------------------------------------------------------------
# EVMStaticAuditor
# ---------------------------------------------------------------------------


class EVMStaticAuditor:
    """Static auditor for EVM / WalletConnect / EIP-7702 / Token-2022 risks.

    All public methods accept ``sources: list[str]`` where each element is the
    full text content of one source file (from ``_gather_sources``).
    All returned finding dicts use the EXACT field names that
    ``Web3Probe.to_vulnerabilities`` reads:

        finding_type  str   — key into _FINDING_CWE; used for vuln_id + cwe_id
        severity      str   — HIGH / MEDIUM / INFO
        confidence    str   — high / medium / low
        description   str
        evidence      list  — list[str]
        file          str   — best-effort source location
        cwe_id        str   — explicit CWE (overrides _FINDING_CWE lookup)
        backend_status str  — ALWAYS "static"
    """

    # ------------------------------------------------------------------
    # Target detection
    # ------------------------------------------------------------------

    def detect_evm_target(self, sources: List[str]) -> EVMDetection:
        """Return EVMDetection indicating whether the APK targets EVM chains."""
        blob = _join_sources(sources)
        blob_lower = blob.lower()

        found_evm = False
        evm_type = ""
        has_wc_sdk = False
        has_wc_scheme = False

        # Check EVM protocol / SDK signals (case-insensitive).
        for sig in _EVM_SIGNALS:
            if sig.lower() in blob_lower:
                found_evm = True
                if not evm_type:
                    evm_type = sig
                if "walletconnect" in sig.lower() or "reown" in sig.lower():
                    has_wc_sdk = True

        # Check for EVM address patterns (0xDEAD...) in original-case text.
        if _EVM_ADDR_RE.search(blob):
            found_evm = True
            if not evm_type:
                evm_type = "evm_address"

        # wc: scheme detection.
        if "wc:" in blob_lower:
            has_wc_scheme = True
            found_evm = True

        return EVMDetection(
            is_evm_target=found_evm,
            evm_type=evm_type,
            walletconnect_sdk=has_wc_sdk,
            walletconnect_scheme=has_wc_scheme,
        )

    # ------------------------------------------------------------------
    # WalletConnect audit
    # ------------------------------------------------------------------

    def detect_walletconnect(
        self,
        manifest_text: str,
        all_sources: List[str],
    ) -> List[Dict[str, Any]]:
        """Audit WalletConnect SDK + wc:// scheme integration.

        Grading:
          INFO   — SDK dependency strings only (no scheme, no raw signing)
          MEDIUM — wc:// scheme present in manifest
          HIGH   — wc:// scheme AND raw eth_sign / signMessage in sources
        """
        findings: List[Dict[str, Any]] = []
        blob = _join_sources(all_sources)
        blob_lower = blob.lower()
        manifest_lower = manifest_text.lower()

        has_sdk = any(s.lower() in blob_lower for s in _WC_SDK_STRINGS)
        # Detect WalletConnect scheme in two forms:
        #   • wc:// URI in source strings (e.g. deep-link handling code)
        #   • Android manifest scheme attribute: android:scheme="wc" or android:scheme='wc'
        has_scheme = (
            "wc:" in manifest_lower
            or 'scheme="wc"' in manifest_lower
            or "scheme='wc'" in manifest_lower
        )

        if not (has_sdk or has_scheme):
            return findings

        # Determine severity.
        has_raw_sign = any(m in blob for m in _RAW_SIGN_METHODS)

        if has_scheme and has_raw_sign:
            severity = "HIGH"
            confidence = "high"
            description = (
                "WalletConnect wc:// deep-link scheme registered AND raw signing method "
                "(eth_sign/signMessage) present: an attacker-controlled dApp can request "
                "blind signing without user-visible transaction display."
            )
        elif has_scheme:
            severity = "MEDIUM"
            confidence = "medium"
            description = (
                "WalletConnect wc:// deep-link scheme registered in AndroidManifest. "
                "Any external dApp can initiate a connection without user confirmation "
                "if the wallet does not enforce explicit user approval per session."
            )
        else:
            # SDK only — info
            severity = "INFO"
            confidence = "low"
            description = (
                "WalletConnect / Reown SDK dependency detected in source strings. "
                "Review whether the wc:// scheme is also registered and whether "
                "session approval is enforced."
            )

        evidence: List[str] = []
        if has_scheme:
            evidence.append("Manifest: wc:// scheme registered")
        sdk_hits = [s for s in _WC_SDK_STRINGS if s.lower() in blob_lower]
        if sdk_hits:
            evidence.append(f"SDK strings: {', '.join(sdk_hits[:3])}")
        if has_raw_sign:
            found_methods = [m for m in _RAW_SIGN_METHODS if m in blob]
            evidence.append(f"Raw signing methods: {', '.join(found_methods)}")

        findings.append(
            {
                "finding_type": "EVM_WALLETCONNECT_RAW_SIGN",
                "severity": severity,
                "confidence": confidence,
                "description": description,
                "evidence": evidence,
                "file": "AndroidManifest.xml" if has_scheme else "sources",
                "cwe_id": "CWE-345",
                "backend_status": "static",
            }
        )
        return findings

    # ------------------------------------------------------------------
    # EIP-712 blind signing
    # ------------------------------------------------------------------

    def detect_eip712_blind_sign(self, sources: List[str]) -> List[Dict[str, Any]]:
        """Detect EIP-712 typed data signing without human-readable display.

        Positive: ``eth_signTypedData`` or ``signTypedData_v4`` present.
        FP guard: ``displayTypedData`` or ``humanReadableTypedData`` also present → skip.
        """
        blob = _join_sources(sources)

        has_sign = "eth_signTypedData" in blob or "signTypedData_v4" in blob
        if not has_sign:
            return []

        has_display = "displayTypedData" in blob or "humanReadableTypedData" in blob
        if has_display:
            return []

        evidence: List[str] = []
        if "eth_signTypedData" in blob:
            evidence.append("Found: eth_signTypedData")
        if "signTypedData_v4" in blob:
            evidence.append("Found: signTypedData_v4")
        evidence.append("No display function (displayTypedData / humanReadableTypedData) found")

        return [
            {
                "finding_type": "EVM_BLIND_SIGN_NO_DISPLAY",
                "severity": "HIGH",
                "confidence": "high",
                "description": (
                    "EIP-712 typed-data signing (eth_signTypedData / signTypedData_v4) is "
                    "invoked without a corresponding human-readable display function. "
                    "Users cannot verify what they are signing — blind signing attack surface."
                ),
                "evidence": evidence,
                "file": "sources",
                "cwe_id": "CWE-345",
                "backend_status": "static",
            }
        ]

    # ------------------------------------------------------------------
    # EIP-7702 delegation
    # ------------------------------------------------------------------

    def detect_eip7702_delegation(self, sources: List[str]) -> List[Dict[str, Any]]:
        """Detect EIP-7702 SetCode delegation without an allowlist guard.

        HIGH: primary authorization strings present AND no allowlist guard.
        INFO: guard present, OR only secondary SDK strings present.
        HIGH takes priority — no double-reporting.
        """
        blob = _join_sources(sources)

        has_primary = any(t in blob for t in _EIP7702_PRIMARY_TRIGGERS)
        has_sdk_only = (not has_primary) and any(t in blob for t in _EIP7702_SDK_TRIGGERS)

        if not (has_primary or has_sdk_only):
            return []

        has_guard = any(g in blob for g in _EIP7702_SAFE_GUARD)

        if has_primary and not has_guard:
            found_primary = [t for t in _EIP7702_PRIMARY_TRIGGERS if t in blob]
            return [
                {
                    "finding_type": "EVM_EIP7702_UNVERIFIED_DELEGATE",
                    "severity": "HIGH",
                    "confidence": "high",
                    "description": (
                        "EIP-7702 SetCode authorization delegation detected without an "
                        "allowedDelegates / trustedContracts guard. An attacker-controlled "
                        "contract could be authorized as the delegate, granting arbitrary "
                        "code execution in the EOA context."
                    ),
                    "evidence": [
                        f"Delegation strings: {', '.join(found_primary)}",
                        "No allowlist guard (allowedDelegates / trustedContracts)",
                    ],
                    "file": "sources",
                    "cwe_id": "CWE-346",
                    "backend_status": "static",
                }
            ]

        if has_primary and has_guard:
            found_primary = [t for t in _EIP7702_PRIMARY_TRIGGERS if t in blob]
            found_guards = [g for g in _EIP7702_SAFE_GUARD if g in blob]
            return [
                {
                    "finding_type": "EVM_EIP7702_UNVERIFIED_DELEGATE",
                    "severity": "INFO",
                    "confidence": "low",
                    "description": (
                        "EIP-7702 SetCode delegation detected with an allowlist guard present. "
                        "Verify that the allowlist validation is enforced on every delegation path."
                    ),
                    "evidence": [
                        f"Delegation strings: {', '.join(found_primary)}",
                        f"Guard strings: {', '.join(found_guards)}",
                    ],
                    "file": "sources",
                    "cwe_id": "CWE-346",
                    "backend_status": "static",
                }
            ]

        # SDK-only (signSetCode with no primary delegation struct).
        found_sdk = [t for t in _EIP7702_SDK_TRIGGERS if t in blob]
        return [
            {
                "finding_type": "EVM_EIP7702_UNVERIFIED_DELEGATE",
                "severity": "INFO",
                "confidence": "low",
                "description": (
                    "EIP-7702 SDK method (signSetCode) detected. "
                    "Confirm that authorization delegation is properly guarded."
                ),
                "evidence": [f"SDK strings: {', '.join(found_sdk)}"],
                "file": "sources",
                "cwe_id": "CWE-346",
                "backend_status": "static",
            }
        ]

    # ------------------------------------------------------------------
    # SPL Token-2022 transfer hook
    # ------------------------------------------------------------------

    def detect_token2022_hook(self, sources: List[str]) -> List[Dict[str, Any]]:
        """Detect SPL Token-2022 transferHook usage.

        HIGH: TOKEN_2022_PROGRAM_ID (or token_2022_program) AND transferHook AND
              transfer — all three required to avoid SDK-only FP.
        No finding if transferHook is absent (FP control).
        """
        blob = _join_sources(sources)

        has_program = any(t in blob for t in _TOKEN2022_TRIGGER)
        if not has_program:
            return []

        has_hook = "transferHook" in blob
        has_transfer = "transfer" in blob

        if not (has_hook and has_transfer):
            # FP control: program ref without hook usage → skip.
            return []

        found_program = [t for t in _TOKEN2022_TRIGGER if t in blob]
        return [
            {
                "finding_type": "SOLANA_TOKEN2022_HOOK_DETECTED",
                "severity": "HIGH",
                "confidence": "high",
                "description": (
                    "SPL Token-2022 transferHook detected: a malicious token mint can "
                    "register an arbitrary program as the hook, executing attacker code "
                    "on every transfer without the recipient's awareness (CWE-269)."
                ),
                "evidence": [
                    f"Token-2022 program: {', '.join(found_program)}",
                    "transferHook reference found",
                    "transfer invocation found",
                ],
                "file": "sources",
                "cwe_id": "CWE-269",
                "backend_status": "static",
            }
        ]
