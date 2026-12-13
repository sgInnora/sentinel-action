"""Static wallet-hardening auditor — closes the V2 / V6 detection gaps (P4-4).

Two wallet-relevant hardening checks the rest of the web3 probe suite did not cover:

- **V2 — AndroidKeyStore key without user-authentication binding** (CWE-522/306):
  a ``KeyGenParameterSpec.Builder`` that never chains ``setUserAuthenticationRequired(true)``
  generates a key usable WITHOUT a biometric/PIN confirmation. Presence-asymmetry check
  (the risky pattern is present, the mitigating call is absent in the same file) → low FP.
  Jupiter ground truth: tk8/pti/wy5.java generate AndroidKeyStore keys, none chain
  ``setUserAuthenticationRequired(true)``.

- **V6 — no certificate pinning** (CWE-295): an app that performs network I/O but has
  NO pinning anywhere (no ``CertificatePinner`` / pinning ``TrustManager`` / manifest
  ``networkSecurityConfig`` with a ``<pin-set>``) ships traffic with only the system CA
  store, defeated by a user-injected MITM CA. This is an ABSENCE check — it is only
  emitted when the full corpus was scanned WITHOUT truncation (a partial scan cannot
  prove absence), and is ``verified=False`` (a runtime MITM probe confirms it).

Anti-deception: both findings are ``backend_status="static"`` and ``verified=False`` —
real-but-unproven. They MUST be confirmed by a runtime probe (DynamicHookStage MITM /
keystore round-trip) before being treated as proven. NOTE: web3 findings are not currently
routed through the FPSuppressionEngine severity gate (it runs only in SecretScanStage), so
``verified=False`` — not an automated cap — is the honest "needs runtime confirmation" signal.

V2 is scoped to the app's OWN package (derived from the package name) to avoid flagging
third-party SDK keys (analytics / WalletConnect) that legitimately need no user-auth — those
are not the wallet's vulnerability and counting them would be a false positive.
"""

from __future__ import annotations

import logging
import os
import re
from typing import TYPE_CHECKING, Any, Dict, List, Optional


if TYPE_CHECKING:  # avoid a hard import cycle with the pipeline package
    from src.analyzers_unified.pipeline.context import PipelineContext

logger = logging.getLogger(__name__)

_SOURCE_EXTS = (".java", ".smali", ".kt")

# ── V2: AndroidKeyStore key generation without user-auth binding ───────────────
# Key GENERATION (not mere KeyStore.getInstance reads) — the asymmetry only matters
# for keys being created with a protection spec.
_KEYGEN_SPEC = re.compile(r"KeyGenParameterSpec(?:\.Builder)?|KeyProtection\.Builder")
# The mitigating call: the key REQUIRES user auth. Note setUserAuthenticationRequired(false)
# is the EXPLICIT-insecure case and must still be flagged — only (true) mitigates.
_USER_AUTH_REQUIRED = re.compile(r"setUserAuthenticationRequired\s*\(\s*(?:true|0x1|1)\s*\)")
# Biometric-gated key usage: a BiometricPrompt.CryptoObject wraps the key, so its use
# is gated by a biometric even if the gen spec call wasn't matched. Skip to avoid FP
# (verified on Jupiter pti.java — a CryptoObject helper, not an unguarded key).
_BIOMETRIC_GATE = re.compile(r"BiometricPrompt|CryptoObject|setUserAuthenticationParameters")

# ── V6: certificate pinning presence signals (any of these = pinning exists). ──
# Java/manifest-level only; re.IGNORECASE covers case variants. NOTE: native/JNI pinning,
# WebViewClient.onReceivedSslError custom validation, and gRPC ChannelCredentials are NOT
# detected here — the V6 finding discloses this so "no pinning" is never over-claimed.
_PINNING = re.compile(
    r"CertificatePinner"  # okhttp
    r"|\.add\s*\(\s*\"[^\"]+\"\s*,\s*\"sha256/"  # okhttp pin literal
    r"|sslPinning|certificate[_-]?pinning"
    r"|TrustKit"
    r"|setCertificateChainValidator|pinCertificate",
    re.IGNORECASE,
)
# Network-I/O signals — only flag missing pinning if the app actually talks to the net.
_NETWORK_IO = re.compile(
    r"OkHttpClient|okhttp3|Retrofit|retrofit2|HttpsURLConnection|HttpURLConnection"
    r"|com\.android\.volley|java\.net\.URL\b|Ktor|io\.ktor",
)

# Backstop on the walk (loud, never silent). Absence (V6) is suppressed on truncation.
_MAX_WALK_FILES = 60000


class WalletHardeningAuditor:
    """V2 (keystore user-auth) + V6 (cert pinning) static checks over a decompiled corpus."""

    # ── V2 ──────────────────────────────────────────────────────────────────
    def detect_keystore_no_user_auth(
        self,
        files: Dict[str, str],
        app_package_path: str = "",
    ) -> List[Dict[str, Any]]:
        """For each APP file that GENERATES an AndroidKeyStore key, flag it when the file
        does not also bind the key to user authentication (presence-asymmetry, low FP).

        ``app_package_path`` (e.g. "ag/jup/jupiter") scopes detection to the app's OWN
        code: third-party SDK keys (analytics / WalletConnect) legitimately need no
        user-auth and flagging them would be a false positive. Empty → no scoping (the
        caller passes synthetic file maps in unit tests)."""
        findings: List[Dict[str, Any]] = []
        for path, text in files.items():
            if app_package_path and app_package_path not in path.replace("\\", "/"):
                continue  # third-party SDK / non-app code — not the wallet's vulnerability
            if not _KEYGEN_SPEC.search(text):
                continue
            if _USER_AUTH_REQUIRED.search(text) or _BIOMETRIC_GATE.search(text):
                continue  # mitigated — key requires user auth / is biometric-gated
            findings.append(
                {
                    "finding_type": "WALLET_KEYSTORE_NO_USER_AUTH",
                    "severity": "MEDIUM",  # static; verified=False — confirm via runtime round-trip
                    "confidence": "medium",
                    "description": (
                        "AndroidKeyStore key generated without setUserAuthenticationRequired(true): "
                        "the key can be used without a biometric/PIN confirmation, so a compromised "
                        "or unlocked-device context can sign/decrypt without user presence."
                    ),
                    "evidence": [
                        "KeyGenParameterSpec present; no setUserAuthenticationRequired(true) in file"
                    ],
                    "file": path,
                    "cwe_id": "CWE-522",
                    "backend_status": "static",
                }
            )
        return findings

    # ── V6 ──────────────────────────────────────────────────────────────────
    def assess_cert_pinning(
        self,
        network_found: bool,
        pinning_found: bool,
        nsc_pinned: bool,
        scanned_fully: bool = True,
    ) -> Optional[Dict[str, Any]]:
        """App-level absence check. Returns ONE finding (or None). Only fires when the
        whole corpus was scanned (a partial scan cannot prove absence)."""
        if not scanned_fully:
            return None
        if not network_found:
            return None  # no network I/O → pinning is moot, no finding
        if pinning_found or nsc_pinned:
            return None  # pinning exists somewhere → not vulnerable
        return {
            "finding_type": "WALLET_NO_CERT_PINNING",
            "severity": "HIGH",  # static; verified=False — confirm with a runtime MITM probe
            "confidence": "medium",
            "description": (
                "No Java/manifest-level certificate pinning detected (no CertificatePinner / "
                "okhttp pin / networkSecurityConfig <pin-set>) while the app performs network "
                "I/O. Traffic is validated against the system CA store only and is interceptable "
                "with a user-injected MITM CA. NOTE: native/JNI pinning, WebView "
                "onReceivedSslError validation, and gRPC ChannelCredentials are NOT checked by "
                "this static pass — confirm with a runtime MITM probe before concluding."
            ),
            "evidence": [
                "network I/O present (OkHttp/Retrofit/HttpURLConnection/etc.)",
                "no Java-level pinning API found across the decompiled corpus",
                "no networkSecurityConfig <pin-set> in manifest/res",
            ],
            "file": "<app-wide>",
            "cwe_id": "CWE-295",
            "backend_status": "static",
        }

    # ── orchestration: single bounded walk of the decompiled corpus ───────────
    def audit(self, context: PipelineContext) -> List[Dict[str, Any]]:
        """Walk ``context.unpacked_dir`` once: collect keystore-gen files (V2) and the
        network/pinning booleans (V6). Memory-bounded — only keystore-matching file texts
        are retained; pinning/network are tracked as flags."""
        root = getattr(context, "unpacked_dir", "") or ""
        if not root or not os.path.isdir(root):
            return []
        keystore_files: Dict[str, str] = {}
        network_found = False
        pinning_found = False
        count = 0
        truncated = False
        for dirpath, _dirs, fnames in os.walk(root):
            for fname in fnames:
                if not fname.endswith(_SOURCE_EXTS):
                    continue
                if count >= _MAX_WALK_FILES:
                    truncated = True
                    break
                fpath = os.path.join(dirpath, fname)
                try:
                    with open(fpath, encoding="utf-8", errors="ignore") as f:
                        text = f.read()
                except OSError:
                    continue
                count += 1
                if _KEYGEN_SPEC.search(text):
                    keystore_files[fpath] = text
                if not pinning_found and _PINNING.search(text):
                    pinning_found = True
                if not network_found and _NETWORK_IO.search(text):
                    network_found = True
            if truncated:
                break
        if truncated:
            logger.warning(
                "WalletHardeningAuditor: walk truncated at %d files; V6 absence check "
                "suppressed (cannot prove absence on a partial scan)",
                _MAX_WALK_FILES,
            )

        # scope V2 to the app's own package (avoid third-party SDK FPs)
        app_pkg_path = self._app_package_path(context)
        findings = self.detect_keystore_no_user_auth(keystore_files, app_pkg_path)
        # V6 absence can't be proven on a partial scan, and the nsc walk is only needed when
        # the app does network I/O without an in-corpus pinning hit — short-circuit otherwise.
        nsc_pinned = (
            self._manifest_has_pin_set(context)
            if (not truncated and network_found and not pinning_found)
            else False
        )
        v6 = self.assess_cert_pinning(
            network_found=network_found,
            pinning_found=pinning_found,
            nsc_pinned=nsc_pinned,
            scanned_fully=not truncated,
        )
        if v6:
            findings.append(v6)
        return findings

    @staticmethod
    def _app_package_path(context: PipelineContext) -> str:
        """First-party source-path fragment from the package name (e.g.
        ag.jup.jupiter.android → ag/jup/jupiter). Empty if unknown → no scoping."""
        pkg = getattr(context, "package_name", "") or ""
        parts = [p for p in pkg.split(".") if p]
        return "/".join(parts[:3]) if len(parts) >= 3 else ""

    @staticmethod
    def _manifest_has_pin_set(context: PipelineContext) -> bool:
        """True if the manifest references a networkSecurityConfig AND a res xml in the
        corpus contains a <pin-set> (best-effort; conservative — unknown → False)."""
        man = (getattr(context, "manifest_info", None) or {}).get("path", "")
        if not man or not os.path.isfile(man):
            return False
        try:
            with open(man, "rb") as f:
                blob = f.read().decode("latin-1", errors="ignore")
        except OSError:
            return False
        if "networkSecurityConfig" not in blob:
            return False
        # the NSC is referenced — look for an actual <pin-set> in res/xml of the corpus
        root = getattr(context, "unpacked_dir", "") or ""
        if not root or not os.path.isdir(root):
            return False
        for dirpath, _dirs, fnames in os.walk(root):
            if "xml" not in os.path.basename(dirpath).lower() and "res" not in dirpath.lower():
                continue
            for fname in fnames:
                if not fname.endswith(".xml"):
                    continue
                try:
                    with open(os.path.join(dirpath, fname), encoding="utf-8", errors="ignore") as f:
                        if "pin-set" in f.read():
                            return True
                except OSError:
                    continue
        return False
