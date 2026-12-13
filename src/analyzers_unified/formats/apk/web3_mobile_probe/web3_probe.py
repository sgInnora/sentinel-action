"""Web3Probe — MWA/Solana wallet target detection + static web3 audit orchestrator.

Wires the Phase-1 web3 building blocks into the analysis pipeline (P1-5):

1. ``detect_mwa_target`` — decides whether the target is a Solana Mobile Wallet
   Adapter (MWA) host. The canonical signal is the ``solana-wallet`` URL scheme
   registered in the manifest (an MWA host advertises ``solana-wallet://`` so dApps
   can associate). Verified against real Jupiter Mobile: its AndroidManifest registers
   ``<data android:scheme="solana-wallet"/>`` on ``SolanaExternalConnectActivity``
   (taskAffinity ``...mwa_host_task``) plus ``com.solanamobile.seedvault`` markers.
   The scheme string survives in the binary AXML string pool, so a byte scan of the
   (binary) manifest finds it without decoding.

2. ``run_static`` — runs the static auditors (BlindSignDetector, AutoApproveAuditor)
   over whatever decompiled sources are available. The pipeline's unpack stage does
   NOT decompile dex, so this is best-effort: with no ``.java``/``.smali`` it returns
   an empty list (honest — no fabricated findings).

3. ``run`` — orchestrates detect → static-audit → emit ``VulnerabilityInfo`` into the
   shared context. Emitted vulns are ``verified=False`` (static), and the run summary
   stored in ``runtime_data["web3_probe"]`` carries an honest ``backend_status``
   (``static`` / ``static-empty`` / ``unavailable``) — anti-deception: an "integrated"
   static audit never masquerades as a "dynamically proven" runtime result.
"""

from __future__ import annotations

import hashlib
import logging
import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, List

from .auto_approve_auditor import AutoApproveAuditor
from .blind_sign_detector import BlindSignDetector
from .evm_static_auditor import EVMStaticAuditor
from .wallet_hardening_auditor import WalletHardeningAuditor
from .webview_bridge_auditor import WebViewBridgeAuditor


if TYPE_CHECKING:  # avoid a hard import cycle with the pipeline package
    from src.analyzers_unified.pipeline.context import PipelineContext, VulnerabilityInfo


logger = logging.getLogger(__name__)

# Canonical MWA host signal: the solana-wallet URL scheme.
_MWA_SCHEME = "solana-wallet"
# Secondary markers (case-insensitive substrings) seen in real MWA-host apps.
_MWA_MARKERS = (
    "SolanaWalletAdapter",
    "mobilewalletadapter",
    "mobile_wallet_adapter",
    "com.solanamobile.seedvault",
    "SolanaExternalConnect",
)
# Source-file extensions the static auditors understand.
_SOURCE_EXTS = (".java", ".smali", ".kt")
# Anchors the static auditors key off. Pre-filtering to files containing one of
# these keeps memory bounded WITHOUT an arbitrary file-count cap that could
# silently drop the one vulnerable file (a real app has 30k+ decompiled files).
# MUST be a SUPERSET (lowercase, matched case-insensitively) of every anchor the
# auditors trigger on, else a detectable file is dropped before it reaches them:
#   BlindSignDetector._MWA_ANCHOR: sign_?messages?|signMessage|SIGN_MESSAGE|
#       mobilewalletadapter|SolanaWalletAdapter|mobile_wallet_adapter|WalletAdapterEventHandler
#   AutoApproveAuditor: "*AUTO_APPROVE*" key + shouldAutoConnect|autoConnect|auto_connect
#   WebViewBridgeAuditor: setWebContentsDebuggingEnabled|addJavascriptInterface|
#       setAllowFileAccess|onPageStarted/Finished|evaluateJavascript
_AUDIT_ANCHORS = (
    "signmessage",  # blind-sign: signMessage / signMessages
    "sign_message",  #   sign_message / sign_messages
    "mobilewalletadapter",
    "solanawalletadapter",
    "mobile_wallet_adapter",
    "walletadaptereventhandler",
    "auto_approve",  # auto-approve key (AUTO_APPROVE lowercased)
    "autoconnect",  # shouldAutoConnect / autoConnect
    "auto_connect",
    "setwebcontentsdebugging",  # webview: remote debug
    "addjavascriptinterface",  # webview: JS bridge
    "setallowfileaccess",  # webview: file access
    "onpagestarted",  # webview: page-load JS injection
    "onpagefinished",
    "evaluatejavascript",
    # EVM / WalletConnect / EIP-7702 / Token-2022 anchors (EVMStaticAuditor)
    "eth_signtypeddata",  # EIP-712 blind sign
    "signtypeddata_v4",
    "walletconnect",  # WalletConnect SDK
    "com.walletconnect",
    "com.reown",
    "authorizationlist",  # EIP-7702 SetCode delegation
    "setcodetx",
    "signsetcode",
    "token_2022_program",  # SPL Token-2022 transfer hook
    "transferhook",
    "extraaccountmeta",
)
# Backstop on the ANCHOR-MATCHED set only (not all files); a hit is logged, never silent.
_MAX_RELEVANT_FILES = 2000

_CONFIDENCE_TO_FLOAT = {"high": 0.8, "medium": 0.5, "low": 0.3}
_FINDING_CWE = {
    "WALLET_SIGNMESSAGE_NO_AUTH": "CWE-306",  # Missing Authentication for Critical Function
    "WALLET_TX_AUTO_APPROVE": "CWE-862",  # Missing Authorization
    "WEBVIEW_DEBUG_ENABLED": "CWE-489",  # Active Debug Code
    "WEBVIEW_JS_INTERFACE": "CWE-749",  # Exposed Dangerous Method/Function
    "WEBVIEW_FILE_ACCESS": "CWE-552",  # Files Accessible to External Parties
    "WEBVIEW_JS_INJECTION_NO_WHITELIST": "CWE-79",  # Improper Neutralization (XSS)
    "WALLET_KEYSTORE_NO_USER_AUTH": "CWE-522",  # Insufficiently Protected Credentials (V2)
    "WALLET_NO_CERT_PINNING": "CWE-295",  # Improper Certificate Validation (V6)
    "MWA_EXPORTED_ASSOCIATION_ACTIVITY": "CWE-749",  # Exposed Dangerous Method (V7)
    # EVM / WalletConnect / EIP-7702 / Token-2022 (EVMStaticAuditor)
    "EVM_BLIND_SIGN_NO_DISPLAY": "CWE-345",  # Insufficient Verification of Data Authenticity
    "EVM_EIP7702_UNVERIFIED_DELEGATE": "CWE-346",  # Origin Validation Error
    "EVM_WALLETCONNECT_RAW_SIGN": "CWE-345",  # Insufficient Verification of Data Authenticity
    "SOLANA_TOKEN2022_HOOK_DETECTED": "CWE-269",  # Improper Privilege Management
}


@dataclass
class MWADetection:
    """Result of MWA-host detection."""

    is_mwa: bool = False
    scheme: str = ""
    markers: List[str] = field(default_factory=list)
    source: str = ""  # "manifest" | "strings" | "manifest+strings" | ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "is_mwa": self.is_mwa,
            "scheme": self.scheme,
            "markers": list(self.markers),
            "source": self.source,
        }


class Web3Probe:
    """Detect MWA/Solana wallet targets and run the static web3 audit suite."""

    def __init__(self) -> None:
        self._blind_sign = BlindSignDetector()
        self._auto_approve = AutoApproveAuditor()
        self._webview = WebViewBridgeAuditor()
        self._evm = EVMStaticAuditor()

    # ── detection ─────────────────────────────────────────────────────────────
    def detect_mwa_target(self, context: PipelineContext) -> MWADetection:
        """Detect whether the target registers/uses the Solana MWA scheme."""
        man_scheme, man_markers = self._scan_text(self._read_manifest(context))
        str_scheme, str_markers = self._scan_text("\n".join(context.strings or []))

        scheme = _MWA_SCHEME if (man_scheme or str_scheme) else ""
        markers = sorted(set(man_markers) | set(str_markers))

        sources = []
        if man_scheme or man_markers:
            sources.append("manifest")
        if str_scheme or str_markers:
            sources.append("strings")
        source = "+".join(sources)

        is_mwa = bool(scheme or markers)
        return MWADetection(is_mwa=is_mwa, scheme=scheme, markers=markers, source=source)

    @staticmethod
    def _read_manifest(context: PipelineContext) -> str:
        """Read the (possibly binary AXML) manifest as text; scheme literals survive
        in the AXML string pool so a lossy decode is sufficient for substring search."""
        path = (context.manifest_info or {}).get("path", "")
        if path and os.path.isfile(path):
            try:
                with open(path, "rb") as f:
                    return f.read().decode("latin-1", errors="ignore")
            except OSError:
                return ""
        return ""

    @staticmethod
    def _scan_text(text: str) -> Any:
        """Return (scheme_found, [markers_found]) for a blob of text."""
        if not text:
            return False, []
        scheme_found = _MWA_SCHEME in text
        lower = text.lower()
        markers = [m for m in _MWA_MARKERS if m.lower() in lower]
        return scheme_found, markers

    # ── static audit ──────────────────────────────────────────────────────────
    def run_static(self, context: PipelineContext) -> List[Dict[str, Any]]:
        """Run BlindSign + AutoApprove + WebView + EVM audit over decompiled sources (best-effort)."""
        files = self._gather_sources(context)
        findings: List[Dict[str, Any]] = []
        if files:
            findings.extend(self._blind_sign.detect_files(files))
            findings.extend(self._auto_approve.detect_files(files))
            findings.extend(self._webview.detect_files(files))
            # EVM / WalletConnect / EIP-7702 / Token-2022 checks operate on plain text list
            sources = list(files.values())
            manifest_text = self._read_manifest(context)
            findings.extend(self._evm.detect_walletconnect(manifest_text, sources))
            findings.extend(self._evm.detect_eip712_blind_sign(sources))
            findings.extend(self._evm.detect_eip7702_delegation(sources))
            findings.extend(self._evm.detect_token2022_hook(sources))
        return findings

    @staticmethod
    def _gather_sources(context: PipelineContext) -> Dict[str, str]:
        """Collect {path: text} for decompiled source files relevant to the web3
        auditors. Pre-filters by audit anchor (not a blind file-count cap) so the one
        vulnerable file is never dropped from a 30k+-file decompile."""
        root = context.unpacked_dir
        files: Dict[str, str] = {}
        if not root or not os.path.isdir(root):
            return files
        truncated = False
        for dirpath, _dirs, fnames in os.walk(root):
            for fname in fnames:
                if not fname.endswith(_SOURCE_EXTS):
                    continue
                fpath = os.path.join(dirpath, fname)
                try:
                    with open(fpath, encoding="utf-8", errors="ignore") as f:
                        text = f.read()
                except OSError:
                    continue
                lowered = text.lower()
                if not any(anchor in lowered for anchor in _AUDIT_ANCHORS):
                    continue  # irrelevant to BlindSign/AutoApprove — skip
                files[fpath] = text  # auditors see the ORIGINAL (case-sensitive) text
                if len(files) >= _MAX_RELEVANT_FILES:
                    truncated = True
                    break
            if truncated:
                break
        if truncated:
            logger.warning(
                "Web3Probe: anchor-matched source files exceeded %d; analysis truncated "
                "(some web3 findings may be missed)",
                _MAX_RELEVANT_FILES,
            )
        return files

    # ── emission ──────────────────────────────────────────────────────────────
    def to_vulnerabilities(
        self, findings: List[Dict[str, Any]], stage_source: str = "web3_probe"
    ) -> List[VulnerabilityInfo]:
        from src.analyzers_unified.pipeline.context import VulnerabilityInfo

        vulns: List[VulnerabilityInfo] = []
        for fnd in findings:
            ftype = str(fnd.get("finding_type", "WEB3_FINDING"))
            location = str(fnd.get("file", ""))
            digest = hashlib.sha1(
                f"{ftype}:{location}".encode(), usedforsecurity=False
            ).hexdigest()[:8]  # finding 指纹 ID, 非安全用途
            vulns.append(
                VulnerabilityInfo(
                    vuln_id=f"WEB3-{ftype}-{digest}",
                    title=ftype.replace("_", " ").title(),
                    severity=str(fnd.get("severity", "MEDIUM")).upper(),
                    description=str(fnd.get("description", "")),
                    location=location,
                    evidence="; ".join(fnd.get("evidence", []) or []),
                    stage_source=stage_source,
                    confidence=_CONFIDENCE_TO_FLOAT.get(
                        str(fnd.get("confidence", "")).lower(), 0.5
                    ),
                    # honor a finding's own cwe_id (wallet-hardening findings set it), else map by type
                    cwe_id=str(fnd.get("cwe_id") or _FINDING_CWE.get(ftype, "")),
                    verified=False,  # static — needs runtime confirmation (no auto severity cap)
                    backend_status=str(fnd.get("backend_status", "real")),  # P2-3 tri-state
                )
            )
        return vulns

    def _exported_activity_finding(self, detection: MWADetection) -> Dict[str, Any]:
        """V7: an MWA host MUST export its association activity (solana-wallet:// scheme)
        so dApps can reach it — that exported, caller-unchecked surface is the finding.
        Detecting the scheme ⟹ the exported association surface exists (factual, low FP)."""
        return {
            "finding_type": "MWA_EXPORTED_ASSOCIATION_ACTIVITY",
            "severity": "HIGH",  # static; verified=False — confirm by firing the association deeplink
            "confidence": "high",
            "description": (
                "Exported Solana MWA association activity (solana-wallet:// scheme) reachable "
                "without a caller check: any app/web page can fire the association deeplink to "
                "drive the wallet's connect/sign flow."
            ),
            "evidence": [
                f"MWA scheme: {detection.scheme}",
                (
                    f"markers: {', '.join(detection.markers)}"
                    if detection.markers
                    else "markers: none"
                ),
                f"source: {detection.source}",
            ],
            "file": "AndroidManifest.xml",
            "cwe_id": "CWE-749",
            "backend_status": "static",
        }

    # ── orchestration ─────────────────────────────────────────────────────────
    def run(self, context: PipelineContext) -> Dict[str, Any]:
        """Detect MWA/EVM target → run static audit → emit vulnerabilities. Returns a summary.

        Gate logic (decoupled MWA vs EVM):
          - Neither MWA nor EVM detected → unavailable (no web3 target).
          - EVM only (no MWA): run_static() EVM checks; skip MWA-only steps
            (_exported_activity_finding, WalletHardeningAuditor).
          - MWA (with or without EVM): full existing MWA flow + EVM checks via run_static().
        """
        detection = self.detect_mwa_target(context)

        # EVM detection uses the anchor-matched source files.
        files = self._gather_sources(context)
        sources = list(files.values())
        evm_detection = self._evm.detect_evm_target(sources)

        if not detection.is_mwa and not evm_detection.is_evm_target:
            return {"mwa_detected": False, "backend_status": "unavailable"}

        findings = self.run_static(context)

        if detection.is_mwa:
            # V7: the exported association activity is a finding in its own right.
            findings.append(self._exported_activity_finding(detection))
            # V2 + V6: wallet-hardening static checks (keystore user-auth, cert pinning).
            try:
                findings.extend(WalletHardeningAuditor().audit(context))
            except Exception as e:  # never let a hardening check break the probe
                logger.error(f"WalletHardeningAuditor failed: {e}")

        vulns = self.to_vulnerabilities(findings)
        for v in vulns:
            context.add_vulnerability(v)

        return {
            "mwa_detected": detection.is_mwa,
            "evm_detected": evm_detection.is_evm_target,
            **detection.to_dict(),
            "static_findings": len(findings),
            "vulnerabilities_added": len(vulns),
            # honest: static path only — no session was dynamically executed here.
            "backend_status": "static" if findings else "static-empty",
        }
