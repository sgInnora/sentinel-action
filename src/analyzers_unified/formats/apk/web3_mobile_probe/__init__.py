"""Web3 / mobile-wallet dynamic probing (Phase 1, Top-1 mobile RE roadmap).

Productizes the Jupiter-engagement research scripts (scripts/web3_research/) into
first-class platform modules. Findings emitted here carry ``execution_proof`` so the
``FPSuppressionEngine`` Dynamic Proof Gate (Phase 0) keeps their full severity.

- mwa_session: Solana Mobile Wallet Adapter (MWA) protocol session — secp256r1 ECDH
  + HKDF + AES-128-GCM handshake. Verified on a real Pixel 9 Pro vs Jupiter Mobile.
"""

from __future__ import annotations

from .auto_approve_auditor import AutoApproveAuditor, AutoApproveFinding
from .blind_sign_detector import BlindSignDetector, BlindSignFinding
from .evm_static_auditor import EVMDetection, EVMStaticAuditor
from .mwa_probe_client import MWAProbeClient, MWAProbeResult, build_swap_deeplink, deeplink_navigate
from .mwa_session import MWASession, MWASessionError, build_local_association_uri
from .wallet_hardening_auditor import WalletHardeningAuditor
from .web3_probe import MWADetection, Web3Probe
from .webview_bridge_auditor import WebViewBridgeAuditor, WebViewFinding


__all__ = [
    "MWASession",
    "MWASessionError",
    "build_local_association_uri",
    "BlindSignDetector",
    "BlindSignFinding",
    "AutoApproveAuditor",
    "AutoApproveFinding",
    "EVMStaticAuditor",
    "EVMDetection",
    "Web3Probe",
    "MWADetection",
    "WebViewBridgeAuditor",
    "WebViewFinding",
    "WalletHardeningAuditor",
    "MWAProbeClient",
    "MWAProbeResult",
    "deeplink_navigate",
    "build_swap_deeplink",
]
