"""Static detector for the MWA signMessage-vs-signTransaction auth asymmetry.

Detects the Jupiter V4 / JM-03 class of weakness: a wallet's ``sign_messages``
path is gated by a weaker auth flag (``false``) than its ``sign_transactions``
path (``true``). When the message path skips the strong gate, an authorized dApp
can obtain silent signatures over arbitrary messages within the session window
(SIWS login forgery, off-chain order/delegation forgery).

Works on decompiled source in BOTH formats:
- jadx Java:  ``this.a.a(account, msg, false, cont)`` (signMessage) vs
              ``this.b.b(account, txs, true, cont)`` (signTransaction)
- apktool smali: ``invoke-* {...}, L..;->a(..Z..)`` with the ``Z`` boolean register
              loaded by ``const/4 vN, 0x0`` (false) vs ``0x1`` (true).

The emitted finding has ``finding_type=WALLET_SIGNMESSAGE_NO_AUTH`` and carries NO
``execution_proof`` — so the Phase 0 FPSuppressionEngine Dynamic Proof Gate caps it
to MEDIUM until the runtime probe (Phase 1 mwa_session) confirms a silent signature.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional


# Anchor: only analyze code that actually deals with MWA signing (avoids FPs on
# unrelated `false` booleans elsewhere in the app).
_MWA_ANCHOR = re.compile(
    r"sign_?messages?|signMessage|SIGN_MESSAGE|mobilewalletadapter|"
    r"SolanaWalletAdapter|mobile_wallet_adapter|WalletAdapterEventHandler",
    re.IGNORECASE,
)
_MSG_MARKER = re.compile(r"sign_?messages?|signMessage|SIGN_MESSAGE", re.IGNORECASE)
_TX_MARKER = re.compile(r"sign_?transactions?|signTransaction|SIGN_TX|signAndSend", re.IGNORECASE)

# jadx Java: a delegate call with a literal boolean auth-gate whose continuation arg
# name reveals message-vs-transaction, e.g.
#   this.a.a(vz9Var2, strB, false, defaultSolanaWalletAdapterEventHandler$signMessage$12)
#   this.b.b(vz9Var, arrayList, true, defaultSolanaWalletAdapterEventHandler$signTransactions$1)
# Note: jadx var names contain '$', so the trailing identifier allows [\w$].
_JAVA_SIGNMSG_CALL = re.compile(
    r"\.\w+\([^;()\n]*,\s*false\s*,\s*[\w$]*[Ss]ign[Mm]essage[\w$]*\s*\)"
)
_JAVA_SIGNTX_CALL = re.compile(
    r"\.\w+\([^;()\n]*,\s*true\s*,\s*[\w$]*[Ss]ign[Tt]ransaction[\w$]*\s*\)"
)

# smali: invoke to a method whose descriptor contains a Z (boolean) param.
_SMALI_Z_INVOKE = re.compile(
    r"invoke-\w+(?:/range)?\s*\{[^}]*\}\s*,\s*L[\w/$;]+->\w+\([^)]*Z[^)]*\)"
)
_SMALI_CONST_FALSE = re.compile(r"const/4\s+v\d+,\s*0x0\b")
_SMALI_CONST_TRUE = re.compile(r"const/4\s+v\d+,\s*0x1\b")
_SMALI_METHOD = re.compile(r"\.method\b.*?\.end method", re.DOTALL)


@dataclass
class BlindSignFinding:
    file: str
    severity: str = "HIGH"  # capped to MEDIUM by Dynamic Proof Gate until runtime proof
    confidence: str = "medium"
    description: str = ""
    evidence: List[str] = field(default_factory=list)
    finding_type: str = "WALLET_SIGNMESSAGE_NO_AUTH"

    def to_dict(self) -> Dict[str, object]:
        return {
            "finding_type": self.finding_type,
            "severity": self.severity,
            "confidence": self.confidence,
            "description": self.description,
            "evidence": list(self.evidence),
            "file": self.file,
            # static detection — no execution_proof; FP engine caps to MEDIUM.
            "backend_status": "static",
        }


class BlindSignDetector:
    """Detect signMessage-vs-signTransaction auth-gate asymmetry in decompiled code."""

    @staticmethod
    def _detect_lang(path: str) -> str:
        return "smali" if path.endswith(".smali") else "java"

    def detect_in_text(
        self, text: str, path: str, lang: Optional[str] = None
    ) -> List[BlindSignFinding]:
        if not _MWA_ANCHOR.search(text):
            return []
        lang = lang or self._detect_lang(path)
        if lang == "smali":
            return self._detect_smali(text, path)
        return self._detect_java(text, path)

    # ── jadx Java ─────────────────────────────────────────────────────────────
    def _detect_java(self, text: str, path: str) -> List[BlindSignFinding]:
        msg = _JAVA_SIGNMSG_CALL.search(text)
        if not msg:
            return []
        tx = _JAVA_SIGNTX_CALL.search(text)
        evidence = [f"signMessage path passes auth-gate=false: {msg.group(0).strip()[:160]}"]
        if tx:
            evidence.append(
                f"signTransaction path passes auth-gate=true: {tx.group(0).strip()[:160]}"
            )
            conf, desc = (
                "high",
                "signMessage uses a weaker auth gate (false) than signTransaction "
                "(true) — messages can be signed silently within the session window.",
            )
        else:
            conf, desc = (
                "medium",
                "signMessage delegate passes auth-gate=false; verify it skips "
                "per-signature authentication (dynamic proof required).",
            )
        return [BlindSignFinding(file=path, confidence=conf, description=desc, evidence=evidence)]

    # ── apktool smali ─────────────────────────────────────────────────────────
    def _detect_smali(self, text: str, path: str) -> List[BlindSignFinding]:
        msg_false_method = self._smali_method_with(text, _MSG_MARKER, _SMALI_CONST_FALSE)
        tx_true_method = self._smali_method_with(text, _TX_MARKER, _SMALI_CONST_TRUE)
        if not msg_false_method:
            return []
        evidence = [
            "signMessage method loads boolean auth-gate const/4 0x0 (false) before Z-param invoke"
        ]
        if tx_true_method:
            evidence.append("signTransaction method loads const/4 0x1 (true)")
            conf, desc = (
                "high",
                "smali: signMessage path uses false auth-gate vs signTransaction true "
                "— asymmetric, silent message signing likely.",
            )
        else:
            conf, desc = (
                "medium",
                "smali: signMessage path loads false auth-gate into a Z-param sign call; "
                "verify dynamically.",
            )
        return [BlindSignFinding(file=path, confidence=conf, description=desc, evidence=evidence)]

    def _smali_method_with(self, text: str, marker: re.Pattern, const: re.Pattern) -> bool:
        """True if any .method block references the sign marker, has a Z-param invoke, and the const."""
        for meth in _SMALI_METHOD.finditer(text):
            block = meth.group(0)
            if marker.search(block) and _SMALI_Z_INVOKE.search(block) and const.search(block):
                return True
        return False

    def detect_files(self, files: Dict[str, str]) -> List[Dict[str, object]]:
        """Scan a {path: source_text} map. Returns finding dicts (FP-engine compatible)."""
        out: List[Dict[str, object]] = []
        for path, text in files.items():
            for finding in self.detect_in_text(text, path):
                out.append(finding.to_dict())
        return out
