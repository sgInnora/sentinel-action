"""Static auditor for wallet transaction auto-approve (Jupiter V3 / JM-06).

Detects a transaction auto-approve setting that can bypass the confirmation dialog
and biometric gate. In Jupiter:
- ``settings/repository/j.java:22`` ``d8b("TRANSACTIONS_AUTO_APPROVE")`` (DataStore key)
- ``wallet/external/connect/browser/a.java:87`` an auto-connect trusted-domain
  allowlist ``{jup.ag, vote.jup.ag, edge.jup.ag, drip.haus, meteora.ag}`` including
  THIRD-PARTY domains, used by ``shouldAutoConnect``.

When a user enables auto-approve, JS on an allowlisted (incl. third-party, hence
XSS/supply-chain-reachable) domain can silently sign+broadcast transactions.

The two signals usually live in DIFFERENT decompiled files, so ``detect_files``
correlates across the file set: an auto-approve key + a third-party auto-connect
allowlist together raise the finding to high confidence.

Finding ``finding_type=WALLET_TX_AUTO_APPROVE`` carries NO ``execution_proof`` →
the Phase 0 Dynamic Proof Gate caps it to MEDIUM until a runtime probe confirms
the silent-sign path.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Tuple


# String-literal forms appear identically in jadx Java and apktool smali, e.g.
#   new d8b("TRANSACTIONS_AUTO_APPROVE")   /   const-string v3, "METEORA_AUTO_APPROVE"
_AUTO_APPROVE_KEY = re.compile(r'"([A-Za-z0-9_]*AUTO_APPROVE[A-Za-z0-9_]*)"')
_AUTO_CONNECT = re.compile(r"shouldAutoConnect|autoConnect|auto_connect", re.IGNORECASE)
# domain-like string literal (at least one dot, TLD >= 2 chars)
_DOMAIN = re.compile(r'"([a-z0-9](?:[a-z0-9-]*\.)+[a-z]{2,})"')


def _base_domain(host: str) -> str:
    """Return the registrable-ish base (last two labels). Heuristic, not a PSL."""
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


@dataclass
class AutoApproveFinding:
    file: str
    severity: str = "HIGH"  # capped to MEDIUM by Dynamic Proof Gate until runtime proof
    confidence: str = "medium"
    description: str = ""
    evidence: List[str] = field(default_factory=list)
    finding_type: str = "WALLET_TX_AUTO_APPROVE"

    def to_dict(self) -> Dict[str, object]:
        return {
            "finding_type": self.finding_type,
            "severity": self.severity,
            "confidence": self.confidence,
            "description": self.description,
            "evidence": list(self.evidence),
            "file": self.file,
            "backend_status": "static",
        }


class AutoApproveAuditor:
    """Detect transaction auto-approve settings + third-party auto-connect allowlists."""

    def find_auto_approve_keys(self, text: str) -> List[str]:
        return sorted({k for k in _AUTO_APPROVE_KEY.findall(text)})

    def find_third_party_allowlist(self, text: str) -> Tuple[List[str], List[str]]:
        """If an auto-connect allowlist is present, return (all_domains, third_party_domains).

        Third-party = domains whose base differs from the most common base in the
        allowlist (e.g. jup.ag is first-party; drip.haus / meteora.ag are third-party).
        """
        if not _AUTO_CONNECT.search(text):
            return [], []
        domains = sorted({d.lower() for d in _DOMAIN.findall(text)})
        if not domains:
            return [], []
        bases = [_base_domain(d) for d in domains]
        if not bases:
            return domains, []
        dominant = max(set(bases), key=bases.count)
        third_party = sorted({d for d in domains if _base_domain(d) != dominant})
        return domains, third_party

    def detect_in_text(self, text: str, path: str) -> List[AutoApproveFinding]:
        keys = self.find_auto_approve_keys(text)
        _, third_party = self.find_third_party_allowlist(text)
        if not keys:
            return []
        evidence = [f"transaction auto-approve setting key(s): {', '.join(keys)}"]
        confidence = "medium"
        if third_party:
            evidence.append(
                f"auto-connect allowlist includes third-party domains: {', '.join(third_party)}"
            )
            confidence = "high"
        desc = (
            "Transaction auto-approve setting present; when enabled it can bypass the "
            "confirmation dialog and biometric gate for allowlisted (incl. third-party) "
            "domains, enabling silent transaction signing."
        )
        return [
            AutoApproveFinding(
                file=path, confidence=confidence, description=desc, evidence=evidence
            )
        ]

    def detect_files(self, files: Dict[str, str]) -> List[Dict[str, object]]:
        """Scan {path: text}. Correlates auto-approve keys with third-party allowlists
        across files (the two signals usually live in different decompiled files)."""
        key_findings: List[AutoApproveFinding] = []
        global_third_party: List[str] = []
        for path, text in files.items():
            keys = self.find_auto_approve_keys(text)
            if keys:
                key_findings.append(
                    AutoApproveFinding(
                        file=path,
                        confidence="medium",
                        description="Transaction auto-approve setting present.",
                        evidence=[f"auto-approve key(s): {', '.join(keys)}"],
                    )
                )
            _, third_party = self.find_third_party_allowlist(text)
            if third_party:
                global_third_party = sorted(set(global_third_party) | set(third_party))
                # the allowlist file is itself reportable
                key_findings.append(
                    AutoApproveFinding(
                        file=path,
                        confidence="medium",
                        description="Auto-connect allowlist includes third-party domains.",
                        evidence=[f"third-party auto-connect domains: {', '.join(third_party)}"],
                    )
                )
        # cross-file correlation: a setting key + a third-party allowlist = full chain
        if global_third_party and any(
            "auto-approve key" in e for f in key_findings for e in f.evidence
        ):
            for f in key_findings:
                if any("auto-approve key" in e for e in f.evidence):
                    f.confidence = "high"
                    f.evidence.append(
                        f"correlated third-party auto-connect domains across project: {', '.join(global_third_party)}"
                    )
        return [f.to_dict() for f in key_findings]
