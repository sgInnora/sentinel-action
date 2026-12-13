#!/usr/bin/env python3
"""
Binary Build Provenance Verifier (SLSA)
=======================================

Verify that a binary artifact was genuinely produced by a trusted build from a
specific source commit — and detect SolarWinds-style build tampering, where the
shipped artifact differs from what the source actually builds.

Parses SLSA provenance attestations (in-toto Statement envelopes) in both the
SLSA Provenance v0.2 (GitHub/sigstore-era) and v1.0 (slsa.dev/provenance/v1)
predicate layouts, extracts the expected artifact digest + source commit +
builder identity, and:
  - compares a binary's actual SHA-256 against the attested subject digest;
  - checks the builder against a trusted-builder allowlist;
  - cross-checks against a TrustedBuildLedger (hash -> expected provenance).

No third-party dependency: a SLSA attestation is plain JSON; verification is
hashlib + json only.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union


logger = logging.getLogger(__name__)

# Recognised SLSA provenance predicate types
SLSA_V02 = "https://slsa.dev/provenance/v0.2"
SLSA_V1 = "https://slsa.dev/provenance/v1"


@dataclass
class SourceRef:
    """The source the artifact was built from (repo URI + commit)."""

    uri: str = ""
    commit: str = ""
    entry_point: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"uri": self.uri, "commit": self.commit, "entry_point": self.entry_point}


@dataclass
class ProvenanceRecord:
    """Normalised view of a SLSA provenance attestation."""

    predicate_type: str
    slsa_version: str  # "0.2" | "1.0" | "unknown"
    subjects: List[Dict[str, Any]] = field(default_factory=list)  # [{name, digest}]
    builder_id: str = ""
    build_type: str = ""
    source: Optional[SourceRef] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    def subject_sha256(self) -> Optional[str]:
        """First subject's sha256 digest (lower-cased), if present."""
        for subj in self.subjects:
            digest = subj.get("digest", {}) or {}
            sha = digest.get("sha256")
            if sha:
                return str(sha).lower()
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "predicate_type": self.predicate_type,
            "slsa_version": self.slsa_version,
            "subjects": self.subjects,
            "builder_id": self.builder_id,
            "build_type": self.build_type,
            "source": self.source.to_dict() if self.source else None,
        }


@dataclass
class VerificationResult:
    """Outcome of provenance verification for a binary."""

    verified: bool
    reason: str
    binary_sha256: str = ""
    expected_sha256: Optional[str] = None
    source_commit: Optional[str] = None
    builder_id: Optional[str] = None
    builder_trusted: bool = False
    checks: Dict[str, bool] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verified": self.verified,
            "reason": self.reason,
            "binary_sha256": self.binary_sha256,
            "expected_sha256": self.expected_sha256,
            "source_commit": self.source_commit,
            "builder_id": self.builder_id,
            "builder_trusted": self.builder_trusted,
            "checks": self.checks,
        }


@dataclass
class LedgerEntry:
    """A trusted build record: artifact hash bound to source + builder."""

    artifact_name: str
    sha256: str
    source_commit: str = ""
    builder_id: str = ""

    def __post_init__(self) -> None:
        self.sha256 = self.sha256.lower()


class TrustedBuildLedger:
    """Append-only registry of trusted build artifacts (hash -> provenance)."""

    def __init__(self) -> None:
        self._by_hash: Dict[str, LedgerEntry] = {}

    def add_entry(
        self,
        artifact_name: str,
        sha256: str,
        source_commit: str = "",
        builder_id: str = "",
    ) -> LedgerEntry:
        entry = LedgerEntry(artifact_name, sha256, source_commit, builder_id)
        self._by_hash[entry.sha256] = entry
        return entry

    def add_from_provenance(self, record: ProvenanceRecord) -> List[LedgerEntry]:
        """Register every subject of a (trusted) provenance record."""
        added: List[LedgerEntry] = []
        commit = record.source.commit if record.source else ""
        for subj in record.subjects:
            sha = (subj.get("digest", {}) or {}).get("sha256")
            if sha:
                added.append(
                    self.add_entry(subj.get("name", ""), str(sha), commit, record.builder_id)
                )
        return added

    def lookup_by_hash(self, sha256: str) -> Optional[LedgerEntry]:
        return self._by_hash.get(sha256.lower())

    def __len__(self) -> int:
        return len(self._by_hash)


def sha256_file(path: str) -> str:
    """SHA-256 of a file (streamed)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class BuildProvenanceVerifier:
    """Parse SLSA attestations and verify binary build provenance."""

    def __init__(
        self,
        trusted_builders: Optional[List[str]] = None,
        ledger: Optional[TrustedBuildLedger] = None,
    ):
        # substring match against builder ids (e.g. github actions reusable workflow)
        self.trusted_builders = list(trusted_builders or [])
        self.ledger = ledger or TrustedBuildLedger()

    # ------------------------------------------------------------------ parse
    def parse_attestation(self, attestation: Union[str, Dict[str, Any]]) -> ProvenanceRecord:
        """Parse an in-toto SLSA provenance statement (dict, JSON str, or path)."""
        stmt = self._load(attestation)

        predicate_type = stmt.get("predicateType", "")
        predicate = stmt.get("predicate", {}) or {}
        subjects = stmt.get("subject", []) or []

        if predicate_type == SLSA_V1 or "buildDefinition" in predicate:
            version = "1.0"
            builder_id, build_type, source = self._parse_v1(predicate)
        elif predicate_type == SLSA_V02 or "invocation" in predicate or "materials" in predicate:
            version = "0.2"
            builder_id, build_type, source = self._parse_v02(predicate)
        else:
            version = "unknown"
            builder_id = (predicate.get("builder", {}) or {}).get("id", "")
            build_type = predicate.get("buildType", "")
            source = None

        return ProvenanceRecord(
            predicate_type=predicate_type,
            slsa_version=version,
            subjects=subjects,
            builder_id=builder_id,
            build_type=build_type,
            source=source,
            raw=stmt,
        )

    @staticmethod
    def _load(attestation: Union[str, Dict[str, Any]]) -> Dict[str, Any]:
        if isinstance(attestation, dict):
            return attestation
        if isinstance(attestation, str):
            if os.path.isfile(attestation):
                with open(attestation, encoding="utf-8") as f:
                    return json.load(f)
            return json.loads(attestation)
        raise TypeError(f"unsupported attestation type: {type(attestation)!r}")

    @staticmethod
    def _parse_v02(predicate: Dict[str, Any]) -> Any:
        builder_id = (predicate.get("builder", {}) or {}).get("id", "")
        build_type = predicate.get("buildType", "")
        source: Optional[SourceRef] = None

        # primary: invocation.configSource
        cfg = (predicate.get("invocation", {}) or {}).get("configSource", {}) or {}
        if cfg:
            digest = cfg.get("digest", {}) or {}
            source = SourceRef(
                uri=cfg.get("uri", ""),
                commit=digest.get("sha1") or digest.get("gitCommit") or "",
                entry_point=cfg.get("entryPoint", ""),
            )
        # fallback: first material that looks like a git source
        if (not source or not source.commit) and predicate.get("materials"):
            for mat in predicate["materials"]:
                digest = mat.get("digest", {}) or {}
                commit = digest.get("sha1") or digest.get("gitCommit")
                if commit:
                    source = SourceRef(uri=mat.get("uri", ""), commit=commit)
                    break
        return builder_id, build_type, source

    @staticmethod
    def _parse_v1(predicate: Dict[str, Any]) -> Any:
        build_def = predicate.get("buildDefinition", {}) or {}
        run_details = predicate.get("runDetails", {}) or {}
        builder_id = (run_details.get("builder", {}) or {}).get("id", "")
        build_type = build_def.get("buildType", "")

        source: Optional[SourceRef] = None
        for dep in build_def.get("resolvedDependencies", []) or []:
            digest = dep.get("digest", {}) or {}
            commit = digest.get("gitCommit") or digest.get("sha1")
            if commit:
                source = SourceRef(uri=dep.get("uri", ""), commit=commit)
                break
        return builder_id, build_type, source

    # ----------------------------------------------------------------- verify
    def is_builder_trusted(self, builder_id: str) -> bool:
        if not self.trusted_builders:
            return False
        return any(t in builder_id for t in self.trusted_builders)

    def verify_binary(
        self,
        binary_path: str,
        attestation: Union[str, Dict[str, Any]],
    ) -> VerificationResult:
        """Verify a binary against its SLSA provenance attestation.

        Tampering (SolarWinds-style) is detected when the binary's actual
        SHA-256 does not match the attested subject digest.
        """
        if not os.path.isfile(binary_path):
            raise FileNotFoundError(f"binary not found: {binary_path}")

        record = self.parse_attestation(attestation)
        binary_hash = sha256_file(binary_path)
        expected = record.subject_sha256()
        builder_trusted = self.is_builder_trusted(record.builder_id)

        checks = {
            "attestation_has_digest": expected is not None,
            "hash_match": expected is not None and binary_hash == expected,
            "builder_trusted": builder_trusted,
            "source_present": bool(record.source and record.source.commit),
        }

        if expected is None:
            verified, reason = False, "attestation has no sha256 subject digest"
        elif binary_hash != expected:
            verified, reason = (
                False,
                f"hash mismatch — binary {binary_hash[:16]}… != attested "
                f"{expected[:16]}… (possible build tampering)",
            )
        else:
            verified = True
            reason = "binary digest matches attestation"
            if self.trusted_builders and not builder_trusted:
                verified = False
                reason = f"digest matches but builder not trusted: {record.builder_id!r}"

        return VerificationResult(
            verified=verified,
            reason=reason,
            binary_sha256=binary_hash,
            expected_sha256=expected,
            source_commit=record.source.commit if record.source else None,
            builder_id=record.builder_id or None,
            builder_trusted=builder_trusted,
            checks=checks,
        )

    def verify_against_ledger(self, binary_path: str) -> VerificationResult:
        """Verify a binary by looking its hash up in the trusted build ledger."""
        if not os.path.isfile(binary_path):
            raise FileNotFoundError(f"binary not found: {binary_path}")

        binary_hash = sha256_file(binary_path)
        entry = self.ledger.lookup_by_hash(binary_hash)
        checks = {"in_ledger": entry is not None}

        if entry is None:
            return VerificationResult(
                verified=False,
                reason="binary hash not found in trusted build ledger",
                binary_sha256=binary_hash,
                checks=checks,
            )
        return VerificationResult(
            verified=True,
            reason=f"binary matches trusted ledger entry '{entry.artifact_name}'",
            binary_sha256=binary_hash,
            expected_sha256=entry.sha256,
            source_commit=entry.source_commit or None,
            builder_id=entry.builder_id or None,
            builder_trusted=True,
            checks=checks,
        )


__all__ = [
    "SourceRef",
    "ProvenanceRecord",
    "VerificationResult",
    "LedgerEntry",
    "TrustedBuildLedger",
    "BuildProvenanceVerifier",
    "sha256_file",
    "SLSA_V02",
    "SLSA_V1",
]
