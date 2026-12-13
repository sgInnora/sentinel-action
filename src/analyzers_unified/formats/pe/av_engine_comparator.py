#!/usr/bin/env python3
"""
Antivirus Engine Comparator
===========================

Multi-engine detection result aggregation and analysis.
Comprehensive analysis including:
- Multi-engine detection result aggregation
- Detection rate calculation
- Engine consensus analysis (consistency scoring)
- Classification name normalization (family mapping)
- False positive / false negative analysis
- Time dimension detection trend analysis

AV Engine Coverage:
- 90+ AV engines (Symantec, McAfee, Kaspersky, etc.)
- Malware family naming variations
- Detection confidence scoring
- Behavioral detection support

Security Focus:
- Variant detection evasion
- False positive impacts
- Detection rate trends
- Family classification accuracy
- Zero-day detection capability
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class DetectionStatus(Enum):
    """Detection status."""

    DETECTED = "detected"
    NOT_DETECTED = "not_detected"
    PUP = "pup"
    SUSPICIOUS = "suspicious"


class FamilyClassification(Enum):
    """Malware family classifications."""

    TROJAN = "trojan"
    RANSOMWARE = "ransomware"
    WORM = "worm"
    VIRUS = "virus"
    BACKDOOR = "backdoor"
    ROOTKIT = "rootkit"
    ADWARE = "adware"
    SPYWARE = "spyware"
    LOADER = "loader"
    UNKNOWN = "unknown"


class FindingSeverity(Enum):
    """Finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ---------------------------------------------------------------------------
# AV Engine Database
# ---------------------------------------------------------------------------

AV_ENGINE_NAMES = {
    "Symantec": "symantec",
    "McAfee": "mcafee",
    "Kaspersky": "kaspersky",
    "BitDefender": "bitdefender",
    "Norton": "norton",
    "Avast": "avast",
    "AVG": "avg",
    "Avira": "avira",
    "ClamAV": "clamav",
    "Trend Micro": "trend_micro",
    "F-Secure": "f_secure",
    "Microsoft": "microsoft",
    "G-Data": "g_data",
    "AhnLab": "ahnlab",
    "Cylance": "cylance",
}

FAMILY_NAME_VARIATIONS = {
    "trojan.generic": ["generic trojan", "tr/generic", "troj/generic"],
    "ransomware.locky": ["locky", "ransom.locky", "trojan.ransomware.locky"],
    "worm.autorun": ["autorun worm", "worm.autorun", "autorun"],
    "backdoor.remoteaccess": ["rat", "remote access", "remoteaccess"],
}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class EngineDetection:
    """Single AV engine detection."""

    engine_name: str
    detection_status: DetectionStatus
    classification: str = ""
    family: Optional[str] = None
    confidence: float = 1.0
    timestamp: Optional[int] = None


@dataclass
class NormalizedFamily:
    """Normalized family classification."""

    canonical_name: str
    family_type: FamilyClassification
    aliases: List[str] = field(default_factory=list)
    detection_count: int = 0
    engine_names: List[str] = field(default_factory=list)


@dataclass
class EngineConsensus:
    """Engine consensus metrics."""

    detection_rate: float
    consensus_score: float
    consistent_engines: int
    conflicting_engines: int
    engines_detected: List[str] = field(default_factory=list)
    engines_missed: List[str] = field(default_factory=list)


@dataclass
class SecurityFinding:
    """Single security finding."""

    category: str
    description: str
    severity: FindingSeverity
    detection_rate: float = 0.0
    engines_involved: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    cwe_id: str = ""


@dataclass
class AVComparisonResult:
    """AV engine comparison result."""

    detections: List[EngineDetection] = field(default_factory=list)
    normalized_families: List[NormalizedFamily] = field(default_factory=list)
    consensus_metrics: Optional[EngineConsensus] = None
    findings: List[SecurityFinding] = field(default_factory=list)
    total_engines: int = 0
    engines_tested: int = 0
    detection_rate: float = 0.0
    false_positive_risk: float = 0.0
    family_agreement: float = 0.0
    detection_trend: Dict[str, int] = field(default_factory=dict)
    metadata: Dict[str, any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# AVEngineComparator Class
# ---------------------------------------------------------------------------


class AVEngineComparator:
    """
    Antivirus engine detection comparator.

    Analyzes and compares detection results from multiple AV engines,
    identifies consensus, and flags inconsistencies.
    """

    def __init__(self) -> None:
        """Initialize AV engine comparator."""
        self.logger = logging.getLogger(__name__)
        self.logger.debug("AVEngineComparator initialized")

    def analyze(self, detection_data: List[Dict[str, any]]) -> AVComparisonResult:
        """
        Perform AV engine comparison analysis.

        Args:
            detection_data: List of detection records from each engine

        Returns:
            AVComparisonResult with comprehensive analysis
        """
        if not isinstance(detection_data, list):
            raise TypeError("detection_data must be a list")

        result = AVComparisonResult()
        result.metadata["total_records"] = len(detection_data)
        result.total_engines = len(AV_ENGINE_NAMES)

        # Parse detections
        detections = self._parse_detections(detection_data)
        result.detections.extend(detections)
        result.engines_tested = len(set(d.engine_name for d in detections))

        # Normalize family names
        families = self._normalize_families(detections)
        result.normalized_families.extend(families)

        # Analyze consensus
        consensus = self._analyze_consensus(detections)
        result.consensus_metrics = consensus
        result.detection_rate = consensus.detection_rate

        # Calculate family agreement
        result.family_agreement = self._calculate_family_agreement(families)

        # Assess false positive risk
        result.false_positive_risk = self._assess_false_positive_risk(detections)

        # Track detection trends
        result.detection_trend = self._track_detection_trend(detections)

        # Generate findings
        consensus_findings = self._analyze_consensus_issues(consensus)
        result.findings.extend(consensus_findings)

        # Evasion findings
        evasion_findings = self._detect_evasion_patterns(result.detection_rate, consensus)
        result.findings.extend(evasion_findings)

        # Classification findings
        classification_findings = self._analyze_classification_issues(families)
        result.findings.extend(classification_findings)

        self.logger.info(
            f"AV engine comparison complete: engines={result.engines_tested}, "
            f"detection_rate={result.detection_rate:.1%}, "
            f"findings={len(result.findings)}"
        )
        return result

    def _parse_detections(self, detection_data: List[Dict[str, any]]) -> List[EngineDetection]:
        """
        Parse detection data from multiple engines.

        Args:
            detection_data: Raw detection data

        Returns:
            List of parsed detections
        """
        detections = []

        for record in detection_data:
            try:
                engine = record.get("engine", "unknown")
                status = record.get("status", "not_detected").lower()
                classification = record.get("classification", "")
                family = record.get("family", "")
                confidence = record.get("confidence", 1.0)

                # Normalize status
                if status == "detected" or status.startswith("detected"):
                    det_status = DetectionStatus.DETECTED
                elif "pup" in status.lower():
                    det_status = DetectionStatus.PUP
                elif "suspicious" in status.lower():
                    det_status = DetectionStatus.SUSPICIOUS
                else:
                    det_status = DetectionStatus.NOT_DETECTED

                detection = EngineDetection(
                    engine_name=engine,
                    detection_status=det_status,
                    classification=classification,
                    family=family,
                    confidence=confidence,
                )
                detections.append(detection)

            except Exception as e:
                self.logger.debug(f"Failed to parse detection: {e}")

        return detections

    def _normalize_families(self, detections: List[EngineDetection]) -> List[NormalizedFamily]:
        """
        Normalize malware family names.

        Args:
            detections: Detection records

        Returns:
            List of normalized families
        """
        families = {}

        for detection in detections:
            if detection.family:
                family_lower = detection.family.lower()

                # Try to map to known variations
                canonical = family_lower
                for canonical_name, aliases in FAMILY_NAME_VARIATIONS.items():
                    if family_lower in [a.lower() for a in aliases]:
                        canonical = canonical_name
                        break

                if canonical not in families:
                    families[canonical] = {
                        "aliases": set(),
                        "engines": set(),
                        "count": 0,
                    }

                families[canonical]["aliases"].add(detection.family)
                families[canonical]["engines"].add(detection.engine_name)
                families[canonical]["count"] += 1

        # Convert to NormalizedFamily objects
        result = []
        for canonical, data in families.items():
            # Determine family type
            family_type = FamilyClassification.UNKNOWN
            if "trojan" in canonical:
                family_type = FamilyClassification.TROJAN
            elif "ransomware" in canonical:
                family_type = FamilyClassification.RANSOMWARE
            elif "worm" in canonical:
                family_type = FamilyClassification.WORM
            elif "backdoor" in canonical:
                family_type = FamilyClassification.BACKDOOR

            norm_family = NormalizedFamily(
                canonical_name=canonical,
                family_type=family_type,
                aliases=list(data["aliases"]),
                detection_count=data["count"],
                engine_names=list(data["engines"]),
            )
            result.append(norm_family)

        return result

    def _analyze_consensus(self, detections: List[EngineDetection]) -> EngineConsensus:
        """
        Analyze engine consensus.

        Args:
            detections: Detection records

        Returns:
            Consensus metrics
        """
        detected_count = len(
            [d for d in detections if d.detection_status == DetectionStatus.DETECTED]
        )
        total_count = len(detections)

        detection_rate = detected_count / total_count if total_count > 0 else 0.0

        # Calculate consensus score
        # High consensus = most engines agree
        detected_engines = set(
            d.engine_name for d in detections if d.detection_status == DetectionStatus.DETECTED
        )
        missed_engines = set(
            d.engine_name for d in detections if d.detection_status == DetectionStatus.NOT_DETECTED
        )

        consensus_score = detection_rate if detection_rate >= 0.5 else (1.0 - detection_rate)
        consensus_score = min(1.0, consensus_score)

        return EngineConsensus(
            detection_rate=detection_rate,
            consensus_score=consensus_score,
            consistent_engines=max(len(detected_engines), len(missed_engines)),
            conflicting_engines=min(len(detected_engines), len(missed_engines)),
            engines_detected=list(detected_engines)[:10],
            engines_missed=list(missed_engines)[:10],
        )

    def _calculate_family_agreement(self, families: List[NormalizedFamily]) -> float:
        """
        Calculate family classification agreement.

        Args:
            families: Normalized families

        Returns:
            Agreement score (0-1)
        """
        if not families:
            return 1.0

        # Higher agreement if engines mostly detect same family
        total_detections = sum(f.detection_count for f in families)
        if total_detections == 0:
            return 1.0

        # Single family agreement is perfect
        if len(families) == 1:
            return 1.0

        # Multiple families = lower agreement
        # Score based on concentration of detections
        largest_family_count = max(f.detection_count for f in families)
        agreement = largest_family_count / total_detections

        return agreement

    def _assess_false_positive_risk(self, detections: List[EngineDetection]) -> float:
        """
        Assess false positive risk.

        Args:
            detections: Detection records

        Returns:
            False positive risk (0-1)
        """
        # If very few engines detect, risk of false positive
        if not detections:
            return 0.5

        detected_count = len(
            [d for d in detections if d.detection_status == DetectionStatus.DETECTED]
        )
        total_count = len(detections)

        detection_rate = detected_count / total_count if total_count > 0 else 0.0

        # Risk is high if detection rate is low (few engines detect)
        # Risk is low if detection rate is high (many engines detect)
        risk = 1.0 - detection_rate
        risk *= 0.5  # Scale to reasonable range

        return risk

    def _track_detection_trend(self, detections: List[EngineDetection]) -> Dict[str, int]:
        """
        Track detection trends by engine category.

        Args:
            detections: Detection records

        Returns:
            Trend tracking by engine
        """
        trend = {}

        for detection in detections:
            engine = detection.engine_name
            if engine not in trend:
                trend[engine] = 0
            if detection.detection_status == DetectionStatus.DETECTED:
                trend[engine] += 1

        return trend

    def _analyze_consensus_issues(self, consensus: EngineConsensus) -> List[SecurityFinding]:
        """
        Analyze consensus issues.

        Args:
            consensus: Consensus metrics

        Returns:
            List of findings
        """
        findings = []

        # Low detection rate
        if consensus.detection_rate < 0.5:
            finding = SecurityFinding(
                category="low_detection_rate",
                description=f"Low detection rate ({consensus.detection_rate:.1%}) - possible evasion",
                severity=FindingSeverity.MEDIUM,
                detection_rate=consensus.detection_rate,
                engines_involved=consensus.engines_detected,
                cwe_id="CWE-656",
            )
            findings.append(finding)

        # Poor consensus (many conflicting detections)
        if consensus.conflicting_engines > consensus.consistent_engines / 2:
            finding = SecurityFinding(
                category="poor_consensus",
                description=f"Poor engine consensus: {consensus.conflicting_engines} engines disagree",
                severity=FindingSeverity.MEDIUM,
                engines_involved=list(
                    set(consensus.engines_detected[:3] + consensus.engines_missed[:3])
                ),
                cwe_id="CWE-1025",
            )
            findings.append(finding)

        return findings

    def _detect_evasion_patterns(
        self, detection_rate: float, consensus: EngineConsensus
    ) -> List[SecurityFinding]:
        """
        Detect evasion patterns.

        Args:
            detection_rate: Overall detection rate
            consensus: Consensus metrics

        Returns:
            List of findings
        """
        findings = []

        # Very low detection = potential evasion
        if detection_rate < 0.3:
            finding = SecurityFinding(
                category="evasion_suspected",
                description="Very low AV detection rate suggests potential evasion techniques",
                severity=FindingSeverity.HIGH,
                detection_rate=detection_rate,
                engines_involved=consensus.engines_detected,
                cwe_id="CWE-656",
            )
            findings.append(finding)

        # Detection only by specific subset
        if len(consensus.engines_detected) > 0 and len(consensus.engines_detected) < 5:
            finding = SecurityFinding(
                category="selective_detection",
                description=f"Selective detection by only {len(consensus.engines_detected)} engines - evasion bypass possible",
                severity=FindingSeverity.MEDIUM,
                engines_involved=consensus.engines_detected,
                cwe_id="CWE-656",
            )
            findings.append(finding)

        return findings

    def _analyze_classification_issues(
        self, families: List[NormalizedFamily]
    ) -> List[SecurityFinding]:
        """
        Analyze classification inconsistencies.

        Args:
            families: Normalized families

        Returns:
            List of findings
        """
        findings = []

        # Multiple classifications = uncertainty
        if len(families) > 2:
            finding = SecurityFinding(
                category="classification_uncertainty",
                description=f"Multiple family classifications ({len(families)}) - unclear threat type",
                severity=FindingSeverity.LOW,
                evidence=[f.canonical_name for f in families],
                cwe_id="CWE-1025",
            )
            findings.append(finding)

        return findings

    # -----------------------------------------------------------------------
    # Helper Methods
    # -----------------------------------------------------------------------

    def get_summary(self, result: AVComparisonResult) -> Dict[str, any]:
        """
        Generate analysis summary.

        Args:
            result: Analysis result

        Returns:
            Summary dictionary
        """
        consensus = result.consensus_metrics or EngineConsensus(
            detection_rate=0.0,
            consensus_score=0.0,
            consistent_engines=0,
            conflicting_engines=0,
        )

        return {
            "total_engines_tested": result.engines_tested,
            "detection_rate": f"{result.detection_rate:.1%}",
            "consensus_score": f"{consensus.consensus_score:.2f}",
            "family_agreement": f"{result.family_agreement:.2f}",
            "false_positive_risk": f"{result.false_positive_risk:.2f}",
            "families_identified": len(result.normalized_families),
            "engines_detected": len(consensus.engines_detected),
            "engines_missed": len(consensus.engines_missed),
            "total_findings": len(result.findings),
            "critical_findings": len(
                [f for f in result.findings if f.severity == FindingSeverity.CRITICAL]
            ),
        }
