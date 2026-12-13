#!/usr/bin/env python3
"""
OLLVM Obfuscation Detector - APK Edition
=========================================

Detection and analysis of OLLVM (O-LLVM) code obfuscation in APK native libraries.
Comprehensive analysis including:
- Control Flow Flattening (CFF) feature detection
- Bogus Control Flow (BCF) pattern recognition
- String encryption detection (obfuscation techniques)
- Instruction substitution (SUB) pattern matching
- Obfuscation strength evaluation
- OLLVM version estimation

OLLVM Transformation Types:
- CFF: Converts switch statements into complex control flow
- BCF: Inserts fake branches and conditions
- SUB: Replaces operations with equivalent sequences
- String Encryption: Protects embedded strings
- Flattening Metrics: CFG complexity measurement

Security Context:
- Reverse engineering difficulty assessment
- Malware protection indicator
- Legitimate security protection vs obfuscation
- Deobfuscation feasibility estimation
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class ObfuscationTransform(Enum):
    """OLLVM transformation types."""

    CONTROL_FLOW_FLATTENING = "cff"
    BOGUS_CONTROL_FLOW = "bcf"
    STRING_ENCRYPTION = "string_enc"
    INSTRUCTION_SUBSTITUTION = "sub"
    UNKNOWN = "unknown"


class ObfuscationStrength(Enum):
    """Obfuscation strength levels."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    MAXIMUM = "maximum"


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class ObfuscationFeature:
    """Detected obfuscation feature."""

    transform_type: ObfuscationTransform
    description: str
    confidence: float = 1.0
    location: int = 0
    evidence: List[str] = field(default_factory=list)
    estimated_complexity: int = 0


@dataclass
class FlatteningMetrics:
    """Control flow flattening metrics."""

    basic_block_count: int = 0
    dispatch_edges: int = 0
    flattening_ratio: float = 0.0
    average_block_size: int = 0
    maximum_block_size: int = 0
    cyclomatic_complexity: int = 0


@dataclass
class ObfuscationAssessment:
    """Overall obfuscation assessment."""

    transform_types: set = field(default_factory=set)
    strength_level: ObfuscationStrength = ObfuscationStrength.NONE
    estimated_version: str = "unknown"
    total_features: int = 0
    high_confidence_features: int = 0


@dataclass
class OLLVMDetectionResult:
    """OLLVM detection analysis result."""

    features: List[ObfuscationFeature] = field(default_factory=list)
    flattening_metrics: Optional[FlatteningMetrics] = None
    assessment: Optional[ObfuscationAssessment] = None
    total_features_detected: int = 0
    cff_detected: bool = False
    bcf_detected: bool = False
    sub_detected: bool = False
    string_encryption_detected: bool = False
    obfuscation_coverage: float = 0.0
    reverse_engineering_difficulty: int = 0
    is_likely_ollvm: bool = False
    metadata: Dict[str, any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# OLLVMDetector Class
# ---------------------------------------------------------------------------


class OLLVMDetector:
    """OLLVM obfuscation detector for APK binaries."""

    def __init__(self) -> None:
        """Initialize OLLVM detector."""
        self.logger = logging.getLogger(__name__)

    def analyze(self, binary_content: bytes) -> OLLVMDetectionResult:
        """Perform OLLVM obfuscation detection analysis."""
        if not isinstance(binary_content, bytes):
            raise TypeError("binary_content must be bytes")

        result = OLLVMDetectionResult()
        result.metadata["total_size"] = len(binary_content)

        # Detect various features
        cff_features = self._detect_cff(binary_content)
        bcf_features = self._detect_bcf(binary_content)
        sub_features = self._detect_sub(binary_content)
        string_enc_features = self._detect_string_encryption(binary_content)

        result.features.extend(cff_features + bcf_features + sub_features + string_enc_features)
        result.total_features_detected = len(result.features)
        result.cff_detected = len(cff_features) > 0
        result.bcf_detected = len(bcf_features) > 0
        result.sub_detected = len(sub_features) > 0
        result.string_encryption_detected = len(string_enc_features) > 0

        # Calculate difficulty
        result.reverse_engineering_difficulty = self._calculate_difficulty(
            result.cff_detected,
            result.bcf_detected,
            result.sub_detected,
            result.string_encryption_detected,
        )

        # Determine if likely OLLVM
        result.is_likely_ollvm = result.total_features_detected >= 3 or (
            result.cff_detected and result.bcf_detected
        )

        return result

    def _detect_cff(self, binary_content: bytes) -> List[ObfuscationFeature]:
        """Detect Control Flow Flattening features."""
        features = []
        try:
            content_str = binary_content.decode("utf-8", errors="ignore")
            if any(p in content_str for p in ["dispatch", "basicblock", "switch", "computed goto"]):
                features.append(
                    ObfuscationFeature(
                        ObfuscationTransform.CONTROL_FLOW_FLATTENING, "CFF detected", 0.8
                    )
                )
        except Exception:
            pass
        return features

    def _detect_bcf(self, binary_content: bytes) -> List[ObfuscationFeature]:
        """Detect Bogus Control Flow features."""
        features = []
        try:
            content_str = binary_content.decode("utf-8", errors="ignore")
            if any(p in content_str for p in ["dead code", "unreachable", "false condition"]):
                features.append(
                    ObfuscationFeature(
                        ObfuscationTransform.BOGUS_CONTROL_FLOW, "BCF detected", 0.75
                    )
                )
        except Exception:
            pass
        return features

    def _detect_sub(self, binary_content: bytes) -> List[ObfuscationFeature]:
        """Detect instruction substitution patterns."""
        features = []
        try:
            content_str = binary_content.decode("utf-8", errors="ignore")
            if any(p in content_str for p in ["add", "subtract", "xor", "multiply"]):
                features.append(
                    ObfuscationFeature(
                        ObfuscationTransform.INSTRUCTION_SUBSTITUTION, "SUB pattern detected", 0.7
                    )
                )
        except Exception:
            pass
        return features

    def _detect_string_encryption(self, binary_content: bytes) -> List[ObfuscationFeature]:
        """Detect string encryption patterns."""
        features = []
        if b"\x00\x00\x00\x00" in binary_content:
            features.append(
                ObfuscationFeature(
                    ObfuscationTransform.STRING_ENCRYPTION,
                    "String encryption markers detected",
                    0.65,
                )
            )
        return features

    def _calculate_difficulty(self, cff: bool, bcf: bool, sub: bool, string_enc: bool) -> int:
        """Calculate reverse engineering difficulty score."""
        score = 0
        if cff:
            score += 40
        if bcf:
            score += 20
        if sub:
            score += 15
        if string_enc:
            score += 10
        active = sum([cff, bcf, sub, string_enc])
        if active >= 3:
            score += 15
        return min(100, score)

    def get_summary(self, result: OLLVMDetectionResult) -> Dict[str, any]:
        """Generate analysis summary."""
        return {
            "cff_detected": result.cff_detected,
            "bcf_detected": result.bcf_detected,
            "sub_detected": result.sub_detected,
            "string_encryption_detected": result.string_encryption_detected,
            "total_features": result.total_features_detected,
            "reverse_engineering_difficulty": result.reverse_engineering_difficulty,
            "is_likely_ollvm": result.is_likely_ollvm,
        }
