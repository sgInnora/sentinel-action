#!/usr/bin/env python3
"""
Security Analysis Data Models
---------------------------

Contains data models and schemas for security analysis.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from src.domain.types import Severity


@dataclass
class SecurityIssue:
    """Model for a security issue"""

    issue_id: str
    category: str
    severity: Severity
    description: str
    cwe_id: Optional[str] = None
    affected_components: List[str] = field(default_factory=list)
    code_snippet: Optional[str] = None
    fix_suggestion: Optional[str] = None
    detection_pattern: Optional[str] = None
    verification_result: Optional[Dict[str, Any]] = None


@dataclass
class AnalysisResult:
    """Model for an analysis result"""

    app_name: str
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    security_issues: List[SecurityIssue] = field(default_factory=list)
    summary: Optional[str] = None
    risk_score: Optional[int] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class VerificationResult:
    """Model for verification result"""

    issue_id: str
    status: str  # "confirmed", "not_found", "error"
    verification_method: str
    details: Optional[str] = None
    evidence: Optional[Dict[str, Any]] = None
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


@dataclass
class SecurityReport:
    """Model for a security report"""

    app_name: str
    timestamp: str
    summary: str
    risk_score: int
    findings: List[Dict[str, Any]]
    recommendations: List[str]
    detailed_analysis: Optional[str] = None
