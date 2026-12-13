"""
iOS Private API Detection Module

This module provides comprehensive tools for detecting and analyzing private API usage
in iOS applications, including static analysis, runtime monitoring, machine learning
detection, risk assessment, and compliance checking.
"""

from .api_risk_assessor import APIRiskAssessor, RiskFactor, RiskLevel
from .compliance_checker import AppStoreComplianceChecker, ComplianceResult, GuidelineViolation
from .dynamic_api_monitor import APICall, DynamicAPIMonitor
from .ml_api_detector import APIFeatures, MLPrivateAPIDetector
from .private_api_scanner import APIType, PrivateAPIReference, PrivateAPIScanner


__all__ = [
    # Scanner
    "PrivateAPIScanner",
    "PrivateAPIReference",
    "APIType",
    # Monitor
    "DynamicAPIMonitor",
    "APICall",
    # ML Detector
    "MLPrivateAPIDetector",
    "APIFeatures",
    # Risk Assessor
    "APIRiskAssessor",
    "RiskFactor",
    "RiskLevel",
    # Compliance Checker
    "AppStoreComplianceChecker",
    "GuidelineViolation",
    "ComplianceResult",
]

__version__ = "0.3.8-beta"
