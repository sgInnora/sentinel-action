"""
MobSF-style Static Analyzer Components
=====================================
Organized by platform (Android, iOS, Windows) with common utilities.
"""

from ..core.base_analyzer import BaseAnalyzer
from .android.certificate_analyzer import CertificateAnalyzer
from .android.manifest_analyzer import ManifestParser
from .android.permission_analyzer import AndroidPermissionsPlugin
from .android.string_analyzer import StringExtractor
from .common.rule_engine import SecurityRulesEngine


# 向后兼容别名
ManifestAnalyzer = ManifestParser
StringAnalyzer = StringExtractor
PermissionAnalyzer = AndroidPermissionsPlugin
BaseStaticAnalyzer = BaseAnalyzer
SecurityRules = SecurityRulesEngine

__all__ = [
    # Android components (actual names)
    "ManifestParser",
    "CertificateAnalyzer",
    "StringExtractor",
    "AndroidPermissionsPlugin",
    # Common components
    "BaseAnalyzer",
    "SecurityRulesEngine",
    # Backward-compatible aliases
    "ManifestAnalyzer",
    "StringAnalyzer",
    "PermissionAnalyzer",
    "BaseStaticAnalyzer",
    "SecurityRules",
]
