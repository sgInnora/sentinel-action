"""
iOS Private API Scanner

This module implements a comprehensive scanner for detecting private API usage
in iOS applications. It uses multiple detection methods including static analysis,
binary inspection, and pattern matching.
"""

import hashlib
import json
import logging
import plistlib
import re
import struct
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import lief
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

from src.utils.safe_extract import ZipBombError, safe_extract_zip


@dataclass
class PrivateAPIReference:
    """Represents a private API reference"""

    api_name: str
    framework: str
    selector: Optional[str] = None
    class_name: Optional[str] = None
    offset: Optional[int] = None
    file_path: Optional[str] = None
    context: Optional[str] = None
    confidence: float = 0.0
    detection_method: str = "unknown"
    metadata: Dict[str, Any] = field(default_factory=dict)


class APIType(Enum):
    """Types of APIs"""

    PUBLIC = "public"
    PRIVATE = "private"
    UNDOCUMENTED = "undocumented"
    DEPRECATED = "deprecated"
    RESTRICTED = "restricted"


class PrivateAPIScanner:
    """Scanner for detecting private API usage in iOS applications"""

    def __init__(self) -> None:
        self.logger = logging.getLogger(__name__)
        self.private_api_database = self._load_private_api_database()
        self.framework_headers = self._load_framework_headers()
        self.detection_patterns = self._init_detection_patterns()
        self.disassembler = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def _load_private_api_database(self) -> Dict[str, Dict[str, Any]]:
        """Load database of known private APIs"""
        # In production, this would load from a comprehensive database
        # For now, using a sample set of known private APIs
        return {
            "IOSurfaceCreate": {
                "framework": "IOSurface",
                "type": APIType.PRIVATE,
                "risk_level": "high",
                "alternatives": ["CALayer", "CoreImage"],
                "detection_patterns": [
                    r"IOSurfaceCreate",
                    r"_IOSurfaceCreate",
                    r"dlsym.*IOSurfaceCreate",
                ],
            },
            "MobileInstallationInstall": {
                "framework": "MobileInstallation",
                "type": APIType.PRIVATE,
                "risk_level": "critical",
                "alternatives": ["App Store APIs"],
                "detection_patterns": [
                    r"MobileInstallationInstall",
                    r"_MobileInstallationInstall",
                    r"dlsym.*MobileInstallationInstall",
                ],
            },
            "SBSCopyApplicationDisplayIdentifiers": {
                "framework": "SpringBoardServices",
                "type": APIType.PRIVATE,
                "risk_level": "high",
                "alternatives": ["NSBundle APIs"],
                "detection_patterns": [
                    r"SBSCopyApplicationDisplayIdentifiers",
                    r"_SBSCopyApplicationDisplayIdentifiers",
                ],
            },
            "CPDistributedMessagingCenter": {
                "framework": "AppSupport",
                "type": APIType.PRIVATE,
                "risk_level": "high",
                "alternatives": ["XPC Services", "NSNotificationCenter"],
                "detection_patterns": [
                    r"CPDistributedMessagingCenter",
                    r"centerNamed:",
                    r"runServerOnCurrentThread",
                ],
            },
            "_dyld_register_func_for_add_image": {
                "framework": "dyld",
                "type": APIType.PRIVATE,
                "risk_level": "medium",
                "alternatives": ["NSBundle notifications"],
                "detection_patterns": [
                    r"_dyld_register_func_for_add_image",
                    r"dyld.*register.*image",
                ],
            },
            "LSApplicationWorkspace": {
                "framework": "MobileCoreServices",
                "type": APIType.PRIVATE,
                "risk_level": "high",
                "alternatives": ["NSBundle", "NSWorkspace (macOS)"],
                "detection_patterns": [
                    r"LSApplicationWorkspace",
                    r"defaultWorkspace",
                    r"allInstalledApplications",
                ],
            },
        }

    def _load_framework_headers(self) -> Dict[str, Set[str]]:
        """Load public framework headers for comparison"""
        # In production, this would load from actual SDK headers
        # For now, using a sample set
        return {
            "UIKit": {
                "UIApplication",
                "UIViewController",
                "UIView",
                "UITableView",
                "UICollectionView",
                "UIButton",
            },
            "Foundation": {
                "NSObject",
                "NSString",
                "NSArray",
                "NSDictionary",
                "NSBundle",
                "NSUserDefaults",
                "NSNotificationCenter",
            },
            "CoreGraphics": {
                "CGContext",
                "CGImage",
                "CGColor",
                "CGPath",
                "CGRect",
                "CGPoint",
                "CGSize",
            },
        }

    def _init_detection_patterns(self) -> Dict[str, re.Pattern]:
        """Initialize regex patterns for detection"""
        return {
            # Objective-C selector patterns
            "objc_selector": re.compile(r"@selector\(([^)]+)\)"),
            "objc_msgSend": re.compile(r"objc_msgSend[^(]*\([^,]+,\s*@selector\(([^)]+)\)"),
            # Dynamic loading patterns
            "dlsym": re.compile(r'dlsym\([^,]+,\s*"([^"]+)"\)'),
            "dlopen": re.compile(r"dlopen\([^,]+,\s*([^)]+)\)"),
            # Class and method patterns
            "objc_class": re.compile(r'objc_getClass\("([^"]+)"\)'),
            "class_method": re.compile(r"class_getClassMethod\([^,]+,\s*@selector\(([^)]+)\)"),
            "instance_method": re.compile(
                r"class_getInstanceMethod\([^,]+,\s*@selector\(([^)]+)\)"
            ),
            # Runtime patterns
            "method_exchange": re.compile(r"method_exchangeImplementations"),
            "method_replace": re.compile(r"method_setImplementation"),
            # String literal patterns
            "string_literal": re.compile(r'"([^"]+)"'),
            "ns_string": re.compile(r'@"([^"]+)"'),
            # Framework loading
            "framework_load": re.compile(
                r"/System/Library/(?:Private)?Frameworks/([^/]+)\.framework"
            ),
            # Suspicious patterns
            "respondsToSelector": re.compile(r"respondsToSelector:\s*@selector\(([^)]+)\)"),
            "performSelector": re.compile(r"performSelector:\s*@selector\(([^)]+)\)"),
        }

    def scan_app(self, app_path: str) -> Dict[str, Any]:
        """
        Perform comprehensive private API scan on an iOS application

        Args:
            app_path: Path to the .app or .ipa file

        Returns:
            Dictionary containing scan results
        """
        self.logger.info(f"Starting private API scan for: {app_path}")

        app_path = Path(app_path)
        results = {
            "app_path": str(app_path),
            "private_apis": [],
            "suspicious_patterns": [],
            "risk_assessment": {},
            "recommendations": [],
            "scan_metadata": {},
        }

        try:
            # Extract app if needed
            if app_path.suffix == ".ipa":
                extracted_path = self._extract_ipa(app_path)
                app_path = self._find_app_bundle(extracted_path)

            # Scan binary files
            binary_results = self._scan_binaries(app_path)
            results["private_apis"].extend(binary_results)

            # Scan Info.plist
            plist_results = self._scan_info_plist(app_path)
            results["suspicious_patterns"].extend(plist_results)

            # Scan frameworks
            framework_results = self._scan_frameworks(app_path)
            results["private_apis"].extend(framework_results)

            # Scan embedded libraries
            library_results = self._scan_libraries(app_path)
            results["private_apis"].extend(library_results)

            # Analyze strings
            string_results = self._analyze_strings(app_path)
            results["suspicious_patterns"].extend(string_results)

            # Perform risk assessment
            results["risk_assessment"] = self._assess_risk(results)

            # Generate recommendations
            results["recommendations"] = self._generate_recommendations(results)

            # Add metadata
            results["scan_metadata"] = {
                "scan_date": str(Path.ctime(app_path)),
                "scanner_version": "1.0.0",
                "detection_methods": list(
                    set(api.detection_method for api in results["private_apis"])
                ),
            }

        except Exception as e:
            self.logger.error(f"Error during scan: {e}")
            results["error"] = str(e)

        return results

    def _scan_binaries(self, app_path: Path) -> List[PrivateAPIReference]:
        """Scan binary files for private API usage"""
        private_apis = []

        # Find main executable
        main_binary = app_path / app_path.stem
        if not main_binary.exists():
            # Try to find executable in Contents/MacOS (macOS style)
            macos_binary = app_path / "Contents" / "MacOS" / app_path.stem
            if macos_binary.exists():
                main_binary = macos_binary

        if main_binary.exists():
            # Parse Mach-O binary
            try:
                binary = lief.MachO.parse(str(main_binary))
                if binary:
                    for macho in binary:
                        # Scan imports
                        import_apis = self._scan_imports(macho)
                        private_apis.extend(import_apis)

                        # Scan exports
                        export_apis = self._scan_exports(macho)
                        private_apis.extend(export_apis)

                        # Scan Objective-C metadata
                        objc_apis = self._scan_objc_metadata(macho)
                        private_apis.extend(objc_apis)

                        # Scan string table
                        string_apis = self._scan_string_table(macho)
                        private_apis.extend(string_apis)

                        # Disassemble and scan
                        asm_apis = self._scan_assembly(macho)
                        private_apis.extend(asm_apis)
            except Exception as e:
                self.logger.error(f"Error parsing binary {main_binary}: {e}")

        return private_apis

    def _scan_imports(self, macho: lief.MachO.Binary) -> List[PrivateAPIReference]:
        """Scan imported symbols for private APIs"""
        private_apis = []

        for lib in macho.libraries:
            # Check for private frameworks
            if "PrivateFrameworks" in lib.name:
                framework_name = Path(lib.name).stem
                private_apis.append(
                    PrivateAPIReference(
                        api_name=f"Private Framework: {framework_name}",
                        framework=framework_name,
                        confidence=0.9,
                        detection_method="import_scan",
                        metadata={"library_path": lib.name},
                    )
                )

        # Check imported symbols
        for symbol in macho.imported_symbols:
            symbol_name = symbol.name if hasattr(symbol, "name") else str(symbol)

            # Check against private API database
            for api_name, api_info in self.private_api_database.items():
                if api_name in symbol_name:
                    private_apis.append(
                        PrivateAPIReference(
                            api_name=api_name,
                            framework=api_info["framework"],
                            confidence=0.95,
                            detection_method="import_symbol",
                            metadata={
                                "symbol_name": symbol_name,
                                "risk_level": api_info["risk_level"],
                            },
                        )
                    )

        return private_apis

    def _scan_objc_metadata(self, macho: lief.MachO.Binary) -> List[PrivateAPIReference]:
        """Scan Objective-C metadata for private API usage"""
        private_apis = []

        # This would require deeper Mach-O parsing for __objc sections
        # For now, implementing basic scanning

        # Get __objc_classlist section
        objc_sections = [
            "__objc_classlist",
            "__objc_classrefs",
            "__objc_selrefs",
            "__objc_methname",
        ]

        for section_name in objc_sections:
            for section in macho.sections:
                if section.name == section_name:
                    # Parse section data
                    section_data = bytes(section.content)

                    # Simple string extraction from section
                    strings = self._extract_strings_from_bytes(section_data)

                    for string in strings:
                        # Check against private API patterns
                        for api_name, api_info in self.private_api_database.items():
                            if api_name in string or any(
                                re.search(pattern, string)
                                for pattern in api_info["detection_patterns"]
                            ):
                                private_apis.append(
                                    PrivateAPIReference(
                                        api_name=api_name,
                                        framework=api_info["framework"],
                                        selector=(
                                            string if section_name == "__objc_methname" else None
                                        ),
                                        confidence=0.8,
                                        detection_method="objc_metadata",
                                        metadata={
                                            "section": section_name,
                                            "risk_level": api_info["risk_level"],
                                        },
                                    )
                                )

        return private_apis

    def _scan_string_table(self, macho: lief.MachO.Binary) -> List[PrivateAPIReference]:
        """Scan string table for private API references"""
        private_apis = []

        # Get string table
        string_table = []

        # Extract from __cstring section
        for section in macho.sections:
            if section.name in ["__cstring", "__const", "__data"]:
                section_data = bytes(section.content)
                strings = self._extract_strings_from_bytes(section_data)
                string_table.extend(strings)

        # Check each string against patterns
        for string in string_table:
            for api_name, api_info in self.private_api_database.items():
                for pattern in api_info["detection_patterns"]:
                    if re.search(pattern, string):
                        private_apis.append(
                            PrivateAPIReference(
                                api_name=api_name,
                                framework=api_info["framework"],
                                context=string,
                                confidence=0.7,
                                detection_method="string_table",
                                metadata={"pattern": pattern, "risk_level": api_info["risk_level"]},
                            )
                        )
                        break

        return private_apis

    def _scan_assembly(self, macho: lief.MachO.Binary) -> List[PrivateAPIReference]:
        """Disassemble and scan for private API usage patterns"""
        private_apis = []

        # Get __text section
        text_section = None
        for section in macho.sections:
            if section.name == "__text":
                text_section = section
                break

        if not text_section:
            return private_apis

        # Disassemble
        code = bytes(text_section.content)
        base_address = text_section.virtual_address

        # Look for specific patterns in assembly
        api_call_patterns = [
            # objc_msgSend patterns
            (b"\x00\x00\x00\x94", "objc_msgSend"),  # BL objc_msgSend
            (b"\x00\x00\x00\x97", "objc_msgSendSuper"),  # BL objc_msgSendSuper
            # dlsym patterns
            (b"\x00\x00\x00\x94", "dlsym"),  # BL dlsym
        ]

        # Simple pattern matching in machine code
        for offset in range(0, len(code) - 4, 4):
            instruction = code[offset : offset + 4]

            for pattern, api_type in api_call_patterns:
                if instruction[:3] == pattern[:3]:  # Match first 3 bytes
                    # Found potential API call
                    # Would need more sophisticated analysis here
                    # to determine actual target

                    # For now, mark as suspicious
                    private_apis.append(
                        PrivateAPIReference(
                            api_name=f"Suspicious {api_type} call",
                            framework="Unknown",
                            offset=base_address + offset,
                            confidence=0.5,
                            detection_method="assembly_scan",
                            metadata={
                                "instruction_offset": offset,
                                "instruction_bytes": instruction.hex(),
                            },
                        )
                    )

        return private_apis

    def _scan_frameworks(self, app_path: Path) -> List[PrivateAPIReference]:
        """Scan embedded frameworks for private API usage"""
        private_apis = []

        frameworks_dir = app_path / "Frameworks"
        if frameworks_dir.exists():
            for framework_path in frameworks_dir.glob("*.framework"):
                framework_name = framework_path.stem

                # Check if it's a private framework
                if self._is_private_framework(framework_name):
                    private_apis.append(
                        PrivateAPIReference(
                            api_name=f"Embedded Private Framework: {framework_name}",
                            framework=framework_name,
                            file_path=str(framework_path),
                            confidence=0.95,
                            detection_method="framework_scan",
                            metadata={"framework_type": "embedded_private"},
                        )
                    )

                # Scan framework binary
                framework_binary = framework_path / framework_name
                if framework_binary.exists():
                    binary_apis = self._scan_single_binary(framework_binary)
                    private_apis.extend(binary_apis)

        return private_apis

    def _scan_libraries(self, app_path: Path) -> List[PrivateAPIReference]:
        """Scan embedded dynamic libraries"""
        private_apis = []

        # Look for .dylib files
        for dylib_path in app_path.rglob("*.dylib"):
            library_name = dylib_path.stem

            # Check if it links to private APIs
            try:
                binary = lief.MachO.parse(str(dylib_path))
                if binary:
                    for macho in binary:
                        # Check dependencies
                        for lib in macho.libraries:
                            if "PrivateFrameworks" in lib.name:
                                private_apis.append(
                                    PrivateAPIReference(
                                        api_name=f"Library links to: {lib.name}",
                                        framework=Path(lib.name).stem,
                                        file_path=str(dylib_path),
                                        confidence=0.85,
                                        detection_method="library_dependency",
                                        metadata={
                                            "library_name": library_name,
                                            "dependency": lib.name,
                                        },
                                    )
                                )
            except Exception as e:
                self.logger.error(f"Error scanning library {dylib_path}: {e}")

        return private_apis

    def _scan_info_plist(self, app_path: Path) -> List[Dict[str, Any]]:
        """Scan Info.plist for suspicious patterns"""
        suspicious_patterns = []

        info_plist = app_path / "Info.plist"
        if info_plist.exists():
            try:
                with open(info_plist, "rb") as f:
                    plist_data = plistlib.load(f)

                # Check for suspicious URL schemes
                if "CFBundleURLTypes" in plist_data:
                    for url_type in plist_data["CFBundleURLTypes"]:
                        if "CFBundleURLSchemes" in url_type:
                            for scheme in url_type["CFBundleURLSchemes"]:
                                if self._is_suspicious_url_scheme(scheme):
                                    suspicious_patterns.append(
                                        {
                                            "type": "suspicious_url_scheme",
                                            "value": scheme,
                                            "context": "Info.plist",
                                            "risk": "medium",
                                        }
                                    )

                # Check for background modes
                if "UIBackgroundModes" in plist_data:
                    for mode in plist_data["UIBackgroundModes"]:
                        if mode in ["voip", "audio", "location"]:
                            suspicious_patterns.append(
                                {
                                    "type": "background_mode",
                                    "value": mode,
                                    "context": "Info.plist",
                                    "risk": "low",
                                }
                            )

                # Check for app transport security exceptions
                if "NSAppTransportSecurity" in plist_data:
                    ats = plist_data["NSAppTransportSecurity"]
                    if ats.get("NSAllowsArbitraryLoads", False):
                        suspicious_patterns.append(
                            {
                                "type": "ats_exception",
                                "value": "NSAllowsArbitraryLoads",
                                "context": "Info.plist",
                                "risk": "medium",
                            }
                        )

            except Exception as e:
                self.logger.error(f"Error parsing Info.plist: {e}")

        return suspicious_patterns

    def _analyze_strings(self, app_path: Path) -> List[Dict[str, Any]]:
        """Analyze string literals for suspicious patterns"""
        suspicious_patterns = []

        # Find main binary
        main_binary = app_path / app_path.stem
        if not main_binary.exists():
            return suspicious_patterns

        # Extract strings using simple method
        try:
            with open(main_binary, "rb") as f:
                binary_data = f.read()

            strings = self._extract_strings_from_bytes(binary_data)

            # Check for suspicious patterns
            suspicious_keywords = [
                "jailbreak",
                "cydia",
                "substitute",
                "substrate",
                "dlopen",
                "dlsym",
                "system(",
                "fork(",
                "exec",
                "_dyld",
                "NSClassFromString",
                "performSelector",
                "respondsToSelector",
                "valueForKey",
                "setValue",
                "/private/",
                "/System/Library/PrivateFrameworks/",
            ]

            for string in strings:
                for keyword in suspicious_keywords:
                    if keyword.lower() in string.lower():
                        suspicious_patterns.append(
                            {
                                "type": "suspicious_string",
                                "value": string,
                                "keyword": keyword,
                                "risk": "medium",
                            }
                        )
                        break

        except Exception as e:
            self.logger.error(f"Error analyzing strings: {e}")

        return suspicious_patterns

    def _assess_risk(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Assess overall risk based on findings"""
        risk_assessment = {
            "overall_risk": "low",
            "risk_score": 0,
            "risk_factors": [],
            "critical_findings": 0,
            "high_risk_findings": 0,
            "medium_risk_findings": 0,
            "low_risk_findings": 0,
        }

        # Count risk levels
        for api in results["private_apis"]:
            risk_level = api.metadata.get("risk_level", "unknown")

            if risk_level == "critical":
                risk_assessment["critical_findings"] += 1
                risk_assessment["risk_score"] += 10
            elif risk_level == "high":
                risk_assessment["high_risk_findings"] += 1
                risk_assessment["risk_score"] += 5
            elif risk_level == "medium":
                risk_assessment["medium_risk_findings"] += 1
                risk_assessment["risk_score"] += 2
            else:
                risk_assessment["low_risk_findings"] += 1
                risk_assessment["risk_score"] += 1

        # Determine overall risk
        if risk_assessment["critical_findings"] > 0:
            risk_assessment["overall_risk"] = "critical"
        elif risk_assessment["high_risk_findings"] > 2:
            risk_assessment["overall_risk"] = "high"
        elif risk_assessment["medium_risk_findings"] > 5:
            risk_assessment["overall_risk"] = "medium"

        # Add risk factors
        if risk_assessment["critical_findings"] > 0:
            risk_assessment["risk_factors"].append(
                f"Found {risk_assessment['critical_findings']} critical private API usage(s)"
            )

        if len(results["suspicious_patterns"]) > 10:
            risk_assessment["risk_factors"].append(
                f"Detected {len(results['suspicious_patterns'])} suspicious patterns"
            )

        return risk_assessment

    def _generate_recommendations(self, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Generate recommendations based on findings"""
        recommendations = []

        # Group APIs by framework
        framework_usage = {}
        for api in results["private_apis"]:
            framework = api.framework
            if framework not in framework_usage:
                framework_usage[framework] = []
            framework_usage[framework].append(api)

        # Generate recommendations
        for framework, apis in framework_usage.items():
            if len(apis) > 0:
                recommendation = {
                    "framework": framework,
                    "issue": f"Found {len(apis)} private API usage(s) in {framework}",
                    "recommendation": f"Consider using public alternatives to {framework} APIs",
                    "alternatives": [],
                }

                # Add specific alternatives
                for api in apis:
                    api_info = self.private_api_database.get(api.api_name, {})
                    if "alternatives" in api_info:
                        recommendation["alternatives"].extend(api_info["alternatives"])

                recommendation["alternatives"] = list(set(recommendation["alternatives"]))
                recommendations.append(recommendation)

        # Add general recommendations
        if results["risk_assessment"]["overall_risk"] in ["high", "critical"]:
            recommendations.append(
                {
                    "framework": "General",
                    "issue": "High risk due to private API usage",
                    "recommendation": "Review and replace all private API usage before App Store submission",
                    "alternatives": ["Use only public APIs", "Consult Apple documentation"],
                }
            )

        return recommendations

    def _extract_strings_from_bytes(self, data: bytes, min_length: int = 4) -> List[str]:
        """Extract printable strings from binary data"""
        strings = []
        current_string = []

        for byte in data:
            if 32 <= byte <= 126:  # Printable ASCII
                current_string.append(chr(byte))
            else:
                if len(current_string) >= min_length:
                    strings.append("".join(current_string))
                current_string = []

        if len(current_string) >= min_length:
            strings.append("".join(current_string))

        return strings

    def _is_private_framework(self, framework_name: str) -> bool:
        """Check if a framework is private"""
        private_prefixes = [
            "Private",
            "Internal",
            "SP",
            "MobileInstallation",
            "SpringBoardServices",
            "AppSupport",
            "ChatKit",
            "IMCore",
            "MessageUI",
            "TelephonyUI",
            "UIKitCore",
        ]

        return any(framework_name.startswith(prefix) for prefix in private_prefixes)

    def _is_suspicious_url_scheme(self, scheme: str) -> bool:
        """Check if a URL scheme is suspicious"""
        suspicious_schemes = [
            "cydia",
            "sileo",
            "zbra",
            "undecimus",
            "activator",
            "winterboard",
            "ssh",
            "telnet",
        ]

        return scheme.lower() in suspicious_schemes

    def _scan_single_binary(self, binary_path: Path) -> List[PrivateAPIReference]:
        """Scan a single binary file"""
        private_apis = []

        try:
            binary = lief.MachO.parse(str(binary_path))
            if binary:
                for macho in binary:
                    # Use existing scanning methods
                    private_apis.extend(self._scan_imports(macho))
                    private_apis.extend(self._scan_objc_metadata(macho))
                    private_apis.extend(self._scan_string_table(macho))
        except Exception as e:
            self.logger.error(f"Error scanning binary {binary_path}: {e}")

        return private_apis

    def _extract_ipa(self, ipa_path: Path) -> Path:
        """Extract IPA file"""
        import tempfile
        import zipfile

        extract_dir = Path(tempfile.mkdtemp())

        safe_extract_zip(str(ipa_path), str(extract_dir))

        return extract_dir

    def _find_app_bundle(self, extract_dir: Path) -> Path:
        """Find .app bundle in extracted IPA"""
        payload_dir = extract_dir / "Payload"
        if payload_dir.exists():
            for app_bundle in payload_dir.glob("*.app"):
                return app_bundle

        raise ValueError("No .app bundle found in IPA")

    def generate_report(self, results: Dict[str, Any], format: str = "json") -> str:
        """Generate a report from scan results"""
        if format == "json":
            return json.dumps(results, indent=2, default=str)
        if format == "text":
            report = []
            report.append("iOS Private API Scan Report")
            report.append("=" * 30)
            report.append(f"\nApp: {results['app_path']}")
            report.append(f"Overall Risk: {results['risk_assessment']['overall_risk']}")
            report.append(f"Risk Score: {results['risk_assessment']['risk_score']}")

            report.append("\nPrivate APIs Found:")
            for api in results["private_apis"]:
                report.append(f"  - {api.api_name} ({api.framework})")
                report.append(f"    Risk: {api.metadata.get('risk_level', 'unknown')}")
                report.append(f"    Confidence: {api.confidence}")
                report.append(f"    Detection: {api.detection_method}")

            report.append("\nRecommendations:")
            for rec in results["recommendations"]:
                report.append(f"  - {rec['issue']}")
                report.append(f"    {rec['recommendation']}")
                if rec["alternatives"]:
                    report.append(f"    Alternatives: {', '.join(rec['alternatives'])}")

            return "\n".join(report)
        raise ValueError(f"Unsupported format: {format}")


def main() -> None:
    """Main function for testing"""
    import sys

    if len(sys.argv) < 2:
        print("Usage: python private_api_scanner.py <app_path>")
        sys.exit(1)

    scanner = PrivateAPIScanner()
    results = scanner.scan_app(sys.argv[1])

    print(scanner.generate_report(results, format="text"))


if __name__ == "__main__":
    main()
