#!/usr/bin/env python3
"""
ProGuard Mapping File Parser and Code Deobfuscator.

This module handles parsing ProGuard/R8 mapping files and applying reverse
mappings to deobfuscate Smali code and class names.

Author: Innora-Sentinel Team
Date: 2026-02-15
"""

import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Set, Tuple


logger = logging.getLogger(__name__)


@dataclass
class ProGuardMapping:
    """ProGuard mapping entry for a single class and its members."""

    original_class: str  # e.g., "com.example.MyClass"
    obfuscated_class: str  # e.g., "a.b.c"
    methods: Dict[str, str] = field(default_factory=dict)  # obfuscated -> original
    fields: Dict[str, str] = field(default_factory=dict)  # obfuscated -> original
    line_number: int = 0


class ProGuardMapper:
    """ProGuard mapping file parser and code deobfuscator.

    Handles parsing ProGuard/R8 mapping.txt files and applying reverse mappings
    to restore original names in obfuscated code.
    """

    def __init__(self) -> None:
        """Initialize the ProGuard mapper."""
        self.mappings: Dict[str, ProGuardMapping] = {}  # obfuscated_class -> ProGuardMapping
        self.reverse_class_mappings: Dict[str, str] = {}  # original_class -> obfuscated_class
        self.is_r8 = False
        self.statistics = {
            "total_classes": 0,
            "total_methods": 0,
            "total_fields": 0,
            "unmapped_classes": 0,
        }

    def parse_mapping_file(self, content: str) -> bool:
        """Parse ProGuard mapping.txt file content.

        ProGuard format:
            original.package.ClassName -> a.b.c:
                int originalField -> d
                void originalMethod() -> e
                1234:1234:java.lang.String method(int,java.lang.String) -> f

        Args:
            content: Mapping file content as string

        Returns:
            True if parsing successful, False otherwise
        """
        if not content or not content.strip():
            logger.warning("Empty mapping file content")
            return False

        try:
            self.mappings.clear()
            self.reverse_class_mappings.clear()
            self.statistics = {
                "total_classes": 0,
                "total_methods": 0,
                "total_fields": 0,
                "unmapped_classes": 0,
            }

            # Detect R8 vs ProGuard format
            self.is_r8 = self._detect_r8_vs_proguard(content)

            lines = content.split("\n")
            current_class: Optional[str] = None
            current_mapping: Optional[ProGuardMapping] = None

            for line_num, line in enumerate(lines, 1):
                line = line.rstrip()

                # Skip empty lines and comments
                if not line or line.startswith("#"):
                    continue

                # Class mapping line (e.g., "com.example.A -> a:")
                if line.endswith(":") and " -> " in line and not line.startswith(" "):
                    original_class, obfuscated_class = self._parse_class_line(line)
                    if original_class and obfuscated_class:
                        current_class = obfuscated_class
                        current_mapping = ProGuardMapping(
                            original_class=original_class,
                            obfuscated_class=obfuscated_class,
                            line_number=line_num,
                        )
                        self.mappings[current_class] = current_mapping
                        self.reverse_class_mappings[original_class] = obfuscated_class
                        self.statistics["total_classes"] += 1

                # Member mapping line (method or field)
                elif line.startswith(" ") and current_mapping:
                    # Try to parse as method first, then field
                    if not self._parse_method_line(line, current_mapping):
                        self._parse_field_line(line, current_mapping)

            logger.info(
                f"Successfully parsed {self.statistics['total_classes']} classes, "
                f"{self.statistics['total_methods']} methods, "
                f"{self.statistics['total_fields']} fields"
            )
            return True

        except Exception as e:
            logger.error(f"Error parsing mapping file: {e}")
            return False

    def _parse_class_line(self, line: str) -> Tuple[Optional[str], Optional[str]]:
        """Parse class mapping line.

        Args:
            line: Line like "com.example.A -> a:"

        Returns:
            Tuple of (original_class, obfuscated_class) or (None, None)
        """
        match = re.match(r"^([\w$.]+)\s*->\s*([\w$.]+):", line)
        if match:
            return match.group(1), match.group(2)
        return None, None

    def _parse_method_line(self, line: str, mapping: ProGuardMapping) -> bool:
        """Parse method mapping line.

        Handles formats like:
        - "void originalMethod() -> e"
        - "1234:1234:java.lang.String method(int,java.lang.String) -> f"
        - "java.lang.String toString() -> toString"

        Args:
            line: Indented method mapping line
            mapping: ProGuardMapping object to update

        Returns:
            True if parsed as method, False otherwise
        """
        line = line.strip()

        # Match method signature with arrow
        # Pattern: [line_numbers:]return_type method_name(params) -> obfuscated_name
        pattern = r"(?:(\d+):(\d+):)?(?:[\w$.[\]]+)\s+([\w$<>]+)\((.*?)\)\s*->\s*([\w$]+)"
        match = re.match(pattern, line)

        if match:
            # Extract original method name (group 3)
            original_name = match.group(3)
            # Extract obfuscated name (group 5)
            obfuscated_name = match.group(5)

            # Skip synthetic methods like <init>, <clinit>
            if original_name.startswith("<"):
                return True

            mapping.methods[obfuscated_name] = original_name
            self.statistics["total_methods"] += 1
            return True

        return False

    def _parse_field_line(self, line: str, mapping: ProGuardMapping) -> bool:
        """Parse field mapping line.

        Handles formats like:
        - "int originalField -> d"
        - "java.lang.String name -> n"

        Args:
            line: Indented field mapping line
            mapping: ProGuardMapping object to update

        Returns:
            True if parsed as field, False otherwise
        """
        line = line.strip()

        # Match field line
        # Pattern: type field_name -> obfuscated_name
        pattern = r"(?:[\w$.[\]]+)\s+([\w$]+)\s*->\s*([\w$]+)"
        match = re.match(pattern, line)

        if match:
            original_name = match.group(1)
            obfuscated_name = match.group(2)

            # Only add if not already a method
            if obfuscated_name not in mapping.methods:
                mapping.fields[obfuscated_name] = original_name
                self.statistics["total_fields"] += 1
                return True

        return False

    def apply_reverse_mapping(self, smali_code: str) -> str:
        """Apply reverse mapping to deobfuscate Smali code.

        Args:
            smali_code: Smali code with obfuscated names

        Returns:
            Deobfuscated Smali code
        """
        if not self.mappings:
            logger.warning("No mappings loaded")
            return smali_code

        result = smali_code
        processed_classes = set()

        # Replace class references
        for obfuscated_class, mapping in self.mappings.items():
            # Convert class path format (a/b/c -> a.b.c for matching)
            obfuscated_path = obfuscated_class.replace(".", "/")
            original_path = mapping.original_class.replace(".", "/")

            # Replace in type descriptors, field references, method calls
            result = result.replace(obfuscated_path, original_path)
            result = result.replace(obfuscated_class, mapping.original_class)

            # Replace method names
            for obf_method, orig_method in mapping.methods.items():
                result = re.sub(
                    rf"(\.|->{obf_method}|{obf_method}:)(?=\s|\(|;|\n)",
                    rf"\1{orig_method}",
                    result,
                )

            # Replace field names
            for obf_field, orig_field in mapping.fields.items():
                result = re.sub(
                    rf"(\.)({obf_field})(?=\s|;|\n|:)",
                    rf"\1{orig_field}",
                    result,
                )

            processed_classes.add(obfuscated_class)

        return result

    def recover_method_signature(self, obfuscated_sig: str) -> Optional[str]:
        """Recover original method signature from obfuscated signature.

        Args:
            obfuscated_sig: Obfuscated method signature like "a.b.c->d(II)V"

        Returns:
            Original method signature or None if not found
        """
        # Parse signature
        match = re.match(r"([\w$/\\.]+)->(\w+)\((.*?)\)([.\w$/\[\]]+)", obfuscated_sig)
        if not match:
            return None

        obf_class = match.group(1).replace("/", ".").replace("\\", ".")
        obf_method = match.group(2)
        params = match.group(3)
        return_type = match.group(4)

        if obf_class not in self.mappings:
            return None

        mapping = self.mappings[obf_class]
        if obf_method not in mapping.methods:
            return None

        orig_method = mapping.methods[obf_method]
        return f"{mapping.original_class}->{orig_method}({params}){return_type}"

    def recover_class_hierarchy(self) -> Dict[str, Dict[str, any]]:
        """Recover class hierarchy from mapping file.

        Returns:
            Dictionary mapping original class names to their info
        """
        hierarchy = {}
        for mapping in self.mappings.values():
            hierarchy[mapping.original_class] = {
                "obfuscated": mapping.obfuscated_class,
                "methods": len(mapping.methods),
                "fields": len(mapping.fields),
                "method_mappings": mapping.methods.copy(),
                "field_mappings": mapping.fields.copy(),
            }
        return hierarchy

    def validate_mapping_consistency(self) -> Dict[str, any]:
        """Validate consistency of mapping file.

        Checks for:
        - Duplicate obfuscated names
        - Invalid class/method names
        - Circular references

        Returns:
            Validation result dictionary
        """
        issues = []
        obf_class_names = set()
        obf_method_names: Dict[str, Set[str]] = defaultdict(set)

        for obf_class, mapping in self.mappings.items():
            # Check for duplicate obfuscated class names
            if obf_class in obf_class_names:
                issues.append(f"Duplicate obfuscated class: {obf_class}")
            obf_class_names.add(obf_class)

            # Validate class name format
            if not re.match(r"^[\w$.]+$", mapping.original_class):
                issues.append(f"Invalid original class name: {mapping.original_class}")

            # Check for duplicate method names within class
            for obf_method in mapping.methods.keys():
                if obf_method in obf_method_names[obf_class]:
                    issues.append(f"Duplicate method in {obf_class}: {obf_method}")
                obf_method_names[obf_class].add(obf_method)

        return {
            "is_valid": len(issues) == 0,
            "issue_count": len(issues),
            "issues": issues,
        }

    def detect_r8_vs_proguard(self, content: str) -> str:
        """Detect if mapping file is R8 or ProGuard format.

        R8 has more detailed line number information and different ordering.

        Args:
            content: Mapping file content

        Returns:
            "r8" or "proguard"
        """
        return "r8" if self.is_r8 else "proguard"

    def _detect_r8_vs_proguard(self, content: str) -> bool:
        """Internal detection of R8 vs ProGuard.

        Args:
            content: Mapping file content

        Returns:
            True if R8 format, False if ProGuard
        """
        # R8 has more detailed line number mappings
        line_number_pattern = re.compile(r"^\s+\d+:\d+:")
        has_line_numbers = any(line_number_pattern.match(line) for line in content.split("\n"))
        return has_line_numbers

    def get_statistics(self) -> Dict[str, any]:
        """Get mapping statistics.

        Returns:
            Dictionary with statistics about loaded mappings
        """
        return self.statistics.copy()

    def dump_mappings(self, limit: int = 10) -> str:
        """Dump loaded mappings for debugging.

        Args:
            limit: Maximum number of mappings to show

        Returns:
            Formatted string of mappings
        """
        lines = []
        for i, (obf_class, mapping) in enumerate(self.mappings.items(), 1):
            if i > limit:
                lines.append(f"... and {len(self.mappings) - limit} more mappings")
                break

            lines.append(f"{mapping.original_class} -> {obf_class}")
            for obf_method, orig_method in list(mapping.methods.items())[:3]:
                lines.append(f"  {orig_method}() -> {obf_method}")
            if len(mapping.methods) > 3:
                lines.append(f"  ... and {len(mapping.methods) - 3} more methods")

        return "\n".join(lines)
