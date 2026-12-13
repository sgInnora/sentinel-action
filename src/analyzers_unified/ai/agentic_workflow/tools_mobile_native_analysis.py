"""Native AAPT, Android permissions, and ObjC metadata analysis tools.

Top1 rationale (2026-07-26):
- NativeAAPT wraps aapt/aapt2 for APK manifest, permissions, and features
  extraction — core Android analysis. Previously a capability island.
- AndroidPermissionsAnalyzer performs deep permission analysis with risk scoring —
  essential for MASVS compliance. Previously a capability island.
- ObjCMetadataParser parses class-dump/otool output for iOS binary analysis —
  core iOS reverse engineering. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed on a real file.
- backend_status=unavailable when the file/tool is missing.
- Never invents permissions, metadata, or analysis results.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool
except ImportError:

    def tool(
        name: Optional[Any] = None, *, args_schema: Optional[Any] = None
    ):  # type -> Any: ignore[misc]
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


try:
    from src.analyzers_unified.core.native_aapt import NativeAAPT

    _HAS_AAPT = True
except ImportError as e:
    _HAS_AAPT = False
    logger.debug("native_aapt unavailable: %s", e)

try:
    from src.analyzers_unified.binary.formats.apk.plugins.android_permissions_plugin import (
        analyze_apk_permissions,
    )

    _HAS_PERMS = True
except ImportError as e:
    _HAS_PERMS = False
    logger.debug("android_permissions_plugin unavailable: %s", e)

try:
    from src.analyzers_unified.binary.formats.objc_metadata import ObjCMetadataParser

    _HAS_OBJC = True
except ImportError as e:
    _HAS_OBJC = False
    logger.debug("objc_metadata unavailable: %s", e)


class AaptAnalyzeInput(BaseModel):
    apk_path: str = Field(description="Path to the APK file to analyze")


class PermissionsAnalyzeInput(BaseModel):
    apk_path: str = Field(description="Path to the APK file to analyze")


class ObjcParseInput(BaseModel):
    header_text: str = Field(description="class-dump or otool output text to parse")
    source: str = Field(
        default="class_dump",
        description="Source tool: class_dump or otool",
    )


@tool("analyze_apk_with_aapt", args_schema=AaptAnalyzeInput)
@standardize_tool_output
def analyze_apk_with_aapt(apk_path: str) -> Dict[str, Any]:
    """Analyze an APK using native aapt/aapt2 for manifest extraction.

    Extracts package name, permissions, features, files list, and strings
    using the Android Asset Packaging Tool.
    """
    if not _HAS_AAPT:
        return {
            "backend_status": "unavailable",
            "error": "native_aapt not importable",
        }

    if not apk_path or not os.path.isfile(apk_path):
        return {
            "backend_status": "unavailable",
            "error": f"APK not found: {apk_path}",
        }

    try:
        aapt = NativeAAPT(apk_path)
        return {
            "backend_status": "real",
            "apk_path": apk_path,
            "package_info": aapt.get_package_info(),
            "permissions": aapt.get_permissions(),
            "features": aapt.get_apk_features(),
            "files": aapt.get_apk_files()[:1000],
            "strings_count": len(aapt.get_apk_strings()),
        }
    except Exception as e:
        logger.warning("analyze_apk_with_aapt failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_android_permissions", args_schema=PermissionsAnalyzeInput)
@standardize_tool_output
def analyze_android_permissions(apk_path: str) -> Dict[str, Any]:
    """Deep analysis of Android permissions with risk scoring and MASVS mapping.

    Analyzes declared permissions, identifies dangerous/normal/signature
    permissions, and maps to MASVS requirements.
    """
    if not _HAS_PERMS:
        return {
            "backend_status": "unavailable",
            "error": "android_permissions_plugin not importable",
        }

    if not apk_path or not os.path.isfile(apk_path):
        return {
            "backend_status": "unavailable",
            "error": f"APK not found: {apk_path}",
        }

    try:
        findings = analyze_apk_permissions(apk_path)
        return {
            "backend_status": "real",
            "apk_path": apk_path,
            "findings_count": len(findings),
            "findings": findings,
        }
    except Exception as e:
        logger.warning("analyze_android_permissions failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("parse_objc_metadata", args_schema=ObjcParseInput)
@standardize_tool_output
def parse_objc_metadata(header_text: str, source: str = "class_dump") -> Dict[str, Any]:
    """Parse Objective-C metadata from class-dump or otool output.

    Extracts classes, methods, protocols, properties, and categories
    from iOS/macOS binary analysis tool output.
    """
    if not _HAS_OBJC:
        return {
            "backend_status": "unavailable",
            "error": "objc_metadata not importable",
        }

    if not header_text:
        return {
            "backend_status": "unavailable",
            "error": "header_text is required",
        }

    try:
        parser = ObjCMetadataParser()

        if source == "otool":
            result = parser.parse_otool_objc(header_text)
        else:
            result = parser.parse_class_dump(header_text)

        stats = parser.get_stats()

        from dataclasses import asdict, is_dataclass

        def _safe_dict(obj: Any) -> Any:
            if hasattr(obj, "to_dict"):
                return obj.to_dict()
            if is_dataclass(obj):
                return asdict(obj)
            return str(obj)

        return {
            "backend_status": "real",
            "source": source,
            "classes": (
                [_safe_dict(c) for c in result.classes] if hasattr(result, "classes") else []
            ),
            "protocols": (
                [_safe_dict(p) for p in result.protocols] if hasattr(result, "protocols") else []
            ),
            "categories": (
                [_safe_dict(c) for c in result.categories] if hasattr(result, "categories") else []
            ),
            "selectors": result.selectors if hasattr(result, "selectors") else [],
            "stats": stats,
        }
    except Exception as e:
        logger.warning("parse_objc_metadata failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
