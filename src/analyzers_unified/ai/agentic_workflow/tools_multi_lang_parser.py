#!/usr/bin/env python3
"""Multi-language parser tools — wire multi_lang_parser into tool_registry product path.

Honesty:
- backend_status=real when parse succeeds
- backend_status=unavailable when file missing / language unsupported / tree-sitter pack absent
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool
except ImportError:  # pragma: no cover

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


class ParseSourceFileInput(BaseModel):
    file_path: str = Field(description="Source file path to parse")
    language: Optional[str] = Field(default=None, description="Optional language override")


class ParseSourceTextInput(BaseModel):
    source: str = Field(description="Source code text")
    language: str = Field(default="python", description="Language: python/java/javascript/go")


def _structure_summary(structure: Any) -> Dict[str, Any]:
    if structure is None:
        return {}
    if hasattr(structure, "to_dict"):
        try:
            return structure.to_dict()
        except Exception:
            pass
    # Best-effort attribute surface
    funcs = getattr(structure, "functions", None) or getattr(structure, "symbols", None) or []
    classes = getattr(structure, "classes", None) or []
    imports = getattr(structure, "imports", None) or []
    return {
        "function_count": len(list(funcs)) if funcs is not None else 0,
        "class_count": len(list(classes)) if classes is not None else 0,
        "import_count": len(list(imports)) if imports is not None else 0,
        "language": getattr(structure, "language", None),
        "path": getattr(structure, "path", None) or getattr(structure, "file_path", None),
    }


@tool("parse_source_file_structure", args_schema=ParseSourceFileInput)
@standardize_tool_output
def parse_source_file_structure(file_path: str, language: Optional[str] = None) -> Dict[str, Any]:
    """Parse a source file into multi-language code structure (functions/classes/imports)."""
    if not file_path or not os.path.isfile(file_path):
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": f"file_not_found: {file_path}",
        }
    try:
        from src.analyzers_unified.ai.agentic_workflow.multi_lang_parser import (
            get_supported_languages,
            parse_file,
            parse_source,
        )
    except Exception as e:  # pragma: no cover
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": f"parser_import_failed: {e}",
        }

    supported = []
    try:
        supported = list(get_supported_languages() or [])
    except Exception:
        supported = []

    try:
        if language:
            text = Path(file_path).read_text(encoding="utf-8", errors="ignore")
            structure = parse_source(text, language=language)
        else:
            structure = parse_file(file_path)
        if structure is None:
            return {
                "success": False,
                "backend_status": "unavailable",
                "error": "parse_returned_none",
                "supported_languages": supported,
                "file_path": file_path,
            }
        summary = _structure_summary(structure)
        return {
            "success": True,
            "backend_status": "real",
            "mode": "tree_sitter" if supported else "fallback",
            "file_path": str(Path(file_path).resolve()),
            "supported_languages": supported,
            "structure": summary,
            "findings": [],
            "finding_count": 0,
        }
    except Exception as e:
        logger.exception("parse_source_file_structure failed")
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "supported_languages": supported,
            "file_path": file_path,
        }


@tool("parse_source_text_structure", args_schema=ParseSourceTextInput)
@standardize_tool_output
def parse_source_text_structure(source: str, language: str = "python") -> Dict[str, Any]:
    """Parse in-memory source text into multi-language code structure."""
    if not source or not str(source).strip():
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": "source_required",
        }
    try:
        from src.analyzers_unified.ai.agentic_workflow.multi_lang_parser import (
            get_supported_languages,
            parse_source,
        )

        supported = list(get_supported_languages() or [])
        structure = parse_source(str(source), language=language)
        if structure is None:
            return {
                "success": False,
                "backend_status": "unavailable",
                "error": "parse_returned_none",
                "supported_languages": supported,
                "language": language,
            }
        return {
            "success": True,
            "backend_status": "real",
            "mode": "tree_sitter" if supported else "fallback",
            "language": language,
            "supported_languages": supported,
            "structure": _structure_summary(structure),
            "findings": [],
            "finding_count": 0,
        }
    except Exception as e:
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "language": language,
        }
