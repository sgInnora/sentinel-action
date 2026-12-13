#!/usr/bin/env python3
"""
ReDoS (Regex DoS) & Animation/Resource DoS (iter30 C114)
=========================================================

2 tools:
  - detect_redos_risks: Detect Regular Expression Denial of Service
    patterns including catastrophic backtracking, nested quantifiers,
    user-input regex, unbounded match groups, and greedy alternation.
  - detect_animation_resource_dos: Detect animation and resource DoS
    risks including Lottie injection, GIF bomb, overdraw abuse,
    WebP/SVG bomb, and unbounded RecyclerView rendering.
"""

import logging
import os
import re
import zipfile
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration (quality deepening)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_A_P_K_ANALYZER = True
except ImportError:
    _HAS_A_P_K_ANALYZER = False

try:
    from src.analyzers_unified.core.security_rules import SecurityRulesEngine

    _HAS_SECURITY_RULES_ENGINE = True
except ImportError:
    _HAS_SECURITY_RULES_ENGINE = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: str = "", **kwargs: Any):  # type -> Any: ignore[misc]
        def _wrap(fn: Any) -> Any:
            fn.tool_name = name
            return fn

        return _wrap


# ──────────────────────────────────────────────────────────────
# ReDoS (Regular Expression Denial of Service) Patterns
# ──────────────────────────────────────────────────────────────

REDOS_DEX_PATTERNS = {
    "catastrophic_backtracking": {
        "pattern": rb"(?:Pattern\.compile|Pattern\.matches|regex|regexp|regular.*expression)[^\x00]{0,300}(?:\.\*\+|\.\+\*|\(\.\*\)\+|\(\.\+\)\*|(?:\[\\w\\s\])+\+)[^\x00]{0,200}(?:match|find|replace|split|validate|check)[^\x00]{0,200}(?!timeout|limit|maxLength|truncate|bounded)",
        "severity": "high",
        "cwe": "CWE-1333",
        "description": "Catastrophic backtracking regex (nested quantifiers like (.*)+; exponential time on crafted input causing app freeze/ANR)",
    },
    "nested_quantifier_regex": {
        "pattern": rb"(?:Pattern\.compile|regex|Pattern)[^\x00]{0,200}(?:\(\[|\(\(|\(\?:)[^\x00]{0,100}(?:\+\+|\*\*|\+\*|\*\+|\)\+\)|\)\*\))[^\x00]{0,200}(?:match|find|replace|compile)[^\x00]{0,200}(?!atomic|possessive|timeout|limit)",
        "severity": "high",
        "cwe": "CWE-1333",
        "description": "Nested quantifier in regex (quantifier inside quantifier group; susceptible to exponential backtracking on adversarial input)",
    },
    "user_input_regex": {
        "pattern": rb"(?:Pattern\.compile|new Regex|RegExp)[^\x00]{0,300}(?:userInput|request|param|query|form|getText|getInput|EditText|Intent\.getStringExtra)[^\x00]{0,200}(?!sanitize|escape|quote|Pattern\.quote|literal|fixed)",
        "severity": "critical",
        "cwe": "CWE-185",
        "description": "User-controlled regex pattern (user input used directly as regex; attacker can inject evil regex causing ReDoS or information disclosure)",
    },
    "unbounded_match_group": {
        "pattern": rb"(?:Pattern\.compile|regex)[^\x00]{0,200}(?:group|matcher\.group|Matcher\.group)[^\x00]{0,200}(?:\(\d+\)|groupCount|start|end|find)[^\x00]{0,200}(?:while|for|loop|iterate)[^\x00]{0,200}(?!limit|maxGroups|timeout|break|count)",
        "severity": "medium",
        "cwe": "CWE-400",
        "description": "Unbounded regex match group iteration (iterating over all regex matches without limit; large input causes excessive CPU usage)",
    },
    "greedy_alternation": {
        "pattern": rb"(?:Pattern\.compile|regex)[^\x00]{0,200}(?:\|.*\|.*\|.*\||alternation|or.*pattern)[^\x00]{0,200}(?:\..*\..*\.|overlapping|ambiguous)[^\x00]{0,200}(?:match|find|validate)[^\x00]{0,200}(?!timeout|limit|length|bound|anchor|\^|\$)",
        "severity": "medium",
        "cwe": "CWE-1333",
        "description": "Greedy alternation regex (overlapping alternatives with .* cause exponential branching; crafted input triggers excessive backtracking)",
    },
}

REDOS_SAFE_PATTERNS = {
    "regex_timeout": rb"(?:timeout|timeLimit|maxTime|deadline|cancel)[^\x00]{0,200}(?:Pattern|regex|match|Matcher|compile|find)",
    "pattern_quote": rb"(?:Pattern\.quote|Pattern\.LITERAL|quote|escape|sanitize)[^\x00]{0,200}(?:regex|pattern|input|user|query)",
    "input_length_limit": rb"(?:maxLength|length.*check|truncate|substring|limit)[^\x00]{0,200}(?:before|prior|pre)[^\x00]{0,200}(?:regex|pattern|match|validate)",
}


class DetectRedosInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectAnimDosInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_redos_risks", args_schema=DetectRedosInput)
@standardize_tool_output
def detect_redos_risks(apk_path: str) -> Dict[str, Any]:
    """Detect Regular Expression Denial of Service (ReDoS) risks. Finds
    catastrophic backtracking, nested quantifiers, user-controlled
    regex, unbounded match groups, and greedy alternation patterns.

    Maps to CWE-1333 (Inefficient Regular Expression), CWE-185
    (Incorrect Regular Expression), CWE-400 (Uncontrolled Resource
    Consumption).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in REDOS_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in REDOS_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_timeout = any(s["pattern"] == "regex_timeout" for s in safe_patterns)
    has_quote = any(s["pattern"] == "pattern_quote" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_redos_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_timeout": has_timeout,
        "has_quote": has_quote,
        "vulnerabilities": vulnerabilities,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "vulnerabilities": len(vulnerabilities),
            "safe_patterns": len(safe_patterns),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(v["vulnerability"] == "catastrophic_backtracking" for v in vulnerabilities):
        result["remediation"].append(
            "Rewrite regex to avoid nested quantifiers; use atomic groups or possessive quantifiers; add input length limit before matching"
        )
    if any(v["vulnerability"] == "nested_quantifier_regex" for v in vulnerabilities):
        result["remediation"].append(
            "Flatten nested quantifiers (e.g. (a+)+ to a+); use possessive quantifiers (a++) where supported; test with ReDoS checker tools"
        )
    if any(v["vulnerability"] == "user_input_regex" for v in vulnerabilities):
        result["remediation"].append(
            "Never use user input as regex directly; use Pattern.quote() to escape; or use fixed matching (String.contains/equals) instead"
        )
    if any(v["vulnerability"] == "unbounded_match_group" for v in vulnerabilities):
        result["remediation"].append(
            "Limit regex match iterations with counter; set maximum group count; add timeout to pattern matching operations"
        )
    if any(v["vulnerability"] == "greedy_alternation" for v in vulnerabilities):
        result["remediation"].append(
            "Anchor regex with ^ and $; avoid overlapping alternatives; use specific character classes instead of .* in alternations"
        )

    # Backend integration (quality deepening)
    if _HAS_A_P_K_ANALYZER:
        try:
            _apk_be = APKAnalyzer(apk_path)
            _br = _apk_be.analyze()
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("detect_redos_risks", result)
    return result


# ──────────────────────────────────────────────────────────────
# Animation / Resource DoS Patterns
# ──────────────────────────────────────────────────────────────

ANIMDOS_DEX_PATTERNS = {
    "lottie_injection": {
        "pattern": rb"(?:LottieAnimationView|LottieComposition|LottieDrawable|lottie)[^\x00]{0,300}(?:setAnimation|setAnimationFromUrl|setAnimationFromJson|loadUrl|fromUrl|network)[^\x00]{0,200}(?!validate|sanitize|check|whitelist|allowlist|maxSize|limit)",
        "severity": "high",
        "cwe": "CWE-502",
        "description": "Lottie animation injection (Lottie JSON loaded from untrusted URL/input without validation; malicious animation can exhaust memory/CPU or embed XSS)",
    },
    "gif_bomb": {
        "pattern": rb"(?:GifDrawable|GifDecoder|Glide|Picasso|Fresco)[^\x00]{0,300}(?:gif|GIF|animated)[^\x00]{0,300}(?:load|decode|display|show|set)[^\x00]{0,200}(?!maxSize|maxFrame|sampleSize|downSample|limit|resize|thumbnail)",
        "severity": "medium",
        "cwe": "CWE-400",
        "description": "GIF bomb vulnerability (large/infinite-frame GIFs loaded without size limit; can exhaust device memory causing OOM crash)",
    },
    "overdraw_abuse": {
        "pattern": rb"(?:setLayerType|LAYER_TYPE_SOFTWARE|canvas\.drawBitmap|View\.draw|onDraw)[^\x00]{0,300}(?:invalidate|requestLayout|postInvalidate|animate|loop|repeat)[^\x00]{0,200}(?:alpha|transparent|overlap|stack|multiple.*layer)[^\x00]{0,200}(?!clipRect|quickReject|hardware.*accel|setWillNotDraw|GPU)",
        "severity": "medium",
        "cwe": "CWE-400",
        "description": "Overdraw abuse (multiple overlapping transparent layers without GPU optimization; causes excessive GPU rendering and battery drain)",
    },
    "webp_svg_bomb": {
        "pattern": rb"(?:WebP|SVG|webp|svg|SvgDecoder|AndroidSVG)[^\x00]{0,300}(?:decode|parse|render|load|inflate|display)[^\x00]{0,200}(?:url|network|remote|download|stream|input)[^\x00]{0,200}(?!maxSize|maxDimension|limit|validate|sanitize|sampleSize)",
        "severity": "high",
        "cwe": "CWE-400",
        "description": "WebP/SVG bomb (remote SVG/WebP with extreme dimensions decoded without limit; parsing billion-pixel image causes OOM or native heap corruption)",
    },
    "unbounded_recyclerview_render": {
        "pattern": rb"(?:RecyclerView|ListView|GridView|LazyColumn|ViewPager)[^\x00]{0,300}(?:setAdapter|submitList|notifyDataSetChanged|setItemCount)[^\x00]{0,200}(?:load|fetch|download|network|image|bitmap|animation)[^\x00]{0,200}(?!paging|pagination|limit|pageSize|threshold|placeholder|thumbnail)",
        "severity": "medium",
        "cwe": "CWE-400",
        "description": "Unbounded RecyclerView rendering (unlimited items with heavy resources loaded without pagination; causes memory exhaustion on scroll)",
    },
}

ANIMDOS_SAFE_PATTERNS = {
    "image_size_limit": rb"(?:maxWidth|maxHeight|maxSize|sampleSize|inSampleSize|resize|thumbnail|downSample)[^\x00]{0,200}(?:image|bitmap|gif|animation|load|decode|display)",
    "resource_validation": rb"(?:validate|sanitize|check|verify)[^\x00]{0,200}(?:animation|lottie|svg|webp|gif|image|resource)[^\x00]{0,200}(?:before|prior|pre)[^\x00]{0,200}(?:load|decode|render|display)",
    "pagination_limit": rb"(?:Paging|PagedList|PagingSource|pageSize|limit|threshold|LoadState)[^\x00]{0,200}(?:RecyclerView|ListView|adapter|list|grid|scroll)",
}


@tool("detect_animation_resource_dos", args_schema=DetectAnimDosInput)
@standardize_tool_output
def detect_animation_resource_dos(apk_path: str) -> Dict[str, Any]:
    """Detect animation and resource DoS risks. Finds Lottie injection,
    GIF bomb, overdraw abuse, WebP/SVG bomb, and unbounded RecyclerView
    rendering.

    Maps to CWE-502 (Deserialization of Untrusted Data), CWE-400
    (Uncontrolled Resource Consumption).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in ANIMDOS_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in ANIMDOS_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_size_limit = any(s["pattern"] == "image_size_limit" for s in safe_patterns)
    has_pagination = any(s["pattern"] == "pagination_limit" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_animation_resource_dos",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_size_limit": has_size_limit,
        "has_pagination": has_pagination,
        "vulnerabilities": vulnerabilities,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "vulnerabilities": len(vulnerabilities),
            "safe_patterns": len(safe_patterns),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(v["vulnerability"] == "lottie_injection" for v in vulnerabilities):
        result["remediation"].append(
            "Validate Lottie JSON before rendering; whitelist animation URLs; set max composition size; disable network loading in Lottie"
        )
    if any(v["vulnerability"] == "gif_bomb" for v in vulnerabilities):
        result["remediation"].append(
            "Set maxFrameCount and maxSize for GIF decoding; use thumbnail/downSample for large GIFs; implement memory-aware GIF loading"
        )
    if any(v["vulnerability"] == "overdraw_abuse" for v in vulnerabilities):
        result["remediation"].append(
            "Use clipRect to skip drawing hidden areas; enable hardware acceleration; remove unnecessary backgrounds; use View.setWillNotDraw(true)"
        )
    if any(v["vulnerability"] == "webp_svg_bomb" for v in vulnerabilities):
        result["remediation"].append(
            "Validate image dimensions before decoding; set BitmapFactory.Options.inSampleSize; reject images exceeding maxWidth/maxHeight thresholds"
        )
    if any(v["vulnerability"] == "unbounded_recyclerview_render" for v in vulnerabilities):
        result["remediation"].append(
            "Use Paging library for large lists; implement placeholder loading; set RecyclerView.setItemViewCacheSize(); use thumbnail for image items"
        )

    # Backend integration (quality deepening)
    if _HAS_SECURITY_RULES_ENGINE:
        try:
            _be = SecurityRulesEngine()
            _br = _be.scan_apk(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("detect_animation_resource_dos", result)
    return result
