"""Hybrid Framework Detector — Hot Update / Bundle / JS engine 检测.

Implements IR-APK-009 (Hot Update bundle is the No.1 P0 attack surface for 2026).
Detects: React Native bundle, Hermes bytecode, Scarlet (Xiaohongshu/ByteDance),
Volcano (ByteDance), V8/JSC engines, chopper-style dynamic SO loaders.

Reference: ~/Documents/code/tools/cve1000/.planning/CVE1000_ANTI_HALLUCINATION_SOP.md §1 IR-009
"""

from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class FrameworkHit:
    name: str
    files: list[str] = field(default_factory=list)
    score: int = 0
    p0_attack_surface: bool = False
    notes: str = ""


@dataclass
class HybridFrameworkReport:
    hits: list[FrameworkHit] = field(default_factory=list)
    total_score: int = 0
    priority: str = "P3"
    suggested_actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "hits": [
                {
                    "name": h.name,
                    "files": h.files[:10],
                    "score": h.score,
                    "p0_attack_surface": h.p0_attack_surface,
                    "notes": h.notes,
                }
                for h in self.hits
            ],
            "total_score": self.total_score,
            "priority": self.priority,
            "suggested_actions": self.suggested_actions,
        }


_FRAMEWORK_RULES: list[dict[str, Any]] = [
    {
        "name": "React Native bundle",
        "filename_patterns": [r"index\.android\.bundle$", r"\.hbc$"],
        "score": 30,
        "p0": True,
        "notes": "Remote-updatable JS bundle. Check signature verification + HTTPS pinning.",
    },
    {
        "name": "Scarlet bundle (Xiaohongshu/ByteDance)",
        "filename_patterns": [r"(?i)scarlet"],
        "score": 30,
        "p0": True,
        "notes": "Hot-update bundle. Past incidents: zip-slip + missing signature.",
    },
    {
        "name": "Volcano bundle (ByteDance)",
        "filename_patterns": [r"(?i)volcano"],
        "score": 25,
        "p0": True,
        "notes": "ByteDance hot-update framework.",
    },
    {
        "name": "Chopper / dynamic SO loader",
        "filename_patterns": [r"(?i)libchopper.*\.so$", r"(?i).*chopper.*\.so$"],
        "score": 30,
        "p0": True,
        "notes": "Dynamic SO loading. Check SO hash verification + SSL pinning on download URL.",
    },
    {
        "name": "Hermes JS engine",
        "filename_patterns": [r"(?i)libhermes.*\.so$"],
        "score": 15,
        "p0": False,
        "notes": "JS engine; check version vs known CVEs.",
    },
    {
        "name": "V8 engine",
        "filename_patterns": [r"(?i)libv8.*\.so$"],
        "score": 15,
        "p0": False,
        "notes": "V8 engine; check version vs Chrome-tier CVEs.",
    },
    {
        "name": "JSC (JavaScriptCore)",
        "filename_patterns": [r"(?i)libjsc.*\.so$"],
        "score": 10,
        "p0": False,
        "notes": "WebKit JSC engine.",
    },
    {
        "name": "Unity (IL2CPP/Mono engine)",
        "filename_patterns": [
            r"(?i)lib(il2cpp|unity)\.so$",
            r"(?i)assets/bin/Data/",
            r"(?i)global-metadata\.dat$",
        ],
        "score": 15,
        "p0": False,
        "notes": "Unity engine (IL2CPP global-metadata.dat / AssetBundles). Check for xLua/tolua hot-update Lua.",
    },
    {
        "name": "xLua (Tencent Lua-in-Unity hot update)",
        "filename_patterns": [
            r"(?i)libxlua.*\.so$",
            r"(?i)\.lua\.bytes$",
            r"(?i)\.luabytes$",
        ],
        "score": 25,
        "p0": True,
        "notes": "xLua hot-update: Lua packed in Unity AssetBundle (UnityFS). Remotely updatable — "
        "verify signature + check code injection. Extract with UnityPy; bytecode decompile needs unluac.",
    },
    {
        "name": "tolua / uLua / sLua (Lua-in-Unity)",
        "filename_patterns": [
            r"(?i)libtolua.*\.so$",
            r"(?i)libslua.*\.so$",
            r"(?i)/u?lua/",
        ],
        "score": 25,
        "p0": True,
        "notes": "tolua/uLua/sLua hot-update framework (Lua in Unity AssetBundle).",
    },
]


_HOT_UPDATE_URL_PATTERNS = [
    re.compile(
        r"https?://[^\s\"']*(?:fe-resource|hot[_-]?update|hot[_-]?patch|bundle[_-]?download|scarlet|volcano)[^\s\"']*",
        re.I,
    ),
]


def _iter_apk_filenames(apk_path: Path) -> list[str]:
    try:
        with zipfile.ZipFile(apk_path) as zf:
            return zf.namelist()
    except (zipfile.BadZipFile, FileNotFoundError):
        return []


def _iter_dir_filenames(root: Path) -> list[str]:
    return [str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()]


def detect_frameworks(
    target: str | Path, jadx_src: str | Path | None = None
) -> HybridFrameworkReport:
    """Detect hybrid frameworks in an APK file or extracted directory.

    Args:
        target: APK file path or extracted directory.
        jadx_src: Optional jadx-decompiled sources dir for URL grep.
    """
    target_path = Path(target)
    if target_path.is_file():
        names = _iter_apk_filenames(target_path)
    elif target_path.is_dir():
        names = _iter_dir_filenames(target_path)
    else:
        return HybridFrameworkReport(
            priority="P3", suggested_actions=[f"target not found: {target_path}"]
        )

    report = HybridFrameworkReport()

    for rule in _FRAMEWORK_RULES:
        matched: list[str] = []
        for n in names:
            for pat in rule["filename_patterns"]:
                if re.search(pat, n):
                    matched.append(n)
                    break
        if matched:
            hit = FrameworkHit(
                name=rule["name"],
                files=matched,
                score=rule["score"],
                p0_attack_surface=rule["p0"],
                notes=rule["notes"],
            )
            report.hits.append(hit)
            report.total_score += rule["score"]

    if jadx_src:
        urls = _scan_hot_update_urls(Path(jadx_src))
        if urls:
            report.hits.append(
                FrameworkHit(
                    name="Hot Update endpoints (Java strings)",
                    files=urls[:20],
                    score=10,
                    p0_attack_surface=True,
                    notes="Verify HTTPS pinning + signature on bundle download.",
                )
            )
            report.total_score += 10

    if report.total_score >= 50:
        report.priority = "P0"
        report.suggested_actions = [
            "Set up mitmproxy + Frida to capture bundle download flow",
            "Verify TLS pinning is enforced (try cert MITM with custom CA)",
            "Inspect bundle signature verification in loader code",
            "Check zip-slip / path-traversal in bundle extraction",
            "Static-decompile loader with ghidra / jadx",
        ]
    elif report.total_score >= 25:
        report.priority = "P1"
        report.suggested_actions = ["Mid-level: dynamic + static review of identified frameworks"]
    else:
        report.priority = "P3"
        report.suggested_actions = [
            "No hot-update / hybrid framework detected; fall back to traditional Java/Native flow"
        ]

    return report


def _scan_hot_update_urls(jadx_src: Path) -> list[str]:
    if not jadx_src.exists():
        return []
    found: set[str] = set()
    for java_file in jadx_src.rglob("*.java"):
        try:
            text = java_file.read_text(errors="ignore")
        except OSError:
            continue
        for pat in _HOT_UPDATE_URL_PATTERNS:
            for m in pat.finditer(text):
                found.add(m.group(0))
        if len(found) >= 50:
            break
    return sorted(found)


__all__ = ["FrameworkHit", "HybridFrameworkReport", "detect_frameworks"]
