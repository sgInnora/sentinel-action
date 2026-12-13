"""JNI Property Classifier — 5 类自动分级.

Implements IR-APK-003 (JNI 30s 定性) + IR-APK-005 (反向桥单 JNI 鉴别).

Classes:
    C0  Network RCE candidate    : libssl/libcurl + ≥5 JNI exports
    C1  Push / IM                 : JNI path contains push/im/message/notification
    C2  NQE / Network quality     : nqe/networkquality/netmonitor (rednote 实战: librednqe.so)
    C3  Crypto / Sign             : libcrypto + crypto/aes/sign/hmac in symbols
    C4  Hot Update / Bundle loader: bundle/hot/patch/update/chopper/scarlet/volcano/hermes
    C5  Reverse bridge (Java↔Native): <50KB + ≤1 JNI (no attack surface)
    C9  Unknown                   : needs ghidra reverse-eng

Reference: ~/Documents/code/tools/cve1000/.planning/CVE1000_ANTI_HALLUCINATION_SOP.md §1
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class JNIProperty:
    so_path: str
    so_size: int
    jni_exports: list[str] = field(default_factory=list)
    jni_count: int = 0
    needed_libs: list[str] = field(default_factory=list)
    package_path: str = ""
    classification: str = "C9-Unknown"
    priority: str = "P3"
    reason: str = ""
    has_networking: bool = False
    has_crypto: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "so_path": self.so_path,
            "so_size": self.so_size,
            "jni_count": self.jni_count,
            "jni_sample": self.jni_exports[:3],
            "needed_libs": self.needed_libs,
            "package_path": self.package_path,
            "classification": self.classification,
            "priority": self.priority,
            "reason": self.reason,
            "has_networking": self.has_networking,
            "has_crypto": self.has_crypto,
        }


_REVERSE_BRIDGE_SIZE_THRESHOLD = 51200
_NETWORK_LIBS = ("libssl", "libcurl")
_CRYPTO_LIBS = ("libcrypto", "libmbedtls", "libwolfssl")

_KW_PUSH = re.compile(r"(?i)push|notification|notify|messaging|im_|imsdk")
_KW_NQE = re.compile(r"(?i)nqe|networkquality|netmonitor|nettrace|netquality")
_KW_CRYPTO = re.compile(r"(?i)crypto|aes|sign|hmac|cipher|encrypt|decrypt|rsa")
_KW_HOTUPDATE = re.compile(
    r"(?i)bundle|hotpatch|hotupdate|hotload|loader|dynload|chopper|scarlet|volcano|hermes"
)


def _run(cmd: list[str], timeout: int = 10) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return out.stdout
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return ""


def _extract_jni_exports(so_path: Path) -> list[str]:
    out = _run(["nm", "-D", str(so_path)])
    return [
        line.split()[-1]
        for line in out.splitlines()
        if " T Java_" in line and len(line.split()) >= 3
    ]


def _extract_needed(so_path: Path) -> list[str]:
    out = _run(["readelf", "-d", str(so_path)])
    needed: list[str] = []
    for line in out.splitlines():
        if "NEEDED" in line:
            m = re.search(r"\[([^\]]+)\]", line)
            if m:
                needed.append(m.group(1))
    return needed


def _derive_package_path(jni_exports: list[str]) -> str:
    if not jni_exports:
        return ""
    first = jni_exports[0]
    parts = first[len("Java_") :].split("_") if first.startswith("Java_") else []
    if len(parts) < 4:
        return ".".join(parts)
    return ".".join(parts[:4])


def _classify(prop: JNIProperty) -> tuple[str, str, str]:
    """Return (classification, priority, reason)."""
    sample_text = " ".join(prop.jni_exports[:5])

    if prop.so_size < _REVERSE_BRIDGE_SIZE_THRESHOLD and prop.jni_count <= 1:
        return (
            "C5-Reverse-Bridge",
            "P3",
            f"<50KB ({prop.so_size}B) + ≤1 JNI ({prop.jni_count}) = Native↔Java single bridge, no attack surface",
        )

    if _KW_PUSH.search(sample_text):
        return (
            "C1-Push/IM",
            "P0" if prop.has_networking else "P1",
            "JNI path contains push/im/notification keyword (high-value attack surface)",
        )

    if _KW_NQE.search(sample_text):
        return (
            "C2-NQE",
            "P3",
            "Network-quality monitor (rednote lesson: librednqe.so was misclassified as push)",
        )

    if _KW_HOTUPDATE.search(sample_text):
        return (
            "C4-HotUpdate",
            "P0",
            "Hot-update / bundle loader = #1 P0 attack surface for 2026 (IR-APK-009)",
        )

    if prop.has_crypto or _KW_CRYPTO.search(sample_text):
        return (
            "C3-Crypto",
            "P2",
            "Crypto/sign primitives — check hardcoded keys, IV reuse, weak algorithms",
        )

    if prop.has_networking and prop.jni_count >= 5:
        return (
            "C0-NetworkRCE-Candidate",
            "P1",
            f"libssl/libcurl + {prop.jni_count} JNI exports — prioritize ghidra reverse-eng",
        )

    return ("C9-Unknown", "P3", "Insufficient signal — requires ghidra decompilation")


def classify_so(so_path: str | Path) -> JNIProperty:
    """Classify a single .so file by JNI properties."""
    so_path = Path(so_path)
    size = so_path.stat().st_size if so_path.exists() else 0
    jni_exports = _extract_jni_exports(so_path)
    needed = _extract_needed(so_path)

    prop = JNIProperty(
        so_path=str(so_path),
        so_size=size,
        jni_exports=jni_exports,
        jni_count=len(jni_exports),
        needed_libs=needed,
        package_path=_derive_package_path(jni_exports),
        has_networking=any(any(n in lib for n in _NETWORK_LIBS) for lib in needed),
        has_crypto=any(any(c in lib for c in _CRYPTO_LIBS) for lib in needed),
    )
    prop.classification, prop.priority, prop.reason = _classify(prop)
    return prop


def classify_directory(libs_dir: str | Path, min_size: int = 1024) -> list[JNIProperty]:
    """Classify all .so files in a directory tree."""
    libs_path = Path(libs_dir)
    results: list[JNIProperty] = []
    for so in libs_path.rglob("*.so"):
        if so.stat().st_size < min_size:
            continue
        results.append(classify_so(so))
    return results


__all__ = ["JNIProperty", "classify_so", "classify_directory"]
