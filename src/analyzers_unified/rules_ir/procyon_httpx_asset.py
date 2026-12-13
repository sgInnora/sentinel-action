"""absorption #8+#40: Procyon 反编译器 + httpx PD 安全扫描集成 (B 口径)

#8 Procyon (Apache-2.0) — Java 反编译器 (与 Fernflower 交叉验证)
#40 httpx PD (MIT) — ProjectDiscovery Web 安全探测 (matcher/wappalyzer/JA3)
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional


PROCYON_JAR = Path("/tmp/procyon.jar")
HTTPX_BIN = Path.home() / ".local" / "bin" / "httpx-pd"


# ----------------------------------------------------------------------
# #8 Procyon
# ----------------------------------------------------------------------


def procyon_available() -> bool:
    """Procyon JAR 是否可用。"""
    return PROCYON_JAR.exists() and subprocess.run(
        ["java", "-jar", str(PROCYON_JAR)], capture_output=True, timeout=10
    ).returncode in (0, 1)


def procyon_decompile(class_or_jar: str, output_dir: Optional[str] = None) -> Dict[str, Any]:
    """Procyon 反编译 (Java class/JAR)。

    与 Fernflower 交叉验证: 同一输入两个引擎, 输出对比。
    """
    if not Path(class_or_jar).exists():
        return {"status": "error", "error": f"File not found: {class_or_jar}"}

    if output_dir is None:
        output_dir = tempfile.mkdtemp(prefix="procyon_")

    result = subprocess.run(
        ["java", "-jar", str(PROCYON_JAR), "-o", output_dir, class_or_jar],
        capture_output=True,
        text=True,
        timeout=120,
    )

    if result.returncode != 0:
        return {"status": "error", "error": result.stderr[:500]}

    java_files = [str(f) for f in Path(output_dir).rglob("*.java")]
    return {
        "status": "ok",
        "output_dir": output_dir,
        "files": java_files,
        "file_count": len(java_files),
    }


# ----------------------------------------------------------------------
# #40 httpx PD
# ----------------------------------------------------------------------


def httpx_available() -> bool:
    """httpx PD CLI 是否可用。"""
    return HTTPX_BIN.exists()


def httpx_probe(urls: List[str], extra_args: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """httpx PD 批量探测 (存活/标题/技术栈/JA3)。

    Args:
        urls: URL 列表
        extra_args: 额外参数 (如 -tech-detect, -ja3)

    Returns:
        探测结果列表 (JSON lines)
    """
    if not httpx_available():
        return [{"error": "httpx-pd not available"}]

    cmd = [str(HTTPX_BIN), "-silent", "-json"]
    if extra_args:
        cmd.extend(extra_args)

    result = subprocess.run(
        cmd,
        input="\n".join(urls),
        capture_output=True,
        text=True,
        timeout=60,
    )

    results = []
    for line in result.stdout.splitlines():
        if line.strip():
            try:
                results.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return results


def httpx_tech_detect(url: str) -> Dict[str, Any]:
    """技术栈检测 (wappalyzer 集成)。"""
    results = httpx_probe([url], ["-tech-detect"])
    return results[0] if results else {"error": "no response"}


def httpx_ja3(url: str) -> Dict[str, Any]:
    """JA3 TLS 指纹。"""
    results = httpx_probe([url], ["-ja3"])
    return results[0] if results else {"error": "no response"}


__all__ = [
    "procyon_available",
    "procyon_decompile",
    "httpx_available",
    "httpx_probe",
    "httpx_tech_detect",
    "httpx_ja3",
]
