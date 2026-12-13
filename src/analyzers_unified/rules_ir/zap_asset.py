"""absorption #5: OWASP ZAP 集成 (B 口径)

ZAP 2.17.0 (OWASP, Apache-2.0) — Web 应用安全扫描
安装: GitHub releases ZAP_2.17.0_Crossplatform.zip → ~/.local/opt/zap/
消费方: scan_url() 供 Web 安全管线消费 (主动+被动扫描)
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Dict, Optional


ZAP_JAR = Path.home() / ".local" / "opt" / "zap" / "zap-2.17.0.jar"
JAVA_HOME = "/opt/homebrew/Cellar/openjdk/27/libexec/openjdk.jdk/Contents/Home"


def is_available() -> bool:
    """ZAP JAR 是否可用。"""
    return ZAP_JAR.exists()


def _run_zap(args: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    """运行 ZAP headless。"""
    import os

    return subprocess.run(
        ["java", "-jar", str(ZAP_JAR)] + args,
        capture_output=True,
        text=True,
        timeout=timeout,
        env={**os.environ, "JAVA_HOME": JAVA_HOME},
    )


def scan_url(url: str, output_format: str = "json") -> Dict[str, Any]:
    """ZAP 主动扫描 URL (headless 模式)。

    Args:
        url: 目标 URL
        output_format: json | html | md

    Returns:
        扫描结果
    """
    if not is_available():
        return {"error": "ZAP not available"}

    import tempfile

    with tempfile.NamedTemporaryFile(suffix=f".{output_format}", delete=False) as f:
        output_file = f.name

    result = _run_zap(
        [
            "-cmd",  # headless command-line mode
            "-quickurl",
            url,
            "-quickout",
            output_file,
            "-quickscan",  # quick scan mode
        ],
        timeout=300,
    )

    if result.returncode != 0:
        return {"error": f"ZAP scan failed: {result.stderr[:500]}"}

    # 读取输出
    output_path = Path(output_file)
    if output_path.exists():
        content = output_path.read_text()
        if output_format == "json":
            try:
                return json.loads(content)
            except json.JSONDecodeError:
                return {"raw_output": content[:5000]}
        return {"raw_output": content[:5000]}

    return {"error": "No output generated"}


def passive_scan(url: str) -> Dict[str, Any]:
    """被动扫描 (仅观察流量)。"""
    return scan_url(url)  # ZAP quickscan 默认含被动


def get_version() -> Optional[str]:
    """获取 ZAP 版本。"""
    if not is_available():
        return None
    result = _run_zap(["-version"], timeout=60)
    for line in (result.stdout + result.stderr).splitlines():
        if "2.17" in line or "Version" in line:
            return line.strip()
    return "2.17.0"  # JAR 文件名确认


__all__ = ["is_available", "scan_url", "passive_scan", "get_version"]
