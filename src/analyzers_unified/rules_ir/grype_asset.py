"""absorption #38: Grype 漏洞扫描器集成 (B 口径)

Grype 0.121.0 (Anchore, Apache-2.0) — SBOM/漏洞扫描 CLI
消费方: scan_sbom() 供依赖审计管线消费 (SARIF/JSON 输出)
安装: brew install grype (toolchain_bootstrap.py L86 已预注册)
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional


def is_available() -> bool:
    """Grype CLI 是否可用。"""
    try:
        result = subprocess.run(["grype", "--version"], capture_output=True, text=True, timeout=10)
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def scan_sbom(sbom_path: str, output_format: str = "json") -> Dict[str, Any]:
    """扫描 SBOM 文件 (CycloneDX/SPDX) 检测漏洞。

    Args:
        sbom_path: SBOM 文件路径
        output_format: json | sarif | cyclonedx

    Returns:
        Grype 扫描结果 (含 matches/vulnerabilities)
    """
    if not Path(sbom_path).exists():
        return {"error": f"SBOM not found: {sbom_path}"}

    cmd = ["grype", f"sbom:{sbom_path}", "-o", output_format]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

    if result.returncode != 0:
        return {"error": f"Grype failed: {result.stderr[:500]}"}

    if output_format == "json":
        return json.loads(result.stdout) if result.stdout else {"matches": []}
    return {"raw_output": result.stdout[:10000]}


def scan_dir(path: str) -> Dict[str, Any]:
    """扫描目录中的依赖 (源码级扫描)。"""
    cmd = ["grype", f"dir:{path}", "-o", "json"]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

    if result.returncode != 0:
        return {"error": f"Grype dir scan failed: {result.stderr[:500]}"}

    return json.loads(result.stdout) if result.stdout else {"matches": []}


def get_version() -> Optional[str]:
    """获取 Grype 版本。"""
    try:
        result = subprocess.run(["grype", "--version"], capture_output=True, text=True, timeout=10)
        return result.stdout.strip().splitlines()[0] if result.stdout else None
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None


__all__ = ["is_available", "scan_sbom", "scan_dir", "get_version"]
