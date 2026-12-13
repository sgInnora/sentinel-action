"""absorption #45+#36: PMD 静态分析 + OWASP Dependency-Check 集成 (B 口径)

#45 PMD 7.28.0 (Apache-2.0) — Java/JS 代码静态分析 (XPath AST 规则)
#36 Dependency-Check (Apache-2.0) — 依赖漏洞扫描 (CPE 匹配)
安装: brew install pmd dependency-check
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional


def _run(cmd: List[str], timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


# ----------------------------------------------------------------------
# #45 PMD
# ----------------------------------------------------------------------


def pmd_available() -> bool:
    """PMD CLI 是否可用。"""
    try:
        return _run(["pmd", "--version"]).returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def pmd_scan(source_dir: str, ruleset: str = "category/java/errorprone.xml") -> Dict[str, Any]:
    """PMD 静态分析 (Java 源码)。

    Args:
        source_dir: Java 源码目录
        ruleset: PMD 规则集 (默认 errorprone)

    Returns:
        PMD 分析结果 (JSON 格式)
    """
    if not Path(source_dir).exists():
        return {"error": f"Source dir not found: {source_dir}"}

    result = _run(
        ["pmd", "check", "-d", source_dir, "-R", ruleset, "-f", "json"],
        timeout=120,
    )
    if result.returncode != 0 and not result.stdout:
        return {"error": f"PMD failed: {result.stderr[:300]}"}

    try:
        return json.loads(result.stdout) if result.stdout else {"files": []}
    except json.JSONDecodeError:
        return {"raw_output": result.stdout[:5000]}


# ----------------------------------------------------------------------
# #36 Dependency-Check
# ----------------------------------------------------------------------


def depcheck_available() -> bool:
    """Dependency-Check CLI 是否可用。"""
    try:
        return _run(["dependency-check", "--version"]).returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def depcheck_scan(project_dir: str, output_format: str = "JSON") -> Dict[str, Any]:
    """OWASP Dependency-Check 依赖漏洞扫描。

    Args:
        project_dir: 项目目录 (含 pom.xml/build.gradle/requirements.txt)
        output_format: JSON | HTML | XML

    Returns:
        扫描结果 (含 dependencies/vulnerabilities)
    """
    if not Path(project_dir).exists():
        return {"error": f"Project dir not found: {project_dir}"}

    out_file = (
        "/tmp/depcheck_report.json"
        if output_format == "JSON"
        else f"/tmp/depcheck_report.{output_format.lower()}"
    )
    result = _run(
        [
            "dependency-check",
            "--scan",
            project_dir,
            "--format",
            output_format,
            "--out",
            out_file,
            "--noupdate",  # 离线模式 (首次需在线更新 NVD)
        ],
        timeout=300,
    )

    if result.returncode != 0:
        return {"error": f"Dependency-Check failed: {result.stderr[:300]}"}

    if output_format == "JSON" and Path(out_file).exists():
        try:
            return json.loads(Path(out_file).read_text())
        except json.JSONDecodeError:
            pass
    return {"raw_output": "Scan completed", "report_file": out_file}


__all__ = [
    "pmd_available",
    "pmd_scan",
    "depcheck_available",
    "depcheck_scan",
]
