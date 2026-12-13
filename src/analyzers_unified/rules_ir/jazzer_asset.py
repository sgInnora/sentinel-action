"""absorption #10: Jazzer 模糊测试集成 (B 口径)

Jazzer v0.30.0 (CodeIntelligenceTesting, Apache-2.0) — JVM 模糊测试
安装: GitHub releases jazzer-macos.tar.gz → ~/.local/bin/
消费方: fuzz_target() 供 fuzzing 管线消费 (crash 语料回归)
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any, Dict, Optional


JAZZER_BIN = Path.home() / ".local" / "bin" / "jazzer"
JAZZER_AGENT = Path.home() / ".local" / "bin" / "jazzer_standalone.jar"


def is_available() -> bool:
    """Jazzer CLI 是否可用 (需 JAVA_HOME)。"""
    import os

    if not JAZZER_BIN.exists():
        return False
    java_home = "/opt/homebrew/Cellar/openjdk/27/libexec/openjdk.jdk/Contents/Home"  # 已知工作路径
    try:
        result = subprocess.run(
            [str(JAZZER_BIN), "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            env={**os.environ, "JAVA_HOME": java_home},
        )
        return "Jazzer" in (result.stdout + result.stderr)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def fuzz_target(
    target_class: str,
    classpath: Optional[str] = None,
    duration: int = 30,
    corpus_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """运行 Jazzer 模糊测试目标。

    Args:
        target_class: 模糊测试目标类 (如 com.example.FuzzTest)
        classpath: 目标类路径
        duration: 运行秒数
        corpus_dir: 语料目录 (crash 语料回归)

    Returns:
        {"status": "ok"|"error"|"crash", "output": ..., "corpus": ...}
    """
    import os

    if not is_available():
        return {"status": "error", "error": "Jazzer not available"}

    java_home = "/opt/homebrew/Cellar/openjdk/27/libexec/openjdk.jdk/Contents/Home"  # 已知工作路径
    cmd = [str(JAZZER_BIN), "--target_class", target_class]

    if classpath:
        cmd.extend(["--cp", classpath])
    if corpus_dir:
        cmd.extend(["--corpus", corpus_dir])

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=duration + 10,
            env={**os.environ, "JAVA_HOME": java_home},
        )
        # Jazzer crash 时 returncode != 0
        status = "crash" if result.returncode != 0 else "ok"
        return {
            "status": status,
            "returncode": result.returncode,
            "stdout": result.stdout[:3000],
            "stderr": result.stderr[:3000],
        }
    except subprocess.TimeoutExpired:
        return {"status": "error", "error": f"Jazzer timeout after {duration}s"}


__all__ = ["is_available", "fuzz_target"]
