"""absorption #9: Fernflower 反编译器集成 (B 口径)

Fernflower (Apache-2.0, JetBrains) — Java 字节码反编译器
安装: brew install fernflower (Java CLI)
消费方: decompile_jar() 供 Java 反编译管线消费
"""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path
from typing import Dict, Optional


def is_available() -> bool:
    """Fernflower CLI 是否可用。"""
    try:
        result = subprocess.run(
            ["fernflower", "--help"], capture_output=True, text=True, timeout=10
        )
        # Fernflower 无 --version, --help 会输出 usage
        return "fernflower" in (result.stdout + result.stderr).lower() or result.returncode in (
            0,
            1,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def decompile_jar(jar_path: str, output_dir: Optional[str] = None) -> Dict[str, str]:
    """反编译 JAR 文件为 Java 源码。

    Args:
        jar_path: JAR 文件路径
        output_dir: 输出目录 (默认临时目录)

    Returns:
        {"status": "ok"|"error", "output_dir": ..., "files": [反编译的 .java 文件]}
    """
    jar = Path(jar_path)
    if not jar.exists():
        return {"status": "error", "error": f"JAR not found: {jar_path}"}

    if output_dir is None:
        output_dir = tempfile.mkdtemp(prefix="fernflower_")

    result = subprocess.run(
        ["fernflower", jar_path, output_dir],
        capture_output=True,
        text=True,
        timeout=120,
    )

    if result.returncode != 0:
        return {"status": "error", "error": result.stderr[:500]}

    # 收集反编译的 .java 文件
    java_files = [str(f) for f in Path(output_dir).rglob("*.java")]

    return {
        "status": "ok",
        "output_dir": output_dir,
        "files": java_files,
        "file_count": len(java_files),
    }


def decompile_class(class_path: str, output_dir: Optional[str] = None) -> Dict[str, str]:
    """反编译单个 .class 文件。"""
    return decompile_jar(class_path, output_dir)


__all__ = ["is_available", "decompile_jar", "decompile_class"]
