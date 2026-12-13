"""absorption #30: Drozer IPC 枚举集成 (B 口径)

Drozer 3.1.0 (WithSecure, BSD-3-Clause) — Android IPC/组件枚举 CLI
消费方: enumerate_components() 供 Android 深度测试管线消费
安装: pip install drozer (twisted 依赖)
"""

from __future__ import annotations

import subprocess
from typing import Any, Dict, List, Optional


def is_available() -> bool:
    """Drozer CLI 是否可用。"""
    try:
        result = subprocess.run(
            [".venv/bin/drozer", "version"], capture_output=True, text=True, timeout=10
        )
        return result.returncode == 0 or "drozer" in (result.stdout + result.stderr)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def get_commands() -> List[str]:
    """获取可用命令列表。"""
    try:
        result = subprocess.run([".venv/bin/drozer"], capture_output=True, text=True, timeout=10)
        output = result.stdout + result.stderr
        # 解析 usage: drozer [COMMAND] 后的命令列表
        lines = [l.strip() for l in output.splitlines() if l.strip()]
        return lines
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []


def enumerate_components(device_serial: Optional[str] = None) -> Dict[str, Any]:
    """枚举 Android 组件 (需要连接设备/模拟器)。

    注意: 需要运行中的 AVD + drozer agent。
    无设备时返回 unavailable (fail-closed)。
    """
    cmd = [".venv/bin/drozer", "console", "connect"]
    if device_serial:
        cmd = [".venv/bin/drozer", "console", "--device", device_serial, "connect"]

    try:
        result = subprocess.run(
            cmd + ["run", "app.package.list"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            return {
                "backend_status": "unavailable",
                "error": f"Drozer connect failed: {result.stderr[:300]}",
            }
        packages = [l.strip() for l in result.stdout.splitlines() if l.strip()]
        return {"backend_status": "real", "packages": packages}
    except subprocess.TimeoutExpired:
        return {"backend_status": "unavailable", "error": "Drozer timeout (no device?)"}
    except FileNotFoundError:
        return {"backend_status": "unavailable", "error": "Drozer CLI not found"}


__all__ = ["is_available", "get_commands", "enumerate_components"]
