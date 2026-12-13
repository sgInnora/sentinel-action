"""
Toolchain Bootstrap — 工具链引导
==================================

借鉴: reverse-skill 工具链引导理念
目标: 自动检测工具可用性，引导安装缺失工具，维护工具健康清单
"""

from __future__ import annotations

import logging
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum


logger = logging.getLogger(__name__)


class ToolStatus(StrEnum):
    AVAILABLE = "available"
    MISSING = "missing"
    UNAVAILABLE = "unavailable"
    UNKNOWN = "unknown"


class ToolCategory(StrEnum):
    BINARY = "binary"
    DYNAMIC = "dynamic"
    STATIC = "static"
    NETWORK = "network"
    CRYPTO = "crypto"
    REPORT = "report"
    AI = "ai"


@dataclass
class ToolInfo:
    name: str
    command: str
    category: ToolCategory
    status: ToolStatus = ToolStatus.UNKNOWN
    version: str = ""
    path: str = ""
    install_hint: str = ""
    required: bool = False
    last_checked: str = ""


@dataclass
class BootstrapResult:
    total_tools: int = 0
    available: int = 0
    missing: int = 0
    unavailable: int = 0
    unknown: int = 0
    tools: list[ToolInfo] = field(default_factory=list)
    checked_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


class ToolchainBootstrap:
    """工具链引导器"""

    CORE_TOOLS = [
        ("radare2", "r2", ToolCategory.BINARY, True, "brew install radare2"),
        (
            "ghidra",
            "analyzeHeadless",
            ToolCategory.BINARY,
            False,
            "Download from https://ghidra-sre.org/",
        ),
        ("objdump", "objdump", ToolCategory.BINARY, True, "brew install binutils"),
        ("readelf", "readelf", ToolCategory.BINARY, True, "brew install binutils"),
        ("nm", "nm", ToolCategory.BINARY, True, "brew install binutils"),
        ("strings", "strings", ToolCategory.BINARY, True, "brew install binutils"),
        ("file", "file", ToolCategory.BINARY, True, "brew install file"),
        ("angr", "python -c 'import angr'", ToolCategory.BINARY, False, "pip install angr"),
        ("frida", "python -c 'import frida'", ToolCategory.DYNAMIC, False, "pip install frida"),
        ("gdb", "gdb", ToolCategory.DYNAMIC, False, "brew install gdb"),
        ("adb", "adb", ToolCategory.DYNAMIC, False, "brew install android-platform-tools"),
        ("jadx", "jadx", ToolCategory.BINARY, False, "brew install jadx"),
        ("apktool", "apktool", ToolCategory.BINARY, False, "brew install apktool"),
        ("nuclei", "nuclei", ToolCategory.NETWORK, False, "brew install nuclei"),
        ("nmap", "nmap", ToolCategory.NETWORK, False, "brew install nmap"),
        ("openssl", "openssl", ToolCategory.CRYPTO, True, "brew install openssl"),
        ("python3", "python3", ToolCategory.AI, True, "System Python"),
        ("ruff", "ruff", ToolCategory.STATIC, False, "pip install ruff"),
        ("semgrep", "semgrep", ToolCategory.STATIC, False, "pip install semgrep"),
        ("trivy", "trivy", ToolCategory.STATIC, False, "brew install trivy"),
        ("grype", "grype", ToolCategory.STATIC, False, "brew install grype"),
        ("syft", "syft", ToolCategory.STATIC, False, "brew install syft"),
    ]

    def __init__(self) -> None:
        self.tools: list[ToolInfo] = []

    def check_tool(
        self, name: str, command: str, category: ToolCategory, required: bool, install_hint: str
    ) -> ToolInfo:
        """检查单个工具"""
        info = ToolInfo(
            name=name,
            command=command,
            category=category,
            required=required,
            install_hint=install_hint,
        )
        info.last_checked = datetime.now(UTC).isoformat()

        if command.startswith("python -c"):
            try:
                result = subprocess.run(
                    command, shell=True, capture_output=True, text=True, timeout=10
                )  # nosec B602 noqa: S602 — constructed version-check command (not user input)
                if result.returncode == 0:
                    info.status = ToolStatus.AVAILABLE
                    info.path = command
                else:
                    info.status = ToolStatus.MISSING
            except Exception:
                info.status = ToolStatus.UNAVAILABLE
            return info

        path = shutil.which(command)
        if path:
            info.status = ToolStatus.AVAILABLE
            info.path = path
            try:
                result = subprocess.run(
                    [command, "--version"], capture_output=True, text=True, timeout=5
                )
                if result.returncode == 0:
                    info.version = result.stdout.strip().split("\n")[0][:100]
                elif result.stderr:
                    info.version = result.stderr.strip().split("\n")[0][:100]
            except Exception:
                info.version = ""
        else:
            info.status = ToolStatus.MISSING

        return info

    def check_all(self) -> BootstrapResult:
        """检查所有核心工具"""
        self.tools = []
        for name, command, category, required, install_hint in self.CORE_TOOLS:
            info = self.check_tool(name, command, category, required, install_hint)
            self.tools.append(info)

        result = BootstrapResult(total_tools=len(self.tools))
        for t in self.tools:
            if t.status == ToolStatus.AVAILABLE:
                result.available += 1
            elif t.status == ToolStatus.MISSING:
                result.missing += 1
            elif t.status == ToolStatus.UNAVAILABLE:
                result.unavailable += 1
            else:
                result.unknown += 1

        return result

    def get_missing_required(self) -> list[ToolInfo]:
        """获取缺失的必需工具"""
        return [t for t in self.tools if t.status == ToolStatus.MISSING and t.required]

    def get_missing_optional(self) -> list[ToolInfo]:
        """获取缺失的可选工具"""
        return [t for t in self.tools if t.status == ToolStatus.MISSING and not t.required]

    def generate_install_script(self) -> str:
        """生成安装脚本"""
        missing = self.get_missing_required() + self.get_missing_optional()
        if not missing:
            return "# All tools available. No installation needed."

        lines = [
            "#!/bin/bash",
            "# Innora-Sentinel Toolchain Bootstrap",
            f"# Generated: {datetime.now(UTC).isoformat()}",
            "",
        ]
        for tool in missing:
            lines.append(
                f"# {tool.name} ({tool.category.value}) - {'required' if tool.required else 'optional'}"
            )
            if tool.install_hint:
                lines.append(tool.install_hint)
            lines.append("")
        return "\n".join(lines)

    def generate_report(self) -> dict:
        """生成工具状态报告"""
        if not self.tools:
            self.check_all()
        result = BootstrapResult(
            total_tools=len(self.tools),
            available=sum(1 for t in self.tools if t.status == ToolStatus.AVAILABLE),
            missing=sum(1 for t in self.tools if t.status == ToolStatus.MISSING),
            unavailable=sum(1 for t in self.tools if t.status == ToolStatus.UNAVAILABLE),
            unknown=sum(1 for t in self.tools if t.status == ToolStatus.UNKNOWN),
        )
        return {
            "total": result.total_tools,
            "available": result.available,
            "missing": result.missing,
            "unavailable": result.unavailable,
            "unknown": result.unknown,
            "health_pct": (
                round(result.available / result.total_tools * 100, 1)
                if result.total_tools > 0
                else 0
            ),
            "missing_required": [t.name for t in self.get_missing_required()],
            "missing_optional": [t.name for t in self.get_missing_optional()],
            "checked_at": result.checked_at,
            "tools": [
                {
                    "name": t.name,
                    "status": t.status.value,
                    "category": t.category.value,
                    "version": t.version,
                    "path": t.path,
                    "required": t.required,
                    "install_hint": t.install_hint,
                }
                for t in self.tools
            ],
        }

    def is_ready(self) -> bool:
        """检查是否所有必需工具都可用"""
        return len(self.get_missing_required()) == 0
