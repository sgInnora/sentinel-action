#!/usr/bin/env python3

"""
原生工具管理器
从MobSF抽取工具管理功能，实现原生集成
"""

import logging
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional


class NativeToolManager:
    """原生工具管理器"""

    def __init__(self, config: Dict[str, Any] = None) -> None:
        """初始化工具管理器"""
        self.logger = logging.getLogger(__name__)
        self.config = config or {}
        self.tools_dir = Path(__file__).parent.parent.parent / "tools"
        self.tools_dir.mkdir(exist_ok=True)

        # 工具路径缓存
        self._tool_paths = {}

    def find_aapt(self, tool_name: str = "aapt") -> Optional[str]:
        """查找AAPT工具 - 从MobSF移植"""
        if tool_name in self._tool_paths:
            return self._tool_paths[tool_name]

        # 检查系统PATH
        tool_path = shutil.which(tool_name)
        if tool_path:
            self._tool_paths[tool_name] = tool_path
            return tool_path

        # 检查常见Android SDK位置
        home_dir = Path.home()
        sdk_paths = [
            home_dir / "Library" / "Android" / "sdk",  # macOS
            home_dir / "Android" / "Sdk",  # Linux
            home_dir / "AppData" / "Local" / "Android" / "Sdk",  # Windows
        ]

        for sdk_path in sdk_paths:
            build_tools_path = sdk_path / "build-tools"
            if build_tools_path.exists():
                for version in sorted(build_tools_path.iterdir(), reverse=True):
                    tool_path = version / tool_name
                    if tool_path.exists():
                        self._tool_paths[tool_name] = str(tool_path)
                        return str(tool_path)

        return None

    def find_apktool(self) -> Optional[str]:
        """查找apktool工具"""
        if "apktool" in self._tool_paths:
            return self._tool_paths["apktool"]

        # 检查系统PATH
        tool_path = shutil.which("apktool")
        if tool_path:
            self._tool_paths["apktool"] = tool_path
            return tool_path

        # 检查bundled apktool
        bundled_apktool = self.tools_dir / "apktool.jar"
        if bundled_apktool.exists():
            # 需要java运行
            java_path = self.find_java()
            if java_path:
                tool_cmd = f"{java_path} -jar {bundled_apktool}"
                self._tool_paths["apktool"] = tool_cmd
                return tool_cmd

        return None

    def find_jadx(self) -> Optional[str]:
        """查找jadx工具"""
        if "jadx" in self._tool_paths:
            return self._tool_paths["jadx"]

        # 检查系统PATH
        tool_path = shutil.which("jadx")
        if tool_path:
            self._tool_paths["jadx"] = tool_path
            return tool_path

        # 检查常见安装位置
        possible_paths = [
            "/usr/local/bin/jadx",
            "/opt/jadx/bin/jadx",
            str(Path.home() / "jadx" / "bin" / "jadx"),
        ]

        for path in possible_paths:
            if Path(path).exists():
                self._tool_paths["jadx"] = path
                return path

        return None

    def find_java(self) -> Optional[str]:
        """查找Java工具"""
        if "java" in self._tool_paths:
            return self._tool_paths["java"]

        # 检查系统PATH
        java_path = shutil.which("java")
        if java_path:
            self._tool_paths["java"] = java_path
            return java_path

        # 检查JAVA_HOME
        java_home = os.environ.get("JAVA_HOME")
        if java_home:
            java_bin = Path(java_home) / "bin" / "java"
            if java_bin.exists():
                self._tool_paths["java"] = str(java_bin)
                return str(java_bin)

        return None

    def execute_command(self, cmd: List[str], timeout: int = 300) -> Dict[str, Any]:
        """执行命令并返回结果"""
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout, check=False
            )

            return {
                "success": result.returncode == 0,
                "returncode": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "command": " ".join(cmd),
            }
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "returncode": -1,
                "stdout": "",
                "stderr": f"Command timed out after {timeout} seconds",
                "command": " ".join(cmd),
            }
        except Exception as e:
            return {
                "success": False,
                "returncode": -1,
                "stdout": "",
                "stderr": str(e),
                "command": " ".join(cmd),
            }

    def validate_tools(self) -> Dict[str, bool]:
        """验证工具可用性"""
        tools_status = {}

        # 检查AAPT
        aapt_path = self.find_aapt("aapt")
        aapt2_path = self.find_aapt("aapt2")
        tools_status["aapt"] = aapt_path is not None
        tools_status["aapt2"] = aapt2_path is not None

        # 检查apktool
        apktool_path = self.find_apktool()
        tools_status["apktool"] = apktool_path is not None

        # 检查jadx
        jadx_path = self.find_jadx()
        tools_status["jadx"] = jadx_path is not None

        # 检查java
        java_path = self.find_java()
        tools_status["java"] = java_path is not None

        # 检查strings命令
        strings_path = shutil.which("strings")
        tools_status["strings"] = strings_path is not None

        return tools_status

    def get_tool_info(self) -> Dict[str, Any]:
        """获取工具信息"""
        info = {
            "platform": platform.system(),
            "architecture": platform.machine(),
            "tools_directory": str(self.tools_dir),
            "tools": {},
        }

        tools_status = self.validate_tools()

        for tool, available in tools_status.items():
            if available:
                if tool in ["aapt", "aapt2"]:
                    path = self.find_aapt(tool)
                elif tool == "apktool":
                    path = self.find_apktool()
                elif tool == "jadx":
                    path = self.find_jadx()
                elif tool == "java":
                    path = self.find_java()
                else:
                    path = shutil.which(tool)

                info["tools"][tool] = {
                    "available": True,
                    "path": path,
                    "version": self._get_tool_version(tool, path),
                }
            else:
                info["tools"][tool] = {"available": False, "path": None, "version": None}

        return info

    def _get_tool_version(self, tool: str, path: str) -> Optional[str]:
        """获取工具版本"""
        try:
            if tool == "aapt":
                result = self.execute_command([path, "version"], timeout=10)
                if result["success"]:
                    return result["stdout"].strip()
            elif tool == "aapt2":
                result = self.execute_command([path, "version"], timeout=10)
                if result["success"]:
                    return result["stdout"].strip()
            elif tool == "java":
                result = self.execute_command([path, "-version"], timeout=10)
                if result["success"] or result["stderr"]:
                    # Java版本信息通常在stderr中
                    output = result["stderr"] or result["stdout"]
                    if "version" in output:
                        return output.split("\n")[0].strip()
            elif tool == "jadx":
                result = self.execute_command([path, "--version"], timeout=10)
                if result["success"]:
                    return result["stdout"].strip()

        except Exception as e:
            self.logger.warning(f"Failed to get version for {tool}: {e}")

        return None

    def install_required_tools(self) -> Dict[str, Any]:
        """安装必需的工具（如果可能）"""
        install_results = {}

        # 检查工具状态
        tools_status = self.validate_tools()

        # 如果缺少关键工具，提供安装指导
        missing_tools = [tool for tool, available in tools_status.items() if not available]

        if missing_tools:
            install_results["missing_tools"] = missing_tools
            install_results["install_instructions"] = self._get_install_instructions(missing_tools)
        else:
            install_results["message"] = "All required tools are available"

        return install_results

    def _get_install_instructions(self, missing_tools: List[str]) -> Dict[str, str]:
        """获取工具安装指导"""
        instructions = {}
        system = platform.system()

        for tool in missing_tools:
            if tool in ["aapt", "aapt2"]:
                if system == "Darwin":  # macOS
                    instructions[tool] = "Install Android SDK: brew install --cask android-sdk"
                elif system == "Linux":
                    instructions[tool] = (
                        "Install Android SDK or use package manager: sudo apt-get install aapt"
                    )
                else:  # Windows
                    instructions[tool] = (
                        "Download and install Android SDK from developer.android.com"
                    )

            elif tool == "jadx":
                if system == "Darwin":
                    instructions[tool] = "Install via Homebrew: brew install jadx"
                elif system == "Linux":
                    instructions[tool] = (
                        "Download from GitHub: https://github.com/skylot/jadx/releases"
                    )
                else:
                    instructions[tool] = (
                        "Download from GitHub: https://github.com/skylot/jadx/releases"
                    )

            elif tool == "java":
                if system == "Darwin":
                    instructions[tool] = "Install via Homebrew: brew install openjdk"
                elif system == "Linux":
                    instructions[tool] = (
                        "Install via package manager: sudo apt-get install openjdk-11-jdk"
                    )
                else:
                    instructions[tool] = "Download from Oracle or OpenJDK website"

            elif tool == "strings":
                if system == "Darwin":
                    instructions[tool] = (
                        "Usually available by default, or install via Xcode Command Line Tools"
                    )
                elif system == "Linux":
                    instructions[tool] = (
                        "Install via package manager: sudo apt-get install binutils"
                    )
                else:
                    instructions[tool] = "Install MSYS2 or Git Bash"

        return instructions


# 全局工具管理器实例
tool_manager = NativeToolManager()

# 别名兼容性
ToolManager = NativeToolManager
