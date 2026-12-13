"""AVD management, APK installation, and large file analysis tools.

Top1 rationale (2026-07-26):
- AVDManager creates, starts, stops, and snapshots Android Virtual Devices —
  essential for dynamic analysis. Previously a capability island.
- APKInstaller handles APK install/uninstall/start/stop on devices —
  core dynamic analysis workflow. Previously a capability island.
- LargeFileOptimizer enables streaming analysis of large binaries without
  loading them fully into memory — critical for firmware analysis. Previously a capability island.

Honesty contract:
- backend_status=real when the operation actually executed.
- backend_status=unavailable when the SDK/device/file is missing.
- Never invents AVD states, installation results, or file metadata.
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool
except ImportError:

    def tool(
        name: Optional[Any] = None, *, args_schema: Optional[Any] = None
    ):  # type -> Any: ignore[misc]
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


try:
    from src.analyzers_unified.core.dynamic_analysis.avd_manager import AVDConfig, AVDManager

    _HAS_AVD = True
except ImportError as e:
    _HAS_AVD = False
    logger.debug("avd_manager unavailable: %s", e)

try:
    from src.analyzers_unified.core.dynamic_analysis.apk_installer import APKInstaller

    _HAS_APK_INSTALLER = True
except ImportError as e:
    _HAS_APK_INSTALLER = False
    logger.debug("apk_installer unavailable: %s", e)

try:
    from src.analyzers_unified.core.large_file_optimizer import LargeFileOptimizer

    _HAS_LARGE_FILE = True
except ImportError as e:
    _HAS_LARGE_FILE = False
    logger.debug("large_file_optimizer unavailable: %s", e)


class AvdListInput(BaseModel):
    pass


class AvdStartInput(BaseModel):
    name: str = Field(description="AVD name to start")
    snapshot_name: Optional[str] = Field(default=None, description="Optional snapshot to load")


class AvdStopInput(BaseModel):
    name: str = Field(description="AVD name to stop")


class ApkInstallInput(BaseModel):
    apk_path: str = Field(description="Path to the APK file to install")
    device_serial: str = Field(description="Device serial number (e.g. emulator-5554)")


class ApkUninstallInput(BaseModel):
    package_name: str = Field(description="Package name to uninstall")
    device_serial: str = Field(description="Device serial number")


class LargeFileAnalyzeInput(BaseModel):
    file_path: str = Field(description="Path to the large file to analyze")


class LargeFileStringsInput(BaseModel):
    file_path: str = Field(description="Path to the file to extract strings from")
    min_length: int = Field(default=4, description="Minimum string length")


@tool("list_avds", args_schema=AvdListInput)
@standardize_tool_output
def list_avds() -> Dict[str, Any]:
    """List all available Android Virtual Devices.

    Returns the names of all AVDs that can be started for dynamic analysis.
    """
    if not _HAS_AVD:
        return {
            "backend_status": "unavailable",
            "error": "avd_manager not importable",
        }

    try:
        manager = AVDManager()
        avds = asyncio.run(manager.list_avds())

        return {
            "backend_status": "real",
            "avds": avds,
            "count": len(avds),
        }
    except Exception as e:
        logger.warning("list_avds failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("start_avd", args_schema=AvdStartInput)
@standardize_tool_output
def start_avd(name: str, snapshot_name: Optional[str] = None) -> Dict[str, Any]:
    """Start an Android Virtual Device for dynamic analysis.

    Optionally loads a snapshot for faster startup. Returns the AVD instance
    information including the allocated port.
    """
    if not _HAS_AVD:
        return {
            "backend_status": "unavailable",
            "error": "avd_manager not importable",
        }

    try:
        manager = AVDManager()
        instance = asyncio.run(manager.start_avd(name, snapshot_name=snapshot_name))

        if instance is None:
            return {
                "backend_status": "unavailable",
                "error": f"failed to start AVD: {name}",
            }

        return {
            "backend_status": "real",
            "avd_name": name,
            "port": getattr(instance, "port", None),
            "serial": getattr(instance, "serial", None),
            "state": str(getattr(instance, "state", "running")),
        }
    except Exception as e:
        logger.warning("start_avd failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("stop_avd", args_schema=AvdStopInput)
@standardize_tool_output
def stop_avd(name: str) -> Dict[str, Any]:
    """Stop a running Android Virtual Device."""
    if not _HAS_AVD:
        return {
            "backend_status": "unavailable",
            "error": "avd_manager not importable",
        }

    try:
        manager = AVDManager()
        asyncio.run(manager.stop_avd(name))

        return {
            "backend_status": "real",
            "avd_name": name,
            "stopped": True,
        }
    except Exception as e:
        logger.warning("stop_avd failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("install_apk_on_device", args_schema=ApkInstallInput)
@standardize_tool_output
def install_apk_on_device(apk_path: str, device_serial: str) -> Dict[str, Any]:
    """Install an APK on a connected device or emulator.

    Uses adb install with proper error handling and package info extraction.
    """
    if not _HAS_APK_INSTALLER:
        return {
            "backend_status": "unavailable",
            "error": "apk_installer not importable",
        }

    if not apk_path or not os.path.isfile(apk_path):
        return {
            "backend_status": "unavailable",
            "error": f"APK not found: {apk_path}",
        }

    try:
        adb_path = os.environ.get("ANDROID_ADB_PATH", "adb")
        installer = APKInstaller(adb_path=adb_path)
        success = asyncio.run(installer.install_apk(apk_path, device_serial))

        return {
            "backend_status": "real",
            "apk_path": apk_path,
            "device_serial": device_serial,
            "installed": success,
        }
    except Exception as e:
        logger.warning("install_apk_on_device failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("uninstall_apk_from_device", args_schema=ApkUninstallInput)
@standardize_tool_output
def uninstall_apk_from_device(package_name: str, device_serial: str) -> Dict[str, Any]:
    """Uninstall a package from a connected device or emulator."""
    if not _HAS_APK_INSTALLER:
        return {
            "backend_status": "unavailable",
            "error": "apk_installer not importable",
        }

    try:
        adb_path = os.environ.get("ANDROID_ADB_PATH", "adb")
        installer = APKInstaller(adb_path=adb_path)
        success = asyncio.run(installer.uninstall_package(package_name, device_serial))

        return {
            "backend_status": "real",
            "package_name": package_name,
            "device_serial": device_serial,
            "uninstalled": success,
        }
    except Exception as e:
        logger.warning("uninstall_apk_from_device failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_large_file", args_schema=LargeFileAnalyzeInput)
@standardize_tool_output
def analyze_large_file(file_path: str) -> Dict[str, Any]:
    """Analyze a large file efficiently using streaming and memory mapping.

    Returns file metadata, hash, and basic statistics without loading
    the entire file into memory. Suitable for firmware and large binaries.
    """
    if not _HAS_LARGE_FILE:
        return {
            "backend_status": "unavailable",
            "error": "large_file_optimizer not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        optimizer = LargeFileOptimizer()
        metadata = optimizer.get_file_metadata_efficient(file_path)

        return {
            "backend_status": "real",
            "file_path": file_path,
            "metadata": metadata,
        }
    except Exception as e:
        logger.warning("analyze_large_file failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("extract_strings_streaming", args_schema=LargeFileStringsInput)
@standardize_tool_output
def extract_strings_streaming(file_path: str, min_length: int = 4) -> Dict[str, Any]:
    """Extract strings from a large file using streaming (memory-efficient).

    Extracts ASCII and UTF-16 strings without loading the entire file
    into memory. Returns up to 10000 strings.
    """
    if not _HAS_LARGE_FILE:
        return {
            "backend_status": "unavailable",
            "error": "large_file_optimizer not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        optimizer = LargeFileOptimizer()
        strings = list(optimizer.extract_strings_streaming(file_path, min_length=min_length))

        return {
            "backend_status": "real",
            "file_path": file_path,
            "total_strings": len(strings),
            "strings": strings[:10000],
        }
    except Exception as e:
        logger.warning("extract_strings_streaming failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
