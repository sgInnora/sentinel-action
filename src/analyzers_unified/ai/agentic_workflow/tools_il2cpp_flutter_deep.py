#!/usr/bin/env python3
"""
Il2Cpp / Flutter / Unity Deep Analysis Tools
=============================================
- dump_il2cpp_metadata: Il2CppDumper包装 — dump C# class/method names from Unity APK
- dump_flutter_dart_snapshot: blutter/reFlutter包装 — Dart AOT snapshot反汇编
"""

import logging
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)
from src.utils.safe_extract import safe_extract_member


logger = logging.getLogger(__name__)

from src.analyzers_unified.ai.agentic_workflow.tool_compat import tool


def _project_root() -> str:
    return os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))


def _resolve_il2cpp_dumper_command(
    il2cpp_dumper_path: Optional[str],
) -> tuple[Optional[List[str]], Optional[str]]:
    """Resolve Il2CppDumper executable, .NET DLL, or bundled directory."""
    dotnet = shutil.which("dotnet")
    candidates: List[str] = []

    if il2cpp_dumper_path:
        candidates.append(os.path.expanduser(il2cpp_dumper_path))

    candidates.extend(
        [
            shutil.which("Il2CppDumper") or "",
            shutil.which("il2cppdumper") or "",
            os.path.expanduser("~/.dotnet/tools/Il2CppDumper"),
            "/usr/local/bin/Il2CppDumper",
            os.path.join(_project_root(), "tools", "il2cppdumper"),
        ]
    )

    expanded: List[str] = []
    for candidate in candidates:
        if not candidate:
            continue
        if os.path.isdir(candidate):
            expanded.extend(
                [
                    os.path.join(candidate, "Il2CppDumper"),
                    os.path.join(candidate, "Il2CppDumper.dll"),
                    os.path.join(candidate, "Il2CppDumper.exe"),
                ]
            )
        else:
            expanded.append(candidate)

    seen: set[str] = set()
    for candidate in expanded:
        if candidate in seen or not os.path.isfile(candidate):
            continue
        seen.add(candidate)
        lower = candidate.lower()
        if lower.endswith(".dll"):
            if dotnet:
                return [dotnet, candidate], candidate
            continue
        if lower.endswith(".exe") and dotnet:
            dll_sibling = os.path.join(os.path.dirname(candidate), "Il2CppDumper.dll")
            if os.path.isfile(dll_sibling):
                return [dotnet, dll_sibling], dll_sibling
        if os.access(candidate, os.X_OK):
            return [candidate], candidate

    return None, None


def _resolve_blutter_command(
    blutter_path: Optional[str] = None,
) -> tuple[Optional[List[str]], Optional[str]]:
    """Resolve blutter (PATH executable or blutter.py script run via python3)."""
    candidates: List[str] = []
    if blutter_path:
        candidates.append(os.path.expanduser(blutter_path))
    candidates.extend(
        [
            shutil.which("blutter") or "",
            os.path.expanduser("~/Documents/code/tools/blutter/blutter.py"),
            os.path.join(_project_root(), "tools", "blutter", "blutter.py"),
        ]
    )
    py = shutil.which("python3") or sys.executable
    for candidate in candidates:
        if not candidate or not os.path.isfile(candidate):
            continue
        if candidate.endswith(".py"):
            return [py, candidate], candidate
        if os.access(candidate, os.X_OK):
            return [candidate], candidate
    return None, None


def _read_il2cpp_metadata_header(meta_path: str) -> Dict[str, Any]:
    """Read the stable global-metadata.dat header without parsing private data."""
    try:
        with open(meta_path, "rb") as f:
            header = f.read(8)
        if len(header) < 8:
            return {"metadata_header_error": "metadata header shorter than 8 bytes"}
        magic = struct.unpack("<I", header[0:4])[0]
        version = struct.unpack("<i", header[4:8])[0]
        return {
            "metadata_magic": hex(magic),
            "metadata_version": version,
            "is_valid_metadata": magic == 0xFAB11BAF,
        }
    except Exception as exc:
        return {"metadata_header_error": str(exc)[:200]}


class DumpIl2CppInput(BaseModel):
    apk_path: str = Field(description="APK文件路径")
    output_dir: Optional[str] = Field(default=None, description="输出目录 (默认临时目录)")
    il2cpp_dumper_path: Optional[str] = Field(
        default=None, description="Il2CppDumper可执行文件路径"
    )


@tool("dump_il2cpp_metadata", args_schema=DumpIl2CppInput)
@standardize_tool_output
def dump_il2cpp_metadata(
    apk_path: str,
    output_dir: Optional[str] = None,
    il2cpp_dumper_path: Optional[str] = None,
) -> Dict[str, Any]:
    """从Unity APK提取il2cpp元数据 — dump C#类名/方法名/字段信息。"""
    if not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    lib_il2cpp = None
    metadata_file = None
    framework_info: Dict[str, Any] = {}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entries = zf.namelist()

            for entry in entries:
                if entry.endswith("libil2cpp.so"):
                    lib_il2cpp = entry
                    framework_info["libil2cpp_path"] = entry
                    info = zf.getinfo(entry)
                    framework_info["libil2cpp_size_mb"] = round(info.file_size / 1024 / 1024, 1)
                elif entry.endswith("global-metadata.dat"):
                    metadata_file = entry
                    info = zf.getinfo(entry)
                    framework_info["metadata_size_mb"] = round(info.file_size / 1024 / 1024, 1)

            if not lib_il2cpp or not metadata_file:
                missing = []
                if not lib_il2cpp:
                    missing.append("libil2cpp.so")
                if not metadata_file:
                    missing.append("global-metadata.dat")
                return {
                    "error": f"Not a Unity il2cpp APK — missing: {', '.join(missing)}",
                    "is_unity": False,
                }

            framework_info["is_unity"] = True
            framework_info["is_il2cpp"] = True

            out = output_dir or tempfile.mkdtemp(prefix="il2cpp_dump_")
            os.makedirs(out, exist_ok=True)

            lib_path = os.path.join(out, "libil2cpp.so")
            meta_path = os.path.join(out, "global-metadata.dat")
            safe_extract_member(zf, lib_il2cpp, out)
            safe_extract_member(zf, metadata_file, out)

            extracted_lib = os.path.join(out, lib_il2cpp)
            extracted_meta = os.path.join(out, metadata_file)
            if extracted_lib != lib_path:
                shutil.move(extracted_lib, lib_path)
            if extracted_meta != meta_path:
                shutil.move(extracted_meta, meta_path)
            framework_info.update(_read_il2cpp_metadata_header(meta_path))

    except zipfile.BadZipFile:
        return {"error": "Invalid APK (bad zip)"}

    dumper_cmd, dumper_path = _resolve_il2cpp_dumper_command(il2cpp_dumper_path)

    dump_result: Dict[str, Any] = {"framework": framework_info}

    if dumper_cmd:
        try:
            cmd = [*dumper_cmd, lib_path, meta_path, out]
            run_env = os.environ.copy()
            if os.path.basename(dumper_cmd[0]) == "dotnet":
                run_env.setdefault("DOTNET_ROLL_FORWARD", "Major")
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=120,
                env=run_env,
                stdin=subprocess.DEVNULL,
            )
            dump_result["dumper_path"] = dumper_path
            dump_result["dumper_command"] = " ".join(cmd[:2]) if len(cmd) > 4 else cmd[0]
            if os.path.basename(dumper_cmd[0]) == "dotnet":
                dump_result["dotnet_roll_forward"] = run_env.get("DOTNET_ROLL_FORWARD")
            dump_result["dumper_exit_code"] = result.returncode
            dump_result["dumper_stdout"] = result.stdout[:2000]
            dump_result["dumper_stderr"] = result.stderr[:500]
            dump_result.update(_read_il2cpp_metadata_header(meta_path))

            dump_cs = os.path.join(out, "dump.cs")
            if os.path.isfile(dump_cs):
                with open(dump_cs) as f:
                    content = f.read()

                classes = re.findall(r"public class (\S+)", content)
                methods = re.findall(
                    r"(?:public|private|protected|internal)\s+\S+\s+(\w+)\(", content
                )

                dump_result["dump_cs_path"] = dump_cs
                dump_result["dump_cs_size_kb"] = round(os.path.getsize(dump_cs) / 1024, 1)
                dump_result["total_classes"] = len(classes)
                dump_result["total_methods"] = len(methods)
                dump_result["sample_classes"] = classes[:30]
                dump_result["sample_methods"] = methods[:30]

                crypto_classes = [
                    c
                    for c in classes
                    if any(
                        k in c.lower()
                        for k in [
                            "crypto",
                            "cipher",
                            "aes",
                            "rsa",
                            "encrypt",
                            "decrypt",
                            "hash",
                            "hmac",
                        ]
                    )
                ]
                network_classes = [
                    c
                    for c in classes
                    if any(
                        k in c.lower()
                        for k in ["http", "network", "socket", "api", "request", "response", "url"]
                    )
                ]
                auth_classes = [
                    c
                    for c in classes
                    if any(
                        k in c.lower()
                        for k in ["auth", "login", "token", "session", "credential", "password"]
                    )
                ]

                dump_result["security_relevant"] = {
                    "crypto_classes": crypto_classes[:20],
                    "network_classes": network_classes[:20],
                    "auth_classes": auth_classes[:20],
                }

                # Il2CppDumper finishes ALL stages, then calls Console.ReadKey()
                # ("Press any key to exit"); under a non-interactive console that
                # throws InvalidOperationException -> exit 134 (SIGABRT) AFTER every
                # artifact is fully written. Treat that known post-dump abort as
                # success (exit code recorded as a warning), not partial. Any OTHER
                # non-zero exit stays partial (could mean a truncated dump).
                stdout_text = result.stdout or ""
                stderr_text = result.stderr or ""
                dump_complete = "Press any key to exit" in stdout_text or (
                    os.path.isfile(os.path.join(out, "il2cpp.h"))
                    and os.path.isfile(os.path.join(out, "script.json"))
                )
                readkey_abort = (
                    result.returncode != 0
                    and dump_complete
                    and dump_result.get("total_classes", 0) > 0
                    and (
                        "ReadKey" in stderr_text
                        or "Cannot read keys" in stderr_text
                        or "console input has been redirected" in stderr_text
                    )
                )
                dump_result["dumper_success"] = result.returncode == 0 or readkey_abort
                if result.returncode == 0:
                    dump_result["dumper_status"] = "artifact_generated"
                elif readkey_abort:
                    dump_result["dumper_status"] = "artifact_generated_readkey_abort"
                    dump_result["dumper_exit_warning"] = (
                        f"Il2CppDumper exited {result.returncode} on the post-dump "
                        "'Press any key to exit' Console.ReadKey() under a non-interactive "
                        "console; all artifacts were written before the abort (harmless)."
                    )
                else:
                    dump_result["status"] = "partial"
                    dump_result["message"] = (
                        "Il2CppDumper produced dump.cs but exited non-zero; "
                        "artifact is usable but execution status is partial."
                    )
                    dump_result["dumper_status"] = "artifact_generated_exit_nonzero"
                    dump_result["partial_reason"] = f"Il2CppDumper exit code {result.returncode}"
            else:
                dump_result["error"] = "Il2CppDumper ran but dump.cs not produced"
                dump_result["dumper_status"] = "no_dump_artifact"

        except subprocess.TimeoutExpired:
            dump_result["error"] = "Il2CppDumper timed out (120s)"
        except FileNotFoundError:
            dump_result["error"] = f"Il2CppDumper not found at: {dumper_path}"
    else:
        dump_result["dumper_available"] = False
        dump_result["manual_analysis"] = {
            "lib_path": lib_path,
            "metadata_path": meta_path,
            "instruction": "Install Il2CppDumper: dotnet tool install -g Il2CppDumper",
        }

        dump_result.update(_read_il2cpp_metadata_header(meta_path))

    ArtifactRegistry.register(
        "il2cpp_dump",
        dump_result,
    )

    return dump_result


class DumpFlutterDartInput(BaseModel):
    apk_path: str = Field(description="APK文件路径")
    output_dir: Optional[str] = Field(default=None, description="输出目录")


@tool("dump_flutter_dart_snapshot", args_schema=DumpFlutterDartInput)
@standardize_tool_output
def dump_flutter_dart_snapshot(
    apk_path: str,
    output_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """从Flutter APK提取Dart AOT snapshot并反汇编 — 使用blutter或reFlutter。"""
    if not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    flutter_info: Dict[str, Any] = {}
    libflutter = None
    libapp = None
    snapshot_files: List[str] = []

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entries = zf.namelist()

            for entry in entries:
                basename = os.path.basename(entry)
                if basename == "libflutter.so":
                    libflutter = entry
                    info = zf.getinfo(entry)
                    flutter_info["libflutter_size_mb"] = round(info.file_size / 1024 / 1024, 1)
                elif basename == "libapp.so":
                    libapp = entry
                    info = zf.getinfo(entry)
                    flutter_info["libapp_size_mb"] = round(info.file_size / 1024 / 1024, 1)
                elif "snapshot" in basename.lower() or basename.endswith(".bin"):
                    snapshot_files.append(entry)

            if not libflutter:
                return {"error": "Not a Flutter APK — libflutter.so not found", "is_flutter": False}

            flutter_info["is_flutter"] = True
            flutter_info["has_libapp"] = libapp is not None
            flutter_info["snapshot_files"] = snapshot_files[:10]

            out = output_dir or tempfile.mkdtemp(prefix="flutter_dump_")
            os.makedirs(out, exist_ok=True)

            if libapp:
                libapp_path = os.path.join(out, "libapp.so")
                safe_extract_member(zf, libapp, out)
                extracted = os.path.join(out, libapp)
                if extracted != libapp_path:
                    shutil.move(extracted, libapp_path)
                flutter_info["libapp_extracted"] = libapp_path

            libflutter_path = os.path.join(out, "libflutter.so")
            zf.extract(libflutter, out)
            extracted = os.path.join(out, libflutter)
            if extracted != libflutter_path:
                shutil.move(extracted, libflutter_path)

    except zipfile.BadZipFile:
        return {"error": "Invalid APK (bad zip)"}

    blutter_cmd, blutter_path = _resolve_blutter_command()
    reflutter = shutil.which("reflutter")

    analysis_result: Dict[str, Any] = {"framework": flutter_info}

    if blutter_cmd and libapp:
        # blutter.py takes the lib DIRECTORY (libapp.so + libflutter.so) + an
        # output dir. It auto-detects the Dart version from libflutter.so and
        # reuses/builds a matching dartvm. First build for a new Dart version is
        # slow; subsequent dumps are fast — hence the generous timeout.
        blutter_out = os.path.join(out, "blutter_out")
        try:
            cmd = [*blutter_cmd, out, blutter_out]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
            analysis_result["blutter_path"] = blutter_path
            analysis_result["blutter_exit_code"] = result.returncode
            analysis_result["blutter_stdout"] = result.stdout[-2000:]
            if result.returncode != 0:
                analysis_result["blutter_stderr"] = result.stderr[-1000:]

            asm_dir = os.path.join(blutter_out, "asm")
            pp_file = os.path.join(blutter_out, "pp.txt")
            frida_js = os.path.join(blutter_out, "blutter_frida.js")

            if os.path.isdir(asm_dir):
                asm_files = [f for f in os.listdir(asm_dir) if f.endswith(".dart")]
                analysis_result["asm_files_count"] = len(asm_files)
                analysis_result["asm_dir"] = asm_dir
                # Aggregate Dart class names from the disassembly ("class NAME ...").
                try:
                    cls = subprocess.run(
                        ["grep", "-rhoE", r"^class [A-Za-z0-9_$]+", asm_dir],
                        capture_output=True,
                        text=True,
                        timeout=120,
                    )
                    classes = sorted(
                        {
                            ln.split(None, 1)[1]
                            for ln in cls.stdout.splitlines()
                            if len(ln.split(None, 1)) == 2
                        }
                    )
                    analysis_result["total_dart_classes"] = len(classes)
                    analysis_result["dart_classes"] = classes[:40]
                except (subprocess.TimeoutExpired, OSError):
                    pass

            if os.path.isfile(pp_file):
                analysis_result["pool_size_kb"] = round(os.path.getsize(pp_file) / 1024, 1)
                # Dart package names survive obfuscation in the object pool.
                try:
                    pk = subprocess.run(
                        ["grep", "-hoE", r"package:[A-Za-z0-9_]+/", pp_file],
                        capture_output=True,
                        text=True,
                        timeout=120,
                    )
                    packages = sorted({p.rstrip("/") for p in pk.stdout.splitlines()})
                    analysis_result["dart_packages"] = packages
                    analysis_result["total_dart_packages"] = len(packages)
                    analysis_result["security_relevant"] = {
                        "packages": [
                            p
                            for p in packages
                            if any(
                                k in p.lower()
                                for k in [
                                    "wallet",
                                    "proxy",
                                    "crypto",
                                    "encrypt",
                                    "http",
                                    "dio",
                                    "auth",
                                    "secure",
                                    "pay",
                                    "sign",
                                    "key",
                                    "socket",
                                ]
                            )
                        ],
                    }
                except (subprocess.TimeoutExpired, OSError):
                    pass

            if os.path.isfile(frida_js):
                analysis_result["frida_script"] = frida_js

            analysis_result["blutter_outdir"] = blutter_out
            if result.returncode == 0 and os.path.isfile(pp_file):
                analysis_result["analysis_status"] = "blutter_full"
            else:
                analysis_result["status"] = "partial"
                analysis_result["analysis_status"] = "blutter_incomplete"

        except subprocess.TimeoutExpired:
            analysis_result["blutter_error"] = "blutter timed out (900s)"
            analysis_result["status"] = "partial"
        except FileNotFoundError:
            analysis_result["blutter_error"] = "blutter not found"
            analysis_result["status"] = "partial"
    else:
        analysis_result["status"] = "partial"
        analysis_result["message"] = (
            "Flutter libs extracted, but blutter/reFlutter is unavailable; "
            "returned strings fallback only."
        )
        analysis_result["tools_available"] = {
            "blutter": blutter_cmd is not None,
            "reflutter": reflutter is not None,
        }
        analysis_result["analysis_status"] = "strings_fallback"
        analysis_result["fallback_mode"] = "strings"
        analysis_result["blocker"] = "blutter/reFlutter not available"
        if not blutter_cmd:
            analysis_result["install_instruction"] = "pip install blutter  # or build from source"

        if libapp:
            try:
                libapp_path = os.path.join(out, "libapp.so")
                result = subprocess.run(
                    ["strings", "-n", "10", libapp_path],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                strings_out = result.stdout
                dart_strings = [
                    s
                    for s in strings_out.split("\n")
                    if any(
                        k in s for k in ["dart:", "package:", "flutter/", "http", "encrypt", "auth"]
                    )
                ]
                analysis_result["dart_strings_sample"] = dart_strings[:50]
                analysis_result["total_dart_strings"] = len(dart_strings)
            except Exception:
                pass

    ArtifactRegistry.register(
        "flutter_dart_dump",
        analysis_result,
    )

    return analysis_result
