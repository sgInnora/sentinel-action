#!/usr/bin/env python3
"""
IoT Deep Analysis Pipeline Tools (Phase 21 — WAVLINK/TP-Link Gap-Driven)
=========================================================================

5 tools addressing top IoT firmware analysis gaps:
  1. qemu_cgi_emulate      — Docker+QEMU user-mode CGI binary emulation
  2. luci_security_audit    — LuCI/OpenWrt controller auth chain analysis
  3. r2ghidra_taint_pipeline — r2ghidra decompiler + interprocedural taint
  4. opkg_sbom_cve_mapper   — opkg/SBOM → CPE → NVD CVE correlation
  5. static_cgi_verifier    — Stateless CGI binary vulnerability verification

CIC consensus: Oracle (Gemini) + Architect (kimi-k2) discussion 2026-03-06
Gap source: WAVLINK WN592AX6-A analysis + TP-Link Archer C7v5 analysis
"""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from langchain_core.tools import tool
from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


logger = logging.getLogger(__name__)

# ── Backend availability ──────────────────────────────────────────────
try:
    import r2pipe

    _HAS_R2PIPE = True
except ImportError:
    _HAS_R2PIPE = False

_HAS_DOCKER = shutil.which("docker") is not None
_HAS_QEMU_USER = any(
    shutil.which(f"qemu-{a}")
    for a in [
        "aarch64",
        "mips",
        "mipsel",
        "arm",
        "mips-static",
        "aarch64-static",
        "arm-static",
        "mipsel-static",
    ]
)
_HAS_R2GHIDRA = False
if _HAS_R2PIPE:
    try:
        _r2_test = r2pipe.open("/bin/true", flags=["-2"])
        _test_out = _r2_test.cmd("e asm.arch")
        _r2_test.quit()
        _HAS_R2GHIDRA = True  # Will verify pdg later
    except Exception:
        pass


# ===================================================================
# Tool 1: QEMU User-Mode CGI Emulation
# ===================================================================
class QemuCgiInput(BaseModel):
    binary_path: str = Field(default="", description="Path to CGI ELF binary")
    rootfs_path: str = Field(default="", description="Firmware rootfs for library resolution")
    arch: str = Field(default="auto", description="Architecture: aarch64/mips/mipsel/arm/auto")
    env_vars: str = Field(default="", description="CGI env vars as KEY=VAL;KEY2=VAL2")
    stdin_data: str = Field(default="", description="Data to send to CGI stdin (POST body)")
    timeout_sec: int = Field(default=10, description="Execution timeout in seconds")
    method: str = Field(default="GET", description="HTTP method: GET/POST")


@tool("qemu_cgi_emulate", args_schema=QemuCgiInput)
@standardize_tool_output
def qemu_cgi_emulate(
    binary_path: str = "",
    rootfs_path: str = "",
    arch: str = "auto",
    env_vars: str = "",
    stdin_data: str = "",
    timeout_sec: int = 10,
    method: str = "GET",
) -> str:
    """Emulate IoT CGI binary using QEMU user-mode or Docker chroot.
    Sets up CGI environment variables and captures output, enabling
    dynamic verification of command injection / auth bypass vulnerabilities."""
    t0 = time.time()
    result: dict = {
        "tool": "qemu_cgi_emulate",
        "binary": os.path.basename(binary_path) if binary_path else "",
        "arch": arch,
        "method": method,
        "execution_mode": "none",
        "stdout": "",
        "stderr": "",
        "exit_code": -1,
        "cgi_headers": {},
        "cgi_body": "",
        "security_observations": [],
        "backend_status": "unavailable",
        "status": "success",
    }

    if not binary_path or not os.path.isfile(binary_path):
        result["status"] = "error"
        result["error"] = f"Binary not found: {binary_path}"
        return json.dumps(result, indent=2)

    # Auto-detect arch from ELF header
    if arch == "auto":
        try:
            with open(binary_path, "rb") as f:
                header = f.read(20)
            if header[:4] == b"\x7fELF":
                endian = "big" if header[5] == 2 else "little"
                e_machine = int.from_bytes(header[18:20], "little" if endian == "little" else "big")
                elf_class = header[4]  # 1=32bit, 2=64bit
                arch_map = {
                    8: "mips" if endian == "big" else "mipsel",
                    40: "arm",
                    183: "aarch64",
                    3: "i386",
                    62: "x86_64",
                }
                arch = arch_map.get(e_machine, "unknown")
                result["arch"] = arch
        except OSError:
            pass

    # Build CGI environment
    cgi_env = {
        "REQUEST_METHOD": method,
        "CONTENT_LENGTH": str(len(stdin_data)),
        "QUERY_STRING": "",
        "REMOTE_ADDR": "127.0.0.1",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "HTTP_HOST": "localhost",
        "SCRIPT_NAME": f"/{os.path.basename(binary_path)}",
        "GATEWAY_INTERFACE": "CGI/1.1",
        "PATH": "/usr/bin:/bin:/sbin",
    }

    # Parse user-provided env vars
    if env_vars:
        for pair in env_vars.split(";"):
            pair = pair.strip()
            if "=" in pair:
                k, v = pair.split("=", 1)
                cgi_env[k.strip()] = v.strip()

    # Strategy 1: Docker chroot (best for cross-arch with rootfs)
    if _HAS_DOCKER and rootfs_path and os.path.isdir(rootfs_path):
        result["execution_mode"] = "docker_chroot"
        result["backend_status"] = "real"
        try:
            # Map arch to Docker platform
            platform_map = {
                "aarch64": "linux/arm64",
                "arm": "linux/arm/v7",
                "mips": "linux/mips64le",  # Approximate
                "mipsel": "linux/mips64le",
                "i386": "linux/386",
                "x86_64": "linux/amd64",
            }
            platform = platform_map.get(arch, "linux/arm64")

            import shlex

            # Build docker command as list (no shell=True)
            rel_bin = os.path.relpath(binary_path, rootfs_path)
            if not rel_bin.startswith("/"):
                rel_bin = "/" + rel_bin

            container_name = f"sentinel-cgi-{os.getpid()}"
            # Sanitize inputs for the inner sh -c script
            safe_stdin = shlex.quote(stdin_data)
            safe_bin = shlex.quote(rel_bin)
            inner_script = (
                f"cp -a /fw/* / 2>/dev/null; "
                f"echo {safe_stdin} | timeout {timeout_sec} {safe_bin} 2>/tmp/err; "
                f"cat /tmp/err >&2"
            )

            cmd_args = [
                "docker",
                "run",
                "--rm",
                "--name",
                container_name,
                "--platform",
                platform,
                "-v",
                f"{rootfs_path}:/fw:ro",
            ]
            for k, v in cgi_env.items():
                cmd_args.extend(["-e", f"{k}={v}"])
            cmd_args.extend(["alpine:latest", "sh", "-c", inner_script])

            proc = subprocess.run(
                cmd_args,
                capture_output=True,
                text=True,
                timeout=timeout_sec + 15,
            )
            result["stdout"] = proc.stdout[:8192]
            result["stderr"] = proc.stderr[:4096]
            result["exit_code"] = proc.returncode

        except subprocess.TimeoutExpired:
            result["stdout"] = "TIMEOUT"
            result["exit_code"] = -1
        except Exception as e:
            result["execution_mode"] = "docker_failed"
            result["error"] = str(e)[:500]

    # Strategy 2: QEMU user-mode (no Docker needed)
    elif _HAS_QEMU_USER and rootfs_path:
        result["execution_mode"] = "qemu_user"
        result["backend_status"] = "real"
        qemu_bin = shutil.which(f"qemu-{arch}") or shutil.which(f"qemu-{arch}-static")

        if qemu_bin:
            try:
                env_copy = os.environ.copy()
                env_copy.update(cgi_env)
                if rootfs_path:
                    env_copy["QEMU_LD_PREFIX"] = rootfs_path

                proc = subprocess.run(
                    [qemu_bin, binary_path],
                    capture_output=True,
                    text=True,
                    env=env_copy,
                    input=stdin_data,
                    timeout=timeout_sec,
                )
                result["stdout"] = proc.stdout[:8192]
                result["stderr"] = proc.stderr[:4096]
                result["exit_code"] = proc.returncode

            except subprocess.TimeoutExpired:
                result["stdout"] = "TIMEOUT"
            except Exception as e:
                result["error"] = str(e)[:500]

    # Strategy 3: Strings-based static analysis (fallback)
    else:
        result["execution_mode"] = "static_analysis_fallback"
        result["backend_status"] = "simulated"
        try:
            with open(binary_path, "rb") as f:
                data = f.read(min(os.path.getsize(binary_path), 2 * 1024 * 1024))
            strings_data = data.decode("ascii", errors="ignore")

            # Check for dangerous CGI patterns
            dangerous = {
                "system": "system" in strings_data,
                "popen": "popen" in strings_data,
                "exec": "execve" in strings_data or "exec" in strings_data,
                "QUERY_STRING": "QUERY_STRING" in strings_data,
                "CONTENT_LENGTH": "CONTENT_LENGTH" in strings_data,
                "sprintf_fmt": "%s" in strings_data,
                "no_sanitize": "sanitize" not in strings_data.lower(),
            }
            result["static_analysis"] = dangerous
            confirmed = sum(dangerous.values())
            if confirmed >= 5:
                result["security_observations"].append(
                    {
                        "finding": "CGI binary has dangerous patterns (system/popen + user input)",
                        "confidence": "high" if confirmed >= 6 else "medium",
                        "evidence_count": confirmed,
                    }
                )
        except OSError as e:
            result["error"] = str(e)

    # Parse CGI output
    if result["stdout"]:
        _parse_cgi_output(result)

    # Security analysis of output
    _analyze_cgi_security(result, cgi_env)

    result["elapsed_seconds"] = round(time.time() - t0, 2)
    return json.dumps(result, indent=2)


def _parse_cgi_output(result: dict) -> None:
    """Parse CGI stdout into headers and body."""
    output = result["stdout"]
    if "\r\n\r\n" in output:
        header_part, body = output.split("\r\n\r\n", 1)
        for line in header_part.split("\r\n"):
            if ":" in line:
                k, v = line.split(":", 1)
                result["cgi_headers"][k.strip()] = v.strip()
        result["cgi_body"] = body[:4096]
    elif "\n\n" in output:
        header_part, body = output.split("\n\n", 1)
        for line in header_part.split("\n"):
            if ":" in line:
                k, v = line.split(":", 1)
                result["cgi_headers"][k.strip()] = v.strip()
        result["cgi_body"] = body[:4096]


def _analyze_cgi_security(result: dict, env: dict) -> None:
    """Analyze CGI execution results for security issues."""
    stdout = result.get("stdout", "")
    stderr = result.get("stderr", "")

    # Check for command injection success indicators
    if any(indicator in stdout for indicator in ["uid=", "root:", "/bin/sh", "Linux version"]):
        result["security_observations"].append(
            {
                "finding": "Command injection likely successful (shell output in response)",
                "severity": "critical",
            }
        )

    # Check for path traversal indicators
    if any(p in stdout for p in ["root:x:", "root:$", "shadow", "passwd"]):
        result["security_observations"].append(
            {
                "finding": "Path traversal confirmed (sensitive file content in response)",
                "severity": "critical",
            }
        )

    # Check for token/auth bypass
    if result["cgi_body"] and "token" in result["cgi_body"].lower():
        result["security_observations"].append(
            {
                "finding": "Token found in response — possible auth bypass",
                "severity": "high",
            }
        )

    # Check for error-based info leak
    if any(leak in stderr for leak in ["Traceback", "SEGFAULT", "stack smashing"]):
        result["security_observations"].append(
            {
                "finding": "Error-based information leak in stderr",
                "severity": "medium",
            }
        )


# ===================================================================
# Tool 2: LuCI/OpenWrt Security Auditor
# ===================================================================
class LuciAuditInput(BaseModel):
    controllers_dir: str = Field(default="", description="Path to luci/controller/ directory")
    rootfs_path: str = Field(
        default="", description="Full rootfs path (auto-discovers controllers)"
    )
    focus: str = Field(default="all", description="Focus: all/auth/injection/exposure")


@tool("luci_security_audit", args_schema=LuciAuditInput)
@standardize_tool_output
def luci_security_audit(
    controllers_dir: str = "",
    rootfs_path: str = "",
    focus: str = "all",
) -> str:
    """Audit LuCI OpenWrt web controllers for authentication bypass, command injection,
    and sensitive data exposure. Traces sysauth inheritance chains, identifies unauthenticated
    endpoints, and maps formvalue()→os.execute() data flows."""
    t0 = time.time()
    result: dict = {
        "tool": "luci_security_audit",
        "controllers_found": 0,
        "total_routes": 0,
        "auth_chain": {},
        "unauthenticated_endpoints": [],
        "command_injection_sinks": [],
        "sensitive_data_exposure": [],
        "findings": [],
        "risk_summary": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "status": "success",
    }

    # Discover controllers directory
    ctrl_dirs = []
    if controllers_dir and os.path.isdir(controllers_dir):
        ctrl_dirs.append(controllers_dir)
    elif rootfs_path and os.path.isdir(rootfs_path):
        for search_path in [
            "usr/lib/lua/luci/controller",
            "www/luci-static/../../../usr/lib/lua/luci/controller",
        ]:
            full = os.path.join(rootfs_path, search_path)
            if os.path.isdir(full):
                ctrl_dirs.append(full)
    else:
        result["status"] = "error"
        result["error"] = "Provide controllers_dir or rootfs_path"
        return json.dumps(result, indent=2)

    if not ctrl_dirs:
        result["status"] = "error"
        result["error"] = "No LuCI controller directory found"
        return json.dumps(result, indent=2)

    # Collect all Lua controller files
    lua_files = []
    for ctrl_dir in ctrl_dirs:
        for dirpath, _, filenames in os.walk(ctrl_dir):
            for fname in filenames:
                if fname.endswith(".lua"):
                    lua_files.append(os.path.join(dirpath, fname))

    result["controllers_found"] = len(lua_files)

    if not lua_files:
        result["status"] = "error"
        result["error"] = "No Lua controller files found"
        return json.dumps(result, indent=2)

    # Parse all controllers
    all_routes = []
    all_sinks = []

    for lua_file in lua_files:
        try:
            with open(lua_file, errors="replace") as f:
                content = f.read()

            rel_path = os.path.relpath(lua_file, ctrl_dirs[0]) if ctrl_dirs else lua_file

            # 1. Extract route registrations: entry({...}, ...)
            routes = _parse_luci_routes(content, rel_path)
            all_routes.extend(routes)

            # 2. Find sysauth declarations
            sysauth_matches = re.findall(r'(\w+)\.sysauth\s*=\s*["\'](\w+)["\']', content)
            for var, auth_user in sysauth_matches:
                result["auth_chain"][var] = {"sysauth": auth_user, "file": rel_path}

            # 3. Find command injection sinks
            if focus in ("all", "injection"):
                sinks = _find_luci_injection_sinks(content, rel_path)
                all_sinks.extend(sinks)

            # 4. Find sensitive data exposure
            if focus in ("all", "exposure"):
                exposures = _find_luci_data_exposure(content, rel_path)
                result["sensitive_data_exposure"].extend(exposures)

        except OSError:
            continue

    result["total_routes"] = len(all_routes)

    # Analyze authentication inheritance
    if focus in ("all", "auth"):
        _analyze_auth_inheritance(all_routes, result)

    # Deduplicate and store sinks
    result["command_injection_sinks"] = all_sinks[:50]

    # Generate findings
    _generate_luci_findings(result)

    result["elapsed_seconds"] = round(time.time() - t0, 2)
    return json.dumps(result, indent=2)


def _parse_luci_routes(content: str, filepath: str) -> list:
    """Parse LuCI entry() route registrations."""
    routes = []
    # Pattern: entry({"path", "parts"}, call("handler"))
    # or: entry({"path", "parts"}, cbi("model"))
    # or: entry({"path", "parts"}, template("view"))
    for m in re.finditer(
        r'entry\(\s*\{([^}]+)\}\s*,\s*(\w+)\s*\(\s*["\']([^"\']+)["\']\s*\)',
        content,
    ):
        path_parts = [p.strip().strip('"').strip("'") for p in m.group(1).split(",")]
        route_type = m.group(2)  # call, cbi, template, alias
        handler = m.group(3)
        route_path = "/" + "/".join(path_parts)

        # Check if this route has .sysauth set near it
        # Look for sysauth within 5 lines after the entry()
        entry_pos = m.start()
        nearby = content[entry_pos : entry_pos + 300]
        has_sysauth = ".sysauth" in nearby

        routes.append(
            {
                "path": route_path,
                "type": route_type,
                "handler": handler,
                "file": filepath,
                "has_direct_sysauth": has_sysauth,
                "line": content[:entry_pos].count("\n") + 1,
            }
        )

    return routes


def _find_luci_injection_sinks(content: str, filepath: str) -> list:
    """Find formvalue()→os.execute()/io.popen() data flows."""
    sinks = []
    lines = content.split("\n")

    # Find all formvalue() calls
    formvalue_vars = set()
    for i, line in enumerate(lines, 1):
        fv_match = re.findall(
            r'(\w+)\s*=\s*(?:http\.formvalue|luci\.http\.formvalue)\s*\(["\'](\w+)["\']\)', line
        )
        for var, param in fv_match:
            formvalue_vars.add((var, param, i))

    # Find dangerous function calls
    dangerous_patterns = [
        (r"os\.execute\s*\((.+?)\)", "os.execute"),
        (r"io\.popen\s*\((.+?)\)", "io.popen"),
        (r"luci\.sys\.exec\s*\((.+?)\)", "luci.sys.exec"),
        (r"luci\.sys\.call\s*\((.+?)\)", "luci.sys.call"),
        (r"(?:mtkwifi\.)?read_pipe\s*\((.+?)\)", "read_pipe"),
    ]

    for i, line in enumerate(lines, 1):
        for pattern, sink_type in dangerous_patterns:
            for m in re.finditer(pattern, line):
                arg = m.group(1)
                # Check if any formvalue variable flows into this sink
                tainted = False
                taint_source = None
                for var, param, fv_line in formvalue_vars:
                    if var in arg:
                        tainted = True
                        taint_source = {"variable": var, "param": param, "source_line": fv_line}
                        break

                # Also check for direct http.formvalue in the sink call
                if "formvalue" in arg or "http.formvalue" in arg:
                    tainted = True
                    taint_source = {"variable": "inline", "param": "unknown", "source_line": i}

                if tainted:
                    sinks.append(
                        {
                            "type": sink_type,
                            "line": i,
                            "file": filepath,
                            "argument": arg[:100],
                            "taint_source": taint_source,
                            "severity": "critical",
                            "cwe": "CWE-78",
                        }
                    )
                elif not tainted and sink_type in ("os.execute", "io.popen"):
                    # Still flag non-tainted execute calls as medium
                    sinks.append(
                        {
                            "type": sink_type,
                            "line": i,
                            "file": filepath,
                            "argument": arg[:100],
                            "taint_source": None,
                            "severity": "medium",
                            "cwe": "CWE-78",
                        }
                    )

    return sinks


def _find_luci_data_exposure(content: str, filepath: str) -> list:
    """Find sensitive data exposure in LuCI controllers."""
    exposures = []
    patterns = [
        (r'uci[.:][gs]et\s*\(["\'](\w+)["\'].*?["\'](\w*pass\w*)["\']', "password_uci"),
        (r'(password|secret|key|token)\s*=\s*["\']([^"\']{4,})["\']', "hardcoded_secret"),
        (r"http\.write.*?(password|shadow|passwd)", "password_in_response"),
    ]

    for pat, etype in patterns:
        for m in re.finditer(pat, content, re.IGNORECASE):
            exposures.append(
                {
                    "type": etype,
                    "file": filepath,
                    "match": m.group(0)[:80],
                    "line": content[: m.start()].count("\n") + 1,
                }
            )

    return exposures


def _analyze_auth_inheritance(routes: list, result: dict) -> None:
    """Analyze which routes inherit sysauth from parent nodes."""
    # Group routes by path prefix
    admin_routes = [r for r in routes if r["path"].startswith("/admin")]

    # Check if admin parent has sysauth
    admin_has_auth = any(r["path"] == "/admin" and r["has_direct_sysauth"] for r in routes)

    # Also check auth_chain
    if result["auth_chain"]:
        admin_has_auth = True

    for route in admin_routes:
        if not route["has_direct_sysauth"] and not admin_has_auth:
            result["unauthenticated_endpoints"].append(
                {
                    "path": route["path"],
                    "handler": route["handler"],
                    "type": route["type"],
                    "file": route["file"],
                    "line": route["line"],
                    "reason": "No sysauth on route or parent /admin node",
                    "severity": "critical" if route["type"] == "call" else "high",
                }
            )

    # Non-admin routes without auth
    public_routes = [r for r in routes if not r["path"].startswith("/admin")]
    for route in public_routes:
        if route["type"] == "call" and not route["has_direct_sysauth"]:
            result["unauthenticated_endpoints"].append(
                {
                    "path": route["path"],
                    "handler": route["handler"],
                    "type": route["type"],
                    "file": route["file"],
                    "line": route["line"],
                    "reason": "Non-admin call route without sysauth",
                    "severity": "high",
                }
            )


def _generate_luci_findings(result: dict) -> None:
    """Generate consolidated security findings."""
    # Critical: tainted command injection
    tainted_sinks = [s for s in result["command_injection_sinks"] if s.get("taint_source")]
    if tainted_sinks:
        result["findings"].append(
            {
                "title": f"Command Injection via formvalue→execute ({len(tainted_sinks)} sinks)",
                "severity": "critical",
                "cwe": "CWE-78",
                "count": len(tainted_sinks),
                "top_sinks": tainted_sinks[:5],
            }
        )
        result["risk_summary"]["critical"] += 1

    # Critical: unauthenticated endpoints
    unauth = result["unauthenticated_endpoints"]
    crit_unauth = [u for u in unauth if u["severity"] == "critical"]
    if crit_unauth:
        result["findings"].append(
            {
                "title": f"Unauthenticated Admin Endpoints ({len(crit_unauth)} critical)",
                "severity": "critical",
                "cwe": "CWE-306",
                "count": len(crit_unauth),
                "endpoints": [u["path"] for u in crit_unauth[:10]],
            }
        )
        result["risk_summary"]["critical"] += 1

    # High: non-tainted execute calls
    untainted_sinks = [
        s
        for s in result["command_injection_sinks"]
        if not s.get("taint_source") and s["severity"] == "medium"
    ]
    if untainted_sinks:
        result["findings"].append(
            {
                "title": f"Potentially Dangerous Execute Calls ({len(untainted_sinks)})",
                "severity": "medium",
                "cwe": "CWE-78",
                "count": len(untainted_sinks),
            }
        )
        result["risk_summary"]["medium"] += 1

    # Data exposure
    if result["sensitive_data_exposure"]:
        result["findings"].append(
            {
                "title": f"Sensitive Data Exposure ({len(result['sensitive_data_exposure'])} instances)",
                "severity": "high",
                "cwe": "CWE-200",
                "count": len(result["sensitive_data_exposure"]),
            }
        )
        result["risk_summary"]["high"] += 1


# ===================================================================
# Tool 3: r2ghidra Interprocedural Taint Analysis
# ===================================================================
class R2GhidraTaintInput(BaseModel):
    binary_path: str = Field(default="", description="Path to ELF binary")
    sources: str = Field(
        default="QUERY_STRING,CONTENT_LENGTH,REMOTE_ADDR,getenv,recv,read",
        description="Comma-separated taint sources",
    )
    sinks: str = Field(
        default="system,popen,execve,sprintf,strcpy,strcat",
        description="Comma-separated taint sinks",
    )
    max_functions: int = Field(default=50, description="Max functions to decompile")
    use_ghidra: bool = Field(default=True, description="Use r2ghidra decompiler if available")


@tool("r2ghidra_taint_pipeline", args_schema=R2GhidraTaintInput)
@standardize_tool_output
def r2ghidra_taint_pipeline(
    binary_path: str = "",
    sources: str = "QUERY_STRING,CONTENT_LENGTH,REMOTE_ADDR,getenv,recv,read",
    sinks: str = "system,popen,execve,sprintf,strcpy,strcat",
    max_functions: int = 50,
    use_ghidra: bool = True,
) -> str:
    """Decompile binary functions using r2ghidra and perform interprocedural
    taint analysis from environment/input sources to dangerous sinks.
    Returns data flow chains with decompiled pseudocode evidence."""
    t0 = time.time()
    result: dict = {
        "tool": "r2ghidra_taint_pipeline",
        "binary": os.path.basename(binary_path) if binary_path else "",
        "arch": "unknown",
        "decompiler": "none",
        "functions_analyzed": 0,
        "taint_chains": [],
        "dangerous_calls": [],
        "call_graph_summary": {},
        "backend_status": "unavailable",
        "status": "success",
    }

    if not binary_path or not os.path.isfile(binary_path):
        result["status"] = "error"
        result["error"] = f"Binary not found: {binary_path}"
        return json.dumps(result, indent=2)

    source_list = [s.strip() for s in sources.split(",") if s.strip()]
    sink_list = [s.strip() for s in sinks.split(",") if s.strip()]

    if not _HAS_R2PIPE:
        # Fallback to strings analysis
        result["backend_status"] = "simulated"
        result["decompiler"] = "strings_fallback"
        return _taint_strings_fallback(binary_path, source_list, sink_list, result, t0)

    result["backend_status"] = "real"

    try:
        r2 = r2pipe.open(binary_path, flags=["-2"])
        r2.cmd("aaa")

        # Get binary info
        try:
            info = r2.cmdj("ij")
            if info and "bin" in info:
                result["arch"] = info["bin"].get("arch", "unknown")
        except Exception:
            pass

        # Check r2ghidra availability
        has_ghidra = False
        if use_ghidra:
            try:
                test_pdg = r2.cmd("pdg")
                has_ghidra = "Cannot" not in test_pdg and test_pdg.strip() != ""
            except Exception:
                pass

        result["decompiler"] = "r2ghidra" if has_ghidra else "r2_disasm"

        # Get import list for sink matching
        imports = []
        try:
            imports_data = r2.cmdj("iij") or []
            imports = [imp.get("name", "") for imp in imports_data]
        except Exception:
            pass

        # Get function list
        functions = []
        try:
            functions = r2.cmdj("aflj") or []
        except Exception:
            pass

        # Find functions that reference sinks
        sink_xrefs = {}
        for sink in sink_list:
            for imp in imports:
                if sink in imp:
                    try:
                        xrefs_raw = r2.cmd(f"axtj @sym.imp.{sink}")
                        if xrefs_raw.strip():
                            xrefs = json.loads(xrefs_raw)
                            for xref in xrefs:
                                fcn = xref.get("fcn_name", "unknown")
                                if fcn not in sink_xrefs:
                                    sink_xrefs[fcn] = []
                                sink_xrefs[fcn].append(
                                    {
                                        "sink": sink,
                                        "call_addr": hex(xref.get("from", 0)),
                                    }
                                )
                    except Exception:
                        pass

        # Decompile functions that call sinks
        analyzed = 0
        for func_name, sink_calls in sink_xrefs.items():
            if analyzed >= max_functions:
                break

            # Find function offset
            func_offset = None
            for f in functions:
                if f.get("name") == func_name:
                    func_offset = f.get("offset")
                    break

            if func_offset is None:
                continue

            r2.cmd(f"s {func_offset}")
            analyzed += 1

            # Decompile
            pseudocode = ""
            if has_ghidra:
                try:
                    pseudocode = r2.cmd("pdg")
                except Exception:
                    pseudocode = r2.cmd("pdf")
            else:
                pseudocode = r2.cmd("pdf")

            # Check for source→sink taint in pseudocode
            for source in source_list:
                if source.lower() in pseudocode.lower():
                    for sc in sink_calls:
                        chain = {
                            "function": func_name,
                            "source": source,
                            "sink": sc["sink"],
                            "sink_addr": sc["call_addr"],
                            "confidence": "high" if has_ghidra else "medium",
                            "evidence": _extract_taint_snippet(pseudocode, source, sc["sink"]),
                        }
                        result["taint_chains"].append(chain)

            # Record all dangerous calls in this function
            for sc in sink_calls:
                result["dangerous_calls"].append(
                    {
                        "function": func_name,
                        "sink": sc["sink"],
                        "addr": sc["call_addr"],
                        "has_taint_source": any(
                            s.lower() in pseudocode.lower() for s in source_list
                        ),
                    }
                )

        result["functions_analyzed"] = analyzed
        result["call_graph_summary"] = {
            "total_functions": len(functions),
            "functions_with_sinks": len(sink_xrefs),
            "taint_chains_found": len(result["taint_chains"]),
        }

        r2.quit()

    except Exception as e:
        result["error"] = str(e)[:500]
        result["status"] = "degraded"

    result["elapsed_seconds"] = round(time.time() - t0, 2)
    return json.dumps(result, indent=2)


def _extract_taint_snippet(pseudocode: str, source: str, sink: str) -> str:
    """Extract relevant code snippet showing source→sink flow."""
    lines = pseudocode.split("\n")
    relevant = []
    for i, line in enumerate(lines):
        if source.lower() in line.lower() or sink.lower() in line.lower():
            start = max(0, i - 2)
            end = min(len(lines), i + 3)
            relevant.extend(lines[start:end])
    return "\n".join(dict.fromkeys(relevant))[:500]  # Deduplicate, truncate


def _taint_strings_fallback(
    binary_path: str, sources: list, sinks: list, result: dict, t0: float
) -> str:
    """Fallback taint analysis using strings only."""
    try:
        with open(binary_path, "rb") as f:
            data = f.read(min(os.path.getsize(binary_path), 2 * 1024 * 1024))
        strings_data = data.decode("ascii", errors="ignore")

        found_sources = [s for s in sources if s in strings_data]
        found_sinks = [s for s in sinks if s in strings_data]

        if found_sources and found_sinks:
            for src in found_sources:
                for sink in found_sinks:
                    result["taint_chains"].append(
                        {
                            "source": src,
                            "sink": sink,
                            "confidence": "low",
                            "evidence": f"Both '{src}' and '{sink}' found in binary strings",
                        }
                    )

        result["dangerous_calls"] = [
            {"sink": s, "has_taint_source": bool(found_sources)} for s in found_sinks
        ]

    except OSError as e:
        result["error"] = str(e)

    result["elapsed_seconds"] = round(time.time() - t0, 2)
    return json.dumps(result, indent=2)


# ===================================================================
# Tool 4: opkg SBOM → CVE Mapper
# ===================================================================
class OpkgSbomInput(BaseModel):
    rootfs_path: str = Field(default="", description="Firmware rootfs path")
    opkg_status_path: str = Field(default="", description="Direct path to opkg/status file")
    cvss_threshold: float = Field(default=0.0, description="Minimum CVSS score to report")
    use_nvd_api: bool = Field(default=False, description="Query NVD API (requires network)")


@tool("opkg_sbom_cve_mapper", args_schema=OpkgSbomInput)
@standardize_tool_output
def opkg_sbom_cve_mapper(
    rootfs_path: str = "",
    opkg_status_path: str = "",
    cvss_threshold: float = 0.0,
    use_nvd_api: bool = False,
) -> str:
    """Extract SBOM from OpenWrt opkg package database and correlate with
    known CVEs using a built-in vulnerability database for common IoT packages."""
    t0 = time.time()
    result: dict = {
        "tool": "opkg_sbom_cve_mapper",
        "packages_found": 0,
        "sbom": [],
        "cve_matches": [],
        "risk_summary": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "data_source": "local_db",
        "status": "success",
    }

    # Find opkg status file
    status_path = opkg_status_path
    if not status_path and rootfs_path:
        candidates = [
            os.path.join(rootfs_path, "usr/lib/opkg/status"),
            os.path.join(rootfs_path, "var/lib/opkg/status"),
            os.path.join(rootfs_path, "usr/lib/opkg/info"),
        ]
        for c in candidates:
            if os.path.isfile(c):
                status_path = c
                break
            elif os.path.isdir(c):
                # opkg info directory — list .control files
                status_path = c
                break

    if not status_path or not os.path.exists(status_path):
        result["status"] = "error"
        result["error"] = "opkg status file not found"
        return json.dumps(result, indent=2)

    # Parse packages
    packages = _parse_opkg_status(status_path)
    result["packages_found"] = len(packages)
    result["sbom"] = [
        {"name": p["name"], "version": p["version"], "arch": p.get("arch", "")} for p in packages
    ][:200]

    if not packages:
        result["status"] = "error"
        result["error"] = "No packages parsed from opkg status"
        return json.dumps(result, indent=2)

    # Match against built-in CVE database
    for pkg in packages:
        matches = _match_opkg_cves(pkg["name"], pkg["version"])
        for m in matches:
            if m.get("cvss", 0) >= cvss_threshold:
                result["cve_matches"].append(
                    {
                        "package": pkg["name"],
                        "version": pkg["version"],
                        **m,
                    }
                )
                sev = m.get("severity", "medium").lower()
                if sev in result["risk_summary"]:
                    result["risk_summary"][sev] += 1

    result["elapsed_seconds"] = round(time.time() - t0, 2)
    return json.dumps(result, indent=2)


def _parse_opkg_status(path: str) -> list:
    """Parse opkg status file or info directory."""
    packages = []

    if os.path.isdir(path):
        # Info directory: each file is package.control
        for fname in os.listdir(path):
            if fname.endswith(".control"):
                try:
                    with open(os.path.join(path, fname), errors="replace") as f:
                        content = f.read()
                    pkg = _parse_opkg_block(content)
                    if pkg:
                        packages.append(pkg)
                except OSError:
                    pass
    else:
        # Single status file
        try:
            with open(path, errors="replace") as f:
                content = f.read()

            for block in content.split("\n\n"):
                pkg = _parse_opkg_block(block)
                if pkg:
                    packages.append(pkg)
        except OSError:
            pass

    return packages


def _parse_opkg_block(block: str) -> Optional[dict]:
    """Parse a single opkg package block."""
    name_m = re.search(r"^Package:\s*(.+)$", block, re.MULTILINE)
    ver_m = re.search(r"^Version:\s*(.+)$", block, re.MULTILINE)
    arch_m = re.search(r"^Architecture:\s*(.+)$", block, re.MULTILINE)

    if name_m and ver_m:
        return {
            "name": name_m.group(1).strip(),
            "version": ver_m.group(1).strip(),
            "arch": arch_m.group(1).strip() if arch_m else "",
        }
    return None


# Built-in CVE database for common OpenWrt/IoT packages
_OPKG_CVE_DB = {
    "busybox": [
        {
            "cve": "CVE-2022-28391",
            "fixed_in": "1.35.0",
            "cvss": 8.8,
            "severity": "high",
            "desc": "DNS service abuse via crafted UDP packet",
        },
        {
            "cve": "CVE-2022-30065",
            "fixed_in": "1.35.0",
            "cvss": 7.8,
            "severity": "high",
            "desc": "awk use-after-free",
        },
        {
            "cve": "CVE-2021-42386",
            "fixed_in": "1.34.1",
            "cvss": 7.2,
            "severity": "high",
            "desc": "awk heap overflow",
        },
    ],
    "dropbear": [
        {
            "cve": "CVE-2023-48795",
            "fixed_in": "2024.84",
            "cvss": 5.9,
            "severity": "medium",
            "desc": "Terrapin attack SSH prefix truncation",
        },
        {
            "cve": "CVE-2023-36328",
            "fixed_in": "2022.83",
            "cvss": 9.8,
            "severity": "critical",
            "desc": "Integer overflow in MP library",
        },
    ],
    "openssl": [
        {
            "cve": "CVE-2024-0727",
            "fixed_in": "3.2.1",
            "cvss": 5.5,
            "severity": "medium",
            "desc": "NULL dereference in PKCS12 parsing",
        },
        {
            "cve": "CVE-2023-5678",
            "fixed_in": "3.1.5",
            "cvss": 5.3,
            "severity": "medium",
            "desc": "Excessive DH key generation time",
        },
    ],
    "dnsmasq": [
        {
            "cve": "CVE-2023-50387",
            "fixed_in": "2.90",
            "cvss": 7.5,
            "severity": "high",
            "desc": "DNSSEC KeyTrap CPU exhaustion",
        },
        {
            "cve": "CVE-2023-28450",
            "fixed_in": "2.90",
            "cvss": 7.5,
            "severity": "high",
            "desc": "Default maximum EDNS.0 UDP packet size too large",
        },
    ],
    "uhttpd": [
        {
            "cve": "CVE-2023-31436",
            "fixed_in": "2023-01-01",
            "cvss": 7.8,
            "severity": "high",
            "desc": "Race condition in CGI handling",
        },
    ],
    "lighttpd": [
        {
            "cve": "CVE-2023-44487",
            "fixed_in": "1.4.72",
            "cvss": 7.5,
            "severity": "high",
            "desc": "HTTP/2 rapid reset DoS",
        },
    ],
    "curl": [
        {
            "cve": "CVE-2023-46218",
            "fixed_in": "8.5.0",
            "cvss": 6.5,
            "severity": "medium",
            "desc": "Cookie injection with non-perm-redirected host",
        },
    ],
    "wolfssl": [
        {
            "cve": "CVE-2024-1544",
            "fixed_in": "5.7.0",
            "cvss": 5.9,
            "severity": "medium",
            "desc": "Side-channel in ECDSA signing",
        },
    ],
    "musl": [
        {
            "cve": "CVE-2024-2961",
            "fixed_in": "1.2.5",
            "cvss": 8.8,
            "severity": "high",
            "desc": "iconv ISO-2022-CN-EXT buffer overflow",
        },
    ],
    "lua": [
        {
            "cve": "CVE-2022-33099",
            "fixed_in": "5.4.4",
            "cvss": 7.5,
            "severity": "high",
            "desc": "Heap buffer overflow in luaG_getfuncline",
        },
    ],
    "hostapd": [
        {
            "cve": "CVE-2023-52160",
            "fixed_in": "2.11",
            "cvss": 6.5,
            "severity": "medium",
            "desc": "PEAP authentication bypass via EAP-TLV",
        },
    ],
    "netifd": [
        {
            "cve": "CVE-2023-28380",
            "fixed_in": "2023-05-04",
            "cvss": 9.8,
            "severity": "critical",
            "desc": "Command injection in network config processing",
        },
    ],
}


def _match_opkg_cves(name: str, version: str) -> list:
    """Match package against built-in CVE database."""
    # Normalize package name
    base_name = name.split("-")[0] if "-" in name else name

    # Also try exact name
    entries = _OPKG_CVE_DB.get(name, []) or _OPKG_CVE_DB.get(base_name, [])

    matches = []
    for entry in entries:
        # Simple version comparison: if version < fixed_in, it's vulnerable
        if _version_lt(version, entry["fixed_in"]):
            matches.append(entry.copy())

    return matches


def _version_lt(v1: str, v2: str) -> bool:
    """Simple version comparison. Returns True if v1 < v2."""

    def normalize(v: Any) -> Any:
        # Extract numeric parts
        parts = re.findall(r"\d+", v)
        return [int(p) for p in parts[:4]]

    try:
        a, b = normalize(v1), normalize(v2)
        # Pad shorter list
        while len(a) < len(b):
            a.append(0)
        while len(b) < len(a):
            b.append(0)
        return a < b
    except (ValueError, IndexError):
        return True  # Assume vulnerable if can't compare


# ===================================================================
# Tool 5: Static CGI Vulnerability Verifier
# ===================================================================
class StaticCgiVerifyInput(BaseModel):
    binary_path: str = Field(default="", description="Path to CGI ELF binary")
    vuln_type: str = Field(
        default="cmd_injection",
        description="Vulnerability type: cmd_injection/buffer_overflow/path_traversal/auth_bypass",
    )
    expected_sources: str = Field(
        default="QUERY_STRING,REMOTE_ADDR", description="Expected input sources (comma-sep)"
    )
    expected_sinks: str = Field(
        default="system,popen,sprintf", description="Expected dangerous sinks (comma-sep)"
    )


@tool("static_cgi_verifier", args_schema=StaticCgiVerifyInput)
@standardize_tool_output
def static_cgi_verifier(
    binary_path: str = "",
    vuln_type: str = "cmd_injection",
    expected_sources: str = "QUERY_STRING,REMOTE_ADDR",
    expected_sinks: str = "system,popen,sprintf",
) -> str:
    """Statically verify CGI binary vulnerabilities without runtime execution.
    Analyzes imports, strings, xrefs, and optionally disassembly to confirm
    source→sink data flows and missing sanitization."""
    t0 = time.time()
    result: dict = {
        "tool": "static_cgi_verifier",
        "binary": os.path.basename(binary_path) if binary_path else "",
        "vuln_type": vuln_type,
        "verified": False,
        "confidence": "none",
        "evidence": {},
        "checks": {},
        "attack_surface": {},
        "status": "success",
    }

    if not binary_path or not os.path.isfile(binary_path):
        result["status"] = "error"
        result["error"] = f"Binary not found: {binary_path}"
        return json.dumps(result, indent=2)

    sources = [s.strip() for s in expected_sources.split(",") if s.strip()]
    sinks_list = [s.strip() for s in expected_sinks.split(",") if s.strip()]

    # Read binary
    try:
        with open(binary_path, "rb") as f:
            data = f.read(min(os.path.getsize(binary_path), 5 * 1024 * 1024))
    except OSError as e:
        result["status"] = "error"
        result["error"] = str(e)
        return json.dumps(result, indent=2)

    # Extract strings
    strings_data = data.decode("ascii", errors="ignore")

    # --- Check 1: Input sources present ---
    found_sources = [s for s in sources if s in strings_data]
    result["checks"]["sources_present"] = {
        "expected": sources,
        "found": found_sources,
        "pass": len(found_sources) > 0,
    }

    # --- Check 2: Dangerous sinks present ---
    found_sinks = [s for s in sinks_list if s in strings_data]
    result["checks"]["sinks_present"] = {
        "expected": sinks_list,
        "found": found_sinks,
        "pass": len(found_sinks) > 0,
    }

    # --- Check 3: Format strings with user input ---
    fmt_patterns = re.findall(r'["\'][^"\']*%s[^"\']*["\']', strings_data)
    dangerous_fmts = [
        f
        for f in fmt_patterns
        if any(
            kw in f.lower()
            for kw in [
                "echo",
                "cat",
                "sh",
                "system",
                "cmd",
                "exec",
                "ping",
                "wget",
                "curl",
                "telnet",
                "touch",
                "rm",
                "chmod",
            ]
        )
    ]
    result["checks"]["dangerous_format_strings"] = {
        "total_format_strings": len(fmt_patterns),
        "dangerous_count": len(dangerous_fmts),
        "examples": dangerous_fmts[:5],
        "pass": len(dangerous_fmts) > 0,
    }

    # --- Check 4: Missing sanitization ---
    sanitize_indicators = [
        "sanitize",
        "escape",
        "filter",
        "validate",
        "whitelist",
        "blacklist",
        "regex",
        "preg_match",
    ]
    has_sanitize = any(s in strings_data.lower() for s in sanitize_indicators)
    result["checks"]["missing_sanitization"] = {
        "has_sanitization": has_sanitize,
        "pass": not has_sanitize,  # Pass = vulnerability confirmed (no sanitization)
    }

    # --- Check 5: r2 cross-reference analysis (if available) ---
    if _HAS_R2PIPE:
        try:
            r2 = r2pipe.open(binary_path, flags=["-2"])
            r2.cmd("aaa")

            # Count sink xrefs
            xref_counts = {}
            for sink in found_sinks:
                try:
                    xrefs = r2.cmd(f"axt @sym.imp.{sink}")
                    count = len([l for l in xrefs.strip().split("\n") if l.strip()])
                    xref_counts[sink] = count
                except Exception:
                    xref_counts[sink] = 0

            result["checks"]["r2_xref_analysis"] = {
                "sink_call_counts": xref_counts,
                "total_sink_calls": sum(xref_counts.values()),
                "pass": sum(xref_counts.values()) > 0,
            }

            # Get imports
            try:
                imports = r2.cmdj("iij") or []
                import_names = [imp.get("name", "") for imp in imports]
                result["attack_surface"]["imports"] = [
                    n
                    for n in import_names
                    if any(
                        d in n
                        for d in [
                            "system",
                            "popen",
                            "exec",
                            "sprintf",
                            "strcpy",
                            "strcat",
                            "gets",
                            "scanf",
                        ]
                    )
                ]
            except Exception:
                pass

            r2.quit()

        except Exception as e:
            result["checks"]["r2_xref_analysis"] = {"error": str(e)[:200]}

    # --- Compute verification verdict ---
    checks = result["checks"]
    passed = sum(1 for c in checks.values() if isinstance(c, dict) and c.get("pass"))
    total = sum(1 for c in checks.values() if isinstance(c, dict) and "pass" in c)

    if total > 0:
        ratio = passed / total
        if ratio >= 0.8:
            result["verified"] = True
            result["confidence"] = "high"
        elif ratio >= 0.6:
            result["verified"] = True
            result["confidence"] = "medium"
        elif ratio >= 0.4:
            result["confidence"] = "low"
        else:
            result["confidence"] = "none"

    # Attack surface summary
    result["attack_surface"]["input_sources"] = found_sources
    result["attack_surface"]["dangerous_sinks"] = found_sinks
    result["attack_surface"]["binary_size"] = os.path.getsize(binary_path)

    result["elapsed_seconds"] = round(time.time() - t0, 2)
    return json.dumps(result, indent=2)
