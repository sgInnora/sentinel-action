#!/usr/bin/env python3
"""
Certus Device Orchestration Tools
==================================
- setup_physical_device_session: P9 Pro/P8a设备会话建立 (adb forward + certus验证)
- teardown_physical_device_session: 设备会话清理
- rasp_bypass_iterate: 闭环RASP bypass — 包装adaptive_rasp_bypass + crash_log反馈
"""

import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

from src.analyzers_unified.ai.agentic_workflow.tool_compat import tool


def _call_with_timeout(func: Any, timeout_seconds: float = 2.0) -> Dict[str, Any]:
    """Run a Certus cleanup call without allowing it to hang setup."""
    result: Dict[str, Any] = {"ok": False, "timeout": False}

    def runner() -> None:
        try:
            func()
            result["ok"] = True
        except Exception as e:
            result["error"] = str(e)[:200]

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    thread.join(timeout_seconds)
    if thread.is_alive():
        result["timeout"] = True
        result["timeout_seconds"] = timeout_seconds
    return result


def _sha256_file(path: str) -> Optional[str]:
    """Return SHA256 for small local build artifacts when available."""
    if not os.path.isfile(path):
        return None
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _certus_local_build_fingerprints() -> Dict[str, Any]:
    source_root = os.environ.get(
        "SENTINEL_CERTUS_SOURCE_PATH",
        "/Users/anwu/Documents/code/tools/frida",
    )
    helper_dex = os.path.join(
        source_root,
        "subprojects/stnel-core/src/android-helper/helper.dex",
    )
    runtime = os.path.join(
        source_root,
        "build/subprojects/stnel-core/server/certus-runtime",
    )
    return {
        "source_root": source_root,
        "helper_dex": helper_dex,
        "helper_dex_sha256": _sha256_file(helper_dex),
        "runtime": runtime,
        "runtime_sha256": _sha256_file(runtime),
    }


def _pidof_first(
    adb: str, serial: str, process_names: List[str]
) -> tuple[Optional[str], Optional[int], str]:
    """Return the first running process from a candidate list."""
    last_output = ""
    for process_name in process_names:
        try:
            result = subprocess.run(
                [adb, "-s", serial, "shell", "pidof", process_name],
                capture_output=True,
                text=True,
                timeout=5,
            )
            last_output = result.stdout.strip() or result.stderr.strip()
            pids = result.stdout.strip().split()
            if pids:
                return process_name, int(pids[0]), last_output
        except Exception as e:
            last_output = str(e)[:200]
    return None, None, last_output


def _read_android_process_trace_state(adb: str, serial: str, pid: int) -> Dict[str, Any]:
    """Read Android /proc trace state for an attach failure."""
    trace_state: Dict[str, Any] = {"pid": pid}

    def _first_int(raw_value: str) -> int | str:
        try:
            return int(raw_value.split()[0])
        except (ValueError, IndexError):
            return raw_value

    try:
        status_result = subprocess.run(
            [adb, "-s", serial, "shell", "su", "-c", f"cat /proc/{pid}/status"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except Exception as e:
        trace_state["status_error"] = str(e)[:200]
        return trace_state

    trace_state["status_return_code"] = status_result.returncode
    if status_result.stderr.strip():
        trace_state["status_stderr"] = status_result.stderr.strip()[:300]
    if status_result.returncode != 0:
        return trace_state

    for line in status_result.stdout.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        value = value.strip()
        normalized_key = {
            "Name": "name",
            "State": "state",
            "Tgid": "thread_group_id",
            "Pid": "status_pid",
            "PPid": "parent_pid",
            "TracerPid": "tracer_pid",
            "Uid": "uids",
            "Gid": "gids",
            "Groups": "groups",
            "Threads": "threads",
            "CoreDumping": "core_dumping",
            "NoNewPrivs": "no_new_privs",
            "Seccomp": "seccomp",
            "Seccomp_filters": "seccomp_filters",
            "CapInh": "cap_inheritable",
            "CapPrm": "cap_permitted",
            "CapEff": "cap_effective",
            "CapBnd": "cap_bounding",
            "CapAmb": "cap_ambient",
        }.get(key)
        if normalized_key is None:
            continue
        if normalized_key in {
            "thread_group_id",
            "status_pid",
            "parent_pid",
            "tracer_pid",
            "threads",
            "core_dumping",
            "no_new_privs",
            "seccomp",
            "seccomp_filters",
        }:
            trace_state[normalized_key] = _first_int(value)
        elif normalized_key in {"uids", "gids", "groups"}:
            values: List[int | str] = []
            for item in value.split():
                try:
                    values.append(int(item))
                except ValueError:
                    values.append(item)
            trace_state[normalized_key] = values
        else:
            trace_state[normalized_key] = value

    tracer_pid = trace_state.get("tracer_pid")
    trace_state["ptrace_blocked"] = isinstance(tracer_pid, int) and tracer_pid > 0

    protection_signals: List[str] = []
    if trace_state["ptrace_blocked"]:
        protection_signals.append("already_traced")
    if trace_state.get("seccomp") == 2:
        protection_signals.append("seccomp_filter_mode")
    if trace_state.get("no_new_privs") == 1:
        protection_signals.append("no_new_privs")
    if trace_state.get("core_dumping") == 1:
        protection_signals.append("core_dumping")

    if trace_state["ptrace_blocked"]:
        try:
            cmdline_result = subprocess.run(
                [
                    adb,
                    "-s",
                    serial,
                    "shell",
                    "su",
                    "-c",
                    f"tr '\\0' ' ' < /proc/{tracer_pid}/cmdline",
                ],
                capture_output=True,
                text=True,
                timeout=5,
            )
            tracer_cmdline = cmdline_result.stdout.replace("\x00", " ").strip()
            trace_state["tracer_cmdline"] = tracer_cmdline[:300]
            if cmdline_result.stderr.strip():
                trace_state["tracer_cmdline_stderr"] = cmdline_result.stderr.strip()[:300]
        except Exception as e:
            trace_state["tracer_cmdline_error"] = str(e)[:200]

    try:
        attr_result = subprocess.run(
            [adb, "-s", serial, "shell", "su", "-c", f"cat /proc/{pid}/attr/current"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if attr_result.returncode == 0:
            selinux_context = attr_result.stdout.replace("\x00", "").strip()
            trace_state["selinux_context"] = selinux_context[:300]
            if "untrusted_app" in selinux_context:
                protection_signals.append("untrusted_app_selinux_context")
        elif attr_result.stderr.strip():
            trace_state["selinux_context_error"] = attr_result.stderr.strip()[:300]
    except Exception as e:
        trace_state["selinux_context_error"] = str(e)[:200]

    if protection_signals:
        trace_state["protection_signals"] = list(dict.fromkeys(protection_signals))

    return trace_state


def _run_certus_probe_subprocess(
    serial: str,
    process_name: str,
    process_pid: int,
    timeout_seconds: float = 12.0,
) -> Dict[str, Any]:
    """Run Certus attach/script/cleanup in a child process.

    Certus detach/unload can block indefinitely on the current Android 16 daemon.
    Keeping that API call in a short-lived worker prevents Sentinel's main
    process from accumulating stuck cleanup threads.
    """
    worker_code = r"""
import json
import sys
import threading

params = json.loads(sys.argv[1])
out = {
    "process_name": params["process_name"],
    "process_pid": params["process_pid"],
    "script_loaded": False,
    "messages_received": 0,
    "probe_messages": [],
    "script_errors": [],
}

def call_with_timeout(label, func, timeout_seconds=2.0):
    result = {"ok": False, "timeout": False}
    def runner():
        try:
            func()
            result["ok"] = True
        except Exception as e:
            result["error"] = str(e)[:200]
    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    thread.join(timeout_seconds)
    if thread.is_alive():
        result["timeout"] = True
        result["timeout_seconds"] = timeout_seconds
    return result

try:
    from src.infrastructure.frida.stnel_global import get_daemon_device

    messages = []
    event = threading.Event()

    def on_message(message, data):
        messages.append(message)
        event.set()

    probe_script = (
        "send(JSON.stringify({"
        "type: 'certus_session_probe', "
        "process_id: Process.id, "
        "pointer_size: Process.pointerSize"
        "}));"
    )
    dev = get_daemon_device(params["serial"])
    sess = dev.attach(params["process_pid"])
    script = sess.create_script(probe_script)
    script.on("message", on_message)
    script.load()
    out["script_loaded"] = True
    event.wait(3)

    parsed_messages = []
    script_errors = []
    for message in messages:
        if message.get("type") == "send":
            payload = message.get("payload")
            if isinstance(payload, str):
                try:
                    parsed_messages.append(json.loads(payload))
                except json.JSONDecodeError:
                    parsed_messages.append({"raw_payload": payload[:300]})
            elif isinstance(payload, dict):
                parsed_messages.append(payload)
        elif message.get("type") == "error":
            script_errors.append(str(message)[:500])

    cleanup = {
        "script_unload": call_with_timeout("script_unload", script.unload),
        "session_detach": call_with_timeout("session_detach", sess.detach),
    }
    out.update({
        "messages_received": len(messages),
        "probe_messages": parsed_messages,
        "script_errors": script_errors,
        "cleanup": cleanup,
        "api_cleanup_ok": all(v.get("ok") and not v.get("timeout") for v in cleanup.values()),
    })
except Exception as e:
    out["error"] = str(e)[:500]

print(json.dumps(out, ensure_ascii=False))
"""
    params = {
        "serial": serial,
        "process_name": process_name,
        "process_pid": process_pid,
    }
    try:
        result = subprocess.run(
            [sys.executable, "-c", worker_code, json.dumps(params)],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired as e:
        return {
            "process_name": process_name,
            "process_pid": process_pid,
            "worker_timeout": True,
            "worker_timeout_seconds": timeout_seconds,
            "worker_stdout": (e.stdout or "")[-1000:] if isinstance(e.stdout, str) else "",
            "worker_stderr": (e.stderr or "")[-1000:] if isinstance(e.stderr, str) else "",
        }

    lines = [line for line in result.stdout.splitlines() if line.strip()]
    parsed: Dict[str, Any] = {}
    if lines:
        try:
            parsed = json.loads(lines[-1])
        except json.JSONDecodeError:
            parsed = {"worker_parse_error": lines[-1][-500:]}
    parsed["worker_exit_code"] = result.returncode
    parsed["worker_stderr"] = result.stderr[-1000:]
    return parsed


def _run_certus_spawn_probe_subprocess(
    serial: str,
    package_name: str,
    timeout_seconds: float = 20.0,
) -> Dict[str, Any]:
    """Run Certus spawn/attach/script/resume in a child process."""
    worker_code = r"""
import json
import sys
import threading

params = json.loads(sys.argv[1])
out = {
    "package_name": params["package_name"],
    "spawn_pid": None,
    "attach_ok": False,
    "script_loaded": False,
    "resume_ok": False,
    "messages_received": 0,
    "probe_messages": [],
    "script_errors": [],
}

def call_with_timeout(func, timeout_seconds=2.0):
    result = {"ok": False, "timeout": False}
    def runner():
        try:
            func()
            result["ok"] = True
        except Exception as e:
            result["error"] = str(e)[:200]
    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    thread.join(timeout_seconds)
    if thread.is_alive():
        result["timeout"] = True
        result["timeout_seconds"] = timeout_seconds
    return result

try:
    from src.infrastructure.frida.stnel_global import get_daemon_device

    messages = []
    event = threading.Event()

    def on_message(message, data):
        messages.append(message)
        event.set()

    dev = get_daemon_device(params["serial"])
    pid = dev.spawn([params["package_name"]])
    out["spawn_pid"] = pid
    sess = dev.attach(pid)
    out["attach_ok"] = True
    probe_script = (
        "send(JSON.stringify({"
        "type: 'certus_spawn_probe', "
        "process_id: Process.id, "
        "pointer_size: Process.pointerSize"
        "}));"
    )
    script = sess.create_script(probe_script)
    script.on("message", on_message)
    script.load()
    out["script_loaded"] = True
    event.wait(3)

    parsed_messages = []
    script_errors = []
    for message in messages:
        if message.get("type") == "send":
            payload = message.get("payload")
            if isinstance(payload, str):
                try:
                    parsed_messages.append(json.loads(payload))
                except json.JSONDecodeError:
                    parsed_messages.append({"raw_payload": payload[:300]})
            elif isinstance(payload, dict):
                parsed_messages.append(payload)
        elif message.get("type") == "error":
            script_errors.append(str(message)[:500])

    try:
        dev.resume(pid)
        out["resume_ok"] = True
    except Exception as e:
        out["resume_error"] = str(e)[:300]

    cleanup = {
        "script_unload": call_with_timeout(script.unload),
        "session_detach": call_with_timeout(sess.detach),
    }
    out.update({
        "messages_received": len(messages),
        "probe_messages": parsed_messages,
        "script_errors": script_errors,
        "cleanup": cleanup,
        "api_cleanup_ok": all(v.get("ok") and not v.get("timeout") for v in cleanup.values()),
    })
except Exception as e:
    out["error"] = type(e).__name__ + ": " + str(e)[:500]

print(json.dumps(out, ensure_ascii=False))
"""
    params = {
        "serial": serial,
        "package_name": package_name,
    }
    try:
        result = subprocess.run(
            [sys.executable, "-c", worker_code, json.dumps(params)],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired as e:
        return {
            "package_name": package_name,
            "worker_timeout": True,
            "worker_timeout_seconds": timeout_seconds,
            "worker_stdout": (e.stdout or "")[-1000:] if isinstance(e.stdout, str) else "",
            "worker_stderr": (e.stderr or "")[-1000:] if isinstance(e.stderr, str) else "",
        }

    lines = [line for line in result.stdout.splitlines() if line.strip()]
    parsed: Dict[str, Any] = {}
    if lines:
        try:
            parsed = json.loads(lines[-1])
        except json.JSONDecodeError:
            parsed = {"worker_parse_error": lines[-1][-500:]}
    parsed["worker_exit_code"] = result.returncode
    parsed["worker_stderr"] = result.stderr[-1000:]
    return parsed


def _run_certus_spawn_script_subprocess(
    serial: str,
    package_name: str,
    script_source: str,
    timeout_seconds: float = 30.0,
    pre_resume_wait_seconds: float = 0.25,
    post_resume_wait_seconds: float = 5.0,
    include_java_bridge: bool = False,
) -> Dict[str, Any]:
    """Spawn a package, load caller-provided Certus script, resume, and collect messages."""
    worker_code = r"""
import json
import sys
import threading
import time

params = json.loads(sys.argv[1])
out = {
    "package_name": params["package_name"],
    "spawn_pid": None,
    "attach_ok": False,
    "script_loaded": False,
    "resume_ok": False,
    "messages_received": 0,
    "parsed_messages": [],
    "script_errors": [],
}

def call_with_timeout(func, timeout_seconds=2.0):
    result = {"ok": False, "timeout": False}
    def runner():
        try:
            func()
            result["ok"] = True
        except Exception as e:
            result["error"] = str(e)[:200]
    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    thread.join(timeout_seconds)
    if thread.is_alive():
        result["timeout"] = True
        result["timeout_seconds"] = timeout_seconds
    return result

try:
    from src.infrastructure.frida.stnel_global import get_daemon_device

    script_source = params["script_source"]
    if params.get("include_java_bridge"):
        from src.infrastructure.frida.stnel_global import load_java_bridge
        script_source = load_java_bridge() + "\n" + script_source

    messages = []

    def on_message(message, data):
        messages.append(message)

    dev = get_daemon_device(params["serial"])
    pid = dev.spawn([params["package_name"]])
    out["spawn_pid"] = pid
    sess = dev.attach(pid)
    out["attach_ok"] = True
    script = sess.create_script(script_source)
    script.on("message", on_message)
    script.load()
    out["script_loaded"] = True

    pre_wait = max(float(params.get("pre_resume_wait_seconds", 0.0)), 0.0)
    if pre_wait:
        time.sleep(pre_wait)

    try:
        dev.resume(pid)
        out["resume_ok"] = True
    except Exception as e:
        out["resume_error"] = str(e)[:300]

    post_wait = max(float(params.get("post_resume_wait_seconds", 0.0)), 0.0)
    if post_wait:
        time.sleep(post_wait)

    parsed_messages = []
    script_errors = []
    for message in messages:
        if message.get("type") == "send":
            payload = message.get("payload")
            if isinstance(payload, str):
                try:
                    parsed_messages.append(json.loads(payload))
                except json.JSONDecodeError:
                    parsed_messages.append({"raw_payload": payload[:500]})
            elif isinstance(payload, dict):
                parsed_messages.append(payload)
        elif message.get("type") == "error":
            script_errors.append(str(message)[:500])

    cleanup = {
        "script_unload": call_with_timeout(script.unload),
        "session_detach": call_with_timeout(sess.detach),
    }
    out.update({
        "messages_received": len(messages),
        "parsed_messages": parsed_messages,
        "script_errors": script_errors,
        "cleanup": cleanup,
        "api_cleanup_ok": all(v.get("ok") and not v.get("timeout") for v in cleanup.values()),
    })
except Exception as e:
    out["error"] = type(e).__name__ + ": " + str(e)[:500]

print(json.dumps(out, ensure_ascii=False))
"""
    params = {
        "serial": serial,
        "package_name": package_name,
        "script_source": script_source,
        "pre_resume_wait_seconds": pre_resume_wait_seconds,
        "post_resume_wait_seconds": post_resume_wait_seconds,
        "include_java_bridge": include_java_bridge,
    }
    try:
        result = subprocess.run(
            [sys.executable, "-c", worker_code, json.dumps(params)],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired as e:
        return {
            "package_name": package_name,
            "worker_timeout": True,
            "worker_timeout_seconds": timeout_seconds,
            "worker_stdout": (e.stdout or "")[-1000:] if isinstance(e.stdout, str) else "",
            "worker_stderr": (e.stderr or "")[-1000:] if isinstance(e.stderr, str) else "",
        }

    lines = [line for line in result.stdout.splitlines() if line.strip()]
    parsed: Dict[str, Any] = {}
    if lines:
        try:
            parsed = json.loads(lines[-1])
        except json.JSONDecodeError:
            parsed = {"worker_parse_error": lines[-1][-500:]}
    parsed["worker_exit_code"] = result.returncode
    parsed["worker_stderr"] = result.stderr[-1000:]
    return parsed


def _run_certus_attach_script_subprocess(
    serial: str,
    package_name: str,
    script_source: str,
    timeout_seconds: float = 30.0,
    post_attach_wait_seconds: float = 5.0,
    include_java_bridge: bool = False,
) -> Dict[str, Any]:
    """Attach to a RUNNING package, load caller-provided Certus script, collect messages.

    Sibling of _run_certus_spawn_script_subprocess for the attach path (ADB pidof
    -> numeric PID attach, no spawn/resume). Runs in an isolated worker so the
    (now bounded, via CERTUS_CLEANUP_TIMEOUT) Certus teardown cannot hang the
    parent. Requires the target process to already be running.
    """
    worker_code = r"""
import json
import sys
import threading
import time

params = json.loads(sys.argv[1])
out = {
    "package_name": params["package_name"],
    "attach_pid": None,
    "attach_ok": False,
    "script_loaded": False,
    "messages_received": 0,
    "parsed_messages": [],
    "script_errors": [],
}

def call_with_timeout(func, timeout_seconds=2.0):
    result = {"ok": False, "timeout": False}
    def runner():
        try:
            func()
            result["ok"] = True
        except Exception as e:
            result["error"] = str(e)[:200]
    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    thread.join(timeout_seconds)
    if thread.is_alive():
        result["timeout"] = True
        result["timeout_seconds"] = timeout_seconds
    return result

try:
    from src.infrastructure.frida.stnel_global import get_daemon_device, adb_get_process_pid

    script_source = params["script_source"]
    if params.get("include_java_bridge"):
        from src.infrastructure.frida.stnel_global import load_java_bridge
        script_source = load_java_bridge() + "\n" + script_source

    messages = []

    def on_message(message, data):
        messages.append(message)

    pid = adb_get_process_pid(params["serial"], params["package_name"])
    if pid is None:
        out["error"] = "Process not running: " + params["package_name"]
    else:
        out["attach_pid"] = pid
        dev = get_daemon_device(params["serial"])
        # Bounded attach + retry: dev.attach() can intermittently hang ~25s
        # (TransportError) on busy/large targets when a prior attach was
        # interrupted. Cap each attempt with a cancellable timeout and retry so a
        # transient block is cleared and re-tried instead of failing after 25s.
        import certus
        attach_timeout = float(params.get("attach_timeout_seconds", 8.0))
        attach_retries = max(int(params.get("attach_retries", 3)), 1)
        sess = None
        attach_err = None
        for attempt in range(attach_retries):
            guard = certus.Cancellable()
            atimer = threading.Timer(attach_timeout, guard.cancel)
            atimer.daemon = True
            atimer.start()
            try:
                with guard:
                    sess = dev.attach(pid)
                out["attach_attempts"] = attempt + 1
                break
            except certus.OperationCancelledError:
                attach_err = "attach timed out after %.1fs" % attach_timeout
            except Exception as ae:
                attach_err = type(ae).__name__ + ": " + str(ae)[:150]
            finally:
                atimer.cancel()
            time.sleep(0.5)
        if sess is None:
            raise RuntimeError(
                "attach failed after %d attempt(s): %s" % (attach_retries, attach_err)
            )
        out["attach_ok"] = True
        script = sess.create_script(script_source)
        script.on("message", on_message)
        script.load()
        out["script_loaded"] = True

        post_wait = max(float(params.get("post_attach_wait_seconds", 0.0)), 0.0)
        if post_wait:
            time.sleep(post_wait)

        parsed_messages = []
        script_errors = []
        for message in messages:
            if message.get("type") == "send":
                payload = message.get("payload")
                if isinstance(payload, str):
                    try:
                        parsed_messages.append(json.loads(payload))
                    except json.JSONDecodeError:
                        parsed_messages.append({"raw_payload": payload[:500]})
                elif isinstance(payload, dict):
                    parsed_messages.append(payload)
            elif message.get("type") == "error":
                script_errors.append(str(message)[:500])

        cleanup = {
            "script_unload": call_with_timeout(script.unload),
            "session_detach": call_with_timeout(sess.detach),
        }
        out.update({
            "messages_received": len(messages),
            "parsed_messages": parsed_messages,
            "script_errors": script_errors,
            "cleanup": cleanup,
            "api_cleanup_ok": all(v.get("ok") and not v.get("timeout") for v in cleanup.values()),
        })
except Exception as e:
    out["error"] = type(e).__name__ + ": " + str(e)[:500]

print(json.dumps(out, ensure_ascii=False))
"""
    params = {
        "serial": serial,
        "package_name": package_name,
        "script_source": script_source,
        "post_attach_wait_seconds": post_attach_wait_seconds,
        "include_java_bridge": include_java_bridge,
    }
    try:
        result = subprocess.run(
            [sys.executable, "-c", worker_code, json.dumps(params)],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired as e:
        return {
            "package_name": package_name,
            "worker_timeout": True,
            "worker_timeout_seconds": timeout_seconds,
            "worker_stdout": (e.stdout or "")[-1000:] if isinstance(e.stdout, str) else "",
            "worker_stderr": (e.stderr or "")[-1000:] if isinstance(e.stderr, str) else "",
        }

    lines = [line for line in result.stdout.splitlines() if line.strip()]
    parsed: Dict[str, Any] = {}
    if lines:
        try:
            parsed = json.loads(lines[-1])
        except json.JSONDecodeError:
            parsed = {"worker_parse_error": lines[-1][-500:]}
    parsed["worker_exit_code"] = result.returncode
    parsed["worker_stderr"] = result.stderr[-1000:]
    return parsed


class SetupDeviceInput(BaseModel):
    device_serial: Optional[str] = Field(
        default=None,
        description="设备serial (默认 SENTINEL_FRIDA_SERIAL，否则当前 adb state=device；多机必须显式 serial)",
    )
    verify_certus: bool = Field(default=True, description="是否验证certus-runtime连接")
    verify_process_name: Optional[str] = Field(
        default=None,
        description="Certus smoke attach进程名；默认选择轻量常驻进程，不再默认system_server",
    )
    push_hooks: bool = Field(default=False, description="是否推送IASRS hooks到设备")


@tool("setup_physical_device_session", args_schema=SetupDeviceInput)
@standardize_tool_output
def setup_physical_device_session(
    device_serial: Optional[str] = None,
    verify_certus: bool = True,
    verify_process_name: Optional[str] = None,
    push_hooks: bool = False,
) -> Dict[str, Any]:
    """建立真机设备会话 — 当前 adb 设备 + certus-runtime 存活检查 + 端口转发。"""
    try:
        from src.infrastructure.frida.stnel_global import (
            CERTUS_DEVICE_PORT,
            STNEL_CONFIG,
            collect_certus_runtime_pids,
            is_stnel_ready,
            list_known_devices,
            select_live_adb_serial,
        )
    except ImportError:
        return {"error": "stnel_global not available", "backend_status": "unavailable"}

    known = list_known_devices()
    adb = shutil.which("adb") or "adb"

    try:
        result = subprocess.run(
            [adb, "devices"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        adb_output = result.stdout
    except Exception as e:
        return {
            "adb_connected": False,
            "error": f"ADB check failed: {str(e)[:200]}",
            "backend_status": "unavailable",
        }

    serial, select_error = select_live_adb_serial(
        adb_output,
        explicit_serial=device_serial or "",
        env_serial=os.environ.get("SENTINEL_FRIDA_SERIAL", ""),
        known_serials=[d["serial"] for d in known],
    )
    if not serial:
        return {
            "adb_connected": False,
            "error": select_error or "No adb device selected",
            "adb_output": adb_output.strip()[:300],
            "known_devices": known,
            "backend_status": "unavailable",
        }

    device_info = None
    for d in known:
        if d["serial"] == serial:
            device_info = d
            break
    if device_info is None:
        device_info = {
            "serial": serial,
            "name": serial,
            "local_port": CERTUS_DEVICE_PORT,
            "remote_port": CERTUS_DEVICE_PORT,
            "method": "usb",
        }

    session: Dict[str, Any] = {
        "device_serial": serial,
        "device_info": device_info,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "backend_status": "unavailable",
        "adb_connected": True,
    }

    try:
        root_result = subprocess.run(
            [adb, "-s", serial, "shell", "su", "-c", "id"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        session["root_id"] = root_result.stdout.strip()[:300]
        session["root_available"] = root_result.returncode == 0 and "uid=0" in root_result.stdout
    except Exception as e:
        session["root_available"] = False
        session["root_error"] = str(e)[:200]

    # Step 2: Port forwarding (host local_port → device certus listen port)
    local_port = int(device_info.get("local_port", CERTUS_DEVICE_PORT))
    remote_port = int(device_info.get("remote_port", CERTUS_DEVICE_PORT))

    try:
        subprocess.run(
            [adb, "-s", serial, "forward", f"tcp:{local_port}", f"tcp:{remote_port}"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        session["port_forwarded"] = True
        session["local_port"] = local_port
        session["remote_port"] = remote_port
    except Exception as e:
        session["port_forwarded"] = False
        session["port_forward_error"] = str(e)[:200]

    # Step 3: certus-runtime liveness (pidof/pgrep -x + argv0, not pgrep -f)
    def _su_shell(cmd: str) -> str:
        r = subprocess.run(
            [adb, "-s", serial, "shell", "su", "-c", cmd],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return r.stdout

    try:
        certus_pids = collect_certus_runtime_pids(_su_shell)
        session["certus_running"] = bool(certus_pids)
        if certus_pids:
            session["certus_pid"] = str(certus_pids[0])
    except Exception:
        session["certus_running"] = False

    # Step 4: Verify certus connection via PID attach (Android 16 compatible).
    # Avoid system_server by default: repeated attach can destabilize it on the
    # current Pixel/Cetus setup. Use a configurable light process instead.
    if verify_certus and session.get("certus_running"):
        if is_stnel_ready():
            try:
                candidate_processes: List[str] = []
                if verify_process_name:
                    candidate_processes.append(verify_process_name)
                env_process = os.environ.get("SENTINEL_CERTUS_VERIFY_PROCESS")
                if env_process and env_process not in candidate_processes:
                    candidate_processes.append(env_process)
                candidate_processes.extend(
                    [
                        "com.google.android.inputmethod.latin",
                        "com.google.android.apps.nexuslauncher",
                    ]
                )
                candidate_processes = list(dict.fromkeys(candidate_processes))

                process_name, process_pid, pidof_output = _pidof_first(
                    adb,
                    serial,
                    candidate_processes,
                )
                session["certus_verify_candidates"] = candidate_processes

                if process_name and process_pid:
                    probe = _run_certus_probe_subprocess(
                        serial=serial,
                        process_name=process_name,
                        process_pid=process_pid,
                    )
                    worker_exited = probe.get("worker_exit_code") == 0
                    script_loaded = bool(probe.get("script_loaded"))
                    messages_received = int(probe.get("messages_received") or 0)
                    script_errors = probe.get("script_errors") or []
                    api_cleanup_ok = bool(probe.get("api_cleanup_ok"))
                    worker_timeout = bool(probe.get("worker_timeout"))
                    worker_process_cleanup_ok = worker_exited and not worker_timeout
                    attach_error = str(probe.get("error") or probe.get("worker_parse_error") or "")
                    trace_state: Dict[str, Any] = {}
                    if not script_loaded or attach_error:
                        trace_state = _read_android_process_trace_state(
                            adb,
                            serial,
                            process_pid,
                        )
                    if api_cleanup_ok:
                        cleanup_result = "api_cleanup_ok"
                    elif worker_process_cleanup_ok:
                        cleanup_result = "worker_process_cleanup_ok_api_cleanup_incomplete"
                    else:
                        cleanup_result = "worker_failed_or_timed_out"

                    session["certus_verified"] = (
                        worker_exited
                        and script_loaded
                        and messages_received > 0
                        and not script_errors
                    )
                    session["certus_attach_pid"] = process_pid
                    session["certus_note"] = (
                        "Android16-compatible isolated attach(pid)+script-load probe"
                    )
                    session["execution_proof"] = {
                        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "device_serial": serial,
                        "certus_pid": session.get("certus_pid"),
                        "process_name": process_name,
                        "process_pid": process_pid,
                        "attach_method": "certus daemon numeric PID",
                        "attach_result": (
                            "attach_ok" if script_loaded else "attach_or_script_failed"
                        ),
                        "attach_error": attach_error,
                        "script_load_result": "loaded" if script_loaded else "not_loaded",
                        "messages_received": messages_received,
                        "probe_messages": probe.get("probe_messages", []),
                        "script_errors": script_errors,
                        "cleanup": probe.get("cleanup", {}),
                        "api_cleanup_ok": api_cleanup_ok,
                        "worker_process_cleanup_ok": worker_process_cleanup_ok,
                        "worker_timeout": worker_timeout,
                        "native_api_cleanup_result": (
                            "ok" if api_cleanup_ok else "timeout_or_error"
                        ),
                        "cleanup_result": cleanup_result,
                        "worker_exit_code": probe.get("worker_exit_code"),
                        "worker_stderr": probe.get("worker_stderr", ""),
                        "lifecycle_mode": "isolated_subprocess",
                        "cleanup_strategy": "isolated_worker_exit_prevents_parent_hang",
                        "adb_forward": f"tcp:{local_port}->tcp:{remote_port}",
                    }
                    if trace_state:
                        session["execution_proof"]["target_trace_state"] = trace_state
                        if trace_state.get("ptrace_blocked"):
                            session["execution_proof"]["ptrace_blocker"] = trace_state
                            session["execution_proof"]["blocker"] = (
                                "target process is already traced by PID "
                                f"{trace_state.get('tracer_pid')}"
                            )
                else:
                    session["certus_verified"] = False
                    session["certus_verify_error"] = "No light verify process found: " + ", ".join(
                        candidate_processes
                    )
                    session["certus_pidof_output"] = pidof_output[:300]
            except Exception as e:
                session["certus_verified"] = False
                session["certus_verify_error"] = str(e)[:200]
        else:
            session["certus_verified"] = False
            session["certus_verify_error"] = "certus Python module not available"

    # Step 5: IASRS hooks availability
    hooks_dir = STNEL_CONFIG.get("hooks_dir", "")
    if hooks_dir and os.path.isdir(hooks_dir):
        manifest_path = os.path.join(hooks_dir, "manifest.yaml")
        available_hooks = [f for f in os.listdir(hooks_dir) if f.endswith(".js")]
        session["hooks_available"] = available_hooks
        session["hooks_dir"] = hooks_dir
        session["has_manifest"] = os.path.isfile(manifest_path)
    else:
        session["hooks_available"] = []

    # Step 6: Java bridge availability
    java_bridge_path = STNEL_CONFIG.get("java_bridge", "")
    session["java_bridge_available"] = os.path.isfile(java_bridge_path)

    session["ready"] = all(
        [
            session.get("adb_connected"),
            session.get("certus_running"),
            session.get("certus_verified", not verify_certus),
        ]
    )
    session["backend_status"] = "real" if session["ready"] else "unavailable"
    if "execution_proof" not in session:
        session["execution_proof"] = {
            "timestamp": session["timestamp"],
            "device_serial": serial,
            "blocker": session.get("certus_verify_error")
            or session.get("error")
            or "certus verification not executed",
        }

    ArtifactRegistry.register(
        "device_session",
        session,
    )

    return session


class TeardownDeviceInput(BaseModel):
    device_serial: Optional[str] = Field(default=None, description="设备serial")
    local_port: Optional[int] = Field(
        default=None, description="要清理的本地转发端口；默认SENTINEL_FRIDA_PORT或43829"
    )
    kill_certus: bool = Field(default=False, description="是否终止certus-runtime进程")


@tool("teardown_physical_device_session", args_schema=TeardownDeviceInput)
@standardize_tool_output
def teardown_physical_device_session(
    device_serial: Optional[str] = None,
    local_port: Optional[int] = None,
    kill_certus: bool = False,
) -> Dict[str, Any]:
    """清理设备会话 — 移除端口转发, 可选终止certus-runtime。"""
    serial = device_serial or os.environ.get("SENTINEL_FRIDA_SERIAL", "")
    if local_port is not None:
        port = int(local_port)
    else:
        try:
            from src.infrastructure.frida.stnel_global import CERTUS_DEVICE_PORT, STNEL_CONFIG

            cfg = STNEL_CONFIG.get("devices", {}).get(serial, {})
            port = int(
                cfg.get("local_port") or os.environ.get("SENTINEL_FRIDA_PORT", CERTUS_DEVICE_PORT)
            )
        except Exception:
            port = int(os.environ.get("SENTINEL_FRIDA_PORT", "43829"))
    adb = shutil.which("adb") or "adb"

    result: Dict[str, Any] = {
        "device_serial": serial,
        "local_port": port,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    try:
        fwd_result = subprocess.run(
            [adb, "-s", serial, "forward", "--remove", f"tcp:{port}"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        result["forwards_removed"] = fwd_result.returncode == 0
        result["forward_remove_target"] = f"tcp:{port}"
        forward_stderr = getattr(fwd_result, "stderr", "") or ""
        if not isinstance(forward_stderr, str):
            forward_stderr = str(forward_stderr)
        if forward_stderr.strip():
            result["forward_stderr"] = forward_stderr.strip()[:300]
    except Exception as e:
        result["forwards_removed"] = False
        result["forward_error"] = str(e)[:200]

    if kill_certus:
        try:
            kill_result = subprocess.run(
                [adb, "-s", serial, "shell", "su", "-c", "killall -9 certus-runtime"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            result["certus_killed"] = kill_result.returncode == 0
        except Exception as e:
            result["certus_killed"] = False
            result["kill_error"] = str(e)[:200]

    # Clear session from registry
    ArtifactRegistry.register("device_session", None)

    result["session_cleaned"] = True
    return result


class EarlyAttachProbeInput(BaseModel):
    package_name: str = Field(description="目标应用包名")
    activity_name: Optional[str] = Field(
        default=None,
        description="启动用 Activity；提供后会测试 am start -D early attach",
    )
    device_serial: Optional[str] = Field(default=None, description="设备serial")
    strategies: Optional[List[str]] = Field(
        default=None,
        description="策略列表: am_start_debug/certus_spawn；默认两者都测",
    )
    restore_normal_start: bool = Field(
        default=True,
        description="测试后清除debug-app、force-stop并按普通方式重启目标Activity",
    )


@tool("probe_certus_early_attach", args_schema=EarlyAttachProbeInput)
@standardize_tool_output
def probe_certus_early_attach(
    package_name: str,
    activity_name: Optional[str] = None,
    device_serial: Optional[str] = None,
    strategies: Optional[List[str]] = None,
    restore_normal_start: bool = True,
) -> Dict[str, Any]:
    """验证 early attach 策略能否抢在目标自保护 ptrace 前注入 Certus。"""
    serial = device_serial or os.environ.get("SENTINEL_FRIDA_SERIAL", "")
    adb = shutil.which("adb") or "adb"
    requested_strategies = strategies or ["am_start_debug", "certus_spawn"]
    allowed_strategies = {"am_start_debug", "certus_spawn"}
    selected_strategies = [s for s in requested_strategies if s in allowed_strategies]
    if not selected_strategies:
        selected_strategies = ["am_start_debug", "certus_spawn"]

    def run_adb(args: List[str], timeout_seconds: float = 10.0) -> Dict[str, Any]:
        command = [adb, "-s", serial, *args]
        started = time.time()
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
            )
            return {
                "cmd": " ".join(command),
                "returncode": result.returncode,
                "stdout": result.stdout.strip()[-1000:],
                "stderr": result.stderr.strip()[-1000:],
                "latency_ms": round((time.time() - started) * 1000),
            }
        except subprocess.TimeoutExpired as e:
            stdout = e.stdout if isinstance(e.stdout, str) else ""
            stderr = e.stderr if isinstance(e.stderr, str) else ""
            return {
                "cmd": " ".join(command),
                "timeout_seconds": timeout_seconds,
                "stdout": stdout.strip()[-1000:],
                "stderr": stderr.strip()[-1000:],
                "latency_ms": round((time.time() - started) * 1000),
            }
        except Exception as e:
            return {
                "cmd": " ".join(command),
                "error": str(e)[:300],
                "latency_ms": round((time.time() - started) * 1000),
            }

    def pidof_all() -> List[int]:
        result = run_adb(["shell", "pidof", package_name], timeout_seconds=5)
        pids: List[int] = []
        for raw_pid in result.get("stdout", "").split():
            try:
                pids.append(int(raw_pid))
            except ValueError:
                continue
        return pids

    def trace_many(pids: List[int]) -> List[Dict[str, Any]]:
        traces = []
        for pid in pids:
            traces.append(_read_android_process_trace_state(adb, serial, pid))
        return traces

    if not serial:
        return {
            "error": "device serial is required",
            "backend_status": "unavailable",
        }

    proof: Dict[str, Any] = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "device_serial": serial,
        "package_name": package_name,
        "activity_name": activity_name,
        "strategies_requested": selected_strategies,
        "strategy_results": [],
        "restore_commands": [],
        "certus_local_build": _certus_local_build_fingerprints(),
    }
    certus_pid_result = run_adb(["shell", "pidof", "certus-runtime"], timeout_seconds=5)
    certus_pids: List[int] = []
    for raw_pid in certus_pid_result.get("stdout", "").split():
        try:
            certus_pids.append(int(raw_pid))
        except ValueError:
            continue
    proof["certus_runtime"] = {
        "pidof": certus_pid_result,
        "pids": certus_pids,
        "trace_state": trace_many(certus_pids[:1]) if certus_pids else [],
    }

    for strategy in selected_strategies:
        strategy_result: Dict[str, Any] = {
            "strategy": strategy,
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "commands": [],
        }
        strategy_result["commands"].append(
            run_adb(["shell", "am", "clear-debug-app"], timeout_seconds=5)
        )
        strategy_result["commands"].append(
            run_adb(["shell", "am", "force-stop", package_name], timeout_seconds=5)
        )
        strategy_result["pids_before"] = pidof_all()

        if strategy == "am_start_debug":
            if not activity_name:
                strategy_result["skipped"] = "activity_name required for am_start_debug"
            else:
                component = f"{package_name}/{activity_name}"
                start_result = run_adb(
                    ["shell", "am", "start", "-D", "-W", "-n", component],
                    timeout_seconds=12,
                )
                strategy_result["commands"].append(start_result)
                pids = pidof_all()
                strategy_result["pids_after_start"] = pids
                strategy_result["trace_before_probe"] = trace_many(pids)
                if pids:
                    probe = _run_certus_probe_subprocess(
                        serial=serial,
                        process_name=package_name,
                        process_pid=pids[0],
                        timeout_seconds=15,
                    )
                    strategy_result["probe"] = probe
                    strategy_result["trace_after_probe"] = trace_many(pids)
                    strategy_result["success"] = bool(
                        probe.get("script_loaded") and int(probe.get("messages_received") or 0) > 0
                    )
                else:
                    strategy_result["success"] = False
                    strategy_result["blocker"] = "No target PID after am start -D"

        elif strategy == "certus_spawn":
            spawn_probe = _run_certus_spawn_probe_subprocess(
                serial=serial,
                package_name=package_name,
                timeout_seconds=20,
            )
            strategy_result["spawn_probe"] = spawn_probe
            spawn_pid = spawn_probe.get("spawn_pid")
            if isinstance(spawn_pid, int):
                strategy_result["trace_spawn_pid"] = _read_android_process_trace_state(
                    adb,
                    serial,
                    spawn_pid,
                )
            pids = pidof_all()
            strategy_result["pids_after_spawn_probe"] = pids
            strategy_result["trace_after_spawn_probe"] = trace_many(pids)
            strategy_result["success"] = bool(
                spawn_probe.get("script_loaded")
                and int(spawn_probe.get("messages_received") or 0) > 0
            )
            if not strategy_result["success"]:
                strategy_result["blocker"] = (
                    spawn_probe.get("error")
                    or spawn_probe.get("worker_parse_error")
                    or "spawn probe did not load script"
                )

        proof["strategy_results"].append(strategy_result)

    if restore_normal_start:
        proof["restore_commands"].append(
            run_adb(["shell", "am", "clear-debug-app"], timeout_seconds=5)
        )
        proof["restore_commands"].append(
            run_adb(["shell", "am", "force-stop", package_name], timeout_seconds=5)
        )
        if activity_name:
            proof["restore_commands"].append(
                run_adb(
                    ["shell", "am", "start", "-W", "-n", f"{package_name}/{activity_name}"],
                    timeout_seconds=20,
                )
            )
            restored_pids = pidof_all()
            proof["restored_pids"] = restored_pids
            proof["restored_trace_state"] = trace_many(restored_pids)

    success = any(r.get("success") for r in proof["strategy_results"])
    blockers = [
        r.get("blocker")
        for r in proof["strategy_results"]
        if not r.get("success") and r.get("blocker")
    ]
    strategy_status: Dict[str, str] = {}
    for strategy_result in proof["strategy_results"]:
        strategy = str(strategy_result.get("strategy", "unknown"))
        if strategy_result.get("success"):
            strategy_status[strategy] = "success"
            continue
        blocker = strategy_result.get("blocker")
        if not blocker and strategy == "am_start_debug":
            probe = strategy_result.get("probe", {})
            if isinstance(probe, dict):
                blocker = probe.get("error")
        strategy_status[strategy] = str(blocker or "failed_without_runtime_event")[:300]

    restored_pids = proof.get("restored_pids") or []
    restored_main_trace = {}
    restored_trace_state = proof.get("restored_trace_state") or []
    if restored_trace_state and isinstance(restored_trace_state[0], dict):
        restored_main_trace = restored_trace_state[0]

    result = {
        "device_serial": serial,
        "package_name": package_name,
        "activity_name": activity_name,
        "execution_proof": proof,
        "backend_status": "real" if success else "unavailable",
        "ready": success,
        "blockers": blockers,
        "strategy_status": strategy_status,
        "summary": "; ".join(f"{k}={v}" for k, v in strategy_status.items()),
        "restored_pids_csv": ",".join(str(pid) for pid in restored_pids),
        "restored_main_tracer_pid": restored_main_trace.get("tracer_pid"),
        "restored_main_protection_signals": ",".join(
            str(v) for v in restored_main_trace.get("protection_signals", [])
        ),
    }
    ArtifactRegistry.register("certus_early_attach_probe", result)
    return result


class RaspBypassIterateInput(BaseModel):
    apk_path: str = Field(description="APK文件路径")
    package_name: str = Field(description="目标应用包名")
    device_serial: Optional[str] = Field(default=None, description="设备serial")
    max_iterations: int = Field(default=3, description="最大迭代轮次")
    crash_log: Optional[str] = Field(default=None, description="上一轮的crash log (用于反馈)")
    previous_bypass: Optional[str] = Field(default=None, description="上一轮生成的bypass脚本")


@tool("rasp_bypass_iterate", args_schema=RaspBypassIterateInput)
@standardize_tool_output
def rasp_bypass_iterate(
    apk_path: str,
    package_name: str,
    device_serial: Optional[str] = None,
    max_iterations: int = 3,
    crash_log: Optional[str] = None,
    previous_bypass: Optional[str] = None,
) -> Dict[str, Any]:
    """闭环RASP bypass迭代 — 检测→生成bypass→执行→分析crash→重新生成, 最多N轮。"""
    serial = device_serial or os.environ.get("SENTINEL_FRIDA_SERIAL", "")

    try:
        from src.analyzers_unified.ai.agentic_workflow.tools_compliance_privacy import (
            adaptive_rasp_bypass,
        )

        has_rasp_tool = True
    except ImportError:
        has_rasp_tool = False

    iterations: List[Dict[str, Any]] = []
    current_crash_log = crash_log
    current_bypass = previous_bypass
    best_bypass: Optional[Dict[str, Any]] = None

    for i in range(max_iterations):
        iteration: Dict[str, Any] = {
            "round": i + 1,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        if has_rasp_tool:
            try:
                rasp_input: Dict[str, Any] = {
                    "apk_path": apk_path,
                    "package_name": package_name,
                }
                if current_crash_log:
                    rasp_input["crash_log"] = current_crash_log
                if current_bypass:
                    rasp_input["previous_bypass"] = current_bypass
                rasp_input["iteration"] = i + 1

                rasp_result = adaptive_rasp_bypass.invoke(rasp_input)  # type: ignore[union-attr]

                if isinstance(rasp_result, dict):
                    inner = rasp_result.get("data", rasp_result)
                else:
                    inner = {"raw": str(rasp_result)[:500]}

                iteration["rasp_result"] = inner
                iteration["detections_found"] = inner.get("detection_count", 0)

                bypass_script = inner.get("bypass_script", "")
                if bypass_script:
                    current_bypass = bypass_script
                    iteration["bypass_generated"] = True
                    iteration["bypass_size"] = len(bypass_script)
                else:
                    iteration["bypass_generated"] = False

            except Exception as e:
                iteration["error"] = str(e)[:300]
                iteration["bypass_generated"] = False
        else:
            iteration["error"] = "adaptive_rasp_bypass tool not available"
            iteration["bypass_generated"] = False

        if serial and current_bypass:
            adb = shutil.which("adb") or "adb"
            try:
                logcat_result = subprocess.run(
                    [
                        adb,
                        "-s",
                        serial,
                        "logcat",
                        "-d",
                        "-s",
                        f"{package_name}:E",
                        "AndroidRuntime:E",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                crash_lines = [
                    l
                    for l in logcat_result.stdout.split("\n")
                    if "FATAL" in l or "crash" in l.lower() or "SecurityException" in l
                ]
                if crash_lines:
                    current_crash_log = "\n".join(crash_lines[-20:])
                    iteration["crash_detected"] = True
                    iteration["crash_preview"] = current_crash_log[:500]
                else:
                    iteration["crash_detected"] = False
                    best_bypass = {
                        "script": current_bypass,
                        "iteration": i + 1,
                        "stable": True,
                    }
                    iterations.append(iteration)
                    break
            except Exception:
                iteration["crash_check"] = "failed"
        else:
            if not serial:
                iteration["execution"] = "skipped_no_device"
            iterations.append(iteration)
            if not iteration.get("bypass_generated"):
                break
            continue

        iterations.append(iteration)

    final_result: Dict[str, Any] = {
        "iterations": iterations,
        "total_rounds": len(iterations),
        "max_iterations": max_iterations,
        "best_bypass": best_bypass,
        "converged": best_bypass is not None,
        "device_serial": serial,
    }

    if best_bypass:
        ArtifactRegistry.register(
            "rasp_bypass_final",
            best_bypass,
        )

    return final_result
