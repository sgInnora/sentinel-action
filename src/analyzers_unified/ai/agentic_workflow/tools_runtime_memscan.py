#!/usr/bin/env python3
"""
Runtime Memory Scanning Tools (Certus-backed)
=============================================
- scan_heap_secrets: Certus堆遍历搜索 AES key/token/PIN hash
- scan_runtime_credentials: 登录后匿名mmap区扫描 OAuth token/session
- memscan_key_verify: pycryptodome解密验证候选密钥
"""

import json
import logging
import os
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


# Scan pattern presets
_SCAN_PATTERNS: Dict[str, Dict[str, Any]] = {
    "aes_128_key": {
        "description": "AES-128 key (16 bytes high entropy)",
        "size": 16,
        "entropy_threshold": 3.5,
    },
    "aes_256_key": {
        "description": "AES-256 key (32 bytes high entropy)",
        "size": 32,
        "entropy_threshold": 3.5,
    },
    "jwt_header": {
        "description": "JWT token header",
        "pattern_hex": "65794a68624763694f",  # eyJhbGciO
        "context_bytes": 512,
    },
    "pem_private": {
        "description": "PEM private key header",
        "pattern_hex": "2d2d2d2d2d424547494e",  # -----BEGIN
        "context_bytes": 2048,
    },
    "oauth_bearer": {
        "description": "OAuth Bearer token",
        "pattern_hex": "4265617265722",  # Bearer
        "context_bytes": 256,
    },
    "session_cookie": {
        "description": "Session ID / cookie value",
        "pattern_hex": "7365737369 6f6e5f6964",  # session_id
        "context_bytes": 128,
    },
}


def _calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of byte sequence."""
    if not data:
        return 0.0
    freq: Dict[int, int] = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    import math

    entropy = 0.0
    n = len(data)
    for count in freq.values():
        p = count / n
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def _best_effort_call_with_timeout(func: Any, timeout_seconds: float = 2.0) -> Dict[str, Any]:
    """Run Certus cleanup calls without letting unload/detach hang the tool."""
    result: Dict[str, Any] = {"completed": False}

    def runner() -> None:
        try:
            func()
            result["completed"] = True
        except Exception as e:
            result["error"] = str(e)[:200]

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    thread.join(timeout_seconds)
    if thread.is_alive():
        result["timeout_seconds"] = timeout_seconds
    return result


class ScanHeapSecretsInput(BaseModel):
    package_name: str = Field(description="目标应用包名")
    device_serial: Optional[str] = Field(
        default=None, description="设备serial (默认 SENTINEL_FRIDA_SERIAL)"
    )
    patterns: Optional[List[str]] = Field(
        default=None,
        description="扫描模式列表 (aes_128_key/aes_256_key/jwt_header/pem_private/oauth_bearer)",
    )
    max_results: int = Field(default=50, description="最大结果数")
    launch_mode: str = Field(
        default="attach",
        description="运行方式: attach(现有进程)/spawn(早期启动)/auto(attach失败后spawn)",
    )


@tool("scan_heap_secrets", args_schema=ScanHeapSecretsInput)
@standardize_tool_output
def scan_heap_secrets(
    package_name: str,
    device_serial: Optional[str] = None,
    patterns: Optional[List[str]] = None,
    max_results: int = 50,
    launch_mode: str = "attach",
) -> Dict[str, Any]:
    """Certus运行时堆遍历 — 扫描活进程内存中的 AES key/JWT/PEM/OAuth token。"""
    serial = device_serial or os.environ.get("SENTINEL_FRIDA_SERIAL", "")
    target_patterns = patterns or ["aes_128_key", "aes_256_key", "jwt_header", "pem_private"]

    try:
        from src.infrastructure.frida.stnel_global import is_stnel_ready
    except ImportError:
        return {"error": "stnel_global not available", "backend_status": "unavailable"}

    if not is_stnel_ready():
        return {
            "error": "certus not available",
            "backend_status": "unavailable",
            "remediation": "Install certus or set PYTHONPATH to stnel-python",
        }

    scan_script_parts = [
        "var results = [];",
        f"var MAX_RESULTS = {min(max_results, 200)};",
    ]

    for pat_name in target_patterns:
        pat = _SCAN_PATTERNS.get(pat_name)
        if not pat:
            continue

        if "pattern_hex" in pat:
            hex_pat = pat["pattern_hex"].replace(" ", "")
            ctx = pat.get("context_bytes", 256)
            scan_script_parts.append(
                f"""
// Scan for {pat_name}
Process.enumerateRanges('r--').forEach(function(range) {{
    if (results.length >= MAX_RESULTS) return;
    try {{
        Memory.scan(range.base, range.size, '{hex_pat}', {{
            onMatch: function(address, size) {{
                if (results.length >= MAX_RESULTS) return 'stop';
                var ctx = Memory.readByteArray(address, Math.min({ctx}, range.size - address.sub(range.base).toInt32()));
                results.push({{
                    type: '{pat_name}',
                    address: address.toString(),
                    preview: Array.from(new Uint8Array(ctx)).slice(0, 64).map(function(b) {{ return ('0'+b.toString(16)).slice(-2); }}).join(''),
                    range_base: range.base.toString(),
                    range_size: range.size,
                    protection: range.protection,
                }});
            }},
            onComplete: function() {{}}
        }});
    }} catch(e) {{}}
}});"""
            )
        else:
            size = pat.get("size", 16)
            scan_script_parts.append(
                f"""
// Scan for high-entropy {pat_name} ({size} bytes)
Process.enumerateRanges('r--').forEach(function(range) {{
    if (results.length >= MAX_RESULTS) return;
    if (range.size < {size} || range.size > 10*1024*1024) return;
    try {{
        var buf = Memory.readByteArray(range.base, Math.min(range.size, 1024*1024));
        if (buf === null) return;
        var arr = new Uint8Array(buf);
        for (var off = 0; off < arr.length - {size} && results.length < MAX_RESULTS; off += {size}) {{
            var chunk = arr.slice(off, off + {size});
            var freq = {{}};
            for (var i = 0; i < chunk.length; i++) {{
                freq[chunk[i]] = (freq[chunk[i]] || 0) + 1;
            }}
            var ent = 0;
            var n = chunk.length;
            for (var k in freq) {{
                var p = freq[k] / n;
                ent -= p * Math.log2(p);
            }}
            if (ent >= {pat.get("entropy_threshold", 3.5)}) {{
                results.push({{
                    type: '{pat_name}',
                    address: range.base.add(off).toString(),
                    entropy: Math.round(ent * 100) / 100,
                    preview: Array.from(chunk).map(function(b) {{ return ('0'+b.toString(16)).slice(-2); }}).join(''),
                    range_base: range.base.toString(),
                    range_size: range.size,
                }});
            }}
        }}
    }} catch(e) {{}}
}});"""
            )

    scan_script_parts.append("send(JSON.stringify({type: 'memscan_results', data: results}));")
    scan_script = "\n".join(scan_script_parts)

    execution_proof: Dict[str, Any] = {
        "script_generated": True,
        "script_size_bytes": len(scan_script),
        "patterns_targeted": target_patterns,
        "device_serial": serial,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "runtime_executed": False,
        "launch_mode": launch_mode,
    }

    if serial:
        execution_proof["ready_to_execute"] = True
        execution_proof["instruction"] = (
            f"Execute via frida_hook_execute: package={package_name}, "
            f"device_id={serial}, custom_script=<generated>"
        )
        try:
            from src.infrastructure.frida.stnel_global import (
                adb_get_process_pid,
                get_daemon_device,
                resolve_live_inject,
                script_with_talsec_guard,
            )

            normalized_launch_mode = (launch_mode or "attach").lower()
            if normalized_launch_mode not in {"attach", "spawn", "auto"}:
                normalized_launch_mode = "attach"
            pid = adb_get_process_pid(serial, package_name)
            plan = resolve_live_inject(serial, package_name)
            if pid is None and normalized_launch_mode == "attach":
                execution_proof["blocker"] = f"Process not running: {package_name}"
            else:
                runtime_patterns: List[Dict[str, str]] = []
                for pat_name in target_patterns:
                    pat = _SCAN_PATTERNS.get(pat_name, {})
                    hex_pat = str(pat.get("pattern_hex", "")).replace(" ", "")
                    if hex_pat and len(hex_pat) % 2 == 0:
                        runtime_patterns.append({"name": pat_name, "hex": hex_pat})

                if not runtime_patterns:
                    execution_proof["blocker"] = "No byte-pattern scan presets selected"
                else:
                    probe_script = f"""
var results = [];
var patterns = {json.dumps(runtime_patterns)};
var ranges = Process.enumerateRanges('r--');
var rangesScanned = 0;
var bytesScanned = 0;
var maxRanges = 8;
var maxBytesPerRange = 65536;
for (var i = 0; i < ranges.length && rangesScanned < maxRanges && results.length < {min(max_results, 20)}; i++) {{
    var range = ranges[i];
    var scanSize = Math.min(range.size, maxBytesPerRange);
    if (scanSize <= 0) continue;
    rangesScanned += 1;
    bytesScanned += scanSize;
    for (var p = 0; p < patterns.length && results.length < {min(max_results, 20)}; p++) {{
        try {{
            var matches = Memory.scanSync(range.base, scanSize, patterns[p].hex);
            for (var m = 0; m < matches.length && results.length < {min(max_results, 20)}; m++) {{
                results.push({{
                    type: patterns[p].name,
                    address: matches[m].address.toString(),
                    size: matches[m].size,
                    range_base: range.base.toString(),
                    protection: range.protection
                }});
            }}
        }} catch (e) {{}}
    }}
}}
send(JSON.stringify({{
    type: 'memscan_probe',
    process_id: Process.id,
    ranges_total: ranges.length,
    ranges_scanned: rangesScanned,
    bytes_scanned: bytesScanned,
    pattern_count: patterns.length,
    result_count: results.length,
    results: results
}}));
"""

                    def run_spawn_probe() -> Dict[str, Any]:
                        from src.analyzers_unified.ai.agentic_workflow.tools_certus_device_orchestration import (
                            _run_certus_spawn_script_subprocess,
                        )

                        spawn_probe = _run_certus_spawn_script_subprocess(
                            serial=serial,
                            package_name=package_name,
                            script_source=script_with_talsec_guard(
                                probe_script, plan.prepend_talsec_guard
                            ),
                            timeout_seconds=30.0,
                            pre_resume_wait_seconds=1.0,
                            post_resume_wait_seconds=0.5,
                            include_java_bridge=False,
                        )
                        parsed_messages = spawn_probe.get("parsed_messages") or []
                        parsed_payload = next(
                            (
                                msg
                                for msg in parsed_messages
                                if isinstance(msg, dict) and msg.get("type") == "memscan_probe"
                            ),
                            None,
                        )
                        return {
                            "runtime_executed": parsed_payload is not None,
                            "process_name": package_name,
                            "process_pid": spawn_probe.get("spawn_pid"),
                            "attach_method": "certus daemon spawn PID",
                            "messages_received": spawn_probe.get("messages_received", 0),
                            "script_errors": spawn_probe.get("script_errors", []),
                            "probe": parsed_payload,
                            "cleanup": spawn_probe.get("cleanup", {}),
                            "spawn_probe": spawn_probe,
                        }

                    auto_spawn = normalized_launch_mode == "auto" and plan.spawn
                    if (
                        normalized_launch_mode == "spawn"
                        or auto_spawn
                        or (normalized_launch_mode == "auto" and pid is None)
                    ):
                        execution_proof["inject_plan"] = plan.reason
                        execution_proof.update(run_spawn_probe())
                    else:
                        try:
                            messages: List[Dict[str, Any]] = []
                            event = threading.Event()

                            def on_message(message: Dict[str, Any], data: Any) -> None:
                                messages.append(message)
                                event.set()

                            dev = get_daemon_device(serial)
                            sess = dev.attach(pid)
                            script = sess.create_script(probe_script)
                            script.on("message", on_message)
                            script.load()
                            event.wait(5)
                            cleanup = {
                                "script_unload": _best_effort_call_with_timeout(script.unload),
                                "session_detach": _best_effort_call_with_timeout(sess.detach),
                            }

                            parsed_payload: Optional[Dict[str, Any]] = None
                            script_errors: List[str] = []
                            for message in messages:
                                if message.get("type") == "send":
                                    payload = message.get("payload")
                                    if isinstance(payload, str):
                                        try:
                                            parsed_payload = json.loads(payload)
                                        except json.JSONDecodeError:
                                            parsed_payload = {"raw_payload": payload[:500]}
                                    elif isinstance(payload, dict):
                                        parsed_payload = payload
                                elif message.get("type") == "error":
                                    script_errors.append(str(message)[:500])

                            execution_proof.update(
                                {
                                    "runtime_executed": parsed_payload is not None,
                                    "process_name": package_name,
                                    "process_pid": pid,
                                    "attach_method": "certus daemon numeric PID",
                                    "messages_received": len(messages),
                                    "script_errors": script_errors,
                                    "probe": parsed_payload,
                                    "cleanup": cleanup,
                                }
                            )
                            if parsed_payload is None:
                                execution_proof["blocker"] = "No memscan probe message received"
                        except Exception as attach_error:
                            if normalized_launch_mode == "auto":
                                execution_proof["attach_error"] = str(attach_error)[:200]
                                execution_proof.update(run_spawn_probe())
                            else:
                                raise
        except Exception as e:
            execution_proof["blocker"] = f"runtime memscan failed: {str(e)[:200]}"
    else:
        execution_proof["ready_to_execute"] = False
        execution_proof["blocker"] = "Set SENTINEL_FRIDA_SERIAL or pass device_serial"

    ArtifactRegistry.register(
        "heap_scan_script",
        {"script": scan_script, "patterns": target_patterns},
    )

    return {
        "scan_script": scan_script,
        "patterns_targeted": target_patterns,
        "max_results": max_results,
        "execution": execution_proof,
        "execution_proof": execution_proof,
        "backend_status": "real" if execution_proof.get("runtime_executed") else "unavailable",
    }


class ScanRuntimeCredentialsInput(BaseModel):
    package_name: str = Field(description="目标应用包名")
    device_serial: Optional[str] = Field(default=None, description="设备serial")
    scan_scope: str = Field(
        default="post_login",
        description="扫描范围: post_login(登录后)/startup(启动时)/full(全内存)",
    )
    execute_runtime: bool = Field(
        default=False,
        description="是否通过 Certus 真实执行凭证扫描脚本",
    )
    runtime_wait_seconds: float = Field(
        default=8.0,
        description="attach/resume 后等待扫描事件的秒数",
    )
    launch_mode: str = Field(
        default="auto",
        description="运行方式: attach(现有进程)/spawn(早期启动)/auto(进程在跑→attach, 否则spawn)",
    )


@tool("scan_runtime_credentials", args_schema=ScanRuntimeCredentialsInput)
@standardize_tool_output
def scan_runtime_credentials(
    package_name: str,
    device_serial: Optional[str] = None,
    scan_scope: str = "post_login",
    execute_runtime: bool = False,
    runtime_wait_seconds: float = 8.0,
    launch_mode: str = "auto",
) -> Dict[str, Any]:
    """扫描运行时内存中的凭证 — 登录后内存中 OAuth token/session/cookie/密钥。"""
    serial = device_serial or os.environ.get("SENTINEL_FRIDA_SERIAL", "")

    credential_patterns = {
        "oauth_access_token": r'"access_token"\s*:\s*"([^"]{20,})"',
        "oauth_refresh_token": r'"refresh_token"\s*:\s*"([^"]{20,})"',
        "session_id": r"(?:session_id|sessionId|JSESSIONID|sid)\s*[=:]\s*([A-Za-z0-9_\-]{16,})",
        "api_key": r'(?:api[_-]?key|apiKey)\s*[=:]\s*["\']?([A-Za-z0-9_\-]{20,})',
        "bearer_token": r"Bearer\s+([A-Za-z0-9_\-.+/=]{20,})",
        "jwt_token": r"(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_\-.+/=]*)",
        "basic_auth": r"Basic\s+([A-Za-z0-9+/=]{8,})",
    }

    hook_script = f"""
// Runtime credential scanner — {scan_scope} scope
var cred_results = [];
var PATTERNS = {json.dumps(credential_patterns)};
send(JSON.stringify({{type: 'credential_scan_loaded', process_id: Process.id, scope: '{scan_scope}', pattern_count: Object.keys(PATTERNS).length}}));

function scanStringInMemory(str, patternName) {{
    for (var pname in PATTERNS) {{
        var re = new RegExp(PATTERNS[pname], 'g');
        var match;
        while ((match = re.exec(str)) !== null) {{
            cred_results.push({{
                type: pname,
                value_length: match[1] ? match[1].length : match[0].length,
                source: patternName,
                timestamp: Date.now(),
            }});
            if (cred_results.length >= 100) return;
        }}
    }}
}}

// Defer the heavy Java.choose heap walk to AFTER script.load() returns. On a
// large app the full String-heap enumeration runs for >25s; doing it inline
// would block the load() RPC and raise TransportError: timeout was reached.
// setTimeout(..., 0) lets load() complete (and 'credential_scan_loaded' fire)
// first, then the scan runs and streams 'credential_scan' via send().
setTimeout(function() {{
Java.perform(function() {{
    try {{
        var SP = Java.use("android.content.SharedPreferences");
        // Hook getString to capture credential reads
    }} catch(e) {{}}

    // Scan all String instances on heap
    Java.choose("java.lang.String", {{
        onMatch: function(instance) {{
            try {{
                var s = instance.toString();
                if (s.length > 15 && s.length < 4096) {{
                    scanStringInMemory(s, "heap_string");
                }}
            }} catch(e) {{}}
        }},
        onComplete: function() {{
            send(JSON.stringify({{type: 'credential_scan', scope: '{scan_scope}', data: cred_results}}));
        }}
    }});
}});
}}, 0);
"""

    execution_proof = {
        "script_generated": True,
        "scope": scan_scope,
        "patterns_count": len(credential_patterns),
        "device_serial": serial,
        "ready_to_execute": bool(serial),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "runtime_executed": False,
        "runtime_status": "generate_only",
    }
    if execute_runtime:
        if not serial:
            execution_proof["runtime_status"] = "blocked"
            execution_proof["blocker"] = "Set SENTINEL_FRIDA_SERIAL or pass device_serial"
        else:
            try:
                from src.analyzers_unified.ai.agentic_workflow.tools_certus_device_orchestration import (
                    _run_certus_attach_script_subprocess,
                    _run_certus_spawn_script_subprocess,
                )
                from src.infrastructure.frida.stnel_global import (
                    adb_get_process_pid,
                    resolve_live_inject,
                    script_with_talsec_guard,
                )

                normalized_launch_mode = (launch_mode or "auto").lower()
                if normalized_launch_mode not in {"attach", "spawn", "auto"}:
                    normalized_launch_mode = "auto"
                running_pid = adb_get_process_pid(serial, package_name)
                plan = resolve_live_inject(serial, package_name)
                if normalized_launch_mode == "auto":
                    use_attach = not plan.spawn
                    hook_src = script_with_talsec_guard(hook_script, plan.prepend_talsec_guard)
                elif normalized_launch_mode == "spawn":
                    use_attach = False
                    hook_src = script_with_talsec_guard(hook_script, plan.prepend_talsec_guard)
                else:
                    use_attach = True
                    hook_src = hook_script

                if use_attach:
                    runtime_mode = "certus_attach_script"
                    runtime_probe = _run_certus_attach_script_subprocess(
                        serial=serial,
                        package_name=package_name,
                        script_source=hook_src,
                        timeout_seconds=max(runtime_wait_seconds + 20.0, 30.0),
                        post_attach_wait_seconds=max(runtime_wait_seconds, 0.0),
                        include_java_bridge=True,
                    )
                else:
                    runtime_mode = "certus_spawn_script"
                    runtime_probe = _run_certus_spawn_script_subprocess(
                        serial=serial,
                        package_name=package_name,
                        script_source=hook_src,
                        timeout_seconds=max(runtime_wait_seconds + 20.0, 30.0),
                        pre_resume_wait_seconds=0.5,
                        post_resume_wait_seconds=max(runtime_wait_seconds, 0.0),
                        include_java_bridge=True,
                    )
                parsed_messages = runtime_probe.get("parsed_messages") or []
                loaded_events = [
                    msg
                    for msg in parsed_messages
                    if isinstance(msg, dict) and msg.get("type") == "credential_scan_loaded"
                ]
                scan_events = [
                    msg
                    for msg in parsed_messages
                    if isinstance(msg, dict) and msg.get("type") == "credential_scan"
                ]
                execution_proof.update(
                    {
                        "runtime_executed": bool(
                            runtime_probe.get("script_loaded") and parsed_messages
                        ),
                        "runtime_status": (
                            "credential_event"
                            if scan_events
                            else ("loaded_no_scan_event" if loaded_events else "no_runtime_event")
                        ),
                        "runtime_mode": runtime_mode,
                        "runtime_pid": runtime_probe.get("spawn_pid")
                        or runtime_probe.get("attach_pid"),
                        "runtime_messages_received": runtime_probe.get("messages_received", 0),
                        "runtime_loaded_event_count": len(loaded_events),
                        "runtime_credential_event_count": len(scan_events),
                        "runtime_probe": runtime_probe,
                    }
                )
                if not execution_proof["runtime_executed"]:
                    execution_proof["blocker"] = (
                        runtime_probe.get("error")
                        or runtime_probe.get("worker_parse_error")
                        or "Certus spawn credential scan produced no runtime message"
                    )
            except Exception as e:
                execution_proof.update(
                    {
                        "runtime_executed": False,
                        "runtime_status": "error",
                        "blocker": f"runtime credential scan failed: {str(e)[:200]}",
                    }
                )

    ArtifactRegistry.register(
        "credential_scan_script",
        {"script": hook_script, "scope": scan_scope},
    )

    return {
        "scan_script": hook_script,
        "credential_patterns": list(credential_patterns.keys()),
        "scan_scope": scan_scope,
        "execution": execution_proof,
        "backend_status": (
            "real"
            if execution_proof.get("runtime_executed") or not execute_runtime
            else "unavailable"
        ),
    }


class MemscanKeyVerifyInput(BaseModel):
    candidate_keys_hex: List[str] = Field(description="候选密钥hex列表")
    ciphertext_hex: str = Field(description="密文hex")
    algorithm: str = Field(default="AES-CBC", description="算法 (AES-CBC/AES-ECB/AES-GCM)")
    iv_hex: Optional[str] = Field(default=None, description="IV hex (CBC/GCM模式)")
    known_plaintext: Optional[str] = Field(
        default=None, description="已知明文片段 (用于验证解密是否成功)"
    )


@tool("memscan_key_verify", args_schema=MemscanKeyVerifyInput)
@standardize_tool_output
def memscan_key_verify(
    candidate_keys_hex: List[str],
    ciphertext_hex: str,
    algorithm: str = "AES-CBC",
    iv_hex: Optional[str] = None,
    known_plaintext: Optional[str] = None,
) -> Dict[str, Any]:
    """验证内存扫描发现的候选密钥 — 用pycryptodome尝试解密并检查明文有效性。"""
    try:
        from Crypto.Cipher import AES  # nosec B413
    except ImportError:
        return {
            "error": "pycryptodome not installed (pip install pycryptodome)",
            "backend_status": "unavailable",
        }

    try:
        ciphertext = bytes.fromhex(ciphertext_hex.replace(" ", ""))
    except ValueError:
        return {"error": "Invalid ciphertext hex"}

    iv = None
    if iv_hex:
        try:
            iv = bytes.fromhex(iv_hex.replace(" ", ""))
        except ValueError:
            return {"error": "Invalid IV hex"}

    results: List[Dict[str, Any]] = []

    for key_hex in candidate_keys_hex[:50]:
        try:
            key = bytes.fromhex(key_hex.replace(" ", ""))
        except ValueError:
            results.append({"key_hex": key_hex[:16], "status": "invalid_hex"})
            continue

        if len(key) not in (16, 24, 32):
            results.append(
                {"key_hex": key_hex[:16], "status": "invalid_length", "length": len(key)}
            )
            continue

        try:
            if algorithm == "AES-ECB":
                cipher = AES.new(key, AES.MODE_ECB)
                plaintext = cipher.decrypt(ciphertext)
            elif algorithm == "AES-GCM":
                if not iv or len(iv) < 12:
                    results.append({"key_hex": key_hex[:16], "status": "gcm_needs_12byte_iv"})
                    continue
                nonce = iv[:12]
                tag = ciphertext[-16:]
                ct = ciphertext[:-16]
                cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
                try:
                    plaintext = cipher.decrypt_and_verify(ct, tag)
                except ValueError:
                    results.append({"key_hex": key_hex[:16], "status": "gcm_auth_failed"})
                    continue
            else:
                if not iv:
                    iv = b"\x00" * 16
                cipher = AES.new(key, AES.MODE_CBC, iv=iv)
                plaintext = cipher.decrypt(ciphertext)

            try:
                plaintext_str = plaintext.decode("utf-8", errors="replace")
                is_readable = (
                    sum(1 for c in plaintext_str if c.isprintable()) / max(len(plaintext_str), 1)
                    > 0.7
                )
            except Exception:
                plaintext_str = ""
                is_readable = False

            match_known = False
            if known_plaintext and known_plaintext in plaintext_str:
                match_known = True

            results.append(
                {
                    "key_hex": key_hex[:32] + ("..." if len(key_hex) > 32 else ""),
                    "key_length_bits": len(key) * 8,
                    "status": "decrypted",
                    "plaintext_preview": plaintext_str[:64],
                    "is_readable": is_readable,
                    "matches_known_plaintext": match_known,
                    "confidence": 0.9 if match_known else (0.6 if is_readable else 0.2),
                }
            )

        except Exception as e:
            results.append(
                {
                    "key_hex": key_hex[:16],
                    "status": "decrypt_error",
                    "error": str(e)[:100],
                }
            )

    verified = [r for r in results if r.get("confidence", 0) >= 0.6]

    ArtifactRegistry.register(
        "memscan_key_verification",
        {"verified_keys": verified, "total_tested": len(results)},
    )

    return {
        "results": results,
        "total_tested": len(results),
        "verified_count": len(verified),
        "best_match": max(results, key=lambda r: r.get("confidence", 0)) if results else None,
        "algorithm": algorithm,
    }
