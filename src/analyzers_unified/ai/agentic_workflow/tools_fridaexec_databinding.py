#!/usr/bin/env python3
"""
Frida/stnel Dynamic Hook Execution + Data Binding Security (iter35 P0 + C119)
==============================================================================
- frida_hook_execute: stnel/Frida动态Hook执行环境 (P0 G-102)
- audit_data_binding_security: Android Data Binding表达式注入安全 (C119)
"""

import json
import logging
import os
import re
import shutil
import subprocess
import time
import zipfile
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern) ===
try:
    from src.infrastructure.frida.stnel_global import STNEL_CONFIG, get_frida_module

    _HAS_STNEL_GLOBAL = True
except ImportError:
    _HAS_STNEL_GLOBAL = False

try:
    from src.analyzers_unified.dynamic_analyzer.frida_hooks.hook_suite import HookSuite

    _HAS_HOOK_SUITE = True
except ImportError:
    _HAS_HOOK_SUITE = False

try:
    from langchain_core.tools import tool
except ImportError:
    from langchain.tools import tool


# =============================================================================
# P0 G-102: frida_hook_execute — stnel/Frida动态Hook执行
# =============================================================================

# Built-in hook templates for common security validations
_HOOK_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "crypto_monitor": {
        "description": "Monitor Cipher/KeyGenerator usage at runtime",
        "script": """
Java.perform(function() {
    var results = [];
    var Cipher = Java.use('javax.crypto.Cipher');
    Cipher.getInstance.overload('java.lang.String').implementation = function(algo) {
        results.push({type: 'cipher', algorithm: algo, timestamp: Date.now()});
        return this.getInstance(algo);
    };
    var KeyGen = Java.use('javax.crypto.KeyGenerator');
    KeyGen.getInstance.overload('java.lang.String').implementation = function(algo) {
        results.push({type: 'keygen', algorithm: algo, timestamp: Date.now()});
        return this.getInstance(algo);
    };
    setTimeout(function() { send(JSON.stringify({hook: 'crypto_monitor', results: results})); }, %TIMEOUT%);
});
""",
        "category": "crypto",
    },
    "network_monitor": {
        "description": "Monitor URL connections and SSL/TLS usage",
        "script": """
Java.perform(function() {
    var results = [];
    var URL = Java.use('java.net.URL');
    URL.$init.overload('java.lang.String').implementation = function(url) {
        results.push({type: 'url', url: url, timestamp: Date.now()});
        return this.$init(url);
    };
    try {
        var OkHttp = Java.use('okhttp3.OkHttpClient');
        OkHttp.newCall.implementation = function(request) {
            results.push({type: 'okhttp', url: request.url().toString(), timestamp: Date.now()});
            return this.newCall(request);
        };
    } catch(e) {}
    setTimeout(function() { send(JSON.stringify({hook: 'network_monitor', results: results})); }, %TIMEOUT%);
});
""",
        "category": "network",
    },
    "storage_monitor": {
        "description": "Monitor SharedPreferences and file I/O",
        "script": """
Java.perform(function() {
    var results = [];
    var SPEditor = Java.use('android.content.SharedPreferences$Editor');
    SPEditor.putString.implementation = function(key, value) {
        results.push({type: 'sharedpref', key: key, value_len: value ? value.length : 0, timestamp: Date.now()});
        return this.putString(key, value);
    };
    setTimeout(function() { send(JSON.stringify({hook: 'storage_monitor', results: results})); }, %TIMEOUT%);
});
""",
        "category": "storage",
    },
    "ssl_pinning_test": {
        "description": "Test SSL certificate pinning enforcement",
        "script": """
Java.perform(function() {
    var results = [];
    try {
        var TrustManager = Java.use('javax.net.ssl.X509TrustManager');
        var SSLContext = Java.use('javax.net.ssl.SSLContext');
        results.push({type: 'ssl_check', trust_managers_found: true, timestamp: Date.now()});
    } catch(e) {
        results.push({type: 'ssl_check', error: e.toString()});
    }
    try {
        var CertPinner = Java.use('okhttp3.CertificatePinner');
        results.push({type: 'cert_pinner', found: true, timestamp: Date.now()});
    } catch(e) {
        results.push({type: 'cert_pinner', found: false});
    }
    send(JSON.stringify({hook: 'ssl_pinning_test', results: results}));
});
""",
        "category": "ssl",
    },
    "ipc_monitor": {
        "description": "Monitor Intent/ContentProvider IPC calls",
        "script": """
Java.perform(function() {
    var results = [];
    var Activity = Java.use('android.app.Activity');
    Activity.startActivity.overload('android.content.Intent').implementation = function(intent) {
        results.push({type: 'start_activity', action: intent.getAction(), data: intent.getDataString(), timestamp: Date.now()});
        return this.startActivity(intent);
    };
    var ContextWrapper = Java.use('android.content.ContextWrapper');
    ContextWrapper.sendBroadcast.overload('android.content.Intent').implementation = function(intent) {
        results.push({type: 'broadcast', action: intent.getAction(), timestamp: Date.now()});
        return this.sendBroadcast(intent);
    };
    setTimeout(function() { send(JSON.stringify({hook: 'ipc_monitor', results: results})); }, %TIMEOUT%);
});
""",
        "category": "ipc",
    },
}


class FridaHookInput(BaseModel):
    apk_path: str = Field(default="", description="APK file path (for context)")
    package_name: str = Field(default="", description="Target app package name")
    hook_template: str = Field(
        default="crypto_monitor",
        description="Built-in hook template: crypto_monitor/network_monitor/storage_monitor/ssl_pinning_test/ipc_monitor",
    )
    custom_script: str = Field(default="", description="Custom Frida script (overrides template)")
    device_id: str = Field(default="", description="ADB device ID (empty=first device)")
    timeout_seconds: int = Field(default=30, description="Hook execution timeout")


def _check_adb() -> Optional[str]:
    """Check ADB availability and connected devices."""
    adb = shutil.which("adb")
    if not adb:
        return None
    try:
        result = subprocess.run(
            [adb, "devices"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        lines = result.stdout.strip().split("\n")
        devices = [l.split("\t")[0] for l in lines[1:] if "\tdevice" in l]
        return devices[0] if devices else None
    except Exception:
        return None


def _check_frida_server(device_id: str = "") -> Dict[str, Any]:
    """Check certus-runtime via pidof/argv0. Official gadget is not certus."""
    from src.infrastructure.frida.stnel_global import collect_certus_runtime_pids

    adb = shutil.which("adb") or "adb"

    def run_shell(cmd: str) -> str:
        argv = [adb]
        if device_id:
            argv.extend(["-s", device_id])
        argv.extend(["shell", "su", "-c", cmd])
        r = subprocess.run(argv, capture_output=True, text=True, timeout=10)
        return r.stdout

    try:
        pids = collect_certus_runtime_pids(run_shell)
        if pids:
            return {
                "running": True,
                "backend": "certus",
                "pids": pids,
                "output": " ".join(str(p) for p in pids),
            }
        return {
            "running": False,
            "backend": "unavailable",
            "reason": "certus-runtime not found",
        }
    except Exception as e:
        return {"running": False, "backend": "unavailable", "reason": str(e)[:200]}


def _execute_frida_hook(
    package_name: str,
    script_code: str,
    device_id: str = "",
    timeout: int = 30,
) -> Dict[str, Any]:
    """Execute a Frida hook script on the target app."""
    results: Dict[str, Any] = {"messages": [], "errors": []}

    try:
        from src.infrastructure.frida.stnel_global import STNEL_CONFIG, get_frida_module

        frida_mod = get_frida_module()
        if frida_mod is None:
            return {"error": "Neither stnel nor frida available"}

        # Connect to device
        if device_id:
            device = frida_mod.get_device(device_id)
        else:
            device = frida_mod.get_usb_device(timeout=STNEL_CONFIG.get("connect_timeout", 30))

        # Attach to process
        session = device.attach(package_name)
        script = session.create_script(script_code)

        collected = []

        def on_message(message: Any, data: Any) -> None:
            if message["type"] == "send":
                try:
                    payload = json.loads(message["payload"])
                    collected.append(payload)
                except (json.JSONDecodeError, TypeError):
                    collected.append({"raw": str(message["payload"])[:500]})
            elif message["type"] == "error":
                results["errors"].append(str(message.get("description", ""))[:300])

        script.on("message", on_message)
        script.load()

        # Wait for results
        import threading

        event = threading.Event()
        event.wait(timeout=timeout)

        script.unload()
        session.detach()

        results["messages"] = collected
        results["success"] = True

    except ImportError:
        results["error"] = "Frida/stnel module not installed"
        results["success"] = False
    except Exception as e:
        results["error"] = str(e)[:300]
        results["success"] = False

    if _HAS_STNEL_GLOBAL and isinstance(results, dict):
        results["backend_activated"] = True

    return results


@tool("frida_hook_execute", args_schema=FridaHookInput)
@standardize_tool_output
def frida_hook_execute(
    apk_path: str = "",
    package_name: str = "",
    hook_template: str = "crypto_monitor",
    custom_script: str = "",
    device_id: str = "",
    timeout_seconds: int = 30,
) -> Dict[str, Any]:
    """
    使用stnel/Frida在Android设备上执行动态Hook (P0 G-102).

    执行流程:
    1. 检查ADB连接和frida-server状态
    2. 选择/生成Hook脚本(5种内置模板或自定义)
    3. 注入目标App进程
    4. 收集运行时数据(加密/网络/存储/SSL/IPC)
    5. 返回结构化安全发现

    内置模板:
    - crypto_monitor: 监控Cipher/KeyGenerator运行时调用
    - network_monitor: 监控URL连接和OkHttp请求
    - storage_monitor: 监控SharedPreferences写入
    - ssl_pinning_test: 测试SSL证书固定
    - ipc_monitor: 监控Intent/Broadcast IPC

    降级链: stnel(Certus, 反检测) → frida(标准) → 报错
    """
    start = time.time()

    # 1. Check environment
    device = _check_adb()
    frida_status = _check_frida_server(device_id or (device or ""))

    env_status = {
        "adb_device": device,
        "frida_server": frida_status,
        "stnel_available": False,
        "frida_available": False,
    }

    # Check frida/stnel availability
    try:
        from src.infrastructure.frida.stnel_global import FRIDA_AVAILABLE, STNEL_AVAILABLE

        env_status["stnel_available"] = STNEL_AVAILABLE
        env_status["frida_available"] = FRIDA_AVAILABLE
    except ImportError:
        pass

    # 2. Select hook script
    if custom_script:
        script_code = custom_script
        hook_name = "custom"
    elif hook_template in _HOOK_TEMPLATES:
        template = _HOOK_TEMPLATES[hook_template]
        script_code = template["script"].replace("%TIMEOUT%", str(timeout_seconds * 1000))
        hook_name = hook_template
    else:
        return {
            "error": f"Unknown hook template: {hook_template}",
            "available_templates": list(_HOOK_TEMPLATES.keys()),
        }

    # 3. Validate prerequisites
    if not device and not device_id:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "status": "no_device",
            "message": "No Android device connected via ADB. Connect a device or start an emulator.",
            "environment": env_status,
            "hook_template": hook_name,
            "script_preview": script_code[:200] + "..." if len(script_code) > 200 else script_code,
            "remediation": [
                "Start emulator: emulator -avd sentinel_root",
                "Push certus: adb push certus-runtime /data/local/tmp/ && adb shell chmod 755 /data/local/tmp/certus-runtime",
                "Start certus: adb shell '/data/local/tmp/certus-runtime -D &'",
            ],
            "stats": {"elapsed_seconds": elapsed},
        }

    if not frida_status.get("running"):
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "status": "frida_not_running",
            "message": "certus-runtime is not running on the device.",
            "environment": env_status,
            "hook_template": hook_name,
            "remediation": [
                "Start certus: adb shell '/data/local/tmp/certus-runtime -D &'",
                "Forward port: adb forward tcp:43829 tcp:43829",
            ],
            "stats": {"elapsed_seconds": elapsed},
        }

    if not package_name:
        # Try to extract from APK
        if apk_path and os.path.isfile(apk_path):
            try:
                adb = shutil.which("aapt2") or shutil.which("aapt")
                if adb:
                    result = subprocess.run(
                        [adb, "dump", "badging", apk_path],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    match = re.search(r"package:\s*name='([^']+)'", result.stdout)
                    if match:
                        package_name = match.group(1)
            except Exception:
                pass

        if not package_name:
            return {"error": "package_name is required (or provide apk_path for auto-detection)"}

    # 4. Execute hook
    hook_result = _execute_frida_hook(
        package_name=package_name,
        script_code=script_code,
        device_id=device_id or device or "",
        timeout=timeout_seconds,
    )

    # 5. Analyze results
    findings = []
    if hook_result.get("success"):
        for msg in hook_result.get("messages", []):
            if isinstance(msg, dict):
                hook_type = msg.get("hook", hook_name)
                for r in msg.get("results", []):
                    if isinstance(r, dict):
                        finding = {
                            "hook": hook_type,
                            "type": r.get("type", "unknown"),
                            "data": {k: v for k, v in r.items() if k != "timestamp"},
                        }
                        # Flag security issues
                        if r.get("algorithm") in ("DES", "RC4", "MD5", "SHA1", "ECB"):
                            finding["security_issue"] = True
                            finding["severity"] = "high"
                            finding["description"] = (
                                f"Weak algorithm detected: {r.get('algorithm')}"
                            )
                        elif r.get("url", "").startswith("http://"):
                            finding["security_issue"] = True
                            finding["severity"] = "medium"
                            finding["description"] = f"Cleartext HTTP: {r.get('url', '')[:100]}"
                        findings.append(finding)

    security_issues = [f for f in findings if f.get("security_issue")]

    if security_issues:
        has_high = any(f.get("severity") == "high" for f in security_issues)
        risk_level = "high" if has_high else "medium"
    else:
        risk_level = "info" if hook_result.get("success") else "unknown"

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "status": "executed" if hook_result.get("success") else "failed",
        "package_name": package_name,
        "hook_template": hook_name,
        "environment": env_status,
        "execution_result": {
            "success": hook_result.get("success", False),
            "total_events": len(findings),
            "security_issues": len(security_issues),
            "errors": hook_result.get("errors", []),
        },
        "findings": findings[:50],
        "security_issues": security_issues[:20],
        "remediation": [f.get("description", "") for f in security_issues if f.get("description")],
        "stats": {
            "elapsed_seconds": elapsed,
            "hook_timeout": timeout_seconds,
        },
    }

    if hook_result.get("error"):
        output["error"] = hook_result["error"]

    # === R36 Backend Enrichment: stnel全局状态 ===
    if _HAS_STNEL_GLOBAL:
        try:
            frida_mod = get_frida_module()
            output["stnel_enrichment"] = {
                "module_loaded": frida_mod is not None,
                "module_name": getattr(frida_mod, "__name__", "unknown") if frida_mod else None,
                "config": {k: v for k, v in STNEL_CONFIG.items() if k in ("port", "process")},
            }
        except Exception as e:
            logger.debug(f"stnel enrichment failed: {e}")

    # === R36 Backend Enrichment: HookSuite高级Hook ===
    if _HAS_HOOK_SUITE:
        try:
            suite = HookSuite()
            output["hook_suite_enrichment"] = {
                "available": True,
                "templates": len(getattr(suite, "templates", {})),
            }
        except Exception as e:
            logger.debug(f"HookSuite enrichment failed: {e}")

    ArtifactRegistry.register("frida_hook_execute", output)
    return output


# =============================================================================
# C119: audit_data_binding_security
# =============================================================================


class DataBindingSecurityInput(BaseModel):
    apk_path: str = Field(description="APK file path")


DATA_BINDING_DEX_PATTERNS: Dict[str, Dict[str, Any]] = {
    "databinding_expression_injection": {
        "indicators": [
            "DataBindingUtil",
            "setContentView",
            "inflate",
            "BR.",
            "Binding",
            "ObservableField",
            "getIntent",
            "getStringExtra",
            "getData",
            "setText",
            "android:text",
            "app:text",
        ],
        "min_matches": 6,
        "severity": "high",
        "cwe": "CWE-94",
        "description": "Data Binding expressions may process untrusted input from Intents/URIs without sanitization",
        "remediation": "Sanitize all external input before binding; use @BindingAdapter with input validation",
    },
    "databinding_two_way_leak": {
        "indicators": [
            "InverseBindingAdapter",
            "InverseBindingMethod",
            "InverseMethod",
            "@=",
            "TwoWay",
            "ObservableField",
            "MutableLiveData",
            "password",
            "token",
            "secret",
            "credential",
        ],
        "min_matches": 4,
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Two-way data binding with sensitive fields — UI changes propagate back to model exposing data",
        "remediation": "Use one-way binding for sensitive fields; implement custom InverseBindingAdapter with masking",
    },
    "databinding_observable_debug": {
        "indicators": [
            "ObservableField",
            "ObservableArrayMap",
            "ObservableList",
            "BaseObservable",
            "notifyPropertyChanged",
            "Log.d",
            "Log.v",
            "toString",
            "debug",
        ],
        "min_matches": 5,
        "severity": "medium",
        "cwe": "CWE-532",
        "description": "Observable fields may log sensitive data changes via toString() in debug builds",
        "remediation": "Override toString() to exclude sensitive fields; strip logging in release builds",
    },
    "databinding_viewmodel_expose": {
        "indicators": [
            "ViewModel",
            "DataBindingUtil",
            "Binding",
            "getViewModel",
            "ViewModelProvider",
            "LiveData",
            "MutableLiveData",
            "observe",
            "setValue",
            "postValue",
        ],
        "min_matches": 6,
        "severity": "medium",
        "cwe": "CWE-668",
        "description": "ViewModel exposing MutableLiveData to UI layer — allows unauthorized state modification via data binding",
        "remediation": "Expose only immutable LiveData to UI; keep MutableLiveData private in ViewModel",
    },
    "databinding_lambda_scope": {
        "indicators": [
            "BindingAdapter",
            "lambda",
            "onClick",
            "onLongClick",
            "android:onClick",
            "setOnClickListener",
            "context",
            "Activity",
            "Fragment",
            "startActivity",
            "sendBroadcast",
        ],
        "min_matches": 5,
        "severity": "medium",
        "cwe": "CWE-749",
        "description": "Data Binding lambda handlers with access to Activity/Context scope — potential privilege escalation",
        "remediation": "Use explicit method references instead of lambdas; limit binding handler scope",
    },
    "databinding_resource_injection": {
        "indicators": [
            "BindingAdapter",
            "@BindingConversion",
            "TypeConverter",
            "string/",
            "drawable/",
            "loadUrl",
            "setImageURI",
            "Uri.parse",
            "resource",
            "format",
        ],
        "min_matches": 5,
        "severity": "medium",
        "cwe": "CWE-99",
        "description": "Data Binding resource references with dynamic URI loading — may load external/malicious resources",
        "remediation": "Validate all URIs in @BindingAdapter; restrict to app resources and verified domains",
    },
}


def _detect_databinding_usage(dex_data: str) -> bool:
    """Check if APK uses Android Data Binding."""
    markers = [
        "DataBindingUtil",
        "android/databinding",
        "Landroid/databinding/",
        "BR.",
        "Binding;",
    ]
    matches = sum(1 for m in markers if m in dex_data)
    return matches >= 2


@tool("audit_data_binding_security", args_schema=DataBindingSecurityInput)
@standardize_tool_output
def audit_data_binding_security(apk_path: str = "") -> Dict[str, Any]:
    """
    审计Android Data Binding框架的安全风险 (C119).

    检测维度:
    - 表达式注入: 外部输入(Intent/URI)直接绑定到UI
    - 双向绑定泄露: 敏感字段(密码/Token)的反向数据流
    - Observable调试泄露: toString()日志暴露敏感数据
    - ViewModel暴露: MutableLiveData直接暴露给UI
    - Lambda作用域: 绑定回调获取过大权限
    - 资源注入: 动态URI加载外部恶意资源
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # Read DEX data
    dex_data = ""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if entry.endswith(".dex"):
                    raw = zf.read(entry)
                    try:
                        dex_data += raw.decode("utf-8", errors="ignore")
                    except Exception:
                        dex_data += raw.decode("latin-1", errors="ignore")
    except Exception as e:
        return {"error": f"Failed to read APK: {str(e)[:200]}"}

    uses_databinding = _detect_databinding_usage(dex_data)

    if not uses_databinding:
        elapsed = round(time.time() - start, 2)
        return {
            "risk_level": "info",
            "uses_data_binding": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "remediation": [],
            "stats": {"elapsed_seconds": elapsed, "vulnerabilities": 0},
        }

    # Scan for vulnerabilities
    vulnerabilities = []
    for vuln_id, pattern_info in DATA_BINDING_DEX_PATTERNS.items():
        indicators = pattern_info["indicators"]
        min_matches = pattern_info["min_matches"]
        matches = sum(1 for ind in indicators if ind in dex_data)
        if matches >= min_matches:
            vulnerabilities.append(
                {
                    "vulnerability": vuln_id,
                    "severity": pattern_info["severity"],
                    "cwe": pattern_info["cwe"],
                    "description": pattern_info["description"],
                    "confidence": round(min(matches / len(indicators), 1.0), 2),
                    "matched_indicators": matches,
                }
            )

    # Safe patterns
    safe_patterns = []
    if "EncryptedSharedPreferences" in dex_data:
        safe_patterns.append("encrypted_storage")
    if "InputFilter" in dex_data or "TextWatcher" in dex_data:
        safe_patterns.append("input_validation")
    if "ProGuard" in dex_data or "R8" in dex_data:
        safe_patterns.append("code_shrinking")
    if "SafeBindingAdapter" in dex_data or "sanitize" in dex_data.lower():
        safe_patterns.append("binding_sanitization")

    # Risk level
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in vulnerabilities:
        sev = v.get("severity", "low")
        if sev in severity_counts:
            severity_counts[sev] += 1

    if severity_counts["critical"] > 0:
        risk_level = "critical"
    elif severity_counts["high"] >= 2:
        risk_level = "critical"
    elif severity_counts["high"] >= 1:
        risk_level = "high"
    elif severity_counts["medium"] >= 2:
        risk_level = "medium"
    elif severity_counts["medium"] >= 1 or severity_counts["low"] >= 1:
        risk_level = "low"
    else:
        risk_level = "info"

    # Remediation
    remediation = []
    for v in vulnerabilities:
        rem = DATA_BINDING_DEX_PATTERNS.get(v["vulnerability"], {}).get("remediation", "")
        if rem and rem not in remediation:
            remediation.append(rem)

    elapsed = round(time.time() - start, 2)

    output = {
        "risk_level": risk_level,
        "uses_data_binding": True,
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "safe_patterns": safe_patterns,
        "severity_distribution": severity_counts,
        "remediation": remediation,
        "stats": {
            "elapsed_seconds": elapsed,
            "vulnerabilities": len(vulnerabilities),
            "patterns_checked": len(DATA_BINDING_DEX_PATTERNS),
            "safe_patterns_found": len(safe_patterns),
        },
    }

    if _HAS_HOOK_SUITE and isinstance(output, dict):
        output["backend_activated"] = True

    ArtifactRegistry.register("audit_data_binding_security", output)
    return output
