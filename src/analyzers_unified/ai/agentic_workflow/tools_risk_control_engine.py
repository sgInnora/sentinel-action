#!/usr/bin/env python3
"""
Risk Control Engine Analysis Tools
===================================
- analyze_risk_sdk_fingerprint: 静态识别风控SDK (YiDun/TrustDecision/Ishumei/TalSec/Alibaba Risk)
- audit_risk_control_hooks: Certus运行时hook风控API (getScore/getDeviceId/riskLevel)
"""

import logging
import os
import re
import time
import zipfile
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

from src.analyzers_unified.ai.agentic_workflow.tool_compat import tool


# Known risk control SDK fingerprints
_RISK_SDK_SIGNATURES: Dict[str, Dict[str, Any]] = {
    "yidun": {
        "package_prefixes": ["com.netease.nis.", "com.netease.mobsec.", "com.ishumei."],
        "native_libs": ["libNEProtect", "libNetHTProtect"],
        "class_indicators": ["YDDeviceId", "YDRiskManager", "NISDeviceCollector"],
        "vendor": "NetEase (YiDun)",
        "risk_apis": ["getDeviceId", "getRiskLevel", "getToken", "getSecurityToken"],
    },
    "trustdecision": {
        "package_prefixes": ["cn.tongdun.", "com.tongdun."],
        "native_libs": ["libblacktool", "libtongdun", "libFraudmetrix"],
        "class_indicators": ["FraudmetrixHelper", "TDRisk", "TongdunFinger"],
        "vendor": "TrustDecision (TongDun)",
        "risk_apis": ["initWithOptions", "getBlackBox", "getDeviceProfile"],
    },
    "ishumei": {
        "package_prefixes": ["com.ishumei.", "com.shumei."],
        "native_libs": ["libsmsdk"],
        "class_indicators": ["SmAntiFraud", "ShumeiSDK", "SmOption"],
        "vendor": "Ishumei (ShuMei)",
        "risk_apis": ["getDeviceId", "create", "submitCustomEvent"],
    },
    "talsec": {
        "package_prefixes": ["com.aheaditec.talsec.", "com.talsec."],
        "native_libs": ["libtalsec"],
        "class_indicators": ["Talsec", "ThreatListener", "SecurityThreatHandler"],
        "vendor": "TalSec (freeRASP)",
        "risk_apis": ["start", "setThreatListener", "addThreatListener"],
    },
    "alibaba_risk": {
        "package_prefixes": ["com.alibaba.wireless.security.", "com.alibaba.security."],
        "native_libs": ["libsgmain", "libsgsecuritybody", "libsgavmp"],
        "class_indicators": ["SecurityGuardManager", "AVMP", "SecureSignature"],
        "vendor": "Alibaba Security Guard",
        "risk_apis": ["sign", "getSecuritySign", "getWua", "getUmidToken"],
    },
    "tencent_tguard": {
        "package_prefixes": ["com.tencent.tp.", "com.tencent.TP."],
        "native_libs": ["libtersafe", "libtprt"],
        "class_indicators": ["TssSdk", "TP", "TerSafe"],
        "vendor": "Tencent TGuard (TerSafe)",
        "risk_apis": ["initEx", "onResume", "ucommit"],
    },
}


class AnalyzeRiskSdkInput(BaseModel):
    apk_path: str = Field(description="APK文件路径")
    dex_classes: Optional[str] = Field(
        default=None, description="已解析的DEX类列表 (JSON字符串或文件路径)"
    )


@tool("analyze_risk_sdk_fingerprint", args_schema=AnalyzeRiskSdkInput)
@standardize_tool_output
def analyze_risk_sdk_fingerprint(
    apk_path: str, dex_classes: Optional[str] = None
) -> Dict[str, Any]:
    """静态识别APK中集成的风控SDK — 覆盖 YiDun/TrustDecision/Ishumei/TalSec/AlibabaRisk/TencentTGuard。"""
    if not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    detected_sdks: List[Dict[str, Any]] = []
    native_libs_found: List[str] = []
    dex_hits: Dict[str, List[str]] = {}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            all_entries = zf.namelist()

            for entry in all_entries:
                basename = os.path.basename(entry)
                if basename.endswith(".so"):
                    native_libs_found.append(basename)

            classes_txt = ""
            for dex_name in [n for n in all_entries if n.endswith(".dex")]:
                try:
                    data = zf.read(dex_name)
                    ascii_strings = re.findall(rb"[A-Za-z0-9_./]{10,}", data)
                    classes_txt += (
                        "\n".join(s.decode("ascii", errors="ignore") for s in ascii_strings) + "\n"
                    )
                except Exception:
                    pass

            if dex_classes:
                if os.path.isfile(dex_classes):
                    with open(dex_classes) as f:
                        classes_txt += f.read()
                else:
                    classes_txt += dex_classes

            for sdk_id, sig in _RISK_SDK_SIGNATURES.items():
                confidence = 0.0
                evidence: List[str] = []

                for lib_name in sig["native_libs"]:
                    matching = [n for n in native_libs_found if lib_name in n]
                    if matching:
                        confidence += 0.4
                        evidence.append(f"native_lib: {matching[0]}")

                for prefix in sig["package_prefixes"]:
                    if prefix in classes_txt:
                        confidence += 0.3
                        evidence.append(f"package: {prefix}")
                        break

                for cls in sig["class_indicators"]:
                    if cls in classes_txt:
                        confidence += 0.2
                        evidence.append(f"class: {cls}")
                        break

                for api in sig["risk_apis"]:
                    if api in classes_txt:
                        confidence += 0.1
                        evidence.append(f"api: {api}")
                        dex_hits.setdefault(sdk_id, []).append(api)

                if confidence >= 0.3:
                    detected_sdks.append(
                        {
                            "sdk_id": sdk_id,
                            "vendor": sig["vendor"],
                            "confidence": round(min(confidence, 1.0), 2),
                            "evidence": evidence,
                            "risk_apis_found": dex_hits.get(sdk_id, []),
                            "hookable_targets": sig["risk_apis"],
                        }
                    )

    except zipfile.BadZipFile:
        return {"error": "Invalid APK (bad zip)"}

    detected_sdks.sort(key=lambda x: x["confidence"], reverse=True)

    ArtifactRegistry.register(
        "risk_sdk_fingerprint",
        {"sdks": detected_sdks, "native_libs_count": len(native_libs_found)},
    )

    return {
        "detected_sdks": detected_sdks,
        "sdk_count": len(detected_sdks),
        "native_libs_scanned": len(native_libs_found),
        "has_risk_control": len(detected_sdks) > 0,
        "recommended_hooks": [
            api for sdk in detected_sdks for api in sdk.get("hookable_targets", [])
        ][:15],
    }


class AuditRiskControlInput(BaseModel):
    apk_path: str = Field(description="APK文件路径")
    package_name: str = Field(description="目标应用包名")
    device_serial: Optional[str] = Field(
        default=None,
        description="设备serial (默认从 SENTINEL_FRIDA_SERIAL 环境变量读取)",
    )
    target_sdks: Optional[List[str]] = Field(
        default=None,
        description="要hook的风控SDK ID列表 (默认全部检测到的)",
    )
    execute_runtime: bool = Field(
        default=False,
        description="是否通过 Certus 真实加载 hook 脚本",
    )
    runtime_wait_seconds: float = Field(
        default=8.0,
        description="attach/resume 后等待 hook 事件的秒数",
    )
    launch_mode: str = Field(
        default="auto",
        description="运行方式: attach(现有进程)/spawn(早期启动)/auto(进程在跑→attach, 否则spawn)",
    )


@tool("audit_risk_control_hooks", args_schema=AuditRiskControlInput)
@standardize_tool_output
def audit_risk_control_hooks(
    apk_path: str,
    package_name: str,
    device_serial: Optional[str] = None,
    target_sdks: Optional[List[str]] = None,
    execute_runtime: bool = False,
    runtime_wait_seconds: float = 8.0,
    launch_mode: str = "auto",
) -> Dict[str, Any]:
    """Certus运行时hook风控SDK API — 拦截 getDeviceId/getRiskLevel/getScore 等调用并记录参数和返回值。"""
    serial = device_serial or os.environ.get("SENTINEL_FRIDA_SERIAL", "")

    sdk_fingerprint = ArtifactRegistry.find("risk_sdk_fingerprint")
    if sdk_fingerprint:
        detected = sdk_fingerprint.get("sdks", [])
    else:
        fp_result = analyze_risk_sdk_fingerprint.invoke({"apk_path": apk_path})
        if isinstance(fp_result, str):
            import json as _json

            try:
                fp_result = _json.loads(fp_result)
            except (ValueError, TypeError):
                fp_result = {}
        detected = (
            fp_result.get("data", {}).get("detected_sdks", [])
            if isinstance(fp_result, dict)
            else []
        )

    if not detected:
        return {
            "status": "no_risk_sdk",
            "message": "No risk control SDKs detected in APK",
            "device_serial": serial,
        }

    if target_sdks:
        detected = [s for s in detected if s["sdk_id"] in target_sdks]

    hook_scripts: List[Dict[str, Any]] = []
    for sdk in detected:
        sdk_id = sdk["sdk_id"]
        sig = _RISK_SDK_SIGNATURES.get(sdk_id, {})
        apis = sig.get("risk_apis", [])
        packages = sig.get("package_prefixes", [])

        hook_js_parts = [f"// Hook {sig.get('vendor', sdk_id)} risk control APIs"]
        hook_js_parts.append("Java.perform(function() {")
        hook_js_parts.append(
            """
    function valueMeta(value) {
        var text = "";
        try { text = String(value); } catch(e) { text = ""; }
        return {
            value_type: typeof value,
            value_length: text.length
        };
    }"""
        )

        for pkg in packages:
            for cls_name in sig.get("class_indicators", []):
                for api in apis:
                    fqcn = f"{pkg}{cls_name}" if not cls_name.startswith(pkg) else cls_name
                    hook_js_parts.append(
                        f"""
    try {{
        var cls = Java.use("{fqcn}");
        if (cls.{api}) {{
            cls.{api}.overload().implementation = function() {{
                var ret = this.{api}();
                send(JSON.stringify({{
                    type: "risk_control",
                    sdk: "{sdk_id}",
                    class: "{fqcn}",
                    method: "{api}",
                    return_value_meta: valueMeta(ret),
                    timestamp: Date.now()
                }}));
                return ret;
            }};
        }}
    }} catch(e) {{ /* class not loaded yet */ }}"""
                    )

        hook_js_parts.append("});")
        hook_script = "\n".join(hook_js_parts)

        hook_scripts.append(
            {
                "sdk_id": sdk_id,
                "vendor": sig.get("vendor", sdk_id),
                "script": hook_script,
                "apis_hooked": apis,
                "script_size_bytes": len(hook_script),
            }
        )

    try:
        from src.infrastructure.frida.stnel_global import is_stnel_ready

        certus_ready = is_stnel_ready()
    except ImportError:
        certus_ready = False

    execution_result: Dict[str, Any] = {"certus_available": certus_ready}

    if certus_ready and serial:
        execution_result["ready_to_execute"] = True
        execution_result["device_serial"] = serial
        execution_result["instruction"] = (
            f"Use frida_hook_execute with device_id='{serial}' and the generated scripts"
        )
        if execute_runtime:
            combined_script = "\n\n".join(s["script"] for s in hook_scripts)
            runtime_script = (
                "send(JSON.stringify({"
                "type:'risk_control_hook_loaded',"
                f"process_id:Process.id,"
                f"sdk_count:{len(hook_scripts)},"
                f"api_count:{sum(len(s['apis_hooked']) for s in hook_scripts)},"
                f"timestamp:{int(time.time() * 1000)}"
                "}));\n" + combined_script
            )
            try:
                from src.analyzers_unified.ai.agentic_workflow.tools_certus_device_orchestration import (
                    _run_certus_attach_script_subprocess,
                    _run_certus_spawn_script_subprocess,
                )
                from src.infrastructure.frida.stnel_global import (
                    resolve_live_inject,
                    script_with_talsec_guard,
                )

                normalized_launch_mode = (launch_mode or "auto").lower()
                if normalized_launch_mode not in {"attach", "spawn", "auto"}:
                    normalized_launch_mode = "auto"
                plan = resolve_live_inject(serial, package_name)
                if normalized_launch_mode == "auto":
                    use_attach = not plan.spawn
                    hook_src = script_with_talsec_guard(runtime_script, plan.prepend_talsec_guard)
                elif normalized_launch_mode == "spawn":
                    use_attach = False
                    hook_src = script_with_talsec_guard(runtime_script, plan.prepend_talsec_guard)
                else:
                    use_attach = True
                    hook_src = runtime_script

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
                risk_events = [
                    msg
                    for msg in parsed_messages
                    if isinstance(msg, dict) and msg.get("type") == "risk_control"
                ]
                load_events = [
                    msg
                    for msg in parsed_messages
                    if isinstance(msg, dict) and msg.get("type") == "risk_control_hook_loaded"
                ]
                execution_result.update(
                    {
                        "runtime_executed": bool(
                            runtime_probe.get("script_loaded") and parsed_messages
                        ),
                        "runtime_mode": runtime_mode,
                        "runtime_probe": runtime_probe,
                        "runtime_pid": runtime_probe.get("spawn_pid")
                        or runtime_probe.get("attach_pid"),
                        "runtime_messages_received": runtime_probe.get("messages_received", 0),
                        "runtime_load_event_count": len(load_events),
                        "runtime_risk_event_count": len(risk_events),
                        "runtime_status": (
                            "hook_event"
                            if risk_events
                            else ("loaded_no_api_event" if load_events else "no_runtime_event")
                        ),
                    }
                )
                if not execution_result["runtime_executed"]:
                    execution_result["blocker"] = (
                        runtime_probe.get("error")
                        or runtime_probe.get("worker_parse_error")
                        or "Certus spawn hook loaded no runtime message"
                    )
            except Exception as e:
                execution_result.update(
                    {
                        "runtime_executed": False,
                        "runtime_status": "error",
                        "blocker": f"runtime hook failed: {str(e)[:200]}",
                    }
                )
        else:
            execution_result["runtime_executed"] = False
            execution_result["runtime_status"] = "generate_only"
    else:
        execution_result["ready_to_execute"] = False
        execution_result["runtime_executed"] = False
        if not certus_ready:
            execution_result["blocker"] = "certus not available"
        elif not serial:
            execution_result["blocker"] = "no device serial (set SENTINEL_FRIDA_SERIAL)"

    ArtifactRegistry.register(
        "risk_control_hooks",
        {"scripts": hook_scripts, "execution": execution_result},
    )

    return {
        "hook_scripts": hook_scripts,
        "total_sdks_targeted": len(hook_scripts),
        "total_apis_hooked": sum(len(s["apis_hooked"]) for s in hook_scripts),
        "execution": execution_result,
        "runtime_executed": execution_result.get("runtime_executed", False),
        "backend_status": (
            "real"
            if execution_result.get("runtime_executed") or not execute_runtime
            else "unavailable"
        ),
    }
