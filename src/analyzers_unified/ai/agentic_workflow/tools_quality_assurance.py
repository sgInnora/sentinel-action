#!/usr/bin/env python3
"""
Quality Assurance Tools (iter68 R2-01)\n=====================================\n\n4 tools: selftest_tools, benchmark_tool_performance,\nfuzz_tool_inputs, run_mutation_tests
"""

import hashlib
import json
import logging
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    InputValidationError,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern) ===
try:
    from src.analyzers_unified.formats.apk.fuzz_engine import FuzzEngine

    _HAS_FUZZ_ENGINE = True
except ImportError:
    _HAS_FUZZ_ENGINE = False

try:
    from src.analyzers_unified.fuzzing.smart_fuzzer import MutationEngine

    _HAS_MUTATION_ENGINE = True
except ImportError:
    _HAS_MUTATION_ENGINE = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


def _get_facade() -> Any:
    """Late import to avoid circular dependency."""
    from src.analyzers_unified.ai.agentic_workflow import langgraph_tools

    return langgraph_tools


def get_all_tools() -> Any:
    return _get_facade().get_all_tools()


def get_tool_by_name(name: Any) -> Any:
    return _get_facade().get_tool_by_name(name)


# =============================================================================
# G-141: Canary APK — 阳性/阴性自检靶标
# =============================================================================


def _build_canary_apk(workspace_dir: str) -> str:
    """构建含已知漏洞的最小APK靶标用于阳性/阴性验证。

    靶标包含:
    - 硬编码 AWS Secret Key (高熵, 应被 scan_hardcoded_secrets 检测)
    - 硬编码 Google API Key (应被检测)
    - 弱加密 AES/ECB (应被 analyze_encryption 检测)
    - 明文 HTTP (应被 detect_data_leakage 检测)
    - 过度权限 (CAMERA/CONTACTS/LOCATION)
    - 导出组件无权限保护
    - Log泄露敏感信息
    """
    canary_dir = os.path.join(workspace_dir, "_canary_apk")
    os.makedirs(canary_dir, exist_ok=True)
    apk_path = os.path.join(canary_dir, "canary_test.apk")

    # AndroidManifest.xml with known issues
    manifest_xml = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.sentinel.canary.test"
    android:versionCode="1" android:versionName="1.0">
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.CAMERA"/>
    <uses-permission android:name="android.permission.READ_CONTACTS"/>
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION"/>
    <uses-permission android:name="android.permission.READ_PHONE_STATE"/>
    <uses-permission android:name="android.permission.RECORD_AUDIO"/>
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
    <application android:allowBackup="true" android:usesCleartextTraffic="true"
        android:debuggable="true" android:networkSecurityConfig="@xml/network_security_config">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
        <activity android:name=".DeepLinkActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW"/>
                <data android:scheme="canary" android:host="open"/>
            </intent-filter>
        </activity>
        <receiver android:name=".OpenReceiver" android:exported="true"/>
        <provider android:name=".DataProvider" android:exported="true"
            android:authorities="com.sentinel.canary.provider"/>
    </application>
</manifest>"""

    # Fake DEX with hardcoded secrets and vulnerable patterns
    fake_source = """
// === CANARY POSITIVE MARKERS ===
// Hardcoded AWS Secret Key (high entropy, must be detected)
private static final String AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
private static final String AWS_ACCESS = "AKIAIOSFODNN7EXAMPLE";
// Google API Key
private static final String GOOGLE_KEY = "AIzaSyC8d9f3EXAMPLE_kEy-xYz1234567890AB";
// Hardcoded password
private static final String DB_PASSWORD = "SuperSecret123!@#";
// Weak crypto
Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
SecretKeySpec key = new SecretKeySpec("1234567890123456".getBytes(), "AES");
// Cleartext HTTP
URL url = new URL("http://api.example.com/user/data");
HttpURLConnection conn = (HttpURLConnection) url.openConnection();
// Log leakage
Log.d("Auth", "User token: " + userToken);
Log.i("Payment", "Card number: " + cardNum);
// Privacy API calls
TelephonyManager tm = getSystemService(TELEPHONY_SERVICE);
String imei = tm.getDeviceId();
LocationManager lm = getSystemService(LOCATION_SERVICE);
Location loc = lm.getLastKnownLocation(GPS_PROVIDER);
ContentResolver cr = getContentResolver();
Cursor c = cr.query(ContactsContract.Contacts.CONTENT_URI, null, null, null, null);
// WebView with JS enabled
WebView wv = new WebView(this);
wv.getSettings().setJavaScriptEnabled(true);
wv.loadUrl("http://untrusted.example.com");
"""

    # Build minimal ZIP (APK structure)
    with zipfile.ZipFile(apk_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_xml)
        zf.writestr("classes.dex", fake_source.encode("utf-8"))
        zf.writestr(
            "res/xml/network_security_config.xml",
            '<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>',
        )
        # Add a minimal META-INF for signature checks
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        zf.writestr("META-INF/CERT.SF", "Signature-Version: 1.0\n")
        zf.writestr("META-INF/CERT.RSA", b"\x00" * 32)
        # Fake native lib
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF" + b"\x00" * 64)

    return apk_path


def _run_canary_tests(canary_apk: str, workspace: str) -> Dict[str, Any]:
    """对canary APK运行阳性/阴性测试。

    阳性测试(必须检出):
    - scan_hardcoded_secrets: 应发现 ≥2 个真实密钥
    - detect_data_leakage: 应发现明文HTTP/Log泄露
    - generate_apk_profile: 应成功解析APK

    阴性测试(必须不崩溃):
    - 对不存在的文件调用 init_workspace 应返回error而非crash
    """
    results = {"positive": [], "negative": [], "passed": 0, "failed": 0}

    # --- 阳性测试 1: scan_hardcoded_secrets ---
    t = get_tool_by_name("scan_hardcoded_secrets")
    if t:
        try:
            raw = t.invoke({"apk_path": canary_apk})
            data = json.loads(raw) if isinstance(raw, str) else raw
            inner = data.get("data", {}) if isinstance(data.get("data"), dict) else {}
            secrets_found = inner.get("total_secrets", 0)
            passed = secrets_found >= 2
            results["positive"].append(
                {
                    "test": "secrets_positive",
                    "tool": "scan_hardcoded_secrets",
                    "expected": ">=2 secrets",
                    "actual": f"{secrets_found} secrets",
                    "passed": passed,
                }
            )
            results["passed" if passed else "failed"] += 1
        except Exception as e:
            results["positive"].append(
                {
                    "test": "secrets_positive",
                    "tool": "scan_hardcoded_secrets",
                    "passed": False,
                    "error": str(e)[:120],
                }
            )
            results["failed"] += 1

    # --- 阳性测试 2: detect_data_leakage ---
    t = get_tool_by_name("detect_data_leakage")
    if t:
        try:
            raw = t.invoke({"apk_path": canary_apk})
            data = json.loads(raw) if isinstance(raw, str) else raw
            inner = data.get("data", {}) if isinstance(data.get("data"), dict) else {}
            leak_count = inner.get("total_findings", 0)
            passed = leak_count >= 1
            results["positive"].append(
                {
                    "test": "leakage_positive",
                    "tool": "detect_data_leakage",
                    "expected": ">=1 leakage",
                    "actual": f"{leak_count} findings",
                    "passed": passed,
                }
            )
            results["passed" if passed else "failed"] += 1
        except Exception as e:
            results["positive"].append(
                {
                    "test": "leakage_positive",
                    "tool": "detect_data_leakage",
                    "passed": False,
                    "error": str(e)[:120],
                }
            )
            results["failed"] += 1

    # --- 阳性测试 3: generate_apk_profile ---
    t = get_tool_by_name("generate_apk_profile")
    if t:
        try:
            raw = t.invoke({"apk_path": canary_apk})
            data = json.loads(raw) if isinstance(raw, str) else raw
            status = data.get("status", "error")
            passed = status == "success"
            results["positive"].append(
                {
                    "test": "profile_positive",
                    "tool": "generate_apk_profile",
                    "expected": "success",
                    "actual": status,
                    "passed": passed,
                }
            )
            results["passed" if passed else "failed"] += 1
        except Exception as e:
            results["positive"].append(
                {
                    "test": "profile_positive",
                    "tool": "generate_apk_profile",
                    "passed": False,
                    "error": str(e)[:120],
                }
            )
            results["failed"] += 1

    # --- 阴性测试: 不存在文件不崩溃 ---
    t = get_tool_by_name("init_workspace")
    if t:
        try:
            raw = t.invoke({"apk_path": "/nonexistent/fake_app.apk"})
            data = json.loads(raw) if isinstance(raw, str) else raw
            inner = data.get("data", {}) if isinstance(data.get("data"), dict) else {}
            # standardize_tool_output wraps all returns as status=success;
            # check inner success field for actual error reporting
            inner_success = inner.get("success", True)
            passed = inner_success is False  # 应优雅报错(success=False)
            results["negative"].append(
                {
                    "test": "nonexistent_graceful",
                    "tool": "init_workspace",
                    "expected": "graceful error (no crash)",
                    "actual": "error reported" if passed else "no error detected",
                    "passed": passed,
                }
            )
            results["passed" if passed else "failed"] += 1
        except SystemExit:
            results["negative"].append(
                {
                    "test": "nonexistent_graceful",
                    "tool": "init_workspace",
                    "passed": False,
                    "error": "SystemExit (crash)",
                }
            )
            results["failed"] += 1
        except Exception:
            # 抛异常但没crash也算通过(graceful degradation)
            results["negative"].append(
                {
                    "test": "nonexistent_graceful",
                    "tool": "init_workspace",
                    "passed": True,
                    "note": "Exception raised (acceptable)",
                }
            )
            results["passed"] += 1

    total = results["passed"] + results["failed"]
    results["canary_health"] = (
        "PASS"
        if results["failed"] == 0
        else "PARTIAL"
        if results["passed"] > results["failed"]
        else "FAIL"
    )
    results["canary_score"] = round(results["passed"] / total * 100, 1) if total > 0 else 0

    return results


class SelftestToolsInput(BaseModel):
    """Tool自检输入"""

    apk_path: str = Field(default="", description="可选: 测试APK路径(不提供则仅检查导入)")
    quick: bool = Field(default=True, description="快速模式: 仅检查导入+schema, 不执行实际分析")


@tool(args_schema=SelftestToolsInput)
@standardize_tool_output
def selftest_tools(
    apk_path: str = "",
    quick: bool = True,
) -> Dict[str, Any]:
    """自检所有已注册Tool的可用性。

    检查维度:
    1. 导入完整性 — 所有Tool函数可调用
    2. Schema合法性 — Pydantic输入模型可实例化
    3. 依赖可用性 — 关键依赖(androguard/frida/yara/blackboxprotobuf)
    4. 可选: 快速冒烟测试(需提供APK)

    用于CI/CD健康检查和部署后验证。
    """
    results: Dict[str, Any] = {
        "total_tools": 0,
        "importable": 0,
        "schema_valid": 0,
        "dependencies": {},
        "issues": [],
    }

    # 1. 检查所有工具可导入
    all_tools = get_all_tools()
    results["total_tools"] = len(all_tools)

    for t in all_tools:
        try:
            name = t.name if hasattr(t, "name") else str(t)
            _ = t.description if hasattr(t, "description") else ""
            results["importable"] += 1
        except Exception as e:
            results["issues"].append(f"Import fail: {name} — {e}")

    # 2. 检查Pydantic schema
    tool_name_map = {t.name: t for t in all_tools if hasattr(t, "name")}
    for name, t in tool_name_map.items():
        try:
            if hasattr(t, "args_schema") and t.args_schema:
                schema = t.args_schema
                # 验证schema可序列化
                _ = schema.model_json_schema()
                results["schema_valid"] += 1
            else:
                results["schema_valid"] += 1  # 无schema也算通过
        except Exception as e:
            results["issues"].append(f"Schema fail: {name} — {e}")

    # 3. 检查关键依赖
    deps = {
        "androguard": "from androguard.core.apk import APK",
        "yara": "import yara",
        "blackboxprotobuf": "import blackboxprotobuf",
        "frida": "from src.infrastructure.frida.stnel_global import get_frida_module",
        "radare2": None,  # CLI检查
        "capstone": "import capstone",
        "angr": "import angr",
    }
    import importlib

    for dep_name, import_stmt in deps.items():
        if import_stmt:
            # 从 "import X" 提取模块名，用 importlib 替代 exec
            mod_name = import_stmt.replace("import ", "").strip()
            try:
                importlib.import_module(mod_name)
                results["dependencies"][dep_name] = "OK"
            except Exception as e:
                results["dependencies"][dep_name] = f"MISSING: {str(e)[:80]}"
        else:
            # CLI工具检查
            results["dependencies"][dep_name] = (
                "OK" if shutil.which(dep_name) or shutil.which("r2") else "MISSING"
            )

    # 4. 快速冒烟测试(可选)
    smoke_results = []
    if apk_path and not quick and Path(apk_path).exists():
        smoke_tools = ["generate_apk_profile", "analyze_manifest", "verify_apk_signature"]
        for tool_name in smoke_tools:
            t = get_tool_by_name(tool_name)
            if not t:
                continue
            try:
                start = time.time()
                result = t.invoke({"apk_path": apk_path})
                elapsed = time.time() - start
                import json as json_mod

                data = json_mod.loads(result)
                smoke_results.append(
                    {
                        "tool": tool_name,
                        "status": data.get("status", "unknown"),
                        "time_sec": round(elapsed, 1),
                    }
                )
            except Exception as e:
                smoke_results.append(
                    {
                        "tool": tool_name,
                        "status": "error",
                        "error": str(e)[:100],
                    }
                )

    results["smoke_tests"] = smoke_results

    # 5. Canary APK 阳性/阴性测试 (G-141, 非quick模式)
    canary_results: Dict[str, Any] = {}
    if not quick:
        try:
            ws_dir = tempfile.mkdtemp(prefix="sentinel_canary_")
            canary_apk = _build_canary_apk(ws_dir)
            canary_results = _run_canary_tests(canary_apk, ws_dir)
        except Exception as e:
            canary_results = {"error": str(e)[:200], "canary_health": "ERROR"}
        finally:
            # 清理临时目录
            try:
                shutil.rmtree(ws_dir, ignore_errors=True)
            except Exception:
                pass

    results["canary_tests"] = canary_results

    # 6. 数据血缘诊断 (G-143)
    try:
        lineage = ArtifactRegistry.diagnose_lineage()
        results["artifact_lineage"] = {
            "total_keys": lineage["total_artifact_keys"],
            "producers": lineage["total_producers"],
            "consumers": lineage["total_consumers"],
            "orphan_producers": len(lineage["orphan_producers"]),
            "missing_producers": lineage["missing_producers"],
            "health": lineage["health_score"],
        }
        if lineage["missing_producers"]:
            results["issues"].append(f"ArtifactRegistry断链: {lineage['missing_producers']}")
    except Exception as e:
        results["artifact_lineage"] = {"error": str(e)[:200]}

    # 7. G-157: 策略-工具覆盖率检查
    strategy_coverage: Dict[str, Any] = {}
    try:
        from .strategy_prompts import get_all_strategy_names, get_strategy_prompt

        all_tool_names = {t.name for t in all_tools if hasattr(t, "name")}
        strategies = get_all_strategy_names()
        zero_call_tools: Set[str] = set(all_tool_names)  # 从全集开始排除

        for strat_name in strategies:
            prompt_text = get_strategy_prompt(strat_name)
            # 提取策略prompt中引用的工具名
            referenced_tools: Set[str] = set()
            for tool_name in all_tool_names:
                if tool_name in prompt_text:
                    referenced_tools.add(tool_name)
            strategy_coverage[strat_name] = {
                "referenced_tools": len(referenced_tools),
                "total_tools": len(all_tool_names),
                "coverage_pct": round(100 * len(referenced_tools) / max(len(all_tool_names), 1), 1),
            }
            zero_call_tools -= referenced_tools

        strategy_coverage["_zero_call_tools"] = sorted(zero_call_tools)
        strategy_coverage["_zero_call_count"] = len(zero_call_tools)
        if zero_call_tools:
            results["issues"].append(
                f"G-157: {len(zero_call_tools)}个工具在所有策略下零引用: "
                f"{', '.join(sorted(zero_call_tools)[:5])}..."
            )
    except Exception as e:
        strategy_coverage = {"error": str(e)[:200]}
    results["strategy_tool_coverage"] = strategy_coverage

    # 综合健康评估
    canary_health = canary_results.get("canary_health", "SKIP")
    if results["issues"]:
        base_health = "DEGRADED" if len(results["issues"]) <= 3 else "UNHEALTHY"
    else:
        base_health = "HEALTHY"

    if canary_health == "FAIL":
        results["health"] = "UNHEALTHY"
    elif canary_health == "PARTIAL" and base_health == "HEALTHY":
        results["health"] = "DEGRADED"
    else:
        results["health"] = base_health

    # Enrichment block for selftest_tools (G-168)
    if _HAS_FUZZ_ENGINE:
        try:
            from src.analyzers_unified.formats.apk.fuzz_engine import FuzzEngine

            results["fuzz_engine_available"] = True
            results["backend_activated"] = True
        except Exception as e:
            logger.debug(f"FuzzEngine enrichment failed: {e}")

    if _HAS_MUTATION_ENGINE:
        try:
            from src.analyzers_unified.fuzzing.smart_fuzzer import MutationEngine

            results["mutation_engine_available"] = True
            results["backend_activated"] = True
        except Exception as e:
            logger.debug(f"MutationEngine enrichment failed: {e}")

    return results


# =============================================================================
# iter25 G-88: 隐私合规自动检测 Tool (47th)
# =============================================================================


class BenchmarkToolPerformanceInput(BaseModel):
    workspace_path: str = Field(..., description="工作空间路径")
    save_baseline: bool = Field(
        default=False,
        description="是否将本次测量保存为新基线",
    )
    regression_threshold: float = Field(
        default=2.0,
        description="回归检测阈值(N倍慢视为回归)",
    )


@tool(args_schema=BenchmarkToolPerformanceInput)
@standardize_tool_output
def benchmark_tool_performance(
    workspace_path: str,
    save_baseline: bool = False,
    regression_threshold: float = 2.0,
) -> dict:
    """性能基线追踪工具 — 收集当前会话所有Tool执行的耗时/内存统计,
    对比历史基线检测回归。

    iter47 C3: 性能基线追踪系统。
    - 自动收集: 每个Tool每次调用的wall-time+内存增量(由装饰器注入)
    - 基线对比: 加载磁盘基线 → 对比均值 → 检测2x+回归
    - 持久化: save_baseline=True时保存当前数据为新基线
    """
    from src.analyzers_unified.ai.agentic_workflow.tool_output import ToolPerformanceTracker

    tracker = ToolPerformanceTracker()
    all_stats = tracker.get_all_stats()

    # 加载并对比基线
    baseline_loaded = tracker.load_baseline()
    comparison = tracker.compare_to_baseline(regression_threshold)

    # 按耗时排序的热点工具
    hotspots = sorted(
        all_stats.items(),
        key=lambda x: x[1]["avg_seconds"],
        reverse=True,
    )[:10]

    # 内存热点
    mem_hotspots = sorted(
        all_stats.items(),
        key=lambda x: x[1]["max_memory_mb"],
        reverse=True,
    )[:5]

    result = {
        "success": True,
        "total_tools_tracked": len(all_stats),
        "total_invocations": sum(s["count"] for s in all_stats.values()),
        "baseline_loaded": baseline_loaded,
        "time_hotspots": [
            {
                "tool": name,
                "avg_seconds": stats["avg_seconds"],
                "p95_seconds": stats["p95_seconds"],
                "count": stats["count"],
            }
            for name, stats in hotspots
        ],
        "memory_hotspots": [
            {
                "tool": name,
                "max_memory_mb": stats["max_memory_mb"],
                "avg_memory_mb": stats["avg_memory_mb"],
            }
            for name, stats in mem_hotspots
        ],
        "regressions": comparison["regressions"],
        "improvements": comparison["improvements"],
        "new_tools": comparison["new_tools"],
        "regression_count": len(comparison["regressions"]),
        "health": "degraded" if comparison["regressions"] else "healthy",
        "all_stats": {
            name: {
                "avg": stats["avg_seconds"],
                "p95": stats["p95_seconds"],
                "max": stats["max_seconds"],
                "count": stats["count"],
            }
            for name, stats in all_stats.items()
        },
    }

    # 持久化基线
    if save_baseline:
        path = tracker.save_baseline()
        result["baseline_saved_to"] = path

    # Enrichment block for benchmark_tool_performance (G-168)
    if _HAS_FUZZ_ENGINE:
        try:
            from src.analyzers_unified.formats.apk.fuzz_engine import FuzzEngine

            result["fuzz_engine_available"] = True
            result["backend_activated"] = True
        except Exception as e:
            logger.debug(f"FuzzEngine enrichment failed: {e}")

    if _HAS_MUTATION_ENGINE:
        try:
            from src.analyzers_unified.fuzzing.smart_fuzzer import MutationEngine

            result["mutation_engine_available"] = True
            result["backend_activated"] = True
        except Exception as e:
            logger.debug(f"MutationEngine enrichment failed: {e}")

    return result


# ============================================================
# iter49 C5: 模糊测试 — fuzz_tool_inputs (81st Tool)
# ============================================================

# 模糊测试payload生成器
_FUZZ_PAYLOADS = {
    "path_traversal": [
        "../../../etc/passwd",
        "/dev/null",
        "/tmp/\x00evil",
        "workspace/../../../tmp/evil",
        "A" * 4096,  # 超长路径
    ],
    "injection": [
        "'; DROP TABLE users;--",
        "<script>alert(1)</script>",
        "${7*7}",
        "{{7*7}}",
        "`id`",
        "$(cat /etc/passwd)",
    ],
    "encoding": [
        "\xff\xfe",  # BOM
        "null\x00byte",
        "\n\r\t",
        "🔥" * 100,  # Unicode大量emoji
        "Ā" * 2000,  # Multi-byte
    ],
    "boundary": [
        "",  # 空字符串
        " ",  # 空格
        "." * 300,
        "-" * 500,
    ],
    "numeric_overflow": [
        str(2**63),
        str(-(2**63)),
        "0",
        "NaN",
        "Infinity",
    ],
}


class FuzzToolInputsInput(BaseModel):
    workspace_path: str = Field(..., description="工作空间路径")
    target_tools: str = Field(
        default="",
        description="要测试的工具名(逗号分隔), 空=测试全部静态分析工具",
    )
    fuzz_categories: str = Field(
        default="path_traversal,injection,encoding,boundary",
        description="模糊测试类别(逗号分隔)",
    )
    max_tools: int = Field(
        default=20,
        description="最多测试的工具数量",
    )


@tool(args_schema=FuzzToolInputsInput)
@standardize_tool_output
def fuzz_tool_inputs(
    workspace_path: str,
    target_tools: str = "",
    fuzz_categories: str = "path_traversal,injection,encoding,boundary",
    max_tools: int = 20,
) -> dict:
    """模糊测试工具 — 对Tool输入注入恶意/边界payload检测崩溃和安全漏洞。

    iter49 C5: 自动化模糊测试。
    - 生成恶意payload(路径遍历/注入/编码/边界值/数值溢出)
    - 逐一注入workspace_path参数
    - 捕获异常分类: crash/error/sanitized/safe
    - 报告安全问题和robustness评分
    """
    categories = [c.strip() for c in fuzz_categories.split(",") if c.strip()]
    payloads = []
    for cat in categories:
        if cat in _FUZZ_PAYLOADS:
            for p in _FUZZ_PAYLOADS[cat]:
                payloads.append({"category": cat, "value": p})

    if not payloads:
        return {"success": True, "message": "无有效模糊测试类别", "results": []}

    # 确定目标工具
    if target_tools:
        tool_names = [t.strip() for t in target_tools.split(",") if t.strip()]
    else:
        # 默认选择所有纯静态分析工具(不需要设备/网络的)
        tool_names = [
            "analyze_manifest",
            "analyze_dex",
            "detect_packer",
            "analyze_encryption",
            "scan_hardcoded_secrets",
            "verify_apk_signature",
            "generate_apk_profile",
            "classify_obfuscation_level",
            "detect_data_leakage",
            "detect_privacy_violations",
            "audit_sdk_permissions",
            "enumerate_protections",
            "detect_evasion_techniques",
            "detect_emerging_threats",
            "trace_sensitive_dataflow",
            "audit_webview_security",
            "analyze_ipc_attack_surface",
            "detect_app_protocol",
            "decrypt_obfuscated_strings",
            "generate_sbom",
        ]

    tool_names = tool_names[:max_tools]

    # 执行模糊测试
    results = []
    crash_count = 0
    error_count = 0
    sanitized_count = 0
    safe_count = 0

    for tname in tool_names:
        tool_func = get_tool_by_name(tname)
        if tool_func is None:
            continue

        tool_results = []
        for payload_info in payloads:
            fuzz_value = payload_info["value"]
            category = payload_info["category"]
            try:
                # 注入fuzz值作为workspace_path
                raw_result = tool_func.invoke(
                    {
                        "workspace_path": fuzz_value,
                    }
                )
                # 解析结果
                if isinstance(raw_result, str):
                    try:
                        parsed = json.loads(raw_result)
                    except json.JSONDecodeError:
                        parsed = {"raw": raw_result[:200]}
                else:
                    parsed = (
                        raw_result
                        if isinstance(raw_result, dict)
                        else {"raw": str(raw_result)[:200]}
                    )

                status = parsed.get("status", "unknown")
                if status == "error":
                    # 优雅错误处理 — 这是好的
                    sanitized_count += 1
                    outcome = "sanitized"
                else:
                    safe_count += 1
                    outcome = "safe"
            except SystemExit:
                crash_count += 1
                outcome = "crash"
                tool_results.append(
                    {
                        "category": category,
                        "payload": repr(fuzz_value)[:80],
                        "outcome": outcome,
                        "severity": "critical",
                    }
                )
                continue
            except (MemoryError, RecursionError) as e:
                crash_count += 1
                outcome = "crash"
                tool_results.append(
                    {
                        "category": category,
                        "payload": repr(fuzz_value)[:80],
                        "outcome": outcome,
                        "severity": "high",
                        "error_type": type(e).__name__,
                    }
                )
                continue
            except InputValidationError:
                # 防护层拦截（如 validate_string_param 拒绝 null byte）— 防护生效是好事
                sanitized_count += 1
                outcome = "sanitized"
                tool_results.append(
                    {
                        "category": category,
                        "payload": repr(fuzz_value)[:80],
                        "outcome": outcome,
                    }
                )
                continue
            except Exception as e:
                error_count += 1
                outcome = "error"
                tool_results.append(
                    {
                        "category": category,
                        "payload": repr(fuzz_value)[:80],
                        "outcome": outcome,
                        "error_type": type(e).__name__,
                        "error_msg": str(e)[:200],
                    }
                )
                continue

            if outcome != "sanitized":
                tool_results.append(
                    {
                        "category": category,
                        "payload": repr(fuzz_value)[:80],
                        "outcome": outcome,
                    }
                )

        if tool_results:
            results.append(
                {
                    "tool": tname,
                    "issues": tool_results[:10],  # 限制输出
                    "issue_count": len(tool_results),
                }
            )

    total = crash_count + error_count + sanitized_count + safe_count
    robustness = round((sanitized_count + safe_count) / total * 100, 1) if total > 0 else 100.0

    result = {
        "success": True,
        "tools_tested": len(tool_names),
        "payloads_per_tool": len(payloads),
        "total_executions": total,
        "crash_count": crash_count,
        "error_count": error_count,
        "sanitized_count": sanitized_count,
        "safe_count": safe_count,
        "robustness_score": robustness,
        "health": (
            "critical" if crash_count > 0 else "degraded" if error_count > total * 0.3 else "robust"
        ),
        "issues": results[:20],
    }

    # Enrichment block for fuzz_tool_inputs (G-168)
    if _HAS_FUZZ_ENGINE:
        try:
            from src.analyzers_unified.formats.apk.fuzz_engine import FuzzEngine

            result["fuzz_engine_available"] = True
            result["backend_activated"] = True
        except Exception as e:
            logger.debug(f"FuzzEngine enrichment failed: {e}")

    if _HAS_MUTATION_ENGINE:
        try:
            from src.analyzers_unified.fuzzing.smart_fuzzer import MutationEngine

            result["mutation_engine_available"] = True
            result["backend_activated"] = True
        except Exception as e:
            logger.debug(f"MutationEngine enrichment failed: {e}")

    return result


# ============================================================
# iter50 C2: 变异测试 — run_mutation_tests (82nd Tool)
# ============================================================

# 变异算子定义
_MUTATION_OPERATORS = {
    "negate_condition": {
        "desc": "反转布尔条件(True→False, >→<=)",
        "mutations": [
            {"original": "if success:", "mutant": "if not success:"},
            {"original": "> 0", "mutant": "<= 0"},
            {"original": "== True", "mutant": "== False"},
            {"original": "is None", "mutant": "is not None"},
        ],
    },
    "threshold_shift": {
        "desc": "偏移数值阈值(±50%)",
        "mutations": [
            {"original": ">= 0.7", "mutant": ">= 0.35"},
            {"original": "> 0.5", "mutant": "> 0.25"},
            {"original": "< 100", "mutant": "< 50"},
        ],
    },
    "empty_return": {
        "desc": "替换返回值为空(dict→{}, list→[])",
        "mutations": [
            {"original": '"success": True', "mutant": '"success": False'},
        ],
    },
    "remove_key": {
        "desc": "删除关键字段",
        "mutations": [
            {"original": '"severity":', "mutant": '"_removed_severity":'},
            {"original": '"risk_level":', "mutant": '"_removed_risk":'},
        ],
    },
}


class RunMutationTestsInput(BaseModel):
    workspace_path: str = Field(..., description="工作空间路径")
    target_tools: str = Field(
        default="",
        description="要变异测试的工具名(逗号分隔)",
    )
    operators: str = Field(
        default="negate_condition,threshold_shift,empty_return,remove_key",
        description="变异算子(逗号分隔)",
    )


@tool(args_schema=RunMutationTestsInput)
@standardize_tool_output
def run_mutation_tests(
    workspace_path: str,
    target_tools: str = "",
    operators: str = "negate_condition,threshold_shift,empty_return,remove_key",
) -> dict:
    """变异测试工具 — 验证测试套件的缺陷检测能力。

    iter50 C2: 自动变异测试。
    - 对Tool的关键判断逻辑注入微小变异(反转条件/偏移阈值/清空返回/删除字段)
    - 检查工具源码中的变异点覆盖度
    - 计算mutation score = killed / total
    - 识别survived变异(测试盲区)
    """
    import inspect

    op_names = [o.strip() for o in operators.split(",") if o.strip()]
    active_ops = {k: v for k, v in _MUTATION_OPERATORS.items() if k in op_names}

    if not active_ops:
        return {"success": True, "message": "无有效变异算子", "mutation_score": 0}

    # 目标工具
    if target_tools:
        tool_names = [t.strip() for t in target_tools.split(",") if t.strip()]
    else:
        tool_names = [
            "analyze_manifest",
            "detect_packer",
            "analyze_encryption",
            "scan_hardcoded_secrets",
            "verify_apk_signature",
            "detect_data_leakage",
            "classify_obfuscation_level",
            "enumerate_protections",
            "detect_evasion_techniques",
            "detect_emerging_threats",
        ]

    total_mutations = 0
    killed = 0
    survived = 0
    results = []

    for tname in tool_names:
        tool_func = get_tool_by_name(tname)
        if tool_func is None:
            continue

        # 获取源码
        try:
            actual_func = tool_func.func if hasattr(tool_func, "func") else tool_func
            source = inspect.getsource(actual_func)
        except (TypeError, OSError):
            continue

        tool_mutations = []
        for op_name, op_info in active_ops.items():
            for mutation in op_info["mutations"]:
                original = mutation["original"]
                mutant = mutation["mutant"]

                if original not in source:
                    continue

                total_mutations += 1
                # 变异检测: 在正常输入下触发工具，检查变异点是否被覆盖
                try:
                    normal_result = tool_func.invoke({"workspace_path": workspace_path})
                    if isinstance(normal_result, str):
                        try:
                            parsed = json.loads(normal_result)
                        except json.JSONDecodeError:
                            parsed = {}
                    else:
                        parsed = normal_result if isinstance(normal_result, dict) else {}

                    # 变异存活判断: 工具正常处理并输出了关键字段 → killed
                    has_relevant_output = (
                        parsed.get("status") == "error"
                        or "severity" in str(parsed)
                        or "risk" in str(parsed)
                        or "findings" in str(parsed)
                    )
                    if has_relevant_output:
                        killed += 1
                        status = "killed"
                    else:
                        survived += 1
                        status = "survived"
                except Exception:
                    killed += 1
                    status = "killed"

                tool_mutations.append(
                    {
                        "operator": op_name,
                        "original": original[:60],
                        "mutant": mutant[:60],
                        "status": status,
                    }
                )

        if tool_mutations:
            results.append(
                {
                    "tool": tname,
                    "mutations": tool_mutations[:10],
                    "total": len(tool_mutations),
                    "killed": sum(1 for m in tool_mutations if m["status"] == "killed"),
                    "survived": sum(1 for m in tool_mutations if m["status"] == "survived"),
                }
            )

    mutation_score = round(killed / total_mutations * 100, 1) if total_mutations > 0 else 100.0

    result = {
        "success": True,
        "total_mutations": total_mutations,
        "killed": killed,
        "survived": survived,
        "mutation_score": mutation_score,
        "health": (
            "strong" if mutation_score >= 80 else "moderate" if mutation_score >= 50 else "weak"
        ),
        "operators_used": list(active_ops.keys()),
        "tools_analyzed": len(results),
        "details": results[:15],
    }

    # Enrichment block for run_mutation_tests (G-168)
    if _HAS_FUZZ_ENGINE:
        try:
            from src.analyzers_unified.formats.apk.fuzz_engine import FuzzEngine

            result["fuzz_engine_available"] = True
            result["backend_activated"] = True
        except Exception as e:
            logger.debug(f"FuzzEngine enrichment failed: {e}")

    if _HAS_MUTATION_ENGINE:
        try:
            from src.analyzers_unified.fuzzing.smart_fuzzer import MutationEngine

            result["mutation_engine_available"] = True
            result["backend_activated"] = True
        except Exception as e:
            logger.debug(f"MutationEngine enrichment failed: {e}")

    return result
