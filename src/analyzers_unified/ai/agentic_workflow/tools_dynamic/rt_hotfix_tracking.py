"""热修复下载追踪 — 从 tools_runtime_analysis.py 拆分（T6 收尾，Cycle 10）。

原文件: tools_dynamic/tools_runtime_analysis.py（3112 行）→ 拆分为 6 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""Auto-split from tools_dynamic_analysis.py — Dynamic Execution + SSL Pinning + Device Farm + UI Monkey + DEX Tracing + Hotfix (6 tools)"""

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
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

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


from ..tools_attack_pentest import _parse_manifest_internal  # noqa: F401
from ..tools_shared import SharedWorkspace, _extract_package_name
from .tools_frida_scripts import _check_device_health


# R36 Backend activation flags
try:
    from src.analyzers_unified.dynamic_analyzer.auto_dynamic import AutoDynamicAnalyzer

    _HAS_AUTO_DYNAMIC = True
except ImportError:
    _HAS_AUTO_DYNAMIC = False

try:
    from src.analyzers_unified.dynamic_analyzer.android_dynamic.behavior_analyzer import (
        BehaviorPatternAnalyzer,
    )

    _HAS_BEHAVIOR_ANALYZER = True
except ImportError:
    _HAS_BEHAVIOR_ANALYZER = False

try:
    from src.analyzers_unified.dynamic_analyzer.android_dynamic.crypto_hooks.crypto_hook_manager import (
        CryptoHookManager,
    )

    _HAS_CRYPTO_HOOK_MANAGER = True
except ImportError:
    _HAS_CRYPTO_HOOK_MANAGER = False

try:
    from src.analyzers_unified.dynamic_analyzer.wallet_analyzer import WalletSecurityAnalyzer

    _HAS_WALLET_ANALYZER = True
except ImportError:
    _HAS_WALLET_ANALYZER = False

try:
    from src.analyzers_unified.dynamic_analyzer.hook_knowledge_base import HookKnowledgeBase

    _HAS_HOOK_KB = True
except ImportError:
    _HAS_HOOK_KB = False


# =============================================================================
# Frida Dynamic Execution — iter14 新增 (G-28)
# =============================================================================


class TrackHotfixDownloadsInput(BaseModel):
    apk_path: str = Field(..., description="APK文件路径")


@tool("track_hotfix_downloads", args_schema=TrackHotfixDownloadsInput)
@standardize_tool_output
def track_hotfix_downloads(
    apk_path: str,
) -> Dict[str, Any]:
    """G-146: 追踪热修复/插件框架的运行时补丁下载。

    目标: 超级App(微信/抖音/支付宝)使用Tinker/Shadow等框架运行时下发代码,
    这些代码不在APK中,纯静态分析看不到。

    分析内容:
    1. 识别使用的热修复框架(消费trace_dynamic_dex_loading)
    2. 从APK提取补丁下载域名/URL模式
    3. 生成网络Hook脚本(捕获补丁下载请求)
    4. 生成mmap/dlopen Hook脚本(捕获运行时代码加载)
    5. 生成补丁dump脚本(自动保存下载的DEX/SO)
    """
    if not Path(apk_path).exists():
        return {"success": False, "error": f"APK不存在: {apk_path}"}

    # 1. 获取热修复框架信息
    dex_trace = ArtifactRegistry.find("trace_dynamic_dex_loading")
    detected_sdks = []
    if dex_trace and isinstance(dex_trace, dict):
        inner = (
            dex_trace.get("data", dex_trace)
            if isinstance(dex_trace.get("data"), dict)
            else dex_trace
        )
        detected_sdks = inner.get("hot_update_sdks", [])

    # Fallback: 直接从APK扫描
    if not detected_sdks:
        _SDK_PATTERNS = {
            "tinker": (r"com[./]tencent[./]tinker|tinker_id", "Tencent"),
            "sophix": (r"com[./]taobao[./]sophix|SophixManager", "Alibaba"),
            "robust": (r"com[./]meituan[./]robust", "Meituan"),
            "replugin": (r"com[./]qihoo360[./]replugin", "Qihoo360"),
            "shadow": (r"com[./]tencent[./]shadow", "Tencent"),
            "virtualapk": (r"com[./]didi[./]virtualapk", "Didi"),
            "atlas": (r"com[./]taobao[./]atlas|AtlasBundleInfoManager", "Alibaba"),
        }
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                for entry in zf.namelist():
                    if entry.endswith(".dex"):
                        data = zf.read(entry)
                        text = data.decode("latin-1", errors="ignore")
                        for sdk_name, (pattern, vendor) in _SDK_PATTERNS.items():
                            if re.search(pattern, text, re.IGNORECASE):
                                if not any(s.get("sdk") == sdk_name for s in detected_sdks):
                                    detected_sdks.append(
                                        {
                                            "sdk": sdk_name,
                                            "vendor": vendor,
                                        }
                                    )
        except Exception:
            pass

    # 2. 提取补丁下载域名/URL
    patch_domains = []
    _PATCH_URL_PATTERNS = [
        rb'https?://[^\x00-\x1f\x7f-\xff"\'<>\s]{10,100}(?:patch|hotfix|update|plugin|bundle)',
        rb'https?://[^\x00-\x1f\x7f-\xff"\'<>\s]{10,100}\.(?:dex|apk|jar|so|zip|patch)',
    ]
    _KNOWN_PATCH_DOMAINS = {
        "tinker": ["tlinux.qq.com", "dldir1.qq.com", "res.imtt.qq.com"],
        "sophix": [" China-aliyun-hotfix", "hotfix-aliyuncs.com"],
        "robust": ["apk.meituan.com"],
        "replugin": ["apk.360safe.com"],
        "shadow": ["dldir1.qq.com"],
    }

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if entry.endswith((".dex", ".xml", ".json", ".properties")):
                    try:
                        data = zf.read(entry)
                        for pat in _PATCH_URL_PATTERNS:
                            for m in re.finditer(pat, data):
                                url = m.group(0).decode("ascii", errors="ignore")
                                if url not in patch_domains:
                                    patch_domains.append(url)
                                    if len(patch_domains) >= 20:
                                        break
                    except Exception:
                        pass
    except Exception:
        pass

    # 添加已知热修复域名
    for sdk in detected_sdks:
        sdk_name = sdk.get("sdk", "")
        for domain in _KNOWN_PATCH_DOMAINS.get(sdk_name, []):
            if domain not in patch_domains:
                patch_domains.append(f"(known) {domain}")

    # 3. 生成网络Hook脚本
    package_name = ""
    try:
        manifest_data = _parse_manifest_internal(apk_path)
        package_name = manifest_data.get("package_name", "")
    except Exception:
        pass

    network_hook = _generate_hotfix_network_hook(package_name, detected_sdks)
    native_hook = _generate_mmap_dlopen_hook(package_name)

    return {
        "success": True,
        "package_name": package_name,
        "hotfix_frameworks": detected_sdks,
        "patch_urls_found": len(patch_domains),
        "patch_urls": patch_domains[:15],
        "network_hook_script": network_hook,
        "native_load_hook_script": native_hook,
        "execution_plan": [
            "1. 启动设备: adb devices",
            "2. 启动Frida: adb shell '/data/local/tmp/frida-server &'",
            f"3. 启动App: adb shell monkey -p {package_name} -c android.intent.category.LAUNCHER 1",
            f"4. 注入网络Hook: frida -U -n {package_name} -l network_hook.js",
            f"5. 注入Native Hook: frida -U -n {package_name} -l native_hook.js",
            "6. 等待补丁下载(通常需Wi-Fi+重启App)",
            "7. 收集/data/local/tmp/hotfix_dumps/下的补丁文件",
        ],
        "summary": (
            f"检测到{len(detected_sdks)}个热修复框架, "
            f"{len(patch_domains)}个补丁URL, "
            f"生成网络+Native双层Hook脚本"
        ),
    }


def _generate_hotfix_network_hook(package_name: str, sdks: list) -> str:
    """生成热修复补丁下载网络Hook脚本"""
    sdk_names = [s.get("sdk", "") for s in sdks]
    sdk_filter = "|".join(sdk_names) if sdk_names else "patch|hotfix|update|plugin"

    return f"""// G-146 Hotfix Network Download Hook
// Target: {package_name}
// Detected SDKs: {", ".join(sdk_names) or "unknown"}

Java.perform(function() {{
    // Hook OkHttp3 Response
    try {{
        var Response = Java.use("okhttp3.Response");
        var ResponseBody = Java.use("okhttp3.ResponseBody");
        Response.body.implementation = function() {{
            var body = this.body();
            var url = this.request().url().toString();
            var contentType = this.header("Content-Type") || "";
            if (url.match(/({sdk_filter}|dex|patch|apk|bundle)/i) ||
                contentType.match(/octet-stream|application\\/zip|application\\/dex/i)) {{
                console.log("[HOTFIX-NET] Patch download detected!");
                console.log("[HOTFIX-NET] URL: " + url);
                console.log("[HOTFIX-NET] Content-Type: " + contentType);
                console.log("[HOTFIX-NET] Size: " + this.header("Content-Length"));
                // Dump response body
                if (body) {{
                    try {{
                        var bytes = body.bytes();
                        var path = "/data/local/tmp/hotfix_dumps/net_" + Date.now() + ".bin";
                        var file = Java.use("java.io.FileOutputStream").$new(path);
                        file.write(bytes);
                        file.close();
                        console.log("[HOTFIX-NET] Dumped to: " + path);
                        return ResponseBody.create(body.contentType(), bytes);
                    }} catch(e) {{
                        console.log("[HOTFIX-NET] Dump failed: " + e);
                    }}
                }}
            }}
            return body;
        }};
    }} catch(e) {{
        console.log("[HOTFIX-NET] OkHttp3 not available: " + e);
    }}

    // Hook HttpURLConnection
    try {{
        var URL = Java.use("java.net.URL");
        var HttpURLConnection = Java.use("java.net.HttpURLConnection");
        HttpURLConnection.getInputStream.implementation = function() {{
            var url = this.getURL().toString();
            if (url.match(/({sdk_filter}|dex|patch|apk|bundle)/i)) {{
                console.log("[HOTFIX-NET] URLConnection patch: " + url);
            }}
            return this.getInputStream();
        }};
    }} catch(e) {{}}

    // 创建dump目录
    try {{
        var File = Java.use("java.io.File");
        var dir = File.$new("/data/local/tmp/hotfix_dumps");
        dir.mkdirs();
    }} catch(e) {{}}

    console.log("[HOTFIX-NET] Network hooks installed for {package_name}");
}});
"""


def _generate_mmap_dlopen_hook(package_name: str) -> str:
    """生成mmap/dlopen Native Hook脚本"""
    return f"""// G-146 Native Code Loading Hook (mmap/dlopen)
// Target: {package_name}

// Hook dlopen — 检测运行时加载的Native库
Interceptor.attach(Module.findExportByName(null, "dlopen"), {{
    onEnter: function(args) {{
        var path = args[0].readUtf8String();
        if (path && !path.match(/^\\/system\\//)) {{
            console.log("[NATIVE-LOAD] dlopen: " + path);
            // Dump非系统库
            try {{
                var f = new File("/data/local/tmp/hotfix_dumps/so_" + Date.now() + ".so", "wb");
                var src = new File(path, "rb");
                var buf = src.read(src.length);
                f.write(buf);
                f.close();
                src.close();
                console.log("[NATIVE-LOAD] Dumped: " + path);
            }} catch(e) {{}}
        }}
    }}
}});

// Hook android_dlopen_ext (Android 7+)
try {{
    Interceptor.attach(Module.findExportByName(null, "android_dlopen_ext"), {{
        onEnter: function(args) {{
            var path = args[0].readUtf8String();
            if (path && !path.match(/^\\/system\\//)) {{
                console.log("[NATIVE-LOAD] android_dlopen_ext: " + path);
            }}
        }}
    }});
}} catch(e) {{}}

// Hook mmap — 检测内存映射的可执行代码
Interceptor.attach(Module.findExportByName(null, "mmap"), {{
    onEnter: function(args) {{
        this.addr = args[0];
        this.size = args[1].toInt32();
        this.prot = args[2].toInt32();
    }},
    onLeave: function(retval) {{
        // PROT_EXEC(4) — 可执行内存映射
        if ((this.prot & 4) !== 0 && this.size > 4096) {{
            console.log("[NATIVE-LOAD] mmap EXEC: addr=" + retval +
                        " size=" + this.size + " prot=" + this.prot);
            // 检查是否是DEX magic
            try {{
                var magic = retval.readUtf8String(4);
                if (magic === "dex\\n") {{
                    console.log("[NATIVE-LOAD] *** In-memory DEX detected! ***");
                    var path = "/data/local/tmp/hotfix_dumps/mem_dex_" + Date.now() + ".dex";
                    var f = new File(path, "wb");
                    f.write(retval.readByteArray(this.size));
                    f.close();
                    console.log("[NATIVE-LOAD] Dumped DEX: " + path);
                }}
            }} catch(e) {{}}
        }}
    }}
}});

console.log("[NATIVE-LOAD] mmap/dlopen hooks installed for {package_name}");
"""
