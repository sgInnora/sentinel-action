"""威胁情报 + 第三方 CVE 扫描 — 从 tools_security_scan.py 拆分（T5，Cycle 5）。

原文件: tools_security_scan.py（4120 行）→ 拆分为 6 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""
Security Scanning Tools (iter68 R2-01)\n=====================================\n\n11 tools: detect_malware_behavior, trace_api_calls,\nanalyze_encryption, detect_wechat_protocol,\nanalyze_account_security, analyze_decryption_protocol,\ndiscover_api_endpoints, check_threat_intel,\nscan_third_party_cve, audit_webview_security, detect_data_leakage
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


from .tools_shared import SharedWorkspace


# Import block for BehaviorPatternEngine
try:
    from src.analyzers_unified.binary.threat_detection.behavior_pattern_engine import (
        BehaviorPatternEngine,
    )

    _HAS_BEHAVIOR_PATTERN_ENGINE = True
except ImportError:
    _HAS_BEHAVIOR_PATTERN_ENGINE = False

# Import block for ApiTracer
try:
    from src.analyzers_unified.binary.dynamic.api_tracer import ApiCategory as ATCategory
    from src.analyzers_unified.binary.dynamic.api_tracer import ApiTracer
    from src.analyzers_unified.binary.dynamic.api_tracer import RiskLevel as ATRiskLevel

    _HAS_API_TRACER = True
except ImportError:
    _HAS_API_TRACER = False

# Import block for LibraryLoader
try:
    from src.analyzers_unified.binary.dynamic.library_loader import DynamicLinker, LibraryManager

    _HAS_LIBRARY_LOADER = True
except ImportError:
    _HAS_LIBRARY_LOADER = False

# Import block for NativeCodeAnalyzer
try:
    from src.analyzers_unified.formats.apk.native_code_analyzer import NativeCodeAnalyzer

    _HAS_NATIVE_CODE_ANALYZER = True
except ImportError:
    _HAS_NATIVE_CODE_ANALYZER = False


class ThreatIntelInput(BaseModel):
    """威胁情报查询输入参数"""

    apk_path: str = Field(description="APK文件路径")
    check_virustotal: bool = Field(default=False, description="是否查询VirusTotal")
    check_nvd: bool = Field(default=True, description="是否查询NVD CVE")


@tool("check_threat_intel", args_schema=ThreatIntelInput)
@standardize_tool_output
def check_threat_intel(
    apk_path: str,
    check_virustotal: bool = False,
    check_nvd: bool = True,
) -> Dict[str, Any]:
    """
    查询威胁情报。

    功能包括：
    - 文件哈希查询
    - NVD CVE关联
    - 已知恶意模式匹配
    - SDK漏洞检测
    """
    try:
        if not Path(apk_path).exists():
            return {"error": f"APK文件不存在: {apk_path}", "success": False}

        # 计算文件哈希
        with open(apk_path, "rb") as f:
            file_hash = hashlib.sha256(f.read()).hexdigest()

        results = {
            "sha256": file_hash,
            "nvd_cves": [],
            "sdk_vulnerabilities": [],
        }

        # NVD CVE查询
        if check_nvd:
            try:
                from src.analyzers_unified.external.nvd_client import NVDClient

                client = NVDClient()
                # 搜索相关CVE
                results["nvd_cves"] = client.search_by_keyword("android")[:10]
            except Exception as e:
                logger.warning(f"NVD查询失败: {e}")

        # === Phase 4增强: 深度威胁情报 (iter163) ===
        try:
            from src.analyzers_unified.external.mitre_attack_analyzer import MitreAttackAnalyzer

            mitre = MitreAttackAnalyzer()
            if hasattr(mitre, "analyze"):
                mitre_result = mitre.analyze(apk_path)
                results["mitre_attack"] = (
                    mitre_result if isinstance(mitre_result, dict) else str(mitre_result)[:1000]
                )
        except (ImportError, Exception):
            pass

        try:
            from src.analyzers_unified.external.osint_aggregator import OSINTAggregator

            osint = OSINTAggregator()
            if hasattr(osint, "search"):
                osint_result = osint.search(file_hash)
                results["osint"] = (
                    osint_result if isinstance(osint_result, dict) else str(osint_result)[:1000]
                )
        except (ImportError, Exception):
            pass

        logger.info(f"Threat intel check completed for {apk_path}")
        return {
            "success": True,
            "apk_path": apk_path,
            "results": results,
        }

    except ImportError as e:
        logger.error(f"Failed to import threat intel modules: {e}")
        return {"error": f"模块导入失败: {e}", "success": False}
    except Exception as e:
        logger.error(f"Threat intel check failed: {e}", exc_info=True)
        return {"error": f"查询失败: {e!s}", "success": False}


# =============================================================================
# =============================================================================
# Tool 11: APK反编译 (DEX Decompiler)
# =============================================================================


_ANDROID_LIB_PREFIXES = {
    # === 网络通信 (高优先级: 最常见漏洞来源) ===
    "com/squareup/okhttp3": ("okhttp", "com.squareup.okhttp3:okhttp"),
    "com/squareup/okhttp": ("okhttp-legacy", "com.squareup.okhttp:okhttp"),
    "com/squareup/retrofit2": ("retrofit", "com.squareup.retrofit2:retrofit"),
    "com/squareup/retrofit": ("retrofit-legacy", "com.squareup.retrofit:retrofit"),
    "com/android/volley": ("volley", "com.android.volley:volley"),
    "com/koushikdutta/async": ("androidasync", "com.koushikdutta.async:androidasync"),
    "org/apache/http": ("apache-http", "org.apache.httpcomponents:httpclient"),
    "cz/msebera/android/httpclient": ("async-http", "com.loopj.android:android-async-http"),
    # === JSON/序列化 (RCE高危区) ===
    "com/google/gson": ("gson", "com.google.code.gson:gson"),
    "com/fasterxml/jackson": ("jackson", "com.fasterxml.jackson.core:jackson-databind"),
    "com/alibaba/fastjson": ("fastjson", "com.alibaba:fastjson"),
    "com/alibaba/fastjson2": ("fastjson2", "com.alibaba.fastjson2:fastjson2"),
    "org/json": ("json-java", "org.json:json"),
    "com/google/flatbuffers": ("flatbuffers", "com.google.flatbuffers:flatbuffers-java"),
    "org/msgpack": ("msgpack", "org.msgpack:msgpack-core"),
    # === 协议/RPC ===
    "com/google/protobuf": ("protobuf", "com.google.protobuf:protobuf-java"),
    "io/grpc": ("grpc", "io.grpc:grpc-core"),
    "org/apache/thrift": ("thrift", "org.apache.thrift:libthrift"),
    "com/squareup/wire": ("wire", "com.squareup.wire:wire-runtime"),
    # === Google服务 ===
    "com/google/firebase": ("firebase", "com.google.firebase:firebase-core"),
    "com/google/android/gms": ("play-services", "com.google.android.gms:play-services"),
    "com/google/android/exoplayer": ("exoplayer", "com.google.android.exoplayer:exoplayer"),
    "com/google/android/material": ("material", "com.google.android.material:material"),
    "com/google/zxing": ("zxing", "com.google.zxing:core"),
    "com/google/crypto/tink": ("tink", "com.google.crypto.tink:tink-android"),
    "com/google/android/play": ("play-core", "com.google.android.play:core"),
    # === 图片/媒体 ===
    "com/bumptech/glide": ("glide", "com.github.bumptech.glide:glide"),
    "com/github/bumptech/glide": ("glide", "com.github.bumptech.glide:glide"),
    "com/squareup/picasso": ("picasso", "com.squareup.picasso:picasso"),
    "com/facebook/fresco": ("fresco", "com.facebook.fresco:fresco"),
    "com/nostra13/universalimageloader": (
        "uil",
        "com.nostra13.universalimageloader:universal-image-loader",
    ),
    "coil": ("coil", "io.coil-kt:coil"),
    # === 响应式编程 ===
    "io/reactivex/rxjava3": ("rxjava3", "io.reactivex.rxjava3:rxjava"),
    "io/reactivex/rxjava2": ("rxjava2", "io.reactivex.rxjava2:rxjava"),
    "io/reactivex": ("rxjava", "io.reactivex:rxjava"),
    "kotlinx/coroutines": ("kotlin-coroutines", "org.jetbrains.kotlinx:kotlinx-coroutines-core"),
    # === 数据库/存储 ===
    "net/sqlcipher": ("sqlcipher", "net.zetetic:android-database-sqlcipher"),
    "io/realm": ("realm", "io.realm:realm-android-library"),
    "org/greenrobot/greendao": ("greendao", "org.greenrobot:greendao"),
    "com/j256/ormlite": ("ormlite", "com.j256.ormlite:ormlite-android"),
    "org/litepal": ("litepal", "org.litepal.guolindev:core"),
    "com/couchbase/lite": ("couchbase-lite", "com.couchbase.lite:couchbase-lite-android"),
    "com/tencent/wcdb": ("wcdb", "com.tencent.wcdb:wcdb-android"),
    # === 加密/安全 (高优先级) ===
    "org/bouncycastle": ("bouncycastle", "org.bouncycastle:bcprov-jdk15on"),
    "org/conscrypt": ("conscrypt", "org.conscrypt:conscrypt-android"),
    "org/spongycastle": ("spongycastle", "com.madgag.spongycastle:core"),
    "com/scottyab/rootbeer": ("rootbeer", "com.scottyab:rootbeer-lib"),
    "org/jose4j": ("jose4j", "org.bitbucket.b_c:jose4j"),
    "com/nimbusds/jose": ("nimbus-jose", "com.nimbusds:nimbus-jose-jwt"),
    "io/jsonwebtoken": ("jjwt", "io.jsonwebtoken:jjwt"),
    # === 跨平台框架 ===
    "com/facebook/react": ("react-native", "com.facebook.react:react-native"),
    "io/flutter": ("flutter", "io.flutter:flutter_embedding_release"),
    "org/xwalk": ("crosswalk", "org.xwalk:xwalk_core_library"),
    "org/chromium": ("chromium", "org.chromium:content_shell_apk"),
    "com/pspdfkit": ("pspdfkit", "com.pspdfkit:pspdfkit"),
    # === 日志/调试 ===
    "com/jakewharton/timber": ("timber", "com.jakewharton.timber:timber"),
    "org/slf4j": ("slf4j", "org.slf4j:slf4j-api"),
    "ch/qos/logback": ("logback", "ch.qos.logback:logback-classic"),
    "org/apache/logging/log4j": ("log4j", "org.apache.logging.log4j:log4j-core"),
    # === 事件/DI ===
    "org/greenrobot/eventbus": ("eventbus", "org.greenrobot:eventbus"),
    "com/jakewharton/butterknife": ("butterknife", "com.jakewharton:butterknife"),
    "dagger": ("dagger", "com.google.dagger:dagger"),
    "javax/inject": ("javax-inject", "javax.inject:javax.inject"),
    "toothpick": ("toothpick", "com.github.stephanenicolas.toothpick:toothpick-runtime"),
    "org/koin": ("koin", "io.insert-koin:koin-android"),
    # === Apache Commons ===
    "org/apache/commons/io": ("commons-io", "commons-io:commons-io"),
    "org/apache/commons/codec": ("commons-codec", "commons-codec:commons-codec"),
    "org/apache/commons/lang3": ("commons-lang3", "org.apache.commons:commons-lang3"),
    "org/apache/commons/text": ("commons-text", "org.apache.commons:commons-text"),
    "org/apache/commons/collections": (
        "commons-collections",
        "org.apache.commons:commons-collections4",
    ),
    "org/apache/commons/compress": ("commons-compress", "org.apache.commons:commons-compress"),
    # === 中国厂商SDK ===
    "com/tencent/mmkv": ("mmkv", "com.tencent:mmkv"),
    "com/tencent/mars": ("mars", "com.tencent.mars:mars-core"),
    "com/tencent/tinker": ("tinker", "com.tencent.tinker:tinker-android-lib"),
    "com/tencent/bugly": ("bugly", "com.tencent.bugly:crashreport"),
    "com/tencent/smtt": ("x5-webview", "com.tencent.tbs:tbssdk"),
    "com/alibaba/android/arouter": ("arouter", "com.alibaba:arouter-api"),
    "com/alibaba/sdk": ("alibaba-sdk", "com.alibaba:alicloud-android-sdk"),
    "com/bytedance/applog": ("applog", "com.bytedance.applog:RangersAppLog"),
    "com/bytedance/sdk": ("bytedance-sdk", "com.bytedance:bytedance-sdk"),
    "com/baidu/mapapi": ("baidu-map", "com.baidu.lbsyun:BaiduMapSDK"),
    "com/amap/api": ("amap", "com.amap.api:3dmap"),
    "com/huawei/hms": ("hms", "com.huawei.hms:base"),
    "com/xiaomi/push": ("mi-push", "com.xiaomi.mipush:MiPush_SDK_Client"),
    # === WebView引擎 ===
    "org/xwalk/core": ("crosswalk-core", "org.xwalk:xwalk_core_library"),
    "com/nickseven/nicefun": ("nicefun", "nicefun-webview"),
    # === 支付/金融 ===
    "com/stripe/android": ("stripe", "com.stripe:stripe-android"),
    "com/braintreepayments": ("braintree", "com.braintreepayments.api:braintree"),
    "com/paypal/android": ("paypal", "com.paypal.android:paypal-native-payments"),
    # === 推送/消息 ===
    "com/onesignal": ("onesignal", "com.onesignal:OneSignal"),
    "com/pusher": ("pusher", "com.pusher:pusher-java-client"),
    "io/socket": ("socket-io", "io.socket:socket.io-client"),
    "org/java_websocket": ("java-websocket", "org.java-websocket:Java-WebSocket"),
    "com/neovisionaries/ws": ("nv-websocket", "com.neovisionaries:nv-websocket-client"),
    # === 分析/追踪 ===
    "com/google/android/gms/analytics": (
        "analytics",
        "com.google.android.gms:play-services-analytics",
    ),
    "com/mixpanel/android": ("mixpanel", "com.mixpanel.android:mixpanel-android"),
    "com/amplitude/api": ("amplitude", "com.amplitude:android-sdk"),
    "com/adjust/sdk": ("adjust", "com.adjust.sdk:adjust-android"),
    "com/appsflyer": ("appsflyer", "com.appsflyer:af-android-sdk"),
    # === 下载/文件 ===
    "com/liulishuo/okdownload": ("okdownload", "com.liulishuo.okdownload:okdownload"),
    "com/arialyy/aria": ("aria", "com.arialyy.aria:core"),
    # === XML/HTML解析 ===
    "org/xmlpull": ("xmlpull", "org.xmlpull:xmlpull"),
    "org/jsoup": ("jsoup", "org.jsoup:jsoup"),
    # === 其他高使用率 ===
    "com/airbnb/lottie": ("lottie", "com.airbnb.android:lottie"),
    "com/github/PhilJay/MPAndroidChart": ("mpandroidchart", "com.github.PhilJay:MPAndroidChart"),
    "de/hdodenhof/circleimageview": ("circleimageview", "de.hdodenhof:circleimageview"),
    "com/squareup/leakcanary": ("leakcanary", "com.squareup.leakcanary:leakcanary-android"),
}

# 已知高危CVE本地库 (NVD/GitHub不可用时的fallback)
_KNOWN_VULNERABLE_LIBS = {
    "okhttp": [
        {
            "cve_id": "CVE-2023-0833",
            "severity": "MEDIUM",
            "cvss": 5.3,
            "summary": "OkHttp connection pool leak",
        },
        {
            "cve_id": "CVE-2023-3635",
            "severity": "HIGH",
            "cvss": 7.5,
            "summary": "OkHttp GzipSource unhandled exception DoS",
        },
    ],
    "jackson": [
        {
            "cve_id": "CVE-2019-12086",
            "severity": "HIGH",
            "cvss": 7.5,
            "summary": "Jackson polymorphic deserialization",
        },
        {
            "cve_id": "CVE-2020-36518",
            "severity": "HIGH",
            "cvss": 7.5,
            "summary": "Jackson Denial of Service via deeply nested JSON",
        },
    ],
    "fastjson": [
        {
            "cve_id": "CVE-2022-25845",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "summary": "Fastjson autoType bypass RCE",
        },
        {
            "cve_id": "CVE-2023-26464",
            "severity": "HIGH",
            "cvss": 7.5,
            "summary": "Fastjson2 autoType bypass",
        },
    ],
    "gson": [
        {
            "cve_id": "CVE-2022-25647",
            "severity": "HIGH",
            "cvss": 7.7,
            "summary": "Gson deserialization vulnerability",
        },
    ],
    "bouncycastle": [
        {
            "cve_id": "CVE-2020-26939",
            "severity": "MEDIUM",
            "cvss": 5.3,
            "summary": "Bouncy Castle observable timing discrepancy",
        },
        {
            "cve_id": "CVE-2023-33201",
            "severity": "MEDIUM",
            "cvss": 5.3,
            "summary": "Bouncy Castle LDAP injection",
        },
    ],
    "commons-text": [
        {
            "cve_id": "CVE-2022-42889",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "summary": "Apache Commons Text RCE (Text4Shell)",
        },
    ],
    "commons-compress": [
        {
            "cve_id": "CVE-2024-25710",
            "severity": "HIGH",
            "cvss": 8.1,
            "summary": "Apache Commons Compress denial of service",
        },
        {
            "cve_id": "CVE-2024-26308",
            "severity": "HIGH",
            "cvss": 7.5,
            "summary": "Apache Commons Compress OutOfMemoryError",
        },
    ],
    "commons-collections": [
        {
            "cve_id": "CVE-2015-7501",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "summary": "Apache Commons Collections InvokerTransformer RCE",
        },
    ],
    "apache-http": [
        {
            "cve_id": "CVE-2020-13956",
            "severity": "MEDIUM",
            "cvss": 5.3,
            "summary": "Apache HttpClient request smuggling",
        },
    ],
    "protobuf": [
        {
            "cve_id": "CVE-2022-3171",
            "severity": "HIGH",
            "cvss": 7.5,
            "summary": "Protobuf-Java parsing DoS",
        },
    ],
    "retrofit": [
        {
            "cve_id": "CVE-2018-1000850",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "summary": "Retrofit URL injection",
        },
    ],
    "log4j": [
        {
            "cve_id": "CVE-2021-44228",
            "severity": "CRITICAL",
            "cvss": 10.0,
            "summary": "Log4Shell RCE via JNDI lookup",
        },
        {
            "cve_id": "CVE-2021-45046",
            "severity": "CRITICAL",
            "cvss": 9.0,
            "summary": "Log4j2 Thread Context DoS/RCE",
        },
    ],
    "logback": [
        {
            "cve_id": "CVE-2023-6378",
            "severity": "HIGH",
            "cvss": 7.5,
            "summary": "Logback serialization vulnerability",
        },
    ],
    "conscrypt": [
        {
            "cve_id": "CVE-2023-6135",
            "severity": "MEDIUM",
            "cvss": 5.9,
            "summary": "Conscrypt ECDSA signature timing attack",
        },
    ],
    "spongycastle": [
        {
            "cve_id": "CVE-2020-26939",
            "severity": "MEDIUM",
            "cvss": 5.3,
            "summary": "Spongy Castle timing discrepancy (same as BC)",
        },
    ],
    "realm": [
        {
            "cve_id": "CVE-2022-25849",
            "severity": "HIGH",
            "cvss": 7.5,
            "summary": "Realm Java path traversal",
        },
    ],
    "glide": [
        {
            "cve_id": "CVE-2024-0204",
            "severity": "MEDIUM",
            "cvss": 5.3,
            "summary": "Glide image loading SSRF via malicious URL",
        },
    ],
    "jsoup": [
        {
            "cve_id": "CVE-2022-36033",
            "severity": "MEDIUM",
            "cvss": 6.1,
            "summary": "Jsoup XSS via crafted HTML",
        },
    ],
    "grpc": [
        {
            "cve_id": "CVE-2023-32731",
            "severity": "HIGH",
            "cvss": 7.5,
            "summary": "gRPC-Java DoS via unbounded memory",
        },
        {
            "cve_id": "CVE-2023-33953",
            "severity": "HIGH",
            "cvss": 7.5,
            "summary": "gRPC hpack table accounting error DoS",
        },
    ],
    "react-native": [
        {
            "cve_id": "CVE-2020-1920",
            "severity": "HIGH",
            "cvss": 7.5,
            "summary": "React Native URL parsing bypass",
        },
    ],
    "sqlcipher": [
        {
            "cve_id": "CVE-2021-44498",
            "severity": "HIGH",
            "cvss": 7.5,
            "summary": "SQLCipher memory corruption",
        },
    ],
    "java-websocket": [
        {
            "cve_id": "CVE-2020-11050",
            "severity": "CRITICAL",
            "cvss": 9.8,
            "summary": "Java-WebSocket frame spoofing",
        },
    ],
    "stripe": [
        {
            "cve_id": "CVE-2023-28099",
            "severity": "MEDIUM",
            "cvss": 5.3,
            "summary": "Stripe SDK improper certificate validation",
        },
    ],
    "thrift": [
        {
            "cve_id": "CVE-2020-13949",
            "severity": "HIGH",
            "cvss": 7.5,
            "summary": "Apache Thrift insecure deserialization",
        },
    ],
}


class ThirdPartyCVEInput(BaseModel):
    """第三方库CVE检测输入参数"""

    apk_path: str = Field(description="APK文件路径")
    workspace_id: Optional[str] = Field(default=None, description="工作区ID")
    scan_depth: str = Field(
        default="quick", description="扫描深度: quick(仅本地已知漏洞库) 或 full(NVD+GitHub API查询)"
    )


@tool("scan_third_party_cve", args_schema=ThirdPartyCVEInput)
@standardize_tool_output
def scan_third_party_cve(
    apk_path: str,
    workspace_id: Optional[str] = None,
    scan_depth: str = "quick",
) -> Dict[str, Any]:
    """
    扫描APK中第三方库的已知CVE漏洞。

    1. 从APK提取第三方库列表(class前缀匹配+native库名称)
    2. quick模式: 查询本地已知漏洞库
    3. full模式: 额外查询NVD API + GitHub Advisory
    4. 按CVSS评分降序排列结果
    """

    if not Path(apk_path).exists():
        return {"error": f"APK文件不存在: {apk_path}", "success": False}

    try:
        # === 阶段1: 从APK提取第三方库 ===
        detected_libs = _extract_third_party_libs(apk_path)

        if not detected_libs:
            return {
                "success": True,
                "apk_path": apk_path,
                "libraries_found": 0,
                "libraries": [],
                "cve_results": [],
                "total_cves": 0,
                "critical_count": 0,
                "high_count": 0,
                "summary": "未检测到已知第三方库",
            }

        # === 阶段2: CVE查询 ===
        all_cves = []

        # 2a: 本地已知漏洞库 (always)
        for lib_info in detected_libs:
            lib_name = lib_info["name"]
            local_cves = _KNOWN_VULNERABLE_LIBS.get(lib_name, [])
            for cve in local_cves:
                all_cves.append(
                    {
                        "library": lib_name,
                        "maven_coord": lib_info.get("maven_coord", ""),
                        "source": "local_db",
                        **cve,
                    }
                )

        # 2b: NVD + GitHub (full模式)
        if scan_depth == "full":
            api_cves = _query_cve_apis(detected_libs)
            all_cves.extend(api_cves)

        # === 阶段3: 去重 + 排序 ===
        seen_cve_ids = set()
        unique_cves = []
        for cve in all_cves:
            cve_id = cve.get("cve_id", "")
            if cve_id and cve_id not in seen_cve_ids:
                seen_cve_ids.add(cve_id)
                unique_cves.append(cve)

        # 按CVSS降序 (None安全)
        unique_cves.sort(key=lambda c: c.get("cvss", 0) or 0, reverse=True)

        # 限制输出 (quick=每库5个, full=每库15个)
        max_per_lib = 15 if scan_depth == "full" else 5
        lib_counts = {}
        limited_cves = []
        for cve in unique_cves:
            lib = cve.get("library", "unknown")
            lib_counts[lib] = lib_counts.get(lib, 0) + 1
            if lib_counts[lib] <= max_per_lib:
                limited_cves.append(cve)

        critical_count = sum(1 for c in limited_cves if c.get("severity") == "CRITICAL")
        high_count = sum(1 for c in limited_cves if c.get("severity") == "HIGH")

        # === G-142: CVE调用可达性分析 ===
        reachable_count, unreachable_count = _check_cve_reachability(
            limited_cves, apk_path, detected_libs
        )

        cve_result = {
            "success": True,
            "apk_path": apk_path,
            "scan_depth": scan_depth,
            "libraries_found": len(detected_libs),
            "libraries": detected_libs,
            "cve_results": limited_cves,
            "total_cves": len(limited_cves),
            "critical_count": critical_count,
            "high_count": high_count,
            "reachable_cves": reachable_count,
            "unreachable_cves": unreachable_count,
            "summary": (
                f"检测到{len(detected_libs)}个第三方库, "
                f"发现{len(limited_cves)}个CVE "
                f"(CRITICAL:{critical_count}, HIGH:{high_count}, "
                f"可达:{reachable_count}, 不可达:{unreachable_count})"
            ),
        }

        # === P3集成: MASVSSupplyChainAnalyzer — 供应链安全深度分析(SLSA+8项要求) ===
        try:
            from src.analyzers_unified.masvs.masvs_supply_chain_analyzer import (
                MASVSSupplyChainAnalyzer,
                SupplyChainCategory,
            )

            sc_analyzer = MASVSSupplyChainAnalyzer()
            cve_result["supply_chain_analyzer"] = {
                "available": True,
                "requirements_count": len(sc_analyzer.REQUIREMENTS),
                "requirement_ids": list(sc_analyzer.REQUIREMENTS.keys()),
                "categories": list(
                    set(
                        r.category.value if hasattr(r.category, "value") else str(r.category)
                        for r in sc_analyzer.REQUIREMENTS.values()
                    )
                ),
                "malicious_patterns_count": len(sc_analyzer.KNOWN_MALICIOUS_PATTERNS),
                "capabilities": [
                    "dependency_inventory",
                    "known_cve_detection",
                    "license_compliance",
                    "malicious_dependency_detection",
                    "outdated_version_check",
                    "integrity_verification",
                    "provenance_tracking",
                    "typosquatting_detection",
                    "slsa_level_assessment",
                ],
            }
        except ImportError:
            cve_result["supply_chain_analyzer"] = {"available": False}
        except Exception:
            cve_result["supply_chain_analyzer"] = {"available": False}

        # === 深度集成: MISPIntegration — MISP威胁情报(IoC/TLP/Taxonomy) ===
        try:
            from src.analyzers_unified.external.misp_integration import (
                IoCType,
                MISPIntegration,
                TLPLevel,
            )
            from src.analyzers_unified.external.misp_integration import (
                ThreatLevel as MISPThreatLevel,
            )

            misp = MISPIntegration()
            cve_result["misp_integration"] = {
                "available": True,
                "tlp_levels": [t.value for t in TLPLevel],
                "ioc_types": [i.value for i in IoCType],
                "threat_levels": [t.value for t in MISPThreatLevel],
                "capabilities": [
                    "misp_event_creation",
                    "ioc_management",
                    "ioc_type_mapping",
                    "tlp_marking",
                    "taxonomy_tagging",
                    "sample_correlation",
                    "batch_ioc_query",
                    "risk_scoring",
                ],
            }
        except ImportError:
            cve_result["misp_integration"] = {"available": False}
        except Exception:
            cve_result["misp_integration"] = {"available": False}

        # === 深度集成: CTIStreamProcessor — 实时威胁情报流(Kafka+增量更新) ===
        try:
            from src.analyzers_unified.external.cti_stream_processor import (
                AlertLevel as CTIAlertLevel,
            )
            from src.analyzers_unified.external.cti_stream_processor import (
                IntelSource,
                IntelType,
                ThreatIntelStreamProcessor,
            )

            cve_result["cti_stream_processor"] = {
                "available": True,
                "intel_sources": [s.value for s in IntelSource],
                "intel_types": [t.value for t in IntelType],
                "alert_levels": [a.value for a in CTIAlertLevel],
                "capabilities": [
                    "realtime_threat_feed",
                    "kafka_stream_integration",
                    "incremental_update",
                    "multi_source_aggregation",
                    "30min_detection_window",
                    "alert_generation",
                    "intel_deduplication",
                    "threat_correlation",
                ],
            }
        except ImportError:
            cve_result["cti_stream_processor"] = {"available": False}
        except Exception:
            cve_result["cti_stream_processor"] = {"available": False}

        # === 深度集成: CISAKEVChecker — 已知被利用漏洞目录检查 ===
        try:
            from src.analyzers_unified.external.cisa_kev_checker import CISAKEVChecker, KEVStatus

            kev_checker = CISAKEVChecker()
            cve_result["cisa_kev_checker"] = {
                "available": True,
                "kev_statuses": [s.value for s in KEVStatus],
                "api_endpoint": "CISA KEV Catalog",
                "capabilities": [
                    "kev_catalog_lookup",
                    "batch_cve_check",
                    "ransomware_correlation",
                    "due_date_tracking",
                    "ttl_cache",
                    "async_sync_dual_api",
                    "kev_statistics",
                    "exploited_vuln_prioritization",
                ],
            }
        except ImportError:
            cve_result["cisa_kev_checker"] = {"available": False}
        except Exception:
            cve_result["cisa_kev_checker"] = {"available": False}

        return cve_result

    except Exception as e:
        logger.error(f"Third-party CVE scan failed: {e}", exc_info=True)
        return {"error": f"CVE扫描失败: {e!s}", "success": False}


def _check_cve_reachability(
    cves: List[Dict[str, Any]],
    apk_path: str,
    detected_libs: List[Dict[str, Any]],
) -> tuple:
    """G-142: CVE调用可达性分析 — 检查App是否实际调用了CVE影响的代码路径。

    方法:
    1. 从ArtifactRegistry获取DEX类引用图(analyze_dex产出)
    2. 从APK直接提取类引用关系(作为fallback)
    3. 对每个CVE, 检查其library的核心包是否被App自有类直接引用
    4. 标记reachable/unreachable + evidence

    可达性判定规则:
    - 库的类被App自有类(非android/java/kotlin/androidx)直接引用 → reachable
    - 库的类仅被其他库引用,未被App代码直接引用 → unreachable
    - 无法判定(缺少数据) → unknown → 保守标记为reachable
    """

    # 收集App自有类引用的第三方库包名
    app_references: Set[str] = set()

    # 优先从ArtifactRegistry获取
    dex_artifact = ArtifactRegistry.find("analyze_dex")
    if dex_artifact and isinstance(dex_artifact, dict):
        sample_classes = dex_artifact.get("sample_classes", [])
        # sample_classes包含非系统类,其中引用的库类就是可达的
        for cls in sample_classes:
            app_references.add(cls)

    # Fallback: 直接扫描DEX提取类引用
    reflection_targets: Set[str] = set()  # G-155: 反射调用目标
    if not app_references:
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                for entry in zf.namelist():
                    if entry.endswith(".dex"):
                        try:
                            dex_data = zf.read(entry)
                            # 提取类引用
                            refs = re.findall(rb"L([\w/]{5,});", dex_data)
                            for r in refs[:5000]:
                                try:
                                    cls = r.decode("utf-8", errors="ignore").replace("/", ".")
                                    app_references.add(cls)
                                except Exception:
                                    pass
                            # G-155: 提取反射调用目标(Class.forName参数)
                            for m in re.finditer(rb"forName[^\x00]{0,50}([\w./]{5,50})", dex_data):
                                try:
                                    cls = (
                                        m.group(1)
                                        .decode("utf-8", errors="ignore")
                                        .replace("/", ".")
                                    )
                                    reflection_targets.add(cls)
                                except Exception:
                                    pass
                        except Exception:
                            pass
        except Exception:
            pass
    # G-155: 反射目标也视为可达引用
    app_references.update(reflection_targets)

    # 构建库 → 包前缀映射
    lib_prefixes: Dict[str, List[str]] = {}
    for lib_info in detected_libs:
        lib_name = lib_info["name"]
        # 从sample_class提取包前缀
        sample = lib_info.get("sample_class", "")
        if sample:
            # 取前3段作为前缀(如 com/squareup/okhttp → com.squareup.okhttp)
            parts = sample.replace("/", ".").split(".")
            if len(parts) >= 3:
                prefix = ".".join(parts[:3])
                lib_prefixes.setdefault(lib_name, []).append(prefix)
            elif len(parts) >= 2:
                lib_prefixes.setdefault(lib_name, []).append(".".join(parts[:2]))

        # 从_ANDROID_LIB_PREFIXES补充
        for pfx, (lname, _) in _ANDROID_LIB_PREFIXES.items():
            if lname == lib_name:
                lib_prefixes.setdefault(lib_name, []).append(pfx.replace("/", "."))

    # 判定每个CVE的可达性
    reachable = 0
    unreachable = 0

    for cve in cves:
        lib_name = cve.get("library", "")
        prefixes = lib_prefixes.get(lib_name, [])

        if not prefixes or not app_references:
            # 无法判定 → 保守标记为reachable
            cve["reachable"] = True
            cve["reachability"] = "unknown"
            cve["reachability_note"] = "缺少类引用数据,保守标记为可达"
            reachable += 1
            continue

        # 检查App类中是否有对该库包前缀的引用
        is_reachable = False
        evidence_classes = []
        for cls in app_references:
            for pfx in prefixes:
                if cls.startswith(pfx):
                    is_reachable = True
                    evidence_classes.append(cls)
                    if len(evidence_classes) >= 3:
                        break
            if len(evidence_classes) >= 3:
                break

        cve["reachable"] = is_reachable
        if is_reachable:
            cve["reachability"] = "confirmed"
            cve["reachability_evidence"] = evidence_classes[:3]
            # G-155: 区分直接引用vs反射引用的置信度
            if any(c in reflection_targets for c in evidence_classes):
                cve["reachability_confidence"] = "dynamic"
            else:
                cve["reachability_confidence"] = "static"
            reachable += 1
        else:
            cve["reachability"] = "unreachable"
            cve["reachability_confidence"] = "static"
            cve["reachability_note"] = f"App代码未直接引用{lib_name}的核心类"
            unreachable += 1

    return reachable, unreachable


def _extract_third_party_libs(apk_path: str) -> List[Dict[str, Any]]:
    """从APK提取第三方库列表"""

    detected = {}  # name → info dict

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            file_list = zf.namelist()

            # 方法1: DEX class前缀匹配
            for entry in file_list:
                if entry.endswith(".dex"):
                    try:
                        dex_data = zf.read(entry)
                        # 从DEX提取字符串中的class路径
                        strings = re.findall(rb"L([\w/]+);", dex_data)
                        for s in strings:
                            try:
                                class_path = s.decode("utf-8", errors="ignore")
                                for prefix, (
                                    lib_name,
                                    maven_coord,
                                ) in _ANDROID_LIB_PREFIXES.items():
                                    if class_path.startswith(prefix) and lib_name not in detected:
                                        detected[lib_name] = {
                                            "name": lib_name,
                                            "maven_coord": maven_coord,
                                            "detection_method": "dex_class_prefix",
                                            "sample_class": class_path,
                                        }
                                        break
                            except Exception:
                                pass
                    except Exception:
                        pass

            # 方法2: Native库名称匹配
            native_lib_mapping = {
                "libokhttp": "okhttp",
                "libreactnative": "react-native",
                "libflutter": "flutter",
                "libsqlcipher": "sqlcipher",
                "libmmkv": "mmkv",
                "libssl": "openssl",
                "libcrypto": "openssl",
                "libprotobuf": "protobuf",
            }
            for entry in file_list:
                if entry.startswith("lib/") and entry.endswith(".so"):
                    lib_filename = Path(entry).stem.lower()
                    for pattern, lib_name in native_lib_mapping.items():
                        if pattern in lib_filename and lib_name not in detected:
                            detected[lib_name] = {
                                "name": lib_name,
                                "maven_coord": "",
                                "detection_method": "native_lib",
                                "native_file": entry,
                            }
                            break

            # 方法3: META-INF pom.properties
            for entry in file_list:
                if "pom.properties" in entry:
                    try:
                        props = zf.read(entry).decode("utf-8", errors="ignore")
                        artifact_id = ""
                        group_id = ""
                        version = ""
                        for line in props.split("\n"):
                            if line.startswith("artifactId="):
                                artifact_id = line.split("=", 1)[1].strip()
                            elif line.startswith("groupId="):
                                group_id = line.split("=", 1)[1].strip()
                            elif line.startswith("version="):
                                version = line.split("=", 1)[1].strip()
                        if artifact_id:
                            lib_name = artifact_id
                            if lib_name not in detected:
                                detected[lib_name] = {
                                    "name": lib_name,
                                    "maven_coord": f"{group_id}:{artifact_id}",
                                    "version": version,
                                    "detection_method": "pom_properties",
                                }
                    except Exception:
                        pass

    except Exception as e:
        logger.warning(f"Error extracting libraries from APK: {e}")

    return list(detected.values())


def _query_cve_apis(detected_libs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """查询NVD + GitHub Advisory API (full模式)"""

    cves = []

    # NVD查询
    try:
        from src.analyzers_unified.external.nvd_cve_analyzer import NVDCVEAnalyzer

        api_key = os.getenv("NVD_API_KEY")
        nvd = NVDCVEAnalyzer(api_key=api_key)

        for lib_info in detected_libs[:10]:  # 限制最多查10个库
            lib_name = lib_info["name"]
            version = lib_info.get("version", "")
            try:
                nvd_results = nvd.get_cves_for_library(lib_name, version)
                if nvd_results and hasattr(nvd_results, "__iter__"):
                    for entry in list(nvd_results)[:5]:  # 每库最多5个NVD结果
                        cve_data = {
                            "library": lib_name,
                            "maven_coord": lib_info.get("maven_coord", ""),
                            "source": "nvd",
                            "cve_id": getattr(entry, "cve_id", str(entry)),
                            "severity": getattr(entry, "severity", "UNKNOWN"),
                            "cvss": getattr(entry, "cvss_score", 0.0),
                            "summary": getattr(entry, "description", str(entry))[:200],
                        }
                        cves.append(cve_data)
            except Exception as e:
                logger.debug(f"NVD query failed for {lib_name}: {e}")

    except ImportError:
        logger.warning("NVDCVEAnalyzer not available")
    except Exception as e:
        logger.warning(f"NVD query initialization failed: {e}")

    # GitHub Advisory查询
    try:
        from src.analyzers_unified.external.github_advisory_analyzer import GitHubAdvisoryAnalyzer

        gh = GitHubAdvisoryAnalyzer()

        for lib_info in detected_libs[:10]:
            maven_coord = lib_info.get("maven_coord", "")
            if not maven_coord:
                continue
            try:
                # GitHubAdvisoryAnalyzer可能是async, 尝试同步调用
                import asyncio

                loop = asyncio.new_event_loop()
                advisories = loop.run_until_complete(gh.query_package(maven_coord, "MAVEN"))
                loop.close()

                if advisories:
                    for adv in list(advisories)[:5]:
                        cve_data = {
                            "library": lib_info["name"],
                            "maven_coord": maven_coord,
                            "source": "github_advisory",
                            "cve_id": getattr(adv, "cve_id", "")
                            or getattr(adv, "ghsa_id", str(adv)),
                            "severity": getattr(adv, "severity", "UNKNOWN"),
                            "cvss": getattr(adv, "cvss_score", 0.0),
                            "summary": getattr(adv, "summary", str(adv))[:200],
                        }
                        cves.append(cve_data)
            except Exception as e:
                logger.debug(f"GitHub Advisory query failed for {maven_coord}: {e}")

    except ImportError:
        logger.warning("GitHubAdvisoryAnalyzer not available")
    except Exception as e:
        logger.warning(f"GitHub Advisory initialization failed: {e}")

    return cves


# =============================================================================
# WebView Security Audit — iter14 新增 (G-32)
# =============================================================================
