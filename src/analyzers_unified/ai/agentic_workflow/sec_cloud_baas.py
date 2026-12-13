"""云/BaaS 安全 + 供应链签名对比 — 从 tools_security_scan.py 拆分（T5，Cycle 5）。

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


class CloudBaaSInput(BaseModel):
    """云服务BaaS安全检测输入"""

    apk_path: str = Field(..., description="APK文件路径")
    workspace: str = Field("", description="工作空间路径")
    verify_endpoints: bool = Field(False, description="是否在线验证发现的云端点(需网络)")


# Firebase配置模式
_FIREBASE_PATTERNS = {
    "api_key": re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    "database_url": re.compile(r"https://[\w-]+\.firebaseio\.com"),
    "storage_bucket": re.compile(r"[\w-]+\.appspot\.com"),
    "project_id": re.compile(r'"project_id"\s*:\s*"([\w-]+)"'),
    "messaging_sender": re.compile(r'"gcm_defaultSenderId"\s*:\s*"(\d+)"'),
}

# AWS凭证模式
_AWS_PATTERNS = {
    "access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "secret_key": re.compile(r"(?:aws_secret_access_key|secret_key)\s*[=:]\s*([A-Za-z0-9/+=]{40})"),
    "cognito_pool": re.compile(
        r"(us|eu|ap|sa|ca|me|af)-(east|west|south|north|central|southeast|northeast)-\d:"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    ),
    "s3_bucket": re.compile(r"s3://[\w.-]+|[\w.-]+\.s3\.amazonaws\.com"),
    "arn": re.compile(r"arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{12}:[\w/+=,.@-]+"),
}

# GCP/Azure/其他云模式
_CLOUD_PATTERNS = {
    "gcp_service_account": re.compile(r'"type"\s*:\s*"service_account"'),
    "gcp_api_key": re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    "azure_connection_string": re.compile(
        r"DefaultEndpointsProtocol=https?;AccountName=[\w-]+;AccountKey=[A-Za-z0-9+/=]{44,}"
    ),
    "azure_sas_token": re.compile(r"[?&]sig=[A-Za-z0-9%+/=]{44,}"),
    "supabase_url": re.compile(r"https://[\w-]+\.supabase\.co"),
    "supabase_anon_key": re.compile(
        r"eyJ[A-Za-z0-9_-]{50,}\.eyJ[A-Za-z0-9_-]{50,}\.[A-Za-z0-9_-]+"
    ),
    "alibaba_access_key": re.compile(r"LTAI[0-9A-Za-z]{12,20}"),
}

# Firebase安全规则检测的已知不安全模式
_FIREBASE_INSECURE_RULES = [
    '".read": true',
    '".write": true',
    '"read": "true"',
    '"write": "true"',
    "allow read, write",
    "allow read, write: if true",
]


@tool("detect_cloud_baas_security", args_schema=CloudBaaSInput)
@standardize_tool_output
def detect_cloud_baas_security(
    apk_path: str, workspace: str = "", verify_endpoints: bool = False
) -> dict:
    """检测APK中的云服务(Firebase/AWS/GCP/Azure/Supabase)安全配置。

    现代移动应用大量依赖BaaS后端,凭证泄露和错误配置是最常见的安全风险:
    - Firebase: 数据库开放读写/API Key泄露/存储桶公开
    - AWS: AccessKey/SecretKey硬编码/Cognito配置错误
    - GCP: 服务账户JSON泄露
    - Azure: 连接字符串/SAS Token硬编码
    - Supabase: anon key权限过大

    此Tool执行:
    1. APK资源扫描(google-services.json/strings.xml等)
    2. DEX字符串提取中的云凭证模式匹配
    3. 云端点URL收集和分类
    4. (可选)在线验证Firebase/S3公开权限

    最佳使用时机: scan_secrets之后,与generate_report之前配合使用。
    """
    results = {
        "cloud_providers_detected": [],
        "credentials_found": [],
        "endpoints_discovered": [],
        "misconfigurations": [],
        "risk_level": "low",
        "risk_score": 0,
    }

    if not apk_path or not os.path.isfile(apk_path):
        results["error"] = f"APK文件不存在: {apk_path}"
        return results

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entries = zf.namelist()

            # === Phase 1: 配置文件扫描 ===
            _scan_config_files(zf, entries, results)

            # === Phase 2: 字符串资源扫描 ===
            _scan_string_resources(zf, entries, results)

            # === Phase 3: DEX字符串扫描 ===
            _scan_dex_strings(zf, entries, results)

            # === Phase 4: 聚合风险评估 ===
            _assess_cloud_risk(results)

        # === Phase 5: (可选)在线验证 ===
        if verify_endpoints:
            _verify_cloud_endpoints(results)

    except zipfile.BadZipFile:
        results["error"] = "不是有效的ZIP/APK文件"
    except Exception as e:
        logger.error("Cloud BaaS detection failed: %s", e, exc_info=True)
        results["error"] = str(e)

    return results


def _scan_config_files(zf: zipfile.ZipFile, entries: List[str], results: dict) -> None:
    """扫描APK中的云服务配置文件"""
    config_files = {
        "google-services.json": "Firebase",
        "GoogleService-Info.plist": "Firebase/GCP",
        "amplifyconfiguration.json": "AWS Amplify",
        "awsconfiguration.json": "AWS",
    }

    for entry in entries:
        basename = os.path.basename(entry)
        if basename in config_files:
            provider = config_files[basename]
            if provider not in results["cloud_providers_detected"]:
                results["cloud_providers_detected"].append(provider)

            try:
                raw = zf.read(entry).decode("utf-8", errors="replace")
                # Firebase google-services.json 解析
                if "google-services" in basename:
                    _parse_firebase_config(raw, results)
                elif "awsconfiguration" in basename or "amplify" in basename:
                    _parse_aws_config(raw, results)
            except Exception as e:
                logger.debug("Failed to parse %s: %s", entry, e)


def _parse_firebase_config(content: str, results: dict) -> None:
    """解析Firebase配置提取敏感信息"""
    try:
        config = json.loads(content)
    except json.JSONDecodeError:
        return

    # 提取project_info
    project_info = config.get("project_info", {})
    if project_info.get("firebase_url"):
        url = project_info["firebase_url"]
        results["endpoints_discovered"].append(
            {
                "type": "Firebase Realtime Database",
                "url": url,
                "risk": "high",
                "note": "数据库URL泄露,需验证安全规则",
            }
        )
    if project_info.get("storage_bucket"):
        bucket = project_info["storage_bucket"]
        results["endpoints_discovered"].append(
            {
                "type": "Firebase Storage",
                "url": f"gs://{bucket}",
                "risk": "medium",
                "note": "存储桶名称泄露",
            }
        )

    # 提取client信息
    for client in config.get("client", []):
        client_info = client.get("client_info", {})
        api_key_list = client.get("api_key", [])
        for ak in api_key_list:
            key = ak.get("current_key", "")
            if key:
                results["credentials_found"].append(
                    {
                        "type": "Firebase API Key",
                        "value_preview": key[:10] + "..." + key[-4:],
                        "source": "google-services.json",
                        "risk": "medium",
                        "note": "API Key本身不敏感,但可结合其他信息枚举资源",
                    }
                )


def _parse_aws_config(content: str, results: dict) -> None:
    """解析AWS配置"""
    try:
        config = json.loads(content)
    except json.JSONDecodeError:
        return

    if "AWS" not in results["cloud_providers_detected"]:
        results["cloud_providers_detected"].append("AWS")

    # Cognito检测
    cognito = config.get("CognitoUserPool", config.get("auth", {}))
    if isinstance(cognito, dict):
        pool_id = cognito.get("PoolId", cognito.get("userPoolId", ""))
        if pool_id:
            results["endpoints_discovered"].append(
                {
                    "type": "AWS Cognito User Pool",
                    "url": pool_id,
                    "risk": "medium",
                    "note": "Cognito Pool ID泄露,检查自注册和MFA配置",
                }
            )

    # S3检测
    s3 = config.get("S3TransferUtility", {})
    if isinstance(s3, dict):
        for _, bucket_config in s3.items():
            if isinstance(bucket_config, dict) and bucket_config.get("Bucket"):
                results["endpoints_discovered"].append(
                    {
                        "type": "AWS S3 Bucket",
                        "url": f"s3://{bucket_config['Bucket']}",
                        "risk": "high",
                        "note": "S3桶名称泄露,需验证公开访问策略",
                    }
                )


def _scan_string_resources(zf: zipfile.ZipFile, entries: List[str], results: dict) -> None:
    """扫描字符串资源中的云凭证"""
    target_files = [
        e
        for e in entries
        if e.endswith(".xml")
        and "res/" in e
        or e.endswith(".json")
        and "assets/" in e
        or e.endswith(".properties")
    ]

    for entry in target_files[:30]:  # 限制扫描数量
        try:
            raw = zf.read(entry)
            if len(raw) > 500_000:
                continue  # 跳过过大文件
            text = raw.decode("utf-8", errors="replace")
            _match_cloud_patterns(text, entry, results)
        except Exception:
            continue


def _scan_dex_strings(zf: zipfile.ZipFile, entries: List[str], results: dict) -> None:
    """从DEX文件提取字符串并扫描云凭证"""
    dex_files = [e for e in entries if e.endswith(".dex")]

    for dex_entry in dex_files[:5]:  # 最多扫描5个DEX
        try:
            raw = zf.read(dex_entry)
            # 快速字符串提取: ASCII printable sequences >= 8 chars
            strings = re.findall(rb"[\x20-\x7e]{8,200}", raw)
            text = "\n".join(s.decode("ascii", errors="replace") for s in strings[:5000])
            _match_cloud_patterns(text, dex_entry, results)
        except Exception:
            continue


def _match_cloud_patterns(text: str, source: str, results: dict) -> None:
    """在文本中匹配所有云服务模式"""
    seen_values = {c["value_preview"] for c in results["credentials_found"]}

    all_patterns = [
        ("Firebase", _FIREBASE_PATTERNS),
        ("AWS", _AWS_PATTERNS),
        ("Cloud", _CLOUD_PATTERNS),
    ]

    for provider_group, patterns in all_patterns:
        for pattern_name, regex in patterns.items():
            for match in regex.finditer(text):
                value = match.group(0)
                preview = value[:15] + "..." + value[-4:] if len(value) > 20 else value

                # 去重
                if preview in seen_values:
                    continue
                seen_values.add(preview)

                # 确定provider
                provider = provider_group
                risk = "medium"
                if "secret" in pattern_name or "connection_string" in pattern_name:
                    risk = "critical"
                elif "access_key" in pattern_name:
                    risk = "high"
                elif "api_key" in pattern_name:
                    risk = "medium"

                if provider not in results["cloud_providers_detected"]:
                    results["cloud_providers_detected"].append(provider)

                results["credentials_found"].append(
                    {
                        "type": pattern_name,
                        "value_preview": preview,
                        "source": source,
                        "risk": risk,
                    }
                )


def _assess_cloud_risk(results: dict) -> None:
    """聚合风险评估"""
    score = 0

    # 每个凭证计分
    risk_weights = {"critical": 30, "high": 20, "medium": 10, "low": 5}
    for cred in results["credentials_found"]:
        score += risk_weights.get(cred.get("risk", "low"), 5)

    # 每个暴露端点计分
    for ep in results["endpoints_discovered"]:
        score += risk_weights.get(ep.get("risk", "low"), 5)

    # 错误配置
    for mc in results["misconfigurations"]:
        score += risk_weights.get(mc.get("risk", "medium"), 10)

    # 风险等级
    if score >= 80:
        level = "critical"
    elif score >= 50:
        level = "high"
    elif score >= 20:
        level = "medium"
    else:
        level = "low"

    results["risk_score"] = min(score, 100)
    results["risk_level"] = level
    results["summary"] = (
        f"检测到 {len(results['cloud_providers_detected'])} 个云服务提供商, "
        f"{len(results['credentials_found'])} 个凭证, "
        f"{len(results['endpoints_discovered'])} 个端点, "
        f"风险等级: {level} ({score}/100)"
    )


def _verify_cloud_endpoints(results: dict) -> None:
    """在线验证云端点安全状态 (可选)"""
    import urllib.error
    import urllib.request

    for ep in results["endpoints_discovered"]:
        if ep["type"] == "Firebase Realtime Database":
            url = ep["url"]
            if not url.endswith("/"):
                url += "/"
            test_url = url + ".json"
            try:
                req = urllib.request.Request(test_url, method="GET")
                req.add_header("User-Agent", "Sentinel-Security-Scanner/0.3")
                with urllib.request.urlopen(req, timeout=5) as resp:
                    if resp.status == 200:
                        results["misconfigurations"].append(
                            {
                                "type": "Firebase DB publicly readable",
                                "url": test_url,
                                "risk": "critical",
                                "note": "Firebase数据库无需认证即可读取,存在严重数据泄露风险",
                            }
                        )
            except urllib.error.HTTPError as e:
                if e.code == 401:
                    ep["verified"] = "requires_auth"
                elif e.code == 403:
                    ep["verified"] = "forbidden"
            except Exception:
                ep["verified"] = "unreachable"

        elif ep["type"] == "AWS S3 Bucket":
            bucket_url = ep["url"]
            if bucket_url.startswith("s3://"):
                bucket_name = bucket_url[5:]
                test_url = f"https://{bucket_name}.s3.amazonaws.com/"
            else:
                test_url = f"https://{bucket_url}/"
            try:
                req = urllib.request.Request(test_url, method="GET")
                req.add_header("User-Agent", "Sentinel-Security-Scanner/0.3")
                with urllib.request.urlopen(req, timeout=5) as resp:
                    if resp.status == 200:
                        results["misconfigurations"].append(
                            {
                                "type": "S3 bucket publicly listable",
                                "url": test_url,
                                "risk": "critical",
                                "note": "S3桶可公开列出内容,检查ACL和Bucket Policy",
                            }
                        )
            except urllib.error.HTTPError as e:
                if e.code == 403:
                    ep["verified"] = "access_denied"
            except Exception:
                ep["verified"] = "unreachable"

    # 重新评估风险
    if results["misconfigurations"]:
        _assess_cloud_risk(results)


# =============================================================================
# Auto Unpack (frida-dexdump) — iter14 新增 (G-29)
# =============================================================================


# =============================================================================
# Supply Chain Signature Verification — iter71 G-138
# =============================================================================


class SupplyChainInput(BaseModel):
    """供应链签名一致性验证输入"""

    apk_path: str = Field(description="APK文件路径")
    workspace: str = Field(default="", description="工作区路径(可选)")


# 已知可信库的包名前缀 → 预期签名特征
_KNOWN_LIB_PREFIXES = {
    "libflutter.so": {"vendor": "Google/Flutter", "expect_signed": True},
    "libreactnativejni.so": {"vendor": "Meta/React Native", "expect_signed": True},
    "libil2cpp.so": {"vendor": "Unity", "expect_signed": True},
    "libwechatcommon.so": {"vendor": "Tencent/WeChat", "expect_signed": True},
    "libmmkv.so": {"vendor": "Tencent/MMKV", "expect_signed": True},
    "libsqlcipher.so": {"vendor": "Zetetic/SQLCipher", "expect_signed": True},
    "libcrypto.so": {"vendor": "OpenSSL", "expect_signed": False},
    "libssl.so": {"vendor": "OpenSSL", "expect_signed": False},
}


@tool("compare_supply_chain_signatures", args_schema=SupplyChainInput)
@standardize_tool_output
def compare_supply_chain_signatures(
    apk_path: str,
    workspace: str = "",
) -> Dict[str, Any]:
    """
    供应链签名一致性验证 (iter71 G-138)。

    比对APK中的native库(.so)的实际SHA256 digest与SBOM记录的hash，
    检测依赖混淆(Dependency Confusion)攻击和编译期投毒。

    检测维度:
    1. .so文件SHA256 digest提取和一致性校验
    2. SBOM(generate_sbom artifact)交叉比对
    3. 同名库跨架构digest一致性(arm64 vs armeabi-v7a)
    4. 已知可信库签名特征匹配
    5. 依赖混淆风险检测(同包名不同digest)
    """
    if not apk_path or not os.path.exists(apk_path):
        return {"success": False, "error": f"APK文件不存在: {apk_path}"}

    try:
        so_inventory: Dict[str, List[Dict]] = {}  # lib_name -> [{arch, path, sha256, size}]
        total_so = 0
        anomalies: List[Dict] = []
        sbom_mismatches: List[Dict] = []

        # 1. 提取所有.so文件的SHA256 digest
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if ".." in entry or entry.startswith("/"):
                    continue
                if not entry.endswith(".so"):
                    continue
                total_so += 1
                try:
                    data = zf.read(entry)
                    sha256 = hashlib.sha256(data).hexdigest()
                    # 解析架构 (lib/arm64-v8a/libfoo.so → arm64-v8a)
                    parts = entry.split("/")
                    arch = parts[1] if len(parts) >= 3 and parts[0] == "lib" else "unknown"
                    lib_name = parts[-1]

                    if lib_name not in so_inventory:
                        so_inventory[lib_name] = []
                    so_inventory[lib_name].append(
                        {
                            "arch": arch,
                            "path": entry,
                            "sha256": sha256,
                            "size": len(data),
                        }
                    )
                except Exception:
                    continue

        # 2. 跨架构digest一致性检查 — 同一库的不同架构不应有完全不同的大小比例
        for lib_name, entries in so_inventory.items():
            if len(entries) < 2:
                continue
            sizes = [e["size"] for e in entries]
            max_size = max(sizes)
            min_size = min(sizes)
            if min_size > 0 and max_size / min_size > 5.0:
                anomalies.append(
                    {
                        "type": "size_ratio_anomaly",
                        "lib": lib_name,
                        "severity": "high",
                        "detail": f"跨架构大小比例异常: max/min={max_size / min_size:.1f}x ({entries[0]['arch']}={sizes[0]}, {entries[-1]['arch']}={sizes[-1]})",
                        "entries": [
                            {"arch": e["arch"], "size": e["size"], "sha256": e["sha256"][:16]}
                            for e in entries
                        ],
                    }
                )

        # 3. 已知可信库匹配 — 检测是否存在已知库的伪造版本
        known_lib_matches = []
        for lib_name, entries in so_inventory.items():
            if lib_name in _KNOWN_LIB_PREFIXES:
                info = _KNOWN_LIB_PREFIXES[lib_name]
                for e in entries:
                    known_lib_matches.append(
                        {
                            "lib": lib_name,
                            "vendor": info["vendor"],
                            "arch": e["arch"],
                            "sha256": e["sha256"],
                            "size": e["size"],
                        }
                    )

        # 4. SBOM交叉比对 — 从ArtifactRegistry获取generate_sbom结果
        sbom_artifact = ArtifactRegistry.find("generate_sbom")
        sbom_components = []
        if isinstance(sbom_artifact, dict):
            sbom_data = sbom_artifact.get("data", sbom_artifact)
            sbom_components = sbom_data.get("components", [])
            # 构建SBOM的native lib hash索引
            sbom_hashes: Dict[str, str] = {}
            for comp in sbom_components:
                comp_name = comp.get("name", "")
                for h in comp.get("hashes", []):
                    if h.get("alg") == "SHA-256":
                        sbom_hashes[comp_name] = h["content"]
                # 也尝试直接hash字段
                if comp.get("sha256"):
                    sbom_hashes[comp_name] = comp["sha256"]

            # 比对实际.so与SBOM声明的hash
            for lib_name, entries in so_inventory.items():
                if lib_name in sbom_hashes:
                    sbom_hash = sbom_hashes[lib_name]
                    for e in entries:
                        if e["sha256"] != sbom_hash:
                            sbom_mismatches.append(
                                {
                                    "lib": lib_name,
                                    "arch": e["arch"],
                                    "actual_sha256": e["sha256"][:16] + "...",
                                    "sbom_sha256": sbom_hash[:16] + "...",
                                    "severity": "critical",
                                    "detail": "SBOM声明的hash与实际.so不匹配 — 可能被替换",
                                }
                            )

        # 5. 依赖混淆检测 — 检查是否有同名但完全不同内容的.so
        confusion_risks = []
        for lib_name, entries in so_inventory.items():
            unique_hashes = set(e["sha256"] for e in entries)
            # 同架构同名库出现不同hash是异常的
            arch_hash_map: Dict[str, Set[str]] = {}
            for e in entries:
                if e["arch"] not in arch_hash_map:
                    arch_hash_map[e["arch"]] = set()
                arch_hash_map[e["arch"]].add(e["sha256"])
            for arch, hashes in arch_hash_map.items():
                if len(hashes) > 1:
                    confusion_risks.append(
                        {
                            "lib": lib_name,
                            "arch": arch,
                            "unique_hashes": len(hashes),
                            "severity": "critical",
                            "detail": f"同架构同名库存在{len(hashes)}个不同版本 — 依赖混淆风险",
                        }
                    )

        # 6. 风险评分
        risk_score = 0
        risk_score += len(sbom_mismatches) * 30
        risk_score += len(confusion_risks) * 25
        risk_score += sum(10 for a in anomalies if a["severity"] in ("critical", "high"))
        risk_score = min(risk_score, 100)

        risk_level = (
            "CRITICAL"
            if risk_score >= 70
            else "HIGH"
            if risk_score >= 40
            else "MEDIUM"
            if risk_score >= 15
            else "LOW"
        )

        return {
            "success": True,
            "total_native_libs": total_so,
            "unique_libs": len(so_inventory),
            "known_lib_matches": len(known_lib_matches),
            "known_libs": known_lib_matches[:20],
            "sbom_correlated": bool(sbom_components),
            "sbom_mismatches": sbom_mismatches,
            "anomalies": anomalies,
            "confusion_risks": confusion_risks,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "lib_digest_summary": {
                name: {
                    "archs": [e["arch"] for e in entries],
                    "sha256_first": entries[0]["sha256"][:16] + "...",
                    "size_range": f"{min(e['size'] for e in entries)}-{max(e['size'] for e in entries)}",
                }
                for name, entries in list(so_inventory.items())[:30]
            },
        }

    except zipfile.BadZipFile:
        return {"success": False, "error": "不是有效的ZIP/APK文件"}
    except Exception as e:
        logger.error(f"Supply chain verification failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}
