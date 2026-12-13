"""SSL 证书固定验证 + 设备农场连接 — 从 tools_runtime_analysis.py 拆分（T6 收尾，Cycle 10）。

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


class SSLPinningInput(BaseModel):
    """SSL Pinning验证输入"""

    apk_path: str = Field(description="APK文件路径")


# SSL Pinning检测模式
_SSL_PINNING_PATTERNS = [
    # (name, pattern_bytes, severity, description)
    (
        "okhttp_pinner",
        re.compile(rb"CertificatePinner|certificatePinner|\.pin\("),
        "info",
        "OkHttp CertificatePinner (标准实现)",
    ),
    (
        "trustmanager_custom",
        re.compile(rb"implements\s+X509TrustManager|TrustManagerFactory"),
        "info",
        "自定义TrustManager实现",
    ),
    (
        "network_security_config",
        re.compile(rb"network_security_config|<pin-set"),
        "info",
        "Android Network Security Config (推荐方式)",
    ),
    (
        "ssl_error_bypass",
        re.compile(rb"onReceivedSslError.*?proceed|setHostnameVerifier.*?ALLOW_ALL"),
        "critical",
        "SSL错误被忽略(MITM漏洞)",
    ),
    (
        "trustall_manager",
        re.compile(rb"TRUST_ALL|AcceptAll|TrustAll|AllTrustManager"),
        "critical",
        "信任所有证书(无效的SSL验证)",
    ),
    (
        "hostname_no_verify",
        re.compile(rb"ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|AllowAllHostnameVerifier"),
        "critical",
        "主机名验证被禁用",
    ),
    ("conscrypt_pin", re.compile(rb"org\.conscrypt|ConscryptEngine"), "info", "Conscrypt SSL引擎"),
    (
        "ssl_context_custom",
        re.compile(rb"SSLContext\.getInstance|SSLSocketFactory|HttpsURLConnection"),
        "medium",
        "自定义SSL上下文(需检查实现)",
    ),
]


@tool("verify_cert_pinning", args_schema=SSLPinningInput)
@standardize_tool_output
def verify_cert_pinning(
    apk_path: str,
) -> Dict[str, Any]:
    """
    验证APK的SSL证书固定实现 (iter14b G-43)。

    检测维度:
    - OkHttp CertificatePinner配置
    - 自定义X509TrustManager实现
    - Android Network Security Config
    - SSL错误忽略(onReceivedSslError+proceed)
    - 信任所有证书(TrustAll/AcceptAll)
    - 主机名验证禁用
    - 自定义SSLContext配置

    输出: SSL Pinning实现方式 + 安全等级 + bypass建议
    """
    try:
        if not apk_path or not os.path.exists(apk_path):
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        findings = []
        seen: Set[str] = set()
        files_scanned = 0
        has_pinning = False
        has_bypass_vuln = False
        nsc_found = False

        with zipfile.ZipFile(apk_path, "r") as zf:
            # 检查Network Security Config
            if "res/xml/network_security_config.xml" in zf.namelist():
                nsc_found = True
                try:
                    nsc_data = zf.read("res/xml/network_security_config.xml")
                    nsc_text = nsc_data.decode("utf-8", errors="ignore")
                    if "<pin-set" in nsc_text or "pin" in nsc_text.lower():
                        has_pinning = True
                        findings.append(
                            {
                                "type": "network_security_config_pin",
                                "severity": "info",
                                "file": "res/xml/network_security_config.xml",
                                "description": "Network Security Config中配置了证书固定(推荐方式)",
                            }
                        )
                    if "cleartextTrafficPermitted" in nsc_text:
                        cleartext = (
                            "true" in nsc_text.split("cleartextTrafficPermitted")[1][:20].lower()
                        )
                        if cleartext:
                            findings.append(
                                {
                                    "type": "cleartext_permitted",
                                    "severity": "high",
                                    "file": "res/xml/network_security_config.xml",
                                    "description": "Network Security Config允许明文流量",
                                }
                            )
                except Exception:
                    pass

            for entry in zf.namelist():
                if ".." in entry or entry.startswith("/"):
                    continue
                if not entry.endswith((".dex", ".xml")):
                    continue

                try:
                    data = zf.read(entry)
                    if len(data) > 30 * 1024 * 1024:
                        continue
                    files_scanned += 1

                    for name, pattern, severity, desc in _SSL_PINNING_PATTERNS:
                        matches = list(pattern.finditer(data))
                        if matches:
                            dedup = f"{name}:{entry}"
                            if dedup in seen:
                                continue
                            seen.add(dedup)

                            if severity == "info":
                                has_pinning = True
                            if severity == "critical":
                                has_bypass_vuln = True

                            findings.append(
                                {
                                    "type": name,
                                    "severity": severity,
                                    "file": entry,
                                    "match_count": len(matches),
                                    "description": desc,
                                }
                            )

                except Exception:
                    continue

        # 安全评估
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings.sort(key=lambda x: severity_order.get(x["severity"], 5))

        security_level = "unknown"
        if has_bypass_vuln:
            security_level = "vulnerable"
        elif has_pinning:
            security_level = "pinned"
        elif nsc_found:
            security_level = "partial"
        else:
            security_level = "no_pinning"

        bypass_suggestions = []
        if has_pinning:
            bypass_suggestions.extend(
                [
                    "Frida: 使用frida-ssl-pin-bypass通用脚本",
                    "Frida: Hook X509TrustManager.checkServerTrusted()返回空",
                    "Frida: Hook CertificatePinner.check()跳过验证",
                    "Objection: android sslpinning disable",
                ]
            )
        if has_bypass_vuln:
            bypass_suggestions.append("已检测到SSL验证被禁用,无需bypass")

        # === Phase 1增强: SSLPinningBypassEngine (iter163) ===
        engine_detections = []
        targeted_bypass_script = None
        try:
            from src.analyzers_unified.formats.apk.ssl_pinning_bypass import SSLPinningBypassEngine

            ssl_engine = SSLPinningBypassEngine()

            # 从APK提取strings用于检测
            with zipfile.ZipFile(apk_path, "r") as zf:
                apk_strings = []
                for entry in zf.namelist():
                    if entry.endswith(".dex"):
                        data = zf.read(entry)
                        apk_strings.extend(
                            s
                            for s in data.decode("utf-8", errors="ignore").split("\x00")
                            if len(s) > 6
                        )
                        if len(apk_strings) > 10000:
                            break

                # 字符串维度检测
                str_detections = ssl_engine.detect_from_strings(apk_strings[:10000])
                engine_detections.extend(str_detections)

                # AndroidManifest检测
                if "AndroidManifest.xml" in zf.namelist():
                    try:
                        manifest_xml = zf.read("AndroidManifest.xml").decode(
                            "utf-8", errors="ignore"
                        )
                        nsc_detections = ssl_engine.detect_network_security_config(manifest_xml)
                        engine_detections.extend(nsc_detections)
                    except Exception:
                        pass

            # 生成针对性bypass脚本
            if engine_detections:
                targeted_bypass_script = ssl_engine.generate_bypass_script(targeted=True)
                for det in engine_detections:
                    if hasattr(det, "technique") and hasattr(det, "confidence"):
                        dedup_key = f"ssl_engine:{det.technique}"
                        if dedup_key not in seen:
                            seen.add(dedup_key)
                            findings.append(
                                {
                                    "type": f"ssl_engine_{det.technique}",
                                    "severity": "info" if det.bypass_available else "medium",
                                    "file": getattr(det, "class_name", "unknown"),
                                    "description": f"SSLPinningBypassEngine: {det.technique} "
                                    f"(confidence={det.confidence:.2f})",
                                }
                            )
                            if not has_pinning:
                                has_pinning = True
        except ImportError:
            pass
        except Exception as e:
            logger.debug(f"SSLPinningBypassEngine analysis skipped: {e}")

        result = {
            "success": True,
            "apk_path": apk_path,
            "files_scanned": files_scanned,
            "has_ssl_pinning": has_pinning,
            "has_bypass_vulnerability": has_bypass_vuln,
            "has_network_security_config": nsc_found,
            "security_level": security_level,
            "total_findings": len(findings),
            "findings": findings[:30],
            "bypass_suggestions": bypass_suggestions,
            "ssl_engine_detections": len(engine_detections),
            "targeted_bypass_script": (
                targeted_bypass_script[:2000] if targeted_bypass_script else None
            ),
        }

        # === 深度集成: CertificateAnalyzer — 原生证书分析(V4签名/Merkle树/签名轮换) ===
        try:
            from src.analyzers_unified.static_analyzer.android.certificate_analyzer import (
                CertificateAnalyzer as NativeCertAnalyzer,
            )
            from src.analyzers_unified.static_analyzer.android.certificate_analyzer import (
                SignatureAlgorithmId,
                SignatureRotationInfo,
                SignatureV4Info,
            )

            cert_analyzer = NativeCertAnalyzer()
            cert_result = cert_analyzer.analyze(apk_path)
            result["native_cert_analyzer"] = {
                "available": True,
                "signature_versions": cert_result.get("signature_versions", {}),
                "certificate_count": len(cert_result.get("certificates", [])),
                "security_issues": cert_result.get("security_issues", [])[:10],
                "v4_signature": cert_analyzer.get_signature_v4_info(),
                "signature_rotation": cert_analyzer.get_signature_rotation_info(),
                "android15_compatible": cert_analyzer.is_android15_compatible(),
                "supported_algorithms": [alg.name for alg in SignatureAlgorithmId],
                "capabilities": [
                    "v1_v2_v3_v4_signature_analysis",
                    "merkle_tree_verification",
                    "fsverity_metadata_parsing",
                    "signature_rotation_v3_1",
                    "rollback_protection_check",
                    "incremental_install_detection",
                    "hardcoded_cert_scanning",
                    "keytool_cert_parsing",
                    "apksigner_integration",
                    "android15_compatibility_check",
                ],
            }
        except ImportError:
            result["native_cert_analyzer"] = {"available": False}
        except Exception as cert_err:
            result["native_cert_analyzer"] = {"available": False, "error": str(cert_err)[:200]}

        return result

    except zipfile.BadZipFile:
        return {"success": False, "error": "不是有效的ZIP/APK文件"}
    except Exception as e:
        logger.error(f"SSL pinning verification failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


_DEVICE_FARM_PROVIDERS: Dict[str, Dict[str, Any]] = {
    "local_usb": {
        "name": "Local USB/Emulator",
        "type": "local",
        "connect_cmd": "adb devices",
        "requires_auth": False,
    },
    "aws_device_farm": {
        "name": "AWS Device Farm",
        "type": "cloud",
        "endpoint_env": "AWS_DEVICE_FARM_ARN",
        "requires_auth": True,
        "auth_env": ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"],
    },
    "firebase_test_lab": {
        "name": "Firebase Test Lab",
        "type": "cloud",
        "endpoint_env": "FIREBASE_PROJECT_ID",
        "requires_auth": True,
        "auth_env": ["GOOGLE_APPLICATION_CREDENTIALS"],
    },
    "browserstack": {
        "name": "BrowserStack App Automate",
        "type": "cloud",
        "endpoint_env": "BROWSERSTACK_USERNAME",
        "requires_auth": True,
        "auth_env": ["BROWSERSTACK_USERNAME", "BROWSERSTACK_ACCESS_KEY"],
    },
    "sauce_labs": {
        "name": "Sauce Labs Real Devices",
        "type": "cloud",
        "endpoint_env": "SAUCE_USERNAME",
        "requires_auth": True,
        "auth_env": ["SAUCE_USERNAME", "SAUCE_ACCESS_KEY"],
    },
    "remote_adb": {
        "name": "Remote ADB (adb connect)",
        "type": "remote",
        "connect_cmd": "adb connect {host}:{port}",
        "requires_auth": False,
    },
}


class DeviceFarmInput(BaseModel):
    """Device Farm连接输入"""

    provider: str = Field(
        default="local_usb",
        description="设备提供商: local_usb/aws_device_farm/firebase_test_lab/browserstack/sauce_labs/remote_adb",
    )
    device_spec: str = Field(
        default="",
        description="设备规格(如'Pixel 6, Android 13'或远程地址'192.168.1.100:5555')",
    )
    apk_path: str = Field(default="", description="APK路径(云端需上传)")


@tool("connect_device_farm", args_schema=DeviceFarmInput)
@standardize_tool_output
def connect_device_farm(
    provider: str = "local_usb",
    device_spec: str = "",
    apk_path: str = "",
) -> Dict[str, Any]:
    """
    Device Farm适配器 — 统一本地/云端/远程设备连接 (iter65 R2-13)。

    抽象层支持6种设备源:
    1. local_usb: 本地USB连接的Android设备/模拟器
    2. aws_device_farm: AWS Device Farm云设备
    3. firebase_test_lab: Firebase Test Lab
    4. browserstack: BrowserStack App Automate
    5. sauce_labs: Sauce Labs Real Devices
    6. remote_adb: 远程ADB连接(adb connect host:port)

    返回统一的设备句柄,供后续动态分析工具(explore_ui_monkey等)使用。
    """
    provider_info = _DEVICE_FARM_PROVIDERS.get(provider)
    if not provider_info:
        return {
            "success": False,
            "error": f"未知提供商: {provider}",
            "supported_providers": list(_DEVICE_FARM_PROVIDERS.keys()),
        }

    result: Dict[str, Any] = {
        "provider": provider,
        "provider_name": provider_info["name"],
        "provider_type": provider_info["type"],
        "device_spec": device_spec,
        "connected": False,
        "device_id": "",
        "capabilities": [],
    }

    if provider == "local_usb":
        result.update(_connect_local_usb(device_spec))
    elif provider == "remote_adb":
        result.update(_connect_remote_adb(device_spec))
    elif provider_info["type"] == "cloud":
        result.update(_check_cloud_provider(provider, provider_info))
    else:
        result["error"] = f"未实现的提供商: {provider}"

    # APK上传能力检测
    if apk_path and result.get("connected"):
        if provider_info["type"] == "cloud":
            result["apk_upload"] = {
                "required": True,
                "path": apk_path,
                "status": "pending",
                "upload_cmd": _get_upload_command(provider, apk_path),
            }
        elif provider_info["type"] in ("local", "remote"):
            result["apk_upload"] = {
                "required": True,
                "path": apk_path,
                "status": "ready",
                "install_cmd": f"adb -s {result.get('device_id', '')} install -r '{apk_path}'",
            }

    # === 深化: EnhancedAVDPoolManager — 实际初始化池管理器 ===
    try:
        from src.analyzers_unified.core.dynamic_analysis.enhanced_avd_pool_manager import (
            EnhancedAVDPoolManager,
        )

        avd_pool = EnhancedAVDPoolManager()
        result["avd_pool"] = {
            "available": True,
            "features": [
                "priority_task_queue",
                "auto_scaling",
                "performance_based_allocation",
                "self_healing",
            ],
            "pool_size": getattr(avd_pool, "pool_size", 0),
            "max_instances": getattr(avd_pool, "max_instances", 0),
        }
    except ImportError:
        result["avd_pool_available"] = False
    except Exception as avd_err:
        result["avd_pool"] = {"available": False, "error": str(avd_err)[:100]}

    # === Frida集成: FridaDevicePool — 多设备并行分析+任务调度 ===
    try:
        from src.analyzers_unified.binary.frida_device_pool import (
            AnalysisTask,
            DeviceStatus,
            FridaDevicePool,
        )
        from src.analyzers_unified.binary.frida_device_pool import DeviceInfo as PoolDeviceInfo

        pool = FridaDevicePool()
        result["frida_device_pool"] = {
            "available": True,
            "device_statuses": [ds.value for ds in DeviceStatus],
            "device_info_fields": [
                "device_id",
                "name",
                "device_type",
                "status",
                "current_task",
                "last_used",
                "error_count",
                "metadata",
            ],
            "analysis_task_fields": [
                "task_id",
                "apk_path",
                "package_name",
                "script_names",
                "priority",
                "status",
                "device_id",
                "result",
                "error",
            ],
            "pool_config": {
                "max_devices": getattr(pool, "max_devices", 0),
                "max_concurrent": getattr(pool, "max_concurrent", 0),
            },
            "capabilities": [
                "multi_device_discovery",
                "device_registration",
                "task_scheduling",
                "load_balancing",
                "device_health_check",
                "failover_support",
                "priority_queue",
                "concurrent_analysis",
                "error_recovery",
                "device_status_tracking",
            ],
        }
    except ImportError:
        result["frida_device_pool"] = {"available": False}
    except Exception:
        result["frida_device_pool"] = {"available": False}

    # R36: Backend activation — WalletSecurityAnalyzer (iter68)
    if _HAS_WALLET_ANALYZER:
        try:
            wallet_analyzer = WalletSecurityAnalyzer()
            result["wallet_security_analyzer"] = {
                "available": True,
                "supported_wallet_types": [
                    wt.value if hasattr(wt, "value") else str(wt)
                    for wt in (
                        wallet_analyzer.SUPPORTED_WALLETS
                        if hasattr(wallet_analyzer, "SUPPORTED_WALLETS")
                        else []
                    )
                ][:5],
                "supported_chains": [
                    cc.value if hasattr(cc, "value") else str(cc)
                    for cc in (
                        wallet_analyzer.SUPPORTED_CHAINS
                        if hasattr(wallet_analyzer, "SUPPORTED_CHAINS")
                        else []
                    )
                ][:5],
                "capabilities": [
                    "wallet_detection",
                    "key_derivation_analysis",
                    "mnemonic_storage_audit",
                    "encryption_layer_assessment",
                    "signing_security_evaluation",
                    "rpc_connection_verification",
                ],
            }
        except Exception as wsa_err:
            result["wallet_security_analyzer"] = {
                "available": False,
                "error": str(wsa_err)[:100],
            }

    result["success"] = True
    return result


def _connect_local_usb(device_spec: str) -> Dict[str, Any]:
    """连接本地USB设备/模拟器"""
    try:
        proc = subprocess.run(
            ["adb", "devices"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        devices = []
        for line in proc.stdout.strip().split("\n")[1:]:
            parts = line.strip().split("\t")
            if len(parts) == 2 and parts[1] in ("device", "emulator"):
                devices.append({"id": parts[0], "state": parts[1]})

        if not devices:
            return {
                "connected": False,
                "error": "未检测到本地设备(请检查USB连接或启动模拟器)",
                "hint": "启动模拟器: emulator -avd sentinel_test",
            }

        # 选择匹配的设备
        selected = devices[0]
        if device_spec:
            for d in devices:
                if device_spec in d["id"]:
                    selected = d
                    break

        # 获取设备信息
        info = _get_adb_device_info(selected["id"])
        return {
            "connected": True,
            "device_id": selected["id"],
            "device_state": selected["state"],
            "device_info": info,
            "available_devices": len(devices),
            "capabilities": ["adb", "frida", "monkey", "screenshot"],
        }
    except FileNotFoundError:
        return {"connected": False, "error": "ADB未安装或不在PATH中"}
    except Exception as e:
        return {"connected": False, "error": str(e)[:300]}


def _connect_remote_adb(device_spec: str) -> Dict[str, Any]:
    """连接远程ADB设备"""
    if not device_spec:
        return {"connected": False, "error": "需要指定远程地址(host:port)"}

    # 解析地址
    if ":" not in device_spec:
        device_spec = f"{device_spec}:5555"

    try:
        proc = subprocess.run(
            ["adb", "connect", device_spec],
            capture_output=True,
            text=True,
            timeout=10,
        )
        output = proc.stdout.strip()
        connected = "connected" in output.lower() and "unable" not in output.lower()

        if connected:
            info = _get_adb_device_info(device_spec)
            return {
                "connected": True,
                "device_id": device_spec,
                "device_info": info,
                "capabilities": ["adb", "frida", "monkey", "screenshot"],
            }
        return {
            "connected": False,
            "error": f"连接失败: {output}",
        }
    except FileNotFoundError:
        return {"connected": False, "error": "ADB未安装"}
    except subprocess.TimeoutExpired:
        return {"connected": False, "error": f"连接超时: {device_spec}"}
    except Exception as e:
        return {"connected": False, "error": str(e)[:300]}


def _check_cloud_provider(provider: str, info: Dict[str, Any]) -> Dict[str, Any]:
    """检查云设备提供商配置"""
    missing_env = []
    for env_var in info.get("auth_env", []):
        if not os.environ.get(env_var):
            missing_env.append(env_var)

    if missing_env:
        return {
            "connected": False,
            "error": f"缺少环境变量: {', '.join(missing_env)}",
            "setup_hint": f"请设置: export {missing_env[0]}=<your_value>",
            "capabilities": [],
        }

    # 有凭证 → 标记为可用(实际连接由具体Provider SDK处理)
    cap_map = {
        "aws_device_farm": ["remote_install", "screenshot", "video", "log_capture"],
        "firebase_test_lab": ["remote_install", "screenshot", "log_capture", "robo_test"],
        "browserstack": ["remote_install", "screenshot", "video", "appium"],
        "sauce_labs": ["remote_install", "screenshot", "video", "appium"],
    }
    return {
        "connected": True,
        "device_id": f"cloud:{provider}",
        "capabilities": cap_map.get(provider, []),
        "auth_status": "configured",
        "note": f"云端设备将在执行时按需分配(provider={provider})",
    }


def _get_adb_device_info(device_id: str) -> Dict[str, str]:
    """获取ADB设备基本信息"""
    info = {}
    props = {
        "model": "ro.product.model",
        "brand": "ro.product.brand",
        "android_version": "ro.build.version.release",
        "sdk_version": "ro.build.version.sdk",
        "abi": "ro.product.cpu.abi",
    }
    for key, prop in props.items():
        try:
            proc = subprocess.run(
                ["adb", "-s", device_id, "shell", "getprop", prop],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                info[key] = proc.stdout.strip()
        except Exception:
            pass
    return info


def _get_upload_command(provider: str, apk_path: str) -> str:
    """获取云端APK上传命令"""
    cmds = {
        "aws_device_farm": f"aws devicefarm create-upload --project-arn $AWS_DEVICE_FARM_ARN --name {os.path.basename(apk_path)} --type ANDROID_APP",
        "firebase_test_lab": f"gcloud firebase test android run --app {apk_path}",
        "browserstack": f"curl -u $BROWSERSTACK_USERNAME:$BROWSERSTACK_ACCESS_KEY -X POST https://api-cloud.browserstack.com/app-automate/upload -F file=@{apk_path}",
        "sauce_labs": f"curl -u $SAUCE_USERNAME:$SAUCE_ACCESS_KEY -X POST https://api.us-west-1.saucelabs.com/v1/storage/upload -F payload=@{apk_path}",
    }
    return cmds.get(provider, f"# Upload {apk_path} to {provider}")


# =============================================================================
# iter16 M2: Monkey随机遍历 + 截图 + VLM离线分析 (G-47/G-55)
# =============================================================================
