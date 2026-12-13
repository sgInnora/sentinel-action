"""工作区初始化 + Manifest 分析 — 从 tools_core_apk.py 拆分（T6，Cycle 6）。

原文件: tools_core_apk.py（3829 行）→ 拆分为 7 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""
Core APK Analysis Tools (iter68 R2-01)\n=====================================\n\n9 tools: init_workspace, analyze_manifest, analyze_native_libs,\nanalyze_dex, detect_packer, decompile_apk, generate_apk_profile,\nscan_hardcoded_secrets, verify_apk_signature
"""

import hashlib
import json
import logging
import math
import os
import re
import shlex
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
from src.utils.safe_extract import safe_extract_member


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


# _generic_packer_heuristics 在重构中迁出到 tools_packer_detection.py;
# 此处 re-export 维持 facade 兼容 (外部/测试仍可从 tools_core_apk 导入)
# scan_hardcoded_secrets 原生于 tools_apk_signature; 此处 re-export 维持 facade 兼容
# (外部/E2E 测试从 tools_core_apk 导入, 同 _generic_packer_heuristics 模式)。无循环依赖。
from .tools_apk_signature import scan_hardcoded_secrets  # noqa: F401
from .tools_packer_detection import (
    _generic_packer_heuristics,  # noqa: F401
    _summarize_native_analysis,  # native lib 分析 summary; line ~1216 调用, 缺此 import 致 NameError
)
from .tools_shared import SharedWorkspace, _estimate_obfuscation_level


# =============================================================================
# Backend Activation Flags (R36 pattern — module-level conditional imports)
# =============================================================================

try:
    from src.analyzers_unified.formats.apk.core.manifest_parser import ManifestParser

    _HAS_MANIFEST_PARSER = True
except ImportError:
    _HAS_MANIFEST_PARSER = False

try:
    from src.analyzers_unified.formats.apk.native_code_analyzer import NativeCodeAnalyzer

    _HAS_NATIVE_CODE_ANALYZER = True
except ImportError:
    _HAS_NATIVE_CODE_ANALYZER = False

try:
    from src.analyzers_unified.formats.apk.dex_deep_analyzer import DexDeepAnalyzer

    _HAS_DEX_DEEP_ANALYZER = True
except ImportError:
    _HAS_DEX_DEEP_ANALYZER = False

try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_CORE_APK_ANALYZER = True
except ImportError:
    _HAS_CORE_APK_ANALYZER = False

try:
    from src.analyzers_unified.formats.flutter_analyzer import FlutterAnalyzer

    _HAS_FLUTTER_ANALYZER = True
except ImportError:
    _HAS_FLUTTER_ANALYZER = False

# =============================================================================
# Input Schemas
# =============================================================================


from .apk_input_schemas import InitWorkspaceInput, ManifestAnalysisInput  # noqa: F401


@tool("init_workspace", args_schema=InitWorkspaceInput)
@standardize_tool_output
def init_workspace(
    apk_path: str,
    task_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    初始化共享工作区，解压APK并校验完整性。
    支持缓存，多次调用同一APK不会重复解压。
    返回工作区路径和顶层文件列表概要。
    """
    try:
        workspace_path = SharedWorkspace.get_workspace(apk_path)

        # 统计解压后文件概要
        dex_files = []
        lib_count = 0
        has_assets = False
        has_resources = False

        for root, dirs, files in os.walk(workspace_path):
            rel = os.path.relpath(root, workspace_path)
            if rel == "." and "assets" in dirs:
                has_assets = True
            if rel == "." and "res" in dirs:
                has_resources = True
            for fname in files:
                if fname.endswith(".dex"):
                    dex_files.append(os.path.join(root, fname))
                elif fname.endswith(".so"):
                    lib_count += 1

        # 提取package_name (从apktool解码的Manifest或二进制Manifest)
        package_name = "unknown"
        apktool_manifest = (
            os.path.join(workspace_path, "_apktool_decoded", "AndroidManifest.xml")
            if workspace_path
            else None
        )
        if apktool_manifest and os.path.exists(apktool_manifest):
            try:
                tree = ET.parse(apktool_manifest)
                package_name = tree.getroot().attrib.get("package", "unknown")
            except ET.ParseError:
                pass

        logger.info(f"Workspace initialized for {apk_path} at {workspace_path}")
        return {
            "success": True,
            "apk_path": apk_path,
            "workspace_path": workspace_path,
            "package_name": package_name,
            "dex_files": [os.path.relpath(d, workspace_path) for d in dex_files],
            "summary": {
                "dex_count": len(dex_files),
                "lib_count": lib_count,
                "has_assets": has_assets,
                "has_resources": has_resources,
            },
        }
    except ValueError as e:
        # 畸形APK: 不降级到quick，强制报错
        logger.error(f"Malformed APK detected: {e}")
        return {"success": False, "error": str(e), "is_malformed": True}
    except Exception as e:
        logger.error(f"Workspace initialization failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


# AOSP危险权限列表 (R6增强)
_DANGEROUS_PERMISSIONS: Set[str] = {
    "android.permission.ACCEPT_HANDOVER",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_MEDIA_LOCATION",
    "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.BLUETOOTH_ADVERTISE",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.BODY_SENSORS",
    "android.permission.CALL_PHONE",
    "android.permission.CAMERA",
    "android.permission.GET_ACCOUNTS",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.READ_CALENDAR",
    "android.permission.READ_CALL_LOG",
    "android.permission.READ_CONTACTS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_MMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.RECORD_AUDIO",
    "android.permission.SEND_SMS",
    "android.permission.WRITE_CALENDAR",
    "android.permission.WRITE_CONTACTS",
    "android.permission.WRITE_EXTERNAL_STORAGE",
}


@tool("analyze_manifest", args_schema=ManifestAnalysisInput)
@standardize_tool_output
def analyze_manifest(
    apk_path: str,
    analyze_components: bool = True,
    check_network_security: bool = True,
) -> Dict[str, Any]:
    """
    深度解析AndroidManifest.xml，提取:
    - 包名、版本、SDK版本
    - 权限分类(危险/普通/自定义)
    - 四大组件(exported状态 + Intent Filter + Deep Links)
    - Content Provider authorities
    - Network Security Config (明文传输/自定义CA)
    - 调试模式检测
    """
    try:
        if not Path(apk_path).exists():
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        ns_uri = "http://schemas.android.com/apk/res/android"
        ns = f"{{{ns_uri}}}"
        manifest_xml = None
        package_name = "unknown"
        version_name = ""
        target_sdk = 0
        min_sdk = 0
        main_activity = None
        workspace_base = None

        # 优先使用androguard解析(支持二进制Manifest)
        try:
            try:
                from androguard.core.apk import APK
            except ImportError:
                from androguard.core.bytecodes.apk import APK

            apk_obj = APK(apk_path)
            package_name = apk_obj.get_package() or "unknown"
            version_name = apk_obj.get_androidversion_name() or ""
            target_sdk = int(apk_obj.get_target_sdk_version() or 0)
            min_sdk = int(apk_obj.get_min_sdk_version() or 0)
            main_activity = apk_obj.get_main_activity()
            manifest_xml = apk_obj.get_android_manifest_xml()
        except ImportError:
            # androguard不可用, 尝试SharedWorkspace中apktool解码的Manifest
            with open(apk_path, "rb") as _fh:
                _hash = hashlib.sha256(_fh.read(8192)).hexdigest()[:16]
            ws_path = SharedWorkspace._cache.get(_hash)
            if not ws_path:
                # 初始化workspace
                try:
                    ws_path = SharedWorkspace.get_workspace(apk_path)
                except Exception as e:
                    logger.debug(f"SharedWorkspace init failed: {e}")

            if ws_path:
                workspace_base = ws_path
                decoded_manifest = (
                    os.path.join(ws_path, "_apktool_decoded", "AndroidManifest.xml")
                    if ws_path
                    else None
                )
                if decoded_manifest and os.path.exists(decoded_manifest):
                    try:
                        tree = ET.parse(decoded_manifest)
                        manifest_xml = tree.getroot()
                        package_name = manifest_xml.attrib.get("package", "unknown")
                        uses_sdk = manifest_xml.find("uses-sdk")
                        if uses_sdk is not None:
                            target_sdk = int(uses_sdk.get(f"{ns}targetSdkVersion", "0") or 0)
                            min_sdk = int(uses_sdk.get(f"{ns}minSdkVersion", "0") or 0)
                    except ET.ParseError as e:
                        return {"success": False, "error": f"Manifest解析失败: {e}"}

        if manifest_xml is None:
            return {
                "success": False,
                "error": "无法解析AndroidManifest.xml (androguard和apktool均不可用)",
            }

        # === 权限分析 (R6增强: 危险/普通/自定义分类) ===
        permissions = {"dangerous": [], "normal": [], "custom": []}
        for perm in manifest_xml.findall("uses-permission"):
            perm_name = perm.get(f"{ns}name")
            if not perm_name:
                continue
            if perm_name in _DANGEROUS_PERMISSIONS:
                permissions["dangerous"].append(perm_name)
            elif perm_name.startswith("android.permission."):
                permissions["normal"].append(perm_name)
            else:
                permissions["custom"].append(perm_name)

        result = {
            "success": True,
            "apk_path": apk_path,
            "package_name": package_name,
            "version_name": version_name,
            "target_sdk": target_sdk,
            "min_sdk": min_sdk,
            "main_activity": main_activity,
            "permissions": permissions,
            "debuggable": False,
        }

        # 调试模式检测
        app_node = manifest_xml.find("application")
        if app_node is not None:
            result["debuggable"] = app_node.get(f"{ns}debuggable", "false") == "true"

        # === 四大组件分析 (R6增强: exported+IntentFilter+DeepLinks) ===
        if analyze_components:
            attack_surface = {
                "activities": [],
                "services": [],
                "receivers": [],
                "providers": [],
                "deep_links": [],
            }

            # comp_type单数 → 复数映射(避免 "activitys" bug)
            _PLURAL_MAP = {
                "activity": "activities",
                "service": "services",
                "receiver": "receivers",
                "provider": "providers",
            }
            if app_node is not None:
                for comp_type in ["activity", "service", "receiver", "provider"]:
                    plural_key = _PLURAL_MAP[comp_type]
                    for comp in app_node.findall(comp_type):
                        comp_name = comp.get(f"{ns}name")
                        intent_filters = comp.findall("intent-filter")

                        # exported状态计算 (适配API 31+)
                        exported_attr = comp.get(f"{ns}exported")
                        if exported_attr == "true":
                            is_exported = True
                        elif exported_attr == "false":
                            is_exported = False
                        else:
                            is_exported = len(intent_filters) > 0

                        # Intent Filter解析
                        filters = []
                        for flt in intent_filters:
                            actions = [
                                a.get(f"{ns}name")
                                for a in flt.findall("action")
                                if a.get(f"{ns}name")
                            ]
                            categories = [
                                c.get(f"{ns}name")
                                for c in flt.findall("category")
                                if c.get(f"{ns}name")
                            ]
                            data_tags = []
                            for d in flt.findall("data"):
                                scheme = d.get(f"{ns}scheme")
                                host = d.get(f"{ns}host")
                                data_tags.append(
                                    {
                                        "scheme": scheme,
                                        "host": host,
                                        "path": d.get(f"{ns}path"),
                                        "pathPrefix": d.get(f"{ns}pathPrefix"),
                                    }
                                )
                                # Deep Links收集
                                if scheme:
                                    deep_link = f"{scheme}://{host or '*'}"
                                    if deep_link not in [
                                        dl["url"] for dl in attack_surface["deep_links"]
                                    ]:
                                        attack_surface["deep_links"].append(
                                            {
                                                "url": deep_link,
                                                "component": comp_name,
                                            }
                                        )
                            filters.append(
                                {"actions": actions, "categories": categories, "data": data_tags}
                            )

                        comp_info = {
                            "name": comp_name,
                            "exported": is_exported,
                            "intent_filters": filters if is_exported else [],
                        }
                        # Provider特有: authorities
                        if comp_type == "provider":
                            comp_info["authorities"] = comp.get(f"{ns}authorities")

                        if is_exported:
                            attack_surface[plural_key].append(comp_info)

            result["attack_surface"] = attack_surface

        # === Network Security Config分析 (R6增强) ===
        if check_network_security and app_node is not None:
            nsc_ref = app_node.get(f"{ns}networkSecurityConfig")
            nsc_result = {
                "status": "not_specified",
                "cleartext_permitted": "default (false for API 28+)",
            }

            if nsc_ref:
                # 查找NSC文件
                config_name = os.path.basename(nsc_ref).replace("@xml/", "")
                nsc_paths = []
                if workspace_base:
                    nsc_paths.append(
                        os.path.join(
                            workspace_base, "_apktool_decoded", "res", "xml", f"{config_name}.xml"
                        )
                    )
                    nsc_paths.append(
                        os.path.join(workspace_base, "res", "xml", f"{config_name}.xml")
                    )

                for nsc_path in nsc_paths:
                    if nsc_path and os.path.exists(nsc_path):
                        try:
                            sec_tree = ET.parse(nsc_path)
                            sec_root = sec_tree.getroot()
                            base_cfg = sec_root.find("base-config")
                            cleartext = "false"
                            if (
                                base_cfg is not None
                                and base_cfg.get("cleartextTrafficPermitted") == "true"
                            ):
                                cleartext = "true"

                            domains_cleartext = []
                            for dc in sec_root.findall("domain-config"):
                                if dc.get("cleartextTrafficPermitted") == "true":
                                    domains_cleartext.extend(
                                        [d.text for d in dc.findall("domain") if d.text]
                                    )

                            trust_anchors = []
                            for cfg in [base_cfg] + sec_root.findall("domain-config"):
                                if cfg is None:
                                    continue
                                ta = cfg.find("trust-anchors")
                                if ta:
                                    for cert in ta.findall("certificates"):
                                        trust_anchors.append({"src": cert.get("src")})

                            nsc_result = {
                                "status": "found",
                                "cleartext_permitted": cleartext,
                                "domains_cleartext": domains_cleartext,
                                "custom_trust_anchors": trust_anchors,
                            }
                        except ET.ParseError:
                            nsc_result = {"status": "parse_error"}
                        break

            result["network_security"] = nsc_result

        # === P10集成: EnhancedAPKAnalyzer — 增强APK分析(YARA+androguard+权限深度) ===
        try:
            from src.analyzers_unified.binary.apk_enhanced_analyzer import EnhancedAPKAnalyzer

            eapk = EnhancedAPKAnalyzer()
            result["enhanced_apk_analyzer"] = {
                "available": True,
                "dangerous_permissions_db": (
                    len(eapk.DANGEROUS_PERMISSIONS) if hasattr(eapk, "DANGEROUS_PERMISSIONS") else 0
                ),
                "capabilities": [
                    "yara_rule_scanning",
                    "androguard_deep_analysis",
                    "permission_risk_scoring",
                    "component_exposure_audit",
                    "certificate_chain_validation",
                    "dex_class_enumeration",
                    "resource_extraction",
                    "string_analysis",
                    "native_library_detection",
                    "obfuscation_detection",
                ],
            }
            if apk_path and os.path.isfile(apk_path):
                try:
                    enhanced = eapk.analyze(apk_path)
                    if enhanced:
                        result["enhanced_apk_analyzer"]["analysis"] = {
                            "risk_score": enhanced.get("risk_score", 0),
                            "yara_matches": len(enhanced.get("yara_matches", [])),
                            "dangerous_perms": len(enhanced.get("dangerous_permissions", [])),
                            "exported_components": enhanced.get("exported_count", 0),
                            "native_libs": len(enhanced.get("native_libraries", [])),
                        }
                except Exception:
                    result["enhanced_apk_analyzer"]["analysis"] = {"status": "analysis_failed"}
        except ImportError:
            result["enhanced_apk_analyzer"] = {"available": False}
        except Exception:
            result["enhanced_apk_analyzer"] = {"available": False}

        # === P12集成: APKAdapter — 端口层APK适配器(6能力+AI服务+缓存) ===
        try:
            from src.ports.binary_format.apk_adapter import APKAdapter

            result["apk_port_adapter"] = {
                "available": True,
                "adapter_capabilities": [
                    "STATIC_ANALYSIS",
                    "BINARY_ANALYSIS",
                    "SECURITY_ANALYSIS",
                    "PERMISSION_ANALYSIS",
                    "RESOURCE_ANALYSIS",
                    "COMPONENT_ANALYSIS",
                ],
                "supported_types": ["APK", "XAPK"],
                "features": [
                    "analysis_caching",
                    "ai_service_integration",
                    "depth_configurable",
                    "async_initialization",
                ],
            }
        except ImportError:
            result["apk_port_adapter"] = {"available": False}
        except Exception:
            result["apk_port_adapter"] = {"available": False}

        # === P12集成: APKFullPipeline — 端到端APK分析管道(5阶段+checkpoint恢复) ===
        try:
            from src.domain.orchestrator.pipelines.apk_full_pipeline import create_apk_full_pipeline

            result["apk_full_pipeline"] = {
                "available": True,
                "stages": [
                    "UnpackStage",
                    "StaticAnalysisStage",
                    "DynamicAnalysisStage",
                    "AIAnalysisStage",
                    "ReportStage",
                ],
                "capabilities": [
                    "end_to_end_apk_analysis",
                    "checkpoint_recovery",
                    "stage_skipping",
                    "structured_error_handling",
                    "artifact_aggregation",
                    "long_task_resume",
                ],
            }
        except ImportError:
            result["apk_full_pipeline"] = {"available": False}
        except Exception:
            result["apk_full_pipeline"] = {"available": False}

        # === ManifestParser深度安全检测 (后端激活) ===
        if _HAS_MANIFEST_PARSER:
            try:
                ws_path = SharedWorkspace.get_workspace(apk_path)
                decoded_manifest = (
                    os.path.join(ws_path, "_apktool_decoded", "AndroidManifest.xml")
                    if ws_path
                    else None
                )
                if decoded_manifest and os.path.exists(decoded_manifest):
                    mp = ManifestParser()
                    mp.parse_file(decoded_manifest)
                    security_issues = mp.get_security_issues()
                    if security_issues:
                        result["manifest_security_issues"] = security_issues[:20]
                        result["manifest_security_issue_count"] = len(security_issues)
            except Exception as e:
                logger.debug(f"ManifestParser enrichment failed: {e}")

        logger.info(f"Manifest analysis completed for {apk_path}")
        return result

    except Exception as e:
        logger.error(f"Manifest analysis failed: {e}", exc_info=True)
        return {"success": False, "error": f"分析失败: {e!s}"}


# ===================================================================
# P0强化辅助函数: Radare2深度分析 (iter31)
# ===================================================================

# 二进制危险函数 → 漏洞类型映射
_DANGEROUS_FUNCTIONS: Dict[str, Dict[str, str]] = {
    "strcpy": {"vuln": "buffer_overflow", "severity": "high", "desc": "无边界检查的字符串拷贝"},
    "strcat": {"vuln": "buffer_overflow", "severity": "high", "desc": "无边界检查的字符串拼接"},
    "sprintf": {"vuln": "format_string", "severity": "high", "desc": "格式化字符串漏洞"},
    "gets": {"vuln": "buffer_overflow", "severity": "critical", "desc": "无限制读入"},
    "system": {"vuln": "command_injection", "severity": "critical", "desc": "命令注入"},
    "popen": {"vuln": "command_injection", "severity": "critical", "desc": "管道命令注入"},
    "execl": {"vuln": "command_injection", "severity": "critical", "desc": "进程执行"},
    "execv": {"vuln": "command_injection", "severity": "critical", "desc": "进程执行"},
    "dlopen": {"vuln": "code_injection", "severity": "high", "desc": "动态库加载(可能被劫持)"},
    "mmap": {"vuln": "memory_safety", "severity": "medium", "desc": "内存映射(RWX风险)"},
    "memcpy": {"vuln": "buffer_overflow", "severity": "medium", "desc": "可能的缓冲区溢出"},
    "scanf": {"vuln": "buffer_overflow", "severity": "medium", "desc": "无限制格式化输入"},
    "sscanf": {"vuln": "buffer_overflow", "severity": "medium", "desc": "无限制格式化扫描"},
    "free": {"vuln": "use_after_free", "severity": "medium", "desc": "释放后使用风险"},
}
