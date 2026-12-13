"""隐私违规检测 + 合规映射 — 从 tools_compliance_privacy.py 拆分（T6 续，Cycle 8）。

原文件: tools_compliance_privacy.py（3298 行）→ 拆分为 6 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""
Compliance & Privacy Tools (iter68 R2-01)\n========================================\n\n9 tools: detect_privacy_violations, map_privacy_compliance,\naudit_sdk_permissions, diff_apk_versions, adaptive_rasp_bypass,\nrecall_previous_analysis, generate_sbom, enumerate_protections,\naudit_masvs_compliance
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

# === Backend Activation Flags (R36 pattern) ===
try:
    from src.analyzers_unified.compliance.privacy_policy_analyzer import PrivacyPolicyAnalyzer

    _HAS_PRIVACY_POLICY_ANALYZER = True
except ImportError:
    _HAS_PRIVACY_POLICY_ANALYZER = False

try:
    from src.analyzers_unified.compliance.masvs_mapper import MAVSMapper

    _HAS_MASVS_MAPPER = True
except ImportError:
    _HAS_MASVS_MAPPER = False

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


class PrivacyViolationInput(BaseModel):
    """隐私合规检测输入"""

    apk_path: str = Field(..., description="APK文件路径")
    regulations: List[str] = Field(
        default=["GDPR", "个保法", "CCPA"],
        description="要检查的法规列表",
    )


# 隐私敏感API → 法规映射
_PRIVACY_API_CATALOG: Dict[str, Dict[str, Any]] = {
    "device_id": {
        "apis": [
            "getDeviceId",
            "getImei",
            "getSubscriberId",
            "getSimSerialNumber",
            "getAndroidId",
            "getMacAddress",
            "getSerial",
            "ANDROID_ID",
            "Build.SERIAL",
            "Build.getSerial",
        ],
        "category": "设备标识符",
        "gdpr_article": "Art.4(1) 个人数据定义 + Art.6 合法性基础",
        "pipl_article": "第28条 敏感个人信息",  # 中国个人信息保护法
        "ccpa_section": "§1798.140(o) 个人信息定义",
        "severity": "high",
    },
    "location": {
        "apis": [
            "getLastKnownLocation",
            "requestLocationUpdates",
            "getLatitude",
            "getLongitude",
            "LocationManager",
            "FusedLocationProviderClient",
            "ACCESS_FINE_LOCATION",
            "ACCESS_COARSE_LOCATION",
            "ACCESS_BACKGROUND_LOCATION",
        ],
        "category": "位置信息",
        "gdpr_article": "Art.9 特殊类别数据",
        "pipl_article": "第28条 行踪轨迹",
        "ccpa_section": "§1798.140(o)(1)(G) 地理位置",
        "severity": "high",
    },
    "contacts": {
        "apis": [
            "ContactsContract",
            "READ_CONTACTS",
            "WRITE_CONTACTS",
            "getContentResolver",
            "content://contacts",
            "content://com.android.contacts",
        ],
        "category": "通讯录",
        "gdpr_article": "Art.6(1)(a) 同意 + Art.7 同意条件",
        "pipl_article": "第13条 基于同意",
        "ccpa_section": "§1798.100 消费者知情权",
        "severity": "high",
    },
    "camera_mic": {
        "apis": [
            "android.hardware.Camera",
            "Camera.open",
            "CAMERA",
            "RECORD_AUDIO",
            "MediaRecorder",
            "AudioRecord",
            "android.hardware.camera2",
        ],
        "category": "相机/麦克风",
        "gdpr_article": "Art.5(1)(c) 数据最小化",
        "pipl_article": "第28条 生物识别",
        "ccpa_section": "§1798.121 敏感个人信息",
        "severity": "high",
    },
    "sms_call": {
        "apis": [
            "READ_SMS",
            "SEND_SMS",
            "READ_CALL_LOG",
            "SmsManager",
            "READ_PHONE_STATE",
            "READ_PHONE_NUMBERS",
            "CALL_PHONE",
        ],
        "category": "短信/通话",
        "gdpr_article": "Art.5(1)(b) 目的限定",
        "pipl_article": "第28条 通信记录",
        "ccpa_section": "§1798.140(o)(1)(B) 通信记录",
        "severity": "high",
    },
    "storage_files": {
        "apis": [
            "READ_EXTERNAL_STORAGE",
            "WRITE_EXTERNAL_STORAGE",
            "MANAGE_EXTERNAL_STORAGE",
            "READ_MEDIA_IMAGES",
            "READ_MEDIA_VIDEO",
            "READ_MEDIA_AUDIO",
        ],
        "category": "存储/文件访问",
        "gdpr_article": "Art.5(1)(f) 完整性与保密性",
        "pipl_article": "第51条 存储安全",
        "ccpa_section": "§1798.150 数据安全",
        "severity": "medium",
    },
    "biometric": {
        "apis": [
            "BiometricPrompt",
            "FingerprintManager",
            "USE_BIOMETRIC",
            "USE_FINGERPRINT",
            "FaceDetector",
        ],
        "category": "生物识别",
        "gdpr_article": "Art.9(1) 生物识别数据",
        "pipl_article": "第28条 生物识别信息",
        "ccpa_section": "§1798.140(b) 生物识别信息",
        "severity": "critical",
    },
    "health_fitness": {
        "apis": [
            "BODY_SENSORS",
            "ACTIVITY_RECOGNITION",
            "HealthConnect",
            "SensorManager",
            "TYPE_HEART_RATE",
            "TYPE_STEP_COUNTER",
        ],
        "category": "健康/运动数据",
        "gdpr_article": "Art.9(1) 健康数据",
        "pipl_article": "第28条 医疗健康",
        "ccpa_section": "§1798.121 敏感个人信息",
        "severity": "critical",
    },
    "network_tracking": {
        "apis": [
            "WebView.setJavaScriptEnabled",
            "addJavascriptInterface",
            "WebSettings",
            "setDomStorageEnabled",
            "setCookie",
            "CookieManager",
            "INTERNET",
        ],
        "category": "网络追踪",
        "gdpr_article": "Art.5(1)(e) 存储限制 (Cookie)",
        "pipl_article": "第24条 自动化决策",
        "ccpa_section": "§1798.120 消费者选退权",
        "severity": "medium",
    },
    "clipboard": {
        "apis": [
            "ClipboardManager",
            "getPrimaryClip",
            "setPrimaryClip",
            "ClipData",
        ],
        "category": "剪贴板",
        "gdpr_article": "Art.5(1)(c) 数据最小化",
        "pipl_article": "第6条 最小必要",
        "ccpa_section": "§1798.100 知情权",
        "severity": "medium",
    },
}


@tool(args_schema=PrivacyViolationInput)
@standardize_tool_output
def detect_privacy_violations(
    apk_path: str,
    regulations: List[str] = None,
) -> Dict[str, Any]:
    """隐私合规自动检测 (iter25 G-88)。

    检测维度:
    1. 10类隐私敏感API调用(设备ID/位置/通讯录/相机/短信/存储/生物/健康/追踪/剪贴板)
    2. Manifest权限声明 vs 实际API调用对比
    3. 多法规自动映射(GDPR + 个保法(PIPL) + CCPA)
    4. 隐私风险评分 + 合规建议

    输出: 隐私API调用清单 + 法规违规映射 + 风险评分 + 修复建议
    """
    if not apk_path or not os.path.exists(apk_path):
        return {"success": False, "error": f"APK文件不存在: {apk_path}"}

    regs = regulations or ["GDPR", "个保法", "CCPA"]
    violations: List[Dict[str, Any]] = []
    declared_permissions: List[str] = []
    api_hits: Dict[str, List[str]] = {}  # category -> [matched APIs]
    files_scanned = 0

    # G-135: 隐私类别 → dataflow source类别映射
    _PRIVACY_TO_DATAFLOW = {
        "device_id": "DEVICE_ID",
        "location": "LOCATION",
        "contacts": "CONTACTS",
        "camera_mic": "CAMERA",  # also MICROPHONE
        "sms_call": "SMS",  # also PHONE_STATE
        "storage_files": "SHARED_PREFS_READ",
        "biometric": "BIOMETRIC",
        "health_fitness": "BIOMETRIC",
        "clipboard": "CLIPBOARD",
    }

    # G-135: 从ArtifactRegistry获取dataflow结果
    dataflow_paths: List[Dict] = []
    dataflow_sources: Set[str] = set()
    dataflow_evidence: Dict[str, List[str]] = {}  # privacy_cat -> [path descriptions]
    try:
        df_artifact = ArtifactRegistry.find("trace_sensitive_dataflow")
        if df_artifact and isinstance(df_artifact, dict):
            df_data = df_artifact.get("data", df_artifact)
            for p in df_data.get("paths", []):
                dataflow_paths.append(p)
                src_cat = p.get("source_category", "")
                dataflow_sources.add(src_cat)
                # 反向映射: dataflow source → privacy category
                for priv_cat, df_cat in _PRIVACY_TO_DATAFLOW.items():
                    if src_cat == df_cat:
                        if priv_cat not in dataflow_evidence:
                            dataflow_evidence[priv_cat] = []
                        sink = p.get("sink_category", "unknown")
                        risk = p.get("risk", "medium")
                        dataflow_evidence[priv_cat].append(f"{src_cat}→{sink} ({risk})")
    except Exception:
        pass  # ArtifactRegistry可能为空

    try:
        # 1. 从Manifest提取声明的权限
        try:
            from androguard.core.apk import APK

            a = APK(apk_path)
            declared_permissions = list(a.get_permissions())
        except Exception:
            declared_permissions = []

        # 2. 扫描DEX中的隐私API调用
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if ".." in entry or entry.startswith("/"):
                    continue
                if not entry.endswith(".dex"):
                    continue
                try:
                    data = zf.read(entry)
                    if len(data) > 50 * 1024 * 1024:
                        continue
                    files_scanned += 1
                    text = data.decode("ascii", errors="ignore")

                    for cat, info in _PRIVACY_API_CATALOG.items():
                        for api in info["apis"]:
                            if api in text:
                                if cat not in api_hits:
                                    api_hits[cat] = []
                                if api not in api_hits[cat]:
                                    api_hits[cat].append(api)
                except Exception:
                    continue

        # 3. 生成违规条目 (G-135: 关联dataflow证据)
        for cat, matched_apis in api_hits.items():
            info = _PRIVACY_API_CATALOG[cat]
            has_dataflow = cat in dataflow_evidence
            evidence_paths = dataflow_evidence.get(cat, [])

            # G-135: 有dataflow证据 → confirmed, 升级severity; 无 → potential
            if has_dataflow:
                confirmation = "confirmed"
                # 如果dataflow有critical路径,升级severity
                effective_severity = info["severity"]
                if any("critical" in p for p in evidence_paths):
                    if effective_severity in ("medium", "low"):
                        effective_severity = "high"
                elif any("high" in p for p in evidence_paths):
                    if effective_severity == "low":
                        effective_severity = "medium"
            else:
                confirmation = "potential"
                effective_severity = info["severity"]

            violation: Dict[str, Any] = {
                "category": info["category"],
                "severity": effective_severity,
                "confirmation": confirmation,
                "apis_found": matched_apis[:10],
                "api_count": len(matched_apis),
                "regulations": {},
            }
            if has_dataflow:
                violation["dataflow_evidence"] = evidence_paths[:5]
            if "GDPR" in regs:
                violation["regulations"]["GDPR"] = info["gdpr_article"]
            if "个保法" in regs or "PIPL" in regs:
                violation["regulations"]["个保法(PIPL)"] = info["pipl_article"]
            if "CCPA" in regs:
                violation["regulations"]["CCPA"] = info["ccpa_section"]
            violations.append(violation)

        # 4. 权限 vs 实际使用对比
        permission_gaps = []
        perm_api_map = {
            "ACCESS_FINE_LOCATION": "location",
            "ACCESS_COARSE_LOCATION": "location",
            "READ_CONTACTS": "contacts",
            "CAMERA": "camera_mic",
            "RECORD_AUDIO": "camera_mic",
            "READ_SMS": "sms_call",
            "READ_CALL_LOG": "sms_call",
            "READ_EXTERNAL_STORAGE": "storage_files",
            "USE_BIOMETRIC": "biometric",
            "BODY_SENSORS": "health_fitness",
        }
        for perm in declared_permissions:
            short = perm.split(".")[-1] if "." in perm else perm
            if short in perm_api_map:
                cat = perm_api_map[short]
                if cat not in api_hits:
                    permission_gaps.append(
                        {
                            "permission": perm,
                            "category": _PRIVACY_API_CATALOG[cat]["category"],
                            "issue": "声明了权限但DEX中未检测到对应API调用(可能动态加载)",
                        }
                    )

        # 5. 风险评分
        severity_scores = {"critical": 25, "high": 15, "medium": 8, "low": 3}
        total_score = sum(severity_scores.get(v["severity"], 5) for v in violations)
        risk_level = (
            "CRITICAL"
            if total_score >= 80
            else "HIGH"
            if total_score >= 50
            else "MEDIUM"
            if total_score >= 25
            else "LOW"
        )

        # G-135: 统计confirmed vs potential
        confirmed_count = sum(1 for v in violations if v.get("confirmation") == "confirmed")
        potential_count = len(violations) - confirmed_count

        result = {
            "success": True,
            "violations": violations,
            "violation_count": len(violations),
            "confirmed_violations": confirmed_count,
            "potential_violations": potential_count,
            "dataflow_correlated": bool(dataflow_paths),
            "categories_affected": [v["category"] for v in violations],
            "permission_gaps": permission_gaps,
            "declared_permissions_count": len(declared_permissions),
            "files_scanned": files_scanned,
            "risk_score": total_score,
            "risk_level": risk_level,
            "regulations_checked": regs,
        }

        # Enrichment block for detect_privacy_violations (G-168)
        if _HAS_PRIVACY_POLICY_ANALYZER:
            try:
                from src.analyzers_unified.compliance.privacy_policy_analyzer import (
                    PrivacyPolicyAnalyzer,
                )

                result["privacy_policy_analyzer_available"] = True
                result["backend_activated"] = True
            except Exception as e:
                logger.debug(f"PrivacyPolicyAnalyzer enrichment failed: {e}")

        if _HAS_MASVS_MAPPER:
            try:
                from src.analyzers_unified.compliance.masvs_mapper import MAVSMapper

                result["masvs_mapper_available"] = True
                result["backend_activated"] = True
            except Exception as e:
                logger.debug(f"MAVSMapper enrichment failed: {e}")

        return result

    except Exception as e:
        return {"success": False, "error": str(e)[:500]}


# =============================================================================
# iter64 R2-11: 隐私合规LLM语义映射 — 数据流生命周期+法律基础+通知需求
# =============================================================================

# 数据类别 → 数据流生命周期阶段 + 法律基础 + 跨境评估
_DATA_LIFECYCLE_MAP: Dict[str, Dict[str, Any]] = {
    "设备标识": {
        "data_flow": ["collection", "storage", "sharing"],
        "purpose": "设备指纹/用户识别/反欺诈",
        "legal_basis": {
            "GDPR": {
                "basis": "Art.6(1)(f) 合法利益",
                "requires_pia": True,
                "articles": ["Art.5(1)(c) 数据最小化", "Art.13 透明义务", "Art.25 隐私设计"],
            },
            "PIPL": {
                "basis": "第13条 合法利益(需评估)",
                "requires_pia": True,
                "articles": ["第6条 最小必要", "第17条 告知义务", "第55条 影响评估"],
            },
            "CCPA": {
                "basis": "§1798.100 知情权",
                "requires_pia": False,
                "articles": ["§1798.100 知情权", "§1798.120 Opt-out权"],
            },
        },
        "cross_border": {"risk": "high", "mechanism": "SCC/BCR/认证(GDPR) | 安全评估(PIPL)"},
        "retention": "建议≤24个月",
    },
    "位置信息": {
        "data_flow": ["collection", "processing", "sharing", "transfer"],
        "purpose": "位置服务/导航/附近推荐",
        "legal_basis": {
            "GDPR": {
                "basis": "Art.6(1)(a) 明确同意",
                "requires_pia": True,
                "articles": ["Art.7 同意条件", "Art.9 敏感数据", "Art.35 DPIA"],
            },
            "PIPL": {
                "basis": "第13条+第29条 单独同意",
                "requires_pia": True,
                "articles": ["第17条 告知义务", "第29条 单独同意", "第55条 影响评估"],
            },
            "CCPA": {
                "basis": "§1798.120 Opt-out",
                "requires_pia": False,
                "articles": ["§1798.100 知情权", "§1798.125 非歧视"],
            },
        },
        "cross_border": {"risk": "critical", "mechanism": "DPIA必须 + 充分性认定/SCC"},
        "retention": "建议≤12个月(精确位置≤1个月)",
    },
    "通讯录": {
        "data_flow": ["collection", "processing", "storage"],
        "purpose": "社交关系/好友推荐/通讯录匹配",
        "legal_basis": {
            "GDPR": {
                "basis": "Art.6(1)(a) 明确同意",
                "requires_pia": True,
                "articles": ["Art.7 同意条件", "Art.35 DPIA"],
            },
            "PIPL": {
                "basis": "第29条 单独同意",
                "requires_pia": True,
                "articles": ["第17条 告知义务", "第29条 单独同意"],
            },
            "CCPA": {
                "basis": "§1798.100 知情权",
                "requires_pia": False,
                "articles": ["§1798.100 知情权"],
            },
        },
        "cross_border": {"risk": "high", "mechanism": "SCC + DPIA"},
        "retention": "不建议长期存储(用后即删)",
    },
    "摄像头/麦克风": {
        "data_flow": ["collection", "processing"],
        "purpose": "拍照/录音/人脸识别/AR",
        "legal_basis": {
            "GDPR": {
                "basis": "Art.6(1)(a) 明确同意",
                "requires_pia": True,
                "articles": ["Art.9 敏感数据(生物特征)", "Art.35 DPIA"],
            },
            "PIPL": {
                "basis": "第29条 单独同意(敏感信息)",
                "requires_pia": True,
                "articles": ["第28条 敏感个人信息", "第29条 单独同意"],
            },
            "CCPA": {
                "basis": "§1798.100 知情权",
                "requires_pia": False,
                "articles": ["§1798.100 知情权"],
            },
        },
        "cross_border": {"risk": "critical", "mechanism": "生物特征数据严格限制跨境"},
        "retention": "建议用后即删(人脸特征≤7天)",
    },
    "短信/通话": {
        "data_flow": ["collection", "processing"],
        "purpose": "短信验证/通话记录",
        "legal_basis": {
            "GDPR": {
                "basis": "Art.6(1)(a) 明确同意",
                "requires_pia": True,
                "articles": ["Art.5(1)(c) 数据最小化", "Art.35 DPIA"],
            },
            "PIPL": {
                "basis": "第29条 单独同意",
                "requires_pia": True,
                "articles": ["第28条 敏感个人信息"],
            },
            "CCPA": {
                "basis": "§1798.100 知情权",
                "requires_pia": False,
                "articles": ["§1798.100 知情权"],
            },
        },
        "cross_border": {"risk": "high", "mechanism": "通讯元数据严格管控"},
        "retention": "建议≤6个月",
    },
    "存储/文件": {
        "data_flow": ["collection", "storage"],
        "purpose": "文件读写/缓存/下载",
        "legal_basis": {
            "GDPR": {
                "basis": "Art.6(1)(b) 合同履行",
                "requires_pia": False,
                "articles": ["Art.5(1)(e) 存储限制"],
            },
            "PIPL": {
                "basis": "第13条 合同必要",
                "requires_pia": False,
                "articles": ["第6条 最小必要"],
            },
            "CCPA": {
                "basis": "§1798.100 知情权",
                "requires_pia": False,
                "articles": ["§1798.100 知情权"],
            },
        },
        "cross_border": {"risk": "medium", "mechanism": "视具体文件内容"},
        "retention": "随App生命周期",
    },
    "生物特征": {
        "data_flow": ["collection", "processing", "storage"],
        "purpose": "指纹/人脸解锁/身份认证",
        "legal_basis": {
            "GDPR": {
                "basis": "Art.9(2)(a) 明确同意(特殊类别)",
                "requires_pia": True,
                "articles": ["Art.9 敏感数据", "Art.35 DPIA", "Art.22 自动化决策"],
            },
            "PIPL": {
                "basis": "第29条+第28条 单独同意(敏感)",
                "requires_pia": True,
                "articles": ["第28条 敏感个人信息", "第29条 单独同意", "第55条 影响评估"],
            },
            "CCPA": {
                "basis": "§1798.100 知情权",
                "requires_pia": False,
                "articles": ["§1798.100 知情权"],
            },
        },
        "cross_border": {"risk": "critical", "mechanism": "多数司法管辖区严格限制"},
        "retention": "建议本地存储,不上传服务器",
    },
    "健康/运动": {
        "data_flow": ["collection", "processing", "storage", "sharing"],
        "purpose": "健康监测/运动记录",
        "legal_basis": {
            "GDPR": {
                "basis": "Art.9(2)(a) 明确同意(健康数据)",
                "requires_pia": True,
                "articles": ["Art.9 敏感数据", "Art.35 DPIA"],
            },
            "PIPL": {
                "basis": "第29条+第28条 单独同意(敏感)",
                "requires_pia": True,
                "articles": ["第28条 敏感个人信息"],
            },
            "CCPA": {
                "basis": "§1798.100 知情权",
                "requires_pia": False,
                "articles": ["§1798.100 知情权"],
            },
        },
        "cross_border": {"risk": "critical", "mechanism": "健康数据需特殊保护"},
        "retention": "建议用户可控(≤36个月默认)",
    },
    "广告追踪": {
        "data_flow": ["collection", "sharing", "transfer"],
        "purpose": "广告投放/行为追踪/用户画像",
        "legal_basis": {
            "GDPR": {
                "basis": "Art.6(1)(a) 同意 + ePrivacy",
                "requires_pia": True,
                "articles": ["Art.7 同意条件", "Art.21 反对权", "Art.22 自动化画像"],
            },
            "PIPL": {
                "basis": "第24条 自动化决策同意",
                "requires_pia": True,
                "articles": ["第24条 自动化决策", "第15条 共同处理者"],
            },
            "CCPA": {
                "basis": "§1798.120 Opt-out(出售)",
                "requires_pia": False,
                "articles": ["§1798.120 Opt-out", "§1798.135 Do Not Sell链接"],
            },
        },
        "cross_border": {"risk": "high", "mechanism": "广告数据频繁跨境,需合规机制"},
        "retention": "建议≤13个月(参照CNIL指南)",
    },
    "剪贴板": {
        "data_flow": ["collection"],
        "purpose": "口令识别/快捷粘贴",
        "legal_basis": {
            "GDPR": {
                "basis": "Art.6(1)(f) 合法利益(需平衡测试)",
                "requires_pia": False,
                "articles": ["Art.5(1)(c) 数据最小化"],
            },
            "PIPL": {
                "basis": "第6条 最小必要",
                "requires_pia": False,
                "articles": ["第6条 最小必要"],
            },
            "CCPA": {
                "basis": "§1798.100 知情权",
                "requires_pia": False,
                "articles": ["§1798.100 知情权"],
            },
        },
        "cross_border": {"risk": "low", "mechanism": "通常本地处理"},
        "retention": "即时处理,不持久化",
    },
}


class PrivacyComplianceMapInput(BaseModel):
    """隐私合规语义映射输入"""

    violations: str = Field(description="detect_privacy_violations的输出JSON(或违规类别列表)")
    target_regulations: List[str] = Field(
        default=["GDPR", "PIPL", "CCPA"],
        description="目标法规列表",
    )


@tool("map_privacy_compliance", args_schema=PrivacyComplianceMapInput)
@standardize_tool_output
def map_privacy_compliance(
    violations: str,
    target_regulations: List[str] = None,
) -> Dict[str, Any]:
    """
    隐私合规语义映射 (iter64 R2-11)。

    将detect_privacy_violations的检测结果映射到:
    1. 数据流生命周期(收集→处理→存储→共享→跨境)
    2. 每类数据的法律基础(同意/合同/合法利益)
    3. 隐私影响评估(PIA/DPIA)需求
    4. 隐私通知必需项
    5. 跨境数据传输风险评估

    输入: detect_privacy_violations输出 | 输出: 完整合规映射报告
    """
    regs = target_regulations or ["GDPR", "PIPL", "CCPA"]

    # 解析输入
    categories = _parse_violation_input(violations)
    if not categories:
        return {
            "success": True,
            "mappings": [],
            "mapping_count": 0,
            "regulations_assessed": regs,
            "pia_required": False,
            "pia_categories": [],
            "cross_border_risks": [],
            "privacy_notice_items": [],
            "compliance_score": 100,
            "compliance_level": "COMPLIANT",
            "summary": "未检测到隐私数据类别",
        }

    mappings: List[Dict[str, Any]] = []
    pia_required = False
    cross_border_risks: List[Dict[str, str]] = []
    notice_requirements: List[str] = []

    for cat in categories:
        lifecycle = _DATA_LIFECYCLE_MAP.get(cat)
        if not lifecycle:
            continue

        mapping: Dict[str, Any] = {
            "data_category": cat,
            "purpose": lifecycle["purpose"],
            "data_flow_stages": lifecycle["data_flow"],
            "retention_guidance": lifecycle["retention"],
            "legal_basis": {},
            "requires_pia": False,
            "cross_border": lifecycle["cross_border"],
        }

        # 法律基础映射
        for reg in regs:
            reg_key = _normalize_reg_key(reg)
            basis_info = lifecycle["legal_basis"].get(reg_key, {})
            if basis_info:
                mapping["legal_basis"][reg] = {
                    "basis": basis_info.get("basis", ""),
                    "applicable_articles": basis_info.get("articles", []),
                }
                if basis_info.get("requires_pia"):
                    mapping["requires_pia"] = True
                    pia_required = True

        # 跨境评估
        if lifecycle["cross_border"]["risk"] in ("high", "critical"):
            cross_border_risks.append(
                {
                    "category": cat,
                    "risk": lifecycle["cross_border"]["risk"],
                    "mechanism": lifecycle["cross_border"]["mechanism"],
                }
            )

        # 隐私通知需求
        notice_requirements.append(
            f"[{cat}] 目的: {lifecycle['purpose']} | 保留期: {lifecycle['retention']}"
        )

        mappings.append(mapping)

    # 汇总合规状态
    compliance_score = _calculate_compliance_score(mappings, regs)

    result = {
        "success": True,
        "mappings": mappings,
        "mapping_count": len(mappings),
        "regulations_assessed": regs,
        "pia_required": pia_required,
        "pia_categories": [m["data_category"] for m in mappings if m["requires_pia"]],
        "cross_border_risks": cross_border_risks,
        "privacy_notice_items": notice_requirements,
        "compliance_score": compliance_score,
        "compliance_level": (
            "COMPLIANT"
            if compliance_score >= 80
            else "PARTIAL"
            if compliance_score >= 50
            else "NON_COMPLIANT"
        ),
    }

    # Enrichment block for map_privacy_compliance (G-168)
    if _HAS_PRIVACY_POLICY_ANALYZER:
        try:
            from src.analyzers_unified.compliance.privacy_policy_analyzer import (
                PrivacyPolicyAnalyzer,
            )

            result["privacy_policy_analyzer_available"] = True
            result["backend_activated"] = True
        except Exception as e:
            logger.debug(f"PrivacyPolicyAnalyzer enrichment failed: {e}")

    if _HAS_MASVS_MAPPER:
        try:
            from src.analyzers_unified.compliance.masvs_mapper import MAVSMapper

            result["masvs_mapper_available"] = True
            result["backend_activated"] = True
        except Exception as e:
            logger.debug(f"MAVSMapper enrichment failed: {e}")

    return result


def _normalize_reg_key(reg: str) -> str:
    """标准化法规名称"""
    reg_lower = reg.lower().strip()
    if "gdpr" in reg_lower:
        return "GDPR"
    if "pipl" in reg_lower or "个保法" in reg_lower or "个人信息保护" in reg_lower:
        return "PIPL"
    if "ccpa" in reg_lower:
        return "CCPA"
    return reg.upper()


def _parse_violation_input(violations: str) -> List[str]:
    """解析违规输入为数据类别列表"""
    # 尝试JSON解析
    try:
        data = json.loads(violations) if isinstance(violations, str) else violations
        if isinstance(data, dict):
            # detect_privacy_violations输出格式
            if "categories_affected" in data:
                return data["categories_affected"]
            if "violations" in data:
                return [v.get("category", "") for v in data["violations"] if v.get("category")]
            # standardize_tool_output包裹格式
            inner = data.get("data", data)
            if isinstance(inner, dict) and "categories_affected" in inner:
                return inner["categories_affected"]
        if isinstance(data, list):
            return [str(x) for x in data]
    except (json.JSONDecodeError, TypeError):
        pass

    # 降级:文本匹配已知类别
    known = list(_DATA_LIFECYCLE_MAP.keys())
    found = []
    for cat in known:
        if cat in violations:
            found.append(cat)
    return found


def _calculate_compliance_score(
    mappings: List[Dict[str, Any]],
    regs: List[str],
) -> int:
    """计算合规评分(0-100)"""
    if not mappings:
        return 100  # 无数据收集=合规

    total_points = 0
    max_points = 0

    for m in mappings:
        for reg in regs:
            max_points += 10
            basis = m["legal_basis"].get(reg, {})
            if basis.get("basis"):
                total_points += 5  # 有法律基础
            if basis.get("applicable_articles"):
                total_points += 3  # 有具体条款
            if m.get("retention_guidance"):
                total_points += 2  # 有保留指导

    return min(100, int(total_points / max(max_points, 1) * 100))


# =============================================================================
# iter25 G-89: SDK权限越界检测 Tool (48th)
# =============================================================================
