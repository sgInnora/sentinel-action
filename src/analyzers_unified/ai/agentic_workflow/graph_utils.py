"""
graph_utils.py — Pure Utility Functions for Agentic Workflow Graph
==================================================================
This module contains pure data-transform functions and constants extracted
from graph.py to improve modularity and testability.

All functions here are module-level, stateless, and free of LangGraph objects,
State references, or class methods.
"""

import logging
import os
import shutil
import subprocess
from typing import Any, Dict, List, Optional

from langchain_core.messages import ToolMessage


logger = logging.getLogger(__name__)


# ── 启动环境检测 (动态分析能力探测) ──────────────────────────────────
def _detect_dynamic_environment() -> Dict[str, Any]:
    """检测当前主机的动态分析环境能力。

    在 sentinel_analyze() 启动时执行一次，结果注入到 metadata，
    使 LLM 能看到设备状态并主动调用动态分析工具。

    Returns:
        {
            "has_adb_device": bool,
            "device_id": str | None,
            "has_frida_server": bool,
            "frida_pid": int | None,
            "has_gdb": bool,
            "has_lldb": bool,
            "debugger": str | None,  # "lldb" | "gdb" | None
            "summary": str,  # 人类可读的环境摘要
        }
    """
    env: Dict[str, Any] = {
        "has_adb_device": False,
        "device_id": None,
        "has_frida_server": False,
        "frida_pid": None,
        "has_gdb": bool(shutil.which("gdb")),
        "has_lldb": bool(shutil.which("lldb")),
        "debugger": None,
    }

    # 1. ADB设备检测
    adb = shutil.which("adb")
    if adb:
        try:
            r = subprocess.run(
                [adb, "devices"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            for line in r.stdout.strip().splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 2 and parts[1] == "device":
                    env["has_adb_device"] = True
                    env["device_id"] = parts[0]
                    break
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)

    # 2. Frida-server检测 (仅在有设备时检查)
    if env["has_adb_device"] and adb:
        try:
            r = subprocess.run(
                [adb, "-s", env["device_id"], "shell", "ps -A | grep frida-server"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if "frida-server" in r.stdout:
                for part in r.stdout.split():
                    if part.isdigit():
                        env["frida_pid"] = int(part)
                        break
                env["has_frida_server"] = True
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)

    # 3. 调试器
    if env["has_lldb"]:
        env["debugger"] = "lldb"
    elif env["has_gdb"]:
        env["debugger"] = "gdb"

    # 4. 人类可读摘要
    parts = []
    if env["has_adb_device"]:
        parts.append(f"Android设备已连接({env['device_id']})")
        if env["has_frida_server"]:
            parts.append(f"Frida-server运行中(PID {env['frida_pid']})")
        else:
            parts.append("Frida-server未运行")
    else:
        parts.append("无Android设备(动态工具将返回离线计划)")
    if env["debugger"]:
        parts.append(f"调试器: {env['debugger']}")
    env["summary"] = " | ".join(parts)

    logger.info(f"[EnvDetect] 动态分析环境: {env['summary']}")
    return env


# =============================================================================
# Findings提取辅助函数 (iter18: 解决findings=0)
# =============================================================================

# 不同工具存放findings的key名称
# G-161: 扩展覆盖所有已知工具输出变体, 消除提取盲区
_FINDING_KEYS = [
    "findings",
    "secrets",
    "vulnerabilities",
    "issues",
    "high_risk_surfaces",
    "leaked_secrets",
    "pending_intent_risks",
    "exported_activities",
    "exported_services",
    "exported_receivers",
    "content_providers",
    "deep_links",
    "cve_results",
    "source_findings",
    "sink_findings",
    # iter17: 服务端+合成工具的输出key
    "attack_paths",
    "validation_results",
    "risk_factors",
    "successful_credentials",
    "security_issues",
    # G-161: 安全扫描域
    "detections",
    "violations",
    "alerts",
    "warnings",
    "privacy_violations",
    "sdk_violations",
    "compliance_issues",
    # G-161: 加密/网络域
    "crypto_functions",
    "hook_results",
    "native_crypto_cross_layer",
    "protocols_detected",
    "pinning_issues",
    # G-161: WebView/证书域
    "webview_issues",
    "cert_issues",
    "ssl_issues",
    # G-161: 数据泄露/硬编码域
    "data_leakage_points",
    "hardcoded_secrets",
    "leakage_details",
    # G-161: 混淆/保护/SBOM域
    "obfuscation_results",
    "protection_results",
    "sbom_vulnerabilities",
    "patch_suggestions",
    # G-161: 动态分析域
    "hook_targets",
    "api_trace_findings",
    "monkey_crashes",
    # G-166: iter76审计补充 — evasion/fuzz/encryption域
    "evasion_techniques",
    "fuzz_results",
    "encryption_findings",
    "encryption_methods",
]


def _extract_findings_from_tool_content(
    content: str,
    tool_name: str,
) -> list:
    """
    从工具StandardToolOutput中提取findings并标准化。

    工具返回格式: {"status":"success","data":{...findings...}}
    不同工具使用不同key: findings/secrets/vulnerabilities/issues等。

    G-165: 支持从 _full_data_artifact 引用文件恢复完整数据。
    当 standardize_tool_output 对大载荷做摘要截断时,
    完整数据会保存到临时文件并通过 _full_data_artifact 引用。
    """
    import json as json_mod

    try:
        data = json_mod.loads(content) if isinstance(content, str) else content
    except json_mod.JSONDecodeError as json_err:
        logger.error(
            f"[_extract_findings] Tool '{tool_name}' 返回无效JSON: "
            f"{json_err.msg} at line {json_err.lineno}. "
            f"内容摘要: {str(content)[:200]}"
        )
        return []
    except TypeError as type_err:
        logger.error(
            f"[_extract_findings] Tool '{tool_name}' 返回类型错误: "
            f"期望str或dict, 得到: {type(content).__name__}: {type_err}"
        )
        return []

    if not isinstance(data, dict):
        return []

    # StandardToolOutput: {"status":"success","data":{...}}
    inner = data.get("data", data)
    if isinstance(inner, str):
        try:
            inner = json_mod.loads(inner)
        except (json_mod.JSONDecodeError, TypeError):
            return []
    if not isinstance(inner, dict):
        return []

    # G-165: 如果有 _full_data_artifact 引用, 从文件恢复完整数据
    # standardize_tool_output 会把大载荷写入临时文件
    artifact_path = inner.get("_full_data_artifact", "")
    full_inner = None
    if artifact_path and os.path.isfile(artifact_path):
        try:
            with open(artifact_path, encoding="utf-8") as af:
                full_data = json_mod.load(af)
            if isinstance(full_data, dict):
                full_inner = full_data
        except FileNotFoundError:
            logger.debug(f"[G-165] 完整数据文件不存在: {artifact_path}")
        except json_mod.JSONDecodeError as json_err:
            logger.warning(
                f"[G-165] 完整数据JSON损坏: {artifact_path}: {json_err}. 将使用摘要数据。"
            )
        except Exception as unexpected:
            logger.error(f"[G-165] 意外异常恢复完整数据: {artifact_path}: {unexpected}")

    # ===== Anti-Deception Gate =====
    # 在findings提取前验证工具结果的真实性
    try:
        from src.analyzers_unified.formats.apk.apk_analysis_defaults import validate_anti_deception

        ad_check = validate_anti_deception(tool_name, inner)
        if not ad_check.get("valid", True):
            logger.warning(
                f"[ANTI-DECEPTION] Tool '{tool_name}' rejected: {ad_check.get('reason', 'unknown')}"
            )
            return []  # 拒绝模拟/虚假后端的findings
        if ad_check.get("downgraded"):
            logger.info(
                f"[ANTI-DECEPTION] Tool '{tool_name}' downgraded: {ad_check.get('reason', '')}"
            )
    except ImportError:
        pass  # 规则模块不可用时不阻塞

    findings = []

    # G-165: 优先从完整数据提取, 摘要作为fallback
    data_sources = [inner]
    if full_inner is not None:
        data_sources.insert(0, full_inner)

    for source in data_sources:
        if findings:
            break  # 已从完整数据中提取到findings, 不再fallback

        # G-BUG-9: 工具级别的key排除 — 某些工具的特定key是操作结果而非安全发现
        # cross_validate_findings.validation_results = 验证元数据, 不是新发现
        # run_detection_bypass.detections = 检测机制分析, 不是漏洞发现
        _TOOL_KEY_SKIP = {
            "cross_validate_findings": {"validation_results"},
            "execute_targeted_validation": {"validation_results"},
            # G-BUG-13: aggregate_evidence_report的findings是从其他工具收集的
            # 再提取会导致重复 — 完全跳过该工具的findings提取
            "aggregate_evidence_report": {
                "findings",
                "vulnerabilities",
                "issues",
                "secrets",
                "security_findings",
            },
        }
        _skip_keys = _TOOL_KEY_SKIP.get(tool_name, set())

        # 从已知key中提取findings (G-161: 深层嵌套支持)
        for key in _FINDING_KEYS:
            if key in _skip_keys:
                continue
            items = source.get(key)
            if items is None:
                continue
            # 嵌套字典 (如 source_findings: {cat: [...]})
            if isinstance(items, dict):
                for sub_key, sub_items in items.items():
                    if isinstance(sub_items, list):
                        for item in sub_items:
                            if isinstance(item, dict):
                                findings.append(_normalize_finding(item, tool_name, key))
                    elif isinstance(sub_items, dict):
                        # G-161: 单个finding对象直接嵌套
                        findings.append(_normalize_finding(sub_items, tool_name, key))
            elif isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        findings.append(_normalize_finding(item, tool_name, key))
                    elif isinstance(item, str) and len(item) > 5:
                        # G-161: 字符串finding (如hardcoded secrets的简短描述)
                        findings.append(
                            {
                                "title": item[:100],
                                "description": item,
                                "severity": "medium",
                                "tool": tool_name,
                                "type": key,
                            }
                        )
            elif isinstance(items, int) and items > 0 and key.endswith("_count"):
                # G-161: 计数型指标(如 leakage_count=5)不直接作为finding
                pass

    # 特殊提取: analyze_manifest 的安全标志
    if inner.get("debuggable") is True:
        findings.append(
            {
                "title": "Application Debuggable",
                "description": (
                    "android:debuggable=true, allows runtime debugging and data extraction"
                ),
                "severity": "high",
                "tool": tool_name,
                "type": "manifest_security",
                "masvs_category": "MASVS-RESILIENCE",
            }
        )

    target_sdk = inner.get("target_sdk", 0)
    if isinstance(target_sdk, int) and 0 < target_sdk < 28:
        findings.append(
            {
                "title": f"Low Target SDK (API {target_sdk})",
                "description": (
                    f"targetSdkVersion={target_sdk} < 28, missing modern security features"
                ),
                "severity": "medium",
                "tool": tool_name,
                "type": "manifest_security",
                "masvs_category": "MASVS-RESILIENCE",
            }
        )

    # 危险权限过多
    perms = inner.get("permissions", {})
    if isinstance(perms, dict):
        dangerous = perms.get("dangerous", [])
        if isinstance(dangerous, list) and len(dangerous) > 5:
            findings.append(
                {
                    "title": (f"Excessive Dangerous Permissions ({len(dangerous)})"),
                    "description": (
                        f"App requests {len(dangerous)} dangerous permissions: "
                        f"{', '.join(str(p) for p in dangerous[:5])}..."
                    ),
                    "severity": "medium",
                    "tool": tool_name,
                    "type": "permission_security",
                    "masvs_category": "MASVS-PLATFORM",
                }
            )

    # 去重: 基于(title, tool, severity)三元组
    seen = set()
    deduped = []
    for f in findings:
        key = (f.get("title", ""), f.get("tool", ""), f.get("severity", ""))
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    if len(deduped) < len(findings):
        logger.debug(f"[_extract_findings] {tool_name}: 去重 {len(findings)}→{len(deduped)}")
    return deduped


def _normalize_finding(
    item: dict,
    tool_name: str,
    finding_key: str,
) -> dict:
    """将不同格式的finding标准化为统一格式，含自动MASVS分类"""
    # G-BUG-12: title fallback链 — 优先用vulnerability/vuln_name/category而非tool_name
    title = (
        item.get("title")
        or item.get("vulnerability")
        or item.get("vuln_name")
        or item.get("category")
        or item.get("type")
        or item.get("rule")
        or tool_name
    )
    description = item.get(
        "description",
        item.get(
            "line_context",
            item.get("context", ""),
        ),
    )
    # G-BUG-5: 当description缺失时, 从已知字段合成可读描述(避免str(dict)[:200])
    if not description or (isinstance(description, str) and not description.strip()):
        _desc_parts = []
        for _dk in (
            "category",
            "status",
            "message",
            "note",
            "summary",
            "consensus_level",
            "validated_severity",
            "error",
            "technique",
            "rule",
            "pattern",
            "details",
        ):
            _dv = item.get(_dk)
            if _dv and isinstance(_dv, str):
                _desc_parts.append(f"{_dk}: {_dv}")
            elif _dv and isinstance(_dv, (int, float, bool)):
                _desc_parts.append(f"{_dk}: {_dv}")
        description = (
            " | ".join(_desc_parts) if _desc_parts else f"{tool_name}: {finding_key} finding"
        )
    masvs = item.get("masvs_category", "")
    # 自动MASVS分类: 当上游tool未设置时，基于关键词推断
    if not masvs:
        masvs = _auto_classify_masvs(title, description, tool_name)
    return {
        "title": title,
        "description": description,
        "severity": item.get("severity", "medium"),
        "tool": tool_name,
        "source_tool": tool_name,  # G-BUG-3: 同时设置source_tool确保fuse_findings兼容
        "type": item.get("type", finding_key),
        "file": item.get("file", ""),
        "masvs_category": masvs,
    }


# Tool名称 → 默认MASVS类别映射 (当关键词匹配失败时的fallback)
_TOOL_MASVS_MAP = {
    "scan_hardcoded_secrets": "MASVS-STORAGE",
    "detect_data_leakage": "MASVS-STORAGE",
    "verify_apk_signature": "MASVS-CODE",
    "verify_cert_pinning": "MASVS-NETWORK",
    "hook_crypto_runtime": "MASVS-CRYPTO",
    "analyze_encryption": "MASVS-CRYPTO",
    "audit_webview_security": "MASVS-PLATFORM",
    "analyze_ipc_attack_surface": "MASVS-PLATFORM",
    "detect_evasion_techniques": "MASVS-RESILIENCE",
    "detect_packer": "MASVS-RESILIENCE",
    "classify_obfuscation_level": "MASVS-RESILIENCE",
    "enumerate_protections": "MASVS-RESILIENCE",
    "analyze_native_libs": "MASVS-CODE",
    "deep_analyze_native_binary": "MASVS-CODE",
    "detect_malware_behavior": "MASVS-CODE",
    "detect_privacy_violations": "MASVS-PRIVACY",
    "analyze_manifest": "MASVS-PLATFORM",
    "scan_third_party_cve": "MASVS-CODE",
    "discover_api_endpoints": "MASVS-NETWORK",
    "detect_app_protocol": "MASVS-NETWORK",
}

# 关键词 → MASVS映射 (比reporting_patch中更完整)
_MASVS_KEYWORD_MAP = {
    "MASVS-STORAGE": [
        "storage",
        "database",
        "file",
        "shared_pref",
        "keychain",
        "sqlite",
        "credential",
        "hardcod",
        "secret",
        "leak",
        "log",
        "backup",
        "clipboard",
    ],
    "MASVS-CRYPTO": [
        "crypto",
        "encrypt",
        "aes",
        "rsa",
        "hash",
        "random",
        "key",
        "cipher",
        "ssl",
        "tls",
        "weak.*key",
        "1024bit",
        "md5",
        "sha1",
        "signing",
    ],
    "MASVS-AUTH": [
        "auth",
        "login",
        "password",
        "token",
        "session",
        "biometric",
        "oauth",
    ],
    "MASVS-NETWORK": [
        "network",
        "certificate",
        "pinning",
        "http",
        "cleartext",
        "mitm",
        "plaintext",
        "url",
        "endpoint",
        "api",
    ],
    "MASVS-PLATFORM": [
        "intent",
        "deeplink",
        "webview",
        "javascript",
        "export",
        "provider",
        "broadcast",
        "content.*provider",
        "activity",
        "service",
    ],
    "MASVS-CODE": [
        "obfuscat",
        "debug",
        "root",
        "jailbreak",
        "tamper",
        "integrity",
        "cve",
        "vulnerability",
        "overflow",
        "injection",
        "native",
    ],
    "MASVS-RESILIENCE": [
        "reverse",
        "anti-debug",
        "anti-tamper",
        "packer",
        "protect",
        "frida",
        "hook",
        "instrument",
    ],
    "MASVS-PRIVACY": [
        "privacy",
        "tracking",
        "pii",
        "gdpr",
        "consent",
        "location",
        "advertis",
        "analytics",
        "fingerprint",
    ],
}


def _auto_classify_masvs(title: str, description: str, tool_name: str) -> str:
    """基于关键词自动推断MASVS类别"""
    text = f"{title} {description}".lower()
    # 关键词匹配
    for cat_id, keywords in _MASVS_KEYWORD_MAP.items():
        if any(kw in text for kw in keywords):
            return cat_id
    # 工具名称fallback
    return _TOOL_MASVS_MAP.get(tool_name, "MASVS-CODE")


# =============================================================================
# 结果提取辅助函数 (iter17)
# =============================================================================


def _extract_workspace_id(messages: list) -> str:
    """从init_workspace的ToolMessage中提取workspace路径"""
    import json as json_mod
    import re

    for msg in messages:
        if not isinstance(msg, ToolMessage):
            continue
        name = getattr(msg, "name", "")
        if name != "init_workspace":
            continue
        content = getattr(msg, "content", "") or ""
        try:
            data = json_mod.loads(content) if isinstance(content, str) else content
            if isinstance(data, dict):
                inner = data.get("data", data)
                if isinstance(inner, str):
                    try:
                        inner = json_mod.loads(inner)
                    except (json_mod.JSONDecodeError, TypeError):
                        inner = {}
                if isinstance(inner, dict):
                    ws = inner.get("workspace_path", "") or inner.get("path", "")
                    if ws and os.path.isdir(ws):
                        return ws
        except (json_mod.JSONDecodeError, TypeError):
            # 尝试从纯文本中提取路径
            match = re.search(r'/(?:var|tmp|private)[^\s"\']+sentinel_ws_[a-f0-9]+', content)
            if match and os.path.isdir(match.group(0)):
                return match.group(0)
    return ""


def _extract_tools_from_messages(messages: list) -> set:
    """从消息历史中提取已调用的工具名称"""
    tool_names = set()
    for msg in messages:
        if hasattr(msg, "tool_calls"):
            for tc in msg.tool_calls or []:
                if isinstance(tc, dict):
                    name = tc.get("name", "")
                elif hasattr(tc, "name"):
                    name = tc.name
                else:
                    continue
                if name:
                    tool_names.add(name)
        if hasattr(msg, "additional_kwargs"):
            kwargs = msg.additional_kwargs or {}
            for tc in kwargs.get("tool_calls", []):
                if isinstance(tc, dict) and "function" in tc:
                    name = tc["function"].get("name", "")
                    if name:
                        tool_names.add(name)
    return tool_names


def _extract_findings_from_state(messages: list, workspace_id: str) -> List[Dict[str, Any]]:
    """从workspace报告和ToolMessage中提取findings"""
    import json as json_mod

    findings = []

    # 1. 从workspace报告文件提取 (G-BUG-15: 注入source_tool)
    if workspace_id and os.path.isdir(workspace_id):
        report_dir = os.path.join(workspace_id, "reports")
        if os.path.isdir(report_dir):
            for fname in os.listdir(report_dir):
                if not fname.endswith(".json"):
                    continue
                fpath = os.path.join(report_dir, fname)
                try:
                    with open(fpath) as f:
                        data = json_mod.load(f)
                    if isinstance(data, dict) and "findings" in data:
                        for _item in data["findings"]:
                            if isinstance(_item, dict):
                                if not _item.get("source_tool") and not _item.get("tool"):
                                    _item["source_tool"] = "generate_report"
                                    _item["tool"] = "generate_report"
                        findings.extend(data["findings"])
                except Exception:
                    continue

        # 从artifacts目录提取 (G-BUG-15: 注入source_tool从文件名)
        artifacts_dir = os.path.join(workspace_id, "artifacts")
        if os.path.isdir(artifacts_dir):
            for fname in os.listdir(artifacts_dir):
                if not fname.endswith(".json"):
                    continue
                fpath = os.path.join(artifacts_dir, fname)
                # 从文件名提取tool名: "analyze_manifest.json" → "analyze_manifest"
                _tool_from_fname = fname.rsplit(".", 1)[0]
                try:
                    with open(fpath) as f:
                        data = json_mod.load(f)
                    if isinstance(data, dict) and "findings" in data:
                        for _item in data["findings"]:
                            if isinstance(_item, dict):
                                if not _item.get("source_tool") and not _item.get("tool"):
                                    _item["source_tool"] = _tool_from_fname
                                    _item["tool"] = _tool_from_fname
                        findings.extend(data["findings"])
                except Exception:
                    continue

    # 2. 从generate_report的ToolMessage中提取
    for msg in messages:
        if not isinstance(msg, ToolMessage):
            continue
        name = getattr(msg, "name", "")
        if name != "generate_report":
            continue
        content = getattr(msg, "content", "") or ""
        try:
            import json as json_mod2

            data = json_mod2.loads(content) if isinstance(content, str) else content
            if isinstance(data, dict):
                inner = data.get("data", data)
                if isinstance(inner, str):
                    try:
                        inner = json_mod2.loads(inner)
                    except (json_mod2.JSONDecodeError, TypeError):
                        inner = {}
                if isinstance(inner, dict) and "findings" in inner:
                    findings.extend(inner["findings"])
        except (json_mod.JSONDecodeError, TypeError):
            pass

    # 去重
    seen = set()
    unique = []
    for f in findings:
        if isinstance(f, dict):
            key = (str(f.get("title", "")), str(f.get("description", ""))[:100])
            if key not in seen:
                seen.add(key)
                unique.append(f)
    return unique


def _load_report_from_workspace(workspace_id: str) -> Optional[Dict[str, Any]]:
    """从workspace加载最终报告"""
    import json as json_mod

    report_dir = os.path.join(workspace_id, "reports")
    if not os.path.isdir(report_dir):
        return None

    # 查找最新的报告文件
    report_files = []
    for fname in os.listdir(report_dir):
        fpath = os.path.join(report_dir, fname)
        if os.path.isfile(fpath):
            report_files.append(fpath)

    if not report_files:
        return None

    # 优先JSON报告,其次MD
    json_reports = [f for f in report_files if f.endswith(".json")]
    md_reports = [f for f in report_files if f.endswith(".md")]

    if json_reports:
        try:
            with open(json_reports[-1]) as f:
                return json_mod.load(f)
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)

    if md_reports:
        try:
            with open(md_reports[-1]) as f:
                return {"format": "markdown", "content": f.read()}
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)

    return None


def _aggregate_findings_from_messages(messages: list) -> list:
    """
    从所有ToolMessages中聚合findings (iter18, G-165增强)。

    三层数据源:
    1. ArtifactRegistry (内存, 最完整的原始数据)
    2. ToolMessage content (可能被摘要截断, 但G-165保留了紧凑版)
    3. _full_data_artifact 临时文件 (完整数据落盘)

    遍历消息历史中的每个ToolMessage，使用 _extract_findings_from_tool_content
    解析 StandardToolOutput 并提取findings。自动去重。
    """
    all_findings = []

    # G-165: 优先从 ArtifactRegistry 提取 (内存中的完整原始数据)
    try:
        from src.analyzers_unified.ai.agentic_workflow.tool_output import ArtifactRegistry

        # G-BUG-9/13: 工具级key排除（与_extract_findings_from_tool_content一致）
        _AGG_TOOL_KEY_SKIP = {
            "cross_validate_findings": {"validation_results"},
            "execute_targeted_validation": {"validation_results"},
            "aggregate_evidence_report": {
                "findings",
                "vulnerabilities",
                "issues",
                "secrets",
                "security_findings",
            },
        }
        registered_tools = ArtifactRegistry.find_all()  # {name: "registered Ns ago"}
        for tool_name in registered_tools:
            if tool_name in ("generate_report", "init_workspace"):
                continue
            reg_data = ArtifactRegistry.find(tool_name)
            if not isinstance(reg_data, dict):
                continue
            _agg_skip = _AGG_TOOL_KEY_SKIP.get(tool_name, set())
            for key in _FINDING_KEYS:
                if key in _agg_skip:
                    continue
                items = reg_data.get(key)
                if not isinstance(items, list):
                    continue
                for item in items:
                    if isinstance(item, dict):
                        all_findings.append(_normalize_finding(item, tool_name, key))
                    elif isinstance(item, str) and len(item) > 5:
                        all_findings.append(
                            {
                                "title": item[:100],
                                "description": item,
                                "severity": "medium",
                                "tool": tool_name,
                                "type": key,
                            }
                        )
    except Exception as _e:
        logger.debug("Non-critical: %s", _e)

    # 从 ToolMessages 补充 (覆盖 ArtifactRegistry 未注册的工具)
    tools_from_registry = {f.get("tool", "") for f in all_findings if isinstance(f, dict)}
    for msg in messages:
        if not isinstance(msg, ToolMessage):
            continue
        name = getattr(msg, "name", "") or ""
        content = getattr(msg, "content", "") or ""
        if name in ("generate_report", "init_workspace") or not content:
            continue
        # 如果 ArtifactRegistry 已有该工具的findings, 跳过避免重复
        if name in tools_from_registry:
            continue
        found = _extract_findings_from_tool_content(content, name)
        all_findings.extend(found)

    # 去重 (基于 title + tool + file)
    seen = set()
    unique = []
    for f in all_findings:
        key = (
            str(f.get("title", "")),
            str(f.get("tool", "")),
            str(f.get("file", "")),
        )
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique
