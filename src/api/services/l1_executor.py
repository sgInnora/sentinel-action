"""L1 Scan Executor — Runs deterministic tools against uploaded files."""

import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeout
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)
L1_TOOL_TIMEOUT = 10
# 重工具(全文件密钥/二进制 crypto/DEX 深扫/iOS 分析)在大 APK/IPA(74MB+)上常超 10s
# → 间歇 timeout 丢 findings。给它们更长超时避免 flaky 丢结果。
L1_HEAVY_TOOL_TIMEOUT = 60
_HEAVY_TOOLS = frozenset(
    {
        "scan_hardcoded_secrets",
        "analyze_crypto_attack_surface",
        "analyze_ios_app",
        "analyze_dex_deep",
        "analyze_native_libs",
        "analyze_dex",
    }
)
L1_MAX_CONCURRENCY = 8
L1_TOOL_NAMES = [
    "analyze_manifest",
    "verify_apk_signature",
    "scan_hardcoded_secrets",
    "analyze_dex",
    "analyze_dex_deep",
    "analyze_native_libs",
    "analyze_encryption",
    "analyze_crypto_attack_surface",
    "analyze_binary_headers",
    "analyze_elf_security",
    "analyze_macho_security",
    "analyze_certificate_transparency",
    "analyze_ipc_attack_surface",
    "audit_webview_security",
    "audit_backup_security",
    "audit_deeplink_security",
    "audit_logging_security",
    "audit_error_handling_leaks",
    "audit_network_security_config",
    "audit_exported_service_security",
    "audit_content_provider_security",
    "audit_broadcast_receivers",
    "audit_custom_permissions",
    "audit_insecure_data_storage",
    "audit_jsbridge_security",
    "audit_fileprovider_security",
    "audit_dynamic_class_loading",
    "audit_external_dex_dynamic_loading",
    "audit_keystore_security",
    "audit_keystore_crypto",
]
_tool_map: Optional[Dict[str, Any]] = None


def _get_tools() -> Dict[str, Any]:
    global _tool_map
    if _tool_map is None:
        from src.analyzers_unified.ai.agentic_workflow.tool_registry import get_all_tools

        all_tools = get_all_tools()
        _tool_map = {t.name: t for t in all_tools}
        logger.info(f"[L1] Loaded {len(_tool_map)} tools")
    return _tool_map


# File-path param names a tool may declare, in priority order. apk_path is first
# so APK tools keep their existing binding; ipa_path/file_path let iOS and binary
# tools receive the sample instead of a silently-ignored apk_path (which made
# analyze_ios_app fail with a missing required-arg error on the SaaS IPA path).
_FILE_ARG_KEYS = ("apk_path", "ipa_path", "file_path", "binary_path", "path", "target")


def _build_file_arg(tool: Any, file_path: str) -> Dict[str, str]:
    try:
        declared = set(getattr(tool, "args", {}) or {})
    except Exception:
        declared = set()
    for key in _FILE_ARG_KEYS:
        if key in declared:
            return {key: file_path}
    return {"apk_path": file_path}  # legacy default when schema is unintrospectable


def _invoke_tool(tool_name: str, file_path: str) -> Dict[str, Any]:
    tools = _get_tools()
    tool = tools.get(tool_name)
    if not tool:
        return {"tool_name": tool_name, "status": "error", "error": "Not found", "findings": []}
    start = time.time()
    try:
        result = tool.invoke(_build_file_arg(tool, file_path))
        elapsed = time.time() - start
        parsed = _parse_sto(result, tool_name)
        parsed["duration_seconds"] = round(elapsed, 3)
        return parsed
    except Exception as e:
        return {
            "tool_name": tool_name,
            "status": "error",
            "error": str(e)[:200],
            "findings": [],
            "duration_seconds": round(time.time() - start, 3),
        }


def _parse_sto(result: Any, tool_name: str) -> Dict[str, Any]:
    if isinstance(result, str):
        try:
            result = json.loads(result)
        except (json.JSONDecodeError, TypeError):
            return {"tool_name": tool_name, "status": "success", "findings": []}
    if not isinstance(result, dict):
        return {"tool_name": tool_name, "status": "success", "findings": []}
    status = result.get("status", "success")
    data = result.get("data", result)
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except (json.JSONDecodeError, TypeError):
            pass
    if not isinstance(data, dict):
        return {"tool_name": tool_name, "status": status, "findings": []}
    findings = []
    _keys = [
        "findings",
        "secrets",
        "vulnerabilities",
        "issues",
        "security_findings",
        "crypto_findings",
        "manifest_security_issues_preview",
        "dex_findings",
        "security_issues",
        "warnings",
        "risks",
        "leaks",
        "hardcoded_secrets",
        "permission_issues",
        "network_issues",
        "storage_issues",
        "webview_issues",
        "ipc_issues",
        "insecure_patterns",
        "dangerous_permissions",
        "attack_surfaces",
        "insecure_practices",
        "hardcoded_keys",
    ]
    for key in _keys:
        items = data.get(key)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    findings.append(_norm(item, tool_name))
                elif isinstance(item, str) and len(item) > 10:
                    findings.append(
                        {
                            "title": item[:100],
                            "severity": "medium",
                            "description": item,
                            "tool_name": tool_name,
                            "cwe_id": "",
                            "masvs_category": "",
                            "file_path": "",
                            "line_start": None,
                            "confidence": 0.6,
                        }
                    )
    if data.get("debuggable") is True:
        findings.append(
            {
                "title": "Application Debuggable",
                "severity": "high",
                "description": "android:debuggable=true allows runtime debugging",
                "tool_name": tool_name,
                "cwe_id": "CWE-489",
                "masvs_category": "MASVS-RESILIENCE",
                "file_path": "AndroidManifest.xml",
                "line_start": None,
                "confidence": 1.0,
            }
        )
    if data.get("allow_backup") is True:
        findings.append(
            {
                "title": "Backup Allowed",
                "severity": "medium",
                "description": "android:allowBackup=true enables adb backup data extraction",
                "tool_name": tool_name,
                "cwe_id": "CWE-530",
                "masvs_category": "MASVS-STORAGE",
                "file_path": "AndroidManifest.xml",
                "line_start": None,
                "confidence": 1.0,
            }
        )
    net = data.get("network_security", {})
    if isinstance(net, dict) and net.get("cleartext_permitted") is True:
        findings.append(
            {
                "title": "Cleartext Traffic Permitted",
                "severity": "high",
                "description": "Network security config allows HTTP cleartext traffic",
                "tool_name": tool_name,
                "cwe_id": "CWE-319",
                "masvs_category": "MASVS-NETWORK",
                "file_path": "res/xml/network_security_config.xml",
                "line_start": None,
                "confidence": 1.0,
            }
        )
    perms = data.get("permissions", {})
    if isinstance(perms, dict):
        dang = perms.get("dangerous", [])
        if isinstance(dang, list) and len(dang) > 5:
            perm_names = ", ".join(str(p) for p in dang[:5])
            findings.append(
                {
                    "title": f"Excessive Dangerous Permissions ({len(dang)})",
                    "severity": "medium",
                    "description": f"Requests {len(dang)} dangerous permissions: {perm_names}...",
                    "tool_name": tool_name,
                    "cwe_id": "CWE-250",
                    "masvs_category": "MASVS-PLATFORM",
                    "file_path": "AndroidManifest.xml",
                    "line_start": None,
                    "confidence": 0.9,
                }
            )
    return {"tool_name": tool_name, "status": status, "findings": findings}


def _norm(item: dict, tool_name: str) -> dict:
    return {
        "title": item.get("title")
        or item.get("vulnerability")
        or item.get("category")
        or tool_name,
        "severity": item.get("severity", "medium"),
        "description": item.get("description") or item.get("context") or "",
        "file_path": item.get("file") or item.get("file_path") or "",
        "line_start": item.get("line") or item.get("line_start"),
        "cwe_id": item.get("cwe_id") or item.get("cwe") or "",
        "masvs_category": item.get("masvs_category") or "",
        "tool_name": tool_name,
        "confidence": item.get("confidence", 0.8),
    }


def execute_l1_scan(file_path: str, file_format: str = "apk") -> Dict[str, Any]:
    start = time.time()
    tools_to_run = _filter_tools(file_format)
    total = len(tools_to_run)
    logger.info(f"[L1] Scanning {file_path} ({file_format}): {total} tools")
    tool_results = []
    all_findings = []
    with ThreadPoolExecutor(max_workers=L1_MAX_CONCURRENCY) as executor:
        futures = {executor.submit(_invoke_tool, n, file_path): n for n in tools_to_run}
        for future in futures:
            name = futures[future]
            tool_timeout = L1_HEAVY_TOOL_TIMEOUT if name in _HEAVY_TOOLS else L1_TOOL_TIMEOUT
            try:
                r = future.result(timeout=tool_timeout)
                tool_results.append(r)
                all_findings.extend(r.get("findings", []))
            except FuturesTimeout:
                tool_results.append({"tool_name": name, "status": "timeout", "findings": []})
            except Exception as e:
                tool_results.append(
                    {"tool_name": name, "status": "error", "error": str(e)[:200], "findings": []}
                )
    elapsed = time.time() - start
    succeeded = sum(1 for r in tool_results if r.get("status") == "success")
    seen = set()
    deduped = []
    for f in all_findings:
        key = (f.get("title", ""), f.get("file_path", ""), f.get("tool_name", ""))
        if key not in seen:
            seen.add(key)
            f["id"] = f"{f.get('tool_name', 'x')}_{len(deduped)}"
            deduped.append(f)
    logger.info(f"[L1] Done: {succeeded}/{total} tools, {len(deduped)} findings, {elapsed:.1f}s")
    return {
        "status": "done" if succeeded > 0 else "failed",
        "total_tools": total,
        "succeeded": succeeded,
        "failed": total - succeeded,
        "findings": deduped,
        "duration_seconds": round(elapsed, 3),
        "tool_results": [
            {
                "tool_name": r["tool_name"],
                "status": r.get("status"),
                "findings_count": len(r.get("findings", [])),
            }
            for r in tool_results
        ],
    }


def _filter_tools(fmt: str) -> List[str]:
    apk = {
        "analyze_manifest",
        "verify_apk_signature",
        "analyze_dex",
        "analyze_dex_deep",
        "analyze_native_libs",
        "audit_webview_security",
        "audit_backup_security",
        "audit_deeplink_security",
        "audit_logging_security",
        "audit_error_handling_leaks",
        "audit_network_security_config",
        "audit_exported_service_security",
        "audit_content_provider_security",
        "audit_broadcast_receivers",
        "audit_custom_permissions",
        "audit_insecure_data_storage",
        "audit_jsbridge_security",
        "audit_fileprovider_security",
        "audit_dynamic_class_loading",
        "audit_external_dex_dynamic_loading",
        "audit_keystore_security",
        "audit_keystore_crypto",
    }
    universal = {
        "scan_hardcoded_secrets",
        "analyze_encryption",
        "analyze_crypto_attack_surface",
        "analyze_certificate_transparency",
    }
    binary = {"analyze_binary_headers", "analyze_elf_security", "analyze_macho_security"}
    # iOS: route IPA uploads to the iOS-specific analyzer instead of silently
    # mis-dispatching them through APK tools (which fail on IPA ZIP structure).
    ios = {"analyze_ios_app"}
    # iOS-appropriate universal subset: analyze_encryption requires AndroidManifest
    # (errors on IPA), analyze_certificate_transparency applies APK META-INF cert
    # logic (mislabels every IPA as "critical: no signing cert"). Both excluded so
    # the IPA scan only runs format-applicable tools (honest analysis).
    ios_universal = {"scan_hardcoded_secrets", "analyze_crypto_attack_surface"}
    if fmt == "apk":
        return list(apk | universal)
    elif fmt == "ipa":
        return list(ios | ios_universal)
    elif fmt == "elf":
        return list(binary | universal | {"analyze_elf_security"})
    elif fmt == "pe":
        return list(binary | universal)
    elif fmt == "macho":
        return list(binary | universal | {"analyze_macho_security"})
    return list(universal | binary)
