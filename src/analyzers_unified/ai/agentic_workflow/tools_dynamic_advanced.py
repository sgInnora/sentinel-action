#!/usr/bin/env python3
"""
Dynamic Advanced Tools (iter163 Phase 2)
========================================

4 new tools for dynamic analysis, wallet forensics, and hook management:
- analyze_wallet_runtime: 加密钱包运行时安全分析 (WalletSecurityAnalyzer)
- forensic_sqlcipher: SQLCipher数据库取证分析 (SQLCipherForensics)
- manage_hook_knowledge: Hook知识库管理+自动选择 (HookKnowledgeBase)
- orchestrate_frida_hooks: AI自动Hook发现与编排 (HookDiscoveryEngine)

对接模块:
- src/analyzers_unified/dynamic_analyzer/wallet_analyzer.py (1340行)
- src/analyzers_unified/dynamic_analyzer/sqlcipher_forensics.py (669行)
- src/analyzers_unified/dynamic_analyzer/hook_knowledge_base.py (829行)
- src/analyzers_unified/dynamic_analyzer/hook_discovery.py (766行)
"""

import logging
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)
from src.analyzers_unified.ai.agentic_workflow.tools_shared import SharedWorkspace


try:
    from langchain_core.tools import tool
except ImportError:

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern, iter68 Batch 3) ===
try:
    from src.analyzers_unified.dynamic_analyzer.wallet_analyzer import WalletSecurityAnalyzer

    _HAS_WALLET_ANALYZER = True
except ImportError:
    _HAS_WALLET_ANALYZER = False

try:
    from src.analyzers_unified.dynamic_analyzer.sqlcipher_forensics import SQLCipherForensics

    _HAS_SQLCIPHER = True
except ImportError:
    _HAS_SQLCIPHER = False

try:
    from src.analyzers_unified.dynamic_analyzer.hook_knowledge_base import (
        HookKnowledgeBase as _HookKB,
    )

    _HAS_HOOK_KB = True
except ImportError:
    _HAS_HOOK_KB = False

try:
    from src.analyzers_unified.dynamic_analyzer.hook_discovery import (
        HookDiscoveryEngine as _HookDiscovery,
    )

    _HAS_HOOK_DISCOVERY = True
except ImportError:
    _HAS_HOOK_DISCOVERY = False


# =============================================================================
# Tool 1: analyze_wallet_runtime (99th)
# =============================================================================


class AnalyzeWalletRuntimeInput(BaseModel):
    apk_path: str = Field(description="APK文件路径")
    wallet_type: Optional[str] = Field(
        default=None,
        description="钱包类型(BITCOIN/ETHEREUM/MULTI_CHAIN/DEFI/CUSTODIAL/HARDWARE_COMPANION)",
    )


@tool("analyze_wallet_runtime", args_schema=AnalyzeWalletRuntimeInput)
@standardize_tool_output
def analyze_wallet_runtime(
    apk_path: str,
    wallet_type: Optional[str] = None,
) -> Dict[str, Any]:
    """
    加密钱包运行时安全分析 (Phase 2)。

    集成WalletSecurityAnalyzer执行5维钱包安全分析:
    - BIP-39/32/44密钥派生安全
    - 助记词存储安全
    - 多层加密实现(TP钱包3层)
    - 交易签名安全
    - RPC节点通信安全
    + 自动生成钱包专用Frida Hook脚本

    输入: APK路径 + 可选钱包类型
    输出: 5维分析报告 + Frida Hook脚本 + 综合风险评分
    """
    try:
        if not Path(apk_path).exists():
            return {"error": f"APK文件不存在: {apk_path}", "success": False}

        from src.analyzers_unified.dynamic_analyzer.wallet_analyzer import WalletSecurityAnalyzer

        analyzer = WalletSecurityAnalyzer()

        # 构建apk_info: 从ArtifactRegistry收集已有分析结果
        apk_info: Dict[str, Any] = {"file_path": apk_path}
        if wallet_type:
            apk_info["wallet_type"] = wallet_type

        try:
            manifest = ArtifactRegistry.get("analyze_manifest")
            if manifest and isinstance(manifest, dict):
                apk_info["permissions"] = manifest.get("permissions", [])
                apk_info["components"] = manifest.get("components", {})

            dex = ArtifactRegistry.get("analyze_dex")
            if dex and isinstance(dex, dict):
                apk_info["classes"] = dex.get("class_names", [])
                apk_info["strings"] = dex.get("interesting_strings", [])

            secrets = ArtifactRegistry.get("scan_hardcoded_secrets")
            if secrets and isinstance(secrets, dict):
                apk_info["secrets"] = secrets.get("findings", [])
        except Exception:
            pass

        # 执行完整钱包分析
        report = analyzer.full_analysis(apk_path, apk_info)

        # 提取结果
        result = {
            "success": True,
            "apk_path": apk_path,
            "wallet_type": wallet_type,
        }

        if hasattr(report, "__dict__"):
            rd = report.__dict__
            for field in [
                "key_derivation_findings",
                "mnemonic_findings",
                "encryption_findings",
                "signing_findings",
                "rpc_findings",
            ]:
                findings = rd.get(field, [])
                if findings:
                    result[field] = [
                        {
                            k: (
                                str(v)
                                if not isinstance(v, (str, int, float, bool, list, dict))
                                else v
                            )
                            for k, v in (
                                f.__dict__ if hasattr(f, "__dict__") else {"detail": str(f)}
                            ).items()
                        }
                        for f in findings[:10]
                    ]
            result["risk_score"] = rd.get("risk_score", 0)
            result["risk_level"] = str(rd.get("risk_level", "unknown"))
            result["total_findings"] = rd.get("total_findings", 0)
        else:
            result["report"] = str(report)[:3000]

        # 生成Frida Hook脚本
        try:
            hooks = analyzer.generate_frida_hooks(apk_info)
            result["frida_hooks"] = (
                {k: v[:1000] if isinstance(v, str) else str(v)[:500] for k, v in hooks.items()}
                if isinstance(hooks, dict)
                else {}
            )
            result["hook_count"] = len(hooks) if isinstance(hooks, dict) else 0
        except Exception:
            result["frida_hooks"] = {}

        # Backend enrichment: wallet capabilities (module-level _HAS_WALLET_ANALYZER)
        if _HAS_WALLET_ANALYZER:
            result["backend_activated"] = True
            result["supported_wallet_types"] = [
                "BITCOIN",
                "ETHEREUM",
                "MULTI_CHAIN",
                "DEFI",
                "CUSTODIAL",
                "HARDWARE_COMPANION",
            ]

        return result

    except ImportError as e:
        return {"success": False, "error": f"WalletSecurityAnalyzer不可用: {e}"}
    except Exception as e:
        logger.error(f"Wallet analysis failed: {e}", exc_info=True)
        return {"success": False, "error": f"钱包分析失败: {e!s}"}


# =============================================================================
# Tool 2: forensic_sqlcipher (100th)
# =============================================================================


class ForensicSQLCipherInput(BaseModel):
    target_path: str = Field(description="目标数据库文件路径或APK workspace路径")
    known_key: Optional[str] = Field(default=None, description="已知的加密密钥(hex编码)")


@tool("forensic_sqlcipher", args_schema=ForensicSQLCipherInput)
@standardize_tool_output
def forensic_sqlcipher(
    target_path: str,
    known_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    SQLCipher数据库取证分析 (Phase 2)。

    集成SQLCipherForensics执行:
    - SQLCipher数据库检测(magic bytes + 加密特征)
    - 加密参数提取(PBKDF2迭代次数/页大小/HMAC算法)
    - 密钥验证(可选)
    - Frida Key拦截脚本生成
    - 完整取证报告

    输入: 数据库文件路径或APK workspace路径
    输出: 检测结果 + 加密参数 + Frida脚本 + 取证报告
    """
    try:
        target = Path(target_path)
        if not target.exists():
            return {"error": f"路径不存在: {target_path}", "success": False}

        from src.analyzers_unified.dynamic_analyzer.sqlcipher_forensics import SQLCipherForensics

        forensics = SQLCipherForensics()

        # 如果是目录，搜索.db文件
        db_files = []
        if target.is_dir():
            for ext in ("*.db", "*.sqlite", "*.sqlite3", "*.sqlcipher"):
                db_files.extend(target.rglob(ext))
            # 也搜索workspace中的数据库
            for candidate in target.rglob("*"):
                if candidate.is_file() and candidate.stat().st_size > 0:
                    try:
                        with open(candidate, "rb") as f:
                            header = f.read(16)
                        if header and header != b"SQLite format 3\x00" and len(header) == 16:
                            db_files.append(candidate)
                    except Exception:
                        pass
            db_files = list(set(db_files))[:20]
        else:
            db_files = [target]

        results = []
        for db_file in db_files:
            try:
                # 检测是否为SQLCipher
                is_encrypted, confidence = forensics.detect_sqlcipher(db_file)

                entry = {
                    "file": str(db_file),
                    "is_encrypted": is_encrypted,
                    "confidence": confidence,
                }

                if is_encrypted:
                    # 提取加密参数
                    profile = forensics.extract_parameters(db_file)
                    if profile:
                        entry["parameters"] = {
                            k: str(v) if not isinstance(v, (str, int, float, bool)) else v
                            for k, v in (
                                profile.__dict__ if hasattr(profile, "__dict__") else {}
                            ).items()
                        }

                    # 密钥验证
                    if known_key:
                        try:
                            key_bytes = bytes.fromhex(known_key)
                            valid, msg = forensics.validate_key(db_file, key_bytes, profile)
                            entry["key_validation"] = {"valid": valid, "message": msg}
                        except Exception as ke:
                            entry["key_validation"] = {"valid": False, "message": str(ke)}

                    # 生成Frida Hook脚本
                    hooks = forensics.generate_frida_hooks(profile)
                    entry["frida_hooks"] = (
                        {
                            k: v[:800] if isinstance(v, str) else str(v)[:500]
                            for k, v in hooks.items()
                        }
                        if isinstance(hooks, dict)
                        else {}
                    )

                results.append(entry)
            except Exception as e:
                results.append({"file": str(db_file), "error": str(e)})

        encrypted_count = sum(1 for r in results if r.get("is_encrypted"))
        result_dict = {
            "success": True,
            "target_path": target_path,
            "databases_scanned": len(results),
            "encrypted_found": encrypted_count,
            "results": results[:15],
        }

        # === R36 Backend Enrichment: SQLCipher Forensics Capabilities ===
        if _HAS_SQLCIPHER:
            try:
                instance = SQLCipherForensics()
                result_dict["sqlcipher_enrichment"] = {
                    "available": True,
                    "capabilities": [
                        "sqlcipher_detection",
                        "parameter_extraction",
                        "key_validation",
                        "frida_hook_generation",
                    ],
                }
            except Exception as e:
                logger.debug(f"SQLCipherForensics enrichment failed: {e}")

        return result_dict

    except ImportError as e:
        return {"success": False, "error": f"SQLCipherForensics不可用: {e}"}
    except Exception as e:
        logger.error(f"SQLCipher forensics failed: {e}", exc_info=True)
        return {"success": False, "error": f"SQLCipher取证失败: {e!s}"}


# =============================================================================
# Tool 3: manage_hook_knowledge (101st)
# =============================================================================


class ManageHookKnowledgeInput(BaseModel):
    action: str = Field(
        default="select",
        description="操作类型: select(自动选择)/list(列出模板)/stats(统计)",
    )
    protection_type: Optional[str] = Field(
        default=None,
        description="保护类型(用于select): ROOT/SSL_PINNING/PACKER/INTEGRITY/EMULATOR/ANTI_DEBUG",
    )
    categories: Optional[List[str]] = Field(
        default=None,
        description="Hook类别过滤: CRYPTO/NETWORK/STORAGE/ANTI_DETECTION/BEHAVIOR/SYSTEM",
    )
    package_name: Optional[str] = Field(default=None, description="目标包名(用于select)")


@tool("manage_hook_knowledge", args_schema=ManageHookKnowledgeInput)
@standardize_tool_output
def manage_hook_knowledge(
    action: str = "select",
    protection_type: Optional[str] = None,
    categories: Optional[List[str]] = None,
    package_name: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Hook知识库管理与自动选择 (Phase 2)。

    集成HookKnowledgeBase管理10+预定义Hook模板:
    - select: 根据APK特征自动选择最佳Hook组合
    - list: 按类别/保护类型/平台筛选Hook模板
    - stats: 知识库统计信息

    预定义模板: 爱加密bypass/NIS Shell/javax.crypto/SQLCipher/OkHttp/
                 间谍软件行为/Flutter Dart/Unity IL2CPP/MQTT C2/WebView桥接

    输入: action + 过滤条件
    输出: Hook选择结果/模板列表/统计
    """
    try:
        from src.analyzers_unified.dynamic_analyzer.hook_knowledge_base import HookKnowledgeBase

        kb = HookKnowledgeBase()

        if action == "stats":
            stats = kb.get_stats()
            result_dict = {"success": True, "action": "stats", "stats": stats}

        elif action == "list":
            templates = kb.list_templates(
                category=categories[0] if categories else None,
                protection=protection_type,
            )
            result_dict = {
                "success": True,
                "action": "list",
                "total_templates": len(templates),
                "templates": [
                    {
                        "id": getattr(t, "template_id", ""),
                        "name": getattr(t, "name", ""),
                        "category": str(getattr(t, "category", "")),
                        "description": getattr(t, "description", "")[:200],
                        "tags": getattr(t, "tags", []),
                    }
                    for t in templates[:20]
                ],
            }

        elif action == "select":
            selection = kb.select_hooks(
                protection=protection_type,
                categories=categories,
                package_name=package_name,
            )
            if hasattr(selection, "__dict__"):
                sd = selection.__dict__
                hooks = sd.get("hooks", sd.get("selected_hooks", []))
                result_dict = {
                    "success": True,
                    "action": "select",
                    "selected_count": len(hooks) if isinstance(hooks, list) else 0,
                    "hooks": [
                        {
                            "id": getattr(h, "template_id", ""),
                            "name": getattr(h, "name", ""),
                            "script_preview": (
                                getattr(h, "script", "")[:500] if hasattr(h, "script") else ""
                            ),
                        }
                        for h in (hooks if isinstance(hooks, list) else [])[:10]
                    ],
                    "combined_script_size": sd.get("combined_script_size", 0),
                    "coverage": sd.get("coverage", {}),
                }
            else:
                result_dict = {"success": True, "action": "select", "result": str(selection)[:2000]}

        else:
            return {"success": False, "error": f"未知操作: {action}"}

        # === R36 Backend Enrichment: Hook Knowledge Base Capabilities ===
        if _HAS_HOOK_KB:
            try:
                instance = _HookKB()
                result_dict["hook_knowledge_base_enrichment"] = {
                    "available": True,
                    "capabilities": [
                        "hook_template_selection",
                        "category_filtering",
                        "protection_type_matching",
                        "statistics",
                    ],
                }
            except Exception as e:
                logger.debug(f"HookKnowledgeBase enrichment failed: {e}")

        return result_dict

    except ImportError as e:
        return {"success": False, "error": f"HookKnowledgeBase不可用: {e}"}
    except Exception as e:
        logger.error(f"Hook knowledge management failed: {e}", exc_info=True)
        return {"success": False, "error": f"Hook知识库操作失败: {e!s}"}


# =============================================================================
# Tool 4: orchestrate_frida_hooks (102nd)
# =============================================================================


class OrchestrateFridaHooksInput(BaseModel):
    apk_path: str = Field(description="APK文件路径")
    platform: str = Field(default="android", description="目标平台: android/ios")
    focus_categories: Optional[List[str]] = Field(
        default=None,
        description="重点关注类别: crypto/network/file_io/reflection/system/permission",
    )


@tool("orchestrate_frida_hooks", args_schema=OrchestrateFridaHooksInput)
@standardize_tool_output
def orchestrate_frida_hooks(
    apk_path: str,
    platform: str = "android",
    focus_categories: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    AI自动Hook发现与编排 (Phase 2)。

    集成HookDiscoveryEngine从静态分析结果自动发现Hook点:
    - 基于22条签名规则识别crypto/network/file_io/reflection/system/permission函数
    - 4种敏感函数关键词模式匹配(encrypt/decrypt/hash/network)
    - 自动生成组合Frida脚本
    - 支持优先级排序(CRITICAL/HIGH/MEDIUM/LOW)

    输入: APK路径 + 平台 + 可选关注类别
    输出: 发现的Hook点 + 组合脚本 + 发现统计
    """
    try:
        if not Path(apk_path).exists():
            return {"error": f"APK文件不存在: {apk_path}", "success": False}

        from src.analyzers_unified.dynamic_analyzer.hook_discovery import HookDiscoveryEngine

        engine = HookDiscoveryEngine()

        # 收集静态分析结果
        static_results: Dict[str, Any] = {"file_path": apk_path}

        try:
            for tool_name in [
                "analyze_manifest",
                "analyze_dex",
                "analyze_native_libs",
                "scan_hardcoded_secrets",
                "detect_packer",
            ]:
                data = ArtifactRegistry.get(tool_name)
                if data and isinstance(data, dict):
                    static_results[tool_name] = data
        except Exception:
            pass

        if focus_categories:
            static_results["focus_categories"] = focus_categories

        # 执行Hook发现
        discovery = engine.discover_hooks(static_results)

        result = {
            "success": True,
            "apk_path": apk_path,
            "platform": platform,
        }

        if hasattr(discovery, "__dict__"):
            dd = discovery.__dict__
            hooks = dd.get("hooks", dd.get("discovered_hooks", []))

            result["total_hooks"] = len(hooks) if isinstance(hooks, list) else 0
            result["hooks"] = [
                {
                    "function": getattr(h, "function_name", getattr(h, "name", "")),
                    "category": str(getattr(h, "category", "")),
                    "priority": str(getattr(h, "priority", "")),
                    "class_name": getattr(h, "class_name", ""),
                    "reason": getattr(h, "reason", "")[:200],
                }
                for h in (hooks if isinstance(hooks, list) else [])[:30]
            ]

            # 生成组合脚本
            try:
                combined = engine.generate_combined_script(
                    hooks if isinstance(hooks, list) else [], platform
                )
                result["combined_script"] = combined[:3000] if isinstance(combined, str) else ""
                result["combined_script_size"] = len(combined) if isinstance(combined, str) else 0
            except Exception:
                result["combined_script"] = ""

            # 统计
            try:
                stats = engine.get_discovery_stats(discovery)
                result["stats"] = stats
            except Exception:
                pass
        else:
            result["discovery"] = str(discovery)[:2000]

        # Backend enrichment: hook discovery capabilities (module-level _HAS_HOOK_DISCOVERY)
        if _HAS_HOOK_DISCOVERY:
            result["backend_activated"] = True

        return result

    except ImportError as e:
        return {"success": False, "error": f"HookDiscoveryEngine不可用: {e}"}
    except Exception as e:
        logger.error(f"Hook orchestration failed: {e}", exc_info=True)
        return {"success": False, "error": f"Hook编排失败: {e!s}"}
