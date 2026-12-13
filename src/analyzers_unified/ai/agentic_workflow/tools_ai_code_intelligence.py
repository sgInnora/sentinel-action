#!/usr/bin/env python3
"""
AI/LLM & Code Intelligence Tools for LangGraph Agent Workflow
================================================================
iter31 P2/R3 AI驱动分析工具:
- llm_reverse_engineer: LLM驱动逆向分析
- llm_vulnerability_scan: AI漏洞扫描
- analyze_wallet_security: 钱包安全分析
- deobfuscate_code: 反混淆净化
- predict_exploitability: 可利用性预测
- discover_hook_targets: Hook点自动发现

从 langgraph_tools.py 提取 (iter36 A1 文件拆分).
"""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    sanitize_for_llm_prompt,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern) ===
try:
    from src.infrastructure.ai_clients.core.security_model_router import SecurityModelRouter

    _HAS_SECURITY_MODEL_ROUTER = True
except ImportError:
    _HAS_SECURITY_MODEL_ROUTER = False

try:
    from src.infrastructure.ai_clients.llm_code.auto_reverse_engineer import AutoReverseEngineer

    _HAS_AUTO_REVERSE_ENGINEER = True
except ImportError:
    _HAS_AUTO_REVERSE_ENGINEER = False

# 尝试导入langchain_core，如果失败则使用基础实现
try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: str = None, **kwargs: Any) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        return decorator


# =============================================================================
# iter31 P2 新增: LLM驱动逆向/漏洞检测/钱包安全 (3 Tools)
# 集成 infrastructure/ai_clients/llm_code + dynamic_analyzer/wallet_analyzer
# =============================================================================


class LLMReverseInput(BaseModel):
    apk_path: str = Field(description="APK文件路径")
    target_code: str = Field(default="", description="目标代码片段(空=自动从ArtifactRegistry获取)")
    analysis_level: str = Field(
        default="intermediate", description="分析深度: basic/intermediate/deep"
    )
    language: str = Field(default="java", description="代码语言: java/kotlin/smali/native")


class LLMVulnScanInput(BaseModel):
    apk_path: str = Field(description="APK文件路径")
    target_code: str = Field(default="", description="目标代码片段")
    language: str = Field(default="java", description="代码语言")
    generate_exploits: bool = Field(default=True, description="是否生成PoC/Exploit代码")


class WalletSecurityInput(BaseModel):
    apk_path: str = Field(description="APK文件路径")
    wallet_type: str = Field(
        default="auto", description="钱包类型: auto/hd/custodial/hardware/defi"
    )


@tool("llm_reverse_engineer", args_schema=LLMReverseInput)
@standardize_tool_output
def llm_reverse_engineer(
    apk_path: str,
    target_code: str = "",
    analysis_level: str = "intermediate",
    language: str = "java",
) -> Dict[str, Any]:
    """LLM驱动的智能逆向工程分析 — 对反编译代码进行AI语义理解。

    利用AutoReverseEngineer模块对APK反编译后的关键代码进行深度分析:
    - 自动识别函数类型(加密/网络/安全/内存管理等)
    - 算法和数据结构识别(排序/搜索/加密/压缩)
    - 设计模式检测(工厂/单例/观察者/策略等)
    - 代码结构还原与高级语言重构
    - 功能总结与智能注释生成

    与analyze_dex的区别:
    - analyze_dex: 快速DEX级结构扫描(类/方法/权限统计)
    - llm_reverse_engineer: 对选定代码片段进行LLM深度语义分析

    最佳使用时机: analyze_dex识别关键类后，对高风险代码段调用此Tool深度分析。
    """
    import asyncio
    import time as _time

    start = _time.time()

    try:
        if not Path(apk_path).exists():
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        # 获取或提取反编译代码
        code_to_analyze = target_code
        ws_path = os.environ.get("SENTINEL_WORKSPACE", "")
        if not code_to_analyze:
            # 优先级1: 从deobfuscate_code获取反混淆后的高质量代码
            deob_artifact = ArtifactRegistry.find("deobfuscate_code")
            if deob_artifact and isinstance(deob_artifact, dict):
                deob_code = deob_artifact.get("deobfuscated_code", "")
                if deob_code and len(deob_code) >= 50:
                    code_to_analyze = deob_code
                    logger.info(
                        "llm_reverse_engineer: 使用deobfuscate_code反混淆后代码 "
                        f"(len={len(deob_code)}, improvement={deob_artifact.get('improvement_score', 0):.2f})"
                    )

        if not code_to_analyze:
            # 优先级2: 从ArtifactRegistry获取反编译结果
            dex_artifact = ArtifactRegistry.find("analyze_dex")
            decompile_artifact = ArtifactRegistry.find("decompile_apk")

            if decompile_artifact and isinstance(decompile_artifact, dict):
                # 从反编译结果中提取关键代码片段
                src_dir = decompile_artifact.get("output_dir", "")
                if src_dir and os.path.isdir(src_dir):
                    code_to_analyze = _extract_key_code_from_decompiled(
                        src_dir, apk_path, max_files=10, max_chars=50000
                    )
            elif dex_artifact and isinstance(dex_artifact, dict):
                # 从DEX分析中提取smali关键片段
                key_classes = dex_artifact.get("security_relevant_classes", [])
                if key_classes and ws_path:
                    code_to_analyze = _extract_smali_for_classes(
                        ws_path, key_classes[:10], max_chars=50000
                    )

            if not code_to_analyze:
                # 最后手段: 使用baksmali提取安全相关类
                code_to_analyze = _quick_extract_security_code(apk_path, max_chars=30000)

        if not code_to_analyze or len(code_to_analyze) < 50:
            return {
                "success": False,
                "error": "无法获取代码内容。请先运行decompile_apk或analyze_dex，或通过target_code参数传入代码。",
            }

        # 语言映射
        _lang_map = {
            "java": "java",
            "smali": "bytecode",
            "kotlin": "java",
            "c": "c",
            "cpp": "cpp",
            "python": "python",
            "javascript": "javascript",
            "assembly": "assembly",
        }

        # 调用AutoReverseEngineer
        try:
            from src.infrastructure.ai_clients.llm_code.auto_reverse_engineer import (
                AnalysisLevel,
                AutoReverseEngineer,
                CodeLanguage,
            )

            # 映射分析级别
            level_map = {
                "basic": AnalysisLevel.BASIC,
                "intermediate": AnalysisLevel.INTERMEDIATE,
                "advanced": AnalysisLevel.ADVANCED,
                "expert": AnalysisLevel.EXPERT,
            }
            _level = level_map.get(analysis_level, AnalysisLevel.INTERMEDIATE)

            # 映射语言
            _lang_str = _lang_map.get(language, "unknown")
            _lang_enum = CodeLanguage.UNKNOWN
            for lang_opt in CodeLanguage:
                if lang_opt.value.lower() == _lang_str.lower():
                    _lang_enum = lang_opt
                    break

            engineer = AutoReverseEngineer()
            # iter69 G-127: 净化代码内容防prompt注入
            code_to_analyze = sanitize_for_llm_prompt(code_to_analyze, max_length=100000)
            loop = asyncio.new_event_loop()
            try:
                result = loop.run_until_complete(
                    engineer.analyze_code(code_to_analyze, _lang_enum, _level)
                )
            finally:
                loop.close()

            # 提取结果
            functions_analyzed = []
            if hasattr(result, "code_structure") and result.code_structure:
                cs = result.code_structure
                for f in getattr(cs, "functions", [])[:30]:
                    if isinstance(f, dict):
                        functions_analyzed.append(
                            {
                                "name": f.get("function_name", f.get("name", "?")),
                                "type": str(f.get("function_type", f.get("type", "unknown"))),
                                "description": f.get("description", "")[:200],
                            }
                        )
                    else:
                        functions_analyzed.append(
                            {
                                "name": getattr(f, "function_name", "?"),
                                "type": str(getattr(f, "function_type", "unknown")),
                                "description": getattr(f, "description", "")[:200],
                            }
                        )

            design_patterns = []
            if hasattr(result, "code_structure") and result.code_structure:
                for dp in getattr(result.code_structure, "design_patterns", [])[:10]:
                    if isinstance(dp, dict):
                        design_patterns.append(dp)
                    else:
                        design_patterns.append(str(dp))

            analysis_result = {
                "success": True,
                "analysis_level": analysis_level,
                "language": language,
                "code_length": len(code_to_analyze),
                "high_level_description": getattr(result, "high_level_description", ""),
                "functionality_summary": getattr(result, "functionality_summary", ""),
                "functions_analyzed": functions_analyzed,
                "function_count": len(functions_analyzed),
                "design_patterns": design_patterns,
                "architecture_style": (
                    getattr(result.code_structure, "architecture_style", "unknown")
                    if hasattr(result, "code_structure") and result.code_structure
                    else "unknown"
                ),
                "code_quality_score": (
                    getattr(result.code_structure, "code_quality_score", 0.0)
                    if hasattr(result, "code_structure") and result.code_structure
                    else 0.0
                ),
                "confidence": getattr(result, "confidence", 0.0),
                "processing_time": getattr(result, "processing_time", _time.time() - start),
                "reconstructed_code_preview": (
                    getattr(result, "reconstructed_code", "")[:2000]
                    if getattr(result, "reconstructed_code", "")
                    else ""
                ),
                "warnings": getattr(result, "warnings", []),
            }

            # 安全相关函数高亮
            security_functions = [
                f
                for f in functions_analyzed
                if any(
                    kw in str(f.get("type", "")).lower()
                    for kw in ("security", "crypto", "network", "memory")
                )
            ]
            if security_functions:
                analysis_result["security_relevant_functions"] = security_functions
                analysis_result["security_function_count"] = len(security_functions)

        except ImportError:
            # 降级: 使用内置正则分析
            analysis_result = _fallback_reverse_analysis(code_to_analyze, language)

        # iter162 Phase 0: 多LLM共识增强 — 安全函数交叉验证
        if security_functions and len(security_functions) >= 2:
            try:
                from src.analyzers_unified.ai.agentic_workflow.pipeline_ai_backend import (
                    get_ai_backend,
                )

                backend = get_ai_backend()
                # 将安全函数转换为findings格式供验证
                pseudo_findings = [
                    {
                        "type": f.get("type", "unknown"),
                        "severity": (
                            "high" if "crypto" in str(f.get("type", "")).lower() else "medium"
                        ),
                        "description": f.get("description", f.get("name", "")),
                        "location": f.get("name", ""),
                    }
                    for f in security_functions[:10]
                ]
                consensus = backend.enhance_with_consensus(
                    findings=pseudo_findings,
                    content=code_to_analyze[:3000],
                    task_type="reverse_engineering",
                    max_timeout_s=20.0,
                )
                analysis_result["multi_llm_consensus"] = consensus.to_dict()
                if consensus.consensus_confidence > 0:
                    analysis_result["confidence"] = max(
                        analysis_result.get("confidence", 0.0),
                        consensus.consensus_confidence,
                    )
            except Exception as e:
                logger.debug(f"llm_reverse_engineer consensus enhancement skipped: {e}")

        # 保存完整结果到artifact
        if ws_path:
            artifact_path = os.path.join(ws_path, "llm_reverse_analysis.json") if ws_path else None
            try:
                import json as _json_mod

                with open(artifact_path, "w", encoding="utf-8") as _f:
                    _json_mod.dump(analysis_result, _f, indent=2, ensure_ascii=False, default=str)
            except Exception:
                pass

        if _HAS_AUTO_REVERSE_ENGINEER and isinstance(analysis_result, dict):
            analysis_result["backend_activated"] = True

        return analysis_result

    except Exception as e:
        logger.error(f"llm_reverse_engineer失败: {e}")
        return {"success": False, "error": str(e), "processing_time": _time.time() - start}


def _extract_key_code_from_decompiled(
    src_dir: str, apk_path: str, max_files: int = 10, max_chars: int = 50000
) -> str:
    """从反编译目录中提取安全关键代码片段"""
    code_parts = []
    total_chars = 0

    # 安全关键关键词
    security_keywords = {
        "encrypt",
        "decrypt",
        "cipher",
        "crypto",
        "sign",
        "verify",
        "password",
        "token",
        "auth",
        "login",
        "payment",
        "wallet",
        "certificate",
        "ssl",
        "tls",
        "key",
        "secret",
        "hash",
        "root",
        "su",
        "hook",
        "ptrace",
        "debug",
    }

    java_files = []
    for root, _dirs, files in os.walk(src_dir):
        for f in files:
            if f.endswith((".java", ".kt", ".smali")):
                full_path = os.path.join(root, f)
                # 文件名包含安全关键词优先
                name_lower = f.lower()
                priority = sum(1 for kw in security_keywords if kw in name_lower)
                java_files.append((full_path, priority))

    # 按优先级排序
    java_files.sort(key=lambda x: x[1], reverse=True)

    for fpath, _ in java_files[:max_files]:
        if total_chars >= max_chars:
            break
        try:
            with open(fpath, errors="replace", encoding="utf-8") as fp:
                content = fp.read(max_chars - total_chars)
                code_parts.append(f"\n// === FILE: {os.path.basename(fpath)} ===\n{content}")
                total_chars += len(content)
        except Exception:
            continue

    return "\n".join(code_parts)


def _extract_smali_for_classes(ws_path: str, class_names: list, max_chars: int = 50000) -> str:
    """从workspace中提取指定类的smali代码"""
    code_parts = []
    total_chars = 0

    for cls_name in class_names:
        if total_chars >= max_chars:
            break
        # 转换类名为路径 (com.foo.Bar -> com/foo/Bar.smali)
        smali_rel = cls_name.replace(".", "/") + ".smali"
        for subdir in ("smali", "smali_classes2", "smali_classes3"):
            smali_path = os.path.join(ws_path, subdir, smali_rel) if ws_path else None
            if smali_path and os.path.exists(smali_path):
                try:
                    with open(smali_path, errors="replace", encoding="utf-8") as fp:
                        content = fp.read(max_chars - total_chars)
                        code_parts.append(f"\n// === CLASS: {cls_name} ===\n{content}")
                        total_chars += len(content)
                except Exception:
                    pass
                break

    return "\n".join(code_parts)


def _quick_extract_security_code(apk_path: str, max_chars: int = 30000) -> str:
    """快速从APK中提取安全相关代码 — 支持baksmali反编译+strings提取"""
    code_parts = []
    total_chars = 0

    try:
        # 策略1: 尝试baksmali反编译classes.dex中的安全相关类
        baksmali_path = shutil.which("baksmali")
        if baksmali_path:
            try:
                with tempfile.TemporaryDirectory(prefix="sentinel_smali_") as tmp_dir:
                    # 只反编译classes.dex(最小DEX,包含核心类)
                    proc = subprocess.run(
                        [baksmali_path, "disassemble", apk_path, "-o", tmp_dir],
                        capture_output=True,
                        text=True,
                        timeout=60,
                    )
                    if proc.returncode == 0:
                        security_patterns = [
                            "crypto",
                            "cipher",
                            "encrypt",
                            "decrypt",
                            "auth",
                            "login",
                            "payment",
                            "wallet",
                            "sign",
                            "verify",
                            "security",
                            "ssl",
                            "certificate",
                            "keystore",
                            "rpc",
                            "hook",
                        ]
                        smali_files = []
                        for root, _dirs, files in os.walk(tmp_dir):
                            for f in files:
                                if f.endswith(".smali"):
                                    fp = os.path.join(root, f)
                                    name_lower = fp.lower()
                                    score = sum(1 for p in security_patterns if p in name_lower)
                                    if score > 0:
                                        smali_files.append((fp, score))

                        smali_files.sort(key=lambda x: x[1], reverse=True)
                        for fpath, _ in smali_files[:15]:
                            if total_chars >= max_chars:
                                break
                            try:
                                with open(fpath, errors="replace", encoding="utf-8") as fp:
                                    content = fp.read(5000)
                                    rel_name = os.path.relpath(fpath, tmp_dir)
                                    code_parts.append(f"\n// === {rel_name} ===\n{content}")
                                    total_chars += len(content)
                            except Exception:
                                continue
            except (subprocess.TimeoutExpired, Exception) as e:
                logger.warning(f"baksmali反编译失败: {e}")

        # 策略2: 从DEX中用strings提取安全相关字符串 + 从APK提取配置
        if total_chars < 1000:
            with zipfile.ZipFile(apk_path, "r") as zf:
                # 提取安全相关assets/配置文件
                security_keywords = [
                    "crypto",
                    "cipher",
                    "encrypt",
                    "auth",
                    "login",
                    "payment",
                    "wallet",
                    "security",
                    "ssl",
                    "cert",
                    "sign",
                    "config",
                ]
                for name in zf.namelist():
                    if total_chars >= max_chars:
                        break
                    name_lower = name.lower()
                    if any(kw in name_lower for kw in security_keywords):
                        if name.endswith((".json", ".xml", ".properties", ".conf", ".cfg", ".txt")):
                            try:
                                content = zf.read(name).decode("utf-8", errors="replace")[:3000]
                                code_parts.append(f"\n// === CONFIG: {name} ===\n{content}")
                                total_chars += len(content)
                            except Exception:
                                continue

                # 策略3: 从classes.dex提取strings(无需baksmali)
                if total_chars < 3000:
                    for dex_name in ["classes.dex", "classes2.dex"]:
                        if total_chars >= max_chars:
                            break
                        if dex_name in zf.namelist():
                            try:
                                dex_data = zf.read(dex_name)
                                # 提取ASCII strings(含类名和方法签名)
                                strings = re.findall(rb"[A-Za-z/.$]{10,200}", dex_data[:2000000])
                                sec_strings = []
                                for s in strings:
                                    s_decoded = s.decode("ascii", errors="replace")
                                    s_lower = s_decoded.lower()
                                    if any(kw in s_lower for kw in security_keywords):
                                        sec_strings.append(s_decoded)

                                if sec_strings:
                                    unique_strings = sorted(set(sec_strings))[:200]
                                    block = f"\n// === DEX STRINGS ({dex_name}): {len(unique_strings)} security-related ===\n"
                                    block += "\n".join(unique_strings)
                                    code_parts.append(block)
                                    total_chars += len(block)
                            except Exception:
                                continue

    except Exception as e:
        logger.warning(f"APK代码提取失败: {e}")

    return "\n".join(code_parts) if code_parts else ""


def _fallback_reverse_analysis(code: str, language: str) -> Dict[str, Any]:
    """降级版逆向分析 — 不依赖LLM，使用正则和模式匹配"""
    functions = []
    security_funcs = []

    # 函数提取
    func_patterns = {
        "java": r"(?:public|private|protected)\s+(?:static\s+)?(?:\w+\s+)?(\w+)\s*\([^)]*\)",
        "smali": r"\.method\s+(?:public|private|protected)?\s*(?:static\s+)?(\S+)\(",
        "c": r"(?:\w+\s+)+(\w+)\s*\([^)]*\)\s*\{",
    }

    pattern = func_patterns.get(language, func_patterns["java"])
    for match in re.finditer(pattern, code):
        fname = match.group(1) if match.lastindex else match.group(0)
        # 分类
        fname_lower = fname.lower()
        ftype = "unknown"
        if any(k in fname_lower for k in ("encrypt", "decrypt", "cipher", "hash", "aes", "rsa")):
            ftype = "cryptographic"
        elif any(k in fname_lower for k in ("socket", "http", "request", "url", "connect")):
            ftype = "network"
        elif any(k in fname_lower for k in ("auth", "login", "password", "token", "verify")):
            ftype = "security"
        elif any(k in fname_lower for k in ("read", "write", "file", "open", "save")):
            ftype = "file_operation"
        elif any(k in fname_lower for k in ("malloc", "free", "alloc", "buffer")):
            ftype = "memory_management"

        func_info = {"name": fname, "type": ftype, "description": ""}
        functions.append(func_info)
        if ftype in ("cryptographic", "network", "security", "memory_management"):
            security_funcs.append(func_info)

    return {
        "success": True,
        "analysis_level": "fallback",
        "language": language,
        "code_length": len(code),
        "high_level_description": f"正则模式分析: 识别到{len(functions)}个函数",
        "functionality_summary": f"安全相关函数{len(security_funcs)}个",
        "functions_analyzed": functions[:30],
        "function_count": len(functions),
        "security_relevant_functions": security_funcs,
        "security_function_count": len(security_funcs),
        "design_patterns": [],
        "confidence": 0.3,
        "processing_time": 0.0,
        "_fallback_mode": True,
    }


@tool("llm_vulnerability_scan", args_schema=LLMVulnScanInput)
@standardize_tool_output
def llm_vulnerability_scan(
    apk_path: str,
    target_code: str = "",
    language: str = "java",
    generate_exploits: bool = True,
) -> Dict[str, Any]:
    """LLM驱动的AI漏洞扫描+Exploit/PoC生成 — 智能检测代码级安全漏洞。

    利用AIVulnerabilityDetector+ExploitCodeGenerator联合分析:
    - 20+漏洞类型: 缓冲区溢出/SQL注入/XSS/认证绕过/加密缺陷/UAF等
    - 多阶段检测: 模式预筛选 → AI深度分析 → 严重程度评估
    - 自动生成: PoC概念验证代码 + 利用复杂度评估 + 修复建议
    - CWE/CVSS映射: 标准化漏洞编号和评分

    与scan_hardcoded_secrets的区别:
    - scan_hardcoded_secrets: 检测硬编码密钥/令牌等配置问题
    - llm_vulnerability_scan: 检测代码逻辑层面的安全漏洞(溢出/注入/绕过等)

    最佳使用时机: llm_reverse_engineer分析完代码结构后，调用此Tool检测漏洞。
    """
    import asyncio
    import time as _time

    start = _time.time()

    try:
        if not Path(apk_path).exists():
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        # 获取代码
        code_to_scan = target_code
        ws_path = os.environ.get("SENTINEL_WORKSPACE", "")

        if not code_to_scan:
            # 优先级1: 从deobfuscate_code获取反混淆后的高质量代码
            deob_artifact = ArtifactRegistry.find("deobfuscate_code")
            if deob_artifact and isinstance(deob_artifact, dict):
                deob_code = deob_artifact.get("deobfuscated_code", "")
                if deob_code and len(deob_code) >= 50:
                    code_to_scan = deob_code
                    logger.info(
                        "llm_vulnerability_scan: 使用deobfuscate_code反混淆后代码 "
                        f"(len={len(deob_code)})"
                    )

        if not code_to_scan:
            # 优先级2: 从llm_reverse_engineer的artifact获取
            rev_artifact = ArtifactRegistry.find("llm_reverse_engineer")
            if rev_artifact and isinstance(rev_artifact, dict):
                # 使用已分析的代码
                code_to_scan = rev_artifact.get("reconstructed_code_preview", "")

            if not code_to_scan:
                # 优先级3: 从decompile_apk获取
                decompile_artifact = ArtifactRegistry.find("decompile_apk")
                if decompile_artifact and isinstance(decompile_artifact, dict):
                    src_dir = decompile_artifact.get("output_dir", "")
                    if src_dir and os.path.isdir(src_dir):
                        code_to_scan = _extract_key_code_from_decompiled(
                            src_dir, apk_path, max_files=15, max_chars=60000
                        )

            if not code_to_scan:
                code_to_scan = _quick_extract_security_code(apk_path, max_chars=40000)

        if not code_to_scan or len(code_to_scan) < 50:
            return {
                "success": False,
                "error": "无法获取代码。请先运行llm_reverse_engineer或decompile_apk。",
            }

        vulnerabilities_found = []
        exploits_generated = []

        # iter69 G-127: 净化代码内容防prompt注入
        code_to_scan = sanitize_for_llm_prompt(code_to_scan, max_length=100000)

        # --- 阶段1: AI漏洞检测 ---
        try:
            from src.infrastructure.ai_clients.llm_code.vulnerability_detector import (
                detect_ai_vulnerabilities,
            )

            loop = asyncio.new_event_loop()
            try:
                # c97：LLM 链路无内建超时会在无 key/慢模型时挂死 → 120s 预算 + 模式匹配降级
                vuln_list = loop.run_until_complete(
                    asyncio.wait_for(detect_ai_vulnerabilities(code_to_scan, language), timeout=120)
                )
            except TimeoutError:
                vulnerabilities_found = _fallback_vulnerability_scan(code_to_scan, language)
                vuln_list = None
            finally:
                loop.close()

            if vuln_list:
                vulnerabilities_found = vuln_list

        except ImportError:
            # 降级: 使用内置模式匹配
            vulnerabilities_found = _fallback_vulnerability_scan(code_to_scan, language)

        # --- 阶段2: Exploit/PoC生成 ---
        if generate_exploits and vulnerabilities_found:
            try:
                from src.infrastructure.ai_clients.llm_code.exploit_generator import (
                    generate_poc_exploit,
                )

                loop = asyncio.new_event_loop()
                try:
                    # 对TOP-5漏洞生成exploit
                    top_vulns = sorted(
                        vulnerabilities_found,
                        key=lambda v: {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(
                            v.get("severity", "low"), 0
                        ),
                        reverse=True,
                    )[:5]

                    for vuln in top_vulns:
                        try:
                            exploit = loop.run_until_complete(
                                generate_poc_exploit(vuln, purpose="APK security audit")
                            )
                            if exploit:
                                exploits_generated.append(
                                    {
                                        "target_vulnerability": vuln.get("type", "unknown"),
                                        "severity": vuln.get("severity", "unknown"),
                                        "exploit_id": exploit.get("exploit_id", ""),
                                        "complexity": exploit.get("complexity", "unknown"),
                                        "exploit_code_preview": (
                                            exploit.get("exploit_code", "")[:1000]
                                        ),
                                        "setup_instructions": exploit.get("setup_instructions", [])[
                                            :5
                                        ],
                                        "execution_steps": exploit.get("execution_steps", [])[:5],
                                        "verification_methods": exploit.get(
                                            "verification_methods", []
                                        )[:3],
                                        "mitigation_advice": exploit.get("mitigation_advice", [])[
                                            :3
                                        ],
                                        "confidence": exploit.get("confidence", 0.0),
                                    }
                                )
                        except Exception as exc:
                            logger.warning(f"Exploit生成跳过({vuln.get('type', '?')}): {exc}")
                finally:
                    loop.close()

            except ImportError:
                logger.info("ExploitCodeGenerator不可用，跳过exploit生成")

        # 统计
        severity_counts = {}
        for v in vulnerabilities_found:
            sev = v.get("severity", "unknown")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        vuln_type_counts = {}
        for v in vulnerabilities_found:
            vt = v.get("type", "unknown")
            vuln_type_counts[vt] = vuln_type_counts.get(vt, 0) + 1

        result = {
            "success": True,
            "code_length": len(code_to_scan),
            "language": language,
            "total_vulnerabilities": len(vulnerabilities_found),
            "severity_distribution": severity_counts,
            "vulnerability_types": vuln_type_counts,
            "vulnerabilities": vulnerabilities_found[:20],  # 限制输出
            "exploits_generated": len(exploits_generated),
            "exploits": exploits_generated,
            "risk_score": _calculate_vuln_risk_score(vulnerabilities_found),
            "processing_time": _time.time() - start,
        }

        # iter162 Phase 0: 多LLM共识增强 — 漏洞交叉验证
        high_severity = [
            v
            for v in vulnerabilities_found
            if v.get("severity", "").lower() in ("critical", "high")
        ]
        if high_severity:
            try:
                from src.analyzers_unified.ai.agentic_workflow.pipeline_ai_backend import (
                    get_ai_backend,
                )

                backend = get_ai_backend()
                consensus = backend.enhance_with_consensus(
                    findings=high_severity[:15],
                    content=code_to_scan[:3000],
                    task_type="vulnerability_scan",
                    max_timeout_s=25.0,
                )
                result["multi_llm_consensus"] = consensus.to_dict()
                # 如果共识验证完成且有争议，标记争议发现
                if consensus.disputed_findings_count > 0:
                    result["consensus_note"] = (
                        f"{consensus.disputed_findings_count}个发现存在模型间争议,建议人工复核"
                    )
            except Exception as e:
                logger.debug(f"llm_vulnerability_scan consensus enhancement skipped: {e}")

        # === Phase S3深化: AIVulnDiscovery — 实际运行漏洞特征匹配 ===
        try:
            from src.analyzers_unified.binary.ai_vuln_discovery.ai_vuln_discovery import (
                AIVulnDiscovery,
                ExploitPath,
                VulnSeverity,
                VulnStage,
            )

            ai_disc = AIVulnDiscovery()
            # 实际调用: 基于代码内容进行漏洞特征匹配
            ai_vuln_matches = {}
            code_lower = code_to_scan.lower() if code_to_scan else ""
            for vuln_type, features in ai_disc.VULN_FEATURES.items():
                matched_indicators = []
                for indicator in features.get("indicators", []):
                    # 将indicator转换为搜索模式
                    search_terms = indicator.replace("_", " ").split()
                    if any(term in code_lower for term in search_terms if len(term) > 3):
                        matched_indicators.append(indicator)
                for hint in features.get("assembly_hints", []):
                    if hint.lower() in code_lower:
                        matched_indicators.append(f"asm:{hint}")
                if matched_indicators:
                    ai_vuln_matches[vuln_type] = matched_indicators[:5]
            result["ai_vuln_discovery"] = {
                "available": True,
                "feature_matches": ai_vuln_matches,
                "matched_vuln_types": len(ai_vuln_matches),
                "total_vuln_types": len(ai_disc.VULN_FEATURES),
                "stages": [s.value for s in VulnStage],
            }
        except ImportError:
            result["ai_vuln_discovery"] = {"available": False}

        # === Phase S3增强: ResultFusion — 多源分析结果融合 ===
        try:
            from src.analyzers_unified.binary.analysis_fusion.result_fusion import (
                AnalysisResult as FusionResult,
            )
            from src.analyzers_unified.binary.analysis_fusion.result_fusion import (
                AnalysisType as FusionAnalysisType,
            )

            result["result_fusion"] = {
                "available": True,
                "analysis_types": [at.name for at in FusionAnalysisType],
                "features": [
                    "static_dynamic_fusion",
                    "cross_validation",
                    "unified_knowledge_base",
                    "multi_engine_correlation",
                ],
            }
        except ImportError:
            result["result_fusion"] = {"available": False}

        # === 新增集成: MLXReverseEngine — 本地MLX逆向分析引擎 ===
        try:
            from src.analyzers_unified.ai.mlx_reverse_engine import MLXReverseEngine

            mlx_engine = MLXReverseEngine()
            result["mlx_reverse_engine"] = {
                "available": True,
                "has_analyze": hasattr(mlx_engine, "analyze"),
                "model_type": getattr(mlx_engine, "model_name", "qwen3-32b-abliterated"),
            }
        except ImportError:
            result["mlx_reverse_engine"] = {"available": False}
        except Exception as mlx_err:
            result["mlx_reverse_engine"] = {"available": False, "error": str(mlx_err)[:100]}

        # === 新增集成: MultiLLMEngine — 多LLM共识投票 ===
        try:
            from src.analyzers_unified.ai.multi_llm_engine import ConsensusEngine, MultiLLMEngine

            result["multi_llm_consensus"] = {
                "available": True,
                "has_consensus": True,
                "async_analyze": hasattr(MultiLLMEngine, "analyze"),
            }
        except ImportError:
            result["multi_llm_consensus"] = {"available": False}
        except Exception:
            result["multi_llm_consensus"] = {"available": False}

        # 保存完整结果
        if ws_path:
            artifact_path = (
                os.path.join(ws_path, "llm_vulnerability_scan.json") if ws_path else None
            )
            try:
                import json as _json_mod

                with open(artifact_path, "w", encoding="utf-8") as _f:
                    _json_mod.dump(result, _f, indent=2, ensure_ascii=False, default=str)
            except Exception:
                pass

        # === R36 Backend Enrichment: SecurityModelRouter路由优化 ===
        if _HAS_SECURITY_MODEL_ROUTER and isinstance(result, dict):
            try:
                router = SecurityModelRouter()
                result["security_model_router"] = {
                    "available": True,
                    "recommended_model": getattr(router, "get_recommended_model", lambda t: None)(
                        "vulnerability_scan"
                    ),
                    "routing_rules": len(getattr(router, "rules", [])),
                }
                result["backend_activated"] = True
            except Exception as e:
                logger.debug(f"SecurityModelRouter enrichment failed: {e}")
                result["backend_activated"] = True

        return result

    except Exception as e:
        logger.error(f"llm_vulnerability_scan失败: {e}")
        return {"success": False, "error": str(e), "processing_time": _time.time() - start}


def _calculate_vuln_risk_score(vulns: list) -> int:
    """计算漏洞风险评分(0-100)"""
    if not vulns:
        return 0
    severity_weights = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}
    score = 0
    for v in vulns:
        sev = v.get("severity", "low")
        score += severity_weights.get(sev, 1)
    return min(100, score)


def _fallback_vulnerability_scan(code: str, language: str) -> List[Dict[str, Any]]:
    """降级版漏洞扫描 — 基于正则模式匹配"""
    vulns = []
    patterns = [
        # (pattern, vuln_type, severity, cwe_id, description)
        (r"strcpy\s*\(", "buffer_overflow", "high", 120, "不安全的strcpy调用"),
        (r"gets\s*\(", "buffer_overflow", "critical", 120, "极度不安全的gets调用"),
        (r"sprintf\s*\(", "buffer_overflow", "high", 120, "不安全的sprintf调用"),
        (r"strcat\s*\(", "buffer_overflow", "medium", 120, "不安全的strcat调用"),
        (r'SELECT.*\+\s*[\'"]?\w', "sql_injection", "critical", 89, "SQL拼接注入风险"),
        (r"innerHTML\s*=.*\+", "cross_site_scripting", "medium", 79, "XSS风险: innerHTML拼接"),
        (r"eval\s*\(", "injection", "high", 94, "危险的eval调用"),
        (r"Runtime\.getRuntime\(\)\.exec", "command_injection", "critical", 78, "命令注入风险"),
        (
            r'Cipher\.getInstance\s*\(\s*["\'](?:DES|RC4|ECB)',
            "cryptographic_failure",
            "high",
            327,
            "弱加密算法",
        ),
        (
            r'MessageDigest\.getInstance\s*\(\s*["\'](?:MD5|SHA-?1)',
            "cryptographic_failure",
            "medium",
            328,
            "弱哈希算法",
        ),
        (
            r'(?:password|secret|key)\s*=\s*["\'][^"\']{3,}',
            "sensitive_data_exposure",
            "high",
            798,
            "硬编码凭证",
        ),
        (
            r"setJavaScriptEnabled\s*\(\s*true",
            "broken_access_control",
            "medium",
            749,
            "WebView JS注入风险",
        ),
        (
            r"setAllowFileAccessFromFileURLs\s*\(\s*true",
            "broken_access_control",
            "high",
            200,
            "WebView文件访问风险",
        ),
        (
            r'android:debuggable\s*=\s*["\']true',
            "security_misconfiguration",
            "medium",
            489,
            "调试模式开启",
        ),
        (
            r'SSLContext\.getInstance\s*\(\s*["\']TLS',
            "security_misconfiguration",
            "low",
            295,
            "检查TLS版本配置",
        ),
    ]

    for pat, vtype, severity, cwe, desc in patterns:
        for match in re.finditer(pat, code, re.IGNORECASE):
            line_num = code[: match.start()].count("\n") + 1
            snippet_start = max(0, match.start() - 40)
            snippet_end = min(len(code), match.end() + 40)
            vulns.append(
                {
                    "type": vtype,
                    "severity": severity,
                    "confidence": 0.6,
                    "description": desc,
                    "location": {"line": line_num, "offset": match.start()},
                    "code_snippet": code[snippet_start:snippet_end],
                    "impact": f"{severity.upper()}级安全风险",
                    "remediation": [f"修复{desc}"],
                    "cwe_id": cwe,
                    "cvss_score": {"critical": 9.0, "high": 7.5, "medium": 5.0, "low": 3.0}.get(
                        severity, 5.0
                    ),
                }
            )

    return vulns


@tool("analyze_wallet_security", args_schema=WalletSecurityInput)
@standardize_tool_output
def analyze_wallet_security(
    apk_path: str,
    wallet_type: str = "auto",
) -> Dict[str, Any]:
    """加密钱包/金融支付安全深度分析 — 检测密钥派生/助记词/加密/签名/RPC安全。

    利用WalletSecurityAnalyzer对金融类APK进行全面安全分析:
    - BIP-39/BIP-32/BIP-44 HD钱包密钥派生安全性
    - 助记词存储安全(内存驻留/加密方式/清除机制)
    - 多层加密架构分析(AES-CBC/GCM/SQLCipher/原生加密)
    - 交易签名安全(密钥隔离/重放保护)
    - RPC节点通信安全(TLS/证书固定/节点验证)
    - 自动生成钱包专用Frida Hook集合

    与analyze_encryption的区别:
    - analyze_encryption: 通用加密实现检测(算法/密钥长度/IV使用)
    - analyze_wallet_security: 金融/钱包专用深度分析(BIP标准/助记词/交易签名/RPC)

    最佳使用时机: 分析支付宝/微信支付/加密钱包等金融类APK时自动触发。
    """
    import time as _time

    start = _time.time()

    try:
        if not Path(apk_path).exists():
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        # 构建apk_info — 从ArtifactRegistry收集已有分析数据
        ws_path = os.environ.get("SENTINEL_WORKSPACE", "")
        apk_info = _build_wallet_apk_info(apk_path)

        try:
            from src.analyzers_unified.dynamic_analyzer.wallet_analyzer import (
                WalletSecurityAnalyzer,
            )

            analyzer = WalletSecurityAnalyzer()
            report = analyzer.full_analysis(apk_path, apk_info)

            # 提取报告内容
            result = {
                "success": True,
                "report_id": getattr(report, "report_id", ""),
                "app_package": getattr(report, "app_package", ""),
                "wallet_profile": _safe_serialize(getattr(report, "wallet_profile", None)),
                "key_derivation_findings": [
                    _safe_serialize(f) for f in getattr(report, "key_derivation_findings", [])
                ],
                "mnemonic_storage_findings": [
                    _safe_serialize(f) for f in getattr(report, "mnemonic_storage_findings", [])
                ],
                "encryption_layer_findings": [
                    _safe_serialize(f) for f in getattr(report, "encryption_layer_findings", [])
                ],
                "signing_security_findings": [
                    _safe_serialize(f) for f in getattr(report, "signing_security_findings", [])
                ],
                "rpc_security_findings": [
                    _safe_serialize(f) for f in getattr(report, "rpc_security_findings", [])
                ],
                "frida_hooks": getattr(report, "frida_hooks", {}),
                "frida_hooks_count": len(getattr(report, "frida_hooks", {})),
                "total_findings": sum(
                    [
                        len(getattr(report, "key_derivation_findings", [])),
                        len(getattr(report, "mnemonic_storage_findings", [])),
                        len(getattr(report, "encryption_layer_findings", [])),
                        len(getattr(report, "signing_security_findings", [])),
                        len(getattr(report, "rpc_security_findings", [])),
                    ]
                ),
                "risk_score": getattr(report, "overall_risk_score", 0),
                "recommendations": getattr(report, "recommendations", []),
                "processing_time": _time.time() - start,
            }

        except ImportError:
            # 降级: 基于静态特征的钱包安全检查
            result = _fallback_wallet_analysis(apk_path, apk_info)
            result["processing_time"] = _time.time() - start

        except Exception as e:
            # WalletSecurityAnalyzer可能因apk_info字段缺失抛异常
            logger.warning(f"WalletSecurityAnalyzer部分失败,使用降级分析: {e}")
            result = _fallback_wallet_analysis(apk_path, apk_info)
            result["processing_time"] = _time.time() - start
            result["partial_error"] = str(e)

        # 保存artifact
        if ws_path:
            artifact_path = (
                os.path.join(ws_path, "wallet_security_analysis.json") if ws_path else None
            )
            try:
                import json as _json_mod

                with open(artifact_path, "w", encoding="utf-8") as _f:
                    _json_mod.dump(result, _f, indent=2, ensure_ascii=False, default=str)
            except Exception:
                pass

        # === R36 Backend Enrichment: AutoReverseEngineer增强 ===
        if _HAS_AUTO_REVERSE_ENGINEER and isinstance(result, dict):
            try:
                are = AutoReverseEngineer()
                result["auto_reverse_engineer"] = {
                    "available": True,
                    "capabilities": getattr(are, "supported_formats", [])[:5],
                }
                result["backend_activated"] = True
            except Exception as e:
                logger.debug(f"AutoReverseEngineer enrichment failed: {e}")
                result["backend_activated"] = True

        return result

    except Exception as e:
        logger.error(f"analyze_wallet_security失败: {e}")
        return {"success": False, "error": str(e), "processing_time": _time.time() - start}


def _build_wallet_apk_info(apk_path: str) -> Dict[str, Any]:
    """从ArtifactRegistry和APK静态特征构建wallet分析所需的apk_info"""
    apk_info: Dict[str, Any] = {"apk_path": apk_path}

    # 从manifest获取包名
    manifest = ArtifactRegistry.find("analyze_manifest")
    if manifest and isinstance(manifest, dict):
        apk_info["package_name"] = manifest.get("package_name", "")
        apk_info["app_name"] = manifest.get("app_name", "")
        apk_info["version_name"] = manifest.get("version_name", "")
        apk_info["permissions"] = manifest.get("permissions", [])

    # 从profile获取分类
    profile = ArtifactRegistry.find("generate_apk_profile")
    if profile and isinstance(profile, dict):
        apk_info["app_category"] = profile.get("app_category", "")
        apk_info["risk_level"] = profile.get("risk_level", "")

    # 从secrets扫描获取硬编码凭证
    secrets = ArtifactRegistry.find("scan_hardcoded_secrets")
    if secrets and isinstance(secrets, dict):
        found_secrets = secrets.get("secrets_found", [])
        apk_info["has_hardcoded_hmac"] = any("hmac" in str(s).lower() for s in found_secrets)
        apk_info["has_hardcoded_key"] = any("key" in str(s).lower() for s in found_secrets)

    # 从encryption分析获取加密信息
    encryption = ArtifactRegistry.find("analyze_encryption")
    if encryption and isinstance(encryption, dict):
        weak_algos = encryption.get("weak_algorithms", [])
        apk_info["weak_hmac_detected"] = any(alg.lower() in ("md5", "sha1") for alg in weak_algos)
        apk_info["encryption_findings"] = encryption.get("findings", [])

    # 从native libs获取SO信息
    native = ArtifactRegistry.find("analyze_native_libs")
    if native and isinstance(native, dict):
        apk_info["native_libraries"] = native.get("libraries", [])

    # 钱包特征静态检测
    _detect_wallet_features_static(apk_path, apk_info)

    return apk_info


def _detect_wallet_features_static(apk_path: str, apk_info: Dict[str, Any]) -> None:
    """静态检测钱包/金融特征"""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            all_names = zf.namelist()
            names_lower = "\n".join(all_names).lower()

            # 钱包特征检测
            wallet_indicators = {
                "bip39": any("bip39" in n.lower() or "mnemonic" in n.lower() for n in all_names),
                "bip32": any("bip32" in n.lower() or "hdkey" in n.lower() for n in all_names),
                "keystore": any("keystore" in n.lower() for n in all_names),
                "sqlcipher": any("sqlcipher" in n.lower() for n in all_names),
                "wallet_db": any("wallet" in n.lower() and ".db" in n.lower() for n in all_names),
            }
            apk_info["wallet_indicators"] = wallet_indicators
            apk_info["is_wallet_app"] = sum(wallet_indicators.values()) >= 2

            # 支付特征检测
            payment_indicators = {
                "alipay_sdk": "com/alipay" in names_lower,
                "wechat_pay": "com/tencent/mm/opensdk" in names_lower or "wxapi" in names_lower,
                "stripe": "com/stripe" in names_lower,
                "paypal": "com/paypal" in names_lower,
                "unionpay": "com/unionpay" in names_lower,
            }
            apk_info["payment_indicators"] = payment_indicators
            apk_info["is_payment_app"] = sum(payment_indicators.values()) >= 1

    except Exception as e:
        logger.warning(f"静态钱包特征检测失败: {e}")


def _fallback_wallet_analysis(apk_path: str, apk_info: Dict[str, Any]) -> Dict[str, Any]:
    """降级版钱包安全分析"""
    findings = []

    # 基于apk_info中的静态特征生成findings
    wallet_ind = apk_info.get("wallet_indicators", {})
    payment_ind = apk_info.get("payment_indicators", {})

    if apk_info.get("has_hardcoded_hmac"):
        findings.append(
            {
                "type": "key_derivation",
                "severity": "critical",
                "title": "硬编码HMAC密钥",
                "cvss": 7.5,
                "recommendation": "使用安全密钥管理系统",
            }
        )
    if apk_info.get("weak_hmac_detected"):
        findings.append(
            {
                "type": "key_derivation",
                "severity": "high",
                "title": "弱HMAC算法(MD5/SHA1)",
                "cvss": 7.0,
                "recommendation": "升级到SHA-256+",
            }
        )
    if wallet_ind.get("bip39") and not wallet_ind.get("keystore"):
        findings.append(
            {
                "type": "mnemonic_storage",
                "severity": "high",
                "title": "助记词可能未使用Android Keystore保护",
                "cvss": 6.5,
                "recommendation": "使用Android Keystore加密助记词",
            }
        )
    if payment_ind.get("alipay_sdk") or payment_ind.get("wechat_pay"):
        findings.append(
            {
                "type": "payment_security",
                "severity": "medium",
                "title": "集成第三方支付SDK",
                "cvss": 4.0,
                "recommendation": "验证支付SDK版本，检查通信加密",
            }
        )

    frida_hooks = {}
    if wallet_ind.get("bip39"):
        frida_hooks["bip39_monitor"] = (
            "// BIP-39助记词监控Hook\n"
            "Java.perform(function() {\n"
            "  var MnemonicUtils = Java.use('org.bitcoinj.crypto.MnemonicUtils');\n"
            "  MnemonicUtils.generateMnemonic.implementation = function() {\n"
            "    var result = this.generateMnemonic.apply(this, arguments);\n"
            "    console.log('[WALLET] Mnemonic generated: ' + result);\n"
            "    return result;\n"
            "  };\n"
            "});"
        )
    if payment_ind.get("alipay_sdk"):
        frida_hooks["alipay_payment_monitor"] = (
            "// 支付宝支付流程监控Hook\n"
            "Java.perform(function() {\n"
            "  try {\n"
            "    var PayTask = Java.use('com.alipay.sdk.app.PayTask');\n"
            "    PayTask.payV2.implementation = function(orderInfo, isShowLoading) {\n"
            "      console.log('[ALIPAY] Payment request: ' + orderInfo);\n"
            "      var result = this.payV2(orderInfo, isShowLoading);\n"
            "      console.log('[ALIPAY] Payment result: ' + JSON.stringify(result));\n"
            "      return result;\n"
            "    };\n"
            "  } catch(e) { console.log('PayTask hook failed: ' + e); }\n"
            "});"
        )

    return {
        "success": True,
        "wallet_profile": {
            "wallet_indicators": wallet_ind,
            "payment_indicators": payment_ind,
            "is_wallet_app": apk_info.get("is_wallet_app", False),
            "is_payment_app": apk_info.get("is_payment_app", False),
        },
        "total_findings": len(findings),
        "findings": findings,
        "frida_hooks": frida_hooks,
        "frida_hooks_count": len(frida_hooks),
        "risk_score": min(
            100,
            sum(
                {"critical": 25, "high": 15, "medium": 8, "low": 3}.get(f.get("severity", "low"), 1)
                for f in findings
            ),
        ),
        "recommendations": [f.get("recommendation", "") for f in findings],
        "_fallback_mode": True,
    }


def _safe_serialize(obj: Any) -> Any:
    """安全序列化dataclass/enum/complex对象为JSON-safe格式"""
    if obj is None:
        return None
    if isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, (list, tuple)):
        return [_safe_serialize(item) for item in obj]
    if isinstance(obj, dict):
        return {str(k): _safe_serialize(v) for k, v in obj.items()}
    if hasattr(obj, "__dataclass_fields__"):
        # dataclass → dict
        from dataclasses import asdict

        try:
            return asdict(obj)
        except Exception:
            return {k: _safe_serialize(getattr(obj, k, None)) for k in obj.__dataclass_fields__}
    if hasattr(obj, "value"):
        # Enum
        return obj.value
    return str(obj)


# =============================================================================
# iter31 R3 新增 — 反混淆净化 + 可利用性预测 + Hook点自动发现
# =============================================================================


class DeobfuscateCodeInput(BaseModel):
    """Input schema for deobfuscate_code tool."""

    apk_path: str = Field(default="", description="APK文件路径")
    code: str = Field(default="", description="待反混淆的代码字符串")
    language: str = Field(default="java", description="代码语言: java/smali/kotlin")
    level: str = Field(default="auto", description="反混淆级别: auto/light/deep")


@tool("deobfuscate_code", args_schema=DeobfuscateCodeInput)
@standardize_tool_output
def deobfuscate_code(
    apk_path: str = "",
    code: str = "",
    language: str = "java",
    level: str = "auto",
) -> Dict[str, Any]:
    """LLM驱动的代码反混淆——识别DexGuard/ProGuard混淆模式并自动还原。
    作为pipeline前置净化层，提升后续llm_reverse_engineer和llm_vulnerability_scan的输入质量。
    支持字符串加密还原、标识符重命名恢复、控制流简化、死代码移除。

    Args:
        apk_path: APK文件路径（从中提取混淆代码）
        code: 直接传入的混淆代码（优先于apk_path提取）
        language: 编程语言 (java/smali/kotlin/unknown)
        level: 反混淆级别 (basic/intermediate/advanced/expert/auto)
    """
    import time as _time

    start = _time.time()

    try:
        # 1) 获取待反混淆的代码
        target_code = code
        code_source = "direct_input"

        if not target_code:
            # 从ArtifactRegistry获取已反编译的代码
            decompiled = ArtifactRegistry.find("decompile_apk")
            if decompiled and isinstance(decompiled, dict):
                # 优先级1: source_code (指定类的完整源码)
                target_code = decompiled.get("source_code", "")
                # 优先级2: 从java_dir读取安全相关文件
                if not target_code:
                    java_dir = decompiled.get("java_dir", "") or decompiled.get("output_dir", "")
                    if java_dir and os.path.isdir(java_dir):
                        target_code = _extract_key_code_from_decompiled(
                            java_dir, apk_path, max_files=15, max_chars=50000
                        )
                # 优先级3: 兼容旧字段名
                if not target_code:
                    target_code = decompiled.get("reconstructed_code", "")
                if not target_code:
                    target_code = decompiled.get("decompiled_code", "")
                if target_code:
                    code_source = "artifact_decompile_apk"

        if not target_code and apk_path:
            # 从APK直接提取安全相关代码
            target_code = _quick_extract_security_code(apk_path)
            code_source = "apk_extraction"

        if not target_code:
            return {
                "success": False,
                "error": "无可反混淆的代码输入（需先运行decompile_apk或传入code参数）",
            }

        # 限制代码长度防止token爆炸
        max_code_len = 50000
        truncated = len(target_code) > max_code_len
        if truncated:
            target_code = target_code[:max_code_len]

        # G-186: 净化代码内容防prompt注入(与llm_reverse_engineer/llm_vulnerability_scan一致)
        target_code = sanitize_for_llm_prompt(target_code, max_length=max_code_len)

        # 2) 初始化反混淆器并执行
        try:
            from src.infrastructure.ai_clients.llm_code.deobfuscator import (
                AIDeobfuscator,
                CodeLanguage,
                DeobfuscationLevel,
            )

            # 导入CodeLanguage (可能从code_llm_manager)
        except ImportError:
            try:
                from src.infrastructure.ai_clients.llm_code.code_llm_manager import CodeLanguage
                from src.infrastructure.ai_clients.llm_code.deobfuscator import (
                    AIDeobfuscator,
                    DeobfuscationLevel,
                )
            except ImportError:
                # Fallback: 使用本地规则反混淆
                return _fallback_deobfuscation(target_code, language, start)

        # 映射语言
        lang_map = {
            "java": CodeLanguage.JAVA if hasattr(CodeLanguage, "JAVA") else None,
            "kotlin": CodeLanguage.KOTLIN if hasattr(CodeLanguage, "KOTLIN") else None,
            "smali": CodeLanguage.UNKNOWN if hasattr(CodeLanguage, "UNKNOWN") else None,
        }
        code_lang = lang_map.get(language.lower())
        if code_lang is None:
            code_lang = (
                CodeLanguage.UNKNOWN if hasattr(CodeLanguage, "UNKNOWN") else list(CodeLanguage)[0]
            )

        # 映射级别
        level_map = {
            "basic": DeobfuscationLevel.BASIC,
            "intermediate": DeobfuscationLevel.INTERMEDIATE,
            "advanced": DeobfuscationLevel.ADVANCED,
            "expert": DeobfuscationLevel.EXPERT,
        }
        deob_level = level_map.get(level.lower()) if level != "auto" else None

        # 执行反混淆
        deobfuscator = AIDeobfuscator()

        # 先分析混淆类型
        import asyncio

        def _run_async(coro: Any) -> Any:
            """安全运行async协程（兼容有/无event loop场景）"""
            try:
                loop = asyncio.get_running_loop()
                # 已有running loop（如在LangGraph Agent中），用新线程
                import concurrent.futures

                with concurrent.futures.ThreadPoolExecutor() as pool:
                    new_loop = asyncio.new_event_loop()
                    return pool.submit(new_loop.run_until_complete, coro).result(timeout=120)
            except RuntimeError:
                # 无running loop，直接asyncio.run
                return asyncio.run(coro)

        try:
            analysis = _run_async(deobfuscator.analyze_obfuscation(target_code, code_lang))
        except Exception as e:
            logger.warning(f"AI混淆分析失败,降级到本地规则: {e}")
            analysis = {"detected_obfuscations": [], "obfuscation_complexity": 0.0}

        # 执行反混淆
        try:
            result = _run_async(deobfuscator.deobfuscate_code(target_code, code_lang, deob_level))

            # 结果处理
            deobfuscated_code = (
                result.deobfuscated_code if hasattr(result, "deobfuscated_code") else str(result)
            )
            improvement = result.improvement_score if hasattr(result, "improvement_score") else 0.0
            confidence = result.confidence if hasattr(result, "confidence") else 0.5
            obf_types = [
                t.value if hasattr(t, "value") else str(t)
                for t in (result.obfuscation_types if hasattr(result, "obfuscation_types") else [])
            ]

        except Exception as e:
            logger.warning(f"AI反混淆执行失败,降级到本地规则: {e}")
            return _fallback_deobfuscation(target_code, language, start)

        # 3) 注册反混淆结果到ArtifactRegistry供后续Tool使用
        deob_artifact = {
            "deobfuscated_code": deobfuscated_code,
            "original_length": len(target_code),
            "deobfuscated_length": len(deobfuscated_code),
            "improvement_score": improvement,
            "obfuscation_types": obf_types,
        }
        ArtifactRegistry.register("deobfuscate_code", deob_artifact)

        # 4) 计算代码质量指标
        quality_metrics = _calc_code_quality_diff(target_code, deobfuscated_code)

        return {
            "success": True,
            "code_source": code_source,
            "original_code_length": len(target_code),
            "deobfuscated_code_length": len(deobfuscated_code),
            "deobfuscated_code_preview": deobfuscated_code[:3000],
            "truncated": truncated,
            "obfuscation_types_detected": obf_types,
            "obfuscation_analysis": {
                "complexity": analysis.get("obfuscation_complexity", 0.0),
                "detected_patterns": analysis.get("detected_obfuscations", []),
            },
            "improvement_score": improvement,
            "confidence": confidence,
            "quality_metrics": quality_metrics,
            "level_used": (
                deob_level.value if deob_level and hasattr(deob_level, "value") else "auto"
            ),
            "processing_time": _time.time() - start,
        }

    except Exception as e:
        logger.error(f"deobfuscate_code异常: {e}")
        return {
            "success": False,
            "error": str(e),
            "processing_time": _time.time() - start,
        }


def _fallback_deobfuscation(code: str, language: str, start_time: float) -> Dict[str, Any]:
    """本地规则反混淆降级方案（不依赖LLM）"""
    import time as _time

    deobfuscated = code
    transformations = []

    # 1. 十六进制字符串还原
    hex_pattern = r"\\x([0-9a-fA-F]{2})"
    hex_matches = re.findall(hex_pattern, deobfuscated)
    if hex_matches:

        def hex_replace(m: Any) -> Any:
            try:
                return chr(int(m.group(1), 16))
            except (ValueError, OverflowError):
                return m.group(0)

        deobfuscated = re.sub(hex_pattern, hex_replace, deobfuscated)
        transformations.append(f"hex_string_decode: {len(hex_matches)} matches")

    # 2. Unicode转义还原
    unicode_pattern = r"\\u([0-9a-fA-F]{4})"
    unicode_matches = re.findall(unicode_pattern, deobfuscated)
    if unicode_matches:

        def unicode_replace(m: Any) -> Any:
            try:
                return chr(int(m.group(1), 16))
            except (ValueError, OverflowError):
                return m.group(0)

        deobfuscated = re.sub(unicode_pattern, unicode_replace, deobfuscated)
        transformations.append(f"unicode_decode: {len(unicode_matches)} matches")

    # 3. Base64字符串识别
    b64_pattern = r'["\']([A-Za-z0-9+/]{20,}={0,2})["\']'
    b64_matches = re.findall(b64_pattern, deobfuscated)
    b64_decoded = []
    import base64

    for b64_str in b64_matches[:20]:  # 限制数量
        try:
            decoded = base64.b64decode(b64_str).decode("utf-8", errors="ignore")
            if decoded and len(decoded) > 3 and decoded.isprintable():
                b64_decoded.append({"encoded": b64_str[:30], "decoded": decoded[:100]})
        except Exception:
            pass
    if b64_decoded:
        transformations.append(f"base64_decode: {len(b64_decoded)} strings")

    # 4. 短标识符统计 (混淆特征)
    short_ids = re.findall(r"\b([a-z]{1,2})\b", deobfuscated)
    short_id_ratio = len(short_ids) / max(len(deobfuscated.split()), 1)

    # 5. 控制流混淆特征检测
    switch_labels = len(re.findall(r"case\s+\d+:", deobfuscated))
    goto_stmts = len(re.findall(r"\bgoto\b", deobfuscated))

    # 注册结果
    deob_artifact = {
        "deobfuscated_code": deobfuscated,
        "original_length": len(code),
        "deobfuscated_length": len(deobfuscated),
        "improvement_score": min(0.3, len(transformations) * 0.1),
        "obfuscation_types": ["string_encryption"] if hex_matches or unicode_matches else [],
    }
    ArtifactRegistry.register("deobfuscate_code", deob_artifact)

    return {
        "success": True,
        "mode": "fallback_regex",
        "original_code_length": len(code),
        "deobfuscated_code_length": len(deobfuscated),
        "deobfuscated_code_preview": deobfuscated[:3000],
        "transformations": transformations,
        "base64_decoded_strings": b64_decoded[:10],
        "obfuscation_indicators": {
            "short_identifier_ratio": round(short_id_ratio, 3),
            "switch_case_labels": switch_labels,
            "goto_statements": goto_stmts,
            "hex_encoded_strings": len(hex_matches),
            "unicode_encoded_strings": len(unicode_matches),
        },
        "improvement_score": min(0.3, len(transformations) * 0.1),
        "confidence": 0.4,
        "processing_time": _time.time() - start_time,
    }


def _calc_code_quality_diff(original: str, deobfuscated: str) -> Dict[str, Any]:
    """计算反混淆前后代码质量差异"""

    def _quality_score(code: str) -> Dict[str, float]:
        words = code.split()
        total_words = max(len(words), 1)
        # 有意义标识符比例（长度>2的非关键字标识符）
        identifiers = re.findall(r"\b[a-zA-Z_][a-zA-Z0-9_]{2,}\b", code)
        meaningful = [i for i in identifiers if len(i) > 3]
        # 控制流关键字密度
        control_keywords = len(re.findall(r"\b(if|for|while|try|catch|switch|return)\b", code))
        # 注释密度
        comments = len(re.findall(r"//.*|/\*[\s\S]*?\*/", code))
        return {
            "identifier_count": len(identifiers),
            "meaningful_identifier_ratio": len(meaningful) / max(len(identifiers), 1),
            "control_flow_density": control_keywords / total_words,
            "comment_count": comments,
        }

    orig_q = _quality_score(original)
    deob_q = _quality_score(deobfuscated)

    return {
        "original": orig_q,
        "deobfuscated": deob_q,
        "improvement": {
            "identifier_count_delta": deob_q["identifier_count"] - orig_q["identifier_count"],
            "meaningful_ratio_delta": round(
                deob_q["meaningful_identifier_ratio"] - orig_q["meaningful_identifier_ratio"], 3
            ),
            "control_flow_delta": round(
                deob_q["control_flow_density"] - orig_q["control_flow_density"], 5
            ),
        },
    }


class PredictExploitabilityInput(BaseModel):
    """Input schema for predict_exploitability tool."""

    apk_path: str = Field(default="", description="APK路径（用于关联上下文）")


@tool("predict_exploitability", args_schema=PredictExploitabilityInput)
@standardize_tool_output
def predict_exploitability(
    apk_path: str = "",
) -> Dict[str, Any]:
    """对已发现的漏洞进行可利用性预测评分。
    基于CVSS特征、威胁情报信号、exploit可用性等多维度评估漏洞被实际利用的概率。
    参考Microsoft EPM模型，输出漏洞利用优先级排序。

    Args:
        apk_path: APK路径（用于关联上下文）
    """
    import time as _time

    start = _time.time()

    try:
        # 1) 收集所有已发现的漏洞
        all_findings = []

        # 从各Tool的ArtifactRegistry收集漏洞 (iter32 R3: 加入动态分析源)
        vuln_sources = [
            # 静态分析源
            ("llm_vulnerability_scan", "vulnerabilities"),
            ("assess_and_generate_poc", "vulnerabilities"),
            ("scan_hardcoded_secrets", "findings"),
            ("detect_data_leakage", "findings"),
            ("audit_webview_security", "findings"),
            ("verify_cert_pinning", "findings"),
            ("scan_third_party_cve", "cve_results"),
            ("analyze_cross_component_chains", "vulnerability_chains"),
            ("analyze_wallet_security", "total_findings"),
            # 动态分析源 (iter32 R3 新增)
            ("run_full_dynamic_analysis", "risk_assessment"),
            ("execute_frida_dynamic", "event_analysis"),
            ("intercept_network_traffic", "deep_analysis"),
        ]

        # iter32 R3: 收集动态证据用于提升预测置信度
        dynamic_evidence = _collect_dynamic_evidence()

        for tool_name, findings_key in vuln_sources:
            artifact = ArtifactRegistry.find(tool_name)
            if artifact and isinstance(artifact, dict):
                findings = artifact.get(findings_key, [])
                if isinstance(findings, list):
                    for f in findings:
                        if isinstance(f, dict):
                            f["_source_tool"] = tool_name
                            all_findings.append(f)
                elif isinstance(findings, int) and findings > 0:
                    # 某些工具只返回数量
                    all_findings.append(
                        {"_source_tool": tool_name, "count": findings, "type": "aggregated_count"}
                    )

        if not all_findings:
            return {
                "success": True,
                "total_findings_evaluated": 0,
                "message": "无可评估的漏洞（需先运行漏洞检测Tool）",
                "processing_time": _time.time() - start,
            }

        # 2) 初始化预测器
        try:
            from src.infrastructure.ai_clients.evaluation.exploitability_predictor import (
                ExploitabilityFeatures,
                ExploitabilityPredictor,
            )

            predictor = ExploitabilityPredictor()
        except ImportError:
            # Fallback: 简单启发式评分
            return _fallback_exploitability(all_findings, start)

        # 3) 对每个漏洞构建特征并预测
        predictions = []
        for finding in all_findings[:50]:  # 限制数量
            features = _build_exploitability_features(finding)
            try:
                prediction = predictor.predict(features)
                predictions.append(
                    {
                        "finding_source": finding.get("_source_tool", "unknown"),
                        "finding_type": finding.get("type", finding.get("severity", "unknown")),
                        "finding_summary": (
                            finding.get("description", finding.get("title", ""))[:200]
                        ),
                        "exploitability_level": (
                            prediction.level.value
                            if hasattr(prediction.level, "value")
                            else str(prediction.level)
                        ),
                        "probability": round(prediction.probability, 3),
                        "confidence": round(prediction.confidence, 3),
                        "factors": prediction.factors,
                        "recommendations": prediction.recommendations[:3],
                    }
                )
            except Exception as e:
                logger.warning(f"预测失败: {e}")
                predictions.append(
                    {
                        "finding_source": finding.get("_source_tool", "unknown"),
                        "error": str(e),
                    }
                )

        # 4) iter32 R3: 动态证据加分 — 有动态验证的漏洞提升置信度
        for pred in predictions:
            if "probability" not in pred:
                continue
            if dynamic_evidence.get("has_dynamic_data"):
                # 动态验证已运行时，所有预测的置信度提升
                pred["dynamic_evidence_boost"] = True
                # 如果动态分析发现了加密/网络漏洞，相关静态发现提升概率
                finding_type = pred.get("finding_type", "")
                source_tool = pred.get("finding_source", "")
                boost = 0.0
                if dynamic_evidence.get("crypto_vulns", 0) > 0 and "crypto" in finding_type.lower():
                    boost = 0.1
                elif dynamic_evidence.get("network_vulns", 0) > 0 and source_tool in (
                    "verify_cert_pinning",
                    "audit_webview_security",
                    "intercept_network_traffic",
                ):
                    boost = 0.1
                elif dynamic_evidence.get("runtime_risk_level") in ("high", "critical"):
                    boost = 0.05
                if boost > 0:
                    pred["probability"] = min(round(pred["probability"] + boost, 3), 1.0)
                    pred["confidence"] = min(round(pred.get("confidence", 0.5) + 0.15, 3), 1.0)

        # 排序并聚合
        valid_predictions = [p for p in predictions if "probability" in p]
        valid_predictions.sort(key=lambda x: x["probability"], reverse=True)

        # 统计分布
        level_dist = {}
        for p in valid_predictions:
            lvl = p.get("exploitability_level", "unknown")
            level_dist[lvl] = level_dist.get(lvl, 0) + 1

        avg_probability = (
            sum(p["probability"] for p in valid_predictions) / len(valid_predictions)
            if valid_predictions
            else 0.0
        )

        # 注册结果
        ArtifactRegistry.register(
            "predict_exploitability",
            {
                "predictions": valid_predictions,
                "avg_probability": avg_probability,
                "dynamic_evidence": dynamic_evidence,
            },
        )

        return {
            "success": True,
            "total_findings_evaluated": len(all_findings),
            "predictions_generated": len(valid_predictions),
            "top_exploitable": valid_predictions[:10],
            "level_distribution": level_dist,
            "average_exploit_probability": round(avg_probability, 3),
            "highest_risk": valid_predictions[0] if valid_predictions else None,
            "dynamic_evidence": dynamic_evidence,
            "processing_time": _time.time() - start,
        }

    except Exception as e:
        logger.error(f"predict_exploitability异常: {e}")
        return {
            "success": False,
            "error": str(e),
            "processing_time": _time.time() - start,
        }


def _collect_dynamic_evidence() -> Dict[str, Any]:
    """
    从 ArtifactRegistry 收集动态分析证据 (iter32 R3).

    检查 run_full_dynamic_analysis / execute_frida_dynamic / intercept_network_traffic
    是否已运行，提取运行时发现的漏洞数据用于提升 predict_exploitability 的评分置信度。
    """
    evidence: Dict[str, Any] = {
        "has_dynamic_data": False,
        "dynamic_tools_run": [],
        "crypto_vulns": 0,
        "network_vulns": 0,
        "filesystem_vulns": 0,
        "permission_vulns": 0,
        "runtime_risk_level": "unknown",
        "total_runtime_events": 0,
    }

    # 检查 run_full_dynamic_analysis
    full_dynamic = ArtifactRegistry.find("run_full_dynamic_analysis")
    if full_dynamic and isinstance(full_dynamic, dict):
        evidence["has_dynamic_data"] = True
        evidence["dynamic_tools_run"].append("run_full_dynamic_analysis")
        risk = full_dynamic.get("risk_assessment", {})
        if isinstance(risk, dict):
            evidence["runtime_risk_level"] = risk.get("overall_level", "unknown")
            vulns = risk.get("vulnerabilities", [])
            if isinstance(vulns, list):
                evidence["crypto_vulns"] += sum(
                    1
                    for v in vulns
                    if isinstance(v, dict) and "crypto" in str(v.get("type", "")).lower()
                )
                evidence["network_vulns"] += sum(
                    1
                    for v in vulns
                    if isinstance(v, dict) and "network" in str(v.get("type", "")).lower()
                )
        evidence["total_runtime_events"] += full_dynamic.get("total_events", 0)

    # 检查 execute_frida_dynamic
    frida_dynamic = ArtifactRegistry.find("execute_frida_dynamic")
    if frida_dynamic and isinstance(frida_dynamic, dict):
        evidence["has_dynamic_data"] = True
        evidence["dynamic_tools_run"].append("execute_frida_dynamic")
        event_analysis = frida_dynamic.get("event_analysis", {})
        if isinstance(event_analysis, dict):
            vuln_counts = event_analysis.get("vulnerability_counts", {})
            if isinstance(vuln_counts, dict):
                evidence["crypto_vulns"] += vuln_counts.get("crypto", 0)
                evidence["network_vulns"] += vuln_counts.get("network", 0)
                evidence["filesystem_vulns"] += vuln_counts.get("filesystem", 0)
                evidence["permission_vulns"] += vuln_counts.get("permission", 0)
            evidence["total_runtime_events"] += event_analysis.get("total_events", 0)
            risk_level = event_analysis.get("overall_risk_level", "unknown")
            if risk_level != "unknown":
                evidence["runtime_risk_level"] = risk_level

    # 检查 intercept_network_traffic
    network_traffic = ArtifactRegistry.find("intercept_network_traffic")
    if network_traffic and isinstance(network_traffic, dict):
        evidence["has_dynamic_data"] = True
        evidence["dynamic_tools_run"].append("intercept_network_traffic")
        deep = network_traffic.get("deep_analysis", {})
        if isinstance(deep, dict):
            evidence["network_vulns"] += deep.get("vulnerability_count", 0)
            net_risk = deep.get("security_level", "unknown")
            if net_risk in ("high", "critical"):
                evidence["runtime_risk_level"] = net_risk

    return evidence


def _build_exploitability_features(finding: Dict[str, Any]) -> None:
    """从漏洞发现构建ExploitabilityFeatures"""
    try:
        from src.infrastructure.ai_clients.evaluation.exploitability_predictor import (
            ExploitabilityFeatures,
        )
    except ImportError:
        return None

    severity = finding.get("severity", "medium").lower()
    cvss_map = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.5}

    return ExploitabilityFeatures(
        cvss_score=finding.get("cvss_score", cvss_map.get(severity, 5.0)),
        attack_vector=finding.get("attack_vector", "local"),
        attack_complexity=finding.get("attack_complexity", "low"),
        privileges_required=finding.get("privileges_required", "none"),
        user_interaction=finding.get("user_interaction", "none"),
        has_exploit_code=finding.get("has_poc", finding.get("has_exploit", False)),
        exploit_maturity=finding.get(
            "exploit_maturity", "poc" if finding.get("has_poc") else "none"
        ),
        patch_available=finding.get("patch_available", False),
    )


def _fallback_exploitability(findings: List[Dict], start_time: float) -> Dict[str, Any]:
    """简单启发式可利用性评分"""
    import time as _time

    predictions = []
    severity_scores = {"critical": 0.95, "high": 0.75, "medium": 0.50, "low": 0.25, "info": 0.05}

    for f in findings[:50]:
        severity = f.get("severity", "medium").lower()
        score = severity_scores.get(severity, 0.5)
        # 有PoC的漏洞加分
        if f.get("has_poc") or f.get("has_exploit"):
            score = min(score + 0.15, 1.0)
        predictions.append(
            {
                "finding_source": f.get("_source_tool", "unknown"),
                "finding_type": f.get("type", severity),
                "probability": round(score, 3),
                "exploitability_level": (
                    "critical"
                    if score > 0.9
                    else "high"
                    if score > 0.7
                    else "medium"
                    if score > 0.4
                    else "low"
                ),
                "mode": "heuristic_fallback",
            }
        )

    predictions.sort(key=lambda x: x["probability"], reverse=True)

    ArtifactRegistry.register(
        "predict_exploitability",
        {
            "predictions": predictions,
            "avg_probability": sum(p["probability"] for p in predictions)
            / max(len(predictions), 1),
        },
    )

    return {
        "success": True,
        "mode": "heuristic_fallback",
        "total_findings_evaluated": len(findings),
        "predictions_generated": len(predictions),
        "top_exploitable": predictions[:10],
        "processing_time": _time.time() - start_time,
    }


class DiscoverHookTargetsInput(BaseModel):
    """Input schema for discover_hook_targets tool."""

    apk_path: str = Field(default="", description="APK路径")


@tool("discover_hook_targets", args_schema=DiscoverHookTargetsInput)
@standardize_tool_output
def discover_hook_targets(
    apk_path: str = "",
) -> Dict[str, Any]:
    """自动发现APK中值得Hook的高价值函数。
    基于规则引擎从静态分析结果匹配Hook候选（加密/网络/文件IO/反射/反调试/SSL Pinning），
    自动生成Frida Hook脚本。不依赖AI模型，使用函数签名模式匹配。

    Args:
        apk_path: APK路径
    """
    import time as _time

    start = _time.time()

    try:
        # 1) 从ArtifactRegistry收集静态分析结果
        static_results = _build_static_results_for_discovery()

        if not static_results.get("api_list") and not static_results.get("sensitive_functions"):
            # 尝试从APK直接提取
            if apk_path:
                static_results = _extract_apis_from_apk(apk_path)

        if not any(
            static_results.get(k)
            for k in ["api_list", "sensitive_functions", "crypto_calls", "network_calls"]
        ):
            return {
                "success": True,
                "total_hooks": 0,
                "message": "无足够的静态分析数据（需先运行analyze_manifest/decompile_apk/analyze_dex等Tool）",
                "processing_time": _time.time() - start,
            }

        # 2) 初始化Hook发现引擎
        try:
            from src.analyzers_unified.dynamic_analyzer.hook_discovery import HookDiscoveryEngine

            engine = HookDiscoveryEngine()
        except ImportError:
            return _fallback_hook_discovery(static_results, start)

        # 3) 执行Hook发现
        result = engine.discover_hooks(static_results)

        # 4) 整理结果
        hooks_summary = []
        for hook in result.hooks if hasattr(result, "hooks") else []:
            hooks_summary.append(
                {
                    "hook_id": hook.hook_id if hasattr(hook, "hook_id") else "",
                    "target_api": hook.target_api if hasattr(hook, "target_api") else "",
                    "category": (
                        hook.category.value
                        if hasattr(hook.category, "value")
                        else str(hook.category)
                    ),
                    "priority": (
                        hook.priority.value
                        if hasattr(hook.priority, "value")
                        else str(hook.priority)
                    ),
                    "description": hook.description if hasattr(hook, "description") else "",
                    "reason": hook.reason if hasattr(hook, "reason") else "",
                    "frida_code_preview": (
                        hook.frida_hook_code[:200] if hasattr(hook, "frida_hook_code") else ""
                    ),
                }
            )

        # 按优先级排序
        priority_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, 4: 0, 3: 1, 2: 2, 1: 3}
        hooks_summary.sort(key=lambda h: priority_order.get(h.get("priority", "LOW"), 99))

        # 分类统计
        category_dist = {}
        priority_dist = {}
        for h in hooks_summary:
            cat = h.get("category", "unknown")
            pri = h.get("priority", "unknown")
            category_dist[cat] = category_dist.get(cat, 0) + 1
            priority_dist[pri] = priority_dist.get(pri, 0) + 1

        # 生成合并的Frida脚本（所有critical+high hooks）
        combined_script = _generate_combined_hook_script(
            [
                h
                for h in (result.hooks if hasattr(result, "hooks") else [])
                if hasattr(h, "priority") and h.priority.value in (3, 4)
            ]
        )

        # 注册结果
        ArtifactRegistry.register(
            "discover_hook_targets",
            {
                "hooks": hooks_summary,
                "combined_script": combined_script,
                "total_hooks": len(hooks_summary),
            },
        )

        return {
            "success": True,
            "total_apis_analyzed": (
                result.total_apis_found if hasattr(result, "total_apis_found") else 0
            ),
            "total_hooks_generated": len(hooks_summary),
            "hooks_by_category": category_dist,
            "hooks_by_priority": priority_dist,
            "critical_hooks": [
                h for h in hooks_summary if str(h.get("priority")) in ("4", "CRITICAL")
            ][:10],
            "high_hooks": [h for h in hooks_summary if str(h.get("priority")) in ("3", "HIGH")][
                :10
            ],
            "all_hooks": hooks_summary[:30],  # 限制输出大小
            "combined_frida_script_preview": combined_script[:2000] if combined_script else "",
            "combined_frida_script_length": len(combined_script),
            "processing_time": _time.time() - start,
        }

    except Exception as e:
        logger.error(f"discover_hook_targets异常: {e}")
        return {
            "success": False,
            "error": str(e),
            "processing_time": _time.time() - start,
        }


def _build_static_results_for_discovery() -> Dict[str, Any]:
    """从ArtifactRegistry构建静态分析结果供Hook发现引擎使用"""
    static_results = {
        "api_list": [],
        "sensitive_functions": [],
        "crypto_calls": [],
        "network_calls": [],
        "file_operations": [],
    }

    # 从analyze_manifest获取权限/组件
    manifest = ArtifactRegistry.find("analyze_manifest")
    if manifest and isinstance(manifest, dict):
        components = manifest.get("components", {})
        # 从组件提取API列表 (HookDiscoveryEngine expects strings)
        if isinstance(components, dict):
            for comp_type, comps in components.items():
                if isinstance(comps, list):
                    for comp in comps:
                        name = comp.get("name", "") if isinstance(comp, dict) else str(comp)
                        if name:
                            # api_list items must be strings for HookDiscoveryEngine
                            static_results["api_list"].append(name)

    # 从analyze_dex获取类和方法
    dex = ArtifactRegistry.find("analyze_dex")
    if dex and isinstance(dex, dict):
        classes = dex.get("classes", dex.get("class_names", []))
        if isinstance(classes, list):
            for cls in classes[:500]:  # 限制数量
                cls_name = cls if isinstance(cls, str) else str(cls)
                # 识别安全敏感类
                sensitive_keywords = [
                    "Crypto",
                    "Cipher",
                    "Key",
                    "SSL",
                    "TLS",
                    "Http",
                    "Socket",
                    "SharedPreferences",
                    "SQLite",
                    "ContentProvider",
                    "Broadcast",
                    "WebView",
                    "JNI",
                    "Native",
                    "Reflection",
                    "DexClassLoader",
                    "PackageManager",
                    "Debug",
                    "Root",
                    "Frida",
                ]
                for kw in sensitive_keywords:
                    if kw.lower() in cls_name.lower():
                        # sensitive_functions items must be strings for HookDiscoveryEngine
                        static_results["sensitive_functions"].append(cls_name)
                        break

    # 从analyze_encryption获取加密调用
    encryption = ArtifactRegistry.find("analyze_encryption")
    if encryption and isinstance(encryption, dict):
        crypto_findings = encryption.get("findings", encryption.get("encryption_methods", []))
        if isinstance(crypto_findings, list):
            for cf in crypto_findings:
                if isinstance(cf, dict):
                    static_results["crypto_calls"].append(cf)

    # 从discover_api_endpoints获取网络调用
    api_endpoints = ArtifactRegistry.find("discover_api_endpoints")
    if api_endpoints and isinstance(api_endpoints, dict):
        endpoints = api_endpoints.get("endpoints", [])
        if isinstance(endpoints, list):
            for ep in endpoints:
                if isinstance(ep, dict):
                    static_results["network_calls"].append(ep)

    return static_results


def _classify_sensitive_function(keyword: str) -> str:
    """根据关键字分类敏感函数"""
    crypto_kw = {"crypto", "cipher", "key", "aes", "rsa", "hmac", "hash", "digest"}
    network_kw = {"http", "socket", "ssl", "tls", "url", "connection", "retrofit", "okhttp"}
    file_kw = {"file", "sharedpreferences", "sqlite", "database", "storage"}
    reflection_kw = {"reflection", "dexclassloader", "invoke", "method", "class.forname"}
    anti_debug_kw = {"debug", "root", "frida", "xposed", "hook", "magisk"}

    kw_lower = keyword.lower()
    if kw_lower in crypto_kw:
        return "crypto"
    if kw_lower in network_kw:
        return "network"
    if kw_lower in file_kw:
        return "file_io"
    if kw_lower in reflection_kw:
        return "reflection"
    if kw_lower in anti_debug_kw:
        return "anti_debug"
    return "system"


def _extract_apis_from_apk(apk_path: str) -> Dict[str, Any]:
    """从APK直接提取API列表（当无静态分析结果时的降级方案）"""

    static_results = {
        "api_list": [],
        "sensitive_functions": [],
        "crypto_calls": [],
        "network_calls": [],
        "file_operations": [],
    }

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            # 从DEX文件提取字符串中的API模式
            for entry in zf.namelist():
                if entry.endswith(".dex"):
                    try:
                        data = zf.read(entry)
                        # 提取Java类名模式
                        text = data.decode("ascii", errors="ignore")
                        # 匹配常见安全API
                        api_patterns = [
                            (r"javax\.crypto\.\w+", "crypto"),
                            (r"java\.security\.\w+", "crypto"),
                            (r"javax\.net\.ssl\.\w+", "network"),
                            (r"java\.net\.\w+", "network"),
                            (r"okhttp3?\.\w+", "network"),
                            (r"retrofit2?\.\w+", "network"),
                            (r"android\.database\.sqlite\.\w+", "file_io"),
                            (r"java\.lang\.reflect\.\w+", "reflection"),
                            (r"dalvik\.system\.DexClassLoader", "reflection"),
                            (r"android\.os\.Debug", "anti_debug"),
                        ]
                        for pattern, category in api_patterns:
                            matches = set(re.findall(pattern, text))
                            for m in list(matches)[:20]:
                                # HookDiscoveryEngine expects strings, not dicts
                                static_results["sensitive_functions"].append(m)
                    except Exception:
                        continue
                    break  # 只处理第一个DEX
    except Exception as e:
        logger.warning(f"从APK提取API失败: {e}")

    return static_results


def _generate_combined_hook_script(hooks: Any) -> str:
    """生成合并的Frida Hook脚本"""
    if not hooks:
        return ""

    script_parts = [
        "// Auto-generated by Innora-Sentinel discover_hook_targets",
        "// Combined Frida Hook Script (Critical + High priority)",
        "'use strict';",
        "",
        "Java.perform(function() {",
    ]

    for hook in hooks:
        if hasattr(hook, "frida_hook_code") and hook.frida_hook_code:
            script_parts.append(
                f"    // === {hook.target_api} ({hook.category.value if hasattr(hook.category, 'value') else hook.category}) ==="
            )
            # 缩进hook代码
            for line in hook.frida_hook_code.strip().split("\n"):
                script_parts.append(f"    {line}")
            script_parts.append("")

    script_parts.append("});")
    return "\n".join(script_parts)


def _fallback_hook_discovery(static_results: Dict, start_time: float) -> Dict[str, Any]:
    """Hook发现降级方案"""
    import time as _time

    hooks = []
    # 根据sensitive_functions生成基础hook建议
    for func in static_results.get("sensitive_functions", [])[:30]:
        func_name = func if isinstance(func, str) else func.get("class_name", str(func))
        category = (
            _classify_sensitive_function(func_name.split(".")[-1])
            if isinstance(func, str)
            else func.get("category", "unknown")
        )
        hooks.append(
            {
                "target_api": func_name,
                "category": category,
                "priority": "HIGH" if category in ("crypto", "anti_debug") else "MEDIUM",
                "description": f"Hook {func_name} for {category} monitoring",
                "reason": "规则引擎模式匹配",
                "mode": "fallback",
            }
        )

    ArtifactRegistry.register(
        "discover_hook_targets",
        {
            "hooks": hooks,
            "total_hooks": len(hooks),
        },
    )

    return {
        "success": True,
        "mode": "fallback",
        "total_hooks_generated": len(hooks),
        "all_hooks": hooks,
        "processing_time": _time.time() - start_time,
    }
