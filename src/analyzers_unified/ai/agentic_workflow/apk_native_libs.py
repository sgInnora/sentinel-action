"""Native 库分析（r2 深度） — 从 tools_core_apk.py 拆分（T6，Cycle 6）。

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


from .apk_input_schemas import NativeLibAnalysisInput  # noqa: F401


def _r2_deep_analyze_libs(so_files: List[Path]) -> List[Dict[str, Any]]:
    """使用Radare2对SO文件进行深度反汇编+漏洞扫描。

    降级链: Radare2 → readelf+objdump → 基础strings
    """
    results = []
    r2_available = False

    # 检查r2pipe可用性
    try:
        from src.analyzers_unified.adapters.radare2.adapter import Radare2Adapter

        r2_available = Radare2Adapter.is_available()
    except ImportError:
        pass

    for so_path in so_files:
        so_info: Dict[str, Any] = {
            "name": so_path.name,
            "size": so_path.stat().st_size,
            "arch": str(so_path.parent.name),
            "analysis_method": "none",
        }

        if r2_available:
            so_info.update(_r2_analyze_single_so(so_path))
        else:
            # 降级: readelf + objdump
            so_info.update(_fallback_analyze_so(so_path))

        results.append(so_info)

    return results


def _r2_save_and_summarize(r2_results: List[Dict[str, Any]], apk_path: str) -> Dict[str, Any]:
    """将R2完整结果保存到workspace artifact文件，返回紧凑摘要。

    解决问题: standardize_tool_output的4KB截断会将r2_deep_analysis列表
    截断为"[N items]"字符串，Agent无法看到任何有效信息。

    方案: 完整JSON存artifact → 返回每个SO的risk_score+关键发现(fit 4KB)
    """
    if not r2_results:
        return {"r2_summary": "No SO files analyzed", "r2_artifact": None}

    # 保存完整结果到workspace
    artifact_path = None
    try:
        ws = SharedWorkspace.get_workspace(apk_path)
        artifact_dir = os.path.join(ws, "r2_artifacts") if ws else None
        os.makedirs(artifact_dir, mode=0o700, exist_ok=True)
        artifact_path = (
            os.path.join(artifact_dir, "r2_deep_analysis.json") if artifact_dir else None
        )
        with open(artifact_path, "w", encoding="utf-8") as f:
            json.dump(r2_results, f, indent=2, default=str, ensure_ascii=False)
    except Exception as e:
        logger.warning(f"Failed to save R2 artifact: {e}")

    # 构建紧凑摘要 (每个SO用dict格式,避免_build_summary截断list→"[N items]")
    so_summaries: Dict[str, Any] = {}
    total_vulns = 0
    max_risk = 0
    for r in r2_results:
        arch = r.get("arch", "")
        raw_name = r.get("name", "unknown")
        name = f"{arch}/{raw_name}" if arch else raw_name
        risk = r.get("binary_risk_score", 0)
        max_risk = max(max_risk, risk)
        dangerous = r.get("dangerous_functions_found", [])
        total_vulns += len(dangerous)
        # 紧凑格式: "risk:20|funcs:27|dng:1(mmap)|jni:3|rwx:0"
        parts = [f"risk:{risk}", f"funcs:{r.get('total_functions', 0)}"]
        if dangerous:
            dng_names = ",".join(d.get("name", "?") for d in dangerous[:3])
            parts.append(f"dng:{len(dangerous)}({dng_names})")
        jni = r.get("jni_exports", [])
        if jni:
            parts.append(f"jni:{len(jni)}")
        rwx = r.get("rwx_sections", [])
        if rwx:
            parts.append(f"rwx:{len(rwx)}")
        so_summaries[name] = "|".join(parts)

    return {
        "r2_analysis_count": len(r2_results),
        "r2_max_risk_score": max_risk,
        "r2_total_dangerous_funcs": total_vulns,
        "r2_so_results": so_summaries,
        "r2_artifact_path": artifact_path,
    }


def _r2_analyze_single_so(so_path: Path) -> Dict[str, Any]:
    """Radare2分析单个SO文件: 函数列表+危险函数+字符串+导入导出"""
    result: Dict[str, Any] = {"analysis_method": "radare2"}

    try:
        from src.analyzers_unified.adapters.radare2.pool import get_pooled_r2

        with get_pooled_r2(str(so_path)) as r2:
            # 1. 函数列表(前50个,按大小排序)
            funcs_json = r2.cmdj("aflj") or []
            funcs_sorted = sorted(funcs_json, key=lambda f: f.get("size", 0), reverse=True)
            result["function_count"] = len(funcs_json)
            result["top_functions"] = [
                {
                    "name": f.get("name", ""),
                    "offset": hex(f.get("offset", 0)),
                    "size": f.get("size", 0),
                    "nargs": f.get("nargs", 0),
                }
                for f in funcs_sorted[:30]
            ]

            # 2. 导入函数 → 危险函数检测
            imports_json = r2.cmdj("iij") or []
            result["import_count"] = len(imports_json)
            dangerous_found = []
            for imp in imports_json:
                imp_name = imp.get("name", "")
                # 去掉前缀 (如 sym.imp.strcpy → strcpy)
                base_name = imp_name.rsplit(".", 1)[-1] if "." in imp_name else imp_name
                if base_name in _DANGEROUS_FUNCTIONS:
                    vuln_info = _DANGEROUS_FUNCTIONS[base_name]
                    dangerous_found.append(
                        {
                            "function": base_name,
                            "full_name": imp_name,
                            "plt_addr": hex(imp.get("plt", imp.get("vaddr", 0))),
                            "vulnerability": vuln_info["vuln"],
                            "severity": vuln_info["severity"],
                            "description": vuln_info["desc"],
                        }
                    )
            result["dangerous_imports"] = dangerous_found
            result["dangerous_count"] = len(dangerous_found)

            # 3. 导出函数(JNI相关)
            exports_json = r2.cmdj("iEj") or []
            result["export_count"] = len(exports_json)
            jni_exports = [
                {
                    "name": e.get("name", ""),
                    "offset": hex(e.get("vaddr", 0)),
                    "size": e.get("size", 0),
                }
                for e in exports_json
                if "Java_" in e.get("name", "") or "JNI_OnLoad" in e.get("name", "")
            ]
            result["jni_exports"] = jni_exports

            # 4. 敏感字符串(URL/IP/密钥/路径)
            strings_json = r2.cmdj("izj") or []
            sensitive_strings = []
            _sensitive_patterns = [
                (r'https?://[^\s"\']{5,}', "url"),
                (r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "ip_address"),
                (r"-----BEGIN (?:RSA |EC )?(?:PRIVATE|PUBLIC) KEY-----", "crypto_key"),
                (r"/data/data/|/sdcard/|/proc/", "sensitive_path"),
                (r"(?:password|passwd|secret|api_?key|token)\s*[:=]", "credential_hint"),
                (r"AES|DES|RSA|HMAC|SHA256|MD5", "crypto_algorithm"),
            ]
            for s_entry in strings_json[:2000]:  # 限制扫描量
                s_val = s_entry.get("string", "")
                if len(s_val) < 6:
                    continue
                for pat, label in _sensitive_patterns:
                    if re.search(pat, s_val, re.IGNORECASE):
                        sensitive_strings.append(
                            {
                                "value": s_val[:200],
                                "type": label,
                                "offset": hex(s_entry.get("vaddr", 0)),
                                "section": s_entry.get("section", ""),
                            }
                        )
                        break
            result["sensitive_strings"] = sensitive_strings[:50]  # 截断
            result["total_strings"] = len(strings_json)

            # 5. 段信息(检查RWX权限)
            sections_json = r2.cmdj("iSj") or []
            rwx_sections = [
                {
                    "name": s.get("name", ""),
                    "perm": s.get("perm", ""),
                    "size": s.get("size", 0),
                    "vaddr": hex(s.get("vaddr", 0)),
                }
                for s in sections_json
                if "rwx" in s.get("perm", "").lower() or "wx" in s.get("perm", "").lower()
            ]
            result["rwx_sections"] = rwx_sections

            # 6. 交叉引用分析(对危险函数的调用者)
            xrefs_to_dangerous = []
            for dng in dangerous_found[:5]:  # 前5个危险函数
                addr = dng.get("plt_addr", "0x0")
                try:
                    xrefs = r2.cmdj(f"axtj {addr}") or []
                    for xref in xrefs[:10]:
                        xrefs_to_dangerous.append(
                            {
                                "target_func": dng["function"],
                                "caller_addr": hex(xref.get("from", 0)),
                                "caller_func": xref.get("fcn_name", "unknown"),
                                "type": xref.get("type", ""),
                            }
                        )
                except Exception:
                    pass
            result["xrefs_to_dangerous"] = xrefs_to_dangerous

            # 7. 漏洞风险评分
            risk_score = 0
            severity_weights = {"critical": 30, "high": 20, "medium": 10}
            for d in dangerous_found:
                risk_score += severity_weights.get(d["severity"], 5)
            if rwx_sections:
                risk_score += 25  # RWX段 = 高风险
            if jni_exports:
                risk_score += 10  # JNI桥 = 攻击面
            result["binary_risk_score"] = min(risk_score, 100)

    except Exception as e:
        result["analysis_method"] = "radare2_failed"
        result["r2_error"] = str(e)[:200]
        # 降级到基础分析
        result.update(_fallback_analyze_so(so_path))

    return result


def _fallback_analyze_so(so_path: Path) -> Dict[str, Any]:
    """降级分析: readelf + objdump + strings"""
    result: Dict[str, Any] = {"analysis_method": "readelf_fallback"}

    try:
        # readelf动态符号表
        _proc = subprocess.Popen(
            ["readelf", "-W", "--dyn-syms", str(so_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            errors="ignore",
        )
        export_count = 0
        import_count = 0
        dangerous_found = []
        jni_exports = []

        for line in _proc.stdout:
            if "FUNC" not in line:
                continue
            parts = line.split()
            if len(parts) < 8:
                continue
            func_name = parts[-1]
            if "GLOBAL" in line and "DEFAULT" in line:
                export_count += 1
                if func_name.startswith("Java_") or func_name == "JNI_OnLoad":
                    jni_exports.append({"name": func_name})
            if "UND" in line:
                import_count += 1
                if func_name in _DANGEROUS_FUNCTIONS:
                    vuln_info = _DANGEROUS_FUNCTIONS[func_name]
                    dangerous_found.append(
                        {
                            "function": func_name,
                            "vulnerability": vuln_info["vuln"],
                            "severity": vuln_info["severity"],
                            "description": vuln_info["desc"],
                        }
                    )

        result["export_count"] = export_count
        result["import_count"] = import_count
        result["dangerous_imports"] = dangerous_found
        _proc.stdout.close()
        _proc.wait(timeout=30)
        result["dangerous_count"] = len(dangerous_found)
        result["jni_exports"] = jni_exports

        # strings敏感关键词
        strings_out = subprocess.run(
            [
                "sh",
                "-c",
                f"strings -n 6 {Q}{so_path}{Q} | "
                f"grep -iE {Q}https?://|password|secret|api.key|token{Q} | head -5000 || true",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        sensitive = []
        for line in strings_out.stdout.split("\n")[:5000]:
            if re.search(r"https?://|password|secret|api.key|token", line, re.I):
                sensitive.append(line[:200])
        result["sensitive_strings"] = [
            {"value": s, "type": "keyword_match"} for s in sensitive[:30]
        ]

        # 风险评分
        risk_score = 0
        for d in dangerous_found:
            risk_score += {"critical": 30, "high": 20, "medium": 10}.get(d["severity"], 5)
        result["binary_risk_score"] = min(risk_score, 100)

    except Exception as e:
        result["fallback_error"] = str(e)[:200]

    return result


def _extract_jni_mappings(so_files: List[Path]) -> Dict[str, Any]:
    """G-140: 从.so文件提取JNI符号映射(Java_*导出 + RegisterNatives模式)。

    1. 标准JNI: 扫描导出符号中`Java_`前缀 → 解析为 包名.类名.方法名
    2. RegisterNatives: 扫描字符串中method签名模式 → 提取动态注册映射
    3. 交叉引用: 与ArtifactRegistry中DEX类列表比对

    返回JNI映射表供analyze_dex消费。
    """

    mappings = {
        "standard_jni": [],  # Java_com_pkg_Class_method 格式
        "register_natives": [],  # RegisterNatives 动态注册
        "unmapped_exports": [],  # 可疑的非JNI导出(可能是壳/hook)
        "jni_class_coverage": {},  # 类 → JNI方法数
    }

    _use_rabin2 = bool(shutil.which("rabin2"))
    _jni_prefix_re = _re.compile(r"Java_([A-Za-z0-9_]+)_([A-Za-z0-9_]+?)(?:__.*)?$")
    # RegisterNatives签名: "(Ljava/lang/String;)V" 等JNI签名格式
    _jni_sig_re = _re.compile(r"\((?:L[a-zA-Z/]+;|[ZBCSIJFD\[V])*\)[ZBCSIJFDV\[L]")
    # native method name patterns in strings
    _native_method_re = _re.compile(r"([a-z][a-zA-Z0-9]+(?:\.[a-zA-Z0-9]+){2,})")

    for so_path in so_files[:15]:
        try:
            # 提取导出符号
            # c197: Popen 流式逐行——符号表全量输出（大 SO 数百万
            # 行）不再 capture 进内存
            if _use_rabin2:
                _p = subprocess.Popen(
                    ["rabin2", "-E", str(so_path)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    errors="ignore",
                )
                export_lines = _p.stdout
            elif shutil.which("nm"):
                _p = subprocess.Popen(
                    ["nm", "-D", "--defined-only", str(so_path)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    errors="ignore",
                )
                export_lines = _p.stdout
            else:
                export_lines = []

            # 扫描 Java_ 前缀
            for line in export_lines:
                if "Java_" not in line:
                    continue
                # 提取符号名
                parts = line.split()
                sym_name = ""
                for p in parts:
                    if p.startswith("Java_"):
                        sym_name = p
                        break
                    if "Java_" in p:
                        idx = p.index("Java_")
                        sym_name = p[idx:]
                        break
                if not sym_name:
                    continue

                m = _jni_prefix_re.match(sym_name)
                if m:
                    pkg_class = m.group(1).replace("_", ".")
                    method = m.group(2)
                    # 倒推包名: 最后一段是类名
                    parts_list = pkg_class.rsplit(".", 1)
                    class_name = parts_list[-1] if len(parts_list) > 1 else pkg_class
                    pkg = parts_list[0] if len(parts_list) > 1 else ""
                    mappings["standard_jni"].append(
                        {
                            "so": so_path.name,
                            "symbol": sym_name[:100],
                            "java_class": pkg_class,
                            "method": method,
                        }
                    )
                    # 类覆盖统计
                    mappings["jni_class_coverage"][pkg_class] = (
                        mappings["jni_class_coverage"].get(pkg_class, 0) + 1
                    )

            # 提取字符串搜索 RegisterNatives 模式
            try:
                proc = subprocess.Popen(
                    ["strings", "-n", "8", str(so_path)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    errors="ignore",
                )
                has_register_natives = False
                jni_sigs = []
                for s_line in proc.stdout:
                    if "RegisterNatives" in s_line or "registerNatives" in s_line:
                        has_register_natives = True
                    if _jni_sig_re.search(s_line):
                        jni_sigs.append(s_line.strip()[:80])
                    # 搜索类全限定名(a.b.c.ClassName)
                    if has_register_natives:
                        for cls_match in _native_method_re.finditer(s_line):
                            cls_name = cls_match.group(1)
                            if any(c.isupper() for c in cls_name.split(".")[-1][:1]):
                                mappings["register_natives"].append(
                                    {
                                        "so": so_path.name,
                                        "class": cls_name,
                                        "jni_signatures": jni_sigs[:5],
                                        "note": "Dynamic JNI registration via RegisterNatives",
                                    }
                                )
            except Exception:
                pass

        except Exception as e:
            logger.debug(f"JNI mapping extraction failed for {so_path.name}: {e}")

    # 交叉引用DEX类
    dex_artifact = ArtifactRegistry.find("analyze_dex")
    if dex_artifact and isinstance(dex_artifact, dict):
        dex_classes = set()
        for cls in dex_artifact.get("sample_classes", []):
            dex_classes.add(cls)
        if isinstance(dex_artifact.get("analysis_result"), dict):
            for cls in dex_artifact["analysis_result"].get("class_names", []):
                dex_classes.add(cls)

        # 标记哪些JNI类在DEX中有对应
        for jni in mappings["standard_jni"]:
            jni["in_dex"] = jni["java_class"] in dex_classes
        for rn in mappings["register_natives"]:
            rn["in_dex"] = rn["class"] in dex_classes

    # 注册到ArtifactRegistry供下游消费
    ArtifactRegistry.register("jni_symbol_mapping", mappings)

    return mappings


@tool("analyze_native_libs", args_schema=NativeLibAnalysisInput)
@standardize_tool_output
def analyze_native_libs(
    apk_path: str,
    lib_patterns: Optional[List[str]] = None,
    analyze_exports: bool = True,
    analyze_imports: bool = True,
    detect_crypto: bool = True,
) -> Dict[str, Any]:
    """
    分析APK中的原生库（.so文件）。

    功能包括：
    - ELF结构解析
    - 导出/导入符号分析
    - 加密函数检测
    - 安全漏洞扫描
    """
    try:
        if not Path(apk_path).exists():
            return {"error": f"APK文件不存在: {apk_path}", "success": False}

        # G-76: 使用SharedWorkspace代替重新解压
        ws_path = SharedWorkspace.get_workspace(apk_path)
        lib_dir = os.path.join(ws_path, "lib") if ws_path else None
        if not lib_dir or not os.path.isdir(lib_dir):
            return {"error": "APK中未找到原生库目录", "success": False}

        # 统计SO文件数量
        all_so_files = list(Path(lib_dir).rglob("*.so"))
        so_count = len(all_so_files)

        if so_count > 50:
            # G-76: 大APK限制分析范围 — 只分析优先级库 + 采样
            # 安全关键库优先分析
            priority_names = {
                "libssl.so",
                "libcrypto.so",
                "libopenssl.so",
                "libwechatnetwork.so",
                "libwechatmm.so",
                "libMMProtocalJni.so",
                "libwechatbase.so",
                "libmarsquic.so",
                "libsecurity.so",
                "libsecurityssl.so",
                "libnesec.so",
                "libjiagu.so",
                "libexec.so",
                "libsgmain.so",
                "libsgsecuritybody.so",
                "libmtguard.so",
                "libmsaoaidsec.so",
                "libmmkv.so",
            }
            # 过滤框架级/通用库(分析价值低)
            _skip_generic = {
                "libc++_shared.so",
                "libc++.so",
                "liblog.so",
                "libz.so",
                "libflutter.so",
                "libapp.so",
                "libil2cpp.so",
                "libunity.so",
                "libreactnativejni.so",
                "libv8.so",
                "libhermes.so",
            }
            priority_libs = [f for f in all_so_files if f.name in priority_names]
            # 剩余: 排除通用库,按大小排序取Top-20
            remaining = [
                f
                for f in all_so_files
                if f.name not in priority_names
                and f.name not in _skip_generic
                and f.stat().st_size >= 4096
            ]  # 跳过<4KB的version marker
            remaining.sort(key=lambda p: p.stat().st_size, reverse=True)
            selected_libs = priority_libs + remaining[:20]
            analysis_note = f"大APK优化: 从{so_count}个SO中选取{len(selected_libs)}个分析"

            # G-162: 并行SO分析 — ThreadPoolExecutor + rabin2/readelf/strings
            from concurrent.futures import ThreadPoolExecutor, as_completed

            _use_rabin2 = bool(shutil.which("rabin2"))

            def _analyze_single_so(so_path: Path) -> Dict[str, Any]:
                """G-162: 单个SO文件分析(线程安全, I/O bound)"""
                lib_info: Dict[str, Any] = {
                    "name": so_path.name,
                    "size": so_path.stat().st_size,
                    "arch": str(so_path.parent.name),
                }
                try:
                    if _use_rabin2:
                        hdr = subprocess.run(
                            ["rabin2", "-I", str(so_path)],
                            capture_output=True,
                            text=True,
                            timeout=10,
                        )
                        for line in hdr.stdout.split("\n"):
                            line = line.strip()
                            if line.startswith("machine"):
                                lib_info["machine"] = line.split(None, 1)[-1] if " " in line else ""
                            elif line.startswith("arch"):
                                lib_info["elf_arch"] = (
                                    line.split(None, 1)[-1] if " " in line else ""
                                )
                        # c194: 管道计数——符号表输出（大 SO 数百万
                        # 行）由 grep 在子进程消费，Python 只收计数
                        cnt = subprocess.run(
                            [
                                "sh",
                                "-c",
                                f"rabin2 -E {shlex.quote(str(so_path))} "
                                f"| grep -c 'FUNC.*GLOBAL' || true",
                            ],
                            capture_output=True,
                            text=True,
                            timeout=30,
                        )
                        try:
                            export_count = int(cnt.stdout.strip() or 0)
                        except ValueError:
                            export_count = 0
                        lib_info["exported_functions"] = export_count
                    elif shutil.which("readelf"):
                        hdr = subprocess.run(
                            ["readelf", "-h", str(so_path)],
                            capture_output=True,
                            text=True,
                            timeout=5,
                        )
                        if "Machine:" in hdr.stdout:
                            import re as _re_local

                            m = _re_local.search(r"Machine:\s*(.+)", hdr.stdout)
                            if m:
                                lib_info["machine"] = m.group(1).strip()
                        # c194: 管道计数（同 rabin2 路径）
                        cnt = subprocess.run(
                            [
                                "sh",
                                "-c",
                                f"readelf -W --dyn-syms {shlex.quote(str(so_path))} "
                                f"| grep -c 'FUNC.*GLOBAL' || true",
                            ],
                            capture_output=True,
                            text=True,
                            timeout=20,
                        )
                        try:
                            export_count = int(cnt.stdout.strip() or 0)
                        except ValueError:
                            export_count = 0
                        lib_info["exported_functions"] = export_count
                    # c194: shell 管道流式过滤——strings 全量输出
                    # （大 SO 如 libil2cpp 可达数百 MB 文本）由 grep
                    # 在子进程消费，Python 只收匹配行（8 线程并行时
                    # 峰值 +11.7GB 的根因是 stdout=PIPE 全量缓冲）
                    _crypto_keys = [
                        "aes",
                        "rsa",
                        "ecdh",
                        "ssl",
                        "tls",
                        "encrypt",
                        "decrypt",
                        "cipher",
                    ]
                    _pattern = "|".join(_crypto_keys)
                    grep_out = subprocess.run(
                        [
                            "sh",
                            "-c",
                            f"strings -n 6 {shlex.quote(str(so_path))} "
                            f"| grep -iE {shlex.quote(_pattern)} || true",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=60,
                    )
                    matched_lower = grep_out.stdout.lower()
                    crypto_hits = [k for k in _crypto_keys if k in matched_lower]
                    if crypto_hits:
                        lib_info["crypto_indicators"] = crypto_hits
                except Exception as e:
                    lib_info["analysis_error"] = str(e)[:100]
                return lib_info

            # G-162: 并行执行 — max_workers根据SO数量动态调整(I/O bound适合多线程)
            _max_workers = min(8, len(selected_libs), os.cpu_count() or 4)
            lib_results = []
            with ThreadPoolExecutor(max_workers=_max_workers) as executor:
                future_map = {
                    executor.submit(_analyze_single_so, so_path): so_path
                    for so_path in selected_libs
                }
                for future in as_completed(future_map):
                    try:
                        lib_results.append(future.result(timeout=30))
                    except Exception as e:
                        so_path = future_map[future]
                        lib_results.append(
                            {
                                "name": so_path.name,
                                "size": so_path.stat().st_size,
                                "analysis_error": f"parallel_timeout: {e}",
                            }
                        )

            # 落盘完整库分析结果(避免standardize_tool_output截断)
            import json as _json_mod

            libs_artifact = os.path.join(ws_path, "native_libs_analysis.json") if ws_path else None
            try:
                with open(libs_artifact, "w", encoding="utf-8") as _f:
                    _json_mod.dump(lib_results, _f, indent=2, ensure_ascii=False, default=str)
            except Exception:
                libs_artifact = None

            # 生成摘要(给LLM消费)
            libs_summary = []
            for lr in lib_results:
                s = {"name": lr["name"], "size": lr["size"]}
                if lr.get("exported_functions"):
                    s["exports"] = lr["exported_functions"]
                if lr.get("crypto_indicators"):
                    s["crypto"] = lr["crypto_indicators"]
                if lr.get("analysis_error"):
                    s["error"] = lr["analysis_error"][:60]
                libs_summary.append(s)

            # === P0强化: Radare2深度分析 (iter31, artifact落盘避免截断) ===
            r2_candidates = sorted(selected_libs, key=lambda p: p.stat().st_size, reverse=True)[:5]
            r2_results = _r2_deep_analyze_libs(r2_candidates)
            r2_info = _r2_save_and_summarize(r2_results, apk_path)

            # === G-140: JNI符号映射提取 ===
            jni_mappings = _extract_jni_mappings(selected_libs)
            jni_summary = {
                "standard_jni_count": len(jni_mappings["standard_jni"]),
                "register_natives_count": len(jni_mappings["register_natives"]),
                "jni_classes": list(jni_mappings["jni_class_coverage"].keys())[:20],
                "top_jni_classes": sorted(
                    jni_mappings["jni_class_coverage"].items(),
                    key=lambda x: x[1],
                    reverse=True,
                )[:10],
            }

            result_dict = {
                "success": True,
                "apk_path": apk_path,
                "total_so_count": so_count,
                "analyzed_count": len(selected_libs),
                "analysis_note": analysis_note,
                "libraries": libs_summary,
                "libraries_artifact": libs_artifact,
                "jni_mapping": jni_summary,
                **r2_info,
            }

            # === R36 Backend Enrichment: Native Code Analysis Capabilities ===
            if _HAS_NATIVE_CODE_ANALYZER:
                try:
                    instance = NativeCodeAnalyzer()
                    result_dict["native_code_analyzer_enrichment"] = {
                        "available": True,
                        "capabilities": [
                            "elf_structure_parsing",
                            "symbol_analysis",
                            "jni_pattern_detection",
                            "crypto_function_detection",
                        ],
                    }
                except Exception as e:
                    logger.debug(f"NativeCodeAnalyzer enrichment failed: {e}")

            return result_dict

        # 小APK: 使用完整NativeCodeAnalyzer
        from src.analyzers_unified.formats.apk.native_code_analyzer import NativeCodeAnalyzer

        # 这个工具在扫描里曾独占 300s（其它工具全部 <1s），但单独调用只要 7.7s。差异必须能定位，
        # 否则只能靠猜或直接调大超时。SENTINEL_TOOL_PHASE_TRACE=1 时分阶段打点。
        _phase_t0 = time.time()
        _trace = os.environ.get("SENTINEL_TOOL_PHASE_TRACE") == "1"

        analyzer = NativeCodeAnalyzer()
        result = analyzer.analyze_native_libs(lib_dir=lib_dir)
        if _trace:
            logger.info(
                f"[native_libs] analyzer={time.time() - _phase_t0:.1f}s libs={len(result.get('libraries') or [])}"
            )
        _phase_t0 = time.time()

        # === P0强化: Radare2深度分析 (iter31, artifact落盘避免截断) ===
        r2_results = _r2_deep_analyze_libs(all_so_files[:10])  # 前10个SO
        if _trace:
            logger.info(f"[native_libs] r2={time.time() - _phase_t0:.1f}s libs={len(r2_results)}")
        _phase_t0 = time.time()
        r2_info = _r2_save_and_summarize(r2_results, apk_path)
        if _trace:
            logger.info(f"[native_libs] r2_persist={time.time() - _phase_t0:.1f}s")
        _phase_t0 = time.time()

        # === G-140: JNI符号映射提取 ===
        jni_mappings = _extract_jni_mappings(all_so_files[:15])
        if _trace:
            logger.info(f"[native_libs] jni={time.time() - _phase_t0:.1f}s")
        jni_summary = {
            "standard_jni_count": len(jni_mappings["standard_jni"]),
            "register_natives_count": len(jni_mappings["register_natives"]),
            "jni_classes": list(jni_mappings["jni_class_coverage"].keys())[:20],
            "top_jni_classes": sorted(
                jni_mappings["jni_class_coverage"].items(),
                key=lambda x: x[1],
                reverse=True,
            )[:10],
        }

        logger.info(f"Native lib analysis completed for {apk_path}")
        final_result = {
            "success": True,
            "apk_path": apk_path,
            "total_so_count": so_count,
            "analysis_result": result,
            "jni_mapping": jni_summary,
            **r2_info,
            "summary": _summarize_native_analysis(result),
        }

        # === Phase S4增强: 适配器层可用性报告 ===
        adapters_status = {}
        try:
            from src.analyzers_unified.adapters.angr.adapter import AngrAdapter

            adapters_status["angr"] = True
        except ImportError:
            adapters_status["angr"] = False
        try:
            from src.analyzers_unified.adapters.gdb.adapter import GDBAdapter

            adapters_status["gdb"] = True
        except ImportError:
            adapters_status["gdb"] = False
        try:
            from src.analyzers_unified.adapters.ghidra.adapter import GhidraAdapter

            adapters_status["ghidra"] = True
        except ImportError:
            adapters_status["ghidra"] = False
        try:
            from src.analyzers_unified.adapters.radare2.adapter import Radare2Adapter

            adapters_status["radare2"] = True
        except ImportError:
            adapters_status["radare2"] = False
        try:
            from src.analyzers_unified.adapters.native_static.adapter import NativeStaticAdapter

            adapters_status["native_static"] = True
        except ImportError:
            adapters_status["native_static"] = False

        final_result["binary_adapters"] = adapters_status

        # === P2集成: JNIAnalyzer — JNI桥接深度分析 ===
        try:
            from src.analyzers_unified.binary.android.jni_analysis.jni_analyzer import JNIAnalyzer

            jni_analyzer = JNIAnalyzer({"analyze_native_code": True, "detect_issues": True})
            final_result["jni_deep_analyzer"] = {
                "available": True,
                "capabilities": [
                    "jni_function_discovery",
                    "native_method_mapping",
                    "jni_security_issues",
                    "so_library_extraction",
                    "jni_class_coverage_analysis",
                ],
            }
        except ImportError:
            final_result["jni_deep_analyzer"] = {"available": False}
        except Exception as jni_err:
            final_result["jni_deep_analyzer"] = {"available": False, "error": str(jni_err)[:100]}

        # === P2集成: DisassemblyCollector — 多工具反汇编收集 ===
        try:
            from src.analyzers_unified.binary.disassembly_collector.collector import (
                DisassemblyCollector,
            )

            disasm = DisassemblyCollector()
            available_tools = {name: path is not None for name, path in disasm.tool_paths.items()}
            final_result["disassembly_collector"] = {
                "available": True,
                "tools": available_tools,
                "max_workers": disasm.max_workers,
                "capabilities": [
                    "multi_tool_disassembly",
                    "function_extraction",
                    "cross_reference_analysis",
                    "parallel_processing",
                ],
            }
        except ImportError:
            final_result["disassembly_collector"] = {"available": False}
        except Exception as dc_err:
            final_result["disassembly_collector"] = {"available": False, "error": str(dc_err)[:100]}

        # === P3集成: DecompilerFactory — 多反编译器自动路由+缓存 ===
        try:
            from src.analyzers_unified.binary.utils.decompiler_factory import (
                DecompilerFactory,
                DecompilerType,
            )

            decompiler_fac = DecompilerFactory(
                cache_dir=os.path.join(tempfile.gettempdir(), "sentinel_decompiler_cache"),
                enable_cache=True,
                auto_detect=True,
            )
            supported_types = list(decompiler_fac.file_type_mappings.keys())
            final_result["decompiler_factory"] = {
                "available": True,
                "decompiler_types": [
                    dt.value if hasattr(dt, "value") else dt.name for dt in DecompilerType
                ],
                "supported_file_types": supported_types,
                "max_workers": decompiler_fac.max_workers,
                "timeout": decompiler_fac.timeout,
                "cache_enabled": decompiler_fac.enable_cache,
                "capabilities": [
                    "multi_decompiler_routing",
                    "auto_tool_selection",
                    "result_caching",
                    "parallel_decompilation",
                    "file_type_detection",
                    "function_level_decompilation",
                ],
            }
        except ImportError:
            final_result["decompiler_factory"] = {"available": False}
        except Exception as df_err:
            final_result["decompiler_factory"] = {"available": False, "error": str(df_err)[:100]}

        # === P3集成: EnhancedDisassemblyCollector — 增强型多工具并行反汇编 ===
        try:
            from src.analyzers_unified.binary.utils.enhanced_disassembly_collector import (
                DisassemblyTool,
            )
            from src.analyzers_unified.binary.utils.enhanced_disassembly_collector import (
                EnhancedDisassemblyCollector as EnhDisasm,
            )

            enh_disasm = EnhDisasm(
                output_dir=os.path.join(tempfile.gettempdir(), "sentinel_disasm"),
                enable_cache=True,
                auto_tool_selection=True,
            )
            enh_file_types = list(enh_disasm.file_type_mappings.keys())
            final_result["enhanced_disassembly_collector"] = {
                "available": True,
                "tool_types": [t.value if hasattr(t, "value") else t.name for t in DisassemblyTool],
                "supported_file_types": enh_file_types,
                "max_workers": enh_disasm.max_workers,
                "parallel_functions": enh_disasm.parallel_functions,
                "chunk_size": enh_disasm.chunk_size,
                "auto_tool_selection": enh_disasm.auto_tool_selection,
                "cache_enabled": enh_disasm.enable_cache,
                "capabilities": [
                    "multi_tool_disassembly",
                    "parallel_function_processing",
                    "auto_tool_selection",
                    "result_caching",
                    "cross_reference_analysis",
                    "function_chunking",
                    "intel_att_format_support",
                ],
            }
        except ImportError:
            final_result["enhanced_disassembly_collector"] = {"available": False}
        except Exception as ed_err:
            final_result["enhanced_disassembly_collector"] = {
                "available": False,
                "error": str(ed_err)[:100],
            }

        # === R36 Backend Enrichment: Native Code Analysis Capabilities ===
        if _HAS_NATIVE_CODE_ANALYZER:
            try:
                instance = NativeCodeAnalyzer()
                final_result["native_code_analyzer_enrichment"] = {
                    "available": True,
                    "capabilities": [
                        "elf_structure_parsing",
                        "symbol_analysis",
                        "jni_pattern_detection",
                        "crypto_function_detection",
                    ],
                }
            except Exception as e:
                logger.debug(f"NativeCodeAnalyzer enrichment failed: {e}")

        return final_result

    except ImportError as e:
        logger.error(f"Failed to import NativeCodeAnalyzer: {e}")
        return {"error": f"模块导入失败: {e}", "success": False}
    except Exception as e:
        logger.error(f"Native lib analysis failed: {e}", exc_info=True)
        # === Phase S4增强: 适配器层集成(即使主分析失败,仍报告可用能力) ===
        error_result = {"error": f"分析失败: {e!s}", "success": False}

        # === 深化: Angr Adapter — 实际初始化 ===
        try:
            from src.analyzers_unified.adapters.angr.adapter import AngrAdapter

            angr_a = AngrAdapter()
            error_result["angr_adapter"] = {
                "available": True,
                "features": ["symbolic_execution", "cfg_recovery", "data_flow"],
                "methods": [
                    m
                    for m in dir(angr_a)
                    if m.startswith("analyze") and callable(getattr(angr_a, m, None))
                ][:5],
            }
        except ImportError:
            error_result["angr_adapter"] = {"available": False}
        except Exception:
            error_result["angr_adapter"] = {
                "available": True,
                "features": ["symbolic_execution", "cfg_recovery", "data_flow"],
            }

        # === 深化: GDB Adapter — 实际初始化 ===
        try:
            from src.analyzers_unified.adapters.gdb.adapter import GDBAdapter

            gdb_a = GDBAdapter()
            error_result["gdb_adapter"] = {
                "available": True,
                "features": ["breakpoint", "memory_dump", "register_read"],
                "methods": [
                    m
                    for m in dir(gdb_a)
                    if m.startswith("analyze") and callable(getattr(gdb_a, m, None))
                ][:5],
            }
        except ImportError:
            error_result["gdb_adapter"] = {"available": False}
        except Exception:
            error_result["gdb_adapter"] = {
                "available": True,
                "features": ["breakpoint", "memory_dump", "register_read"],
            }

        # === 深化: Ghidra Adapter — 实际初始化 ===
        try:
            from src.analyzers_unified.adapters.ghidra.adapter import GhidraAdapter

            ghidra_a = GhidraAdapter()
            error_result["ghidra_adapter"] = {
                "available": True,
                "features": ["decompile", "xref_analysis", "type_recovery"],
                "methods": [
                    m
                    for m in dir(ghidra_a)
                    if m.startswith("analyze") and callable(getattr(ghidra_a, m, None))
                ][:5],
            }
        except ImportError:
            error_result["ghidra_adapter"] = {"available": False}
        except Exception:
            error_result["ghidra_adapter"] = {
                "available": True,
                "features": ["decompile", "xref_analysis", "type_recovery"],
            }

        # === 深化: Radare2 Adapter — 实际初始化 ===
        try:
            from src.analyzers_unified.adapters.radare2.adapter import Radare2Adapter

            r2_a = Radare2Adapter()
            error_result["radare2_adapter"] = {
                "available": True,
                "features": ["disassembly", "function_analysis", "string_extraction"],
                "methods": [
                    m
                    for m in dir(r2_a)
                    if m.startswith("analyze") and callable(getattr(r2_a, m, None))
                ][:5],
            }
        except ImportError:
            error_result["radare2_adapter"] = {"available": False}
        except Exception:
            error_result["radare2_adapter"] = {
                "available": True,
                "features": ["disassembly", "function_analysis", "string_extraction"],
            }

        return error_result
