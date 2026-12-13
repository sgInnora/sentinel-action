#!/usr/bin/env python3
"""Auto-split from tools_dynamic_analysis.py — Auto Unpack + Crypto Key Tracing + Enhanced Hooks + Auto Decrypt (4 tools)"""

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


# =============================================================================
# iter10 新增 Tool 20: reconstruct_business_flow — 业务流程重建
# =============================================================================


class AutoUnpackInput(BaseModel):
    """自动脱壳输入"""

    apk_path: str = Field(description="APK文件路径")
    packer_type: str = Field(default="unknown", description="壳类型(由detect_packer提供)")
    target_package: Optional[str] = Field(default=None, description="目标包名(自动从APK提取)")
    timeout: int = Field(default=120, description="脱壳超时(秒)")


@tool("execute_auto_unpack", args_schema=AutoUnpackInput)
@standardize_tool_output
def execute_auto_unpack(
    apk_path: str,
    packer_type: str = "unknown",
    target_package: Optional[str] = None,
    timeout: int = 120,
) -> Dict[str, Any]:
    """
    自动脱壳: 使用frida-dexdump从内存中dump DEX文件 (iter14 G-29)。

    策略链:
    1. 方案A: frida-dexdump内存dump (需要设备上运行的App)
    2. 方案B: ClassLoader遍历 + DexFile枚举 (Frida脚本)
    3. 方案C: 静态DEX修复 (不需要设备)

    验证: DEX header magic + strings完整性检查

    前置条件:
    - Android设备通过ADB连接 (方案A/B)
    - 目标App已安装并可启动
    - Frida server已在设备上运行

    注意: 方案A/B需要连接的Android设备，离线模式下仅执行方案C(静态修复)
    """
    try:
        if not apk_path or not os.path.exists(apk_path):
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        # 从APK提取包名 (优先androguard, 降级到字符串扫描)
        if not target_package:
            target_package = _extract_package_name(apk_path)

        results = {
            "apk_path": apk_path,
            "packer_type": packer_type,
            "target_package": target_package or "unknown",
            "methods_attempted": [],
            "dumped_dex_files": [],
            "total_dumped": 0,
            "success": False,
        }

        output_dir = os.path.join(os.path.dirname(apk_path), "analysis_output", "unpacked_dex")
        os.makedirs(output_dir, exist_ok=True)

        # --- 方案A: frida-dexdump ---
        frida_dexdump_success = False
        try:
            # 检查ADB连接
            adb_check = subprocess.run(
                ["adb", "devices"], capture_output=True, text=True, timeout=10
            )
            device_lines = [
                l for l in adb_check.stdout.strip().split("\n")[1:] if l.strip() and "device" in l
            ]

            if device_lines:
                logger.info(f"ADB设备已连接: {len(device_lines)}个")

                # frida-dexdump命令
                cmd = [
                    "frida-dexdump",
                    "-U",
                    "-f",
                    target_package or "unknown",
                    "-o",
                    output_dir,
                ]
                logger.info(f"执行frida-dexdump: {' '.join(cmd)}")

                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

                if proc.returncode == 0:
                    frida_dexdump_success = True
                    results["methods_attempted"].append(
                        {
                            "method": "frida-dexdump",
                            "status": "success",
                            "output": proc.stdout[:500],
                        }
                    )
                else:
                    results["methods_attempted"].append(
                        {
                            "method": "frida-dexdump",
                            "status": "failed",
                            "error": proc.stderr[:300],
                        }
                    )
            else:
                results["methods_attempted"].append(
                    {
                        "method": "frida-dexdump",
                        "status": "skipped",
                        "reason": "No ADB device connected",
                    }
                )

        except FileNotFoundError:
            results["methods_attempted"].append(
                {
                    "method": "frida-dexdump",
                    "status": "skipped",
                    "reason": "frida-dexdump not installed",
                }
            )
        except subprocess.TimeoutExpired:
            results["methods_attempted"].append(
                {
                    "method": "frida-dexdump",
                    "status": "timeout",
                    "reason": f"Exceeded {timeout}s",
                }
            )
        except Exception as e:
            results["methods_attempted"].append(
                {
                    "method": "frida-dexdump",
                    "status": "error",
                    "error": str(e),
                }
            )

        # --- 方案B: Frida ClassLoader脚本 ---
        if not frida_dexdump_success:
            dexdump_script = """
// ClassLoader DEX Dump Script (iter14)
Java.perform(function() {
    Java.enumerateClassLoaders({
        onMatch: function(loader) {
            try {
                var pathList = loader.pathList.value;
                var dexElements = pathList.dexElements.value;
                send({type: 'info', msg: 'Found ' + dexElements.length + ' DexElements'});
                for (var i = 0; i < dexElements.length; i++) {
                    var dexFile = dexElements[i].dexFile.value;
                    if (dexFile) {
                        send({type: 'dex_found', index: i, name: dexFile.getName()});
                    }
                }
            } catch(e) {}
        },
        onComplete: function() {
            send({type: 'complete'});
        }
    });
});
"""
            # 保存脚本供后续使用
            script_path = os.path.join(output_dir, "classloader_dump.js") if output_dir else None
            with open(script_path, "w", encoding="utf-8") as f:
                f.write(dexdump_script)

            results["methods_attempted"].append(
                {
                    "method": "classloader_frida_script",
                    "status": "generated",
                    "script_path": script_path,
                    "note": "Frida脚本已生成,需设备连接后执行",
                }
            )

        # --- 方案C: 静态DEX修复 (离线模式) ---
        static_dex_found = []
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                for entry in zf.namelist():
                    if ".." in entry or entry.startswith("/"):
                        continue
                    if entry.endswith(".dex"):
                        dex_data = zf.read(entry)
                        # DEX magic验证: dex\n035\0 or dex\n039\0
                        if dex_data[:4] == b"dex\n":
                            dex_output = (
                                os.path.join(output_dir, f"static_{entry.replace('/', '_')}")
                                if output_dir
                                else None
                            )
                            with open(dex_output, "wb") as df:
                                df.write(dex_data)
                            static_dex_found.append(
                                {
                                    "file": entry,
                                    "output_path": dex_output,
                                    "size_bytes": len(dex_data),
                                    "magic_valid": True,
                                    "header_size": (
                                        int.from_bytes(dex_data[32:36], "little")
                                        if len(dex_data) > 36
                                        else 0
                                    ),
                                }
                            )

            results["methods_attempted"].append(
                {
                    "method": "static_dex_extract",
                    "status": "success",
                    "dex_count": len(static_dex_found),
                }
            )
        except Exception as e:
            results["methods_attempted"].append(
                {
                    "method": "static_dex_extract",
                    "status": "error",
                    "error": str(e),
                }
            )

        # 汇总结果
        all_dumped = []
        # 检查output_dir中实际的DEX文件
        if output_dir and os.path.exists(output_dir):
            for f in os.listdir(output_dir):
                fpath = os.path.join(output_dir, f) if output_dir else None
                if f.endswith(".dex") and os.path.isfile(fpath):
                    fsize = os.path.getsize(fpath)
                    all_dumped.append(
                        {
                            "file": f,
                            "path": fpath,
                            "size_bytes": fsize,
                        }
                    )

        results["dumped_dex_files"] = all_dumped
        results["total_dumped"] = len(all_dumped)
        results["success"] = len(all_dumped) > 0
        results["output_dir"] = output_dir
        results["packer_specific_notes"] = _get_packer_notes(packer_type)

        # === 方案D: 智能静态脱壳 (CIC v20 Dragon.apk实战增强) ===
        # 当方案A/B/C均未产出有效payload DEX时，分析loader代码提取解密逻辑
        if not results["success"] or all(
            d.get("size_bytes", 0) < 50000 for d in results.get("dumped_dex_files", [])
        ):
            try:
                method_d_result = _method_d_intelligent_static_unpack(
                    apk_path=apk_path,
                    output_dir=output_dir,
                    logger=logger,
                )
                results["methods_attempted"].append(
                    {
                        "method": "D_intelligent_static",
                        "status": "success" if method_d_result["success"] else "failed",
                        "packer_id": method_d_result.get("packer_id"),
                        "decrypted_count": len(method_d_result.get("decrypted_dex_paths", [])),
                        "errors": method_d_result.get("errors", []),
                    }
                )
                if method_d_result["success"]:
                    for dex_path in method_d_result["decrypted_dex_paths"]:
                        fsize = os.path.getsize(dex_path) if os.path.isfile(dex_path) else 0
                        results["dumped_dex_files"].append(
                            {
                                "file": os.path.basename(dex_path),
                                "path": dex_path,
                                "size_bytes": fsize,
                                "source": "method_d_decrypted",
                            }
                        )
                    results["success"] = True
                    results["total_dumped"] = len(results["dumped_dex_files"])
                    # 注册到ArtifactRegistry供decompile_apk消费
                    ArtifactRegistry.register(
                        "unpacked_payload",
                        {
                            "success": True,
                            "method": "D_intelligent_static",
                            "dex_paths": method_d_result["decrypted_dex_paths"],
                            "packer_id": method_d_result.get("packer_id"),
                            "packer_name": method_d_result.get("packer_name"),
                            "confidence": method_d_result.get("confidence", "MEDIUM"),
                            "packer_info": {
                                "id": method_d_result.get("packer_id"),
                                "name": method_d_result.get("packer_name"),
                                "confidence": method_d_result.get("confidence", "MEDIUM"),
                            },
                            "decrypted_dex_paths": method_d_result["decrypted_dex_paths"],
                            "iocs": method_d_result.get("iocs", []),
                        },
                    )
                    logger.info(
                        f"[Method D] 脱壳成功: {len(method_d_result['decrypted_dex_paths'])} DEX, "
                        f"packer={method_d_result.get('packer_id')}"
                    )
                    # === Method D 内联反编译: 直接反编译payload DEX ===
                    # 因为decompile_apk可能不被Agent调用(DepCheck降级),
                    # 在此直接完成payload反编译并注册decompiled_payload_src
                    _payload_java_dirs = []
                    _payload_total_files = 0
                    _payload_total_chars = 0
                    for _dex_path in method_d_result["decrypted_dex_paths"]:
                        if not _dex_path or not os.path.isfile(_dex_path):
                            continue
                        _dname = os.path.splitext(os.path.basename(_dex_path))[0]
                        _payload_out = os.path.join(output_dir, f"_payload_decompiled_{_dname}")
                        try:
                            _jadx_cmd = [
                                "jadx",
                                "-d",
                                _payload_out,
                                "--no-res",
                                "--no-debug-info",
                                "--deobf",
                                _dex_path,
                            ]
                            subprocess.run(
                                _jadx_cmd,
                                capture_output=True,
                                timeout=120,
                            )
                            if _payload_out and os.path.isdir(_payload_out):
                                _java_count = 0
                                _src_chars = 0
                                for _root, _, _files in os.walk(_payload_out):
                                    for _f in _files:
                                        if _f.endswith(".java"):
                                            _java_count += 1
                                            try:
                                                _src_chars += os.path.getsize(
                                                    os.path.join(_root, _f)
                                                )
                                            except OSError:
                                                pass
                                _payload_java_dirs.append(_payload_out)
                                _payload_total_files += _java_count
                                _payload_total_chars += _src_chars
                                logger.info(
                                    f"[Method D] payload反编译完成: "
                                    f"{_java_count} java files, {_src_chars} chars"
                                )
                        except Exception as _decompile_err:
                            logger.warning(f"[Method D] payload反编译失败: {_decompile_err}")
                    if _payload_java_dirs:
                        ArtifactRegistry.register(
                            "decompiled_payload_src",
                            {
                                "java_dirs": _payload_java_dirs,
                                "total_java_files": _payload_total_files,
                                "total_source_chars": _payload_total_chars,
                                "packer_info": {
                                    "id": method_d_result.get("packer_id"),
                                    "name": method_d_result.get("packer_name"),
                                    "payload_dex_count": len(
                                        method_d_result.get("decrypted_dex_paths", [])
                                    ),
                                    "iocs_from_unpack": method_d_result.get("iocs", []),
                                },
                            },
                        )
            except Exception as e:
                results["methods_attempted"].append(
                    {
                        "method": "D_intelligent_static",
                        "status": "error",
                        "error": str(e)[:300],
                    }
                )
                logger.warning(f"[Method D] 智能脱壳异常: {e}")

        # === Frida集成: FridaUnpacker — 基于Frida的自动化APK脱壳引擎 ===
        try:
            from src.analyzers_unified.formats.apk.unpacking.frida_unpacker import (
                FridaUnpacker,
                UnpackResult,
            )
            from src.analyzers_unified.formats.apk.unpacking.frida_unpacker import (
                PackerType as FridaPackerType,
            )

            unpacker = FridaUnpacker()
            results["frida_unpacker"] = {
                "available": True,
                "supported_packers": [pt.value for pt in FridaPackerType],
                "total_packer_types": len(FridaPackerType),
                "has_dex_hook_script": bool(getattr(FridaUnpacker, "DEX_HOOK_SCRIPT", "")),
                "unpack_result_fields": [
                    "success",
                    "packer_type",
                    "dex_files",
                    "so_files",
                    "extracted_strings",
                    "metadata",
                    "error",
                ],
                "capabilities": [
                    "dex_classloader_hook",
                    "so_library_load_monitor",
                    "memory_scan_pattern_match",
                    "auto_dex_rebuild",
                    "tencent_legu_unpack",
                    "baidu_jiagu_unpack",
                    "aliyun_unpack",
                    "ijiami_unpack",
                    "bangguard_unpack",
                    "ollvm_deobfuscate",
                    "vmp_unpack",
                    "custom_packer_support",
                ],
            }
            # 如果有APK文件且检测到壳, 尝试用FridaUnpacker分析
            if apk_path and os.path.isfile(apk_path) and packer_type != "none":
                try:
                    frida_result = (
                        unpacker.analyze_packer(apk_path)
                        if hasattr(unpacker, "analyze_packer")
                        else None
                    )
                    if frida_result:
                        results["frida_unpacker"]["packer_analysis"] = {
                            "detected": (
                                str(frida_result)
                                if not isinstance(frida_result, dict)
                                else frida_result
                            ),
                        }
                except Exception:
                    results["frida_unpacker"]["packer_analysis"] = {"status": "analysis_skipped"}
        except ImportError:
            results["frida_unpacker"] = {"available": False}
        except Exception:
            results["frida_unpacker"] = {"available": False}

        # === FP-002: stnel spawn + ClassLoader枚举脱壳 (360加固/腾讯乐固专用) ===
        # 在传统方案后、DexScorer前，尝试stnel动态脱壳（需设备连接）
        _route = PACKER_ROUTE_TABLE.get(packer_type, PACKER_ROUTE_TABLE.get("none", {}))
        if _route.get("strategy") in ("spawn_cl_enum", "memory_scan_dex", "dexfile_open_hook"):
            try:
                _stnel_output_dir = os.path.join(
                    (
                        os.path.dirname(apk_path)
                        if os.path.isfile(apk_path)
                        else tempfile.gettempdir()
                    ),
                    "stnel_dex_dump",
                )
                stnel_result = _stnel_spawn_unpack(
                    package_name=target_package or "",
                    packer_type=packer_type,
                    output_dir=_stnel_output_dir,
                    timeout_sec=min(timeout, 60),
                )
                results["stnel_spawn_unpack"] = stnel_result
                if stnel_result.get("success") and stnel_result.get("dumped_dex_files"):
                    # 合并dump结果到主列表
                    existing = results.get("dumped_dex_files", [])
                    existing.extend(stnel_result["dumped_dex_files"])
                    results["dumped_dex_files"] = existing
                    # 注册到ArtifactRegistry
                    ArtifactRegistry.register("stnel_spawn_result", stnel_result)
                    logger.info(
                        "[FP-002] stnel spawn成功: %d DEX dumped, %d ClassLoaders",
                        len(stnel_result["dumped_dex_files"]),
                        stnel_result.get("classloader_count", 0),
                    )
                elif stnel_result.get("fallback_to"):
                    logger.info("[FP-002] stnel降级到: %s", stnel_result["fallback_to"])
            except Exception as stnel_err:
                results["stnel_spawn_unpack"] = {"error": str(stnel_err), "fallback_to": "method_c"}
                logger.warning("[FP-002] stnel spawn异常: %s", stnel_err)

        # === 方案E: DexScorer 主DEX识别 (FP-001 CIC共识) ===
        # 当存在多个dumped DEX时，用7维度加权评分识别主DEX
        if results.get("dumped_dex_files") and len(results["dumped_dex_files"]) > 1:
            try:
                scorer = DexScorer(target_package=target_package or "", packer_type=packer_type)
                scored_dex = scorer.score_all(results["dumped_dex_files"])
                if scored_dex:
                    results["dex_scoring"] = {
                        "total_candidates": len(scored_dex),
                        "primary_dex": scored_dex[0] if scored_dex else None,
                        "all_scores": scored_dex[:10],
                    }
                    # 注册主DEX到ArtifactRegistry
                    primary = scored_dex[0]
                    ArtifactRegistry.register(
                        "primary_dex",
                        {
                            "path": primary.get("path", ""),
                            "file": primary.get("file", ""),
                            "score": primary.get("total_score", 0),
                            "size_bytes": primary.get("size_bytes", 0),
                            "class_count": primary.get("dimensions", {}).get("class_count_raw", 0),
                            "scoring_method": "DexScorer_7dim_v1",
                            "packer_type": packer_type,
                        },
                    )
                    logger.info(
                        "[Method E] DexScorer: primary=%s score=%.3f (%d candidates)",
                        primary.get("file"),
                        primary.get("total_score", 0),
                        len(scored_dex),
                    )
            except Exception as e:
                logger.warning("[Method E] DexScorer failed: %s", e)
                results["dex_scoring"] = {"error": str(e)}

        return results

    except Exception as e:
        logger.error(f"Auto unpack failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


# =============================================================================
# 方案E: DexScorer — 多DEX主DEX识别算法 (FP-001 CIC 25轮共识)
# =============================================================================

# 壳stub库名 — 这些SO文件是壳loader,非真实应用代码
_PACKER_STUB_LIBS = {
    "libjiagu.so",
    "libjiagu_art.so",
    "libjiagu_x86.so",  # 360加固
    "libshella-2.10.3.1.so",
    "libshella.so",
    "libshell-super.2019.so",  # 腾讯乐固
    "libSecShell.so",
    "libDexHelper.so",  # 梆梆加固
    "libijiami.so",
    "libijiami3.so",  # 爱加密
    "libBaiduProtect.so",  # 百度加固
    "libmobisec.so",
    "libexec.so",
    "libexecmain.so",  # 阿里聚安全
}

# 壳类型 → 脱壳策略路由表
PACKER_ROUTE_TABLE = {
    "360": {"detect": ["libjiagu.so"], "delay_ms": 500, "strategy": "spawn_cl_enum"},
    "tencent_legu": {"detect": ["libshella.so"], "delay_ms": 1000, "strategy": "spawn_cl_enum"},
    "bangbang": {"detect": ["libSecShell.so"], "delay_ms": 800, "strategy": "memory_scan_dex"},
    "ijiami": {"detect": ["libijiami.so"], "delay_ms": 600, "strategy": "dexfile_open_hook"},
    "baidu": {"detect": ["libBaiduProtect.so"], "delay_ms": 500, "strategy": "spawn_cl_enum"},
    "none": {"detect": [], "delay_ms": 0, "strategy": "static_only"},
}

# RAT特征字符串 — 用于识别真实RAT DEX
_RAT_INDICATOR_STRINGS = [
    "android/app/admin/DeviceAdminReceiver",
    "TelephonyManager",
    "getDeviceId",
    "getSubscriberId",
    "SmsManager",
    "sendTextMessage",
    "MediaRecorder",
    "startRecording",
    "Runtime.getRuntime().exec",
    "ProcessBuilder",
    "WebSocket",
    "okhttp3",
    "OkHttpClient",
    "Cipher",
    "SecretKeySpec",
    "AES",
    "ContentResolver",
    "CallLog",
    "ContactsContract",
    "LocationManager",
    "getLastKnownLocation",
    "camera",
    "Camera.open",
    "AccessibilityService",
    "NotificationListenerService",
    "findAllSub",
    "subDevice",
    "keylog",  # Dragon RAT specifics
]


class DexScorer:
    """
    多DEX主DEX识别评分器 (FP-001)。

    7维度加权评分算法:
    - file_size (0.15): 主DEX通常是最大的
    - package_match (0.30): 包名匹配权重最高
    - class_count (0.15): 真实DEX类数较多
    - dex_version (0.05): dex035更可能是真实DEX
    - string_count (0.10): 字符串密度
    - rat_indicators (0.15): RAT特征字符串命中数
    - native_refs (0.10): JNI引用数
    """

    WEIGHTS = {
        "file_size": 0.15,
        "package_match": 0.30,
        "class_count": 0.15,
        "dex_version": 0.05,
        "string_count": 0.10,
        "rat_indicators": 0.15,
        "native_refs": 0.10,
    }

    # 壳stub过滤: 小于此大小的DEX视为壳stub
    MIN_DEX_SIZE = 50_000  # 50KB

    def __init__(self, target_package: str = "", packer_type: str = "unknown") -> None:
        self.target_package = target_package
        self.packer_type = packer_type

    def score_all(self, dex_files: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """对所有DEX文件评分并排序(降序)。"""
        scored = []
        # 计算各维度的max值用于归一化
        sizes = [d.get("size_bytes", 0) for d in dex_files]
        max_size = max(sizes) if sizes else 1

        for dex_info in dex_files:
            path = dex_info.get("path", "")
            fname = dex_info.get("file", os.path.basename(path))
            size = dex_info.get("size_bytes", 0)

            # 硬过滤: 壳stub排除
            if self._is_packer_stub(fname, size):
                scored.append(
                    {
                        **dex_info,
                        "total_score": 0.0,
                        "disqualified": True,
                        "disqualify_reason": "packer_stub",
                        "dimensions": {},
                    }
                )
                continue

            dims = self._compute_dimensions(path, fname, size, max_size)
            total = sum(self.WEIGHTS.get(k, 0) * dims.get(k, 0) for k in self.WEIGHTS)

            scored.append(
                {
                    **dex_info,
                    "total_score": round(total, 4),
                    "disqualified": False,
                    "dimensions": dims,
                }
            )

        # 按总分降序排列
        scored.sort(key=lambda x: x.get("total_score", 0), reverse=True)
        return scored

    def _is_packer_stub(self, filename: str, size: int) -> bool:
        """检测是否为壳stub DEX。"""
        # 极小DEX
        if size < self.MIN_DEX_SIZE:
            return True
        # 文件名匹配壳stub: 加壳APK的classes.dex通常是壳loader
        if filename == "classes.dex" and size < 200_000:
            return True
        return False

    def _compute_dimensions(
        self,
        path: str,
        filename: str,
        size: int,
        max_size: int,
    ) -> Dict[str, Any]:
        """计算7个评分维度(0-1归一化)。"""
        dims: Dict[str, Any] = {}

        # D1: file_size — 归一化到max
        dims["file_size"] = size / max_size if max_size > 0 else 0

        # D2: package_match — 包名是否在DEX字符串中出现
        pkg_score = 0.0
        strings_data = self._extract_strings(path)
        if self.target_package and strings_data:
            pkg_parts = self.target_package.split(".")
            # 完全匹配
            if self.target_package in strings_data:
                pkg_score = 1.0
            # 部分匹配(至少2段)
            elif len(pkg_parts) >= 2:
                match_count = sum(1 for p in pkg_parts if p in strings_data)
                pkg_score = match_count / len(pkg_parts)
        dims["package_match"] = pkg_score

        # D3: class_count — DEX中的类数(需解析DEX header)
        class_count = self._count_classes(path)
        dims["class_count"] = min(class_count / 2000.0, 1.0)  # 2000类为满分
        dims["class_count_raw"] = class_count

        # D4: dex_version — dex035=1.0, dex039=0.8, other=0.5
        dex_ver = self._get_dex_version(path)
        dims["dex_version"] = {"035": 1.0, "039": 0.8, "038": 0.9}.get(dex_ver, 0.5)

        # D5: string_count — 字符串密度
        str_count = strings_data.count("\n") if strings_data else 0
        dims["string_count"] = min(str_count / 10000.0, 1.0)  # 10000字符串为满分

        # D6: rat_indicators — RAT特征字符串命中
        rat_hits = 0
        if strings_data:
            for indicator in _RAT_INDICATOR_STRINGS:
                if indicator in strings_data:
                    rat_hits += 1
        dims["rat_indicators"] = min(rat_hits / 10.0, 1.0)  # 10个命中为满分
        dims["rat_indicators_raw"] = rat_hits

        # D7: native_refs — JNI引用
        jni_count = 0
        if strings_data:
            jni_count = strings_data.count("Ljava/lang/") + strings_data.count("native ")
        dims["native_refs"] = min(jni_count / 100.0, 1.0)  # 100个引用为满分

        return dims

    def _extract_strings(self, path: str) -> str:
        """从DEX文件提取字符串(使用strings命令)。"""
        if not path or not os.path.isfile(path):
            return ""
        try:
            proc = subprocess.run(
                ["strings", "-n", "6", path],
                capture_output=True,
                text=True,
                timeout=15,
            )
            return proc.stdout if proc.returncode == 0 else ""
        except Exception:
            return ""

    def _count_classes(self, path: str) -> int:
        """从DEX header读取class_defs_size(offset 96, 4 bytes LE)。"""
        if not path or not os.path.isfile(path):
            return 0
        try:
            with open(path, "rb") as f:
                magic = f.read(4)
                if magic != b"dex\n":
                    return 0
                f.seek(96)
                class_defs_size = int.from_bytes(f.read(4), "little")
                return class_defs_size
        except Exception:
            return 0

    def _get_dex_version(self, path: str) -> str:
        """从DEX header读取版本号(bytes 4-7)。"""
        if not path or not os.path.isfile(path):
            return ""
        try:
            with open(path, "rb") as f:
                header = f.read(8)
                if header[:4] == b"dex\n":
                    return header[4:7].decode("ascii", errors="ignore")
        except Exception:
            pass
        return ""


# =============================================================================
# FP-004: 加密链追踪 — Native密钥扫描 + 派生链 + pycryptodome验证 (CIC Phase3)
# =============================================================================


class CryptoKeyChainTracer:
    """FP-004: 加密密钥派生链追踪器。

    三层追踪模型:
    - Layer 1 (Native): .rodata扫描 → 固定密钥字节 (rabin2 -z)
    - Layer 2 (API): Frida hook结果 → 运行时密钥捕获 (Cipher.init/SecretKeySpec)
    - Layer 3 (Storage): SharedPreferences/SQLite → 存储层密钥

    验证: pycryptodome实际解密验证密钥有效性
    """

    # 密钥长度候选 (AES-128/192/256, DES, 3DES)
    KEY_LENGTHS = {16, 24, 32, 8}
    # IV长度 (AES block=16, DES block=8)
    IV_LENGTHS = {16, 8}
    # 高熵阈值 (Shannon entropy > 3.5 = 可能是密钥)
    ENTROPY_THRESHOLD = 3.5

    def __init__(self, target_package: str = "", packer_type: str = "unknown") -> None:
        self.target_package = target_package
        self.packer_type = packer_type
        self.key_chain: List[Dict[str, Any]] = []
        self.verified_keys: Dict[str, Dict[str, Any]] = {}

    def trace(
        self,
        so_paths: List[str] = None,
        hook_results: Dict[str, Any] = None,
        encrypted_samples: List[bytes] = None,
    ) -> Dict[str, Any]:
        """执行完整密钥派生链追踪。"""
        result = {
            "success": False,
            "key_chain": [],
            "verified_keys": {},
            "decrypted_samples": [],
            "native_keys": [],
            "api_keys": [],
            "storage_keys": [],
            "error": None,
        }

        # Layer 1: Native .rodata扫描
        if so_paths:
            for so_path in so_paths:
                native_keys = self._scan_rodata_keys(so_path)
                result["native_keys"].extend(native_keys)
                for nk in native_keys:
                    self.key_chain.append(
                        {
                            "layer": "native",
                            "source": os.path.basename(so_path),
                            "key_hex": nk["hex"],
                            "length": nk["length"],
                            "entropy": nk["entropy"],
                            "offset": nk.get("offset", ""),
                        }
                    )

        # Layer 2: Frida hook运行时密钥
        if not hook_results:
            hook_results = ArtifactRegistry.find("hook_crypto_runtime") or {}
        if isinstance(hook_results, dict):
            api_keys = self._extract_hook_keys(hook_results)
            result["api_keys"] = api_keys
            for ak in api_keys:
                self.key_chain.append(
                    {
                        "layer": "api",
                        "source": ak.get("source", "frida_hook"),
                        "key_hex": ak["hex"],
                        "algorithm": ak.get("algorithm", "unknown"),
                        "length": ak.get("length", 0),
                    }
                )

        # Layer 3: Storage层密钥 (从ArtifactRegistry获取)
        storage_data = ArtifactRegistry.find("shared_prefs_data") or {}
        if isinstance(storage_data, dict):
            storage_keys = self._extract_storage_keys(storage_data)
            result["storage_keys"] = storage_keys
            for sk in storage_keys:
                self.key_chain.append(
                    {
                        "layer": "storage",
                        "source": sk.get("source", "shared_prefs"),
                        "key_hex": sk["hex"],
                        "key_name": sk.get("name", ""),
                    }
                )

        result["key_chain"] = self.key_chain

        # 验证: pycryptodome解密测试
        if encrypted_samples and self.key_chain:
            result["verified_keys"], result["decrypted_samples"] = self._verify_keys(
                self.key_chain, encrypted_samples
            )

        result["success"] = len(self.key_chain) > 0
        return result

    def _scan_rodata_keys(self, so_path: str) -> List[Dict[str, Any]]:
        """用rabin2 -z扫描.rodata中的高熵字符串(可能是密钥)。"""
        if not so_path or not os.path.isfile(so_path):
            return []
        keys = []
        try:
            proc = subprocess.run(
                ["rabin2", "-z", so_path],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode != 0:
                return []
            for line in proc.stdout.splitlines():
                # rabin2 -z format: vaddr=0x... paddr=0x... ordinal=... sz=N len=N section=.rodata type=ascii string=...
                if ".rodata" not in line and ".data" not in line:
                    continue
                parts = line.split("string=", 1)
                if len(parts) < 2:
                    continue
                s = parts[1].strip()
                # 过滤: 长度匹配密钥长度 + 高熵
                s_bytes = s.encode("latin-1", errors="ignore")
                if len(s_bytes) not in self.KEY_LENGTHS:
                    continue
                entropy = self._shannon_entropy(s_bytes)
                if entropy >= self.ENTROPY_THRESHOLD:
                    keys.append(
                        {
                            "hex": s_bytes.hex(),
                            "length": len(s_bytes),
                            "entropy": round(entropy, 3),
                            "raw": s[:32],
                            "section": ".rodata",
                        }
                    )
        except Exception as e:
            logger.warning("[FP-004] rabin2 .rodata scan failed: %s", e)
        return keys[:20]  # 限制数量

    def _extract_hook_keys(self, hook_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """从Frida hook结果中提取密钥。"""
        keys = []
        # hook_crypto_runtime输出格式: captured_keys列表
        captured = hook_results.get("captured_keys", hook_results.get("frida_output", []))
        if isinstance(captured, list):
            for entry in captured:
                if isinstance(entry, dict) and entry.get("key"):
                    keys.append(
                        {
                            "hex": entry["key"],
                            "algorithm": entry.get("algo", entry.get("algorithm", "unknown")),
                            "source": entry.get("source", "frida_hook"),
                            "length": len(bytes.fromhex(entry["key"])) if entry["key"] else 0,
                        }
                    )
        # 也检查script_content中的KEY_CAPTURE标记
        script_output = hook_results.get("script_output", "")
        if isinstance(script_output, str):
            for m in re.finditer(r"\[KEY_CAPTURE\]\s*({.*?})", script_output):
                try:
                    import json as _json

                    kdata = _json.loads(m.group(1))
                    if kdata.get("key"):
                        keys.append(
                            {
                                "hex": kdata["key"],
                                "algorithm": kdata.get("algo", "unknown"),
                                "source": kdata.get("source", "frida_capture"),
                                "length": len(bytes.fromhex(kdata["key"])) if kdata["key"] else 0,
                            }
                        )
                except Exception:
                    pass
        return keys

    def _extract_storage_keys(self, storage_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """从SharedPreferences等存储中提取密钥。"""
        keys = []
        key_indicators = ["key", "secret", "token", "password", "aes", "encrypt", "cipher", "iv"]
        for name, value in storage_data.items():
            name_lower = name.lower()
            if any(ind in name_lower for ind in key_indicators):
                val_str = str(value)
                # hex字符串检测
                if all(c in "0123456789abcdefABCDEF" for c in val_str) and len(val_str) in {
                    32,
                    48,
                    64,
                    16,
                }:
                    keys.append(
                        {
                            "hex": val_str.lower(),
                            "name": name,
                            "source": "shared_prefs",
                        }
                    )
                # Base64检测
                elif len(val_str) >= 16:
                    try:
                        import base64

                        decoded = base64.b64decode(val_str)
                        if len(decoded) in self.KEY_LENGTHS:
                            keys.append(
                                {
                                    "hex": decoded.hex(),
                                    "name": name,
                                    "source": "shared_prefs_b64",
                                }
                            )
                    except Exception:
                        pass
        return keys

    def _verify_keys(
        self,
        key_chain: List[Dict[str, Any]],
        samples: List[bytes],
    ) -> tuple:
        """用pycryptodome验证密钥有效性。"""
        verified = {}
        decrypted = []
        try:
            from Crypto.Cipher import AES, DES, DES3  # nosec B413
        except ImportError:
            logger.warning("[FP-004] pycryptodome not available, skip verification")
            return verified, decrypted

        for kinfo in key_chain:
            key_hex = kinfo.get("key_hex", "")
            if not key_hex:
                continue
            try:
                key_bytes = bytes.fromhex(key_hex)
            except ValueError:
                continue

            for sample in samples[:10]:
                for mode_name, mode in [("ECB", None), ("CBC", "cbc")]:
                    try:
                        if len(key_bytes) in {16, 24, 32}:
                            if mode_name == "ECB":
                                cipher = AES.new(key_bytes, AES.MODE_ECB)
                            else:
                                iv = sample[:16] if len(sample) > 16 else b"\x00" * 16
                                cipher = AES.new(key_bytes, AES.MODE_CBC, iv=iv)
                                sample = sample[16:]
                            if len(sample) % 16 != 0:
                                continue
                            plaintext = cipher.decrypt(sample)
                            # 检查解密结果是否有意义(ASCII可打印 > 70%)
                            printable = sum(1 for b in plaintext if 32 <= b <= 126)
                            if printable / max(len(plaintext), 1) > 0.7:
                                verified[key_hex] = {
                                    "algorithm": "AES",
                                    "mode": mode_name,
                                    "key_length": len(key_bytes) * 8,
                                    "verified": True,
                                    "sample_preview": plaintext[:64].decode(
                                        "ascii", errors="replace"
                                    ),
                                }
                                decrypted.append(
                                    {
                                        "key_hex": key_hex,
                                        "mode": mode_name,
                                        "plaintext_preview": plaintext[:100].decode(
                                            "ascii", errors="replace"
                                        ),
                                        "plaintext_length": len(plaintext),
                                    }
                                )
                    except Exception:
                        continue
        return verified, decrypted

    @staticmethod
    def _shannon_entropy(data: bytes) -> float:
        """计算Shannon熵。"""
        if not data:
            return 0.0
        freq = {}
        for b in data:
            freq[b] = freq.get(b, 0) + 1
        length = len(data)
        entropy = 0.0
        for count in freq.values():
            p = count / length
            if p > 0:
                entropy -= p * math.log2(p)
        return entropy


class TraceCryptoKeyChainInput(BaseModel):
    """trace_crypto_key_chain输入schema。"""

    so_paths: List[str] = Field(
        default_factory=list,
        description="Native SO文件路径列表(用于.rodata密钥扫描)。",
    )
    workspace_path: str = Field(
        default="",
        description="工作空间路径(自动搜索SO文件)。",
    )
    encrypted_samples_hex: List[str] = Field(
        default_factory=list,
        description="加密样本(hex编码,用于密钥验证)。",
    )


@tool("trace_crypto_key_chain", args_schema=TraceCryptoKeyChainInput)
@standardize_tool_output
def trace_crypto_key_chain(
    so_paths: List[str] = None,
    workspace_path: str = "",
    encrypted_samples_hex: List[str] = None,
) -> Dict[str, Any]:
    """FP-004: 加密密钥派生链追踪 — Native→API→Storage三层密钥发现+验证。

    流程:
    1. rabin2 -z扫描.rodata高熵字符串(Native层密钥)
    2. 从hook_crypto_runtime Frida结果提取运行时密钥(API层)
    3. 从SharedPreferences提取存储层密钥
    4. pycryptodome验证密钥有效性(AES ECB/CBC)

    最佳使用时机: 在hook_crypto_runtime和analyze_encryption之后。
    """
    try:
        so_paths = so_paths or []
        encrypted_samples_hex = encrypted_samples_hex or []

        # 自动搜索SO文件
        if not so_paths and workspace_path:
            import glob as _glob

            so_paths = _glob.glob(os.path.join(workspace_path, "**", "*.so"), recursive=True)[:20]
        if not so_paths:
            _ws = ArtifactRegistry.find("init_workspace")
            if isinstance(_ws, dict) and _ws.get("workspace_path"):
                import glob as _glob

                so_paths = _glob.glob(
                    os.path.join(_ws["workspace_path"], "**", "*.so"), recursive=True
                )[:20]

        # 解码加密样本
        samples = []
        for hex_str in encrypted_samples_hex[:10]:
            try:
                samples.append(bytes.fromhex(hex_str))
            except ValueError:
                pass

        # 从ArtifactRegistry获取已提取的加密样本
        enc_data = ArtifactRegistry.find("analyze_encryption")
        if isinstance(enc_data, dict):
            enc_strings = enc_data.get("encrypted_strings", [])
            for es in enc_strings[:10]:
                if isinstance(es, str):
                    try:
                        samples.append(bytes.fromhex(es))
                    except ValueError:
                        pass

        ws_data = ArtifactRegistry.find_data("init_workspace")
        tracer = CryptoKeyChainTracer(
            target_package=ws_data.get("package_name", "") if isinstance(ws_data, dict) else "",
        )
        result = tracer.trace(
            so_paths=so_paths,
            encrypted_samples=samples if samples else None,
        )

        # 注册到ArtifactRegistry
        if result.get("success"):
            ArtifactRegistry.register("crypto_key_chain", result)

        return result

    except Exception as e:
        logger.error("trace_crypto_key_chain failed: %s", e, exc_info=True)
        return {"success": False, "error": str(e)}


# =============================================================================
# FP-008: 11类Frida Hook模板库 + 增强Hook目标发现 (CIC Phase3)
# =============================================================================

FRIDA_HOOK_TEMPLATES = {
    "crypto": """'use strict';
Java.perform(function() {
    var Cipher = Java.use('javax.crypto.Cipher');
    Cipher.init.overload('int', 'java.security.Key').implementation = function(mode, key) {
        var algo = this.getAlgorithm();
        var keyBytes = key.getEncoded();
        send({type:'crypto', op: mode===1?'encrypt':'decrypt', algo: algo, key: Array.from(keyBytes)});
        return this.init(mode, key);
    };
    var SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
    SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function(keyBytes, algo) {
        send({type:'secret_key', algo: algo, key: Array.from(keyBytes)});
        return this.$init(keyBytes, algo);
    };
});""",
    "url": """'use strict';
Java.perform(function() {
    var URL = Java.use('java.net.URL');
    URL.$init.overload('java.lang.String').implementation = function(url) {
        send({type:'url', url: url});
        return this.$init(url);
    };
    try {
        var HttpURLConn = Java.use('java.net.HttpURLConnection');
        HttpURLConn.connect.implementation = function() {
            send({type:'http_connect', url: this.getURL().toString()});
            return this.connect();
        };
    } catch(e) {}
});""",
    "okhttp": """'use strict';
Java.perform(function() {
    try {
        var RealCall = Java.use('okhttp3.RealCall');
        RealCall.execute.implementation = function() {
            var req = this.request();
            send({type:'okhttp', url: req.url().toString(), method: req.method()});
            return this.execute();
        };
    } catch(e) { send({type:'info', msg:'okhttp3 not found'}); }
    try {
        var RealCall2 = Java.use('okhttp3.internal.connection.RealCall');
        RealCall2.execute.implementation = function() {
            var req = this.request();
            send({type:'okhttp_internal', url: req.url().toString()});
            return this.execute();
        };
    } catch(e) {}
});""",
    "websocket": """'use strict';
Java.perform(function() {
    try {
        var WS = Java.use('okhttp3.internal.ws.RealWebSocket');
        WS.send.overload('java.lang.String').implementation = function(text) {
            send({type:'ws_send', data: text.substring(0, 500)});
            return this.send(text);
        };
        WS.onReadMessage.implementation = function(text) {
            send({type:'ws_recv', data: text.substring(0, 500)});
            return this.onReadMessage(text);
        };
    } catch(e) { send({type:'info', msg:'websocket hook failed: ' + e}); }
});""",
    "shared_prefs": """'use strict';
Java.perform(function() {
    var SPEditor = Java.use('android.app.SharedPreferencesImpl$EditorImpl');
    SPEditor.putString.implementation = function(key, value) {
        send({type:'sp_put', key: key, value: value ? value.substring(0, 200) : 'null'});
        return this.putString(key, value);
    };
    SPEditor.commit.implementation = function() {
        send({type:'sp_commit'});
        return this.commit();
    };
    var SP = Java.use('android.app.SharedPreferencesImpl');
    SP.getString.implementation = function(key, defVal) {
        var val = this.getString(key, defVal);
        send({type:'sp_get', key: key, value: val ? val.substring(0, 200) : 'null'});
        return val;
    };
});""",
    "string_decrypt": """'use strict';
Java.perform(function() {
    // Hook常见字符串解密模式: Base64 decode + new String(byte[])
    var StringClass = Java.use('java.lang.String');
    StringClass.$init.overload('[B', 'java.lang.String').implementation = function(bytes, charset) {
        var result = this.$init(bytes, charset);
        if (bytes.length > 4 && bytes.length < 500) {
            send({type:'string_decrypt', charset: charset, length: bytes.length, value: result.substring(0, 200)});
        }
        return result;
    };
});""",
    "so_load": """'use strict';
Java.perform(function() {
    var System = Java.use('java.lang.System');
    System.loadLibrary.implementation = function(lib) {
        send({type:'so_load', lib: lib, method: 'loadLibrary'});
        return this.loadLibrary(lib);
    };
    System.load.implementation = function(path) {
        send({type:'so_load', path: path, method: 'load'});
        return this.load(path);
    };
});""",
    "exec": """'use strict';
Java.perform(function() {
    var Runtime = Java.use('java.lang.Runtime');
    Runtime.exec.overload('java.lang.String').implementation = function(cmd) {
        send({type:'exec', cmd: cmd});
        return this.exec(cmd);
    };
    Runtime.exec.overload('[Ljava.lang.String;').implementation = function(cmdArr) {
        send({type:'exec', cmd: Array.from(cmdArr).join(' ')});
        return this.exec(cmdArr);
    };
    try {
        var PB = Java.use('java.lang.ProcessBuilder');
        PB.start.implementation = function() {
            send({type:'process_builder', cmd: this.command().toString()});
            return this.start();
        };
    } catch(e) {}
});""",
    "socket": """'use strict';
Java.perform(function() {
    var Socket = Java.use('java.net.Socket');
    Socket.$init.overload('java.lang.String', 'int').implementation = function(host, port) {
        send({type:'socket', host: host, port: port});
        return this.$init(host, port);
    };
    try {
        var SSLSocket = Java.use('javax.net.ssl.SSLSocket');
        SSLSocket.startHandshake.implementation = function() {
            var session = this.getSession();
            send({type:'ssl_handshake', peer: session.getPeerHost(), port: session.getPeerPort()});
            return this.startHandshake();
        };
    } catch(e) {}
});""",
    "base64": """'use strict';
Java.perform(function() {
    var Base64 = Java.use('android.util.Base64');
    Base64.decode.overload('[B', 'int').implementation = function(input, flags) {
        var result = this.decode(input, flags);
        if (result.length > 8 && result.length < 1000) {
            send({type:'base64_decode', input_len: input.length, output_len: result.length});
        }
        return result;
    };
    Base64.encodeToString.overload('[B', 'int').implementation = function(input, flags) {
        var result = this.encodeToString(input, flags);
        send({type:'base64_encode', input_len: input.length, output: result.substring(0, 100)});
        return result;
    };
});""",
    "class_enum": """'use strict';
Java.perform(function() {
    var classes = [];
    Java.enumerateLoadedClasses({
        onMatch: function(name) {
            // 过滤系统类,只关注应用类
            if (!name.startsWith('java.') && !name.startsWith('android.') &&
                !name.startsWith('kotlin.') && !name.startsWith('androidx.') &&
                !name.startsWith('com.google.') && !name.startsWith('dalvik.')) {
                classes.push(name);
            }
        },
        onComplete: function() {
            send({type:'class_enum', total: classes.length, classes: classes.slice(0, 500)});
        }
    });
});""",
}


def _select_hook_templates(
    static_flags: Dict[str, Any] = None,
    hook_categories: List[str] = None,
) -> str:
    """根据静态分析标志或指定类别组合Frida Hook脚本。"""
    static_flags = static_flags or {}
    selected = []

    if hook_categories:
        # 明确指定类别
        for cat in hook_categories:
            if cat in FRIDA_HOOK_TEMPLATES:
                selected.append(f"// === {cat.upper()} HOOKS ===")
                selected.append(FRIDA_HOOK_TEMPLATES[cat])
    else:
        # 基础: 总是包含
        for base in ["crypto", "url"]:
            selected.append(f"// === {base.upper()} HOOKS ===")
            selected.append(FRIDA_HOOK_TEMPLATES[base])

        # 按静态分析特征按需添加
        feature_map = {
            "has_okhttp": "okhttp",
            "has_websocket": "websocket",
            "has_shared_prefs": "shared_prefs",
            "has_string_encryption": "string_decrypt",
            "has_native_lib": "so_load",
            "has_shell_exec": "exec",
            "has_socket": "socket",
            "has_base64": "base64",
        }
        for flag, cat in feature_map.items():
            if static_flags.get(flag, False):
                selected.append(f"// === {cat.upper()} HOOKS ===")
                selected.append(FRIDA_HOOK_TEMPLATES[cat])

        # 恶意软件分析: 总是包含class_enum
        if static_flags.get("is_malware", False) or static_flags.get("is_rat", False):
            selected.append("// === CLASS ENUMERATION ===")
            selected.append(FRIDA_HOOK_TEMPLATES["class_enum"])

    header = (
        "'use strict';\n// FP-008: Multi-Category Frida Hook Script\n// Categories: "
        + str(len(selected) // 2)
        + "\n"
    )
    return header + "\n\n".join(selected)


class EnhancedFridaHookInput(BaseModel):
    """enhanced_frida_hooks输入schema。"""

    hook_categories: List[str] = Field(
        default_factory=list,
        description="Hook类别列表。可选: crypto/url/okhttp/websocket/shared_prefs/string_decrypt/so_load/exec/socket/base64/class_enum。留空=自动选择。",
    )
    static_analysis_flags: Dict[str, Any] = Field(
        default_factory=dict,
        description="静态分析标志(has_okhttp/has_websocket/has_native_lib等),用于智能Hook选择。",
    )
    target_package: str = Field(
        default="",
        description="目标包名(用于Frida脚本注入)。",
    )
    include_all: bool = Field(
        default=False,
        description="是否包含全部11类Hook(全量扫描模式)。",
    )


@tool("enhanced_frida_hooks", args_schema=EnhancedFridaHookInput)
@standardize_tool_output
def enhanced_frida_hooks(
    hook_categories: List[str] = None,
    static_analysis_flags: Dict[str, Any] = None,
    target_package: str = "",
    include_all: bool = False,
) -> Dict[str, Any]:
    """FP-008: 11类Frida Hook模板生成 — 根据静态分析特征智能选择Hook类别。

    11类Hook:
    1. crypto — javax.crypto.Cipher + SecretKeySpec
    2. url — java.net.URL + HttpURLConnection
    3. okhttp — okhttp3.RealCall
    4. websocket — RealWebSocket send/recv
    5. shared_prefs — SharedPreferences读写
    6. string_decrypt — String(byte[], charset)解密
    7. so_load — System.loadLibrary/load
    8. exec — Runtime.exec + ProcessBuilder
    9. socket — Socket连接 + SSL握手
    10. base64 — Base64编解码
    11. class_enum — 枚举所有已加载类(RAT类发现)

    最佳使用时机: 在静态分析完成后,execute_frida_dynamic之前。
    """
    try:
        hook_categories = hook_categories or []
        static_analysis_flags = static_analysis_flags or {}

        if include_all:
            hook_categories = list(FRIDA_HOOK_TEMPLATES.keys())

        # 自动从ArtifactRegistry获取静态分析结果
        if not static_analysis_flags:
            for reg_name in ["analyze_manifest", "scan_permissions", "decompile_apk"]:
                reg_data = ArtifactRegistry.find(reg_name)
                if isinstance(reg_data, dict):
                    # 推断特征标志
                    perms = reg_data.get("permissions", [])
                    if isinstance(perms, list):
                        perm_str = " ".join(str(p) for p in perms).lower()
                        if "internet" in perm_str:
                            static_analysis_flags["has_socket"] = True
                    libs = reg_data.get("native_libs", reg_data.get("so_files", []))
                    if libs:
                        static_analysis_flags["has_native_lib"] = True

        # 生成组合脚本
        script = _select_hook_templates(
            static_flags=static_analysis_flags,
            hook_categories=hook_categories if hook_categories else None,
        )

        categories_used = (
            hook_categories
            if hook_categories
            else [
                cat
                for cat in ["crypto", "url"]
                + [
                    v
                    for k, v in {
                        "has_okhttp": "okhttp",
                        "has_websocket": "websocket",
                        "has_shared_prefs": "shared_prefs",
                        "has_string_encryption": "string_decrypt",
                        "has_native_lib": "so_load",
                        "has_shell_exec": "exec",
                        "has_socket": "socket",
                        "has_base64": "base64",
                    }.items()
                    if static_analysis_flags.get(k)
                ]
            ]
        )

        result = {
            "success": True,
            "script": script,
            "script_length": len(script),
            "categories": categories_used,
            "category_count": len(categories_used),
            "available_templates": list(FRIDA_HOOK_TEMPLATES.keys()),
            "total_templates": len(FRIDA_HOOK_TEMPLATES),
            "target_package": target_package,
        }

        # 注册到ArtifactRegistry
        ArtifactRegistry.register("enhanced_frida_hooks", result)

        return result
    except Exception as e:
        return {"success": False, "error": f"enhanced_frida_hooks: {str(e)[:300]}"}


# =============================================================================
# Phase5-A: AutoCryptoDecryptor — 实际执行加密数据解密 (Amplify CIC共识)
# =============================================================================

_HAS_PYCRYPTODOME = False
try:
    from Crypto.Cipher import AES as _AES  # nosec B413
    from Crypto.Cipher import ARC4 as _ARC4  # nosec B413
    from Crypto.Cipher import DES as _DES  # nosec B413
    from Crypto.Util.Padding import unpad as _unpad  # nosec B413

    _HAS_PYCRYPTODOME = True
except ImportError:
    pass


class AutoCryptoDecryptor:
    """
    实际执行加密数据解密 — AES-ECB/CBC/GCM + DES-ECB/CBC + RC4 + XOR.

    数据源: ArtifactRegistry的trace_crypto_key_chain / hook_crypto_runtime
    技术: pycryptodome (AES/DES/ARC4) + 自动padding检测 + 多密钥尝试
    降级: pycryptodome不可用 → XOR-only模式
    """

    # 支持的算法
    SUPPORTED_ALGOS = {
        "AES",
        "DES",
        "RC4",
        "XOR",
        "AES-ECB",
        "AES-CBC",
        "AES-GCM",
        "DES-ECB",
        "DES-CBC",
    }

    def __init__(self) -> None:
        self._results = []

    def decrypt(
        self,
        ciphertext: bytes,
        key: bytes,
        algorithm: str = "AES",
        mode: str = "ECB",
        iv: bytes = None,
        try_all_modes: bool = False,
    ) -> Dict[str, Any]:
        """
        执行单次解密尝试。

        Args:
            ciphertext: 密文字节
            key: 密钥字节
            algorithm: AES/DES/RC4/XOR
            mode: ECB/CBC/GCM (AES/DES)
            iv: 初始向量 (CBC/GCM需要)
            try_all_modes: True时自动尝试所有模式

        Returns:
            {"success": bool, "plaintext": bytes, "decoded_text": str,
             "algorithm_used": str, "confidence": float, "error": str}
        """
        if try_all_modes and algorithm in ("AES", "DES"):
            return self._try_all_modes(ciphertext, key, algorithm, iv)

        algo_upper = algorithm.upper().replace("-", "")
        if "AES" in algo_upper:
            return self._decrypt_aes(ciphertext, key, mode, iv)
        if "DES" in algo_upper:
            return self._decrypt_des(ciphertext, key, mode, iv)
        if "RC4" in algo_upper or "ARC4" in algo_upper:
            return self._decrypt_rc4(ciphertext, key)
        if "XOR" in algo_upper:
            return self._decrypt_xor(ciphertext, key)
        return {"success": False, "error": f"Unsupported algorithm: {algorithm}"}

    def batch_decrypt(
        self,
        ciphertexts: List[Dict[str, Any]],
        keys: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        批量解密: 对每个密文尝试所有可用密钥。

        Args:
            ciphertexts: [{"data": bytes/hex/b64, "algorithm_hint": str, "source": str}]
            keys: [{"key_hex": str, "algorithm": str, "source": str}]

        Returns:
            {"total": int, "decrypted": int, "results": [...], "failed": [...]}
        """
        results = []
        failed = []

        for ct_info in ciphertexts[:50]:  # 限制50个密文
            ct_data = self._parse_data(ct_info.get("data", b""))
            if not ct_data:
                failed.append({"source": ct_info.get("source", ""), "error": "empty ciphertext"})
                continue

            algo_hint = (ct_info.get("algorithm_hint") or "AES").upper()
            decrypted = False

            for key_info in keys:
                key_bytes = self._parse_key(key_info.get("key_hex", ""))
                if not key_bytes:
                    continue

                algo = key_info.get("algorithm", algo_hint).upper()
                result = self.decrypt(ct_data, key_bytes, algo, try_all_modes=True)

                if result.get("success"):
                    result["ciphertext_source"] = ct_info.get("source", "")
                    result["key_source"] = key_info.get("source", "")
                    results.append(result)
                    decrypted = True
                    break

            if not decrypted:
                failed.append(
                    {
                        "source": ct_info.get("source", ""),
                        "size": len(ct_data),
                        "error": "no matching key found",
                    }
                )

        return {
            "total": len(ciphertexts[:50]),
            "decrypted": len(results),
            "failed_count": len(failed),
            "results": results[:20],
            "failed": failed[:10],
        }

    def decrypt_from_registry(self) -> Dict[str, Any]:
        """
        从ArtifactRegistry自动收集密钥+密文 → 批量解密。

        收集源:
        - trace_crypto_key_chain: 3层密钥链
        - hook_crypto_runtime: Frida捕获的crypto调用
        - decrypt_obfuscated_strings: 检测到的加密字符串
        """
        # 收集密钥
        keys = []
        key_chain = ArtifactRegistry.find("trace_crypto_key_chain") or {}
        if isinstance(key_chain, dict):
            for k in key_chain.get("keys", key_chain.get("verified_keys", [])):
                if isinstance(k, dict) and k.get("key_hex"):
                    keys.append(k)

        rt_hooks = ArtifactRegistry.find("hook_crypto_runtime") or {}
        if isinstance(rt_hooks, dict):
            for call in rt_hooks.get("crypto_calls", rt_hooks.get("hooks", [])):
                if isinstance(call, dict) and (call.get("key_hex") or call.get("key")):
                    keys.append(
                        {
                            "key_hex": call.get("key_hex") or call.get("key", ""),
                            "algorithm": call.get("algorithm", "AES"),
                            "source": "frida_hook",
                        }
                    )

        # 收集密文
        ciphertexts = []
        if isinstance(rt_hooks, dict):
            for call in rt_hooks.get("crypto_calls", []):
                if isinstance(call, dict):
                    ct = (
                        call.get("output_hex")
                        or call.get("ciphertext_hex")
                        or call.get("input_hex")
                    )
                    if ct:
                        ciphertexts.append(
                            {
                                "data": ct,
                                "algorithm_hint": call.get("algorithm", "AES"),
                                "source": call.get("method", "frida_capture"),
                            }
                        )

        obf_strings = ArtifactRegistry.find("decrypt_obfuscated_strings") or {}
        if isinstance(obf_strings, dict):
            for candidate in obf_strings.get("encrypted_candidates", [])[:20]:
                if isinstance(candidate, dict) and candidate.get("value"):
                    ciphertexts.append(
                        {
                            "data": candidate["value"],
                            "algorithm_hint": candidate.get("cipher_type", "AES"),
                            "source": "obfuscated_string",
                        }
                    )

        if not keys:
            return {
                "success": False,
                "error": "No keys found in ArtifactRegistry",
                "recommendation": "Run trace_crypto_key_chain or hook_crypto_runtime first",
            }
        if not ciphertexts:
            return {
                "success": False,
                "error": "No ciphertexts found in ArtifactRegistry",
                "keys_available": len(keys),
            }

        result = self.batch_decrypt(ciphertexts, keys)
        result["keys_collected"] = len(keys)
        result["ciphertexts_collected"] = len(ciphertexts)
        return result

    # ---- 内部解密方法 ----

    def _decrypt_aes(self, ct: bytes, key: bytes, mode: str, iv: bytes) -> Dict[str, Any]:
        if not _HAS_PYCRYPTODOME:
            return {"success": False, "error": "pycryptodome not installed"}

        # 密钥长度修正
        key = self._fix_key_length(key, [16, 24, 32])
        if not key:
            return {"success": False, "error": "Invalid AES key length"}

        mode_upper = mode.upper()
        try:
            if mode_upper == "ECB":
                cipher = _AES.new(key, _AES.MODE_ECB)
                pt = cipher.decrypt(ct)
                pt = self._try_unpad(pt)
            elif mode_upper == "CBC":
                use_iv = iv or ct[:16]
                actual_ct = ct if iv else ct[16:]
                if len(use_iv) < 16:
                    use_iv = use_iv.ljust(16, b"\x00")
                cipher = _AES.new(key, _AES.MODE_CBC, iv=use_iv[:16])
                pt = cipher.decrypt(actual_ct)
                pt = self._try_unpad(pt)
            elif mode_upper == "GCM":
                # GCM: nonce(12) + ciphertext + tag(16)
                if len(ct) < 28:
                    return {"success": False, "error": "Ciphertext too short for AES-GCM"}
                nonce = iv or ct[:12]
                tag = ct[-16:]
                actual_ct = ct[12:-16] if not iv else ct[:-16]
                cipher = _AES.new(key, _AES.MODE_GCM, nonce=nonce[:12])
                pt = cipher.decrypt_and_verify(actual_ct, tag)
            else:
                return {"success": False, "error": f"Unsupported AES mode: {mode}"}

            confidence = self._assess_plaintext_confidence(pt)
            return {
                "success": confidence > 0.3,
                "plaintext": pt,
                "plaintext_hex": pt.hex(),
                "decoded_text": pt.decode("utf-8", errors="replace"),
                "algorithm_used": f"AES-{mode_upper}",
                "confidence": confidence,
            }
        except Exception as e:
            return {"success": False, "error": f"AES-{mode_upper}: {str(e)[:200]}"}

    def _decrypt_des(self, ct: bytes, key: bytes, mode: str, iv: bytes) -> Dict[str, Any]:
        if not _HAS_PYCRYPTODOME:
            return {"success": False, "error": "pycryptodome not installed"}

        key = self._fix_key_length(key, [8])
        if not key:
            return {"success": False, "error": "Invalid DES key length (need 8)"}

        try:
            if mode.upper() == "ECB":
                cipher = _DES.new(key, _DES.MODE_ECB)  # noqa: S304 — detection tool analyzing insecure crypto  # nosec B304
            else:
                use_iv = (iv or ct[:8])[:8]
                ct = ct if iv else ct[8:]
                cipher = _DES.new(key, _DES.MODE_CBC, iv=use_iv)  # noqa: S304 — detection tool  # nosec B304

            pt = cipher.decrypt(ct)
            pt = self._try_unpad(pt)
            confidence = self._assess_plaintext_confidence(pt)
            return {
                "success": confidence > 0.3,
                "plaintext": pt,
                "plaintext_hex": pt.hex(),
                "decoded_text": pt.decode("utf-8", errors="replace"),
                "algorithm_used": f"DES-{mode.upper()}",
                "confidence": confidence,
            }
        except Exception as e:
            return {"success": False, "error": f"DES: {str(e)[:200]}"}

    @staticmethod
    def _rc4_pure_python(key: bytes, data: bytes) -> bytes:
        """Pure Python RC4 (KSA + PRGA) — fallback when pycryptodome ARC4 fails."""
        S = list(range(256))
        j = 0
        for i in range(256):
            j = (j + S[i] + key[i % len(key)]) % 256
            S[i], S[j] = S[j], S[i]
        i = j = 0
        result = bytearray(len(data))
        for idx, byte in enumerate(data):
            i = (i + 1) % 256
            j = (j + S[i]) % 256
            S[i], S[j] = S[j], S[i]
            result[idx] = byte ^ S[(S[i] + S[j]) % 256]
        return bytes(result)

    def _decrypt_rc4(self, ct: bytes, key: bytes) -> Dict[str, Any]:
        if _HAS_PYCRYPTODOME:
            try:
                cipher = _ARC4.new(key)  # nosec B304
                pt = cipher.decrypt(ct)
                confidence = self._assess_plaintext_confidence(pt)
                return {
                    "success": confidence > 0.3,
                    "plaintext": pt,
                    "plaintext_hex": pt.hex(),
                    "decoded_text": pt.decode("utf-8", errors="replace"),
                    "algorithm_used": "RC4",
                    "confidence": confidence,
                }
            except Exception:
                pass  # fallback to pure Python
        try:
            pt = self._rc4_pure_python(key, ct)
            confidence = self._assess_plaintext_confidence(pt)
            return {
                "success": confidence > 0.3,
                "plaintext": pt,
                "plaintext_hex": pt.hex(),
                "decoded_text": pt.decode("utf-8", errors="replace"),
                "algorithm_used": "RC4",
                "confidence": confidence,
            }
        except Exception as e:
            return {"success": False, "error": f"RC4: {str(e)[:200]}"}

    def _decrypt_xor(self, ct: bytes, key: bytes) -> Dict[str, Any]:
        if not key:
            return {"success": False, "error": "Empty XOR key"}
        klen = len(key)
        pt = bytes(ct[i] ^ key[i % klen] for i in range(len(ct)))
        confidence = self._assess_plaintext_confidence(pt)
        return {
            "success": confidence > 0.3,
            "plaintext": pt,
            "plaintext_hex": pt.hex(),
            "decoded_text": pt.decode("utf-8", errors="replace"),
            "algorithm_used": "XOR",
            "confidence": confidence,
        }

    def _try_all_modes(self, ct: bytes, key: bytes, algo: str, iv: bytes) -> Dict[str, Any]:
        """尝试所有模式,返回置信度最高的结果。"""
        best = {"success": False, "confidence": 0.0, "error": "all modes failed"}
        modes = ["ECB", "CBC", "GCM"] if algo == "AES" else ["ECB", "CBC"]
        for m in modes:
            r = self.decrypt(ct, key, algo, m, iv)
            if r.get("success") and r.get("confidence", 0) > best.get("confidence", 0):
                best = r
        return best

    # ---- 辅助方法 ----

    @staticmethod
    def _fix_key_length(key: bytes, valid_lengths: List[int]) -> Optional[bytes]:
        if len(key) in valid_lengths:
            return key
        for vl in sorted(valid_lengths):
            if len(key) >= vl:
                return key[:vl]
        return None

    @staticmethod
    def _try_unpad(data: bytes) -> bytes:
        if not data:
            return data
        # PKCS7 unpad
        pad_len = data[-1]
        if 0 < pad_len <= 16 and all(b == pad_len for b in data[-pad_len:]):
            return data[:-pad_len]
        return data

    @staticmethod
    def _assess_plaintext_confidence(pt: bytes) -> float:
        """评估明文质量(0-1): 可打印比例 + JSON/XML特征 + 低熵。"""
        if not pt:
            return 0.0
        printable = sum(1 for b in pt if 32 <= b <= 126 or b in (9, 10, 13))
        ratio = printable / len(pt)
        bonus = 0.0
        text = pt.decode("utf-8", errors="ignore")
        if text.strip().startswith(("{", "[", "<", "http")):
            bonus += 0.2
        if any(kw in text.lower() for kw in ("password", "token", "key", "device", "android")):
            bonus += 0.1
        return min(ratio + bonus, 1.0)

    @staticmethod
    def _parse_data(data: Any) -> Optional[bytes]:
        if isinstance(data, bytes):
            return data
        if isinstance(data, str):
            # Try hex
            try:
                return bytes.fromhex(data.replace(" ", ""))
            except ValueError:
                pass
            # Try base64
            try:
                import base64

                return base64.b64decode(data)
            except Exception:
                pass
            return data.encode("utf-8")
        return None

    @staticmethod
    def _parse_key(key_str: str) -> Optional[bytes]:
        if not key_str:
            return None
        try:
            return bytes.fromhex(key_str.replace(" ", ""))
        except ValueError:
            return key_str.encode("utf-8")


class AutoCryptoDecryptInput(BaseModel):
    ciphertext: str = Field(default="", description="Ciphertext (hex or base64)")
    key_hex: str = Field(default="", description="Key (hex). Empty=auto from ArtifactRegistry")
    algorithm: str = Field(default="AES", description="AES/DES/RC4/XOR")
    mode: str = Field(default="ECB", description="ECB/CBC/GCM")
    iv_hex: str = Field(default="", description="IV (hex, optional)")
    auto_registry: bool = Field(default=True, description="True=auto collect from ArtifactRegistry")


@tool("auto_crypto_decrypt", args_schema=AutoCryptoDecryptInput)
@standardize_tool_output
def auto_crypto_decrypt(
    ciphertext: str = "",
    key_hex: str = "",
    algorithm: str = "AES",
    mode: str = "ECB",
    iv_hex: str = "",
    auto_registry: bool = True,
) -> Dict[str, Any]:
    """
    实际执行加密数据解密 — AES/DES/RC4/XOR + 自动密钥收集 (Phase5-A).

    两种模式:
    1. auto_registry=True (默认): 从ArtifactRegistry自动收集所有密钥+密文 → 批量解密
    2. 手动: 提供ciphertext + key_hex → 单次解密

    前置工具: trace_crypto_key_chain, hook_crypto_runtime
    """
    start = time.time()
    decryptor = AutoCryptoDecryptor()

    if auto_registry and not ciphertext:
        # 自动模式
        result = decryptor.decrypt_from_registry()
    elif ciphertext and key_hex:
        # 手动模式
        ct = decryptor._parse_data(ciphertext)
        key = decryptor._parse_key(key_hex)
        iv = decryptor._parse_key(iv_hex) if iv_hex else None
        result = decryptor.decrypt(ct, key, algorithm, mode, iv)
        # 移除不可序列化的bytes
        if "plaintext" in result and isinstance(result.get("plaintext"), bytes):
            result.pop("plaintext")
    elif auto_registry:
        result = decryptor.decrypt_from_registry()
    else:
        result = {"success": False, "error": "Provide ciphertext+key_hex or set auto_registry=True"}

    # 清理bytes类型
    if isinstance(result.get("results"), list):
        for r in result["results"]:
            r.pop("plaintext", None)

    result["elapsed_sec"] = round(time.time() - start, 2)
    result["pycryptodome_available"] = _HAS_PYCRYPTODOME
    ArtifactRegistry.register("auto_crypto_decrypt", result)
    return result


# =============================================================================
# FP-002: 360加固专用脱壳链 — stnel spawn + ClassLoader枚举 (CIC Phase2共识)
# =============================================================================

# ClassLoader枚举 + DEX dump Frida脚本 (反360加固)
_CL_ENUM_DEX_DUMP_SCRIPT = """
'use strict';

// FP-002: ClassLoader枚举 + 内存DEX dump
// 适用: 360加固v3/腾讯乐固/梆梆等壳

var DUMP_DIR = '/data/local/tmp/sentinel_dex_dump/';
var dumped = [];

function dumpDex(dexFile, idx) {
    try {
        var begin = dexFile.begin ? dexFile.begin() : null;
        var size = dexFile.size ? dexFile.size() : 0;

        if (!begin || size < 100) {
            var cookie = dexFile.mCookie ? dexFile.mCookie.value : null;
            if (cookie) {
                send({type: 'info', msg: 'Using mCookie path for DEX ' + idx});
            }
            return null;
        }

        var dexBytes = Memory.readByteArray(begin, size);
        if (!dexBytes) return null;

        // 验证DEX magic: dex\n
        var magic = new Uint8Array(dexBytes.slice(0, 4));
        if (magic[0] !== 0x64 || magic[1] !== 0x65 || magic[2] !== 0x78 || magic[3] !== 0x0A) {
            send({type: 'info', msg: 'Skip non-DEX at index ' + idx + ' (bad magic)'});
            return null;
        }

        var outPath = DUMP_DIR + 'dump_' + idx + '.dex';
        var file = new File(outPath, 'wb');
        file.write(dexBytes);
        file.flush();
        file.close();

        dumped.push({path: outPath, size: size, index: idx});
        send({type: 'dex_dumped', path: outPath, size: size, index: idx});
        return outPath;
    } catch (e) {
        send({type: 'error', msg: 'dump failed idx=' + idx + ': ' + e});
        return null;
    }
}

function enumClassLoaders() {
    Java.perform(function() {
        var loaderCount = 0;
        var dexIdx = 0;

        Java.enumerateClassLoaders({
            onMatch: function(loader) {
                loaderCount++;
                try {
                    var pathList = loader.pathList.value;
                    if (!pathList) return;
                    var dexElements = pathList.dexElements.value;
                    if (!dexElements) return;

                    send({type: 'classloader', index: loaderCount,
                          dex_count: dexElements.length,
                          class_name: loader.$className || 'unknown'});

                    for (var i = 0; i < dexElements.length; i++) {
                        try {
                            var element = dexElements[i];
                            var dexFile = element.dexFile.value;
                            if (dexFile) {
                                dumpDex(dexFile, dexIdx);
                                dexIdx++;
                            }
                        } catch (innerE) {
                            send({type: 'info', msg: 'element[' + i + '] skip: ' + innerE});
                        }
                    }
                } catch (e) {
                    // 部分ClassLoader没有pathList(如BootClassLoader)
                }
            },
            onComplete: function() {
                send({type: 'enum_complete',
                      loaders: loaderCount,
                      dumped_count: dumped.length,
                      dumped_files: dumped});
            }
        });
    });
}

// 确保dump目录存在
try {
    if (Process.platform === 'linux') {
        var Runtime = Java.use('java.lang.Runtime');
        var rt = Runtime.getRuntime();
        rt.exec('mkdir -p ' + DUMP_DIR);
    }
} catch(e) {}

// 延迟执行枚举(等待壳完全解密)
setTimeout(enumClassLoaders, 200);
"""


def _stnel_spawn_unpack(
    package_name: str,
    packer_type: str,
    output_dir: str,
    timeout_sec: int = 60,
) -> Dict[str, Any]:
    """
    FP-002: stnel/Frida spawn模式脱壳 — 专用于360加固/腾讯乐固等壳。

    流程:
    1. 通过stnel_global获取USB设备
    2. spawn模式启动目标进程(避免attach被检测)
    3. resume后等待delay_ms(让壳完成解密)
    4. 注入ClassLoader枚举脚本 → dump所有DEX到设备/data/local/tmp/
    5. adb pull到本地output_dir
    6. DexScorer评分识别主DEX

    降级: 设备不可用 → 返回fallback标记, 由调用方执行方案C/D
    """
    import json as json_mod
    import threading
    import time as time_mod

    result = {
        "success": False,
        "method": "stnel_spawn_cl_enum",
        "packer_type": packer_type,
        "dumped_dex_files": [],
        "frida_log": [],
        "classloader_count": 0,
        "error": None,
        "fallback_to": None,
    }

    # 获取壳配置
    route = PACKER_ROUTE_TABLE.get(packer_type, PACKER_ROUTE_TABLE.get("none", {}))
    delay_ms = route.get("delay_ms", 500)

    # Step 1: 获取stnel/frida设备
    try:
        from src.infrastructure.frida.stnel_global import (
            STNEL_AVAILABLE,
            get_frida_module,
            get_usb_device,
            is_stnel_ready,
        )
    except ImportError:
        result["error"] = "stnel_global不可用"
        result["fallback_to"] = "method_c"
        return result

    frida_mod = get_frida_module()
    if frida_mod is None:
        result["error"] = "Frida/stnel模块不可用"
        result["fallback_to"] = "method_c"
        return result

    try:
        device = get_usb_device(timeout=10)
    except Exception as e:
        result["error"] = f"USB设备连接失败: {e}"
        result["fallback_to"] = "method_c"
        return result

    # Step 2: spawn模式启动
    session = None
    script_obj = None
    pid = None
    enum_event = threading.Event()
    dumped_files_device = []

    def _on_message(message: Any, data: Any) -> None:
        if message.get("type") == "send":
            payload = message.get("payload", {})
            if isinstance(payload, dict):
                result["frida_log"].append(payload)
                msg_type = payload.get("type", "")

                if msg_type == "classloader":
                    result["classloader_count"] += 1

                elif msg_type == "dex_dumped":
                    dumped_files_device.append(
                        {
                            "device_path": payload.get("path", ""),
                            "size": payload.get("size", 0),
                            "index": payload.get("index", -1),
                        }
                    )

                elif msg_type == "enum_complete":
                    result["classloader_count"] = payload.get("loaders", 0)
                    enum_event.set()

                elif msg_type == "error":
                    logger.warning("[FP-002] Frida error: %s", payload.get("msg", ""))

    try:
        # spawn (不是attach, 避免360反attach检测)
        pid = device.spawn([package_name])
        session = device.attach(pid)

        # 注入脚本
        script_obj = session.create_script(_CL_ENUM_DEX_DUMP_SCRIPT)
        script_obj.on("message", _on_message)
        script_obj.load()

        # resume进程, 让壳执行
        device.resume(pid)

        # 等待: delay_ms(壳解密) + enum_complete信号
        time_mod.sleep(delay_ms / 1000.0)
        enum_event.wait(timeout=timeout_sec)

        if not enum_event.is_set():
            logger.warning("[FP-002] 枚举超时(%ds), 使用已dump的DEX", timeout_sec)

    except Exception as e:
        error_type = type(e).__name__
        result["error"] = f"{error_type}: {e}"
        if "TimedOut" in error_type or "Transport" in error_type:
            result["fallback_to"] = "method_c"
        elif "NotSupported" in error_type:
            result["fallback_to"] = "method_d"
        else:
            result["fallback_to"] = "method_c"
        return result
    finally:
        try:
            if script_obj:
                script_obj.unload()
        except Exception:
            pass
        try:
            if session:
                session.detach()
        except Exception:
            pass
        try:
            if pid is not None:
                device.kill(pid)
        except Exception:
            pass

    # Step 3: adb pull到本地
    if not dumped_files_device:
        result["error"] = "未dump到任何DEX"
        result["fallback_to"] = "method_c"
        return result

    os.makedirs(output_dir, exist_ok=True)
    local_dex_files = []

    for dex_info in dumped_files_device:
        dev_path = dex_info.get("device_path", "")
        if not dev_path:
            continue
        local_path = os.path.join(output_dir, os.path.basename(dev_path)) if output_dir else None
        try:
            proc = subprocess.run(
                ["adb", "pull", dev_path, local_path],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode == 0 and os.path.isfile(local_path):
                fsize = os.path.getsize(local_path)
                local_dex_files.append(
                    {
                        "file": os.path.basename(local_path),
                        "path": local_path,
                        "size_bytes": fsize,
                        "source": "stnel_spawn_dump",
                        "device_index": dex_info.get("index", -1),
                    }
                )
                subprocess.run(
                    ["adb", "shell", "rm", "-f", dev_path],
                    capture_output=True,
                    timeout=10,
                )
        except Exception as pull_err:
            logger.warning("[FP-002] adb pull failed: %s → %s", dev_path, pull_err)

    result["dumped_dex_files"] = local_dex_files
    result["success"] = len(local_dex_files) > 0

    # Step 4: DexScorer评分
    if local_dex_files:
        try:
            scorer = DexScorer(target_package=package_name, packer_type=packer_type)
            scored = scorer.score_all(local_dex_files)
            result["dex_scoring"] = scored[:5]
            if scored and not scored[0].get("disqualified"):
                result["primary_dex"] = scored[0]
        except Exception as score_err:
            logger.warning("[FP-002] DexScorer failed: %s", score_err)

    return result


# =============================================================================
# 方案D: 智能静态脱壳 — 加壳签名库 + 解密器 (CIC v20)
# =============================================================================

_PACKER_SIGNATURES = [
    {
        "id": "BYTE_ROTATE_5",
        "name": "Byte Rotation (<<5 | >>3)",
        "code_patterns": [
            r"\(\s*read\s*<<\s*5\s*\)\s*\|\s*\(\s*read\s*>>\s*3\s*\)",
            r"<<\s*5.*>>\s*3",
        ],
        "payload_extensions": [r"\.xel4d$", r"\.dex\.enc$"],
        "payload_zip_patterns": [r"\.xel4d", r"xel4d"],
        "decryptor": "byte_rotate",
        "rotate_left": 5,
    },
    {
        "id": "XOR_SINGLE",
        "name": "Single-byte XOR",
        "code_patterns": [
            r"\(byte\)\s*\(\s*\w+\s*\^\s*0x[0-9a-fA-F]+\s*\)",
            r"buf\[i\]\s*\^=",
        ],
        "payload_extensions": [r"\.bin$", r"\.dat$"],
        "payload_zip_patterns": [r"assets/.*\.bin", r"assets/.*\.dat"],
        "decryptor": "xor_single",
        "xor_key_pattern": r"0x([0-9a-fA-F]{2})\b",
    },
    {
        "id": "XOR_MULTI",
        "name": "Multi-byte XOR key array",
        "code_patterns": [
            r"byte\[\]\s+\w+\s*=\s*\{[0-9,\s\-xXa-fA-F]+\}",
            r"\^\s*\w+\[\s*\w+\s*%\s*\w+\.length\s*\]",
        ],
        "payload_extensions": [r"\.bin$", r"\.dat$"],
        "payload_zip_patterns": [r"assets/.*\.bin", r"assets/.*\.dat"],
        "decryptor": "xor_multi",
        "key_extract_pattern": r"byte\[\]\s+\w+\s*=\s*\{([0-9,\s\-xXa-fA-F]+)\}",
    },
]

DEX_MAGIC = b"dex\n"


def _method_d_intelligent_static_unpack(
    apk_path: str,
    output_dir: str,
    logger: Any = None,
) -> Dict[str, Any]:
    """方案D: 智能静态脱壳 — 分析loader代码,检测加密模式,静态解密payload DEX."""
    if logger is None:
        logger = logging.getLogger(__name__)

    result: Dict[str, Any] = {
        "success": False,
        "packer_id": None,
        "packer_name": None,
        "decrypted_dex_paths": [],
        "errors": [],
        "iocs": [],
    }

    # Step 1: 获取loader stub源码 (自解决依赖,不依赖decompile_apk)
    # C2 修复 (2026-10-31): corpus 上限 50MB — 原无界拼接在跨扫描缓存累积时
    # 实测分配 +6.2GB (baseline_v1 ELF 样本)。超限截断并记录。
    _CORPUS_MAX_BYTES = 50 * 1024 * 1024
    source_corpus = ""
    corpus_truncated = False

    # 策略A: 从decompile缓存读取
    cache_dir = os.path.join(tempfile.gettempdir(), "sentinel_decompile_cache")
    if cache_dir and os.path.isdir(cache_dir):
        for root, _, files in os.walk(cache_dir):
            for f in files:
                if f.endswith(".java"):
                    if len(source_corpus) >= _CORPUS_MAX_BYTES:
                        corpus_truncated = True
                        break
                    fpath = os.path.join(root, f)
                    try:
                        fsize = os.path.getsize(fpath)
                        remaining = _CORPUS_MAX_BYTES - len(source_corpus)
                        with open(fpath, encoding="utf-8", errors="ignore") as fh:
                            if fsize > remaining:
                                # 只读剩余预算, 防单文件超限
                                source_corpus += fh.read(remaining) + "\n"
                                corpus_truncated = True
                                break
                            source_corpus += fh.read() + "\n"
                    except Exception:
                        pass
            if corpus_truncated:
                break
    if corpus_truncated:
        result["errors"].append(
            f"source_corpus truncated at {_CORPUS_MAX_BYTES} bytes (cache too large)"
        )

    # 策略B: 缓存为空时,内联jadx反编译APK中的classes.dex
    if not source_corpus:
        logger.info("[Method D] Decompile cache empty, running inline jadx decompilation")
        _jadx_tmp = os.path.join(output_dir, "_jadx_stub") if output_dir else None
        os.makedirs(_jadx_tmp, exist_ok=True)
        try:
            _jadx_bin = shutil.which("jadx")
            if _jadx_bin:
                _jadx_proc = subprocess.run(
                    [
                        _jadx_bin,
                        "-d",
                        _jadx_tmp,
                        "--no-res",
                        "--no-debug-info",
                        "--deobf",
                        apk_path,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if _jadx_proc.returncode == 0 or os.path.isdir(os.path.join(_jadx_tmp, "sources")):
                    for root, _, files in os.walk(_jadx_tmp):
                        for f in files:
                            if f.endswith(".java"):
                                try:
                                    with open(
                                        os.path.join(root, f), encoding="utf-8", errors="ignore"
                                    ) as fh:
                                        source_corpus += fh.read() + "\n"
                                except Exception:
                                    pass
                    logger.info(f"[Method D] Inline jadx: {len(source_corpus)} chars source")
            else:
                logger.warning("[Method D] jadx not found in PATH")
        except Exception as jadx_e:
            logger.warning(f"[Method D] Inline jadx failed: {jadx_e}")

    # 策略C: 即使没有源码,也扫描APK zip entries检测加壳特征
    apk_entries = []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            apk_entries = zf.namelist()
            # 检测小DEX (加壳指标: classes.dex < 50KB)
            for entry in apk_entries:
                if entry == "classes.dex":
                    info = zf.getinfo(entry)
                    if info.file_size < 50000:
                        logger.info(
                            f"[Method D] Small classes.dex detected: {info.file_size} bytes (packing indicator)"
                        )
    except Exception:
        pass

    if not source_corpus and not apk_entries:
        result["errors"].append("No decompiled source and cannot read APK zip")
        return result

    # Step 2: 匹配加壳签名 (源码模式 + APK zip模式双维度)
    matched_packer = None
    best_score = 0
    for sig in _PACKER_SIGNATURES:
        score = 0
        # 源码模式匹配 (权重最高)
        if source_corpus:
            for pat in sig.get("code_patterns", []):
                if re.search(pat, source_corpus, re.IGNORECASE | re.MULTILINE):
                    score += 10
                    logger.debug(f"[Method D] Code pattern matched: {sig['id']} - {pat}")
        # APK zip entry扩展名/路径匹配
        for entry in apk_entries:
            for ext_pat in sig.get("payload_extensions", []):
                if re.search(ext_pat, entry, re.IGNORECASE):
                    score += 5
                    break
            for zip_pat in sig.get("payload_zip_patterns", []):
                if re.search(zip_pat, entry, re.IGNORECASE):
                    score += 5
                    break
        if score > best_score:
            best_score = score
            matched_packer = sig

    if not matched_packer or best_score == 0:
        result["errors"].append("No packer code pattern matched in loader source")
        return result

    result["packer_id"] = matched_packer["id"]
    result["packer_name"] = matched_packer["name"]
    logger.info(f"[Method D] Packer detected: {matched_packer['name']} (score={best_score})")

    # Step 3: 从APK zip中提取加密payload
    encrypted_payloads: List[Tuple[str, str]] = []  # (local_path, zip_entry)
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if ".." in entry or entry.startswith("/"):
                    continue
                # 匹配扩展名/路径模式
                matched = False
                for ext_pat in matched_packer.get("payload_extensions", []):
                    if re.search(ext_pat, entry, re.IGNORECASE):
                        matched = True
                        break
                if not matched:
                    for zip_pat in matched_packer.get("payload_zip_patterns", []):
                        if re.search(zip_pat, entry, re.IGNORECASE):
                            matched = True
                            break
                # Fallback: 仅对未识别的大文件做加密DEX magic验证
                # 避免匹配百度地图.cfg/.sty等合法资源文件
                _SAFE_EXTENSIONS = (
                    ".dex",
                    ".so",
                    ".xml",
                    ".png",
                    ".jpg",
                    ".gif",
                    ".webp",
                    ".arsc",
                    ".MF",
                    ".SF",
                    ".RSA",
                    ".pro",
                    ".properties",
                    ".cfg",
                    ".sty",
                    ".gz",
                    ".txt",
                    ".json",
                    ".html",
                    ".js",
                    ".css",
                    ".ttf",
                    ".otf",
                    ".woff",
                    ".mp3",
                    ".ogg",
                    ".wav",
                )
                if not matched and not entry.endswith(_SAFE_EXTENSIONS):
                    data = zf.read(entry)
                    if len(data) > 10000 and data[:4] != DEX_MAGIC:
                        # 验证解密后是否为有效DEX (避免误匹配)
                        _rotate = matched_packer.get("rotate_left", 5)
                        _inv = 8 - _rotate
                        _probe = bytes(((b << _rotate) | (b >> _inv)) & 0xFF for b in data[:4])
                        if _probe == DEX_MAGIC:
                            matched = True
                            logger.info(
                                f"[Method D] Fallback: {entry} ({len(data)} bytes) - verified DEX after decrypt"
                            )
                        else:
                            logger.debug(
                                f"[Method D] Skip fallback: {entry} - not DEX after decrypt ({_probe.hex()})"
                            )

                if matched:
                    data = zf.read(entry)
                    safe_name = entry.replace("/", "_").replace("\\", "_")
                    local_path = (
                        os.path.join(output_dir, f"enc_{safe_name}") if output_dir else None
                    )
                    with open(local_path, "wb") as ef:
                        ef.write(data)
                    encrypted_payloads.append((local_path, entry))
                    logger.info(
                        f"[Method D] Extracted encrypted payload: {entry} ({len(data)} bytes)"
                    )
    except Exception as e:
        result["errors"].append(f"APK zip extraction error: {e}")
        return result

    if not encrypted_payloads:
        result["errors"].append("No encrypted payload files found in APK")
        return result

    # Step 4: 执行解密
    decryptor_type = matched_packer.get("decryptor", "")
    for enc_path, zip_entry in encrypted_payloads:
        out_path = (
            os.path.join(output_dir, f"decrypted_{os.path.basename(enc_path)}.dex")
            if output_dir
            else None
        )
        try:
            if decryptor_type == "byte_rotate":
                rotate_bits = matched_packer.get("rotate_left", 5)
                _decrypt_byte_rotate(enc_path, out_path, rotate_bits, logger)
            elif decryptor_type == "xor_single":
                # 从source code提取XOR key
                key_match = re.search(
                    matched_packer.get("xor_key_pattern", r"0x([0-9a-fA-F]{2})"), source_corpus
                )
                xor_key = int(key_match.group(1), 16) if key_match else 0xFF
                _decrypt_xor_single(enc_path, out_path, xor_key, logger)
            elif decryptor_type == "xor_multi":
                key_match = re.search(matched_packer.get("key_extract_pattern", ""), source_corpus)
                if key_match:
                    key_bytes = _parse_byte_array(key_match.group(1))
                    _decrypt_xor_multi(enc_path, out_path, key_bytes, logger)
                else:
                    result["errors"].append(f"Cannot extract multi-byte XOR key for {zip_entry}")
                    continue
            else:
                result["errors"].append(f"Unknown decryptor: {decryptor_type}")
                continue

            # 验证DEX magic
            if out_path and os.path.isfile(out_path) and os.path.getsize(out_path) > 100:
                with open(out_path, "rb") as df:
                    magic = df.read(4)
                if magic == DEX_MAGIC:
                    result["decrypted_dex_paths"].append(out_path)
                    logger.info(
                        f"[Method D] ✓ Valid DEX: {out_path} ({os.path.getsize(out_path)} bytes)"
                    )
                else:
                    logger.warning(f"[Method D] Invalid DEX magic after decryption: {magic!r}")
                    result["errors"].append(f"Decrypted file has invalid DEX magic: {zip_entry}")
        except Exception as e:
            result["errors"].append(f"Decryption error for {zip_entry}: {e}")

    result["success"] = len(result["decrypted_dex_paths"]) > 0
    return result


def _decrypt_byte_rotate(enc_path: str, out_path: str, rotate_bits: int, logger: Any) -> None:
    """字节旋转解密: 与loader同向 (byte << N) | (byte >> (8-N)).

    Loader代码 (byte)((read << 5) | (read >> 3)) 是解密操作。
    文件被加密为 (byte)((plain >> 5) | (plain << 3))。
    解密用loader相同公式: (encrypted << 5) | (encrypted >> 3)。
    """
    inv_shift = 8 - rotate_bits
    with open(enc_path, "rb") as inf, open(out_path, "wb") as outf:
        while True:
            chunk = inf.read(65536)
            if not chunk:
                break
            decrypted = bytes(((b << rotate_bits) | (b >> inv_shift)) & 0xFF for b in chunk)
            outf.write(decrypted)
    logger.info(f"[Method D] Byte rotate decrypt: {enc_path} → {out_path}")


def _decrypt_xor_single(enc_path: str, out_path: str, key: int, logger: Any) -> None:
    """单字节XOR解密."""
    with open(enc_path, "rb") as inf, open(out_path, "wb") as outf:
        while True:
            chunk = inf.read(65536)
            if not chunk:
                break
            outf.write(bytes(b ^ key for b in chunk))
    logger.info(f"[Method D] XOR single-key decrypt (key=0x{key:02x}): {enc_path} → {out_path}")


def _decrypt_xor_multi(enc_path: str, out_path: str, key_bytes: bytes, logger: Any) -> None:
    """多字节XOR循环密钥解密."""
    key_len = len(key_bytes)
    if key_len == 0:
        raise ValueError("Empty XOR key")
    with open(enc_path, "rb") as inf, open(out_path, "wb") as outf:
        idx = 0
        while True:
            chunk = inf.read(65536)
            if not chunk:
                break
            decrypted = bytearray(len(chunk))
            for i, b in enumerate(chunk):
                decrypted[i] = b ^ key_bytes[(idx + i) % key_len]
            idx += len(chunk)
            outf.write(decrypted)
    logger.info(f"[Method D] XOR multi-key decrypt (key_len={key_len}): {enc_path} → {out_path}")


def _parse_byte_array(s: str) -> bytes:
    """解析Java byte array literal如 '0x41, 0x42, -1, 127'."""
    parts = re.findall(r"-?\s*0x[0-9a-fA-F]+|-?\d+", s)
    result = []
    for p in parts:
        p = p.strip()
        val = int(p, 16) if "0x" in p.lower() else int(p)
        result.append(val & 0xFF)
    return bytes(result)


def _get_packer_notes(packer_type: str) -> str:
    """返回壳特定的脱壳建议"""
    notes = {
        "bangbang": "梆梆加固: 建议frida-dexdump + 反调试bypass。壳特征: 加载libSecShell.so",
        "qihoo360": "360加固: 建议FART主动调用。壳特征: libjiagu.so/libjiagu_art.so",
        "ijiami": "爱加密: 建议frida-dexdump spawn模式。壳特征: libexec.so/libexecmain.so",
        "huawei": "华为HMS: 可能是SDK而非壳。检查com.huawei.hms是否为加固组件",
        "tencent": "腾讯乐固: 建议frida-dexdump + 延迟attach。壳特征: libshella-*.so",
        "baidu": "百度加固: 建议frida-dexdump。壳特征: libbaiduprotect.so",
        "ali": "阿里聚安全: 建议DexHunter。壳特征: libmobisec.so/libsgmain.so",
    }
    return notes.get(packer_type, f"未知壳类型({packer_type}): 建议通用frida-dexdump")
