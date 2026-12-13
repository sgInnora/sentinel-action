"""Frida 动态分析 — 从 tools_runtime_analysis.py 拆分（T6 收尾，Cycle 10）。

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


class FridaDynamicInput(BaseModel):
    """Frida动态执行输入"""

    apk_path: str = Field(description="APK文件路径")
    target_package: Optional[str] = Field(default=None, description="目标包名")
    script_path: Optional[str] = Field(
        default=None, description="Frida脚本路径(由generate_frida_script生成)"
    )
    spawn_mode: bool = Field(default=True, description="spawn模式(True)还是attach模式(False)")
    timeout: int = Field(default=60, description="执行超时(秒)")


@tool("execute_frida_dynamic", args_schema=FridaDynamicInput)
@standardize_tool_output
def execute_frida_dynamic(
    apk_path: str,
    target_package: Optional[str] = None,
    script_path: Optional[str] = None,
    spawn_mode: bool = True,
    timeout: int = 60,
) -> Dict[str, Any]:
    """
    使用Frida自动执行动态分析 (iter14 G-28)。

    执行流程:
    1. 检查ADB设备连接 + Frida server状态
    2. 安装APK到设备(如未安装)
    3. 使用spawn/attach模式注入Frida脚本
    4. 收集Hook输出(JSON格式)
    5. 监控Logcat异常/崩溃
    6. 超时后自动停止

    前置条件:
    - Android设备通过ADB连接
    - Frida server在设备上运行
    - 目标App已安装或提供APK路径

    注意: 如果没有设备连接，将生成执行计划和脚本，供手动执行。
    """
    try:
        if not os.path.exists(apk_path) and not script_path:
            return {"success": False, "error": "APK文件或脚本路径必须提供一个"}

        # G-151: 设备健康前检 — 清理残留进程+验证设备状态
        device_health = _check_device_health()
        if device_health.get("stale_cleaned", 0) > 0:
            logger.info("G-151: 清理了%d个残留frida进程", device_health["stale_cleaned"])

        # 从APK提取包名 (优先androguard, 降级到字符串扫描)
        if not target_package and apk_path and os.path.exists(apk_path):
            target_package = _extract_package_name(apk_path)

        result = {
            "apk_path": apk_path,
            "target_package": target_package or "unknown",
            "script_path": script_path,
            "spawn_mode": spawn_mode,
            "device_health": device_health,
            "device_status": "unknown",
            "frida_status": "unknown",
            "execution_steps": [],
            "hook_output": [],
            "logcat_events": [],
            "success": False,
        }

        # Step 1: 检查ADB设备
        try:
            adb_result = subprocess.run(
                ["adb", "devices"], capture_output=True, text=True, timeout=10
            )
            device_lines = [
                l.strip()
                for l in adb_result.stdout.strip().split("\n")[1:]
                if l.strip() and "device" in l
            ]
            result["device_status"] = (
                f"connected ({len(device_lines)} devices)" if device_lines else "no_device"
            )
            result["execution_steps"].append(
                {
                    "step": "adb_check",
                    "status": "success" if device_lines else "no_device",
                    "devices": len(device_lines),
                }
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            result["device_status"] = "adb_not_available"
            result["execution_steps"].append(
                {
                    "step": "adb_check",
                    "status": "adb_not_found",
                }
            )

        has_device = "connected" in result["device_status"]

        # Step 2: 检查Frida server
        if has_device:
            try:
                frida_check = subprocess.run(
                    ["adb", "shell", "ps | grep frida-server || echo NOT_RUNNING"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                frida_running = (
                    "frida-server" in frida_check.stdout and "NOT_RUNNING" not in frida_check.stdout
                )
                result["frida_status"] = "running" if frida_running else "not_running"
                result["execution_steps"].append(
                    {
                        "step": "frida_server_check",
                        "status": "running" if frida_running else "not_running",
                    }
                )
            except Exception as e:
                result["frida_status"] = f"check_failed: {e}"
                result["execution_steps"].append(
                    {
                        "step": "frida_server_check",
                        "status": "error",
                        "error": str(e),
                    }
                )

        # Step 3: 生成或使用Frida脚本 (iter32 R2: 优先使用增强版4模块脚本)
        if not script_path:
            enhanced_script = _generate_enhanced_dynamic_script(target_package or "unknown")
            output_dir = os.path.join(os.path.dirname(apk_path), "analysis_output", "frida_scripts")
            os.makedirs(output_dir, exist_ok=True)
            script_path = os.path.join(output_dir, "dynamic_analysis.js") if output_dir else None
            with open(script_path, "w", encoding="utf-8") as f:
                f.write(enhanced_script)
            is_enhanced = "Enhanced" in enhanced_script[:100]
            result["script_path"] = script_path
            result["script_mode"] = "enhanced_4module" if is_enhanced else "basic"
            result["execution_steps"].append(
                {
                    "step": "script_generation",
                    "status": "generated",
                    "mode": "enhanced_4module" if is_enhanced else "basic_fallback",
                    "path": script_path,
                }
            )

        # Step 3b: G3 CIC — 原子化bypass→execute注入
        # 已知顽固壳(360/bangcle/legu)自动前导注入anti-detection bypass脚本
        _bypass_injected = False
        _packer_data = ArtifactRegistry.find("profile_packing_layers")
        _bypass_data = ArtifactRegistry.find("generate_anti_detection_bypass")
        if isinstance(_packer_data, dict) and isinstance(_bypass_data, dict):
            _detected_packers = set()
            for layer in _packer_data.get("protection_layers", []):
                if isinstance(layer, dict) and layer.get("detected"):
                    _detected_packers.add(str(layer.get("type", "")).lower())
            _packer_name = str(_packer_data.get("commercial_packer", "")).lower()
            _STUBBORN_PACKERS = {"360", "qihoo", "bangcle", "legu", "tencent", "ijiami", "secneo"}
            _needs_bypass = bool(_detected_packers & _STUBBORN_PACKERS) or any(
                p in _packer_name for p in _STUBBORN_PACKERS
            )
            if _needs_bypass and script_path:
                _bypass_script = _bypass_data.get(
                    "bypass_script", _bypass_data.get("script_content", "")
                )
                if not _bypass_script:
                    # Fallback: 从bypass_scripts列表中合并
                    _scripts = _bypass_data.get("scripts", _bypass_data.get("bypass_scripts", []))
                    if isinstance(_scripts, list):
                        _bypass_parts = []
                        for s in _scripts:
                            if isinstance(s, dict):
                                _bypass_parts.append(s.get("content", s.get("code", "")))
                            elif isinstance(s, str):
                                _bypass_parts.append(s)
                        _bypass_script = "\n".join(p for p in _bypass_parts if p)
                if _bypass_script:
                    try:
                        with open(script_path, encoding="utf-8") as f:
                            _original_script = f.read()
                        # 原子合并: bypass在前, 业务hook在后
                        _combined = f"// === G3 CIC: Auto-injected bypass ({_packer_name}) ===\n"
                        _combined += _bypass_script.strip() + "\n\n"
                        _combined += "// === Original analysis hooks ===\n"
                        _combined += _original_script
                        with open(script_path, "w", encoding="utf-8") as f:
                            f.write(_combined)
                        _bypass_injected = True
                        result["execution_steps"].append(
                            {
                                "step": "atomic_bypass_inject",
                                "status": "injected",
                                "packer": _packer_name,
                            }
                        )
                    except OSError as _be:
                        logger.warning("[G3-bypass] inject failed: %s", _be)

        # Step 4: 执行(如果设备+Frida可用)
        if has_device and result.get("frida_status") == "running" and script_path:
            try:
                mode_flag = "-f" if spawn_mode else "-n"
                cmd = [
                    "frida",
                    "-U",
                    mode_flag,
                    target_package or "unknown",
                    "-l",
                    script_path,
                ]

                logger.info(f"执行Frida: {' '.join(cmd)}")
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

                # 解析输出
                hook_lines = []
                for line in proc.stdout.split("\n"):
                    line = line.strip()
                    if line.startswith("{"):
                        try:
                            hook_lines.append(json.loads(line))
                        except json.JSONDecodeError:
                            hook_lines.append({"raw": line})
                    elif line and not line.startswith("["):
                        hook_lines.append({"raw": line})

                result["hook_output"] = hook_lines[:100]

                # iter32 R2: 增强版事件分类分析
                categorized = _categorize_frida_events(hook_lines)
                result["event_analysis"] = categorized["summary"]
                result["crypto_events"] = categorized["crypto_events"][:20]
                result["network_events"] = categorized["network_events"][:20]
                result["filesystem_events"] = categorized["filesystem_events"][:20]
                result["permission_events"] = categorized["permission_events"][:20]
                result["execution_steps"].append(
                    {
                        "step": "frida_execution",
                        "status": "success" if proc.returncode == 0 else "error",
                        "returncode": proc.returncode,
                        "output_lines": len(hook_lines),
                        "event_summary": categorized["summary"],
                        "stderr": proc.stderr[:300] if proc.stderr else None,
                    }
                )
                result["success"] = proc.returncode == 0

            except subprocess.TimeoutExpired:
                result["execution_steps"].append(
                    {
                        "step": "frida_execution",
                        "status": "timeout",
                        "timeout_sec": timeout,
                    }
                )
            except Exception as e:
                result["execution_steps"].append(
                    {
                        "step": "frida_execution",
                        "status": "error",
                        "error": str(e),
                    }
                )

            # Step 5: 收集Logcat
            try:
                logcat = subprocess.run(
                    ["adb", "logcat", "-d", "-t", "100", "--pid", "*"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                crash_lines = [
                    l
                    for l in logcat.stdout.split("\n")
                    if any(
                        kw in l.lower()
                        for kw in ["crash", "exception", "fatal", "anr", target_package or ""]
                    )
                ]
                result["logcat_events"] = crash_lines[:20]
                result["execution_steps"].append(
                    {
                        "step": "logcat_collection",
                        "status": "success",
                        "crash_events": len(crash_lines),
                    }
                )
            except Exception:
                pass

        else:
            # 无设备模式: 生成执行计划
            result["execution_steps"].append(
                {
                    "step": "offline_plan",
                    "status": "generated",
                    "instructions": [
                        f"1. adb install {apk_path}",
                        (
                            f"2. adb shell am start -n {target_package}/.MainActivity"
                            if target_package
                            else "2. 手动启动App"
                        ),
                        f"3. frida -U {'-f' if spawn_mode else '-n'} {target_package} -l {script_path}",
                        "4. 等待Hook输出",
                        f"5. 超时: {timeout}秒",
                    ],
                }
            )
            result["success"] = False
            result["offline_mode"] = True

        # === Phase 2增强: frida_native增强管理器 (iter163) ===
        try:
            from src.analyzers_unified.core.frida_native.enhanced_frida_manager import (
                EnhancedFridaManager,
            )

            result["enhanced_frida_available"] = True
            result["enhanced_features"] = [
                "auto_reconnect",
                "exponential_backoff",
                "session_persistence",
                "smart_recovery",
            ]
        except ImportError:
            result["enhanced_frida_available"] = False

        try:
            from src.analyzers_unified.core.frida_native.behavior_analyzer import (
                BehaviorPatternAnalyzer,
            )

            result["behavior_analyzer_available"] = True
        except ImportError:
            result["behavior_analyzer_available"] = False

        # === Phase S2深化: FridaSessionManager — 实际生成分析脚本 ===
        try:
            from src.analyzers_unified.binary.dynamic.frida_session_manager import (
                FridaAnalysisType,
                FridaScriptGenerator,
                FridaSessionManager,
                TargetPlatform,
            )

            script_gen = FridaScriptGenerator()
            generated_scripts = {}

            # 根据hook_types自动生成对应的Frida脚本
            type_generator_map = {
                "crypto": (
                    "crypto_tracing",
                    lambda: script_gen.generate_crypto_tracing_script(
                        platform=TargetPlatform.ANDROID
                    ),
                ),
                "ssl": (
                    "ssl_pinning_bypass",
                    lambda: script_gen.generate_ssl_pinning_bypass_script(
                        platform=TargetPlatform.ANDROID
                    ),
                ),
                "anti_debug": (
                    "anti_debug_detection",
                    lambda: script_gen.generate_anti_debug_detection_script(
                        platform=TargetPlatform.ANDROID
                    ),
                ),
                "root": (
                    "root_detection_bypass",
                    lambda: script_gen.generate_root_detection_bypass_script(
                        platform=TargetPlatform.ANDROID
                    ),
                ),
            }

            # G-BUG-P2: hook_types变量未定义 — 使用默认全部类型
            # (函数签名没有hook_types参数, 应默认生成所有类型的脚本)
            hook_types = ["crypto", "ssl", "anti_debug", "root"]
            requested_types = set()
            for ht in hook_types:
                ht_lower = str(ht).lower()
                for key in type_generator_map:
                    if key in ht_lower:
                        requested_types.add(key)
            # 默认至少生成crypto+ssl
            if not requested_types:
                requested_types = {"crypto", "ssl"}

            for req_type in requested_types:
                gen_name, gen_func = type_generator_map.get(req_type, (None, None))
                if gen_func:
                    try:
                        script_obj = gen_func()
                        generated_scripts[gen_name] = {
                            "name": script_obj.name,
                            "description": script_obj.description,
                            "source_length": len(script_obj.source),
                            "source_preview": script_obj.source[:300].strip(),
                        }
                    except Exception:
                        pass

            # API monitoring: 从manifest中提取敏感API列表
            sensitive_apis = [
                "javax.crypto.Cipher",
                "java.net.HttpURLConnection",
                "android.telephony.TelephonyManager",
                "android.location.LocationManager",
                "android.content.ContentResolver",
                "java.io.FileOutputStream",
            ]
            try:
                api_script = script_gen.generate_api_monitoring_script(
                    api_list=sensitive_apis, platform=TargetPlatform.ANDROID
                )
                generated_scripts["api_monitoring"] = {
                    "name": api_script.name,
                    "description": api_script.description,
                    "monitored_apis": len(sensitive_apis),
                    "source_length": len(api_script.source),
                }
            except Exception:
                pass

            result["frida_session_manager"] = {
                "available": True,
                "analysis_types": [
                    FridaAnalysisType.API_MONITORING,
                    FridaAnalysisType.CRYPTO_TRACING,
                    FridaAnalysisType.ANTI_DEBUG_DETECTION,
                    FridaAnalysisType.SSL_PINNING_BYPASS,
                    FridaAnalysisType.ROOT_DETECTION_BYPASS,
                    FridaAnalysisType.MEMORY_DUMP,
                    FridaAnalysisType.METHOD_HOOKING,
                    FridaAnalysisType.NATIVE_HOOKING,
                    FridaAnalysisType.CLASS_DUMPING,
                ],
                "generated_scripts": generated_scripts,
                "script_count": len(generated_scripts),
            }
        except ImportError:
            result["frida_session_manager"] = {"available": False}

        # === Phase S2增强: FridaIntegrationArchitecture — Frida底层架构 ===
        try:
            from src.analyzers_unified.binary.dynamic.frida_integration_architecture import (
                FridaConfig,
                FridaManager,
            )

            result["frida_architecture"] = {
                "available": True,
                "components": ["FridaConfig", "FridaScript", "FridaSession", "FridaManager"],
            }
        except ImportError:
            result["frida_architecture"] = {"available": False}

        # === Phase S2增强: ApiTracer — 运行时API调用追踪 ===
        try:
            from src.analyzers_unified.binary.dynamic.api_tracer import (
                ApiCategory,
                ApiSignature,
                ApiTracer,
                RiskLevel,
            )

            result["api_tracer_engine"] = {
                "available": True,
                "categories": [c.name for c in ApiCategory],
                "risk_levels": [r.name for r in RiskLevel],
                "features": [
                    "api_sequence_detection",
                    "malware_pattern_matching",
                    "risk_scoring",
                    "call_graph_analysis",
                ],
            }
        except ImportError:
            result["api_tracer_engine"] = {"available": False}

        # === Phase S2增强: LibraryLoader — 动态库加载模拟 ===
        try:
            from src.analyzers_unified.binary.dynamic.library_loader import (
                APIHookType,
                DynamicLinker,
                LibraryManager,
            )

            result["library_loader"] = {
                "available": True,
                "hook_types": [h.name for h in APIHookType],
                "features": ["dlopen_simulation", "dependency_resolution", "api_interception"],
            }
        except ImportError:
            result["library_loader"] = {"available": False}

        # === P0集成: AutoDynamicAnalyzer — 一键动态分析编排器 ===
        try:
            from src.analyzers_unified.dynamic_analyzer.auto_dynamic import AutoDynamicAnalyzer

            auto_analyzer = AutoDynamicAnalyzer()
            result["auto_dynamic_analyzer"] = {
                "available": True,
                "has_frida_manager": auto_analyzer.frida_manager is not None,
                "has_frida_native": auto_analyzer.frida_native is not None,
                "has_hook_generator": auto_analyzer.hook_generator is not None,
                "has_data_collector": auto_analyzer.data_collector is not None,
                "has_behavior_analyzer": auto_analyzer.behavior_analyzer is not None,
                "orchestration_steps": [
                    "env_detection",
                    "apk_install",
                    "frida_start",
                    "auto_hook",
                    "behavior_trigger",
                    "data_collection",
                    "report_generation",
                ],
            }
        except ImportError:
            result["auto_dynamic_analyzer"] = {"available": False}
        except Exception as ada_err:
            result["auto_dynamic_analyzer"] = {"available": False, "error": str(ada_err)[:100]}

        # === P2集成: NetworkHookManager — 网络流量Hook+凭证泄露检测 ===
        try:
            from src.analyzers_unified.dynamic_analyzer.android_dynamic.network_hooks.network_hook_manager import (
                NetworkHookManager,
            )

            net_hook_mgr = NetworkHookManager()
            net_script = net_hook_mgr.generate_network_hook_script()
            result["network_hook_manager"] = {
                "available": True,
                "sensitive_patterns_count": len(net_hook_mgr.sensitive_patterns),
                "weak_ssl_indicators": list(net_hook_mgr.weak_ssl_indicators),
                "generated_script_length": len(net_script),
                "capabilities": [
                    "http_https_monitoring",
                    "ssl_weakness_detection",
                    "credential_leak_detection",
                    "suspicious_domain_alerting",
                    "request_method_tracking",
                    "websocket_monitoring",
                ],
            }
        except ImportError:
            result["network_hook_manager"] = {"available": False}
        except Exception as nhm_err:
            result["network_hook_manager"] = {"available": False, "error": str(nhm_err)[:100]}

        # === P4集成: FridaNativeManager — Frida设备/会话/脚本生命周期管理 ===
        try:
            from src.analyzers_unified.core.frida_native.frida_manager import FridaNativeManager

            frida_mgr = FridaNativeManager()
            result["frida_native_manager"] = {
                "available": True,
                "is_initialized": frida_mgr.is_initialized,
                "performance_stats": frida_mgr.performance_stats,
                "capabilities": [
                    "device_management",
                    "session_lifecycle",
                    "script_loading",
                    "message_handling",
                    "error_recovery",
                    "performance_monitoring",
                ],
            }
        except ImportError:
            result["frida_native_manager"] = {"available": False}
        except Exception:
            result["frida_native_manager"] = {"available": False}

        # === P4集成: HookScriptGenerator — 8类Hook脚本模板自动生成 ===
        try:
            from src.analyzers_unified.core.frida_native.hook_generator import HookScriptGenerator

            hook_gen = HookScriptGenerator()
            result["hook_script_generator"] = {
                "available": True,
                "template_types": list(hook_gen.script_templates.keys()),
                "api_mapping_platforms": list(hook_gen.api_mappings.keys()),
                "capabilities": [
                    "api_monitoring_hooks",
                    "network_monitoring_hooks",
                    "crypto_monitoring_hooks",
                    "file_monitoring_hooks",
                    "memory_monitoring_hooks",
                    "anti_analysis_bypass",
                    "root_detection_bypass",
                    "ssl_pinning_bypass",
                ],
            }
        except ImportError:
            result["hook_script_generator"] = {"available": False}
        except Exception:
            result["hook_script_generator"] = {"available": False}

        # === P6集成: EnhancedFridaManager(Android) — 统一Hook管理(4子管理器+WebSocket) ===
        try:
            from src.analyzers_unified.dynamic_analyzer.android_dynamic.enhanced_frida_manager import (
                EnhancedFridaManager as AndroidFridaManager,
            )

            android_fm = AndroidFridaManager()
            result["android_enhanced_frida_manager"] = {
                "available": True,
                "has_crypto_manager": android_fm.crypto_manager is not None,
                "has_network_manager": android_fm.network_manager is not None,
                "has_filesystem_manager": android_fm.filesystem_manager is not None,
                "has_permission_manager": android_fm.permission_manager is not None,
                "realtime_enabled": android_fm.realtime_enabled,
                "hot_reload_enabled": android_fm.hot_reload_enabled,
                "batch_size": android_fm.batch_size,
                "performance_stats_keys": list(android_fm.performance_stats.keys()),
                "capabilities": [
                    "unified_hook_management",
                    "crypto_hook_management",
                    "network_hook_management",
                    "filesystem_hook_management",
                    "permission_hook_management",
                    "realtime_websocket_events",
                    "hot_script_reload",
                    "batch_event_processing",
                    "session_management",
                    "performance_monitoring",
                ],
            }
        except ImportError:
            result["android_enhanced_frida_manager"] = {"available": False}
        except Exception:
            result["android_enhanced_frida_manager"] = {"available": False}

        # === P8集成: DynamicAnalyzerBase — 动态分析框架(执行状态/模式/内存追踪) ===
        try:
            from src.analyzers_unified.binary.dynamic.dynamic_analyzer_base import (
                ExecutionMode,
                ExecutionState,
            )

            result["dynamic_analyzer_base"] = {
                "available": True,
                "execution_states": [s.name for s in ExecutionState],
                "execution_modes": [m.name for m in ExecutionMode],
                "capabilities": [
                    "concrete_execution",
                    "symbolic_execution",
                    "hybrid_execution",
                    "state_tracking",
                    "memory_access_recording",
                    "instruction_tracing",
                    "timeout_handling",
                    "pause_resume_control",
                    "execution_path_analysis",
                ],
            }
        except ImportError:
            result["dynamic_analyzer_base"] = {"available": False}
        except Exception:
            result["dynamic_analyzer_base"] = {"available": False}

        # === P8集成: HookScriptGenerator — Frida Hook脚本智能生成(9类型×5平台) ===
        try:
            from src.analyzers_unified.core.frida_native.hook_generator import (
                HookScriptGenerator,
                HookType,
                TargetPlatform,
            )

            hook_gen = HookScriptGenerator()
            result["hook_script_generator"] = {
                "available": True,
                "hook_types": [t.value for t in HookType],
                "target_platforms": [p.value for p in TargetPlatform],
                "capabilities": [
                    "api_monitoring_hooks",
                    "network_monitoring_hooks",
                    "crypto_monitoring_hooks",
                    "file_monitoring_hooks",
                    "memory_monitoring_hooks",
                    "anti_analysis_bypass",
                    "root_detection_bypass",
                    "ssl_pinning_bypass",
                    "custom_hook_generation",
                    "stack_trace_capture",
                    "args_capture",
                    "return_value_capture",
                    "performance_mode",
                    "multi_platform_support",
                ],
            }
        except ImportError:
            result["hook_script_generator"] = {"available": False}
        except Exception:
            result["hook_script_generator"] = {"available": False}

        # === Frida集成: FridaNativeManager(android) — 多设备会话+生命周期管理 ===
        try:
            from src.analyzers_unified.dynamic_analyzer.android_dynamic.frida_manager import (
                DeviceType as AndroidDeviceType,
            )
            from src.analyzers_unified.dynamic_analyzer.android_dynamic.frida_manager import (
                FridaDevice,
                FridaSession,
                SessionState,
            )
            from src.analyzers_unified.dynamic_analyzer.android_dynamic.frida_manager import (
                FridaNativeManager as AndroidFridaManager,
            )

            result["android_frida_manager"] = {
                "available": True,
                "uses_stnel": True,
                "device_types": [dt.value for dt in AndroidDeviceType],
                "session_states": [ss.value for ss in SessionState],
                "device_fields": [
                    "device_id",
                    "device_type",
                    "name",
                    "system",
                    "is_connected",
                    "connection_time",
                    "metadata",
                ],
                "session_fields": [
                    "session_id",
                    "device_id",
                    "process_name",
                    "process_id",
                    "state",
                    "scripts",
                    "data_collectors",
                    "error_count",
                ],
                "capabilities": [
                    "multi_device_connection",
                    "usb_remote_local_emulator",
                    "session_lifecycle_management",
                    "app_lifecycle_monitoring",
                    "concurrent_session_handling",
                    "resource_optimization",
                    "realtime_monitoring",
                    "auto_recovery",
                    "stnel_certus_priority",
                    "frida_fallback",
                ],
            }
        except ImportError:
            result["android_frida_manager"] = {"available": False}
        except Exception:
            result["android_frida_manager"] = {"available": False}

        # === 深度集成: DynamicAnalyzer — 动态分析集成(Frida自动化+行为监控+验证) ===
        try:
            from src.analyzers_unified.formats.apk.dynamic_analysis_integration import (
                AnalysisTarget,
                DynamicAnalysisResult,
                HookConfig,
            )
            from src.analyzers_unified.formats.apk.dynamic_analysis_integration import (
                DynamicAnalyzer as IntegratedDynamicAnalyzer,
            )

            ida = IntegratedDynamicAnalyzer(frida_port=43829)
            result["dynamic_analysis_integration"] = {
                "available": True,
                "analysis_targets": [t.value for t in AnalysisTarget],
                "hook_config_fields": ["target", "hook_type", "action", "params"],
                "result_fields": [
                    "analysis_time",
                    "hooks_triggered",
                    "crypto_operations",
                    "network_requests",
                    "storage_operations",
                    "native_calls",
                    "encryption_keys",
                    "api_endpoints",
                    "sensitive_data",
                    "verification_results",
                ],
                "default_hooks": {
                    t.value: len(hooks)
                    for t, hooks in IntegratedDynamicAnalyzer.DEFAULT_HOOKS.items()
                },
                "frida_check": ida.check_frida(),
                "capabilities": [
                    "frida_auto_attach",
                    "crypto_operation_monitor",
                    "network_request_intercept",
                    "storage_operation_track",
                    "native_call_monitor",
                    "encryption_key_extraction",
                    "api_endpoint_discovery",
                    "sensitive_data_detection",
                    "ssl_pinning_verification",
                    "encryption_verification",
                    "data_storage_verification",
                    "api_auth_verification",
                    "full_verification_suite",
                    "sentinel_frida_integration",
                ],
            }
        except ImportError:
            result["dynamic_analysis_integration"] = {"available": False}
        except Exception as dai_err:
            result["dynamic_analysis_integration"] = {
                "available": False,
                "error": str(dai_err)[:200],
            }

        # === Frida集成: frida_launcher — 自动化启动器(反检测+加密监控) ===
        try:
            from src.analyzers_unified.formats.apk.frida_scripts.frida_launcher import (
                get_device,
                load_script,
                on_message,
            )

            frida_scripts_dir = (
                Path(__file__).parent.parent.parent / "formats" / "apk" / "frida_scripts"
            )
            available_scripts = []
            if frida_scripts_dir.exists():
                for js_file in frida_scripts_dir.glob("*.js"):
                    available_scripts.append(js_file.name)
            result["frida_launcher"] = {
                "available": True,
                "script_dir": str(frida_scripts_dir),
                "available_js_scripts": available_scripts,
                "modes": ["spawn", "attach"],
                "features": [
                    "auto_bypass_loading",
                    "crypto_monitor_loading",
                    "custom_port_connection",
                    "spawn_mode",
                    "attach_mode",
                    "delay_injection",
                    "output_capture_to_json",
                    "colorized_output",
                ],
                "capabilities": [
                    "anti_detection_bypass_auto",
                    "crypto_monitor_auto",
                    "custom_script_injection",
                    "port_38042_support",
                    "message_handler",
                    "keyboard_interrupt_graceful",
                    "captured_data_export",
                    "multi_script_combine",
                ],
            }
        except ImportError:
            result["frida_launcher"] = {"available": False}
        except Exception:
            result["frida_launcher"] = {"available": False}

        # === 深度集成: FridaNativeDataCollector — 实时Frida数据采集(API/网络/加密/文件/内存) ===
        try:
            from src.analyzers_unified.core.frida_native.data_collector import (
                DataEventType,
                FridaNativeDataCollector,
                RiskLevel,
            )

            result["frida_native_data_collector"] = {
                "available": True,
                "event_types": [et.value for et in DataEventType],
                "risk_levels": [rl.value for rl in RiskLevel],
                "capabilities": [
                    "realtime_api_call_capture",
                    "network_request_monitoring",
                    "crypto_operation_tracking",
                    "file_io_monitoring",
                    "memory_operation_tracking",
                    "risk_assessment",
                    "data_event_classification",
                    "sensitive_data_detection",
                ],
            }
        except ImportError:
            result["frida_native_data_collector"] = {"available": False}
        except Exception:
            result["frida_native_data_collector"] = {"available": False}

        # R36: Backend activation — AutoDynamicAnalyzer + BehaviorPatternAnalyzer (iter68)
        if _HAS_AUTO_DYNAMIC:
            try:
                auto_dyn = AutoDynamicAnalyzer()
                config = auto_dyn.config
                result["auto_dynamic_analyzer_enhanced"] = {
                    "available": True,
                    "stnel_port": config.stnel_port if hasattr(config, "stnel_port") else 43829,
                    "install_apk": config.install_apk if hasattr(config, "install_apk") else True,
                    "hook_categories": [
                        h.value if hasattr(h, "value") else str(h)
                        for h in (
                            config.hook_categories if hasattr(config, "hook_categories") else []
                        )
                    ][:5],
                    "env_detection_enabled": (
                        config.detect_env if hasattr(config, "detect_env") else False
                    ),
                }
            except Exception as ada_err:
                result["auto_dynamic_analyzer_enhanced"] = {
                    "available": False,
                    "error": str(ada_err)[:100],
                }

        # R36: Backend activation — BehaviorPatternAnalyzer (iter68)
        if _HAS_BEHAVIOR_ANALYZER:
            try:
                behavior_analyzer = BehaviorPatternAnalyzer()
                result["behavior_pattern_analyzer"] = {
                    "available": True,
                    "analysis_categories": [
                        cat.value if hasattr(cat, "value") else str(cat)
                        for cat in (
                            behavior_analyzer.analysis_types
                            if hasattr(behavior_analyzer, "analysis_types")
                            else []
                        )
                    ][:6],
                    "fingerprint_supported": hasattr(behavior_analyzer, "generate_fingerprint"),
                    "capabilities": [
                        "realtime_behavior_detection",
                        "pattern_matching",
                        "anomaly_detection",
                        "fingerprint_generation",
                        "behavioral_categorization",
                    ],
                }
            except Exception as bpa_err:
                result["behavior_pattern_analyzer"] = {
                    "available": False,
                    "error": str(bpa_err)[:100],
                }

        return result

    except Exception as e:
        logger.error(f"Frida dynamic execution failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


def _generate_enhanced_dynamic_script(
    package_name: str,
    categories: Optional[List[str]] = None,
) -> str:
    """
    生成增强版动态分析Frida脚本 — 集成4大专业Hook模块 (iter32 R2).

    通过 enhanced_frida_manager 的 CryptoHookManager / NetworkHookManager /
    FileSystemHookManager / PermissionHookManager 生成专业级 Hook 脚本:
    - Crypto: Cipher/KeyGenerator/MessageDigest/SecretKeySpec/Mac + 弱算法检测
    - Network: URL/OkHttp/HttpURLConnection/WebSocket + SSL版本/恶意域名检测
    - Filesystem: File/SharedPreferences/SQLite/ContentResolver + 敏感路径检测
    - Permission: Location/Telephony/Clipboard/Camera/Contacts + 隐私行为检测

    如果专业模块导入失败则降级到基础脚本。
    """
    categories = categories or ["crypto", "network", "filesystem", "permission"]
    module_scripts: Dict[str, str] = {}

    try:
        if "crypto" in categories:
            from src.analyzers_unified.dynamic_analyzer.android_dynamic.crypto_hooks.crypto_hook_manager import (
                CryptoHookManager,
            )

            module_scripts["crypto"] = CryptoHookManager().generate_crypto_hook_script()

        if "network" in categories:
            from src.analyzers_unified.dynamic_analyzer.android_dynamic.network_hooks.network_hook_manager import (
                NetworkHookManager,
            )

            module_scripts["network"] = NetworkHookManager().generate_network_hook_script()

        if "filesystem" in categories:
            from src.analyzers_unified.dynamic_analyzer.android_dynamic.filesystem_hooks.filesystem_hook_manager import (
                FileSystemHookManager,
            )

            module_scripts["filesystem"] = FileSystemHookManager().generate_filesystem_hook_script()

        if "permission" in categories:
            from src.analyzers_unified.dynamic_analyzer.android_dynamic.permission_hooks.permission_hook_manager import (
                PermissionHookManager,
            )

            module_scripts["permission"] = PermissionHookManager().generate_permission_hook_script()

    except ImportError as e:
        logger.warning(f"Enhanced hook modules import failed ({e}), using basic script")
        return _generate_default_dynamic_script(package_name)

    if not module_scripts:
        return _generate_default_dynamic_script(package_name)

    # 组合增强脚本: 反检测前导 + 4大模块
    anti_detect_preamble = ""
    try:
        from src.infrastructure.frida.stnel_global import STNEL_CONFIG

        replacements = STNEL_CONFIG.get("func_replacements", {})
        anti_detect_preamble = f"""
// === stnel Anti-Detection Preamble (iter32 R2) ===
// Port: {STNEL_CONFIG.get("port", 38042)}
// Process: {STNEL_CONFIG.get("process_name", "sentinel-server")}
(function() {{
    try {{
        var fopen = Module.findExportByName("libc.so", "fopen");
        if (fopen) {{
            Interceptor.attach(fopen, {{
                onEnter: function(args) {{
                    var path = args[0].readUtf8String();
                    if (path && (path.indexOf("frida") !== -1 || path.indexOf("xposed") !== -1)) {{
                        args[0] = Memory.allocUtf8String("/dev/null");
                    }}
                }}
            }});
        }}
    }} catch(e) {{}}
}})();
"""
    except ImportError:
        anti_detect_preamble = """
// === Basic Anti-Detection Preamble ===
(function() {
    try {
        var fopen = Module.findExportByName("libc.so", "fopen");
        if (fopen) {
            Interceptor.attach(fopen, {
                onEnter: function(args) {
                    var path = args[0].readUtf8String();
                    if (path && (path.indexOf("frida") !== -1 || path.indexOf("xposed") !== -1)) {
                        args[0] = Memory.allocUtf8String("/dev/null");
                    }
                }
            });
        }
    } catch(e) {}
})();
"""

    parts = [
        "// Innora-Sentinel Enhanced Dynamic Analysis Script (iter32 R2)",
        f"// Target: {package_name}",
        f"// Modules: {', '.join(module_scripts.keys())}",
        f"// Generated: {time.strftime('%Y-%m-%dT%H:%M:%S')}",
        "'use strict';",
        anti_detect_preamble,
    ]
    for mod_name, script in module_scripts.items():
        parts.append(f"\n// ========== Module: {mod_name} ==========")
        parts.append(script)

    return "\n".join(parts)


def _categorize_frida_events(
    raw_events: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    对Frida输出事件按领域分类并计算安全评分 (iter32 R2).

    将 send() 输出的 JSON 事件按 type 字段分为:
    crypto_events / network_events / filesystem_events / permission_events / other_events
    并为每个领域计算 risk_score (0-10) 和 vulnerability_count.
    """
    categorized: Dict[str, List[Dict[str, Any]]] = {
        "crypto_events": [],
        "network_events": [],
        "filesystem_events": [],
        "permission_events": [],
        "lifecycle_events": [],
        "other_events": [],
    }
    vuln_counts: Dict[str, int] = {
        "crypto": 0,
        "network": 0,
        "filesystem": 0,
        "permission": 0,
    }
    risk_scores: Dict[str, float] = {
        "crypto": 0.0,
        "network": 0.0,
        "filesystem": 0.0,
        "permission": 0.0,
    }

    _TYPE_CATEGORY_MAP = {
        "crypto": "crypto_events",
        "crypto_operation": "crypto_events",
        "network": "network_events",
        "network_request": "network_events",
        "ssl_connection": "network_events",
        "ssl_bypass": "network_events",
        "storage": "filesystem_events",
        "filesystem": "filesystem_events",
        "filesystem_event": "filesystem_events",
        "permission": "permission_events",
        "permission_event": "permission_events",
        "lifecycle": "lifecycle_events",
    }

    for event in raw_events:
        event_type = event.get("type", "unknown")
        category_key = _TYPE_CATEGORY_MAP.get(event_type, "other_events")
        categorized[category_key].append(event)

        # 提取漏洞和风险
        domain = category_key.replace("_events", "")
        vulns = event.get("vulnerabilities", [])
        if isinstance(vulns, list):
            vuln_counts[domain] = vuln_counts.get(domain, 0) + len(vulns)

        analysis = event.get("analysis", {})
        if isinstance(analysis, dict) and "risk_score" in analysis:
            try:
                score = float(analysis["risk_score"])
                risk_scores[domain] = max(risk_scores.get(domain, 0.0), score)
            except (ValueError, TypeError):
                pass

    # 整体风险评级
    max_risk = max(risk_scores.values()) if risk_scores else 0.0
    total_vulns = sum(vuln_counts.values())
    overall_level = (
        "critical"
        if max_risk >= 8.0 or total_vulns >= 10
        else (
            "high"
            if max_risk >= 6.0 or total_vulns >= 5
            else "medium"
            if max_risk >= 3.0 or total_vulns >= 2
            else "low"
        )
    )

    return {
        **categorized,
        "summary": {
            "total_events": len(raw_events),
            "crypto_count": len(categorized["crypto_events"]),
            "network_count": len(categorized["network_events"]),
            "filesystem_count": len(categorized["filesystem_events"]),
            "permission_count": len(categorized["permission_events"]),
            "lifecycle_count": len(categorized["lifecycle_events"]),
            "vulnerability_counts": vuln_counts,
            "risk_scores": risk_scores,
            "overall_risk_level": overall_level,
            "total_vulnerabilities": total_vulns,
        },
    }


def _generate_default_dynamic_script(package_name: str) -> str:
    """生成默认动态分析Frida脚本(降级用)"""
    return f"""// Innora-Sentinel Auto Dynamic Analysis Script
// Target: {package_name}
// Generated by execute_frida_dynamic (iter14)

'use strict';

// ========== Anti-Detection Bypass Preamble ==========
(function() {{
    // 基础反检测
    try {{
        var fopen = Module.findExportByName("libc.so", "fopen");
        if (fopen) {{
            Interceptor.attach(fopen, {{
                onEnter: function(args) {{
                    var path = args[0].readUtf8String();
                    if (path && (path.indexOf("frida") !== -1 || path.indexOf("xposed") !== -1)) {{
                        args[0] = Memory.allocUtf8String("/dev/null");
                    }}
                }}
            }});
        }}
    }} catch(e) {{}}
}})();

// ========== Core Hooks ==========
Java.perform(function() {{
    send({{type: 'init', package: '{package_name}', timestamp: Date.now()}});

    // --- Crypto Monitoring ---
    try {{
        var Cipher = Java.use('javax.crypto.Cipher');
        Cipher.doFinal.overload('[B').implementation = function(data) {{
            send({{
                type: 'crypto',
                algorithm: this.getAlgorithm(),
                mode: this.getBlockMode ? this.getBlockMode() : 'unknown',
                input_size: data.length,
                timestamp: Date.now()
            }});
            return this.doFinal(data);
        }};
    }} catch(e) {{ send({{type: 'hook_error', target: 'Cipher', error: e.message}}); }}

    // --- Network Monitoring ---
    try {{
        var URL = Java.use('java.net.URL');
        URL.$init.overload('java.lang.String').implementation = function(url) {{
            send({{type: 'network', url: url, timestamp: Date.now()}});
            return this.$init(url);
        }};
    }} catch(e) {{ send({{type: 'hook_error', target: 'URL', error: e.message}}); }}

    // --- SharedPreferences Monitoring ---
    try {{
        var SharedPrefsEditor = Java.use('android.app.SharedPreferencesImpl$EditorImpl');
        SharedPrefsEditor.putString.implementation = function(key, value) {{
            send({{
                type: 'storage',
                operation: 'putString',
                key: key,
                value_preview: value ? value.substring(0, 50) : null,
                timestamp: Date.now()
            }});
            return this.putString(key, value);
        }};
    }} catch(e) {{ send({{type: 'hook_error', target: 'SharedPrefs', error: e.message}}); }}

    // --- SSL Pinning Bypass ---
    try {{
        var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
        TrustManagerImpl.verifyChain.implementation = function() {{
            send({{type: 'ssl_bypass', method: 'TrustManagerImpl.verifyChain', timestamp: Date.now()}});
            return Java.use('java.util.ArrayList').$new();
        }};
    }} catch(e) {{}}

    // --- Activity Lifecycle ---
    try {{
        var Activity = Java.use('android.app.Activity');
        Activity.onCreate.overload('android.os.Bundle').implementation = function(bundle) {{
            send({{
                type: 'lifecycle',
                event: 'onCreate',
                activity: this.getClass().getName(),
                timestamp: Date.now()
            }});
            return this.onCreate(bundle);
        }};
    }} catch(e) {{}}

    send({{type: 'hooks_installed', count: 5, timestamp: Date.now()}});
}});
"""


# =============================================================================
# App Protocol Detection (通用) — iter14b 新增 (G-33)
# =============================================================================
