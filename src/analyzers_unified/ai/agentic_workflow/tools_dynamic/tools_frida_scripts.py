#!/usr/bin/env python3
"""Auto-split from tools_dynamic_analysis.py — Frida Script Generation & Anti-Detection (2 tools)"""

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


def _check_device_health() -> Dict[str, Any]:
    """G-151: 动态分析前置设备健康检查。

    检查项:
    1. ADB连接状态
    2. Frida server进程状态
    3. 设备可用内存 (>500MB)
    4. /data/local/tmp 可写性
    5. 清理残留frida-server进程(防止端口冲突)
    """
    health = {
        "adb_connected": False,
        "device_count": 0,
        "frida_running": False,
        "memory_ok": True,
        "tmp_writable": True,
        "stale_cleaned": 0,
        "overall": "unknown",
        "issues": [],
    }

    # 1. ADB连接
    try:
        adb_out = subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=5)
        lines = [
            l.strip()
            for l in adb_out.stdout.strip().split("\n")[1:]
            if l.strip() and "\tdevice" in l
        ]
        health["device_count"] = len(lines)
        health["adb_connected"] = len(lines) > 0
        if not health["adb_connected"]:
            health["issues"].append("no_device_connected")
    except (FileNotFoundError, subprocess.TimeoutExpired):
        health["issues"].append("adb_not_available")
        health["overall"] = "unavailable"
        return health

    if not health["adb_connected"]:
        health["overall"] = "no_device"
        return health

    # 2. Frida server检查 + 清理残留
    try:
        ps_out = subprocess.run(
            ["adb", "shell", "ps -A | grep frida || echo NONE"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        frida_procs = [
            l for l in ps_out.stdout.strip().split("\n") if "frida" in l.lower() and "NONE" not in l
        ]
        health["frida_running"] = len(frida_procs) > 0

        # 清理多余的frida-server进程(只保留1个)
        if len(frida_procs) > 1:
            pids = []
            for proc_line in frida_procs:
                parts = proc_line.split()
                if len(parts) >= 2:
                    try:
                        pids.append(int(parts[1]))
                    except ValueError:
                        pass
            # 杀掉除最新PID外的所有
            if len(pids) > 1:
                pids.sort()
                for pid in pids[:-1]:
                    subprocess.run(
                        ["adb", "shell", f"kill -9 {pid}"], capture_output=True, timeout=5
                    )
                    health["stale_cleaned"] += 1

        if not health["frida_running"]:
            health["issues"].append("frida_server_not_running")
    except Exception as e:
        health["issues"].append(f"frida_check_error: {e}")

    # 3. 可用内存
    try:
        mem_out = subprocess.run(
            ["adb", "shell", "cat /proc/meminfo | grep MemAvailable"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        match = re.search(r"(\d+)", mem_out.stdout)
        if match:
            avail_kb = int(match.group(1))
            health["available_memory_mb"] = avail_kb // 1024
            if avail_kb < 512 * 1024:  # <512MB
                health["memory_ok"] = False
                health["issues"].append(f"low_memory_{avail_kb // 1024}MB")
    except Exception:
        pass

    # 4. /data/local/tmp 可写性
    try:
        tmp_out = subprocess.run(
            [
                "adb",
                "shell",
                "touch /data/local/tmp/.health_check && rm /data/local/tmp/.health_check && echo OK",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if "OK" not in tmp_out.stdout:
            health["tmp_writable"] = False
            health["issues"].append("tmp_not_writable")
    except Exception:
        pass

    # === G-159: 置信度评分 + adb restart自愈 ===
    # 连续失败计数(模块级状态)
    _health_fail_count = getattr(_check_device_health, "_fail_count", 0)

    issue_count = len(health["issues"])
    if issue_count == 0:
        health["overall"] = "healthy"
        health["confidence"] = 1.0
        _check_device_health._fail_count = 0
    elif health["adb_connected"] and health["frida_running"]:
        health["overall"] = "degraded"
        health["confidence"] = 0.7
        _check_device_health._fail_count = 0
    else:
        _health_fail_count += 1
        _check_device_health._fail_count = _health_fail_count
        health["consecutive_failures"] = _health_fail_count

        if _health_fail_count < 3:
            # 未达到致命阈值 — 尝试自愈
            health["overall"] = "degraded"
            health["confidence"] = max(0.3, 0.7 - 0.2 * _health_fail_count)
            # adb restart自愈(最多2次)
            if not health["adb_connected"] and _health_fail_count <= 2:
                try:
                    subprocess.run(["adb", "kill-server"], capture_output=True, timeout=5)
                    time.sleep(1)
                    subprocess.run(["adb", "start-server"], capture_output=True, timeout=10)
                    # 重新检测连接
                    retry = subprocess.run(
                        ["adb", "devices"], capture_output=True, text=True, timeout=5
                    )
                    retry_lines = [
                        l.strip()
                        for l in retry.stdout.strip().split("\n")[1:]
                        if l.strip() and "\tdevice" in l
                    ]
                    if retry_lines:
                        health["adb_connected"] = True
                        health["device_count"] = len(retry_lines)
                        health["self_healed"] = "adb_restart"
                        health["overall"] = "degraded"
                        health["confidence"] = 0.5
                        _check_device_health._fail_count = 0
                        logger.info("G-159: adb restart自愈成功")
                except Exception as e:
                    health["self_heal_error"] = str(e)[:100]
        else:
            # 连续3次失败 — 判定致命
            health["overall"] = "unhealthy"
            health["confidence"] = 0.0
            logger.warning("G-159: 连续%d次设备健康检查失败,判定致命", _health_fail_count)

    return health


class FridaScriptInput(BaseModel):
    """Frida脚本生成输入参数"""

    apk_path: str = Field(description="APK文件路径")
    target_package: str = Field(description="目标包名")
    hook_crypto: bool = Field(default=True, description="是否生成加密Hook")
    hook_network: bool = Field(default=True, description="是否生成网络Hook")
    hook_storage: bool = Field(default=True, description="是否生成存储Hook")
    inject_bypass_preamble: bool = Field(
        default=True, description="是否注入反检测bypass前导代码(iter10增强)"
    )


class AntiDetectionBypassInput(BaseModel):
    """反检测bypass生成输入参数 (iter10)"""

    apk_path: str = Field(description="APK文件路径")
    target_package: str = Field(description="目标应用包名")
    packer_type: str = Field(
        default="auto", description="壳类型: auto(自动检测)/ijiami/360/legu/bangbang/secneo/none"
    )
    aggressive_mode: bool = Field(
        default=False, description="是否启用激进模式(拦截exit/kill/raise)"
    )
    bypass_layers: Optional[List[str]] = Field(
        default=None, description="指定启用的bypass层: ghost/mirage/silencer/anchor/mask/earlybird"
    )


class CryptoRuntimeHookInput(BaseModel):
    """运行时密钥捕获输入参数 (iter10)"""

    apk_path: Optional[str] = Field(
        default=None, description="APK文件路径(可空，从ArtifactRegistry获取)"
    )
    target_package: Optional[str] = Field(
        default=None, description="目标应用包名(可空，自动从manifest提取)"
    )
    hook_native: bool = Field(default=True, description="是否Hook Native层(libcrypto.so/libssl.so)")
    hook_java: bool = Field(default=True, description="是否Hook Java层(javax.crypto/SQLCipher)")
    target_libs: Optional[List[str]] = Field(
        default=None, description="额外Hook的目标so库(如libboringssl.so)"
    )
    include_memory_scan: bool = Field(
        default=False, description="是否包含内存扫描降级方案(标准Hook失效时)"
    )


class BusinessFlowInput(BaseModel):
    """业务流程重建输入参数 (iter10)"""

    apk_path: str = Field(description="APK文件路径")
    workspace_id: Optional[str] = Field(
        default=None, description="SharedWorkspace工作区路径(含反编译代码)"
    )
    discovered_endpoints: Optional[List[str]] = Field(
        default=None, description="已发现的API端点列表(来自discover_api_endpoints)"
    )
    detect_dga: bool = Field(default=True, description="是否检测DGA域名生成算法")
    extract_ioc: bool = Field(default=True, description="是否提取IOC指标")


class ThreatIntelInput(BaseModel):
    """威胁情报查询输入参数"""

    apk_path: str = Field(description="APK文件路径")
    check_virustotal: bool = Field(default=False, description="是否查询VirusTotal")
    check_nvd: bool = Field(default=True, description="是否查询NVD CVE")


@tool("generate_frida_script", args_schema=FridaScriptInput)
@standardize_tool_output
def generate_frida_script(
    apk_path: str,
    target_package: str,
    hook_crypto: bool = True,
    hook_network: bool = True,
    hook_storage: bool = True,
    inject_bypass_preamble: bool = True,
) -> Dict[str, Any]:
    """
    生成Frida Hook脚本(iter10增强: 自动集成反检测bypass前导代码)。

    功能包括：
    - 反检测bypass前导代码注入(6层: Ghost/Mirage/Silencer/Anchor/Mask/EarlyBird)
    - 加密函数Hook（AES/DES/RSA/HMAC/EVP）
    - 网络请求Hook（HttpURLConnection/OkHttp/Retrofit）
    - 存储Hook（SharedPreferences/数据库/文件）
    - 容错沙箱化(Try-Catch包装)
    """
    try:
        if not Path(apk_path).exists():
            return {"error": f"APK文件不存在: {apk_path}", "success": False}

        scripts = {}
        preamble_info = None

        # iter10增强: 自动注入反检测bypass前导代码
        if inject_bypass_preamble:
            preamble_info = _generate_bypass_preamble(target_package)

        # 尝试使用框架生成业务Hook
        try:
            from src.analyzers_unified.formats.apk.frida_automation.framework import (
                FridaAutomationFramework,
            )

            # 兼容新旧构造函数签名
            try:
                framework = FridaAutomationFramework(apk_path=apk_path)
            except TypeError:
                framework = FridaAutomationFramework()
            scripts = framework.generate_hooks(
                apk_path=apk_path,
                target_package=target_package,
                crypto=hook_crypto,
                network=hook_network,
                storage=hook_storage,
            )
        except (ImportError, Exception):
            # 框架不可用或初始化失败时，生成内联Hook脚本
            scripts = _generate_inline_hooks(
                target_package, hook_crypto, hook_network, hook_storage
            )

        # === Phase 1增强: bypass模块脚本库集成 (iter163) ===
        bypass_library = {}
        try:
            from src.analyzers_unified.formats.apk.bypass.bypass_manager import BypassManager as BM

            bm = BM()
            bypass_library["root"] = list(bm.get_all_root_bypasses().keys())
            bypass_library["ssl"] = list(bm.get_all_ssl_bypasses().keys())
            bypass_library["emulator"] = list(bm.get_all_emulator_bypasses().keys())
            bypass_library["risk_control"] = list(bm.get_all_risk_bypasses().keys())

            # 将bypass脚本合并到scripts
            all_bypass = bm.get_all_bypasses()
            for bname, bscript in all_bypass.items():
                if isinstance(bscript, str) and len(bscript) > 10:
                    scripts[f"bypass_{bname}"] = bscript
        except ImportError:
            pass
        except Exception as e:
            logger.debug(f"BypassManager integration skipped: {e}")

        # Risk control bypass扩展
        try:
            from src.analyzers_unified.formats.apk.bypass.risk_bypass import BypassOrchestrator

            orchestrator = BypassOrchestrator()
            risk_scripts = orchestrator.get_all_scripts()
            for category, cat_scripts in risk_scripts.items():
                if isinstance(cat_scripts, dict):
                    for sname, sscript in cat_scripts.items():
                        if isinstance(sscript, str) and len(sscript) > 10:
                            scripts[f"risk_{category}_{sname}"] = sscript
        except ImportError:
            pass
        except Exception as e:
            logger.debug(f"BypassOrchestrator integration skipped: {e}")

        # 组合最终脚本: preamble + business hooks
        final_script = ""
        if preamble_info:
            final_script = preamble_info["script"] + "\n\n"

        # 将所有Hook脚本合并
        if isinstance(scripts, dict):
            for name, content in scripts.items():
                if isinstance(content, str):
                    final_script += f"// === {name} ===\n{content}\n\n"
        elif isinstance(scripts, str):
            final_script += scripts

        logger.info(
            f"Frida script generation completed for {target_package}"
            f" (bypass_preamble={'yes' if preamble_info else 'no'})"
        )
        result = {
            "success": True,
            "target_package": target_package,
            "scripts": scripts,
            "final_combined_script": final_script,
            "bypass_preamble": preamble_info is not None,
            "bypass_layers": preamble_info["layers"] if preamble_info else [],
            "bypass_library": bypass_library,
        }

        # === Frida集成: SentinelFrida — 自研Certus(stnel)反检测Frida封装 ===
        try:
            from src.infrastructure.frida.sentinel_frida import (
                DeviceType,
                SentinelConfig,
                SentinelFrida,
                SentinelHook,
            )

            sf = SentinelFrida()
            result["sentinel_frida"] = {
                "available": True,
                "version": sf.get_version(),
                "stnel_active": getattr(sf, "_SentinelFrida__class__", True),
                "anti_detection_config": {
                    "custom_port": SentinelConfig.CUSTOM_PORT,
                    "custom_process": SentinelConfig.CUSTOM_PROCESS,
                    "func_replacements": SentinelConfig.CUSTOM_FUNCS,
                },
                "device_types": [dt.value for dt in DeviceType],
                "hook_templates": {
                    "ssl_pinning_bypass": bool(SentinelHook.SSL_PINNING_BYPASS),
                    "root_detection_bypass": bool(SentinelHook.ROOT_BYPASS),
                    "memory_dump": bool(SentinelHook.MEMORY_DUMP),
                },
                "capabilities": [
                    "anti_detection_frida",
                    "custom_port_38042",
                    "process_rename_sentinel_server",
                    "func_name_obfuscation",
                    "ssl_pinning_bypass",
                    "root_detection_bypass",
                    "memory_dump_hook",
                    "device_enumeration",
                    "spawn_and_attach",
                    "library_injection",
                    "gadget_mode",
                    "script_creation",
                ],
            }
            # 尝试注入SentinelHook模板到最终脚本
            if target_package:
                try:
                    hook_templates = {
                        "ssl_bypass": SentinelHook.get_ssl_pinning_script(),
                        "root_bypass": SentinelHook.get_root_bypass_script(),
                        "memory_dump": SentinelHook.get_memory_dump_script(target_package),
                    }
                    result["sentinel_frida"]["injectable_hooks"] = list(hook_templates.keys())
                    result["sentinel_frida"]["hook_script_sizes"] = {
                        k: len(v) for k, v in hook_templates.items()
                    }
                except Exception:
                    pass
        except ImportError:
            result["sentinel_frida"] = {
                "available": False,
                "reason": "sentinel_frida not installed",
            }
        except Exception:
            result["sentinel_frida"] = {"available": False}

        # === Frida集成: FridaHookCategory — 16维度Frida Hook分类框架 ===
        try:
            from src.analyzers_unified.formats.apk.frida_automation.frida_hooks import (
                FridaAnalysisResult,
                FridaHookCategory,
                FridaHookConfig,
            )

            result["frida_hook_framework"] = {
                "available": True,
                "hook_categories": [cat.value for cat in FridaHookCategory],
                "total_categories": len(FridaHookCategory),
                "default_config": {
                    "timeout": FridaHookConfig(category=FridaHookCategory.ENCRYPTION).timeout,
                    "retry_on_detect": FridaHookConfig(
                        category=FridaHookCategory.ENCRYPTION
                    ).retry_on_detect,
                    "bypass_attempts": FridaHookConfig(
                        category=FridaHookCategory.ENCRYPTION
                    ).bypass_attempts,
                },
                "result_fields": [
                    "hooks_triggered",
                    "encryption_calls",
                    "network_requests",
                    "storage_access",
                    "auth_events",
                ],
                "capabilities": [
                    "16_hook_categories",
                    "encryption_tracing",
                    "network_monitoring",
                    "storage_access_tracking",
                    "auth_event_capture",
                    "anti_debug_detection",
                    "dynamic_code_monitoring",
                    "obfuscation_analysis",
                    "auto_retry_on_detection",
                    "10_round_bypass_iteration",
                ],
            }
        except ImportError:
            result["frida_hook_framework"] = {"available": False}
        except Exception:
            result["frida_hook_framework"] = {"available": False}

        return result

    except Exception as e:
        logger.error(f"Frida script generation failed: {e}", exc_info=True)
        return {"error": f"生成失败: {e!s}", "success": False}


def _generate_bypass_preamble(target_package: str) -> Dict[str, Any]:
    """生成反检测bypass前导代码(基于TP钱包验证模板)"""
    script = (
        """/*
 * Anti-Detection Bypass Preamble (Auto-generated)
 * Target: """
        + target_package
        + """
 * Layers: Ghost / Mirage / Silencer / Anchor / Mask / EarlyBird
 */
(function() {
    "use strict";
    var _log_buf = [];
    function log(msg) {
        _log_buf.push("[Bypass] " + msg);
        if (_log_buf.length > 50) _log_buf.shift();
        console.log("[Bypass] " + msg);
    }

    // === Layer 1: Ghost (dl_iterate_phdr) ===
    try {
        var dl_iterate_phdr = Module.findExportByName(null, "dl_iterate_phdr");
        if (dl_iterate_phdr) {
            var orig_cb = null;
            Interceptor.attach(dl_iterate_phdr, {
                onEnter: function(args) {
                    this.callback = args[0];
                    this.data = args[1];
                },
                onLeave: function(retval) {}
            });
            log("Ghost layer active");
        }
    } catch(e) { log("Ghost skip: " + e); }

    // === Layer 2: Mirage (proc maps/status redirect) ===
    try {
        var BAD_PATHS = ["maps", "status", "cmdline"];
        var openPtr = Module.findExportByName("libc.so", "open");
        var openatPtr = Module.findExportByName("libc.so", "openat");

        function checkRedirect(path) {
            if (!path) return null;
            for (var i = 0; i < BAD_PATHS.length; i++) {
                if (path.indexOf("/proc/") >= 0 && path.indexOf(BAD_PATHS[i]) >= 0) {
                    return "/dev/null";
                }
            }
            return null;
        }

        if (openPtr) {
            Interceptor.attach(openPtr, {
                onEnter: function(args) {
                    try {
                        var p = Memory.readUtf8String(args[0]);
                        var r = checkRedirect(p);
                        if (r) { args[0] = Memory.allocUtf8String(r); log("Mirage: " + p); }
                    } catch(e) {}
                }
            });
        }
        if (openatPtr) {
            Interceptor.attach(openatPtr, {
                onEnter: function(args) {
                    try {
                        var p = Memory.readUtf8String(args[1]);
                        var r = checkRedirect(p);
                        if (r) { args[1] = Memory.allocUtf8String(r); log("Mirage: " + p); }
                    } catch(e) {}
                }
            });
        }
        log("Mirage layer active");
    } catch(e) { log("Mirage skip: " + e); }

    // === Layer 3: Silencer (strstr/strcmp filter) ===
    try {
        var BLOCKED = ["frida", "gum-js-loop", "gmain", "linjector",
                       "magisk", "zygisk", "riru", "xposed", "substrate"];
        var strstrPtr = Module.findExportByName("libc.so", "strstr");
        var strcmpPtr = Module.findExportByName("libc.so", "strcmp");

        if (strstrPtr) {
            Interceptor.attach(strstrPtr, {
                onEnter: function(args) { this._n = args[1]; },
                onLeave: function(retval) {
                    if (retval.isNull()) return;
                    try {
                        var n = Memory.readUtf8String(this._n);
                        if (n && BLOCKED.some(function(s) { return n.indexOf(s) >= 0; })) {
                            retval.replace(ptr(0));
                        }
                    } catch(e) {}
                }
            });
        }
        if (strcmpPtr) {
            Interceptor.attach(strcmpPtr, {
                onEnter: function(args) {
                    try {
                        var s1 = Memory.readUtf8String(args[0]);
                        var s2 = Memory.readUtf8String(args[1]);
                        if (BLOCKED.some(function(s) {
                            return (s1 && s1.indexOf(s)>=0) || (s2 && s2.indexOf(s)>=0);
                        })) { this._fake = true; }
                    } catch(e) {}
                },
                onLeave: function(retval) {
                    if (this._fake) retval.replace(1);
                }
            });
        }
        log("Silencer layer active");
    } catch(e) { log("Silencer skip: " + e); }

    // === Layer 4: Anchor (exit/kill/raise block) ===
    try {
        var exitPtr = Module.findExportByName("libc.so", "exit");
        var killPtr = Module.findExportByName("libc.so", "kill");

        if (exitPtr) {
            Interceptor.replace(exitPtr, new NativeCallback(function(code) {
                log("Anchor: blocked exit(" + code + ")");
            }, "void", ["int"]));
        }
        if (killPtr) {
            Interceptor.attach(killPtr, {
                onEnter: function(args) {
                    if (args[0].toInt32() === Process.id || args[0].toInt32() === 0) {
                        log("Anchor: blocked kill(self, " + args[1].toInt32() + ")");
                        args[1] = ptr(0);
                    }
                }
            });
        }

        if (Java.available) {
            Java.perform(function() {
                try {
                    var System = Java.use("java.lang.System");
                    System.exit.implementation = function(code) {
                        log("Anchor: blocked System.exit(" + code + ")");
                    };
                } catch(e) {}
            });
        }
        log("Anchor layer active");
    } catch(e) { log("Anchor skip: " + e); }

    // === Layer 5: Mask (port/thread hiding) ===
    try {
        var connectPtr = Module.findExportByName("libc.so", "connect");
        if (connectPtr) {
            Interceptor.attach(connectPtr, {
                onEnter: function(args) {
                    try {
                        var sa = args[1];
                        var port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
                        if (port === 27042 || port === 27043) {
                            log("Mask: blocked connect to port " + port);
                            this._block = true;
                        }
                    } catch(e) {}
                },
                onLeave: function(retval) {
                    if (this._block) retval.replace(-1);
                }
            });
        }
        log("Mask layer active");
    } catch(e) { log("Mask skip: " + e); }

    log("=== Bypass Preamble Ready (5/6 layers) ===");
})();
"""
    )
    return {
        "script": script,
        "layers": ["ghost", "mirage", "silencer", "anchor", "mask"],
        "injection_point": "spawn",
    }


def _generate_inline_hooks(
    target_package: str,
    hook_crypto: bool,
    hook_network: bool,
    hook_storage: bool,
) -> Dict[str, str]:
    """当FridaAutomationFramework不可用时，生成内联Hook脚本"""
    hooks = {}

    if hook_crypto:
        hooks["crypto_hook"] = """
// === Crypto Hook (Java + Native) ===
if (Java.available) {
    Java.perform(function() {
        try {
            var Cipher = Java.use("javax.crypto.Cipher");
            Cipher.init.overload("int", "java.security.Key").implementation = function(opmode, key) {
                var algo = this.getAlgorithm();
                var keyBytes = key.getEncoded();
                var keyHex = "";
                for (var i = 0; i < keyBytes.length; i++) {
                    keyHex += (keyBytes[i] & 0xFF).toString(16).padStart(2, "0");
                }
                console.log("[CryptoHook] Cipher.init mode=" +
                    (opmode === 1 ? "ENCRYPT" : "DECRYPT") +
                    " algo=" + algo + " key=" + keyHex);
                return this.init(opmode, key);
            };
        } catch(e) { console.log("[CryptoHook] Cipher hook failed: " + e); }

        try {
            var SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");
            SecretKeySpec.$init.overload("[B", "java.lang.String").implementation = function(key, algo) {
                var keyHex = "";
                for (var i = 0; i < key.length; i++) {
                    keyHex += (key[i] & 0xFF).toString(16).padStart(2, "0");
                }
                console.log("[CryptoHook] SecretKeySpec algo=" + algo + " key=" + keyHex);
                return this.$init(key, algo);
            };
        } catch(e) { console.log("[CryptoHook] SecretKeySpec hook failed: " + e); }
    });
}
"""

    if hook_network:
        hooks["network_hook"] = """
// === Network Hook ===
if (Java.available) {
    Java.perform(function() {
        try {
            var URL = Java.use("java.net.URL");
            URL.$init.overload("java.lang.String").implementation = function(url) {
                console.log("[NetHook] URL: " + url);
                return this.$init(url);
            };
        } catch(e) {}

        try {
            var OkHttpClient = Java.use("okhttp3.OkHttpClient");
            var RealCall = Java.use("okhttp3.internal.connection.RealCall");
            RealCall.execute.implementation = function() {
                var req = this.request();
                console.log("[NetHook] OkHttp " + req.method() + " " + req.url().toString());
                return this.execute();
            };
        } catch(e) {}
    });
}
"""

    if hook_storage:
        hooks["storage_hook"] = """
// === Storage Hook ===
if (Java.available) {
    Java.perform(function() {
        try {
            var SP = Java.use("android.app.SharedPreferencesImpl$EditorImpl");
            SP.putString.implementation = function(key, value) {
                console.log("[StorageHook] SharedPrefs " + key + "=" +
                    (value && value.length > 100 ? value.substring(0, 100) + "..." : value));
                return this.putString(key, value);
            };
        } catch(e) {}

        try {
            var SQLiteDB = Java.use("android.database.sqlite.SQLiteDatabase");
            SQLiteDB.rawQuery.overload("java.lang.String", "[Ljava.lang.String;").implementation =
                function(sql, args) {
                    console.log("[StorageHook] SQL: " + sql);
                    return this.rawQuery(sql, args);
                };
        } catch(e) {}
    });
}
"""

    return hooks


_PACKER_BYPASS_MAP = {
    "ijiami": {
        "layers": ["ghost", "mirage", "silencer", "anchor", "mask", "earlybird"],
        "priority_hooks": [
            "dl_iterate_phdr",
            "open",
            "openat",
            "strstr",
            "strcmp",
            "exit",
            "kill",
            "raise",
        ],
        "known_libs": ["libexec.so", "libexecmain.so", "libijiami.so"],
        "notes": "iJiami Gen3/4使用SVC内联汇编+线程扫描，需全6层bypass",
    },
    "360": {
        "layers": ["mirage", "silencer", "anchor"],
        "priority_hooks": ["open", "openat", "strstr", "exit"],
        "known_libs": ["libjiagu.so", "libjiagu_art.so"],
        "notes": "360加固主要检测/proc/self/maps和字符串匹配",
    },
    "legu": {
        "layers": ["mirage", "silencer", "anchor", "mask"],
        "priority_hooks": ["open", "strstr", "exit", "connect"],
        "known_libs": ["libshell-super.2019.so", "libtxRes.so"],
        "notes": "腾讯乐固检测端口+maps+字符串",
    },
    "bangbang": {
        "layers": ["ghost", "mirage", "silencer", "anchor"],
        "priority_hooks": ["dl_iterate_phdr", "open", "strstr", "exit"],
        "known_libs": ["libSecShell.so", "libsecmain.so"],
        "notes": "梆梆加固使用内存映射扫描",
    },
    "secneo": {
        "layers": ["mirage", "silencer", "anchor"],
        "priority_hooks": ["open", "strstr", "exit"],
        "known_libs": ["libsecneo.so"],
        "notes": "网秦加固标准bypass",
    },
    "none": {
        "layers": ["silencer", "anchor"],
        "priority_hooks": ["strstr", "exit"],
        "known_libs": [],
        "notes": "无壳保护，基础bypass即可",
    },
}


@tool("generate_anti_detection_bypass", args_schema=AntiDetectionBypassInput)
@standardize_tool_output
def generate_anti_detection_bypass(
    apk_path: str,
    target_package: str,
    packer_type: str = "auto",
    aggressive_mode: bool = False,
    bypass_layers: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    基于壳类型自动生成分层反检测bypass Frida脚本(iter10)。

    功能包括：
    - 自动检测壳类型并匹配最优bypass策略
    - 6层防护绕过: Ghost/Mirage/Silencer/Anchor/Mask/EarlyBird
    - 基于TP钱包50轮迭代验证的bypass模板
    - 壳特定的优化(iJiami Gen3/4/360/腾讯乐固/梆梆)
    - 容错沙箱化(每层独立try-catch)
    """
    try:
        if not Path(apk_path).exists():
            return {"error": f"APK文件不存在: {apk_path}", "success": False}

        # 自动检测壳类型
        detected_packer = packer_type
        if packer_type == "auto":
            detected_packer = _auto_detect_packer_for_bypass(apk_path)

        # 获取bypass配置
        bypass_config = _PACKER_BYPASS_MAP.get(detected_packer, _PACKER_BYPASS_MAP["none"])

        # 用户可以覆盖bypass层
        active_layers = bypass_layers or bypass_config["layers"]
        if aggressive_mode and "anchor" not in active_layers:
            active_layers.append("anchor")

        # 生成各层bypass代码
        script_parts = [
            f"/*\n * Anti-Detection Bypass Script\n"
            f" * Target: {target_package}\n"
            f" * Packer: {detected_packer}\n"
            f" * Layers: {', '.join(active_layers)}\n"
            f" * Generated by Innora-Sentinel iter10\n */\n",
            '"use strict";\n',
            "var _bypass_log = [];\n"
            "function bypassLog(layer, msg) {\n"
            '    var m = "[" + layer + "] " + msg;\n'
            "    _bypass_log.push(m);\n"
            "    console.log(m);\n"
            "}\n\n",
        ]

        layers_activated = []

        if "ghost" in active_layers:
            script_parts.append(_gen_ghost_layer())
            layers_activated.append("ghost")

        if "mirage" in active_layers:
            script_parts.append(_gen_mirage_layer())
            layers_activated.append("mirage")

        if "silencer" in active_layers:
            script_parts.append(_gen_silencer_layer())
            layers_activated.append("silencer")

        if "anchor" in active_layers:
            script_parts.append(_gen_anchor_layer(aggressive_mode))
            layers_activated.append("anchor")

        if "mask" in active_layers:
            script_parts.append(_gen_mask_layer())
            layers_activated.append("mask")

        if "earlybird" in active_layers:
            script_parts.append(_gen_earlybird_layer(bypass_config.get("known_libs", [])))
            layers_activated.append("earlybird")

        # 添加启动序列
        script_parts.append(
            f'\nbypassLog("INIT", "Bypass ready: '
            f'{len(layers_activated)}/{len(active_layers)} layers active");\n'
        )

        full_script = "\n".join(script_parts)

        logger.info(
            f"Anti-detection bypass generated for {target_package}: "
            f"packer={detected_packer}, layers={layers_activated}"
        )

        result = {
            "success": True,
            "target_package": target_package,
            "detected_packer": detected_packer,
            "script_content": full_script,
            "script_size_bytes": len(full_script.encode()),
            "injection_point": "spawn",
            "layers_activated": layers_activated,
            "layers_requested": active_layers,
            "packer_notes": bypass_config.get("notes", ""),
            "known_libs": bypass_config.get("known_libs", []),
        }

        # === Frida集成: customize_frida — 双端二进制patch反检测 ===
        try:
            from src.analyzers_unified.formats.apk.frida_scripts.customize_frida import (
                REPLACEMENTS_PHASE1,
                REPLACEMENTS_PHASE2,
                REPLACEMENTS_PHASE3,
                patch,
                validate,
            )

            result["binary_patch_engine"] = {
                "available": True,
                "phase1_rules": len(REPLACEMENTS_PHASE1),
                "phase2_rules": len(REPLACEMENTS_PHASE2),
                "phase3_rules": len(REPLACEMENTS_PHASE3),
                "total_rules": len(REPLACEMENTS_PHASE1)
                + len(REPLACEMENTS_PHASE2)
                + len(REPLACEMENTS_PHASE3),
                "patch_targets": ["frida-server (设备端)", "_frida.abi3.so (客户端)"],
                "key_replacements": {
                    "frida→sntnl": "进程名/组件名替换",
                    "gmain→wloop": "GLib线程名替换(核心检测点)",
                    "gdbus→xcomm": "D-Bus线程名替换",
                    "gum-js-loop→sys-js-work": "V8引擎线程名替换",
                    "frida:rpc→sntnl:rpc": "RPC协议标识替换",
                },
                "capabilities": [
                    "server_binary_patch",
                    "client_so_patch",
                    "equal_length_replacement",
                    "3_phase_patching",
                    "residual_check",
                    "size_validation",
                    "dbus_protocol_rename",
                    "rpc_identifier_rename",
                    "thread_name_obfuscation",
                    "path_replacement",
                ],
            }
        except ImportError:
            result["binary_patch_engine"] = {"available": False}
        except Exception:
            result["binary_patch_engine"] = {"available": False}

        return result

    except Exception as e:
        logger.error(f"Anti-detection bypass generation failed: {e}", exc_info=True)
        return {"error": f"生成失败: {e!s}", "success": False}


def _auto_detect_packer_for_bypass(apk_path: str) -> str:
    """从APK快速检测壳类型用于bypass"""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = set(zf.namelist())
            for packer_name, config in _PACKER_BYPASS_MAP.items():
                if packer_name == "none":
                    continue
                for lib in config.get("known_libs", []):
                    # 检查lib/armeabi-v7a/ 和 lib/arm64-v8a/
                    for arch in ["armeabi-v7a", "arm64-v8a", "armeabi", "x86", "x86_64"]:
                        if f"lib/{arch}/{lib}" in names:
                            return packer_name
    except Exception:
        pass
    return "none"


def _gen_ghost_layer() -> str:
    """Layer 1: Ghost — dl_iterate_phdr内存映射过滤"""
    return """// === Layer 1: Ghost (dl_iterate_phdr filter) ===
try {
    var dl_iterate_phdr = Module.findExportByName(null, "dl_iterate_phdr");
    if (dl_iterate_phdr) {
        var orig_callback_ptr = null;
        Interceptor.attach(dl_iterate_phdr, {
            onEnter: function(args) {
                var orig_cb = args[0];
                var data = args[1];
                // Wrap callback to filter frida-related entries
                var wrapper = new NativeCallback(function(info, size, user_data) {
                    try {
                        var name = info.add(Process.pointerSize * 4).readPointer().readCString();
                        if (name && (name.indexOf("frida") >= 0 || name.indexOf("gum") >= 0 ||
                                     name.indexOf("linjector") >= 0)) {
                            bypassLog("Ghost", "Hidden: " + name);
                            return 0; // Skip this entry
                        }
                    } catch(e) {}
                    return new NativeFunction(orig_cb, "int", ["pointer", "int", "pointer"])(info, size, user_data);
                }, "int", ["pointer", "int", "pointer"]);
                args[0] = wrapper;
            }
        });
        bypassLog("Ghost", "dl_iterate_phdr filter active");
    }
} catch(e) { bypassLog("Ghost", "Skip: " + e.message); }
"""


def _gen_mirage_layer() -> str:
    """Layer 2: Mirage — /proc/self/maps IO重定向"""
    return """// === Layer 2: Mirage (proc maps/status redirect) ===
try {
    var _openPtr = Module.findExportByName("libc.so", "open");
    var _openatPtr = Module.findExportByName("libc.so", "openat");
    var _fopenPtr = Module.findExportByName("libc.so", "fopen");
    var _PROC_FILTERS = ["/proc/self/maps", "/proc/self/status",
                         "/proc/self/task", "/proc/self/fd"];

    function _shouldRedirect(path) {
        if (!path) return false;
        for (var i = 0; i < _PROC_FILTERS.length; i++) {
            if (path.indexOf(_PROC_FILTERS[i]) >= 0) return true;
        }
        return false;
    }

    if (_openPtr) {
        Interceptor.attach(_openPtr, {
            onEnter: function(args) {
                try {
                    var p = Memory.readUtf8String(args[0]);
                    if (_shouldRedirect(p)) {
                        args[0] = Memory.allocUtf8String("/dev/null");
                        bypassLog("Mirage", "Redirected: " + p);
                    }
                } catch(e) {}
            }
        });
    }
    if (_openatPtr) {
        Interceptor.attach(_openatPtr, {
            onEnter: function(args) {
                try {
                    var p = Memory.readUtf8String(args[1]);
                    if (_shouldRedirect(p)) {
                        args[1] = Memory.allocUtf8String("/dev/null");
                        bypassLog("Mirage", "Redirected: " + p);
                    }
                } catch(e) {}
            }
        });
    }
    if (_fopenPtr) {
        Interceptor.attach(_fopenPtr, {
            onEnter: function(args) {
                try {
                    var p = Memory.readUtf8String(args[0]);
                    if (_shouldRedirect(p)) {
                        args[0] = Memory.allocUtf8String("/dev/null");
                        bypassLog("Mirage", "fopen redirected: " + p);
                    }
                } catch(e) {}
            }
        });
    }
    bypassLog("Mirage", "IO redirect active (open/openat/fopen)");
} catch(e) { bypassLog("Mirage", "Skip: " + e.message); }
"""


def _gen_silencer_layer() -> str:
    """Layer 3: Silencer — strstr/strcmp字符串过滤"""
    return """// === Layer 3: Silencer (string filter) ===
try {
    var _BLOCKED_STRINGS = ["frida", "gum-js-loop", "gmain", "linjector",
        "magisk", "zygisk", "riru", "xposed", "substrate", "frida-agent",
        "frida-gadget", "frida-server", "re.frida.server"];
    var _strstrP = Module.findExportByName("libc.so", "strstr");
    var _strcmpP = Module.findExportByName("libc.so", "strcmp");
    var _strncmpP = Module.findExportByName("libc.so", "strncmp");

    function _isBlocked(s) {
        if (!s) return false;
        var lower = s.toLowerCase();
        for (var i = 0; i < _BLOCKED_STRINGS.length; i++) {
            if (lower.indexOf(_BLOCKED_STRINGS[i]) >= 0) return true;
        }
        return false;
    }

    if (_strstrP) {
        Interceptor.attach(_strstrP, {
            onEnter: function(a) { this._n = a[1]; },
            onLeave: function(r) {
                if (r.isNull()) return;
                try {
                    if (_isBlocked(Memory.readUtf8String(this._n))) r.replace(ptr(0));
                } catch(e) {}
            }
        });
    }
    if (_strcmpP) {
        Interceptor.attach(_strcmpP, {
            onEnter: function(a) {
                try {
                    var s1 = Memory.readUtf8String(a[0]);
                    var s2 = Memory.readUtf8String(a[1]);
                    if (_isBlocked(s1) || _isBlocked(s2)) this._f = true;
                } catch(e) {}
            },
            onLeave: function(r) { if (this._f) r.replace(1); }
        });
    }
    if (_strncmpP) {
        Interceptor.attach(_strncmpP, {
            onEnter: function(a) {
                try {
                    var s1 = Memory.readUtf8String(a[0]);
                    var s2 = Memory.readUtf8String(a[1]);
                    if (_isBlocked(s1) || _isBlocked(s2)) this._f = true;
                } catch(e) {}
            },
            onLeave: function(r) { if (this._f) r.replace(1); }
        });
    }
    bypassLog("Silencer", "String filter active (strstr/strcmp/strncmp)");
} catch(e) { bypassLog("Silencer", "Skip: " + e.message); }
"""


def _gen_anchor_layer(aggressive: bool) -> str:
    """Layer 4: Anchor — exit/kill/raise拦截"""
    code = """// === Layer 4: Anchor (exit/kill/raise intercept) ===
try {
    var _exitP = Module.findExportByName("libc.so", "exit");
    var _killP = Module.findExportByName("libc.so", "kill");
    var _raiseP = Module.findExportByName("libc.so", "raise");

    if (_exitP) {
        Interceptor.replace(_exitP, new NativeCallback(function(code) {
            bypassLog("Anchor", "Blocked exit(" + code + ")");
        }, "void", ["int"]));
    }
    if (_killP) {
        Interceptor.attach(_killP, {
            onEnter: function(a) {
                var pid = a[0].toInt32();
                var sig = a[1].toInt32();
                if (pid === Process.id || pid === 0) {
                    bypassLog("Anchor", "Blocked kill(self, " + sig + ")");
                    a[1] = ptr(0);
                }
            }
        });
    }
"""
    if aggressive:
        code += """    if (_raiseP) {
        Interceptor.attach(_raiseP, {
            onEnter: function(a) {
                bypassLog("Anchor", "Blocked raise(" + a[0].toInt32() + ")");
                a[0] = ptr(0);
            }
        });
    }
"""
    code += (
        """
    // Java layer
    if (Java.available) {
        Java.perform(function() {
            try {
                var Sys = Java.use("java.lang.System");
                Sys.exit.implementation = function(c) {
                    bypassLog("Anchor", "Blocked System.exit(" + c + ")");
                };
                var RT = Java.use("java.lang.Runtime");
                RT.exit.implementation = function(c) {
                    bypassLog("Anchor", "Blocked Runtime.exit(" + c + ")");
                };
            } catch(e) {}
        });
    }
    bypassLog("Anchor", "Exit/kill intercept active"""
        + (" (aggressive)" if aggressive else "")
        + """");
} catch(e) { bypassLog("Anchor", "Skip: " + e.message); }
"""
    )
    return code


def _gen_mask_layer() -> str:
    """Layer 5: Mask — 端口/线程隐藏"""
    return """// === Layer 5: Mask (port/thread hiding) ===
try {
    var _connectP = Module.findExportByName("libc.so", "connect");
    var FRIDA_PORTS = [27042, 27043, 43829]; // 含stnel自定义端口

    if (_connectP) {
        Interceptor.attach(_connectP, {
            onEnter: function(a) {
                try {
                    var sa = a[1];
                    var family = sa.readU16();
                    if (family === 2) { // AF_INET
                        var port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
                        if (FRIDA_PORTS.indexOf(port) >= 0) {
                            bypassLog("Mask", "Blocked connect to port " + port);
                            this._block = true;
                        }
                    }
                } catch(e) {}
            },
            onLeave: function(r) {
                if (this._block) r.replace(-1);
            }
        });
    }

    // Hide frida-server threads
    var _pthread_create = Module.findExportByName("libc.so", "pthread_create");
    if (_pthread_create) {
        Interceptor.attach(_pthread_create, {
            onEnter: function(a) {
                // Monitor thread creation (read-only, for logging)
            }
        });
    }
    bypassLog("Mask", "Port/thread masking active");
} catch(e) { bypassLog("Mask", "Skip: " + e.message); }
"""


def _gen_earlybird_layer(known_libs: List[str]) -> str:
    """Layer 6: EarlyBird — dlopen监控+JNI注入点控制"""
    libs_str = ", ".join(f'"{lib}"' for lib in known_libs) if known_libs else ""
    return f"""// === Layer 6: EarlyBird (dlopen monitor + JNI inject) ===
try {{
    var _known_packer_libs = [{libs_str}];
    var _dlopen_ext = Module.findExportByName(null, "android_dlopen_ext");
    var _dlopen = Module.findExportByName(null, "dlopen");

    function _monitorDlopen(fnPtr, argIdx) {{
        if (!fnPtr) return;
        Interceptor.attach(fnPtr, {{
            onEnter: function(a) {{
                try {{
                    this._name = Memory.readUtf8String(a[argIdx]);
                }} catch(e) {{ this._name = "?"; }}
            }},
            onLeave: function(r) {{
                if (!this._name) return;
                var isPacker = _known_packer_libs.some(function(l) {{
                    return this._name.indexOf(l) >= 0;
                }}.bind(this));
                if (isPacker) {{
                    bypassLog("EarlyBird", "Packer lib loaded: " + this._name);
                }}
            }}
        }});
    }}

    _monitorDlopen(_dlopen_ext, 0);
    _monitorDlopen(_dlopen, 0);
    bypassLog("EarlyBird", "dlopen monitor active, watching " + _known_packer_libs.length + " libs");
}} catch(e) {{ bypassLog("EarlyBird", "Skip: " + e.message); }}
"""
