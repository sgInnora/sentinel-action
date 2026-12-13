"""
Sentinel stnel (Certus Frida) 全局配置
=======================================

项目级统一声明，所有模块必须通过此文件获取 Frida/stnel 实例。

使用方式:
    from src.infrastructure.frida.stnel_global import (
        get_frida_module,       # 获取 frida/stnel 模块
        get_stnel_config,       # 获取配置字典
        STNEL_AVAILABLE,        # stnel 是否可用
        FRIDA_MODULE,           # frida/stnel 模块引用
    )

环境变量:
    SENTINEL_STNEL_PATH  — 覆盖默认的 stnel 构建路径
    SENTINEL_FRIDA_PORT  — 覆盖默认端口 (默认 43829)
    SENTINEL_FRIDA_PROCESS — 覆盖默认进程名 (默认 stnel-server)

架构:
    应用代码 → stnel_global.py → stnel(Certus) / frida(fallback)
"""

import logging
import os
import shutil
import sys
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.domain.mobile.dynamic.frida_cli import frida_cli as _domain_frida_cli
from src.domain.mobile.dynamic.frida_cli import frida_ps as _domain_frida_ps


logger = logging.getLogger(__name__)

# =============================================================================
# stnel 路径配置 (优先级: 环境变量 → 默认构建路径)
# =============================================================================

_DEFAULT_STNEL_PATH = "/Users/anwu/Documents/code/tools/frida/build/subprojects/frida-python"

STNEL_PATH = os.environ.get("SENTINEL_STNEL_PATH", _DEFAULT_STNEL_PATH)

# certus teardown (Session.detach / Script.unload) auto-timeout — root fix lives
# in certus core.py (tools/frida, commit 497c824e). Keep this BELOW the isolated
# worker cleanup budget (2.0s) so worker-side cleanup observes a clean return
# (api_cleanup_ok=true) instead of the historical hang→abandon path. Inherited
# by spawn/attach worker subprocesses (they import this module). Set to 0 to
# restore certus block-forever behaviour.
os.environ.setdefault("CERTUS_CLEANUP_TIMEOUT", "1.5")

# =============================================================================
# 反检测配置
# =============================================================================

STNEL_CONFIG = {
    # 端口 (非默认 27042, stnel使用43829)
    "port": int(os.environ.get("SENTINEL_FRIDA_PORT", "43829")),
    # 进程名 (非默认 frida-server)
    "process_name": os.environ.get("SENTINEL_FRIDA_PROCESS", "certus-runtime"),
    # Python包名 (pip: certus)
    "python_package": "certus",
    # 函数名替换映射 (certus vs frida)
    "func_replacements": {
        "frida": "certus",
        "frida-server": "certus-runtime",
        "frida-inject": "certus-inject",
        "frida:rpc": "certus:rpc",
    },
    # 连接超时
    "connect_timeout": 30,
    "reconnect_retries": 3,
    # stnel 源码路径
    "source_path": "/Users/anwu/Documents/code/tools/frida",
    # stnel Python 包路径
    "python_path": STNEL_PATH,
    # stnel 版本
    "version": "17.27.4",
    # 设备端二进制路径
    "device_binaries": {
        "server": "/system/bin/certus-runtime",
        "inject": "/system/bin/certus-inject",
    },
    # 已知设备 (serial → 本地转发端口)
    "devices": {
        "48081FDAP0077T": {  # Pixel 9 Pro (caiman)
            "name": "Pixel 9 Pro",
            "codename": "caiman",
            "local_port": 43829,
            "remote_port": 43829,
            "method": "usb",
        },
        "3C111JEKB12511": {  # Pixel 8a (akita) USB; host 43830 → device port
            # IASRS L2c rotates the device-side certus port every boot; the
            # bringup script detects it and exports SENTINEL_FRIDA_PORT.
            "name": "Pixel 8a",
            "codename": "akita",
            "local_port": 43830,
            "remote_port": int(os.environ.get("SENTINEL_FRIDA_PORT", "43829")),
            "method": "usb",
        },
    },
    # Java bridge 路径 (优先级: 环境变量 SENTINEL_JAVA_BRIDGE → stnel-tools/bridges/java.js)
    # Certus runtime 无内置 Java bridge — 必须 prepend java.js + 追加 globalThis.Java = bridge;
    # 正确文件: subprojects/stnel-tools/bridges/java.js (var bridge = function(){...}())
    # hooks/java_bridge.js 版本不含 var bridge= 赋值, 不可直接用
    "java_bridge": os.environ.get(
        "SENTINEL_JAVA_BRIDGE",
        "/Users/anwu/Documents/code/tools/frida/subprojects/stnel-tools/bridges/java.js",
    ),
    # Hook 脚本库 (SENTINEL_HOOKS_DIR > this > repo avd_customization)
    "hooks_dir": os.environ.get(
        "SENTINEL_HOOKS_DIR",
        "/Users/anwu/Documents/code/tools/pixel9pro_root/hooks",
    ),
    # AVD反检测hooks
    "anti_detection_hooks": "/Users/anwu/Documents/code/Innora_dev/Innora-Sentinel/scripts/avd_customization/anti_detection_hooks.js",
    # 平台规则
    "platform_rules": {
        "macos": "必须从源码编译，不能二进制patch（codesign限制）",
        "android": "二进制patch可行，ELF无签名校验",
    },
    # 关键限制
    "limitations": {
        # Certus runtime 无内置 Java bridge (2026-06-14 E2E 实测确认).
        # 必须 prepend java.js + globalThis.Java = bridge; 才能使用 Java.* API.
        "no_builtin_java_bridge": True,
        "single_attach_per_process": True,
        "must_os_exit": True,
        "large_module_enum_crash_risk": True,
    },
}

# =============================================================================
# stnel 模块加载 (单例)
# =============================================================================

STNEL_AVAILABLE = False
FRIDA_AVAILABLE = False
FRIDA_MODULE: Any = None
_frida_module_loaded = False


def frida_cli() -> str:
    """Which frida-compatible CLI to shell out to.

    The project rule is certus (a hardened rebrand) rather than the public frida CLI, because the public
    binary is fingerprinted by RASP SDKs. The rebrand keeps the same command line, so the choice lives in
    exactly one place — `src/domain/mobile/dynamic/frida_cli.py` — because `src/domain/` may not import
    infrastructure. This wrapper keeps the infrastructure-side name working and documents the order:
    `SENTINEL_FRIDA_BIN`, then `certus` when installed, then `frida`.
    """
    return _domain_frida_cli()


def frida_ps() -> str:
    """The process-listing companion to :func:`frida_cli`, resolved the same way."""
    return _domain_frida_ps()


def _load_frida_module() -> Any:
    """加载 frida/stnel 模块 (优先 stnel)"""
    global STNEL_AVAILABLE, FRIDA_AVAILABLE, FRIDA_MODULE, _frida_module_loaded

    if _frida_module_loaded:
        return FRIDA_MODULE

    # 先把新版 certus SDK 路径插到 sys.path 最前，确保 import 到 17.27.4 而非 site-packages 旧 frida
    if STNEL_PATH and STNEL_PATH not in sys.path:
        sys.path.insert(0, STNEL_PATH)

    # 1. 尝试 certus (新版 17.27.4 rebrand — Python 包名保持 frida)
    try:
        import frida as certus

        STNEL_AVAILABLE = True
        FRIDA_AVAILABLE = True
        FRIDA_MODULE = certus
        logger.debug("certus (frida 17.27.4 rebrand) loaded successfully")
        _frida_module_loaded = True
        return FRIDA_MODULE
    except ImportError:
        logger.debug("certus not available, trying stnel import path...")

    # 2. 尝试通过路径导入 (fallback: 确保源码目录在 sys.path)
    try:
        import frida as _certus_fallback

        STNEL_AVAILABLE = True
        FRIDA_AVAILABLE = True
        FRIDA_MODULE = _certus_fallback
        logger.debug(f"certus loaded via path fallback from {STNEL_PATH}")
        _frida_module_loaded = True
        return FRIDA_MODULE
    except ImportError:
        pass

    # ⚠️ 不再降级到原版frida — 原版frida容易被反检测
    logger.error(
        "certus 不可用。"
        "请确认 certus.pth 存在于 site-packages 或 PYTHONPATH 包含 stnel-python 目录。"
        "禁止使用原版frida (太容易被反检测)。"
    )
    _frida_module_loaded = True
    return None


def get_frida_module() -> Any:
    """获取 frida/stnel 模块 (优先 stnel，降级 frida)

    Returns:
        frida/stnel 模块，不可用时返回 None
    """
    return _load_frida_module()


def get_stnel_config() -> Dict[str, Any]:
    """获取 stnel 全局配置字典

    Returns:
        配置字典，包含端口、进程名、函数替换等
    """
    config = dict(STNEL_CONFIG)
    config["stnel_available"] = STNEL_AVAILABLE
    config["frida_available"] = FRIDA_AVAILABLE
    return config


def is_stnel_ready() -> bool:
    """检查 stnel 是否就绪

    Returns:
        True 如果 stnel(Certus) 可用
    """
    _load_frida_module()
    return STNEL_AVAILABLE


# =============================================================================
# 便捷函数
# =============================================================================


def get_device_manager() -> Any:
    """获取设备管理器"""
    mod = get_frida_module()
    if mod is None:
        raise RuntimeError("Frida/stnel 不可用")
    return mod.get_device_manager()


def _online_adb_serial() -> str:
    """当前 adb 在线设备的 serial（可用 SENTINEL_FRIDA_SERIAL 覆盖）。"""
    import subprocess

    try:
        out = subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=4)
        serial, _err = select_live_adb_serial(
            out.stdout or "",
            env_serial=os.environ.get("SENTINEL_FRIDA_SERIAL", ""),
            known_serials=["3C111JEKB12511", "48081FDAP0077T"],
        )
        return serial or ""
    except Exception:
        return ""


def get_usb_device(timeout: Optional[int] = None) -> Any:
    """获取 USB 设备（优先 adb 在线的 Android 设备）。

    frida 的 get_usb_device() 只返回「第一个 USB 设备」：本机同时插着 iPhone 时，它返回的是
    iPhone，于是所有 Android 动态分析（attach system_server / systemui）都打到了错误的设备上，
    报 "unable to attach to the specified process"。这里按 adb serial 精确定位 Android 设备。
    """
    mod = get_frida_module()
    if mod is None:
        raise RuntimeError("Frida/stnel 不可用")
    t = timeout or STNEL_CONFIG["connect_timeout"]
    preferred = _online_adb_serial()
    if preferred:
        try:
            for device in mod.get_device_manager().enumerate_devices():
                if device.type == "usb" and device.id == preferred:
                    return device
        except Exception as e:  # noqa: BLE001 - 枚举失败退回 frida 默认行为
            logger.debug("enumerate_devices failed, falling back: %s", e)
    return mod.get_usb_device(t)


# certus QJS 运行时不内置 Java bridge (与 stock frida 不同) → Android Java hook 脚本必须
# prepend 此 bridge 并暴露为 globalThis.Java。路径: env 覆盖 或 {source_path}/.../java.js
_DEFAULT_JAVA_BRIDGE = os.path.join(
    STNEL_CONFIG["source_path"], "subprojects", "stnel-tools", "bridges", "java.js"
)
JAVA_BRIDGE_PATH = os.environ.get("SENTINEL_FRIDA_JAVA_BRIDGE", _DEFAULT_JAVA_BRIDGE)
_java_bridge_cache: Optional[str] = None


def get_java_bridge() -> Optional[str]:
    """返回 certus Java bridge JS (已附 `globalThis.Java = bridge;`)，供 Android Java hook prepend。

    certus QJS 运行时不内置 Java bridge — Java hook 脚本 (Java.use/Java.perform) 必须 prepend
    此 bridge。bridge 文件是 IIFE (`var bridge=(function(){...})()`)，须显式赋 globalThis.Java
    才暴露为全局 `Java` (实测: 仅 prepend 不赋值 → `typeof Java==='undefined'`)。
    bridge 缺失 → 返回 None (调用方诚实降级返空, 不伪造)。
    """
    global _java_bridge_cache
    if _java_bridge_cache is not None:
        return _java_bridge_cache
    try:
        with open(JAVA_BRIDGE_PATH, encoding="utf-8") as f:
            bridge = f.read()
        _java_bridge_cache = bridge + "\nglobalThis.Java = bridge;\n"
        return _java_bridge_cache
    except OSError as e:
        logger.warning(
            "Java bridge 不可用 @ %s (%s) → certus Android Java hook 不可用", JAVA_BRIDGE_PATH, e
        )
        return None


def get_remote_device(host: str, port: Optional[int] = None) -> Any:
    """获取远程设备"""
    mod = get_frida_module()
    if mod is None:
        raise RuntimeError("Frida/stnel 不可用")
    p = port or STNEL_CONFIG["port"]
    return mod.get_device_manager().add_remote_device(f"{host}:{p}")


def get_device_by_serial(serial: str) -> Any:
    """通过 serial 获取已知设备 (自动选择 USB 或 TCP)"""
    devices = STNEL_CONFIG.get("devices", {})
    if serial not in devices:
        raise ValueError(f"Unknown device serial: {serial}")
    info = devices[serial]
    if info["method"] == "usb":
        return get_usb_device()
    return get_remote_device("127.0.0.1", info["local_port"])


def list_known_devices() -> list:
    """列出所有已知设备配置"""
    return [{"serial": s, **info} for s, info in STNEL_CONFIG.get("devices", {}).items()]


CERTUS_PROCESS_NAME = "certus-runtime"
# 加固部署 (automarket image/.../harden_p8a_antidetect.sh) 会把 daemon 改名 certusd
# 并放进 /data/adb/iasrs/；两种名字都必须被识别为同一个 certus 后端。
CERTUS_PROCESS_NAMES = (CERTUS_PROCESS_NAME, "certusd")
CERTUS_DEVICE_PORT = int(STNEL_CONFIG["port"])


def parse_adb_online_serials(adb_devices_output: str) -> List[str]:
    """Parse `adb devices` / `adb devices -l` for serials in state=device."""
    serials: List[str] = []
    for line in (adb_devices_output or "").splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] == "List":
            continue
        if parts[1] == "device":
            serials.append(parts[0])
    return serials


def select_live_adb_serial(
    adb_devices_output: str,
    *,
    explicit_serial: str = "",
    env_serial: str = "",
    known_serials: Optional[List[str]] = None,
) -> Tuple[Optional[str], Optional[str]]:
    """Pick a connected adb serial. Never falls back to known[0].

    Explicit / SENTINEL_FRIDA_SERIAL must be online. One live device is used
    as-is. Multiple live devices require a unique known∩live hit or fail-closed.
    """
    online = parse_adb_online_serials(adb_devices_output)
    chosen = (explicit_serial or "").strip() or (env_serial or "").strip()
    if chosen:
        if chosen not in online:
            return None, f"Device {chosen} not found in adb devices"
        return chosen, None
    if not online:
        return None, "No adb device in state=device; set SENTINEL_FRIDA_SERIAL"
    if len(online) == 1:
        return online[0], None
    hits = [s for s in online if s in (known_serials or [])]
    if len(hits) == 1:
        return hits[0], None
    return None, (
        "Multiple adb devices online ("
        + ", ".join(online)
        + "); set SENTINEL_FRIDA_SERIAL (refusing silent switch)"
    )


def is_certus_runtime_cmdline(cmdline: str) -> bool:
    """True only when argv0 is certus-runtime (rejects pgrep/su wrappers)."""
    text = (cmdline or "").replace("\x00", " ").strip()
    if not text:
        return False
    comm = text.split()[0].rsplit("/", 1)[-1]
    return comm in CERTUS_PROCESS_NAMES


def filter_certus_runtime_pids(pid_text: str, cmdline_by_pid: Dict[int, str]) -> List[int]:
    pids: List[int] = []
    for tok in (pid_text or "").replace(",", " ").split():
        if not tok.isdigit():
            continue
        pid = int(tok)
        if is_certus_runtime_cmdline(cmdline_by_pid.get(pid, "")):
            pids.append(pid)
    return pids


def collect_certus_runtime_pids(run_shell: Callable[[str], str]) -> List[int]:
    """Resolve live certus-runtime PIDs via pidof/pgrep -x + /proc cmdline."""
    raw = ""
    for proc_name in CERTUS_PROCESS_NAMES:
        raw = (run_shell(f"pidof {proc_name}") or "").strip()
        if raw:
            break
        raw = (run_shell(f"pgrep -x {proc_name}") or "").strip()
        if raw:
            break
    cmdlines: Dict[int, str] = {}
    for tok in raw.replace("\n", " ").split():
        if tok.isdigit():
            pid = int(tok)
            cmdlines[pid] = run_shell(f"tr '\\0' ' ' < /proc/{pid}/cmdline") or ""
    return filter_certus_runtime_pids(raw, cmdlines)


def load_java_bridge() -> str:
    """加载 Java bridge 脚本内容 (stnel-tools/bridges/java.js).

    stnel QJS 无内置 Java bridge — 正确用法:
        src = load_java_bridge() + hook_code
        sess.create_script(src).load()
    追加 globalThis.Java = bridge; 使 Java.perform() 可用。
    """
    path = STNEL_CONFIG["java_bridge"]
    with open(path) as f:
        content = f.read()
    # java.js 尾部导出 var bridge = (IIFE)(); 但不设 globalThis.Java
    # 必须追加此行才能在 hook 脚本中使用 Java.perform() / Java.use()
    return content + "\nglobalThis.Java = bridge;\n"


CERTUS_PROBE_HOOK_NAME = "__probe__"
CERTUS_PROBE_JS = (
    "send({type:'certus_session_probe',process_id:Process.id,pointer_size:Process.pointerSize});\n"
)
CERTUS_CRASHMON_HOOK_NAME = "__crashmon__"
CERTUS_TALSEC_GUARD_HOOK_NAME = "__talsec_guard__"
# certus QJS (Frida 17-style): Module.findExportByName is missing.
# Use Process.getModuleByName('libc.so').getExportByName / Module.getGlobalExportByName.
CERTUS_TALSEC_GUARD_JS = r"""
// QJS / Frida 17: getExportByName. Do NOT Interceptor.attach libc syscall —
// CModule fork_hook calls that pointer in the child (no agent).
function libcSym(name) {
  try { return Process.getModuleByName("libc.so").getExportByName(name); } catch (e1) {}
  try { return Module.getGlobalExportByName(name); } catch (e2) {}
  return null;
}
function hookLibc(name, onEnter, onLeave) {
  var p = libcSym(name);
  if (!p) { send({type:"talsec_guard", ev:"missing", name:name}); return; }
  Interceptor.attach(p, { onEnter: onEnter, onLeave: onLeave });
  send({type:"talsec_guard", ev:"hooked", name:name, addr:p.toString()});
}
function occupyPtrace(req) {
  return req === 0 || req === 16 || req === 8 || req === 0x4206;
}
function interestingPath(p) {
  if (!p) return false;
  var s = p.toLowerCase();
  return s.indexOf("/proc/") === 0 || s.indexOf("frida") >= 0 || s.indexOf("linjector") >= 0
    || s.indexOf("certus") >= 0 || s.indexOf("gadget") >= 0 || s.indexOf("zygisk") >= 0;
}
function readPath(p) {
  try { return p.readUtf8String(); } catch (e) { return ""; }
}
var selfPid = Process.id;
var openN = 0;
var forkPtr = libcSym("fork");
var sysPtr = libcSym("syscall");
var ptracePtr = libcSym("ptrace");
try {
  var cm = new CModule(
    "extern long my_syscall(long n, long a, long b, long c, long d, long e);\n" +
    "int fork_hook(void) {\n" +
    "  long p = my_syscall(220, 17, 0, 0, 0, 0);\n" +
    "  if (p == 0) {\n" +
    "    long pid = my_syscall(172, 0, 0, 0, 0, 0);\n" +
    "    my_syscall(129, pid, 19, 0, 0, 0);\n" +
    "  }\n" +
    "  return (int)p;\n" +
    "}\n",
    { my_syscall: sysPtr }
  );
  Interceptor.replace(forkPtr, cm.fork_hook);
  send({type:"talsec_guard", ev:"fork_cm_ok"});
} catch (e) { send({type:"talsec_guard", ev:"fork_cm_err", err:String(e)}); }
try {
  var ptraceStub = new NativeCallback(function (req, tpid, addr, data) {
    send({type:"talsec_guard", ev:"ptrace_stub", req:req.toInt32(), pid:tpid.toInt32(), self:selfPid});
    return 0;
  }, "long", ["int", "int", "pointer", "pointer"]);
  Interceptor.replace(ptracePtr, ptraceStub);
  send({type:"talsec_guard", ev:"ptrace_replace_ok"});
} catch (e) {
  send({type:"talsec_guard", ev:"ptrace_replace_err", err:String(e)});
  hookLibc("ptrace", function (args) {
    this.req = args[0].toInt32();
    this.pid = args[1].toInt32();
    this.block = occupyPtrace(this.req);
    if (this.block) {
      send({type:"talsec_guard", ev:"ptrace_block", req:this.req, pid:this.pid, self:selfPid});
      args[0] = ptr(17);
      args[1] = ptr(1);
    }
  }, function (retval) {
    if (this.block) retval.replace(ptr(0));
  });
}
hookLibc("kill", function (args) {
  var pid = args[0].toInt32();
  var sig = args[1].toInt32();
  this.block = (sig === 9 || sig === 15 || sig === 6) && (pid === selfPid || pid === 0 || pid === -selfPid);
  if (this.block) {
    send({type:"talsec_guard", ev:"kill_block", pid:pid, sig:sig});
    args[1] = ptr(0);
  }
}, function (retval) {
  if (this.block) retval.replace(ptr(0));
});
hookLibc("tgkill", function (args) {
  var tgid = args[0].toInt32();
  var sig = args[2].toInt32();
  this.block = (sig === 9 || sig === 15 || sig === 6) && (tgid === selfPid || tgid === 0);
  if (this.block) {
    send({type:"talsec_guard", ev:"tgkill_block", tgid:tgid, sig:sig});
    args[2] = ptr(0);
  }
}, function (retval) {
  if (this.block) retval.replace(ptr(0));
});
function hookOpen(name, pathArg) {
  hookLibc(name, function (args) {
    var path = readPath(args[pathArg]);
    if (interestingPath(path) && openN < 40) {
      openN++;
      send({type:"talsec_guard", ev:name, path:path});
    }
  }, undefined);
}
hookOpen("open", 0);
hookOpen("openat", 1);
hookOpen("openat64", 1);
try {
  var abortPtr = libcSym("abort");
  var getpidPtr = libcSym("getpid");
  if (abortPtr && getpidPtr) {
    Interceptor.replace(abortPtr, new NativeFunction(getpidPtr, "void", []));
    send({type:"talsec_guard", ev:"hooked", name:"abort->getpid", addr:abortPtr.toString()});
  }
} catch (e) { send({type:"talsec_guard", ev:"abort_replace_err", err:String(e)}); }
if (typeof Java !== "undefined" && Java.available) {
  Java.perform(function () {
    try {
      var Proc = Java.use("android.os.Process");
      Proc.killProcess.implementation = function (pid) {
        send({type:"talsec_guard", ev:"Process.killProcess", pid: pid});
      };
    } catch (e) { send({type:"talsec_guard", ev:"java_err", err: String(e)}); }
    try {
      var Sys = Java.use("java.lang.System");
      Sys.exit.implementation = function (code) {
        send({type:"talsec_guard", ev:"System.exit", code: code});
      };
    } catch (e2) {}
    send({type:"talsec_guard", ev:"java_ready"});
  });
}
send({type:"talsec_guard", ev:"installed", pid: Process.id});
"""
CERTUS_CRASHMON_JS = """
var crashMon = false;
try {
  Process.setExceptionHandler(function (d) {
    send({type:'crash', crash_type: String(d.type), address: String(d.address)});
    return false;
  });
  crashMon = true;
} catch (e) {
  send({type:'certus_session_probe', crash_monitor_error: String(e)});
}
send({type:'certus_session_probe', process_id: Process.id, crash_monitor: crashMon});
"""


def hook_search_dirs() -> List[str]:
    """Ordered hook roots. P9 path is a library, not a device identity."""
    dirs: List[str] = []
    env = (os.environ.get("SENTINEL_HOOKS_DIR") or "").strip()
    if env:
        dirs.append(env)
    cfg = (STNEL_CONFIG.get("hooks_dir") or "").strip()
    if cfg and cfg not in dirs:
        dirs.append(cfg)
    # stnel_global.py lives at src/infrastructure/frida/ — three parents = repo root.
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    extra = os.path.join(repo, "scripts", "avd_customization")
    if extra not in dirs:
        dirs.append(extra)
    return dirs


def load_hook(name: str) -> str:
    """Load a hook by basename. `__probe__` is an in-repo send() smoke script."""
    if name == CERTUS_PROBE_HOOK_NAME:
        return CERTUS_PROBE_JS
    if name == CERTUS_CRASHMON_HOOK_NAME:
        return CERTUS_CRASHMON_JS
    if name == CERTUS_TALSEC_GUARD_HOOK_NAME:
        return CERTUS_TALSEC_GUARD_JS
    if not name or os.path.basename(name) != name or ".." in name:
        raise ValueError(f"invalid hook name: {name!r}")
    tried: List[str] = []
    for hooks_dir in hook_search_dirs():
        path = os.path.join(hooks_dir, name)
        tried.append(path)
        if os.path.isfile(path):
            with open(path) as f:
                return f.read()
    raise FileNotFoundError(f"Hook not found: {name} (tried {tried})")


# =============================================================================
# Android 16 兼容函数 — PID attach (绕过 helper spawn 问题)
# =============================================================================


@dataclass(frozen=True)
class LiveInjectPlan:
    """How to inject a live Android package.

    spawn=True: certus spawn (force-stop + paused inject).
    prepend_talsec_guard=True: CModule fork SIGSTOP + ptrace stub. Only when
    TracerPid is occupied or the operator set SENTINEL_TALSEC_GUARD — not on
    every spawn (fork SIGSTOP would freeze legitimate fork() workers).
    """

    spawn: bool
    prepend_talsec_guard: bool
    reason: str


def plan_live_inject(
    running_pids: Optional[List[int]] = None,
    tracer_by_pid: Optional[Dict[int, int]] = None,
    *,
    env_spawn: str = "",
    env_guard: str = "",
) -> LiveInjectPlan:
    """Pure planner. Occupied TracerPid → spawn + talsec_guard.

    env_spawn: 1/true/yes/spawn force spawn; 0/false/no/attach force attach.
    env_guard: 1/true/yes force prepend; 0/false/no never prepend.
    """
    pids = [int(p) for p in (running_pids or []) if int(p) > 0]
    tracers = {int(k): int(v) for k, v in (tracer_by_pid or {}).items()}
    occupied = any(tid > 0 for tid in tracers.values())
    spawn_tok = (env_spawn or "").strip().lower()
    guard_tok = (env_guard or "").strip().lower()
    force_spawn = spawn_tok in ("1", "true", "yes", "spawn")
    force_attach = spawn_tok in ("0", "false", "no", "attach")
    force_guard = guard_tok in ("1", "true", "yes")
    deny_guard = guard_tok in ("0", "false", "no")

    if force_attach:
        guard = force_guard and not deny_guard
        return LiveInjectPlan(False, guard, "env_attach")
    if occupied:
        return LiveInjectPlan(True, not deny_guard, "tracer_occupied")
    if force_spawn:
        return LiveInjectPlan(True, force_guard, "env_spawn")
    if not pids:
        return LiveInjectPlan(True, force_guard, "not_running_spawn")
    return LiveInjectPlan(False, force_guard, "running_attach")


def script_with_talsec_guard(script_source: str, prepend: bool) -> str:
    if not prepend:
        return script_source
    if "fork_cm_ok" in (script_source or ""):
        return script_source
    return CERTUS_TALSEC_GUARD_JS + "\n" + (script_source or "")


def adb_get_process_pids(serial: str, package: str) -> List[int]:
    import subprocess

    try:
        result = subprocess.run(
            ["adb", "-s", serial, "shell", "pidof", package],
            capture_output=True,
            text=True,
            timeout=5,
        )
        pids: List[int] = []
        for tok in (result.stdout or "").replace(",", " ").split():
            if tok.isdigit():
                pids.append(int(tok))
        return pids
    except Exception as e:
        logger.warning(f"adb_get_process_pids({package}): {e}")
        return []


def adb_get_process_pid(serial: str, package: str) -> Optional[int]:
    """通过 ADB shell pidof 获取进程 PID (Android 16 必须, 绕过 enumerate_processes helper spawn)。

    Args:
        serial: 设备 serial 号
        package: 包名或进程名
    Returns:
        PID 整数, 未找到返回 None
    """
    pids = adb_get_process_pids(serial, package)
    return pids[0] if pids else None


def adb_tracer_map(serial: str, package: str) -> Dict[int, int]:
    """pid → TracerPid for pidof matches. Missing /proc rows are omitted."""
    import subprocess

    pids = adb_get_process_pids(serial, package)
    out: Dict[int, int] = {}
    for pid in pids:
        try:
            # grep, not awk: `su -c "awk ... $2"` is eaten by the remote shell.
            result = subprocess.run(
                [
                    "adb",
                    "-s",
                    serial,
                    "shell",
                    "su",
                    "-c",
                    f"grep ^TracerPid: /proc/{pid}/status",
                ],
                capture_output=True,
                text=True,
                timeout=5,
            )
            line = (result.stdout or "").strip()
            if ":" not in line:
                continue
            tok = line.split(":", 1)[1].strip().split()
            if tok and tok[0].lstrip("-").isdigit():
                out[pid] = int(tok[0])
        except Exception as e:
            logger.warning(f"adb_tracer_map({package},{pid}): {e}")
    return out


def classify_ptrace_roles(
    tracer_by_pid: Optional[Dict[int, int]] = None,
) -> Tuple[List[int], List[int]]:
    """Return (tracees, tracers) from a TracerPid map."""
    tracees: List[int] = []
    tracers: List[int] = []
    seen = set()
    for pid, tid in (tracer_by_pid or {}).items():
        if int(tid) > 0:
            tracees.append(int(pid))
            if int(tid) not in seen:
                tracers.append(int(tid))
                seen.add(int(tid))
    return tracees, tracers


def live_certus_device_ready() -> bool:
    """True when one adb device is online and certus-runtime is up."""
    import subprocess

    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    try:
        out = subprocess.run(
            ["adb", "devices"],
            capture_output=True,
            text=True,
            timeout=4,
        )
        serial, err = select_live_adb_serial(
            out.stdout or "",
            env_serial=os.environ.get("SENTINEL_FRIDA_SERIAL", ""),
            known_serials=["3C111JEKB12511", "48081FDAP0077T"],
        )
        if not serial or err:
            return False
        return bool(adb_get_process_pids(serial, CERTUS_PROCESS_NAME))
    except Exception:
        return False


def resolve_include_device_tools(explicit: Optional[bool]) -> bool:
    """full_scan device-stage flag. None = auto when certus+adb are live."""
    env = (os.environ.get("SENTINEL_FULLSCAN_DEVICE_TOOLS") or "").strip().lower()
    if env in ("1", "true", "yes"):
        return True
    if env in ("0", "false", "no"):
        return False if explicit is None else bool(explicit)
    if explicit is True:
        return True
    if explicit is False:
        return False
    return live_certus_device_ready()


def resolve_live_inject(serial: str, package: str) -> LiveInjectPlan:
    return plan_live_inject(
        adb_get_process_pids(serial, package),
        adb_tracer_map(serial, package),
        env_spawn=os.environ.get("SENTINEL_CERTUS_SPAWN", ""),
        env_guard=os.environ.get("SENTINEL_TALSEC_GUARD", ""),
    )


def ensure_adb_forward(
    serial: str, local_port: Optional[int] = None, remote_port: Optional[int] = None
) -> bool:
    """确保 ADB 端口转发已建立。"""
    import subprocess

    lp = local_port or STNEL_CONFIG["port"]
    rp = remote_port or STNEL_CONFIG["port"]
    try:
        subprocess.run(
            ["adb", "-s", serial, "forward", f"tcp:{lp}", f"tcp:{rp}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        return True
    except Exception as e:
        logger.warning(f"ensure_adb_forward({serial}): {e}")
        return False


def get_daemon_device(serial: str) -> Any:
    """获取通过 certus-runtime daemon 连接的设备 (Android 16 兼容模式)。

    使用 TCP daemon 连接 (add_remote_device) 而非 USB spawn 模式, 避免
    Android 16 helper spawn crash (io.certus.Helper NullPointerException)。
    """
    device_cfg = STNEL_CONFIG.get("devices", {}).get(serial, {})
    local_port = int(device_cfg.get("local_port", STNEL_CONFIG["port"]))
    remote_port = int(device_cfg.get("remote_port", CERTUS_DEVICE_PORT))
    ensure_adb_forward(serial, local_port, remote_port)
    mgr = get_device_manager()
    return mgr.add_remote_device(f"localhost:{local_port}")


def attach_to_process(serial: str, package: str) -> Any:
    """Android 16 兼容的进程 attach。

    流程: ADB pidof → 数值 PID → certus.attach(pid)
    绕过 enumerate_processes/attach(name) 的 helper spawn 问题。

    Returns:
        certus Session 对象
    Raises:
        ValueError: 进程未找到
        RuntimeError: attach 失败
    """
    pid = adb_get_process_pid(serial, package)
    if pid is None:
        raise ValueError(f"Process not running: {package} on {serial}")
    dev = get_daemon_device(serial)
    return dev.attach(pid)


# 模块加载时自动初始化
_load_frida_module()
