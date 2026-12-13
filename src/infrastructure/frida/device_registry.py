"""
Sentinel Device Registry — 統一真機/AVD/TCP 設備發現與注入管理
=====================================================================

實現 PIXEL9PRO_HARDENING_PLAN 共識 #13-17:
- DeviceRegistry: USB/TCP/AVD 統一發現 + capability probe + per-device lock
- InjectionPolicy: 5 級注入策略 (OBSERVE_ONLY → CERTUS_SPAWN)
- InjectionPipeline: 10 步分析管線 preflight→report
- EvidenceSidecar: 每個 artifact 的 sidecar metadata + sha256 hash chain

Android 16 兼容: 所有 certus 操作通過 attach_to_process(serial, package)
(adb pidof → daemon attach), 不用 enumerate_processes/attach-by-name。
"""

from __future__ import annotations

import hashlib
import json
import logging
import subprocess
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class DeviceCapabilities:
    """設備能力探測結果。"""

    has_root: bool = False
    root_method: str = ""  # "magisk", "ksu", "adb_root", "none"
    has_certus: bool = False
    certus_pid: Optional[int] = None
    certus_port: int = 43829
    has_zygisk: bool = False
    has_susfs: bool = False
    has_iasrs: bool = False
    has_ssl_keylog: bool = False
    android_version: str = ""
    kernel_version: str = ""  # uname -r (may be spoofed by SUSFS)
    real_kernel: str = ""  # /proc/version (actual kernel)
    api_level: int = 0
    magisk_modules: List[str] = field(default_factory=list)
    magisk_modules_disabled: List[str] = field(default_factory=list)
    probe_timestamp: float = field(default_factory=time.time)

    @property
    def injection_method(self) -> str:
        """推薦注入方式。"""
        if self.has_certus:
            return "certus_daemon"
        if self.has_zygisk:
            return "zygisk_passive"
        if self.has_root:
            return "adb_root"
        return "observe_only"


@dataclass
class DeviceInfo:
    """設備元數據。"""

    serial: str
    name: str = ""
    codename: str = ""
    transport: str = "usb"  # "usb", "tcp", "avd"
    local_port: int = 43829  # host forward
    remote_port: int = 43829  # certus-runtime listen on device
    capabilities: Optional[DeviceCapabilities] = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def acquire(self, timeout: float = 10.0) -> bool:
        return self._lock.acquire(timeout=timeout)

    def release(self) -> None:
        try:
            self._lock.release()
        except RuntimeError:
            pass


# ---------------------------------------------------------------------------
# InjectionPolicy
# ---------------------------------------------------------------------------


class InjectionPolicy(Enum):
    """注入策略 5 級。"""

    OBSERVE_ONLY = 0  # 僅觀察 (logcat/ADB shell), 不注入
    ADB_ROOT = 1  # ADB + su shell 腳本注入
    ZYGISK_PASSIVE = 2  # ZygiskFrida gadget 已注入 (被動 attach)
    CERTUS_ATTACH = 3  # certus attach by PID (Android 16 兼容模式) ← 當前
    CERTUS_SPAWN = 4  # certus spawn (完全控制, 需要 helper 工作)


# ---------------------------------------------------------------------------
# DeviceRegistry
# ---------------------------------------------------------------------------


class DeviceRegistry:
    """統一設備發現 + 能力探測 + 鎖管理。

    Usage:
        registry = DeviceRegistry()
        devices = registry.discover()
        dev = registry.get("3C111JEKB12511")  # live USB default: Pixel 8a
        caps = registry.probe(dev)
    """

    _KNOWN_SERIALS: Dict[str, Dict[str, Any]] = {
        "48081FDAP0077T": {
            "name": "Pixel 9 Pro",
            "codename": "caiman",
            "local_port": 43829,
            "remote_port": 43829,
        },
        "3C111JEKB12511": {
            "name": "Pixel 8a",
            "codename": "akita",
            "local_port": 43830,
            "remote_port": 43829,
        },
    }

    def __init__(self) -> None:
        self._devices: Dict[str, DeviceInfo] = {}
        self._lock = threading.Lock()

    # ---- Discovery ----

    def discover(self) -> List[DeviceInfo]:
        """發現所有可用設備 (USB + AVD + known TCP)。"""
        found: List[DeviceInfo] = []
        found.extend(self._discover_usb())
        found.extend(self._discover_avd())
        with self._lock:
            for d in found:
                self._devices[d.serial] = d
        return found

    def _discover_usb(self) -> List[DeviceInfo]:
        try:
            out = subprocess.run(
                ["adb", "devices", "-l"],
                capture_output=True,
                text=True,
                timeout=10,
            ).stdout
        except Exception:
            return []
        devices = []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 2 or parts[1] != "device":
                continue
            serial = parts[0]
            known = self._KNOWN_SERIALS.get(serial, {})
            info = DeviceInfo(
                serial=serial,
                name=known.get("name", serial),
                codename=known.get("codename", ""),
                transport="usb",
                local_port=int(known.get("local_port", 43829)),
                remote_port=int(known.get("remote_port", 43829)),
            )
            devices.append(info)
        return devices

    def _discover_avd(self) -> List[DeviceInfo]:
        try:
            out = subprocess.run(
                ["adb", "devices"],
                capture_output=True,
                text=True,
                timeout=10,
            ).stdout
        except Exception:
            return []
        devices = []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 2 or parts[1] != "device":
                continue
            serial = parts[0]
            if serial.startswith("emulator-"):
                devices.append(
                    DeviceInfo(
                        serial=serial,
                        name=f"AVD {serial}",
                        transport="avd",
                        local_port=43829,
                    )
                )
        return devices

    def get(self, serial: str) -> DeviceInfo:
        with self._lock:
            if serial not in self._devices:
                known = self._KNOWN_SERIALS.get(serial, {})
                self._devices[serial] = DeviceInfo(
                    serial=serial,
                    name=known.get("name", serial),
                    codename=known.get("codename", ""),
                    transport="usb",
                    local_port=int(known.get("local_port", 43829)),
                    remote_port=int(known.get("remote_port", 43829)),
                )
            return self._devices[serial]

    # ---- Capability Probe ----

    def probe(self, device: DeviceInfo) -> DeviceCapabilities:
        """探測設備能力 (快速, 10s 超時)。"""
        caps = DeviceCapabilities()
        serial = device.serial

        def adb(*args: str, timeout: int = 5) -> str:
            try:
                r = subprocess.run(
                    ["adb", "-s", serial, "shell"] + list(args),
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
                return r.stdout.strip()
            except Exception:
                return ""

        def adb_su(*args: str, timeout: int = 5) -> str:
            return adb("su", "-c", " ".join(args), timeout=timeout)

        # Android version
        caps.android_version = adb("getprop", "ro.build.version.release")
        try:
            caps.api_level = int(adb("getprop", "ro.build.version.sdk") or "0")
        except ValueError:
            pass

        # Kernel (uname may be spoofed by SUSFS; check /proc/version for real)
        caps.kernel_version = adb("uname", "-r")
        proc_ver = adb_su("cat", "/proc/version")
        caps.real_kernel = (
            proc_ver.split("Linux version ")[-1].split(" ")[0]
            if "Linux version" in proc_ver
            else caps.kernel_version
        )

        # Root check
        root_id = adb_su("id")
        caps.has_root = "uid=0" in root_id
        if caps.has_root:
            if adb_su("ls /data/adb/ksud"):
                caps.root_method = "ksu+magisk"
            else:
                caps.root_method = "magisk" if "magisk" in root_id else "adb_root"

        # KSU
        ksud_out = adb_su("/data/adb/ksud --version")
        if ksud_out:
            caps.root_method = "ksu+magisk"

        # SUSFS
        caps.has_susfs = "Wild" in caps.real_kernel or bool(
            adb_su("ls /data/adb/modules/susfs4ksu 2>/dev/null")
        )

        # Magisk modules — honor modules/<id>/disable (listing the dir is not "enabled")
        mods_raw = adb_su("ls /data/adb/modules/")
        enabled: List[str] = []
        disabled: List[str] = []
        for mod in mods_raw.splitlines():
            mod = mod.strip()
            if not mod:
                continue
            flag = adb_su(f"test -f /data/adb/modules/{mod}/disable && echo 1")
            if flag.strip() == "1":
                disabled.append(mod)
            else:
                enabled.append(mod)
        caps.magisk_modules = enabled
        caps.magisk_modules_disabled = disabled

        # Certus — pidof/pgrep -x + argv0 check (pgrep -f self-matches)
        from src.infrastructure.frida.stnel_global import collect_certus_runtime_pids

        certus_pids = collect_certus_runtime_pids(lambda cmd: adb_su(cmd))
        if certus_pids:
            caps.has_certus = True
            caps.certus_pid = certus_pids[0]
            caps.certus_port = device.local_port

        # Zygisk daemon name only — pgrep -f self-matches the probe cmdline
        caps.has_zygisk = bool(adb_su("pgrep -x zygiskd"))

        # IASRS
        caps.has_iasrs = "iasrs" in caps.magisk_modules

        # SSL keylog
        keylog_size = adb_su("stat -c %s /data/local/tmp/sslkeylog.txt 2>/dev/null || echo 0")
        try:
            caps.has_ssl_keylog = int(keylog_size or "0") > 0
        except ValueError:
            caps.has_ssl_keylog = False

        device.capabilities = caps
        return caps

    # ---- ADB forward ----

    def setup_forward(self, device: DeviceInfo) -> bool:
        """建立 ADB TCP 端口轉發。"""
        local_port = device.local_port
        remote_port = device.remote_port
        try:
            subprocess.run(
                ["adb", "-s", device.serial, "forward", f"tcp:{local_port}", f"tcp:{remote_port}"],
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            return True
        except Exception as e:
            logger.warning(f"setup_forward({device.serial}): {e}")
            return False

    def get_process_pids(self, device: DeviceInfo, package: str) -> List[int]:
        """All pidof matches. Flutter/Unity/Talsec often spawn >1 pid."""
        try:
            out = subprocess.run(
                ["adb", "-s", device.serial, "shell", "pidof", package],
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout.strip()
            pids: List[int] = []
            for tok in out.replace(",", " ").split():
                if tok.isdigit():
                    pids.append(int(tok))
            return pids
        except Exception:
            return []

    def get_process_pid(self, device: DeviceInfo, package: str) -> Optional[int]:
        """通過 ADB pidof 獲取進程 PID。"""
        pids = self.get_process_pids(device, package)
        return pids[0] if pids else None

    def suggest_policy(self, device: DeviceInfo) -> InjectionPolicy:
        """根據能力建議注入策略。"""
        caps = device.capabilities
        if caps is None:
            return InjectionPolicy.OBSERVE_ONLY
        if caps.has_certus:
            return InjectionPolicy.CERTUS_ATTACH
        if caps.has_zygisk:
            return InjectionPolicy.ZYGISK_PASSIVE
        if caps.has_root:
            return InjectionPolicy.ADB_ROOT
        return InjectionPolicy.OBSERVE_ONLY


# ---------------------------------------------------------------------------
# EvidenceSidecar — 司法級 artifact 元數據 + sha256 hash chain
# ---------------------------------------------------------------------------


@dataclass
class EvidenceSidecar:
    """每個 artifact 的可驗證元數據。"""

    case_id: str
    device_serial: str
    target_app: str
    artifact_role: str  # "keylog", "dex", "so", "mem", "pcap", "report"
    artifact_path: str
    timestamp_utc: float
    tool_sha256: str = ""  # hash of injected script/tool
    artifact_sha256: str = ""  # hash of the artifact itself
    prev_hash: str = ""  # sha256 of previous sidecar (chain)

    def compute_artifact_hash(self) -> str:
        p = Path(self.artifact_path)
        if not p.exists():
            return ""
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        self.artifact_sha256 = h
        return h

    def to_json(self) -> str:
        d = {
            "case_id": self.case_id,
            "device": self.device_serial,
            "app": self.target_app,
            "role": self.artifact_role,
            "path": self.artifact_path,
            "ts_utc": self.timestamp_utc,
            "tool_sha256": self.tool_sha256,
            "artifact_sha256": self.artifact_sha256,
            "prev_hash": self.prev_hash,
        }
        return json.dumps(d, indent=2)

    @property
    def sidecar_hash(self) -> str:
        return hashlib.sha256(self.to_json().encode()).hexdigest()

    def save(self, out_dir: str) -> str:
        p = Path(out_dir)
        p.mkdir(parents=True, exist_ok=True)
        name = f"sidecar_{self.artifact_role}_{int(self.timestamp_utc)}.json"
        sidecar_path = p / name
        sidecar_path.write_text(self.to_json())
        return str(sidecar_path)


# ---------------------------------------------------------------------------
# InjectionPipeline — 10 步分析管線
# ---------------------------------------------------------------------------


class PipelineResult:
    """管線執行結果。"""

    def __init__(self, case_id: str) -> None:
        self.case_id = case_id
        self.steps: List[Dict[str, Any]] = []
        self.artifacts: List[EvidenceSidecar] = []
        self.success = False
        self.error: Optional[str] = None
        self.runtime_result: Any = None

    def add_step(self, name: str, status: str, detail: Any = None) -> None:
        self.steps.append(
            {
                "step": name,
                "status": status,
                "ts": time.time(),
                "detail": detail,
            }
        )

    def to_dict(self) -> Dict[str, Any]:
        runtime = None
        if self.runtime_result is not None:
            runtime = (
                self.runtime_result.to_dict()
                if hasattr(self.runtime_result, "to_dict")
                else self.runtime_result
            )
        return {
            "case_id": self.case_id,
            "success": self.success,
            "error": self.error,
            "steps": self.steps,
            "artifact_count": len(self.artifacts),
            "runtime": runtime,
        }


class InjectionPipeline:
    """10 步注入分析管線。

    Steps: preflight → auth → install → launch → baseline →
           instrument → capture → collect → rollback → report

    Android 16 兼容: 使用 DeviceRegistry.get_process_pid + certus attach(pid)
    """

    def __init__(
        self,
        registry: DeviceRegistry,
        device: DeviceInfo,
        package: str,
        hooks: Optional[List[str]] = None,
        out_dir: str = "/tmp/sentinel_captures",
        spawn: bool = False,
        child_gating: Optional[bool] = None,
        keep_attached: bool = False,
    ) -> None:
        self.registry = registry
        self.device = device
        self.package = package
        self.hooks = hooks or []
        self.out_dir = out_dir
        self.spawn = spawn
        self.child_gating = spawn if child_gating is None else child_gating
        self.keep_attached = keep_attached
        self._certus_session: Any = None
        self._daemon_dev: Any = None
        self._spawned_pid: Optional[int] = None
        self._child_sessions: List[Any] = []
        self._followed_child_pids: set[int] = set()

    def run(self, case_id: str) -> PipelineResult:
        result = PipelineResult(case_id)
        steps = [
            self._preflight,
            self._auth,
            self._ensure_install,
            self._launch_app,
            self._baseline,
            self._instrument,
            self._capture,
            self._collect,
            self._rollback,
            self._report,
        ]
        abort_on_false = (
            "_preflight",
            "_auth",
            "_ensure_install",
            "_launch_app",
            "_instrument",
        )
        inject_proof = False
        for step in steps:
            step_name = getattr(step, "__name__", "unknown_step")
            try:
                if step_name == "_report":
                    result.success = inject_proof
                ok, detail = step(result)
                result.add_step(step_name.lstrip("_"), "ok" if ok else "skip", detail)
                if not ok and step_name in abort_on_false:
                    result.error = f"Pipeline aborted at {step_name}: {detail}"
                    result.success = False
                    try:
                        self._report(result)
                    except Exception:
                        pass
                    return result
                if step_name == "_capture":
                    inject_proof = bool(ok)
                    if not ok:
                        result.error = f"Pipeline capture incomplete: {detail}"
            except Exception as e:
                result.add_step(step_name.lstrip("_"), "error", str(e)[:200])
                result.error = f"Pipeline error at {step_name}: {e}"
                result.success = False
                try:
                    self._rollback(result)
                    result.add_step("rollback", "ok", "session_detached_after_error")
                except Exception:
                    pass
                try:
                    self._report(result)
                except Exception:
                    pass
                return result
        # success only after attach + script.load + at least one script message
        result.success = inject_proof
        return result

    # ---- Pipeline steps ----

    def _preflight(self, r: PipelineResult) -> Tuple[bool, str]:
        caps = self.device.capabilities or self.registry.probe(self.device)
        if not caps.has_root:
            return False, "no_root"
        if not caps.has_certus:
            return False, "certus_not_running"
        return True, f"certus_pid={caps.certus_pid}"

    def _auth(self, r: PipelineResult) -> Tuple[bool, str]:
        ok = self.registry.setup_forward(self.device)
        return ok, f"port_forward={'ok' if ok else 'failed'}"

    def _ensure_install(self, r: PipelineResult) -> Tuple[bool, str]:
        out = subprocess.run(
            ["adb", "-s", self.device.serial, "shell", "pm", "path", self.package],
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout
        installed = any(line.strip().startswith("package:") for line in (out or "").splitlines())
        return installed, f"installed={installed}"

    def _launch_app(self, r: PipelineResult) -> Tuple[bool, str]:
        if self.spawn:
            subprocess.run(
                ["adb", "-s", self.device.serial, "shell", "am", "force-stop", self.package],
                capture_output=True,
                text=True,
                timeout=15,
            )
            deadline = time.time() + 2.0
            while time.time() < deadline:
                if not self.registry.get_process_pids(self.device, self.package):
                    break
                time.sleep(0.1)
            return True, "spawn_pending"
        pid = self.registry.get_process_pid(self.device, self.package)
        if pid is not None:
            return True, f"pid={pid},already_running"
        subprocess.run(
            [
                "adb",
                "-s",
                self.device.serial,
                "shell",
                "monkey",
                "-p",
                self.package,
                "-c",
                "android.intent.category.LAUNCHER",
                "1",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        time.sleep(2)
        pid = self.registry.get_process_pid(self.device, self.package)
        return pid is not None, f"pid={pid}"

    def _baseline(self, r: PipelineResult) -> Tuple[bool, str]:
        pid = self.registry.get_process_pid(self.device, self.package)
        return True, f"baseline_pid={pid}"

    def _instrument(self, r: PipelineResult) -> Tuple[bool, str]:
        from src.infrastructure.frida.stnel_global import get_daemon_device

        if self.spawn:
            try:
                self._daemon_dev = get_daemon_device(self.device.serial)
                pid = int(self._daemon_dev.spawn([self.package]))
                self._spawned_pid = pid
                self._certus_session = self._daemon_dev.attach(pid)
                gating_note = "gating_off"
                if self.child_gating:
                    try:
                        self._certus_session.enable_child_gating()
                        gating_note = "gating_on"
                    except Exception as ge:
                        gating_note = f"gating_err={type(ge).__name__}:{ge}"[:120]
                return True, f"spawned_attached_pid={pid},{gating_note}"
            except Exception as e:
                return False, str(e)[:200]

        last_err = "process_not_found"
        tried: List[int] = []
        for attempt in range(3):
            pids = self.registry.get_process_pids(self.device, self.package)
            if not pids:
                time.sleep(0.5)
                continue
            from src.infrastructure.frida.stnel_global import get_daemon_device

            dev = get_daemon_device(self.device.serial)
            for pid in pids:
                if pid in tried:
                    continue
                tried.append(pid)
                try:
                    self._certus_session = dev.attach(pid)
                    return True, f"attached_pid={pid},attempt={attempt},tried={tried}"
                except Exception as e:
                    last_err = str(e)[:200]
            time.sleep(0.5)
        return False, last_err

    def _install_hooks(self, session: Any, messages: List[Any]) -> Tuple[int, int]:
        from src.infrastructure.frida.stnel_global import load_hook, load_java_bridge

        loaded = 0
        errors = 0
        for hook_name in self.hooks:
            try:
                js = load_java_bridge() + "\n" + load_hook(hook_name)
                script = session.create_script(js)
                script.on("message", lambda msg, _d, bucket=messages: bucket.append(msg))
                script.load()
                loaded += 1
            except Exception:
                errors += 1
        return loaded, errors

    @staticmethod
    def _is_thread_clone(flags: Optional[int], origin: str = "") -> bool:
        # CLONE_VM=0x100, CLONE_THREAD=0x10000 — pthread, not a ptrace child.
        orig = (origin or "").lower()
        if orig in ("thread",):
            return True
        if flags is None:
            return False
        return bool(int(flags) & 0x00010100)

    def _follow_child(
        self,
        child: Any,
        messages: List[Any],
        *,
        flags: Optional[int] = None,
    ) -> str:
        try:
            pid = int(getattr(child, "pid", child))
        except (TypeError, ValueError):
            return f"child_follow_bad={child!r}"[:120]
        origin = str(getattr(child, "origin", "") or "")
        if flags is None and hasattr(child, "origin"):
            flags = getattr(child, "flags", None)
        if self._is_thread_clone(flags, origin):
            return f"child_skip_thread={pid},origin={origin},flags={flags}"
        if self._spawned_pid is not None and pid == self._spawned_pid:
            return f"child_skip_self={pid}"
        if pid in self._followed_child_pids:
            return f"child_already={pid}"
        if self._daemon_dev is None:
            return f"child_no_dev={pid}"
        try:
            sess = self._daemon_dev.attach(pid)
            self._followed_child_pids.add(pid)
            self._child_sessions.append(sess)
            if self.child_gating:
                try:
                    sess.enable_child_gating()
                except Exception:
                    pass
            loaded, errors = self._install_hooks(sess, messages)
            try:
                self._daemon_dev.resume(pid)
            except Exception:
                pass
            return f"child_followed={pid},hooks={loaded},err={errors},origin={origin}"
        except Exception as e:
            return f"child_follow_fail={pid}:{e}"[:180]

    def _follow_fork_messages(self, messages: List[Any]) -> None:
        for msg in list(messages):
            payload = msg.get("payload") if isinstance(msg, dict) else None
            if not isinstance(payload, dict) or payload.get("type") != "talsec_guard":
                continue
            if payload.get("ev") not in ("fork_leave", "vfork_leave", "clone_leave"):
                continue
            rv = payload.get("rv")
            parent = payload.get("pid")
            flags = payload.get("flags")
            if not isinstance(rv, int) or rv <= 0 or rv == parent:
                continue
            logger.info(
                "talsec fork-msg follow %s",
                self._follow_child(rv, messages, flags=flags if isinstance(flags, int) else None),
            )

    def _capture(self, r: PipelineResult) -> Tuple[bool, str]:
        if not self._certus_session:
            return False, "no_session"
        if not self.hooks:
            return False, "no_hooks_specified"
        probe_messages: List[Any] = []
        if self.child_gating and self._daemon_dev is not None:

            def _on_child(child: Any) -> None:
                detail = self._follow_child(child, probe_messages)
                logger.info("talsec child follow %s", detail)

            try:
                self._daemon_dev.on("child-added", _on_child)
            except Exception as e:
                logger.warning("child-added subscribe failed: %s", e)
        loaded, load_errors = self._install_hooks(self._certus_session, probe_messages)
        if self._spawned_pid is not None and self._daemon_dev is not None:
            try:
                self._daemon_dev.resume(self._spawned_pid)
            except Exception as e:
                return False, f"resume_failed:{e}"[:180]
        if self.child_gating and self._daemon_dev is not None:
            deadline = time.time() + 4
            while time.time() < deadline:
                try:
                    pending = list(self._daemon_dev.enumerate_pending_children() or [])
                except Exception:
                    pending = []
                for ch in pending:
                    logger.info("talsec pending child %s", self._follow_child(ch, probe_messages))
                self._follow_fork_messages(probe_messages)
                time.sleep(0.25)
            self._follow_fork_messages(probe_messages)
        else:
            time.sleep(3)
        snapshot = list(probe_messages)
        sends = [m for m in snapshot if isinstance(m, dict) and m.get("type") == "send"]
        n_msg = len(sends)
        try:
            dump = Path(self.out_dir) / f"{r.case_id}_hook_messages.json"
            dump.write_text(json.dumps(snapshot, default=str)[:2_000_000])
        except Exception:
            pass
        if loaded == 0:
            return False, f"hooks_failed={len(self.hooks)},errors={load_errors}"
        if n_msg == 0:
            return False, f"hooks_loaded={loaded}/{len(self.hooks)},messages=0"
        from src.analyzers_unified.ai.agentic_workflow.exploit_verifier import (
            runtime_from_inject_messages,
        )

        r.runtime_result = runtime_from_inject_messages(snapshot)
        return True, (
            f"hooks_loaded={loaded}/{len(self.hooks)},messages={n_msg},"
            f"children={len(self._followed_child_pids)}"
        )

    def _collect(self, r: PipelineResult) -> Tuple[bool, str]:
        keylog_path = "/data/local/tmp/sslkeylog.txt"
        local_path = Path(self.out_dir) / f"{self.package}_keylog.txt"
        local_path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["adb", "-s", self.device.serial, "pull", keylog_path, str(local_path)],
            capture_output=True,
            timeout=15,
        )
        if local_path.exists() and local_path.stat().st_size > 0:
            sidecar = EvidenceSidecar(
                case_id=r.case_id,
                device_serial=self.device.serial,
                target_app=self.package,
                artifact_role="keylog",
                artifact_path=str(local_path),
                timestamp_utc=time.time(),
            )
            sidecar.compute_artifact_hash()
            sidecar.save(self.out_dir)
            r.artifacts.append(sidecar)
            return True, f"keylog_size={local_path.stat().st_size}"
        return True, "keylog_empty_or_missing"

    def _rollback(self, r: PipelineResult) -> Tuple[bool, str]:
        if self.keep_attached:
            return True, f"session_kept,children={len(self._child_sessions)}"
        for sess in list(self._child_sessions):
            try:
                sess.detach()
            except Exception:
                pass
        self._child_sessions.clear()
        if self._certus_session:
            try:
                self._certus_session.detach()
            except Exception:
                pass
            self._certus_session = None
        return True, "session_detached"

    def _report(self, r: PipelineResult) -> Tuple[bool, str]:
        report_path = Path(self.out_dir) / f"{r.case_id}_pipeline_report.json"
        report_path.write_text(json.dumps(r.to_dict(), indent=2))
        return True, f"report={report_path}"


# ---------------------------------------------------------------------------
# Singleton registry
# ---------------------------------------------------------------------------

_registry: Optional[DeviceRegistry] = None


def get_device_registry() -> DeviceRegistry:
    global _registry
    if _registry is None:
        _registry = DeviceRegistry()
    return _registry
