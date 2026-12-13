"""
Sentinel Device Snapshot — 設備狀態規範 JSON 快照 + sha256 hash chain

Phase 1 P0: sentinel-device snapshot
實現 PIXEL9PRO_HARDENING_PLAN 共識 #20-21:
- canonical JSON + sha256 + prev_hash chain
- diff clean: 對比前後快照, 報告變化
"""

from __future__ import annotations

import hashlib
import json
import logging
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)

SNAPSHOT_DIR = Path.home() / ".sentinel" / "snapshots"


# ---------------------------------------------------------------------------
# Snapshot data model
# ---------------------------------------------------------------------------


@dataclass
class SnapshotRootStatus:
    magisk_version: str = ""
    ksu_version: str = ""
    ksu_daemon_running: bool = False
    kernelsu_daemon_pid: Optional[int] = None


@dataclass
class SnapshotKernelInfo:
    uname_r: str = ""  # may be spoofed by SUSFS
    proc_version: str = ""  # real kernel (SUSFS can't spoof /proc/version via su read)
    is_spoofed: bool = False


@dataclass
class SnapshotModule:
    id: str = ""
    version: str = ""
    status: str = "enabled"  # enabled, disabled, pending_reboot
    has_update_flag: bool = False
    has_disable_flag: bool = False


@dataclass
class SnapshotCertusStatus:
    running: bool = False
    pids: List[int] = field(default_factory=list)
    port: int = 43829
    adb_forward_active: bool = False
    version: str = ""


@dataclass
class SnapshotSusfStatus:
    uname_spoofed: bool = False
    spoofed_version: str = ""
    real_version: str = ""
    module_installed: bool = False
    module_pending_reboot: bool = False


@dataclass
class SnapshotStealthIndicators:
    tracer_pid: str = ""  # from /proc/self/status
    selinux_mode: str = ""
    maps_certus_visible: bool = False
    maps_frida_strings: int = 0


@dataclass
class DeviceSnapshot:
    # Identity
    serial: str = ""
    codename: str = ""
    android_version: str = ""
    sdk_level: int = 0
    build_fingerprint: str = ""
    timestamp_utc: str = ""
    monotonic_ns: int = 0

    # Root
    root: SnapshotRootStatus = field(default_factory=SnapshotRootStatus)

    # Kernel
    kernel: SnapshotKernelInfo = field(default_factory=SnapshotKernelInfo)

    # Modules (/data/adb/modules/)
    modules: List[SnapshotModule] = field(default_factory=list)

    # Certus
    certus: SnapshotCertusStatus = field(default_factory=SnapshotCertusStatus)

    # SUSFS
    susfs: SnapshotSusfStatus = field(default_factory=SnapshotSusfStatus)

    # Stealth indicators
    stealth: SnapshotStealthIndicators = field(default_factory=SnapshotStealthIndicators)

    # Hash chain
    snapshot_hash: str = ""
    prev_hash: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def compute_hash(self) -> str:
        """sha256 of canonical JSON (excluding snapshot_hash + prev_hash fields)."""
        d = self.to_dict()
        d.pop("snapshot_hash", None)
        d.pop("prev_hash", None)
        payload = json.dumps(d, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(payload.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Snapshot builder
# ---------------------------------------------------------------------------


class DeviceSnapshotBuilder:
    """Capture device state via ADB + su commands."""

    def __init__(self, serial: str) -> None:
        self.serial = serial

    def _adb(self, *args: str, timeout: int = 8) -> str:
        try:
            r = subprocess.run(
                ["adb", "-s", self.serial, "shell"] + list(args),
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return r.stdout.strip()
        except Exception as e:
            logger.debug(f"adb shell {args}: {e}")
            return ""

    def _adb_su(self, cmd: str, timeout: int = 8) -> str:
        return self._adb("su", "-c", cmd, timeout=timeout)

    def build(self, prev_hash: Optional[str] = None) -> DeviceSnapshot:
        snap = DeviceSnapshot()
        snap.serial = self.serial
        snap.timestamp_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        snap.monotonic_ns = time.monotonic_ns()
        snap.prev_hash = prev_hash

        # Identity
        snap.android_version = self._adb("getprop", "ro.build.version.release")
        try:
            snap.sdk_level = int(self._adb("getprop", "ro.build.version.sdk") or "0")
        except ValueError:
            pass
        snap.codename = self._adb("getprop", "ro.product.device")
        snap.build_fingerprint = self._adb("getprop", "ro.build.fingerprint")

        # Kernel
        snap.kernel.uname_r = self._adb("uname", "-r")
        proc_ver = self._adb_su("cat /proc/version")
        snap.kernel.proc_version = (
            proc_ver[:200] if proc_ver else self._adb("cat", "/proc/version")[:200]
        )
        snap.kernel.is_spoofed = (
            snap.kernel.uname_r not in snap.kernel.proc_version
            and bool(snap.kernel.uname_r)
            and bool(snap.kernel.proc_version)
        )

        # Root status
        magisk_ver = self._adb_su("magisk -v 2>/dev/null || echo ''")
        snap.root.magisk_version = magisk_ver[:50] if magisk_ver else ""

        ksu_check = self._adb_su(
            "test -f /data/adb/ksud && /data/adb/ksud version 2>&1 | head -2 || echo ''"
        )
        if "KernelSU" in ksu_check or "v" in ksu_check:
            snap.root.ksu_version = ksu_check[:80]
        snap.root.ksu_daemon_running = bool(self._adb_su("pgrep -f ksud"))
        ksd_pid = self._adb_su("pgrep -f ksud")
        if ksd_pid:
            try:
                snap.root.kernelsu_daemon_pid = int(ksd_pid.split()[0])
            except ValueError:
                pass

        # Modules
        modules_raw = self._adb_su("ls /data/adb/modules/ 2>/dev/null")
        for mod_id in modules_raw.splitlines():
            mod_id = mod_id.strip()
            if not mod_id:
                continue
            has_disable = bool(
                self._adb_su(f"test -f /data/adb/modules/{mod_id}/disable && echo 1")
            )
            has_update = bool(self._adb_su(f"test -f /data/adb/modules/{mod_id}/update && echo 1"))
            # Read version from module.prop
            version = ""
            prop = self._adb_su(
                f"grep '^version=' /data/adb/modules/{mod_id}/module.prop 2>/dev/null"
            )
            if prop:
                version = prop.split("=", 1)[-1].strip()

            status = "disabled" if has_disable else ("pending_reboot" if has_update else "enabled")
            snap.modules.append(
                SnapshotModule(
                    id=mod_id,
                    version=version,
                    status=status,
                    has_update_flag=has_update,
                    has_disable_flag=has_disable,
                )
            )

        # Certus — pidof/pgrep -x + argv0 (pgrep -f self-matches)
        from src.infrastructure.frida.stnel_global import (
            CERTUS_DEVICE_PORT,
            STNEL_CONFIG,
            collect_certus_runtime_pids,
        )

        certus_pids = collect_certus_runtime_pids(self._adb_su)
        snap.certus.running = len(certus_pids) > 0
        snap.certus.pids = certus_pids
        device_cfg = STNEL_CONFIG.get("devices", {}).get(self.serial, {})
        snap.certus.port = int(device_cfg.get("local_port", CERTUS_DEVICE_PORT))

        # Check adb forward
        try:
            fwd = subprocess.run(
                ["adb", "-s", self.serial, "forward", "--list"],
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout
            host_port = str(snap.certus.port)
            snap.certus.adb_forward_active = host_port in fwd or str(CERTUS_DEVICE_PORT) in fwd
        except Exception:
            pass

        # SUSFS
        snap.susfs.uname_spoofed = snap.kernel.is_spoofed
        snap.susfs.real_version = snap.kernel.uname_r  # actual uname (may be spoofed)
        snap.susfs.spoofed_version = snap.kernel.uname_r
        # Check if susfs4ksu module installed
        susfs_mod = next((m for m in snap.modules if m.id == "susfs4ksu"), None)
        if susfs_mod:
            snap.susfs.module_installed = True
            snap.susfs.module_pending_reboot = susfs_mod.has_update_flag

        # Stealth indicators
        tracer = self._adb_su("grep TracerPid /proc/self/status 2>/dev/null")
        snap.stealth.tracer_pid = tracer.split(":")[-1].strip() if tracer else ""
        selinux = self._adb("getenforce")
        snap.stealth.selinux_mode = selinux

        # Check if certus-runtime strings visible in maps of a target pid
        # Use shell_server as a guinea pig
        ss_pid = self._adb("pidof", "system_server")
        if ss_pid:
            maps_content = self._adb_su(
                f"cat /proc/{ss_pid.split()[0]}/maps 2>/dev/null | grep -c certus || echo 0"
            )
            try:
                snap.stealth.maps_certus_visible = int(maps_content.strip()) > 0
            except ValueError:
                pass
            frida_hits = self._adb_su(
                f"cat /proc/{ss_pid.split()[0]}/maps 2>/dev/null | grep -c -i frida || echo 0"
            )
            try:
                snap.stealth.maps_frida_strings = int(frida_hits.strip())
            except ValueError:
                pass

        # Finalize hash
        snap.snapshot_hash = snap.compute_hash()
        return snap


# ---------------------------------------------------------------------------
# Snapshot persistence + diff
# ---------------------------------------------------------------------------


class SnapshotStore:
    """Save/load/diff device snapshots."""

    def __init__(self, directory: Optional[Path] = None) -> None:
        self.dir = directory or SNAPSHOT_DIR
        self.dir.mkdir(parents=True, exist_ok=True)

    def _latest_path(self, serial: str) -> Optional[Path]:
        files = sorted(self.dir.glob(f"snapshot_{serial}_*.json"))
        return files[-1] if files else None

    def latest_hash(self, serial: str) -> Optional[str]:
        p = self._latest_path(serial)
        if not p:
            return None
        try:
            data = json.loads(p.read_text())
            return data.get("snapshot_hash")
        except Exception:
            return None

    def save(self, snap: DeviceSnapshot) -> Path:
        ts = snap.timestamp_utc.replace(":", "").replace("-", "").replace("T", "_").replace("Z", "")
        filename = f"snapshot_{snap.serial}_{ts}.json"
        path = self.dir / filename
        path.write_text(json.dumps(snap.to_dict(), indent=2, ensure_ascii=False))
        logger.info(f"Snapshot saved: {path}")
        return path

    def diff(self, serial: str, new_snap: DeviceSnapshot) -> Dict[str, Any]:
        """Compare new_snap against the latest saved snapshot."""
        prev_path = self._latest_path(serial)
        if not prev_path:
            return {"status": "first_snapshot", "changes": []}

        prev_data = json.loads(prev_path.read_text())
        new_data = new_snap.to_dict()

        changes = []
        for key in ("android_version", "sdk_level", "build_fingerprint"):
            if prev_data.get(key) != new_data.get(key):
                changes.append({"field": key, "from": prev_data.get(key), "to": new_data.get(key)})

        # Module diff
        prev_mods = {m["id"]: m for m in prev_data.get("modules", [])}
        new_mods = {m["id"]: m for m in new_data.get("modules", [])}
        for mod_id, mod in new_mods.items():
            if mod_id not in prev_mods:
                changes.append({"field": f"module.{mod_id}", "from": None, "to": mod["status"]})
            elif prev_mods[mod_id]["status"] != mod["status"]:
                changes.append(
                    {
                        "field": f"module.{mod_id}.status",
                        "from": prev_mods[mod_id]["status"],
                        "to": mod["status"],
                    }
                )
        for mod_id in prev_mods:
            if mod_id not in new_mods:
                changes.append(
                    {"field": f"module.{mod_id}", "from": prev_mods[mod_id]["status"], "to": None}
                )

        # Certus diff
        if prev_data.get("certus", {}).get("running") != new_data.get("certus", {}).get("running"):
            changes.append(
                {
                    "field": "certus.running",
                    "from": prev_data["certus"]["running"],
                    "to": new_data["certus"]["running"],
                }
            )

        # Hash chain validation
        if new_snap.prev_hash and new_snap.prev_hash != prev_data.get("snapshot_hash"):
            changes.append({"field": "_hash_chain", "warning": "prev_hash mismatch — chain broken"})

        return {
            "status": "diff_clean" if not changes else "diff_has_changes",
            "prev_snapshot": str(prev_path.name),
            "new_snapshot_hash": new_snap.snapshot_hash,
            "prev_snapshot_hash": prev_data.get("snapshot_hash"),
            "changes": changes,
        }


# ---------------------------------------------------------------------------
# Public convenience
# ---------------------------------------------------------------------------


def capture_and_save(serial: str, store: Optional[SnapshotStore] = None) -> Dict[str, Any]:
    """Capture device snapshot, save to store, return summary dict."""
    _store = store or SnapshotStore()
    prev_hash = _store.latest_hash(serial)
    builder = DeviceSnapshotBuilder(serial)
    snap = builder.build(prev_hash=prev_hash)
    diff = _store.diff(serial, snap)
    saved_path = _store.save(snap)

    return {
        "serial": serial,
        "timestamp": snap.timestamp_utc,
        "snapshot_hash": snap.snapshot_hash,
        "android_version": snap.android_version,
        "sdk_level": snap.sdk_level,
        "kernel_real": snap.kernel.proc_version[:80],
        "kernel_uname": snap.kernel.uname_r,
        "kernel_spoofed": snap.kernel.is_spoofed,
        "root": {
            "magisk": snap.root.magisk_version,
            "ksu": snap.root.ksu_version,
            "ksu_daemon": snap.root.ksu_daemon_running,
        },
        "modules": [{"id": m.id, "status": m.status, "version": m.version} for m in snap.modules],
        "certus": {
            "running": snap.certus.running,
            "pids": snap.certus.pids,
            "adb_forward": snap.certus.adb_forward_active,
        },
        "susfs": {
            "uname_spoofed": snap.susfs.uname_spoofed,
            "module_installed": snap.susfs.module_installed,
            "module_pending_reboot": snap.susfs.module_pending_reboot,
        },
        "stealth": {
            "selinux": snap.stealth.selinux_mode,
            "tracer_pid": snap.stealth.tracer_pid,
            "maps_certus_visible": snap.stealth.maps_certus_visible,
            "maps_frida_strings": snap.stealth.maps_frida_strings,
        },
        "diff": diff,
        "saved_to": str(saved_path),
    }
