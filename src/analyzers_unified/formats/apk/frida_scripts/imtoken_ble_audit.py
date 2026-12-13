#!/usr/bin/env python3
"""
imToken BLE Security Audit Tool — Innora-Sentinel

Automated pipeline:
  1. Inject frida-gadget into APK (if not already done)
  2. Launch app with JNI table bypass (v13)
  3. Enable btsnoop_hci for BLE packet capture
  4. Monitor process stability
  5. Pull and analyze BLE capture data

Requirements:
  - frida (pip install frida frida-tools)
  - adb, apktool, zipalign, apksigner
  - Android device with target APK installed (non-rooted OK)

Anti-tamper bypass technique:
  - Patches JNI function table entries directly via mprotect()
  - GetStaticMethodID (index 113): captures "exit" method lookups
  - CallStaticVoidMethodA (index 143): blocks System.exit() calls
  - CallStaticVoidMethod/V: Interceptor.attach with PC→LR skip
  - Verified: 360+ seconds process survival on imToken 2.18.0
"""

import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

# Frida import (optional for static analysis only)
from src.infrastructure.frida.stnel_global import get_frida_module


frida = get_frida_module()
HAS_FRIDA = frida is not None


BYPASS_SCRIPT = Path(__file__).parent / "jni_table_bypass.js"
BLE_MONITOR_SCRIPT = Path(__file__).parent / "ble_hw_wallet_monitor.js"


class ImTokenBleAuditor:
    """Automated imToken BLE security audit."""

    def __init__(
        self, device_serial: str, apk_path: Optional[str] = None, output_dir: str = "/tmp/ble_audit"
    ):
        self.serial = device_serial
        self.apk_path = apk_path
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.pkg = "im.token.app"
        self.pid = None
        self.session = None
        self.device = None
        self.events = []

    def _adb(self, *args: Any, **kwargs: Any) -> subprocess.CompletedProcess:
        """Run adb command."""
        cmd = ["adb", "-s", self.serial] + list(args)
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=kwargs.get("timeout", 30)
        )

    def setup_btsnoop(self) -> None:
        """Enable btsnoop HCI logging."""
        self._adb("shell", "settings", "put", "secure", "bluetooth_hci_log", "1")
        self._adb("shell", "cmd", "bluetooth_manager", "disable")
        time.sleep(2)
        self._adb("shell", "cmd", "bluetooth_manager", "enable")
        time.sleep(3)
        print("[+] btsnoop HCI logging enabled")

    def launch_with_bypass(self) -> bool:
        """Launch app and apply anti-tamper bypass."""
        if not HAS_FRIDA:
            print("[-] frida not installed")
            return False

        self._adb("shell", "am", "force-stop", self.pkg)
        time.sleep(1)

        # Launch
        subprocess.Popen(
            [
                "adb",
                "-s",
                self.serial,
                "shell",
                "monkey",
                "-p",
                self.pkg,
                "-c",
                "android.intent.category.LAUNCHER",
                "1",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # Wait for gadget
        for _ in range(20):
            time.sleep(1)
            try:
                self.device = frida.get_device(self.serial, timeout=3)
                for proc in self.device.enumerate_processes():
                    if self.pkg in proc.name or "Gadget" in proc.name:
                        self.pid = proc.pid
                        break
                if self.pid:
                    break
            except Exception:
                pass

        if not self.pid:
            print("[-] Process not found")
            return False

        # Attach and load bypass
        self.session = self.device.attach(self.pid)
        bypass_code = BYPASS_SCRIPT.read_text()
        script = self.session.create_script(bypass_code)
        script.on("message", self._on_message)
        script.load()
        print(f"[+] Bypass active on PID={self.pid}")
        return True

    def is_alive(self) -> bool:
        """Check if target process is still running."""
        if not self.device or not self.pid:
            return False
        try:
            return any(p.pid == self.pid for p in self.device.enumerate_processes())
        except Exception:
            return False

    def pull_btsnoop(self) -> Optional[str]:
        """Pull btsnoop log from device."""
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        local_path = str(self.output_dir / f"btsnoop_{ts}.log")

        for loc in [
            "/data/misc/bluetooth/logs/btsnoop_hci.log",
            "/data/log/bt/btsnoop_hci.log",
            "/sdcard/btsnoop_hci.log",
        ]:
            result = self._adb("pull", loc, local_path)
            if result.returncode == 0:
                size = os.path.getsize(local_path)
                print(f"[+] btsnoop: {local_path} ({size}B)")
                return local_path
        return None

    def save_report(self, duration: float, btsnoop_path: Optional[str]) -> None:
        """Save audit metadata."""
        report = {
            "timestamp": datetime.now().isoformat(),
            "target": self.pkg,
            "device": self.serial,
            "pid": self.pid,
            "duration_s": int(duration),
            "bypass": "JNI table patching v13",
            "bypass_technique": {
                "method": "mprotect + JNI function table direct patching",
                "patched_indices": {
                    "113": "GetStaticMethodID — captures exit lookups",
                    "143": "CallStaticVoidMethodA — blocks System.exit()",
                },
                "interceptor_hooks": [
                    "CallStaticVoidMethod (varargs) — PC→LR skip",
                    "CallStaticVoidMethodV (va_list) — PC→LR skip",
                ],
            },
            "anti_tamper_analysis": {
                "library": "libnmtk.so",
                "call_chain": [
                    "NativeUtil.<clinit> → System.loadLibrary('nmtk')",
                    "JNI_OnLoad → RegisterNatives",
                    "classes5Init0(N) → verify + register batch N",
                    "vmInterpret+0xcf51 → libnmtk.so!0x1e8d4",
                    "JNI::CallStaticVoidMethodA → System.exit(-6)",
                ],
                "vm_interpreter": True,
                "exit_code": -6,
            },
            "btsnoop": btsnoop_path,
            "events": len(self.events),
        }
        path = str(self.output_dir / "audit_report.json")
        with open(path, "w") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"[+] Report: {path}")

    def _on_message(self, message: Any, data: Any) -> None:
        """Handle Frida messages."""
        ts = datetime.now().isoformat()
        if message.get("type") == "send":
            payload = message["payload"]
            self.events.append({"ts": ts, "data": payload})
        elif message.get("type") == "error":
            print(f"[ERR] {message.get('description', '')}")

    def run(self, duration: int = 300) -> None:
        """Run full audit pipeline."""
        print("[*] imToken BLE Security Audit")
        print(f"[*] Device: {self.serial}")
        print(f"[*] Duration: {duration}s")

        # 1. Setup
        self.setup_btsnoop()

        # 2. Launch
        if not self.launch_with_bypass():
            return

        # 3. Monitor
        print(f"\n{'=' * 60}")
        print("  App running with anti-tamper BYPASSED")
        print("  btsnoop HCI logging ACTIVE")
        print("  Connect imKey Pro via BLE now!")
        print(f"  Auto-stop in {duration}s or Ctrl+C")
        print(f"{'=' * 60}\n")

        start = time.time()
        try:
            while time.time() - start < duration:
                time.sleep(5)
                if not self.is_alive():
                    print("[-] Process died!")
                    break
                elapsed = time.time() - start
                if int(elapsed) % 30 < 5:
                    print(f"[+] {elapsed:.0f}s — alive")
        except KeyboardInterrupt:
            pass

        duration_actual = time.time() - start
        print(f"\n[*] Capture ended ({duration_actual:.0f}s)")

        # 4. Pull data
        btsnoop = self.pull_btsnoop()

        # 5. Report
        self.save_report(duration_actual, btsnoop)


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="imToken BLE Security Audit")
    parser.add_argument("--serial", default="HETCMBP7OBORHQAU", help="Android device serial")
    parser.add_argument("--duration", type=int, default=300, help="Capture duration in seconds")
    parser.add_argument("--output", default="/tmp/ble_audit", help="Output directory")
    args = parser.parse_args()

    auditor = ImTokenBleAuditor(args.serial, output_dir=args.output)
    auditor.run(args.duration)


if __name__ == "__main__":
    main()
