#!/usr/bin/env python3
"""
Innora-Sentinel Frida自动化启动器
==================================
版本: 1.0.0
日期: 2026-02-07

自动加载 anti_detection_bypass.js + crypto_monitor.js
支持 spawn 模式和 attach 模式
支持自定义端口连接（用于重命名的frida-server）

用法:
    # 默认USB连接 + spawn模式
    python3 frida_launcher.py -p vip.mytokenpocket

    # 自定义端口连接
    python3 frida_launcher.py -p vip.mytokenpocket -H 127.0.0.1:38042

    # Attach模式（进程已运行）
    python3 frida_launcher.py -p vip.mytokenpocket --attach

    # 指定额外脚本
    python3 frida_launcher.py -p vip.mytokenpocket -s extra_hooks.js
"""

import argparse
import json
import os
import signal
import sys
import time
from pathlib import Path


# 通过统一入口获取 frida/stnel 模块 (优先 certus, 禁止原版 frida)
# 旧 import frida 已废弃 — CLAUDE.md 第 13 条
_SENTINEL_ROOT = Path(__file__).resolve().parents[5]
if str(_SENTINEL_ROOT) not in sys.path:
    sys.path.insert(0, str(_SENTINEL_ROOT))
from typing import Any, cast  # noqa: E402

from src.infrastructure.frida.stnel_global import get_frida_module  # noqa: E402


_frida = get_frida_module()
if _frida is None:
    raise ImportError(
        "stnel (Certus) 不可用。安装: pip install -e "
        "/Users/anwu/Documents/code/tools/frida/subprojects/stnel-python/"
    )
frida: Any = cast(Any, _frida)  # narrow: 非 None (上方 raise 已保护)


SCRIPT_DIR = Path(__file__).parent


def load_script(name: str) -> str:
    """加载Frida JS脚本"""
    path = SCRIPT_DIR / name
    if not path.exists():
        print(f"[!] Script not found: {path}")
        sys.exit(1)
    return path.read_text(encoding="utf-8")


def on_message(message: Any, data: Any) -> None:
    """处理Frida消息"""
    if message["type"] == "send":
        payload = message["payload"]
        if isinstance(payload, dict):
            ts = time.strftime("%H:%M:%S")
            crypto_type = payload.get("type", "UNKNOWN")

            # 彩色输出
            if "KEY" in crypto_type or "SECRET" in crypto_type:
                print(
                    f"\033[91m[{ts}] [{crypto_type}] {json.dumps(payload.get('data', payload), indent=2, ensure_ascii=False)}\033[0m"
                )
            elif "CIPHER" in crypto_type:
                print(
                    f"\033[93m[{ts}] [{crypto_type}] {json.dumps(payload.get('data', payload), indent=2, ensure_ascii=False)}\033[0m"
                )
            elif "DIGEST" in crypto_type or "MAC" in crypto_type:
                print(
                    f"\033[94m[{ts}] [{crypto_type}] {json.dumps(payload.get('data', payload), indent=2, ensure_ascii=False)}\033[0m"
                )
            else:
                print(
                    f"[{ts}] [{crypto_type}] {json.dumps(payload.get('data', payload), indent=2, ensure_ascii=False)}"
                )
        else:
            print(f"[*] {payload}")
    elif message["type"] == "error":
        print(f"\033[91m[ERROR] {message['description']}\033[0m")
        if "stack" in message:
            print(message["stack"][:500])


def get_device(host: str = None) -> Any:
    """获取Frida设备"""
    if host:
        print(f"[*] Connecting to {host}...")
        mgr = frida.get_device_manager()
        device = mgr.add_remote_device(host)
    else:
        print("[*] Connecting via USB...")
        device = frida.get_usb_device(timeout=10)
    print(f"[+] Device: {device.name}")
    return device


def main() -> None:
    parser = argparse.ArgumentParser(description="Innora-Sentinel Frida Launcher")
    parser.add_argument("-p", "--package", required=True, help="Target package name")
    parser.add_argument(
        "-H", "--host", default=None, help="Remote host:port (e.g., 127.0.0.1:38042)"
    )
    parser.add_argument(
        "--attach", action="store_true", help="Attach to running process instead of spawn"
    )
    parser.add_argument(
        "-s", "--script", action="append", default=[], help="Additional JS scripts to load"
    )
    parser.add_argument("--no-bypass", action="store_true", help="Skip anti-detection bypass")
    parser.add_argument("--no-crypto", action="store_true", help="Skip crypto monitoring")
    parser.add_argument(
        "-o", "--output", default=None, help="Save captured crypto data to JSON file"
    )
    parser.add_argument(
        "--delay", type=int, default=0, help="Delay (seconds) before loading scripts"
    )
    args = parser.parse_args()

    # 收集所有脚本
    scripts = []
    if not args.no_bypass:
        scripts.append(("anti_detection_bypass.js", load_script("anti_detection_bypass.js")))
    if not args.no_crypto:
        scripts.append(("crypto_monitor.js", load_script("crypto_monitor.js")))
    for extra in args.script:
        scripts.append((extra, Path(extra).read_text(encoding="utf-8")))

    combined_script = "\n\n".join(code for _, code in scripts)

    # 连接设备
    device = get_device(args.host)

    # Spawn或Attach
    if args.attach:
        print(f"[*] Attaching to {args.package}...")
        try:
            session = device.attach(args.package)
        except frida.ProcessNotFoundError:
            print(f"[!] Process {args.package} not found. Use spawn mode or start the app first.")
            sys.exit(1)
    else:
        print(f"[*] Spawning {args.package}...")
        pid = device.spawn([args.package])
        print(f"[+] Spawned PID: {pid}")
        session = device.attach(pid)

    # 延迟（如果指定）
    if args.delay > 0:
        print(f"[*] Waiting {args.delay}s before loading scripts...")
        time.sleep(args.delay)

    # 加载脚本
    print(f"[*] Loading {len(scripts)} scripts...")
    for name, _ in scripts:
        print(f"    - {name}")

    script = session.create_script(combined_script)
    script.on("message", on_message)
    script.load()

    # Resume（spawn模式）
    if not args.attach:
        print("[*] Resuming app...")
        device.resume(pid)

    print("[+] Running. Press Ctrl+C to stop.")
    print("=" * 50)

    # 捕获Ctrl+C
    captured_data = []

    def on_msg_capture(message: Any, data: Any) -> None:
        on_message(message, data)
        if message["type"] == "send" and isinstance(message["payload"], dict):
            captured_data.append(message["payload"])

    script.on("message", on_msg_capture)

    try:
        sys.stdin.read()
    except KeyboardInterrupt:
        print("\n[*] Stopping...")

    # 保存输出
    if args.output and captured_data:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(captured_data, f, indent=2, ensure_ascii=False)
        print(f"[+] Saved {len(captured_data)} entries to {args.output}")

    print("[*] Done.")


if __name__ == "__main__":
    main()
