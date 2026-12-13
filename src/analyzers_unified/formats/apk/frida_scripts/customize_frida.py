#!/usr/bin/env python3
"""
Innora-Sentinel Frida 全面私有定制化 v2
========================================
同时定制 frida-server (设备端) 和 _frida.abi3.so (客户端)
确保双端协议一致，所有特征统一替换。

替换清单 (全部等长):
  frida → sntnl
  Frida → Sntnl
  FRIDA → SNTNL
  gmain → wloop
  gdbus → xcomm
  gum-js-loop → sys-js-work
"""

import os
import shutil
import sys
from pathlib import Path


# ============================================================
# 替换规则 - 全部等长
# ============================================================
REPLACEMENTS_PHASE1 = [
    # Agent标识
    (b"frida-agent-arm64.so", b"sntnl-agent-arm64.so"),
    (b"frida-agent-arm.so", b"sntnl-agent-arm.so"),
    (b"frida-agent-64.so", b"sntnl-agent-64.so"),
    (b"frida-agent-32.so", b"sntnl-agent-32.so"),
    (b"frida-agent-<arch>.so", b"sntnl-agent-<arch>.so"),
    (b"frida-agent-container", b"sntnl-agent-container"),
    # Helper
    (b"frida-helper-64", b"sntnl-helper-64"),
    (b"frida-helper-32", b"sntnl-helper-32"),
    # Server标识
    (b"frida-server", b"sntnl-server"),
    # 内部组件名
    (b"frida-main-loop", b"sntnl-main-loop"),
    (b"frida-context", b"sntnl-context"),
    (b"frida-ctrl", b"sntnl-ctrl"),
    (b"frida-eternal-agent", b"sntnl-eternal-agent"),
    (b"frida-error-quark", b"sntnl-error-quark"),
    (b"frida-generate-certificate", b"sntnl-generate-certificate"),
    (b"frida-selinux-error-quark", b"sntnl-selinux-error-quark"),
    (b"frida-XXXXXX", b"sntnl-XXXXXX"),
    # D-Bus / Java路径 (协议部分 - 双端必须一致!)
    (b"re.frida.helper", b"re.sntnl.helper"),
    (b"re.frida.server", b"re.sntnl.server"),
    (b"re/frida/", b"re/sntnl/"),
    (b"Lre/frida/", b"Lre/sntnl/"),
    # GLib线程名 (APP检测核心!)
    (b"gmain\x00", b"wloop\x00"),
    (b"gdbus\x00", b"xcomm\x00"),
    (b"gum-js-loop", b"sys-js-work"),
    # RPC标识 (双端必须一致!)
    (b"frida:rpc", b"sntnl:rpc"),
    # 路径
    (b"/tmp/frida-helper-", b"/tmp/sntnl-helper-"),
    (b"/data/local/tmp/frida", b"/data/local/tmp/sntnl"),
    # Vala源码路径
    (b"frida-core", b"sntnl-core"),
    (b"frida/runtime/", b"sntnl/runtime/"),
    # 构建路径
    (b"/frida/capstone", b"/sntnl/capstone"),
    (b"/frida -isystem", b"/sntnl -isystem"),
    (b"-isystem /frida ", b"-isystem /sntnl "),
]

REPLACEMENTS_PHASE2 = [
    (b"FRIDA", b"SNTNL"),
    (b"Frida", b"Sntnl"),
]

REPLACEMENTS_PHASE3 = [
    (b"frida", b"sntnl"),
]


def validate() -> None:
    all_rules = REPLACEMENTS_PHASE1 + REPLACEMENTS_PHASE2 + REPLACEMENTS_PHASE3
    for old, new in all_rules:
        if len(old) != len(new):
            raise ValueError(f"FATAL: '{old}' ({len(old)}) != '{new}' ({len(new)})")
    print(f"[+] {len(all_rules)} rules validated (all equal-length)")


def patch(data: bytes, label: str) -> tuple:
    """对字节数据执行三阶段替换，返回 (patched_data, total_count)"""
    original_size = len(data)
    total = 0

    for phase_name, rules in [
        ("Phase1-Specific", REPLACEMENTS_PHASE1),
        ("Phase2-Case", REPLACEMENTS_PHASE2),
        ("Phase3-Generic", REPLACEMENTS_PHASE3),
    ]:
        phase_count = 0
        for old, new in rules:
            c = data.count(old)
            if c > 0:
                data = data.replace(old, new)
                phase_count += c
        total += phase_count
        print(f"  [{label}] {phase_name}: {phase_count} replacements")

    if len(data) != original_size:
        raise RuntimeError(f"Size mismatch after patching {label}!")

    # 残留检查
    r_frida = data.count(b"frida")
    r_gmain = data.count(b"gmain\x00")
    r_gdbus = data.count(b"gdbus\x00")
    print(f"  [{label}] Residual: frida={r_frida}, gmain={r_gmain}, gdbus={r_gdbus}")

    return data, total


def main() -> None:
    base_dir = Path(__file__).parent

    server_in = base_dir / "frida-server-original"
    server_out = base_dir / "sentinel-server"
    client_in = base_dir / "_frida.abi3.so.original"
    client_out = base_dir / "_frida.abi3.so.patched"

    # 也保存一份到项目
    project_dir = Path(
        "/Users/anwu/Documents/code/Innora_dev/Innora-Sentinel/src/analyzers_unified/formats/apk/frida_scripts"
    )

    if not server_in.exists():
        print(f"[!] Server not found: {server_in}")
        sys.exit(1)
    if not client_in.exists():
        print(f"[!] Client lib not found: {client_in}")
        sys.exit(1)

    validate()

    # === Patch Server ===
    print(f"\n{'=' * 60}")
    print(f"  Patching SERVER: {server_in.name}")
    print(f"{'=' * 60}")
    with open(server_in, "rb") as f:
        server_data = f.read()
    server_data, server_count = patch(server_data, "SERVER")
    with open(server_out, "wb") as f:
        f.write(server_data)
    os.chmod(str(server_out), 0o755)
    print(f"  [SERVER] Total: {server_count} replacements -> {server_out}")

    # === Patch Client ===
    print(f"\n{'=' * 60}")
    print(f"  Patching CLIENT: {client_in.name}")
    print(f"{'=' * 60}")
    with open(client_in, "rb") as f:
        client_data = f.read()
    client_data, client_count = patch(client_data, "CLIENT")
    with open(client_out, "wb") as f:
        f.write(client_data)
    os.chmod(str(client_out), 0o755)
    print(f"  [CLIENT] Total: {client_count} replacements -> {client_out}")

    # === 部署说明 ===
    print(f"\n{'=' * 60}")
    print("  CUSTOMIZATION COMPLETE")
    print(f"  Server: {server_count} patches | Client: {client_count} patches")
    print(f"{'=' * 60}")
    print(
        f"""
部署步骤:

1. 安装定制客户端 (替换本地frida库):
   cp {client_out} /opt/homebrew/lib/python3.14/site-packages/frida/_frida.abi3.so

2. 推送定制服务端到设备:
   adb push {server_out} /data/local/tmp/sentinel-server
   adb shell 'chmod 755 /data/local/tmp/sentinel-server'

3. 启动定制服务端:
   adb shell 'pkill -f hluda-server; pkill -f sentinel-server'
   adb shell 'nohup /data/local/tmp/sentinel-server -l 0.0.0.0:38042 -D &'

4. 测试连接:
   frida-ps -H 127.0.0.1:38042

5. 恢复原始frida (如需要):
   cp {client_in} /opt/homebrew/lib/python3.14/site-packages/frida/_frida.abi3.so
"""
    )

    # 保存部署脚本
    deploy_script = base_dir / "deploy_sentinel.sh"
    with open(deploy_script, "w", encoding="utf-8") as f:
        f.write(
            """#!/bin/bash
# Innora-Sentinel 定制Frida部署脚本
# 用法: bash deploy_sentinel.sh [install|restore]

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CLIENT_LIB="/opt/homebrew/lib/python3.14/site-packages/frida/_frida.abi3.so"

case "${1:-install}" in
    install)
        echo "[*] Installing Sentinel-customized Frida..."

        # 客户端
        echo "[1/4] Patching local frida client..."
        cp "$CLIENT_LIB" "$SCRIPT_DIR/_frida.abi3.so.backup" 2>/dev/null
        cp "$SCRIPT_DIR/_frida.abi3.so.patched" "$CLIENT_LIB"
        echo "  Done: client patched"

        # 服务端
        echo "[2/4] Pushing sentinel-server to device..."
        adb push "$SCRIPT_DIR/sentinel-server" /data/local/tmp/sentinel-server
        adb shell "chmod 755 /data/local/tmp/sentinel-server"
        echo "  Done: server pushed"

        # 启动
        echo "[3/4] Starting sentinel-server..."
        adb shell "pkill -f hluda-server 2>/dev/null; pkill -f sentinel-server 2>/dev/null"
        sleep 1
        adb shell "nohup /data/local/tmp/sentinel-server -l 0.0.0.0:38042 -D > /dev/null 2>&1 &"
        sleep 2

        # 端口转发
        adb forward tcp:38042 tcp:38042

        # 验证
        echo "[4/4] Verifying connection..."
        frida-ps -H 127.0.0.1:38042 | head -5
        echo ""
        echo "[+] Sentinel Frida deployed successfully!"
        echo "    Usage: frida -H 127.0.0.1:38042 -f <package> -l script.js"
        ;;

    restore)
        echo "[*] Restoring original Frida..."
        if [ -f "$SCRIPT_DIR/_frida.abi3.so.original" ]; then
            cp "$SCRIPT_DIR/_frida.abi3.so.original" "$CLIENT_LIB"
            echo "  Done: original client restored"
        elif [ -f "$SCRIPT_DIR/_frida.abi3.so.backup" ]; then
            cp "$SCRIPT_DIR/_frida.abi3.so.backup" "$CLIENT_LIB"
            echo "  Done: backup client restored"
        else
            echo "  [!] No backup found!"
        fi
        echo "[+] Original Frida restored"
        ;;

    *)
        echo "Usage: $0 [install|restore]"
        ;;
esac
"""
        )
    os.chmod(str(deploy_script), 0o755)
    print(f"[+] Deploy script saved: {deploy_script}")

    # 复制到项目目录
    shutil.copy2(str(deploy_script), str(project_dir / "deploy_sentinel.sh"))
    print(f"[+] Copied to project: {project_dir / 'deploy_sentinel.sh'}")


if __name__ == "__main__":
    main()
