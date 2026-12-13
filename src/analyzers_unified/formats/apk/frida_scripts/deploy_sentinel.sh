#!/bin/bash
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
