# Innora-Sentinel Frida Scripts
# 通用反检测bypass + 加密监控脚本集
#
# 文件说明:
#   anti_detection_bypass.js  - 通用反检测bypass（maps/status/port/thread/string/ptrace/emulator/root）
#   crypto_monitor.js         - 通用加密监控（Cipher/Key/IV/Digest/Signature/Mac/KeyStore/PBKDF2）
#   frida_launcher.py         - Python自动化启动器（自动加载bypass+monitor）
#
# 项目默认规则（2026-02-07）:
#   - 遇到反Frida检测 → 先Gemini 10轮迭代突破 → 再进行加密分析
#   - 解密分析默认Gemini 10轮强化
