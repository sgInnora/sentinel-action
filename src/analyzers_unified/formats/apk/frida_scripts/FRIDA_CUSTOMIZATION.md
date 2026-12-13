# Innora-Sentinel Frida 私有定制化指南

## 概述

将 Frida 所有可检测特征替换为项目独有标识 `sntnl`(Sentinel缩写)，
绕过 iJiami/梆梆/360 等商业加固的反 Frida 检测。

## 替换规则（全部等长）

| 原始 | 替换 | 用途 |
|------|------|------|
| `frida` | `sntnl` | 通用标识 |
| `Frida` | `Sntnl` | 大写变体 |
| `FRIDA` | `SNTNL` | 全大写变体 |
| `gmain` | `wloop` | GLib主循环线程名 |
| `gdbus` | `xcomm` | GLib D-Bus线程名 |
| `gum-js-loop` | `sys-js-work` | JS引擎线程名 |
| `re.frida.*` | `re.sntnl.*` | D-Bus接口名 |
| `frida:rpc` | `sntnl:rpc` | RPC协议标识 |

## 架构

### 双端定制（必须）

- **服务端** (frida-server): 运行在Android设备，直接暴露给目标APP检测
- **客户端** (_frida.abi3.so): 运行在主机，协议字符串必须与服务端一致

### 服务端 → 二进制Patch可行
Android不强制代码签名校验，直接替换ELF二进制即可。
使用 `customize_frida.py` 脚本。

### 客户端 → 必须源码编译
macOS对.so/.dylib强制代码签名(codesign)，
修改任何字节都会导致SIGKILL(signal 9)。
**必须从Frida源码修改后重新编译并签名。**

## 源码编译定制步骤

### 1. 克隆 Frida 源码
```bash
git clone --recurse-submodules https://github.com/frida/frida.git
cd frida
git checkout 17.6.2  # 匹配当前版本
```

### 2. 批量替换源码
以下文件/目录需要替换：

```bash
# 核心标识
find . -type f \( -name '*.vala' -o -name '*.c' -o -name '*.h' -o -name '*.py' -o -name '*.js' \) \
  -exec sed -i '' 's/frida-agent/sntnl-agent/g' {} +

# GLib线程名（关键！APP检测核心）
# frida/subprojects/frida-core/lib/agent/agent.vala
# frida/subprojects/frida-core/src/linux/linux-host-session.vala
# 搜索 "gmain", "gdbus", "gum-js-loop" 进行替换

# D-Bus接口
# frida/subprojects/frida-core/src/frida-*.vala
# 搜索 "re.frida." 替换为 "re.sntnl."

# RPC
# frida/subprojects/frida-core/lib/base/rpc.vala
# 搜索 "frida:rpc" 替换为 "sntnl:rpc"
```

### 3. 编译
```bash
# macOS客户端
make core-macos-arm64

# Android服务端
make core-android-arm64
```

### 4. 签名
```bash
# 用自己的开发者证书签名
codesign -s "Developer ID Application: YOUR_NAME" \
  build/frida-macos-arm64/lib/python3.14/site-packages/frida/_frida.abi3.so
```

### 5. 部署
```bash
# 使用项目内 deploy_sentinel.sh
bash deploy_sentinel.sh install
```

## 服务端二进制Patch（快速方案）

当仅需定制服务端（配合源码编译的客户端使用）：

```bash
python3 customize_frida.py
# 输入: frida-server-original
# 输出: sentinel-server (1730+ replacements, 0 residual)
```

## 当前状态

- 服务端Patch: ✅ 可用（1730 replacements, 0 residual frida/gmain/gdbus）
- 客户端Patch: ❌ macOS代码签名阻止（需源码编译）
- 端口: 38042（非默认27042）
- 进程名: sentinel-server（非frida-server/hluda-server）

## 相关文件

| 文件 | 说明 |
|------|------|
| `customize_frida.py` | 双端二进制Patch脚本（服务端可用，客户端需源码） |
| `deploy_sentinel.sh` | 一键部署/恢复脚本 |
| `anti_detection_bypass.js` | 10阶段运行时反检测绕过 |
| `crypto_monitor.js` | 通用加密监控Hook |
| `frida_launcher.py` | Python自动化启动器 |
