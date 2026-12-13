# iOS 代码逆向工程集成

本目录包含 Innora-Sentinel 项目中 iOS 代码逆向工程相关的集成工具。

## 1. iOS应用静态分析

使用现有的 iOS 静态分析工具:

```bash
# 使用 MobSF 进行 iOS 应用静态分析
python src/ios_integration/tools/ios_static_analyzer.py --ipa-file ./app.ipa --output-dir ./ios_analysis

# 脱壳并分析 iOS 应用
python src/ios_integration/tools/ios_unpack_analyze.py --ipa-file ./app.ipa --output ./unpacked_analysis
```

### 推荐的现有工具

- [MobSF/Mobile-Security-Framework-MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF): 移动应用安全测试框架
- [AloneMonkey/frida-ios-dump](https://github.com/AloneMonkey/frida-ios-dump): 基于Frida的iOS应用脱壳工具
- [sensepost/objection](https://github.com/sensepost/objection): 移动应用运行时探索工具
- [Checkra1n/PongoOS](https://github.com/checkra1n/pongoOS): 越狱环境下的iOS分析

## 2. Swift和Objective-C代码分析

```bash
# 分析Swift代码
python src/ios_integration/tools/swift_analyzer.py --app-dir ./unpacked_app --output ./swift_analysis

# 分析Objective-C代码
python src/ios_integration/tools/objc_analyzer.py --app-dir ./unpacked_app --output ./objc_analysis
```

### 推荐的现有工具

- [nygard/class-dump](https://github.com/nygard/class-dump): 从Mach-O文件中提取Objective-C类信息
- [Damien/iblessing](https://github.com/Soulghost/iblessing): iOS安全探索工具套件
- [zydeco/header-extractor](https://github.com/zydeco/header-extractor): Swift和Objective-C头文件提取工具
- [HikariObfuscator/Hikari](https://github.com/HikariObfuscator/Hikari): 逆向工程和iOS应用分析工具

## 3. iOS动态分析与Hook

```bash
# 使用Frida进行动态分析
python src/ios_integration/tools/ios_frida_hook.py --app-bundle-id com.example.app --script ./hooks/crypto_hook.js

# 监控网络通信
python src/ios_integration/tools/ios_network_monitor.py --app-bundle-id com.example.app --output ./network_logs
```

### 推荐的现有工具

- [frida/frida-ios-dump](https://github.com/frida/frida-ios-dump): 基于Frida的iOS应用脱壳工具
- [Naituw/IPAPatch](https://github.com/Naituw/IPAPatch): iOS应用补丁工具
- [0xdea/frida-scripts](https://github.com/0xdea/frida-scripts): 收集的Frida脚本
- [AloneMonkey/MonkeyDev](https://github.com/AloneMonkey/MonkeyDev): 使用Xcode开发CydiaSubstrate插件

## 4. iOS应用安全测试

```bash
# 进行综合安全测试
python src/ios_integration/tools/ios_security_scanner.py --ipa-file ./app.ipa --output ./security_report

# 检查特定安全漏洞
python src/ios_integration/tools/ios_vuln_checker.py --app-dir ./unpacked_app --checks jailbreak-detection,ssl-pinning,keychain-security
```

### 推荐的现有工具

- [OWASP/owasp-mstg](https://github.com/OWASP/owasp-mstg): OWASP移动安全测试指南
- [FSecureLABS/needle](https://github.com/FSecureLABS/needle): iOS应用安全评估框架
- [tanprathan/MARA_Framework](https://github.com/tanprathan/MARA_Framework): 移动应用逆向工程和分析框架
- [iSECPartners/ios-ssl-kill-switch](https://github.com/iSECPartners/ios-ssl-kill-switch): 禁用iOS的SSL证书验证

## 5. iOS应用加密分析

```bash
# 分析加密实现
python src/ios_integration/tools/ios_crypto_analyzer.py --app-dir ./unpacked_app --output ./crypto_analysis

# 提取加密密钥
python src/ios_integration/tools/ios_key_extractor.py --app-bundle-id com.example.app --output ./extracted_keys
```

### 推荐的现有工具

- [nowsecure/frida-scripts](https://github.com/nowsecure/frida-scripts): 包含加密分析的Frida脚本
- [KJCracks/Clutch](https://github.com/KJCracks/Clutch): iOS应用破解工具
- [stefanesser/dumpdecrypted](https://github.com/stefanesser/dumpdecrypted): 解密iOS应用
- [ptoomey3/Keychain-Dumper](https://github.com/ptoomey3/Keychain-Dumper): 导出iOS keychain内容

## 集成步骤

1. 准备iOS开发和测试环境:
   - 需要macOS系统
   - 安装Xcode和iOS开发工具
   - 准备越狱的iOS设备或模拟器

2. 安装所需工具:
   ```bash
   # 安装Frida
   pip install frida-tools

   # 安装class-dump (使用Homebrew)
   brew install class-dump

   # 安装MobSF
   git clone https://github.com/MobSF/Mobile-Security-Framework-MobSF.git
   cd Mobile-Security-Framework-MobSF
   ./setup.sh
   ```

3. 配置环境变量:
   ```bash
   export DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer"
   export PATH="$PATH:/usr/local/bin"  # 确保class-dump等工具在PATH中
   ```

4. 测试工具集成:
   ```bash
   # 测试Frida连接
   frida-ps -U

   # 测试静态分析工具
   class-dump --help
   ```

## 使用说明

iOS逆向工程工具通常使用以下通用参数:

- `--ipa-file`/`--app`: iOS应用包路径(.ipa文件)
- `--app-dir`/`--unpacked-dir`: 解包后的应用目录
- `--app-bundle-id`: 应用Bundle ID (如com.example.app)
- `--device`/`--udid`: 设备ID，用于指定测试设备
- `--output`/`--output-dir`: 输出目录或文件

## 最佳实践

1. 始终确保您有权限分析目标应用
2. 在隔离的环境中进行分析，以防止潜在恶意代码扩散
3. 保持工具链更新，以支持最新的iOS版本
4. 记录所有分析步骤，便于复现和共享
5. 关注应用的敏感数据处理机制和通信协议

## 故障排除

1. 如果无法连接iOS设备:
   - 确认设备已信任开发电脑
   - 确认设备已越狱或安装了必要的调试工具
   - 检查USB连接是否正常

2. 如果脱壳失败:
   - 尝试不同的脱壳工具(Clutch, frida-ios-dump, dumpdecrypted)
   - 检查应用是否使用了高级混淆或加密保护

3. 如果Frida脚本无法工作:
   - 确认目标应用正在运行
   - 确认Frida服务器版本与客户端匹配
   - 使用`frida-trace`进行调试
