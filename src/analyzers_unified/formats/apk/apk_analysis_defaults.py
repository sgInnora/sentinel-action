#!/usr/bin/env python3
"""
APK 深度分析默认配置
===================

所有 APK 分析任务的强制默认选项。
设定日期: 2026-02-07
设定者: 用户策略（永久生效）

每次分析 APK 时，以下所有项目均为 **必须执行** 的分析维度，
不可跳过、不可简化。
"""

# ============================================================
# APK 分析强制默认配置（Mandatory Analysis Dimensions）
# ============================================================

APK_ANALYSIS_DEFAULTS = {
    # ---- 元信息 ----
    "version": "1.0.0",
    "created": "2026-02-07",
    "policy": "ALL dimensions are MANDATORY. Never skip any.",
    # ---- 强制分析维度 ----
    "mandatory_dimensions": [
        # 0. 账户安全与风控分析 (新增)
        {
            "id": "account_security",
            "name": "账户安全与风控分析",
            "description": "分析APK中的账户注册/登录机制、风控策略、设备指纹、认证API漏洞",
            "targets": [
                "账户注册/登录API端点",
                "手机号/邮箱/第三方登录机制",
                "设备指纹采集(IMEI/GAID/AndroidID)",
                "风控策略(设备指纹/行为分析/位置检测/IP信誉)",
                "双因素认证(2FA/MFA/OTP)",
                "Token/JWT/Session管理",
                "认证漏洞(无验证码/无速率限制/账户枚举)",
            ],
            "output_fields": [
                "account_mechanisms",
                "account_endpoints",
                "risk_controls",
                "device_fingerprints",
                "vulnerabilities",
                "risk_score",
            ],
        },
        # 1. 服务器后台通信接口
        {
            "id": "server_comm",
            "name": "服务器后台通信接口分析",
            "description": "识别并记录 APK 中所有与后端服务器通信的接口",
            "targets": [
                "HTTP/HTTPS REST API 端点",
                "WebSocket 连接地址",
                "MQTT Broker 地址、Topic、ClientID、凭据",
                "gRPC 端点",
                "Socket/TCP/UDP 直连地址",
                "CDN / 静态资源服务器",
                "推送通知服务（FCM/JPush/个推等）",
                "第三方 SDK 回调地址",
            ],
            "output_fields": [
                "url",
                "protocol",
                "method",
                "headers",
                "request_body_schema",
                "response_schema",
                "authentication_type",
                "call_stack",
            ],
        },
        # 2. 所有 URL
        {
            "id": "all_urls",
            "name": "全量 URL 提取与分类",
            "description": "提取 APK 内所有 URL（静态 + 动态生成）",
            "targets": [
                "硬编码 URL（Java/Kotlin/XML/SO）",
                "动态拼接 URL（StringBuilder/String.format）",
                "WebView 加载 URL",
                "深度链接（Deep Link / App Link）",
                "资源文件内 URL（JSON/XML/properties）",
                "Native SO 内 URL",
                "JavaScript 内 URL",
            ],
            "classification": [
                "C2（命令控制）",
                "数据回传",
                "更新下载",
                "广告",
                "统计分析",
                "认证",
                "支付",
                "内容分发",
                "第三方 SDK",
                "未分类",
            ],
        },
        # 3. 后端服务器漏洞
        {
            "id": "backend_vulns",
            "name": "后端服务器漏洞探测",
            "description": "基于提取的 URL/API 进行被动漏洞分析",
            "targets": [
                "SSL/TLS 配置弱点（证书链、协议版本、密码套件）",
                "API 认证绕过可能性",
                "CORS 配置问题",
                "信息泄露（错误页面、调试端点、目录遍历）",
                "已知 CVE（服务器软件指纹）",
                "速率限制缺失",
                "GraphQL Introspection 暴露",
                "SSRF/开放重定向",
            ],
            "note": "仅被动分析，不主动发送攻击请求",
        },
        # 4. 注册接口与资源数据
        {
            "id": "registration_resources",
            "name": "注册接口与资源数据分析",
            "description": "识别用户注册/登录流程及所需资源",
            "targets": [
                "注册 API 端点及参数",
                "登录 API 端点及参数",
                "OAuth / 第三方登录集成",
                "验证码机制（SMS/邮箱/图片/滑块）",
                "邀请码/推荐码机制",
                "设备绑定/指纹机制",
                "资源 CDN 地址及访问策略",
                "VIP/付费内容访问接口",
                "内容数据库结构推测",
            ],
        },
        # 5. 开发人员信息
        {
            "id": "developer_info",
            "name": "开发人员信息溯源",
            "description": "从 APK 中提取可能的开发者身份线索",
            "targets": [
                "签名证书 Subject/Issuer",
                "代码注释中的姓名/邮箱/ID",
                "Git 信息（.git 残留、commit hash）",
                "调试符号和路径泄露（build path）",
                "第三方 SDK AppKey/AppID（归属查询）",
                "域名 WHOIS 信息（基于提取的域名）",
                "社交账号关联（GitHub/Gitee/微博等）",
                "开发工具指纹（IDE版本、Gradle版本、混淆器类型）",
            ],
        },
        # 6. 通信加密方式
        {
            "id": "comm_encryption",
            "name": "通信加密方式分析",
            "description": "识别 APK 使用的所有加密通信机制",
            "targets": [
                "TLS/SSL 版本和证书固定（Certificate Pinning）",
                "自定义加密协议（非标准 TLS）",
                "数据传输加密算法（AES/DES/RC4/ChaCha20 等）",
                "密钥交换协议（DH/ECDH）",
                "消息认证码（HMAC/CMAC）",
                "请求签名算法（MD5/SHA/HMAC-SHA 签名参数）",
                "双向认证（mTLS）",
                "VPN/代理隧道",
            ],
        },
        # 7. 加密协议信息
        {
            "id": "crypto_protocols",
            "name": "加密协议详细信息",
            "description": "深度分析加密实现的协议细节",
            "targets": [
                "对称加密: 算法 + 模式 + 填充 + 密钥长度",
                "非对称加密: 算法 + 密钥长度 + 公钥提取",
                "哈希算法: 类型 + 用途（密码存储/完整性校验/签名）",
                "密钥派生函数（PBKDF2/Argon2/scrypt）",
                "初始化向量（IV）生成方式",
                "密钥存储位置（SharedPreferences/KeyStore/硬编码/SO）",
                "随机数生成器质量",
                "加密库版本（BouncyCastle/Conscrypt/自研）",
            ],
        },
        # 8. 协议解密脚本 + 全文件加密分析自动化
        {
            "id": "decryption_scripts",
            "name": "协议解密脚本生成与加密分析自动化",
            "description": "分析 APK 所有文件的加密算法，自动生成解密流程和可执行脚本",
            "targets": [
                # --- 加密算法识别（所有文件）---
                "DEX 文件内所有加密类引用（javax.crypto.*/java.security.*/BouncyCastle 等）",
                "Native SO 内加密函数识别（AES/DES/RC4/RSA/ECC 符号表分析）",
                "assets/raw 文件加密检测（文件头魔数分析、熵值分析）",
                "SharedPreferences 加密值检测（Base64/Hex/自定义编码）",
                "配置文件加密（JSON/XML/properties 内加密字段识别）",
                "数据库字段加密检测（SQLite/Room 内加密列识别）",
                "网络传输数据加密方式（请求体/响应体加密模式识别）",
                # --- 解密流程分析 ---
                "密钥提取: 硬编码密钥定位 + 运行时密钥截获方案",
                "IV 提取: 初始化向量来源分析（静态/动态/协商）",
                "解密链路还原: 加密数据 → 解码 → 解密 → 明文 完整链路",
                "多层加密分析: 嵌套加密检测（如 Base64(AES(Gzip(data)))）",
                "密钥派生链路: 从用户输入/设备信息到最终密钥的完整派生过程",
                # --- 自动化脚本生成 ---
                "Frida Hook 脚本（运行时密钥/IV/明文截获）",
                "Python 解密脚本（离线批量解密，含 pycryptodome 依赖）",
                "请求签名重放脚本（含时间戳/Nonce 处理）",
                "MQTT 消息解码脚本（含 Topic 路由 + Payload 解密）",
                "WebSocket 帧解析脚本（含帧头解析 + 数据解密）",
                "自定义二进制协议解析器（基于逆向的协议结构定义）",
                "CyberChef Recipe（交互式解密配方，含所有参数）",
                "mitmproxy 插件（透明代理自动解密/重加密）",
                "curl 命令集（含完整 Header/Cookie/签名的 API 调用示例）",
            ],
            "output_format": "可直接运行的脚本文件 + 解密流程文档",
            "automation_requirements": [
                "自动识别 APK 内所有加密算法及其参数",
                "自动提取硬编码密钥、IV、Salt",
                "自动生成对应的解密 Python 脚本",
                "自动生成解密流程文档（图文并茂）",
                "自动验证解密脚本的正确性（用捕获数据验证）",
                "支持批量解密（处理 Frida 捕获的所有加密数据）",
            ],
        },
        # 9. 风控与对抗信息
        {
            "id": "risk_control_adversarial",
            "name": "风控与风险对抗信息",
            "description": "识别 APK 实施的所有风控和反分析措施",
            "targets": [
                "Root/越狱检测（文件检测/属性检测/Magisk检测）",
                "模拟器检测（硬件特征/传感器/电话状态）",
                "Frida/Xposed 检测（端口扫描/maps检测/符号检测）",
                "调试器检测（ptrace/TracerPid/isDebuggerConnected）",
                "代理/VPN 检测",
                "设备指纹采集（IMEI/IMSI/Android ID/MAC/序列号）",
                "行为分析反欺诈（点击频率/滑动轨迹/传感器数据）",
                "代码混淆类型（ProGuard/R8/DexGuard/字符串加密）",
                "动态加载/热修复框架（Tinker/Robust/AndFix）",
                "加壳保护（360/梆梆/腾讯/爱加密）",
                "完整性校验（APK签名校验/classes.dex hash）",
                "Hook 检测和对抗",
            ],
        },
        # 10. APK 延伸全量信息
        {
            "id": "extended_info",
            "name": "APK 延伸全量信息",
            "description": "APK 关联的所有外延信息",
            "targets": [
                "应用分发渠道（应用商店/网站/社交分享链接）",
                "更新机制（自更新 URL/热更新框架/灰度发布）",
                "关联应用（同签名/同开发者/同 SDK 指纹）",
                "隐私政策 URL 和内容",
                "数据采集范围（设备信息/位置/通讯录/相册/通话记录）",
                "广告 SDK 集成（类型/广告位 ID/回调 URL）",
                "统计分析 SDK（友盟/Firebase/Adjust/AppsFlyer）",
                "支付 SDK 集成（支付宝/微信支付/Stripe/第三方聚合）",
                "社交分享 SDK（微信/QQ/微博/Facebook）",
                "推送服务 SDK（FCM/极光/个推/信鸽）",
                "地图/定位 SDK（高德/百度/Google Maps）",
                "Manifest 所有组件（Activity/Service/Receiver/Provider）",
                "Intent Filter 和 Deep Link scheme",
                "Native SO 库清单及功能推测",
                "assets/raw 隐藏文件分析",
            ],
        },
    ],
    # ---- 反检测对抗策略（2026-02-07 用户强制规则）----
    "anti_detection_strategy": {
        "policy": "遇到反Frida检测时，必须先使用Gemini迭代突破，再进行后续操作",
        "gemini_anti_frida_rounds": 10,
        "gemini_decryption_analysis_rounds": 10,
        "workflow": [
            "Step 1: 检测到Frida被SIGKILL/超时 → 触发Gemini反检测迭代",
            "Step 2: Gemini 10轮迭代研究bypass方案（每轮构建在上一轮结果之上）",
            "Step 3: 从Gemini输出中提取最优bypass脚本",
            "Step 4: 实际测试bypass脚本，确认Frida可正常attach",
            "Step 5: Frida成功后，进入加密解密分析（10轮Gemini强化）",
        ],
        "gemini_anti_frida_template": {
            "rounds": 10,
            "focus_areas": [
                "Round 1-2: 检测机制完整枚举和原理分析",
                "Round 3-5: 针对每种检测的Native Hook bypass代码",
                "Round 6-7: 整合所有bypass到统一脚本 + 测试验证",
                "Round 8-9: 替代方案（Gadget注入/LSPosed/线程杀死）",
                "Round 10: 最终推荐方案 + 完整可执行脚本",
            ],
        },
        "gemini_decryption_template": {
            "rounds": 10,
            "focus_areas": [
                "Round 1-2: 全量加密算法识别和密钥定位",
                "Round 3-4: Frida Hook脚本编写（Cipher/KeySpec/IV/HMAC）",
                "Round 5-6: 运行时密钥捕获和数据解密验证",
                "Round 7-8: Python离线解密脚本生成",
                "Round 9-10: 综合解密报告 + CyberChef Recipe + mitmproxy插件",
            ],
        },
    },
    # ---- Frida 动态分析默认 Hook 维度 ----
    "frida_hook_dimensions": [
        "网络请求（HTTP/HTTPS/OkHttp/Retrofit/Volley）",
        "MQTT（连接/发布/订阅/消息内容）",
        "WebView（loadUrl/evaluateJavascript/addJavascriptInterface）",
        "WebRTC/音频录制（AudioRecord/MediaRecorder）",
        "短信读取（ContentResolver SMS/MMS）",
        "通讯录读取（ContentResolver Contacts）",
        "设备信息采集（TelephonyManager/Settings.Secure）",
        "文件读写（敏感路径: shared_prefs/databases/sdcard）",
        "SharedPreferences（密钥/Token/配置存储）",
        "加密操作（Cipher/SecretKeySpec/IvParameterSpec/MessageDigest）",
        "签名校验（PackageManager.getPackageInfo）",
        "动态加载（DexClassLoader/PathClassLoader）",
        "JNI 调用（System.loadLibrary/RegisterNatives）",
        "剪贴板操作（ClipboardManager）",
        "位置服务（LocationManager）",
        "摄像头操作（Camera/Camera2）",
    ],
    # ---- AI 分析 Prompt 模板 ----
    "ai_analysis_prompt_template": """
你是一名资深移动安全分析专家（CISSP/OSCP级别）。
请对以下 APK 信息进行 **全面深度分析**，必须覆盖以下所有维度：

1. **服务器通信接口**: 识别所有 API 端点、协议类型、认证方式
2. **URL 分类**: 将所有 URL 按用途分类（C2/数据回传/更新/广告/认证等）
3. **后端漏洞**: 基于 URL 和 API 特征推测可能的服务器漏洞
4. **注册/登录**: 识别注册接口、验证机制、设备绑定策略
5. **开发者溯源**: 从证书、代码、路径中提取开发者身份线索
6. **加密分析**: 识别所有加密算法、密钥管理、协议细节
7. **风控对抗**: 识别所有反调试/反Hook/反模拟器/反Root措施
8. **MITRE ATT&CK Mobile**: 映射到具体技术编号（T1xxx）
9. **隐私风险**: 评估数据采集范围和用户隐私影响
10. **威胁评级**: 综合评估威胁等级和置信度

回复格式（JSON）:
{
  "threat_level": "Critical/High/Medium/Low",
  "confidence": 0.0-1.0,
  "summary": "一段话总结",
  "insights": [
    {"type": "类别", "severity": "Critical/High/Medium/Low",
     "description": "详细描述", "mitre_technique": "T1xxx",
     "recommendation": "修复建议"}
  ],
  "server_endpoints": [{"url": "", "purpose": "", "risk": ""}],
  "developer_indicators": [{"type": "", "value": "", "confidence": ""}],
  "encryption_analysis": {"algorithms": [], "key_management": "", "weaknesses": []},
  "risk_control_measures": [{"type": "", "description": "", "bypass_difficulty": ""}],
  "registration_flow": {"endpoints": [], "captcha_type": "", "device_binding": ""}
}
""",
}


def get_defaults() -> dict:
    """获取 APK 分析默认配置"""
    return APK_ANALYSIS_DEFAULTS


def get_mandatory_dimensions() -> list:
    """获取所有强制分析维度"""
    return APK_ANALYSIS_DEFAULTS["mandatory_dimensions"]


def get_frida_hooks() -> list:
    """获取 Frida 默认 Hook 维度"""
    return APK_ANALYSIS_DEFAULTS["frida_hook_dimensions"]


def get_ai_prompt_template() -> str:
    """获取 AI 分析 Prompt 模板"""
    return APK_ANALYSIS_DEFAULTS["ai_analysis_prompt_template"]


def print_analysis_checklist() -> None:
    """打印分析检查清单（供人工复核）"""
    print("=" * 60)
    print("APK 深度分析强制检查清单")
    print("=" * 60)
    for i, dim in enumerate(APK_ANALYSIS_DEFAULTS["mandatory_dimensions"], 1):
        print(f"\n{i}. [{dim['id']}] {dim['name']}")
        print(f"   说明: {dim['description']}")
        for t in dim["targets"]:
            print(f"   - {t}")
    print("\n" + "=" * 60)
    print("Frida 动态 Hook 维度:")
    print("=" * 60)
    for h in APK_ANALYSIS_DEFAULTS["frida_hook_dimensions"]:
        print(f"   - {h}")


if __name__ == "__main__":
    print_analysis_checklist()


# =============================================================================
# 强制分析规则 (适用于所有文件格式, 不仅APK)
# =============================================================================

MANDATORY_ANALYSIS_RULES = {
    # 动态+静态分析必须同时执行
    "dual_mode_required": True,
    # 3-LLM交叉验证强制 (cross_validate_findings)
    "cross_validation_required": True,
    # 最少3个LLM参与交叉验证
    "min_llm_validators": 3,
    # 0误报目标
    "zero_false_positive_target": True,
    # 支持的文件格式
    "supported_formats": [
        "apk",
        "elf",
        "pe",
        "macho",
        "macho_fat",
        "firmware",
        "firmware_uimage",
        "firmware_squashfs",
        "firmware_cramfs",
        "router_config",
    ],
    # ========= 反欺骗规则 (Anti-Deception Enforcement) =========
    "anti_deception": {
        # 禁止模拟后端的结果作为有效分析
        "reject_simulated_backends": True,
        # 动态分析工具必须提供execution_proof
        "require_execution_proof_for_dynamic": True,
        # exploit验证必须有真实执行证据
        "require_exploit_evidence": True,
        # simulated工具结果不计入findings
        "simulated_findings_excluded": True,
        # 已知模拟后端工具
        "known_simulated_tools": [
            "query_threat_intelligence",
        ],
        # 需要execution_proof的工具前缀
        "proof_required_tool_prefixes": [
            "frida_",
            "avd_",
            "qemu_",
            "sandbox_",
            "firmware_dynamic_",
            "iot_protocol_dynamic_",
            "api_trace_dynamic",
        ],
    },
}


def get_mandatory_rules() -> dict:
    """获取强制分析规则"""
    return MANDATORY_ANALYSIS_RULES


def validate_anti_deception(tool_name: str, tool_result: dict) -> dict:
    """验证工具结果的反欺骗合规性。

    Returns:
        dict: valid(bool), reason(str), downgraded(bool)
    """
    rules = MANDATORY_ANALYSIS_RULES.get("anti_deception", {})
    if not rules:
        return {"valid": True, "reason": "", "downgraded": False}

    known_simulated = rules.get("known_simulated_tools", [])
    if tool_name in known_simulated and rules.get("reject_simulated_backends"):
        return {
            "valid": False,
            "reason": f"Tool '{tool_name}' uses simulated backend",
            "downgraded": True,
        }

    if isinstance(tool_result, dict):
        if tool_result.get("simulated_api") and rules.get("simulated_findings_excluded"):
            return {
                "valid": False,
                "reason": "Tool output contains simulated_api=True",
                "downgraded": True,
            }

        if tool_result.get("success") is False:
            return {
                "valid": False,
                "reason": f"Backend unavailable: {tool_result.get('error', 'unknown')}",
                "downgraded": True,
            }

        if rules.get("require_execution_proof_for_dynamic"):
            prefixes = rules.get("proof_required_tool_prefixes", [])
            needs_proof = any(tool_name.startswith(p) for p in prefixes)
            if needs_proof and not tool_result.get("execution_proof"):
                # rank-13: 拒绝 (valid=False)。CLAUDE.md 规则 #10/#11: 动态/exploit 分析
                # **必须**返回 execution_proof(进程ID/时间戳/命令输出), **禁止**仅理论
                # 声称已验证。动态工具 (frida_/avd_/qemu_/sandbox_/…_dynamic 前缀) success
                # 但无 execution_proof = 未证真跑 → 其 findings 不可信, 不应以 valid 通过。
                # 原 valid=True("not rejected, just downgraded")是软设计, 但 downgraded
                # flag 从未接入任何执行动作(纯 cosmetic: full_scan 只读 valid, graph_utils
                # 仅 info 日志)→ findings 与已验证 findings 同等混入报告 = anti-deception
                # hole。良设计动态工具(auto_dynamic_llm 等)成功时总填 execution_proof, 故此
                # 拒绝仅命中非合规工具的 live 运行(static full_scan 时动态工具 success=False
                # 已由上方 case 拒), 影响面窄。
                return {
                    "valid": False,
                    "reason": f"Dynamic tool '{tool_name}' lacks execution_proof",
                    "downgraded": True,
                }

    return {"valid": True, "reason": "", "downgraded": False}
