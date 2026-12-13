"""
tools_report_helpers.py — Report generation utility functions.
==============================================================
Mermaid chart generators, risk scoring, MASVS classification,
and other helpers extracted from tools_report_gen.py.
"""

import logging
import math
import os
import re
import zipfile
from typing import Any, Dict, List, Optional

from src.analyzers_unified.ai.agentic_workflow.tool_output import ArtifactRegistry


logger = logging.getLogger(__name__)

# MASVS v2.1 类别映射 (定义于此 helper 模块, 供 _classify_masvs 与 tools_report_gen 共用)
MASVS_CATEGORIES = {
    "MASVS-STORAGE": {
        "name": "数据存储",
        "keywords": ["storage", "database", "file", "shared_pref", "keychain", "sqlite"],
    },
    "MASVS-CRYPTO": {
        "name": "密码学",
        "keywords": ["crypto", "encryption", "aes", "rsa", "hash", "random", "key"],
    },
    "MASVS-AUTH": {
        "name": "认证授权",
        "keywords": ["auth", "login", "password", "token", "session", "biometric"],
    },
    "MASVS-NETWORK": {
        "name": "网络通信",
        "keywords": ["network", "ssl", "tls", "certificate", "pinning", "http", "cleartext"],
    },
    "MASVS-PLATFORM": {
        "name": "平台交互",
        "keywords": ["intent", "deeplink", "webview", "javascript", "export", "provider"],
    },
    "MASVS-CODE": {
        "name": "代码质量",
        "keywords": ["obfuscation", "debug", "root", "jailbreak", "tamper", "integrity"],
    },
    "MASVS-RESILIENCE": {
        "name": "逆向防护",
        "keywords": ["reverse", "anti-debug", "anti-tamper", "packer", "native"],
    },
    "MASVS-PRIVACY": {
        "name": "隐私保护",
        "keywords": ["privacy", "tracking", "pii", "gdpr", "consent", "location"],
    },
}


def _classify_masvs(finding: Dict[str, Any]) -> str:
    """将发现映射到MASVS类别"""
    text = (
        str(finding.get("title", ""))
        + " "
        + str(finding.get("description", ""))
        + " "
        + str(finding.get("category", ""))
    ).lower()
    for cat_id, cat_info in MASVS_CATEGORIES.items():
        if any(kw in text for kw in cat_info["keywords"]):
            return cat_id
    return "MASVS-CODE"  # 默认归类


def _calculate_risk_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """E1: Sigmoid衰减风险评分 (0-100, CIC R9/R14共识)。

    防止线性叠加导致的分数饱和:
    - 多个低危不会轻易突破HIGH阈值
    - 单个CRITICAL即可拉高到60+
    - 置信度加权: 低置信度finding贡献减半
    """
    if not findings:
        return {"score": 0, "rating": "PASS", "color": "green"}

    weights = {"critical": 30, "high": 18, "medium": 8, "low": 3, "info": 0}
    # E1: 收集加权分值,考虑置信度
    raw_total = 0.0
    for f in findings:
        sev_weight = weights.get(f.get("severity", "info").lower(), 0)
        confidence = f.get("confidence", 0.70)
        # 低置信度finding降权
        conf_factor = 0.5 if confidence < 0.50 else (0.8 if confidence < 0.70 else 1.0)
        raw_total += sev_weight * conf_factor

    # E1: Sigmoid衰减 — score = 100 * (1 - e^(-raw/k))
    # k=50: raw=50→score≈63, raw=100→score≈86, raw=200→score≈98
    _k = 50.0
    score = round(100.0 * (1.0 - math.exp(-raw_total / _k)), 1)
    score = min(score, 100.0)

    if score >= 80:
        rating, color = "CRITICAL", "red"
    elif score >= 60:
        rating, color = "HIGH", "orange"
    elif score >= 30:
        rating, color = "MEDIUM", "yellow"
    elif score > 0:
        rating, color = "LOW", "blue"
    else:
        rating, color = "PASS", "green"

    # THRESH-003: severity floor — 单条critical不应被稀释到MEDIUM
    critical_count = sum(1 for f in findings if f.get("severity", "info").lower() == "critical")
    if critical_count >= 2 and score < 80:
        score, rating, color = 80.0, "CRITICAL", "red"
    elif critical_count >= 1 and score < 60:
        score, rating, color = 60.0, "HIGH", "orange"

    return {"score": score, "rating": rating, "color": color, "raw_input": round(raw_total, 1)}


# G-83: 可操作修复代码建议库
_REMEDIATION_TEMPLATES: Dict[str, str] = {
    "hardcoded_key": (
        "// 将硬编码密钥迁移到 Android Keystore\n"
        'KeyStore ks = KeyStore.getInstance("AndroidKeyStore");\n'
        "ks.load(null);\n"
        "KeyGenerator kg = KeyGenerator.getInstance(\n"
        '    KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");\n'
        'kg.init(new KeyGenParameterSpec.Builder("my_key",\n'
        "    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)\n"
        "    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)\n"
        "    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)\n"
        "    .build());\n"
        "SecretKey key = kg.generateKey();"
    ),
    "ssl_pinning": (
        "// OkHttp 证书锁定\n"
        "CertificatePinner pinner = new CertificatePinner.Builder()\n"
        '    .add("api.example.com",\n'
        '         "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")\n'
        "    .build();\n"
        "OkHttpClient client = new OkHttpClient.Builder()\n"
        "    .certificatePinner(pinner).build();"
    ),
    "webview_file_access": (
        "// 禁用WebView文件访问\n"
        "WebSettings settings = webView.getSettings();\n"
        "settings.setAllowFileAccess(false);\n"
        "settings.setAllowFileAccessFromFileURLs(false);\n"
        "settings.setAllowUniversalAccessFromFileURLs(false);\n"
        "settings.setAllowContentAccess(false);"
    ),
    "jsbridge_injection": (
        "// WebView JSBridge安全校验\n"
        "@JavascriptInterface\n"
        "public String getData(String param) {\n"
        "    // 验证调用来源\n"
        "    if (!isAllowedOrigin(webView.getUrl())) {\n"
        '        return "unauthorized";\n'
        "    }\n"
        "    // 输入校验\n"
        "    String sanitized = InputValidator.sanitize(param);\n"
        "    return processRequest(sanitized);\n"
        "}"
    ),
    "data_leakage_log": (
        "// 生产环境禁用敏感日志\n"
        "if (BuildConfig.DEBUG) {\n"
        '    Log.d(TAG, "Debug: " + sensitiveData);\n'
        "}\n"
        "// 或使用 Timber + 生产Tree过滤\n"
        "Timber.plant(BuildConfig.DEBUG\n"
        "    ? new Timber.DebugTree()\n"
        "    : new CrashReportingTree());"
    ),
    "shared_prefs_encryption": (
        "// 使用EncryptedSharedPreferences\n"
        "SharedPreferences prefs = EncryptedSharedPreferences.create(\n"
        '    "secret_prefs",\n'
        "    MasterKeys.getOrCreate(MasterKeys.AES256_GCM_SPEC),\n"
        "    context,\n"
        "    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,\n"
        "    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM);"
    ),
    "exported_component": (
        "<!-- 限制组件导出 -->\n"
        '<activity android:name=".SensitiveActivity"\n'
        '    android:exported="false" />\n'
        "<!-- 如必须导出,添加权限保护 -->\n"
        '<activity android:name=".ApiActivity"\n'
        '    android:exported="true"\n'
        '    android:permission="com.example.MY_PERMISSION" />'
    ),
    "weak_crypto": (
        "// 替换弱加密算法\n"
        '// BAD: Cipher.getInstance("AES/ECB/PKCS5Padding")\n'
        "// GOOD:\n"
        'Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");\n'
        "GCMParameterSpec spec = new GCMParameterSpec(128, iv);\n"
        "cipher.init(Cipher.ENCRYPT_MODE, secretKey, spec);"
    ),
    "http_cleartext": (
        "<!-- 强制HTTPS (network_security_config.xml) -->\n"
        "<network-security-config>\n"
        '    <base-config cleartextTrafficPermitted="false">\n'
        "        <trust-anchors>\n"
        '            <certificates src="system" />\n'
        "        </trust-anchors>\n"
        "    </base-config>\n"
        "</network-security-config>"
    ),
    "root_detection": (
        "// Root检测(多维度)\n"
        "boolean isRooted = RootBeer.isRooted()\n"
        '    || new File("/system/app/Superuser.apk").exists()\n'
        "    || checkSuBinary()\n"
        "    || checkDangerousProps();\n"
        "if (isRooted) {\n"
        "    // 降级功能或拒绝服务\n"
        "    showSecurityWarning();\n"
        "}"
    ),
}


def _generate_remediation(finding: Dict[str, Any]) -> str:
    """根据发现类型生成可操作的修复代码建议 (G-83)"""
    title = str(finding.get("title", "")).lower()
    desc = str(finding.get("description", "")).lower()
    cat = str(finding.get("masvs_category", "")).lower()
    combined = f"{title} {desc} {cat}"

    # 关键词匹配 → 修复模板
    keyword_map = [
        (["hardcoded", "硬编码", "secret", "密钥泄露", "api_key", "aes key"], "hardcoded_key"),
        (
            ["ssl pin", "certificate pin", "trustall", "hostnameverifier", "trust_all"],
            "ssl_pinning",
        ),
        (["file access", "file://", "allowfileaccess", "webview.*file"], "webview_file_access"),
        (["jsbridge", "javascriptinterface", "addjavascriptinterface"], "jsbridge_injection"),
        (["log.d", "log.e", "logcat", "日志泄露", "sensitive.*log"], "data_leakage_log"),
        (["sharedpreference", "getsharedpreference", "明文存储"], "shared_prefs_encryption"),
        (["exported", "导出组件", "exported.*true", "intent.*hijack"], "exported_component"),
        (["ecb", "des", "md5", "sha1", "弱加密", "weak.*crypt"], "weak_crypto"),
        (["http://", "cleartext", "明文传输", "http.*traffic"], "http_cleartext"),
        (["root", "su binary", "superuser"], "root_detection"),
    ]

    for keywords, template_key in keyword_map:
        if any(kw in combined for kw in keywords):
            return _REMEDIATION_TEMPLATES.get(template_key, "")

    return ""


# =============================================================================
# iter63 R2-16: 可执行补丁建议 — 生成unified diff格式的可合并补丁
# =============================================================================


# === G-BUG-CRITICAL: 深度分析章节渲染器 ===
# 从ArtifactRegistry读取工具完整输出, 生成恶意行为/二进制/加密/网络/动态分析专题
_CN_SECTION_NUMS = {5: "五", 6: "六", 7: "七", 8: "八", 9: "九", 10: "十", 11: "十一", 12: "十二"}


_DEEP_ANALYSIS_WORKSPACE: Optional[str] = None


def _safe_registry_get(name: str) -> Optional[Dict[str, Any]]:
    """安全读取ArtifactRegistry中工具的完整输出数据, 磁盘回退"""
    import json as _json

    # 优先从内存ArtifactRegistry读取
    try:
        d = ArtifactRegistry.find(name)
        if isinstance(d, dict) and d.get("success") is not False:
            return d
    except Exception:
        pass
    # 磁盘回退: 读取{tool_name}_data.json
    ws = _DEEP_ANALYSIS_WORKSPACE
    if ws and os.path.isdir(ws):
        data_path = os.path.join(ws, "artifacts", f"{name}_data.json") if ws else None
        if data_path and os.path.isfile(data_path):
            try:
                with open(data_path, encoding="utf-8") as f:
                    d = _json.load(f)
                if isinstance(d, dict):
                    return d
            except Exception:
                pass
    return None


def _fmt_items(items: Any, limit: int = 10) -> List[str]:
    """将列表项格式化为Markdown列表"""
    lines = []
    if not isinstance(items, list):
        return lines
    for item in items[:limit]:
        if isinstance(item, dict):
            desc = item.get("description", item.get("name", item.get("detail", str(item))))
            lines.append(f"- {str(desc)[:120]}")
        elif isinstance(item, str):
            lines.append(f"- {item[:120]}")
    return lines


# ============================================================
# 13-Chapter Report Template Helpers (CIC R4 Oracle Design)
# ============================================================

import re as _re_mermaid_mod


def _sanitize_mermaid(text: str) -> str:
    """清理字符串使其安全用于Mermaid节点/标签"""
    if not text:
        return "Unknown"
    return _re_mermaid_mod.sub(r"[\"\'()\[\]{};:\n\r#]", " ", str(text)).strip()[:60]


def _mermaid_severity_pie(severity_counts: dict) -> str:
    """生成漏洞严重度分布饼图"""
    lines = ["```mermaid", "pie title Severity Distribution"]
    for sev in ["critical", "high", "medium", "low", "info"]:
        cnt = severity_counts.get(sev, 0)
        if cnt > 0:
            lines.append(f'    "{sev.capitalize()}" : {cnt}')
    lines.append("```")
    return "\n".join(lines)


def _mermaid_masvs_xychart(masvs_counts: dict, masvs_categories: dict) -> str:
    """生成MASVS类别覆盖XY柱状图"""
    cats = list(masvs_categories.keys())
    if not cats:
        return ""
    lines = [
        "```mermaid",
        "xychart-beta",
        '    title "MASVS Coverage by Category"',
        "    x-axis [" + ", ".join(f'"{c}"' for c in cats) + "]",
        '    y-axis "Findings Count" 0 --> ' + str(max(masvs_counts.get(c, 0) for c in cats) + 2),
    ]
    vals = [str(masvs_counts.get(c, 0)) for c in cats]
    lines.append("    bar [" + ", ".join(vals) + "]")
    lines.append("```")
    return "\n".join(lines)


def _mermaid_attack_surface_mindmap(manifest_data: dict, ipc_data: dict) -> str:
    """生成攻击面mindmap"""
    lines = ["```mermaid", "mindmap", "  root((Attack Surface))"]
    # Exported Components
    components = manifest_data.get("exported_components", manifest_data.get("components", []))
    if components:
        lines.append("    Exported Components")
        for comp in (components if isinstance(components, list) else [])[:8]:
            name = comp.get("name", str(comp)) if isinstance(comp, dict) else str(comp)
            lines.append(f"      {_sanitize_mermaid(name.split('.')[-1])}")
    # Permissions
    perms = manifest_data.get("dangerous_permissions", manifest_data.get("permissions", []))
    if perms:
        lines.append("    Dangerous Permissions")
        for p in (perms if isinstance(perms, list) else [])[:6]:
            pname = p.get("name", str(p)) if isinstance(p, dict) else str(p)
            lines.append(f"      {_sanitize_mermaid(pname.split('.')[-1])}")
    # Deep Links
    deep_links = manifest_data.get("deep_links", manifest_data.get("intent_filters", []))
    if deep_links:
        lines.append("    Deep Links / URI Schemes")
        for dl in (deep_links if isinstance(deep_links, list) else [])[:5]:
            scheme = dl.get("scheme", str(dl)) if isinstance(dl, dict) else str(dl)
            lines.append(f"      {_sanitize_mermaid(scheme)}")
    # IPC endpoints
    if ipc_data and isinstance(ipc_data, dict):
        eps = ipc_data.get("endpoints", ipc_data.get("ipc_surfaces", []))
        if eps:
            lines.append("    IPC Endpoints")
            for ep in (eps if isinstance(eps, list) else [])[:5]:
                epname = ep.get("name", str(ep)) if isinstance(ep, dict) else str(ep)
                lines.append(f"      {_sanitize_mermaid(epname)}")
    lines.append("```")
    return "\n".join(lines) if len(lines) > 4 else ""


def _mermaid_kill_chain_flowchart(kc_hits: dict) -> str:
    """生成Kill Chain流程图(含Phase5/6解密链节点)。"""
    phases = [
        "Reconnaissance",
        "Weaponization",
        "Delivery",
        "Exploitation",
        "Installation",
        "Command & Control",
        "Actions on Objectives",
    ]
    lines = ["```mermaid", "flowchart LR"]
    prev_id = None
    for i, phase in enumerate(phases):
        pid = f"P{i}"
        hits = kc_hits.get(phase, [])
        label = _sanitize_mermaid(phase)
        if hits:
            lines.append(f'    {pid}["{label}<br/>{len(hits)} detected"]:::active')
        else:
            lines.append(f'    {pid}["{label}<br/>gap"]:::gap')
        if prev_id:
            lines.append(f"    {prev_id} --> {pid}")
        prev_id = pid

    # FIX-10: Phase5/6 解密链节点(正交于Kill Chain, 但关联C2阶段)
    _crypto = ArtifactRegistry.find("auto_crypto_decrypt") or {}
    _c2dec = ArtifactRegistry.find("decrypt_c2_traffic") or {}
    _dbdec = ArtifactRegistry.find("decrypt_database_extract") or {}
    has_decrypt = (
        (isinstance(_crypto, dict) and _crypto.get("decrypted", 0) > 0)
        or (isinstance(_c2dec, dict) and _c2dec.get("success"))
        or (isinstance(_dbdec, dict) and _dbdec.get("success"))
    )

    if has_decrypt:
        lines.append('    subgraph decrypt["Crypto Breakthrough"]')
        if isinstance(_crypto, dict) and _crypto.get("decrypted", 0) > 0:
            n = _crypto.get("decrypted", 0)
            lines.append(f'        CRY["Crypto Decrypt<br/>{n} items"]:::decrypt')
        if isinstance(_c2dec, dict) and _c2dec.get("success"):
            n = _c2dec.get("decrypted_items", 0)
            lines.append(f'        C2D["C2 Decrypt<br/>{n} commands"]:::decrypt')
        if isinstance(_dbdec, dict) and _dbdec.get("success"):
            n = len(_dbdec.get("tables", []))
            lines.append(f'        DBD["DB Forensics<br/>{n} tables"]:::decrypt')
        lines.append("    end")
        # Link decrypt subgraph to C2 phase (P5)
        lines.append("    decrypt --> P5")

    lines.extend(
        [
            "    classDef active fill:#f66,stroke:#333,color:#fff",
            "    classDef gap fill:#ddd,stroke:#999,color:#666",
            "    classDef decrypt fill:#36f,stroke:#333,color:#fff",
            "```",
        ]
    )
    return "\n".join(lines)


def _mermaid_remediation_gantt(severity_counts: dict) -> str:
    """生成修复路线图Gantt图"""
    lines = [
        "```mermaid",
        "gantt",
        "    title Remediation Roadmap",
        "    dateFormat YYYY-MM-DD",
        "    axisFormat %m/%d",
    ]
    crit = severity_counts.get("critical", 0)
    high = severity_counts.get("high", 0)
    med = severity_counts.get("medium", 0)
    if crit > 0:
        lines.extend(
            [
                "    section Phase 1: Emergency (0-7d)",
                f"    Fix {crit} Critical findings :crit, active, p1, 2026-03-03, 7d",
            ]
        )
    if high > 0:
        start = "after p1" if crit > 0 else "2026-03-03"
        lines.extend(
            [
                "    section Phase 2: Hardening (7-30d)",
                f"    Fix {high} High findings :active, p2, {start}, 21d",
            ]
        )
    if med > 0:
        lines.extend(
            [
                "    section Phase 3: Long-term (30-90d)",
                f"    Fix {med} Medium + architecture review :p3, after p2, 60d",
            ]
        )
    lines.append("```")
    return "\n".join(lines) if crit + high + med > 0 else ""


def _mermaid_stride_flowchart(findings: list) -> str:
    """基于Findings推导STRIDE威胁建模图"""
    stride_map = {
        "Spoofing": [],
        "Tampering": [],
        "Repudiation": [],
        "Information Disclosure": [],
        "Denial of Service": [],
        "Elevation of Privilege": [],
    }
    _STRIDE_KEYWORDS = {
        "Spoofing": ["spoof", "impersonat", "fake", "clone", "phish"],
        "Tampering": ["tamper", "inject", "sql", "xss", "modify", "manipulat"],
        "Repudiation": ["log", "audit", "repudiat", "non-repud"],
        "Information Disclosure": [
            "leak",
            "disclos",
            "cleartext",
            "plaintext",
            "exposure",
            "sensitive",
            "privacy",
        ],
        "Denial of Service": ["dos", "crash", "overflow", "exhaust", "flood"],
        "Elevation of Privilege": ["privilege", "escalat", "root", "admin", "bypass", "auth"],
    }
    for f in findings:
        title = (f.get("title") or f.get("vulnerability_type") or "").lower()
        desc = str(f.get("description", "")).lower()[:200]
        combined = title + " " + desc
        for category, keywords in _STRIDE_KEYWORDS.items():
            if any(kw in combined for kw in keywords):
                label = _sanitize_mermaid(
                    f.get("title") or f.get("vulnerability_type") or "Finding"
                )[:40]
                stride_map[category].append(label)
                break
    # Only generate if we have findings mapped
    if not any(stride_map.values()):
        return ""
    lines = ["```mermaid", "flowchart TD"]
    lines.append('    Target["Target Application"]')
    for cat, items in stride_map.items():
        cat_id = cat.replace(" ", "")
        if items:
            lines.append(f'    {cat_id}["{cat} ({len(items)})"]:::threat')
            lines.append(f"    Target --> {cat_id}")
            for j, item in enumerate(list(set(items))[:3]):
                nid = f"{cat_id}_{j}"
                lines.append(f'    {nid}("{item}")')
                lines.append(f"    {cat_id} --> {nid}")
        else:
            lines.append(f'    {cat_id}["{cat}"]:::safe')
            lines.append(f"    Target -.-> {cat_id}")
    lines.extend(
        [
            "    classDef threat fill:#f96,stroke:#333",
            "    classDef safe fill:#9f9,stroke:#333",
            "```",
        ]
    )
    return "\n".join(lines)


# 13章中文编号
_CH13_NUMS = {
    18: "十八",
    19: "十九",
    20: "二十",
    1: "一",
    2: "二",
    3: "三",
    4: "四",
    5: "五",
    6: "六",
    7: "七",
    8: "八",
    9: "九",
    10: "十",
    11: "十一",
    12: "十二",
    13: "十三",
    14: "十四",
    15: "十五",
    16: "十六",
    17: "十七",
}

# 标准术语表 (Ch12)
_GLOSSARY_TERMS = {
    "APK": "Android Package Kit，Android应用安装包格式",
    "CWE": "Common Weakness Enumeration，通用弱点枚举",
    "CVSS": "Common Vulnerability Scoring System，通用漏洞评分系统 (v3.1)",
    "MASVS": "Mobile Application Security Verification Standard，移动应用安全验证标准",
    "MASTG": "Mobile Application Security Testing Guide，移动应用安全测试指南",
    "MITRE ATT&CK": "Adversarial Tactics, Techniques & Common Knowledge，对抗战术技术知识库",
    "TTP": "Tactics, Techniques and Procedures，战术、技术与程序",
    "IOC": "Indicator of Compromise，失陷指标",
    "C2": "Command and Control，命令与控制",
    "RASP": "Runtime Application Self-Protection，运行时应用自我保护",
    "DEX": "Dalvik Executable，Android虚拟机可执行文件格式",
    "JNI": "Java Native Interface，Java本地接口",
    "STRIDE": "Spoofing/Tampering/Repudiation/Information Disclosure/DoS/Elevation of Privilege",
    "TLP": "Traffic Light Protocol，信息共享分类协议",
    "YARA": "Yet Another Recursive Acronym，恶意软件模式匹配引擎",
    "PTES": "Penetration Testing Execution Standard，渗透测试执行标准",
    "PoC": "Proof of Concept，概念验证",
    "SBOM": "Software Bill of Materials，软件物料清单",
    "NSC": "Network Security Configuration，Android网络安全配置",
}


def _extract_apk_timeline(apk_path: str) -> dict:
    """E3: 从APK提取时间线数据，检测篡改异常(CIC R13设计)。"""
    import datetime as _dt

    result = {"timestamps": {}, "anomalies": [], "delta_matrix": {}, "estimation": {}}
    _now = _dt.datetime.now()
    _epoch_1980 = _dt.datetime(1980, 1, 1)
    try:
        file_times = {}
        cert_not_before = None
        cert_not_after = None
        with zipfile.ZipFile(apk_path, "r") as zf:
            for info in zf.infolist():
                try:
                    dt = _dt.datetime(*info.date_time)
                except (ValueError, TypeError):
                    dt = _epoch_1980
                file_times[info.filename] = dt
                # 尝试读取证书有效期(v1签名)
                if info.filename.startswith("META-INF/") and info.filename.endswith(
                    (".RSA", ".DSA")
                ):
                    try:
                        from cryptography import x509
                        from cryptography.hazmat.backends import default_backend

                        cert_data = zf.read(info.filename)
                        cert = x509.load_der_x509_certificate(cert_data, default_backend())
                        cert_not_before = (
                            cert.not_valid_before_utc
                            if hasattr(cert, "not_valid_before_utc")
                            else cert.not_valid_before
                        )
                        cert_not_after = (
                            cert.not_valid_after_utc
                            if hasattr(cert, "not_valid_after_utc")
                            else cert.not_valid_after
                        )
                    except Exception:
                        pass
        if not file_times:
            return result
        result["timestamps"] = {k: str(v) for k, v in list(file_times.items())[:20]}
        time_values = list(file_times.values())
        # 异常检测
        from collections import Counter as _Counter

        tc = _Counter(time_values)
        mc_time, mc_count = tc.most_common(1)[0]
        if mc_count / len(time_values) > 0.9:
            result["anomalies"].append(
                f"时间戳同步篡改: {mc_count}/{len(time_values)} 个文件时间戳相同 ({mc_time})"
            )
        if _epoch_1980 in time_values:
            result["anomalies"].append("DOS纪元 1980-01-01 时间戳检出")
        if max(time_values) > _now:
            result["anomalies"].append(f"未来时间戳: {max(time_values)} > {_now}")
        # Delta矩阵
        key_files = {
            "dex": next((file_times[f] for f in file_times if f.endswith(".dex")), None),
            "manifest": file_times.get("AndroidManifest.xml"),
            "cert_sf": next((file_times[f] for f in file_times if f.endswith(".SF")), None),
        }
        for k1, v1 in key_files.items():
            if v1:
                result["delta_matrix"][k1] = {}
                for k2, v2 in key_files.items():
                    if v2:
                        delta = abs((v1 - v2).total_seconds())
                        result["delta_matrix"][k1][k2] = delta
                        if delta > 86400:
                            result["anomalies"].append(f"高Delta ({delta:.0f}s) {k1}↔{k2}")
        # 时间线估算
        result["estimation"]["compile_time"] = str(key_files.get("dex") or min(time_values))
        result["estimation"]["sign_time"] = str(key_files.get("cert_sf") or "")
        result["estimation"]["cert_validity"] = {
            "not_before": str(cert_not_before) if cert_not_before else None,
            "not_after": str(cert_not_after) if cert_not_after else None,
        }
    except zipfile.BadZipFile:
        result["anomalies"].append("ZIP Central Directory损坏")
    except Exception as e:
        logger.debug("Timeline extraction error: %s", e)
    return result


# CIC R7: CVSS v3.1近似映射 (severity→Base Score中值, 无外部依赖)
# 注: 这是最坏情况估算, 非精确CVSS向量计算; 报告中需标注"approximate"
_SEVERITY_CVSS_MAP = {
    "critical": 9.5,  # CVSS 9.0-10.0 中值
    "high": 7.5,  # CVSS 7.0-8.9 中值
    "medium": 5.5,  # CVSS 4.0-6.9 中值
    "low": 2.5,  # CVSS 0.1-3.9 中值
    "info": 0.0,
}


def _cvss_for_finding(finding: dict) -> float:
    """CVSS Base Score: cvss_score → cvss_auto_score → severity映射 (CIC R9 Critic修复)"""
    # R9 Fix-1: 兼容CVSSScorer产出的cvss_auto_score字段
    for field in ("cvss_score", "cvss_auto_score"):
        if field in finding:
            try:
                score = float(finding[field])
                if 0.0 <= score <= 10.0:
                    return score
            except (ValueError, TypeError):
                pass
    severity = str(finding.get("severity", "info")).lower()
    return _SEVERITY_CVSS_MAP.get(severity, 0.0)


def _sort_findings_deterministic(findings: list) -> list:
    """确定性排序: CVSS降序 + ID字典序 (CIC R7 幂等性保证)"""
    return sorted(
        findings,
        key=lambda f: (
            -f.get("base_score", _cvss_for_finding(f)),
            str(f.get("title", "") or f.get("id", "")).lower(),
        ),
    )
