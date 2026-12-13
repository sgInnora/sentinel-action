"""
APK 指纹识别统一规则库 (G-81)
================================

统一管理壳/框架/混淆器的检测规则。
所有规则在一个地方定义和版本化,消除代码中的分散硬编码。

使用方式:
    from .fingerprint_rules import PACKER_RULES, FRAMEWORK_RULES, OBFUSCATOR_RULES
"""

from typing import Any, Dict, List


# =============================================================================
# 壳检测规则 (Packer Signatures)
# =============================================================================
# 每条规则包含: SO文件特征 + DEX类特征 + assets特征
# 匹配算法: 多证据加权(SO>class>asset), 置信度=匹配数/总特征数

PACKER_RULES: Dict[str, Dict[str, Any]] = {
    "360加固": {
        "files": ["libjiagu.so", "libjiagu_art.so", "libjiagu_x86.so"],
        "classes": ["com.qihoo.util", "com.qihoo360.replugin"],
        "assets": [],
        "weight": 1.0,
    },
    "腾讯乐固": {
        "files": [
            "libshell-super.2019.so",
            "libshellx-super.2019.so",
            "libtxRes.so",
            "libBugly.so",
        ],
        "classes": ["com.tencent.StubShell", "com.tencent.bugly"],
        "assets": [],
        "weight": 1.0,
    },
    "梆梆加固": {
        "files": ["libSecShell.so", "libsecmain.so", "libDexHelper.so"],
        "classes": ["com.secneo.apkwrapper"],
        "assets": [],
        "weight": 1.0,
    },
    "爱加密": {
        "files": ["libexec.so", "libexecmain.so", "libijiami.so"],
        "classes": ["com.shell.NativeApplication", "s.h.e.l.l"],
        "assets": [],
        "weight": 1.0,
    },
    "娜迦加固": {
        "files": ["libchaosvmp.so", "libddog.so", "libfdog.so"],
        "classes": ["com.nagain"],
        "assets": ["libchaosvmp.so"],
        "weight": 1.0,
    },
    "APKProtect": {
        "files": ["libAPKProtect.so"],
        "classes": ["com.apkprotect"],
        "assets": [],
        "weight": 0.9,
    },
    "Bangcle (海外)": {
        "files": ["libsecexe.so", "libsecmain.so"],
        "classes": ["com.secneo"],
        "assets": [],
        "weight": 0.9,
    },
    "ijiami": {
        "files": ["libexecmain.so", "ijiami.dat"],
        "classes": [],
        "assets": ["ijiami.dat"],
        "weight": 0.9,
    },
}


# =============================================================================
# 框架检测规则 (Framework Signatures)
# =============================================================================
# 匹配: SO文件 OR assets目录 即视为检测到该框架

FRAMEWORK_RULES: Dict[str, Dict[str, Any]] = {
    "React Native": {
        "files": ["libreactnativejni.so", "index.android.bundle"],
        "assets": ["index.android.bundle"],
    },
    "Flutter": {
        # G-72: 仅libflutter.so (libapp.so太通用, 微信等非Flutter也有)
        "files": ["libflutter.so"],
        "assets": ["flutter_assets"],
    },
    "Xamarin": {
        "files": ["libmonosgen-2.0.so", "libxamarin-app.so"],
        "assets": ["assemblies"],
    },
    "Unity": {
        "files": ["libunity.so", "libil2cpp.so"],
        "assets": [],
    },
    "Cordova/PhoneGap": {
        "files": ["cordova.js"],
        "assets": ["www"],
    },
    "Qt": {
        "files": ["libQt5Core.so", "libQt6Core.so"],
        "assets": [],
    },
    "Cocos2d": {
        "files": ["libcocos2dcpp.so", "libcocos2djs.so"],
        "assets": [],
    },
    "Electron": {
        "files": ["libnode.so"],
        "assets": ["electron"],
    },
}


# =============================================================================
# 混淆器检测规则 (Obfuscator Signatures)
# =============================================================================

OBFUSCATOR_RULES: Dict[str, Dict[str, Any]] = {
    "ProGuard/R8": {
        "indicators": ["proguard", "r8"],
        "class_pattern": r"^[a-z]\.[a-z]\.[a-z]$",  # 极短类名
    },
    "DexGuard": {
        "files": ["dexguard-runtime.jar"],
        "indicators": ["dexguard"],
    },
    "Allatori": {
        "indicators": ["allatori"],
    },
    "DashO": {
        "indicators": ["dasho", "preemptive"],
    },
    "Stringer": {
        "indicators": ["stringer"],
    },
}


# =============================================================================
# 规则版本 (用于缓存失效和审计)
# =============================================================================
RULES_VERSION = "2.0.0"  # 与iter22对齐
RULES_TOTAL = len(PACKER_RULES) + len(FRAMEWORK_RULES) + len(OBFUSCATOR_RULES)
