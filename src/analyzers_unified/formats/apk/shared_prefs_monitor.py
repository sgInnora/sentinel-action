#!/usr/bin/env python3
"""
SharedPreferences 监控引擎
===========================

检测 Android 应用中的 SharedPreferences 使用模式，
识别敏感数据存储风险，生成 Frida 监控脚本。

检测能力:
- SharedPreferences 读写操作检测
- 敏感数据键名识别 (token/password/key/secret/session)
- MODE_WORLD_READABLE/WRITEABLE 风险检测
- 未加密存储检测
- EncryptedSharedPreferences 使用检测
- Frida 实时监控脚本生成
"""

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ─── 数据模型 ──────────────────────────────────────────────────────


@dataclass
class SharedPrefsUsage:
    """SharedPreferences 使用记录"""

    class_name: str
    method_name: str = ""
    prefs_name: str = ""  # SharedPreferences 文件名
    operation: str = ""  # read/write/get/put/remove/clear
    key_name: str = ""  # 存储的键名
    value_type: str = ""  # String/Int/Boolean/Float/Long/Set
    is_sensitive: bool = False  # 键名是否匹配敏感模式
    risk_level: str = "low"  # low/medium/high/critical
    evidence: str = ""


@dataclass
class SharedPrefsAnalysis:
    """SharedPreferences 分析结果"""

    usages: List[SharedPrefsUsage] = field(default_factory=list)
    prefs_files: Set[str] = field(default_factory=set)
    sensitive_keys: List[str] = field(default_factory=list)
    uses_encrypted_prefs: bool = False
    has_world_readable: bool = False
    has_world_writable: bool = False
    risk_score: float = 0.0


# ─── 常量 ──────────────────────────────────────────────────────────

SENSITIVE_KEY_PATTERNS = [
    (r"(?i)password|passwd|pwd", "critical", "password"),
    (r"(?i)token|access.?token|refresh.?token|auth.?token|jwt", "critical", "token"),
    (r"(?i)secret|api.?secret|client.?secret", "critical", "secret"),
    (r"(?i)api.?key|apikey|app.?key", "high", "api_key"),
    (r"(?i)session|session.?id|sid", "high", "session"),
    (r"(?i)private.?key|priv.?key", "critical", "private_key"),
    (r"(?i)cookie|auth.?cookie", "high", "cookie"),
    (r"(?i)pin|passcode|otp|mfa", "high", "pin"),
    (r"(?i)credit.?card|card.?number|cvv|ccv", "critical", "payment"),
    (r"(?i)ssn|social.?security", "critical", "pii"),
    (r"(?i)email|phone|address", "medium", "pii"),
    (r"(?i)encrypt|cipher|aes|des|rsa", "medium", "crypto"),
    (r"(?i)user.?name|login|account", "medium", "credential"),
    (r"(?i)cert|certificate", "high", "certificate"),
    (r"(?i)bearer", "critical", "bearer_token"),
]

# Smali 检测模式
SMALI_PATTERNS = {
    "getSharedPreferences": {
        "pattern": r"invoke-virtual\s+\{[^}]+\},\s*Landroid/content/Context;->getSharedPreferences\(Ljava/lang/String;I\)",
        "operation": "open",
    },
    "getDefaultSharedPreferences": {
        "pattern": r"invoke-static\s+\{[^}]+\},\s*Landroidx?/preference/PreferenceManager;->getDefaultSharedPreferences",
        "operation": "open",
    },
    "getString": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences;->getString\(",
        "operation": "read",
        "value_type": "String",
    },
    "getInt": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences;->getInt\(",
        "operation": "read",
        "value_type": "Int",
    },
    "getBoolean": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences;->getBoolean\(",
        "operation": "read",
        "value_type": "Boolean",
    },
    "getLong": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences;->getLong\(",
        "operation": "read",
        "value_type": "Long",
    },
    "getFloat": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences;->getFloat\(",
        "operation": "read",
        "value_type": "Float",
    },
    "getStringSet": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences;->getStringSet\(",
        "operation": "read",
        "value_type": "StringSet",
    },
    "putString": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences\$Editor;->putString\(",
        "operation": "write",
        "value_type": "String",
    },
    "putInt": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences\$Editor;->putInt\(",
        "operation": "write",
        "value_type": "Int",
    },
    "putBoolean": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences\$Editor;->putBoolean\(",
        "operation": "write",
        "value_type": "Boolean",
    },
    "putLong": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences\$Editor;->putLong\(",
        "operation": "write",
        "value_type": "Long",
    },
    "putFloat": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences\$Editor;->putFloat\(",
        "operation": "write",
        "value_type": "Float",
    },
    "putStringSet": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences\$Editor;->putStringSet\(",
        "operation": "write",
        "value_type": "StringSet",
    },
    "remove": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences\$Editor;->remove\(",
        "operation": "remove",
    },
    "clear": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences\$Editor;->clear\(",
        "operation": "clear",
    },
    "edit": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences;->edit\(",
        "operation": "edit",
    },
    "commit": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences\$Editor;->commit\(",
        "operation": "commit",
    },
    "apply": {
        "pattern": r"invoke-interface\s+\{[^}]+\},\s*Landroid/content/SharedPreferences\$Editor;->apply\(",
        "operation": "apply",
    },
}

# MODE_WORLD_READABLE = 1, MODE_WORLD_WRITABLE = 2
WORLD_MODE_PATTERN = re.compile(
    r"const/4\s+v\d+,\s*0x([12])\s*\n.*?getSharedPreferences",
    re.DOTALL,
)

ENCRYPTED_PREFS_PATTERN = re.compile(
    r"Landroidx/security/crypto/EncryptedSharedPreferences|"
    r"Lcom/scottyab/rootbeer/util/SecureSharedPreferences|"
    r"EncryptedSharedPreferences",
)


# ─── Frida 监控脚本 ──────────────────────────────────────────────

MONITOR_SCRIPT = """
// SharedPreferences Monitor - Generated by Innora-Sentinel
// Hooks all SharedPreferences read/write operations

Java.perform(function() {
    console.log('[*] Sentinel SharedPreferences Monitor loaded');

    // Hook getSharedPreferences
    var Context = Java.use('android.content.Context');
    Context.getSharedPreferences.overload('java.lang.String', 'int').implementation = function(name, mode) {
        var modeStr = mode === 0 ? 'PRIVATE' : (mode === 1 ? 'WORLD_READABLE' : (mode === 2 ? 'WORLD_WRITABLE' : 'MODE_' + mode));
        console.log('[SP] Open: "' + name + '" mode=' + modeStr);
        if (mode === 1 || mode === 2) {
            console.log('[!] WARNING: Insecure mode detected: ' + modeStr);
        }
        return this.getSharedPreferences(name, mode);
    };

    // Hook SharedPreferences.Editor writes
    var Editor = Java.use('android.app.SharedPreferencesImpl$EditorImpl');

    var writeTypes = ['putString', 'putInt', 'putBoolean', 'putLong', 'putFloat'];
    writeTypes.forEach(function(methodName) {
        try {
            var overloads = Editor[methodName].overloads;
            overloads.forEach(function(overload) {
                overload.implementation = function() {
                    var key = arguments[0];
                    var value = arguments[1];
                    console.log('[SP] Write: ' + methodName + '("' + key + '", ' + value + ')');
                    SENSITIVE_KEYS
                    return overload.apply(this, arguments);
                };
            });
        } catch(e) {}
    });

    // Hook SharedPreferences reads
    var SP = Java.use('android.app.SharedPreferencesImpl');
    var readTypes = {
        'getString': ['java.lang.String', 'java.lang.String'],
        'getInt': ['java.lang.String', 'int'],
        'getBoolean': ['java.lang.String', 'boolean'],
        'getLong': ['java.lang.String', 'long'],
        'getFloat': ['java.lang.String', 'float'],
    };

    Object.keys(readTypes).forEach(function(methodName) {
        try {
            SP[methodName].overload.apply(SP[methodName], readTypes[methodName]).implementation = function() {
                var key = arguments[0];
                var result = this[methodName].apply(this, arguments);
                console.log('[SP] Read: ' + methodName + '("' + key + '") = ' + result);
                return result;
            };
        } catch(e) {}
    });

    // Hook Editor.remove and clear
    try {
        Editor.remove.implementation = function(key) {
            console.log('[SP] Remove: "' + key + '"');
            return this.remove(key);
        };
    } catch(e) {}

    try {
        Editor.clear.implementation = function() {
            console.log('[SP] Clear all preferences');
            return this.clear();
        };
    } catch(e) {}

    console.log('[*] Sentinel SharedPreferences Monitor active');
});
"""


# ─── Engine ──────────────────────────────────────────────────────


class SharedPrefsMonitor:
    """SharedPreferences 监控引擎"""

    def __init__(self) -> None:
        self.analysis = SharedPrefsAnalysis()

    def detect_from_smali(self, smali_classes: Dict[str, str]) -> SharedPrefsAnalysis:
        """从 Smali 代码中检测 SharedPreferences 使用

        Args:
            smali_classes: {类名: smali文本} 字典

        Returns:
            分析结果
        """
        self.analysis = SharedPrefsAnalysis()

        for class_name, smali_text in smali_classes.items():
            self._scan_smali_class(class_name, smali_text)

        self._check_encrypted_prefs(smali_classes)
        self._check_world_modes(smali_classes)
        self._calculate_risk_score()

        return self.analysis

    def detect_from_strings(self, strings: List[str]) -> List[str]:
        """从字符串常量中检测可能的 SharedPreferences 键名

        Args:
            strings: 字符串常量列表

        Returns:
            敏感键名列表
        """
        sensitive = []
        for s in strings:
            for pattern, risk, category in SENSITIVE_KEY_PATTERNS:
                if re.search(pattern, s):
                    sensitive.append(s)
                    if s not in self.analysis.sensitive_keys:
                        self.analysis.sensitive_keys.append(s)
                    break
        return sensitive

    def detect_prefs_files(self, file_list: List[str]) -> List[str]:
        """从 APK 文件列表中检测 SharedPreferences XML 文件

        Args:
            file_list: APK 中的文件列表

        Returns:
            SharedPreferences XML 文件路径列表
        """
        prefs_files = []
        for path in file_list:
            if "shared_prefs/" in path and path.endswith(".xml"):
                prefs_files.append(path)
                name = path.split("shared_prefs/")[-1].replace(".xml", "")
                self.analysis.prefs_files.add(name)
        return prefs_files

    def generate_monitor_script(self, sensitive_keys: Optional[List[str]] = None) -> str:
        """生成 Frida SharedPreferences 监控脚本

        Args:
            sensitive_keys: 额外的敏感键名列表

        Returns:
            Frida JavaScript 监控脚本
        """
        keys = list(self.analysis.sensitive_keys)
        if sensitive_keys:
            keys.extend(k for k in sensitive_keys if k not in keys)

        if keys:
            # 在脚本中插入敏感键检测逻辑
            check_code = self._build_sensitive_check(keys)
            return MONITOR_SCRIPT.replace("SENSITIVE_KEYS", check_code)
        else:
            return MONITOR_SCRIPT.replace("                    SENSITIVE_KEYS\n", "")

    def get_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        return {
            "total_usages": len(self.analysis.usages),
            "prefs_files": sorted(self.analysis.prefs_files),
            "sensitive_keys_count": len(self.analysis.sensitive_keys),
            "sensitive_keys": self.analysis.sensitive_keys[:20],
            "uses_encrypted_prefs": self.analysis.uses_encrypted_prefs,
            "has_world_readable": self.analysis.has_world_readable,
            "has_world_writable": self.analysis.has_world_writable,
            "risk_score": round(self.analysis.risk_score, 2),
            "operations": self._count_operations(),
        }

    def classify_key(self, key: str) -> tuple:
        """分类键名的敏感等级

        Args:
            key: SharedPreferences 键名

        Returns:
            (is_sensitive, risk_level, category)
        """
        for pattern, risk, category in SENSITIVE_KEY_PATTERNS:
            if re.search(pattern, key):
                return (True, risk, category)
        return (False, "low", "general")

    # ─── 内部方法 ──────────────────────────────────────────────

    def _scan_smali_class(self, class_name: str, smali_text: str) -> None:
        """扫描单个 Smali 类"""
        for name, info in SMALI_PATTERNS.items():
            if re.search(info["pattern"], smali_text):
                usage = SharedPrefsUsage(
                    class_name=class_name,
                    method_name=name,
                    operation=info["operation"],
                    value_type=info.get("value_type", ""),
                    evidence=f"匹配: {name} in {class_name}",
                )

                # 检查是否涉及敏感键名
                if info["operation"] in ("read", "write", "remove"):
                    keys_found = self._extract_nearby_strings(smali_text, name)
                    for key in keys_found:
                        is_sensitive, risk, category = self.classify_key(key)
                        if is_sensitive:
                            usage.is_sensitive = True
                            usage.risk_level = risk
                            usage.key_name = key
                            if key not in self.analysis.sensitive_keys:
                                self.analysis.sensitive_keys.append(key)

                self.analysis.usages.append(usage)

    def _extract_nearby_strings(self, smali_text: str, method_name: str) -> List[str]:
        """从方法调用附近提取字符串常量"""
        strings = []
        # 查找 const-string 指令中的值
        pattern = re.compile(
            r'const-string(?:/jumbo)?\s+v\d+,\s*"([^"]+)"',
        )
        for match in pattern.finditer(smali_text):
            strings.append(match.group(1))
        return strings

    def _check_encrypted_prefs(self, smali_classes: Dict[str, str]) -> None:
        """检查是否使用 EncryptedSharedPreferences"""
        for class_name, smali_text in smali_classes.items():
            if ENCRYPTED_PREFS_PATTERN.search(smali_text):
                self.analysis.uses_encrypted_prefs = True
                return

    def _check_world_modes(self, smali_classes: Dict[str, str]) -> None:
        """检查危险的 MODE_WORLD_READABLE/WRITABLE"""
        for class_name, smali_text in smali_classes.items():
            if "MODE_WORLD_READABLE" in smali_text or "getSharedPreferences" in smali_text:
                # 检查模式参数
                for match in WORLD_MODE_PATTERN.finditer(smali_text):
                    mode_val = int(match.group(1), 16)
                    if mode_val == 1:
                        self.analysis.has_world_readable = True
                    elif mode_val == 2:
                        self.analysis.has_world_writable = True

    def _calculate_risk_score(self) -> None:
        """计算风险分数 (0.0-10.0)"""
        score = 0.0

        # 敏感键数量
        sensitive_count = len(self.analysis.sensitive_keys)
        score += min(sensitive_count * 0.5, 3.0)

        # 世界可读/可写
        if self.analysis.has_world_readable:
            score += 2.0
        if self.analysis.has_world_writable:
            score += 3.0

        # 未使用加密
        if not self.analysis.uses_encrypted_prefs and sensitive_count > 0:
            score += 2.0

        # critical 级别键
        for key in self.analysis.sensitive_keys:
            _, risk, _ = self.classify_key(key)
            if risk == "critical":
                score += 0.5

        self.analysis.risk_score = min(score, 10.0)

    def _count_operations(self) -> Dict[str, int]:
        """统计操作类型分布"""
        counts: Dict[str, int] = {}
        for usage in self.analysis.usages:
            op = usage.operation
            counts[op] = counts.get(op, 0) + 1
        return counts

    @staticmethod
    def _build_sensitive_check(keys: List[str]) -> str:
        """构建敏感键名检测 JavaScript 代码"""
        escaped = [k.replace("'", "\\'") for k in keys[:50]]
        keys_array = ", ".join(f"'{k}'" for k in escaped)
        return (
            f"var sensitiveKeys = [{keys_array}];\n"
            "                    if (sensitiveKeys.indexOf(key) !== -1) {\n"
            "                        console.log('[!] SENSITIVE KEY ACCESS: ' + key + ' = ' + value);\n"
            "                    }"
        )
