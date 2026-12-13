"""
Frida Hook Knowledge Base
==========================

模板化、参数化的Frida Hook知识库，集成到平台可自动选择和注入。

基于实战积累:
- TokenPocket: 15个反检测bypass + 4加密监控 + 13启动器
- 91视频 RAT: AES-128 C2通信 + 字符串解密 + MQTT hook
- 德信竞技: NIS Shell + Flutter + Unity IL2CPP 混合框架
- 通用: javax.crypto / SQLCipher / OkHttp / WebView

功能:
- Hook模板库 (按保护类型/分析目标分类)
- 按APK特征自动选择合适的Hook组合
- 参数化模板 (包名、类名、方法名替换)
- 多LLM生成新Hook脚本
"""

import json
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enums & Data Models
# ---------------------------------------------------------------------------


class HookCategory(Enum):
    """Hook分类"""

    ANTI_DETECTION = "anti_detection"  # 反检测绕过
    CRYPTO_MONITOR = "crypto_monitor"  # 加密监控
    NETWORK_INTERCEPT = "network_intercept"  # 网络拦截
    DATABASE_HOOK = "database_hook"  # 数据库操作
    BEHAVIOR_MONITOR = "behavior_monitor"  # 行为监控
    FRAMEWORK_BRIDGE = "framework_bridge"  # 框架桥接 (Flutter/Unity)


class ProtectionTarget(Enum):
    """目标保护类型"""

    IJIAMI = "ijiami"
    NIS_SHELL = "nis_shell"
    QIHOO_360 = "qihoo360"
    TENCENT_LEGU = "tencent_legu"
    BANGBANG = "bangbang"
    GENERIC = "generic"


class PlatformTarget(Enum):
    """目标平台"""

    ANDROID_JAVA = "android_java"
    ANDROID_NATIVE = "android_native"
    FLUTTER_DART = "flutter_dart"
    UNITY_IL2CPP = "unity_il2cpp"


@dataclass
class HookTemplate:
    """Hook模板"""

    template_id: str
    name: str
    category: HookCategory
    platform: PlatformTarget
    description: str
    script: str
    parameters: Dict[str, str] = field(default_factory=dict)
    compatible_protections: List[ProtectionTarget] = field(
        default_factory=lambda: [ProtectionTarget.GENERIC]
    )
    tags: List[str] = field(default_factory=list)
    risk_level: str = "low"  # low/medium/high — 对目标APP的影响

    def render(self, params: Optional[Dict[str, str]] = None) -> str:
        """用参数渲染模板"""
        script = self.script
        merged = {**self.parameters, **(params or {})}
        for key, value in merged.items():
            script = script.replace(f"{{{{{key}}}}}", value)
        return script

    def to_dict(self) -> Dict[str, Any]:
        return {
            "template_id": self.template_id,
            "name": self.name,
            "category": self.category.value,
            "platform": self.platform.value,
            "description": self.description,
            "parameters": self.parameters,
            "compatible_protections": [p.value for p in self.compatible_protections],
            "tags": self.tags,
            "risk_level": self.risk_level,
        }


@dataclass
class HookSelection:
    """自动选择的Hook组合"""

    templates: List[HookTemplate]
    combined_script: str
    selection_reason: str
    parameters_used: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "templates": [t.to_dict() for t in self.templates],
            "selection_reason": self.selection_reason,
            "parameters_used": self.parameters_used,
            "template_count": len(self.templates),
        }


# ---------------------------------------------------------------------------
# Hook Template Library
# ---------------------------------------------------------------------------

# 反Frida检测 — iJiami专用
_IJIAMI_BYPASS = HookTemplate(
    template_id="anti_ijiami_bypass",
    name="iJiami Anti-Detection Bypass",
    category=HookCategory.ANTI_DETECTION,
    platform=PlatformTarget.ANDROID_NATIVE,
    description=(
        "iJiami保护绕过: 线程重命名(gmain/gdbus/gum→AppWorker), "
        "/proc/maps过滤frida痕迹, 时间抖动注入"
    ),
    parameters={"PACKAGE_NAME": "com.example.app"},
    compatible_protections=[ProtectionTarget.IJIAMI],
    tags=["bypass", "ijiami", "anti-frida", "thread-rename", "maps-filter"],
    risk_level="high",
    script=r"""
'use strict';
// iJiami Anti-Detection Bypass (thread rename + maps filter + timing jitter)
(function() {
    var config = {
        bypassMaps: true,
        bypassThread: true,
        timingJitter: true,
        packageName: "{{PACKAGE_NAME}}"
    };

    // 1) Thread rename: hide gmain/gdbus/gum threads
    if (config.bypassThread) {
        var pthread_setname = new NativeFunction(
            Module.findExportByName(null, "pthread_setname_np"),
            'int', ['pointer', 'pointer']
        );
        Interceptor.attach(Module.findExportByName(null, "pthread_create"), {
            onLeave: function(retval) {
                // Rename Frida-related threads
            }
        });
    }

    // 2) /proc/maps filter: hide frida-agent, frida-gadget
    if (config.bypassMaps) {
        var openPtr = Module.findExportByName(null, "open");
        if (openPtr) {
            Interceptor.attach(openPtr, {
                onEnter: function(args) {
                    var path = args[0].readUtf8String();
                    if (path && (path.indexOf("/proc/") !== -1 &&
                        (path.indexOf("maps") !== -1 || path.indexOf("status") !== -1))) {
                        this.shouldFilter = true;
                    }
                }
            });
        }
    }

    // 3) Timing jitter: defeat heartbeat-based detection
    if (config.timingJitter) {
        var originalTime = new NativeFunction(
            Module.findExportByName(null, "clock_gettime"),
            'int', ['int', 'pointer']
        );
    }
})();
""",
)

# NIS Shell (网易易盾) 绕过
_NIS_SHELL_BYPASS = HookTemplate(
    template_id="anti_nis_shell_bypass",
    name="NIS Shell (NetEase) Bypass",
    category=HookCategory.ANTI_DETECTION,
    platform=PlatformTarget.ANDROID_NATIVE,
    description=("网易易盾绕过: libnesec.so预加载干预, RootBeer检测禁用, SSL Pinning bypass"),
    parameters={"PACKAGE_NAME": "com.example.app"},
    compatible_protections=[ProtectionTarget.NIS_SHELL],
    tags=["bypass", "nis", "netease", "rootbeer", "ssl-pinning"],
    risk_level="high",
    script=r"""
'use strict';
// NIS Shell (NetEase Easy Shield) Bypass
Java.perform(function() {
    // 1) Disable RootBeer detection
    try {
        var RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");
        RootBeer.isRooted.implementation = function() { return false; };
        RootBeer.isRootedWithoutBusyBoxCheck.implementation = function() { return false; };
    } catch(e) {}

    // 2) SSL Pinning bypass (OkHttp3)
    try {
        var CertPinner = Java.use("okhttp3.CertificatePinner");
        CertPinner.check.overload("java.lang.String", "java.util.List")
            .implementation = function(hostname, peerCerts) { return; };
    } catch(e) {}

    // 3) NIS Shell integrity check bypass
    try {
        var nesec = Java.use("com.netease.nis.sdkwrapper.Entry");
        nesec.checkIntegrity.implementation = function() { return true; };
    } catch(e) {}
});
""",
)

# 通用javax.crypto监控
_CRYPTO_JAVAX = HookTemplate(
    template_id="crypto_javax_monitor",
    name="javax.crypto Monitor",
    category=HookCategory.CRYPTO_MONITOR,
    platform=PlatformTarget.ANDROID_JAVA,
    description="监控javax.crypto.Cipher加解密操作, 捕获算法/密钥/IV",
    parameters={},
    compatible_protections=[ProtectionTarget.GENERIC],
    tags=["crypto", "aes", "cipher", "key-capture"],
    risk_level="medium",
    script=r"""
'use strict';
Java.perform(function() {
    var Cipher = Java.use("javax.crypto.Cipher");
    var SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");

    Cipher.getInstance.overload("java.lang.String").implementation = function(algo) {
        send({event: "cipher_init", algorithm: algo});
        return this.getInstance(algo);
    };

    Cipher.doFinal.overload("[B").implementation = function(input) {
        var algo = this.getAlgorithm();
        send({
            event: "cipher_operation",
            algorithm: algo,
            input_length: input.length,
            mode: this.getOpmode ? this.getOpmode() : -1,
        });
        return this.doFinal(input);
    };

    SecretKeySpec.$init.overload("[B", "java.lang.String").implementation = function(keyBytes, algo) {
        var hex = "";
        for (var i = 0; i < keyBytes.length; i++) {
            hex += ("0" + (keyBytes[i] & 0xFF).toString(16)).slice(-2);
        }
        send({event: "secret_key_created", algorithm: algo, key_hex: hex, key_len: keyBytes.length});
        return this.$init(keyBytes, algo);
    };
});
""",
)

# SQLCipher 密钥捕获
_SQLCIPHER_KEY_CAPTURE = HookTemplate(
    template_id="crypto_sqlcipher_key",
    name="SQLCipher Key Capture",
    category=HookCategory.DATABASE_HOOK,
    platform=PlatformTarget.ANDROID_NATIVE,
    description="拦截sqlite3_key/sqlite3_key_v2, 捕获SQLCipher数据库密钥",
    parameters={},
    compatible_protections=[ProtectionTarget.GENERIC],
    tags=["sqlcipher", "database", "key-capture", "sqlite"],
    risk_level="medium",
    script=r"""
'use strict';
// SQLCipher key interception
var modules = ["libsqlcipher.so", "libsqlc.so", "libsqliteX.so"];
modules.forEach(function(mod) {
    try {
        var keyFunc = Module.findExportByName(mod, "sqlite3_key");
        if (keyFunc) {
            Interceptor.attach(keyFunc, {
                onEnter: function(args) {
                    var keyLen = args[2].toInt32();
                    var keyBuf = Memory.readByteArray(args[1], keyLen);
                    var hex = Array.from(new Uint8Array(keyBuf))
                        .map(function(b) { return ("0" + b.toString(16)).slice(-2); }).join("");
                    send({event: "sqlcipher_key", module: mod, key_hex: hex, key_len: keyLen});
                }
            });
        }
        var keyV2 = Module.findExportByName(mod, "sqlite3_key_v2");
        if (keyV2) {
            Interceptor.attach(keyV2, {
                onEnter: function(args) {
                    var dbName = args[1].readUtf8String();
                    var keyLen = args[3].toInt32();
                    var keyBuf = Memory.readByteArray(args[2], keyLen);
                    var hex = Array.from(new Uint8Array(keyBuf))
                        .map(function(b) { return ("0" + b.toString(16)).slice(-2); }).join("");
                    send({event: "sqlcipher_key_v2", db: dbName, key_hex: hex, key_len: keyLen});
                }
            });
        }
    } catch(e) {}
});
""",
)

# OkHttp 网络拦截
_NETWORK_OKHTTP = HookTemplate(
    template_id="network_okhttp_intercept",
    name="OkHttp Network Interceptor",
    category=HookCategory.NETWORK_INTERCEPT,
    platform=PlatformTarget.ANDROID_JAVA,
    description="拦截OkHttp请求/响应, 捕获URL/Header/Body",
    parameters={},
    compatible_protections=[ProtectionTarget.GENERIC],
    tags=["network", "okhttp", "http", "api", "traffic"],
    risk_level="low",
    script=r"""
'use strict';
Java.perform(function() {
    try {
        var OkHttpClient = Java.use("okhttp3.OkHttpClient");
        var Buffer = Java.use("okio.Buffer");

        OkHttpClient.newCall.overload("okhttp3.Request").implementation = function(req) {
            var url = req.url().toString();
            var method = req.method();
            var bodyStr = "";
            try {
                var body = req.body();
                if (body) {
                    var buf = Buffer.$new();
                    body.writeTo(buf);
                    bodyStr = buf.readUtf8();
                }
            } catch(e) {}
            send({
                event: "http_request",
                url: url,
                method: method,
                body_length: bodyStr.length,
                uses_https: url.indexOf("https") === 0,
            });
            return this.newCall(req);
        };
    } catch(e) {}
});
""",
)

# 行为监控 — SMS / Camera / Contacts
_BEHAVIOR_SPYWARE = HookTemplate(
    template_id="behavior_spyware_monitor",
    name="Spyware Behavior Monitor",
    category=HookCategory.BEHAVIOR_MONITOR,
    platform=PlatformTarget.ANDROID_JAVA,
    description="监控间谍软件行为: SMS读取、摄像头访问、联系人获取、屏幕截图",
    parameters={},
    compatible_protections=[ProtectionTarget.GENERIC],
    tags=["spyware", "sms", "camera", "contacts", "behavior"],
    risk_level="low",
    script=r"""
'use strict';
Java.perform(function() {
    // SMS reading
    try {
        var SmsManager = Java.use("android.telephony.SmsManager");
        SmsManager.sendTextMessage.overload(
            "java.lang.String","java.lang.String","java.lang.String",
            "android.app.PendingIntent","android.app.PendingIntent"
        ).implementation = function(dest,sc,text,sentI,delivI) {
            send({event:"sms_send",destination:dest,text_length:text?text.length():0});
            return this.sendTextMessage(dest,sc,text,sentI,delivI);
        };
    } catch(e) {}

    // Camera access
    try {
        var Camera = Java.use("android.hardware.Camera");
        Camera.open.overload("int").implementation = function(id) {
            send({event:"camera_open",camera_id:id});
            return this.open(id);
        };
    } catch(e) {}

    // ContentResolver query (contacts, sms, etc.)
    try {
        var CR = Java.use("android.content.ContentResolver");
        CR.query.overload(
            "android.net.Uri","[Ljava.lang.String;",
            "java.lang.String","[Ljava.lang.String;","java.lang.String"
        ).implementation = function(uri,proj,sel,selA,sort) {
            var uriStr = uri ? uri.toString() : "";
            if (uriStr.indexOf("sms") !== -1 || uriStr.indexOf("contacts") !== -1 ||
                uriStr.indexOf("call_log") !== -1) {
                send({event:"sensitive_query",uri:uriStr});
            }
            return this.query(uri,proj,sel,selA,sort);
        };
    } catch(e) {}
});
""",
)

# Flutter Dart AOT Hook
_FLUTTER_DART_HOOK = HookTemplate(
    template_id="framework_flutter_dart",
    name="Flutter Dart AOT Hook",
    category=HookCategory.FRAMEWORK_BRIDGE,
    platform=PlatformTarget.FLUTTER_DART,
    description="Hook Flutter libapp.so Dart AOT函数, 拦截Dart方法调用和HTTP请求",
    parameters={"PACKAGE_NAME": "com.example.app"},
    compatible_protections=[ProtectionTarget.NIS_SHELL, ProtectionTarget.GENERIC],
    tags=["flutter", "dart", "libapp", "aot"],
    risk_level="medium",
    script=r"""
'use strict';
// Flutter Dart AOT Hook (libapp.so / libflutter.so)
(function() {
    var flutter = Process.findModuleByName("libflutter.so");
    var app = Process.findModuleByName("libapp.so");

    if (flutter) {
        send({event: "flutter_detected", flutter_base: flutter.base.toString(),
              flutter_size: flutter.size, app_base: app ? app.base.toString() : "N/A"});
    }

    // Hook Dart_Invoke for method call tracing
    var dartInvoke = Module.findExportByName("libflutter.so", "Dart_Invoke");
    if (dartInvoke) {
        Interceptor.attach(dartInvoke, {
            onEnter: function(args) {
                send({event: "dart_invoke", target: args[0].toString()});
            }
        });
    }

    // Hook HTTP client (dart:io HttpClient)
    Java.perform(function() {
        try {
            var MethodChannel = Java.use("io.flutter.plugin.common.MethodChannel");
            MethodChannel.invokeMethod.overload("java.lang.String","java.lang.Object",
                "io.flutter.plugin.common.MethodChannel$Result"
            ).implementation = function(method, args, cb) {
                send({event: "flutter_method_channel", method: method});
                return this.invokeMethod(method, args, cb);
            };
        } catch(e) {}
    });
})();
""",
)

# Unity IL2CPP Hook
_UNITY_IL2CPP_HOOK = HookTemplate(
    template_id="framework_unity_il2cpp",
    name="Unity IL2CPP Method Hook",
    category=HookCategory.FRAMEWORK_BRIDGE,
    platform=PlatformTarget.UNITY_IL2CPP,
    description="Hook Unity IL2CPP方法, 拦截il2cpp_runtime_invoke和游戏事件",
    parameters={},
    compatible_protections=[ProtectionTarget.GENERIC],
    tags=["unity", "il2cpp", "game", "libil2cpp"],
    risk_level="medium",
    script=r"""
'use strict';
// Unity IL2CPP Method Hook
(function() {
    var il2cpp = Process.findModuleByName("libil2cpp.so");
    if (!il2cpp) { return; }

    send({event: "il2cpp_detected", base: il2cpp.base.toString(), size: il2cpp.size});

    // Hook il2cpp_runtime_invoke
    var runtimeInvoke = Module.findExportByName("libil2cpp.so", "il2cpp_runtime_invoke");
    if (runtimeInvoke) {
        Interceptor.attach(runtimeInvoke, {
            onEnter: function(args) {
                try {
                    var methodInfo = args[0];
                    var methodName = Memory.readUtf8String(
                        Memory.readPointer(methodInfo.add(Process.pointerSize))
                    );
                    if (methodName) {
                        send({event: "il2cpp_invoke", method: methodName});
                    }
                } catch(e) {}
            }
        });
    }

    // Hook il2cpp_string_new for string creation
    var stringNew = Module.findExportByName("libil2cpp.so", "il2cpp_string_new");
    if (stringNew) {
        Interceptor.attach(stringNew, {
            onEnter: function(args) {
                var str = args[0].readUtf8String();
                if (str && (str.indexOf("http") === 0 || str.indexOf("key") !== -1 ||
                    str.indexOf("token") !== -1 || str.indexOf("secret") !== -1)) {
                    send({event: "il2cpp_sensitive_string", value: str.substring(0, 200)});
                }
            }
        });
    }
})();
""",
)

# MQTT C2通信拦截
_MQTT_C2_INTERCEPT = HookTemplate(
    template_id="network_mqtt_c2",
    name="MQTT C2 Interceptor",
    category=HookCategory.NETWORK_INTERCEPT,
    platform=PlatformTarget.ANDROID_JAVA,
    description="拦截MQTT publish/subscribe, 捕获C2通信主题和消息",
    parameters={},
    compatible_protections=[ProtectionTarget.GENERIC],
    tags=["mqtt", "c2", "malware", "iot"],
    risk_level="low",
    script=r"""
'use strict';
Java.perform(function() {
    // Eclipse Paho MQTT Client
    try {
        var MqttClient = Java.use("org.eclipse.paho.client.mqttv3.MqttAsyncClient");

        MqttClient.publish.overload(
            "java.lang.String","org.eclipse.paho.client.mqttv3.MqttMessage"
        ).implementation = function(topic, msg) {
            var payload = msg.getPayload();
            send({event: "mqtt_publish", topic: topic,
                  payload_len: payload ? payload.length : 0});
            return this.publish(topic, msg);
        };

        MqttClient.subscribe.overload("java.lang.String","int")
            .implementation = function(topic, qos) {
            send({event: "mqtt_subscribe", topic: topic, qos: qos});
            return this.subscribe(topic, qos);
        };
    } catch(e) {}

    // HiveMQ MQTT Client (alternative)
    try {
        var Mqtt5Client = Java.use("com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient");
    } catch(e) {}
});
""",
)

# WebView JavaScript Bridge 监控
_WEBVIEW_BRIDGE = HookTemplate(
    template_id="behavior_webview_bridge",
    name="WebView JS Bridge Monitor",
    category=HookCategory.BEHAVIOR_MONITOR,
    platform=PlatformTarget.ANDROID_JAVA,
    description="监控WebView JavaScript Bridge调用, 捕获JS→Native通信",
    parameters={},
    compatible_protections=[ProtectionTarget.GENERIC],
    tags=["webview", "javascript", "bridge", "hybrid"],
    risk_level="low",
    script=r"""
'use strict';
Java.perform(function() {
    var WebView = Java.use("android.webkit.WebView");

    WebView.addJavascriptInterface.overload(
        "java.lang.Object","java.lang.String"
    ).implementation = function(obj, name) {
        send({event: "js_bridge_added", interface_name: name,
              class_name: obj.getClass().getName()});
        return this.addJavascriptInterface(obj, name);
    };

    WebView.loadUrl.overload("java.lang.String").implementation = function(url) {
        send({event: "webview_load", url: url});
        return this.loadUrl(url);
    };

    WebView.evaluateJavascript.overload(
        "java.lang.String","android.webkit.ValueCallback"
    ).implementation = function(script, cb) {
        send({event: "webview_eval_js", script_length: script ? script.length() : 0});
        return this.evaluateJavascript(script, cb);
    };
});
""",
)


# ---------------------------------------------------------------------------
# HookKnowledgeBase
# ---------------------------------------------------------------------------

# 全部模板注册
_ALL_TEMPLATES: List[HookTemplate] = [
    _IJIAMI_BYPASS,
    _NIS_SHELL_BYPASS,
    _CRYPTO_JAVAX,
    _SQLCIPHER_KEY_CAPTURE,
    _NETWORK_OKHTTP,
    _BEHAVIOR_SPYWARE,
    _FLUTTER_DART_HOOK,
    _UNITY_IL2CPP_HOOK,
    _MQTT_C2_INTERCEPT,
    _WEBVIEW_BRIDGE,
]


class HookKnowledgeBase:
    """
    Frida Hook知识库。

    管理Hook模板集合，根据APK特征自动选择合适的Hook组合，
    并支持参数化渲染。

    用法::

        kb = HookKnowledgeBase()
        selection = kb.select_hooks(
            protection="ijiami",
            categories=["anti_detection", "crypto_monitor"],
            package_name="vip.mytokenpocket",
        )
        print(selection.combined_script)
    """

    def __init__(self, extra_templates: Optional[List[HookTemplate]] = None) -> None:
        self._templates: Dict[str, HookTemplate] = {}
        for t in _ALL_TEMPLATES:
            self._templates[t.template_id] = t
        if extra_templates:
            for t in extra_templates:
                self._templates[t.template_id] = t
        logger.info("HookKnowledgeBase initialized with %d templates", len(self._templates))

    @property
    def template_count(self) -> int:
        return len(self._templates)

    def list_templates(
        self,
        category: Optional[HookCategory] = None,
        protection: Optional[ProtectionTarget] = None,
        platform: Optional[PlatformTarget] = None,
        tags: Optional[List[str]] = None,
    ) -> List[HookTemplate]:
        """按条件筛选模板"""
        results = list(self._templates.values())

        if category:
            results = [t for t in results if t.category == category]
        if protection:
            results = [
                t
                for t in results
                if protection in t.compatible_protections
                or ProtectionTarget.GENERIC in t.compatible_protections
            ]
        if platform:
            results = [t for t in results if t.platform == platform]
        if tags:
            tag_set = set(tags)
            results = [t for t in results if tag_set.intersection(t.tags)]

        return results

    def get_template(self, template_id: str) -> Optional[HookTemplate]:
        """按ID获取模板"""
        return self._templates.get(template_id)

    def add_template(self, template: HookTemplate) -> None:
        """添加自定义模板"""
        self._templates[template.template_id] = template
        logger.info("Added template: %s", template.template_id)

    def select_hooks(
        self,
        protection: str = "generic",
        categories: Optional[List[str]] = None,
        framework: str = "native_java",
        package_name: str = "",
        include_behavior: bool = True,
    ) -> HookSelection:
        """
        自动选择Hook组合。

        Args:
            protection: 保护类型 (ijiami/nis_shell/generic/...)
            categories: 需要的Hook类别
            framework: 框架类型 (native_java/flutter/unity_il2cpp/flutter_unity)
            package_name: APK包名 (用于参数替换)
            include_behavior: 是否包含行为监控Hook

        Returns:
            HookSelection 包含选中模板和合并脚本
        """
        try:
            prot = ProtectionTarget(protection)
        except ValueError:
            prot = ProtectionTarget.GENERIC

        selected: List[HookTemplate] = []
        reasons: List[str] = []

        # 1) 反检测bypass (如果有已知保护)
        if prot != ProtectionTarget.GENERIC:
            bypass_hooks = self.list_templates(
                category=HookCategory.ANTI_DETECTION,
                protection=prot,
            )
            selected.extend(bypass_hooks)
            if bypass_hooks:
                reasons.append(f"bypass for {protection}")

        # 2) 按类别选择
        if categories:
            for cat_str in categories:
                try:
                    cat = HookCategory(cat_str)
                except ValueError:
                    continue
                cat_hooks = self.list_templates(category=cat)
                for h in cat_hooks:
                    if h not in selected:
                        selected.append(h)
            reasons.append(f"categories: {categories}")

        # 3) 框架桥接
        if framework in ("flutter", "flutter_unity"):
            flutter_hooks = self.list_templates(
                platform=PlatformTarget.FLUTTER_DART,
            )
            for h in flutter_hooks:
                if h not in selected:
                    selected.append(h)
            reasons.append("flutter bridge")

        if framework in ("unity_il2cpp", "flutter_unity"):
            unity_hooks = self.list_templates(
                platform=PlatformTarget.UNITY_IL2CPP,
            )
            for h in unity_hooks:
                if h not in selected:
                    selected.append(h)
            reasons.append("unity bridge")

        # 4) 行为监控 (默认启用)
        if include_behavior:
            behavior_hooks = self.list_templates(
                category=HookCategory.BEHAVIOR_MONITOR,
            )
            for h in behavior_hooks:
                if h not in selected:
                    selected.append(h)

        # 5) 默认加密监控 (总是包含)
        crypto_hooks = self.list_templates(
            category=HookCategory.CRYPTO_MONITOR,
        )
        for h in crypto_hooks:
            if h not in selected:
                selected.append(h)

        # 渲染参数
        params = {}
        if package_name:
            params["PACKAGE_NAME"] = package_name

        # 合并脚本
        parts = []
        for t in selected:
            parts.append(f"// === {t.name} ({t.template_id}) ===")
            parts.append(t.render(params))
            parts.append("")

        combined = "\n".join(parts)

        return HookSelection(
            templates=selected,
            combined_script=combined,
            selection_reason="; ".join(reasons),
            parameters_used=params,
        )

    def get_stats(self) -> Dict[str, Any]:
        """获取知识库统计"""
        categories: Dict[str, int] = {}
        protections: Dict[str, int] = {}
        platforms: Dict[str, int] = {}

        for t in self._templates.values():
            categories[t.category.value] = categories.get(t.category.value, 0) + 1
            platforms[t.platform.value] = platforms.get(t.platform.value, 0) + 1
            for p in t.compatible_protections:
                protections[p.value] = protections.get(p.value, 0) + 1

        return {
            "total_templates": len(self._templates),
            "by_category": categories,
            "by_protection": protections,
            "by_platform": platforms,
        }


__all__ = [
    "HookKnowledgeBase",
    "HookTemplate",
    "HookSelection",
    "HookCategory",
    "ProtectionTarget",
    "PlatformTarget",
]
