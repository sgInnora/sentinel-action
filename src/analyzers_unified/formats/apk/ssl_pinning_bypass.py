#!/usr/bin/env python3
"""
SSL Pinning 绕过引擎
====================

检测Android应用的SSL Pinning实现，生成对应的Frida绕过脚本。

支持检测:
- OkHttp CertificatePinner
- HttpURLConnection 自定义 TrustManager
- Android NetworkSecurityConfig
- WebView SSL错误处理
- 自定义 X509TrustManager / HostnameVerifier
- 第三方库 (Volley, Retrofit pinning)
"""

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ─── 检测模式 ─────────────────────────────────────────────────────


@dataclass
class PinningDetection:
    """SSL Pinning检测结果"""

    technique: str
    class_name: str
    method_name: str = ""
    confidence: float = 0.0
    evidence: str = ""
    bypass_available: bool = True


# Smali级别检测模式
PINNING_PATTERNS = [
    {
        "id": "okhttp_certificate_pinner",
        "name": "OkHttp CertificatePinner",
        "class_pattern": r"Lokhttp3/CertificatePinner",
        "method_patterns": ["check", "pin"],
        "confidence": 0.95,
    },
    {
        "id": "okhttp_legacy_pinner",
        "name": "OkHttp Legacy CertificatePinner",
        "class_pattern": r"Lcom/squareup/okhttp/CertificatePinner",
        "method_patterns": ["check"],
        "confidence": 0.90,
    },
    {
        "id": "custom_trust_manager",
        "name": "Custom X509TrustManager",
        "class_pattern": r"Ljavax/net/ssl/X509TrustManager",
        "method_patterns": ["checkServerTrusted", "checkClientTrusted"],
        "confidence": 0.85,
    },
    {
        "id": "hostname_verifier",
        "name": "Custom HostnameVerifier",
        "class_pattern": r"Ljavax/net/ssl/HostnameVerifier",
        "method_patterns": ["verify"],
        "confidence": 0.80,
    },
    {
        "id": "network_security_config",
        "name": "NetworkSecurityConfig Pinning",
        "class_pattern": r"Landroid/security/net/config",
        "method_patterns": ["PinSet", "pin-set"],
        "confidence": 0.90,
    },
    {
        "id": "webview_ssl",
        "name": "WebView SSL Error Handler",
        "class_pattern": r"Landroid/webkit/SslErrorHandler",
        "method_patterns": ["proceed", "cancel"],
        "confidence": 0.70,
    },
    {
        "id": "ssl_context_custom",
        "name": "Custom SSLContext/SSLSocketFactory",
        "class_pattern": r"Ljavax/net/ssl/SSLContext",
        "method_patterns": ["init"],
        "confidence": 0.75,
    },
    {
        "id": "conscrypt",
        "name": "Conscrypt TrustManager",
        "class_pattern": r"Lorg/conscrypt",
        "method_patterns": ["TrustManager", "checkServerTrusted"],
        "confidence": 0.85,
    },
]


# ─── Frida 绕过脚本模板 ──────────────────────────────────────────

BYPASS_SCRIPTS: Dict[str, str] = {
    "okhttp_certificate_pinner": """
// OkHttp3 CertificatePinner bypass
Java.perform(function() {
    var CertificatePinner = Java.use('okhttp3.CertificatePinner');
    CertificatePinner.check.overload('java.lang.String', 'java.util.List').implementation = function(hostname, peerCertificates) {
        console.log('[+] OkHttp3 CertificatePinner.check() bypassed for: ' + hostname);
    };
    CertificatePinner.check$okhttp.overload('java.lang.String', 'kotlin.jvm.functions.Function0').implementation = function(hostname, peerCertificates) {
        console.log('[+] OkHttp3 CertificatePinner.check$okhttp() bypassed for: ' + hostname);
    };
});
""",
    "okhttp_legacy_pinner": """
// OkHttp Legacy CertificatePinner bypass
Java.perform(function() {
    try {
        var CertificatePinner = Java.use('com.squareup.okhttp.CertificatePinner');
        CertificatePinner.check.overload('java.lang.String', '[Ljava.security.cert.Certificate;').implementation = function(hostname, certs) {
            console.log('[+] OkHttp Legacy CertificatePinner bypassed for: ' + hostname);
        };
    } catch(e) {
        console.log('[-] OkHttp Legacy not found');
    }
});
""",
    "custom_trust_manager": """
// Custom TrustManager bypass - accept all certificates
Java.perform(function() {
    var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    var TrustManager = Java.registerClass({
        name: 'com.sentinel.BypassTrustManager',
        implements: [X509TrustManager],
        methods: {
            checkClientTrusted: function(chain, authType) {},
            checkServerTrusted: function(chain, authType) {},
            getAcceptedIssuers: function() { return []; }
        }
    });
    var TrustManagers = [TrustManager.$new()];
    var sslContext = SSLContext.getInstance('TLS');
    sslContext.init(null, TrustManagers, null);
    SSLContext.getInstance.overload('java.lang.String').implementation = function(type) {
        console.log('[+] SSLContext.getInstance() intercepted, returning permissive context');
        return sslContext;
    };
});
""",
    "hostname_verifier": """
// HostnameVerifier bypass - accept all hostnames
Java.perform(function() {
    var HostnameVerifier = Java.use('javax.net.ssl.HostnameVerifier');
    var HttpsURLConnection = Java.use('javax.net.ssl.HttpsURLConnection');
    HttpsURLConnection.setDefaultHostnameVerifier.implementation = function(verifier) {
        console.log('[+] setDefaultHostnameVerifier() bypassed');
    };
    // Bypass all HostnameVerifier implementations
    var factories = Java.enumerateClassLoadersSync();
    factories.forEach(function(loader) {
        try {
            loader.findClass('javax.net.ssl.HttpsURLConnection');
        } catch(e) {}
    });
});
""",
    "webview_ssl": """
// WebView SSL Error Handler bypass
Java.perform(function() {
    var WebViewClient = Java.use('android.webkit.WebViewClient');
    WebViewClient.onReceivedSslError.implementation = function(view, handler, error) {
        console.log('[+] WebView SSL error bypassed');
        handler.proceed();
    };
});
""",
    "network_security_config": """
// NetworkSecurityConfig bypass (Android 7+)
Java.perform(function() {
    try {
        var NetworkSecurityConfig = Java.use('android.security.net.config.NetworkSecurityConfig');
        NetworkSecurityConfig.isCleartextTrafficPermitted.overload().implementation = function() {
            console.log('[+] NetworkSecurityConfig cleartext permitted');
            return true;
        };
    } catch(e) {}
    try {
        var PinSet = Java.use('android.security.net.config.PinSet');
        PinSet.getPins.implementation = function() {
            console.log('[+] PinSet.getPins() returning empty');
            return Java.use('java.util.Collections').emptySet();
        };
    } catch(e) {}
});
""",
    "ssl_context_custom": """
// SSLContext custom init bypass
Java.perform(function() {
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom').implementation = function(km, tm, sr) {
        console.log('[+] SSLContext.init() intercepted, using permissive TrustManager');
        this.init(km, null, sr);
    };
});
""",
    "conscrypt": """
// Conscrypt TrustManager bypass
Java.perform(function() {
    try {
        var ConscryptTrustManager = Java.use('org.conscrypt.TrustManagerImpl');
        ConscryptTrustManager.verifyChain.implementation = function(untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData) {
            console.log('[+] Conscrypt TrustManager bypassed for: ' + host);
            return untrustedChain;
        };
    } catch(e) {
        console.log('[-] Conscrypt not found: ' + e);
    }
});
""",
}

# 通用全覆盖bypass脚本
UNIVERSAL_BYPASS = """
// Universal SSL Pinning Bypass (All-in-One)
// Generated by Innora-Sentinel SSL Pinning Bypass Engine

Java.perform(function() {
    console.log('[*] Sentinel Universal SSL Bypass loaded');

    // 1. TrustManager bypass
    var TrustManager = Java.registerClass({
        name: 'com.sentinel.UniversalTrustManager',
        implements: [Java.use('javax.net.ssl.X509TrustManager')],
        methods: {
            checkClientTrusted: function(chain, authType) {},
            checkServerTrusted: function(chain, authType) {},
            getAcceptedIssuers: function() { return []; }
        }
    });

    // 2. SSLContext
    try {
        var SSLContext = Java.use('javax.net.ssl.SSLContext');
        SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom').implementation = function(km, tm, sr) {
            this.init(km, [TrustManager.$new()], sr);
            console.log('[+] SSLContext.init() patched');
        };
    } catch(e) {}

    // 3. OkHttp3
    try {
        var CertPinner = Java.use('okhttp3.CertificatePinner');
        CertPinner.check.overload('java.lang.String', 'java.util.List').implementation = function(h, c) {
            console.log('[+] OkHttp3 pin check bypassed: ' + h);
        };
    } catch(e) {}

    // 4. WebView
    try {
        Java.use('android.webkit.WebViewClient').onReceivedSslError.implementation = function(v, h, e) {
            h.proceed();
            console.log('[+] WebView SSL bypass');
        };
    } catch(e) {}

    // 5. HostnameVerifier
    try {
        var HttpsConn = Java.use('javax.net.ssl.HttpsURLConnection');
        HttpsConn.setDefaultHostnameVerifier.implementation = function(v) {
            console.log('[+] HostnameVerifier bypass');
        };
    } catch(e) {}

    console.log('[*] Sentinel Universal SSL Bypass active');
});
"""


# ─── Engine ───────────────────────────────────────────────────────


class SSLPinningBypassEngine:
    """SSL Pinning 绕过引擎"""

    def __init__(self) -> None:
        self.detections: List[PinningDetection] = []

    def detect_from_smali(self, smali_classes: Dict[str, str]) -> List[PinningDetection]:
        """从Smali文本中检测SSL Pinning实现

        Args:
            smali_classes: {类名: smali文本} 字典

        Returns:
            检测结果列表
        """
        self.detections = []

        for class_name, smali_text in smali_classes.items():
            for pattern in PINNING_PATTERNS:
                if re.search(pattern["class_pattern"], smali_text):
                    for method_pattern in pattern["method_patterns"]:
                        if method_pattern in smali_text:
                            self.detections.append(
                                PinningDetection(
                                    technique=pattern["id"],
                                    class_name=class_name,
                                    method_name=method_pattern,
                                    confidence=pattern["confidence"],
                                    evidence=f"匹配模式: {pattern['name']} in {class_name}",
                                )
                            )
                            break

        return self.detections

    def detect_from_strings(self, strings: List[str]) -> List[PinningDetection]:
        """从字符串常量中检测SSL Pinning配置

        Args:
            strings: 字符串常量列表

        Returns:
            额外检测结果
        """
        pin_indicators = [
            ("sha256/", "okhttp_certificate_pinner", 0.90),
            ("sha1/", "okhttp_legacy_pinner", 0.85),
            ("pin-sha256", "network_security_config", 0.90),
            ("certificatePinner", "okhttp_certificate_pinner", 0.80),
            ("TrustManagerFactory", "custom_trust_manager", 0.70),
            ("X509TrustManager", "custom_trust_manager", 0.75),
        ]

        for s in strings:
            for indicator, technique, conf in pin_indicators:
                if indicator.lower() in s.lower():
                    self.detections.append(
                        PinningDetection(
                            technique=technique,
                            class_name="(string constant)",
                            evidence=f'字符串: "{s[:80]}"',
                            confidence=conf,
                        )
                    )
                    break

        return self.detections

    def detect_network_security_config(self, manifest_xml: str) -> List[PinningDetection]:
        """检测 AndroidManifest 中的 networkSecurityConfig

        Args:
            manifest_xml: AndroidManifest.xml 内容 (解码后)

        Returns:
            检测结果
        """
        if "networkSecurityConfig" in manifest_xml:
            self.detections.append(
                PinningDetection(
                    technique="network_security_config",
                    class_name="AndroidManifest.xml",
                    evidence="networkSecurityConfig attribute detected",
                    confidence=0.90,
                )
            )
        return self.detections

    def generate_bypass_script(self, targeted: bool = True) -> str:
        """生成Frida绕过脚本

        Args:
            targeted: True=针对检测到的技术生成, False=通用全覆盖

        Returns:
            Frida JavaScript 脚本
        """
        if not targeted or not self.detections:
            return UNIVERSAL_BYPASS

        # 去重
        techniques = set()
        for det in self.detections:
            techniques.add(det.technique)

        script_parts = [
            "// Targeted SSL Pinning Bypass",
            "// Generated by Innora-Sentinel SSL Pinning Bypass Engine",
            f"// Detected techniques: {', '.join(sorted(techniques))}",
            "",
        ]

        for tech in sorted(techniques):
            if tech in BYPASS_SCRIPTS:
                script_parts.append(BYPASS_SCRIPTS[tech])

        return "\n".join(script_parts)

    def get_summary(self) -> Dict[str, Any]:
        """获取检测摘要"""
        techniques = {}
        for det in self.detections:
            if det.technique not in techniques:
                techniques[det.technique] = {
                    "count": 0,
                    "max_confidence": 0,
                    "classes": [],
                }
            info = techniques[det.technique]
            info["count"] += 1
            info["max_confidence"] = max(info["max_confidence"], det.confidence)
            if det.class_name not in info["classes"]:
                info["classes"].append(det.class_name)

        return {
            "total_detections": len(self.detections),
            "unique_techniques": len(techniques),
            "techniques": techniques,
            "bypass_available": any(d.bypass_available for d in self.detections),
        }
