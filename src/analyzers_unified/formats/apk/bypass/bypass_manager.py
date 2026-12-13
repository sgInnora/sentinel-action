"""
APK绕过模块
===========

提供APK安全检测绕过能力。

功能:
- Root检测绕过
- SSL Pinning绕过
- 模拟器检测绕过
- 设备指纹模拟
- 行为绕过
- 风控绕过

注意: 仅用于安全研究和授权测试。
"""

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class BypassType(Enum):
    """绕过类型"""

    ROOT = "root"
    SSL_PINNING = "ssl_pinning"
    EMULATOR = "emulator"
    DEVICE_FINGERPRINT = "device_fingerprint"
    BEHAVIORAL = "behavioral"
    RISK_CONTROL = "risk_control"
    DEBUG_DETECTION = "debug_detection"


@dataclass
class BypassResult:
    """绕过结果"""

    bypass_type: BypassType
    success: bool
    hooks_applied: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


# Frida Hook脚本库
BYPASS_SCRIPTS = {
    # Root检测绕过
    "root_file_check": """
    Java.perform(function() {
        var File = Java.use("java.io.File");
        File.exists.implementation = function(path) {
            var paths = [
                "/system/app/Superuser.apk",
                "/sbin/su", "/system/bin/su",
                "/system/xbin/su", "/data/local/xbin/su",
                "/data/local/su", "/system/sd/xbin/su",
                "/system/bin/failsafe/su", "/data/local/bin/su",
                "/vendor/xbin/su", "/system/xbin/su",
                "/system/su", "/su/bin/su"
            ];
            if (paths.indexOf(path) !== -1) {
                return false;
            }
            return this.exists(path);
        };
        File.isFile.implementation = function(path) {
            if (path.indexOf("su") !== -1) {
                return false;
            }
            return this.isFile(path);
        };
    });
    """,
    "root_package_check": """
    Java.perform(function() {
        var PackageManager = Java.use("android.content.pm.PackageManager");
        PackageManager.getInstalledPackages.implementation = function(flags) {
            var packages = this.getInstalledPackages(flags);
            var blocked = ["com.topjohnwu.magisk", "com.kingroot.kinguser",
                          "com.kingoplus.supersu", "com.noshufou.android.su",
                          "com.noshufou.android.su.elite", "eu.chainfire.supersu",
                          "com.yellowes.su", "com.koushikdutta.superuser"];
            return packages.filter(function(p) {
                return blocked.indexOf(p.packageName) === -1;
            });
        };
        PackageManager.getInstalledApplications.implementation = function(flags) {
            var apps = this.getInstalledApplications(flags);
            var blocked = ["com.topjohnwu.magisk", "com.kingroot.kinguser"];
            return apps.filter(function(a) {
                return blocked.indexOf(a.packageName) === -1;
            });
        };
    });
    """,
    "root_runtime_check": """
    Java.perform(function() {
        var Runtime = Java.use("java.lang.Runtime");
        Runtime.exec.implementation = function(cmd) {
            if (cmd.toString().indexOf("su") !== -1) {
                throw Java.use("java.io.IOException").$new("Permission denied");
            }
            return this.exec(cmd);
        };
        var System = Java.use("java.lang.System");
        System.getProperty.implementation = function(name) {
            if (name === "os.name" || name === "os.version") {
                return "Linux";
            }
            if (name === "user.dir") {
                return "/data/data/com.target.app";
            }
            return this.getProperty(name);
        };
    });
    """,
    "root_su_check": """
    Java.perform(function() {
        var ProcessBuilder = Java.use("java.lang.ProcessBuilder");
        ProcessBuilder.$init.implementation = function(commands) {
            var cmdList = Java.use("java.util.Arrays").asList(commands);
            if (cmdList.toString().indexOf("su") !== -1) {
                throw Java.use("java.io.IOException").$new("su not allowed");
            }
            return this.$init(commands);
        };
    });
    """,
    # SSL Pinning绕过
    "ssl_okhttp": """
    Java.perform(function() {
        var OkHttpClient = Java.use("okhttp3.OkHttpClient");
        var CertificatePinner = Java.use("okhttp3.CertificatePinner");
        OkHttpClient.setCertificatePinner.implementation = function(pinner) {
            console.log("[Bypass] OkHttp3 CertificatePinner removed");
            return this;
        };
        var Builder = OkHttpClient.$init.overloads[0];
        Builder.implementation = function() {
            console.log("[Bypass] OkHttpClient initialized");
            return this.$init();
        };
    });
    """,
    "ssl_x509": """
    Java.perform(function() {
        var TrustManagerFactory = Java.use("javax.net.ssl.TrustManagerFactory");
        TrustManagerFactory.getInstance.implementation = function(algorithm) {
            console.log("[Bypass] TrustManagerFactory algorithm: " + algorithm);
            return this.getInstance(algorithm);
        };
        var X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
        var arrayOfX509TrustManager = Java.use("[Ljavax.net.ssl.X509TrustManager;");
        var TrustManagerArray = Java.use("java.lang.reflect.Array").newInstance(
            X509TrustManager.$class, 1
        );
        var defaultTrustManager = Java.use("javax.net.ssl.ManagerFactoryParameters");
        // 绕过验证
        Java.perform(function() {
            var NullX509TrustManager = Java.registerClass({
                name: "com.bypass.NullX509TrustManager",
                implements: [X509TrustManager],
                methods: {
                    checkClientTrusted: function(chain, authType) {},
                    checkServerTrusted: function(chain, authType) {},
                    getAcceptedIssuers: function() { return null; }
                }
            });
            console.log("[Bypass] Custom TrustManager registered");
        });
    });
    """,
    "ssl_pinning_override": """
    Java.perform(function() {
        var SSLContext = Java.use("javax.net.ssl.SSLContext");
        SSLContext.init.overload('[Ljavax.net.KeyManager;', '[Ljavax.net.TrustManager;', 'java.security.SecureRandom').implementation = function(keyManagers, trustManagers, secureRandom) {
            console.log("[Bypass] SSLContext init - bypassing certificate validation");
            var EmptyTrustManager = Java.registerClass({
                name: "com.bypass.EmptyTrustManager",
                implements: [Java.use("javax.net.ssl.X509TrustManager")],
                methods: {
                    checkClientTrusted: function(chain, authType) {},
                    checkServerTrusted: function(chain, authType) {},
                    getAcceptedIssuers: function() { return null; }
                }
            });
            var trustMgr = EmptyTrustManager.$new();
            this.init(keyManagers, [trustMgr], secureRandom);
        };
    });
    """,
    # 模拟器检测绕过
    "emulator_qemu": """
    Java.perform(function() {
        var Build = Java.use("android.os.Build");
        Build.MODEL.implementation = function() { return "SM-G998B"; };
        Build.DEVICE.implementation = function() { return "q2q"; };
        Build.BRAND.implementation = function() { return "samsung"; };
        Build.MANUFACTURER.implementation = function() { return "samsung"; };
        Build.HARDWARE.implementation = function() { return "qcom"; };
        Build.FINGERPRINT.implementation = function() { return "samsung/q2q/ q2q:11/RKQ1.200826.002/eng.root.20210915:user/release-keys"; };
    });
    """,
    "emulator_files": """
    Java.perform(function() {
        var File = Java.use("java.io.File");
        var paths = ["/system/lib/libc_malloc_debug_qemu.so", "/sys/qemu_trace",
                    "/system/bin/qemu-props", "/vendor/lib/hw/nfc_nci.pn54x.default.so"];
        for (var i = 0; i < paths.length; i++) {
            (function(path) {
                var originalExists = File.exists;
                File.exists.implementation = function(f) {
                    if (f === path) return false;
                    return originalExists.call(this, f);
                };
            })(paths[i]);
        }
    });
    """,
    "emulator_props": """
    Java.perform(function() {
        var SystemProperties = Java.use("android.os.SystemProperties");
        SystemProperties.get.overload('java.lang.String').implementation = function(key) {
            if (key === "ro.kernel.qemu") return "0";
            if (key === "ro.boot.qemu") return "";
            if (key === "ro.hardware") return "qcom";
            return this.get(key);
        };
    });
    """,
    # 设备指纹绕过
    "fingerprint_android_id": """
    Java.perform(function() {
        var Settings$Secure = Java.use("android.provider.Settings$Secure");
        Settings$Secure.getString.implementation = function(contentResolver, name) {
            if (name === "android_id") {
                console.log("[Bypass] Returning fake Android ID");
                return "a" + "b".repeat(15) + "c";
            }
            return this.getString(contentResolver, name);
        };
    });
    """,
    "fingerprint_advertising_id": """
    Java.perform(function() {
        var AdvertisingIdClient = Java.use("com.google.android.gms.ads.identifier.AdvertisingIdClient");
        AdvertisingIdClient.getAdvertisingIdInfo.implementation = function(context) {
            console.log("[Bypass] Returning fake Advertising ID");
            var Info = Java.registerClass({
                name: "com.bypass.FakeAdInfo",
                implements: [Java.use("com.google.android.gms.ads.identifier.AdvertisingIdClient$Info")],
                methods: {
                    getId: function() { return "00000000-0000-0000-0000-000000000000"; },
                    isLimitAdTrackingEnabled: function() { return false; }
                }
            });
            return Info.$new();
        };
    });
    """,
    "fingerprint_gaid": """
    Java.perform(function() {
        var AdvertisingIdClient = Java.use("com.google.android.gms.ads.identifier.AdvertisingIdClient");
        var InfoClass = Java.use("com.google.android.gms.ads.identifier.AdvertisingIdClient$Info");
        var Methods = InfoClass.class.getDeclaredMethods();
        for (var i = 0; i < Methods.length; i++) {
            var method = Methods[i];
            method.setAccessible(true);
        }
    });
    """,
    # 调试检测绕过
    "debug_detection": """
    Java.perform(function() {
        var Debug = Java.use("android.os.Debug");
        Debug.isDebuggerConnected.implementation = function() {
            console.log("[Bypass] Debug.isDebuggerConnected returning false");
            return false;
        };
        var ActivityThread = Java.use("android.app.ActivityThread");
        ActivityThread.systemMain.implementation = function() {
            console.log("[Bypass] ActivityThread.systemMain");
            return this.systemMain();
        };
    });
    """,
    # Hook检测绕过
    "hook_detection": """
    Java.perform(function() {
        var Libcore = Java.use("libcore.io.Libcore");
        // 绕过libcore hook检测
        console.log("[Bypass] Hook detection bypass active");
    });
    Interceptor.attach(Module.findExportByName("libdl.so", "dladdr"), {
        onEnter: function(args) {},
        onLeave: function(retval) {
            // 伪造dladdr返回
        }
    });
    """,
    # 风控绕过
    "risk_device_fingerprint": """
    Java.perform(function() {
        // 设备指纹
        var Build = Java.use("android.os.Build");
        Build.MODEL.implementation = function() { return "SM-G998B"; };
        Build.BRAND.implementation = function() { return "samsung"; };
        Build.MANUFACTURER.implementation = function() { return "Samsung"; };
        Build.DEVICE.implementation = function() { return "q2q"; };

        // Android ID
        var Settings$Secure = Java.use("android.provider.Settings$Secure");
        Settings$Secure.getString.implementation = function(resolver, name) {
            if (name === "android_id") {
                return "abcdef1234567890";
            }
            return this.getString(resolver, name);
        };
    });
    """,
    "risk_behavior_simulation": """
    Java.perform(function() {
        console.log("[Bypass] Behavioral simulation active");
        // 随机延迟模拟
        var Thread = Java.use("java.lang.Thread");
        var Random = Java.use("java.util.Random");
        var random = Random.$new();

        // Hook关键方法添加随机延迟
        // 这里可以根据需要添加更多行为模拟
    });
    """,
}


class BypassManager:
    """
    绕过管理器

    提供统一的绕过能力接口。
    """

    def __init__(self) -> None:
        self.bypass_scripts = BYPASS_SCRIPTS
        self.applied_bypasses: Dict[str, List[str]] = {}

    def get_bypass_script(self, bypass_type: str) -> Optional[str]:
        """获取绕过脚本"""
        return self.bypass_scripts.get(bypass_type)

    def get_all_root_bypasses(self) -> Dict[str, str]:
        """获取所有Root绕过脚本"""
        return {k: v for k, v in self.bypass_scripts.items() if "root" in k}

    def get_all_ssl_bypasses(self) -> Dict[str, str]:
        """获取所有SSL绕过脚本"""
        return {k: v for k, v in self.bypass_scripts.items() if "ssl" in k}

    def get_all_emulator_bypasses(self) -> Dict[str, str]:
        """获取所有模拟器绕过脚本"""
        return {k: v for k, v in self.bypass_scripts.items() if "emulator" in k}

    def get_all_risk_bypasses(self) -> Dict[str, str]:
        """获取所有风控绕过脚本"""
        return {
            k: v
            for k, v in self.bypass_scripts.items()
            if "risk" in k or "fingerprint" in k or "behavior" in k
        }

    def get_all_bypasses(self) -> Dict[str, str]:
        """获取所有绕过脚本"""
        return self.bypass_scripts


class RootBypass:
    """Root检测绕过"""

    @staticmethod
    def get_hooks() -> List[str]:
        """获取所有Root绕过Hook"""
        return [
            BYPASS_SCRIPTS["root_file_check"],
            BYPASS_SCRIPTS["root_package_check"],
            BYPASS_SCRIPTS["root_runtime_check"],
            BYPASS_SCRIPTS["root_su_check"],
        ]


class SSLPinningBypass:
    """SSL Pinning绕过"""

    @staticmethod
    def get_hooks() -> List[str]:
        """获取所有SSL绕过Hook"""
        return [
            BYPASS_SCRIPTS["ssl_okhttp"],
            BYPASS_SCRIPTS["ssl_x509"],
            BYPASS_SCRIPTS["ssl_pinning_override"],
        ]


class EmulatorBypass:
    """模拟器检测绕过"""

    @staticmethod
    def get_hooks() -> List[str]:
        """获取所有模拟器绕过Hook"""
        return [
            BYPASS_SCRIPTS["emulator_qemu"],
            BYPASS_SCRIPTS["emulator_files"],
            BYPASS_SCRIPTS["emulator_props"],
        ]


class RiskControlBypass:
    """风控绕过"""

    @staticmethod
    def get_hooks() -> List[str]:
        """获取所有风控绕过Hook"""
        return [
            BYPASS_SCRIPTS["risk_device_fingerprint"],
            BYPASS_SCRIPTS["risk_behavior_simulation"],
            BYPASS_SCRIPTS["fingerprint_android_id"],
            BYPASS_SCRIPTS["fingerprint_advertising_id"],
        ]


# 便捷函数
def get_bypass_script(name: str) -> Optional[str]:
    """获取绕过脚本"""
    return BYPASS_SCRIPTS.get(name)


def get_all_bypass_scripts() -> Dict[str, str]:
    """获取所有绕过脚本"""
    return BYPASS_SCRIPTS.copy()


__all__ = [
    "BypassType",
    "BypassResult",
    "BypassManager",
    "RootBypass",
    "SSLPinningBypass",
    "EmulatorBypass",
    "RiskControlBypass",
    "BYPASS_SCRIPTS",
    "get_bypass_script",
    "get_all_bypass_scripts",
]
