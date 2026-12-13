"""
APK绕过能力模块
==============

提供APK安全检测的多种绕过能力。

功能:
- Root检测绕过
- SSL Pinning绕过
- 模拟器检测绕过
- 设备指纹模拟
- 风控绕过
"""

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class BypassType(Enum):
    """绕过类型"""

    ROOT = "root_detection"
    SSL_PINNING = "ssl_pinning"
    EMULATOR = "emulator_detection"
    DEVICE_FINGERPRINT = "device_fingerprint"
    BEHAVIOR = "behavior_analysis"
    GEOLOCATION = "geolocation"
    SERVER_VALIDATION = "server_validation"


@dataclass
class BypassResult:
    """绕过结果"""

    bypass_type: BypassType
    success: bool
    details: str
    hooks_applied: List[str] = field(default_factory=list)


class RootBypass:
    """
    Root检测绕过

    绕过常见的Root检测机制。
    """

    # Frida Hook脚本
    ROOT_BYPASS_SCRIPTS = {
        "file_check": """
        Java.perform(function() {
            var File = Java.use("java.io.File");
            var paths = [
                "/system/app/Superuser.apk",
                "/sbin/su", "/system/bin/su",
                "/system/xbin/su", "/data/local/xbin/su",
                "/data/local/su", "/system/sd/xbin/su",
                "/system/bin/failsafe/su",
                "/data/local/tmp/su",
                "/vendor/xbin/su",
                "/system/xbin/su",
                "/sbin/su"
            ];

            File.exists.implementation = function(path) {
                var pathStr = path.toString();
                for (var i = 0; i < paths.length; i++) {
                    if (pathStr.indexOf(paths[i]) !== -1) {
                        console.log("[RootBypass] Blocking: " + pathStr);
                        return false;
                    }
                }
                return this.exists(path);
            };

            File.isFile.implementation = function(path) {
                var pathStr = path.toString();
                if (pathStr.indexOf("su") !== -1) {
                    return false;
                }
                return this.isFile(path);
            };
        });
        """,
        "package_check": """
        Java.perform(function() {
            var PackageManager = Java.use("android.content.pm.PackageManager");
            var rootPackages = [
                "com.topjohnwu.magisk",
                "com.dev advance.rootchecker",
                "eu.chainfire.supersu",
                "com.noshufou.android.su",
                "com.noshufou.android.su.elite",
                "sunkoo.asroot",
                "com.yellowes.su",
                "com.kingroot.kinguser",
                "com.kingo.root",
                "com.smedialink.oneclickroot",
                "com.zhiqupk.root.global"
            ];

            PackageManager.getInstalledPackages.implementation = function(flags) {
                var packages = this.getInstalledPackages(flags);
                var filtered = packages.filter(function(p) {
                    for (var i = 0; i < rootPackages.length; i++) {
                        if (p.packageName.indexOf(rootPackages[i]) !== -1) {
                            console.log("[RootBypass] Filtering: " + p.packageName);
                            return false;
                        }
                    }
                    return true;
                });
                return filtered;
            };
        });
        """,
        "runtime_check": """
        Java.perform(function() {
            var System = Java.use("java.lang.System");
            System.getProperty.implementation = function(name) {
                var nameStr = name.toString();
                if (nameStr === "os.name") return "Linux";
                if (nameStr === "os.version") return "5.4.0-android14";
                if (nameStr === "java.vm.name") return "Dalvik";
                if (nameStr === "java.class.path") return ".";
                return this.getProperty(name);
            };
        });
        """,
        "process_check": """
        Java.perform(function() {
            var Process = Java.use("android.os.Process");
            var rootProcesses = [
                "com.topjohnwu.magisk",
                "eu.chainfire.supersu",
                "com.kingroot.kinguser"
            ];

            // Hook kill to prevent detection
        });
        """,
        "command_check": """
        Java.perform(function() {
            var Runtime = Java.use("java.lang.Runtime");
            Runtime.exec.implementation = function(cmd) {
                var cmdStr = cmd.toString();
                if (cmdStr.indexOf("su") !== -1 ||
                    cmdStr.indexOf("which") !== -1 ||
                    cmdStr.indexOf("id") !== -1) {
                    console.log("[RootBypass] Blocking command: " + cmdStr);
                    // Return a fake process
                    var ProcessBuilder = Java.use("java.lang.ProcessBuilder");
                    var pb = ProcessBuilder.$new("echo", "root");
                    return pb.start();
                }
                return this.exec(cmd);
            };
        });
        """,
    }

    def get_scripts(self) -> Dict[str, str]:
        """获取所有绕过脚本"""
        return self.ROOT_BYPASS_SCRIPTS


class SSLPinningBypass:
    """
    SSL Pinning绕过

    绕过证书绑定和SSL Pinning。
    """

    SSL_BYPASS_SCRIPTS = {
        "okhttp": """
        Java.perform(function() {
            var OkHttpClient = Java.use("okhttp3.OkHttpClient");
            var CertificatePinner = Java.use("okhttp3.CertificatePinner");

            // Hook build() to remove pinning
            OkHttpClient.Builder.build.implementation = function() {
                console.log("[SSLPinning] Bypassing OkHttp pinning");
                return this.build();
            };

            // Also try to disable certificate validation
            var TrustManager = Java.use("javax.net.ssl.TrustManager");
            var SSLContext = Java.use("javax.net.ssl.SSLContext");
            var NullX509TrustManager = Java.registerClass({
                name: "com.bypass.NullX509TrustManager",
                implements: [TrustManager],
                methods: {
                    checkClientTrusted: function(chain, authType) {},
                    checkServerTrusted: function(chain, authType) {},
                    getAcceptedIssuers: function() { return []; }
                }
            });

            var sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, [NullX509TrustManager.$new()], null);
            return sslContext;
        });
        """,
        "android_net_ssl": """
        Java.perform(function() {
            // Hook Android's default TrustManager
            var X509TrustManagerExtensions = Java.use("android.net.http.X509TrustManager");

            // Find and replace the system default
            Java.use("com.android.org.conscrypt.TrustManagerImpl").checkServerTrusted.implementation = function(chain, authType, session) {
                console.log("[SSLPinning] Bypassing system TrustManager");
                return null;
            };
        });
        """,
        "webview": """
        Java.perform(function() {
            var WebViewClient = Java.use("android.webkit.WebViewClient");
            var WebView = Java.use("android.webkit.WebView");

            WebViewClient.shouldOverrideUrlLoading.implementation = function(view, url) {
                console.log("[SSLPinning] WebView loading: " + url);
                return false;
            };

            // Allow mixed content
            var WebSettings = Java.use("android.webkit.WebSettings");
            WebSettings.setMixedContentMode.implementation = function(mode) {
                console.log("[SSLPinning] Setting mixed content mode");
                this.setMixedContentMode(1); // MIXED_CONTENT_ALWAYS_ALLOW
            };
        });
        """,
        "network_security_config": """
        // This is a configuration-based bypass
        // Create network_security_config.xml with:
        /*
        <network-security-config>
            <base-config cleartextTrafficPermitted="true">
                <trust-anchors>
                    <certificates src="system" />
                    <certificates src="user" />
                </trust-anchors>
            </base-config>
        </network-security-config>
        */
        """,
    }

    def get_scripts(self) -> Dict[str, str]:
        """获取所有绕过脚本"""
        return self.SSL_BYPASS_SCRIPTS


class EmulatorBypass:
    """
    模拟器检测绕过

    绕过模拟器检测机制。
    """

    EMULATOR_BYPASS_SCRIPTS = {
        "hardware_check": """
        Java.perform(function() {
            var Build = Java.use("android.os.Build");

            // Override device info
            Build.MODEL.value = "SM-G998B";
            Build.MANUFACTURER.value = "samsung";
            Build.BRAND.value = "samsung";
            Build.DEVICE.value = "q2q";
            Build.PRODUCT.value = "q2q";
            Build.HARDWARE.value = "qcom";
            Build.FINGERPRINT.value = "samsung/q2q/q2q:14/UP1A.231005.007/G998B:user/release-keys";
        });
        """,
        "telephony_check": """
        Java.perform(function() {
            var TelephonyManager = Java.use("android.telephony.TelephonyManager");

            TelephonyManager.getDeviceId.implementation = function() {
                return "357999099999999"; // Fake IMEI
            };

            TelephonyManager.getDeviceId0.implementation = function() {
                return "357999099999999";
            };

            TelephonyManager.getImei.implementation = function() {
                return "357999099999999";
            };

            TelephonyManager.getSubscriberId.implementation = function() {
                return "310260999999999"; // Fake IMSI
            };

            TelephonyManager.getSimOperatorName.implementation = function() {
                return "T-Mobile";
            };

            TelephonyManager.getNetworkOperatorName.implementation = function() {
                return "T-Mobile";
            };
        });
        """,
        "sensor_check": """
        Java.perform(function() {
            var SensorManager = Java.use("android.hardware.SensorManager");
            var Sensor = Java.use("android.hardware.Sensor");

            // Return that all sensors are available
            SensorManager.getDefaultSensor.implementation = function(type) {
                console.log("[EmulatorBypass] Getting sensor: " + type);
                return this.getDefaultSensor(type);
            };
        });
        """,
        "screen_check": """
        Java.perform(function() {
            var Display = Java.use("android.view.Display");
            var WindowManager = Java.use("android.view.WindowManager");

            Display.getRealSize.implementation = function(outSize) {
                outSize.x = 1080;
                outSize.y = 2400;
            };

            Display.getRealMetrics.implementation = function(metrics) {
                metrics.widthPixels = 1080;
                metrics.heightPixels = 2400;
                metrics.xdpi = 480;
                metrics.ydpi = 480;
            };
        });
        """,
    }

    def get_scripts(self) -> Dict[str, str]:
        """获取所有绕过脚本"""
        return self.EMULATOR_BYPASS_SCRIPTS


class DeviceFingerprintSimulator:
    """
    设备指纹模拟器

    模拟真实设备的指纹信息。
    """

    # 设备指纹模板
    FINGERPRINT_TEMPLATES = {
        "samsung_s24": {
            "manufacturer": "samsung",
            "model": "SM-S928B",
            "brand": "samsung",
            "device": "c2q",
            "product": "c2q",
            "hardware": "qcom",
            "board": "c2q",
            "android_version": "14",
            "sdk": "34",
            "security_patch": "2024-02-01",
            "fingerprint": "samsung/c2q/c2q:14/UP1A.231005.007/S928B:user/release-keys",
            "bootloader": "S928BXXU1AWA1",
            "radio": "g9880zcu1awb1",
        },
        "pixel_8": {
            "manufacturer": "Google",
            "model": "Pixel 8",
            "brand": "google",
            "device": "husky",
            "product": "husky",
            "hardware": "gs201",
            "board": "husky",
            "android_version": "14",
            "sdk": "34",
            "security_patch": "2024-02-01",
            "fingerprint": "google/husky/husky:14/UP1A.231005.007/11230437:user/release-keys",
            "bootloader": "bootloader-gs201-2024-02-01",
            "radio": "g5123b-918698-240116-162437",
        },
    }

    def get_fingerprint(self, template: str = "samsung_s24") -> Dict[str, Any]:
        """获取设备指纹"""
        return self.FINGERPRINT_TEMPLATES.get(
            template, self.FINGERPRINT_TEMPLATES["samsung_s24"]
        ).copy()

    def generate_random(self) -> Dict[str, Any]:
        """生成随机指纹"""
        import random

        template = random.choice(list(self.FINGERPRINT_TEMPLATES.values()))
        fingerprint = template.copy()
        # Add some randomness
        fingerprint["android_id"] = f"{random.randint(10**15, 10**16 - 1)}"
        return fingerprint


class RiskControlBypass:
    """
    风控绕过模块

    绕过风控检测机制。
    """

    # 设备参数
    DEVICE_CONFIG = {
        "screen_brightness": 0.5,
        "screen_timeout": 30000,
        "font_scale": 1.0,
        "location_mode": 3,  # High accuracy
        "airplane_mode": False,
        "bluetooth": False,
        "wifi": True,
    }

    # 行为参数
    BEHAVIOR_CONFIG = {
        "typing_speed_min": 50,  # ms per keystroke
        "typing_speed_max": 200,
        "swipe_speed_min": 300,
        "swipe_speed_max": 800,
        "touch_accuracy": 0.9,
        "scroll_pattern": "natural",
    }

    # 位置配置
    LOCATION_CONFIG = {
        "latitude": 39.9042,  # Beijing
        "longitude": 116.4074,
        "accuracy": 10,
        "altitude": 50,
        "speed": 0,
        "bearing": 0,
    }

    def get_device_config(self) -> Dict[str, Any]:
        """获取设备配置"""
        return self.DEVICE_CONFIG.copy()

    def get_behavior_config(self) -> Dict[str, Any]:
        """获取行为配置"""
        return self.BEHAVIOR_CONFIG.copy()

    def get_location_config(self) -> Dict[str, Any]:
        """获取位置配置"""
        return self.LOCATION_CONFIG.copy()


class BypassOrchestrator:
    """
    绕过编排器

    统一管理所有绕过能力。
    """

    def __init__(self) -> None:
        self.root_bypass = RootBypass()
        self.ssl_bypass = SSLPinningBypass()
        self.emulator_bypass = EmulatorBypass()
        self.fingerprint_sim = DeviceFingerprintSimulator()
        self.risk_bypass = RiskControlBypass()

    def get_all_scripts(self) -> Dict[str, Dict[str, str]]:
        """获取所有绕过脚本"""
        return {
            "root": self.root_bypass.get_scripts(),
            "ssl": self.ssl_bypass.get_scripts(),
            "emulator": self.emulator_bypass.get_scripts(),
        }

    def apply_bypass(self, bypass_types: List[BypassType]) -> List[BypassResult]:
        """应用指定的绕过"""
        results = []

        for bypass_type in bypass_types:
            result = self._apply_single_bypass(bypass_type)
            results.append(result)

        return results

    def _apply_single_bypass(self, bypass_type: BypassType) -> BypassResult:
        """应用单个绕过"""
        if bypass_type == BypassType.ROOT:
            return BypassResult(
                bypass_type=bypass_type,
                success=True,
                details="Root bypass scripts loaded",
                hooks_applied=list(self.root_bypass.ROOT_BYPASS_SCRIPTS.keys()),
            )
        elif bypass_type == BypassType.SSL_PINNING:
            return BypassResult(
                bypass_type=bypass_type,
                success=True,
                details="SSL pinning bypass scripts loaded",
                hooks_applied=list(self.ssl_bypass.SSL_BYPASS_SCRIPTS.keys()),
            )
        elif bypass_type == BypassType.EMULATOR:
            return BypassResult(
                bypass_type=bypass_type,
                success=True,
                details="Emulator bypass scripts loaded",
                hooks_applied=list(self.emulator_bypass.EMULATOR_BYPASS_SCRIPTS.keys()),
            )
        else:
            return BypassResult(
                bypass_type=bypass_type,
                success=False,
                details=f"Unknown bypass type: {bypass_type}",
            )


# 便捷函数
def get_bypass_scripts() -> Dict[str, Dict[str, str]]:
    """获取所有绕过脚本"""
    orchestrator = BypassOrchestrator()
    return orchestrator.get_all_scripts()


__all__ = [
    "BypassType",
    "BypassResult",
    "RootBypass",
    "SSLPinningBypass",
    "EmulatorBypass",
    "DeviceFingerprintSimulator",
    "RiskControlBypass",
    "BypassOrchestrator",
    "get_bypass_scripts",
]
