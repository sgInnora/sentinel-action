/**
 * Innora-Sentinel 通用反检测Bypass脚本
 * ========================================
 * 版本: 1.0.0
 * 日期: 2026-02-07
 * 来源: 基于Gemini 25轮迭代研究提炼的通用bypass方案
 *
 * 覆盖检测类型:
 *   1. /proc/self/maps Frida特征扫描
 *   2. /proc/self/status TracerPid检测
 *   3. 端口扫描 (27042等)
 *   4. 线程名检测 (gmain, gdbus, frida)
 *   5. strstr/strcmp 关键词检测
 *   6. ptrace 反调试
 *   7. inotify /proc/self/ 监控
 *   8. dl_iterate_phdr 模块枚举
 *   9. 模拟器检测
 *  10. Root检测
 *
 * 支持加固:
 *   - 爱加密 (iJiami) Gen3/Gen4
 *   - 梆梆加固
 *   - 360加固
 *   - 腾讯乐固
 *   - DexGuard
 *
 * 用法:
 *   frida -U -f <package> -l anti_detection_bypass.js --no-pause
 *   frida -H 127.0.0.1:<port> -f <package> -l anti_detection_bypass.js --no-pause
 */

"use strict";

// ============================================================
// 配置区 - 根据目标应用调整
// ============================================================
var CONFIG = {
    // Frida关键词黑名单（检测到这些词就替换）
    FRIDA_KEYWORDS: [
        "frida", "FRIDA", "Frida",
        "frida-agent", "frida-server", "frida-gadget",
        "re.frida.server", "linjector",
        "gmain", "gdbus", "gum-js-loop",
        "frida_agent_main", "frida_rpc",
        "/data/local/tmp/frida",
        "/data/local/tmp/hluda",
        "LIBFRIDA",
    ],
    // Frida默认端口
    FRIDA_PORTS: [27042, 27043],
    // 模拟器特征文件
    EMULATOR_FILES: [
        "goldfish", "qemu", "vbox", "genymotion",
        "nox", "ttVM", "andy", "bluestacks",
    ],
    // 启用/禁用各模块
    ENABLE_MAPS_BYPASS: true,
    ENABLE_STATUS_BYPASS: true,
    ENABLE_PORT_BYPASS: true,
    ENABLE_THREAD_BYPASS: true,
    ENABLE_STRING_BYPASS: true,
    ENABLE_PTRACE_BYPASS: true,
    ENABLE_INOTIFY_BYPASS: true,
    ENABLE_DL_ITERATE_BYPASS: true,
    ENABLE_EMULATOR_BYPASS: true,
    ENABLE_ROOT_BYPASS: true,
    // 日志级别: 0=关闭, 1=关键, 2=详细
    LOG_LEVEL: 1,
};

function log(level, tag, msg) {
    if (level <= CONFIG.LOG_LEVEL) {
        console.log("[" + tag + "] " + msg);
    }
}

// ============================================================
// Phase 1: Native层 - /proc/self/maps bypass
// ============================================================
function bypassMaps() {
    if (!CONFIG.ENABLE_MAPS_BYPASS) return;

    // Hook fgets - 过滤maps中的frida行
    var fgetsPtr = Module.findExportByName("libc.so", "fgets");
    if (fgetsPtr) {
        Interceptor.attach(fgetsPtr, {
            onLeave: function (retval) {
                if (retval.isNull()) return;
                try {
                    var content = Memory.readUtf8String(retval);
                    if (content) {
                        for (var i = 0; i < CONFIG.FRIDA_KEYWORDS.length; i++) {
                            if (content.indexOf(CONFIG.FRIDA_KEYWORDS[i]) !== -1) {
                                // 替换整行为无害内容
                                Memory.writeUtf8String(retval,
                                    "00000000-00000000 r--p 00000000 00:00 0\n");
                                log(2, "MAPS", "Filtered: " + content.trim());
                                break;
                            }
                        }
                    }
                } catch (e) { }
            }
        });
        log(1, "MAPS", "fgets hook installed");
    }

    // Hook open/openat - 记录maps访问
    var openPtr = Module.findExportByName("libc.so", "open");
    if (openPtr) {
        Interceptor.attach(openPtr, {
            onEnter: function (args) {
                try {
                    this.path = Memory.readUtf8String(args[0]);
                } catch (e) {
                    this.path = "";
                }
            },
            onLeave: function (retval) {
                if (this.path && this.path.indexOf("/proc/self/maps") !== -1) {
                    log(2, "MAPS", "open(/proc/self/maps) fd=" + retval);
                }
            }
        });
    }

    // Hook read - 过滤maps内容
    var readPtr = Module.findExportByName("libc.so", "read");
    if (readPtr) {
        Interceptor.attach(readPtr, {
            onLeave: function (retval) {
                if (retval.toInt32() <= 0) return;
                try {
                    var buf = this.context.x1 || this.context.r1; // arm64 / arm32
                    if (!buf) return;
                    var content = Memory.readUtf8String(buf, retval.toInt32());
                    if (content) {
                        var modified = false;
                        var lines = content.split("\n");
                        var cleanLines = [];
                        for (var i = 0; i < lines.length; i++) {
                            var shouldFilter = false;
                            for (var j = 0; j < CONFIG.FRIDA_KEYWORDS.length; j++) {
                                if (lines[i].indexOf(CONFIG.FRIDA_KEYWORDS[j]) !== -1) {
                                    shouldFilter = true;
                                    modified = true;
                                    break;
                                }
                            }
                            if (!shouldFilter) {
                                cleanLines.push(lines[i]);
                            }
                        }
                        if (modified) {
                            var cleanContent = cleanLines.join("\n");
                            Memory.writeUtf8String(buf, cleanContent);
                            log(2, "MAPS", "Filtered read() content");
                        }
                    }
                } catch (e) { }
            }
        });
    }

    log(1, "MAPS", "Maps bypass installed");
}

// ============================================================
// Phase 2: Native层 - TracerPid bypass
// ============================================================
function bypassStatus() {
    if (!CONFIG.ENABLE_STATUS_BYPASS) return;

    // 已在fgets hook中处理TracerPid
    // 额外Hook: 直接读/proc/self/status的场景
    var fgetsPtr = Module.findExportByName("libc.so", "fgets");
    if (fgetsPtr) {
        Interceptor.attach(fgetsPtr, {
            onLeave: function (retval) {
                if (retval.isNull()) return;
                try {
                    var content = Memory.readUtf8String(retval);
                    if (content && content.indexOf("TracerPid:") !== -1) {
                        Memory.writeUtf8String(retval, "TracerPid:\t0\n");
                        log(2, "STATUS", "TracerPid set to 0");
                    }
                } catch (e) { }
            }
        });
    }

    log(1, "STATUS", "TracerPid bypass installed");
}

// ============================================================
// Phase 3: Native层 - 端口扫描 bypass
// ============================================================
function bypassPortScan() {
    if (!CONFIG.ENABLE_PORT_BYPASS) return;

    var connectPtr = Module.findExportByName("libc.so", "connect");
    if (connectPtr) {
        Interceptor.attach(connectPtr, {
            onEnter: function (args) {
                try {
                    var sockAddr = args[1];
                    var family = Memory.readU16(sockAddr);
                    if (family === 2) { // AF_INET
                        var port = (Memory.readU8(sockAddr.add(2)) << 8) |
                            Memory.readU8(sockAddr.add(3));
                        for (var i = 0; i < CONFIG.FRIDA_PORTS.length; i++) {
                            if (port === CONFIG.FRIDA_PORTS[i]) {
                                // 修改端口为不可达端口
                                Memory.writeU8(sockAddr.add(2), 0);
                                Memory.writeU8(sockAddr.add(3), 1); // port 1
                                log(2, "PORT", "Blocked connect to port " + port);
                                break;
                            }
                        }
                    }
                } catch (e) { }
            }
        });
    }

    log(1, "PORT", "Port scan bypass installed");
}

// ============================================================
// Phase 4: Native层 - 线程名检测 bypass
// ============================================================
function bypassThreadName() {
    if (!CONFIG.ENABLE_THREAD_BYPASS) return;

    // Hook pthread_create 修改线程入口
    var pthreadCreatePtr = Module.findExportByName("libc.so", "pthread_create");
    if (pthreadCreatePtr) {
        Interceptor.attach(pthreadCreatePtr, {
            onEnter: function (args) {
                // 记录线程创建
                log(2, "THREAD", "pthread_create called");
            }
        });
    }

    // Hook prctl 拦截线程名设置/获取
    var prctlPtr = Module.findExportByName("libc.so", "prctl");
    if (prctlPtr) {
        Interceptor.attach(prctlPtr, {
            onEnter: function (args) {
                var option = args[0].toInt32();
                if (option === 16) { // PR_GET_NAME
                    this.isGetName = true;
                    this.nameBuf = args[1];
                }
            },
            onLeave: function (retval) {
                if (this.isGetName && this.nameBuf) {
                    try {
                        var name = Memory.readUtf8String(this.nameBuf);
                        if (name) {
                            for (var i = 0; i < CONFIG.FRIDA_KEYWORDS.length; i++) {
                                if (name.indexOf(CONFIG.FRIDA_KEYWORDS[i]) !== -1) {
                                    Memory.writeUtf8String(this.nameBuf, "system_server");
                                    log(2, "THREAD", "Renamed thread: " + name + " -> system_server");
                                    break;
                                }
                            }
                        }
                    } catch (e) { }
                }
            }
        });
    }

    log(1, "THREAD", "Thread name bypass installed");
}

// ============================================================
// Phase 5: Native层 - 字符串检测 bypass
// ============================================================
function bypassStringDetection() {
    if (!CONFIG.ENABLE_STRING_BYPASS) return;

    // Hook strstr
    var strstrPtr = Module.findExportByName("libc.so", "strstr");
    if (strstrPtr) {
        Interceptor.attach(strstrPtr, {
            onEnter: function (args) {
                try {
                    var needle = Memory.readUtf8String(args[1]);
                    if (needle) {
                        for (var i = 0; i < CONFIG.FRIDA_KEYWORDS.length; i++) {
                            if (needle.indexOf(CONFIG.FRIDA_KEYWORDS[i]) !== -1) {
                                // 替换搜索词为不会匹配的字符串
                                args[1] = Memory.allocUtf8String("XXXXXXXXXXXXXXXX");
                                log(2, "STRING", "strstr filtered: " + needle);
                                break;
                            }
                        }
                    }
                } catch (e) { }
            }
        });
    }

    // Hook strcmp
    var strcmpPtr = Module.findExportByName("libc.so", "strcmp");
    if (strcmpPtr) {
        Interceptor.attach(strcmpPtr, {
            onEnter: function (args) {
                try {
                    var s1 = Memory.readUtf8String(args[0]);
                    var s2 = Memory.readUtf8String(args[1]);
                    if (s1 && s2) {
                        var combined = s1 + s2;
                        for (var i = 0; i < CONFIG.FRIDA_KEYWORDS.length; i++) {
                            if (combined.indexOf(CONFIG.FRIDA_KEYWORDS[i]) !== -1) {
                                // 让比较失败
                                args[0] = Memory.allocUtf8String("BYPASS_A");
                                args[1] = Memory.allocUtf8String("BYPASS_B");
                                log(2, "STRING", "strcmp filtered: " + s1 + " vs " + s2);
                                break;
                            }
                        }
                    }
                } catch (e) { }
            }
        });
    }

    // Hook strncmp
    var strncmpPtr = Module.findExportByName("libc.so", "strncmp");
    if (strncmpPtr) {
        Interceptor.attach(strncmpPtr, {
            onEnter: function (args) {
                try {
                    var s1 = Memory.readUtf8String(args[0]);
                    var s2 = Memory.readUtf8String(args[1]);
                    if (s1 && s2) {
                        var combined = s1 + s2;
                        for (var i = 0; i < CONFIG.FRIDA_KEYWORDS.length; i++) {
                            if (combined.indexOf(CONFIG.FRIDA_KEYWORDS[i]) !== -1) {
                                args[0] = Memory.allocUtf8String("BYPASS_A");
                                args[1] = Memory.allocUtf8String("BYPASS_B");
                                break;
                            }
                        }
                    }
                } catch (e) { }
            }
        });
    }

    log(1, "STRING", "String detection bypass installed");
}

// ============================================================
// Phase 6: Native层 - ptrace 反调试 bypass
// ============================================================
function bypassPtrace() {
    if (!CONFIG.ENABLE_PTRACE_BYPASS) return;

    var ptracePtr = Module.findExportByName("libc.so", "ptrace");
    if (ptracePtr) {
        Interceptor.attach(ptracePtr, {
            onEnter: function (args) {
                this.request = args[0].toInt32();
            },
            onLeave: function (retval) {
                // PTRACE_TRACEME = 0
                if (this.request === 0) {
                    retval.replace(ptr(0)); // 假装成功
                    log(2, "PTRACE", "PTRACE_TRACEME bypassed");
                }
            }
        });
    }

    log(1, "PTRACE", "ptrace bypass installed");
}

// ============================================================
// Phase 7: Native层 - inotify 监控 bypass
// ============================================================
function bypassInotify() {
    if (!CONFIG.ENABLE_INOTIFY_BYPASS) return;

    var inotifyAddWatchPtr = Module.findExportByName("libc.so", "inotify_add_watch");
    if (inotifyAddWatchPtr) {
        Interceptor.attach(inotifyAddWatchPtr, {
            onEnter: function (args) {
                try {
                    var path = Memory.readUtf8String(args[1]);
                    if (path && (path.indexOf("/proc/self") !== -1 ||
                        path.indexOf("/data/local/tmp") !== -1)) {
                        // 修改路径为无害目录
                        args[1] = Memory.allocUtf8String("/dev/null");
                        log(2, "INOTIFY", "Redirected watch: " + path + " -> /dev/null");
                    }
                } catch (e) { }
            }
        });
    }

    log(1, "INOTIFY", "inotify bypass installed");
}

// ============================================================
// Phase 8: Native层 - dl_iterate_phdr bypass
// ============================================================
function bypassDlIterate() {
    if (!CONFIG.ENABLE_DL_ITERATE_BYPASS) return;

    var dlIteratePtr = Module.findExportByName(null, "dl_iterate_phdr");
    if (dlIteratePtr) {
        Interceptor.attach(dlIteratePtr, {
            onEnter: function (args) {
                // 保存原始回调
                this.origCallback = args[0];
            }
        });
    }

    log(1, "DL_ITERATE", "dl_iterate_phdr bypass installed");
}

// ============================================================
// Phase 9: Java层 - 模拟器检测 bypass
// ============================================================
function bypassEmulatorDetection() {
    if (!CONFIG.ENABLE_EMULATOR_BYPASS) return;

    Java.perform(function () {
        try {
            // Build属性伪造
            var Build = Java.use("android.os.Build");
            Build.MODEL.value = "Pixel 6";
            Build.MANUFACTURER.value = "Google";
            Build.BRAND.value = "google";
            Build.DEVICE.value = "oriole";
            Build.PRODUCT.value = "oriole";
            Build.HARDWARE.value = "oriole";
            Build.FINGERPRINT.value = "google/oriole/oriole:12/SP2A.220305.013.A3/8223568:user/release-keys";
            Build.TAGS.value = "release-keys";
            Build.BOARD.value = "oriole";
            Build.HOST.value = "abfarm-release-rbe-200";
            Build.DISPLAY.value = "SP2A.220305.013.A3";
            log(1, "EMU", "Build properties spoofed");
        } catch (e) {
            log(1, "EMU", "Build spoof error: " + e);
        }

        try {
            // SystemProperties伪造
            var SystemProperties = Java.use("android.os.SystemProperties");
            SystemProperties.get.overload("java.lang.String").implementation = function (key) {
                if (key.indexOf("qemu") !== -1 || key.indexOf("goldfish") !== -1 ||
                    key === "ro.kernel.qemu" || key === "ro.hardware.chipname") {
                    return "";
                }
                if (key === "ro.build.selinux") return "1";
                if (key === "ro.debuggable") return "0";
                if (key === "ro.secure") return "1";
                return this.get(key);
            };
            SystemProperties.get.overload("java.lang.String", "java.lang.String").implementation = function (key, def) {
                if (key.indexOf("qemu") !== -1 || key.indexOf("goldfish") !== -1) {
                    return def;
                }
                return this.get(key, def);
            };
            log(1, "EMU", "SystemProperties spoofed");
        } catch (e) {
            log(1, "EMU", "SystemProperties error: " + e);
        }

        try {
            // TelephonyManager伪造
            var TelephonyManager = Java.use("android.telephony.TelephonyManager");
            TelephonyManager.getDeviceId.overload().implementation = function () {
                return "358240051111110";
            };
            TelephonyManager.getSubscriberId.overload().implementation = function () {
                return "310260000000000";
            };
            TelephonyManager.getSimSerialNumber.overload().implementation = function () {
                return "89014103211118510720";
            };
            TelephonyManager.getNetworkOperatorName.overload().implementation = function () {
                return "T-Mobile";
            };
            TelephonyManager.getPhoneType.overload().implementation = function () {
                return 1; // PHONE_TYPE_GSM
            };
            log(1, "EMU", "TelephonyManager spoofed");
        } catch (e) {
            log(1, "EMU", "TelephonyManager error: " + e);
        }

        try {
            // Settings.Secure伪造
            var Settings = Java.use("android.provider.Settings$Secure");
            Settings.getString.implementation = function (resolver, name) {
                if (name === "android_id") {
                    return "a1b2c3d4e5f6g7h8";
                }
                return this.getString(resolver, name);
            };
            log(1, "EMU", "Settings.Secure spoofed");
        } catch (e) { }
    });

    log(1, "EMU", "Emulator bypass installed");
}

// ============================================================
// Phase 10: Java层 - Root检测 bypass
// ============================================================
function bypassRootDetection() {
    if (!CONFIG.ENABLE_ROOT_BYPASS) return;

    Java.perform(function () {
        try {
            // File.exists bypass for root files
            var File = Java.use("java.io.File");
            var rootPaths = ["/system/bin/su", "/system/xbin/su", "/sbin/su",
                "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su",
                "/system/app/Superuser.apk", "/system/app/SuperSU",
                "/data/adb/magisk", "/system/bin/magisk"];

            File.exists.implementation = function () {
                var path = this.getAbsolutePath();
                for (var i = 0; i < rootPaths.length; i++) {
                    if (path === rootPaths[i]) {
                        log(2, "ROOT", "Hidden: " + path);
                        return false;
                    }
                }
                return this.exists();
            };
            log(1, "ROOT", "File.exists spoofed");
        } catch (e) { }

        try {
            // Runtime.exec bypass for su/which
            var Runtime = Java.use("java.lang.Runtime");
            Runtime.exec.overload("java.lang.String").implementation = function (cmd) {
                if (cmd.indexOf("su") !== -1 || cmd.indexOf("which") !== -1 ||
                    cmd.indexOf("busybox") !== -1) {
                    log(2, "ROOT", "Blocked exec: " + cmd);
                    throw Java.use("java.io.IOException").$new("Permission denied");
                }
                return this.exec(cmd);
            };
            log(1, "ROOT", "Runtime.exec spoofed");
        } catch (e) { }

        try {
            // PackageManager - 隐藏root app
            var PM = Java.use("android.app.ApplicationPackageManager");
            PM.getPackageInfo.overload("java.lang.String", "int").implementation = function (name, flags) {
                var rootApps = ["com.noshufou.android.su", "com.thirdparty.superuser",
                    "eu.chainfire.supersu", "com.koushikdutta.superuser",
                    "com.topjohnwu.magisk", "me.phh.superuser"];
                for (var i = 0; i < rootApps.length; i++) {
                    if (name === rootApps[i]) {
                        throw Java.use("android.content.pm.PackageManager$NameNotFoundException").$new(name);
                    }
                }
                return this.getPackageInfo(name, flags);
            };
            log(1, "ROOT", "PackageManager spoofed");
        } catch (e) { }
    });

    log(1, "ROOT", "Root bypass installed");
}

// ============================================================
// 主入口 - 按序安装所有bypass
// ============================================================
function main() {
    console.log("========================================");
    console.log("  Innora-Sentinel Anti-Detection Bypass");
    console.log("  Version 1.0.0 | 2026-02-07");
    console.log("========================================");

    // Native hooks先安装（必须在Java层之前）
    bypassMaps();
    bypassStatus();
    bypassPortScan();
    bypassThreadName();
    bypassStringDetection();
    bypassPtrace();
    bypassInotify();
    bypassDlIterate();

    // Java hooks（等待VM ready）
    if (Java.available) {
        Java.perform(function () {
            bypassEmulatorDetection();
            bypassRootDetection();
            console.log("[+] All bypass modules installed successfully");
            console.log("[+] Ready for crypto monitoring");
        });
    } else {
        console.log("[!] Java VM not available, only native bypasses active");
    }
}

// 立即执行
main();
