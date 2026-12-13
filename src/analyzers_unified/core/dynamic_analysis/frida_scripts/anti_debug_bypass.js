/*
 * 反调试绕过脚本
 * ==============
 *
 * 自动识别和绕过各种反调试保护机制
 * 支持Java层和Native层的反调试检测
 */

// 反调试统计
const antiDebugStats = {
    detections: [],
    bypassedMethods: [],
    detectionTypes: new Set(),
    totalDetections: 0,
    totalBypasses: 0
};

// 记录检测
function logDetection(type, method, details) {
    const detection = {
        type: type,
        method: method,
        details: details,
        timestamp: new Date().toISOString()
    };

    antiDebugStats.detections.push(detection);
    antiDebugStats.detectionTypes.add(type);
    antiDebugStats.totalDetections++;

    send({
        type: 'anti_debug_detection',
        data: detection
    });

    console.log('[!] Anti-debug detection: ' + type + ' - ' + method);
}

// 记录绕过
function logBypass(method, success) {
    if (success) {
        antiDebugStats.bypassedMethods.push(method);
        antiDebugStats.totalBypasses++;
    }

    send({
        type: 'anti_debug_bypass',
        data: {
            method: method,
            success: success,
            timestamp: new Date().toISOString()
        }
    });
}

// Java层调试检测Hook
function hookJavaDebugDetection() {
    try {
        // Debug.isDebuggerConnected()
        const Debug = Java.use('android.os.Debug');

        Debug.isDebuggerConnected.implementation = function() {
            logDetection('Java', 'Debug.isDebuggerConnected', {});
            logBypass('Debug.isDebuggerConnected', true);
            return false;
        };

        // Debug.waitingForDebugger()
        Debug.waitingForDebugger.implementation = function() {
            logDetection('Java', 'Debug.waitingForDebugger', {});
            logBypass('Debug.waitingForDebugger', true);
            return false;
        };

        // ApplicationInfo flags检测
        const ApplicationInfo = Java.use('android.content.pm.ApplicationInfo');
        const Context = Java.use('android.content.Context');

        // Hook getApplicationInfo来修改flags
        Java.use('android.app.ContextImpl').getApplicationInfo.implementation = function() {
            const appInfo = this.getApplicationInfo();
            const originalFlags = appInfo.flags;

            // 移除FLAG_DEBUGGABLE (0x2)
            if ((appInfo.flags & 0x2) !== 0) {
                logDetection('Java', 'ApplicationInfo.FLAG_DEBUGGABLE', {
                    originalFlags: originalFlags
                });
                appInfo.flags &= ~0x2;
                logBypass('ApplicationInfo.FLAG_DEBUGGABLE', true);
            }

            return appInfo;
        };

        // System.getProperty检测
        const System = Java.use('java.lang.System');

        System.getProperty.overload('java.lang.String').implementation = function(key) {
            const value = this.getProperty(key);

            // 检测调试相关属性
            if (key === 'ro.debuggable') {
                logDetection('Java', 'System.getProperty', {
                    key: key,
                    originalValue: value
                });
                logBypass('System.getProperty', true);
                return '0';
            }

            return value;
        };

        console.log('[+] Java debug detection hooks installed');

    } catch (e) {
        console.log('[-] Java debug detection hook error: ' + e);
    }
}

// 时间检测Hook
function hookTimingDetection() {
    try {
        // System.currentTimeMillis()
        const System = Java.use('java.lang.System');
        let lastTime = 0;
        let timeOffset = 0;

        System.currentTimeMillis.implementation = function() {
            const realTime = this.currentTimeMillis();

            // 检测是否有异常的时间跳跃（可能是时间检测）
            if (lastTime > 0 && (realTime - lastTime) > 10000) {
                logDetection('Timing', 'System.currentTimeMillis', {
                    jump: realTime - lastTime
                });

                // 平滑时间流逝
                timeOffset += 100;
                const smoothedTime = lastTime + timeOffset;
                lastTime = smoothedTime;

                logBypass('System.currentTimeMillis', true);
                return smoothedTime;
            }

            lastTime = realTime;
            return realTime;
        };

        // System.nanoTime()
        let lastNanoTime = 0;
        let nanoTimeOffset = 0;

        System.nanoTime.implementation = function() {
            const realNanoTime = this.nanoTime();

            if (lastNanoTime > 0 && (realNanoTime - lastNanoTime) > 10000000000) { // 10秒
                logDetection('Timing', 'System.nanoTime', {
                    jump: realNanoTime - lastNanoTime
                });

                // 平滑时间流逝
                nanoTimeOffset += 100000000; // 100ms
                const smoothedTime = lastNanoTime + nanoTimeOffset;
                lastNanoTime = smoothedTime;

                logBypass('System.nanoTime', true);
                return smoothedTime;
            }

            lastNanoTime = realNanoTime;
            return realNanoTime;
        };

        console.log('[+] Timing detection hooks installed');

    } catch (e) {
        console.log('[-] Timing detection hook error: ' + e);
    }
}

// TracerPid检测Hook
function hookTracerPidDetection() {
    try {
        const FileInputStream = Java.use('java.io.FileInputStream');
        const BufferedReader = Java.use('java.io.BufferedReader');
        const InputStreamReader = Java.use('java.io.InputStreamReader');

        // Hook读取/proc/self/status
        BufferedReader.readLine.implementation = function() {
            const line = this.readLine();

            if (line && line.startsWith('TracerPid:')) {
                const tracerPid = parseInt(line.split(':')[1].trim());

                if (tracerPid > 0) {
                    logDetection('Native', 'TracerPid', {
                        pid: tracerPid
                    });
                    logBypass('TracerPid', true);
                    return 'TracerPid:\t0';
                }
            }

            return line;
        };

        console.log('[+] TracerPid detection hook installed');

    } catch (e) {
        console.log('[-] TracerPid detection hook error: ' + e);
    }
}

// 进程和线程检测Hook
function hookProcessDetection() {
    try {
        const ActivityManager = Java.use('android.app.ActivityManager');
        const Process = Java.use('android.os.Process');

        // Hook getRunningAppProcesses - 隐藏调试相关进程
        ActivityManager.getRunningAppProcesses.implementation = function() {
            const processes = this.getRunningAppProcesses();
            if (!processes) return processes;

            const filtered = Java.use('java.util.ArrayList').$new();
            const debugProcesses = ['gdb', 'gdbserver', 'android_server', 'android_server64', 'adbd'];

            for (let i = 0; i < processes.size(); i++) {
                const processInfo = processes.get(i);
                const processName = processInfo.processName;

                let isDebugProcess = false;
                for (let debugProc of debugProcesses) {
                    if (processName.includes(debugProc)) {
                        isDebugProcess = true;
                        logDetection('Process', 'getRunningAppProcesses', {
                            hiddenProcess: processName
                        });
                        break;
                    }
                }

                if (!isDebugProcess) {
                    filtered.add(processInfo);
                }
            }

            if (filtered.size() < processes.size()) {
                logBypass('getRunningAppProcesses', true);
            }

            return filtered;
        };

        console.log('[+] Process detection hooks installed');

    } catch (e) {
        console.log('[-] Process detection hook error: ' + e);
    }
}

// Native层反调试Hook
function hookNativeAntiDebug() {
    try {
        // ptrace
        const ptrace = Module.findExportByName(null, 'ptrace');
        if (ptrace) {
            Interceptor.attach(ptrace, {
                onEnter: function(args) {
                    const request = args[0].toInt32();

                    // PTRACE_TRACEME = 0
                    if (request === 0) {
                        logDetection('Native', 'ptrace', {
                            request: 'PTRACE_TRACEME'
                        });
                        this.shouldBlock = true;
                    }
                },
                onLeave: function(retval) {
                    if (this.shouldBlock) {
                        // 返回0表示成功
                        retval.replace(ptr(0));
                        logBypass('ptrace', true);
                    }
                }
            });

            console.log('[+] ptrace hook installed');
        }

        // 检测/proc/self/status的native访问
        const open = Module.findExportByName(null, 'open');
        if (open) {
            Interceptor.attach(open, {
                onEnter: function(args) {
                    const path = args[0].readCString();
                    if (path && path.includes('/proc/self/status')) {
                        this.isStatusFile = true;
                        logDetection('Native', 'open', {
                            path: path
                        });
                    }
                }
            });
        }

        // fgets - 用于读取TracerPid行
        const fgets = Module.findExportByName(null, 'fgets');
        if (fgets) {
            Interceptor.attach(fgets, {
                onEnter: function(args) {
                    this.buffer = args[0];
                },
                onLeave: function(retval) {
                    if (retval.toInt32() !== 0) {
                        try {
                            const line = this.buffer.readCString();
                            if (line && line.includes('TracerPid:')) {
                                const tracerPid = parseInt(line.split(':')[1].trim());
                                if (tracerPid > 0) {
                                    // 修改为TracerPid: 0
                                    this.buffer.writeUtf8String('TracerPid:\t0\n');
                                    logBypass('native.TracerPid', true);
                                }
                            }
                        } catch (e) {
                            // Ignore errors
                        }
                    }
                }
            });
        }

        // signal - 用于检测SIGTRAP
        const signal = Module.findExportByName(null, 'signal');
        if (signal) {
            Interceptor.attach(signal, {
                onEnter: function(args) {
                    const sig = args[0].toInt32();
                    // SIGTRAP = 5
                    if (sig === 5) {
                        logDetection('Native', 'signal', {
                            signal: 'SIGTRAP'
                        });
                        // 将SIGTRAP处理设置为忽略
                        args[1] = ptr(1); // SIG_IGN
                        logBypass('signal.SIGTRAP', true);
                    }
                }
            });
        }

        // pthread_create - 检测反调试线程
        const pthread_create = Module.findExportByName(null, 'pthread_create');
        if (pthread_create) {
            Interceptor.attach(pthread_create, {
                onEnter: function(args) {
                    const func = args[2];

                    // 检查函数地址是否在已知的反调试模块中
                    const funcModule = Process.findModuleByAddress(func);
                    if (funcModule) {
                        const moduleName = funcModule.name;
                        if (moduleName.includes('antidebug') ||
                            moduleName.includes('protection') ||
                            moduleName.includes('detect')) {
                            logDetection('Native', 'pthread_create', {
                                module: moduleName
                            });

                            // 替换为空函数
                            const emptyFunc = new NativeCallback(function() {
                                return ptr(0);
                            }, 'pointer', ['pointer']);

                            args[2] = emptyFunc;
                            logBypass('pthread_create', true);
                        }
                    }
                }
            });
        }

        console.log('[+] Native anti-debug hooks installed');

    } catch (e) {
        console.log('[-] Native anti-debug hook error: ' + e);
    }
}

// 断点检测Hook
function hookBreakpointDetection() {
    try {
        // 软件断点检测 (0xCC)
        const regions = Process.enumerateRanges('r-x');

        // Hook mprotect来防止代码段被设置为可写（用于自修改代码检测断点）
        const mprotect = Module.findExportByName(null, 'mprotect');
        if (mprotect) {
            Interceptor.attach(mprotect, {
                onEnter: function(args) {
                    const addr = args[0];
                    const size = args[1].toInt32();
                    const prot = args[2].toInt32();

                    // 检查是否尝试修改代码段权限
                    for (let region of regions) {
                        if (addr >= region.base && addr < region.base.add(region.size)) {
                            if (prot & 0x2) { // PROT_WRITE
                                logDetection('Native', 'mprotect', {
                                    address: addr,
                                    protection: prot
                                });

                                // 阻止添加写权限
                                args[2] = ptr(prot & ~0x2);
                                logBypass('mprotect', true);
                            }
                            break;
                        }
                    }
                }
            });
        }

        console.log('[+] Breakpoint detection hooks installed');

    } catch (e) {
        console.log('[-] Breakpoint detection hook error: ' + e);
    }
}

// 模拟器检测Hook（也常用作反调试）
function hookEmulatorDetection() {
    try {
        const Build = Java.use('android.os.Build');
        const SystemProperties = Java.use('android.os.SystemProperties');

        // 修改Build属性
        Build.BRAND.value = 'samsung';
        Build.DEVICE.value = 'heroqltechn';
        Build.FINGERPRINT.value = 'samsung/heroqltechn/heroqltechn:7.0/NRD90M/G9350ZCU2BQC1:user/release-keys';
        Build.HARDWARE.value = 'qcom';
        Build.MANUFACTURER.value = 'samsung';
        Build.MODEL.value = 'SM-G9350';
        Build.PRODUCT.value = 'heroqltechn';

        // Hook SystemProperties.get
        SystemProperties.get.overload('java.lang.String').implementation = function(key) {
            const value = this.get(key);

            // 检测模拟器相关属性
            const emulatorProps = {
                'ro.kernel.qemu': '0',
                'ro.kernel.qemu.gles': '0',
                'ro.product.device': 'heroqltechn',
                'ro.product.model': 'SM-G9350',
                'ro.product.name': 'heroqltechn',
                'ro.build.characteristics': 'default',
                'ro.hardware': 'qcom'
            };

            if (emulatorProps.hasOwnProperty(key)) {
                logDetection('Emulator', 'SystemProperties.get', {
                    key: key,
                    originalValue: value
                });
                logBypass('SystemProperties.get.' + key, true);
                return emulatorProps[key];
            }

            return value;
        };

        console.log('[+] Emulator detection hooks installed');

    } catch (e) {
        console.log('[-] Emulator detection hook error: ' + e);
    }
}

// 完整性检测Hook
function hookIntegrityChecks() {
    try {
        // Hook签名验证
        const Signature = Java.use('android.content.pm.Signature');
        const PackageManager = Java.use('android.content.pm.PackageManager');

        // 保存原始签名
        let originalSignature = null;

        // Hook PackageInfo.signatures
        const PackageInfo = Java.use('android.content.pm.PackageInfo');
        const signaturesField = PackageInfo.class.getDeclaredField('signatures');
        signaturesField.setAccessible(true);

        // 拦截签名验证
        Java.use('android.app.ApplicationPackageManager').getPackageInfo.overload('java.lang.String', 'int').implementation = function(packageName, flags) {
            const packageInfo = this.getPackageInfo(packageName, flags);

            // 检查是否请求签名信息
            if ((flags & 0x40) !== 0) { // GET_SIGNATURES
                if (!originalSignature && packageInfo.signatures) {
                    // 保存原始签名
                    originalSignature = packageInfo.signatures;
                }

                // 检测是否在验证当前应用
                const currentPackage = Java.use('android.app.ActivityThread').currentApplication().getApplicationContext().getPackageName();
                if (packageName === currentPackage && originalSignature) {
                    logDetection('Integrity', 'getPackageInfo.signatures', {
                        package: packageName
                    });

                    // 返回原始签名
                    packageInfo.signatures = originalSignature;
                    logBypass('getPackageInfo.signatures', true);
                }
            }

            return packageInfo;
        };

        // Hook CRC/Hash检测
        const MessageDigest = Java.use('java.security.MessageDigest');
        const File = Java.use('java.io.File');

        // 检测对APK文件的Hash计算
        MessageDigest.digest.overload('[B').implementation = function(input) {
            // 检查是否在计算APK文件的hash
            const stackTrace = Java.use("android.util.Log").getStackTraceString(
                Java.use("java.lang.Exception").$new()
            );

            if (stackTrace.includes('integrity') ||
                stackTrace.includes('checksum') ||
                stackTrace.includes('verify')) {
                logDetection('Integrity', 'MessageDigest.digest', {});

                // 返回一个固定的hash值
                const fakeHash = Java.array('byte', [
                    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
                ]);

                logBypass('MessageDigest.digest', true);
                return fakeHash;
            }

            return this.digest(input);
        };

        console.log('[+] Integrity check hooks installed');

    } catch (e) {
        console.log('[-] Integrity check hook error: ' + e);
    }
}

// RPC导出函数
rpc.exports = {
    // 获取统计信息
    getStats: function() {
        return {
            totalDetections: antiDebugStats.totalDetections,
            totalBypasses: antiDebugStats.totalBypasses,
            detectionTypes: [...antiDebugStats.detectionTypes],
            bypassedMethods: [...new Set(antiDebugStats.bypassedMethods)],
            successRate: antiDebugStats.totalDetections > 0 ?
                (antiDebugStats.totalBypasses / antiDebugStats.totalDetections * 100).toFixed(2) + '%' :
                'N/A'
        };
    },

    // 获取详细检测日志
    getDetectionLogs: function() {
        return antiDebugStats.detections;
    },

    // 清空统计
    clearStats: function() {
        antiDebugStats.detections = [];
        antiDebugStats.bypassedMethods = [];
        antiDebugStats.detectionTypes.clear();
        antiDebugStats.totalDetections = 0;
        antiDebugStats.totalBypasses = 0;
        return { success: true };
    },

    // 启用/禁用特定的绕过
    toggleBypass: function(bypassType, enabled) {
        // 这里可以实现动态启用/禁用特定的Hook
        return {
            success: true,
            message: `Bypass ${bypassType} ${enabled ? 'enabled' : 'disabled'}`
        };
    }
};

// 主函数
Java.perform(function() {
    console.log('[+] Anti-Debug Bypass starting...');

    // 安装所有Hook
    hookJavaDebugDetection();
    hookTimingDetection();
    hookTracerPidDetection();
    hookProcessDetection();
    hookEmulatorDetection();
    hookIntegrityChecks();

    // Native hooks需要在Java.perform外执行
    setTimeout(function() {
        hookNativeAntiDebug();
        hookBreakpointDetection();
    }, 100);

    console.log('[+] Anti-Debug Bypass initialized successfully');

    // 发送初始化完成消息
    send({
        type: 'anti_debug_ready',
        data: {
            timestamp: new Date().toISOString(),
            hooksInstalled: true
        }
    });
});
