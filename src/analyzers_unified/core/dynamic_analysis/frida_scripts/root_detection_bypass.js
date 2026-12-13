/*
 * Root检测绕过脚本
 * ================
 *
 * 自动识别和绕过各种Root检测机制
 * 支持常见的Root检测方法和商业保护方案
 */

// Root检测统计
const rootDetectionStats = {
    detections: [],
    bypassedMethods: [],
    detectionLibraries: new Set(),
    totalDetections: 0,
    totalBypasses: 0
};

// 常见的Root相关文件和路径
const ROOT_INDICATORS = {
    binaries: [
        '/system/bin/su',
        '/system/xbin/su',
        '/sbin/su',
        '/system/su',
        '/system/bin/.ext/.su',
        '/system/usr/we-need-root/su-backup',
        '/system/xbin/mu',
        '/system/bin/magisk',
        '/data/adb/magisk',
        '/sbin/magisk',
        '/dev/magisk',
        '/system/xbin/daemonsu',
        '/system/bin/daemonsu',
        '/system/app/Superuser.apk',
        '/system/app/SuperSU.apk',
        '/system/app/Superuser',
        '/system/app/SuperSU',
        '/data/local/bin/su',
        '/data/local/xbin/su',
        '/data/local/su',
        '/system/bin/busybox',
        '/system/xbin/busybox',
        '/sbin/busybox'
    ],

    packages: [
        'com.topjohnwu.magisk',
        'com.koushikdutta.superuser',
        'com.noshufou.android.su',
        'com.noshufou.android.su.elite',
        'eu.chainfire.supersu',
        'com.thirdparty.superuser',
        'com.yellowes.su',
        'com.koushikdutta.rommanager',
        'com.koushikdutta.rommanager.license',
        'com.dimonvideo.luckypatcher',
        'com.chelpus.lackypatch',
        'com.ramdroid.appquarantine',
        'com.ramdroid.appquarantinepro',
        'com.devadvance.rootcloak',
        'com.devadvance.rootcloakplus',
        'de.robv.android.xposed.installer',
        'com.saurik.substrate',
        'com.zachspong.temprootremovejb',
        'com.amphoras.hidemyroot',
        'com.amphoras.hidemyrootadfree',
        'com.formyhm.hiderootPremium',
        'com.formyhm.hideroot'
    ],

    properties: [
        'ro.debuggable',
        'ro.secure',
        'ro.build.selinux',
        'ro.build.tags',
        'service.adb.root'
    ],

    mountPaths: [
        '/system',
        '/system/bin',
        '/system/xbin',
        '/vendor/bin',
        '/sbin',
        '/etc'
    ]
};

// 记录检测
function logDetection(method, details) {
    const detection = {
        method: method,
        details: details,
        timestamp: new Date().toISOString(),
        stackTrace: Java.use("android.util.Log").getStackTraceString(
            Java.use("java.lang.Exception").$new()
        )
    };

    rootDetectionStats.detections.push(detection);
    rootDetectionStats.totalDetections++;

    send({
        type: 'root_detection',
        data: detection
    });
}

// 记录绕过
function logBypass(method, success) {
    if (success) {
        rootDetectionStats.bypassedMethods.push(method);
        rootDetectionStats.totalBypasses++;
    }

    send({
        type: 'root_bypass',
        data: {
            method: method,
            success: success,
            timestamp: new Date().toISOString()
        }
    });
}

// File相关的Hook
function hookFileDetection() {
    try {
        const File = Java.use('java.io.File');
        const Runtime = Java.use('java.lang.Runtime');
        const ProcessBuilder = Java.use('java.lang.ProcessBuilder');

        // File.exists()
        File.exists.implementation = function() {
            const path = this.getAbsolutePath();

            // 检查是否是Root相关文件
            for (let indicator of ROOT_INDICATORS.binaries) {
                if (path.includes(indicator)) {
                    logDetection('File.exists', { path: path });
                    logBypass('File.exists', true);
                    return false;
                }
            }

            return this.exists();
        };

        // File.canRead()
        File.canRead.implementation = function() {
            const path = this.getAbsolutePath();

            for (let indicator of ROOT_INDICATORS.binaries) {
                if (path.includes(indicator)) {
                    logDetection('File.canRead', { path: path });
                    logBypass('File.canRead', true);
                    return false;
                }
            }

            return this.canRead();
        };

        // File.canWrite()
        File.canWrite.implementation = function() {
            const path = this.getAbsolutePath();

            // 检查是否尝试写入系统目录
            for (let mount of ROOT_INDICATORS.mountPaths) {
                if (path.startsWith(mount)) {
                    logDetection('File.canWrite', { path: path });
                    logBypass('File.canWrite', true);
                    return false;
                }
            }

            return this.canWrite();
        };

        // File.canExecute()
        File.canExecute.implementation = function() {
            const path = this.getAbsolutePath();

            for (let indicator of ROOT_INDICATORS.binaries) {
                if (path.includes(indicator)) {
                    logDetection('File.canExecute', { path: path });
                    logBypass('File.canExecute', true);
                    return false;
                }
            }

            return this.canExecute();
        };

        // File.length() - 有些检测会检查su文件的大小
        File.length.implementation = function() {
            const path = this.getAbsolutePath();

            for (let indicator of ROOT_INDICATORS.binaries) {
                if (path.includes(indicator)) {
                    logDetection('File.length', { path: path });
                    logBypass('File.length', true);
                    return 0;
                }
            }

            return this.length();
        };

        // File.listFiles() - 防止列出可疑目录
        File.listFiles.overload().implementation = function() {
            const path = this.getAbsolutePath();
            const files = this.listFiles();

            if (!files) return files;

            // 过滤掉Root相关文件
            const filtered = [];
            for (let i = 0; i < files.length; i++) {
                const file = files[i];
                const filePath = file.getAbsolutePath();
                let isRootFile = false;

                for (let indicator of ROOT_INDICATORS.binaries) {
                    if (filePath.includes(indicator)) {
                        isRootFile = true;
                        logDetection('File.listFiles', {
                            directory: path,
                            hiddenFile: filePath
                        });
                        break;
                    }
                }

                if (!isRootFile) {
                    filtered.push(file);
                }
            }

            if (filtered.length < files.length) {
                logBypass('File.listFiles', true);
            }

            return Java.array('java.io.File', filtered);
        };

    } catch (e) {
        console.log('[-] File detection hook error: ' + e);
    }
}

// 执行命令相关的Hook
function hookCommandExecution() {
    try {
        const Runtime = Java.use('java.lang.Runtime');
        const ProcessBuilder = Java.use('java.lang.ProcessBuilder');

        // Runtime.exec()
        Runtime.exec.overload('java.lang.String').implementation = function(command) {
            logDetection('Runtime.exec', { command: command });

            // 检查是否执行su或which su等命令
            if (command.includes('su') || command.includes('which') ||
                command.includes('busybox') || command.includes('test')) {
                logBypass('Runtime.exec', true);

                // 返回一个假的失败进程
                const ProcessImpl = Java.use('java.lang.ProcessImpl');
                return ProcessImpl.$new(['false']);
            }

            return this.exec(command);
        };

        Runtime.exec.overload('[Ljava.lang.String;').implementation = function(commands) {
            const cmdArray = Java.array('java.lang.String', commands);
            const cmdString = cmdArray.join(' ');

            logDetection('Runtime.exec[]', { command: cmdString });

            // 检查命令数组
            for (let i = 0; i < cmdArray.length; i++) {
                if (cmdArray[i].includes('su') || cmdArray[i].includes('which')) {
                    logBypass('Runtime.exec[]', true);

                    const ProcessImpl = Java.use('java.lang.ProcessImpl');
                    return ProcessImpl.$new(['false']);
                }
            }

            return this.exec(commands);
        };

        // ProcessBuilder.start()
        ProcessBuilder.start.implementation = function() {
            const commands = this.command();
            const cmdList = [];

            for (let i = 0; i < commands.size(); i++) {
                cmdList.push(commands.get(i));
            }

            const cmdString = cmdList.join(' ');
            logDetection('ProcessBuilder.start', { command: cmdString });

            // 检查是否包含可疑命令
            if (cmdString.includes('su') || cmdString.includes('which') ||
                cmdString.includes('mount') || cmdString.includes('ps')) {
                logBypass('ProcessBuilder.start', true);

                // 创建一个假的失败进程
                const pb = Java.use('java.lang.ProcessBuilder').$new(['false']);
                return pb.start();
            }

            return this.start();
        };

    } catch (e) {
        console.log('[-] Command execution hook error: ' + e);
    }
}

// 系统属性相关的Hook
function hookSystemProperties() {
    try {
        const SystemProperties = Java.use('android.os.SystemProperties');
        const System = Java.use('java.lang.System');

        // SystemProperties.get()
        SystemProperties.get.overload('java.lang.String').implementation = function(key) {
            const value = this.get(key);

            if (ROOT_INDICATORS.properties.includes(key)) {
                logDetection('SystemProperties.get', {
                    key: key,
                    originalValue: value
                });

                // 返回安全的值
                switch(key) {
                    case 'ro.debuggable':
                        logBypass('SystemProperties.get', true);
                        return '0';
                    case 'ro.secure':
                        logBypass('SystemProperties.get', true);
                        return '1';
                    case 'ro.build.tags':
                        if (value === 'test-keys') {
                            logBypass('SystemProperties.get', true);
                            return 'release-keys';
                        }
                        break;
                    case 'service.adb.root':
                        logBypass('SystemProperties.get', true);
                        return '0';
                }
            }

            return value;
        };

        // System.getProperty()
        System.getProperty.overload('java.lang.String').implementation = function(key) {
            const value = this.getProperty(key);

            // 检查是否查询可疑属性
            if (key === 'ro.build.tags' || key === 'ro.debuggable' || key === 'ro.secure') {
                logDetection('System.getProperty', {
                    key: key,
                    value: value
                });
            }

            return value;
        };

    } catch (e) {
        console.log('[-] System properties hook error: ' + e);
    }
}

// PackageManager相关的Hook
function hookPackageManager() {
    try {
        const PackageManager = Java.use('android.content.pm.PackageManager');
        const ApplicationPackageManager = Java.use('android.app.ApplicationPackageManager');

        // getPackageInfo
        ApplicationPackageManager.getPackageInfo.overload('java.lang.String', 'int').implementation = function(packageName, flags) {
            // 检查是否查询Root相关应用
            if (ROOT_INDICATORS.packages.includes(packageName)) {
                logDetection('PackageManager.getPackageInfo', {
                    package: packageName
                });
                logBypass('PackageManager.getPackageInfo', true);

                // 抛出包不存在异常
                const NameNotFoundException = Java.use('android.content.pm.PackageManager$NameNotFoundException');
                throw NameNotFoundException.$new();
            }

            return this.getPackageInfo(packageName, flags);
        };

        // getApplicationInfo
        ApplicationPackageManager.getApplicationInfo.overload('java.lang.String', 'int').implementation = function(packageName, flags) {
            if (ROOT_INDICATORS.packages.includes(packageName)) {
                logDetection('PackageManager.getApplicationInfo', {
                    package: packageName
                });
                logBypass('PackageManager.getApplicationInfo', true);

                const NameNotFoundException = Java.use('android.content.pm.PackageManager$NameNotFoundException');
                throw NameNotFoundException.$new();
            }

            return this.getApplicationInfo(packageName, flags);
        };

        // getInstalledPackages - 过滤掉Root相关应用
        ApplicationPackageManager.getInstalledPackages.overload('int').implementation = function(flags) {
            const packages = this.getInstalledPackages(flags);
            const filtered = Java.use('java.util.ArrayList').$new();

            for (let i = 0; i < packages.size(); i++) {
                const pkgInfo = packages.get(i);
                const pkgName = pkgInfo.packageName;

                if (!ROOT_INDICATORS.packages.includes(pkgName)) {
                    filtered.add(pkgInfo);
                } else {
                    logDetection('PackageManager.getInstalledPackages', {
                        hiddenPackage: pkgName
                    });
                }
            }

            if (filtered.size() < packages.size()) {
                logBypass('PackageManager.getInstalledPackages', true);
            }

            return filtered;
        };

    } catch (e) {
        console.log('[-] PackageManager hook error: ' + e);
    }
}

// Native方法Hook (使用Interceptor)
function hookNativeMethods() {
    try {
        // Hook常见的native检测方法
        const nativeMethods = [
            'access',
            'stat',
            'lstat',
            'fopen',
            'system',
            'popen'
        ];

        for (let method of nativeMethods) {
            const methodPtr = Module.findExportByName(null, method);
            if (methodPtr) {
                Interceptor.attach(methodPtr, {
                    onEnter: function(args) {
                        if (method === 'access' || method === 'stat' || method === 'lstat' || method === 'fopen') {
                            const path = args[0].readCString();

                            for (let indicator of ROOT_INDICATORS.binaries) {
                                if (path && path.includes(indicator)) {
                                    logDetection('native.' + method, { path: path });

                                    // 修改返回值表示文件不存在
                                    this.shouldBlock = true;
                                    break;
                                }
                            }
                        } else if (method === 'system' || method === 'popen') {
                            const command = args[0].readCString();
                            if (command && (command.includes('su') || command.includes('which'))) {
                                logDetection('native.' + method, { command: command });
                                this.shouldBlock = true;
                            }
                        }
                    },
                    onLeave: function(retval) {
                        if (this.shouldBlock) {
                            // 返回错误码
                            if (retval) {
                                retval.replace(ptr(-1));
                                logBypass('native.' + this.method, true);
                            }
                        }
                    }
                });
            }
        }

    } catch (e) {
        console.log('[-] Native methods hook error: ' + e);
    }
}

// 堆栈检测Hook
function hookStackDetection() {
    try {
        const Thread = Java.use('java.lang.Thread');
        const StackTraceElement = Java.use('java.lang.StackTraceElement');

        // Thread.getStackTrace() - 有些应用会检查堆栈中是否有Xposed/Substrate等
        Thread.getStackTrace.implementation = function() {
            const stackTrace = this.getStackTrace();
            const filtered = [];

            for (let i = 0; i < stackTrace.length; i++) {
                const element = stackTrace[i];
                const className = element.getClassName();
                const methodName = element.getMethodName();

                // 过滤掉可疑的类名
                if (!className.includes('xposed') &&
                    !className.includes('substrate') &&
                    !className.includes('frida') &&
                    !className.includes('cydia')) {
                    filtered.push(element);
                } else {
                    logDetection('Thread.getStackTrace', {
                        hiddenClass: className,
                        method: methodName
                    });
                }
            }

            if (filtered.length < stackTrace.length) {
                logBypass('Thread.getStackTrace', true);
            }

            return Java.array('java.lang.StackTraceElement', filtered);
        };

    } catch (e) {
        console.log('[-] Stack detection hook error: ' + e);
    }
}

// Mount检测Hook
function hookMountDetection() {
    try {
        const BufferedReader = Java.use('java.io.BufferedReader');
        const FileReader = Java.use('java.io.FileReader');

        // BufferedReader.readLine() - 读取/proc/mounts时的Hook
        BufferedReader.readLine.implementation = function() {
            const line = this.readLine();

            if (line && (line.includes('/system') || line.includes('/vendor'))) {
                // 检查是否包含rw（读写）权限
                if (line.includes(' rw,') || line.includes(',rw ')) {
                    logDetection('Mount detection', {
                        mount: line
                    });

                    // 将rw替换为ro（只读）
                    const modifiedLine = line.replace(/ rw,/g, ' ro,').replace(/,rw /g, ',ro ');
                    logBypass('Mount detection', true);
                    return modifiedLine;
                }
            }

            return line;
        };

    } catch (e) {
        console.log('[-] Mount detection hook error: ' + e);
    }
}

// 特定Root检测库的Hook
function hookRootDetectionLibraries() {
    try {
        // RootBeer
        try {
            const RootBeer = Java.use('com.scottyab.rootbeer.RootBeer');

            RootBeer.isRooted.implementation = function() {
                logDetection('RootBeer.isRooted', {});
                logBypass('RootBeer.isRooted', true);
                rootDetectionStats.detectionLibraries.add('RootBeer');
                return false;
            };

            RootBeer.isRootedWithoutBusyBoxCheck.implementation = function() {
                logDetection('RootBeer.isRootedWithoutBusyBoxCheck', {});
                logBypass('RootBeer.isRootedWithoutBusyBoxCheck', true);
                return false;
            };

            console.log('[+] RootBeer library hooked');
        } catch (e) {
            // RootBeer not found
        }

        // SafetyNet
        try {
            const SafetyNetClient = Java.use('com.google.android.gms.safetynet.SafetyNetClient');

            SafetyNetClient.attest.implementation = function(nonce, apiKey) {
                logDetection('SafetyNet.attest', {});
                rootDetectionStats.detectionLibraries.add('SafetyNet');

                // 仍然调用原方法，但记录
                return this.attest(nonce, apiKey);
            };

            console.log('[+] SafetyNet client hooked');
        } catch (e) {
            // SafetyNet not found
        }

    } catch (e) {
        console.log('[-] Root detection libraries hook error: ' + e);
    }
}

// RPC导出函数
rpc.exports = {
    // 获取检测统计
    getStats: function() {
        return {
            totalDetections: rootDetectionStats.totalDetections,
            totalBypasses: rootDetectionStats.totalBypasses,
            bypassedMethods: [...new Set(rootDetectionStats.bypassedMethods)],
            detectionLibraries: [...rootDetectionStats.detectionLibraries],
            successRate: rootDetectionStats.totalDetections > 0 ?
                (rootDetectionStats.totalBypasses / rootDetectionStats.totalDetections * 100).toFixed(2) + '%' :
                'N/A'
        };
    },

    // 获取详细检测日志
    getDetectionLogs: function() {
        return rootDetectionStats.detections;
    },

    // 清空统计
    clearStats: function() {
        rootDetectionStats.detections = [];
        rootDetectionStats.bypassedMethods = [];
        rootDetectionStats.detectionLibraries.clear();
        rootDetectionStats.totalDetections = 0;
        rootDetectionStats.totalBypasses = 0;
        return { success: true };
    },

    // 添加自定义Root指标
    addRootIndicator: function(type, value) {
        if (ROOT_INDICATORS[type]) {
            ROOT_INDICATORS[type].push(value);
            return { success: true, message: 'Indicator added' };
        }
        return { success: false, message: 'Invalid type' };
    }
};

// 主函数
Java.perform(function() {
    console.log('[+] Root Detection Bypass starting...');

    // Hook所有检测方法
    hookFileDetection();
    hookCommandExecution();
    hookSystemProperties();
    hookPackageManager();
    hookStackDetection();
    hookMountDetection();
    hookRootDetectionLibraries();

    // Native方法需要在Java.perform外部Hook
    setTimeout(function() {
        hookNativeMethods();
    }, 100);

    console.log('[+] Root Detection Bypass initialized successfully');

    // 发送初始化完成消息
    send({
        type: 'root_bypass_ready',
        data: {
            timestamp: new Date().toISOString(),
            indicators: {
                binaries: ROOT_INDICATORS.binaries.length,
                packages: ROOT_INDICATORS.packages.length,
                properties: ROOT_INDICATORS.properties.length
            }
        }
    });
});
