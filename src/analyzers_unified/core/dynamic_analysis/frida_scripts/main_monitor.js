/*
 * main_monitor.js
 * iOS应用行为监控主脚本
 *
 * 此脚本是监控的主入口点，负责：
 * 1. 初始化全局监控数据存储
 * 2. 加载各个功能监控模块
 * 3. 汇总并导出监控结果
 *
 * 作者: Innora安全研究团队
 * 日期: 2025-04-12
 */

(function() {
    'use strict';

    // 全局行为数据存储
    if (typeof global.behaviorData === 'undefined') {
        global.behaviorData = {
            app_info: {},
            network: {},
            privacy: {},
            crypto: {},
            filesystem: {},
            dynamic_code: {}
        };
    }

    // 主日志函数
    function log(message) {
        console.log("[MainMonitor] " + message);
    }

    // 收集应用基本信息
    function collectAppInfo() {
        log("收集应用基本信息...");

        const mainBundle = ObjC.classes.NSBundle.mainBundle();
        const infoDictionary = mainBundle.infoDictionary();

        const appInfo = {
            bundle_id: mainBundle.bundleIdentifier().toString(),
            version: infoDictionary.objectForKey_("CFBundleShortVersionString").toString(),
            build: infoDictionary.objectForKey_("CFBundleVersion").toString(),
            name: infoDictionary.objectForKey_("CFBundleName").toString(),
            executable: mainBundle.executablePath().toString(),
            device_info: {}
        };

        // 收集设备信息
        try {
            const device = ObjC.classes.UIDevice.currentDevice();
            appInfo.device_info = {
                name: device.name().toString(),
                model: device.model().toString(),
                system_name: device.systemName().toString(),
                system_version: device.systemVersion().toString()
            };
        } catch (e) {
            log("收集设备信息失败: " + e.message);
        }

        global.behaviorData.app_info = appInfo;

        log(`应用信息: ${appInfo.name} (${appInfo.bundle_id}) - 版本 ${appInfo.version} (${appInfo.build})`);
    }

    // 监控文件系统操作
    function monitorFileSystem() {
        log("启动文件系统监控...");

        global.behaviorData.filesystem = {
            accessed_files: [],
            written_files: {},
            created_directories: [],
            database_operations: []
        };

        // 监控NSFileManager
        const NSFileManager = ObjC.classes.NSFileManager;
        if (NSFileManager) {
            // 访问文件
            ["contentsOfDirectoryAtPath:error:", "attributesOfItemAtPath:error:", "contentsAtPath:"].forEach(function(method) {
                const methodImpl = NSFileManager["- " + method];
                if (methodImpl && methodImpl.implementation) {
                    Interceptor.attach(methodImpl.implementation, {
                        onEnter: function(args) {
                            const pathObj = new ObjC.Object(args[2]);
                            const path = pathObj.toString();

                            log(`访问文件: ${path}`);

                            if (!global.behaviorData.filesystem.accessed_files.includes(path)) {
                                global.behaviorData.filesystem.accessed_files.push(path);
                            }
                        }
                    });
                }
            });

            // 写入文件
            ["createFileAtPath:contents:attributes:", "createDirectoryAtPath:withIntermediateDirectories:attributes:error:", "writeToFile:atomically:encoding:error:"].forEach(function(method) {
                const methodImpl = NSFileManager["- " + method] || ObjC.classes.NSString["- " + method];
                if (methodImpl && methodImpl.implementation) {
                    Interceptor.attach(methodImpl.implementation, {
                        onEnter: function(args) {
                            const pathObj = new ObjC.Object(args[2]);
                            const path = pathObj.toString();

                            if (method.includes("createDirectoryAtPath")) {
                                log(`创建目录: ${path}`);
                                if (!global.behaviorData.filesystem.created_directories.includes(path)) {
                                    global.behaviorData.filesystem.created_directories.push(path);
                                }
                            } else {
                                let content = "";
                                try {
                                    if (args[3]) {
                                        const dataObj = new ObjC.Object(args[3]);
                                        const str = ObjC.classes.NSString.alloc().initWithData_encoding_(dataObj, 4); // NSUTF8StringEncoding
                                        if (str) {
                                            content = str.toString().substring(0, 100);
                                            if (str.toString().length > 100) {
                                                content += "...";
                                            }
                                        }
                                    }
                                } catch (e) {
                                    content = "<二进制数据>";
                                }

                                log(`写入文件: ${path}`);
                                global.behaviorData.filesystem.written_files[path] = content;
                            }
                        }
                    });
                }
            });
        }

        // 监控SQLite操作
        const sqlite3_open = Module.findExportByName(null, "sqlite3_open");
        if (sqlite3_open) {
            Interceptor.attach(sqlite3_open, {
                onEnter: function(args) {
                    const fileNamePtr = args[0];
                    if (fileNamePtr) {
                        const fileName = Memory.readUtf8String(fileNamePtr);
                        log(`打开SQLite数据库: ${fileName}`);

                        global.behaviorData.filesystem.database_operations.push({
                            operation: "open",
                            path: fileName,
                            timestamp: new Date().toISOString()
                        });
                    }
                }
            });
        }

        // 监控CoreData操作
        const NSPersistentStore = ObjC.classes.NSPersistentStore;
        if (NSPersistentStore) {
            const addPersistentStore = ObjC.classes.NSPersistentStoreCoordinator["- addPersistentStoreWithType:configuration:URL:options:error:"];
            if (addPersistentStore && addPersistentStore.implementation) {
                Interceptor.attach(addPersistentStore.implementation, {
                    onEnter: function(args) {
                        const storeType = new ObjC.Object(args[2]).toString();
                        const url = new ObjC.Object(args[4]);
                        const path = url.path().toString();

                        log(`添加CoreData存储: ${storeType} at ${path}`);

                        global.behaviorData.filesystem.database_operations.push({
                            operation: "add_persistent_store",
                            type: storeType,
                            path: path,
                            timestamp: new Date().toISOString()
                        });
                    }
                });
            }
        }
    }

    // 监控动态代码执行
    function monitorDynamicCode() {
        log("启动动态代码执行监控...");

        global.behaviorData.dynamic_code = {
            dynamic_libraries: [],
            javascript_execution: [],
            jailbreak_detection: false,
            method_swizzling: [],
            runtime_modifications: []
        };

        // 监控动态库加载
        const dlopen = Module.findExportByName(null, "dlopen");
        if (dlopen) {
            Interceptor.attach(dlopen, {
                onEnter: function(args) {
                    const path = Memory.readUtf8String(args[0]);
                    log(`加载动态库: ${path}`);

                    global.behaviorData.dynamic_code.dynamic_libraries.push({
                        path: path,
                        timestamp: new Date().toISOString()
                    });
                }
            });
        }

        // 监控JavaScript执行
        const JSEvaluateScript = ObjC.classes.JSContext["- evaluateScript:"];
        if (JSEvaluateScript && JSEvaluateScript.implementation) {
            Interceptor.attach(JSEvaluateScript.implementation, {
                onEnter: function(args) {
                    const script = new ObjC.Object(args[2]).toString();
                    const preview = script.length > 100 ? script.substring(0, 100) + "..." : script;

                    log(`执行JavaScript: ${preview}`);

                    global.behaviorData.dynamic_code.javascript_execution.push({
                        script: preview,
                        timestamp: new Date().toISOString()
                    });
                }
            });
        }

        // 监控越狱检测
        const jailbreakChecks = [
            "/Applications/Cydia.app",
            "/Library/MobileSubstrate/MobileSubstrate.dylib",
            "/bin/bash",
            "/usr/sbin/sshd",
            "/etc/apt",
            "/private/var/lib/apt"
        ];

        // 监控文件检查
        const fileExists = ObjC.classes.NSFileManager["- fileExistsAtPath:"];
        if (fileExists && fileExists.implementation) {
            Interceptor.attach(fileExists.implementation, {
                onEnter: function(args) {
                    const path = new ObjC.Object(args[2]).toString();

                    // 检查是否是越狱检测
                    if (jailbreakChecks.includes(path)) {
                        log(`检测到越狱检查: ${path}`);
                        global.behaviorData.dynamic_code.jailbreak_detection = true;
                    }
                }
            });
        }

        // 监控方法Swizzling
        const method_exchangeImplementations = Module.findExportByName(null, "method_exchangeImplementations");
        if (method_exchangeImplementations) {
            Interceptor.attach(method_exchangeImplementations, {
                onEnter: function(args) {
                    const m1 = args[0];
                    const m2 = args[1];

                    // 尝试获取方法名
                    let m1Name = "未知方法";
                    let m2Name = "未知方法";

                    try {
                        const selName1 = new ObjC.Object(Memory.readPointer(m1.add(Process.pointerSize)));
                        m1Name = selName1.toString();

                        const selName2 = new ObjC.Object(Memory.readPointer(m2.add(Process.pointerSize)));
                        m2Name = selName2.toString();
                    } catch (e) { }

                    log(`检测到方法Swizzling: ${m1Name} <-> ${m2Name}`);

                    global.behaviorData.dynamic_code.method_swizzling.push({
                        method1: m1Name,
                        method2: m2Name,
                        timestamp: new Date().toISOString()
                    });
                }
            });
        }

        // 监控类的运行时修改
        const class_addMethod = Module.findExportByName(null, "class_addMethod");
        if (class_addMethod) {
            Interceptor.attach(class_addMethod, {
                onEnter: function(args) {
                    const cls = new ObjC.Object(args[0]);
                    const selName = Memory.readUtf8String(args[1]);

                    log(`运行时添加方法: ${cls.$className} -> ${selName}`);

                    global.behaviorData.dynamic_code.runtime_modifications.push({
                        operation: "add_method",
                        class: cls.$className,
                        method: selName,
                        timestamp: new Date().toISOString()
                    });
                }
            });
        }
    }

    // 保存监控数据到文件
    function saveDataToFile() {
        log("保存监控数据...");

        // 添加时间戳
        global.behaviorData.timestamp = new Date().toISOString();

        try {
            // 使用ObjC API写入文件
            const NSString = ObjC.classes.NSString;
            const jsonString = NSString.stringWithString_(JSON.stringify(global.behaviorData, null, 2));

            // 获取文档目录
            const NSDocumentDirectory = 9; // NSDocumentDirectory
            const NSUserDomainMask = 1;    // NSUserDomainMask

            const NSFileManager = ObjC.classes.NSFileManager.defaultManager();
            const NSArray = ObjC.classes.NSArray;
            const paths = ObjC.classes.NSFileManager.defaultManager().URLsForDirectory_inDomains_(NSDocumentDirectory, NSUserDomainMask);
            const documentsDirectory = paths.objectAtIndex_(0);

            // 创建文件路径
            const dateFormatter = ObjC.classes.NSDateFormatter.alloc().init();
            dateFormatter.setDateFormat_("yyyyMMdd_HHmmss");
            const dateString = dateFormatter.stringFromDate_(ObjC.classes.NSDate.date());

            const fileName = NSString.stringWithFormat_("frida_monitor_%@.json", dateString);
            const fileURL = documentsDirectory.URLByAppendingPathComponent_(fileName);
            const filePath = fileURL.path();

            // 写入文件
            const result = jsonString.writeToFile_atomically_encoding_error_(
                filePath,
                true,  // atomically
                4,     // NSUTF8StringEncoding
                NULL
            );

            if (result) {
                log(`数据已保存到: ${filePath}`);
                console.log(JSON.stringify(global.behaviorData, null, 2));
            } else {
                log(`保存数据失败: ${filePath}`);
            }
        } catch (e) {
            log(`保存数据时出错: ${e.message}`);
            // 如果写入文件失败，至少将数据输出到控制台
            console.log(JSON.stringify(global.behaviorData, null, 2));
        }
    }

    // 设置定期保存数据
    function setupPeriodicSave() {
        // 每30秒保存一次数据
        setInterval(saveDataToFile, 30000);

        // 注册退出时保存
        Process.on('exit', function() {
            log("进程退出，保存监控数据...");
            saveDataToFile();
        });
    }

    // 加载网络监控模块
    function loadNetworkMonitor() {
        try {
            log("加载网络监控模块...");
            // 这里可以动态加载模块，但在Frida中通常是预先加载的
            // 我们假设network_monitor.js已经被加载
        } catch (e) {
            log(`加载网络监控模块失败: ${e.message}`);
        }
    }

    // 加载隐私监控模块
    function loadPrivacyMonitor() {
        try {
            log("加载隐私监控模块...");
            // 这里可以动态加载模块，但在Frida中通常是预先加载的
            // 我们假设privacy_monitor.js已经被加载
        } catch (e) {
            log(`加载隐私监控模块失败: ${e.message}`);
        }
    }

    // 加载加密监控模块
    function loadCryptoMonitor() {
        try {
            log("加载加密监控模块...");
            // 这里可以动态加载模块，但在Frida中通常是预先加载的
            // 我们假设crypto_monitor.js已经被加载
        } catch (e) {
            log(`加载加密监控模块失败: ${e.message}`);
        }
    }

    // 添加事件监听器
    function setupEventListeners() {
        // 监听应用状态变化
        const UIApplicationDidBecomeActiveNotification = ObjC.classes.UIApplication.UIApplicationDidBecomeActiveNotification();
        const UIApplicationWillResignActiveNotification = ObjC.classes.UIApplication.UIApplicationWillResignActiveNotification();
        const UIApplicationDidEnterBackgroundNotification = ObjC.classes.UIApplication.UIApplicationDidEnterBackgroundNotification();
        const UIApplicationWillEnterForegroundNotification = ObjC.classes.UIApplication.UIApplicationWillEnterForegroundNotification();

        // 获取通知中心
        const NSNotificationCenter = ObjC.classes.NSNotificationCenter;
        const defaultCenter = NSNotificationCenter.defaultCenter();

        // 注册通知观察者
        const block = ObjC.Block.createBlock({
            retType: 'void',
            argTypes: ['object'],
            implementation: function(notification) {
                const notificationName = notification.name().toString();
                log(`应用状态变化: ${notificationName}`);

                // 保存数据
                saveDataToFile();
            }
        });

        // 添加通知观察者
        defaultCenter.addObserverForName_object_queue_usingBlock_(UIApplicationDidBecomeActiveNotification, null, null, block);
        defaultCenter.addObserverForName_object_queue_usingBlock_(UIApplicationWillResignActiveNotification, null, null, block);
        defaultCenter.addObserverForName_object_queue_usingBlock_(UIApplicationDidEnterBackgroundNotification, null, null, block);
        defaultCenter.addObserverForName_object_queue_usingBlock_(UIApplicationWillEnterForegroundNotification, null, null, block);
    }

    // 入口函数
    function main() {
        log("iOS应用行为监控已启动");

        // 收集应用信息
        collectAppInfo();

        // 加载监控模块
        loadNetworkMonitor();
        loadPrivacyMonitor();
        loadCryptoMonitor();

        // 启动内置监控
        monitorFileSystem();
        monitorDynamicCode();

        // 设置事件监听器
        setupEventListeners();

        // 设置定期保存数据
        setupPeriodicSave();

        log("所有监控模块已加载");
    }

    // 启动监控
    main();
})();
