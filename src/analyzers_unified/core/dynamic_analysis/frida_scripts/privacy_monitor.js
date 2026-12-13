/*
 * privacy_monitor.js
 * iOS应用隐私权限监控脚本
 *
 * 此脚本监控iOS应用对隐私敏感API的访问，包括：
 * - 位置服务
 * - 相机和麦克风
 * - 通讯录和日历
 * - 照片库
 * - 健康数据
 * - 设备标识符
 * - 剪贴板
 *
 * 作者: Innora安全研究团队
 * 日期: 2025-04-12
 */

(function() {
    'use strict';

    // 存储监控数据
    const privacyData = {
        sensitive_apis: [],
        accessed_permissions: [],
        sensitive_data_access: {},
        clipboard_access: false,
        keychain_access: [],
        device_identifiers: []
    };

    // 日志输出函数
    function log(message) {
        console.log("[PrivacyMonitor] " + message);
    }

    // 将数据保存到全局变量
    function saveData() {
        if (!global.behaviorData) {
            global.behaviorData = {};
        }
        global.behaviorData.privacy = privacyData;
    }

    // 添加敏感API访问记录
    function addSensitiveApiAccess(api, details) {
        // 避免重复记录
        for (let i = 0; i < privacyData.sensitive_apis.length; i++) {
            if (privacyData.sensitive_apis[i].api === api) {
                // 更新访问次数
                privacyData.sensitive_apis[i].count++;
                privacyData.sensitive_apis[i].last_access = new Date().toISOString();
                saveData();
                return;
            }
        }

        // 添加新记录
        privacyData.sensitive_apis.push({
            api: api,
            details: details,
            count: 1,
            first_access: new Date().toISOString(),
            last_access: new Date().toISOString()
        });

        saveData();
    }

    // 添加访问权限记录
    function addPermissionAccess(permission) {
        if (!privacyData.accessed_permissions.includes(permission)) {
            privacyData.accessed_permissions.push(permission);
            log(`检测到权限访问: ${permission}`);
            saveData();
        }
    }

    // 添加敏感数据访问记录
    function addSensitiveDataAccess(category, details) {
        if (!privacyData.sensitive_data_access[category]) {
            privacyData.sensitive_data_access[category] = [];
        }

        privacyData.sensitive_data_access[category].push({
            details: details,
            timestamp: new Date().toISOString()
        });

        log(`检测到敏感数据访问: ${category}`);
        saveData();
    }

    // 监控位置服务
    function monitorLocationServices() {
        log("开始监控位置服务...");

        // 监控CLLocationManager
        const CLLocationManager = ObjC.classes.CLLocationManager;
        if (CLLocationManager) {
            // 监控启动位置更新
            ["startUpdatingLocation", "requestLocation", "startMonitoringSignificantLocationChanges"].forEach(function(method) {
                const methodImpl = CLLocationManager["- " + method];
                if (methodImpl && methodImpl.implementation) {
                    Interceptor.attach(methodImpl.implementation, {
                        onEnter: function(args) {
                            const locationManager = new ObjC.Object(args[0]);
                            log(`应用请求位置更新: ${method}`);
                            addSensitiveApiAccess("CLLocationManager." + method, {
                                desiredAccuracy: locationManager.desiredAccuracy().toString(),
                                distanceFilter: locationManager.distanceFilter().toString()
                            });
                            addPermissionAccess("location");
                        }
                    });
                }
            });

            // 监控位置授权请求
            const requestAuth = CLLocationManager["- requestWhenInUseAuthorization"];
            if (requestAuth && requestAuth.implementation) {
                Interceptor.attach(requestAuth.implementation, {
                    onEnter: function(args) {
                        log("应用请求位置使用中授权");
                        addSensitiveApiAccess("CLLocationManager.requestWhenInUseAuthorization", {});
                    }
                });
            }

            const requestAlwaysAuth = CLLocationManager["- requestAlwaysAuthorization"];
            if (requestAlwaysAuth && requestAlwaysAuth.implementation) {
                Interceptor.attach(requestAlwaysAuth.implementation, {
                    onEnter: function(args) {
                        log("应用请求位置始终授权");
                        addSensitiveApiAccess("CLLocationManager.requestAlwaysAuthorization", {});
                    }
                });
            }

            // 监控位置更新
            const didUpdateLocations = CLLocationManager.protocols["CLLocationManagerDelegate"]["- locationManager:didUpdateLocations:"];
            if (didUpdateLocations && didUpdateLocations.implementation) {
                Interceptor.attach(didUpdateLocations.implementation, {
                    onEnter: function(args) {
                        const locations = new ObjC.Object(args[2]);
                        const count = locations.count().valueOf();
                        if (count > 0) {
                            const location = locations.objectAtIndex_(0);
                            const coordinate = location.coordinate();
                            const latitude = coordinate.latitude;
                            const longitude = coordinate.longitude;

                            log(`应用接收到位置更新: (${latitude}, ${longitude})`);
                            addSensitiveDataAccess("location", {
                                latitude: latitude.toString(),
                                longitude: longitude.toString(),
                                accuracy: location.horizontalAccuracy().toString(),
                                timestamp: location.timestamp().toString()
                            });
                        }
                    }
                });
            }
        }
    }

    // 监控相机访问
    function monitorCameraAccess() {
        log("开始监控相机访问...");

        // 监控AVCaptureDevice的设备请求
        const AVCaptureDevice = ObjC.classes.AVCaptureDevice;
        if (AVCaptureDevice) {
            const requestAccess = AVCaptureDevice["+ requestAccessForMediaType:completionHandler:"];
            if (requestAccess && requestAccess.implementation) {
                Interceptor.attach(requestAccess.implementation, {
                    onEnter: function(args) {
                        const mediaType = new ObjC.Object(args[1]).toString();
                        log(`应用请求媒体访问权限: ${mediaType}`);

                        if (mediaType.indexOf("Video") !== -1) {
                            addSensitiveApiAccess("AVCaptureDevice.requestAccessForMediaType", {
                                mediaType: mediaType
                            });
                            addPermissionAccess("camera");
                        } else if (mediaType.indexOf("Audio") !== -1) {
                            addSensitiveApiAccess("AVCaptureDevice.requestAccessForMediaType", {
                                mediaType: mediaType
                            });
                            addPermissionAccess("microphone");
                        }
                    }
                });
            }

            // 监控相机设备获取
            const deviceWithMediaType = AVCaptureDevice["+ defaultDeviceWithMediaType:"];
            if (deviceWithMediaType && deviceWithMediaType.implementation) {
                Interceptor.attach(deviceWithMediaType.implementation, {
                    onEnter: function(args) {
                        const mediaType = new ObjC.Object(args[1]).toString();
                        log(`应用获取媒体设备: ${mediaType}`);

                        if (mediaType.indexOf("Video") !== -1) {
                            addSensitiveApiAccess("AVCaptureDevice.defaultDeviceWithMediaType", {
                                mediaType: mediaType
                            });
                            addPermissionAccess("camera");
                        } else if (mediaType.indexOf("Audio") !== -1) {
                            addSensitiveApiAccess("AVCaptureDevice.defaultDeviceWithMediaType", {
                                mediaType: mediaType
                            });
                            addPermissionAccess("microphone");
                        }
                    }
                });
            }
        }

        // 监控UIImagePickerController
        const UIImagePickerController = ObjC.classes.UIImagePickerController;
        if (UIImagePickerController) {
            const setSourceType = UIImagePickerController["- setSourceType:"];
            if (setSourceType && setSourceType.implementation) {
                Interceptor.attach(setSourceType.implementation, {
                    onEnter: function(args) {
                        const sourceType = args[2].toInt32();
                        let sourceTypeStr = "未知";

                        // UIImagePickerControllerSourceType
                        if (sourceType === 0) {
                            sourceTypeStr = "相册";
                            addPermissionAccess("photos");
                        } else if (sourceType === 1) {
                            sourceTypeStr = "相机";
                            addPermissionAccess("camera");
                        } else if (sourceType === 2) {
                            sourceTypeStr = "图片库";
                            addPermissionAccess("photos");
                        }

                        log(`应用设置图片选择器来源: ${sourceTypeStr}`);
                        addSensitiveApiAccess("UIImagePickerController.setSourceType", {
                            sourceType: sourceTypeStr
                        });
                    }
                });
            }
        }
    }

    // 监控通讯录访问
    function monitorContactsAccess() {
        log("开始监控通讯录访问...");

        // 监控CNContactStore
        const CNContactStore = ObjC.classes.CNContactStore;
        if (CNContactStore) {
            // 监控通讯录授权请求
            const requestAccess = CNContactStore["- requestAccessForEntityType:completionHandler:"];
            if (requestAccess && requestAccess.implementation) {
                Interceptor.attach(requestAccess.implementation, {
                    onEnter: function(args) {
                        const entityType = args[2].toInt32();
                        log(`应用请求通讯录访问权限: ${entityType}`);
                        addSensitiveApiAccess("CNContactStore.requestAccessForEntityType", {
                            entityType: entityType
                        });
                        addPermissionAccess("contacts");
                    }
                });
            }

            // 监控通讯录请求
            ["unifiedContactWithIdentifier:keysToFetch:error:", "unifiedContactsMatchingPredicate:keysToFetch:error:", "enumerateContactsWithFetchRequest:error:usingBlock:"].forEach(function(method) {
                const methodImpl = CNContactStore["- " + method];
                if (methodImpl && methodImpl.implementation) {
                    Interceptor.attach(methodImpl.implementation, {
                        onEnter: function(args) {
                            log(`应用访问通讯录: ${method}`);
                            addSensitiveApiAccess("CNContactStore." + method, {});
                            addSensitiveDataAccess("contacts", {
                                method: method
                            });
                        }
                    });
                }
            });
        }
    }

    // 监控照片库访问
    function monitorPhotoLibraryAccess() {
        log("开始监控照片库访问...");

        // 监控PHPhotoLibrary
        const PHPhotoLibrary = ObjC.classes.PHPhotoLibrary;
        if (PHPhotoLibrary) {
            // 监控照片库授权请求
            const requestAuthorization = PHPhotoLibrary["+ requestAuthorization:"];
            if (requestAuthorization && requestAuthorization.implementation) {
                Interceptor.attach(requestAuthorization.implementation, {
                    onEnter: function(args) {
                        log("应用请求照片库访问权限");
                        addSensitiveApiAccess("PHPhotoLibrary.requestAuthorization", {});
                        addPermissionAccess("photos");
                    }
                });
            }
        }

        // 监控PHAsset
        const PHAsset = ObjC.classes.PHAsset;
        if (PHAsset) {
            // 监控照片获取
            ["fetchAssetsWithMediaType:options:", "fetchAssetsWithLocalIdentifiers:options:", "fetchKeyAssetsInAssetCollection:options:"].forEach(function(method) {
                const methodImpl = PHAsset["+ " + method];
                if (methodImpl && methodImpl.implementation) {
                    Interceptor.attach(methodImpl.implementation, {
                        onEnter: function(args) {
                            log(`应用获取照片: ${method}`);
                            addSensitiveApiAccess("PHAsset." + method, {});
                            addSensitiveDataAccess("photos", {
                                method: method
                            });
                        }
                    });
                }
            });
        }
    }

    // 监控健康数据访问
    function monitorHealthDataAccess() {
        log("开始监控健康数据访问...");

        // 监控HKHealthStore
        const HKHealthStore = ObjC.classes.HKHealthStore;
        if (HKHealthStore) {
            // 监控健康数据授权请求
            const requestAuthorization = HKHealthStore["- requestAuthorizationToShareTypes:readTypes:completion:"];
            if (requestAuthorization && requestAuthorization.implementation) {
                Interceptor.attach(requestAuthorization.implementation, {
                    onEnter: function(args) {
                        log("应用请求健康数据访问权限");
                        addSensitiveApiAccess("HKHealthStore.requestAuthorizationToShareTypes", {});
                        addPermissionAccess("health");
                    }
                });
            }

            // 监控健康数据查询
            ["executeQuery:", "startWatchQuery:updateHandler:"].forEach(function(method) {
                const methodImpl = HKHealthStore["- " + method];
                if (methodImpl && methodImpl.implementation) {
                    Interceptor.attach(methodImpl.implementation, {
                        onEnter: function(args) {
                            const query = new ObjC.Object(args[2]);
                            let queryType = "未知";

                            // 尝试获取查询类型
                            try {
                                queryType = query.$className;
                            } catch (e) { }

                            log(`应用查询健康数据: ${queryType}`);
                            addSensitiveApiAccess("HKHealthStore." + method, {
                                queryType: queryType
                            });
                            addSensitiveDataAccess("health", {
                                method: method,
                                queryType: queryType
                            });
                        }
                    });
                }
            });
        }
    }

    // 监控设备标识符访问
    function monitorDeviceIdentifiers() {
        log("开始监控设备标识符访问...");

        // 监控UIDevice
        const UIDevice = ObjC.classes.UIDevice;
        if (UIDevice) {
            // 监控获取当前设备
            const currentDevice = UIDevice["+ currentDevice"];
            if (currentDevice && currentDevice.implementation) {
                Interceptor.attach(currentDevice.implementation, {
                    onLeave: function(retval) {
                        // 创建一个设备对象引用
                        this.device = new ObjC.Object(retval);
                    }
                });
            }

            // 监控设备标识符获取
            ["name", "systemName", "systemVersion", "model", "identifierForVendor"].forEach(function(property) {
                const propertyMethod = UIDevice["- " + property];
                if (propertyMethod && propertyMethod.implementation) {
                    Interceptor.attach(propertyMethod.implementation, {
                        onEnter: function(args) {
                            const device = new ObjC.Object(args[0]);
                            log(`应用获取设备属性: ${property}`);

                            // 保存设备标识符
                            const value = device[property]();
                            if (value) {
                                const valueStr = value.toString();

                                // 避免重复记录
                                let exists = false;
                                for (let i = 0; i < privacyData.device_identifiers.length; i++) {
                                    if (privacyData.device_identifiers[i].type === property) {
                                        exists = true;
                                        break;
                                    }
                                }

                                if (!exists) {
                                    privacyData.device_identifiers.push({
                                        type: property,
                                        value: valueStr
                                    });
                                    log(`设备标识符: ${property} = ${valueStr}`);
                                }
                            }

                            addSensitiveApiAccess("UIDevice." + property, {});
                        }
                    });
                }
            });
        }

        // 监控ASIdentifierManager (IDFA)
        const ASIdentifierManager = ObjC.classes.ASIdentifierManager;
        if (ASIdentifierManager) {
            // 监控广告标识符获取
            const sharedManager = ASIdentifierManager["+ sharedManager"];
            if (sharedManager && sharedManager.implementation) {
                Interceptor.attach(sharedManager.implementation, {
                    onLeave: function(retval) {
                        log("应用获取广告标识符管理器");
                        addSensitiveApiAccess("ASIdentifierManager.sharedManager", {});
                    }
                });
            }

            const advertisingIdentifier = ASIdentifierManager["- advertisingIdentifier"];
            if (advertisingIdentifier && advertisingIdentifier.implementation) {
                Interceptor.attach(advertisingIdentifier.implementation, {
                    onLeave: function(retval) {
                        const uuid = new ObjC.Object(retval);
                        const uuidStr = uuid.UUIDString().toString();
                        log(`应用获取广告标识符: ${uuidStr}`);

                        // 保存IDFA
                        let exists = false;
                        for (let i = 0; i < privacyData.device_identifiers.length; i++) {
                            if (privacyData.device_identifiers[i].type === "IDFA") {
                                exists = true;
                                break;
                            }
                        }

                        if (!exists) {
                            privacyData.device_identifiers.push({
                                type: "IDFA",
                                value: uuidStr
                            });
                        }

                        addSensitiveApiAccess("ASIdentifierManager.advertisingIdentifier", {
                            idfa: uuidStr
                        });
                    }
                });
            }
        }
    }

    // 监控剪贴板访问
    function monitorClipboardAccess() {
        log("开始监控剪贴板访问...");

        // 监控UIPasteboard
        const UIPasteboard = ObjC.classes.UIPasteboard;
        if (UIPasteboard) {
            // 监控获取通用剪贴板
            const generalPasteboard = UIPasteboard["+ generalPasteboard"];
            if (generalPasteboard && generalPasteboard.implementation) {
                Interceptor.attach(generalPasteboard.implementation, {
                    onLeave: function(retval) {
                        log("应用获取通用剪贴板");
                        addSensitiveApiAccess("UIPasteboard.generalPasteboard", {});
                    }
                });
            }

            // 监控剪贴板读取操作
            ["string", "strings", "URL", "URLs", "image", "images", "color", "colors", "hasStrings", "hasURLs", "hasImages", "hasColors"].forEach(function(property) {
                const propertyMethod = UIPasteboard["- " + property];
                if (propertyMethod && propertyMethod.implementation) {
                    Interceptor.attach(propertyMethod.implementation, {
                        onEnter: function(args) {
                            const pasteboard = new ObjC.Object(args[0]);
                            log(`应用读取剪贴板: ${property}`);
                            privacyData.clipboard_access = true;
                            addSensitiveApiAccess("UIPasteboard." + property, {});

                            // 尝试获取剪贴板内容
                            if (property === "string") {
                                try {
                                    const content = pasteboard.string();
                                    if (content) {
                                        const contentStr = content.toString();
                                        if (contentStr.length > 0) {
                                            log(`剪贴板内容: ${contentStr.substring(0, 50)}${contentStr.length > 50 ? "..." : ""}`);
                                            addSensitiveDataAccess("clipboard", {
                                                content: contentStr.substring(0, 50),
                                                truncated: contentStr.length > 50
                                            });
                                        }
                                    }
                                } catch (e) { }
                            }
                        }
                    });
                }
            });

            // 监控剪贴板写入操作
            ["setString:", "setStrings:", "setURL:", "setURLs:", "setImage:", "setImages:", "setColor:", "setColors:"].forEach(function(method) {
                const methodImpl = UIPasteboard["- " + method];
                if (methodImpl && methodImpl.implementation) {
                    Interceptor.attach(methodImpl.implementation, {
                        onEnter: function(args) {
                            log(`应用写入剪贴板: ${method}`);
                            addSensitiveApiAccess("UIPasteboard." + method, {});
                        }
                    });
                }
            });
        }
    }

    // 监控钥匙串访问
    function monitorKeychainAccess() {
        log("开始监控钥匙串访问...");

        // 监控SecItemAdd
        const SecItemAdd = Module.findExportByName("Security", "SecItemAdd");
        if (SecItemAdd) {
            Interceptor.attach(SecItemAdd, {
                onEnter: function(args) {
                    const attributes = new ObjC.Object(args[0]);
                    log("应用添加钥匙串项目");

                    // 尝试获取服务和账户名
                    let service = "未知";
                    let account = "未知";

                    try {
                        const serviceData = attributes.objectForKey_("svce");
                        if (serviceData) {
                            service = serviceData.toString();
                        }

                        const accountData = attributes.objectForKey_("acct");
                        if (accountData) {
                            account = accountData.toString();
                        }
                    } catch (e) { }

                    addSensitiveApiAccess("SecItemAdd", {
                        service: service,
                        account: account
                    });

                    privacyData.keychain_access.push({
                        operation: "添加",
                        service: service,
                        account: account,
                        timestamp: new Date().toISOString()
                    });
                }
            });
        }

        // 监控SecItemCopyMatching
        const SecItemCopyMatching = Module.findExportByName("Security", "SecItemCopyMatching");
        if (SecItemCopyMatching) {
            Interceptor.attach(SecItemCopyMatching, {
                onEnter: function(args) {
                    const query = new ObjC.Object(args[0]);
                    log("应用查询钥匙串项目");

                    // 尝试获取服务和账户名
                    let service = "未知";
                    let account = "未知";

                    try {
                        const serviceData = query.objectForKey_("svce");
                        if (serviceData) {
                            service = serviceData.toString();
                        }

                        const accountData = query.objectForKey_("acct");
                        if (accountData) {
                            account = accountData.toString();
                        }
                    } catch (e) { }

                    addSensitiveApiAccess("SecItemCopyMatching", {
                        service: service,
                        account: account
                    });

                    privacyData.keychain_access.push({
                        operation: "查询",
                        service: service,
                        account: account,
                        timestamp: new Date().toISOString()
                    });
                }
            });
        }

        // 监控SecItemUpdate
        const SecItemUpdate = Module.findExportByName("Security", "SecItemUpdate");
        if (SecItemUpdate) {
            Interceptor.attach(SecItemUpdate, {
                onEnter: function(args) {
                    const query = new ObjC.Object(args[0]);
                    log("应用更新钥匙串项目");

                    // 尝试获取服务和账户名
                    let service = "未知";
                    let account = "未知";

                    try {
                        const serviceData = query.objectForKey_("svce");
                        if (serviceData) {
                            service = serviceData.toString();
                        }

                        const accountData = query.objectForKey_("acct");
                        if (accountData) {
                            account = accountData.toString();
                        }
                    } catch (e) { }

                    addSensitiveApiAccess("SecItemUpdate", {
                        service: service,
                        account: account
                    });

                    privacyData.keychain_access.push({
                        operation: "更新",
                        service: service,
                        account: account,
                        timestamp: new Date().toISOString()
                    });
                }
            });
        }

        // 监控SecItemDelete
        const SecItemDelete = Module.findExportByName("Security", "SecItemDelete");
        if (SecItemDelete) {
            Interceptor.attach(SecItemDelete, {
                onEnter: function(args) {
                    const query = new ObjC.Object(args[0]);
                    log("应用删除钥匙串项目");

                    // 尝试获取服务和账户名
                    let service = "未知";
                    let account = "未知";

                    try {
                        const serviceData = query.objectForKey_("svce");
                        if (serviceData) {
                            service = serviceData.toString();
                        }

                        const accountData = query.objectForKey_("acct");
                        if (accountData) {
                            account = accountData.toString();
                        }
                    } catch (e) { }

                    addSensitiveApiAccess("SecItemDelete", {
                        service: service,
                        account: account
                    });

                    privacyData.keychain_access.push({
                        operation: "删除",
                        service: service,
                        account: account,
                        timestamp: new Date().toISOString()
                    });
                }
            });
        }
    }

    // 入口函数
    function main() {
        log("隐私监控脚本已加载");

        // 监控位置服务
        monitorLocationServices();

        // 监控相机访问
        monitorCameraAccess();

        // 监控通讯录访问
        monitorContactsAccess();

        // 监控照片库访问
        monitorPhotoLibraryAccess();

        // 监控健康数据访问
        monitorHealthDataAccess();

        // 监控设备标识符访问
        monitorDeviceIdentifiers();

        // 监控剪贴板访问
        monitorClipboardAccess();

        // 监控钥匙串访问
        monitorKeychainAccess();

        // 定期保存数据
        setInterval(saveData, 5000);
    }

    // 启动监控
    main();
})();
