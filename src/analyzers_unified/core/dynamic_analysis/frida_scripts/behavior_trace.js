/*
 * 行为追踪脚本
 * ============
 *
 * 全面追踪应用的运行时行为，构建完整的行为模型
 * 用于深度分析和异常行为检测
 */

// 行为数据存储
const behaviorData = {
    activities: [],          // Activity生命周期
    services: [],           // Service操作
    broadcasts: [],         // 广播接收
    contentProviders: [],   // 内容提供者访问
    permissions: [],        // 权限请求
    components: [],         // 组件交互
    intents: [],           // Intent操作
    ipc: [],               // IPC通信
    threads: [],           // 线程创建
    behaviors: {}          // 行为模式统计
};

// 行为分类
const BehaviorTypes = {
    LIFECYCLE: 'lifecycle',
    PERMISSION: 'permission',
    NETWORK: 'network',
    STORAGE: 'storage',
    IPC: 'ipc',
    COMPONENT: 'component',
    THREAD: 'thread',
    CRYPTO: 'crypto',
    SENSITIVE: 'sensitive'
};

// 记录行为
function recordBehavior(type, category, details) {
    const behavior = {
        type: type,
        category: category,
        details: details,
        timestamp: new Date().toISOString(),
        thread: Java.use('java.lang.Thread').currentThread().getName(),
        stackTrace: getFilteredStackTrace()
    };

    // 更新统计
    const key = `${type}.${category}`;
    behaviorData.behaviors[key] = (behaviorData.behaviors[key] || 0) + 1;

    // 发送行为数据
    send({
        type: 'behavior_trace',
        data: behavior
    });

    return behavior;
}

// 获取过滤后的堆栈（去除系统调用）
function getFilteredStackTrace() {
    const stackTrace = Java.use("android.util.Log").getStackTraceString(
        Java.use("java.lang.Exception").$new()
    );

    // 过滤系统包名
    const lines = stackTrace.split('\n');
    const filtered = lines.filter(line => {
        return !line.includes('java.lang.') &&
               !line.includes('android.os.') &&
               !line.includes('com.android.internal.') &&
               !line.includes('dalvik.system.');
    });

    return filtered.slice(0, 10).join('\n'); // 只保留前10行
}

// Activity生命周期追踪
function traceActivityLifecycle() {
    try {
        const Activity = Java.use('android.app.Activity');

        // onCreate
        Activity.onCreate.overload('android.os.Bundle').implementation = function(savedInstanceState) {
            const activityName = this.getClass().getName();
            const behavior = recordBehavior(
                BehaviorTypes.LIFECYCLE,
                'activity.onCreate',
                { activity: activityName }
            );

            behaviorData.activities.push({
                name: activityName,
                event: 'onCreate',
                timestamp: behavior.timestamp
            });

            return this.onCreate(savedInstanceState);
        };

        // onStart
        Activity.onStart.implementation = function() {
            recordBehavior(
                BehaviorTypes.LIFECYCLE,
                'activity.onStart',
                { activity: this.getClass().getName() }
            );

            return this.onStart();
        };

        // onResume
        Activity.onResume.implementation = function() {
            recordBehavior(
                BehaviorTypes.LIFECYCLE,
                'activity.onResume',
                { activity: this.getClass().getName() }
            );

            return this.onResume();
        };

        // onPause
        Activity.onPause.implementation = function() {
            recordBehavior(
                BehaviorTypes.LIFECYCLE,
                'activity.onPause',
                { activity: this.getClass().getName() }
            );

            return this.onPause();
        };

        // onStop
        Activity.onStop.implementation = function() {
            recordBehavior(
                BehaviorTypes.LIFECYCLE,
                'activity.onStop',
                { activity: this.getClass().getName() }
            );

            return this.onStop();
        };

        // onDestroy
        Activity.onDestroy.implementation = function() {
            recordBehavior(
                BehaviorTypes.LIFECYCLE,
                'activity.onDestroy',
                { activity: this.getClass().getName() }
            );

            return this.onDestroy();
        };

        console.log('[+] Activity lifecycle tracking enabled');

    } catch (e) {
        console.log('[-] Activity lifecycle hook error: ' + e);
    }
}

// Service追踪
function traceServices() {
    try {
        const Service = Java.use('android.app.Service');
        const Context = Java.use('android.content.Context');

        // Service onCreate
        Service.onCreate.implementation = function() {
            const serviceName = this.getClass().getName();

            recordBehavior(
                BehaviorTypes.LIFECYCLE,
                'service.onCreate',
                { service: serviceName }
            );

            behaviorData.services.push({
                name: serviceName,
                event: 'onCreate',
                timestamp: new Date().toISOString()
            });

            return this.onCreate();
        };

        // startService
        Context.startService.implementation = function(intent) {
            const component = intent.getComponent();
            const action = intent.getAction();

            recordBehavior(
                BehaviorTypes.COMPONENT,
                'context.startService',
                {
                    component: component ? component.getClassName() : null,
                    action: action,
                    extras: extractIntentExtras(intent)
                }
            );

            return this.startService(intent);
        };

        // bindService
        Context.bindService.implementation = function(intent, conn, flags) {
            const component = intent.getComponent();

            recordBehavior(
                BehaviorTypes.COMPONENT,
                'context.bindService',
                {
                    component: component ? component.getClassName() : null,
                    flags: flags
                }
            );

            return this.bindService(intent, conn, flags);
        };

        console.log('[+] Service tracking enabled');

    } catch (e) {
        console.log('[-] Service hook error: ' + e);
    }
}

// 广播追踪
function traceBroadcasts() {
    try {
        const Context = Java.use('android.content.Context');
        const BroadcastReceiver = Java.use('android.content.BroadcastReceiver');

        // sendBroadcast
        Context.sendBroadcast.overload('android.content.Intent').implementation = function(intent) {
            const action = intent.getAction();

            recordBehavior(
                BehaviorTypes.COMPONENT,
                'context.sendBroadcast',
                {
                    action: action,
                    extras: extractIntentExtras(intent),
                    dataString: intent.getDataString()
                }
            );

            behaviorData.broadcasts.push({
                type: 'send',
                action: action,
                timestamp: new Date().toISOString()
            });

            return this.sendBroadcast(intent);
        };

        // registerReceiver
        Context.registerReceiver.overload('android.content.BroadcastReceiver', 'android.content.IntentFilter').implementation = function(receiver, filter) {
            const actions = [];
            for (let i = 0; i < filter.countActions(); i++) {
                actions.push(filter.getAction(i));
            }

            recordBehavior(
                BehaviorTypes.COMPONENT,
                'context.registerReceiver',
                {
                    receiver: receiver ? receiver.getClass().getName() : 'null',
                    actions: actions
                }
            );

            return this.registerReceiver(receiver, filter);
        };

        // BroadcastReceiver.onReceive
        BroadcastReceiver.onReceive.implementation = function(context, intent) {
            const action = intent.getAction();

            recordBehavior(
                BehaviorTypes.COMPONENT,
                'broadcastReceiver.onReceive',
                {
                    receiver: this.getClass().getName(),
                    action: action,
                    extras: extractIntentExtras(intent)
                }
            );

            behaviorData.broadcasts.push({
                type: 'receive',
                receiver: this.getClass().getName(),
                action: action,
                timestamp: new Date().toISOString()
            });

            return this.onReceive(context, intent);
        };

        console.log('[+] Broadcast tracking enabled');

    } catch (e) {
        console.log('[-] Broadcast hook error: ' + e);
    }
}

// ContentProvider追踪
function traceContentProviders() {
    try {
        const ContentResolver = Java.use('android.content.ContentResolver');

        // query
        ContentResolver.query.overload('android.net.Uri', '[Ljava.lang.String;', 'java.lang.String', '[Ljava.lang.String;', 'java.lang.String').implementation = function(uri, projection, selection, selectionArgs, sortOrder) {
            recordBehavior(
                BehaviorTypes.STORAGE,
                'contentResolver.query',
                {
                    uri: uri.toString(),
                    projection: projection ? Java.array('java.lang.String', projection) : null,
                    selection: selection
                }
            );

            behaviorData.contentProviders.push({
                operation: 'query',
                uri: uri.toString(),
                timestamp: new Date().toISOString()
            });

            return this.query(uri, projection, selection, selectionArgs, sortOrder);
        };

        // insert
        ContentResolver.insert.overload('android.net.Uri', 'android.content.ContentValues').implementation = function(uri, values) {
            recordBehavior(
                BehaviorTypes.STORAGE,
                'contentResolver.insert',
                {
                    uri: uri.toString(),
                    valuesCount: values ? values.size() : 0
                }
            );

            return this.insert(uri, values);
        };

        // update
        ContentResolver.update.overload('android.net.Uri', 'android.content.ContentValues', 'java.lang.String', '[Ljava.lang.String;').implementation = function(uri, values, where, selectionArgs) {
            recordBehavior(
                BehaviorTypes.STORAGE,
                'contentResolver.update',
                {
                    uri: uri.toString(),
                    where: where
                }
            );

            return this.update(uri, values, where, selectionArgs);
        };

        // delete
        ContentResolver.delete.overload('android.net.Uri', 'java.lang.String', '[Ljava.lang.String;').implementation = function(uri, where, selectionArgs) {
            recordBehavior(
                BehaviorTypes.STORAGE,
                'contentResolver.delete',
                {
                    uri: uri.toString(),
                    where: where
                }
            );

            return this.delete(uri, where, selectionArgs);
        };

        console.log('[+] ContentProvider tracking enabled');

    } catch (e) {
        console.log('[-] ContentProvider hook error: ' + e);
    }
}

// 权限追踪
function tracePermissions() {
    try {
        const ContextWrapper = Java.use('android.content.ContextWrapper');
        const ActivityCompat = Java.use('android.support.v4.app.ActivityCompat');

        // checkSelfPermission
        ContextWrapper.checkSelfPermission.implementation = function(permission) {
            const result = this.checkSelfPermission(permission);

            recordBehavior(
                BehaviorTypes.PERMISSION,
                'context.checkSelfPermission',
                {
                    permission: permission,
                    granted: result === 0
                }
            );

            behaviorData.permissions.push({
                operation: 'check',
                permission: permission,
                granted: result === 0,
                timestamp: new Date().toISOString()
            });

            return result;
        };

        // 尝试Hook requestPermissions
        try {
            ActivityCompat.requestPermissions.implementation = function(activity, permissions, requestCode) {
                const permArray = Java.array('java.lang.String', permissions);

                recordBehavior(
                    BehaviorTypes.PERMISSION,
                    'activityCompat.requestPermissions',
                    {
                        permissions: permArray,
                        requestCode: requestCode
                    }
                );

                behaviorData.permissions.push({
                    operation: 'request',
                    permissions: permArray,
                    requestCode: requestCode,
                    timestamp: new Date().toISOString()
                });

                return this.requestPermissions(activity, permissions, requestCode);
            };
        } catch (e) {
            // ActivityCompat可能不存在
        }

        console.log('[+] Permission tracking enabled');

    } catch (e) {
        console.log('[-] Permission hook error: ' + e);
    }
}

// Intent追踪
function traceIntents() {
    try {
        const Intent = Java.use('android.content.Intent');
        const PendingIntent = Java.use('android.app.PendingIntent');

        // Intent构造函数
        Intent.$init.overload('java.lang.String').implementation = function(action) {
            this.$init(action);

            recordBehavior(
                BehaviorTypes.COMPONENT,
                'intent.create',
                {
                    action: action,
                    type: 'action'
                }
            );

            behaviorData.intents.push({
                action: action,
                timestamp: new Date().toISOString()
            });
        };

        Intent.$init.overload('android.content.Context', 'java.lang.Class').implementation = function(context, cls) {
            this.$init(context, cls);

            recordBehavior(
                BehaviorTypes.COMPONENT,
                'intent.create',
                {
                    targetClass: cls.getName(),
                    type: 'explicit'
                }
            );
        };

        // setComponent
        Intent.setComponent.implementation = function(component) {
            recordBehavior(
                BehaviorTypes.COMPONENT,
                'intent.setComponent',
                {
                    className: component.getClassName(),
                    packageName: component.getPackageName()
                }
            );

            return this.setComponent(component);
        };

        // PendingIntent
        PendingIntent.getActivity.implementation = function(context, requestCode, intent, flags) {
            recordBehavior(
                BehaviorTypes.COMPONENT,
                'pendingIntent.getActivity',
                {
                    requestCode: requestCode,
                    flags: flags,
                    action: intent ? intent.getAction() : null
                }
            );

            return this.getActivity(context, requestCode, intent, flags);
        };

        console.log('[+] Intent tracking enabled');

    } catch (e) {
        console.log('[-] Intent hook error: ' + e);
    }
}

// 线程追踪
function traceThreads() {
    try {
        const Thread = Java.use('java.lang.Thread');
        const AsyncTask = Java.use('android.os.AsyncTask');
        const Handler = Java.use('android.os.Handler');

        // Thread creation
        Thread.$init.overload('java.lang.Runnable').implementation = function(runnable) {
            this.$init(runnable);

            const threadName = this.getName();

            recordBehavior(
                BehaviorTypes.THREAD,
                'thread.create',
                {
                    name: threadName,
                    runnable: runnable ? runnable.getClass().getName() : null
                }
            );

            behaviorData.threads.push({
                name: threadName,
                created: new Date().toISOString()
            });
        };

        // Thread.start
        Thread.start.implementation = function() {
            recordBehavior(
                BehaviorTypes.THREAD,
                'thread.start',
                {
                    name: this.getName(),
                    id: this.getId()
                }
            );

            return this.start();
        };

        // AsyncTask
        AsyncTask.execute.overload('[Ljava.lang.Object;').implementation = function(params) {
            recordBehavior(
                BehaviorTypes.THREAD,
                'asyncTask.execute',
                {
                    taskClass: this.getClass().getName()
                }
            );

            return this.execute(params);
        };

        // Handler
        Handler.post.implementation = function(runnable) {
            recordBehavior(
                BehaviorTypes.THREAD,
                'handler.post',
                {
                    runnable: runnable.getClass().getName()
                }
            );

            return this.post(runnable);
        };

        console.log('[+] Thread tracking enabled');

    } catch (e) {
        console.log('[-] Thread hook error: ' + e);
    }
}

// IPC追踪
function traceIPC() {
    try {
        const Binder = Java.use('android.os.Binder');
        const Parcel = Java.use('android.os.Parcel');

        // Binder transaction
        Binder.transact.implementation = function(code, data, reply, flags) {
            const callingPid = Binder.getCallingPid();
            const callingUid = Binder.getCallingUid();

            recordBehavior(
                BehaviorTypes.IPC,
                'binder.transact',
                {
                    code: code,
                    flags: flags,
                    callingPid: callingPid,
                    callingUid: callingUid,
                    dataSize: data ? data.dataSize() : 0
                }
            );

            behaviorData.ipc.push({
                type: 'binder',
                code: code,
                callingPid: callingPid,
                timestamp: new Date().toISOString()
            });

            return this.transact(code, data, reply, flags);
        };

        console.log('[+] IPC tracking enabled');

    } catch (e) {
        console.log('[-] IPC hook error: ' + e);
    }
}

// 提取Intent extras
function extractIntentExtras(intent) {
    try {
        const extras = intent.getExtras();
        if (!extras) return {};

        const result = {};
        const keys = extras.keySet().toArray();

        for (let i = 0; i < keys.length && i < 10; i++) { // 限制最多10个key
            const key = keys[i].toString();
            try {
                const value = extras.get(key);
                result[key] = value ? value.toString() : 'null';
            } catch (e) {
                result[key] = '[error]';
            }
        }

        return result;
    } catch (e) {
        return {};
    }
}

// 行为模式分析
function analyzeBehaviorPatterns() {
    // 每30秒分析一次行为模式
    setInterval(function() {
        const patterns = {
            totalBehaviors: Object.values(behaviorData.behaviors).reduce((a, b) => a + b, 0),
            topBehaviors: [],
            suspiciousPatterns: [],
            timestamp: new Date().toISOString()
        };

        // 找出最频繁的行为
        const sortedBehaviors = Object.entries(behaviorData.behaviors)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 10);

        patterns.topBehaviors = sortedBehaviors.map(([behavior, count]) => ({
            behavior: behavior,
            count: count,
            percentage: (count / patterns.totalBehaviors * 100).toFixed(2) + '%'
        }));

        // 检测可疑模式
        // 1. 短时间内大量权限请求
        const recentPermissions = behaviorData.permissions.filter(p => {
            const age = Date.now() - new Date(p.timestamp).getTime();
            return age < 60000; // 最近1分钟
        });

        if (recentPermissions.length > 5) {
            patterns.suspiciousPatterns.push({
                type: 'excessive_permission_requests',
                count: recentPermissions.length,
                details: 'Too many permission requests in short time'
            });
        }

        // 2. 后台服务频繁启动
        const recentServices = behaviorData.services.filter(s => {
            const age = Date.now() - new Date(s.timestamp).getTime();
            return age < 300000 && s.event === 'onCreate'; // 最近5分钟
        });

        if (recentServices.length > 10) {
            patterns.suspiciousPatterns.push({
                type: 'excessive_service_creation',
                count: recentServices.length,
                details: 'Too many services created'
            });
        }

        // 3. 大量线程创建
        if (behaviorData.threads.length > 50) {
            patterns.suspiciousPatterns.push({
                type: 'excessive_threading',
                count: behaviorData.threads.length,
                details: 'Too many threads created'
            });
        }

        // 发送分析结果
        send({
            type: 'behavior_analysis',
            data: patterns
        });

    }, 30000);
}

// RPC导出函数
rpc.exports = {
    // 获取完整行为数据
    getBehaviorData: function() {
        return behaviorData;
    },

    // 获取行为统计
    getBehaviorStats: function() {
        return {
            behaviors: behaviorData.behaviors,
            totalActivities: behaviorData.activities.length,
            totalServices: behaviorData.services.length,
            totalBroadcasts: behaviorData.broadcasts.length,
            totalPermissions: behaviorData.permissions.length,
            totalThreads: behaviorData.threads.length,
            totalIPC: behaviorData.ipc.length
        };
    },

    // 获取特定类型的行为
    getBehaviorsByType: function(type) {
        const behaviors = [];

        // 根据类型筛选
        switch(type) {
            case 'activities':
                return behaviorData.activities;
            case 'services':
                return behaviorData.services;
            case 'broadcasts':
                return behaviorData.broadcasts;
            case 'permissions':
                return behaviorData.permissions;
            case 'threads':
                return behaviorData.threads;
            case 'ipc':
                return behaviorData.ipc;
            default:
                return behaviors;
        }
    },

    // 清空数据
    clearData: function() {
        behaviorData.activities = [];
        behaviorData.services = [];
        behaviorData.broadcasts = [];
        behaviorData.contentProviders = [];
        behaviorData.permissions = [];
        behaviorData.components = [];
        behaviorData.intents = [];
        behaviorData.ipc = [];
        behaviorData.threads = [];
        behaviorData.behaviors = {};
        return { success: true };
    },

    // 导出行为时间线
    getTimeline: function() {
        const timeline = [];

        // 合并所有带时间戳的事件
        const allEvents = [
            ...behaviorData.activities.map(e => ({...e, type: 'activity'})),
            ...behaviorData.services.map(e => ({...e, type: 'service'})),
            ...behaviorData.broadcasts.map(e => ({...e, type: 'broadcast'})),
            ...behaviorData.permissions.map(e => ({...e, type: 'permission'})),
            ...behaviorData.threads.map(e => ({...e, type: 'thread', timestamp: e.created}))
        ];

        // 按时间排序
        allEvents.sort((a, b) =>
            new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
        );

        return allEvents;
    }
};

// 主函数
Java.perform(function() {
    console.log('[+] Behavior Trace starting...');

    // 启动所有追踪
    traceActivityLifecycle();
    traceServices();
    traceBroadcasts();
    traceContentProviders();
    tracePermissions();
    traceIntents();
    traceThreads();
    traceIPC();

    // 启动行为模式分析
    analyzeBehaviorPatterns();

    console.log('[+] Behavior Trace initialized successfully');

    // 发送初始化完成消息
    send({
        type: 'behavior_trace_ready',
        data: {
            timestamp: new Date().toISOString(),
            trackers: [
                'activities', 'services', 'broadcasts',
                'contentProviders', 'permissions', 'intents',
                'threads', 'ipc'
            ]
        }
    });
});
