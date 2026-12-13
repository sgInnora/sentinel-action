/*
 * API监控脚本
 * ===========
 *
 * 全面监控Android应用的API调用，包括敏感API、网络请求、文件操作等
 * 自动检测敏感数据泄露和危险操作
 */

// 配置参数
const CONFIG = {
    // 是否记录完整参数
    logFullArgs: true,
    // 是否记录返回值
    logReturnValue: true,
    // 是否记录调用栈
    logStackTrace: false,
    // 敏感数据模式
    sensitivePatterns: [
        /[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/, // Email
        /\b(?:\d{3}[-.]?)?\d{3}[-.]?\d{4}\b/, // Phone
        /\b\d{16}\b/, // Credit Card
        /-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----/, // Private Key
        /[a-zA-Z0-9]{32,}/ // API Keys
    ]
};

// 监控统计
const stats = {
    apiCalls: {},
    sensitiveData: [],
    networkRequests: [],
    fileOperations: [],
    cryptoOperations: []
};

// 工具函数
function getStackTrace() {
    return Java.use("android.util.Log").getStackTraceString(
        Java.use("java.lang.Exception").$new()
    );
}

function checkSensitiveData(data) {
    if (!data || typeof data !== 'string') return null;

    for (let pattern of CONFIG.sensitivePatterns) {
        const match = data.match(pattern);
        if (match) {
            return {
                type: pattern.source,
                value: match[0],
                context: data.substring(Math.max(0, match.index - 50), match.index + match[0].length + 50)
            };
        }
    }
    return null;
}

function logApiCall(category, method, args, ret) {
    const timestamp = new Date().toISOString();
    const callInfo = {
        timestamp: timestamp,
        category: category,
        method: method,
        args: CONFIG.logFullArgs ? args : '[hidden]',
        return: CONFIG.logReturnValue ? ret : '[hidden]',
        stackTrace: CONFIG.logStackTrace ? getStackTrace() : null
    };

    // 更新统计
    const key = `${category}.${method}`;
    stats.apiCalls[key] = (stats.apiCalls[key] || 0) + 1;

    // 发送到主机
    send({
        type: 'api_call',
        data: callInfo
    });

    return callInfo;
}

// 网络请求监控
function hookNetworkAPIs() {
    try {
        // OkHttp3
        const OkHttpClient = Java.use("okhttp3.OkHttpClient");
        const Request = Java.use("okhttp3.Request");
        const Response = Java.use("okhttp3.Response");

        OkHttpClient.newCall.implementation = function(request) {
            const url = request.url().toString();
            const method = request.method();
            const headers = {};

            const headerIterator = request.headers().iterator();
            while (headerIterator.hasNext()) {
                const header = headerIterator.next();
                headers[header.getFirst()] = header.getSecond();
            }

            const networkInfo = {
                url: url,
                method: method,
                headers: headers,
                timestamp: new Date().toISOString()
            };

            stats.networkRequests.push(networkInfo);

            send({
                type: 'network_request',
                data: networkInfo
            });

            return this.newCall(request);
        };

        // HttpURLConnection
        const HttpURLConnection = Java.use("java.net.HttpURLConnection");

        HttpURLConnection.connect.implementation = function() {
            const url = this.getURL().toString();
            const method = this.getRequestMethod();

            logApiCall('Network', 'HttpURLConnection.connect', {
                url: url,
                method: method
            }, null);

            return this.connect();
        };

    } catch (e) {
        console.log("[-] Network hook error: " + e);
    }
}

// 文件操作监控
function hookFileAPIs() {
    try {
        const File = Java.use("java.io.File");
        const FileInputStream = Java.use("java.io.FileInputStream");
        const FileOutputStream = Java.use("java.io.FileOutputStream");

        // 文件读取
        FileInputStream.$init.overload('java.io.File').implementation = function(file) {
            const path = file.getAbsolutePath();

            const fileOp = {
                operation: 'read',
                path: path,
                timestamp: new Date().toISOString()
            };

            stats.fileOperations.push(fileOp);

            logApiCall('File', 'FileInputStream', {path: path}, null);

            return this.$init(file);
        };

        // 文件写入
        FileOutputStream.$init.overload('java.io.File').implementation = function(file) {
            const path = file.getAbsolutePath();

            const fileOp = {
                operation: 'write',
                path: path,
                timestamp: new Date().toISOString()
            };

            stats.fileOperations.push(fileOp);

            logApiCall('File', 'FileOutputStream', {path: path}, null);

            return this.$init(file);
        };

        // 文件删除
        File.delete.implementation = function() {
            const path = this.getAbsolutePath();

            logApiCall('File', 'delete', {path: path}, null);

            return this.delete();
        };

    } catch (e) {
        console.log("[-] File hook error: " + e);
    }
}

// 加密API监控
function hookCryptoAPIs() {
    try {
        // Cipher
        const Cipher = Java.use("javax.crypto.Cipher");

        Cipher.getInstance.overload('java.lang.String').implementation = function(algorithm) {
            const cryptoOp = {
                operation: 'cipher_init',
                algorithm: algorithm,
                timestamp: new Date().toISOString()
            };

            stats.cryptoOperations.push(cryptoOp);

            logApiCall('Crypto', 'Cipher.getInstance', {algorithm: algorithm}, null);

            return this.getInstance(algorithm);
        };

        // MessageDigest
        const MessageDigest = Java.use("java.security.MessageDigest");

        MessageDigest.getInstance.overload('java.lang.String').implementation = function(algorithm) {
            logApiCall('Crypto', 'MessageDigest.getInstance', {algorithm: algorithm}, null);

            return this.getInstance(algorithm);
        };

        // SecretKeySpec
        const SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");

        SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function(keyBytes, algorithm) {
            const key = Java.array('byte', keyBytes);
            const keyHex = bytesToHex(key);

            const sensitive = checkSensitiveData(keyHex);
            if (sensitive) {
                stats.sensitiveData.push({
                    type: 'crypto_key',
                    value: keyHex,
                    algorithm: algorithm,
                    timestamp: new Date().toISOString()
                });

                send({
                    type: 'sensitive_data',
                    data: {
                        category: 'crypto_key',
                        algorithm: algorithm,
                        key_length: key.length
                    }
                });
            }

            logApiCall('Crypto', 'SecretKeySpec', {
                algorithm: algorithm,
                keyLength: key.length
            }, null);

            return this.$init(keyBytes, algorithm);
        };

    } catch (e) {
        console.log("[-] Crypto hook error: " + e);
    }
}

// 权限相关API监控
function hookPermissionAPIs() {
    try {
        const ContextWrapper = Java.use("android.content.ContextWrapper");

        // checkSelfPermission
        ContextWrapper.checkSelfPermission.implementation = function(permission) {
            const result = this.checkSelfPermission(permission);

            logApiCall('Permission', 'checkSelfPermission', {
                permission: permission,
                result: result === 0 ? 'GRANTED' : 'DENIED'
            }, result);

            return result;
        };

    } catch (e) {
        console.log("[-] Permission hook error: " + e);
    }
}

// SharedPreferences监控
function hookSharedPreferences() {
    try {
        const SharedPreferencesImpl = Java.use("android.app.SharedPreferencesImpl");
        const EditorImpl = Java.use("android.app.SharedPreferencesImpl$EditorImpl");

        // getString
        SharedPreferencesImpl.getString.implementation = function(key, defValue) {
            const value = this.getString(key, defValue);

            const sensitive = checkSensitiveData(value);
            if (sensitive) {
                stats.sensitiveData.push({
                    type: 'shared_preferences',
                    key: key,
                    value: sensitive.value,
                    timestamp: new Date().toISOString()
                });
            }

            logApiCall('SharedPreferences', 'getString', {
                key: key
            }, CONFIG.logReturnValue ? value : '[hidden]');

            return value;
        };

        // putString
        EditorImpl.putString.implementation = function(key, value) {
            const sensitive = checkSensitiveData(value);
            if (sensitive) {
                send({
                    type: 'sensitive_data_write',
                    data: {
                        storage: 'shared_preferences',
                        key: key,
                        sensitive_type: sensitive.type
                    }
                });
            }

            logApiCall('SharedPreferences', 'putString', {
                key: key,
                value: CONFIG.logFullArgs ? value : '[hidden]'
            }, null);

            return this.putString(key, value);
        };

    } catch (e) {
        console.log("[-] SharedPreferences hook error: " + e);
    }
}

// 数据库操作监控
function hookDatabaseAPIs() {
    try {
        const SQLiteDatabase = Java.use("android.database.sqlite.SQLiteDatabase");

        // rawQuery
        SQLiteDatabase.rawQuery.overload('java.lang.String', '[Ljava.lang.String;').implementation = function(sql, selectionArgs) {
            logApiCall('Database', 'rawQuery', {
                sql: sql,
                args: selectionArgs
            }, null);

            return this.rawQuery(sql, selectionArgs);
        };

        // execSQL
        SQLiteDatabase.execSQL.overload('java.lang.String').implementation = function(sql) {
            logApiCall('Database', 'execSQL', {
                sql: sql
            }, null);

            return this.execSQL(sql);
        };

    } catch (e) {
        console.log("[-] Database hook error: " + e);
    }
}

// 反射API监控
function hookReflectionAPIs() {
    try {
        const Class = Java.use("java.lang.Class");
        const Method = Java.use("java.lang.reflect.Method");

        // Class.forName
        Class.forName.overload('java.lang.String').implementation = function(className) {
            logApiCall('Reflection', 'Class.forName', {
                className: className
            }, null);

            return this.forName(className);
        };

        // Method.invoke
        Method.invoke.implementation = function(obj, args) {
            const methodName = this.getName();
            const className = this.getDeclaringClass().getName();

            logApiCall('Reflection', 'Method.invoke', {
                class: className,
                method: methodName
            }, null);

            return this.invoke(obj, args);
        };

    } catch (e) {
        console.log("[-] Reflection hook error: " + e);
    }
}

// 工具函数：字节数组转十六进制
function bytesToHex(bytes) {
    const hex = [];
    for (let i = 0; i < bytes.length; i++) {
        const b = bytes[i] & 0xff;
        const h = b.toString(16);
        hex.push(h.length === 1 ? '0' + h : h);
    }
    return hex.join('');
}

// 周期性报告统计信息
function startStatsReporter() {
    setInterval(function() {
        send({
            type: 'stats_report',
            data: {
                apiCalls: stats.apiCalls,
                sensitiveDataCount: stats.sensitiveData.length,
                networkRequestsCount: stats.networkRequests.length,
                fileOperationsCount: stats.fileOperations.length,
                cryptoOperationsCount: stats.cryptoOperations.length,
                timestamp: new Date().toISOString()
            }
        });
    }, 30000); // 每30秒报告一次
}

// RPC导出函数
rpc.exports = {
    // 获取完整统计信息
    getStats: function() {
        return stats;
    },

    // 清空统计信息
    clearStats: function() {
        stats.apiCalls = {};
        stats.sensitiveData = [];
        stats.networkRequests = [];
        stats.fileOperations = [];
        stats.cryptoOperations = [];
        return { success: true };
    },

    // 更新配置
    updateConfig: function(newConfig) {
        Object.assign(CONFIG, newConfig);
        return { success: true, config: CONFIG };
    },

    // 获取敏感数据
    getSensitiveData: function() {
        return stats.sensitiveData;
    }
};

// 主函数
Java.perform(function() {
    console.log("[+] API Monitor started");

    // Hook各类API
    hookNetworkAPIs();
    hookFileAPIs();
    hookCryptoAPIs();
    hookPermissionAPIs();
    hookSharedPreferences();
    hookDatabaseAPIs();
    hookReflectionAPIs();

    // 启动统计报告器
    startStatsReporter();

    console.log("[+] API Monitor initialized successfully");

    send({
        type: 'monitor_ready',
        data: {
            timestamp: new Date().toISOString(),
            config: CONFIG
        }
    });
});
