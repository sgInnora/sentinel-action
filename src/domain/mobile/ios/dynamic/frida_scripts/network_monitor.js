/*
 * network_monitor.js
 * iOS应用网络通信监控脚本
 *
 * 此脚本监控iOS应用的网络请求和响应，包括：
 * - HTTP/HTTPS请求
 * - NSURLSession API
 * - CFNetwork API
 * - Socket连接
 *
 * 作者: Innora安全研究团队
 * 日期: 2025-04-12
 */

(function() {
    'use strict';

    // 存储监控数据
    const networkData = {
        http_requests: [],
        socket_connections: [],
        ssl_pinning_detected: false,
        api_endpoints: [],
        data_sent: [],
        data_received: []
    };

    // 限制存储的数据量
    const MAX_ENTRIES = 100;

    // 日志输出函数
    function log(message) {
        console.log("[NetworkMonitor] " + message);
    }

    // 将数据保存到全局变量
    function saveData() {
        if (!global.behaviorData) {
            global.behaviorData = {};
        }
        global.behaviorData.network = networkData;
    }

    // 监控NSURLSession的dataTaskWithRequest方法
    function hookNSURLSession() {
        log("开始监控NSURLSession...");

        // 获取NSURLSession类
        const NSURLSession = ObjC.classes.NSURLSession;

        if (!NSURLSession) {
            log("未找到NSURLSession类");
            return;
        }

        // 监控dataTaskWithRequest方法
        Interceptor.attach(NSURLSession["- dataTaskWithRequest:"].implementation, {
            onEnter: function(args) {
                const request = new ObjC.Object(args[2]);
                const url = request.URL().absoluteString().toString();
                const method = request.HTTPMethod().toString();
                const headers = request.allHTTPHeaderFields() ?
                                request.allHTTPHeaderFields().toString() : "{}";

                let body = "";
                const httpBody = request.HTTPBody();
                if (httpBody) {
                    const bodyData = new ObjC.Object(httpBody);
                    const bodyStr = ObjC.classes.NSString.alloc()
                                    .initWithData_encoding_(bodyData, 4); // NSUTF8StringEncoding
                    body = bodyStr.toString();
                }

                // 记录请求数据
                if (networkData.http_requests.length >= MAX_ENTRIES) {
                    networkData.http_requests.shift();
                }

                networkData.http_requests.push({
                    url: url,
                    method: method,
                    headers: headers,
                    body: body,
                    timestamp: new Date().toISOString()
                });

                // 将URL添加到API端点列表
                if (!networkData.api_endpoints.includes(url)) {
                    networkData.api_endpoints.push(url);
                }

                // 记录发送数据
                if (body && body.length > 0) {
                    if (networkData.data_sent.length >= MAX_ENTRIES) {
                        networkData.data_sent.shift();
                    }
                    networkData.data_sent.push({
                        url: url,
                        data: body.substring(0, 1000), // 限制大小
                        timestamp: new Date().toISOString()
                    });
                }

                log(`捕获HTTP请求: ${method} ${url}`);
                saveData();
            }
        });

        // 监控完成回调
        const NSURLSessionDataDelegateProto = ObjC.protocols.NSURLSessionDataDelegate;
        if (NSURLSessionDataDelegateProto) {
            const didReceiveData = NSURLSessionDataDelegateProto["- URLSession:dataTask:didReceiveData:"];
            if (didReceiveData) {
                Interceptor.attach(didReceiveData.implementation, {
                    onEnter: function(args) {
                        const dataTask = new ObjC.Object(args[2]);
                        const receivedData = new ObjC.Object(args[3]);

                        // 尝试获取URL
                        let url = "未知URL";
                        if (dataTask.originalRequest) {
                            const request = dataTask.originalRequest();
                            if (request.URL) {
                                url = request.URL().absoluteString().toString();
                            }
                        }

                        // 尝试将数据转换为字符串
                        let dataStr = "";
                        try {
                            const nsstr = ObjC.classes.NSString.alloc()
                                        .initWithData_encoding_(receivedData, 4); // NSUTF8StringEncoding
                            if (nsstr) {
                                dataStr = nsstr.toString().substring(0, 1000); // 限制大小
                            }
                        } catch (e) {
                            dataStr = "<无法转换为字符串的二进制数据>";
                        }

                        // 记录接收数据
                        if (dataStr && dataStr.length > 0) {
                            if (networkData.data_received.length >= MAX_ENTRIES) {
                                networkData.data_received.shift();
                            }
                            networkData.data_received.push({
                                url: url,
                                data: dataStr,
                                timestamp: new Date().toISOString()
                            });
                        }

                        log(`接收数据: ${url}`);
                        saveData();
                    }
                });
            }
        }
    }

    // 监控CFNetwork API
    function hookCFNetwork() {
        log("开始监控CFNetwork...");

        // 监控CFHTTPMessageCreateRequest函数
        const CFHTTPMessageCreateRequest = Module.findExportByName("CoreFoundation", "CFHTTPMessageCreateRequest");
        if (CFHTTPMessageCreateRequest) {
            Interceptor.attach(CFHTTPMessageCreateRequest, {
                onEnter: function(args) {
                    // 参数: CFAllocatorRef allocator, CFStringRef requestMethod, CFURLRef url, CFStringRef httpVersion
                    const method = ObjC.Object(args[1]).toString();
                    const url = ObjC.Object(args[2]).toString();

                    log(`捕获CFNetwork请求: ${method} ${url}`);

                    // 记录请求
                    if (networkData.http_requests.length >= MAX_ENTRIES) {
                        networkData.http_requests.shift();
                    }
                    networkData.http_requests.push({
                        url: url,
                        method: method,
                        headers: "{}",
                        body: "",
                        source: "CFNetwork",
                        timestamp: new Date().toISOString()
                    });

                    // 将URL添加到API端点列表
                    if (!networkData.api_endpoints.includes(url)) {
                        networkData.api_endpoints.push(url);
                    }

                    saveData();
                }
            });
        }
    }

    // 监控Socket API
    function hookSocket() {
        log("开始监控Socket连接...");

        // 监控socket函数
        const socket = Module.findExportByName(null, "socket");
        if (socket) {
            Interceptor.attach(socket, {
                onEnter: function(args) {
                    this.domain = args[0].toInt32();
                    this.type = args[1].toInt32();
                    this.protocol = args[2].toInt32();
                },
                onLeave: function(retval) {
                    const socketFd = retval.toInt32();
                    if (socketFd > 0) {
                        log(`创建Socket: fd=${socketFd}, domain=${this.domain}, type=${this.type}, protocol=${this.protocol}`);

                        // 记录Socket连接
                        if (networkData.socket_connections.length >= MAX_ENTRIES) {
                            networkData.socket_connections.shift();
                        }
                        networkData.socket_connections.push({
                            fd: socketFd,
                            domain: this.domain,
                            type: this.type,
                            protocol: this.protocol,
                            timestamp: new Date().toISOString()
                        });

                        saveData();
                    }
                }
            });
        }

        // 监控connect函数
        const connect = Module.findExportByName(null, "connect");
        if (connect) {
            Interceptor.attach(connect, {
                onEnter: function(args) {
                    this.socketFd = args[0].toInt32();

                    // 尝试获取地址信息
                    const sockAddr = args[1];
                    const sockAddrIn = sockAddr.readPointer();
                    if (sockAddrIn) {
                        // 解析sockaddr_in结构
                        const sa_family = sockAddr.add(0x1).readU8();
                        if (sa_family === 2) { // AF_INET
                            // 获取端口(大端序)
                            this.port = Socket.ntohs(sockAddr.add(0x2).readU16());

                            // 获取IP(网络字节序)
                            const ip = [];
                            for (let i = 0; i < 4; i++) {
                                ip.push(sockAddr.add(0x4 + i).readU8());
                            }
                            this.ip = ip.join('.');

                            log(`连接Socket: fd=${this.socketFd}, 地址=${this.ip}:${this.port}`);

                            // 更新Socket连接信息
                            for (let i = 0; i < networkData.socket_connections.length; i++) {
                                if (networkData.socket_connections[i].fd === this.socketFd) {
                                    networkData.socket_connections[i].ip = this.ip;
                                    networkData.socket_connections[i].port = this.port;
                                    break;
                                }
                            }

                            saveData();
                        }
                    }
                }
            });
        }
    }

    // 监控SSL证书验证
    function hookSSLValidation() {
        log("开始监控SSL证书验证...");

        // 监控SecTrustEvaluate函数
        const SecTrustEvaluate = Module.findExportByName("Security", "SecTrustEvaluate");
        if (SecTrustEvaluate) {
            Interceptor.attach(SecTrustEvaluate, {
                onEnter: function(args) {
                    this.trust = args[0];
                },
                onLeave: function(retval) {
                    log("检测到证书验证调用: SecTrustEvaluate");
                }
            });
        }

        // 监控SSL Pinning
        const SecTrustSetAnchorCertificates = Module.findExportByName("Security", "SecTrustSetAnchorCertificates");
        if (SecTrustSetAnchorCertificates) {
            Interceptor.attach(SecTrustSetAnchorCertificates, {
                onEnter: function(args) {
                    log("检测到可能的SSL Pinning: SecTrustSetAnchorCertificates");
                    networkData.ssl_pinning_detected = true;
                    saveData();
                }
            });
        }
    }

    // 入口函数
    function main() {
        log("网络监控脚本已加载");

        // 挂钩NSURLSession API
        hookNSURLSession();

        // 挂钩CFNetwork API
        hookCFNetwork();

        // 挂钩Socket API
        hookSocket();

        // 挂钩SSL验证
        hookSSLValidation();

        // 定期保存数据
        setInterval(saveData, 5000);
    }

    // 启动监控
    main();
})();
