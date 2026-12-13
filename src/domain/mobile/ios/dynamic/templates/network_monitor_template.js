/*
 * network_monitor_template.js
 * iOS应用网络通信监控脚本模板
 *
 * 此脚本模板用于生成网络监控脚本，可以通过替换以下变量:
 * - {{$APP_BUNDLE_ID$}} - 应用的Bundle ID
 * - {{$LOG_LEVEL$}} - 日志级别 (info, debug, warning, error)
 * - {{$MAX_CAPTURE_SIZE$}} - 最大捕获数据大小(字节)
 * - {{$SAVE_ENCRYPTED_TRAFFIC$}} - 是否保存加密流量 (true/false)
 * - {{$DOMAINS_BLACKLIST$}} - 不监控的域名列表，JSON数组格式
 *
 * 作者: Innora安全研究团队
 * 日期: 2025-04-12
 */

(function() {
    'use strict';

    // 可配置变量
    const CONFIG = {
        APP_BUNDLE_ID: "{{$APP_BUNDLE_ID$}}",
        LOG_LEVEL: "{{$LOG_LEVEL$}}",
        MAX_CAPTURE_SIZE: {{$MAX_CAPTURE_SIZE$}},
        SAVE_ENCRYPTED_TRAFFIC: {{$SAVE_ENCRYPTED_TRAFFIC$}},
        DOMAINS_BLACKLIST: {{$DOMAINS_BLACKLIST$}}
    };

    // 存储监控数据
    const networkData = {
        http_requests: [],
        socket_connections: [],
        ssl_pinning_detected: false,
        api_endpoints: [],
        data_sent: [],
        data_received: []
    };

    // 日志输出函数
    function log(message) {
        console.log("[NetworkMonitor] " + message);
    }

    // 网络监控逻辑将在这里实现
    // ...

    // 将数据保存到全局变量
    function saveData() {
        if (!global.behaviorData) {
            global.behaviorData = {};
        }
        global.behaviorData.network = networkData;
    }

    // 启动监控
    log("网络监控模板已加载");
})();
