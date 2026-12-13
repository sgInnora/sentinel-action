#!/usr/bin/env python3
"""
运行时监控器

负责监控应用运行时行为，包括API调用、网络活动和文件访问。

作者: Claude
日期: 2025年4月19日
版本: 0.1.0
"""

import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from src.domain.mobile.dynamic.frida_cli import frida_cli


# 配置日志
logger = logging.getLogger(__name__)


class RuntimeMonitor:
    """运行时监控器，监控应用运行时行为"""

    def __init__(self) -> None:
        """初始化运行时监控器"""
        self.monitoring_sessions = {}
        self.temp_dir = tempfile.mkdtemp(prefix="runtime_monitor_")

    def start_monitoring(self, process_id: Any) -> None:
        """
        开始监控进程

        参数:
            process_id (str): 进程ID

        返回:
            str: 监控会话ID
        """
        if not process_id:
            logger.warning("进程ID无效")
            return None

        logger.info(f"开始监控进程: {process_id}")

        try:
            # 创建会话ID
            session_id = f"session_{int(time.time())}_{process_id}"

            # 创建会话目录
            session_dir = os.path.join(self.temp_dir, session_id)
            os.makedirs(session_dir, exist_ok=True)

            # 初始化会话数据
            self.monitoring_sessions[session_id] = {
                "process_id": process_id,
                "start_time": time.time(),
                "session_dir": session_dir,
                "api_calls": [],
                "network_activity": [],
                "file_access": [],
            }

            # 开始Frida监控
            self._start_frida_monitoring(session_id, process_id)

            logger.info(f"监控会话已启动: {session_id}")
            return session_id

        except Exception as e:
            logger.error(f"启动监控会话时出错: {e}")
            return None

    def _start_frida_monitoring(self, session_id: Any, process_id: Any) -> bool:
        """启动Frida监控"""
        try:
            # 检查Frida是否可用
            try:
                subprocess.check_call([frida_cli(), "--version"], stdout=subprocess.PIPE)
            except (FileNotFoundError, subprocess.CalledProcessError):
                logger.warning("Frida不可用，无法启动API监控")
                return False

            # 创建Frida脚本
            script_path = self._create_frida_script(session_id)

            # 启动Frida
            cmd = [frida_cli(), "-p", process_id, "-l", script_path]

            # 创建输出文件
            output_path = os.path.join(
                self.monitoring_sessions[session_id]["session_dir"], "frida_output.json"
            )
            with open(output_path, "w", encoding="utf-8") as f:
                process = subprocess.Popen(cmd, stdout=f, stderr=subprocess.PIPE)

            # 保存进程
            self.monitoring_sessions[session_id]["frida_process"] = process
            self.monitoring_sessions[session_id]["frida_output"] = output_path

            logger.info(f"Frida监控已启动，输出: {output_path}")
            return True

        except Exception as e:
            logger.error(f"启动Frida监控时出错: {e}")
            return False

    def _create_frida_script(self, session_id: Any) -> Any:
        """创建Frida脚本"""
        script_content = """
'use strict';

// iOS API监控脚本
var monitoring = {
    networkCalls: [],
    fileAccess: [],
    apiCalls: [],
    securityRelated: []
};

// 监控网络API
function monitorNetworkAPIs() {
    // 监控NSURLSession
    var NSURLSession = ObjC.classes.NSURLSession;
    if (NSURLSession) {
        Interceptor.attach(NSURLSession['- dataTaskWithRequest:completionHandler:'].implementation, {
            onEnter: function(args) {
                var request = new ObjC.Object(args[2]);
                var url = request.URL().absoluteString().toString();
                var method = request.HTTPMethod().toString();
                var headers = request.allHTTPHeaderFields() ? request.allHTTPHeaderFields().toString() : "{}";

                monitoring.networkCalls.push({
                    type: 'NSURLSession',
                    url: url,
                    method: method,
                    headers: headers,
                    timestamp: new Date().toISOString()
                });

                console.log(JSON.stringify({
                    type: 'network',
                    data: {
                        type: 'NSURLSession',
                        url: url,
                        method: method,
                        headers: headers,
                        timestamp: new Date().toISOString()
                    }
                }));
            }
        });
    }

    // 监控NSURLConnection
    var NSURLConnection = ObjC.classes.NSURLConnection;
    if (NSURLConnection) {
        Interceptor.attach(NSURLConnection['+ sendSynchronousRequest:returningResponse:error:'].implementation, {
            onEnter: function(args) {
                var request = new ObjC.Object(args[2]);
                var url = request.URL().absoluteString().toString();
                var method = request.HTTPMethod().toString();

                monitoring.networkCalls.push({
                    type: 'NSURLConnection',
                    url: url,
                    method: method,
                    timestamp: new Date().toISOString()
                });

                console.log(JSON.stringify({
                    type: 'network',
                    data: {
                        type: 'NSURLConnection',
                        url: url,
                        method: method,
                        timestamp: new Date().toISOString()
                    }
                }));
            }
        });
    }
}

// 监控文件访问
function monitorFileAccess() {
    // 监控NSFileManager
    var NSFileManager = ObjC.classes.NSFileManager;
    if (NSFileManager) {
        // 监控文件读取
        Interceptor.attach(NSFileManager['- contentsOfDirectoryAtPath:error:'].implementation, {
            onEnter: function(args) {
                var path = new ObjC.Object(args[2]).toString();

                monitoring.fileAccess.push({
                    operation: 'read_directory',
                    path: path,
                    timestamp: new Date().toISOString()
                });

                console.log(JSON.stringify({
                    type: 'file_access',
                    data: {
                        operation: 'read_directory',
                        path: path,
                        timestamp: new Date().toISOString()
                    }
                }));
            }
        });

        // 监控文件写入
        Interceptor.attach(NSFileManager['- createFileAtPath:contents:attributes:'].implementation, {
            onEnter: function(args) {
                var path = new ObjC.Object(args[2]).toString();

                monitoring.fileAccess.push({
                    operation: 'write_file',
                    path: path,
                    timestamp: new Date().toISOString()
                });

                console.log(JSON.stringify({
                    type: 'file_access',
                    data: {
                        operation: 'write_file',
                        path: path,
                        timestamp: new Date().toISOString()
                    }
                }));
            }
        });
    }
}

// 监控安全相关API
function monitorSecurityAPIs() {
    // 监控钥匙串访问
    var SecItemAdd = Module.findExportByName("Security", "SecItemAdd");
    if (SecItemAdd) {
        Interceptor.attach(SecItemAdd, {
            onEnter: function(args) {
                monitoring.securityRelated.push({
                    api: 'SecItemAdd',
                    timestamp: new Date().toISOString()
                });

                console.log(JSON.stringify({
                    type: 'api_call',
                    data: {
                        api: 'SecItemAdd',
                        category: 'security',
                        timestamp: new Date().toISOString()
                    }
                }));
            }
        });
    }

    var SecItemCopyMatching = Module.findExportByName("Security", "SecItemCopyMatching");
    if (SecItemCopyMatching) {
        Interceptor.attach(SecItemCopyMatching, {
            onEnter: function(args) {
                monitoring.securityRelated.push({
                    api: 'SecItemCopyMatching',
                    timestamp: new Date().toISOString()
                });

                console.log(JSON.stringify({
                    type: 'api_call',
                    data: {
                        api: 'SecItemCopyMatching',
                        category: 'security',
                        timestamp: new Date().toISOString()
                    }
                }));
            }
        });
    }

    // 监控加密API
    var CCCrypt = Module.findExportByName("libcommonCrypto.dylib", "CCCrypt");
    if (CCCrypt) {
        Interceptor.attach(CCCrypt, {
            onEnter: function(args) {
                var op = args[0].toInt32();
                var alg = args[1].toInt32();
                var options = args[2].toInt32();

                monitoring.securityRelated.push({
                    api: 'CCCrypt',
                    operation: op === 0 ? 'encrypt' : 'decrypt',
                    algorithm: alg,
                    options: options,
                    timestamp: new Date().toISOString()
                });

                console.log(JSON.stringify({
                    type: 'api_call',
                    data: {
                        api: 'CCCrypt',
                        operation: op === 0 ? 'encrypt' : 'decrypt',
                        algorithm: alg,
                        options: options,
                        category: 'crypto',
                        timestamp: new Date().toISOString()
                    }
                }));
            }
        });
    }
}

// 监控通用API调用
function monitorGeneralAPIs() {
    // 监控用户默认设置
    var NSUserDefaults = ObjC.classes.NSUserDefaults;
    if (NSUserDefaults) {
        Interceptor.attach(NSUserDefaults['- objectForKey:'].implementation, {
            onEnter: function(args) {
                var key = new ObjC.Object(args[2]).toString();

                monitoring.apiCalls.push({
                    api: 'NSUserDefaults.objectForKey',
                    key: key,
                    timestamp: new Date().toISOString()
                });

                console.log(JSON.stringify({
                    type: 'api_call',
                    data: {
                        api: 'NSUserDefaults.objectForKey',
                        key: key,
                        category: 'storage',
                        timestamp: new Date().toISOString()
                    }
                }));
            }
        });

        Interceptor.attach(NSUserDefaults['- setObject:forKey:'].implementation, {
            onEnter: function(args) {
                var key = new ObjC.Object(args[3]).toString();

                monitoring.apiCalls.push({
                    api: 'NSUserDefaults.setObject',
                    key: key,
                    timestamp: new Date().toISOString()
                });

                console.log(JSON.stringify({
                    type: 'api_call',
                    data: {
                        api: 'NSUserDefaults.setObject',
                        key: key,
                        category: 'storage',
                        timestamp: new Date().toISOString()
                    }
                }));
            }
        });
    }
}

// 启动监控
setTimeout(function() {
    monitorNetworkAPIs();
    monitorFileAccess();
    monitorSecurityAPIs();
    monitorGeneralAPIs();

    console.log(JSON.stringify({
        type: 'monitoring_started',
        timestamp: new Date().toISOString()
    }));
}, 1000);
"""

        # 保存脚本
        script_path = os.path.join(
            self.monitoring_sessions[session_id]["session_dir"], "monitor.js"
        )
        with open(script_path, "w", encoding="utf-8") as f:
            f.write(script_content)

        return script_path

    def monitor_api_calls(self, session_id: Any) -> Any:
        """
        监控API调用

        参数:
            session_id (str): 监控会话ID

        返回:
            dict: API调用记录
        """
        if session_id not in self.monitoring_sessions:
            logger.warning(f"找不到监控会话: {session_id}")
            return {}

        logger.info(f"获取会话 {session_id} 的API调用记录")

        try:
            # 处理Frida输出
            output_path = self.monitoring_sessions[session_id].get("frida_output")

            if not output_path or not os.path.exists(output_path):
                logger.warning(f"找不到Frida输出文件: {output_path}")
                return {}

            # 读取输出文件
            with open(output_path, encoding="utf-8") as f:
                content = f.read()

            # 解析JSON行
            api_calls = []

            for line in content.strip().split("\n"):
                try:
                    data = json.loads(line)
                    if data.get("type") == "api_call":
                        api_calls.append(data.get("data", {}))
                except json.JSONDecodeError:
                    continue

            # 按类别分组
            result = {}

            for call in api_calls:
                category = call.get("category", "other")
                if category not in result:
                    result[category] = []

                result[category].append(call)

            # 添加统计信息
            result["stats"] = {
                "total_calls": len(api_calls),
                "categories": {
                    category: len(calls)
                    for category, calls in result.items()
                    if category != "stats"
                },
            }

            return result

        except Exception as e:
            logger.error(f"获取API调用记录时出错: {e}")
            return {}

    def monitor_network_activity(self, session_id: Any) -> Any:
        """
        监控网络活动

        参数:
            session_id (str): 监控会话ID

        返回:
            dict: 网络活动记录
        """
        if session_id not in self.monitoring_sessions:
            logger.warning(f"找不到监控会话: {session_id}")
            return {}

        logger.info(f"获取会话 {session_id} 的网络活动记录")

        try:
            # 处理Frida输出
            output_path = self.monitoring_sessions[session_id].get("frida_output")

            if not output_path or not os.path.exists(output_path):
                logger.warning(f"找不到Frida输出文件: {output_path}")
                return {}

            # 读取输出文件
            with open(output_path, encoding="utf-8") as f:
                content = f.read()

            # 解析JSON行
            network_calls = []

            for line in content.strip().split("\n"):
                try:
                    data = json.loads(line)
                    if data.get("type") == "network":
                        network_calls.append(data.get("data", {}))
                except json.JSONDecodeError:
                    continue

            # 提取域名
            domains = set()
            for call in network_calls:
                url = call.get("url", "")
                if url.startswith("http"):
                    try:
                        from urllib.parse import urlparse

                        domain = urlparse(url).netloc
                        domains.add(domain)
                    except Exception:
                        pass

            # 返回结果
            result = {
                "calls": network_calls,
                "domains": list(domains),
                "count": len(network_calls),
                "domains_count": len(domains),
            }

            return result

        except Exception as e:
            logger.error(f"获取网络活动记录时出错: {e}")
            return {}

    def monitor_file_access(self, session_id: Any) -> Any:
        """
        监控文件访问

        参数:
            session_id (str): 监控会话ID

        返回:
            dict: 文件访问记录
        """
        if session_id not in self.monitoring_sessions:
            logger.warning(f"找不到监控会话: {session_id}")
            return {}

        logger.info(f"获取会话 {session_id} 的文件访问记录")

        try:
            # 处理Frida输出
            output_path = self.monitoring_sessions[session_id].get("frida_output")

            if not output_path or not os.path.exists(output_path):
                logger.warning(f"找不到Frida输出文件: {output_path}")
                return {}

            # 读取输出文件
            with open(output_path, encoding="utf-8") as f:
                content = f.read()

            # 解析JSON行
            file_access = []

            for line in content.strip().split("\n"):
                try:
                    data = json.loads(line)
                    if data.get("type") == "file_access":
                        file_access.append(data.get("data", {}))
                except json.JSONDecodeError:
                    continue

            # 按操作类型分组
            operations = {}

            for access in file_access:
                operation = access.get("operation", "other")
                if operation not in operations:
                    operations[operation] = []

                operations[operation].append(access)

            # 返回结果
            result = {
                "access": file_access,
                "operations": operations,
                "count": len(file_access),
                "operations_count": {op: len(accesses) for op, accesses in operations.items()},
            }

            return result

        except Exception as e:
            logger.error(f"获取文件访问记录时出错: {e}")
            return {}

    def stop_monitoring(self, session_id: Any) -> bool:
        """
        停止监控

        参数:
            session_id (str): 监控会话ID

        返回:
            boolean: 是否成功
        """
        if session_id not in self.monitoring_sessions:
            logger.warning(f"找不到监控会话: {session_id}")
            return False

        logger.info(f"停止会话 {session_id} 的监控")

        try:
            # 停止Frida进程
            frida_process = self.monitoring_sessions[session_id].get("frida_process")
            if frida_process:
                frida_process.terminate()

            # 更新会话状态
            self.monitoring_sessions[session_id]["end_time"] = time.time()
            self.monitoring_sessions[session_id]["duration"] = (
                self.monitoring_sessions[session_id]["end_time"]
                - self.monitoring_sessions[session_id]["start_time"]
            )

            logger.info(f"会话 {session_id} 的监控已停止")
            return True

        except Exception as e:
            logger.error(f"停止监控时出错: {e}")
            return False

    def cleanup(self) -> None:
        """清理资源"""
        logger.info("清理监控资源")

        # 停止所有会话
        for session_id in list(self.monitoring_sessions.keys()):
            self.stop_monitoring(session_id)

        # 清理临时目录
        if os.path.exists(self.temp_dir):
            import shutil

            shutil.rmtree(self.temp_dir, ignore_errors=True)
