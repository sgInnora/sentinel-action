#!/usr/bin/env python3
"""
动态行为跟踪器

负责跟踪应用动态行为，识别运行时安全问题。

作者: Claude
日期: 2025年4月19日
版本: 0.1.0
"""

import json
import logging
import os
import re
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


# 配置日志
logger = logging.getLogger(__name__)


class DynamicBehaviorTracker:
    """动态行为跟踪器，分析应用运行时安全问题"""

    def __init__(self, runtime_monitor: Any) -> None:
        """
        初始化动态行为跟踪器

        参数:
            runtime_monitor (RuntimeMonitor): 运行时监控器
        """
        self.runtime_monitor = runtime_monitor

        # 定义敏感数据模式
        self.sensitive_patterns = [
            re.compile(r"password", re.IGNORECASE),
            re.compile(r"login", re.IGNORECASE),
            re.compile(r"auth[a-z]*", re.IGNORECASE),
            re.compile(r"token", re.IGNORECASE),
            re.compile(r"secret", re.IGNORECASE),
            re.compile(r"credential", re.IGNORECASE),
            re.compile(r"api[\s_\-]?key", re.IGNORECASE),
            re.compile(r"session", re.IGNORECASE),
            re.compile(r"account", re.IGNORECASE),
            re.compile(r"card", re.IGNORECASE),
            re.compile(r"[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}"),  # 信用卡号格式
        ]

        # 定义安全问题检查器
        self.security_checks = [
            self._check_insecure_http,
            self._check_sensitive_data_exposure,
            self._check_insecure_data_storage,
            self._check_weak_crypto,
            self._check_insecure_random,
            self._check_webview_issues,
        ]

    def track_behavior(self, session_id: Any) -> Any:
        """
        跟踪应用行为

        参数:
            session_id (str): 监控会话ID

        返回:
            dict: 行为跟踪结果
        """
        if not session_id:
            logger.warning("会话ID无效")
            return {}

        logger.info(f"跟踪会话 {session_id} 的应用行为")

        try:
            # 获取API调用记录
            api_calls = self.runtime_monitor.monitor_api_calls(session_id)

            # 获取网络活动记录
            network_activity = self.runtime_monitor.monitor_network_activity(session_id)

            # 获取文件访问记录
            file_access = self.runtime_monitor.monitor_file_access(session_id)

            # 整合行为数据
            behavior_data = {
                "api_calls": api_calls,
                "network_activity": network_activity,
                "file_access": file_access,
                "timestamp": time.time(),
            }

            return behavior_data

        except Exception as e:
            logger.error(f"跟踪应用行为时出错: {e}")
            return {}

    def detect_security_issues(self, behavior_data: Any) -> Any:
        """
        检测安全问题

        参数:
            behavior_data (dict): 行为数据

        返回:
            list: 安全问题列表
        """
        if not behavior_data:
            logger.warning("行为数据为空")
            return []

        logger.info("检测安全问题")

        try:
            # 运行所有安全检查
            issues = []

            for check in self.security_checks:
                try:
                    check_issues = check(behavior_data)
                    if check_issues:
                        issues.extend(check_issues)
                except Exception as e:
                    logger.error(f"运行安全检查 {check.__name__} 时出错: {e}")

            return issues

        except Exception as e:
            logger.error(f"检测安全问题时出错: {e}")
            return []

    def _check_insecure_http(self, behavior_data: Any) -> Any:
        """检查不安全的HTTP连接"""
        issues = []

        # 获取网络活动
        network_calls = behavior_data.get("network_activity", {}).get("calls", [])

        # 检查HTTP URL
        http_urls = []
        for call in network_calls:
            url = call.get("url", "")
            if url.startswith("http://"):
                http_urls.append(url)

        if http_urls:
            issues.append(
                {
                    "type": "insecure_http",
                    "severity": "medium",
                    "description": "应用使用不安全的HTTP连接",
                    "evidence": f"检测到 {len(http_urls)} 个HTTP URL，示例: {http_urls[0] if http_urls else ''}",
                    "recommendation": "使用HTTPS代替HTTP进行所有网络通信，确保启用App Transport Security (ATS)",
                }
            )

        return issues

    def _check_sensitive_data_exposure(self, behavior_data: Any) -> Any:
        """检查敏感数据泄露"""
        issues = []

        # 获取网络活动
        network_calls = behavior_data.get("network_activity", {}).get("calls", [])

        # 检查URL中的敏感数据
        sensitive_urls = []
        for call in network_calls:
            url = call.get("url", "")

            # 检查查询参数
            if "?" in url:
                query = url.split("?", 1)[1]

                for pattern in self.sensitive_patterns:
                    if pattern.search(query):
                        sensitive_urls.append({"url": url, "pattern": pattern.pattern})
                        break

        if sensitive_urls:
            issues.append(
                {
                    "type": "sensitive_data_in_url",
                    "severity": "high",
                    "description": "敏感数据在URL中传输",
                    "evidence": f"检测到 {len(sensitive_urls)} 个包含敏感数据的URL，示例匹配模式: {sensitive_urls[0]['pattern'] if sensitive_urls else ''}",
                    "recommendation": "避免在URL中传输敏感数据，使用POST请求体并启用HTTPS",
                }
            )

        # 检查HTTP头中的敏感数据
        sensitive_headers = []
        for call in network_calls:
            headers = call.get("headers", "{}")

            if isinstance(headers, str):
                try:
                    headers_dict = json.loads(headers)
                except json.JSONDecodeError:
                    headers_dict = {}
            else:
                headers_dict = headers

            for key, value in headers_dict.items():
                if key.lower() not in ["authorization", "cookie"]:  # 这些头部允许包含敏感数据
                    for pattern in self.sensitive_patterns:
                        if pattern.search(str(value)):
                            sensitive_headers.append({"header": key, "pattern": pattern.pattern})
                            break

        if sensitive_headers:
            issues.append(
                {
                    "type": "sensitive_data_in_headers",
                    "severity": "medium",
                    "description": "敏感数据在HTTP头中传输",
                    "evidence": f"检测到 {len(sensitive_headers)} 个包含敏感数据的HTTP头，示例: {sensitive_headers[0]['header'] if sensitive_headers else ''}",
                    "recommendation": "避免在自定义HTTP头中传输敏感数据，使用标准的授权头或安全cookie",
                }
            )

        return issues

    def _check_insecure_data_storage(self, behavior_data: Any) -> Any:
        """检查不安全的数据存储"""
        issues = []

        # 获取API调用
        api_calls = behavior_data.get("api_calls", {})
        storage_calls = api_calls.get("storage", [])

        # 检查NSUserDefaults中存储的敏感数据
        sensitive_keys = []
        for call in storage_calls:
            if call.get("api") == "NSUserDefaults.setObject":
                key = call.get("key", "")

                for pattern in self.sensitive_patterns:
                    if pattern.search(key):
                        sensitive_keys.append({"key": key, "pattern": pattern.pattern})
                        break

        if sensitive_keys:
            issues.append(
                {
                    "type": "sensitive_data_in_user_defaults",
                    "severity": "high",
                    "description": "敏感数据存储在NSUserDefaults中",
                    "evidence": f"检测到 {len(sensitive_keys)} 个包含敏感数据的NSUserDefaults键，示例: {sensitive_keys[0]['key'] if sensitive_keys else ''}",
                    "recommendation": "使用钥匙串(Keychain)存储敏感数据，不要使用NSUserDefaults、Property List或普通文件",
                }
            )

        # 获取文件访问
        file_access = behavior_data.get("file_access", {}).get("access", [])

        # 检查是否写入临时或文档目录的文件
        temp_writes = []
        for access in file_access:
            if access.get("operation") == "write_file":
                path = access.get("path", "")

                if "/tmp/" in path or "/Documents/" in path:
                    for pattern in self.sensitive_patterns:
                        if pattern.search(path):
                            temp_writes.append({"path": path, "pattern": pattern.pattern})
                            break

        if temp_writes:
            issues.append(
                {
                    "type": "sensitive_data_in_files",
                    "severity": "high",
                    "description": "敏感数据可能存储在不安全的文件中",
                    "evidence": f"检测到 {len(temp_writes)} 个可能包含敏感数据的文件写入，示例: {temp_writes[0]['path'] if temp_writes else ''}",
                    "recommendation": "使用钥匙串存储敏感数据，必要时对文件加密，使用适当的文件保护属性",
                }
            )

        return issues

    def _check_weak_crypto(self, behavior_data: Any) -> Any:
        """检查弱加密"""
        issues = []

        # 获取API调用
        api_calls = behavior_data.get("api_calls", {})
        crypto_calls = api_calls.get("crypto", [])

        # 检查是否使用弱加密
        weak_crypto = []
        for call in crypto_calls:
            if call.get("api") == "CCCrypt":
                algorithm = call.get("algorithm", 0)

                # 检查弱算法
                if algorithm in [1, 2, 3, 4]:  # DES, 3DES, RC4, RC2
                    weak_crypto.append(
                        {"algorithm": algorithm, "operation": call.get("operation", "")}
                    )

        if weak_crypto:
            issues.append(
                {
                    "type": "weak_cryptography",
                    "severity": "high",
                    "description": "应用使用弱加密算法",
                    "evidence": f"检测到 {len(weak_crypto)} 次弱加密算法使用，算法ID: {weak_crypto[0]['algorithm'] if weak_crypto else ''}",
                    "recommendation": "使用强加密算法如AES-256-GCM和SHA-256，避免使用DES、3DES、RC4和RC2",
                }
            )

        # 检查ECB模式
        ecb_mode = []
        for call in crypto_calls:
            if call.get("api") == "CCCrypt" and call.get("options", 0) & 1 == 1:  # ECB模式
                ecb_mode.append(
                    {"algorithm": call.get("algorithm", 0), "operation": call.get("operation", "")}
                )

        if ecb_mode:
            issues.append(
                {
                    "type": "insecure_crypto_mode",
                    "severity": "high",
                    "description": "应用使用不安全的ECB加密模式",
                    "evidence": f"检测到 {len(ecb_mode)} 次ECB模式使用",
                    "recommendation": "使用CBC、GCM或CTR模式代替ECB模式，确保使用适当的IV/nonce",
                }
            )

        return issues

    def _check_insecure_random(self, behavior_data: Any) -> Any:
        """检查不安全的随机数生成"""
        issues = []

        # 获取API调用
        api_calls = behavior_data.get("api_calls", {})

        # 由于运行时监控可能未捕获随机数API，这个检查可能不完整
        # 更完整的检查需要静态分析

        return issues

    def _check_webview_issues(self, behavior_data: Any) -> Any:
        """检查WebView问题"""
        issues = []

        # 获取API调用
        api_calls = behavior_data.get("api_calls", {})

        # 由于运行时监控可能未捕获WebView配置，这个检查可能不完整
        # 更完整的检查需要静态分析

        return issues

    def analyze_data_leakage(self, behavior_data: Any) -> Any:
        """
        分析数据泄漏

        参数:
            behavior_data (dict): 行为数据

        返回:
            list: 数据泄漏问题列表
        """
        if not behavior_data:
            logger.warning("行为数据为空")
            return []

        logger.info("分析数据泄漏")

        try:
            # 检查网络请求中的数据泄漏
            leakage_issues = []

            # 从不安全HTTP和敏感数据检查中获取问题
            insecure_http_issues = self._check_insecure_http(behavior_data)
            sensitive_data_issues = self._check_sensitive_data_exposure(behavior_data)

            leakage_issues.extend(insecure_http_issues)
            leakage_issues.extend(sensitive_data_issues)

            # 检查不安全的外部域通信
            network_calls = behavior_data.get("network_activity", {}).get("calls", [])
            domains = set()

            for call in network_calls:
                url = call.get("url", "")
                if url.startswith("http"):
                    try:
                        domain = urlparse(url).netloc
                        domains.add(domain)
                    except Exception:
                        pass

            # 检查可疑域名
            suspicious_domains = []
            for domain in domains:
                # 简单的检查 - 实际应用中可能需要更复杂的逻辑
                if "track" in domain or "analytic" in domain or "ad." in domain:
                    suspicious_domains.append(domain)

            if suspicious_domains:
                leakage_issues.append(
                    {
                        "type": "potential_tracking_domains",
                        "severity": "medium",
                        "description": "应用可能与跟踪或分析域通信",
                        "evidence": f"检测到 {len(suspicious_domains)} 个可疑域名，示例: {suspicious_domains[0] if suspicious_domains else ''}",
                        "recommendation": "审查应用的数据共享实践，确保用户隐私得到保护并符合法规要求",
                    }
                )

            return leakage_issues

        except Exception as e:
            logger.error(f"分析数据泄漏时出错: {e}")
            return []
