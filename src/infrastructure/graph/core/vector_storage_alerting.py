"""
向量存储告警系统模块

提供向量存储监控指标异常的告警机制，
支持多种通知渠道（邮件、Webhook、日志等）。
"""

import datetime
import json
import logging
import os
import smtplib
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import requests

from .utils import Singleton

# 导入向量存储趋势分析器
from .vector_storage_trend_analyzer import Anomaly, AnomalySeverity, VectorStorageTrendAnalyzer


# 设置日志
logger = logging.getLogger(__name__)


class AlertChannel(Enum):
    """告警渠道"""

    EMAIL = "email"  # 电子邮件
    WEBHOOK = "webhook"  # Webhook
    LOG = "log"  # 日志
    CONSOLE = "console"  # 控制台


@dataclass
class AlertRecipient:
    """告警接收者"""

    name: str  # 接收者名称
    channels: Dict[AlertChannel, Any]  # 渠道配置
    severity_threshold: AnomalySeverity = AnomalySeverity.MEDIUM  # 最低告警严重程度
    active: bool = True  # 是否激活


@dataclass
class EmailConfig:
    """邮件配置"""

    server: str  # 邮件服务器
    port: int  # 端口
    username: str  # 用户名
    password: str  # 密码
    use_tls: bool = True  # 是否使用TLS
    from_address: str = ""  # 发件人地址
    subject_prefix: str = "[向量存储告警] "  # 主题前缀


@dataclass
class WebhookConfig:
    """Webhook配置"""

    url: str  # Webhook URL
    method: str = "POST"  # HTTP方法
    headers: Dict[str, str] = field(default_factory=dict)  # HTTP头
    timeout: int = 10  # 超时时间（秒）


@dataclass
class LogConfig:
    """日志配置"""

    log_file: Optional[str] = None  # 日志文件
    log_level: str = "WARNING"  # 日志级别


@dataclass
class ConsoleConfig:
    """控制台配置"""

    color_output: bool = True  # 是否使用彩色输出


@dataclass
class AlertConfig:
    """告警配置"""

    min_interval: int = 300  # 最小告警间隔（秒）
    max_daily: int = 100  # 每日最大告警数
    enabled: bool = True  # 是否启用告警
    email: Optional[EmailConfig] = None  # 邮件配置
    webhook: Optional[WebhookConfig] = None  # Webhook配置
    log: Optional[LogConfig] = None  # 日志配置
    console: Optional[ConsoleConfig] = None  # 控制台配置
    recipients: List[AlertRecipient] = field(default_factory=list)  # 接收者列表


class Alert:
    """告警"""

    def __init__(self, anomaly: Anomaly, timestamp: float = None) -> None:
        """
        初始化告警

        Args:
            anomaly: 异常记录
            timestamp: 告警时间戳
        """
        self.anomaly = anomaly
        self.timestamp = timestamp or time.time()
        self.sent_channels: Dict[AlertChannel, List[str]] = {}  # 已发送的渠道和接收者

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            告警字典
        """
        return {
            "anomaly": self.anomaly.to_dict(),
            "timestamp": self.timestamp,
            "datetime": datetime.datetime.fromtimestamp(self.timestamp).strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "sent_channels": {
                channel.value: recipients for channel, recipients in self.sent_channels.items()
            },
        }

    def was_sent_to(self, channel: AlertChannel, recipient_name: str) -> bool:
        """
        检查是否已发送给指定渠道和接收者

        Args:
            channel: 渠道
            recipient_name: 接收者名称

        Returns:
            是否已发送
        """
        if channel not in self.sent_channels:
            return False
        return recipient_name in self.sent_channels[channel]

    def mark_sent(self, channel: AlertChannel, recipient_name: str) -> None:
        """
        标记为已发送

        Args:
            channel: 渠道
            recipient_name: 接收者名称
        """
        if channel not in self.sent_channels:
            self.sent_channels[channel] = []
        if recipient_name not in self.sent_channels[channel]:
            self.sent_channels[channel].append(recipient_name)


class VectorStorageAlertManager(metaclass=Singleton):
    """
    向量存储告警管理器

    管理向量存储监控指标异常的告警机制，支持多种通知渠道。
    """

    def __init__(
        self,
        trend_analyzer: VectorStorageTrendAnalyzer,
        config: AlertConfig = None,
        check_interval: int = 60,
        enable_alerts: bool = True,
        alert_log_path: Optional[str] = "./alert_logs",
    ):
        """
        初始化向量存储告警管理器

        Args:
            trend_analyzer: 向量存储趋势分析器
            config: 告警配置
            check_interval: 检查间隔（秒）
            enable_alerts: 是否启用告警
            alert_log_path: 告警日志路径
        """
        self.trend_analyzer = trend_analyzer
        self.config = config or AlertConfig()
        self.check_interval = check_interval
        self.enable_alerts = enable_alerts
        self.alert_log_path = alert_log_path

        # 告警历史
        self.alerts: List[Alert] = []
        self.max_alerts = 1000  # 最多保存1000个告警记录

        # 最后检查时间
        self.last_check_time = 0

        # 今日告警计数
        self.daily_alert_count = 0
        self.daily_reset_time = self._get_next_day_time()

        # 检查线程
        self.check_thread = None
        self.stop_event = threading.Event()

        # 创建接收者
        self._initialize_recipients()

        # 启动检查线程
        if self.enable_alerts:
            self._start_alert_check()

        # 加载告警历史
        self._load_alerts()

    def _initialize_recipients(self) -> None:
        """初始化接收者"""
        # 如果没有配置接收者，添加默认日志接收者
        if not self.config.recipients:
            log_config = self.config.log or LogConfig()
            self.config.recipients.append(
                AlertRecipient(
                    name="default_log",
                    channels={AlertChannel.LOG: log_config},
                    severity_threshold=AnomalySeverity.LOW,
                    active=True,
                )
            )

    def _start_alert_check(self) -> None:
        """启动告警检查线程"""

        def check_alerts() -> None:
            while not self.stop_event.is_set():
                try:
                    # 检查是否需要重置每日告警计数
                    now = time.time()
                    if now >= self.daily_reset_time:
                        self.daily_alert_count = 0
                        self.daily_reset_time = self._get_next_day_time()

                    # 检查是否启用告警
                    if self.config.enabled and self.daily_alert_count < self.config.max_daily:
                        self._check_for_alerts()

                except Exception as e:
                    logger.error(f"告警检查线程发生错误: {e}")

                # 等待检查间隔
                self.stop_event.wait(self.check_interval)

        self.check_thread = threading.Thread(target=check_alerts, daemon=True)
        self.check_thread.start()

    def _get_next_day_time(self) -> float:
        """
        获取下一个自然日的时间戳

        Returns:
            时间戳
        """
        now = datetime.datetime.now()
        tomorrow = now.replace(hour=0, minute=0, second=0, microsecond=0) + datetime.timedelta(
            days=1
        )
        return datetime.datetime.timestamp(tomorrow)

    def _check_for_alerts(self) -> None:
        """检查是否需要发送告警"""
        # 检查是否需要跳过检查（最小告警间隔）
        now = time.time()
        if now - self.last_check_time < self.config.min_interval:
            return

        try:
            # 获取未确认的异常
            anomalies = self.trend_analyzer.get_anomalies(acknowledged=False)

            # 更新最后检查时间
            self.last_check_time = now

            # 如果没有异常，则返回
            if not anomalies:
                return

            # 处理每个异常
            for anomaly_dict in anomalies:
                # 创建Anomaly对象
                anomaly = Anomaly(
                    metric_type=anomaly_dict["metric_type"],
                    operation=anomaly_dict["operation"],
                    timestamp=anomaly_dict["timestamp"],
                    value=anomaly_dict["value"],
                    anomaly_type=anomaly_dict["anomaly_type"],
                    severity=anomaly_dict["severity"],
                    expected_value=anomaly_dict.get("expected_value"),
                    description=anomaly_dict.get("description"),
                )

                # 创建告警
                alert = Alert(anomaly=anomaly)

                # 发送告警
                if self._should_send_alert(alert):
                    self._send_alert(alert)

                    # 添加到告警历史
                    self.alerts.append(alert)

                    # 限制告警历史数量
                    if len(self.alerts) > self.max_alerts:
                        self.alerts = self.alerts[-self.max_alerts :]

                    # 增加每日告警计数
                    self.daily_alert_count += 1

                    # 如果达到每日最大告警数，则停止检查
                    if self.daily_alert_count >= self.config.max_daily:
                        logger.warning(f"已达到每日最大告警数 {self.config.max_daily}")
                        break

            # 保存告警历史
            self._save_alerts()

        except Exception as e:
            logger.error(f"检查告警时发生错误: {e}")

    def _should_send_alert(self, alert: Alert) -> bool:
        """
        检查是否应该发送告警

        Args:
            alert: 告警

        Returns:
            是否应该发送
        """
        # 检查是否已经发送过该异常的告警
        for existing_alert in self.alerts:
            if (
                existing_alert.anomaly.metric_type == alert.anomaly.metric_type
                and existing_alert.anomaly.operation == alert.anomaly.operation
                and existing_alert.anomaly.anomaly_type == alert.anomaly.anomaly_type
                and alert.timestamp - existing_alert.timestamp < self.config.min_interval
            ):
                return False

        # 检查是否有接收者
        has_recipient = False
        for recipient in self.config.recipients:
            if (
                recipient.active
                and alert.anomaly.severity.value >= recipient.severity_threshold.value
            ):
                has_recipient = True
                break

        return has_recipient

    def _send_alert(self, alert: Alert) -> None:
        """
        发送告警

        Args:
            alert: 告警
        """
        # 为每个接收者发送告警
        for recipient in self.config.recipients:
            # 检查接收者是否激活
            if not recipient.active:
                continue

            # 检查告警严重程度是否达到接收者阈值
            if alert.anomaly.severity.value < recipient.severity_threshold.value:
                continue

            # 为每个渠道发送告警
            for channel, config in recipient.channels.items():
                try:
                    # 检查是否已发送给该渠道和接收者
                    if alert.was_sent_to(channel, recipient.name):
                        continue

                    # 根据渠道类型发送告警
                    if channel == AlertChannel.EMAIL:
                        self._send_email_alert(alert, recipient, config)
                    elif channel == AlertChannel.WEBHOOK:
                        self._send_webhook_alert(alert, recipient, config)
                    elif channel == AlertChannel.LOG:
                        self._send_log_alert(alert, recipient, config)
                    elif channel == AlertChannel.CONSOLE:
                        self._send_console_alert(alert, recipient, config)

                    # 标记为已发送
                    alert.mark_sent(channel, recipient.name)

                except Exception as e:
                    logger.error(
                        f"发送告警到接收者 {recipient.name} 的 {channel.value} 渠道时发生错误: {e}"
                    )

    def _send_email_alert(
        self, alert: Alert, recipient: AlertRecipient, config: EmailConfig
    ) -> None:
        """
        发送邮件告警

        Args:
            alert: 告警
            recipient: 接收者
            config: 邮件配置
        """
        if not config or not config.server or not config.username or not config.password:
            logger.error(f"邮件配置不完整，无法发送告警到接收者 {recipient.name}")
            return

        try:
            # 创建邮件
            msg = MIMEMultipart()
            msg["From"] = config.from_address or config.username
            msg["To"] = recipient.name
            msg["Subject"] = f"{config.subject_prefix}{alert.anomaly.description}"

            # 构建邮件正文
            body = self._format_alert_message(alert, html=True)
            msg.attach(MIMEText(body, "html"))

            # 发送邮件
            with smtplib.SMTP(config.server, config.port) as server:
                if config.use_tls:
                    server.starttls()
                server.login(config.username, config.password)
                server.send_message(msg)

            logger.info(f"已发送邮件告警到接收者 {recipient.name}")

        except Exception as e:
            logger.error(f"发送邮件告警时发生错误: {e}")
            raise

    def _send_webhook_alert(
        self, alert: Alert, recipient: AlertRecipient, config: WebhookConfig
    ) -> None:
        """
        发送Webhook告警

        Args:
            alert: 告警
            recipient: 接收者
            config: Webhook配置
        """
        if not config or not config.url:
            logger.error(f"Webhook配置不完整，无法发送告警到接收者 {recipient.name}")
            return

        try:
            # 构建请求数据
            data = {"alert": alert.to_dict(), "recipient": recipient.name, "timestamp": time.time()}

            # 发送请求
            method = config.method.lower()
            headers = config.headers or {"Content-Type": "application/json"}
            timeout = config.timeout or 10

            if method == "post":
                response = requests.post(config.url, json=data, headers=headers, timeout=timeout)
            elif method == "put":
                response = requests.put(config.url, json=data, headers=headers, timeout=timeout)
            else:
                response = requests.post(config.url, json=data, headers=headers, timeout=timeout)

            # 检查响应
            response.raise_for_status()

            logger.info(f"已发送Webhook告警到接收者 {recipient.name}")

        except Exception as e:
            logger.error(f"发送Webhook告警时发生错误: {e}")
            raise

    def _send_log_alert(self, alert: Alert, recipient: AlertRecipient, config: LogConfig) -> None:
        """
        发送日志告警

        Args:
            alert: 告警
            recipient: 接收者
            config: 日志配置
        """
        try:
            # 获取日志级别
            log_level = getattr(logging, config.log_level.upper(), logging.WARNING)

            # 构建日志消息
            message = self._format_alert_message(alert, html=False)

            # 记录日志
            logger.log(log_level, message)

            # 如果配置了日志文件，也写入文件
            if config.log_file:
                with open(config.log_file, "a", encoding="utf-8") as f:
                    timestamp = datetime.datetime.fromtimestamp(alert.timestamp).strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )
                    f.write(f"[{timestamp}] [{alert.anomaly.severity.value.upper()}] {message}\n")

            logger.info(f"已发送日志告警到接收者 {recipient.name}")

        except Exception as e:
            logger.error(f"发送日志告警时发生错误: {e}")
            raise

    def _send_console_alert(
        self, alert: Alert, recipient: AlertRecipient, config: ConsoleConfig
    ) -> None:
        """
        发送控制台告警

        Args:
            alert: 告警
            recipient: 接收者
            config: 控制台配置
        """
        try:
            # 构建控制台消息
            message = self._format_alert_message(alert, html=False)

            # 如果使用彩色输出
            if config.color_output:
                # ANSI颜色代码
                colors = {
                    AnomalySeverity.CRITICAL: "\033[31m",  # 红色
                    AnomalySeverity.HIGH: "\033[33m",  # 黄色
                    AnomalySeverity.MEDIUM: "\033[36m",  # 青色
                    AnomalySeverity.LOW: "\033[37m",  # 白色
                }
                reset = "\033[0m"

                # 应用颜色
                color = colors.get(alert.anomaly.severity, "\033[37m")
                message = f"{color}[{alert.anomaly.severity.value.upper()}] {message}{reset}"
            else:
                message = f"[{alert.anomaly.severity.value.upper()}] {message}"

            # 打印到控制台
            print(message)

            logger.info(f"已发送控制台告警到接收者 {recipient.name}")

        except Exception as e:
            logger.error(f"发送控制台告警时发生错误: {e}")
            raise

    def _format_alert_message(self, alert: Alert, html: bool = False) -> str:
        """
        格式化告警消息

        Args:
            alert: 告警
            html: 是否使用HTML格式

        Returns:
            格式化后的消息
        """
        anomaly = alert.anomaly
        timestamp = datetime.datetime.fromtimestamp(alert.timestamp).strftime("%Y-%m-%d %H:%M:%S")

        # 获取指标名称
        metric_name = {
            "latency": "延迟",
            "error_rate": "错误率",
            "cache_hit_rate": "缓存命中率",
        }.get(anomaly.metric_type, anomaly.metric_type)

        # 获取操作名称
        operation_name = self._get_operation_name(anomaly.operation)

        # 获取值的格式化字符串
        value_str = (
            f"{anomaly.value:.3f}" if anomaly.metric_type == "latency" else f"{anomaly.value:.2%}"
        )
        expected_str = ""
        if anomaly.expected_value is not None:
            expected_value = (
                f"{anomaly.expected_value:.3f}"
                if anomaly.metric_type == "latency"
                else f"{anomaly.expected_value:.2%}"
            )
            expected_str = f"，预期值: {expected_value}"

        # 基本消息
        message = f"向量存储告警: {operation_name}操作的{metric_name}出现异常，当前值: {value_str}{expected_str}"

        if html:
            # HTML格式
            severity_colors = {
                AnomalySeverity.CRITICAL: "#FF0000",  # 红色
                AnomalySeverity.HIGH: "#FFA500",  # 橙色
                AnomalySeverity.MEDIUM: "#FFFF00",  # 黄色
                AnomalySeverity.LOW: "#00FF00",  # 绿色
            }
            color = severity_colors.get(anomaly.severity, "#FFFFFF")

            html_message = f"""
            <html>
            <head>
                <style>
                    body {{ font-family: Arial, sans-serif; }}
                    .alert {{ padding: 10px; border: 1px solid #ddd; border-radius: 5px; }}
                    .severity {{ font-weight: bold; color: {color}; }}
                    .details {{ margin-top: 10px; }}
                    table {{ border-collapse: collapse; width: 100%; }}
                    th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                    th {{ background-color: #f2f2f2; }}
                </style>
            </head>
            <body>
                <div class="alert">
                    <h2>向量存储告警</h2>
                    <p><span class="severity">[{anomaly.severity.value.upper()}]</span> {anomaly.description}</p>
                    <div class="details">
                        <table>
                            <tr><th>时间</th><td>{timestamp}</td></tr>
                            <tr><th>指标</th><td>{metric_name}</td></tr>
                            <tr><th>操作</th><td>{operation_name}</td></tr>
                            <tr><th>当前值</th><td>{value_str}</td></tr>
                            <tr><th>异常类型</th><td>{anomaly.anomaly_type.value}</td></tr>
                            <tr><th>严重程度</th><td>{anomaly.severity.value}</td></tr>
                        </table>
                    </div>
                </div>
            </body>
            </html>
            """
            return html_message
        # 纯文本格式
        text_message = f"""
[{timestamp}] [{anomaly.severity.value.upper()}] {message}
指标: {metric_name}
操作: {operation_name}
当前值: {value_str}
异常类型: {anomaly.anomaly_type.value}
严重程度: {anomaly.severity.value}
描述: {anomaly.description}
            """
        return text_message.strip()

    def _get_operation_name(self, op: str) -> str:
        """获取操作名称"""
        name_map = {
            "add": "添加实体",
            "add_batch": "批量添加",
            "get": "获取实体",
            "delete": "删除实体",
            "search": "文本搜索",
            "search_vector": "向量搜索",
            "nearest": "最近邻搜索",
        }
        return name_map.get(op, op)

    def _save_alerts(self) -> None:
        """保存告警历史"""
        if not self.alert_log_path:
            return

        try:
            # 确保保存目录存在
            os.makedirs(self.alert_log_path, exist_ok=True)

            # 获取当前日期
            today = datetime.datetime.now().strftime("%Y%m%d")

            # 保存告警历史
            alerts_path = os.path.join(self.alert_log_path, f"alerts_{today}.json")
            with open(alerts_path, "w", encoding="utf-8") as f:
                json.dump([alert.to_dict() for alert in self.alerts], f, indent=2)

            logger.info(f"保存告警历史到 {self.alert_log_path}")

        except Exception as e:
            logger.error(f"保存告警历史时发生错误: {e}")

    def _load_alerts(self) -> None:
        """加载告警历史"""
        if not self.alert_log_path:
            return

        try:
            # 获取最近的告警历史文件
            alert_files = []
            if os.path.exists(self.alert_log_path):
                for filename in os.listdir(self.alert_log_path):
                    if filename.startswith("alerts_") and filename.endswith(".json"):
                        alert_files.append(os.path.join(self.alert_log_path, filename))

            if not alert_files:
                return

            # 按日期排序，找出最新的文件
            alert_files.sort(reverse=True)
            latest_file = alert_files[0]

            # 加载告警历史
            with open(latest_file, encoding="utf-8") as f:
                alert_dicts = json.load(f)

                for alert_dict in alert_dicts:
                    # 创建Anomaly对象
                    anomaly_dict = alert_dict["anomaly"]
                    anomaly = Anomaly(
                        metric_type=anomaly_dict["metric_type"],
                        operation=anomaly_dict["operation"],
                        timestamp=anomaly_dict["timestamp"],
                        value=anomaly_dict["value"],
                        anomaly_type=anomaly_dict["anomaly_type"],
                        severity=anomaly_dict["severity"],
                        expected_value=anomaly_dict.get("expected_value"),
                        description=anomaly_dict.get("description"),
                    )

                    # 创建Alert对象
                    alert = Alert(anomaly=anomaly, timestamp=alert_dict["timestamp"])

                    # 设置已发送渠道
                    for channel_str, recipients in alert_dict.get("sent_channels", {}).items():
                        try:
                            channel = AlertChannel(channel_str)
                            alert.sent_channels[channel] = recipients
                        except ValueError:
                            pass

                    # 添加到告警历史
                    self.alerts.append(alert)

            logger.info(f"加载告警历史: {len(self.alerts)} 个告警记录")

        except Exception as e:
            logger.error(f"加载告警历史时发生错误: {e}")

    def get_alerts(
        self,
        metric_type: Optional[str] = None,
        operation: Optional[str] = None,
        severity: Optional[AnomalySeverity] = None,
        hours: Optional[int] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """
        获取告警记录

        Args:
            metric_type: 指标类型
            operation: 操作类型
            severity: 严重程度
            hours: 时间窗口（小时）
            limit: 返回数量限制

        Returns:
            告警记录列表
        """
        # 计算时间窗口
        now = time.time()
        window_start = now - (hours * 3600 if hours else float("inf"))

        # 过滤告警记录
        filtered_alerts = []
        for alert in self.alerts:
            # 检查时间
            if alert.timestamp < window_start:
                continue

            # 检查指标类型
            if metric_type and alert.anomaly.metric_type != metric_type:
                continue

            # 检查操作类型
            if operation and alert.anomaly.operation != operation:
                continue

            # 检查严重程度
            if severity and alert.anomaly.severity != severity:
                continue

            # 添加到结果列表
            filtered_alerts.append(alert.to_dict())

        # 按时间戳倒序排序
        filtered_alerts.sort(key=lambda x: x["timestamp"], reverse=True)

        # 限制返回数量
        return filtered_alerts[:limit]

    def add_recipient(self, recipient: AlertRecipient) -> None:
        """
        添加接收者

        Args:
            recipient: 接收者
        """
        # 检查是否已存在同名接收者
        for existing in self.config.recipients:
            if existing.name == recipient.name:
                # 更新现有接收者
                existing.channels = recipient.channels
                existing.severity_threshold = recipient.severity_threshold
                existing.active = recipient.active
                return

        # 添加新接收者
        self.config.recipients.append(recipient)

    def remove_recipient(self, name: str) -> bool:
        """
        移除接收者

        Args:
            name: 接收者名称

        Returns:
            是否成功移除
        """
        for i, recipient in enumerate(self.config.recipients):
            if recipient.name == name:
                self.config.recipients.pop(i)
                return True
        return False

    def update_config(self, config: AlertConfig) -> None:
        """
        更新配置

        Args:
            config: 新配置
        """
        self.config = config
        logger.info("更新告警配置")

    def test_alert(
        self,
        metric_type: str = "latency",
        operation: str = "search",
        severity: AnomalySeverity = AnomalySeverity.HIGH,
        value: float = 2.0,
        recipient_name: Optional[str] = None,
    ) -> bool:
        """
        测试告警

        Args:
            metric_type: 指标类型
            operation: 操作类型
            severity: 严重程度
            value: 指标值
            recipient_name: 接收者名称（如果为None则发送给所有接收者）

        Returns:
            是否成功发送
        """
        try:
            # 创建测试异常
            from .vector_storage_trend_analyzer import AnomalyType

            anomaly = Anomaly(
                metric_type=metric_type,
                operation=operation,
                timestamp=time.time(),
                value=value,
                anomaly_type=AnomalyType.SPIKE,
                severity=severity,
                expected_value=1.0,
                description=f"测试告警: {operation}操作的{self._get_metric_name(metric_type)}异常",
            )

            # 创建告警
            alert = Alert(anomaly=anomaly)

            # 如果指定了接收者，只发送给该接收者
            if recipient_name:
                recipient = None
                for r in self.config.recipients:
                    if r.name == recipient_name:
                        recipient = r
                        break

                if not recipient:
                    logger.error(f"接收者 {recipient_name} 不存在")
                    return False

                # 为每个渠道发送告警
                for channel, config in recipient.channels.items():
                    try:
                        # 根据渠道类型发送告警
                        if channel == AlertChannel.EMAIL:
                            self._send_email_alert(alert, recipient, config)
                        elif channel == AlertChannel.WEBHOOK:
                            self._send_webhook_alert(alert, recipient, config)
                        elif channel == AlertChannel.LOG:
                            self._send_log_alert(alert, recipient, config)
                        elif channel == AlertChannel.CONSOLE:
                            self._send_console_alert(alert, recipient, config)

                        # 标记为已发送
                        alert.mark_sent(channel, recipient.name)

                    except Exception as e:
                        logger.error(
                            f"发送测试告警到接收者 {recipient.name} 的 {channel.value} 渠道时发生错误: {e}"
                        )
                        return False
            else:
                # 发送给所有接收者
                self._send_alert(alert)

            return True

        except Exception as e:
            logger.error(f"发送测试告警时发生错误: {e}")
            return False

    def stop(self) -> None:
        """停止告警管理器"""
        # 停止检查线程
        if self.check_thread and self.check_thread.is_alive():
            self.stop_event.set()
            self.check_thread.join(timeout=5)

        # 保存告警历史
        self._save_alerts()

        logger.info("告警管理器已停止")

    def _get_metric_name(self, metric_type: str) -> str:
        """获取指标名称"""
        metric_name = {
            "latency": "延迟",
            "error_rate": "错误率",
            "cache_hit_rate": "缓存命中率",
        }.get(metric_type, metric_type)
        return metric_name


# 单元测试
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建趋势分析器（模拟）
    class MockTrendAnalyzer:
        def get_anomalies(self, **kwargs: Any) -> Any:
            return []

    import os

    # 创建邮件配置
    email_config = EmailConfig(
        server=os.environ.get("SMTP_SERVER", "smtp.example.com"),
        port=int(os.environ.get("SMTP_PORT", "587")),
        username=os.environ.get("SMTP_USERNAME", ""),
        password=os.environ.get("SMTP_PASSWORD", ""),
        from_address=os.environ.get("SMTP_FROM", "alerts@example.com"),
    )

    # 创建Webhook配置
    webhook_config = WebhookConfig(
        url="https://example.com/webhook", headers={"Authorization": "Bearer token"}
    )

    # 创建日志配置
    log_config = LogConfig(log_file="alerts.log", log_level="WARNING")

    # 创建控制台配置
    console_config = ConsoleConfig(color_output=True)

    # 创建接收者
    recipients = [
        AlertRecipient(
            name="admin@example.com",
            channels={AlertChannel.EMAIL: email_config, AlertChannel.CONSOLE: console_config},
            severity_threshold=AnomalySeverity.HIGH,
        ),
        AlertRecipient(
            name="webhook",
            channels={AlertChannel.WEBHOOK: webhook_config},
            severity_threshold=AnomalySeverity.MEDIUM,
        ),
        AlertRecipient(
            name="log",
            channels={AlertChannel.LOG: log_config},
            severity_threshold=AnomalySeverity.LOW,
        ),
    ]

    # 创建告警配置
    alert_config = AlertConfig(
        min_interval=300,
        max_daily=100,
        enabled=True,
        email=email_config,
        webhook=webhook_config,
        log=log_config,
        console=console_config,
        recipients=recipients,
    )

    # 创建告警管理器
    alert_manager = VectorStorageAlertManager(
        trend_analyzer=MockTrendAnalyzer(),
        config=alert_config,
        enable_alerts=True,
        alert_log_path="./alert_logs",
    )

    # 测试控制台告警
    alert_manager.test_alert(
        metric_type="latency",
        operation="search",
        severity=AnomalySeverity.HIGH,
        value=2.0,
        recipient_name="log",
    )

    # 停止告警管理器
    alert_manager.stop()
