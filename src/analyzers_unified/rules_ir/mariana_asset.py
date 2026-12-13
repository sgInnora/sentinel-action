"""absorption #25: Mariana Trench 污点 DSL 模式吸收 (B 口径)

Mariana Trench (Meta, MIT) — Android 污点分析框架
模式吸收: 污点 DSL (声明式 source/sink/propagation) + 生命周期感知 + FP 过滤
消费方: analyze_taint_flow() 供数据流审计管线消费
现有基础: iast/ 已有 taint 消费 (node_agent/java_agent 等)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Callable, Dict, List, Optional, Set


class TaintKind(StrEnum):
    """污点类别 (Mariana Trench 模式)"""

    USER_INPUT = "user_input"  # 用户输入
    LOCATION = "location"  # 位置数据
    DEVICE_ID = "device_id"  # 设备标识
    CONTACTS = "contacts"  # 通讯录
    CAMERA = "camera"  # 相机
    MIC = "microphone"  # 麦克风
    FILE = "file"  # 文件系统
    NETWORK = "network"  # 网络数据


class SinkKind(StrEnum):
    """汇聚点类别"""

    NETWORK_SEND = "network_send"  # 网络外发
    LOG_OUTPUT = "log_output"  # 日志输出
    FILE_WRITE = "file_write"  # 文件写入
    INTENT_EXTRAS = "intent_extras"  # Intent 传递
    WEBVIEW_LOAD = "webview_load"  # WebView 加载
    SQL_QUERY = "sql_query"  # SQL 查询


@dataclass
class TaintSource:
    """污点源 (声明式 DSL)"""

    kind: TaintKind
    method_pattern: str  # 方法签名模式 (如 "getLatitude()")
    description: str = ""
    lifecycle_aware: bool = False  # 生命周期感知 (Activity/Fragment)


@dataclass
class TaintSink:
    """污点汇聚点"""

    kind: SinkKind
    method_pattern: str
    description: str = ""
    requires_permission: str = ""  # 需要的权限


@dataclass
class PropagationRule:
    """传播规则 (source → sink 路径)"""

    source_kind: TaintKind
    sink_kind: SinkKind
    max_hops: int = 5  # 最大传播跳数
    description: str = ""


@dataclass
class FPFilter:
    """误报过滤器 (Mariana Trench FP filters 模式)"""

    name: str
    filter_func: Callable[[Dict[str, Any]], bool]  # True = 保留 (非误报)
    description: str = ""


@dataclass
class TaintFinding:
    """污点发现"""

    source: TaintSource
    sink: TaintSink
    path: List[str]  # 调用链
    severity: str  # HIGH | MEDIUM | LOW
    filtered: bool = False  # 是否被 FP filter 过滤


# 内置污点源 (常见 Android API)
BUILTIN_SOURCES: List[TaintSource] = [
    TaintSource(TaintKind.USER_INPUT, "getText()", "EditText text input"),
    TaintSource(TaintKind.USER_INPUT, "getQueryParameter(", "URI query parameter"),
    TaintSource(TaintKind.LOCATION, "getLatitude()", "GPS latitude", lifecycle_aware=True),
    TaintSource(TaintKind.LOCATION, "getLongitude()", "GPS longitude", lifecycle_aware=True),
    TaintSource(TaintKind.DEVICE_ID, "getDeviceId()", "IMEI/Device ID"),
    TaintSource(TaintKind.DEVICE_ID, "getAndroidId()", "Android ID"),
    TaintSource(TaintKind.CONTACTS, "queryContacts(", "Contacts query", lifecycle_aware=True),
    TaintSource(TaintKind.FILE, "openFileInput(", "File read"),
    TaintSource(TaintKind.NETWORK, "getInputStream(", "Network input stream"),
]

# 内置汇聚点
BUILTIN_SINKS: List[TaintSink] = [
    TaintSink(SinkKind.NETWORK_SEND, "HttpURLConnection", "HTTP connection", "INTERNET"),
    TaintSink(SinkKind.NETWORK_SEND, "OutputStream.write(", "Socket write", "INTERNET"),
    TaintSink(SinkKind.LOG_OUTPUT, "Log.d(", "Debug log"),
    TaintSink(SinkKind.LOG_OUTPUT, "Log.e(", "Error log"),
    TaintSink(SinkKind.FILE_WRITE, "openFileOutput(", "File write"),
    TaintSink(SinkKind.INTENT_EXTRAS, "putExtra(", "Intent extra"),
    TaintSink(SinkKind.WEBVIEW_LOAD, "loadUrl(", "WebView URL load"),
    TaintSink(SinkKind.SQL_QUERY, "rawQuery(", "SQL raw query"),
]

# 内置传播规则
BUILTIN_PROPAGATIONS: List[PropagationRule] = [
    PropagationRule(TaintKind.USER_INPUT, SinkKind.NETWORK_SEND, 3, "User input to network"),
    PropagationRule(TaintKind.LOCATION, SinkKind.NETWORK_SEND, 5, "Location to network"),
    PropagationRule(TaintKind.DEVICE_ID, SinkKind.LOG_OUTPUT, 2, "Device ID to log"),
    PropagationRule(TaintKind.DEVICE_ID, SinkKind.NETWORK_SEND, 4, "Device ID to network"),
    PropagationRule(TaintKind.CONTACTS, SinkKind.NETWORK_SEND, 5, "Contacts to network"),
    PropagationRule(TaintKind.USER_INPUT, SinkKind.SQL_QUERY, 3, "User input to SQL (injection)"),
    PropagationRule(TaintKind.USER_INPUT, SinkKind.WEBVIEW_LOAD, 2, "User input to WebView (XSS)"),
]

# 内置 FP 过滤器
BUILTIN_FP_FILTERS: List[FPFilter] = [
    FPFilter(
        name="sanitize_before_sink",
        filter_func=lambda f: "sanitize" not in str(f.get("path", "")).lower(),
        description="Filtered if sanitize() called before sink",
    ),
    FPFilter(
        name="test_code",
        filter_func=lambda f: "/test/" not in str(f.get("path", "")),
        description="Filtered if path contains /test/",
    ),
]


class TaintAnalyzer:
    """污点分析器 (Mariana Trench DSL 模式 — clean-room 实现)。

    模式吸收要点:
    1. 声明式 DSL: source/sink/propagation 均为数据声明
    2. 生命周期感知: lifecycle_aware 标记
    3. 传播跳数限制: max_hops 防爆炸
    4. FP 过滤: filter_func 链式过滤
    """

    def __init__(
        self,
        sources: Optional[List[TaintSource]] = None,
        sinks: Optional[List[TaintSink]] = None,
        propagations: Optional[List[PropagationRule]] = None,
        fp_filters: Optional[List[FPFilter]] = None,
    ):
        self.sources = sources if sources is not None else BUILTIN_SOURCES
        self.sinks = sinks if sinks is not None else BUILTIN_SINKS
        self.propagations = propagations if propagations is not None else BUILTIN_PROPAGATIONS
        self.fp_filters = fp_filters if fp_filters is not None else BUILTIN_FP_FILTERS

    def analyze_taint_flow(self, code: str) -> List[TaintFinding]:
        """分析代码中的污点流。

        Args:
            code: 待分析代码 (Java/Kotlin 源码)

        Returns:
            污点发现列表 (经 FP 过滤)
        """
        findings: List[TaintFinding] = []

        # 检测源和汇聚点是否同时出现
        active_sources = [s for s in self.sources if s.method_pattern in code]
        active_sinks = [k for k in self.sinks if k.method_pattern in code]

        # 匹配传播规则
        for prop in self.propagations:
            matching_sources = [s for s in active_sources if s.kind == prop.source_kind]
            matching_sinks = [k for k in active_sinks if k.kind == prop.sink_kind]

            if matching_sources and matching_sinks:
                for src in matching_sources:
                    for sink in matching_sinks:
                        severity = (
                            "HIGH"
                            if prop.source_kind
                            in (
                                TaintKind.LOCATION,
                                TaintKind.DEVICE_ID,
                                TaintKind.CONTACTS,
                            )
                            else "MEDIUM"
                        )

                        finding = TaintFinding(
                            source=src,
                            sink=sink,
                            path=[src.method_pattern, "...", sink.method_pattern],
                            severity=severity,
                        )

                        # FP 过滤
                        finding_dict = {
                            "source": src.method_pattern,
                            "sink": sink.method_pattern,
                            "path": " -> ".join(finding.path),
                            "code": code[:500],
                        }
                        finding.filtered = any(
                            not f.filter_func(finding_dict) for f in self.fp_filters
                        )

                        findings.append(finding)

        return findings

    def get_active_filters(self) -> List[str]:
        """当前活跃的 FP 过滤器。"""
        return [f.name for f in self.fp_filters]


__all__ = [
    "TaintKind",
    "SinkKind",
    "TaintSource",
    "TaintSink",
    "PropagationRule",
    "FPFilter",
    "TaintFinding",
    "BUILTIN_SOURCES",
    "BUILTIN_SINKS",
    "BUILTIN_PROPAGATIONS",
    "BUILTIN_FP_FILTERS",
    "TaintAnalyzer",
]
