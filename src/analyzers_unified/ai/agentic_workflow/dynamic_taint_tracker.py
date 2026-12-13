"""
DynamicTaintTracker — 动态污点追踪引擎

Phase 23.2: 5-LLM CIC共识P0 (VulnPrioritizer + DynamicTaintTracker)

核心价值:
- 追踪数据从Source到Sink的完整传播路径 (Taint Propagation)
- 多后端: Frida(运行时Hook) + Angr(符号执行) + R2(静态xref)
- 自动识别Source(用户输入/网络/文件)和Sink(exec/SQL/crypto/log)
- 生成TaintPath可视化数据 + UnifiedFinding集成
- 与SandboxExecutor配合: 沙箱执行 → 污点追踪 → 发现生成

集成点:
- SandboxExecutor → 提供安全执行环境
- VulnPrioritizer → 污点路径影响优先级排序
- UnifiedFinding → 追踪结果转化为标准发现
- SubgraphRouter DYNAMIC子图 → 动态分析阶段调用
"""

from __future__ import annotations

import hashlib
import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# =============================================================================
# 枚举与数据模型
# =============================================================================


class TaintSourceType(StrEnum):
    """污点源类型"""

    USER_INPUT = "user_input"  # EditText, Intent extras, URI params
    NETWORK = "network"  # HTTP response, socket read
    FILE_IO = "file_io"  # SharedPreferences, DB query, file read
    IPC = "ipc"  # Binder, ContentProvider, Broadcast
    SENSOR = "sensor"  # GPS, Camera, Microphone
    CLIPBOARD = "clipboard"  # Clipboard data
    ENVIRONMENT = "environment"  # System properties, env vars


class TaintSinkType(StrEnum):
    """污点汇类型"""

    CODE_EXEC = "code_exec"  # Runtime.exec, ProcessBuilder, dlopen
    SQL_QUERY = "sql_query"  # rawQuery, execSQL
    FILE_WRITE = "file_write"  # FileOutputStream, SharedPreferences.edit
    NETWORK_SEND = "network_send"  # HttpURLConnection, OkHttp, socket write
    LOG_OUTPUT = "log_output"  # Log.d/e/i, println
    CRYPTO_KEY = "crypto_key"  # SecretKeySpec, Cipher.init
    INTENT_SEND = "intent_send"  # startActivity, sendBroadcast
    REFLECTION = "reflection"  # Method.invoke, Class.forName
    WEBVIEW_LOAD = "webview_load"  # WebView.loadUrl, evaluateJavascript
    NATIVE_CALL = "native_call"  # JNI call, system(), execve


class TaintBackend(StrEnum):
    """追踪后端"""

    FRIDA = "frida"
    ANGR = "angr"
    R2_XREF = "r2_xref"
    STATIC_ANALYSIS = "static"


class PropagationType(StrEnum):
    """传播类型"""

    DIRECT = "direct"  # 直接赋值: sink = source
    TRANSFORM = "transform"  # 变换传播: sink = f(source)
    IMPLICIT = "implicit"  # 隐式流: if(source) sink = ...
    CONTAINER = "container"  # 容器传播: list.add(source)


@dataclass
class TaintSource:
    """污点源定义"""

    source_type: TaintSourceType
    api_signature: str  # e.g., "android.widget.EditText.getText()"
    address: str = ""  # 内存地址/代码位置
    description: str = ""
    taint_label: str = ""  # 唯一标签用于追踪

    def __post_init__(self) -> None:
        if not self.taint_label:
            h = hashlib.md5(  # nosec B324
                f"{self.source_type.value}:{self.api_signature}".encode()
            ).hexdigest()[:8]
            self.taint_label = f"T_{h}"


@dataclass
class TaintSink:
    """污点汇定义"""

    sink_type: TaintSinkType
    api_signature: str  # e.g., "java.lang.Runtime.exec()"
    address: str = ""
    description: str = ""
    risk_level: str = "medium"  # critical/high/medium/low


@dataclass
class TaintHop:
    """污点传播路径中的一跳"""

    function: str  # 函数/方法名
    address: str = ""  # 地址
    instruction: str = ""  # 指令/语句
    propagation: PropagationType = PropagationType.DIRECT
    transform_description: str = ""  # 变换描述


@dataclass
class TaintPath:
    """完整的污点传播路径"""

    path_id: str = ""
    source: Optional[TaintSource] = None
    sink: Optional[TaintSink] = None
    hops: List[TaintHop] = field(default_factory=list)
    confidence: float = 0.0  # 0-1
    is_exploitable: bool = False
    sanitizers_bypassed: List[str] = field(default_factory=list)
    data_transformations: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.path_id and self.source and self.sink:
            h = hashlib.md5(  # nosec B324
                f"{self.source.taint_label}:{self.sink.api_signature}".encode()
            ).hexdigest()[:8]
            self.path_id = f"TP_{h}"

    @property
    def hop_count(self) -> int:
        return len(self.hops)

    @property
    def severity(self) -> str:
        if self.sink and self.sink.risk_level == "critical" and self.is_exploitable:
            return "CRITICAL"
        if self.sink and self.sink.risk_level in ("critical", "high"):
            return "HIGH"
        if self.hop_count <= 2 and self.confidence > 0.8:
            return "HIGH"
        if self.confidence > 0.6:
            return "MEDIUM"
        return "LOW"


@dataclass
class TaintAnalysisConfig:
    """分析配置"""

    max_path_depth: int = 20  # 最大跳数
    timeout_per_source: int = 30  # 每个源的超时(秒)
    track_implicit_flows: bool = False  # 是否追踪隐式流
    include_sanitizer_check: bool = True
    max_paths_per_source: int = 50
    min_confidence: float = 0.3
    backends_priority: List[TaintBackend] = field(
        default_factory=lambda: [
            TaintBackend.FRIDA,
            TaintBackend.ANGR,
            TaintBackend.R2_XREF,
        ]
    )


@dataclass
class TaintAnalysisResult:
    """分析结果"""

    target: str = ""
    backend_used: TaintBackend = TaintBackend.STATIC_ANALYSIS
    paths: List[TaintPath] = field(default_factory=list)
    sources_found: List[TaintSource] = field(default_factory=list)
    sinks_found: List[TaintSink] = field(default_factory=list)
    duration_seconds: float = 0.0
    errors: List[str] = field(default_factory=list)

    @property
    def path_count(self) -> int:
        return len(self.paths)

    @property
    def critical_paths(self) -> List[TaintPath]:
        return [p for p in self.paths if p.severity == "CRITICAL"]

    @property
    def high_paths(self) -> List[TaintPath]:
        return [p for p in self.paths if p.severity in ("CRITICAL", "HIGH")]

    def to_findings(self) -> List[Dict[str, Any]]:
        """转换为UnifiedFinding兼容的字典列表"""
        findings = []
        for path in self.paths:
            if path.confidence < 0.3:
                continue
            src_desc = (
                f"{path.source.source_type.value}: {path.source.api_signature}"
                if path.source
                else "unknown"
            )
            sink_desc = (
                f"{path.sink.sink_type.value}: {path.sink.api_signature}"
                if path.sink
                else "unknown"
            )

            cwe_map = {
                TaintSinkType.SQL_QUERY: "CWE-89",
                TaintSinkType.CODE_EXEC: "CWE-78",
                TaintSinkType.WEBVIEW_LOAD: "CWE-79",
                TaintSinkType.FILE_WRITE: "CWE-73",
                TaintSinkType.LOG_OUTPUT: "CWE-532",
                TaintSinkType.CRYPTO_KEY: "CWE-321",
                TaintSinkType.REFLECTION: "CWE-470",
                TaintSinkType.NATIVE_CALL: "CWE-78",
                TaintSinkType.NETWORK_SEND: "CWE-319",
                TaintSinkType.INTENT_SEND: "CWE-927",
            }
            cwe = cwe_map.get(path.sink.sink_type, "") if path.sink else ""

            findings.append(
                {
                    "finding_id": path.path_id,
                    "title": f"Taint flow: {src_desc} → {sink_desc}",
                    "severity": path.severity,
                    "confidence": path.confidence,
                    "cwe_id": cwe,
                    "description": (
                        f"Data flows from {src_desc} to {sink_desc} through {path.hop_count} hops"
                    ),
                    "evidence": {
                        "source": src_desc,
                        "sink": sink_desc,
                        "hops": [{"function": h.function, "address": h.address} for h in path.hops],
                        "sanitizers_bypassed": path.sanitizers_bypassed,
                        "transformations": path.data_transformations,
                    },
                    "tool_name": "dynamic_taint_tracker",
                    "backend": self.backend_used.value,
                }
            )
        return findings


# =============================================================================
# Source/Sink 知识库
# =============================================================================


# Android/Java 常见 Source API
ANDROID_SOURCES: Dict[TaintSourceType, List[str]] = {
    TaintSourceType.USER_INPUT: [
        "android.widget.EditText.getText",
        "android.content.Intent.getStringExtra",
        "android.content.Intent.getExtras",
        "android.net.Uri.getQueryParameter",
        "android.os.Bundle.getString",
    ],
    TaintSourceType.NETWORK: [
        "java.io.InputStream.read",
        "java.net.HttpURLConnection.getInputStream",
        "okhttp3.Response.body",
        "retrofit2.Response.body",
    ],
    TaintSourceType.FILE_IO: [
        "android.content.SharedPreferences.getString",
        "android.database.Cursor.getString",
        "java.io.FileInputStream.read",
        "android.content.ContentResolver.query",
    ],
    TaintSourceType.IPC: [
        "android.content.ContentProvider.query",
        "android.os.Messenger.send",
        "android.content.BroadcastReceiver.onReceive",
    ],
    TaintSourceType.SENSOR: [
        "android.location.LocationManager.getLastKnownLocation",
        "android.hardware.Camera.takePicture",
        "android.media.MediaRecorder.start",
    ],
    TaintSourceType.CLIPBOARD: [
        "android.content.ClipboardManager.getPrimaryClip",
    ],
}


# Android/Java 常见 Sink API
ANDROID_SINKS: Dict[TaintSinkType, List[str]] = {
    TaintSinkType.CODE_EXEC: [
        "java.lang.Runtime.exec",
        "java.lang.ProcessBuilder.start",
        "dalvik.system.DexClassLoader.<init>",
    ],
    TaintSinkType.SQL_QUERY: [
        "android.database.sqlite.SQLiteDatabase.rawQuery",
        "android.database.sqlite.SQLiteDatabase.execSQL",
    ],
    TaintSinkType.FILE_WRITE: [
        "java.io.FileOutputStream.write",
        "android.content.SharedPreferences$Editor.putString",
    ],
    TaintSinkType.NETWORK_SEND: [
        "java.net.HttpURLConnection.getOutputStream",
        "okhttp3.OkHttpClient.newCall",
        "java.net.Socket.getOutputStream",
    ],
    TaintSinkType.LOG_OUTPUT: [
        "android.util.Log.d",
        "android.util.Log.e",
        "android.util.Log.i",
        "android.util.Log.v",
        "android.util.Log.w",
        "java.io.PrintStream.println",
    ],
    TaintSinkType.CRYPTO_KEY: [
        "javax.crypto.spec.SecretKeySpec.<init>",
        "javax.crypto.Cipher.init",
        "java.security.KeyStore.load",
    ],
    TaintSinkType.INTENT_SEND: [
        "android.content.Context.startActivity",
        "android.content.Context.sendBroadcast",
        "android.content.Context.startService",
    ],
    TaintSinkType.REFLECTION: [
        "java.lang.reflect.Method.invoke",
        "java.lang.Class.forName",
    ],
    TaintSinkType.WEBVIEW_LOAD: [
        "android.webkit.WebView.loadUrl",
        "android.webkit.WebView.evaluateJavascript",
        "android.webkit.WebView.loadData",
    ],
    TaintSinkType.NATIVE_CALL: [
        "java.lang.System.loadLibrary",
        "java.lang.System.load",
    ],
}


# Native (C/C++) Source/Sink (用于binary分析)
NATIVE_SOURCES: List[str] = [
    "read",
    "recv",
    "recvfrom",
    "fgets",
    "scanf",
    "gets",
    "getenv",
    "fread",
    "recvmsg",
    "getline",
]

NATIVE_SINKS: Dict[str, TaintSinkType] = {
    "system": TaintSinkType.CODE_EXEC,
    "exec": TaintSinkType.CODE_EXEC,
    "execve": TaintSinkType.CODE_EXEC,
    "popen": TaintSinkType.CODE_EXEC,
    "strcpy": TaintSinkType.CODE_EXEC,  # buffer overflow → code exec
    "strcat": TaintSinkType.CODE_EXEC,
    "sprintf": TaintSinkType.CODE_EXEC,
    "write": TaintSinkType.FILE_WRITE,
    "fwrite": TaintSinkType.FILE_WRITE,
    "send": TaintSinkType.NETWORK_SEND,
    "sendto": TaintSinkType.NETWORK_SEND,
    "printf": TaintSinkType.LOG_OUTPUT,
    "syslog": TaintSinkType.LOG_OUTPUT,
    "sqlite3_exec": TaintSinkType.SQL_QUERY,
    "dlopen": TaintSinkType.NATIVE_CALL,
}

# 常见净化器 (sanitizer)
KNOWN_SANITIZERS: Set[str] = {
    "android.text.Html.escapeHtml",
    "java.net.URLEncoder.encode",
    "android.database.DatabaseUtils.sqlEscapeString",
    "org.owasp.encoder.Encode.forHtml",
    "PreparedStatement.setString",
    "ContentValues.put",
    "android.webkit.WebView.getSettings().setJavaScriptEnabled",
}


# =============================================================================
# 后端抽象
# =============================================================================


class TaintBackendBase(ABC):
    """污点追踪后端抽象基类"""

    @abstractmethod
    def name(self) -> TaintBackend: ...

    @abstractmethod
    def is_available(self) -> bool: ...

    @abstractmethod
    def track(
        self,
        target: str,
        sources: List[TaintSource],
        sinks: List[TaintSink],
        config: TaintAnalysisConfig,
    ) -> List[TaintPath]: ...


class FridaBackend(TaintBackendBase):
    """Frida/stnel运行时Hook追踪后端"""

    def __init__(self) -> None:
        self._frida = None
        self._available: Optional[bool] = None

    def name(self) -> TaintBackend:
        return TaintBackend.FRIDA

    def is_available(self) -> bool:
        if self._available is not None:
            return self._available
        try:
            from src.infrastructure.frida.stnel_global import get_frida_module

            self._frida = get_frida_module()
            self._available = self._frida is not None
        except ImportError:
            self._available = False
        return self._available

    def track(
        self,
        target: str,
        sources: List[TaintSource],
        sinks: List[TaintSink],
        config: TaintAnalysisConfig,
    ) -> List[TaintPath]:
        if not self.is_available() or not self._frida:
            return []

        # certus QJS 运行时不内置 Java bridge → Java hook 脚本 (Java.use/perform) 必须 prepend
        # bridge (真机实测验证: 不注入 → "Java is not defined")。bridge 缺失 → 诚实返空, 不伪造。
        from src.infrastructure.frida.stnel_global import get_java_bridge

        bridge = get_java_bridge()
        if bridge is None:
            logger.warning("Java bridge 不可用 → Frida Android taint 跳过 (诚实降级, 不伪造)")
            return []

        paths: List[TaintPath] = []
        hook_script = bridge + "\n" + self._generate_hook_script(sources, sinks)

        device = None
        session = None
        script = None
        pid = None
        try:
            # FridaBackend hook 脚本是 Java (Java.use/perform) → Android-only, 始终走 USB 设备
            # (修原 self._frida.attach 本地 attach bug — 那会 attach 到 Mac 进程而非设备 app)。
            device = self._frida.get_usb_device(timeout=10)
            if target.endswith(".apk"):
                pkg = self._package_from_apk(target)  # androguard 真实包名 (修 target.replace bug)
                if not pkg:
                    logger.warning("无法解析 %s 包名 (androguard) → 跳过 spawn", target)
                    return []
                pid = device.spawn([pkg])
                session = device.attach(pid)
            elif target.isdigit():
                session = device.attach(int(target))  # 设备上的 pid
            else:
                session = device.attach(target)  # 设备上的 package/进程名

            script = session.create_script(hook_script)
            taint_data: List[Dict] = []

            def on_message(message: Any, data: Any) -> None:
                if message.get("type") == "send":
                    payload = message.get("payload", {})
                    if isinstance(payload, dict) and payload.get("type") == "taint":
                        taint_data.append(payload)

            script.on("message", on_message)
            script.load()

            if pid is not None:
                device.resume(pid)

            # 等待收集数据
            import time as _time

            _time.sleep(min(config.timeout_per_source, 10))

            # 解析收集到的taint数据
            paths = self._parse_frida_results(taint_data, sources, sinks)

        except Exception as e:
            logger.warning("Frida taint tracking failed: %s", e)
        finally:
            # teardown (GF-B3 挂起: CERTUS_CLEANUP_TIMEOUT 兜底防无限挂起; 见 stnel_global)
            try:
                if script is not None:
                    script.unload()
            except Exception:
                pass
            try:
                if session is not None:
                    session.detach()
            except Exception:
                pass

        return paths

    @staticmethod
    def _package_from_apk(apk_path: str) -> str:
        """androguard 解 APK 真实包名 (spawn 需要; 修原 target.replace('.apk','') 错误派生)。"""
        try:
            try:
                from loguru import logger as _loguru

                _loguru.disable("androguard")
            except Exception:
                pass
            from androguard.core.apk import APK

            return APK(apk_path).get_package() or ""
        except Exception as e:
            logger.warning("androguard 解析包名失败 %s: %s", apk_path, e)
            return ""

    def _generate_hook_script(
        self,
        sources: List[TaintSource],
        sinks: List[TaintSink],
    ) -> str:
        """生成Frida JS Hook脚本"""
        source_hooks = []
        for src in sources:
            parts = src.api_signature.rsplit(".", 1)
            if len(parts) == 2:
                cls_name, method = parts
                source_hooks.append(
                    f'  hookMethod("{cls_name}", "{method}", "source", "{src.taint_label}");'
                )

        sink_hooks = []
        for sink in sinks:
            parts = sink.api_signature.rsplit(".", 1)
            if len(parts) == 2:
                cls_name, method = parts
                sink_hooks.append(
                    f'  hookMethod("{cls_name}", "{method}", "sink", "{sink.sink_type.value}");'
                )

        return f"""
'use strict';
var taintMap = {{}};

function hookMethod(className, methodName, role, label) {{
  try {{
    var cls = Java.use(className);
    var overloads = cls[methodName].overloads;
    overloads.forEach(function(overload) {{
      overload.implementation = function() {{
        var result = this[methodName].apply(this, arguments);
        var info = {{
          type: "taint",
          role: role,
          label: label,
          className: className,
          method: methodName,
          thread: Process.getCurrentThreadId(),
          timestamp: Date.now(),
        }};
        if (role === "source") {{
          var retStr = result ? result.toString() : "null";
          taintMap[label] = retStr.substring(0, 200);
          info.value_preview = retStr.substring(0, 50);
        }} else {{
          info.args_preview = Array.prototype.slice.call(arguments)
            .map(function(a) {{ return a ? a.toString().substring(0, 50) : "null"; }});
          // Check if any tainted data flows to sink
          var argStr = JSON.stringify(info.args_preview);
          Object.keys(taintMap).forEach(function(tl) {{
            if (argStr.indexOf(taintMap[tl].substring(0, 20)) !== -1) {{
              info.tainted_from = tl;
            }}
          }});
        }}
        send(info);
        return result;
      }};
    }});
  }} catch(e) {{
    // Method not found, skip
  }}
}}

Java.perform(function() {{
{chr(10).join(source_hooks)}
{chr(10).join(sink_hooks)}
}});
"""

    def _parse_frida_results(
        self,
        taint_data: List[Dict],
        sources: List[TaintSource],
        sinks: List[TaintSink],
    ) -> List[TaintPath]:
        """解析Frida收集的数据为TaintPath"""
        paths: List[TaintPath] = []
        source_map = {s.taint_label: s for s in sources}
        sink_map = {s.api_signature: s for s in sinks}

        # 查找 source → sink 连接
        source_events = [d for d in taint_data if d.get("role") == "source"]
        sink_events = [d for d in taint_data if d.get("role") == "sink"]

        for sink_evt in sink_events:
            tainted_from = sink_evt.get("tainted_from")
            if tainted_from and tainted_from in source_map:
                src = source_map[tainted_from]
                sink_api = f"{sink_evt['className']}.{sink_evt['method']}"
                sink_obj = sink_map.get(sink_api)
                if not sink_obj:
                    # 尝试匹配
                    for s in sinks:
                        if s.api_signature.endswith(sink_evt["method"]):
                            sink_obj = s
                            break
                if not sink_obj:
                    continue

                path = TaintPath(
                    source=src,
                    sink=sink_obj,
                    hops=[
                        TaintHop(
                            function=f"{sink_evt['className']}.{sink_evt['method']}",
                            propagation=PropagationType.DIRECT,
                        )
                    ],
                    confidence=0.9,  # Frida确认的路径高置信度
                    is_exploitable=True,
                )
                paths.append(path)

        return paths


class AngrBackend(TaintBackendBase):
    """Angr符号执行后端"""

    def __init__(self) -> None:
        self._available: Optional[bool] = None

    def name(self) -> TaintBackend:
        return TaintBackend.ANGR

    def is_available(self) -> bool:
        if self._available is not None:
            return self._available
        try:
            import angr  # noqa: F401

            self._available = True
        except ImportError:
            self._available = False
        return self._available

    def track(
        self,
        target: str,
        sources: List[TaintSource],
        sinks: List[TaintSink],
        config: TaintAnalysisConfig,
    ) -> List[TaintPath]:
        if not self.is_available():
            return []

        paths: List[TaintPath] = []
        try:
            import angr

            proj = angr.Project(target, auto_load_libs=False)
            cfg = proj.analyses.CFGFast()

            # source/sink API 简名 → 定义对象
            src_by_name = {s.api_signature.rsplit(".", 1)[-1]: s for s in sources}
            sink_by_name = {s.api_signature.rsplit(".", 1)[-1]: s for s in sinks}
            cap = config.max_paths_per_source * max(1, len(sinks))

            # 候选: 同时调用 source-name + sink-name 的函数 (co-occurrence)。修正: 用
            # get_call_target 解析调用目标 (旧 _find_callers 误用 get(call_site)=调用指令地址,
            # 恒 None → co-occurrence 从未在真二进制生效; 测试全 mock angr 未暴露此 bug)。
            for func in cfg.kb.functions.values():
                if func.is_plt or getattr(func, "is_simprocedure", False):
                    continue
                if len(paths) >= cap:
                    break
                tgt_names = self._call_target_names(cfg, func)
                hit_src = tgt_names & set(src_by_name)
                hit_sink = tgt_names & set(sink_by_name)
                if not (hit_src and hit_sink):
                    continue
                matched_source = src_by_name[sorted(hit_src)[0]]
                sink_name = sorted(hit_sink)[0]
                sink_obj = sink_by_name[sink_name]

                # angr 符号执行确认值流: source 返回值是否真流到 sink 参数 (非仅 co-occurrence)。
                # confirmed → 0.85 真值流; 未确认 → 0.5 co-occurrence-only (诚实分层)。
                confirmed = self._confirm_value_flow(
                    proj,
                    func.addr,
                    hit_src,
                    sink_name,
                )
                flow_desc = (
                    "angr symbolic value-flow confirmed (source->sink dataflow)"
                    if confirmed
                    else "caller co-occurrence only (no confirmed value-flow)"
                )
                paths.append(
                    TaintPath(
                        source=matched_source,
                        sink=sink_obj,
                        hops=[
                            TaintHop(
                                function=func.name,
                                address=hex(func.addr),
                                propagation=PropagationType.DIRECT,
                                transform_description=flow_desc,
                            ),
                            TaintHop(
                                function=sink_name,
                                address=hex(func.addr),
                                propagation=PropagationType.DIRECT,
                            ),
                        ],
                        confidence=0.85 if confirmed else 0.5,
                        is_exploitable=confirmed,
                    )
                )

        except Exception as e:
            logger.warning("Angr taint tracking failed: %s", e)

        return paths

    @staticmethod
    def _call_target_names(cfg: Any, func: Any) -> set:
        """func 直接调用的目标函数名集合 (get_call_target 正确解析调用目标, 含 PLT stub 名
        如 system/getenv)。旧代码用 cfg.kb.functions.get(call_site) 误把调用指令地址当函数地址。"""
        names = set()
        for cs in func.get_call_sites():
            try:
                tgt_addr = func.get_call_target(cs)
            except Exception:  # noqa: BLE001
                continue
            if tgt_addr is None:
                continue
            tgt = cfg.kb.functions.get(tgt_addr)
            if tgt:
                names.add(tgt.name)
        return names

    @staticmethod
    def _confirm_value_flow(
        proj: Any, caller_addr: Any, source_names: Any, sink_name: Any, max_steps: int = 200
    ) -> bool:
        """angr 符号执行确认值流: hook source→符号污点值, hook sink→检查参数是否含污点, 从 caller
        入口符号执行。True=source 返回值真流到 sink 参数 (非仅 caller co-occurrence)。angr 不可用/
        执行失败/超限→False (保守降级为 co-occurrence, 绝不误报 confirmed)。"""
        try:
            import angr
            import claripy
        except ImportError:
            return False
        _TAINT = "NATIVE_TAINT_SRC"
        hit = {"tainted": False}

        class _SrcHook(angr.SimProcedure):
            def run(self) -> Any:
                return claripy.BVS(_TAINT, self.state.arch.bits)

        class _SinkHook(angr.SimProcedure):
            # 显式 4 参 (angr 按签名推断 arity): system/exec arg0, strcpy src=arg1 等
            def run(self, a0: Any, a1: Any, a2: Any, a3: Any) -> Any:
                for arg in (a0, a1, a2, a3):
                    if arg is not None and any(_TAINT in v for v in getattr(arg, "variables", ())):
                        hit["tainted"] = True
                        break
                return claripy.BVV(0, self.state.arch.bits)

        hooked: List[str] = []
        try:
            for sn in source_names:
                for cand in (sn, f"sym.imp.{sn}"):
                    if proj.loader.find_symbol(cand):
                        proj.hook_symbol(cand, _SrcHook())
                        hooked.append(cand)
            for cand in (sink_name, f"sym.imp.{sink_name}"):
                if proj.loader.find_symbol(cand):
                    proj.hook_symbol(cand, _SinkHook())
                    hooked.append(cand)
            state = proj.factory.call_state(caller_addr)
            simgr = proj.factory.simulation_manager(state)
            simgr.run(n=max_steps)
            return hit["tainted"]
        except Exception as e:  # noqa: BLE001
            logger.debug("Native value-flow confirmation failed: %s", e)
            return False
        finally:
            # 清理 hook (外部 LLM 复审): 避免同一 proj 跨候选累积 hook 干扰后续分析
            for cand in hooked:
                try:
                    proj.unhook_symbol(cand)
                except Exception:  # noqa: BLE001
                    pass


class R2XrefBackend(TaintBackendBase):
    """Radare2 xref静态分析后端"""

    def __init__(self) -> None:
        self._available: Optional[bool] = None

    def name(self) -> TaintBackend:
        return TaintBackend.R2_XREF

    def is_available(self) -> bool:
        if self._available is not None:
            return self._available
        import shutil

        self._available = shutil.which("r2") is not None
        return self._available

    def track(
        self,
        target: str,
        sources: List[TaintSource],
        sinks: List[TaintSink],
        config: TaintAnalysisConfig,
    ) -> List[TaintPath]:
        if not self.is_available():
            return []

        import json
        import subprocess

        paths: List[TaintPath] = []

        try:
            # 获取所有函数xref
            for sink in sinks:
                api = sink.api_signature
                fn_name = api.rsplit(".", 1)[-1] if "." in api else api

                # 用r2查找sink的xref
                proc = subprocess.run(
                    ["r2", "-qc", f"aaa;axtj @ sym.imp.{fn_name}", target],
                    capture_output=True,
                    text=True,
                    timeout=config.timeout_per_source,
                )

                xrefs = []
                if proc.stdout.strip():
                    try:
                        xrefs = json.loads(proc.stdout.strip())
                    except json.JSONDecodeError:
                        # 文本格式fallback
                        xrefs = [
                            {"from": line.split()[0]}
                            for line in proc.stdout.splitlines()
                            if line.strip()
                        ]

                for xref in xrefs[: config.max_paths_per_source]:
                    caller_addr = xref.get("from", "")
                    if isinstance(caller_addr, int):
                        caller_addr = hex(caller_addr)

                    # 检查caller函数是否调用任何source
                    for src in sources:
                        src_name = src.api_signature.rsplit(".", 1)[-1]
                        proc2 = subprocess.run(
                            [
                                "r2",
                                "-qc",
                                f"aaa;pdf @ {caller_addr} | grep {src_name}",
                                target,
                            ],
                            capture_output=True,
                            text=True,
                            timeout=10,
                        )
                        if proc2.stdout.strip():
                            path = TaintPath(
                                source=src,
                                sink=sink,
                                hops=[
                                    TaintHop(
                                        function=f"func_{caller_addr}",
                                        address=str(caller_addr),
                                    )
                                ],
                                confidence=0.5,  # xref分析置信度低
                            )
                            paths.append(path)
                            break

        except Exception as e:
            logger.warning("R2 xref taint tracking failed: %s", e)

        return paths


# =============================================================================
# 核心引擎
# =============================================================================


class DynamicTaintTracker:
    """动态污点追踪引擎

    多后端自动选择:
    - Frida: 运行时追踪 (最高精度, 需要运行目标)
    - Angr: 符号执行追踪 (中等精度, 支持binary)
    - R2 xref: 静态xref分析 (较低精度, 最快)

    使用:
        tracker = DynamicTaintTracker()
        result = tracker.analyze("target.apk")
        findings = result.to_findings()
    """

    def __init__(self, config: Optional[TaintAnalysisConfig] = None) -> None:
        self._config = config or TaintAnalysisConfig()
        self._backends: List[TaintBackendBase] = []
        self._init_backends()

    def _init_backends(self) -> None:
        """按优先级初始化后端"""
        backend_map = {
            TaintBackend.FRIDA: FridaBackend,
            TaintBackend.ANGR: AngrBackend,
            TaintBackend.R2_XREF: R2XrefBackend,
        }
        for backend_type in self._config.backends_priority:
            cls = backend_map.get(backend_type)
            if cls:
                self._backends.append(cls())

    @property
    def available_backends(self) -> List[TaintBackend]:
        return [b.name() for b in self._backends if b.is_available()]

    def analyze(
        self,
        target: str,
        sources: Optional[List[TaintSource]] = None,
        sinks: Optional[List[TaintSink]] = None,
        config: Optional[TaintAnalysisConfig] = None,
    ) -> TaintAnalysisResult:
        """执行完整污点分析"""
        cfg = config or self._config
        start = time.time()

        result = TaintAnalysisResult(target=target)

        # 自动生成sources/sinks如果未指定
        if sources is None:
            sources = self._auto_detect_sources(target)
        if sinks is None:
            sinks = self._auto_detect_sinks(target)

        result.sources_found = sources
        result.sinks_found = sinks

        if not sources or not sinks:
            result.errors.append("No sources or sinks detected")
            result.duration_seconds = time.time() - start
            return result

        # 按优先级尝试后端
        for backend in self._backends:
            if not backend.is_available():
                continue

            try:
                paths = backend.track(target, sources, sinks, cfg)
                if paths:
                    result.paths = paths
                    result.backend_used = backend.name()
                    break
            except Exception as e:
                result.errors.append(f"{backend.name().value}: {e}")
                logger.warning("Backend %s failed: %s", backend.name(), e)

        # 后处理: 去重 + 排序 + 过滤
        result.paths = self._post_process(result.paths, cfg)

        # 检查sanitizer
        if cfg.include_sanitizer_check:
            self._check_sanitizers(result)

        result.duration_seconds = time.time() - start
        return result

    def analyze_with_custom_sources(
        self,
        target: str,
        source_apis: List[str],
        sink_apis: List[str],
        config: Optional[TaintAnalysisConfig] = None,
    ) -> TaintAnalysisResult:
        """使用自定义source/sink API进行分析"""
        sources = [
            TaintSource(
                source_type=TaintSourceType.USER_INPUT,
                api_signature=api,
            )
            for api in source_apis
        ]
        sinks = [
            TaintSink(
                sink_type=self._classify_sink(api),
                api_signature=api,
            )
            for api in sink_apis
        ]
        return self.analyze(target, sources, sinks, config)

    def _auto_detect_sources(self, target: str) -> List[TaintSource]:
        """自动检测目标中的污点源"""
        sources: List[TaintSource] = []

        if target.endswith(".apk") or target.endswith(".dex"):
            # Android模式: 使用预定义Android source
            for src_type, apis in ANDROID_SOURCES.items():
                for api in apis:
                    sources.append(
                        TaintSource(
                            source_type=src_type,
                            api_signature=api,
                        )
                    )
        else:
            # Native binary模式
            for fn_name in NATIVE_SOURCES:
                sources.append(
                    TaintSource(
                        source_type=TaintSourceType.USER_INPUT,
                        api_signature=fn_name,
                    )
                )

        return sources

    def _auto_detect_sinks(self, target: str) -> List[TaintSink]:
        """自动检测目标中的污点汇"""
        sinks: List[TaintSink] = []

        if target.endswith(".apk") or target.endswith(".dex"):
            for sink_type, apis in ANDROID_SINKS.items():
                risk = (
                    "critical"
                    if sink_type
                    in (
                        TaintSinkType.CODE_EXEC,
                        TaintSinkType.SQL_QUERY,
                        TaintSinkType.WEBVIEW_LOAD,
                    )
                    else (
                        "high"
                        if sink_type
                        in (
                            TaintSinkType.REFLECTION,
                            TaintSinkType.NATIVE_CALL,
                            TaintSinkType.CRYPTO_KEY,
                        )
                        else "medium"
                    )
                )

                for api in apis:
                    sinks.append(
                        TaintSink(
                            sink_type=sink_type,
                            api_signature=api,
                            risk_level=risk,
                        )
                    )
        else:
            for fn_name, sink_type in NATIVE_SINKS.items():
                risk = "critical" if sink_type == TaintSinkType.CODE_EXEC else "high"
                sinks.append(
                    TaintSink(
                        sink_type=sink_type,
                        api_signature=fn_name,
                        risk_level=risk,
                    )
                )

        return sinks

    def _classify_sink(self, api: str) -> TaintSinkType:
        """根据API名推断sink类型"""
        lower = api.lower()
        if any(k in lower for k in ("exec", "system", "process", "popen")):
            return TaintSinkType.CODE_EXEC
        if any(k in lower for k in ("query", "sql", "rawquery")):
            return TaintSinkType.SQL_QUERY
        if any(k in lower for k in ("write", "output", "save", "put")):
            return TaintSinkType.FILE_WRITE
        if any(k in lower for k in ("send", "http", "socket", "connect")):
            return TaintSinkType.NETWORK_SEND
        if any(k in lower for k in ("log", "print", "debug")):
            return TaintSinkType.LOG_OUTPUT
        if any(k in lower for k in ("crypto", "cipher", "key", "secret")):
            return TaintSinkType.CRYPTO_KEY
        if any(k in lower for k in ("intent", "broadcast", "start")):
            return TaintSinkType.INTENT_SEND
        if any(k in lower for k in ("reflect", "invoke", "forname")):
            return TaintSinkType.REFLECTION
        if any(k in lower for k in ("webview", "loadurl", "javascript")):
            return TaintSinkType.WEBVIEW_LOAD
        return TaintSinkType.CODE_EXEC

    def _post_process(
        self,
        paths: List[TaintPath],
        config: TaintAnalysisConfig,
    ) -> List[TaintPath]:
        """后处理: 去重 + 置信度过滤 + 排序"""
        if not paths:
            return paths

        # 置信度过滤
        paths = [p for p in paths if p.confidence >= config.min_confidence]

        # 去重 (按path_id)
        seen: Set[str] = set()
        unique: List[TaintPath] = []
        for p in paths:
            if p.path_id not in seen:
                seen.add(p.path_id)
                unique.append(p)

        # 排序: severity → confidence → hop_count(短优先)
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        unique.sort(
            key=lambda p: (
                severity_order.get(p.severity, 4),
                -p.confidence,
                p.hop_count,
            )
        )

        return unique

    def _check_sanitizers(self, result: TaintAnalysisResult) -> None:
        """检查路径中是否经过已知净化器"""
        for path in result.paths:
            for hop in path.hops:
                for sanitizer in KNOWN_SANITIZERS:
                    if sanitizer.lower() in hop.function.lower():
                        path.sanitizers_bypassed.append(sanitizer)
                        # 有净化器降低置信度
                        path.confidence *= 0.5


# =============================================================================
# 便捷函数
# =============================================================================


def create_tracker(
    config: Optional[TaintAnalysisConfig] = None,
) -> DynamicTaintTracker:
    """创建DynamicTaintTracker实例"""
    return DynamicTaintTracker(config)


def quick_taint_scan(
    target: str,
    timeout: int = 60,
) -> TaintAnalysisResult:
    """快速污点扫描"""
    config = TaintAnalysisConfig(
        timeout_per_source=timeout,
        max_path_depth=10,
        max_paths_per_source=20,
    )
    tracker = DynamicTaintTracker(config)
    return tracker.analyze(target)
