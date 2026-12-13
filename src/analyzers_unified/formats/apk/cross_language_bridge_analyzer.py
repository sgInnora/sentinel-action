"""
跨语言桥分析器 (Cross-Language Bridge Analyzer)
================================================

分析 React Native / Flutter 应用的 JS↔Native (Dart↔Native) 桥, 识别:
- React Native: NativeModules.X.method() 桥调用 → 映射到 Java @ReactMethod 方法
- Flutter: MethodChannel / EventChannel 平台通道调用
- 跨 JS→Native 边界的数据流 (参数流入 / 返回值流出 + 敏感数据标注)

"Blue ocean" 能力 (G28): 大多数 APK 静态工具只看 Java/Smali 层, 忽略
hybrid 框架的 JS/Dart 桥, 而桥正是数据校验缺失、敏感数据泄漏的高发区。

设计:
- JS bundle (assets/index.android.bundle) 正则提取桥调用 call-site
- classes*.dex 字符串池扫描提取 native 方法名 (MUTF-8 字符串), 按名映射
- Flutter libapp.so / kernel_blob.bin 字符串扫描提取通道名
- 无 angr/CPG 依赖 — 可独立运行 (G27 CPG 仅用于更深分析)
"""

from __future__ import annotations

import logging
import re
import zipfile
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


logger = logging.getLogger("formats.apk.cross_language_bridge")


# ---------------------------------------------------------------------------
# 数据模型
# ---------------------------------------------------------------------------


@dataclass
class BridgeCallSite:
    """一个跨语言桥调用点。"""

    framework: str  # react_native | flutter
    module: str  # NativeModules 名 / channel 名
    method: str  # 调用的方法名
    args: List[str] = field(default_factory=list)  # 参数表达式
    assigned_to: Optional[str] = None  # 返回值赋给的变量
    source_file: str = ""
    line: int = 0
    raw: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "framework": self.framework,
            "module": self.module,
            "method": self.method,
            "args": self.args,
            "assigned_to": self.assigned_to,
            "source_file": self.source_file,
            "line": self.line,
        }


@dataclass
class NativeMethod:
    """Native 侧 (Java/Kotlin/Dart) 暴露给桥的方法。"""

    name: str
    klass: str = ""
    source: str = "dex"  # dex | smali | so
    module_name: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "class": self.klass,
            "source": self.source,
            "module_name": self.module_name,
        }


@dataclass
class BridgeMapping:
    """JS 桥调用 → Native 方法的映射。"""

    js_module: str
    js_method: str
    native_method: Optional[str]
    confidence: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "js_module": self.js_module,
            "js_method": self.js_method,
            "native_method": self.native_method,
            "confidence": round(self.confidence, 2),
            "resolved": self.native_method is not None,
        }


@dataclass
class BridgeDataFlow:
    """跨 JS↔Native 边界的数据流。"""

    direction: str  # js_to_native | native_to_js
    data: str  # 流动的数据 (参数表达式 / 返回变量)
    module: str
    method: str
    sensitive: bool = False
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "direction": self.direction,
            "data": self.data,
            "module": self.module,
            "method": self.method,
            "sensitive": self.sensitive,
            "reason": self.reason,
        }


@dataclass
class BridgeAnalysisResult:
    """跨语言桥分析结果。"""

    framework: str = "unknown"
    is_hybrid: bool = False
    bridge_call_sites: List[BridgeCallSite] = field(default_factory=list)
    native_methods: List[NativeMethod] = field(default_factory=list)
    mappings: List[BridgeMapping] = field(default_factory=list)
    data_flows: List[BridgeDataFlow] = field(default_factory=list)
    security_findings: List[Dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "framework": self.framework,
            "is_hybrid": self.is_hybrid,
            "bridge_call_sites_count": len(self.bridge_call_sites),
            "native_methods_count": len(self.native_methods),
            "mapped_count": sum(1 for m in self.mappings if m.native_method),
            "data_flows_count": len(self.data_flows),
            "sensitive_flows": sum(1 for d in self.data_flows if d.sensitive),
            "security_findings_count": len(self.security_findings),
            "bridge_call_sites": [c.to_dict() for c in self.bridge_call_sites],
            "native_methods": [n.to_dict() for n in self.native_methods],
            "mappings": [m.to_dict() for m in self.mappings],
            "data_flows": [d.to_dict() for d in self.data_flows],
            "security_findings": self.security_findings,
        }


# ---------------------------------------------------------------------------
# 分析器
# ---------------------------------------------------------------------------


class CrossLanguageBridgeAnalyzer:
    """React Native / Flutter 跨语言桥分析器。"""

    RN_BUNDLE_MARKERS = ("index.android.bundle", "index.bundle")
    RN_ENGINE_MARKERS = ("libreactnativejni.so", "libreactnative.so", "libhermes.so")
    FLUTTER_MARKERS = ("libflutter.so", "libapp.so", "kernel_blob.bin", "flutter_assets/")

    # RN: NativeModules.Module.method(...)  以及解构后的 Module.method(...)
    _RN_DIRECT = re.compile(r"NativeModules\.(\w+)\.(\w+)\s*\(([^;)]*)\)")
    _RN_DESTRUCTURE = re.compile(r"(?:const|let|var)\s*\{\s*([\w\s,]+?)\s*\}\s*=\s*NativeModules")

    # Flutter: MethodChannel('name') / EventChannel('name') / invokeMethod('m')
    _FL_CHANNEL = re.compile(r"(?:Method|Event|BasicMessage)Channel\(\s*['\"]([\w./]+)['\"]")
    _FL_INVOKE = re.compile(r"\.invoke(?:Method|MapMethod|ListMethod)\(\s*['\"](\w+)['\"]")

    # Native 方法名扫描 (DEX 字符串池): @ReactMethod 标记附近的方法名提示
    _DEX_REACT_MARKER = b"Lcom/facebook/react/bridge/ReactMethod;"
    _DEX_REACT_MODULE = b"Lcom/facebook/react/bridge/ReactContextBaseJavaModule;"

    # 敏感数据关键词 (流入 native 桥时标注)。前置词界, 后缀允许 camelCase
    # 延续 (secretKey / authToken / biometricPrompt 均能命中)。
    _SENSITIVE = re.compile(
        r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|credential|"
        r"private[_-]?key|biometric|ssn|otp|session|auth)\w*"
    )

    def __init__(self, max_scan_bytes: int = 8 * 1024 * 1024) -> None:
        self.max_scan_bytes = max_scan_bytes

    # -- public --

    def analyze(self, apk_path: str) -> BridgeAnalysisResult:
        """分析 APK 的跨语言桥。"""
        result = BridgeAnalysisResult()
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                names = zf.namelist()
                framework = self._detect_framework(names)
                result.framework = framework
                result.is_hybrid = framework in ("react_native", "flutter")

                if framework == "react_native":
                    self._analyze_react_native(zf, names, result)
                elif framework == "flutter":
                    self._analyze_flutter(zf, names, result)
        except (zipfile.BadZipFile, FileNotFoundError, OSError) as e:
            logger.warning(f"跨语言桥分析失败 {apk_path}: {e}")

        return result

    # -- framework detection --

    def _detect_framework(self, names: List[str]) -> str:
        joined = "\n".join(names)
        if any(m in joined for m in self.RN_BUNDLE_MARKERS) or any(
            m in joined for m in self.RN_ENGINE_MARKERS
        ):
            return "react_native"
        if any(m in joined for m in self.FLUTTER_MARKERS):
            return "flutter"
        return "unknown"

    # -- React Native --

    def _analyze_react_native(
        self, zf: zipfile.ZipFile, names: List[str], result: BridgeAnalysisResult
    ):
        # 1) 提取 JS bundle 文本
        bundle_text, bundle_name = self._read_js_bundles(zf, names)

        # 2) 提取桥调用 call-site
        result.bridge_call_sites = self._extract_rn_call_sites(bundle_text, bundle_name)

        # 3) 扫描 DEX 提取 native 方法 + 数据流
        result.native_methods = self._scan_dex_native_methods(zf, names)

        # 4) 映射 JS → Java
        result.mappings = self._map_js_to_native(result.bridge_call_sites, result.native_methods)

        # 5) 数据流 + 安全发现
        result.data_flows = self._track_data_flows(result.bridge_call_sites)
        result.security_findings = self._derive_findings(result)

    def _read_js_bundles(self, zf: zipfile.ZipFile, names: List[str]) -> tuple[str, str]:
        bundles = [
            n
            for n in names
            if n.endswith(".bundle")
            or n.endswith("index.android.bundle")
            or (n.startswith("assets/") and n.endswith(".js"))
        ]
        texts = []
        primary = bundles[0] if bundles else ""
        for n in bundles:
            try:
                data = zf.read(n)[: self.max_scan_bytes]
                texts.append(data.decode("utf-8", errors="ignore"))
            except Exception as e:
                logger.debug(f"读取 bundle 失败 {n}: {e}")
        return "\n".join(texts), primary

    def _extract_rn_call_sites(self, text: str, source_file: str) -> List[BridgeCallSite]:
        sites: List[BridgeCallSite] = []
        if not text:
            return sites

        # 解构别名: const {Crypto, Device} = NativeModules
        destructured: set = set()
        for m in self._RN_DESTRUCTURE.finditer(text):
            for name in m.group(1).split(","):
                name = name.strip().split(":")[0].strip()
                if name:
                    destructured.add(name)

        # 直接调用 NativeModules.M.m(...)
        for m in self._RN_DIRECT.finditer(text):
            module, method, arglist = m.group(1), m.group(2), m.group(3)
            sites.append(
                BridgeCallSite(
                    framework="react_native",
                    module=module,
                    method=method,
                    args=self._split_args(arglist),
                    assigned_to=self._find_assignment(text, m.start()),
                    source_file=source_file,
                    line=text.count("\n", 0, m.start()) + 1,
                    raw=m.group(0)[:200],
                )
            )

        # 解构别名调用 Module.method(...)
        for alias in destructured:
            pat = re.compile(rf"\b{re.escape(alias)}\.(\w+)\s*\(([^;)]*)\)")
            for m in pat.finditer(text):
                method, arglist = m.group(1), m.group(2)
                sites.append(
                    BridgeCallSite(
                        framework="react_native",
                        module=alias,
                        method=method,
                        args=self._split_args(arglist),
                        assigned_to=self._find_assignment(text, m.start()),
                        source_file=source_file,
                        line=text.count("\n", 0, m.start()) + 1,
                        raw=m.group(0)[:200],
                    )
                )

        return sites

    @staticmethod
    def _split_args(arglist: str) -> List[str]:
        arglist = arglist.strip()
        if not arglist:
            return []
        # 朴素逗号切分 (不处理嵌套, 足够桥参数识别)
        return [a.strip() for a in arglist.split(",") if a.strip()]

    @staticmethod
    def _find_assignment(text: str, call_start: int) -> Optional[str]:
        """向前查找 `x = ` 赋值目标 (同行内)。"""
        line_start = text.rfind("\n", 0, call_start) + 1
        prefix = text[line_start:call_start]
        m = re.search(r"(?:const|let|var)?\s*(\w+)\s*=\s*(?:await\s+)?$", prefix)
        return m.group(1) if m else None

    def _scan_dex_native_methods(self, zf: zipfile.ZipFile, names: List[str]) -> List[NativeMethod]:
        """扫描 classes*.dex 字符串池, 提取 RN native module 方法名。

        RN @ReactMethod 方法名以 MUTF-8 存于 DEX 字符串池; ReactMethod /
        ReactContextBaseJavaModule 类型描述符的存在标志这是 RN native 模块。
        """
        methods: List[NativeMethod] = []
        seen: set = set()
        dex_files = [n for n in names if re.fullmatch(r"classes\d*\.dex", n)]

        for dn in dex_files:
            try:
                data = zf.read(dn)[: self.max_scan_bytes]
            except Exception:
                continue
            if self._DEX_REACT_MARKER not in data and self._DEX_REACT_MODULE not in data:
                continue
            # 提取 ASCII/MUTF-8 可打印字符串 (≥3 字符)
            for s in re.findall(rb"[\x20-\x7e]{3,}", data):
                token = s.decode("ascii", errors="ignore")
                # 方法名启发: 驼峰标识符 (排除常见 java 噪声)
                if (
                    re.fullmatch(r"[a-z][a-zA-Z0-9]{2,40}", token)
                    and token not in seen
                    and token not in _JAVA_NOISE
                ):
                    seen.add(token)
                    methods.append(NativeMethod(name=token, source="dex"))
        return methods

    def _map_js_to_native(
        self, sites: List[BridgeCallSite], natives: List[NativeMethod]
    ) -> List[BridgeMapping]:
        native_names = {n.name for n in natives}
        mappings: List[BridgeMapping] = []
        seen: set = set()
        for site in sites:
            key = (site.module, site.method)
            if key in seen:
                continue
            seen.add(key)
            matched = site.method if site.method in native_names else None
            mappings.append(
                BridgeMapping(
                    js_module=site.module,
                    js_method=site.method,
                    native_method=matched,
                    confidence=0.9 if matched else 0.3,
                )
            )
        return mappings

    def _track_data_flows(self, sites: List[BridgeCallSite]) -> List[BridgeDataFlow]:
        flows: List[BridgeDataFlow] = []
        for site in sites:
            for arg in site.args:
                sensitive = bool(self._SENSITIVE.search(arg))
                flows.append(
                    BridgeDataFlow(
                        direction="js_to_native",
                        data=arg,
                        module=site.module,
                        method=site.method,
                        sensitive=sensitive,
                        reason="sensitive identifier in argument" if sensitive else "",
                    )
                )
            if site.assigned_to:
                flows.append(
                    BridgeDataFlow(
                        direction="native_to_js",
                        data=site.assigned_to,
                        module=site.module,
                        method=site.method,
                        sensitive=bool(self._SENSITIVE.search(site.assigned_to)),
                    )
                )
        return flows

    def _derive_findings(self, result: BridgeAnalysisResult) -> List[Dict[str, str]]:
        findings: List[Dict[str, str]] = []
        for flow in result.data_flows:
            if flow.sensitive and flow.direction == "js_to_native":
                findings.append(
                    {
                        "type": "sensitive_data_to_native_bridge",
                        "severity": "medium",
                        "cwe": "CWE-200",
                        "module": flow.module,
                        "method": flow.method,
                        "detail": f"敏感数据 '{flow.data}' 经桥流入 native, 需确认加密/校验",
                    }
                )
        return findings

    # -- Flutter --

    def _analyze_flutter(
        self, zf: zipfile.ZipFile, names: List[str], result: BridgeAnalysisResult
    ) -> None:
        # Flutter Dart 代码编译进 libapp.so / kernel_blob.bin, 通道名以字符串存在
        channels: Dict[str, set] = {}
        targets = [
            n
            for n in names
            if n.endswith("libapp.so")
            or n.endswith("kernel_blob.bin")
            or n.endswith(".dart")
            or n.endswith(".dill")
        ]
        for n in targets:
            try:
                data = zf.read(n)[: self.max_scan_bytes]
            except Exception:
                continue
            text = data.decode("utf-8", errors="ignore")
            for m in self._FL_CHANNEL.finditer(text):
                channels.setdefault(m.group(1), set())
            for m in self._FL_INVOKE.finditer(text):
                # invokeMethod 不直接绑定 channel 名, 归入 _global_
                channels.setdefault("_invoked_", set()).add(m.group(1))

        for chan, methods in channels.items():
            if methods:
                for method in methods:
                    result.bridge_call_sites.append(
                        BridgeCallSite(
                            framework="flutter",
                            module=chan,
                            method=method,
                            source_file="libapp.so",
                        )
                    )
            else:
                result.bridge_call_sites.append(
                    BridgeCallSite(
                        framework="flutter",
                        module=chan,
                        method="",
                        source_file="libapp.so",
                    )
                )
        result.data_flows = self._track_data_flows(result.bridge_call_sites)


# 常见 Java/Android 方法名噪声 (避免误判为桥方法)
_JAVA_NOISE = {
    "toString",
    "hashCode",
    "equals",
    "clone",
    "finalize",
    "notify",
    "wait",
    "run",
    "call",
    "apply",
    "invoke",
    "size",
    "isEmpty",
    "iterator",
    "values",
    "keySet",
    "entrySet",
    "getClass",
    "valueOf",
    "dex",  # DEX 魔数 "dex\n035" 残留
}


def analyze_cross_language_bridge(apk_path: str) -> BridgeAnalysisResult:
    """便捷函数: 分析 APK 跨语言桥。"""
    return CrossLanguageBridgeAnalyzer().analyze(apk_path)
