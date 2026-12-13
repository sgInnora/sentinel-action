"""阿里 SecurityGuard AVMP 请求签名 Capture/Replay — top20 gap #6.

阿里风控 SecurityGuard 通过 AVMP (Anti-VMP, libsgavmp.so 内 VMP 字节码) 对网络请求
签名 (getSecuritySign/getWua/getUmidToken 等), native 入口为 libsgmain 的 JNI
`doCommandNative` → 分发到 libsgavmp VMP。libsgavmp 高度混淆, 静态难还原, 故采用
**运行时 capture/replay**: certus/Frida Interceptor.attach 拦截签名入口, 捕获
(请求输入 → 签名输出), 并可重放 (固定/篡改输入 → 观察签名是否变, 判定 nonce/防重放)。

本模块产物:
  1. generate_avmp_capture_hook: 生成 certus JS (Java 层签名 API + native doCommandNative
     Interceptor.attach, 捕获 args→retval)。documented 入口 (非臆造), 见
     tools_risk_control_engine risk_apis。
  2. parse_avmp_captures: 解析 hook 输出的签名事件 (纯函数)。
  3. AvmpCaptureReplay: 部署 hook + 运行捕获 + 重放 (runner 可注入)。

诚实边界 (反欺骗): backend_status="real" 仅当真实捕获到签名事件 (execution_proof 含
设备/包/事件计数)。**需 libsgavmp 样本 + 运行中的阿里系 app (淘宝/支付宝/闲鱼) +
有效会话; 当前无样本 → 生成器/解析器纯静态可验证, 真机 capture/replay gated。**
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


# documented AVMP 签名入口 (来自 tools_risk_control_engine risk_apis + SG 公开 RE)
DEFAULT_SIGN_APIS = (
    "getSecuritySign",
    "getWua",
    "getUmidToken",
    "sign",
    "getSign",
)
# native 分发入口 (libsgmain JNI → libsgavmp VMP)
NATIVE_DISPATCH = ("doCommandNative",)
# AVMP native 模块
AVMP_MODULES = ("libsgmain.so", "libsgavmp.so", "libsgmainso-6.6.230507.so")

# capture 事件标记前缀 (hook 输出 / 解析约定)
_EVENT_PREFIX = "[AVMP_CAP]"

Runner = Callable[[List[str], int], Any]


def generate_avmp_capture_hook(
    package: str,
    sign_apis: tuple = DEFAULT_SIGN_APIS,
    sign_class: str = "com.alibaba.wireless.security.open.securitybody.ISecurityBodyComponent",
    hook_native: bool = True,
) -> str:
    """生成 AVMP 签名 capture certus/Frida JS。

    钩 Java 层签名 API (反射枚举含 sign_api 名的方法) + (可选) native doCommandNative;
    每次调用以 ``[AVMP_CAP] {json}`` 格式打印 (api, args, retval), 供 parse_avmp_captures。
    """
    apis_js = json.dumps(list(sign_apis))
    native_js = ""
    if hook_native:
        mods_js = json.dumps(list(AVMP_MODULES))
        native_js = f"""
  // native doCommandNative (libsgmain JNI → libsgavmp VMP dispatch)
  var mods = {mods_js};
  mods.forEach(function(mod) {{
    try {{
      var addr = Module.findExportByName(mod, "doCommandNative");
      if (addr) {{
        Interceptor.attach(addr, {{
          onEnter: function(args) {{ this.cmd = args[2]; }},
          onLeave: function(retval) {{
            send("{_EVENT_PREFIX} " + JSON.stringify({{
              api: "native:doCommandNative", module: mod,
              retval: retval.toString()
            }}));
          }}
        }});
      }}
    }} catch (e) {{}}
  }});
"""
    return f"""// AVMP 请求签名 capture hook (gap #6) — target: {package}
Java.perform(function() {{
  var SIGN_APIS = {apis_js};
  // Java 层: 枚举含签名 API 名的方法并 hook
  try {{
    var Comp = Java.use("{sign_class}");
    var methods = Comp.class.getDeclaredMethods();
    methods.forEach(function(m) {{
      var name = m.getName();
      if (SIGN_APIS.indexOf(name) >= 0) {{
        try {{
          Comp[name].overloads.forEach(function(ov) {{
            ov.implementation = function() {{
              var ret = ov.apply(this, arguments);
              send("{_EVENT_PREFIX} " + JSON.stringify({{
                api: name,
                args: Array.prototype.slice.call(arguments).map(String),
                retval: ret ? ret.toString() : null
              }}));
              return ret;
            }};
          }});
        }} catch (e) {{}}
      }}
    }});
  }} catch (e) {{ send("{_EVENT_PREFIX} " + JSON.stringify({{error: e.toString()}})); }}
{native_js}
}});
"""


@dataclass
class SigningEvent:
    api: str
    args: List[str] = field(default_factory=list)
    retval: Optional[str] = None
    module: Optional[str] = None
    is_native: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "api": self.api,
            "args": self.args,
            "retval": self.retval,
            "module": self.module,
            "is_native": self.is_native,
        }


def parse_avmp_captures(stdout: str) -> List[SigningEvent]:
    """解析 hook 输出的 [AVMP_CAP] {json} 签名事件 (纯函数)。"""
    events: List[SigningEvent] = []
    for m in re.finditer(re.escape(_EVENT_PREFIX) + r"\s*(\{.*\})", stdout):
        try:
            obj = json.loads(m.group(1))
        except json.JSONDecodeError:
            continue
        if "error" in obj:
            continue
        api = obj.get("api", "")
        events.append(
            SigningEvent(
                api=api,
                args=obj.get("args", []) or [],
                retval=obj.get("retval"),
                module=obj.get("module"),
                is_native=api.startswith("native:"),
            )
        )
    return events


def analyze_replay_determinism(events: List[SigningEvent]) -> Dict[str, Any]:
    """判定签名是否含 nonce/防重放: 相同 args 是否产出相同 retval (纯函数)。

    若同一 api + 相同 args 出现不同 retval → 含 nonce/时间戳 (防重放); 否则确定性
    (可重放攻击面)。
    """
    by_key: Dict[tuple, set] = {}
    for e in events:
        if e.is_native or e.retval is None:
            continue
        key = (e.api, tuple(e.args))
        by_key.setdefault(key, set()).add(e.retval)
    deterministic_apis = []
    nonce_apis = []
    for (api, _args), rets in by_key.items():
        if len(rets) > 1:
            if api not in nonce_apis:
                nonce_apis.append(api)
        elif api not in deterministic_apis:
            deterministic_apis.append(api)
    return {
        "deterministic_apis": deterministic_apis,  # 可重放 (无 nonce)
        "nonce_apis": nonce_apis,  # 含 nonce/防重放
        "replayable": bool(deterministic_apis),
    }


@dataclass
class AvmpCaptureResult:
    device_serial: str
    package: str
    events: List[SigningEvent] = field(default_factory=list)
    replay_analysis: Dict[str, Any] = field(default_factory=dict)
    backend_status: str = "unavailable"
    execution_proof: Dict[str, Any] = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "device_serial": self.device_serial,
            "package": self.package,
            "events": [e.to_dict() for e in self.events],
            "replay_analysis": self.replay_analysis,
            "backend_status": self.backend_status,
            "execution_proof": self.execution_proof,
            "error": self.error,
        }


class AvmpCaptureReplay:
    """AVMP 签名 capture/replay 编排 (certus 注入 hook → 捕获 → 分析重放性)。

    certus_runner 可注入以便测试。真机需: libsgavmp 样本 app 运行 + certus + 有效会话。
    """

    def __init__(self, certus_runner: Optional[Runner] = None, adb_path: str = "adb") -> None:
        self.certus_runner = certus_runner
        self.adb_path = adb_path

    def capture(
        self,
        serial: str,
        package: str,
        duration_s: int = 30,
        sign_apis: tuple = DEFAULT_SIGN_APIS,
    ) -> AvmpCaptureResult:
        """部署 AVMP capture hook 并捕获签名事件。

        backend_status="real" 仅当真实捕获到签名事件。
        """
        res = AvmpCaptureResult(device_serial=serial, package=package)
        if self.certus_runner is None:
            res.error = (
                "capture 需注入 certus_runner + 运行中的阿里系 app (含 libsgavmp); "
                "当前无样本/runner → 仅生成器/解析器静态可用"
            )
            return res

        hook_js = generate_avmp_capture_hook(package, sign_apis=sign_apis)
        try:
            proc = self.certus_runner(
                ["stnel", "-D", serial, "-f", package, "-q", "-t", str(duration_s), "-e", hook_js],
                duration_s + 30,
            )
        except Exception as e:
            res.error = f"certus 执行失败: {e}"
            return res

        stdout = getattr(proc, "stdout", "") or ""
        res.events = parse_avmp_captures(stdout)
        if res.events:
            res.replay_analysis = analyze_replay_determinism(res.events)
            res.backend_status = "real"
            res.execution_proof = {
                "tool": "avmp_capture_replay (certus Interceptor.attach)",
                "device_serial": serial,
                "package": package,
                "event_count": len(res.events),
                "sign_apis_hit": sorted({e.api for e in res.events}),
            }
        else:
            res.backend_status = "unavailable"
            res.error = "未捕获到签名事件 (app 未触发签名/无 libsgavmp/会话未登录)"
        return res


__all__ = [
    "SigningEvent",
    "AvmpCaptureResult",
    "AvmpCaptureReplay",
    "generate_avmp_capture_hook",
    "parse_avmp_captures",
    "analyze_replay_determinism",
    "DEFAULT_SIGN_APIS",
]
