#!/usr/bin/env python3

"""
Dynamic Analysis Engine - 动态分析引擎
==================================

集成多种动态分析能力：
1. Frida自动化Hook
2. 流量拦截与修改
3. 内存dump与分析
4. 行为监控
5. 自动化验证

作者: Planning Engine v4.1
日期: 2026-02-18
版本: 1.0-beta
"""

import json
import logging
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional


logger = logging.getLogger("sentinel.dynamic_analysis")


class AnalysisTarget(Enum):
    """分析目标"""

    APK = "apk"
    SO = "so"
    DEX = "dex"
    ELF = "elf"


class HookPoint(Enum):
    """Hook点类型"""

    FUNCTION = "function"
    MEMORY = "memory"
    CRYPTO = "crypto"
    NETWORK = "network"
    FILE = "file"


@dataclass
class FridaHookConfig:
    """Frida Hook配置"""

    # 目标
    target_package: str = ""
    target_library: str = ""
    target_function: str = ""

    # Hook配置
    hook_type: str = HookPoint.FUNCTION.value
    on_enter: Optional[str] = None  # JavaScript code
    on_leave: Optional[str] = None
    on_read: Optional[str] = None
    on_write: Optional[str] = None

    # 过滤器
    module_filter: Optional[str] = None
    method_filter: Optional[str] = None

    # 输出
    output_file: str = ""
    timeout: int = 60


@dataclass
class MemoryDump:
    """内存转储"""

    address: int
    size: int
    data: bytes
    timestamp: float
    permissions: str = "r-x"


@dataclass
class NetworkTraffic:
    """网络流量"""

    direction: str  # request/response
    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[bytes] = None
    timestamp: float = 0.0


@dataclass
class DynamicFinding:
    """动态发现"""

    # 类型
    finding_type: str  # crypto_call, memory_access, file_access, network_call

    # 位置
    location: str  # module!function+offset
    call_stack: List[str] = field(default_factory=list)

    # 数据
    data: Any = None

    # 风险
    severity: str = "medium"
    description: str = ""

    # 验证
    verified: bool = False
    verification_output: str = ""


@dataclass
class DynamicAnalysisResult:
    """动态分析结果"""

    # 摘要
    target: str
    duration: float = 0.0

    # Hook结果
    hooks_triggered: int = 0
    crypto_calls: List[Dict] = field(default_factory=list)
    memory_accesses: List[Dict] = field(default_factory=list)
    file_accesses: List[Dict] = field(default_factory=list)

    # 网络流量
    network_traffic: List[Dict] = field(default_factory=list)

    # 发现
    findings: List[Dict] = field(default_factory=list)

    # 验证结果
    verification_results: List[Dict] = field(default_factory=list)

    # 反欺骗标记 (规则 #12): 后端真实性. mock/unavailable 结果不得计入真实 findings
    # 默认 unavailable: 任何未显式覆盖此值的路径不得误标 real (防 stub 假数据泄出)
    backend_status: str = "unavailable"  # "real" | "simulated" | "unavailable"
    simulated_api: bool = False


class DynamicAnalysisEngine:
    """
    动态分析引擎

    集成Frida进行动态分析
    """

    # 内置Frida脚本模板
    SCRIPTS = {
        "crypto_monitor": """
// Crypto Monitor - 监控加密调用
console.log("[*] Crypto Monitor loaded");

// 监控常见加密函数
var cryptoFunctions = [
    "Java_com_example_crypto_Crypto_encrypt",
    "Java_com_example_crypto_Crypto_decrypt",
    "AES_update",
    "RSA_public_encrypt",
    "EVP_DigestSign",
];

cryptoFunctions.forEach(function(name) {
    try {
        var addr = Module.findExportByName(null, name);
        if (addr) {
            console.log("[+] Hooking: " + name);
            Interceptor.attach(addr, {
                onEnter: function(args) {
                    console.log("[Crypto] " + name);
                    console.log("  Arg[0]: " + args[0]);
                    console.log("  Arg[1]: " + args[1]);
                },
                onLeave: function(retval) {
                    console.log("  Ret: " + retval);
                }
            });
        }
    } catch(e) {
        // 函数不存在
    }
});
""",
        "network_monitor": """
// Network Monitor - 监控网络请求
console.log("[*] Network Monitor loaded");

// Hook HTTP库
var sendFuncs = [
    "Java_okhttp3_OkHttpClient_newCall",
    "Java_com_android_net_http_HttpURLConnection_getOutputStream",
];

Interceptor.attach(Module.findExportByName("libjavacrypto.so", "SSL_write"), {
    onEnter: function(args) {
        console.log("[SSL] Write: " + args[0].readCString());
    }
});
""",
        "memory_monitor": """
// Memory Monitor - 监控内存访问
console.log("[*] Memory Monitor loaded");

// Hook mmap/munmap
Interceptor.attach(Module.findExportByName(null, "mmap"), {
    onEnter: function(args) {
        console.log("[Memory] mmap: " + args[0] + " size: " + args[2]);
    }
});
""",
        "string_dump": """
// String Dump - 提取内存字符串
console.log("[*] String Dump loaded");

var ranges = Process.enumerateRangesSync('r--');
ranges.forEach(function(range) {
    try {
        var str = range.base.readCString();
        if (str && str.length > 8 && str.match(/password|token|key|secret/i)) {
            console.log("[String] " + range.base + ": " + str);
        }
    } catch(e) {}
});
""",
    }

    def __init__(self, frida_port: int = 38042) -> None:
        self.frida_port = frida_port
        self.frida_available = self._check_frida()

    def _check_frida(self) -> bool:
        """铁律#13: 用 certus(stnel) 真实 daemon 探测, 非原版 frida。

        真实连接 certus-runtime(port 43829)并枚举设备: get_usb_device 成功 = certus 在线可 attach。
        不可用 is_stnel_ready() 替代: 它只检 `import certus` 成功, 不检 daemon/设备连通
        (实测 port 43829 CLOSED 时仍返回 True), 会误判在线 → 泄假数据。
        get_usb_device 会真实握手 daemon, 离线时抛异常 → 返回 False。
        """
        try:
            from src.infrastructure.frida.stnel_global import get_usb_device

            return get_usb_device(timeout=3) is not None
        except Exception:
            return False

    def analyze(
        self,
        target: str,
        target_type: str = "apk",
        hooks: Optional[List[FridaHookConfig]] = None,
    ) -> DynamicAnalysisResult:
        """
        执行动态分析

        Args:
            target: 目标文件/包名
            target_type: 目标类型
            hooks: Hook配置列表

        Returns:
            DynamicAnalysisResult
        """
        logger.info(f"Dynamic analysis: {target} ({target_type})")

        if not self.frida_available:
            logger.warning("Frida not available, using mock analysis")
            return self._mock_analysis(target)

        # 真实 certus 注入路径 (frida_available == certus daemon 在线)
        result = DynamicAnalysisResult(
            target=target,
            duration=0.0,
        )

        # 加载默认hooks
        if not hooks:
            hooks = self._get_default_hooks(target_type)

        # 执行hooks (真实 attach)
        any_real = False
        for hook in hooks:
            hook_result = self._execute_hook(hook, target)
            result.hooks_triggered += 1
            if hook_result:
                result.findings.append(hook_result)
                if hook_result.get("execution_proof", {}).get("pid"):
                    any_real = True

        # 反欺骗 #11: 仅当有真实 attach 证据(execution_proof.pid)才标 real;
        # 全部 attach 失败(target 未运行/无法注入) → unavailable, 绝不泄假 real
        if any_real:
            result.backend_status = "real"
            result.simulated_api = False
        else:
            result.backend_status = "unavailable"
            result.simulated_api = False

        return result

    def _get_default_hooks(self, target_type: str) -> List[FridaHookConfig]:
        """获取默认Hook配置"""
        hooks = []

        if target_type == "apk":
            # Android默认hooks
            hooks.append(
                FridaHookConfig(
                    target_package="",
                    hook_type="crypto",
                    on_enter="console.log('[+] Crypto call: ' + JSON.stringify(args))",
                )
            )

        return hooks

    def _execute_hook(
        self, config: FridaHookConfig, target: Optional[str] = None
    ) -> Optional[Dict]:
        """真实 certus 注入 (非 stub): attach 目标进程 → load script → 收集 message。

        铁律#11: 真实执行证据 execution_proof(pid/device/timestamp/message_count)。
        target 为进程名或 pid; 未运行/无法 attach → 返回 None (不产假 finding)。
        certus 不可用时上层 _check_frida 已拦截走 mock。
        """
        logger.info(f"Executing hook: {config.hook_type}")
        proc_target = target or config.target_package
        if not proc_target:
            return None

        try:
            from src.infrastructure.frida.stnel_global import get_usb_device

            dev = get_usb_device(timeout=5)
            if dev is None:
                return None

            # 解析 target → pid (名字则从 enumerate_processes 匹配)
            if isinstance(proc_target, int) or str(proc_target).isdigit():
                pid = int(proc_target)
            else:
                match = next(
                    (p for p in dev.enumerate_processes() if p.name == proc_target),
                    None,
                )
                if match is None:
                    logger.warning("target 进程未运行, 无法 attach: %s", proc_target)
                    return None
                pid = match.pid

            messages: List[Dict] = []
            session = dev.attach(pid)
            try:
                script = session.create_script(self._generate_script(config))
                script.on("message", lambda m, d: messages.append(m))
                script.load()
                time.sleep(min(max(config.timeout, 1), 5))  # 收集窗口 (1-5s)
                try:
                    script.unload()
                except Exception:  # noqa: BLE001
                    pass
            finally:
                try:
                    session.detach()
                except Exception:  # noqa: BLE001
                    pass

            return {
                "type": config.hook_type,
                "triggered": len(messages) > 0,
                "messages": messages[:50],
                "execution_proof": {  # 铁律#11: 真实执行证据
                    "pid": pid,
                    "device": getattr(dev, "id", None),
                    "timestamp": time.time(),
                    "message_count": len(messages),
                },
            }
        except Exception as e:  # noqa: BLE001
            logger.warning("certus hook execution failed for %s: %s", proc_target, e)
            return None

    def _generate_script(self, config: FridaHookConfig) -> str:
        """生成Frida脚本"""
        if config.hook_type == "crypto":
            return self.SCRIPTS["crypto_monitor"]
        elif config.hook_type == "network":
            return self.SCRIPTS["network_monitor"]
        elif config.hook_type == "memory":
            return self.SCRIPTS["memory_monitor"]
        else:
            return "// Custom hook"

    def _mock_analysis(self, target: str) -> DynamicAnalysisResult:
        """Frida 不可用时的降级结果 — 反欺骗 (规则 #9/#12): 零 findings + 标注 simulated。

        原返回硬编码假 findings(AES_encrypt/http_request)冒充真实动态分析。
        禁止模拟数据计入 findings; backend_status=simulated 使下游反欺骗门排除。
        """
        return DynamicAnalysisResult(
            target=target,
            duration=0.0,
            hooks_triggered=0,
            findings=[],
            backend_status="simulated",
            simulated_api=True,
        )

    def dump_memory(
        self,
        pid: int,
        address: int,
        size: int,
    ) -> Optional[MemoryDump]:
        """内存转储"""
        logger.info(f"Dump memory: {pid}@{hex(address)} size={size}")

        # 简化实现
        return MemoryDump(
            address=address,
            size=size,
            data=b"",
            timestamp=time.time(),
        )

    def intercept_traffic(
        self,
        target: str,
    ) -> List[NetworkTraffic]:
        """拦截网络流量"""
        logger.info(f"Intercept traffic: {target}")

        # 简化实现
        return []


# ==================== 便捷函数 ====================


def dynamic_analyze(
    target: str,
    target_type: str = "apk",
    frida_port: int = 38042,
) -> Dict[str, Any]:
    """
    便捷函数：动态分析

    Args:
        target: 目标
        target_type: 目标类型
        frida_port: Frida端口

    Returns:
        分析结果
    """
    engine = DynamicAnalysisEngine(frida_port)
    result = engine.analyze(target, target_type)

    return {
        "target": result.target,
        "duration": result.duration,
        "hooks_triggered": result.hooks_triggered,
        "findings": result.findings,
        "backend_status": result.backend_status,  # rule #12: 下游可判断真实性
        "simulated_api": result.simulated_api,  # rule #9: 反欺骗门排除模拟结果
    }


def quick_crypto_scan(
    target: str,
    target_type: str = "apk",
) -> Dict[str, Any]:
    """
    快速加密扫描

    Args:
        target: 目标
        target_type: 目标类型

    Returns:
        扫描结果
    """
    engine = DynamicAnalysisEngine()

    # 创建加密Hook
    hook = FridaHookConfig(
        target_package=target if target_type == "apk" else "",
        hook_type="crypto",
    )

    result = engine.analyze(target, target_type, [hook])

    return {
        "target": result.target,
        "crypto_calls": result.crypto_calls,
        "findings": result.findings,
        "backend_status": result.backend_status,  # rule #12: 同 dynamic_analyze, 反欺骗一致
        "simulated_api": result.simulated_api,  # rule #9
    }


if __name__ == "__main__":
    # 测试
    print("=== Dynamic Analysis Engine Test ===")

    # 检查Frida
    engine = DynamicAnalysisEngine()
    print(f"Frida available: {engine.frida_available}")

    # 模拟分析
    result = engine._mock_analysis("com.example.app")
    print("\nAnalysis result:")
    print(f"  Target: {result.target}")
    print(f"  Duration: {result.duration}s")
    print(f"  Hooks triggered: {result.hooks_triggered}")
    print(f"  Findings: {len(result.findings)}")

    for finding in result.findings:
        print(f"    - [{finding['severity']}] {finding['type']}: {finding['description']}")
