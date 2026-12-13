"""零注入 TLS 密钥提取 (ecapture eBPF) — top20 gap #13.

用 ecapture (gojue/ecapture) 的 eBPF uprobe 在不注入目标进程、不安装 CA 证书的
前提下, 从 Android conscrypt BoringSSL 提取 TLS master secret (NSS keylog 格式),
可用于离线解密抓包。**零注入**: 纯 eBPF, 无 Frida/无 ptrace, 反检测友好。

真机实证 (2026-06-23, Pixel 9 Pro 48081FDAP0077T / Android 16):
  ecapture v2.4.2 -m keylog --libssl=/apex/com.android.conscrypt/lib64/libssl.so
  --ssl_version="boringssl 1.1.1" → 从 Jupiter (ag.jup.jupiter.android) 捕获 15 行
  真实 TLS1.3 traffic secret (CLIENT/SERVER_TRAFFIC_SECRET_0/EXPORTER_SECRET)。
  证据: .planning/jupiter_mobile_analysis_20260620/evidence/ecapture_tls_capture_20260623.log

反欺骗: backend_status="real" 仅当真实捕获到 >=1 条密钥 (execution_proof 含 probe
日志 + 密钥计数 + 设备序列号); 捕获为空/eBPF 不可用 → "unavailable", 绝不伪造。
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


# NSS keylog 行类型 (TLS1.2: CLIENT_RANDOM; TLS1.3: *_TRAFFIC_SECRET_0 等)
_KEYLOG_LABELS = (
    "CLIENT_RANDOM",
    "CLIENT_EARLY_TRAFFIC_SECRET",
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "EXPORTER_SECRET",
    "EARLY_EXPORTER_SECRET",
)
_KEYLOG_LINE = re.compile(
    r"^(" + "|".join(_KEYLOG_LABELS) + r")\s+([0-9a-fA-F]{16,})\s+([0-9a-fA-F]{16,})\s*$"
)

# 默认 Android conscrypt BoringSSL 路径
DEFAULT_LIBSSL = "/apex/com.android.conscrypt/lib64/libssl.so"
DEFAULT_SSL_VERSION = "boringssl 1.1.1"

Runner = Callable[[List[str], int], Any]


def _default_runner(args: List[str], timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def parse_nss_keylog(content: str) -> Dict[str, Any]:
    """解析 NSS keylog 文本, 统计各类型密钥行 (纯函数)。

    返回 {total, by_label, client_randoms, valid_lines, sessions}。
    每条有效行格式: <LABEL> <client_random_hex> <secret_hex>。
    """
    by_label: Dict[str, int] = {}
    client_randoms: set = set()
    valid = 0
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _KEYLOG_LINE.match(line)
        if not m:
            continue
        label, client_random, _secret = m.group(1), m.group(2), m.group(3)
        by_label[label] = by_label.get(label, 0) + 1
        client_randoms.add(client_random)
        valid += 1
    return {
        "total": valid,
        "valid_lines": valid,
        "by_label": by_label,
        "client_randoms": len(client_randoms),
        "sessions": len(client_randoms),  # 唯一 client_random ~ 唯一会话
    }


@dataclass
class TlsKeyCapture:
    """一次 TLS 密钥捕获结果。"""

    device_serial: str
    key_count: int = 0
    sessions: int = 0
    by_label: Dict[str, int] = field(default_factory=dict)
    libssl: str = DEFAULT_LIBSSL
    ssl_version: str = DEFAULT_SSL_VERSION
    boringssl: bool = True
    keylog_path: Optional[str] = None
    probe_started: bool = False
    backend_status: str = "unavailable"  # real | unavailable
    execution_proof: Dict[str, Any] = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "device_serial": self.device_serial,
            "key_count": self.key_count,
            "sessions": self.sessions,
            "by_label": self.by_label,
            "libssl": self.libssl,
            "ssl_version": self.ssl_version,
            "boringssl": self.boringssl,
            "keylog_path": self.keylog_path,
            "probe_started": self.probe_started,
            "backend_status": self.backend_status,
            "execution_proof": self.execution_proof,
            "error": self.error,
        }


class EcaptureTlsExtractor:
    """ecapture eBPF TLS 密钥提取编排器 (deploy → capture → collect → parse)。

    runner 可注入以便单测 (mock adb); 真机路径用 adb + su (设备需 root + eBPF/BTF)。
    """

    DEVICE_BIN = "/data/local/tmp/ecapture"
    DEVICE_KEYLOG = "/data/local/tmp/sslkey.log"
    DEVICE_LOG = "/data/local/tmp/ecap_run.log"

    def __init__(
        self,
        ecapture_binary: str,
        adb_path: str = "adb",
        runner: Optional[Runner] = None,
    ):
        self.ecapture_binary = ecapture_binary
        self.adb_path = adb_path
        self.runner = runner or _default_runner

    def _adb(self, serial: str, args: List[str], timeout: int = 60) -> Any:
        return self.runner([self.adb_path, "-s", serial, *args], timeout)

    def is_binary_available(self) -> bool:
        return bool(self.ecapture_binary) and os.path.exists(self.ecapture_binary)

    def deploy(self, serial: str) -> bool:
        """推送 ecapture 二进制到设备并赋可执行权限。"""
        if not self.is_binary_available():
            return False
        push = self._adb(serial, ["push", self.ecapture_binary, self.DEVICE_BIN], timeout=120)
        if getattr(push, "returncode", 1) != 0:
            return False
        self._adb(serial, ["shell", f"su -c 'chmod 755 {self.DEVICE_BIN}'"], timeout=30)
        return True

    def extract(
        self,
        serial: str,
        duration_s: int = 20,
        libssl: str = DEFAULT_LIBSSL,
        ssl_version: str = DEFAULT_SSL_VERSION,
        trigger_package: Optional[str] = None,
        deploy: bool = True,
        cleanup: bool = True,
    ) -> TlsKeyCapture:
        """捕获 TLS 密钥。trigger_package 给定时启动该 app 以产生 conscrypt 流量。

        返回 TlsKeyCapture; backend_status="real" 仅当真实捕获 >=1 条密钥。
        """
        cap = TlsKeyCapture(
            device_serial=serial,
            libssl=libssl,
            ssl_version=ssl_version,
            keylog_path=self.DEVICE_KEYLOG,
        )

        if deploy and not self.deploy(serial):
            cap.error = "ecapture 部署失败 (二进制缺失或 adb push 失败)"
            return cap

        # 清理旧产物
        self._adb(
            serial,
            [
                "shell",
                f"su -c 'pkill ecapture 2>/dev/null; rm -f {self.DEVICE_KEYLOG} {self.DEVICE_LOG}'",
            ],
            timeout=30,
        )

        # 后台启动 ecapture keylog (timeout 自停)
        cmd = (
            f"timeout {duration_s + 4} {self.DEVICE_BIN} tls -m keylog "
            f"-k {self.DEVICE_KEYLOG} --libssl={libssl} "
            f'--ssl_version="{ssl_version}" > {self.DEVICE_LOG} 2>&1 &'
        )
        self._adb(serial, ["shell", f"su -c '{cmd}'"], timeout=30)
        time.sleep(5)  # 等 eBPF probe attach

        # 触发流量
        if trigger_package:
            self._adb(
                serial,
                ["shell", f"monkey -p {trigger_package} -c android.intent.category.LAUNCHER 1"],
                timeout=30,
            )
        time.sleep(max(0, duration_s - 5))

        # 读 probe 日志判定 probe 是否启动
        log_res = self._adb(
            serial, ["shell", f"su -c 'cat {self.DEVICE_LOG} 2>/dev/null'"], timeout=30
        )
        log_text = getattr(log_res, "stdout", "") or ""
        cap.probe_started = "probe started successfully" in log_text.lower()
        cap.boringssl = "is_boringssl=true" in log_text.lower() or "boringssl" in log_text.lower()

        # 读 keylog
        key_res = self._adb(
            serial, ["shell", f"su -c 'cat {self.DEVICE_KEYLOG} 2>/dev/null'"], timeout=30
        )
        keylog_text = getattr(key_res, "stdout", "") or ""
        parsed = parse_nss_keylog(keylog_text)
        cap.key_count = parsed["total"]
        cap.sessions = parsed["sessions"]
        cap.by_label = parsed["by_label"]

        if cap.key_count > 0:
            cap.backend_status = "real"
            cap.execution_proof = {
                "tool": "ecapture",
                "probe_started": cap.probe_started,
                "key_count": cap.key_count,
                "sessions": cap.sessions,
                "device_serial": serial,
                "libssl": libssl,
                "zero_injection": True,  # eBPF, 无 Frida/ptrace
            }
        else:
            cap.backend_status = "unavailable"
            if not cap.error:
                cap.error = (
                    f"未捕获到密钥 (probe_started={cap.probe_started}); "
                    "可能无 conscrypt 流量或目标用独立 BoringSSL"
                )

        if cleanup:
            self._adb(
                serial,
                [
                    "shell",
                    f"su -c 'pkill ecapture 2>/dev/null; rm -f {self.DEVICE_BIN} "
                    f"{self.DEVICE_KEYLOG} {self.DEVICE_LOG}'",
                ],
                timeout=30,
            )

        return cap


__all__ = [
    "EcaptureTlsExtractor",
    "TlsKeyCapture",
    "parse_nss_keylog",
    "DEFAULT_LIBSSL",
    "DEFAULT_SSL_VERSION",
]
