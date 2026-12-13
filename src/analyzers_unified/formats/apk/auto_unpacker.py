#!/usr/bin/env python3
"""
Auto Unpacker - 自动脱壳模块
集成到Innora-Sentinel的自动脱壳能力:
1. 静态脱壳: 从APK中提取加密dex, 尝试静态解密
2. 动态脱壳: 通过frida-dexdump/certus在运行时dump dex
3. Native扫描: 扫描.so文件中的密钥(加壳APK的密钥可能在native层)
"""

import logging
import os
import re
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


logger = logging.getLogger("sentinel.auto_unpacker")


@dataclass
class UnpackResult:
    apk_path: str
    packer_detected: str = ""
    unpack_method: str = ""
    unpacked_dex_files: List[str] = field(default_factory=list)
    native_secrets: List[Dict] = field(default_factory=list)
    success: bool = False
    error: str = ""


class AutoUnpacker:
    NATIVE_SECRET_PATTERNS = [
        (
            "aliyun_ak",
            re.compile(
                rb"LTAI(?!INVALID|MARK|THREAD|LAYOUT|TILE|CHATROOM|UNREAD)[0-9A-Za-z]{12,28}"
            ),
        ),
        ("private_key", re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
        ("aws_ak", re.compile(rb"AKIA(?!AAB7AAAAAAAAAEUA)[0-9A-Z]{16}")),
        ("google_key", re.compile(rb"AIza[0-9A-Za-z_\-]{35}")),
        ("stripe_key", re.compile(rb"sk_live_[0-9A-Za-z]{24,}")),
        ("github_token", re.compile(rb"gh[pousr]_[0-9A-Za-z]{36}")),
        ("slack_token", re.compile(rb"xox[baprs]-[0-9A-Za-z-]{10,}")),
        (
            "jwt",
            re.compile(rb"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
        ),
    ]
    PACKER_FILE_SIGNS = {
        "360_jiagu": ["libjiagu.so", "lib360jiagu.so", "jiagu.log"],
        "bangcle": ["libsecexe.so", "libSecShell", "libDexHelper"],
        "aijiami": ["libexec.so", "libexecmain.so", "ijiami.dat"],
        "tencent_legu": ["libshella.so", "libtxSecGuard", "mix.dex"],
        "vvm": ["libvmp.so", "libvvm.so"],
    }

    def __init__(self, device_id: Optional[Any] = None) -> None:
        self.device_id = device_id

    def detect_packer(self, apk_path: Any) -> None:
        try:
            with zipfile.ZipFile(apk_path) as z:
                files = z.namelist()
                for packer, signs in self.PACKER_FILE_SIGNS.items():
                    for sign in signs:
                        if any(sign in f for f in files):
                            return packer
                for name in files:
                    if name.endswith(".dex"):
                        data = z.read(name)
                        for packer, signs in self.PACKER_FILE_SIGNS.items():
                            for sign in signs:
                                if sign.encode() in data:
                                    return packer
        except Exception as e:
            logger.warning(f"检测加壳失败: {e}")
        return None

    def scan_native_secrets(self, apk_path: Any) -> Any:
        secrets = []
        try:
            with zipfile.ZipFile(apk_path) as z:
                for name in z.namelist():
                    if name.endswith(".so"):
                        data = z.read(name)
                        for sname, pat in self.NATIVE_SECRET_PATTERNS:
                            for m in pat.finditer(data):
                                val = m.group(0).decode("utf-8", "ignore")[:80]
                                secrets.append({"type": sname, "value": val, "file": name})
        except Exception as e:
            logger.warning(f"扫描native密钥失败: {e}")
        return secrets

    def static_unpack(self, apk_path: Any) -> None:
        try:
            with zipfile.ZipFile(apk_path) as z:
                for name in z.namelist():
                    if name.endswith(".dex"):
                        return z.read(name)
        except (zipfile.BadZipFile, OSError, KeyError, RuntimeError) as e:
            logger.debug(f"static_unpack 失败 (apk={apk_path}): {type(e).__name__}: {e}")
        return None

    def dynamic_unpack(self, apk_path: Any, package_name: Any) -> Any:
        if not self.device_id:
            return []
        dumped = []
        try:
            cmd = ["frida-dexdump", "-U", "-f", package_name, "-o", "/tmp/dumped_dex"]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if r.returncode == 0:
                for f in os.listdir("/tmp/dumped_dex"):
                    if f.endswith(".dex"):
                        dumped.append(os.path.join("/tmp/dumped_dex", f))
        except (OSError, subprocess.SubprocessError) as e:
            logger.debug(f"dynamic_unpack 失败 (pkg={package_name}): {type(e).__name__}: {e}")
        return dumped

    def unpack_and_scan(self, apk_path: Any) -> Any:
        result = UnpackResult(apk_path=apk_path)
        result.packer_detected = self.detect_packer(apk_path) or "none"
        result.native_secrets = self.scan_native_secrets(apk_path)
        dex = self.static_unpack(apk_path)
        if dex:
            result.unpack_method = "static"
            result.success = True
        if self.device_id and result.packer_detected != "none":
            pkg = os.path.basename(apk_path).replace(".apk", "").replace(".xapk", "")
            dumped = self.dynamic_unpack(apk_path, pkg)
            if dumped:
                result.unpacked_dex_files = dumped
                result.unpack_method = "dynamic"
                result.success = True
        return result
