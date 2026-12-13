"""
APK自动化脱壳引擎
==================

基于Frida的自动化APK脱壳工具。
支持内存Dump、DEX恢复、SO解包。

功能:
- DexClassLoader Hook自动Dump
- SO库加载监控
- 内存扫描与特征匹配
- 自动化DEX重建

优先使用自研Certus (stnel) Frida v17.6.2。
"""

import json
import logging
import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)

# Frida集成
FRIDA_HOOKS_DIR = Path(__file__).parent.parent / "frida_scripts"


class PackerType(Enum):
    """壳类型"""

    NONE = "none"
    DEX_PROTECT = "dex_protect"
    VMP = "vmp"
    OLLVM = "ollvm"
    CUSTOM = "custom"
    TENCENT = "tencent"  # 腾讯乐固
    BAIDU = "baidu"  # 百度加固
    ALIYUN = "aliyun"  # 阿里聚安全
    IJiami = "ijiami"  # 爱加密
    BANGGUARD = "banguard"  # 梆梆


@dataclass
class UnpackResult:
    """脱壳结果"""

    success: bool
    packer_type: PackerType = PackerType.NONE
    dex_files: List[str] = field(default_factory=list)
    so_files: List[str] = field(default_factory=list)
    extracted_strings: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None


class FridaUnpacker:
    """
    基于Frida的APK脱壳器

    Hook关键Android API实现自动化脱壳:
    - DexClassLoader.$init
    - System.loadLibrary
    - Runtime.exec
    - Native层函数
    """

    # DexClassLoader Hook脚本
    DEX_HOOK_SCRIPT = """
    Java.perform(function() {
        var DexClassLoader = Java.use("dalvik.system.DexClassLoader");

        DexClassLoader.$init.implementation = function(dexPath, optDir, libPath, parent) {
            console.log("[Unpacker] DexClassLoader called:");
            console.log("  dexPath: " + dexPath);
            console.log("  optDir: " + optDir);

            // 读取解密后的DEX
            try {
                var file = Java.use("java.io.File").$new(dexPath);
                if (file.exists()) {
                    var fis = Java.use("java.io.FileInputStream").$new(file);
                    var available = fis.available();
                    var buffer = Java.use("byte[]").$new(available);
                    fis.read(buffer);
                    fis.close();

                    // 发送数据到Python端
                    send({
                        type: "dex_dump",
                        path: dexPath,
                        data: Array.from(buffer),
                        timestamp: Date.now()
                    });
                }
            } catch(e) {
                console.log("[Unpacker] Error reading dex: " + e);
            }

            return this.$init(dexPath, optDir, libPath, parent);
        };
    });
    """

    # BaseDexClassLoader Hook
    BASE_DEX_HOOK_SCRIPT = """
    Java.perform(function() {
        var BaseDexClassLoader = Java.use("dalvik.system.BaseDexClassLoader");

        // Hook pathList getter
        var pathListField = null;
        try {
            pathListField = BaseDexClassLoader.class.getDeclaredField("pathList");
            pathListField.setAccessible(true);
        } catch(e) {}

        if (pathListField) {
            console.log("[Unpacker] Found pathList field");
        }

        // Hook defineClass (for custom classloader)
        try {
            var defineClass = BaseDexClassLoader.class.getDeclaredMethod("defineClass",
                Java.use("java.lang.String").class,
                Java.use("[B").class,
                Java.use("java.lang.ClassLoader").class
            );
            defineClass.setAccessible(true);

            defineClass.implementation = function(name, data, loader) {
                console.log("[Unpacker] defineClass: " + name);
                console.log("  data.length: " + data.length);

                send({
                    type: "class_define",
                    name: name,
                    data_length: data.length,
                    timestamp: Date.now()
                });

                return this.defineClass(name, data, loader);
            };
        } catch(e) {
            console.log("[Unpacker] defineClass hook failed: " + e);
        }
    });
    """

    # System.loadLibrary Hook
    SO_HOOK_SCRIPT = """
    Java.perform(function() {
        var System = Java.use("java.lang.System");

        System.loadLibrary.implementation = function(libName) {
            console.log("[Unpacker] Loading library: " + libName);

            send({
                type: "library_load",
                libname: libName,
                timestamp: Date.now()
            });

            return this.loadLibrary(libName);
        };

        System.load.implementation = function(libPath) {
            console.log("[Unpacker] Loading library path: " + libPath);

            send({
                type: "library_load_path",
                libpath: libPath,
                timestamp: Date.now()
            });

            return this.load(libPath);
        };
    });
    """

    # Native层Hook (用于VMP壳)
    NATIVE_HOOK_SCRIPT = """
    // Hook native functions for VMP detection
    Interceptor.attach(Module.findExportByName("libdl.so", "dlopen"), {
        onEnter: function(args) {
            var path = Memory.readUtf8String(args[0]);
            console.log("[Unpacker] dlopen: " + path);

            send({
                type: "dlopen",
                path: path,
                timestamp: Date.now()
            });
        }
    });

    Interceptor.attach(Module.findExportByName("libdl.so", "dlsym"), {
        onEnter: function(args) {
            var handle = args[0];
            var symbol = Memory.readUtf8String(args[1]);
            console.log("[Unpacker] dlsym: " + symbol);

            send({
                type: "dlsym",
                handle: handle,
                symbol: symbol,
                timestamp: Date.now()
            });
        }
    });
    """

    # 内存扫描Hook
    MEMORY_SCAN_SCRIPT = """
    // Memory scanning for decrypted DEX patterns
    function scanMemory() {
        var ranges = Process.enumerateRangesSync('r--');

        var dexMagic = [0x64, 0x65, 0x78, 0x0a]; // 'dex\\n'
        var odexMagic = [0x64, 0x65, 0x78, 0x0d]; // 'dex\\r'

        for (var i = 0; i < ranges.length; i++) {
            try {
                var range = ranges[i];
                var size = range.size;
                if (size > 0x1000 && size < 0x10000000) { // 4KB to 256MB
                    var data = range.file.readByteArray(range.base, Math.min(size, 0x100000));

                    // Scan for DEX magic
                    for (var j = 0; j < data.length - 64; j++) {
                        if (data[j] === dexMagic[0] && data[j+1] === dexMagic[1] &&
                            data[j+2] === dexMagic[2]) {

                            console.log("[Unpacker] Found DEX at offset: 0x" + j.toString(16));

                            send({
                                type: "memory_dex_found",
                                base: range.base.toString(16),
                                offset: "0x" + j.toString(16),
                                timestamp: Date.now()
                            });
                        }
                    }
                }
            } catch(e) {}
        }
    }

    // Schedule periodic scanning
    setInterval(scanMemory, 5000);
    """

    def __init__(self, apk_path: str, output_dir: str = None) -> None:
        """
        初始化脱壳器

        Args:
            apk_path: APK文件路径
            output_dir: 输出目录
        """
        self.apk_path = Path(apk_path)
        self.output_dir = Path(output_dir or f"{apk_path}_unpacked")
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.session = None
        self.received_data: List[Dict] = []
        self.detected_packer: Optional[PackerType] = None

    def connect_device(self, device_id: str = None) -> bool:
        """
        连接Frida设备

        Args:
            device_id: 设备ID，None则自动选择

        Returns:
            是否成功
        """
        try:
            from src.infrastructure.frida.stnel_global import get_frida_module

            frida = get_frida_module()
            if frida is None:
                raise ImportError("stnel (certus) not available")
            if device_id:
                self.device = frida.get_device(device_id)
            else:
                # 尝试USB设备
                try:
                    self.device = frida.get_usb_device(timeout=5)
                except Exception:
                    self.device = frida.get_local_device()

            logger.info(f"Connected to device: {self.device.name}")
            return True

        except Exception as e:
            logger.error(f"Failed to connect device: {e}")
            return False

    def attach_and_hook(self, package_name: str, spawn: bool = True) -> bool:
        """
        附加到应用并注入Hook脚本

        Args:
            package_name: 包名
            spawn: 是否spawn新进程

        Returns:
            是否成功
        """
        try:
            # 获取或启动进程
            if spawn:
                pid = self.device.spawn([package_name])
                self.session = self.device.attach(pid)
            else:
                self.session = self.device.attach(package_name)

            # 注册消息处理
            def on_message(message: Any, data: Any) -> None:
                self._handle_frida_message(message, data)

            # 注入所有Hook脚本
            scripts = [
                ("dex", self.DEX_HOOK_SCRIPT),
                ("base_dex", self.BASE_DEX_HOOK_SCRIPT),
                ("so", self.SO_HOOK_SCRIPT),
            ]

            for name, script_code in scripts:
                script = self.session.create_script(script_code)
                script.on("message", on_message)
                script.load()
                logger.info(f"Loaded {name} hook script")

            return True

        except Exception as e:
            logger.error(f"Failed to attach and hook: {e}")
            return False

    def _handle_frida_message(self, message: Dict, data: Any) -> None:
        """处理Frida消息"""
        msg_type = message.get("type")

        if msg_type == "send":
            payload = message.get("payload")
            self.received_data.append(payload)

            if payload.get("type") == "dex_dump":
                self._save_dex_dump(payload)
            elif payload.get("type") == "memory_dex_found":
                self._handle_memory_dex(payload)

        elif msg_type == "log":
            logger.debug(f"Frida log: {message.get('payload')}")

    def _save_dex_dump(self, payload: Dict) -> None:
        """保存Dump的DEX"""
        try:
            import base64

            data = bytes(payload.get("data", []))
            dex_path = payload.get("path", "dump.dex")

            # 生成输出文件名
            output_name = f"dump_{len([f for f in self.output_dir.glob('dump_*.dex')]) + 1}.dex"
            output_path = self.output_dir / output_name

            with open(output_path, "wb") as f:
                f.write(data)

            logger.info(f"Saved DEX: {output_path}")

        except Exception as e:
            logger.error(f"Failed to save DEX: {e}")

    def _handle_memory_dex(self, payload: Dict) -> None:
        """处理内存中发现的DEX"""
        logger.info(f"Found DEX in memory: {payload}")

    def run_unpack(self, package_name: str, duration: int = 60) -> UnpackResult:
        """
        执行脱壳

        Args:
            package_name: 包名
            duration: 运行时间(秒)

        Returns:
            脱壳结果
        """
        result = UnpackResult(success=False)

        # 连接设备
        if not self.connect_device():
            result.error = "Failed to connect device"
            return result

        # 注入Hook
        if not self.attach_and_hook(package_name):
            result.error = "Failed to attach and hook"
            return result

        # Resume进程
        try:
            self.device.resume(self.session.pid)
        except Exception:
            pass

        # 等待收集数据
        logger.info(f"Unpacking for {duration} seconds...")
        import time

        time.sleep(duration)

        # 收集结果
        dex_files = list(self.output_dir.glob("dump_*.dex"))
        result.dex_files = [str(f) for f in dex_files]
        result.success = len(dex_files) > 0
        result.packer_type = self.detected_packer or PackerType.NONE

        # 尝试检测壳类型
        self._detect_packer()

        return result

    def _detect_packer(self) -> None:
        """检测壳类型"""
        # 基于Hook数据检测
        dex_paths = [d.get("path", "") for d in self.received_data if d.get("type") == "dex_dump"]
        lib_loads = [
            d.get("libname", "") for d in self.received_data if d.get("type") == "library_load"
        ]

        # 常见壳特征检测
        if any("libsecexe.so" in p for p in lib_loads):
            self.detected_packer = PackerType.BANGGUARD  # SecNeo v1
        elif any("libDexHelper.so" in p or "libdexjni.so" in p for p in lib_loads):
            self.detected_packer = PackerType.BANGGUARD  # SecNeo v2 (Bangcle)
        elif any("libsecuritylib.so" in p for p in lib_loads):
            self.detected_packer = PackerType.IJiami
        elif any("libshell" in p for p in lib_loads):
            self.detected_packer = PackerType.TENCENT
        elif any("libsgsecuritybody.so" in p for p in lib_loads):
            self.detected_packer = PackerType.ALIYUN
        elif any("libjiagu" in p for p in lib_loads):
            self.detected_packer = PackerType.CUSTOM  # 360
        elif any("libbaiduprotect" in p for p in lib_loads):
            self.detected_packer = PackerType.BAIDU
        else:
            self.detected_packer = PackerType.CUSTOM

    def cleanup(self) -> None:
        """清理资源"""
        if self.session:
            try:
                self.session.detach()
            except Exception:
                pass


def unpack_apk(
    apk_path: str, package_name: str, output_dir: str = None, duration: int = 60
) -> UnpackResult:
    """
    便捷函数: 脱壳APK

    Args:
        apk_path: APK路径
        package_name: 包名
        output_dir: 输出目录
        duration: 运行时间

    Returns:
        脱壳结果
    """
    unpacker = FridaUnpacker(apk_path, output_dir)
    try:
        result = unpacker.run_unpack(package_name, duration)
        return result
    finally:
        unpacker.cleanup()


# 导出
__all__ = ["FridaUnpacker", "PackerType", "UnpackResult", "unpack_apk"]
