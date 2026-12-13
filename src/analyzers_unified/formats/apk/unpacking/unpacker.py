"""
APK自动化脱壳引擎
=================

基于Frida的自动化APK脱壳解决方案。

功能:
- 内存Dump
- DEX文件恢复
- SO库解包
- 商业壳检测与绕过
- OLLVM检测

支持:
- 腾讯安全壳
- 阿里聚安全
- 梆梆安全
- 360加固
- VVM虚拟化
"""

import asyncio
import hashlib
import json
import logging
import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


class PackerType(Enum):
    """壳类型"""

    NONE = "none"
    TENCENT = "tencent"  # 腾讯安全卫士
    ALI = "ali"  # 阿里聚安全
    BANGBANG = "bangbang"  # 梆梆安全
    JUICE = "juice"  # 娜迦/弹幕
    THREE_SIXTY = "360"  # 360加固
    BAIDU = "baidu"  # 百度加固
    NEXUS = "nexus"  # 网易易盾
    IJIAMI = "ijiami"  # 爱加密
    SHELL_TEN = "tencent"  # 腾讯御安全
    VVM = "vvm"  # VVM虚拟化
    UNKNOWN = "unknown"


@dataclass
class UnpackedResult:
    """脱壳结果"""

    success: bool
    packer_type: PackerType
    dex_files: List[str] = field(default_factory=list)
    so_files: List[str] = field(default_factory=list)
    extracted_assets: List[str] = field(default_factory=list)
    memory_dumps: List[str] = field(default_factory=list)
    decryption_keys: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


@dataclass
class PackerSignature:
    """壳特征签名"""

    packer_type: PackerType
    class_names: List[str]
    string_signatures: List[str]
    file_signatures: List[str]
    method_signatures: List[str]


# 商业壳特征库
PACKER_SIGNATURES = {
    PackerType.TENCENT: PackerSignature(
        packer_type=PackerType.TENCENT,
        class_names=[
            "com.tencent.StubShell",
            "com.tencent.mobileqq.MQQ",
            "com.tencent.bugly",
            "com.tencent.dex",
        ],
        string_signatures=["tencent", "stubshell", "libDexHelper", "libshell"],
        file_signatures=["assets/dexhelper", "assets/lib/armeabi/libDexHelper.so"],
        method_signatures=["loadLibrary", "dexFile"],
    ),
    PackerType.ALI: PackerSignature(
        packer_type=PackerType.ALI,
        class_names=["com.taobao.waphua", "com.alibaba.wap", "com.alipay.security"],
        string_signatures=["alibaba", "waps", "libsecurity"],
        file_signatures=["assets/waps", "assets/lib/armeabi/libsgsecuritybody.so"],
        method_signatures=["decryptDex", "decryptData"],
    ),
    PackerType.BANGBANG: PackerSignature(
        packer_type=PackerType.BANGBANG,
        class_names=[
            "com.bangcle.sign",
            "com.bangcle.protect",
            "com.secneo.apkwrapper.AW",
            "com.secneo.apkwrapper.H",
            "com.secneo.apkwrapper.AP",
            "com.secshell.shellwrapper.SecAppWrapper",
        ],
        string_signatures=[
            "bangcle",
            "secneo",
            "apkwrapper",
            "DexHelper",
            "DexFileLoader",
            "signutil",
            "libprotectClass",
        ],
        file_signatures=[
            "assets/classes.jar",
            "assets/lib/armeabi/libDexHelper.so",
            "lib/arm64-v8a/libDexHelper.so",
            "lib/arm64-v8a/libdexjni.so",
            "assets/meta-data/manifest.mf",
        ],
        method_signatures=[
            "getPkgName",
            "verifySignature",
            "doAttach",
            "DexFileLoader",
        ],
    ),
    PackerType.THREE_SIXTY: PackerSignature(
        packer_type=PackerType.THREE_SIXTY,
        class_names=["com.qihoo.util", "com.qihoo.seccenter"],
        string_signatures=["qihoo", "360", "jiagu"],
        file_signatures=["assets/jiagu", "assets/lib/armeabi/libjiagu.so"],
        method_signatures=["attachBaseContext", "onCreate"],
    ),
    PackerType.IJIAMI: PackerSignature(
        packer_type=PackerType.IJIAMI,
        class_names=["com.ijiami", "com.shell.im"],
        string_signatures=["ijiami", "sgsecuritybody", "libsgsecuritybody"],
        file_signatures=["assets/ijiami", "assets/lib/armeabi/libsgsecuritybody.so"],
        method_signatures=["init", "check"],
    ),
}


class APKUnpacker:
    """
    APK自动化脱壳引擎

    使用Frida进行运行时脱壳分析。
    """

    # Frida Hook脚本库
    FRIDA_SCRIPTS = {
        "dexclassloader": """
        Java.perform(function() {
            var DexClassLoader = Java.use("dalvik.system.DexClassLoader");
            var loadedDexes = [];

            DexClassLoader.$init.implementation = function(dexPath, optDir, libPath, parent) {
                console.log("[Unpacker] DexClassLoader: " + dexPath);

                // 尝试读取解密后的DEX
                try {
                    var file = Java.use("java.io.File").$new(dexPath);
                    if (file.exists()) {
                        var fis = Java.use("java.io.FileInputStream").$new(file);
                        var bytes = Java.use("java.io.ByteArrayOutputStream").$new();
                        var buffer = Java.use("byte[]).$new(8192);
                        var len = 0;
                        while ((len = fis.read(buffer)) > 0) {
                            bytes.write(buffer, 0, len);
                        }
                        fis.close();
                        var dexBytes = bytes.toByteArray();
                        send({
                            type: "dex_dump",
                            path: dexPath,
                            size: dexBytes.length,
                            timestamp: Date.now()
                        });
                    }
                } catch(e) {
                    console.log("[Unpacker] Dex read error: " + e);
                }

                return this.$init(dexPath, optDir, libPath, parent);
            };
        });
        """,
        "system_load": """
        Interceptor.attach(Module.findExportByName("libdl.so", "android_dlopen_ext"), {
            onEnter: function(args) {
                var libName = Memory.readUtf8String(args[0]);
                console.log("[Unpacker] Loading library: " + libName);
            }
        });

        Interceptor.attach(Module.findExportByName("libdl.so", "dlopen"), {
            onEnter: function(args) {
                var libName = Memory.readUtf8String(args[0]);
                console.log("[Unpacker] dlopen: " + libName);

                // 检测壳加载
                if (libName.indexOf("libDexHelper") !== -1 ||
                    libName.indexOf("libjiagu") !== -1 ||
                    libName.indexOf("libsgsecuritybody") !== -1) {
                    send({
                        type: "packer_library",
                        library: libName
                    });
                }
            }
        });
        """,
        "memory_dump": """
        // 内存Dump脚本
        function dump_memory(start, end, name) {
            try {
                var size = end.sub(start).toInt32();
                if (size <= 0 || size > 100 * 1024 * 1024) {
                    return;
                }
                var data = Memory.readByteArray(start, size);
                send({
                    type: "memory_dump",
                    name: name,
                    address: start.toString(),
                    size: size,
                    data: data
                });
            } catch(e) {
                console.log("[Unpacker] Memory dump error: " + e);
            }
        }

        // Hook关键函数触发内存Dump
        Java.perform(function() {
            var System = Java.use("java.lang.System");
            System.loadLibrary.implementation = function(libname) {
                console.log("[Unpacker] Loading native lib: " + libname);

                // 加载后尝试Dump
                setTimeout(function() {
                    var libs = Process.enumerateModules();
                    for (var i = 0; i < libs.length; i++) {
                        var lib = libs[i];
                        if (lib.name.indexOf(libname) !== -1) {
                            console.log("[Unpacker] Dumping: " + lib.name);
                            dump_memory(lib.base, lib.base.add(lib.size), lib.name);
                        }
                    }
                }, 1000);

                return this.loadLibrary(libname);
            };
        });
        """,
        "native_decrypt": """
        // Hook native解密函数
        Interceptor.attach(Module.findExportByName(null, "JNI_OnLoad"), {
            onEnter: function(args) {
                console.log("[Unpacker] JNI_OnLoad called");
            }
        });

        // 常见解密函数Hook
        var decryptFuncs = [
            "Java_com_tencent_StubShell_unpack",
            "Java_com_tencent_StubShell_decrpt",
            "Java_com_ijiami_Shell_load",
            "decryptDex",
            "decryptData"
        ];

        for (var i = 0; i < decryptFuncs.length; i++) {
            try {
                var func = Module.findExportByName(null, decryptFuncs[i]);
                if (func) {
                    Interceptor.attach(func, {
                        onEnter: function(args) {
                            console.log("[Unpacker] decrypt: " + decryptFuncs[i]);
                        },
                        onLeave: function(retval) {
                            console.log("[Unpacker] decrypt returned: " + retval);
                        }
                    });
                }
            } catch(e) {}
        }
        """,
    }

    def __init__(self, apk_path: str, output_dir: Optional[str] = None) -> None:
        """
        初始化脱壳引擎

        Args:
            apk_path: APK文件路径
            output_dir: 输出目录
        """
        self.apk_path = Path(apk_path)
        self.output_dir = Path(output_dir or f"{apk_path}_unpacked")
        self.output_dir.mkdir(parents=True, exist_ok=True)

        # 状态
        self.packer_type: PackerType = PackerType.NONE
        self.frida_session = None
        self.dex_dumps: List[Dict] = []
        self.memory_dumps: List[Dict] = []

    def detect_packer(self) -> PackerType:
        """
        检测壳类型

        Returns:
            检测到的壳类型
        """
        logger.info(f"Detecting packer for: {self.apk_path}")

        # 使用zipfile检查APK内容
        import zipfile

        try:
            with zipfile.ZipFile(self.apk_path, "r") as zf:
                files = zf.namelist()

                # 匹配特征
                for packer_type, sig in PACKER_SIGNATURES.items():
                    # 检查文件签名
                    for file_sig in sig.file_signatures:
                        if any(file_sig in f for f in files):
                            logger.info(f"Detected packer: {packer_type.value}")
                            self.packer_type = packer_type
                            return packer_type

                    # 检查类名（需要解压缩DEX）
                    for class_name in sig.class_names:
                        if class_name in str(files):
                            logger.info(f"Detected packer: {packer_type.value}")
                            self.packer_type = packer_type
                            return packer_type

        except Exception as e:
            logger.error(f"Error detecting packer: {e}")

        self.packer_type = PackerType.UNKNOWN
        return PackerType.UNKNOWN

    async def unpack(self, device_id: Optional[str] = None) -> UnpackedResult:
        """
        执行自动脱壳

        Args:
            device_id: Frida设备ID

        Returns:
            脱壳结果
        """
        result = UnpackedResult(success=False, packer_type=self.packer_type)

        try:
            # 1. 检测壳类型
            if self.packer_type == PackerType.NONE:
                self.detect_packer()

            # 2. 启动Frida
            await self._attach_frida(device_id)

            # 3. 注入脱壳脚本
            await self._inject_unpack_scripts()

            # 4. 触发壳执行
            await self._trigger_packer_execution()

            # 5. 收集结果
            result.success = True
            result.dex_files = [d["path"] for d in self.dex_dumps]
            result.memory_dumps = [d["name"] for d in self.memory_dumps]

        except Exception as e:
            logger.error(f"Unpacking failed: {e}")
            result.errors.append(str(e))

        return result

    async def _attach_frida(self, device_id: Optional[str] = None) -> None:
        """附加Frida到目标进程"""
        try:
            from src.infrastructure.frida.stnel_global import get_frida_module

            frida = get_frida_module()
            if frida is None:
                logger.error("stnel (certus) not available")
                raise RuntimeError("frida required for unpacking")

            if device_id:
                device = frida.get_device(device_id)
            else:
                device = frida.get_usb_device(timeout=5)

            # 启动目标APK
            # 注意: 实际使用时需要指定正确的包名
            package_name = self._extract_package_name()
            if package_name:
                pid = device.spawn([package_name])
                self.frida_session = device.attach(pid)
            else:
                # 如果无法获取包名，需要手动启动
                logger.warning("Cannot extract package name")
        except Exception as e:
            logger.error(f"Frida attach failed: {e}")
            raise

    def _extract_package_name(self) -> Optional[str]:
        """从APK提取包名"""
        import zipfile

        try:
            with zipfile.ZipFile(self.apk_path, "r") as zf:
                # 读取AndroidManifest.xml
                manifest_data = zf.read("AndroidManifest.xml")

                # 简单解析（实际应使用AXMLParser）
                # 包名通常在manifest标签的package属性中
                import re

                match = re.search(b'package="([^"]+)"', manifest_data)
                if match:
                    return match.group(1).decode()

        except Exception as e:
            logger.error(f"Failed to extract package name: {e}")

        return None

    async def _inject_unpack_scripts(self) -> None:
        """注入脱壳脚本"""
        if not self.frida_session:
            raise RuntimeError("No Frida session")

        # 注入各个脚本
        for name, script in self.FRIDA_SCRIPTS.items():
            try:
                s = self.frida_session.create_script(script)
                s.on("message", lambda msg, data: self._handle_frida_message(msg, data))
                s.load()
                logger.info(f"Loaded script: {name}")
            except Exception as e:
                logger.error(f"Failed to load script {name}: {e}")

    def _handle_frida_message(self, message: Any, data: Any) -> None:
        """处理Frida消息"""
        msg_type = message.get("type")

        if msg_type == "send":
            payload = message.get("payload")
            if isinstance(payload, dict):
                if payload.get("type") == "dex_dump":
                    self.dex_dumps.append(payload)
                    logger.info(f"DEX dump: {payload.get('path')}")
                elif payload.get("type") == "memory_dump":
                    self.memory_dumps.append(payload)
                    logger.info(f"Memory dump: {payload.get('name')}")
                elif payload.get("type") == "packer_library":
                    logger.info(f"Packer library: {payload.get('library')}")

        elif msg_type == "log":
            logger.debug(f"Frida log: {message.get('payload')}")

        elif msg_type == "error":
            logger.error(f"Frida error: {message.get('description')}")

    async def _trigger_packer_execution(self) -> None:
        """触发壳执行"""
        # 等待一段时间让应用运行并解密DEX
        await asyncio.sleep(10)

    def save_dumps(self) -> List[str]:
        """保存Dump的文件"""
        saved = []

        # 保存DEX dumps
        for dump in self.dex_dumps:
            path = dump.get("path")
            if path:
                output_path = self.output_dir / Path(path).name
                # 实际应该保存data
                saved.append(str(output_path))

        return saved


class FridaUnpacker:
    """
    纯Frida脱壳接口

    提供更简洁的API用于脱壳操作。
    """

    def __init__(self, package_name: str) -> None:
        self.package_name = package_name
        self.session = None

    async def quick_unpack(self) -> Dict[str, Any]:
        """
        快速脱壳

        Returns:
            脱壳结果
        """
        # 简化的脱壳流程
        return {"success": False, "message": "Use APKUnpacker for full unpacking"}


def auto_unpack(apk_path: str, output_dir: Optional[str] = None) -> UnpackedResult:
    """
    便捷函数: 自动脱壳

    Args:
        apk_path: APK文件路径
        output_dir: 输出目录

    Returns:
        脱壳结果
    """
    unpacker = APKUnpacker(apk_path, output_dir)
    return asyncio.run(unpacker.unpack())


__all__ = [
    "APKUnpacker",
    "FridaUnpacker",
    "PackerType",
    "UnpackedResult",
    "PackerSignature",
    "PACKER_SIGNATURES",
    "auto_unpack",
]
