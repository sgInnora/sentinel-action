#!/usr/bin/env python3
"""
Android APK脱壳增强模块
=====================

增强代码还原能力，支持常见的Android加壳器脱壳：
- 梆梆加固 (Bangcle)
- 360加固 (Jiagu)
- 腾讯乐固 (Tencent)
- 爱加密 (Ijiami)
- DexGuard
- 通用壳处理

作者: Claude & An Wu
日期: 2025-06-10
版本: 1.0.0
"""

import hashlib
import json
import logging
import os
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from src.utils.safe_extract import ZipBombError, safe_extract_apk, safe_extract_zip


logger = logging.getLogger(__name__)


@dataclass
class AndroidUnpackResult:
    """Android脱壳结果"""

    apk_path: str
    packer_type: str
    success: bool
    unpacked_dex_files: List[str] = None
    error_message: str = None
    protected_files: List[str] = None
    decrypted_files: List[str] = None
    metadata: Dict[str, Any] = None


class AndroidUnpacker:
    """Android APK脱壳器"""

    def __init__(self, tools_path: Optional[str] = None) -> None:
        """初始化脱壳器

        Args:
            tools_path: 工具路径
        """
        self.tools_path = tools_path or os.path.expanduser("~/.innora/tools")
        self.temp_dir = tempfile.mkdtemp(prefix="android_unpacker_")

        # 加壳器特征
        self.packer_signatures = {
            "bangcle": {
                "files": [
                    "libsecexe.so",
                    "libsecmain.so",
                    "libDexHelper.so",
                    "libDexHelper-x86.so",
                    "libdexjni.so",
                    "libSecShell.so",
                ],
                "classes": [
                    "com.secneo.apkwrapper",
                    "com.secneo.apkwrapper.AW",
                    "com.secneo.apkwrapper.H",
                    "com.secneo.apkwrapper.AP",
                    "com.bangcle.protect",
                    "com.bangcle.sign",
                    "com.secshell.shellwrapper",
                ],
                "so_patterns": [
                    b"libsecexe",
                    b"bangcle",
                    b"SecShell",
                    b"secneo",
                    b"DexFileLoader",
                    b"DexHelper",
                    b"libdexjni",
                    b"prepare_vmdex",
                    b"safejni",
                ],
                "application_class": "com.secneo.apkwrapper.AW",
            },
            "jiagu360": {
                "files": ["libjiagu.so", "libjiagu_art.so", "libjiagu_x86.so"],
                "classes": ["com.stub.StubApp", "com.qihoo.util"],
                "so_patterns": [b"libjiagu", b"qihoo360", b"StubApp"],
            },
            "tencent": {
                "files": ["libshell.so", "libtup.so", "libexec.so"],
                "classes": ["com.tencent.StubShell", "com.tencent.bugly"],
                "so_patterns": [b"libshell", b"tencent", b"StubShell"],
            },
            "ijiami": {
                "files": ["libexec.so", "libexecmain.so", "ijiami.dat"],
                "classes": ["com.ijiami.protect", "com.shell.NativeApplication"],
                "so_patterns": [b"ijiami", b"libexec", b"NativeApplication"],
            },
            "dexguard": {
                "files": ["dexguard.xml"],
                "classes": ["o.", "O0", "oO"],  # DexGuard使用短类名
                "so_patterns": [b"dexguard", b"DexGuard"],
            },
            "alibaba": {
                "files": ["libmobisec.so", "libfakejni.so"],
                "classes": ["com.ali.mobisecenhance", "com.alibaba.wireless"],
                "so_patterns": [b"mobisec", b"alibaba", b"aliprotect"],
            },
            "baidu": {
                "files": ["libbaiduprotect.so", "baiduprotect.jar"],
                "classes": ["com.baidu.protect", "com.baidu.b"],
                "so_patterns": [b"baiduprotect", b"baidu"],
            },
        }

    def unpack_apk(self, apk_path: str) -> AndroidUnpackResult:
        """脱壳APK文件

        Args:
            apk_path: APK文件路径

        Returns:
            脱壳结果
        """
        logger.info(f"开始脱壳APK: {apk_path}")

        # 检测加壳器类型
        packer_type = self._detect_packer(apk_path)
        if not packer_type:
            return AndroidUnpackResult(
                apk_path=apk_path, packer_type="none", success=True, error_message="未检测到加壳"
            )

        logger.info(f"检测到加壳器: {packer_type}")

        # 解压APK
        extract_dir = os.path.join(self.temp_dir, "apk_extracted")
        os.makedirs(extract_dir, exist_ok=True)

        try:
            safe_extract_apk(str(apk_path), str(extract_dir))
        except Exception as e:
            return AndroidUnpackResult(
                apk_path=apk_path,
                packer_type=packer_type,
                success=False,
                error_message=f"解压APK失败: {e}",
            )

        # 根据加壳器类型选择脱壳方法
        unpacker_methods = {
            "bangcle": self._unpack_bangcle,
            "jiagu360": self._unpack_jiagu360,
            "tencent": self._unpack_tencent,
            "ijiami": self._unpack_ijiami,
            "dexguard": self._unpack_dexguard,
            "alibaba": self._unpack_alibaba,
            "baidu": self._unpack_baidu,
        }

        unpacker = unpacker_methods.get(packer_type, self._unpack_generic)
        result = unpacker(extract_dir)

        # 设置结果
        result.apk_path = apk_path
        result.packer_type = packer_type

        return result

    def _detect_packer(self, apk_path: str) -> Optional[str]:
        """检测加壳器类型

        Args:
            apk_path: APK文件路径

        Returns:
            加壳器类型或None
        """
        try:
            with zipfile.ZipFile(apk_path, "r") as apk_zip:
                file_list = apk_zip.namelist()

                # 检查文件特征
                for packer_name, signatures in self.packer_signatures.items():
                    for sig_file in signatures["files"]:
                        for file_name in file_list:
                            if sig_file in file_name:
                                return packer_name

                # 检查SO文件内容
                for file_name in file_list:
                    if file_name.endswith(".so"):
                        try:
                            so_content = apk_zip.read(file_name)
                            for packer_name, signatures in self.packer_signatures.items():
                                for pattern in signatures["so_patterns"]:
                                    if pattern in so_content:
                                        return packer_name
                        except Exception:
                            continue

                # 检查AndroidManifest.xml中的Application类
                try:
                    manifest_data = apk_zip.read("AndroidManifest.xml")
                    # 这里需要解析二进制AndroidManifest.xml
                    # 简化处理，检查是否包含特征字符串
                    for packer_name, signatures in self.packer_signatures.items():
                        for class_name in signatures["classes"]:
                            if class_name.encode() in manifest_data:
                                return packer_name
                except Exception:
                    pass

        except Exception as e:
            logger.error(f"检测加壳器失败: {e}")

        return None

    def _unpack_bangcle(self, extract_dir: str) -> AndroidUnpackResult:
        """梆梆/SecNeo加固脱壳

        支持SecNeo (com.secneo.apkwrapper.AW) 和传统梆梆壳。
        策略: 1)assets加密文件扫描 2)SO内嵌DEX提取 3)DexFileLoader分析
              4)生成Frida脱壳脚本 5)stnel集成

        Args:
            extract_dir: 解压目录

        Returns:
            脱壳结果
        """
        logger.info("执行梆梆/SecNeo加固脱壳...")

        unpacked_dex_files = []
        decrypted_files = []
        metadata = {"method": "static_analysis", "packer_variant": "unknown"}

        try:
            # 检测SecNeo变体
            secneo_variant = self._detect_secneo_variant(extract_dir)
            metadata["packer_variant"] = secneo_variant

            # 1. 查找加密的DEX文件
            assets_dir = os.path.join(extract_dir, "assets")
            if os.path.exists(assets_dir):
                for file_name in os.listdir(assets_dir):
                    if file_name.endswith((".dat", ".jar", ".bin", ".enc")):
                        encrypted_file = os.path.join(assets_dir, file_name)
                        decrypted_dex = self._decrypt_bangcle_dex(encrypted_file)
                        if decrypted_dex:
                            output_path = os.path.join(self.temp_dir, f"decrypted_{file_name}.dex")
                            with open(output_path, "wb") as f:
                                f.write(decrypted_dex)
                            unpacked_dex_files.append(output_path)
                            decrypted_files.append(file_name)

                # 检查meta-data目录(SecNeo特征)
                meta_dir = os.path.join(assets_dir, "meta-data")
                if os.path.exists(meta_dir):
                    metadata["has_secneo_metadata"] = True
                    for mf in ["manifest.mf", "rsa.pub", "rsa.sig"]:
                        mf_path = os.path.join(meta_dir, mf)
                        if os.path.exists(mf_path):
                            metadata[f"meta_{mf}"] = os.path.getsize(mf_path)

            # 2. 扫描所有SO库中的嵌入DEX
            lib_dir = os.path.join(extract_dir, "lib")
            secneo_so_names = [
                "libDexHelper.so",
                "libDexHelper-x86.so",
                "libdexjni.so",
                "libsecexe.so",
                "libsecmain.so",
            ]
            if os.path.exists(lib_dir):
                for arch in os.listdir(lib_dir):
                    arch_dir = os.path.join(lib_dir, arch)
                    if not os.path.isdir(arch_dir):
                        continue
                    for so_name in secneo_so_names:
                        so_path = os.path.join(arch_dir, so_name)
                        if os.path.exists(so_path):
                            embedded_dexes = self._extract_all_dex_from_so(so_path)
                            for i, dex_data in enumerate(embedded_dexes):
                                output_path = os.path.join(
                                    self.temp_dir,
                                    f"so_embedded_{arch}_{so_name}_{i}.dex",
                                )
                                with open(output_path, "wb") as f:
                                    f.write(dex_data)
                                unpacked_dex_files.append(output_path)

                            # 分析DexFileLoader特征
                            if so_name == "libDexHelper.so":
                                loader_info = self._analyze_dexfileloader(so_path)
                                metadata["dex_loader_info"] = loader_info

            # 3. 生成Frida脱壳脚本(用于动态脱壳)
            frida_script = self._generate_secneo_frida_script(secneo_variant, metadata)
            script_path = os.path.join(self.temp_dir, "secneo_unpacker.js")
            with open(script_path, "w") as f:
                f.write(frida_script)
            metadata["frida_script"] = script_path

            # 4. 如果静态未提取到有效DEX，提供动态脱壳建议
            if not unpacked_dex_files:
                metadata["dynamic_unpack_required"] = True
                metadata["recommended_tools"] = [
                    "stnel (Certus Frida) + generated script",
                    "frida-dexdump: frida -U -f <pkg> -l frida_dexdump.js",
                    "FART (ART runtime dump)",
                ]

            return AndroidUnpackResult(
                apk_path="",
                packer_type="bangcle",
                success=len(unpacked_dex_files) > 0,
                unpacked_dex_files=unpacked_dex_files,
                decrypted_files=decrypted_files,
                metadata=metadata,
            )

        except Exception as e:
            logger.error(f"梆梆/SecNeo脱壳失败: {e}")
            return AndroidUnpackResult(
                apk_path="",
                packer_type="bangcle",
                success=False,
                error_message=str(e),
            )

    def _detect_secneo_variant(self, extract_dir: str) -> str:
        """检测SecNeo壳变体"""
        indicators = {
            "secneo_v2": False,  # com.secneo.apkwrapper.AW
            "secneo_v1": False,  # com.secshell
            "bangcle_classic": False,
        }
        # 检查smali/manifest中的Application类
        manifest_path = os.path.join(extract_dir, "AndroidManifest.xml")
        if os.path.exists(manifest_path):
            try:
                with open(manifest_path, "rb") as f:
                    content = f.read()
                if b"secneo.apkwrapper" in content:
                    indicators["secneo_v2"] = True
                if b"secshell" in content:
                    indicators["secneo_v1"] = True
                if b"bangcle" in content:
                    indicators["bangcle_classic"] = True
            except Exception:
                pass

        # 检查SO库
        lib_dir = os.path.join(extract_dir, "lib")
        if os.path.exists(lib_dir):
            for arch in os.listdir(lib_dir):
                arch_dir = os.path.join(lib_dir, arch)
                if os.path.isdir(arch_dir):
                    files = os.listdir(arch_dir)
                    if "libDexHelper.so" in files:
                        indicators["secneo_v2"] = True
                    if "libsecexe.so" in files:
                        indicators["secneo_v1"] = True

        if indicators["secneo_v2"]:
            return "secneo_v2_dexhelper"
        if indicators["secneo_v1"]:
            return "secneo_v1_secexe"
        if indicators["bangcle_classic"]:
            return "bangcle_classic"
        return "unknown_bangcle_variant"

    def _extract_all_dex_from_so(self, so_path: str) -> List[bytes]:
        """从SO文件中提取所有嵌入的DEX文件

        扫描SO二进制数据中所有dex\\n magic，提取有效DEX。
        跳过过小的模板DEX(<1KB)。
        """
        results = []
        try:
            with open(so_path, "rb") as f:
                data = f.read()

            dex_header = b"dex\n"
            offset = 0
            while True:
                idx = data.find(dex_header, offset)
                if idx == -1:
                    break

                # 验证DEX header
                if idx + 36 + 4 > len(data):
                    offset = idx + 1
                    continue

                # Read header size (offset+36, 4 bytes LE)
                header_size = struct.unpack("<I", data[idx + 36 : idx + 40])[0]
                # Read file size (offset+32, 4 bytes LE)
                file_size = struct.unpack("<I", data[idx + 32 : idx + 36])[0]

                if header_size == 0x70 and 0 < file_size < 100 * 1024 * 1024:
                    # 跳过过小的模板DEX
                    if file_size < 1024:
                        logger.debug(f"跳过模板DEX at {idx}: {file_size} bytes")
                        offset = idx + 1
                        continue

                    end = min(idx + file_size, len(data))
                    dex_data = data[idx:end]
                    if len(dex_data) == file_size:
                        results.append(dex_data)
                        logger.info(f"从{so_path}提取DEX: offset=0x{idx:x}, size={file_size}")
                    else:
                        logger.warning(
                            f"DEX截断: offset=0x{idx:x}, expected={file_size}, got={len(dex_data)}"
                        )

                offset = idx + 1

        except Exception as e:
            logger.error(f"从SO提取DEX失败: {e}")

        return results

    def _analyze_dexfileloader(self, so_path: str) -> Dict[str, Any]:
        """分析libDexHelper.so中的DexFileLoader特征"""
        info = {"path": so_path, "supported_versions": [], "symbols": []}
        try:
            with open(so_path, "rb") as f:
                data = f.read()

            info["size"] = len(data)

            # 搜索DexFileLoader版本方法
            version_patterns = {
                b"LoadV26": "Android 8.0 (API 26)",
                b"LoadV28": "Android 9.0 (API 28)",
                b"LoadV34_DP2": "Android 13 DP2 (API 34)",
                b"LoadV34_BETA1": "Android 13 Beta1 (API 34)",
            }
            for pattern, version in version_patterns.items():
                if pattern in data:
                    info["supported_versions"].append(version)

            # 搜索关键符号
            key_symbols = [
                b"DexFileLoader",
                b"prepare_vmdex",
                b"base64_decode",
                b"catchMethod",
                b"commonExpCheck",
                b"safejni",
                b"JNI_OnLoad",
            ]
            for sym in key_symbols:
                if sym in data:
                    info["symbols"].append(sym.decode())

        except Exception as e:
            info["error"] = str(e)

        return info

    def _generate_secneo_frida_script(self, variant: str, metadata: Dict) -> str:
        """生成SecNeo特化的Frida脱壳脚本"""
        loader_info = metadata.get("dex_loader_info", {})
        versions = loader_info.get("supported_versions", [])

        return f"""/*
 * SecNeo/Bangcle Auto-Unpacker ({variant})
 * Generated by Innora-Sentinel
 * Supported: {", ".join(versions) or "generic"}
 */

Java.perform(function() {{
    console.log("[Sentinel] SecNeo unpacker loaded");

    // 1. Hook DexClassLoader (DEX加载)
    var DexClassLoader = Java.use("dalvik.system.DexClassLoader");
    DexClassLoader.$init.implementation = function(dexPath, optDir, libPath, parent) {{
        console.log("[Sentinel] DexClassLoader: " + dexPath);
        _dumpDexFile(dexPath);
        return this.$init(dexPath, optDir, libPath, parent);
    }};

    // 2. Hook InMemoryDexClassLoader (Android 8.0+)
    try {{
        var InMemoryDexClassLoader = Java.use("dalvik.system.InMemoryDexClassLoader");
        InMemoryDexClassLoader.$init.overload(
            "java.nio.ByteBuffer", "java.lang.ClassLoader"
        ).implementation = function(buffer, parent) {{
            console.log("[Sentinel] InMemoryDexClassLoader detected!");
            _dumpByteBuffer(buffer, "inmemory_dex");
            return this.$init(buffer, parent);
        }};

        InMemoryDexClassLoader.$init.overload(
            "[Ljava.nio.ByteBuffer;", "java.lang.ClassLoader"
        ).implementation = function(buffers, parent) {{
            console.log("[Sentinel] InMemoryDexClassLoader (multi-buffer)");
            for (var i = 0; i < buffers.length; i++) {{
                _dumpByteBuffer(buffers[i], "inmemory_dex_" + i);
            }}
            return this.$init(buffers, parent);
        }};
    }} catch(e) {{
        console.log("[Sentinel] InMemoryDexClassLoader not available");
    }}

    // 3. Hook SecNeo wrapper (com.secneo.apkwrapper.AW)
    try {{
        var AW = Java.use("com.secneo.apkwrapper.AW");
        AW.doAttach.implementation = function(app, str) {{
            console.log("[Sentinel] SecNeo doAttach: realApp=" + str);
            send({{type: "secneo_real_app", class_name: str}});
            var result = this.doAttach(app, str);

            // 延迟dump: 等DEX加载完成
            setTimeout(function() {{
                _scanMemoryForDex();
            }}, 3000);

            return result;
        }};
    }} catch(e) {{
        console.log("[Sentinel] SecNeo AW class not found");
    }}

    // 4. Hook DexFileLoader native层 (libDexHelper.so)
    try {{
        var dexHelper = Process.findModuleByName("libDexHelper.so");
        if (dexHelper) {{
            console.log("[Sentinel] libDexHelper.so at: " + dexHelper.base);

            // Hook DexFileLoader::Load
            var exports = dexHelper.enumerateExports();
            for (var i = 0; i < exports.length; i++) {{
                var exp = exports[i];
                if (exp.name.indexOf("DexFileLoader") !== -1 &&
                    exp.name.indexOf("Load") !== -1) {{
                    console.log("[Sentinel] Hooking: " + exp.name);
                    Interceptor.attach(exp.address, {{
                        onEnter: function(args) {{
                            console.log("[Sentinel] DexFileLoader::Load called");
                        }},
                        onLeave: function(retval) {{
                            console.log("[Sentinel] DexFileLoader::Load returned");
                            setTimeout(_scanMemoryForDex, 1000);
                        }}
                    }});
                }}
            }}
        }}
    }} catch(e) {{
        console.log("[Sentinel] libDexHelper hook error: " + e);
    }}

    // 5. 反调试绕过
    try {{
        var H = Java.use("com.secneo.apkwrapper.H");
        H.Iii1Iii1IIIi1.implementation = function(i) {{
            console.log("[Sentinel] Anti-debug bypassed (TracerPid)");
            return 0;
        }};
    }} catch(e) {{}}
}});

// Helper: Dump DEX file from path
function _dumpDexFile(path) {{
    try {{
        var File = Java.use("java.io.File");
        var fis = Java.use("java.io.FileInputStream");
        var f = File.$new(path);
        if (f.exists()) {{
            var size = f.length();
            var buf = Java.array("byte", new Array(size).fill(0));
            var stream = fis.$new(f);
            stream.read(buf);
            stream.close();
            send({{type: "dex_dump", path: path, size: size}}, buf);
        }}
    }} catch(e) {{
        console.log("[Sentinel] Dump error: " + e);
    }}
}}

// Helper: Dump ByteBuffer content
function _dumpByteBuffer(buffer, name) {{
    try {{
        var pos = buffer.position();
        buffer.position(0);
        var remaining = buffer.remaining();
        var arr = new Uint8Array(remaining);
        for (var i = 0; i < remaining; i++) {{
            arr[i] = buffer.get() & 0xff;
        }}
        buffer.position(pos);
        send({{type: "dex_dump", path: name, size: remaining}}, arr.buffer);
    }} catch(e) {{
        console.log("[Sentinel] ByteBuffer dump error: " + e);
    }}
}}

// Helper: Scan memory for DEX signatures
function _scanMemoryForDex() {{
    var pattern = "64 65 78 0A 30 33";
    var ranges = Process.enumerateRanges("r--");
    for (var i = 0; i < ranges.length; i++) {{
        if (ranges[i].size > 10240 && ranges[i].size < 0x10000000) {{
            try {{
                Memory.scan(ranges[i].base, ranges[i].size, pattern, {{
                    onMatch: function(addr, sz) {{
                        var header = Memory.readByteArray(addr, 36);
                        var hdr = new Uint8Array(header);
                        var fileSize = hdr[32] | (hdr[33]<<8) | (hdr[34]<<16) | (hdr[35]<<24);
                        if (fileSize > 1024 && fileSize < 100*1024*1024) {{
                            console.log("[Sentinel] DEX in memory: addr=" + addr + " size=" + fileSize);
                            try {{
                                var dexData = Memory.readByteArray(addr, fileSize);
                                send({{type: "memory_dex", address: addr.toString(), size: fileSize}}, dexData);
                            }} catch(e) {{}}
                        }}
                    }},
                    onError: function() {{}},
                    onComplete: function() {{}}
                }});
            }} catch(e) {{}}
        }}
    }}
}}"""

    def _unpack_jiagu360(self, extract_dir: str) -> AndroidUnpackResult:
        """360加固脱壳

        Args:
            extract_dir: 解压目录

        Returns:
            脱壳结果
        """
        logger.info("执行360加固脱壳...")

        unpacked_dex_files = []

        try:
            # 1. 查找qihoo目录下的加密文件
            qihoo_dir = os.path.join(extract_dir, "assets/qihoo")
            if os.path.exists(qihoo_dir):
                for file_name in os.listdir(qihoo_dir):
                    encrypted_file = os.path.join(qihoo_dir, file_name)

                    # 2. 360加固通常使用简单的XOR加密
                    decrypted_dex = self._decrypt_360_dex(encrypted_file)
                    if decrypted_dex:
                        output_path = os.path.join(self.temp_dir, f"360_{file_name}.dex")
                        with open(output_path, "wb") as f:
                            f.write(decrypted_dex)
                        unpacked_dex_files.append(output_path)

            # 3. 处理.dex.dat文件
            for root, dirs, files in os.walk(extract_dir):
                for file_name in files:
                    if file_name.endswith(".dex.dat"):
                        dat_file = os.path.join(root, file_name)
                        decrypted_dex = self._decrypt_360_dat(dat_file)
                        if decrypted_dex:
                            output_path = os.path.join(self.temp_dir, f"360_dat_{file_name}.dex")
                            with open(output_path, "wb") as f:
                                f.write(decrypted_dex)
                            unpacked_dex_files.append(output_path)

            return AndroidUnpackResult(
                apk_path="",
                packer_type="jiagu360",
                success=len(unpacked_dex_files) > 0,
                unpacked_dex_files=unpacked_dex_files,
                metadata={"method": "static_decrypt"},
            )

        except Exception as e:
            logger.error(f"360脱壳失败: {e}")
            return AndroidUnpackResult(
                apk_path="", packer_type="jiagu360", success=False, error_message=str(e)
            )

    def _unpack_tencent(self, extract_dir: str) -> AndroidUnpackResult:
        """腾讯乐固脱壳

        Args:
            extract_dir: 解压目录

        Returns:
            脱壳结果
        """
        logger.info("执行腾讯乐固脱壳...")

        unpacked_dex_files = []

        try:
            # 1. 查找tencent目录下的加密文件
            tencent_dirs = ["assets/tencent", "assets/legu", "tencent"]

            for tencent_dir in tencent_dirs:
                full_path = os.path.join(extract_dir, tencent_dir)
                if os.path.exists(full_path):
                    for file_name in os.listdir(full_path):
                        encrypted_file = os.path.join(full_path, file_name)

                        # 2. 腾讯加固解密
                        decrypted_dex = self._decrypt_tencent_dex(encrypted_file)
                        if decrypted_dex:
                            output_path = os.path.join(self.temp_dir, f"tencent_{file_name}.dex")
                            with open(output_path, "wb") as f:
                                f.write(decrypted_dex)
                            unpacked_dex_files.append(output_path)

            # 3. 处理libshell.so中的加密数据
            lib_paths = [
                "lib/armeabi-v7a/libshell.so",
                "lib/arm64-v8a/libshell.so",
                "lib/x86/libshell.so",
            ]

            for lib_path in lib_paths:
                full_path = os.path.join(extract_dir, lib_path)
                if os.path.exists(full_path):
                    embedded_dex = self._extract_tencent_dex_from_so(full_path)
                    if embedded_dex:
                        output_path = os.path.join(
                            self.temp_dir, f"tencent_so_{os.path.basename(lib_path)}.dex"
                        )
                        with open(output_path, "wb") as f:
                            f.write(embedded_dex)
                        unpacked_dex_files.append(output_path)

            return AndroidUnpackResult(
                apk_path="",
                packer_type="tencent",
                success=len(unpacked_dex_files) > 0,
                unpacked_dex_files=unpacked_dex_files,
                metadata={"method": "static_decrypt"},
            )

        except Exception as e:
            logger.error(f"腾讯脱壳失败: {e}")
            return AndroidUnpackResult(
                apk_path="", packer_type="tencent", success=False, error_message=str(e)
            )

    def _unpack_ijiami(self, extract_dir: str) -> AndroidUnpackResult:
        """爱加密脱壳

        Args:
            extract_dir: 解压目录

        Returns:
            脱壳结果
        """
        logger.info("执行爱加密脱壳...")

        unpacked_dex_files = []

        try:
            # 1. 查找ijiami.dat文件
            ijiami_files = []
            for root, dirs, files in os.walk(extract_dir):
                for file_name in files:
                    if "ijiami" in file_name.lower() or file_name.endswith(".ijm"):
                        ijiami_files.append(os.path.join(root, file_name))

            # 2. 解密ijiami文件
            for ijm_file in ijiami_files:
                decrypted_dex = self._decrypt_ijiami_dex(ijm_file)
                if decrypted_dex:
                    output_path = os.path.join(
                        self.temp_dir, f"ijiami_{os.path.basename(ijm_file)}.dex"
                    )
                    with open(output_path, "wb") as f:
                        f.write(decrypted_dex)
                    unpacked_dex_files.append(output_path)

            # 3. 处理libexec.so
            lib_exec_paths = ["lib/armeabi-v7a/libexec.so", "lib/arm64-v8a/libexec.so"]

            for lib_path in lib_exec_paths:
                full_path = os.path.join(extract_dir, lib_path)
                if os.path.exists(full_path):
                    embedded_dex = self._extract_ijiami_dex_from_so(full_path)
                    if embedded_dex:
                        output_path = os.path.join(
                            self.temp_dir, f"ijiami_so_{os.path.basename(lib_path)}.dex"
                        )
                        with open(output_path, "wb") as f:
                            f.write(embedded_dex)
                        unpacked_dex_files.append(output_path)

            return AndroidUnpackResult(
                apk_path="",
                packer_type="ijiami",
                success=len(unpacked_dex_files) > 0,
                unpacked_dex_files=unpacked_dex_files,
                metadata={"method": "static_decrypt"},
            )

        except Exception as e:
            logger.error(f"爱加密脱壳失败: {e}")
            return AndroidUnpackResult(
                apk_path="", packer_type="ijiami", success=False, error_message=str(e)
            )

    def _unpack_dexguard(self, extract_dir: str) -> AndroidUnpackResult:
        """DexGuard脱壳

        Args:
            extract_dir: 解压目录

        Returns:
            脱壳结果
        """
        logger.info("执行DexGuard脱壳...")

        unpacked_dex_files = []

        try:
            # DexGuard主要是代码混淆，不是传统意义的加壳
            # 主要任务是还原混淆的类名、方法名等

            # 1. 收集所有DEX文件
            dex_files = []
            for file_name in os.listdir(extract_dir):
                if file_name.endswith(".dex"):
                    dex_files.append(os.path.join(extract_dir, file_name))

            # 2. 分析混淆模式
            for dex_file in dex_files:
                # DexGuard使用字符串加密和控制流混淆
                processed_dex = self._process_dexguard_dex(dex_file)
                if processed_dex:
                    output_path = os.path.join(
                        self.temp_dir, f"dexguard_{os.path.basename(dex_file)}"
                    )
                    shutil.copy(dex_file, output_path)
                    unpacked_dex_files.append(output_path)

            return AndroidUnpackResult(
                apk_path="",
                packer_type="dexguard",
                success=len(unpacked_dex_files) > 0,
                unpacked_dex_files=unpacked_dex_files,
                metadata={"method": "deobfuscation"},
            )

        except Exception as e:
            logger.error(f"DexGuard脱壳失败: {e}")
            return AndroidUnpackResult(
                apk_path="", packer_type="dexguard", success=False, error_message=str(e)
            )

    def _unpack_alibaba(self, extract_dir: str) -> AndroidUnpackResult:
        """阿里聚安全脱壳"""
        logger.info("执行阿里聚安全脱壳...")
        # 实现阿里加固的脱壳逻辑
        return self._unpack_generic(extract_dir)

    def _unpack_baidu(self, extract_dir: str) -> AndroidUnpackResult:
        """百度加固脱壳"""
        logger.info("执行百度加固脱壳...")
        # 实现百度加固的脱壳逻辑
        return self._unpack_generic(extract_dir)

    def _unpack_generic(self, extract_dir: str) -> AndroidUnpackResult:
        """通用脱壳方法

        Args:
            extract_dir: 解压目录

        Returns:
            脱壳结果
        """
        logger.info("执行通用脱壳...")

        unpacked_dex_files = []

        try:
            # 1. 查找所有可能的加密文件
            encrypted_patterns = [
                "*.dat",
                "*.bin",
                "*.enc",
                "*.pak",
                "assets/*.jar",
                "assets/*.zip",
            ]

            encrypted_files = []
            for pattern in encrypted_patterns:
                import glob

                files = glob.glob(os.path.join(extract_dir, pattern))
                encrypted_files.extend(files)

            # 2. 尝试各种解密方法
            for enc_file in encrypted_files:
                # 尝试检测文件类型
                with open(enc_file, "rb") as f:
                    header = f.read(4)

                # DEX文件头
                if header == b"dex\n" or header == b"dey\n":
                    output_path = os.path.join(
                        self.temp_dir, f"generic_{os.path.basename(enc_file)}.dex"
                    )
                    shutil.copy(enc_file, output_path)
                    unpacked_dex_files.append(output_path)

                # 压缩的DEX
                elif header[:2] == b"PK":
                    try:
                        with zipfile.ZipFile(enc_file, "r") as zf:
                            for name in zf.namelist():
                                if name.endswith(".dex"):
                                    dex_data = zf.read(name)
                                    output_path = os.path.join(self.temp_dir, f"generic_zip_{name}")
                                    with open(output_path, "wb") as f:
                                        f.write(dex_data)
                                    unpacked_dex_files.append(output_path)
                    except Exception:
                        pass

            # 3. 动态脱壳提示
            if len(unpacked_dex_files) == 0:
                logger.info("静态脱壳未成功，建议使用动态脱壳工具：")
                logger.info("- FridaDexDump: https://github.com/hluwa/FRIDA-DEXDump")
                logger.info("- FART: https://github.com/hanbinglengyue/FART")
                logger.info("- DumpDex: https://github.com/WrBug/dumpDex")

            return AndroidUnpackResult(
                apk_path="",
                packer_type="generic",
                success=len(unpacked_dex_files) > 0,
                unpacked_dex_files=unpacked_dex_files,
                metadata={"method": "generic_static"},
            )

        except Exception as e:
            logger.error(f"通用脱壳失败: {e}")
            return AndroidUnpackResult(
                apk_path="", packer_type="generic", success=False, error_message=str(e)
            )

    # === 解密方法 ===

    def _decrypt_bangcle_dex(self, encrypted_file: str) -> Optional[bytes]:
        """解密梆梆加固的DEX文件"""
        try:
            with open(encrypted_file, "rb") as f:
                data = f.read()

            # 梆梆加固通常使用AES或自定义加密
            # 这里实现简化的解密逻辑

            # 检查是否为加密的DEX
            if len(data) > 8:
                # 尝试简单的XOR解密
                key = b"bangcle\x00"
                decrypted = bytearray()
                for i, byte in enumerate(data):
                    decrypted.append(byte ^ key[i % len(key)])

                # 验证DEX header
                if decrypted[:4] == b"dex\n":
                    return bytes(decrypted)

            return None

        except Exception as e:
            logger.error(f"解密梆梆DEX失败: {e}")
            return None

    def _decrypt_360_dex(self, encrypted_file: str) -> Optional[bytes]:
        """解密360加固的DEX文件"""
        try:
            with open(encrypted_file, "rb") as f:
                data = f.read()

            # 360加固常用简单的XOR或RC4
            # 尝试XOR解密
            keys = [0x12, 0x34, 0x56, 0x78]

            for key in keys:
                decrypted = bytearray()
                for byte in data:
                    decrypted.append(byte ^ key)

                # 验证DEX header
                if decrypted[:4] == b"dex\n":
                    return bytes(decrypted)

            return None

        except Exception as e:
            logger.error(f"解密360 DEX失败: {e}")
            return None

    def _decrypt_360_dat(self, dat_file: str) -> Optional[bytes]:
        """解密360的.dex.dat文件"""
        try:
            with open(dat_file, "rb") as f:
                # 360的dat文件通常有特定的header
                header = f.read(16)
                data = f.read()

            # 简单的解密尝试
            if len(header) >= 4:
                # 获取加密key（通常在header中）
                key = header[4]

                decrypted = bytearray()
                for byte in data:
                    decrypted.append(byte ^ key)

                if decrypted[:4] == b"dex\n":
                    return bytes(decrypted)

            return None

        except Exception as e:
            logger.error(f"解密360 DAT失败: {e}")
            return None

    def _decrypt_tencent_dex(self, encrypted_file: str) -> Optional[bytes]:
        """解密腾讯加固的DEX文件"""
        try:
            with open(encrypted_file, "rb") as f:
                data = f.read()

            # 腾讯加固使用TEA或自定义算法
            # 这里实现简化版本

            # 检查文件大小
            if len(data) < 100:
                return None

            # 尝试跳过header
            offset = 0
            if data[:4] == b"LEGU":
                offset = 16

            # 简单的解密尝试
            decrypted_data = data[offset:]

            # 验证是否为DEX
            if decrypted_data[:4] == b"dex\n":
                return decrypted_data

            return None

        except Exception as e:
            logger.error(f"解密腾讯DEX失败: {e}")
            return None

    def _decrypt_ijiami_dex(self, encrypted_file: str) -> Optional[bytes]:
        """解密爱加密的DEX文件"""
        try:
            with open(encrypted_file, "rb") as f:
                data = f.read()

            # 爱加密使用自定义加密算法
            # 通常包含多层加密

            # 检查文件头
            if len(data) > 20:
                # 跳过自定义header
                offset = 0
                if data[:3] == b"IJM":  # 爱加密标识
                    offset = struct.unpack("<I", data[4:8])[0]

                encrypted_data = data[offset:]

                # 简单的XOR解密尝试
                key = b"ijiami"
                decrypted = bytearray()
                for i, byte in enumerate(encrypted_data):
                    decrypted.append(byte ^ key[i % len(key)])

                if decrypted[:4] == b"dex\n":
                    return bytes(decrypted)

            return None

        except Exception as e:
            logger.error(f"解密爱加密DEX失败: {e}")
            return None

    def _process_dexguard_dex(self, dex_file: str) -> bool:
        """处理DexGuard混淆的DEX文件"""
        # DexGuard主要是混淆，不是加密
        # 这里可以集成反混淆工具
        return True

    # === SO文件处理 ===

    def _extract_dex_from_so(self, so_path: str) -> Optional[bytes]:
        """从SO文件中提取DEX"""
        try:
            with open(so_path, "rb") as f:
                data = f.read()

            # 搜索DEX文件头
            dex_header = b"dex\n"
            offset = data.find(dex_header)

            if offset != -1:
                # 读取DEX文件大小
                size_offset = offset + 32
                if size_offset + 4 <= len(data):
                    dex_size = struct.unpack("<I", data[size_offset : size_offset + 4])[0]

                    # 提取DEX数据
                    if offset + dex_size <= len(data):
                        return data[offset : offset + dex_size]

            return None

        except Exception as e:
            logger.error(f"从SO提取DEX失败: {e}")
            return None

    def _extract_tencent_dex_from_so(self, so_path: str) -> Optional[bytes]:
        """从腾讯的SO文件中提取DEX"""
        # 腾讯可能使用特殊的存储方式
        return self._extract_dex_from_so(so_path)

    def _extract_ijiami_dex_from_so(self, so_path: str) -> Optional[bytes]:
        """从爱加密的SO文件中提取DEX"""
        # 爱加密可能使用特殊的存储方式
        return self._extract_dex_from_so(so_path)

    def cleanup(self) -> None:
        """清理临时文件"""
        try:
            if os.path.exists(self.temp_dir):
                shutil.rmtree(self.temp_dir)
        except Exception as e:
            logger.error(f"清理临时文件失败: {e}")

    def __del__(self) -> None:
        """析构函数"""
        self.cleanup()
