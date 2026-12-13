#!/usr/bin/env python3

"""
SQLCipher密钥和参数捕获Hook管理器
==================================

提供SQLCipher数据库加密的深度监控，包括：
- sqlite3_key/sqlite3_key_v2 密钥捕获
- PBKDF2参数和salt捕获
- Android Keystore密钥集成
- PRAGMA命令和参数监控
- 完整的堆栈跟踪和线程信息

支持 SQLCipher 3.x 和 4.x，ARM64/ARM32架构。
"""

import asyncio
import hashlib
import json
import logging
import struct
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


class SQLCipherVersion(Enum):
    """SQLCipher版本"""

    SQLCIPHER_3 = "3.x"
    SQLCIPHER_4 = "4.x"
    UNKNOWN = "unknown"


class KeyDerivationAlgorithm(Enum):
    """密钥派生算法"""

    PBKDF2_HMAC_SHA1 = "pbkdf2_hmac_sha1"
    PBKDF2_HMAC_SHA256 = "pbkdf2_hmac_sha256"
    PBKDF2_HMAC_SHA512 = "pbkdf2_hmac_sha512"
    CUSTOM = "custom"
    UNKNOWN = "unknown"


@dataclass
class CapturedKey:
    """捕获的密钥数据"""

    key_id: str  # 唯一标识符
    key_hex: str  # 十六进制密钥数据
    key_length: int  # 密钥长度（字节）
    source: str  # 来源（sqlite3_key, sqlite3_key_v2等）
    timestamp: datetime = field(default_factory=datetime.now)
    thread_id: Optional[int] = None
    backtrace: List[str] = field(default_factory=list)
    db_file: Optional[str] = None  # 数据库文件路径
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CapturedPBKDF2:
    """捕获的PBKDF2参数"""

    pbkdf2_id: str
    algorithm: KeyDerivationAlgorithm = KeyDerivationAlgorithm.PBKDF2_HMAC_SHA1
    iterations: int = 0
    salt_hex: Optional[str] = None
    salt_length: Optional[int] = None
    key_length: int = 32
    timestamp: datetime = field(default_factory=datetime.now)
    thread_id: Optional[int] = None
    backtrace: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CapturedPragma:
    """捕获的PRAGMA命令"""

    pragma_id: str
    command: str  # key, cipher, kdf_iter等
    value: str
    timestamp: datetime = field(default_factory=datetime.now)
    thread_id: Optional[int] = None
    backtrace: List[str] = field(default_factory=list)


@dataclass
class CapturedAndroidKeystore:
    """捕获的Android Keystore密钥"""

    keystore_id: str
    alias: str  # Keystore中的别名
    algorithm: str  # RSA, ECDSA等
    key_size: int
    timestamp: datetime = field(default_factory=datetime.now)
    thread_id: Optional[int] = None
    backtrace: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SQLCipherHookResults:
    """SQLCipher Hook采集结果聚合"""

    session_id: str
    captured_keys: List[CapturedKey] = field(default_factory=list)
    pbkdf2_params: List[CapturedPBKDF2] = field(default_factory=list)
    pragma_commands: List[CapturedPragma] = field(default_factory=list)
    keystore_keys: List[CapturedAndroidKeystore] = field(default_factory=list)
    start_time: datetime = field(default_factory=datetime.now)
    end_time: Optional[datetime] = None
    total_messages_received: int = 0
    error_count: int = 0
    statistics: Dict[str, Any] = field(default_factory=dict)


class SQLCipherHookManager:
    """SQLCipher Hook管理器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化SQLCipher Hook管理器

        Args:
            config: 配置选项，可包含：
                - capture_keys: 是否捕获密钥（默认True）
                - capture_pbkdf2: 是否捕获PBKDF2参数（默认True）
                - capture_pragma: 是否捕获PRAGMA命令（默认True）
                - capture_keystore: 是否捕获Android Keystore（默认True）
                - enable_backtrace: 是否记录堆栈跟踪（默认True）
        """
        self.config = config or {}

        # 采集选项
        self.capture_keys = self.config.get("capture_keys", True)
        self.capture_pbkdf2 = self.config.get("capture_pbkdf2", True)
        self.capture_pragma = self.config.get("capture_pragma", True)
        self.capture_keystore = self.config.get("capture_keystore", True)
        self.enable_backtrace = self.config.get("enable_backtrace", True)

        # 采集结果
        self.results: Optional[SQLCipherHookResults] = None

        # 消息回调
        self.message_callbacks: List[Callable[[Dict[str, Any]], None]] = []

        # 错误回调
        self.error_callbacks: List[Callable[[Exception], None]] = []

        logger.info("SQLCipher Hook管理器初始化完成")

    def generate_key_capture_hook(self) -> str:
        """
        生成捕获sqlite3_key/sqlite3_key_v2的Frida JS脚本

        这个Hook监控以下函数：
        - sqlite3_key: 设置简单密钥
        - sqlite3_key_v2: 设置密钥并指定数据库名
        - 支持ARM64和ARM32

        Returns:
            Frida JavaScript Hook脚本
        """
        session_id = self._generate_session_id()
        script = f"""
// =====================================================
// SQLCipher 密钥捕获Hook
// =====================================================
// 监控sqlite3_key和sqlite3_key_v2函数调用
// 捕获数据库加密密钥和相关信息

(function() {{
    var keyCaptured = 0;
    var sessionId = "{session_id}";

    // 辅助函数：转换内存为十六进制字符串
    function bytesToHex(buffer, length) {{
        var hex = "";
        for (var i = 0; i < length; i++) {{
            var byte = buffer.add(i).readU8();
            hex += ("0" + byte.toString(16)).slice(-2);
        }}
        return hex;
    }}

    // 辅助函数：获取线程ID
    function getThreadId() {{
        try {{
            return Process.getCurrentThreadId();
        }} catch (e) {{
            return 0;
        }}
    }}

    // 辅助函数：获取堆栈跟踪
    function getBacktrace() {{
        try {{
            var backtrace = Thread.backtrace(this.context, Backtracer.ACCURATE);
            return backtrace.map(function(addr) {{
                try {{
                    return DebugSymbol.fromAddress(addr).toString();
                }} catch (e) {{
                    return addr.toString();
                }}
            }});
        }} catch (e) {{
            return [];
        }}
    }}

    // ========== ARM64 构架支持 ==========
    if (Process.arch === "arm64") {{
        try {{
            var sqlite3_key = Module.findExportByName("libsqlcipher.so", "sqlite3_key");
            if (sqlite3_key) {{
                Interceptor.attach(sqlite3_key, {{
                    onEnter: function(args) {{
                        var keyPtr = args[1];
                        var keyLength = args[2].toInt32();

                        if (keyLength > 0 && keyLength <= 65536) {{
                            var keyHex = bytesToHex(keyPtr, keyLength);
                            var keyId = "key_" + ++keyCaptured;

                            send({{
                                type: "sqlcipher_key_captured",
                                session_id: sessionId,
                                key_id: keyId,
                                key_hex: keyHex,
                                key_length: keyLength,
                                source: "sqlite3_key",
                                thread_id: getThreadId(),
                                backtrace: this.enable_backtrace ? getBacktrace() : [],
                                timestamp: new Date().toISOString()
                            }});

                            console.log("[SQLCipher] 捕获到密钥 " + keyId + "，长度 " + keyLength + " 字节");
                        }}
                    }}
                }});
                console.log("[SQLCipher] sqlite3_key Hook已加载 (ARM64)");
            }}
        }} catch (e) {{
            console.log("[SQLCipher] sqlite3_key Hook加载失败: " + e.message);
        }}

        // 钩住 sqlite3_key_v2
        try {{
            var sqlite3_key_v2 = Module.findExportByName("libsqlcipher.so", "sqlite3_key_v2");
            if (sqlite3_key_v2) {{
                Interceptor.attach(sqlite3_key_v2, {{
                    onEnter: function(args) {{
                        var dbNamePtr = args[1];
                        var keyPtr = args[2];
                        var keyLength = args[3].toInt32();

                        var dbName = "unknown";
                        try {{
                            dbName = dbNamePtr.readCString();
                        }} catch (e) {{}}

                        if (keyLength > 0 && keyLength <= 65536) {{
                            var keyHex = bytesToHex(keyPtr, keyLength);
                            var keyId = "key_v2_" + ++keyCaptured;

                            send({{
                                type: "sqlcipher_key_captured",
                                session_id: sessionId,
                                key_id: keyId,
                                key_hex: keyHex,
                                key_length: keyLength,
                                source: "sqlite3_key_v2",
                                db_file: dbName,
                                thread_id: getThreadId(),
                                backtrace: this.enable_backtrace ? getBacktrace() : [],
                                timestamp: new Date().toISOString()
                            }});

                            console.log("[SQLCipher] 捕获到V2密钥 " + keyId + "，数据库: " + dbName);
                        }}
                    }}
                }});
                console.log("[SQLCipher] sqlite3_key_v2 Hook已加载 (ARM64)");
            }}
        }} catch (e) {{
            console.log("[SQLCipher] sqlite3_key_v2 Hook加载失败: " + e.message);
        }}
    }}

    // ========== ARM32 构架支持 ==========
    if (Process.arch === "arm") {{
        try {{
            var sqlite3_key_arm32 = Module.findExportByName("libsqlcipher.so", "sqlite3_key");
            if (sqlite3_key_arm32) {{
                Interceptor.attach(sqlite3_key_arm32, {{
                    onEnter: function(args) {{
                        var keyPtr = args[1];
                        var keyLength = args[2].toInt32();

                        if (keyLength > 0 && keyLength <= 65536) {{
                            var keyHex = bytesToHex(keyPtr, keyLength);
                            var keyId = "key_arm32_" + ++keyCaptured;

                            send({{
                                type: "sqlcipher_key_captured",
                                session_id: sessionId,
                                key_id: keyId,
                                key_hex: keyHex,
                                key_length: keyLength,
                                source: "sqlite3_key",
                                thread_id: getThreadId(),
                                backtrace: this.enable_backtrace ? getBacktrace() : [],
                                timestamp: new Date().toISOString(),
                                arch: "arm32"
                            }});
                        }}
                    }}
                }});
                console.log("[SQLCipher] sqlite3_key Hook已加载 (ARM32)");
            }}
        }} catch (e) {{
            console.log("[SQLCipher] ARM32 sqlite3_key Hook加载失败: " + e.message);
        }}
    }}
}})();
        """
        return script

    def generate_pbkdf2_capture_hook(self) -> str:
        """
        生成捕获PBKDF2参数的Frida JS脚本

        监控以下内容：
        - PBKDF2迭代次数
        - Salt值
        - 派生密钥长度
        - 哈希算法类型

        Returns:
            Frida JavaScript Hook脚本
        """
        session_id = self._generate_session_id()
        script = f"""
// =====================================================
// SQLCipher PBKDF2 参数捕获Hook
// =====================================================
// 监控PBKDF2密钥派生过程的参数

(function() {{
    var pbkdf2Captured = 0;
    var sessionId = "{session_id}";

    function bytesToHex(buffer, length) {{
        var hex = "";
        for (var i = 0; i < Math.min(length, 64); i++) {{
            var byte = buffer.add(i).readU8();
            hex += ("0" + byte.toString(16)).slice(-2);
        }}
        return hex;
    }}

    function getThreadId() {{
        try {{
            return Process.getCurrentThreadId();
        }} catch (e) {{
            return 0;
        }}
    }}

    function getBacktrace() {{
        try {{
            var backtrace = Thread.backtrace(this.context, Backtracer.ACCURATE);
            return backtrace.map(function(addr) {{
                try {{
                    return DebugSymbol.fromAddress(addr).toString();
                }} catch (e) {{
                    return addr.toString();
                }}
            }}).slice(0, 10);
        }} catch (e) {{
            return [];
        }}
    }}

    // 监控 EVP_BytesToKey
    try {{
        var OpenSSL = Module.findExportByName(null, "EVP_BytesToKey");
        if (OpenSSL) {{
            Interceptor.attach(OpenSSL, {{
                onEnter: function(args) {{
                    var iterations = args[5].toInt32();
                    var saltPtr = args[2];

                    var saltHex = saltPtr.isNull() ? "" : bytesToHex(saltPtr, 8);
                    var pbkdfId = "pbkdf2_" + ++pbkdf2Captured;

                    if (iterations > 0 && iterations < 1000000) {{
                        send({{
                            type: "sqlcipher_pbkdf2_captured",
                            session_id: sessionId,
                            pbkdf2_id: pbkdfId,
                            algorithm: "pbkdf2_hmac_sha1",
                            iterations: iterations,
                            salt_hex: saltHex,
                            salt_length: saltPtr.isNull() ? 0 : 8,
                            key_length: 32,
                            thread_id: getThreadId(),
                            backtrace: this.enable_backtrace ? getBacktrace() : [],
                            timestamp: new Date().toISOString()
                        }});

                        console.log("[PBKDF2] 捕获参数，迭代次数: " + iterations);
                    }}
                }}
            }});
            console.log("[PBKDF2] EVP_BytesToKey Hook已加载");
        }}
    }} catch (e) {{
        console.log("[PBKDF2] EVP_BytesToKey Hook加载失败: " + e.message);
    }}

    // 监控 PKCS5_PBKDF2_HMAC
    try {{
        var PBKDF2_HMAC = Module.findExportByName(null, "PKCS5_PBKDF2_HMAC");
        if (PBKDF2_HMAC) {{
            Interceptor.attach(PBKDF2_HMAC, {{
                onEnter: function(args) {{
                    var iterations = args[5].toInt32();
                    var saltLen = args[3].toInt32();
                    var keyLen = args[6].toInt32();
                    var saltPtr = args[2];

                    var saltHex = saltPtr.isNull() ? "" : bytesToHex(saltPtr, saltLen);
                    var pbkdfId = "pbkdf2_hmac_" + ++pbkdf2Captured;

                    if (iterations > 0 && iterations < 1000000) {{
                        send({{
                            type: "sqlcipher_pbkdf2_captured",
                            session_id: sessionId,
                            pbkdf2_id: pbkdfId,
                            algorithm: "pbkdf2_hmac_sha256",
                            iterations: iterations,
                            salt_hex: saltHex,
                            salt_length: saltLen,
                            key_length: keyLen,
                            thread_id: getThreadId(),
                            backtrace: this.enable_backtrace ? getBacktrace() : [],
                            timestamp: new Date().toISOString()
                        }});

                        console.log("[PBKDF2] 捕获HMAC参数，迭代: " + iterations + ", Salt长: " + saltLen);
                    }}
                }}
            }});
            console.log("[PBKDF2] PKCS5_PBKDF2_HMAC Hook已加载");
        }}
    }} catch (e) {{
        console.log("[PBKDF2] PKCS5_PBKDF2_HMAC Hook加载失败: " + e.message);
    }}
}})();
        """
        return script

    def generate_android_keystore_hook(self) -> str:
        """
        生成捕获Android Keystore密钥的Frida JS脚本

        监控以下内容：
        - KeyStore.load()调用
        - KeyStore.getKey()调用
        - 密钥别名和算法信息

        Returns:
            Frida JavaScript Hook脚本
        """
        session_id = self._generate_session_id()
        script = f"""
// =====================================================
// Android Keystore 密钥捕获Hook
// =====================================================
// 监控AndroidKeyStore和相关操作

(function() {{
    var keystoreCaptured = 0;
    var sessionId = "{session_id}";

    function getThreadId() {{
        try {{
            return Process.getCurrentThreadId();
        }} catch (e) {{
            return 0;
        }}
    }}

    function getBacktrace() {{
        try {{
            var backtrace = Thread.backtrace(this.context, Backtracer.ACCURATE);
            return backtrace.map(function(addr) {{
                try {{
                    return DebugSymbol.fromAddress(addr).toString();
                }} catch (e) {{
                    return addr.toString();
                }}
            }}).slice(0, 10);
        }} catch (e) {{
            return [];
        }}
    }}

    Java.perform(function() {{
        var KeyStore = Java.use("java.security.KeyStore");

        KeyStore.getInstance.overload("java.lang.String").implementation =
            function(type) {{
                var result = this.getInstance(type);

                if (type === "AndroidKeyStore") {{
                    send({{
                        type: "sqlcipher_keystore_accessed",
                        session_id: sessionId,
                        keystore_type: type,
                        thread_id: getThreadId(),
                        backtrace: this.enable_backtrace ? getBacktrace() : [],
                        timestamp: new Date().toISOString()
                    }});

                    console.log("[KeyStore] 访问 AndroidKeyStore");
                }}

                return result;
            }};

        KeyStore.getKey.overload("java.lang.String", "[C").implementation =
            function(alias, password) {{
                var result = this.getKey(alias, password);

                if (result) {{
                    var keystoreId = "keystore_" + ++keystoreCaptured;
                    var keyAlgorithm = "unknown";
                    var keySize = 0;

                    try {{
                        keyAlgorithm = result.getAlgorithm();
                        if (result.getEncoded) {{
                            var encoded = result.getEncoded();
                            keySize = encoded.length * 8;
                        }}
                    }} catch (e) {{}}

                    send({{
                        type: "sqlcipher_keystore_key_captured",
                        session_id: sessionId,
                        keystore_id: keystoreId,
                        alias: alias,
                        algorithm: keyAlgorithm,
                        key_size: keySize,
                        thread_id: getThreadId(),
                        backtrace: this.enable_backtrace ? getBacktrace() : [],
                        timestamp: new Date().toISOString()
                    }});

                    console.log("[KeyStore] 捕获到密钥，别名: " + alias +
                               ", 算法: " + keyAlgorithm);
                }}

                return result;
            }};
    }});
}})();
        """
        return script

    def generate_sqlcipher_pragma_hook(self) -> str:
        """
        生成捕获PRAGMA命令的Frida JS脚本

        监控以下PRAGMA指令：
        - PRAGMA key
        - PRAGMA cipher
        - PRAGMA kdf_iter
        - PRAGMA cipher_page_size
        - PRAGMA user_version

        Returns:
            Frida JavaScript Hook脚本
        """
        session_id = self._generate_session_id()
        script = f"""
// =====================================================
// SQLCipher PRAGMA 命令捕获Hook
// =====================================================
// 监控SQLite PRAGMA命令执行

(function() {{
    var pragmaCaptured = 0;
    var sessionId = "{session_id}";
    var pragmaKeywords = [
        "key", "cipher", "kdf_iter", "cipher_page_size",
        "user_version", "cipher_default_page_size",
        "cipher_default_kdf_iter"
    ];

    function getThreadId() {{
        try {{
            return Process.getCurrentThreadId();
        }} catch (e) {{
            return 0;
        }}
    }}

    function getBacktrace() {{
        try {{
            var backtrace = Thread.backtrace(this.context, Backtracer.ACCURATE);
            return backtrace.map(function(addr) {{
                try {{
                    return DebugSymbol.fromAddress(addr).toString();
                }} catch (e) {{
                    return addr.toString();
                }}
            }}).slice(0, 10);
        }} catch (e) {{
            return [];
        }}
    }}

    // 监控 sqlite3_exec 执行SQL语句
    try {{
        var sqlite3_exec = Module.findExportByName("libsqlcipher.so", "sqlite3_exec");
        if (sqlite3_exec) {{
            Interceptor.attach(sqlite3_exec, {{
                onEnter: function(args) {{
                    var sqlPtr = args[1];
                    var sql = "";

                    try {{
                        sql = sqlPtr.readCString().toUpperCase();
                    }} catch (e) {{
                        return;
                    }}

                    for (var i = 0; i < pragmaKeywords.length; i++) {{
                        if (sql.indexOf("PRAGMA " + pragmaKeywords[i].toUpperCase()) !== -1) {{
                            send({{
                                type: "sqlcipher_pragma_captured",
                                session_id: sessionId,
                                pragma_id: "pragma_" + ++pragmaCaptured,
                                command: pragmaKeywords[i],
                                sql: sql.substring(0, 200),
                                thread_id: getThreadId(),
                                backtrace: this.enable_backtrace ? getBacktrace() : [],
                                timestamp: new Date().toISOString()
                            }});

                            console.log("[PRAGMA] 捕获PRAGMA命令: " + pragmaKeywords[i]);
                            break;
                        }}
                    }}
                }}
            }});
            console.log("[PRAGMA] sqlite3_exec Hook已加载");
        }}
    }} catch (e) {{
        console.log("[PRAGMA] sqlite3_exec Hook加载失败: " + e.message);
    }}

    // 监控 sqlite3_prepare_v2 预处理SQL语句
    try {{
        var sqlite3_prepare_v2 = Module.findExportByName("libsqlcipher.so",
                                                        "sqlite3_prepare_v2");
        if (sqlite3_prepare_v2) {{
            Interceptor.attach(sqlite3_prepare_v2, {{
                onEnter: function(args) {{
                    var sqlPtr = args[1];
                    var sql = "";

                    try {{
                        sql = sqlPtr.readCString().toUpperCase();
                    }} catch (e) {{
                        return;
                    }}

                    if (sql.indexOf("PRAGMA") !== -1) {{
                        for (var i = 0; i < pragmaKeywords.length; i++) {{
                            if (sql.indexOf(pragmaKeywords[i].toUpperCase()) !== -1) {{
                                send({{
                                    type: "sqlcipher_pragma_prepared",
                                    session_id: sessionId,
                                    pragma_id: "pragma_prep_" + ++pragmaCaptured,
                                    command: pragmaKeywords[i],
                                    sql: sql.substring(0, 200),
                                    thread_id: getThreadId(),
                                    backtrace: this.enable_backtrace ? getBacktrace() : [],
                                    timestamp: new Date().toISOString()
                                }});
                                break;
                            }}
                        }}
                    }}
                }}
            }});
            console.log("[PRAGMA] sqlite3_prepare_v2 Hook已加载");
        }}
    }} catch (e) {{
        console.log("[PRAGMA] sqlite3_prepare_v2 Hook加载失败: " + e.message);
    }}
}})();
        """
        return script

    def generate_comprehensive_hook(self) -> str:
        """
        生成组合所有Hook的完整脚本

        包含：
        - 密钥捕获
        - PBKDF2参数捕获
        - Android Keystore监控
        - PRAGMA命令监控

        Returns:
            完整的Frida JavaScript Hook脚本
        """
        session_id = self._generate_session_id()
        key_hook = self.generate_key_capture_hook()
        pbkdf2_hook = self.generate_pbkdf2_capture_hook()
        keystore_hook = self.generate_android_keystore_hook()
        pragma_hook = self.generate_sqlcipher_pragma_hook()

        comprehensive_script = f"""
// =====================================================
// SQLCipher 综合Hook脚本
// =====================================================
// 生成时间: {datetime.now().isoformat()}
// Session ID: {session_id}
//
// 包含功能：
// - sqlite3_key/sqlite3_key_v2 密钥捕获
// - PBKDF2参数和迭代次数捕获
// - Android Keystore密钥监控
// - PRAGMA命令监控
// =====================================================

{key_hook}

{pbkdf2_hook}

{keystore_hook}

{pragma_hook}

console.log("[SQLCipher] 综合Hook脚本已全部加载，Session: {session_id}");
        """

        return comprehensive_script

    def on_message(self, message: Dict[str, Any], data: Optional[bytes] = None) -> None:
        """
        处理来自Frida的消息回调

        Args:
            message: Frida消息字典
            data: 可选的二进制数据
        """
        if self.results is None:
            logger.warning("SQLCipherHookResults未初始化")
            return

        try:
            self.results.total_messages_received += 1

            # 支持两种消息格式：
            # 1. message = {"type": "send", "payload": {...}}
            # 2. message = {"type": "sqlcipher_key_captured", ...}
            if message.get("type") == "send":
                payload = message.get("payload", {})
                msg_type = payload.get("type", "")
            else:
                payload = message
                msg_type = message.get("type", "")

            if msg_type == "sqlcipher_key_captured":
                self._handle_key_captured(payload)

            elif msg_type == "sqlcipher_pbkdf2_captured":
                self._handle_pbkdf2_captured(payload)

            elif msg_type == "sqlcipher_pragma_captured" or msg_type == "sqlcipher_pragma_prepared":
                self._handle_pragma_captured(payload)

            elif msg_type == "sqlcipher_keystore_key_captured":
                self._handle_keystore_captured(payload)

            # 触发消息回调
            for callback in self.message_callbacks:
                try:
                    callback(message)
                except Exception as e:
                    logger.error(f"消息回调执行失败: {e}")

        except Exception as e:
            logger.error(f"处理Frida消息失败: {e}")
            self.results.error_count += 1

            for callback in self.error_callbacks:
                try:
                    callback(e)
                except Exception as e2:
                    logger.error(f"错误回调执行失败: {e2}")

    def _handle_key_captured(self, payload: Dict[str, Any]) -> None:
        """处理捕获的密钥"""
        if not self.capture_keys:
            return

        captured_key = CapturedKey(
            key_id=payload.get("key_id", ""),
            key_hex=payload.get("key_hex", ""),
            key_length=payload.get("key_length", 0),
            source=payload.get("source", ""),
            timestamp=datetime.fromisoformat(payload.get("timestamp", datetime.now().isoformat())),
            thread_id=payload.get("thread_id"),
            backtrace=payload.get("backtrace", []) if self.enable_backtrace else [],
            db_file=payload.get("db_file"),
            metadata=payload.get("metadata", {}),
        )

        self.results.captured_keys.append(captured_key)
        logger.info(
            f"捕获到SQLCipher密钥: {captured_key.key_id}，长度 {captured_key.key_length} 字节"
        )

    def _handle_pbkdf2_captured(self, payload: Dict[str, Any]) -> None:
        """处理捕获的PBKDF2参数"""
        if not self.capture_pbkdf2:
            return

        algorithm_str = payload.get("algorithm", "pbkdf2_hmac_sha1")
        try:
            algorithm = KeyDerivationAlgorithm[algorithm_str.upper()]
        except KeyError:
            algorithm = KeyDerivationAlgorithm.UNKNOWN

        pbkdf2_param = CapturedPBKDF2(
            pbkdf2_id=payload.get("pbkdf2_id", ""),
            algorithm=algorithm,
            iterations=payload.get("iterations", 0),
            salt_hex=payload.get("salt_hex"),
            salt_length=payload.get("salt_length"),
            key_length=payload.get("key_length", 32),
            timestamp=datetime.fromisoformat(payload.get("timestamp", datetime.now().isoformat())),
            thread_id=payload.get("thread_id"),
            backtrace=payload.get("backtrace", []) if self.enable_backtrace else [],
            metadata=payload.get("metadata", {}),
        )

        self.results.pbkdf2_params.append(pbkdf2_param)
        logger.info(
            f"捕获到PBKDF2参数: 迭代次数 {pbkdf2_param.iterations}, "
            + f"盐长 {pbkdf2_param.salt_length}"
        )

    def _handle_pragma_captured(self, payload: Dict[str, Any]) -> None:
        """处理捕获的PRAGMA命令"""
        if not self.capture_pragma:
            return

        pragma_cmd = CapturedPragma(
            pragma_id=payload.get("pragma_id", ""),
            command=payload.get("command", ""),
            value=payload.get("sql", ""),
            timestamp=datetime.fromisoformat(payload.get("timestamp", datetime.now().isoformat())),
            thread_id=payload.get("thread_id"),
            backtrace=payload.get("backtrace", []) if self.enable_backtrace else [],
        )

        self.results.pragma_commands.append(pragma_cmd)
        logger.info(f"捕获到PRAGMA命令: {pragma_cmd.command}")

    def _handle_keystore_captured(self, payload: Dict[str, Any]) -> None:
        """处理捕获的Android Keystore密钥"""
        if not self.capture_keystore:
            return

        keystore_key = CapturedAndroidKeystore(
            keystore_id=payload.get("keystore_id", ""),
            alias=payload.get("alias", ""),
            algorithm=payload.get("algorithm", ""),
            key_size=payload.get("key_size", 0),
            timestamp=datetime.fromisoformat(payload.get("timestamp", datetime.now().isoformat())),
            thread_id=payload.get("thread_id"),
            backtrace=payload.get("backtrace", []) if self.enable_backtrace else [],
            metadata=payload.get("metadata", {}),
        )

        self.results.keystore_keys.append(keystore_key)
        logger.info(f"捕获到Keystore密钥: {keystore_key.alias}, 算法 {keystore_key.algorithm}")

    def add_message_callback(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        """添加消息回调"""
        self.message_callbacks.append(callback)

    def add_error_callback(self, callback: Callable[[Exception], None]) -> None:
        """添加错误回调"""
        self.error_callbacks.append(callback)

    def initialize_results(self, session_id: str) -> None:
        """初始化结果收集器"""
        self.results = SQLCipherHookResults(session_id=session_id)
        logger.info(f"SQLCipher Hook结果收集器已初始化: {session_id}")

    def get_results(self) -> Optional[SQLCipherHookResults]:
        """获取采集结果"""
        if self.results:
            self.results.end_time = datetime.now()
            self.results.statistics = self._calculate_statistics()
        return self.results

    def _calculate_statistics(self) -> Dict[str, Any]:
        """计算采集统计"""
        if not self.results:
            return {}

        return {
            "total_keys": len(self.results.captured_keys),
            "total_pbkdf2_params": len(self.results.pbkdf2_params),
            "total_pragma_commands": len(self.results.pragma_commands),
            "total_keystore_keys": len(self.results.keystore_keys),
            "key_sources": self._group_by_source(),
            "average_key_length": self._calculate_average_key_length(),
            "max_pbkdf2_iterations": self._get_max_pbkdf2_iterations(),
        }

    def _group_by_source(self) -> Dict[str, int]:
        """按来源分组密钥"""
        if not self.results:
            return {}

        sources = defaultdict(int)
        for key in self.results.captured_keys:
            sources[key.source] += 1
        return dict(sources)

    def _calculate_average_key_length(self) -> float:
        """计算平均密钥长度"""
        if not self.results or not self.results.captured_keys:
            return 0.0

        total = sum(k.key_length for k in self.results.captured_keys)
        return total / len(self.results.captured_keys)

    def _get_max_pbkdf2_iterations(self) -> int:
        """获取最大PBKDF2迭代次数"""
        if not self.results or not self.results.pbkdf2_params:
            return 0

        return max(p.iterations for p in self.results.pbkdf2_params)

    def export_to_json(self, file_path: str) -> bool:
        """导出结果为JSON文件"""
        if not self.results:
            logger.warning("没有可导出的结果")
            return False

        try:
            data = {
                "session_id": self.results.session_id,
                "start_time": self.results.start_time.isoformat(),
                "end_time": self.results.end_time.isoformat() if self.results.end_time else None,
                "statistics": self.results.statistics,
                "captured_keys": [
                    {
                        "key_id": k.key_id,
                        "key_hex": k.key_hex,
                        "key_length": k.key_length,
                        "source": k.source,
                        "db_file": k.db_file,
                        "timestamp": k.timestamp.isoformat(),
                        "thread_id": k.thread_id,
                    }
                    for k in self.results.captured_keys
                ],
                "pbkdf2_params": [
                    {
                        "pbkdf2_id": p.pbkdf2_id,
                        "algorithm": p.algorithm.value,
                        "iterations": p.iterations,
                        "salt_hex": p.salt_hex,
                        "salt_length": p.salt_length,
                        "key_length": p.key_length,
                        "timestamp": p.timestamp.isoformat(),
                    }
                    for p in self.results.pbkdf2_params
                ],
                "pragma_commands": [
                    {
                        "pragma_id": p.pragma_id,
                        "command": p.command,
                        "value": p.value,
                        "timestamp": p.timestamp.isoformat(),
                    }
                    for p in self.results.pragma_commands
                ],
                "keystore_keys": [
                    {
                        "keystore_id": k.keystore_id,
                        "alias": k.alias,
                        "algorithm": k.algorithm,
                        "key_size": k.key_size,
                        "timestamp": k.timestamp.isoformat(),
                    }
                    for k in self.results.keystore_keys
                ],
            }

            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)

            logger.info(f"SQLCipher Hook结果已导出: {file_path}")
            return True

        except Exception as e:
            logger.error(f"导出JSON失败: {e}")
            return False

    @staticmethod
    def _generate_session_id() -> str:
        """生成会话ID"""
        return f"sqlcipher_{int(time.time() * 1000)}"
