#!/usr/bin/env python3

"""
文件系统监控模块
===============

提供深度文件系统活动监控和分析功能，包括：
- 文件读写操作监控
- 敏感文件访问检测
- 文件权限分析
- 文件完整性监控
- 恶意文件行为检测
- 文件泄露风险评估
- 存储空间使用分析
"""

import asyncio
import hashlib
import json
import logging
import os
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


class FileOperation(Enum):
    """文件操作类型"""

    READ = "read"
    WRITE = "write"
    CREATE = "create"
    DELETE = "delete"
    RENAME = "rename"
    COPY = "copy"
    MOVE = "move"
    CHMOD = "chmod"
    CHOWN = "chown"
    ACCESS = "access"


class FileType(Enum):
    """文件类型"""

    SYSTEM = "system"  # 系统文件
    APPLICATION = "application"  # 应用文件
    USER_DATA = "user_data"  # 用户数据
    CONFIG = "config"  # 配置文件
    LOG = "log"  # 日志文件
    CACHE = "cache"  # 缓存文件
    DATABASE = "database"  # 数据库文件
    MEDIA = "media"  # 媒体文件
    EXECUTABLE = "executable"  # 可执行文件
    UNKNOWN = "unknown"  # 未知类型


class FileSensitivity(Enum):
    """文件敏感度"""

    PUBLIC = "public"  # 公开
    INTERNAL = "internal"  # 内部
    CONFIDENTIAL = "confidential"  # 机密
    RESTRICTED = "restricted"  # 受限
    TOP_SECRET = "top_secret"  # 绝密


class FileSystemVulnerability(Enum):
    """文件系统漏洞类型"""

    INSECURE_PERMISSIONS = "insecure_permissions"  # 不安全权限
    SENSITIVE_DATA_LEAK = "sensitive_data_leak"  # 敏感数据泄露
    WORLD_READABLE = "world_readable"  # 全局可读
    WORLD_WRITABLE = "world_writable"  # 全局可写
    PRIVATE_KEY_EXPOSURE = "private_key_exposure"  # 私钥暴露
    DATABASE_EXPOSURE = "database_exposure"  # 数据库暴露
    CONFIG_EXPOSURE = "config_exposure"  # 配置暴露
    LOG_EXPOSURE = "log_exposure"  # 日志暴露
    TEMP_FILE_LEAK = "temp_file_leak"  # 临时文件泄露
    BACKUP_EXPOSURE = "backup_exposure"  # 备份文件暴露
    MALICIOUS_FILE = "malicious_file"  # 恶意文件
    SUSPICIOUS_LOCATION = "suspicious_location"  # 可疑位置


@dataclass
class FileSystemEvent:
    """文件系统事件记录"""

    event_id: str
    operation: FileOperation
    file_path: str
    file_type: FileType
    file_size: int
    permissions: Optional[str] = None
    owner: Optional[str] = None
    group: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.now)
    thread_id: Optional[int] = None
    process_id: Optional[int] = None
    caller_method: Optional[str] = None
    stack_trace: Optional[str] = None
    data_read: Optional[bytes] = None
    data_written: Optional[bytes] = None
    sensitivity: FileSensitivity = FileSensitivity.PUBLIC
    vulnerabilities: List[FileSystemVulnerability] = field(default_factory=list)
    risk_score: float = 0.0
    execution_time: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FileAccessPattern:
    """文件访问模式"""

    file_path: str
    access_count: int = 0
    read_count: int = 0
    write_count: int = 0
    first_access: datetime = field(default_factory=datetime.now)
    last_access: datetime = field(default_factory=datetime.now)
    total_bytes_read: int = 0
    total_bytes_written: int = 0
    unique_processes: Set[int] = field(default_factory=set)
    access_frequency: float = 0.0
    is_suspicious: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


class FileSystemHookManager:
    """文件系统Hook管理器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化文件系统Hook管理器

        Args:
            config: 配置选项
        """
        self.config = config or {}

        # 文件系统事件记录
        self.events: List[FileSystemEvent] = []
        self.access_patterns: Dict[str, FileAccessPattern] = {}

        # 监控统计
        self.operation_counts = defaultdict(int)
        self.file_type_counts = defaultdict(int)
        self.vulnerability_counts = defaultdict(int)
        self.process_file_counts = defaultdict(int)

        # 敏感文件路径模式
        self.sensitive_patterns = {
            FileSensitivity.TOP_SECRET: [
                r"/data/data/.*/databases/.*\.db",
                r"/data/data/.*/shared_prefs/.*\.xml",
                r".*\.key",
                r".*\.p12",
                r".*\.keystore",
                r".*private.*key.*",
                r"/sdcard/.*\.key",
                r"/sdcard/.*\.p12",
            ],
            FileSensitivity.CONFIDENTIAL: [
                r"/data/data/.*/files/.*",
                r"/data/data/.*/cache/.*",
                r".*config.*",
                r".*\.conf",
                r".*\.cfg",
                r".*\.ini",
                r"/etc/.*",
                r"/system/etc/.*",
            ],
            FileSensitivity.RESTRICTED: [
                r"/data/.*",
                r"/system/.*",
                r"/vendor/.*",
                r"/proc/.*",
                r"/sys/.*",
            ],
            FileSensitivity.INTERNAL: [
                r"/sdcard/Android/data/.*",
                r"/storage/emulated/.*/Android/.*",
            ],
        }

        # 可疑位置
        self.suspicious_locations = {
            "/data/local/tmp/",
            "/sdcard/Download/",
            "/sdcard/Pictures/",
            "/sdcard/DCIM/",
            "/tmp/",
            "/var/tmp/",
        }

        # 恶意文件扩展名
        self.malicious_extensions = {".apk", ".dex", ".so", ".exe", ".bat", ".sh", ".py", ".js"}

        # 回调函数
        self.event_callbacks: List[Callable] = []
        self.vulnerability_callbacks: List[Callable] = []
        self.pattern_callbacks: List[Callable] = []

        logger.info("文件系统Hook管理器初始化完成")

    def generate_filesystem_hook_script(self) -> str:
        """生成文件系统监控Hook脚本"""
        script_template = """
// 文件系统深度监控脚本
// 生成时间: {timestamp}

Java.perform(function() {{
    console.log("📁 文件系统监控Hook已加载");

    var filesystemHookManager = {{
        events: [],
        accessPatterns: {{}},
        sessionId: "{session_id}",

        // 记录文件系统事件
        recordEvent: function(eventData) {{
            this.events.push(eventData);

            // 更新访问模式
            this.updateAccessPattern(eventData);

            // 分析安全性
            var analysis = this.analyzeFileEvent(eventData);
            eventData.sensitivity = analysis.sensitivity;
            eventData.vulnerabilities = analysis.vulnerabilities;
            eventData.risk_score = analysis.risk_score;

            // 发送数据
            send({{
                type: "filesystem_event",
                session_id: this.sessionId,
                event: eventData,
                analysis: analysis,
                timestamp: new Date().toISOString()
            }});
        }},

        // 更新文件访问模式
        updateAccessPattern: function(eventData) {{
            var path = eventData.file_path;

            if (!this.accessPatterns[path]) {{
                this.accessPatterns[path] = {{
                    file_path: path,
                    access_count: 0,
                    read_count: 0,
                    write_count: 0,
                    first_access: new Date().toISOString(),
                    last_access: new Date().toISOString(),
                    total_bytes_read: 0,
                    total_bytes_written: 0,
                    unique_processes: new Set(),
                    is_suspicious: false
                }};
            }}

            var pattern = this.accessPatterns[path];
            pattern.access_count++;
            pattern.last_access = new Date().toISOString();

            if (eventData.process_id) {{
                pattern.unique_processes.add(eventData.process_id);
            }}

            if (eventData.operation === "read") {{
                pattern.read_count++;
                if (eventData.file_size) {{
                    pattern.total_bytes_read += eventData.file_size;
                }}
            }} else if (eventData.operation === "write") {{
                pattern.write_count++;
                if (eventData.file_size) {{
                    pattern.total_bytes_written += eventData.file_size;
                }}
            }}

            // 检查可疑模式
            pattern.is_suspicious = this.isSuspiciousPattern(pattern);
        }},

        // 分析文件事件安全性
        analyzeFileEvent: function(eventData) {{
            var vulnerabilities = [];
            var sensitivity = "public";
            var risk_score = 0;

            var path = eventData.file_path;

            // 检查敏感文件模式
            sensitivity = this.classifyFileSensitivity(path);

            // 检查文件权限
            if (eventData.permissions) {{
                var permVulns = this.analyzePermissions(eventData.permissions, path);
                vulnerabilities = vulnerabilities.concat(permVulns);
            }}

            // 检查可疑位置
            if (this.isSuspiciousLocation(path)) {{
                vulnerabilities.push("suspicious_location");
            }}

            // 检查恶意文件特征
            if (this.isMaliciousFile(path, eventData)) {{
                vulnerabilities.push("malicious_file");
            }}

            // 检查数据泄露风险
            if (this.isDataLeakageRisk(path, eventData)) {{
                vulnerabilities.push("sensitive_data_leak");
            }}

            // 计算风险评分
            risk_score = this.calculateFileRisk(vulnerabilities, sensitivity);

            return {{
                sensitivity: sensitivity,
                vulnerabilities: vulnerabilities,
                risk_score: risk_score,
                recommendations: this.generateFileRecommendations(vulnerabilities, sensitivity)
            }};
        }},

        // 分类文件敏感度
        classifyFileSensitivity: function(path) {{
            // 绝密文件
            var topSecretPatterns = [
                /\\/data\\/data\\/.*\\/databases\\/.*\\.db/,
                /\\/data\\/data\\/.*\\/shared_prefs\\/.*\\.xml/,
                /.*\\.key$/,
                /.*\\.p12$/,
                /.*\\.keystore$/,
                /.*private.*key.*/,
                /\\/sdcard\\/.*\\.key/,
                /\\/sdcard\\/.*\\.p12/
            ];

            for (var i = 0; i < topSecretPatterns.length; i++) {{
                if (topSecretPatterns[i].test(path)) {{
                    return "top_secret";
                }}
            }}

            // 机密文件
            var confidentialPatterns = [
                /\\/data\\/data\\/.*\\/files\\/.*/,
                /\\/data\\/data\\/.*\\/cache\\/.*/,
                /.*config.*/,
                /.*\\.conf$/,
                /.*\\.cfg$/,
                /.*\\.ini$/,
                /\\/etc\\/.*/,
                /\\/system\\/etc\\/.*/
            ];

            for (var i = 0; i < confidentialPatterns.length; i++) {{
                if (confidentialPatterns[i].test(path)) {{
                    return "confidential";
                }}
            }}

            // 受限文件
            var restrictedPatterns = [
                /\\/data\\/.*/,
                /\\/system\\/.*/,
                /\\/vendor\\/.*/,
                /\\/proc\\/.*/,
                /\\/sys\\/.*/
            ];

            for (var i = 0; i < restrictedPatterns.length; i++) {{
                if (restrictedPatterns[i].test(path)) {{
                    return "restricted";
                }}
            }}

            // 内部文件
            var internalPatterns = [
                /\\/sdcard\\/Android\\/data\\/.*/,
                /\\/storage\\/emulated\\/.*\\/Android\\/.*/
            ];

            for (var i = 0; i < internalPatterns.length; i++) {{
                if (internalPatterns[i].test(path)) {{
                    return "internal";
                }}
            }}

            return "public";
        }},

        // 分析文件权限
        analyzePermissions: function(permissions, path) {{
            var vulnerabilities = [];

            // 检查全局可读权限
            if (permissions.indexOf("r--r--r--") !== -1 || permissions.indexOf("644") !== -1) {{
                if (this.classifyFileSensitivity(path) !== "public") {{
                    vulnerabilities.push("world_readable");
                }}
            }}

            // 检查全局可写权限
            if (permissions.indexOf("rw-rw-rw-") !== -1 || permissions.indexOf("666") !== -1) {{
                vulnerabilities.push("world_writable");
            }}

            // 检查执行权限
            if (permissions.indexOf("rwxrwxrwx") !== -1 || permissions.indexOf("777") !== -1) {{
                vulnerabilities.push("insecure_permissions");
            }}

            return vulnerabilities;
        }},

        // 检查可疑位置
        isSuspiciousLocation: function(path) {{
            var suspiciousLocations = [
                "/data/local/tmp/",
                "/sdcard/Download/",
                "/sdcard/Pictures/",
                "/sdcard/DCIM/",
                "/tmp/",
                "/var/tmp/"
            ];

            for (var i = 0; i < suspiciousLocations.length; i++) {{
                if (path.indexOf(suspiciousLocations[i]) === 0) {{
                    return true;
                }}
            }}

            return false;
        }},

        // 检查恶意文件
        isMaliciousFile: function(path, eventData) {{
            // 检查可疑扩展名
            var maliciousExts = [".apk", ".dex", ".so", ".exe", ".bat", ".sh", ".py", ".js"];
            var ext = path.substring(path.lastIndexOf(".")).toLowerCase();

            if (maliciousExts.indexOf(ext) !== -1) {{
                // 在用户目录中的可执行文件可能可疑
                if (path.indexOf("/sdcard/") === 0 || path.indexOf("/data/local/tmp/") === 0) {{
                    return true;
                }}
            }}

            // 检查隐藏文件
            var fileName = path.substring(path.lastIndexOf("/") + 1);
            if (fileName.indexOf(".") === 0 && fileName.length > 1) {{
                return true;
            }}

            return false;
        }},

        // 检查数据泄露风险
        isDataLeakageRisk: function(path, eventData) {{
            // 敏感文件写入到外部存储
            if (path.indexOf("/sdcard/") === 0 || path.indexOf("/storage/emulated/") === 0) {{
                if (eventData.operation === "write" || eventData.operation === "create") {{
                    var sensitivity = this.classifyFileSensitivity(path);
                    if (sensitivity === "confidential" || sensitivity === "top_secret") {{
                        return true;
                    }}
                }}
            }}

            return false;
        }},

        // 检查可疑访问模式
        isSuspiciousPattern: function(pattern) {{
            // 频繁访问
            if (pattern.access_count > 100) {{
                return true;
            }}

            // 大量数据读取
            if (pattern.total_bytes_read > 10 * 1024 * 1024) {{ // 10MB
                return true;
            }}

            // 多进程访问同一文件
            if (pattern.unique_processes.size > 5) {{
                return true;
            }}

            return false;
        }},

        // 计算文件风险评分
        calculateFileRisk: function(vulnerabilities, sensitivity) {{
            var baseScore = 0;

            // 基于漏洞的评分
            var vulnScores = {{
                "insecure_permissions": 6,
                "sensitive_data_leak": 8,
                "world_readable": 7,
                "world_writable": 9,
                "private_key_exposure": 10,
                "database_exposure": 8,
                "config_exposure": 6,
                "log_exposure": 4,
                "temp_file_leak": 5,
                "backup_exposure": 6,
                "malicious_file": 9,
                "suspicious_location": 5
            }};

            for (var i = 0; i < vulnerabilities.length; i++) {{
                baseScore += vulnScores[vulnerabilities[i]] || 3;
            }}

            // 基于敏感度的评分调整
            var sensitivityMultiplier = {{
                "public": 1.0,
                "internal": 1.2,
                "confidential": 1.5,
                "restricted": 1.8,
                "top_secret": 2.0
            }};

            return Math.min(baseScore * (sensitivityMultiplier[sensitivity] || 1.0), 10);
        }},

        // 生成文件安全建议
        generateFileRecommendations: function(vulnerabilities, sensitivity) {{
            var recommendations = [];

            if (vulnerabilities.indexOf("world_readable") !== -1) {{
                recommendations.push("限制文件读取权限，避免全局可读");
            }}
            if (vulnerabilities.indexOf("world_writable") !== -1) {{
                recommendations.push("限制文件写入权限，避免全局可写");
            }}
            if (vulnerabilities.indexOf("sensitive_data_leak") !== -1) {{
                recommendations.push("避免将敏感数据写入外部存储");
            }}
            if (vulnerabilities.indexOf("malicious_file") !== -1) {{
                recommendations.push("检查文件来源，确认文件安全性");
            }}
            if (vulnerabilities.indexOf("suspicious_location") !== -1) {{
                recommendations.push("避免在可疑位置创建或访问文件");
            }}

            if (sensitivity === "top_secret" || sensitivity === "confidential") {{
                recommendations.push("对敏感文件实施额外的访问控制和加密");
            }}

            return recommendations;
        }},

        // 分类文件类型
        classifyFileType: function(path) {{
            var ext = path.substring(path.lastIndexOf(".")).toLowerCase();

            // 数据库文件
            if ([".db", ".sqlite", ".sqlite3"].indexOf(ext) !== -1) {{
                return "database";
            }}

            // 配置文件
            if ([".xml", ".conf", ".cfg", ".ini", ".properties"].indexOf(ext) !== -1) {{
                return "config";
            }}

            // 日志文件
            if ([".log", ".txt"].indexOf(ext) !== -1) {{
                return "log";
            }}

            // 可执行文件
            if ([".apk", ".dex", ".so", ".exe"].indexOf(ext) !== -1) {{
                return "executable";
            }}

            // 媒体文件
            if ([".jpg", ".png", ".gif", ".mp4", ".avi", ".mp3"].indexOf(ext) !== -1) {{
                return "media";
            }}

            // 系统文件
            if (path.indexOf("/system/") === 0 || path.indexOf("/vendor/") === 0) {{
                return "system";
            }}

            // 应用文件
            if (path.indexOf("/data/data/") === 0) {{
                return "application";
            }}

            // 用户数据
            if (path.indexOf("/sdcard/") === 0) {{
                return "user_data";
            }}

            return "unknown";
        }}
    }};

    // =============== 文件输入输出监控 ===============

    // FileInputStream监控
    try {{
        var FileInputStream = Java.use("java.io.FileInputStream");

        FileInputStream.$init.overload("java.io.File").implementation = function(file) {{
            var startTime = Date.now();
            var path = file.getAbsolutePath();

            try {{
                this.$init(file);

                var eventData = {{
                    event_id: "fs_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                    operation: "read",
                    file_path: path,
                    file_type: filesystemHookManager.classifyFileType(path),
                    file_size: file.length(),
                    permissions: this.getFilePermissions(file),
                    timestamp: new Date().toISOString(),
                    thread_id: Process.getCurrentThreadId(),
                    process_id: Process.id,
                    caller_method: "FileInputStream.<init>",
                    execution_time: Date.now() - startTime,
                    metadata: {{
                        file_exists: file.exists(),
                        is_directory: file.isDirectory(),
                        is_file: file.isFile(),
                        can_read: file.canRead(),
                        last_modified: file.lastModified()
                    }}
                }};

                filesystemHookManager.recordEvent(eventData);

            }} catch (e) {{
                console.log("FileInputStream监控失败: " + e.message);
                throw e;
            }}
        }};

        // 添加权限获取辅助方法
        FileInputStream.getFilePermissions = function(file) {{
            try {{
                var permissions = "";
                permissions += file.canRead() ? "r" : "-";
                permissions += file.canWrite() ? "w" : "-";
                permissions += file.canExecute() ? "x" : "-";
                return permissions;
            }} catch (e) {{
                return "unknown";
            }}
        }};

    }} catch (e) {{
        console.log("FileInputStream hook失败: " + e.message);
    }}

    // FileOutputStream监控
    try {{
        var FileOutputStream = Java.use("java.io.FileOutputStream");

        FileOutputStream.$init.overload("java.io.File").implementation = function(file) {{
            var startTime = Date.now();
            var path = file.getAbsolutePath();

            try {{
                var fileExists = file.exists();

                this.$init(file);

                var eventData = {{
                    event_id: "fs_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                    operation: fileExists ? "write" : "create",
                    file_path: path,
                    file_type: filesystemHookManager.classifyFileType(path),
                    file_size: file.length(),
                    permissions: this.getFilePermissions(file),
                    timestamp: new Date().toISOString(),
                    thread_id: Process.getCurrentThreadId(),
                    process_id: Process.id,
                    caller_method: "FileOutputStream.<init>",
                    execution_time: Date.now() - startTime,
                    metadata: {{
                        file_existed: fileExists,
                        is_directory: file.isDirectory(),
                        parent_exists: file.getParentFile().exists(),
                        can_write: file.canWrite()
                    }}
                }};

                filesystemHookManager.recordEvent(eventData);

            }} catch (e) {{
                console.log("FileOutputStream监控失败: " + e.message);
                throw e;
            }}
        }};

        // 添加权限获取辅助方法
        FileOutputStream.getFilePermissions = function(file) {{
            try {{
                var permissions = "";
                permissions += file.canRead() ? "r" : "-";
                permissions += file.canWrite() ? "w" : "-";
                permissions += file.canExecute() ? "x" : "-";
                return permissions;
            }} catch (e) {{
                return "unknown";
            }}
        }};

    }} catch (e) {{
        console.log("FileOutputStream hook失败: " + e.message);
    }}

    // =============== 文件操作监控 ===============

    // File类操作监控
    try {{
        var File = Java.use("java.io.File");

        // delete方法监控
        File.delete.implementation = function() {{
            var startTime = Date.now();
            var path = this.getAbsolutePath();

            var result = this.delete();

            var eventData = {{
                event_id: "fs_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                operation: "delete",
                file_path: path,
                file_type: filesystemHookManager.classifyFileType(path),
                file_size: this.length(),
                timestamp: new Date().toISOString(),
                thread_id: Process.getCurrentThreadId(),
                process_id: Process.id,
                caller_method: "File.delete",
                execution_time: Date.now() - startTime,
                metadata: {{
                    delete_success: result,
                    file_existed: true,
                    is_directory: this.isDirectory()
                }}
            }};

            filesystemHookManager.recordEvent(eventData);

            return result;
        }};

        // renameTo方法监控
        File.renameTo.implementation = function(dest) {{
            var startTime = Date.now();
            var sourcePath = this.getAbsolutePath();
            var destPath = dest.getAbsolutePath();

            var result = this.renameTo(dest);

            var eventData = {{
                event_id: "fs_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                operation: "rename",
                file_path: sourcePath,
                file_type: filesystemHookManager.classifyFileType(sourcePath),
                file_size: this.length(),
                timestamp: new Date().toISOString(),
                thread_id: Process.getCurrentThreadId(),
                process_id: Process.id,
                caller_method: "File.renameTo",
                execution_time: Date.now() - startTime,
                metadata: {{
                    destination_path: destPath,
                    rename_success: result,
                    source_exists: this.exists(),
                    dest_exists: dest.exists()
                }}
            }};

            filesystemHookManager.recordEvent(eventData);

            return result;
        }};

        // mkdir方法监控
        File.mkdir.implementation = function() {{
            var startTime = Date.now();
            var path = this.getAbsolutePath();

            var result = this.mkdir();

            var eventData = {{
                event_id: "fs_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                operation: "create",
                file_path: path,
                file_type: "directory",
                file_size: 0,
                timestamp: new Date().toISOString(),
                thread_id: Process.getCurrentThreadId(),
                process_id: Process.id,
                caller_method: "File.mkdir",
                execution_time: Date.now() - startTime,
                metadata: {{
                    mkdir_success: result,
                    parent_exists: this.getParentFile().exists(),
                    is_directory: true
                }}
            }};

            filesystemHookManager.recordEvent(eventData);

            return result;
        }};

    }} catch (e) {{
        console.log("File hook失败: " + e.message);
    }}

    // =============== SharedPreferences监控 ===============

    // SharedPreferences.Editor监控
    try {{
        var SharedPreferencesImpl = Java.use("android.app.SharedPreferencesImpl");
        var EditorImpl = Java.use("android.app.SharedPreferencesImpl$EditorImpl");

        EditorImpl.commit.implementation = function() {{
            var startTime = Date.now();

            // 获取SharedPreferences文件路径
            var prefs = this.mSharedPreferences.value;
            var prefsFile = prefs.mFile.value;
            var path = prefsFile.getAbsolutePath();

            var result = this.commit();

            var eventData = {{
                event_id: "fs_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                operation: "write",
                file_path: path,
                file_type: "config",
                file_size: prefsFile.length(),
                timestamp: new Date().toISOString(),
                thread_id: Process.getCurrentThreadId(),
                process_id: Process.id,
                caller_method: "SharedPreferences.Editor.commit",
                execution_time: Date.now() - startTime,
                metadata: {{
                    commit_success: result,
                    is_shared_prefs: true,
                    prefs_name: prefs.mName.value
                }}
            }};

            filesystemHookManager.recordEvent(eventData);

            return result;
        }};

    }} catch (e) {{
        console.log("SharedPreferences hook失败: " + e.message);
    }}

    // =============== SQLite数据库监控 ===============

    // SQLiteDatabase监控
    try {{
        var SQLiteDatabase = Java.use("android.database.sqlite.SQLiteDatabase");

        SQLiteDatabase.openDatabase.overload("java.lang.String", "android.database.sqlite.SQLiteDatabase$CursorFactory", "int").implementation = function(path, factory, flags) {{
            var startTime = Date.now();

            var result = this.openDatabase(path, factory, flags);

            var eventData = {{
                event_id: "fs_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                operation: "access",
                file_path: path,
                file_type: "database",
                file_size: new Java.use("java.io.File").$new(path).length(),
                timestamp: new Date().toISOString(),
                thread_id: Process.getCurrentThreadId(),
                process_id: Process.id,
                caller_method: "SQLiteDatabase.openDatabase",
                execution_time: Date.now() - startTime,
                metadata: {{
                    database_flags: flags,
                    is_sqlite: true,
                    readonly: (flags & 1) === 1
                }}
            }};

            filesystemHookManager.recordEvent(eventData);

            return result;
        }};

    }} catch (e) {{
        console.log("SQLiteDatabase hook失败: " + e.message);
    }}

    console.log("📁 文件系统监控Hook设置完成");
}});
        """

        return script_template.format(
            timestamp=datetime.now().isoformat(),
            session_id=f"filesystem_session_{int(time.time())}",
        )

    def analyze_filesystem_event(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        """分析文件系统事件的安全性"""
        event = FileSystemEvent(**event_data["event"])

        # 分类文件敏感度
        event.sensitivity = self._classify_file_sensitivity(event.file_path)

        # 分析权限问题
        if event.permissions:
            perm_vulns = self._analyze_permissions(event.permissions, event.file_path)
            event.vulnerabilities.extend(perm_vulns)

        # 检查可疑位置
        if self._is_suspicious_location(event.file_path):
            event.vulnerabilities.append(FileSystemVulnerability.SUSPICIOUS_LOCATION)

        # 检查恶意文件特征
        if self._is_malicious_file(event.file_path, event):
            event.vulnerabilities.append(FileSystemVulnerability.MALICIOUS_FILE)

        # 检查数据泄露风险
        if self._is_data_leakage_risk(event.file_path, event):
            event.vulnerabilities.append(FileSystemVulnerability.SENSITIVE_DATA_LEAK)

        # 计算风险评分
        event.risk_score = self._calculate_file_risk(event.vulnerabilities, event.sensitivity)

        # 记录事件
        self.events.append(event)
        self.operation_counts[event.operation.value] += 1
        self.file_type_counts[event.file_type.value] += 1

        # 统计漏洞
        for vuln in event.vulnerabilities:
            self.vulnerability_counts[vuln] += 1

        # 更新访问模式
        self._update_access_pattern(event)

        # 调用回调函数
        for callback in self.event_callbacks:
            try:
                callback(event)
            except Exception as e:
                logger.error(f"事件回调执行失败: {e}")

        # 如果发现漏洞，触发漏洞回调
        if event.vulnerabilities:
            for callback in self.vulnerability_callbacks:
                try:
                    callback(event)
                except Exception as e:
                    logger.error(f"漏洞回调执行失败: {e}")

        return {
            "event_id": event.event_id,
            "sensitivity": event.sensitivity.value,
            "vulnerabilities": [v.value for v in event.vulnerabilities],
            "risk_score": event.risk_score,
            "recommendations": self._generate_file_recommendations(
                event.vulnerabilities, event.sensitivity
            ),
        }

    def _classify_file_sensitivity(self, file_path: str) -> FileSensitivity:
        """分类文件敏感度"""
        import re

        for sensitivity, patterns in self.sensitive_patterns.items():
            for pattern in patterns:
                if re.search(pattern, file_path, re.IGNORECASE):
                    return sensitivity

        return FileSensitivity.PUBLIC

    def _analyze_permissions(
        self, permissions: str, file_path: str
    ) -> List[FileSystemVulnerability]:
        """分析文件权限"""
        vulnerabilities = []

        # 检查全局可读权限
        if "r--r--r--" in permissions or "644" in permissions:
            if self._classify_file_sensitivity(file_path) != FileSensitivity.PUBLIC:
                vulnerabilities.append(FileSystemVulnerability.WORLD_READABLE)

        # 检查全局可写权限
        if "rw-rw-rw-" in permissions or "666" in permissions:
            vulnerabilities.append(FileSystemVulnerability.WORLD_WRITABLE)

        # 检查不安全权限
        if "rwxrwxrwx" in permissions or "777" in permissions:
            vulnerabilities.append(FileSystemVulnerability.INSECURE_PERMISSIONS)

        return vulnerabilities

    def _is_suspicious_location(self, file_path: str) -> bool:
        """检查是否为可疑位置"""
        for location in self.suspicious_locations:
            if file_path.startswith(location):
                return True
        return False

    def _is_malicious_file(self, file_path: str, event: FileSystemEvent) -> bool:
        """检查是否为恶意文件"""
        # 检查扩展名
        ext = Path(file_path).suffix.lower()
        if ext in self.malicious_extensions:
            # 在用户目录中的可执行文件可能可疑
            if "/sdcard/" in file_path or "/data/local/tmp/" in file_path:
                return True

        # 检查隐藏文件
        filename = Path(file_path).name
        if filename.startswith(".") and len(filename) > 1:
            return True

        return False

    def _is_data_leakage_risk(self, file_path: str, event: FileSystemEvent) -> bool:
        """检查数据泄露风险"""
        # 敏感文件写入到外部存储
        if "/sdcard/" in file_path or "/storage/emulated/" in file_path:
            if event.operation in [FileOperation.WRITE, FileOperation.CREATE]:
                sensitivity = self._classify_file_sensitivity(file_path)
                if sensitivity in [FileSensitivity.CONFIDENTIAL, FileSensitivity.TOP_SECRET]:
                    return True

        return False

    def _calculate_file_risk(
        self, vulnerabilities: List[FileSystemVulnerability], sensitivity: FileSensitivity
    ) -> float:
        """计算文件风险评分 (0-10)"""
        score_map = {
            FileSystemVulnerability.INSECURE_PERMISSIONS: 6,
            FileSystemVulnerability.SENSITIVE_DATA_LEAK: 8,
            FileSystemVulnerability.WORLD_READABLE: 7,
            FileSystemVulnerability.WORLD_WRITABLE: 9,
            FileSystemVulnerability.PRIVATE_KEY_EXPOSURE: 10,
            FileSystemVulnerability.DATABASE_EXPOSURE: 8,
            FileSystemVulnerability.CONFIG_EXPOSURE: 6,
            FileSystemVulnerability.LOG_EXPOSURE: 4,
            FileSystemVulnerability.TEMP_FILE_LEAK: 5,
            FileSystemVulnerability.BACKUP_EXPOSURE: 6,
            FileSystemVulnerability.MALICIOUS_FILE: 9,
            FileSystemVulnerability.SUSPICIOUS_LOCATION: 5,
        }

        base_score = sum(score_map.get(vuln, 3) for vuln in vulnerabilities)

        # 根据敏感度调整评分
        sensitivity_multiplier = {
            FileSensitivity.PUBLIC: 1.0,
            FileSensitivity.INTERNAL: 1.2,
            FileSensitivity.CONFIDENTIAL: 1.5,
            FileSensitivity.RESTRICTED: 1.8,
            FileSensitivity.TOP_SECRET: 2.0,
        }

        multiplier = sensitivity_multiplier.get(sensitivity, 1.0)
        return min(base_score * multiplier, 10.0)

    def _generate_file_recommendations(
        self, vulnerabilities: List[FileSystemVulnerability], sensitivity: FileSensitivity
    ) -> List[str]:
        """生成文件安全建议"""
        recommendations = []

        if FileSystemVulnerability.WORLD_READABLE in vulnerabilities:
            recommendations.append("限制文件读取权限，避免全局可读")

        if FileSystemVulnerability.WORLD_WRITABLE in vulnerabilities:
            recommendations.append("限制文件写入权限，避免全局可写")

        if FileSystemVulnerability.SENSITIVE_DATA_LEAK in vulnerabilities:
            recommendations.append("避免将敏感数据写入外部存储")

        if FileSystemVulnerability.MALICIOUS_FILE in vulnerabilities:
            recommendations.append("检查文件来源，确认文件安全性")

        if FileSystemVulnerability.SUSPICIOUS_LOCATION in vulnerabilities:
            recommendations.append("避免在可疑位置创建或访问文件")

        if sensitivity in [FileSensitivity.TOP_SECRET, FileSensitivity.CONFIDENTIAL]:
            recommendations.append("对敏感文件实施额外的访问控制和加密")

        return recommendations

    def _update_access_pattern(self, event: FileSystemEvent) -> None:
        """更新文件访问模式"""
        path = event.file_path

        if path not in self.access_patterns:
            self.access_patterns[path] = FileAccessPattern(file_path=path)

        pattern = self.access_patterns[path]
        pattern.access_count += 1
        pattern.last_access = event.timestamp

        if event.process_id:
            pattern.unique_processes.add(event.process_id)

        if event.operation == FileOperation.READ:
            pattern.read_count += 1
            if event.file_size:
                pattern.total_bytes_read += event.file_size
        elif event.operation == FileOperation.WRITE:
            pattern.write_count += 1
            if event.file_size:
                pattern.total_bytes_written += event.file_size

        # 检查可疑模式
        pattern.is_suspicious = self._is_suspicious_pattern(pattern)

        if pattern.is_suspicious:
            for callback in self.pattern_callbacks:
                try:
                    callback(pattern)
                except Exception as e:
                    logger.error(f"模式回调执行失败: {e}")

    def _is_suspicious_pattern(self, pattern: FileAccessPattern) -> bool:
        """检查是否为可疑访问模式"""
        # 频繁访问
        if pattern.access_count > 100:
            return True

        # 大量数据读取
        if pattern.total_bytes_read > 10 * 1024 * 1024:  # 10MB
            return True

        # 多进程访问同一文件
        if len(pattern.unique_processes) > 5:
            return True

        return False

    def get_filesystem_analysis_report(self) -> Dict[str, Any]:
        """获取文件系统分析报告"""
        total_events = len(self.events)

        if total_events == 0:
            return {"summary": "暂无文件系统活动数据", "total_events": 0}

        # 统计敏感度分布
        sensitivity_counts = defaultdict(int)
        for event in self.events:
            sensitivity_counts[event.sensitivity.value] += 1

        # 计算安全评分
        high_risk_events = sum(1 for event in self.events if event.risk_score >= 7.0)
        security_score = max(0, 100 - (high_risk_events / total_events * 100))

        # 最常访问的文件
        top_files = sorted(
            [(path, pattern.access_count) for path, pattern in self.access_patterns.items()],
            key=lambda x: x[1],
            reverse=True,
        )[:10]

        # 最常见漏洞
        top_vulnerabilities = sorted(
            self.vulnerability_counts.items(), key=lambda x: x[1], reverse=True
        )[:5]

        # 可疑访问模式
        suspicious_patterns = [
            pattern for pattern in self.access_patterns.values() if pattern.is_suspicious
        ]

        return {
            "summary": {
                "total_events": total_events,
                "security_score": round(security_score, 1),
                "risk_level": self._get_risk_level(security_score),
                "high_risk_events": high_risk_events,
                "total_files_accessed": len(self.access_patterns),
                "suspicious_patterns": len(suspicious_patterns),
            },
            "sensitivity_distribution": dict(sensitivity_counts),
            "operation_distribution": dict(self.operation_counts),
            "file_type_distribution": dict(self.file_type_counts),
            "top_accessed_files": dict(top_files),
            "top_vulnerabilities": [
                {"type": vuln.value, "count": count} for vuln, count in top_vulnerabilities
            ],
            "suspicious_patterns": [
                {
                    "file_path": pattern.file_path,
                    "access_count": pattern.access_count,
                    "unique_processes": len(pattern.unique_processes),
                    "total_bytes_read": pattern.total_bytes_read,
                    "total_bytes_written": pattern.total_bytes_written,
                }
                for pattern in suspicious_patterns[:10]
            ],
            "recommendations": self._get_general_filesystem_recommendations(),
        }

    def _get_risk_level(self, security_score: float) -> str:
        """获取风险等级"""
        if security_score >= 80:
            return "低风险"
        if security_score >= 60:
            return "中风险"
        if security_score >= 40:
            return "高风险"
        return "极高风险"

    def _get_general_filesystem_recommendations(self) -> List[str]:
        """获取通用文件系统安全建议"""
        recommendations = [
            "实施最小权限原则，限制文件访问权限",
            "避免将敏感数据存储在外部存储中",
            "对敏感文件实施加密保护",
            "定期审计文件访问模式，检测异常行为",
            "使用安全的文件存储位置",
            "实施文件完整性监控",
            "避免创建全局可读写的文件",
        ]
        return recommendations

    def add_event_callback(self, callback: Callable[[FileSystemEvent], None]) -> None:
        """添加事件回调"""
        self.event_callbacks.append(callback)

    def add_vulnerability_callback(self, callback: Callable[[FileSystemEvent], None]) -> None:
        """添加漏洞回调"""
        self.vulnerability_callbacks.append(callback)

    def add_pattern_callback(self, callback: Callable[[FileAccessPattern], None]) -> None:
        """添加模式回调"""
        self.pattern_callbacks.append(callback)

    def export_filesystem_data(self, file_path: str) -> bool:
        """导出文件系统数据"""
        try:
            data = {
                "metadata": {
                    "export_time": datetime.now().isoformat(),
                    "total_events": len(self.events),
                    "total_patterns": len(self.access_patterns),
                    "config": self.config,
                },
                "events": [
                    {
                        "event_id": event.event_id,
                        "operation": event.operation.value,
                        "file_path": event.file_path,
                        "file_type": event.file_type.value,
                        "timestamp": event.timestamp.isoformat(),
                        "sensitivity": event.sensitivity.value,
                        "vulnerabilities": [v.value for v in event.vulnerabilities],
                        "risk_score": event.risk_score,
                        "metadata": event.metadata,
                    }
                    for event in self.events
                ],
                "access_patterns": [
                    {
                        "file_path": pattern.file_path,
                        "access_count": pattern.access_count,
                        "read_count": pattern.read_count,
                        "write_count": pattern.write_count,
                        "first_access": pattern.first_access.isoformat(),
                        "last_access": pattern.last_access.isoformat(),
                        "total_bytes_read": pattern.total_bytes_read,
                        "total_bytes_written": pattern.total_bytes_written,
                        "unique_processes": list(pattern.unique_processes),
                        "is_suspicious": pattern.is_suspicious,
                        "metadata": pattern.metadata,
                    }
                    for pattern in self.access_patterns.values()
                ],
                "statistics": {
                    "operation_counts": dict(self.operation_counts),
                    "file_type_counts": dict(self.file_type_counts),
                    "vulnerability_counts": {
                        k.value: v for k, v in self.vulnerability_counts.items()
                    },
                },
            }

            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)

            logger.info(f"文件系统数据导出成功: {file_path}")
            return True

        except Exception as e:
            logger.error(f"导出文件系统数据失败: {e}")
            return False
