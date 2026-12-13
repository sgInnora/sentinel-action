#!/usr/bin/env python3

"""
权限使用实时监控模块
==================

提供全面的Android权限使用监控和分析功能，包括：
- 动态权限请求监控
- 敏感权限使用分析
- 权限滥用检测
- 隐私数据访问追踪
- 权限提升检测
- 用户交互分析
- 合规性评估
"""

import asyncio
import json
import logging
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


class PermissionType(Enum):
    """权限类型"""

    NORMAL = "normal"  # 普通权限
    DANGEROUS = "dangerous"  # 危险权限
    SIGNATURE = "signature"  # 签名权限
    SYSTEM = "system"  # 系统权限
    UNKNOWN = "unknown"  # 未知权限


class PermissionCategory(Enum):
    """权限类别"""

    LOCATION = "location"  # 位置信息
    CAMERA = "camera"  # 摄像头
    MICROPHONE = "microphone"  # 麦克风
    CONTACTS = "contacts"  # 通讯录
    SMS = "sms"  # 短信
    PHONE = "phone"  # 电话
    STORAGE = "storage"  # 存储
    CALENDAR = "calendar"  # 日历
    SENSORS = "sensors"  # 传感器
    NETWORK = "network"  # 网络
    SYSTEM_SETTINGS = "system_settings"  # 系统设置
    DEVICE_ADMIN = "device_admin"  # 设备管理
    OTHER = "other"  # 其他


class PermissionRisk(Enum):
    """权限风险等级"""

    LOW = "low"  # 低风险
    MEDIUM = "medium"  # 中风险
    HIGH = "high"  # 高风险
    CRITICAL = "critical"  # 关键风险


class PermissionVulnerability(Enum):
    """权限漏洞类型"""

    EXCESSIVE_PERMISSIONS = "excessive_permissions"  # 过度权限
    UNNECESSARY_PERMISSIONS = "unnecessary_permissions"  # 不必要权限
    SENSITIVE_DATA_ACCESS = "sensitive_data_access"  # 敏感数据访问
    PRIVACY_VIOLATION = "privacy_violation"  # 隐私违规
    PERMISSION_ESCALATION = "permission_escalation"  # 权限提升
    BACKGROUND_ACCESS = "background_access"  # 后台访问
    UNDISCLOSED_ACCESS = "undisclosed_access"  # 未披露访问
    MALICIOUS_USAGE = "malicious_usage"  # 恶意使用
    COMPLIANCE_VIOLATION = "compliance_violation"  # 合规违规


@dataclass
class PermissionEvent:
    """权限事件记录"""

    event_id: str
    permission_name: str
    permission_type: PermissionType
    permission_category: PermissionCategory
    operation: str  # request, grant, deny, use, check
    is_granted: Optional[bool] = None
    is_user_initiated: bool = False
    is_background: bool = False
    timestamp: datetime = field(default_factory=datetime.now)
    thread_id: Optional[int] = None
    process_id: Optional[int] = None
    caller_method: Optional[str] = None
    stack_trace: Optional[str] = None
    user_response: Optional[str] = None  # allow, deny, allow_once
    accessed_data: Optional[Dict[str, Any]] = None
    context: Dict[str, Any] = field(default_factory=dict)
    risk_level: PermissionRisk = PermissionRisk.LOW
    vulnerabilities: List[PermissionVulnerability] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PermissionUsagePattern:
    """权限使用模式"""

    permission_name: str
    usage_count: int = 0
    grant_count: int = 0
    deny_count: int = 0
    first_used: datetime = field(default_factory=datetime.now)
    last_used: datetime = field(default_factory=datetime.now)
    background_usage_count: int = 0
    user_initiated_count: int = 0
    data_access_count: int = 0
    unique_methods: Set[str] = field(default_factory=set)
    usage_frequency: float = 0.0
    is_suspicious: bool = False
    risk_indicators: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


class PermissionHookManager:
    """权限Hook管理器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化权限Hook管理器

        Args:
            config: 配置选项
        """
        self.config = config or {}

        # 权限事件记录
        self.events: List[PermissionEvent] = []
        self.usage_patterns: Dict[str, PermissionUsagePattern] = {}

        # 监控统计
        self.operation_counts = defaultdict(int)
        self.category_counts = defaultdict(int)
        self.vulnerability_counts = defaultdict(int)
        self.risk_counts = defaultdict(int)

        # 权限分类映射
        self.permission_mappings = {
            # 位置权限
            "android.permission.ACCESS_FINE_LOCATION": (
                PermissionType.DANGEROUS,
                PermissionCategory.LOCATION,
            ),
            "android.permission.ACCESS_COARSE_LOCATION": (
                PermissionType.DANGEROUS,
                PermissionCategory.LOCATION,
            ),
            "android.permission.ACCESS_BACKGROUND_LOCATION": (
                PermissionType.DANGEROUS,
                PermissionCategory.LOCATION,
            ),
            # 摄像头权限
            "android.permission.CAMERA": (PermissionType.DANGEROUS, PermissionCategory.CAMERA),
            # 麦克风权限
            "android.permission.RECORD_AUDIO": (
                PermissionType.DANGEROUS,
                PermissionCategory.MICROPHONE,
            ),
            # 通讯录权限
            "android.permission.READ_CONTACTS": (
                PermissionType.DANGEROUS,
                PermissionCategory.CONTACTS,
            ),
            "android.permission.WRITE_CONTACTS": (
                PermissionType.DANGEROUS,
                PermissionCategory.CONTACTS,
            ),
            "android.permission.GET_ACCOUNTS": (
                PermissionType.DANGEROUS,
                PermissionCategory.CONTACTS,
            ),
            # 短信权限
            "android.permission.SEND_SMS": (PermissionType.DANGEROUS, PermissionCategory.SMS),
            "android.permission.RECEIVE_SMS": (PermissionType.DANGEROUS, PermissionCategory.SMS),
            "android.permission.READ_SMS": (PermissionType.DANGEROUS, PermissionCategory.SMS),
            # 电话权限
            "android.permission.CALL_PHONE": (PermissionType.DANGEROUS, PermissionCategory.PHONE),
            "android.permission.READ_PHONE_STATE": (
                PermissionType.DANGEROUS,
                PermissionCategory.PHONE,
            ),
            "android.permission.READ_CALL_LOG": (
                PermissionType.DANGEROUS,
                PermissionCategory.PHONE,
            ),
            "android.permission.WRITE_CALL_LOG": (
                PermissionType.DANGEROUS,
                PermissionCategory.PHONE,
            ),
            # 存储权限
            "android.permission.READ_EXTERNAL_STORAGE": (
                PermissionType.DANGEROUS,
                PermissionCategory.STORAGE,
            ),
            "android.permission.WRITE_EXTERNAL_STORAGE": (
                PermissionType.DANGEROUS,
                PermissionCategory.STORAGE,
            ),
            # 日历权限
            "android.permission.READ_CALENDAR": (
                PermissionType.DANGEROUS,
                PermissionCategory.CALENDAR,
            ),
            "android.permission.WRITE_CALENDAR": (
                PermissionType.DANGEROUS,
                PermissionCategory.CALENDAR,
            ),
            # 传感器权限
            "android.permission.BODY_SENSORS": (
                PermissionType.DANGEROUS,
                PermissionCategory.SENSORS,
            ),
            # 网络权限
            "android.permission.INTERNET": (PermissionType.NORMAL, PermissionCategory.NETWORK),
            "android.permission.ACCESS_NETWORK_STATE": (
                PermissionType.NORMAL,
                PermissionCategory.NETWORK,
            ),
            "android.permission.ACCESS_WIFI_STATE": (
                PermissionType.NORMAL,
                PermissionCategory.NETWORK,
            ),
            "android.permission.CHANGE_WIFI_STATE": (
                PermissionType.NORMAL,
                PermissionCategory.NETWORK,
            ),
            # 系统设置权限
            "android.permission.WRITE_SETTINGS": (
                PermissionType.SIGNATURE,
                PermissionCategory.SYSTEM_SETTINGS,
            ),
            "android.permission.SYSTEM_ALERT_WINDOW": (
                PermissionType.SIGNATURE,
                PermissionCategory.SYSTEM_SETTINGS,
            ),
            "android.permission.MODIFY_AUDIO_SETTINGS": (
                PermissionType.NORMAL,
                PermissionCategory.SYSTEM_SETTINGS,
            ),
            # 设备管理权限
            "android.permission.DEVICE_ADMIN": (
                PermissionType.SYSTEM,
                PermissionCategory.DEVICE_ADMIN,
            ),
            "android.permission.BIND_DEVICE_ADMIN": (
                PermissionType.SIGNATURE,
                PermissionCategory.DEVICE_ADMIN,
            ),
        }

        # 风险评估规则
        self.risk_rules = {
            PermissionCategory.LOCATION: PermissionRisk.HIGH,
            PermissionCategory.CAMERA: PermissionRisk.HIGH,
            PermissionCategory.MICROPHONE: PermissionRisk.HIGH,
            PermissionCategory.CONTACTS: PermissionRisk.MEDIUM,
            PermissionCategory.SMS: PermissionRisk.HIGH,
            PermissionCategory.PHONE: PermissionRisk.MEDIUM,
            PermissionCategory.STORAGE: PermissionRisk.MEDIUM,
            PermissionCategory.CALENDAR: PermissionRisk.MEDIUM,
            PermissionCategory.SENSORS: PermissionRisk.MEDIUM,
            PermissionCategory.NETWORK: PermissionRisk.LOW,
            PermissionCategory.SYSTEM_SETTINGS: PermissionRisk.HIGH,
            PermissionCategory.DEVICE_ADMIN: PermissionRisk.CRITICAL,
        }

        # 回调函数
        self.event_callbacks: List[Callable] = []
        self.vulnerability_callbacks: List[Callable] = []
        self.pattern_callbacks: List[Callable] = []

        logger.info("权限Hook管理器初始化完成")

    def generate_permission_hook_script(self) -> str:
        """生成权限监控Hook脚本"""
        script_template = """
// 权限使用实时监控脚本
// 生成时间: {timestamp}

Java.perform(function() {{
    console.log("🔐 权限监控Hook已加载");

    var permissionHookManager = {{
        events: [],
        usagePatterns: {{}},
        sessionId: "{session_id}",

        // 权限映射表
        permissionMappings: {{
            "android.permission.ACCESS_FINE_LOCATION": {{"type": "dangerous", "category": "location"}},
            "android.permission.ACCESS_COARSE_LOCATION": {{"type": "dangerous", "category": "location"}},
            "android.permission.ACCESS_BACKGROUND_LOCATION": {{"type": "dangerous", "category": "location"}},
            "android.permission.CAMERA": {{"type": "dangerous", "category": "camera"}},
            "android.permission.RECORD_AUDIO": {{"type": "dangerous", "category": "microphone"}},
            "android.permission.READ_CONTACTS": {{"type": "dangerous", "category": "contacts"}},
            "android.permission.WRITE_CONTACTS": {{"type": "dangerous", "category": "contacts"}},
            "android.permission.SEND_SMS": {{"type": "dangerous", "category": "sms"}},
            "android.permission.RECEIVE_SMS": {{"type": "dangerous", "category": "sms"}},
            "android.permission.READ_SMS": {{"type": "dangerous", "category": "sms"}},
            "android.permission.CALL_PHONE": {{"type": "dangerous", "category": "phone"}},
            "android.permission.READ_PHONE_STATE": {{"type": "dangerous", "category": "phone"}},
            "android.permission.READ_EXTERNAL_STORAGE": {{"type": "dangerous", "category": "storage"}},
            "android.permission.WRITE_EXTERNAL_STORAGE": {{"type": "dangerous", "category": "storage"}},
            "android.permission.READ_CALENDAR": {{"type": "dangerous", "category": "calendar"}},
            "android.permission.WRITE_CALENDAR": {{"type": "dangerous", "category": "calendar"}},
            "android.permission.BODY_SENSORS": {{"type": "dangerous", "category": "sensors"}},
            "android.permission.INTERNET": {{"type": "normal", "category": "network"}},
            "android.permission.SYSTEM_ALERT_WINDOW": {{"type": "signature", "category": "system_settings"}},
            "android.permission.DEVICE_ADMIN": {{"type": "system", "category": "device_admin"}}
        }},

        // 记录权限事件
        recordEvent: function(eventData) {{
            this.events.push(eventData);

            // 更新使用模式
            this.updateUsagePattern(eventData);

            // 分析安全性
            var analysis = this.analyzePermissionEvent(eventData);
            eventData.risk_level = analysis.risk_level;
            eventData.vulnerabilities = analysis.vulnerabilities;

            // 发送数据
            send({{
                type: "permission_event",
                session_id: this.sessionId,
                event: eventData,
                analysis: analysis,
                timestamp: new Date().toISOString()
            }});
        }},

        // 更新权限使用模式
        updateUsagePattern: function(eventData) {{
            var permission = eventData.permission_name;

            if (!this.usagePatterns[permission]) {{
                this.usagePatterns[permission] = {{
                    permission_name: permission,
                    usage_count: 0,
                    grant_count: 0,
                    deny_count: 0,
                    first_used: new Date().toISOString(),
                    last_used: new Date().toISOString(),
                    background_usage_count: 0,
                    user_initiated_count: 0,
                    data_access_count: 0,
                    unique_methods: new Set(),
                    is_suspicious: false,
                    risk_indicators: []
                }};
            }}

            var pattern = this.usagePatterns[permission];
            pattern.usage_count++;
            pattern.last_used = new Date().toISOString();

            if (eventData.caller_method) {{
                pattern.unique_methods.add(eventData.caller_method);
            }}

            if (eventData.operation === "grant") {{
                pattern.grant_count++;
            }} else if (eventData.operation === "deny") {{
                pattern.deny_count++;
            }}

            if (eventData.is_background) {{
                pattern.background_usage_count++;
            }}

            if (eventData.is_user_initiated) {{
                pattern.user_initiated_count++;
            }}

            if (eventData.accessed_data) {{
                pattern.data_access_count++;
            }}

            // 检查可疑模式
            this.checkSuspiciousPattern(pattern);
        }},

        // 分析权限事件安全性
        analyzePermissionEvent: function(eventData) {{
            var vulnerabilities = [];
            var risk_level = "low";

            var permission = eventData.permission_name;
            var mapping = this.permissionMappings[permission];

            if (!mapping) {{
                mapping = {{"type": "unknown", "category": "other"}};
            }}

            // 基于权限类别评估风险
            if (mapping.category === "location" || mapping.category === "camera" ||
                mapping.category === "microphone" || mapping.category === "sms") {{
                risk_level = "high";
            }} else if (mapping.category === "contacts" || mapping.category === "phone" ||
                      mapping.category === "storage" || mapping.category === "calendar") {{
                risk_level = "medium";
            }} else if (mapping.category === "device_admin") {{
                risk_level = "critical";
            }}

            // 检查后台访问
            if (eventData.is_background && mapping.type === "dangerous") {{
                vulnerabilities.push("background_access");
                if (risk_level === "low") risk_level = "medium";
            }}

            // 检查敏感数据访问
            if (eventData.accessed_data && Object.keys(eventData.accessed_data).length > 0) {{
                vulnerabilities.push("sensitive_data_access");
                if (mapping.category === "location" || mapping.category === "contacts") {{
                    vulnerabilities.push("privacy_violation");
                }}
            }}

            // 检查用户交互
            if (!eventData.is_user_initiated && mapping.type === "dangerous") {{
                vulnerabilities.push("undisclosed_access");
                if (risk_level === "low") risk_level = "medium";
            }}

            return {{
                risk_level: risk_level,
                vulnerabilities: vulnerabilities,
                risk_score: this.calculatePermissionRisk(vulnerabilities, mapping),
                recommendations: this.generatePermissionRecommendations(vulnerabilities, mapping)
            }};
        }},

        // 检查可疑权限使用模式
        checkSuspiciousPattern: function(pattern) {{
            pattern.risk_indicators = [];
            pattern.is_suspicious = false;

            // 过度使用
            if (pattern.usage_count > 50) {{
                pattern.risk_indicators.push("excessive_usage");
                pattern.is_suspicious = true;
            }}

            // 高频后台访问
            if (pattern.background_usage_count > 20) {{
                pattern.risk_indicators.push("frequent_background_access");
                pattern.is_suspicious = true;
            }}

            // 数据访问频繁
            if (pattern.data_access_count > 30) {{
                pattern.risk_indicators.push("frequent_data_access");
                pattern.is_suspicious = true;
            }}

            // 拒绝率高
            if (pattern.deny_count > pattern.grant_count && pattern.deny_count > 5) {{
                pattern.risk_indicators.push("high_denial_rate");
                pattern.is_suspicious = true;
            }}

            // 多方法访问
            if (pattern.unique_methods.size > 10) {{
                pattern.risk_indicators.push("multiple_access_methods");
                pattern.is_suspicious = true;
            }}
        }},

        // 计算权限风险评分
        calculatePermissionRisk: function(vulnerabilities, mapping) {{
            var baseScore = 0;

            var vulnScores = {{
                "excessive_permissions": 5,
                "unnecessary_permissions": 4,
                "sensitive_data_access": 7,
                "privacy_violation": 8,
                "permission_escalation": 9,
                "background_access": 6,
                "undisclosed_access": 7,
                "malicious_usage": 9,
                "compliance_violation": 6
            }};

            for (var i = 0; i < vulnerabilities.length; i++) {{
                baseScore += vulnScores[vulnerabilities[i]] || 3;
            }}

            // 基于权限类型调整
            var typeMultiplier = {{
                "dangerous": 1.5,
                "signature": 1.2,
                "system": 2.0,
                "normal": 1.0
            }};

            return Math.min(baseScore * (typeMultiplier[mapping.type] || 1.0), 10);
        }},

        // 生成权限安全建议
        generatePermissionRecommendations: function(vulnerabilities, mapping) {{
            var recommendations = [];

            if (vulnerabilities.indexOf("background_access") !== -1) {{
                recommendations.push("限制应用后台权限使用");
            }}
            if (vulnerabilities.indexOf("sensitive_data_access") !== -1) {{
                recommendations.push("最小化敏感数据访问，实施数据保护措施");
            }}
            if (vulnerabilities.indexOf("privacy_violation") !== -1) {{
                recommendations.push("遵守隐私法规，明确告知用户数据使用目的");
            }}
            if (vulnerabilities.indexOf("undisclosed_access") !== -1) {{
                recommendations.push("确保权限使用透明化，获得用户明确同意");
            }}

            if (mapping.type === "dangerous") {{
                recommendations.push("对危险权限实施严格的使用控制和审计");
            }}

            return recommendations;
        }},

        // 检查应用是否在前台
        isAppInForeground: function() {{
            try {{
                var ActivityManager = Java.use("android.app.ActivityManager");
                var Context = Java.use("android.content.Context");

                // 这里需要获取应用上下文，简化处理
                return true; // 实际实现中需要检查ActivityManager
            }} catch (e) {{
                return false;
            }}
        }}
    }};

    // =============== 权限检查监控 ===============

    // ContextCompat.checkSelfPermission监控
    try {{
        var ContextCompat = Java.use("androidx.core.content.ContextCompat");

        ContextCompat.checkSelfPermission.implementation = function(context, permission) {{
            var startTime = Date.now();
            var result = this.checkSelfPermission(context, permission);

            var eventData = {{
                event_id: "perm_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                permission_name: permission,
                permission_type: permissionHookManager.permissionMappings[permission] ?
                    permissionHookManager.permissionMappings[permission].type : "unknown",
                permission_category: permissionHookManager.permissionMappings[permission] ?
                    permissionHookManager.permissionMappings[permission].category : "other",
                operation: "check",
                is_granted: result === 0, // PackageManager.PERMISSION_GRANTED = 0
                is_user_initiated: false,
                is_background: !permissionHookManager.isAppInForeground(),
                timestamp: new Date().toISOString(),
                thread_id: Process.getCurrentThreadId(),
                process_id: Process.id,
                caller_method: "ContextCompat.checkSelfPermission",
                context: {{
                    package_name: context.getPackageName(),
                    result_code: result
                }}
            }};

            permissionHookManager.recordEvent(eventData);

            return result;
        }};

    }} catch (e) {{
        console.log("ContextCompat hook失败: " + e.message);
    }}

    // ActivityCompat.requestPermissions监控
    try {{
        var ActivityCompat = Java.use("androidx.core.app.ActivityCompat");

        ActivityCompat.requestPermissions.implementation = function(activity, permissions, requestCode) {{
            var startTime = Date.now();

            for (var i = 0; i < permissions.length; i++) {{
                var permission = permissions[i];

                var eventData = {{
                    event_id: "perm_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                    permission_name: permission,
                    permission_type: permissionHookManager.permissionMappings[permission] ?
                        permissionHookManager.permissionMappings[permission].type : "unknown",
                    permission_category: permissionHookManager.permissionMappings[permission] ?
                        permissionHookManager.permissionMappings[permission].category : "other",
                    operation: "request",
                    is_user_initiated: true,
                    is_background: false,
                    timestamp: new Date().toISOString(),
                    thread_id: Process.getCurrentThreadId(),
                    process_id: Process.id,
                    caller_method: "ActivityCompat.requestPermissions",
                    context: {{
                        activity_name: activity.getClass().getName(),
                        request_code: requestCode,
                        total_permissions: permissions.length
                    }}
                }};

                permissionHookManager.recordEvent(eventData);
            }}

            this.requestPermissions(activity, permissions, requestCode);
        }};

    }} catch (e) {{
        console.log("ActivityCompat hook失败: " + e.message);
    }}

    // =============== 位置权限使用监控 ===============

    // LocationManager监控
    try {{
        var LocationManager = Java.use("android.location.LocationManager");

        LocationManager.requestLocationUpdates.overload(
            "java.lang.String", "long", "float", "android.location.LocationListener"
        ).implementation = function(provider, minTime, minDistance, listener) {{
            var startTime = Date.now();

            var eventData = {{
                event_id: "perm_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                permission_name: "android.permission.ACCESS_FINE_LOCATION",
                permission_type: "dangerous",
                permission_category: "location",
                operation: "use",
                is_granted: true,
                is_user_initiated: false,
                is_background: !permissionHookManager.isAppInForeground(),
                timestamp: new Date().toISOString(),
                thread_id: Process.getCurrentThreadId(),
                process_id: Process.id,
                caller_method: "LocationManager.requestLocationUpdates",
                accessed_data: {{
                    provider: provider,
                    min_time: minTime,
                    min_distance: minDistance
                }},
                context: {{
                    location_provider: provider,
                    update_frequency: minTime
                }}
            }};

            permissionHookManager.recordEvent(eventData);

            this.requestLocationUpdates(provider, minTime, minDistance, listener);
        }};

    }} catch (e) {{
        console.log("LocationManager hook失败: " + e.message);
    }}

    // =============== 摄像头权限使用监控 ===============

    // Camera.open监控
    try {{
        var Camera = Java.use("android.hardware.Camera");

        Camera.open.overload().implementation = function() {{
            var startTime = Date.now();

            var eventData = {{
                event_id: "perm_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                permission_name: "android.permission.CAMERA",
                permission_type: "dangerous",
                permission_category: "camera",
                operation: "use",
                is_granted: true,
                is_user_initiated: false,
                is_background: !permissionHookManager.isAppInForeground(),
                timestamp: new Date().toISOString(),
                thread_id: Process.getCurrentThreadId(),
                process_id: Process.id,
                caller_method: "Camera.open",
                accessed_data: {{
                    camera_id: "default"
                }}
            }};

            permissionHookManager.recordEvent(eventData);

            return this.open();
        }};

        Camera.open.overload("int").implementation = function(cameraId) {{
            var startTime = Date.now();

            var eventData = {{
                event_id: "perm_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                permission_name: "android.permission.CAMERA",
                permission_type: "dangerous",
                permission_category: "camera",
                operation: "use",
                is_granted: true,
                is_user_initiated: false,
                is_background: !permissionHookManager.isAppInForeground(),
                timestamp: new Date().toISOString(),
                thread_id: Process.getCurrentThreadId(),
                process_id: Process.id,
                caller_method: "Camera.open",
                accessed_data: {{
                    camera_id: cameraId
                }}
            }};

            permissionHookManager.recordEvent(eventData);

            return this.open(cameraId);
        }};

    }} catch (e) {{
        console.log("Camera hook失败: " + e.message);
    }}

    // =============== 通讯录权限使用监控 ===============

    // ContactsContract监控
    try {{
        var ContentResolver = Java.use("android.content.ContentResolver");

        ContentResolver.query.overload(
            "android.net.Uri", "[Ljava.lang.String;", "java.lang.String", "[Ljava.lang.String;", "java.lang.String"
        ).implementation = function(uri, projection, selection, selectionArgs, sortOrder) {{
            var startTime = Date.now();
            var uriString = uri.toString();

            // 检查是否为通讯录查询
            if (uriString.indexOf("content://com.android.contacts") !== -1) {{
                var eventData = {{
                    event_id: "perm_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                    permission_name: "android.permission.READ_CONTACTS",
                    permission_type: "dangerous",
                    permission_category: "contacts",
                    operation: "use",
                    is_granted: true,
                    is_user_initiated: false,
                    is_background: !permissionHookManager.isAppInForeground(),
                    timestamp: new Date().toISOString(),
                    thread_id: Process.getCurrentThreadId(),
                    process_id: Process.id,
                    caller_method: "ContentResolver.query",
                    accessed_data: {{
                        uri: uriString,
                        query_type: "contacts"
                    }}
                }};

                permissionHookManager.recordEvent(eventData);
            }}

            return this.query(uri, projection, selection, selectionArgs, sortOrder);
        }};

    }} catch (e) {{
        console.log("ContentResolver hook失败: " + e.message);
    }}

    // =============== 短信权限使用监控 ===============

    // SmsManager监控
    try {{
        var SmsManager = Java.use("android.telephony.SmsManager");

        SmsManager.sendTextMessage.implementation = function(destinationAddress, scAddress, text, sentIntent, deliveryIntent) {{
            var startTime = Date.now();

            var eventData = {{
                event_id: "perm_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                permission_name: "android.permission.SEND_SMS",
                permission_type: "dangerous",
                permission_category: "sms",
                operation: "use",
                is_granted: true,
                is_user_initiated: false,
                is_background: !permissionHookManager.isAppInForeground(),
                timestamp: new Date().toISOString(),
                thread_id: Process.getCurrentThreadId(),
                process_id: Process.id,
                caller_method: "SmsManager.sendTextMessage",
                accessed_data: {{
                    destination: destinationAddress,
                    message_length: text ? text.length : 0
                }}
            }};

            permissionHookManager.recordEvent(eventData);

            this.sendTextMessage(destinationAddress, scAddress, text, sentIntent, deliveryIntent);
        }};

    }} catch (e) {{
        console.log("SmsManager hook失败: " + e.message);
    }}

    // =============== 电话权限使用监控 ===============

    // TelephonyManager监控
    try {{
        var TelephonyManager = Java.use("android.telephony.TelephonyManager");

        TelephonyManager.getDeviceId.implementation = function() {{
            var startTime = Date.now();

            var eventData = {{
                event_id: "perm_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                permission_name: "android.permission.READ_PHONE_STATE",
                permission_type: "dangerous",
                permission_category: "phone",
                operation: "use",
                is_granted: true,
                is_user_initiated: false,
                is_background: !permissionHookManager.isAppInForeground(),
                timestamp: new Date().toISOString(),
                thread_id: Process.getCurrentThreadId(),
                process_id: Process.id,
                caller_method: "TelephonyManager.getDeviceId",
                accessed_data: {{
                    data_type: "device_id"
                }}
            }};

            permissionHookManager.recordEvent(eventData);

            return this.getDeviceId();
        }};

        TelephonyManager.getPhoneNumber.implementation = function() {{
            var startTime = Date.now();

            var eventData = {{
                event_id: "perm_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                permission_name: "android.permission.READ_PHONE_STATE",
                permission_type: "dangerous",
                permission_category: "phone",
                operation: "use",
                is_granted: true,
                is_user_initiated: false,
                is_background: !permissionHookManager.isAppInForeground(),
                timestamp: new Date().toISOString(),
                thread_id: Process.getCurrentThreadId(),
                process_id: Process.id,
                caller_method: "TelephonyManager.getPhoneNumber",
                accessed_data: {{
                    data_type: "phone_number"
                }}
            }};

            permissionHookManager.recordEvent(eventData);

            return this.getPhoneNumber();
        }};

    }} catch (e) {{
        console.log("TelephonyManager hook失败: " + e.message);
    }}

    console.log("🔐 权限监控Hook设置完成");
}});
        """

        return script_template.format(
            timestamp=datetime.now().isoformat(),
            session_id=f"permission_session_{int(time.time())}",
        )

    def analyze_permission_event(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        """分析权限事件的安全性"""
        event = PermissionEvent(**event_data["event"])

        # 获取权限分类信息
        perm_type, perm_category = self.permission_mappings.get(
            event.permission_name, (PermissionType.UNKNOWN, PermissionCategory.OTHER)
        )
        event.permission_type = perm_type
        event.permission_category = perm_category

        # 评估风险等级
        event.risk_level = self.risk_rules.get(perm_category, PermissionRisk.LOW)

        # 分析漏洞
        vulnerabilities = []

        # 检查后台访问
        if event.is_background and perm_type == PermissionType.DANGEROUS:
            vulnerabilities.append(PermissionVulnerability.BACKGROUND_ACCESS)

        # 检查敏感数据访问
        if event.accessed_data and perm_category in [
            PermissionCategory.LOCATION,
            PermissionCategory.CONTACTS,
            PermissionCategory.SMS,
            PermissionCategory.PHONE,
        ]:
            vulnerabilities.append(PermissionVulnerability.SENSITIVE_DATA_ACCESS)
            if perm_category in [PermissionCategory.LOCATION, PermissionCategory.CONTACTS]:
                vulnerabilities.append(PermissionVulnerability.PRIVACY_VIOLATION)

        # 检查用户交互
        if not event.is_user_initiated and perm_type == PermissionType.DANGEROUS:
            vulnerabilities.append(PermissionVulnerability.UNDISCLOSED_ACCESS)

        event.vulnerabilities = vulnerabilities

        # 记录事件
        self.events.append(event)
        self.operation_counts[event.operation] += 1
        self.category_counts[event.permission_category.value] += 1
        self.risk_counts[event.risk_level.value] += 1

        # 统计漏洞
        for vuln in event.vulnerabilities:
            self.vulnerability_counts[vuln] += 1

        # 更新使用模式
        self._update_usage_pattern(event)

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
            "risk_level": event.risk_level.value,
            "vulnerabilities": [v.value for v in event.vulnerabilities],
            "risk_score": self._calculate_permission_risk(event),
            "recommendations": self._generate_permission_recommendations(event),
        }

    def _update_usage_pattern(self, event: PermissionEvent) -> None:
        """更新权限使用模式"""
        permission = event.permission_name

        if permission not in self.usage_patterns:
            self.usage_patterns[permission] = PermissionUsagePattern(permission_name=permission)

        pattern = self.usage_patterns[permission]
        pattern.usage_count += 1
        pattern.last_used = event.timestamp

        if event.caller_method:
            pattern.unique_methods.add(event.caller_method)

        if event.operation == "grant":
            pattern.grant_count += 1
        elif event.operation == "deny":
            pattern.deny_count += 1

        if event.is_background:
            pattern.background_usage_count += 1

        if event.is_user_initiated:
            pattern.user_initiated_count += 1

        if event.accessed_data:
            pattern.data_access_count += 1

        # 检查可疑模式
        pattern.is_suspicious = self._check_suspicious_pattern(pattern)

        if pattern.is_suspicious:
            for callback in self.pattern_callbacks:
                try:
                    callback(pattern)
                except Exception as e:
                    logger.error(f"模式回调执行失败: {e}")

    def _check_suspicious_pattern(self, pattern: PermissionUsagePattern) -> bool:
        """检查是否为可疑权限使用模式"""
        risk_indicators = []

        # 过度使用
        if pattern.usage_count > 50:
            risk_indicators.append("excessive_usage")

        # 高频后台访问
        if pattern.background_usage_count > 20:
            risk_indicators.append("frequent_background_access")

        # 数据访问频繁
        if pattern.data_access_count > 30:
            risk_indicators.append("frequent_data_access")

        # 拒绝率高
        if pattern.deny_count > pattern.grant_count and pattern.deny_count > 5:
            risk_indicators.append("high_denial_rate")

        # 多方法访问
        if len(pattern.unique_methods) > 10:
            risk_indicators.append("multiple_access_methods")

        pattern.risk_indicators = risk_indicators
        return len(risk_indicators) > 0

    def _calculate_permission_risk(self, event: PermissionEvent) -> float:
        """计算权限风险评分 (0-10)"""
        score_map = {
            PermissionVulnerability.EXCESSIVE_PERMISSIONS: 5,
            PermissionVulnerability.UNNECESSARY_PERMISSIONS: 4,
            PermissionVulnerability.SENSITIVE_DATA_ACCESS: 7,
            PermissionVulnerability.PRIVACY_VIOLATION: 8,
            PermissionVulnerability.PERMISSION_ESCALATION: 9,
            PermissionVulnerability.BACKGROUND_ACCESS: 6,
            PermissionVulnerability.UNDISCLOSED_ACCESS: 7,
            PermissionVulnerability.MALICIOUS_USAGE: 9,
            PermissionVulnerability.COMPLIANCE_VIOLATION: 6,
        }

        base_score = sum(score_map.get(vuln, 3) for vuln in event.vulnerabilities)

        # 基于权限类型调整
        type_multiplier = {
            PermissionType.DANGEROUS: 1.5,
            PermissionType.SIGNATURE: 1.2,
            PermissionType.SYSTEM: 2.0,
            PermissionType.NORMAL: 1.0,
        }

        multiplier = type_multiplier.get(event.permission_type, 1.0)
        return min(base_score * multiplier, 10.0)

    def _generate_permission_recommendations(self, event: PermissionEvent) -> List[str]:
        """生成权限安全建议"""
        recommendations = []

        if PermissionVulnerability.BACKGROUND_ACCESS in event.vulnerabilities:
            recommendations.append("限制应用后台权限使用")

        if PermissionVulnerability.SENSITIVE_DATA_ACCESS in event.vulnerabilities:
            recommendations.append("最小化敏感数据访问，实施数据保护措施")

        if PermissionVulnerability.PRIVACY_VIOLATION in event.vulnerabilities:
            recommendations.append("遵守隐私法规，明确告知用户数据使用目的")

        if PermissionVulnerability.UNDISCLOSED_ACCESS in event.vulnerabilities:
            recommendations.append("确保权限使用透明化，获得用户明确同意")

        if event.permission_type == PermissionType.DANGEROUS:
            recommendations.append("对危险权限实施严格的使用控制和审计")

        return recommendations

    def get_permission_analysis_report(self) -> Dict[str, Any]:
        """获取权限分析报告"""
        total_events = len(self.events)

        if total_events == 0:
            return {"summary": "暂无权限使用数据", "total_events": 0}

        # 统计风险分布
        risk_distribution = dict(self.risk_counts)

        # 计算安全评分
        high_risk_events = self.risk_counts["high"] + self.risk_counts["critical"]
        security_score = max(0, 100 - (high_risk_events / total_events * 100))

        # 最常使用的权限
        permission_usage = defaultdict(int)
        for event in self.events:
            permission_usage[event.permission_name] += 1

        top_permissions = sorted(permission_usage.items(), key=lambda x: x[1], reverse=True)[:10]

        # 最常见漏洞
        top_vulnerabilities = sorted(
            self.vulnerability_counts.items(), key=lambda x: x[1], reverse=True
        )[:5]

        # 可疑使用模式
        suspicious_patterns = [
            pattern for pattern in self.usage_patterns.values() if pattern.is_suspicious
        ]

        # 危险权限统计
        dangerous_permissions = [
            event for event in self.events if event.permission_type == PermissionType.DANGEROUS
        ]

        return {
            "summary": {
                "total_events": total_events,
                "security_score": round(security_score, 1),
                "risk_level": self._get_risk_level(security_score),
                "dangerous_permission_events": len(dangerous_permissions),
                "unique_permissions": len(self.usage_patterns),
                "suspicious_patterns": len(suspicious_patterns),
                "background_access_events": sum(1 for event in self.events if event.is_background),
            },
            "risk_distribution": risk_distribution,
            "category_distribution": dict(self.category_counts),
            "operation_distribution": dict(self.operation_counts),
            "top_permissions": dict(top_permissions),
            "top_vulnerabilities": [
                {"type": vuln.value, "count": count} for vuln, count in top_vulnerabilities
            ],
            "suspicious_patterns": [
                {
                    "permission_name": pattern.permission_name,
                    "usage_count": pattern.usage_count,
                    "background_usage": pattern.background_usage_count,
                    "data_access_count": pattern.data_access_count,
                    "risk_indicators": pattern.risk_indicators,
                }
                for pattern in suspicious_patterns[:10]
            ],
            "compliance_summary": {
                "privacy_violations": self.vulnerability_counts.get(
                    PermissionVulnerability.PRIVACY_VIOLATION, 0
                ),
                "undisclosed_access": self.vulnerability_counts.get(
                    PermissionVulnerability.UNDISCLOSED_ACCESS, 0
                ),
                "background_access": self.vulnerability_counts.get(
                    PermissionVulnerability.BACKGROUND_ACCESS, 0
                ),
            },
            "recommendations": self._get_general_permission_recommendations(),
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

    def _get_general_permission_recommendations(self) -> List[str]:
        """获取通用权限安全建议"""
        recommendations = [
            "实施最小权限原则，只请求必要的权限",
            "确保权限使用透明化，明确告知用户使用目的",
            "限制后台权限使用，保护用户隐私",
            "定期审计权限使用情况，检测异常行为",
            "遵守相关法规要求（GDPR、CCPA等）",
            "实施权限使用监控和日志记录",
            "对敏感权限实施额外的安全控制",
        ]
        return recommendations

    def add_event_callback(self, callback: Callable[[PermissionEvent], None]) -> None:
        """添加事件回调"""
        self.event_callbacks.append(callback)

    def add_vulnerability_callback(self, callback: Callable[[PermissionEvent], None]) -> None:
        """添加漏洞回调"""
        self.vulnerability_callbacks.append(callback)

    def add_pattern_callback(self, callback: Callable[[PermissionUsagePattern], None]) -> None:
        """添加模式回调"""
        self.pattern_callbacks.append(callback)

    def export_permission_data(self, file_path: str) -> bool:
        """导出权限数据"""
        try:
            data = {
                "metadata": {
                    "export_time": datetime.now().isoformat(),
                    "total_events": len(self.events),
                    "total_patterns": len(self.usage_patterns),
                    "config": self.config,
                },
                "events": [
                    {
                        "event_id": event.event_id,
                        "permission_name": event.permission_name,
                        "permission_type": event.permission_type.value,
                        "permission_category": event.permission_category.value,
                        "operation": event.operation,
                        "is_granted": event.is_granted,
                        "is_background": event.is_background,
                        "timestamp": event.timestamp.isoformat(),
                        "risk_level": event.risk_level.value,
                        "vulnerabilities": [v.value for v in event.vulnerabilities],
                        "accessed_data": event.accessed_data,
                        "metadata": event.metadata,
                    }
                    for event in self.events
                ],
                "usage_patterns": [
                    {
                        "permission_name": pattern.permission_name,
                        "usage_count": pattern.usage_count,
                        "grant_count": pattern.grant_count,
                        "deny_count": pattern.deny_count,
                        "first_used": pattern.first_used.isoformat(),
                        "last_used": pattern.last_used.isoformat(),
                        "background_usage_count": pattern.background_usage_count,
                        "data_access_count": pattern.data_access_count,
                        "unique_methods": list(pattern.unique_methods),
                        "is_suspicious": pattern.is_suspicious,
                        "risk_indicators": pattern.risk_indicators,
                        "metadata": pattern.metadata,
                    }
                    for pattern in self.usage_patterns.values()
                ],
                "statistics": {
                    "operation_counts": dict(self.operation_counts),
                    "category_counts": dict(self.category_counts),
                    "risk_counts": dict(self.risk_counts),
                    "vulnerability_counts": {
                        k.value: v for k, v in self.vulnerability_counts.items()
                    },
                },
            }

            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)

            logger.info(f"权限数据导出成功: {file_path}")
            return True

        except Exception as e:
            logger.error(f"导出权限数据失败: {e}")
            return False
