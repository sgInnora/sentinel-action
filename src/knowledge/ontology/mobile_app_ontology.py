#!/usr/bin/env python3

"""
移动应用本体定义 v0.3.9

定义APP行为图谱的实体类型、关系类型和属性模板。

作者: Claude
日期: 2026-02-17
版本: 0.3.9-beta
"""

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger("ontology.mobile_app")


class MobileAppEntityType(Enum):
    """移动应用实体类型"""

    # 核心实体
    MOBILE_APP = "mobile_app"
    ACTIVITY = "activity"
    SERVICE = "service"
    BROADCAST_RECEIVER = "broadcast_receiver"
    CONTENT_PROVIDER = "content_provider"

    # 权限与能力
    PERMISSION = "permission"
    PERMISSION_GROUP = "permission_group"

    # 行为实体
    API_CALL = "api_call"
    NATIVE_METHOD = "native_method"
    CRYPTO_USAGE = "crypto_usage"
    NETWORK_ENDPOINT = "network_endpoint"
    FILE_OPERATION = "file_operation"
    SHARED_PREF = "shared_pref"
    DYNAMIC_LOAD = "dynamic_load"
    WEBVIEW = "webview"

    # 运行时实体
    FRIDA_HOOK = "frida_hook"
    INTENT_ACTION = "intent_action"
    SIGNATURE = "signature"


class AppBehaviorRelationshipType(Enum):
    """应用行为关系类型"""

    # 组成关系
    APP_CONTAINS_ACTIVITY = "app_contains_activity"
    APP_CONTAINS_SERVICE = "app_contains_service"
    APP_CONTAINS_RECEIVER = "app_contains_receiver"
    APP_CONTAINS_PROVIDER = "app_contains_provider"

    # 权限关系
    APP_DECLARES_PERMISSION = "app_declares_permission"
    ACTIVITY_USES_PERMISSION = "activity_uses_permission"
    SERVICE_USES_PERMISSION = "service_uses_permission"

    # 数据流关系
    ACTIVITY_ACCESSES_NETWORK = "activity_accesses_network"
    ACTIVITY_READS_FILE = "activity_reads_file"
    ACTIVITY_WRITES_FILE = "activity_writes_file"
    ACTIVITY_ACCESSES_DB = "activity_accesses_db"
    API_CALLS_CRYPTO = "api_calls_crypto"
    API_ACCESSES_PERMISSION = "api_accesses_permission"

    # 组件通信
    ACTIVITY_STARTS_SERVICE = "activity_starts_service"
    ACTIVITY_SENDS_BROADCAST = "activity_sends_broadcast"
    ACTIVITY_STARTS_ACTIVITY = "activity_starts_activity"

    # 行为模式
    USES_FRIDA_HOOK = "uses_frida_hook"
    LOADS_DYNAMIC_CODE = "loads_dynamic_code"
    CONTAINS_WEBVIEW = "contains_webview"
    SENDS_INTENT = "sends_intent"

    # 风险关联
    HAS_VULNERABILITY = "has_vulnerability"
    EXHIBITS_BEHAVIOR = "exhibits_behavior"
    SHARES_SIGNATURE = "shares_signature"


@dataclass
class EntityPropertyTemplate:
    """实体属性模板"""

    name: str
    type: str
    description: str
    required: bool = False
    default: Any = None


# 实体属性定义
ENTITY_PROPERTIES = {
    MobileAppEntityType.MOBILE_APP: [
        EntityPropertyTemplate("package_name", "str", "包名", True),
        EntityPropertyTemplate("version_name", "str", "版本名"),
        EntityPropertyTemplate("version_code", "int", "版本号"),
        EntityPropertyTemplate("min_sdk", "int", "最低SDK版本"),
        EntityPropertyTemplate("target_sdk", "int", "目标SDK版本"),
        EntityPropertyTemplate("file_size", "int", "文件大小(字节)"),
        EntityPropertyTemplate("signatures", "list", "签名信息"),
        EntityPropertyTemplate("permissions_count", "int", "权限数量"),
    ],
    MobileAppEntityType.ACTIVITY: [
        EntityPropertyTemplate("name", "str", "Activity名称", True),
        EntityPropertyTemplate("exported", "bool", "是否导出"),
        EntityPropertyTemplate("permission", "str", "访问权限"),
        EntityPropertyTemplate("launch_mode", "str", "启动模式"),
    ],
    MobileAppEntityType.SERVICE: [
        EntityPropertyTemplate("name", "str", "Service名称", True),
        EntityPropertyTemplate("exported", "bool", "是否导出"),
        EntityPropertyTemplate("permission", "str", "访问权限"),
        EntityPropertyTemplate("foreground", "bool", "前台服务"),
    ],
    MobileAppEntityType.BROADCAST_RECEIVER: [
        EntityPropertyTemplate("name", "str", "Receiver名称", True),
        EntityPropertyTemplate("exported", "bool", "是否导出"),
        EntityPropertyTemplate("permission", "str", "访问权限"),
    ],
    MobileAppEntityType.PERMISSION: [
        EntityPropertyTemplate("name", "str", "权限名称", True),
        EntityPropertyTemplate("protection", "str", "保护级别"),
        EntityPropertyTemplate("description", "str", "权限描述"),
    ],
    MobileAppEntityType.API_CALL: [
        EntityPropertyTemplate("class_name", "str", "类名", True),
        EntityPropertyTemplate("method_name", "str", "方法名", True),
        EntityPropertyTemplate("signature", "str", "方法签名"),
        EntityPropertyTemplate("category", "str", "API类别"),
    ],
    MobileAppEntityType.CRYPTO_USAGE: [
        EntityPropertyTemplate("algorithm", "str", "算法", True),
        EntityPropertyTemplate("mode", "str", "加密模式"),
        EntityPropertyTemplate("purpose", "str", "用途"),
    ],
    MobileAppEntityType.NETWORK_ENDPOINT: [
        EntityPropertyTemplate("url", "str", "URL", True),
        EntityPropertyTemplate("domain", "str", "域名"),
        EntityPropertyTemplate("ip", "str", "IP地址"),
        EntityPropertyTemplate("port", "int", "端口"),
        EntityPropertyTemplate("protocol", "str", "协议"),
    ],
}


class MobileAppOntologyManager:
    """
    移动应用本体管理器

    提供实体类型、关系类型的注册和查询功能。
    """

    def __init__(self) -> None:
        """初始化本体管理器"""
        self._entity_types = {e.value: e for e in MobileAppEntityType}
        self._relationship_types = {r.value: r for r in AppBehaviorRelationshipType}
        logger.info("MobileAppOntologyManager initialized")

    def get_entity_type(self, type_value: str) -> Optional[MobileAppEntityType]:
        """获取实体类型"""
        return self._entity_types.get(type_value)

    def get_relationship_type(self, type_value: str) -> Optional[AppBehaviorRelationshipType]:
        """获取关系类型"""
        return self._relationship_types.get(type_value)

    def get_entity_properties(
        self, entity_type: MobileAppEntityType
    ) -> List[EntityPropertyTemplate]:
        """获取实体属性模板"""
        return ENTITY_PROPERTIES.get(entity_type, [])

    def get_valid_relationships(
        self, source_type: MobileAppEntityType
    ) -> Dict[str, List[MobileAppEntityType]]:
        """获取有效的源实体关系"""
        valid_rels = {
            MobileAppEntityType.MOBILE_APP: [
                AppBehaviorRelationshipType.APP_CONTAINS_ACTIVITY,
                AppBehaviorRelationshipType.APP_CONTAINS_SERVICE,
                AppBehaviorRelationshipType.APP_DECLARES_PERMISSION,
            ],
            MobileAppEntityType.ACTIVITY: [
                AppBehaviorRelationshipType.ACTIVITY_ACCESSES_NETWORK,
                AppBehaviorRelationshipType.ACTIVITY_USES_PERMISSION,
                AppBehaviorRelationshipType.ACTIVITY_STARTS_SERVICE,
            ],
        }
        return valid_rels.get(source_type, [])

    def export_ontology(self) -> Dict[str, Any]:
        """导出本体定义"""
        return {
            "entity_types": {
                e.value: {
                    "name": e.name,
                    "description": self._get_entity_description(e),
                }
                for e in MobileAppEntityType
            },
            "relationship_types": {
                r.value: {
                    "name": r.name,
                    "description": self._get_relationship_description(r),
                }
                for r in AppBehaviorRelationshipType
            },
        }

    def _get_entity_description(self, entity_type: MobileAppEntityType) -> str:
        """获取实体描述"""
        descriptions = {
            MobileAppEntityType.MOBILE_APP: "移动应用",
            MobileAppEntityType.ACTIVITY: "Activity组件",
            MobileAppEntityType.SERVICE: "Service组件",
            MobileAppEntityType.BROADCAST_RECEIVER: "广播接收器",
            MobileAppEntityType.PERMISSION: "权限",
            MobileAppEntityType.API_CALL: "API调用",
            MobileAppEntityType.CRYPTO_USAGE: "加密使用",
            MobileAppEntityType.NETWORK_ENDPOINT: "网络端点",
        }
        return descriptions.get(entity_type, "")

    def _get_relationship_description(self, rel_type: AppBehaviorRelationshipType) -> str:
        """获取关系描述"""
        descriptions = {
            AppBehaviorRelationshipType.APP_CONTAINS_ACTIVITY: "应用包含Activity",
            AppBehaviorRelationshipType.APP_DECLARES_PERMISSION: "应用声明权限",
            AppBehaviorRelationshipType.ACTIVITY_ACCESSES_NETWORK: "Activity访问网络",
            AppBehaviorRelationshipType.API_CALLS_CRYPTO: "API调用加密",
        }
        return descriptions.get(rel_type, "")


# 全局本体管理器实例
_ontology_manager: Optional[MobileAppOntologyManager] = None


def get_ontology_manager() -> MobileAppOntologyManager:
    """获取本体管理器单例"""
    global _ontology_manager
    if _ontology_manager is None:
        _ontology_manager = MobileAppOntologyManager()
    return _ontology_manager
