#!/usr/bin/env python3

"""
APP图谱构建器 v0.3.9

从APK分析结果构建知识图谱实体和关系。

作者: Claude
日期: 2026-02-17
版本: 0.3.9-beta
"""

import logging
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


logger = logging.getLogger("knowledge.graph_builder")


@dataclass
class AppComponentInfo:
    """APP组件信息"""

    name: str
    exported: bool = False
    permission: Optional[str] = None
    intent_filters: List[str] = field(default_factory=list)


@dataclass
class ApkAnalysisData:
    """APK分析数据"""

    package_name: str
    version_name: Optional[str] = None
    version_code: Optional[int] = None
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    file_size: int = 0

    activities: List[AppComponentInfo] = field(default_factory=list)
    services: List[AppComponentInfo] = field(default_factory=list)
    receivers: List[AppComponentInfo] = field(default_factory=list)
    providers: List[AppComponentInfo] = field(default_factory=list)

    permissions: List[str] = field(default_factory=list)
    api_calls: List[Dict[str, str]] = field(default_factory=list)
    crypto_usages: List[Dict[str, str]] = field(default_factory=list)
    network_endpoints: List[Dict[str, str]] = field(default_factory=list)
    file_operations: List[Dict[str, str]] = field(default_factory=list)

    signatures: List[str] = field(default_factory=list)


@dataclass
class SimpleEntity:
    """简化实体"""

    id: str
    type: str
    properties: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SimpleRelationship:
    """简化关系"""

    source_id: str
    target_id: str
    type: str
    properties: Dict[str, Any] = field(default_factory=dict)


class AppGraphBuilder:
    """
    APP图谱构建器

    从APK分析数据构建知识图谱。
    """

    def __init__(self) -> None:
        """初始化构建器"""
        from src.knowledge.ontology.mobile_app_ontology import (
            AppBehaviorRelationshipType,
            MobileAppEntityType,
            get_ontology_manager,
        )

        self.ontology = get_ontology_manager()
        self._entities: List[SimpleEntity] = []
        self._relationships: List[SimpleRelationship] = []
        self._entity_counters: Dict[str, int] = {}
        logger.info("AppGraphBuilder initialized")

    def _generate_entity_id(self, prefix: str) -> str:
        """生成实体ID"""
        count = self._entity_counters.get(prefix, 0) + 1
        self._entity_counters[prefix] = count
        return f"{prefix}:{count}"

    def build_from_analysis(self, analysis_data: ApkAnalysisData) -> "AppGraph":
        """
        从分析数据构建图谱
        """
        self._entities.clear()
        self._relationships.clear()
        self._entity_counters.clear()

        # 1. 创建APP实体
        app_entity = self._create_app_entity(analysis_data)
        self._entities.append(app_entity)
        app_id = app_entity.id

        # 2. 创建组件实体
        self._create_component_entities(app_id, analysis_data)

        # 3. 创建权限实体
        self._create_permission_entities(app_id, analysis_data)

        # 4. 创建API调用实体
        self._create_api_entities(app_id, analysis_data)

        # 5. 创建网络端点实体
        self._create_network_entities(app_id, analysis_data)

        # 6. 创建加密使用实体
        self._create_crypto_entities(app_id, analysis_data)

        logger.info(
            f"Built graph for {analysis_data.package_name}: "
            f"{len(self._entities)} entities, {len(self._relationships)} relationships"
        )

        return AppGraph(
            app_id=analysis_data.package_name,
            entities=self._entities.copy(),
            relationships=self._relationships.copy(),
        )

    def _create_app_entity(self, data: ApkAnalysisData) -> SimpleEntity:
        """创建APP实体"""
        return SimpleEntity(
            id=f"app:{data.package_name}",
            type="mobile_app",
            properties={
                "package_name": data.package_name,
                "version_name": data.version_name,
                "version_code": data.version_code,
                "min_sdk": data.min_sdk,
                "target_sdk": data.target_sdk,
                "file_size": data.file_size,
                "permissions_count": len(data.permissions),
                "signatures": data.signatures,
            },
        )

    def _create_component_entities(self, app_id: str, data: ApkAnalysisData) -> None:
        """创建组件实体"""
        for activity in data.activities:
            activity_id = self._generate_entity_id("activity")
            entity = SimpleEntity(
                id=activity_id,
                type="activity",
                properties={
                    "name": activity.name,
                    "exported": activity.exported,
                    "permission": activity.permission,
                },
            )
            self._entities.append(entity)
            self._relationships.append(
                SimpleRelationship(
                    source_id=app_id,
                    target_id=activity_id,
                    type="app_contains_activity",
                )
            )

        for service in data.services:
            service_id = self._generate_entity_id("service")
            entity = SimpleEntity(
                id=service_id,
                type="service",
                properties={
                    "name": service.name,
                    "exported": service.exported,
                    "permission": service.permission,
                },
            )
            self._entities.append(entity)
            self._relationships.append(
                SimpleRelationship(
                    source_id=app_id,
                    target_id=service_id,
                    type="app_contains_service",
                )
            )

    def _create_permission_entities(self, app_id: str, data: ApkAnalysisData) -> None:
        """创建权限实体"""
        seen_perms = set()
        for perm in data.permissions:
            if perm in seen_perms:
                continue
            seen_perms.add(perm)
            perm_id = f"perm:{perm}"
            entity = SimpleEntity(
                id=perm_id,
                type="permission",
                properties={"name": perm},
            )
            self._entities.append(entity)
            self._relationships.append(
                SimpleRelationship(
                    source_id=app_id,
                    target_id=perm_id,
                    type="app_declares_permission",
                )
            )

    def _create_api_entities(self, app_id: str, data: ApkAnalysisData) -> None:
        """创建API调用实体"""
        seen_apis = set()
        for api in data.api_calls:
            api_key = f"{api.get('class', '')}.{api.get('method', '')}"
            if api_key in seen_apis:
                continue
            seen_apis.add(api_key)
            api_id = self._generate_entity_id("api")
            entity = SimpleEntity(
                id=api_id,
                type="api_call",
                properties={
                    "class_name": api.get("class", ""),
                    "method_name": api.get("method", ""),
                    "category": api.get("category", "general"),
                },
            )
            self._entities.append(entity)
            self._relationships.append(
                SimpleRelationship(
                    source_id=app_id,
                    target_id=api_id,
                    type="exhibits_behavior",
                )
            )

    def _create_network_entities(self, app_id: str, data: ApkAnalysisData) -> None:
        """创建网络端点实体"""
        for net in data.network_endpoints:
            net_id = self._generate_entity_id("net")
            entity = SimpleEntity(
                id=net_id,
                type="network_endpoint",
                properties={
                    "url": net.get("url", ""),
                    "domain": net.get("domain", ""),
                    "ip": net.get("ip", ""),
                    "port": net.get("port", 0),
                },
            )
            self._entities.append(entity)
            self._relationships.append(
                SimpleRelationship(
                    source_id=app_id,
                    target_id=net_id,
                    type="activity_accesses_network",
                )
            )

    def _create_crypto_entities(self, app_id: str, data: ApkAnalysisData) -> None:
        """创建加密使用实体"""
        for crypto in data.crypto_usages:
            crypto_id = self._generate_entity_id("crypto")
            entity = SimpleEntity(
                id=crypto_id,
                type="crypto_usage",
                properties={
                    "algorithm": crypto.get("algorithm", ""),
                    "mode": crypto.get("mode", ""),
                    "purpose": crypto.get("purpose", ""),
                },
            )
            self._entities.append(entity)
            self._relationships.append(
                SimpleRelationship(
                    source_id=app_id,
                    target_id=crypto_id,
                    type="api_calls_crypto",
                )
            )


@dataclass
class AppGraph:
    """APP图谱"""

    app_id: str
    entities: List[SimpleEntity]
    relationships: List[SimpleRelationship]

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "app_id": self.app_id,
            "entities": [
                {"id": e.id, "type": e.type, "properties": e.properties} for e in self.entities
            ],
            "relationships": [
                {"source": r.source_id, "target": r.target_id, "type": r.type}
                for r in self.relationships
            ],
        }


def build_app_graph(analysis_data: ApkAnalysisData) -> AppGraph:
    """构建APP图谱"""
    builder = AppGraphBuilder()
    return builder.build_from_analysis(analysis_data)
