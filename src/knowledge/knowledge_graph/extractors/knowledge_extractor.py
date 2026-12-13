"""
知识提取模块
从分析结果、安全报告和公开数据源中提取实体和关系。
"""

import datetime
import json
import logging
import os
import re
import uuid
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ...ontology.security_ontology import (
    SecurityEntityType,
    SecurityOntologyManager,
    SecurityRelationshipType,
)
from ..entity_model import Entity, EntityType, Relationship, RelationshipType


logger = logging.getLogger(__name__)


class KnowledgeExtractor(ABC):
    """知识提取抽象基类"""

    def __init__(self, ontology_manager: SecurityOntologyManager = None) -> None:
        """
        初始化知识提取器

        Args:
            ontology_manager: 安全本体管理器
        """
        self.ontology_manager = ontology_manager or SecurityOntologyManager()

    @abstractmethod
    def extract_entities(self, source_data: Any) -> List[Entity]:
        """
        提取实体

        Args:
            source_data: 源数据

        Returns:
            实体列表
        """
        pass

    @abstractmethod
    def extract_relationships(self, source_data: Any, entities: List[Entity]) -> List[Relationship]:
        """
        提取关系

        Args:
            source_data: 源数据
            entities: 已提取的实体列表

        Returns:
            关系列表
        """
        pass

    def extract_knowledge(self, source_data: Any) -> Tuple[List[Entity], List[Relationship]]:
        """
        提取知识

        Args:
            source_data: 源数据

        Returns:
            实体列表和关系列表
        """
        entities = self.extract_entities(source_data)
        relationships = self.extract_relationships(source_data, entities)

        return entities, relationships

    def _create_entity(
        self,
        name: str,
        entity_type: Union[SecurityEntityType, str],
        properties: Dict[str, Any] = None,
    ) -> Entity:
        """
        创建实体

        Args:
            name: 实体名称
            entity_type: 实体类型
            properties: 实体属性

        Returns:
            实体对象
        """
        # 确保实体类型是SecurityEntityType
        if isinstance(entity_type, str):
            entity_type = SecurityEntityType(entity_type)

        # 获取基础实体类型
        base_type = SecurityEntityType.to_entity_type(entity_type)

        # 创建实体
        entity = Entity(
            id=str(uuid.uuid4()), name=name, entity_type=base_type, properties=properties or {}
        )

        # 添加安全实体类型属性
        entity.properties["security_entity_type"] = entity_type.value

        return entity

    def _create_relationship(
        self,
        source_entity: Entity,
        target_entity: Entity,
        relationship_type: Union[SecurityRelationshipType, str],
        properties: Dict[str, Any] = None,
    ) -> Relationship:
        """
        创建关系

        Args:
            source_entity: 源实体
            target_entity: 目标实体
            relationship_type: 关系类型
            properties: 关系属性

        Returns:
            关系对象
        """
        # 确保关系类型是SecurityRelationshipType
        if isinstance(relationship_type, str):
            relationship_type = SecurityRelationshipType(relationship_type)

        # 获取基础关系类型
        base_type = SecurityRelationshipType.to_relationship_type(relationship_type)

        # 创建关系
        relationship = Relationship(
            id=str(uuid.uuid4()),
            source_id=source_entity.id,
            target_id=target_entity.id,
            relationship_type=base_type,
            properties=properties or {},
        )

        # 添加安全关系类型属性
        relationship.properties["security_relationship_type"] = relationship_type.value

        return relationship

    def _find_entity_by_name(self, entities: List[Entity], name: str) -> Optional[Entity]:
        """
        按名称查找实体

        Args:
            entities: 实体列表
            name: 实体名称

        Returns:
            实体对象或None
        """
        for entity in entities:
            if entity.name.lower() == name.lower():
                return entity
        return None

    def _find_entity_by_property(
        self, entities: List[Entity], prop_key: str, prop_value: Any
    ) -> Optional[Entity]:
        """
        按属性查找实体

        Args:
            entities: 实体列表
            prop_key: 属性键
            prop_value: 属性值

        Returns:
            实体对象或None
        """
        for entity in entities:
            if prop_key in entity.properties and entity.properties[prop_key] == prop_value:
                return entity
        return None


class BinaryAnalysisExtractor(KnowledgeExtractor):
    """二进制分析结果知识提取器"""

    def __init__(self, ontology_manager: SecurityOntologyManager = None) -> None:
        """初始化二进制分析结果知识提取器"""
        super().__init__(ontology_manager)

    def extract_entities(self, analysis_result: Dict[str, Any]) -> List[Entity]:
        """
        从二进制分析结果提取实体

        Args:
            analysis_result: 二进制分析结果

        Returns:
            实体列表
        """
        entities = []

        # 提取二进制文件实体
        binary_name = analysis_result.get("binary_info", {}).get("name", "unknown_binary")
        binary_type = analysis_result.get("binary_info", {}).get("type", "unknown")
        binary_arch = analysis_result.get("binary_info", {}).get("architecture", "unknown")
        binary_size = analysis_result.get("binary_info", {}).get("size", 0)

        binary_entity = self._create_entity(
            name=binary_name,
            entity_type=SecurityEntityType.BINARY_FILE,
            properties={
                "file_type": binary_type,
                "architecture": binary_arch,
                "file_size": binary_size,
                "md5": analysis_result.get("binary_info", {}).get("md5", ""),
                "sha1": analysis_result.get("binary_info", {}).get("sha1", ""),
                "sha256": analysis_result.get("binary_info", {}).get("sha256", ""),
            },
        )
        entities.append(binary_entity)

        # 提取函数实体
        for func_info in analysis_result.get("functions", []):
            func_name = func_info.get("name", "unknown_function")
            func_entity = self._create_entity(
                name=func_name,
                entity_type=SecurityEntityType.FUNCTION,
                properties={
                    "address": func_info.get("address", ""),
                    "size": func_info.get("size", 0),
                    "num_instructions": func_info.get("num_instructions", 0),
                    "complexity": func_info.get("complexity", 0),
                    "is_exported": func_info.get("is_exported", False),
                    "is_imported": func_info.get("is_imported", False),
                },
            )
            entities.append(func_entity)

        # 提取库依赖实体
        for lib_info in analysis_result.get("libraries", []):
            lib_name = lib_info.get("name", "unknown_library")
            lib_entity = self._create_entity(
                name=lib_name,
                entity_type=SecurityEntityType.LIBRARY,
                properties={
                    "version": lib_info.get("version", ""),
                    "path": lib_info.get("path", ""),
                    "is_system": lib_info.get("is_system", False),
                },
            )
            entities.append(lib_entity)

        # 提取API调用实体
        for api_info in analysis_result.get("api_calls", []):
            api_name = api_info.get("name", "unknown_api")
            api_entity = self._create_entity(
                name=api_name,
                entity_type=SecurityEntityType.API,
                properties={
                    "library": api_info.get("library", ""),
                    "is_dangerous": api_info.get("is_dangerous", False),
                    "count": api_info.get("count", 0),
                },
            )
            entities.append(api_entity)

        # 提取字符串实体
        for str_info in analysis_result.get("strings", []):
            str_value = str_info.get("value", "")
            if len(str_value) > 3:  # 过滤过短的字符串
                str_entity = self._create_entity(
                    name=str_value[:50],  # 限制名称长度
                    entity_type=SecurityEntityType.STRING,
                    properties={
                        "value": str_value,
                        "address": str_info.get("address", ""),
                        "encoding": str_info.get("encoding", "ascii"),
                        "is_url": bool(re.match(r"https?://", str_value)),
                        "is_filepath": "/" in str_value or "\\" in str_value,
                        "is_email": "@" in str_value and "." in str_value,
                    },
                )
                entities.append(str_entity)

        # 提取段/节区实体
        for section_info in analysis_result.get("sections", []):
            section_name = section_info.get("name", "unknown_section")
            section_entity = self._create_entity(
                name=section_name,
                entity_type=SecurityEntityType.SECTION,
                properties={
                    "address": section_info.get("address", ""),
                    "size": section_info.get("size", 0),
                    "permissions": section_info.get("permissions", ""),
                    "entropy": section_info.get("entropy", 0),
                },
            )
            entities.append(section_entity)

        # 提取漏洞实体
        for vuln_info in analysis_result.get("vulnerabilities", []):
            vuln_name = vuln_info.get("name", "unknown_vulnerability")
            vuln_entity = self._create_entity(
                name=vuln_name,
                entity_type=SecurityEntityType.VULNERABILITY,
                properties={
                    "type": vuln_info.get("type", ""),
                    "severity": vuln_info.get("severity", "medium"),
                    "cve_id": vuln_info.get("cve_id", ""),
                    "cwe_id": vuln_info.get("cwe_id", ""),
                    "description": vuln_info.get("description", ""),
                    "affected_component": vuln_info.get("affected_component", ""),
                    "mitigation": vuln_info.get("mitigation", ""),
                },
            )
            entities.append(vuln_entity)

        # 提取恶意行为模式实体
        for pattern_info in analysis_result.get("malicious_patterns", []):
            pattern_name = pattern_info.get("name", "unknown_pattern")
            pattern_entity = self._create_entity(
                name=pattern_name,
                entity_type=SecurityEntityType.ATTACK_PATTERN,
                properties={
                    "type": pattern_info.get("type", ""),
                    "description": pattern_info.get("description", ""),
                    "confidence": pattern_info.get("confidence", 0.5),
                    "references": pattern_info.get("references", []),
                },
            )
            entities.append(pattern_entity)

        # 提取加密算法实体
        for crypto_info in analysis_result.get("crypto_algorithms", []):
            crypto_name = crypto_info.get("name", "unknown_algorithm")
            crypto_entity = self._create_entity(
                name=crypto_name,
                entity_type=SecurityEntityType.CRYPTO_ALGORITHM,
                properties={
                    "type": crypto_info.get("type", ""),
                    "strength": crypto_info.get("strength", ""),
                    "implementation": crypto_info.get("implementation", "unknown"),
                    "key_size": crypto_info.get("key_size", 0),
                    "mode": crypto_info.get("mode", ""),
                },
            )
            entities.append(crypto_entity)

        # 提取保护机制实体
        for protection_info in analysis_result.get("protections", []):
            protection_name = protection_info.get("name", "unknown_protection")
            protection_entity = self._create_entity(
                name=protection_name,
                entity_type=SecurityEntityType.PROTECTION_MECHANISM,
                properties={
                    "type": protection_info.get("type", ""),
                    "strength": protection_info.get("strength", "medium"),
                    "description": protection_info.get("description", ""),
                    "effectiveness": protection_info.get("effectiveness", 0.5),
                },
            )
            entities.append(protection_entity)

        return entities

    def extract_relationships(
        self, analysis_result: Dict[str, Any], entities: List[Entity]
    ) -> List[Relationship]:
        """
        从二进制分析结果提取关系

        Args:
            analysis_result: 二进制分析结果
            entities: 已提取的实体列表

        Returns:
            关系列表
        """
        relationships = []

        # 获取二进制文件实体
        binary_name = analysis_result.get("binary_info", {}).get("name", "unknown_binary")
        binary_entity = self._find_entity_by_name(entities, binary_name)

        if not binary_entity:
            logger.warning(f"无法找到二进制文件实体: {binary_name}")
            return relationships

        # 创建函数与二进制的关系
        for func_info in analysis_result.get("functions", []):
            func_name = func_info.get("name", "unknown_function")
            func_entity = self._find_entity_by_name(entities, func_name)

            if func_entity:
                relationship = self._create_relationship(
                    binary_entity,
                    func_entity,
                    SecurityRelationshipType.CONTAINS,
                    properties={"context": "function_in_binary"},
                )
                relationships.append(relationship)

        # 创建函数调用关系
        for call_info in analysis_result.get("function_calls", []):
            caller_name = call_info.get("caller", "")
            callee_name = call_info.get("callee", "")

            caller_entity = self._find_entity_by_name(entities, caller_name)
            callee_entity = self._find_entity_by_name(entities, callee_name)

            if caller_entity and callee_entity:
                relationship = self._create_relationship(
                    caller_entity,
                    callee_entity,
                    SecurityRelationshipType.CALLS,
                    properties={
                        "count": call_info.get("count", 1),
                        "context": call_info.get("context", ""),
                    },
                )
                relationships.append(relationship)

        # 创建API调用关系
        for api_info in analysis_result.get("api_calls", []):
            api_name = api_info.get("name", "unknown_api")
            caller_name = api_info.get("caller", "")

            api_entity = self._find_entity_by_name(entities, api_name)
            caller_entity = self._find_entity_by_name(entities, caller_name)

            if api_entity and caller_entity:
                relationship = self._create_relationship(
                    caller_entity,
                    api_entity,
                    SecurityRelationshipType.CALLS,
                    properties={
                        "count": api_info.get("count", 1),
                        "context": api_info.get("context", ""),
                    },
                )
                relationships.append(relationship)

        # 创建库依赖关系
        for lib_info in analysis_result.get("libraries", []):
            lib_name = lib_info.get("name", "unknown_library")
            lib_entity = self._find_entity_by_name(entities, lib_name)

            if lib_entity:
                relationship = self._create_relationship(
                    binary_entity,
                    lib_entity,
                    SecurityRelationshipType.IMPORTS,
                    properties={
                        "import_type": lib_info.get("import_type", "static"),
                        "version_constraint": lib_info.get("version_constraint", ""),
                    },
                )
                relationships.append(relationship)

        # 创建字符串引用关系
        for str_ref in analysis_result.get("string_references", []):
            str_value = str_ref.get("string", "")
            referencer_name = str_ref.get("referencer", "")

            # 查找字符串实体（可能名称被截断）
            str_entity = None
            for entity in entities:
                if (
                    entity.entity_type
                    == SecurityEntityType.to_entity_type(SecurityEntityType.STRING)
                    and entity.properties.get("value", "") == str_value
                ):
                    str_entity = entity
                    break

            referencer_entity = self._find_entity_by_name(entities, referencer_name)

            if str_entity and referencer_entity:
                relationship = self._create_relationship(
                    referencer_entity,
                    str_entity,
                    SecurityRelationshipType.REFERENCES,
                    properties={
                        "offset": str_ref.get("offset", 0),
                        "context": str_ref.get("context", ""),
                    },
                )
                relationships.append(relationship)

        # 创建段与二进制的关系
        for section_info in analysis_result.get("sections", []):
            section_name = section_info.get("name", "unknown_section")
            section_entity = self._find_entity_by_name(entities, section_name)

            if section_entity:
                relationship = self._create_relationship(
                    binary_entity,
                    section_entity,
                    SecurityRelationshipType.CONTAINS,
                    properties={"context": "section_in_binary"},
                )
                relationships.append(relationship)

        # 创建漏洞与组件的关系
        for vuln_info in analysis_result.get("vulnerabilities", []):
            vuln_name = vuln_info.get("name", "unknown_vulnerability")
            component_name = vuln_info.get("affected_component", "")

            vuln_entity = self._find_entity_by_name(entities, vuln_name)
            component_entity = None

            # 查找受影响组件，可能是函数、库或二进制本身
            if component_name:
                component_entity = self._find_entity_by_name(entities, component_name)

            if vuln_entity:
                # 如果找到了组件，创建组件与漏洞的关系
                if component_entity:
                    relationship = self._create_relationship(
                        component_entity,
                        vuln_entity,
                        SecurityRelationshipType.HAS_VULNERABILITY,
                        properties={"context": vuln_info.get("context", "")},
                    )
                    relationships.append(relationship)
                # 否则链接到二进制
                else:
                    relationship = self._create_relationship(
                        binary_entity,
                        vuln_entity,
                        SecurityRelationshipType.HAS_VULNERABILITY,
                        properties={"context": vuln_info.get("context", "")},
                    )
                    relationships.append(relationship)

        # 创建恶意行为模式与函数的关系
        for pattern_info in analysis_result.get("malicious_patterns", []):
            pattern_name = pattern_info.get("name", "unknown_pattern")
            related_functions = pattern_info.get("related_functions", [])

            pattern_entity = self._find_entity_by_name(entities, pattern_name)

            if pattern_entity:
                for func_name in related_functions:
                    func_entity = self._find_entity_by_name(entities, func_name)

                    if func_entity:
                        relationship = self._create_relationship(
                            func_entity,
                            pattern_entity,
                            SecurityRelationshipType.IMPLEMENTS,
                            properties={
                                "confidence": pattern_info.get("confidence", 0.5),
                                "context": pattern_info.get("context", ""),
                            },
                        )
                        relationships.append(relationship)

                # 链接到二进制
                relationship = self._create_relationship(
                    binary_entity,
                    pattern_entity,
                    SecurityRelationshipType.CONTAINS,
                    properties={"confidence": pattern_info.get("confidence", 0.5)},
                )
                relationships.append(relationship)

        # 创建加密算法与函数的关系
        for crypto_info in analysis_result.get("crypto_algorithms", []):
            crypto_name = crypto_info.get("name", "unknown_algorithm")
            implementing_functions = crypto_info.get("implementing_functions", [])

            crypto_entity = self._find_entity_by_name(entities, crypto_name)

            if crypto_entity:
                for func_name in implementing_functions:
                    func_entity = self._find_entity_by_name(entities, func_name)

                    if func_entity:
                        relationship = self._create_relationship(
                            func_entity,
                            crypto_entity,
                            SecurityRelationshipType.IMPLEMENTS,
                            properties={
                                "confidence": crypto_info.get("confidence", 0.8),
                                "context": crypto_info.get("context", ""),
                            },
                        )
                        relationships.append(relationship)

        # 创建保护机制与二进制的关系
        for protection_info in analysis_result.get("protections", []):
            protection_name = protection_info.get("name", "unknown_protection")
            protected_components = protection_info.get("protected_components", [])

            protection_entity = self._find_entity_by_name(entities, protection_name)

            if protection_entity:
                # 链接保护到特定组件
                for component_name in protected_components:
                    component_entity = self._find_entity_by_name(entities, component_name)

                    if component_entity:
                        relationship = self._create_relationship(
                            protection_entity,
                            component_entity,
                            SecurityRelationshipType.PROTECTS,
                            properties={
                                "effectiveness": protection_info.get("effectiveness", 0.5),
                                "context": protection_info.get("context", ""),
                            },
                        )
                        relationships.append(relationship)

                # 链接二进制到保护机制
                relationship = self._create_relationship(
                    binary_entity,
                    protection_entity,
                    SecurityRelationshipType.USES,
                    properties={"context": "binary_uses_protection"},
                )
                relationships.append(relationship)

        return relationships


class VulnerabilityReportExtractor(KnowledgeExtractor):
    """漏洞报告知识提取器"""

    def __init__(self, ontology_manager: SecurityOntologyManager = None) -> None:
        """初始化漏洞报告知识提取器"""
        super().__init__(ontology_manager)

    def extract_entities(self, report_data: Dict[str, Any]) -> List[Entity]:
        """
        从漏洞报告提取实体

        Args:
            report_data: 漏洞报告数据

        Returns:
            实体列表
        """
        entities = []

        # 提取漏洞实体
        vuln_name = report_data.get("name", "unknown_vulnerability")
        vuln_entity = self._create_entity(
            name=vuln_name,
            entity_type=SecurityEntityType.VULNERABILITY,
            properties={
                "type": report_data.get("type", ""),
                "severity": report_data.get("severity", "medium"),
                "cve_id": report_data.get("cve_id", ""),
                "cwe_id": report_data.get("cwe_id", ""),
                "description": report_data.get("description", ""),
                "disclosure_date": report_data.get("disclosure_date", ""),
                "affected_versions": report_data.get("affected_versions", []),
                "affected_components": report_data.get("affected_components", []),
                "exploitation_method": report_data.get("exploitation_method", ""),
                "patch_status": report_data.get("patch_status", ""),
                "impact": report_data.get("impact", ""),
                "exploit_availability": report_data.get("exploit_availability", ""),
            },
        )
        entities.append(vuln_entity)

        # 提取相关CWE实体
        cwe_id = report_data.get("cwe_id", "")
        if cwe_id:
            cwe_data = report_data.get("cwe_data", {})
            cwe_name = cwe_data.get("name", f"CWE-{cwe_id}")
            cwe_entity = self._create_entity(
                name=cwe_name,
                entity_type=SecurityEntityType.CWE,
                properties={
                    "cwe_id": cwe_id,
                    "description": cwe_data.get("description", ""),
                    "likelihood": cwe_data.get("likelihood", ""),
                    "severity": cwe_data.get("severity", ""),
                    "mitigation_approaches": cwe_data.get("mitigation_approaches", []),
                },
            )
            entities.append(cwe_entity)

        # 提取漏洞利用实体
        for exploit_data in report_data.get("exploits", []):
            exploit_name = exploit_data.get("name", f"Exploit for {vuln_name}")
            exploit_entity = self._create_entity(
                name=exploit_name,
                entity_type=SecurityEntityType.EXPLOIT,
                properties={
                    "exploit_type": exploit_data.get("type", ""),
                    "target_vulnerability": vuln_name,
                    "success_rate": exploit_data.get("success_rate", 0.0),
                    "complexity": exploit_data.get("complexity", "medium"),
                    "prerequisites": exploit_data.get("prerequisites", []),
                    "payload": exploit_data.get("payload", ""),
                    "target_os": exploit_data.get("target_os", []),
                    "public_availability": exploit_data.get("public_availability", False),
                },
            )
            entities.append(exploit_entity)

        # 提取受影响组件实体
        for component in report_data.get("affected_components", []):
            if isinstance(component, dict):
                component_name = component.get("name", "unknown_component")
                component_type = component.get("type", "library")

                # 确定组件实体类型
                entity_type = SecurityEntityType.LIBRARY
                if component_type == "function":
                    entity_type = SecurityEntityType.FUNCTION
                elif component_type == "api":
                    entity_type = SecurityEntityType.API
                elif component_type == "package":
                    entity_type = SecurityEntityType.PACKAGE

                component_entity = self._create_entity(
                    name=component_name,
                    entity_type=entity_type,
                    properties={
                        "version": component.get("version", ""),
                        "description": component.get("description", ""),
                        "vendor": component.get("vendor", ""),
                    },
                )
                entities.append(component_entity)
            elif isinstance(component, str):
                # 简单组件名称
                component_entity = self._create_entity(
                    name=component, entity_type=SecurityEntityType.LIBRARY, properties={}
                )
                entities.append(component_entity)

        # 提取缓解措施实体
        for mitigation_data in report_data.get("mitigations", []):
            mitigation_name = mitigation_data.get("name", f"Mitigation for {vuln_name}")
            mitigation_entity = self._create_entity(
                name=mitigation_name,
                entity_type=SecurityEntityType.SECURITY_CONTROL,
                properties={
                    "type": mitigation_data.get("type", ""),
                    "description": mitigation_data.get("description", ""),
                    "effectiveness": mitigation_data.get("effectiveness", 0.8),
                    "implementation_complexity": mitigation_data.get(
                        "implementation_complexity", "medium"
                    ),
                    "prerequisites": mitigation_data.get("prerequisites", []),
                },
            )
            entities.append(mitigation_entity)

        return entities

    def extract_relationships(
        self, report_data: Dict[str, Any], entities: List[Entity]
    ) -> List[Relationship]:
        """
        从漏洞报告提取关系

        Args:
            report_data: 漏洞报告数据
            entities: 已提取的实体列表

        Returns:
            关系列表
        """
        relationships = []

        # 获取漏洞实体
        vuln_name = report_data.get("name", "unknown_vulnerability")
        vuln_entity = self._find_entity_by_name(entities, vuln_name)

        if not vuln_entity:
            logger.warning(f"无法找到漏洞实体: {vuln_name}")
            return relationships

        # 创建漏洞与CWE的关系
        cwe_id = report_data.get("cwe_id", "")
        if cwe_id:
            cwe_data = report_data.get("cwe_data", {})
            cwe_name = cwe_data.get("name", f"CWE-{cwe_id}")
            cwe_entity = self._find_entity_by_name(entities, cwe_name)

            if cwe_entity:
                relationship = self._create_relationship(
                    vuln_entity,
                    cwe_entity,
                    SecurityRelationshipType.CLASSIFIED_AS,
                    properties={"confidence": 1.0},
                )
                relationships.append(relationship)

        # 创建漏洞利用与漏洞的关系
        for exploit_data in report_data.get("exploits", []):
            exploit_name = exploit_data.get("name", f"Exploit for {vuln_name}")
            exploit_entity = self._find_entity_by_name(entities, exploit_name)

            if exploit_entity:
                relationship = self._create_relationship(
                    exploit_entity,
                    vuln_entity,
                    SecurityRelationshipType.EXPLOITS,
                    properties={
                        "success_rate": exploit_data.get("success_rate", 0.0),
                        "complexity": exploit_data.get("complexity", "medium"),
                    },
                )
                relationships.append(relationship)

        # 创建受影响组件与漏洞的关系
        for component in report_data.get("affected_components", []):
            component_name = ""
            if isinstance(component, dict):
                component_name = component.get("name", "")
            elif isinstance(component, str):
                component_name = component

            if component_name:
                component_entity = self._find_entity_by_name(entities, component_name)
                if component_entity:
                    relationship = self._create_relationship(
                        component_entity,
                        vuln_entity,
                        SecurityRelationshipType.HAS_VULNERABILITY,
                        properties={
                            "affected_versions": report_data.get("affected_versions", []),
                            "impact": report_data.get("impact", ""),
                        },
                    )
                    relationships.append(relationship)

        # 创建缓解措施与漏洞的关系
        for mitigation_data in report_data.get("mitigations", []):
            mitigation_name = mitigation_data.get("name", f"Mitigation for {vuln_name}")
            mitigation_entity = self._find_entity_by_name(entities, mitigation_name)

            if mitigation_entity:
                relationship = self._create_relationship(
                    mitigation_entity,
                    vuln_entity,
                    SecurityRelationshipType.MITIGATES,
                    properties={
                        "effectiveness": mitigation_data.get("effectiveness", 0.8),
                        "implementation_complexity": mitigation_data.get(
                            "implementation_complexity", "medium"
                        ),
                    },
                )
                relationships.append(relationship)

        return relationships


class SecurityPatternExtractor(KnowledgeExtractor):
    """安全模式知识提取器"""

    def __init__(self, ontology_manager: SecurityOntologyManager = None) -> None:
        """初始化安全模式知识提取器"""
        super().__init__(ontology_manager)

    def extract_entities(self, pattern_data: Dict[str, Any]) -> List[Entity]:
        """
        从安全模式提取实体

        Args:
            pattern_data: 安全模式数据

        Returns:
            实体列表
        """
        entities = []

        # 提取安全模式实体
        pattern_name = pattern_data.get("name", "unknown_pattern")
        pattern_entity = self._create_entity(
            name=pattern_name,
            entity_type=SecurityEntityType.SECURITY_PATTERN,
            properties={
                "type": pattern_data.get("type", ""),
                "description": pattern_data.get("description", ""),
                "applicability": pattern_data.get("applicability", ""),
                "consequences": pattern_data.get("consequences", ""),
                "implementation": pattern_data.get("implementation", ""),
                "related_patterns": pattern_data.get("related_patterns", []),
            },
        )
        entities.append(pattern_entity)

        # 提取相关威胁实体
        for threat_data in pattern_data.get("threats", []):
            threat_name = threat_data.get("name", "unknown_threat")
            threat_entity = self._create_entity(
                name=threat_name,
                entity_type=SecurityEntityType.THREAT,
                properties={
                    "description": threat_data.get("description", ""),
                    "severity": threat_data.get("severity", "medium"),
                    "likelihood": threat_data.get("likelihood", "medium"),
                    "attack_vectors": threat_data.get("attack_vectors", []),
                },
            )
            entities.append(threat_entity)

        # 提取相关安全检查实体
        for check_data in pattern_data.get("security_checks", []):
            check_name = check_data.get("name", "unknown_check")
            check_entity = self._create_entity(
                name=check_name,
                entity_type=SecurityEntityType.SECURITY_CHECK,
                properties={
                    "description": check_data.get("description", ""),
                    "implementation": check_data.get("implementation", ""),
                    "expected_result": check_data.get("expected_result", ""),
                },
            )
            entities.append(check_entity)

        # 提取相关安全控制实体
        for control_data in pattern_data.get("controls", []):
            control_name = control_data.get("name", "unknown_control")
            control_entity = self._create_entity(
                name=control_name,
                entity_type=SecurityEntityType.SECURITY_CONTROL,
                properties={
                    "type": control_data.get("type", ""),
                    "description": control_data.get("description", ""),
                    "implementation": control_data.get("implementation", ""),
                    "effectiveness": control_data.get("effectiveness", 0.8),
                },
            )
            entities.append(control_entity)

        return entities

    def extract_relationships(
        self, pattern_data: Dict[str, Any], entities: List[Entity]
    ) -> List[Relationship]:
        """
        从安全模式提取关系

        Args:
            pattern_data: 安全模式数据
            entities: 已提取的实体列表

        Returns:
            关系列表
        """
        relationships = []

        # 获取安全模式实体
        pattern_name = pattern_data.get("name", "unknown_pattern")
        pattern_entity = self._find_entity_by_name(entities, pattern_name)

        if not pattern_entity:
            logger.warning(f"无法找到安全模式实体: {pattern_name}")
            return relationships

        # 创建安全模式与威胁的关系
        for threat_data in pattern_data.get("threats", []):
            threat_name = threat_data.get("name", "unknown_threat")
            threat_entity = self._find_entity_by_name(entities, threat_name)

            if threat_entity:
                relationship = self._create_relationship(
                    pattern_entity,
                    threat_entity,
                    SecurityRelationshipType.MITIGATES,
                    properties={"effectiveness": threat_data.get("mitigation_effectiveness", 0.8)},
                )
                relationships.append(relationship)

        # 创建安全模式与安全检查的关系
        for check_data in pattern_data.get("security_checks", []):
            check_name = check_data.get("name", "unknown_check")
            check_entity = self._find_entity_by_name(entities, check_name)

            if check_entity:
                relationship = self._create_relationship(
                    pattern_entity,
                    check_entity,
                    SecurityRelationshipType.USES,
                    properties={"context": "pattern_uses_check"},
                )
                relationships.append(relationship)

        # 创建安全模式与安全控制的关系
        for control_data in pattern_data.get("controls", []):
            control_name = control_data.get("name", "unknown_control")
            control_entity = self._find_entity_by_name(entities, control_name)

            if control_entity:
                relationship = self._create_relationship(
                    pattern_entity,
                    control_entity,
                    SecurityRelationshipType.IMPLEMENTS,
                    properties={"context": "pattern_implements_control"},
                )
                relationships.append(relationship)

        # 创建安全控制与安全检查的关系
        for control_data in pattern_data.get("controls", []):
            control_name = control_data.get("name", "unknown_control")
            control_entity = self._find_entity_by_name(entities, control_name)

            if control_entity:
                for check_ref in control_data.get("related_checks", []):
                    check_entity = self._find_entity_by_name(entities, check_ref)

                    if check_entity:
                        relationship = self._create_relationship(
                            control_entity,
                            check_entity,
                            SecurityRelationshipType.USES,
                            properties={"context": "control_uses_check"},
                        )
                        relationships.append(relationship)

        return relationships


class KnowledgeExtractionPipeline:
    """知识提取管道，协调多个提取器的工作"""

    def __init__(self, ontology_manager: SecurityOntologyManager = None) -> None:
        """
        初始化知识提取管道

        Args:
            ontology_manager: 安全本体管理器
        """
        self.ontology_manager = ontology_manager or SecurityOntologyManager()
        self.extractors = {}

    def register_extractor(self, data_type: str, extractor: KnowledgeExtractor) -> None:
        """
        注册提取器

        Args:
            data_type: 数据类型
            extractor: 知识提取器
        """
        self.extractors[data_type] = extractor
        logger.info(f"已注册知识提取器 {extractor.__class__.__name__} 用于数据类型 {data_type}")

    def extract(self, data_type: str, source_data: Any) -> Tuple[List[Entity], List[Relationship]]:
        """
        提取知识

        Args:
            data_type: 数据类型
            source_data: 源数据

        Returns:
            实体列表和关系列表
        """
        if data_type not in self.extractors:
            logger.error(f"未找到数据类型 {data_type} 的提取器")
            return [], []

        extractor = self.extractors[data_type]
        return extractor.extract_knowledge(source_data)

    def extract_batch(
        self, data_items: List[Tuple[str, Any]]
    ) -> Tuple[List[Entity], List[Relationship]]:
        """
        批量提取知识

        Args:
            data_items: 数据项列表，每项为(数据类型, 源数据)元组

        Returns:
            实体列表和关系列表
        """
        all_entities = []
        all_relationships = []

        for data_type, source_data in data_items:
            entities, relationships = self.extract(data_type, source_data)
            all_entities.extend(entities)
            all_relationships.extend(relationships)

        return all_entities, all_relationships

    def create_default_pipeline(self) -> "KnowledgeExtractionPipeline":
        """
        创建默认提取管道

        Returns:
            知识提取管道
        """
        # 注册各类提取器
        self.register_extractor("binary_analysis", BinaryAnalysisExtractor(self.ontology_manager))
        self.register_extractor(
            "vulnerability_report", VulnerabilityReportExtractor(self.ontology_manager)
        )
        self.register_extractor("security_pattern", SecurityPatternExtractor(self.ontology_manager))

        return self
