"""
安全领域本体模型
定义安全知识图谱的本体模型，包括实体类型、关系类型、属性和规则。
"""

import datetime
import json
import logging
import os
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..knowledge_graph.entity_model import EntityType, RelationshipType


logger = logging.getLogger(__name__)


# 安全领域实体类型
class SecurityEntityType(Enum):
    # 基础实体类型
    BINARY_FILE = "binary_file"  # 二进制文件
    FUNCTION = "function"  # 函数
    VARIABLE = "variable"  # 变量
    API = "api"  # API接口
    SECTION = "section"  # 文件节区
    STRING = "string"  # 字符串
    STRUCTURE = "structure"  # 数据结构
    CLASS = "class"  # 类
    METHOD = "method"  # 方法
    PACKAGE = "package"  # 包/模块
    LIBRARY = "library"  # 库
    SYSTEM_CALL = "system_call"  # 系统调用

    # 安全实体类型
    VULNERABILITY = "vulnerability"  # 漏洞
    EXPLOIT = "exploit"  # 漏洞利用
    MALWARE = "malware"  # 恶意软件
    ATTACK_PATTERN = "attack_pattern"  # 攻击模式
    SECURITY_PATTERN = "security_pattern"  # 安全模式
    CRYPTO_ALGORITHM = "crypto_algorithm"  # 加密算法
    CRYPTO_KEY = "crypto_key"  # 加密密钥
    CRYPTO_OPERATION = "crypto_operation"  # 加密操作
    PERMISSION = "permission"  # 权限
    CAPABILITY = "capability"  # 能力
    VULNERABILITY_INDICATOR = "vuln_indicator"  # 漏洞指标
    SECURITY_CHECK = "security_check"  # 安全检查
    SECURITY_CONTROL = "security_control"  # 安全控制
    WEAKNESS = "weakness"  # 弱点
    THREAT = "threat"  # 威胁
    CVE = "cve"  # CVE
    CWE = "cwe"  # CWE
    ATTACK_VECTOR = "attack_vector"  # 攻击向量
    PROTECTION_MECHANISM = "protection_mechanism"  # 保护机制

    # IOC实体类型 (VT Graph style)
    IP_ADDRESS = "ip_address"  # IP地址
    DOMAIN = "domain"  # 域名
    URL = "url"  # URL
    FILE_HASH = "file_hash"  # 文件哈希
    CERTIFICATE = "certificate"  # 数字证书
    C2_SERVER = "c2_server"  # C2服务器
    CAMPAIGN = "campaign"  # 攻击活动
    THREAT_ACTOR = "threat_actor"  # 威胁行为者
    MITRE_TECHNIQUE = "mitre_technique"  # MITRE ATT&CK技术

    # 映射到基础实体类型
    @classmethod
    def to_entity_type(cls, security_type: Any) -> EntityType:
        """
        将安全实体类型映射到基础实体类型

        Args:
            security_type: 安全实体类型

        Returns:
            基础实体类型
        """
        type_mapping = {
            cls.BINARY_FILE: EntityType.BINARY_FILE,
            cls.FUNCTION: EntityType.FUNCTION,
            cls.VARIABLE: EntityType.VARIABLE,
            cls.API: EntityType.API,
            cls.SECTION: EntityType.SECTION,
            cls.STRING: EntityType.STRING,
            cls.STRUCTURE: EntityType.STRUCTURE,
            cls.CLASS: EntityType.CLASS,
            cls.METHOD: EntityType.METHOD,
            cls.PACKAGE: EntityType.PACKAGE,
            cls.LIBRARY: EntityType.LIBRARY,
            cls.SYSTEM_CALL: EntityType.SYSTEM_CALL,
            cls.VULNERABILITY: EntityType.VULNERABILITY,
            cls.EXPLOIT: EntityType.CODE_PATTERN,
            cls.MALWARE: EntityType.CODE_PATTERN,
            cls.ATTACK_PATTERN: EntityType.CODE_PATTERN,
            cls.SECURITY_PATTERN: EntityType.CODE_PATTERN,
            cls.CRYPTO_ALGORITHM: EntityType.ALGORITHM,
            cls.CRYPTO_KEY: EntityType.VARIABLE,
            cls.CRYPTO_OPERATION: EntityType.FUNCTION,
            cls.IP_ADDRESS: EntityType.IP_ADDRESS,
            cls.DOMAIN: EntityType.DOMAIN,
            cls.URL: EntityType.URL,
            cls.FILE_HASH: EntityType.FILE_HASH,
            cls.CERTIFICATE: EntityType.CERTIFICATE,
            cls.C2_SERVER: EntityType.C2_SERVER,
            cls.CAMPAIGN: EntityType.CAMPAIGN,
            cls.THREAT_ACTOR: EntityType.THREAT_ACTOR,
            cls.MITRE_TECHNIQUE: EntityType.MITRE_TECHNIQUE,
            cls.PERMISSION: EntityType.CODE_PATTERN,
            cls.CAPABILITY: EntityType.CODE_PATTERN,
            cls.VULNERABILITY_INDICATOR: EntityType.CODE_PATTERN,
            cls.SECURITY_CHECK: EntityType.FUNCTION,
            cls.SECURITY_CONTROL: EntityType.CODE_PATTERN,
            cls.WEAKNESS: EntityType.VULNERABILITY,
            cls.THREAT: EntityType.CODE_PATTERN,
            cls.CVE: EntityType.VULNERABILITY,
            cls.CWE: EntityType.VULNERABILITY,
            cls.ATTACK_VECTOR: EntityType.CODE_PATTERN,
            cls.PROTECTION_MECHANISM: EntityType.CODE_PATTERN,
        }

        return type_mapping.get(security_type, EntityType.CODE_PATTERN)


# 安全领域关系类型
class SecurityRelationshipType(Enum):
    # 基础关系类型
    CONTAINS = "contains"  # 包含关系
    CALLS = "calls"  # 调用关系
    IMPORTS = "imports"  # 导入关系
    REFERENCES = "references"  # 引用关系
    INHERITS_FROM = "inherits_from"  # 继承关系
    DEPENDS_ON = "depends_on"  # 依赖关系
    IMPLEMENTS = "implements"  # 实现关系
    USES = "uses"  # 使用关系
    CONNECTS_TO = "connects_to"  # 连接关系
    SIMILAR_TO = "similar_to"  # 相似关系
    COMPILED_TO = "compiled_to"  # 编译关系
    DEFINED_IN = "defined_in"  # 定义于
    ACCESSES = "accesses"  # 访问关系
    MODIFIES = "modifies"  # 修改关系

    # 安全关系类型
    HAS_VULNERABILITY = "has_vulnerability"  # 具有漏洞
    EXPLOITS = "exploits"  # 利用漏洞
    MITIGATES = "mitigates"  # 缓解漏洞
    BYPASSES = "bypasses"  # 绕过保护
    DETECTS = "detects"  # 检测威胁
    TRIGGERS = "triggers"  # 触发行为
    ENCRYPTS = "encrypts"  # 加密数据
    DECRYPTS = "decrypts"  # 解密数据
    SIGNS = "signs"  # 签名数据
    VERIFIES = "verifies"  # 验证数据
    HASHES = "hashes"  # 哈希数据
    GRANTS = "grants"  # 授予权限
    CHECKS = "checks"  # 检查条件
    PROTECTS = "protects"  # 保护资源
    EXPOSES = "exposes"  # 暴露资源
    PREVENTS = "prevents"  # 阻止操作
    ALLOWS = "allows"  # 允许操作
    CLASSIFIED_AS = "classified_as"  # 分类为
    INSTANCE_OF = "instance_of"  # 实例关系
    RELATED_TO = "related_to"  # 相关关系

    # IOC关系类型 (VT Graph style)
    COMMUNICATES_WITH = "communicates_with"  # 通信关系
    RESOLVES_TO = "resolves_to"  # DNS解析
    SIGNED_BY = "signed_by"  # 证书签名
    DOWNLOADS = "downloads"  # 下载关系
    HOSTS = "hosts"  # 托管关系
    BELONGS_TO_CAMPAIGN = "belongs_to_campaign"  # Campaign归属
    ATTRIBUTED_TO = "attributed_to"  # 威胁归因
    DROPS = "drops"  # 释放/投放

    # 映射到基础关系类型
    @classmethod
    def to_relationship_type(cls, security_type: Any) -> RelationshipType:
        """
        将安全关系类型映射到基础关系类型

        Args:
            security_type: 安全关系类型

        Returns:
            基础关系类型
        """
        type_mapping = {
            cls.CONTAINS: RelationshipType.CONTAINS,
            cls.CALLS: RelationshipType.CALLS,
            cls.IMPORTS: RelationshipType.IMPORTS,
            cls.REFERENCES: RelationshipType.REFERENCES,
            cls.INHERITS_FROM: RelationshipType.INHERITS_FROM,
            cls.DEPENDS_ON: RelationshipType.DEPENDS_ON,
            cls.IMPLEMENTS: RelationshipType.IMPLEMENTS,
            cls.USES: RelationshipType.USES,
            cls.CONNECTS_TO: RelationshipType.CONNECTS_TO,
            cls.SIMILAR_TO: RelationshipType.SIMILAR_TO,
            cls.COMPILED_TO: RelationshipType.COMPILED_TO,
            cls.DEFINED_IN: RelationshipType.DEFINED_IN,
            cls.ACCESSES: RelationshipType.ACCESSES,
            cls.MODIFIES: RelationshipType.MODIFIES,
            cls.HAS_VULNERABILITY: RelationshipType.HAS_VULNERABILITY,
            cls.EXPLOITS: RelationshipType.USES,
            cls.MITIGATES: RelationshipType.USES,
            cls.BYPASSES: RelationshipType.USES,
            cls.DETECTS: RelationshipType.USES,
            cls.TRIGGERS: RelationshipType.CALLS,
            cls.ENCRYPTS: RelationshipType.USES,
            cls.DECRYPTS: RelationshipType.USES,
            cls.SIGNS: RelationshipType.USES,
            cls.VERIFIES: RelationshipType.USES,
            cls.HASHES: RelationshipType.USES,
            cls.GRANTS: RelationshipType.USES,
            cls.CHECKS: RelationshipType.USES,
            cls.PROTECTS: RelationshipType.USES,
            cls.EXPOSES: RelationshipType.USES,
            cls.PREVENTS: RelationshipType.USES,
            cls.ALLOWS: RelationshipType.USES,
            cls.CLASSIFIED_AS: RelationshipType.REFERENCES,
            cls.INSTANCE_OF: RelationshipType.REFERENCES,
            cls.RELATED_TO: RelationshipType.REFERENCES,
            cls.COMMUNICATES_WITH: RelationshipType.COMMUNICATES_WITH,
            cls.RESOLVES_TO: RelationshipType.RESOLVES_TO,
            cls.SIGNED_BY: RelationshipType.SIGNED_BY,
            cls.DOWNLOADS: RelationshipType.DOWNLOADS,
            cls.HOSTS: RelationshipType.HOSTS,
            cls.BELONGS_TO_CAMPAIGN: RelationshipType.BELONGS_TO_CAMPAIGN,
            cls.ATTRIBUTED_TO: RelationshipType.ATTRIBUTED_TO,
            cls.DROPS: RelationshipType.DROPS,
        }

        return type_mapping.get(security_type, RelationshipType.REFERENCES)


# 安全属性模板
class SecurityPropertyTemplate:
    """安全属性模板定义"""

    # 通用属性
    COMMON_PROPERTIES = {
        "description": "",  # 描述
        "tags": [],  # 标签
        "source": "",  # 来源
        "confidence": 0.0,  # 置信度
        "severity": "",  # 严重程度
        "first_seen": "",  # 首次发现时间
        "last_seen": "",  # 最后发现时间
    }

    # 各实体类型的属性模板
    ENTITY_PROPERTIES = {
        SecurityEntityType.VULNERABILITY: {
            **COMMON_PROPERTIES,
            "cve_id": "",  # CVE ID
            "cwe_id": "",  # CWE ID
            "affected_versions": [],  # 受影响版本
            "exploitation_method": "",  # 利用方法
            "patch_status": "",  # 补丁状态
            "disclosure_date": "",  # 披露日期
            "affected_components": [],  # 受影响组件
            "impact": "",  # 影响
            "exploit_availability": "",  # 漏洞利用可用性
            "mitigation": "",  # 缓解措施
        },
        SecurityEntityType.EXPLOIT: {
            **COMMON_PROPERTIES,
            "exploit_type": "",  # 利用类型
            "target_vulnerability": "",  # 目标漏洞
            "success_rate": 0.0,  # 成功率
            "complexity": "",  # 复杂度
            "prerequisites": [],  # 前提条件
            "payload": "",  # 有效载荷
            "target_os": [],  # 目标操作系统
            "public_availability": False,  # 公开可用性
        },
        SecurityEntityType.MALWARE: {
            **COMMON_PROPERTIES,
            "malware_type": "",  # 恶意软件类型
            "family": "",  # 恶意软件家族
            "capabilities": [],  # 能力
            "delivery_method": [],  # 传播方式
            "c2_server": [],  # 命令与控制服务器
            "detection_signatures": [],  # 检测特征
            "obfuscation_techniques": [],  # 混淆技术
            "target_systems": [],  # 目标系统
        },
        SecurityEntityType.CRYPTO_ALGORITHM: {
            **COMMON_PROPERTIES,
            "algorithm_type": "",  # 算法类型
            "key_size": 0,  # 密钥大小
            "strength": "",  # 强度评级
            "standardization": [],  # 标准化情况
            "known_weaknesses": [],  # 已知弱点
            "recommended_uses": [],  # 推荐用途
            "deprecated": False,  # 是否已弃用
        },
        SecurityEntityType.CRYPTO_KEY: {
            **COMMON_PROPERTIES,
            "key_type": "",  # 密钥类型
            "key_length": 0,  # 密钥长度
            "algorithm": "",  # 使用算法
            "usage": "",  # 用途
            "storage_method": "",  # 存储方式
            "protection_level": "",  # 保护级别
            "rotation_frequency": "",  # 轮换频率
            "hardcoded": False,  # 是否硬编码
        },
        SecurityEntityType.PERMISSION: {
            **COMMON_PROPERTIES,
            "permission_name": "",  # 权限名称
            "protection_level": "",  # 保护级别
            "required": False,  # 是否必需
            "dangerous": False,  # 是否危险
            "purpose": "",  # 用途
            "alternatives": [],  # 替代方案
            "associated_components": [],  # 关联组件
        },
        SecurityEntityType.PROTECTION_MECHANISM: {
            **COMMON_PROPERTIES,
            "mechanism_type": "",  # 机制类型
            "coverage": "",  # 覆盖范围
            "effectiveness": 0.0,  # 有效性
            "implementation": "",  # 实现方式
            "bypass_difficulty": "",  # 绕过难度
            "detects": [],  # 可检测的威胁
            "prevents": [],  # 可阻止的威胁
        },
    }

    @classmethod
    def get_properties(cls, entity_type: SecurityEntityType) -> Dict[str, Any]:
        """
        获取实体类型的属性模板

        Args:
            entity_type: 安全实体类型

        Returns:
            属性模板字典
        """
        return cls.ENTITY_PROPERTIES.get(entity_type, cls.COMMON_PROPERTIES).copy()


# 安全本体规则
class SecurityOntologyRules:
    """安全本体规则定义"""

    # 父子关系规则
    SUBTYPE_RULES = {
        SecurityEntityType.VULNERABILITY: [
            SecurityEntityType.CVE,
            SecurityEntityType.CWE,
            SecurityEntityType.WEAKNESS,
        ],
        SecurityEntityType.MALWARE: [
            SecurityEntityType.ATTACK_PATTERN,
            SecurityEntityType.ATTACK_VECTOR,
        ],
        SecurityEntityType.CRYPTO_ALGORITHM: [SecurityEntityType.CRYPTO_OPERATION],
    }

    # 实体与关系约束
    RELATIONSHIP_CONSTRAINTS = {
        # 实体类型 -> 可能的关系类型 -> 目标实体类型列表
        SecurityEntityType.VULNERABILITY: {
            SecurityRelationshipType.EXPLOITS: [
                SecurityEntityType.BINARY_FILE,
                SecurityEntityType.FUNCTION,
                SecurityEntityType.LIBRARY,
            ],
            SecurityRelationshipType.MITIGATES: [
                SecurityEntityType.SECURITY_CONTROL,
                SecurityEntityType.PROTECTION_MECHANISM,
            ],
            SecurityRelationshipType.CLASSIFIED_AS: [SecurityEntityType.CWE],
        },
        SecurityEntityType.CRYPTO_ALGORITHM: {
            SecurityRelationshipType.USES: [
                SecurityEntityType.CRYPTO_KEY,
                SecurityEntityType.CRYPTO_OPERATION,
            ],
            SecurityRelationshipType.IMPLEMENTS: [
                SecurityEntityType.FUNCTION,
                SecurityEntityType.CLASS,
                SecurityEntityType.LIBRARY,
            ],
        },
        SecurityEntityType.PROTECTION_MECHANISM: {
            SecurityRelationshipType.PROTECTS: [
                SecurityEntityType.BINARY_FILE,
                SecurityEntityType.FUNCTION,
                SecurityEntityType.VARIABLE,
                SecurityEntityType.SECTION,
            ],
            SecurityRelationshipType.PREVENTS: [
                SecurityEntityType.ATTACK_PATTERN,
                SecurityEntityType.VULNERABILITY,
                SecurityEntityType.EXPLOIT,
            ],
        },
    }

    @classmethod
    def get_valid_relationships(
        cls, source_type: SecurityEntityType
    ) -> Dict[SecurityRelationshipType, List[SecurityEntityType]]:
        """
        获取实体类型的有效关系类型及目标实体类型

        Args:
            source_type: 源实体类型

        Returns:
            关系类型 -> 目标实体类型列表的字典
        """
        return cls.RELATIONSHIP_CONSTRAINTS.get(source_type, {})

    @classmethod
    def validate_relationship(
        cls,
        source_type: SecurityEntityType,
        relationship_type: SecurityRelationshipType,
        target_type: SecurityEntityType,
    ) -> bool:
        """
        验证关系是否有效

        Args:
            source_type: 源实体类型
            relationship_type: 关系类型
            target_type: 目标实体类型

        Returns:
            关系是否有效
        """
        # 获取源类型的有效关系
        valid_relationships = cls.get_valid_relationships(source_type)

        # 检查关系类型是否有效
        if relationship_type not in valid_relationships:
            return False

        # 检查目标类型是否有效
        valid_targets = valid_relationships[relationship_type]

        return target_type in valid_targets


# 安全本体管理器
class SecurityOntologyManager:
    """安全本体管理器，提供安全领域本体模型的管理功能"""

    def __init__(self, ontology_file: str = None) -> None:
        """
        初始化安全本体管理器

        Args:
            ontology_file: 本体文件路径，None时使用默认
        """
        self.ontology_file = ontology_file
        self.entity_types = {entity_type.value: entity_type for entity_type in SecurityEntityType}
        self.relationship_types = {
            rel_type.value: rel_type for rel_type in SecurityRelationshipType
        }

        # 加载本体数据
        self.ontology_data = self._load_ontology()

        logger.info("初始化安全本体管理器")

    def _load_ontology(self) -> Dict[str, Any]:
        """
        加载本体数据

        Returns:
            本体数据字典
        """
        if self.ontology_file and os.path.exists(self.ontology_file):
            try:
                with open(self.ontology_file, encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                logger.error(f"加载本体文件时出错: {e}")

        # 使用默认本体数据
        return self._create_default_ontology()

    def _create_default_ontology(self) -> Dict[str, Any]:
        """
        创建默认本体数据

        Returns:
            本体数据字典
        """
        ontology = {
            "entity_types": {},
            "relationship_types": {},
            "property_templates": {},
            "rules": {"subtype_rules": {}, "relationship_constraints": {}},
            "metadata": {
                "version": "1.0.0",
                "created_at": datetime.datetime.now().isoformat(),
                "updated_at": datetime.datetime.now().isoformat(),
                "description": "安全领域本体模型",
            },
        }

        # 添加实体类型
        for entity_type in SecurityEntityType:
            ontology["entity_types"][entity_type.value] = {
                "name": entity_type.name,
                "value": entity_type.value,
                "description": self._get_entity_type_description(entity_type),
                "base_type": SecurityEntityType.to_entity_type(entity_type).value,
            }

        # 添加关系类型
        for rel_type in SecurityRelationshipType:
            ontology["relationship_types"][rel_type.value] = {
                "name": rel_type.name,
                "value": rel_type.value,
                "description": self._get_relationship_type_description(rel_type),
                "base_type": SecurityRelationshipType.to_relationship_type(rel_type).value,
            }

        # 添加属性模板
        for entity_type in SecurityEntityType:
            property_template = SecurityPropertyTemplate.get_properties(entity_type)
            if property_template:
                ontology["property_templates"][entity_type.value] = property_template

        # 添加子类型规则
        for parent_type, child_types in SecurityOntologyRules.SUBTYPE_RULES.items():
            ontology["rules"]["subtype_rules"][parent_type.value] = [
                child_type.value for child_type in child_types
            ]

        # 添加关系约束
        for source_type, constraints in SecurityOntologyRules.RELATIONSHIP_CONSTRAINTS.items():
            source_constraints = {}

            for rel_type, target_types in constraints.items():
                source_constraints[rel_type.value] = [
                    target_type.value for target_type in target_types
                ]

            ontology["rules"]["relationship_constraints"][source_type.value] = source_constraints

        return ontology

    def _get_entity_type_description(self, entity_type: SecurityEntityType) -> str:
        """
        获取实体类型描述

        Args:
            entity_type: 安全实体类型

        Returns:
            描述字符串
        """
        descriptions = {
            SecurityEntityType.VULNERABILITY: "软件或系统中的缺陷，可能被利用导致安全问题",
            SecurityEntityType.EXPLOIT: "利用漏洞的代码或技术",
            SecurityEntityType.MALWARE: "恶意软件，设计用于未经授权地访问或损害系统",
            SecurityEntityType.ATTACK_PATTERN: "攻击者使用的技术和方法模式",
            SecurityEntityType.SECURITY_PATTERN: "解决安全问题的设计模式",
            SecurityEntityType.CRYPTO_ALGORITHM: "用于加密、解密或哈希的算法",
            SecurityEntityType.CRYPTO_KEY: "用于加密操作的密钥",
            SecurityEntityType.CRYPTO_OPERATION: "加密相关的操作",
            SecurityEntityType.PERMISSION: "访问控制权限",
            SecurityEntityType.CAPABILITY: "系统或应用程序的功能或能力",
            SecurityEntityType.VULNERABILITY_INDICATOR: "漏洞存在的指标或特征",
            SecurityEntityType.SECURITY_CHECK: "验证安全属性的检查",
            SecurityEntityType.SECURITY_CONTROL: "用于减轻安全风险的控制措施",
            SecurityEntityType.WEAKNESS: "可能导致漏洞的弱点或缺陷",
            SecurityEntityType.THREAT: "可能导致安全事件的威胁",
            SecurityEntityType.CVE: "通用漏洞披露",
            SecurityEntityType.CWE: "通用弱点枚举",
            SecurityEntityType.ATTACK_VECTOR: "攻击的路径或方法",
            SecurityEntityType.PROTECTION_MECHANISM: "防止或减轻安全威胁的机制",
            # 基础类型
            SecurityEntityType.BINARY_FILE: "二进制可执行文件",
            SecurityEntityType.FUNCTION: "代码中的函数",
            SecurityEntityType.VARIABLE: "代码中的变量",
            SecurityEntityType.API: "应用程序接口",
            SecurityEntityType.SECTION: "二进制文件中的节区",
            SecurityEntityType.STRING: "代码或二进制中的字符串",
            SecurityEntityType.STRUCTURE: "数据结构",
            SecurityEntityType.CLASS: "面向对象编程中的类",
            SecurityEntityType.METHOD: "类中的方法",
            SecurityEntityType.PACKAGE: "代码包或模块",
            SecurityEntityType.LIBRARY: "代码库",
            SecurityEntityType.SYSTEM_CALL: "操作系统调用",
        }

        return descriptions.get(entity_type, "")

    def _get_relationship_type_description(self, rel_type: SecurityRelationshipType) -> str:
        """
        获取关系类型描述

        Args:
            rel_type: 安全关系类型

        Returns:
            描述字符串
        """
        descriptions = {
            SecurityRelationshipType.HAS_VULNERABILITY: "实体具有的漏洞",
            SecurityRelationshipType.EXPLOITS: "利用特定漏洞",
            SecurityRelationshipType.MITIGATES: "缓解特定漏洞或威胁",
            SecurityRelationshipType.BYPASSES: "绕过特定安全机制",
            SecurityRelationshipType.DETECTS: "检测特定威胁或攻击",
            SecurityRelationshipType.TRIGGERS: "触发特定行为或事件",
            SecurityRelationshipType.ENCRYPTS: "加密数据",
            SecurityRelationshipType.DECRYPTS: "解密数据",
            SecurityRelationshipType.SIGNS: "对数据进行签名",
            SecurityRelationshipType.VERIFIES: "验证数据完整性或真实性",
            SecurityRelationshipType.HASHES: "计算数据的哈希值",
            SecurityRelationshipType.GRANTS: "授予权限",
            SecurityRelationshipType.CHECKS: "检查条件或状态",
            SecurityRelationshipType.PROTECTS: "保护资源",
            SecurityRelationshipType.EXPOSES: "暴露资源或信息",
            SecurityRelationshipType.PREVENTS: "阻止操作或行为",
            SecurityRelationshipType.ALLOWS: "允许操作或行为",
            SecurityRelationshipType.CLASSIFIED_AS: "将实体分类为特定类型",
            SecurityRelationshipType.INSTANCE_OF: "实体是特定类型的实例",
            SecurityRelationshipType.RELATED_TO: "与其他实体相关",
            # 基础关系
            SecurityRelationshipType.CONTAINS: "包含关系",
            SecurityRelationshipType.CALLS: "调用关系",
            SecurityRelationshipType.IMPORTS: "导入关系",
            SecurityRelationshipType.REFERENCES: "引用关系",
            SecurityRelationshipType.INHERITS_FROM: "继承关系",
            SecurityRelationshipType.DEPENDS_ON: "依赖关系",
            SecurityRelationshipType.IMPLEMENTS: "实现关系",
            SecurityRelationshipType.USES: "使用关系",
            SecurityRelationshipType.CONNECTS_TO: "连接关系",
            SecurityRelationshipType.SIMILAR_TO: "相似关系",
            SecurityRelationshipType.COMPILED_TO: "编译关系",
            SecurityRelationshipType.DEFINED_IN: "定义于",
            SecurityRelationshipType.ACCESSES: "访问关系",
            SecurityRelationshipType.MODIFIES: "修改关系",
        }

        return descriptions.get(rel_type, "")

    def save_ontology(self, filepath: str = None) -> bool:
        """
        保存本体数据

        Args:
            filepath: 文件路径，None时使用初始化时的路径

        Returns:
            是否成功保存
        """
        save_path = filepath or self.ontology_file

        if not save_path:
            logger.error("未指定保存路径")
            return False

        try:
            # 更新时间戳
            if "metadata" in self.ontology_data:
                self.ontology_data["metadata"]["updated_at"] = datetime.datetime.now().isoformat()

            # 保存文件
            with open(save_path, "w", encoding="utf-8") as f:
                json.dump(self.ontology_data, f, ensure_ascii=False, indent=2)

            return True
        except Exception as e:
            logger.error(f"保存本体数据时出错: {e}")
            return False

    def get_entity_type(self, type_value: str) -> Optional[SecurityEntityType]:
        """
        获取实体类型

        Args:
            type_value: 类型值

        Returns:
            安全实体类型或None
        """
        return self.entity_types.get(type_value)

    def get_relationship_type(self, type_value: str) -> Optional[SecurityRelationshipType]:
        """
        获取关系类型

        Args:
            type_value: 类型值

        Returns:
            安全关系类型或None
        """
        return self.relationship_types.get(type_value)

    def get_property_template(self, entity_type: Union[str, SecurityEntityType]) -> Dict[str, Any]:
        """
        获取属性模板

        Args:
            entity_type: 实体类型或类型值

        Returns:
            属性模板字典
        """
        if isinstance(entity_type, SecurityEntityType):
            entity_type = entity_type.value

        return self.ontology_data.get("property_templates", {}).get(entity_type, {})

    def get_subtypes(self, parent_type: Union[str, SecurityEntityType]) -> List[SecurityEntityType]:
        """
        获取子类型

        Args:
            parent_type: 父类型或类型值

        Returns:
            子类型列表
        """
        if isinstance(parent_type, SecurityEntityType):
            parent_type = parent_type.value

        subtype_values = (
            self.ontology_data.get("rules", {}).get("subtype_rules", {}).get(parent_type, [])
        )
        return [self.entity_types.get(val) for val in subtype_values if val in self.entity_types]

    def get_valid_relationships(
        self, source_type: Union[str, SecurityEntityType]
    ) -> Dict[SecurityRelationshipType, List[SecurityEntityType]]:
        """
        获取有效关系

        Args:
            source_type: 源类型或类型值

        Returns:
            关系类型 -> 目标类型列表的字典
        """
        if isinstance(source_type, SecurityEntityType):
            source_type = source_type.value

        constraints = (
            self.ontology_data.get("rules", {})
            .get("relationship_constraints", {})
            .get(source_type, {})
        )

        result = {}
        for rel_value, target_values in constraints.items():
            rel_type = self.relationship_types.get(rel_value)
            if rel_type:
                result[rel_type] = [
                    self.entity_types.get(val) for val in target_values if val in self.entity_types
                ]

        return result

    def validate_relationship(
        self,
        source_type: Union[str, SecurityEntityType],
        relationship_type: Union[str, SecurityRelationshipType],
        target_type: Union[str, SecurityEntityType],
    ) -> bool:
        """
        验证关系是否有效

        Args:
            source_type: 源类型或类型值
            relationship_type: 关系类型或类型值
            target_type: 目标类型或类型值

        Returns:
            关系是否有效
        """
        # 转换为类型枚举
        if isinstance(source_type, str):
            source_type = self.entity_types.get(source_type)

        if isinstance(relationship_type, str):
            relationship_type = self.relationship_types.get(relationship_type)

        if isinstance(target_type, str):
            target_type = self.entity_types.get(target_type)

        if not source_type or not relationship_type or not target_type:
            return False

        # 使用规则验证
        return SecurityOntologyRules.validate_relationship(
            source_type, relationship_type, target_type
        )

    def get_all_entity_types(self) -> List[Dict[str, Any]]:
        """
        获取所有实体类型定义

        Returns:
            实体类型定义列表
        """
        return [data for _, data in self.ontology_data.get("entity_types", {}).items()]

    def get_all_relationship_types(self) -> List[Dict[str, Any]]:
        """
        获取所有关系类型定义

        Returns:
            关系类型定义列表
        """
        return [data for _, data in self.ontology_data.get("relationship_types", {}).items()]


def create_default_ontology_file(filepath: str) -> bool:
    """
    创建默认本体文件

    Args:
        filepath: 文件路径

    Returns:
        是否成功创建
    """
    # 创建本体管理器
    manager = SecurityOntologyManager()

    # 保存本体数据
    return manager.save_ontology(filepath)
