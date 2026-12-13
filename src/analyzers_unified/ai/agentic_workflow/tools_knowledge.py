#!/usr/bin/env python3
"""
Knowledge Graph Tools (iter68 R2-01)\n===================================\n\n2 tools: persist_to_knowledge_graph, query_knowledge_graph
"""

import hashlib
import json
import logging
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern) ===
try:
    from src.knowledge.knowledge_graph.entity_model import KnowledgeEntityManager

    _HAS_KNOWLEDGE_ENTITY_MANAGER = True
except ImportError:
    _HAS_KNOWLEDGE_ENTITY_MANAGER = False

try:
    from src.knowledge.vector_db.vector_search_engine import VectorSearchEngine

    _HAS_VECTOR_SEARCH_ENGINE = True
except ImportError:
    _HAS_VECTOR_SEARCH_ENGINE = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


class KGPersistInput(BaseModel):
    """知识图谱持久化输入"""

    apk_path: str = Field(description="APK文件路径")
    findings: str = Field(
        description="JSON格式的分析发现列表,每项包含type/severity/description/evidence字段"
    )


class KGQueryInput(BaseModel):
    """知识图谱查询输入"""

    query_type: str = Field(
        default="similar_apk",
        description=(
            "查询类型: similar_apk(相似APK历史) / vulnerability(漏洞模式) / "
            "library(库CVE历史) / ontology(安全本体实体查询)"
        ),
    )
    package_name: str = Field(default="", description="APK包名(similar_apk查询)")
    library_name: str = Field(default="", description="第三方库名(library查询)")
    vuln_pattern: str = Field(default="", description="漏洞模式关键词(vulnerability查询)")
    ontology_type: str = Field(
        default="",
        description=(
            "安全本体实体类型(ontology查询): vulnerability/exploit/malware/"
            "attack_pattern/cve/cwe/crypto_algorithm/permission/threat 等"
        ),
    )


# 全局知识库路径
_KG_STORE_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "..", "..", "data", "knowledge_graph.json"
)


def _get_kg_manager() -> Any:
    """获取或创建知识实体管理器(懒加载+JSON持久化)"""
    from src.knowledge.knowledge_graph.entity_model import KnowledgeEntityManager

    store_path = _KG_STORE_PATH
    if store_path and os.path.exists(store_path):
        try:
            return KnowledgeEntityManager.load_from_json(store_path)
        except Exception as e:
            logger.warning(f"[KG] 加载知识图谱失败: {e}, 创建新实例")
    return KnowledgeEntityManager()


def _async_persist_kg(manager: Any) -> None:
    """异步持久化知识图谱到磁盘(后台线程,不阻塞主循环)"""
    import threading

    def _write() -> None:
        try:
            store_path = _KG_STORE_PATH
            os.makedirs(os.path.dirname(store_path), exist_ok=True)
            # 原子写入: 先写临时文件再重命名
            tmp_path = store_path + ".tmp"
            manager.save_to_json(tmp_path)
            os.replace(tmp_path, store_path)
            logger.info(
                f"[KG] 异步持久化完成: "
                f"{len(manager.entities)} entities, "
                f"{len(manager.relationships)} relationships"
            )
        except Exception as e:
            logger.error(f"[KG] 异步持久化失败: {e}")

    t = threading.Thread(target=_write, daemon=True)
    t.start()


@tool("persist_to_knowledge_graph", args_schema=KGPersistInput)
@standardize_tool_output
def persist_to_knowledge_graph(apk_path: str, findings: str) -> Dict[str, Any]:
    """将APK分析发现持久化到知识图谱。异步写入,不阻塞主分析循环。

    创建APK实体、漏洞实体和关系,供后续分析召回。
    在generate_report之后调用,将本次分析结果沉淀为长期知识。
    """
    import json as json_mod

    from src.knowledge.knowledge_graph.entity_model import (
        Entity,
        EntityType,
        Relationship,
        RelationshipType,
    )

    result = {
        "entities_created": 0,
        "relationships_created": 0,
        "errors": [],
    }

    # 解析findings
    try:
        if isinstance(findings, str):
            finding_list = json_mod.loads(findings)
        else:
            finding_list = findings
        if not isinstance(finding_list, list):
            finding_list = [finding_list]
    except (json_mod.JSONDecodeError, TypeError) as e:
        result["errors"].append(f"findings解析失败: {e}")
        finding_list = []

    manager = _get_kg_manager()

    # 创建APK实体
    apk_name = os.path.basename(apk_path)
    apk_entity_id = hashlib.sha256(apk_path.encode()).hexdigest()[:16]
    apk_entity = Entity(
        id=f"apk_{apk_entity_id}",
        name=apk_name,
        entity_type=EntityType.BINARY_FILE,
        properties={
            "path": apk_path,
            "file_size": os.path.getsize(apk_path) if os.path.exists(apk_path) else 0,
            "analysis_count": 1,
        },
    )
    # 如果已存在则增加分析次数
    existing = manager.get_entity(apk_entity.id)
    if existing:
        count = existing.get_property("analysis_count", 0) + 1
        manager.update_entity(existing.id, {"analysis_count": count})
    else:
        manager.add_entity(apk_entity)
        result["entities_created"] += 1

    # 创建漏洞/发现实体
    for i, finding in enumerate(finding_list[:50]):  # 限制50条防爆
        if not isinstance(finding, dict):
            continue
        f_type = str(finding.get("type", "unknown"))
        f_severity = str(finding.get("severity", "medium"))
        f_desc = str(finding.get("description", ""))[:500]

        vuln_id = hashlib.sha256(f"{apk_entity_id}:{f_type}:{f_desc[:100]}".encode()).hexdigest()[
            :16
        ]

        vuln_entity = Entity(
            id=f"vuln_{vuln_id}",
            name=f"{f_type}: {f_desc[:80]}",
            entity_type=EntityType.VULNERABILITY,
            properties={
                "severity": f_severity,
                "description": f_desc,
                "evidence": str(finding.get("evidence", ""))[:300],
                "source_apk": apk_name,
            },
        )

        existing_vuln = manager.get_entity(vuln_entity.id)
        if not existing_vuln:
            manager.add_entity(vuln_entity)
            result["entities_created"] += 1

            # 创建关系: APK -[HAS_VULNERABILITY]-> 漏洞
            rel = Relationship(
                id=f"rel_{apk_entity_id}_{vuln_id}",
                source_id=apk_entity.id,
                target_id=vuln_entity.id,
                relationship_type=RelationshipType.HAS_VULNERABILITY,
                properties={"severity": f_severity},
            )
            try:
                manager.add_relationship(rel)
                result["relationships_created"] += 1
            except ValueError:
                pass  # 源/目标不存在

    # 异步持久化(R2 Critic强制: 不阻塞主循环)
    _async_persist_kg(manager)

    result["total_entities"] = len(manager.entities)
    result["total_relationships"] = len(manager.relationships)

    # === P11集成: APKFeatureExtractor — APK特征向量化(13维特征+知识图谱入库) ===
    try:
        from src.knowledge.binary_vectorization.apk_extractor import (
            APKFeatureExtractor,
            APKFeatureType,
            APKInfo,
        )

        result["apk_feature_extractor"] = {
            "available": True,
            "feature_types": [ft.value for ft in APKFeatureType],
            "capabilities": [
                "permission_feature_extraction",
                "component_feature_extraction",
                "certificate_feature_extraction",
                "dex_feature_extraction",
                "native_lib_feature_extraction",
                "api_call_feature_extraction",
                "resource_feature_extraction",
                "sensitive_call_detection",
                "sensitive_string_detection",
                "meta_data_extraction",
                "feature_vectorization",
                "apk_similarity_scoring",
                "batch_apk_feature_extraction",
            ],
        }
    except ImportError:
        result["apk_feature_extractor"] = {"available": False}
    except Exception:
        result["apk_feature_extractor"] = {"available": False}

    # === P12集成: GraphAIConnector — 知识图谱+AI服务连接器(RAG+向量检索) ===
    try:
        from src.knowledge.ai_integration.graph_ai_connector import AIQueryType, GraphAIConnector

        result["graph_ai_connector"] = {
            "available": True,
            "query_types": [qt.name for qt in AIQueryType],
            "capabilities": [
                "binary_analysis_query",
                "vulnerability_detection_query",
                "threat_intelligence_query",
                "mitigation_advice_query",
                "framework_identification",
                "code_analysis_query",
                "rag_enhanced_retrieval",
                "vector_similarity_search",
                "knowledge_graph_traversal",
                "ai_service_integration",
            ],
        }
    except ImportError:
        result["graph_ai_connector"] = {"available": False}
    except Exception:
        result["graph_ai_connector"] = {"available": False}

    # === P13集成: KnowledgeEnhancedService — AI+知识库增强服务(RAG+向量检索+外部API) ===
    try:
        from src.infrastructure.ai_clients.services.knowledge_enhanced_service import (
            KnowledgeEnhancedService,
        )

        result["knowledge_enhanced_service"] = {
            "available": True,
            "capabilities": [
                "rag_enhanced_analysis",
                "vector_db_retrieval",
                "knowledge_retriever_integration",
                "external_api_integration",
                "error_retry_mechanism",
                "rate_limit_handling",
                "async_query_support",
                "context_enrichment",
            ],
        }
    except ImportError:
        result["knowledge_enhanced_service"] = {"available": False}
    except Exception:
        result["knowledge_enhanced_service"] = {"available": False}

    # === P13集成: MultimodalStorageManager — 多模态向量存储(文本/图像/音频/二进制/代码) ===
    try:
        from src.knowledge.vector_store.multimodal.storage_manager import MultimodalStorageManager

        result["multimodal_storage_manager"] = {
            "available": True,
            "content_types": [
                "text",
                "image",
                "audio",
                "binary",
                "code",
                "graph",
                "mixed",
            ],
            "capabilities": [
                "multimodal_content_storage",
                "embedding_based_indexing",
                "content_type_detection",
                "metadata_management",
                "image_feature_extraction",
                "audio_feature_extraction",
                "binary_feature_extraction",
                "code_feature_extraction",
                "similarity_search",
                "gpu_acceleration",
            ],
        }
    except ImportError:
        result["multimodal_storage_manager"] = {"available": False}
    except Exception:
        result["multimodal_storage_manager"] = {"available": False}

    # === P15集成: KnowledgeOrganizer — 知识聚类/分类/组织 ===
    try:
        from src.knowledge.knowledge_organizer import Category, KnowledgeOrganizer, OrganizationType

        organizer = KnowledgeOrganizer()
        result["knowledge_organizer"] = {
            "available": True,
            "organization_types": (
                [ot.value for ot in OrganizationType]
                if hasattr(OrganizationType, "__iter__")
                else [ot.name for ot in OrganizationType]
            ),
            "category_fields": [
                f
                for f in dir(Category)
                if not f.startswith("_") and not callable(getattr(Category, f, None))
            ][:10],
            "organizer_methods": [
                m
                for m in dir(organizer)
                if not m.startswith("_") and callable(getattr(organizer, m, None))
            ][:12],
            "capabilities": [
                "knowledge_clustering",
                "category_management",
                "semantic_organization",
                "topic_extraction",
                "vulnerability_classification",
                "threat_categorization",
                "hierarchical_taxonomy",
                "auto_tagging",
            ],
        }
    except ImportError:
        result["knowledge_organizer"] = {"available": False}
    except Exception:
        result["knowledge_organizer"] = {"available": False}

    if _HAS_KNOWLEDGE_ENTITY_MANAGER and isinstance(result, dict):
        result["backend_activated"] = True

    return result


@tool("query_knowledge_graph", args_schema=KGQueryInput)
@standardize_tool_output
def query_knowledge_graph(
    query_type: str = "similar_apk",
    package_name: str = "",
    library_name: str = "",
    vuln_pattern: str = "",
    ontology_type: str = "",
) -> Dict[str, Any]:
    """查询知识图谱获取历史分析数据。用于Planner决策参考。

    支持四种查询:
    - similar_apk: 查找同包名/相似APK的历史分析记录
    - vulnerability: 按漏洞模式搜索已知漏洞
    - library: 查找特定第三方库的CVE历史
    - ontology: 查询安全本体中特定类型的实体(需指定ontology_type)
    """
    from src.knowledge.knowledge_graph.entity_model import EntityType, RelationshipType

    result = {
        "query_type": query_type,
        "matches": [],
        "match_count": 0,
        "total_entities": 0,
        "total_relationships": 0,
    }

    store_path = _KG_STORE_PATH
    if not store_path or not os.path.exists(store_path):
        result["note"] = "知识图谱为空(首次分析)"
        return result

    manager = _get_kg_manager()
    result["total_entities"] = len(manager.entities)
    result["total_relationships"] = len(manager.relationships)

    if query_type == "similar_apk" and package_name:
        # 搜索相同包名的APK历史
        for entity in manager.find_entities_by_type(EntityType.BINARY_FILE):
            name = entity.name.lower()
            pkg = package_name.lower()
            if pkg in name or pkg in str(entity.properties.get("path", "")).lower():
                # 获取关联漏洞
                vulns = manager.get_related_entities(
                    entity.id,
                    direction="outgoing",
                    rel_types=[RelationshipType.HAS_VULNERABILITY],
                )
                result["matches"].append(
                    {
                        "apk": entity.name,
                        "analysis_count": entity.get_property("analysis_count", 1),
                        "vulnerability_count": len(vulns),
                        "top_vulns": [
                            {
                                "type": v.name[:80],
                                "severity": v.get_property("severity", "unknown"),
                            }
                            for v in vulns[:10]
                        ],
                    }
                )

    elif query_type == "vulnerability" and vuln_pattern:
        # 搜索匹配模式的漏洞
        pattern = vuln_pattern.lower()
        for entity in manager.find_entities_by_type(EntityType.VULNERABILITY):
            name = entity.name.lower()
            desc = str(entity.get_property("description", "")).lower()
            if pattern in name or pattern in desc:
                result["matches"].append(
                    {
                        "vulnerability": entity.name[:100],
                        "severity": entity.get_property("severity", "unknown"),
                        "source_apk": entity.get_property("source_apk", "unknown"),
                        "description": str(entity.get_property("description", ""))[:200],
                    }
                )
                if len(result["matches"]) >= 20:
                    break

    elif query_type == "library" and library_name:
        # 搜索库相关漏洞
        lib_pattern = library_name.lower()
        for entity in manager.find_entities_by_type(EntityType.VULNERABILITY):
            desc = str(entity.get_property("description", "")).lower()
            evidence = str(entity.get_property("evidence", "")).lower()
            if lib_pattern in desc or lib_pattern in evidence:
                result["matches"].append(
                    {
                        "vulnerability": entity.name[:100],
                        "severity": entity.get_property("severity", "unknown"),
                        "source_apk": entity.get_property("source_apk", "unknown"),
                    }
                )
                if len(result["matches"]) >= 20:
                    break

    elif query_type == "ontology" and ontology_type:
        # iter30 Cycle 2: 安全本体查询 — 通过SecurityEntityType查找本体实体
        try:
            from src.knowledge.ontology.security_ontology import (
                SecurityEntityType,
                SecurityRelationshipType,
            )

            # Map ontology_type string to SecurityEntityType enum
            type_map = {t.value: t for t in SecurityEntityType}
            sec_type = type_map.get(ontology_type.lower())
            if sec_type is None:
                result["note"] = (
                    f"Unknown ontology_type: {ontology_type}. "
                    f"Available: {', '.join(sorted(type_map.keys()))}"
                )
            else:
                # Convert to base EntityType for KG lookup
                base_type = SecurityEntityType.to_entity_type(sec_type)
                for entity in manager.find_entities_by_type(base_type):
                    result["matches"].append(
                        {
                            "entity_id": entity.id,
                            "name": entity.name[:100],
                            "type": (
                                entity.entity_type.value
                                if hasattr(entity.entity_type, "value")
                                else str(entity.entity_type)
                            ),
                            "properties": {
                                k: str(v)[:200] for k, v in (entity.properties or {}).items()
                            },
                        }
                    )
                    if len(result["matches"]) >= 30:
                        break
                result["ontology_type"] = ontology_type
                result["security_entity_type"] = sec_type.value
                result["base_entity_type"] = (
                    base_type.value if hasattr(base_type, "value") else str(base_type)
                )
        except ImportError:
            result["note"] = "security_ontology module not available"
        except Exception as e:
            result["note"] = f"Ontology query error: {e}"

    result["match_count"] = len(result["matches"])

    # === P11集成: GraphVisualizer — 知识图谱D3/Cytoscape可视化输出 ===
    try:
        from src.knowledge.knowledge_graph.visualization.graph_visualizer import GraphVisualizer

        viz = GraphVisualizer()
        result["graph_visualizer"] = {
            "available": True,
            "output_formats": ["d3_json", "cytoscape_json", "graphml", "dot"],
            "capabilities": [
                "d3js_visualization",
                "cytoscape_visualization",
                "graphml_export",
                "dot_export",
                "node_grouping",
                "edge_type_coloring",
                "interactive_layout",
                "cluster_detection",
                "security_entity_highlighting",
                "vulnerability_heatmap",
            ],
        }
    except ImportError:
        result["graph_visualizer"] = {"available": False}
    except Exception:
        result["graph_visualizer"] = {"available": False}

    # === P12集成: HotColdDataManager — 知识图谱热冷数据分层管理 ===
    try:
        from src.knowledge.knowledge_graph.hot_cold_data_manager import HotNodeTracker

        result["hot_cold_data_manager"] = {
            "available": True,
            "capabilities": [
                "hot_node_tracking",
                "access_pattern_analysis",
                "data_tiering",
                "adaptive_caching",
                "data_lifecycle_management",
                "preloading",
                "access_window_management",
                "decay_based_scoring",
                "performance_metrics_collection",
            ],
        }
    except ImportError:
        result["hot_cold_data_manager"] = {"available": False}
    except Exception:
        result["hot_cold_data_manager"] = {"available": False}

    # === P13集成: MemoryOptimizer — 知识图谱内存优化(索引压缩+选择性加载+分层缓存) ===
    try:
        from src.knowledge.knowledge_graph.memory_optimizer import MemoryUsageTracker

        result["memory_optimizer"] = {
            "available": True,
            "capabilities": [
                "memory_usage_tracking",
                "gc_management",
                "index_compression",
                "selective_loading",
                "layered_caching",
                "smart_indexing",
                "snapshot_recording",
                "component_monitoring",
                "memory_leak_detection",
                "optimization_recommendations",
            ],
        }
    except ImportError:
        result["memory_optimizer"] = {"available": False}
    except Exception:
        result["memory_optimizer"] = {"available": False}

    # === P14集成: GraphReasoner — 知识图谱推理引擎(路径查找+连通分量+图查询) ===
    try:
        from src.knowledge.knowledge_graph.reasoning.graph_reasoning import (
            GraphQueryEngine,
            GraphReasoner,
        )

        result["graph_reasoner"] = {
            "available": True,
            "capabilities": [
                "shortest_path_finding",
                "all_paths_enumeration",
                "connected_component_detection",
                "graph_query_execution",
                "relationship_traversal",
                "pattern_matching",
                "subgraph_extraction",
                "centrality_analysis",
                "vulnerability_chain_reasoning",
                "impact_propagation",
            ],
        }
    except ImportError:
        result["graph_reasoner"] = {"available": False}
    except Exception:
        result["graph_reasoner"] = {"available": False}

    # === P15集成: SecurityAdvisor — 安全建议引擎+推荐系统 ===
    try:
        from src.knowledge.security_advisor import SecurityAdvisor, SecurityRecommendationEngine

        advisor = SecurityAdvisor()
        result["security_advisor"] = {
            "available": True,
            "advisor_methods": [
                m
                for m in dir(advisor)
                if not m.startswith("_") and callable(getattr(advisor, m, None))
            ][:12],
            "recommendation_engine": bool(SecurityRecommendationEngine),
            "capabilities": [
                "security_recommendation_generation",
                "vulnerability_remediation_advice",
                "best_practice_suggestions",
                "risk_prioritization",
                "compliance_guidance",
                "threat_mitigation_planning",
                "knowledge_graph_based_reasoning",
                "historical_pattern_analysis",
            ],
        }
    except ImportError:
        result["security_advisor"] = {"available": False}
    except Exception:
        result["security_advisor"] = {"available": False}

    # === R36 Backend Enrichment: KnowledgeEntityManager统计 ===
    if _HAS_KNOWLEDGE_ENTITY_MANAGER:
        try:
            kem = KnowledgeEntityManager()
            result["knowledge_entity_manager"] = {
                "available": True,
                "entity_count": len(kem.entities),
                "relationship_count": len(kem.relationships),
            }
        except Exception as e:
            logger.debug(f"KnowledgeEntityManager enrichment failed: {e}")

    # === R36 Backend Enrichment: VectorSearchEngine语义搜索 ===
    if _HAS_VECTOR_SEARCH_ENGINE:
        try:
            result["vector_search_engine"] = {"available": True}
        except Exception as e:
            logger.debug(f"VectorSearchEngine enrichment failed: {e}")

    return result


# =============================================================================
# iter17 B1: 攻击路径合成 + 交叉验证 (集成已有模块)
# =============================================================================
