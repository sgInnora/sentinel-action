"""
知识图谱API路由器
---------------

集成知识图谱API路由到主FastAPI应用。
"""

from typing import Any, Dict, List, Optional, Union

from fastapi import APIRouter, Body, Depends, File, HTTPException, Query, UploadFile

from ..dependencies.rbac import require_permission
from ..handlers.models import Permission
from ..knowledge_graph.api import (
    BinaryAnalysisModel,
    CypherLikeQueryModel,
    CypherQueryModel,
    EntityModel,
    EntityNeighborhoodModel,
    PatternQueryModel,
    QueryModel,
    RelationshipModel,
    VulnerabilityReportModel,
    get_kg_system,
)


# 创建路由器
router = APIRouter(
    prefix="/knowledge-graph",
    tags=["knowledge_graph"],
    responses={404: {"description": "Not found"}},
    dependencies=[Depends(require_permission(Permission.VIEW_ANALYSIS))],
)


# 实体端点
@router.post("/entities", response_model=Dict[str, Any], summary="创建新实体")
async def create_entity(entity: EntityModel, kg=Depends(get_kg_system)):
    """
    创建新实体。

    - **name**: 实体名称
    - **entity_type**: 实体类型
    - **properties**: 实体属性（可选）
    """
    try:
        from ..knowledge_graph.api import create_entity

        return await create_entity(entity, kg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/entities", response_model=List[Dict[str, Any]], summary="获取实体列表")
async def get_entities(
    name: Optional[str] = None,
    entity_type: Optional[str] = None,
    limit: int = Query(100, ge=1, le=1000),
    kg=Depends(get_kg_system),
):
    """
    获取实体列表。

    - **name**: 按名称筛选（可选）
    - **entity_type**: 按实体类型筛选（可选）
    - **limit**: 结果数量限制，默认100，最大1000
    """
    try:
        from ..knowledge_graph.api import get_entities

        return await get_entities(name, entity_type, limit, kg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/entities/{entity_id}", response_model=Dict[str, Any], summary="获取实体详情")
async def get_entity(entity_id: str, kg=Depends(get_kg_system)):
    """
    获取指定ID的实体详情。

    - **entity_id**: 实体ID
    """
    try:
        from ..knowledge_graph.api import get_entity

        return await get_entity(entity_id, kg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.put("/entities/{entity_id}", response_model=Dict[str, Any], summary="更新实体")
async def update_entity(entity_id: str, entity_update: Dict[str, Any], kg=Depends(get_kg_system)):
    """
    更新指定ID的实体。

    - **entity_id**: 实体ID
    - **entity_update**: 更新的实体数据
    """
    try:
        from ..knowledge_graph.api import update_entity

        return await update_entity(entity_id, entity_update, kg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/entities/{entity_id}", response_model=Dict[str, Any], summary="删除实体")
async def delete_entity(entity_id: str, kg=Depends(get_kg_system)):
    """
    删除指定ID的实体。

    - **entity_id**: 实体ID
    """
    try:
        from ..knowledge_graph.api import delete_entity

        return await delete_entity(entity_id, kg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# 关系端点
@router.post("/relationships", response_model=Dict[str, Any], summary="创建新关系")
async def create_relationship(relationship: RelationshipModel, kg=Depends(get_kg_system)):
    """
    创建新关系。

    - **source_id**: 源实体ID
    - **target_id**: 目标实体ID
    - **relationship_type**: 关系类型
    - **properties**: 关系属性（可选）
    """
    try:
        from ..knowledge_graph.api import create_relationship

        return await create_relationship(relationship, kg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/relationships", response_model=List[Dict[str, Any]], summary="获取关系列表")
async def get_relationships(
    source_id: Optional[str] = None,
    target_id: Optional[str] = None,
    relationship_type: Optional[str] = None,
    limit: int = Query(100, ge=1, le=1000),
    kg=Depends(get_kg_system),
):
    """
    获取关系列表。

    - **source_id**: 按源实体ID筛选（可选）
    - **target_id**: 按目标实体ID筛选（可选）
    - **relationship_type**:
    """
    try:
        from ..knowledge_graph.api import get_relationships

        return await get_relationships(source_id, target_id, relationship_type, limit, kg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# 查询端点
@router.post("/query", response_model=List[Dict[str, Any]], summary="图谱查询")
async def query_graph(query_params: QueryModel, kg=Depends(get_kg_system)):
    """
    执行图谱查询。

    - **conditions**: 查询条件
    - **limit**: 结果数量限制
    """
    try:
        from ..knowledge_graph.api import query_graph

        return await query_graph(query_params, kg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post(
    "/query/pattern", response_model=List[Dict[str, List[Dict[str, Any]]]], summary="模式查询"
)
async def pattern_query(pattern_query: PatternQueryModel, kg=Depends(get_kg_system)):
    """
    执行模式查询。

    - **pattern**: 模式定义
    - **limit**: 结果数量限制
    """
    try:
        from ..knowledge_graph.api import pattern_query

        return await pattern_query(pattern_query, kg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# 路径查询
@router.get(
    "/paths/{source_id}/{target_id}", response_model=List[List[Dict[str, Any]]], summary="查找路径"
)
async def find_paths(
    source_id: str,
    target_id: str,
    max_depth: int = Query(3, ge=1, le=10),
    kg=Depends(get_kg_system),
):
    """
    查找两个实体间的路径。

    - **source_id**: 源实体ID
    - **target_id**: 目标实体ID
    - **max_depth**: 最大路径深度，默认3，最大10
    """
    try:
        from ..knowledge_graph.api import find_paths

        return await find_paths(source_id, target_id, max_depth, kg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# 分析端点
@router.get("/analysis/centrality", response_model=Dict[str, float], summary="分析实体中心性")
async def analyze_centrality(kg=Depends(get_kg_system)):
    """
    分析实体中心性。

    返回每个实体ID到其中心性值的映射。
    """
    try:
        from ..knowledge_graph.api import analyze_centrality

        return await analyze_centrality(kg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/analysis/communities", response_model=Dict[str, int], summary="检测社区结构")
async def detect_communities(kg=Depends(get_kg_system)):
    """
    检测社区结构。

    返回每个实体ID到其社区ID的映射。
    """
    try:
        from ..knowledge_graph.api import detect_communities

        return await detect_communities(kg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# 集成端点
@router.post("/integrate/binary", response_model=Dict[str, Any], summary="从二进制分析结果集成知识")
async def integrate_binary_analysis(analysis_data: BinaryAnalysisModel, kg=Depends(get_kg_system)):
    """
    从二进制分析结果集成知识。

    - **analysis_result**: 二进制分析结果数据
    """
    try:
        from ..knowledge_graph.api import integrate_binary_analysis

        return await integrate_binary_analysis(analysis_data, kg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# 可视化端点
@router.get("/visualization", summary="获取图谱可视化")
async def get_visualization(
    format: str = Query("html", description="可视化格式 (html, d3, cytoscape, graphml)"),
    kg=Depends(get_kg_system),
):
    """
    获取图谱可视化。

    - **format**: 可视化格式，可选值为 html, d3, cytoscape, graphml，默认为 html
    """
    try:
        from ..knowledge_graph.api import get_visualization

        return await get_visualization(format, kg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/scan-to-graph", response_model=Dict[str, Any], summary="从fullscan构建图谱")
async def build_graph_from_scan(
    report_path: str = Body(..., description="fullscan_report.json路径"), kg=Depends(get_kg_system)
):
    """从fullscan报告自动构建VT Graph风格的知识图谱。"""
    import os

    if not os.path.isfile(report_path):
        raise HTTPException(status_code=404, detail=f"报告不存在: {report_path}")
    try:
        from src.knowledge.scan_to_graph import ScanToGraphEngine

        engine = ScanToGraphEngine(kg)
        stats = engine.ingest(report_path)
        return {"success": True, "stats": stats}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/export-graph", response_model=Dict[str, Any], summary="导出图谱为D3/JSON")
async def export_graph(
    format: str = Query("d3", description="导出格式: d3, raw"),
    entity_type: Optional[str] = Query(None, description="过滤实体类型"),
    max_nodes: int = Query(500, ge=1, le=5000, description="最大节点数"),
    kg=Depends(get_kg_system),
):
    """导出知识图谱为可视化格式(D3.js force-directed graph JSON)。"""
    try:
        from src.knowledge.knowledge_graph.visualization import GraphVisualizer

        viz = GraphVisualizer()
        entities = (
            kg.get_entities(entity_type=entity_type, limit=max_nodes)
            if hasattr(kg, "get_entities")
            else []
        )
        relationships = (
            kg.get_relationships(limit=max_nodes * 3) if hasattr(kg, "get_relationships") else []
        )
        nodes = [
            {
                "id": e.get("name", ""),
                "type": e.get("entity_type", ""),
                "properties": e.get("properties", {}),
            }
            for e in (entities if isinstance(entities, list) else [])
        ]
        edges = [
            {
                "source": r.get("source", ""),
                "target": r.get("target", ""),
                "type": r.get("relationship_type", ""),
            }
            for r in (relationships if isinstance(relationships, list) else [])
        ]
        if format == "d3":
            return viz.generate_d3_json(nodes, edges)
        return {"nodes": nodes, "edges": edges, "count": {"nodes": len(nodes), "edges": len(edges)}}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/search-graph", response_model=Dict[str, Any], summary="搜索图谱节点")
async def search_graph(
    query: str = Query(..., description="搜索关键词"),
    entity_type: Optional[str] = Query(None, description="过滤实体类型"),
    limit: int = Query(20, ge=1, le=100),
    kg=Depends(get_kg_system),
):
    """按名称/属性搜索图谱节点。"""
    try:
        results = []
        entities = kg.search_entities(query, limit=limit) if hasattr(kg, "search_entities") else []
        for e in entities if isinstance(entities, list) else []:
            if entity_type and e.get("entity_type") != entity_type:
                continue
            results.append(e)
        return {"results": results[:limit], "total": len(results)}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/neighbors/{entity_name}", response_model=Dict[str, Any], summary="获取节点邻居")
async def get_neighbors(
    entity_name: str,
    depth: int = Query(1, ge=1, le=3, description="展开深度"),
    limit: int = Query(50, ge=1, le=200),
    kg=Depends(get_kg_system),
):
    """获取指定节点的邻居节点和边(Click-to-expand)。"""
    try:
        neighbors = (
            kg.get_neighbors(entity_name, depth=depth)
            if hasattr(kg, "get_neighbors")
            else {"nodes": [], "edges": []}
        )
        if isinstance(neighbors, dict):
            nodes = neighbors.get("nodes", [])[:limit]
            edges = neighbors.get("edges", [])[: limit * 2]
            return {"center": entity_name, "depth": depth, "nodes": nodes, "edges": edges}
        return {"center": entity_name, "nodes": [], "edges": []}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/mitre-overlay", response_model=Dict[str, Any], summary="MITRE ATT&CK图谱叠加")
async def mitre_overlay(kg=Depends(get_kg_system)):
    """获取图谱中所有MITRE ATT&CK technique节点及其关联。"""
    try:
        entities = (
            kg.get_entities(entity_type="mitre_technique", limit=100)
            if hasattr(kg, "get_entities")
            else []
        )
        techniques = []
        for e in entities if isinstance(entities, list) else []:
            t = {"name": e.get("name", ""), "properties": e.get("properties", {})}
            techniques.append(t)
        return {"techniques": techniques, "count": len(techniques)}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/graph-stats", response_model=Dict[str, Any], summary="图谱统计")
async def graph_stats(kg=Depends(get_kg_system)):
    """获取知识图谱统计信息。"""
    try:
        stats = {}
        if hasattr(kg, "graph") and hasattr(kg.graph, "number_of_nodes"):
            stats["nodes"] = kg.graph.number_of_nodes()
            stats["edges"] = kg.graph.number_of_edges()
        elif hasattr(kg, "get_stats"):
            stats = kg.get_stats()
        else:
            stats = {"nodes": 0, "edges": 0, "status": "graph not initialized"}
        return stats
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
