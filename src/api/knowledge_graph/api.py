"""
知识图谱 REST API
-----------------

基于FastAPI的知识图谱系统REST API实现，提供实体、关系、查询和分析功能。
"""

import json
import logging
import os
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Union

from fastapi import BackgroundTasks, Body, Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from src.core.config import get_cors_origins
from src.knowledge.knowledge_graph.entity_model import (
    Entity,
    EntityType,
    Relationship,
    RelationshipType,
)

# 导入知识图谱系统
from src.knowledge.knowledge_graph_system import KnowledgeGraphSystem


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# 创建FastAPI应用
app = FastAPI(
    title="Innora Sentinel Knowledge Graph API",
    description="知识图谱系统REST API，提供实体、关系、查询和分析功能",
    version="1.0.0",
)

# 允许CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# KnowledgeGraphSystem实例
kg_system = None


# Pydantic模型定义 #


class EntityModel(BaseModel):
    """实体模型"""

    name: str
    entity_type: str
    properties: Dict[str, Any] = Field(default_factory=dict)


class RelationshipModel(BaseModel):
    """关系模型"""

    source_id: str
    target_id: str
    relationship_type: str
    properties: Dict[str, Any] = Field(default_factory=dict)


class QueryModel(BaseModel):
    """查询模型"""

    conditions: Dict[str, Any]
    limit: int = 100


class PatternQueryModel(BaseModel):
    """模式查询模型"""

    pattern: List[Dict[str, Any]]
    limit: int = 100


class EntityNeighborhoodModel(BaseModel):
    """实体邻域查询模型"""

    entity_id: str
    depth: int = 1
    rel_types: Optional[List[str]] = None


class CypherQueryModel(BaseModel):
    """Cypher查询模型"""

    query: str
    params: Dict[str, Any] = Field(default_factory=dict)


class CypherLikeQueryModel(BaseModel):
    """类Cypher查询模型"""

    query: str


class BinaryAnalysisModel(BaseModel):
    """二进制分析模型"""

    analysis_result: Dict[str, Any]


class VulnerabilityReportModel(BaseModel):
    """漏洞报告模型"""

    report_data: Dict[str, Any]


# 依赖函数
def get_kg_system() -> KnowledgeGraphSystem:
    """获取知识图谱系统实例"""
    global kg_system

    if kg_system is None:
        # 默认配置
        config = {
            "graph_store": {
                "type": "sqlite",
                "db_path": os.environ.get("KG_DB_PATH", "knowledge_graph.db"),
            },
            "vector_db": {
                "type": "chroma",
                "persist_directory": os.environ.get("KG_VECTOR_DB_PATH", "chroma_db"),
                "embedding_model": os.environ.get("KG_EMBEDDING_MODEL", "all-MiniLM-L6-v2"),
            },
        }

        # 创建知识图谱系统
        kg_system = KnowledgeGraphSystem(config)
        logger.info("知识图谱系统已初始化")

    return kg_system


# API路由定义 #


@app.get("/", response_class=HTMLResponse)
async def root() -> str:
    """API根路径"""
    return """
    <html>
        <head>
            <title>Innora Sentinel Knowledge Graph API</title>
            <style>
                body {
                    font-family: Arial, sans-serif;
                    margin: 0;
                    padding: 20px;
                    line-height: 1.6;
                }
                .container {
                    max-width: 800px;
                    margin: 0 auto;
                }
                h1 {
                    color: #333;
                }
                a {
                    color: #0066cc;
                    text-decoration: none;
                }
                a:hover {
                    text-decoration: underline;
                }
            </style>
        </head>
        <body>
            <div class="container">
                <h1>Innora Sentinel Knowledge Graph API</h1>
                <p>Welcome to the Knowledge Graph API service. This API provides access to the Innora Sentinel knowledge graph functionality.</p>
                <p>For API documentation, visit <a href="/docs">/docs</a> or <a href="/redoc">/redoc</a>.</p>
            </div>
        </body>
    </html>
    """


@app.get("/api/health")
async def health_check() -> Any:
    """健康检查端点"""
    return {"status": "ok", "time": datetime.now().isoformat()}


# 实体 API 端点 #


@app.post("/api/entities", response_model=Dict[str, Any])
async def create_entity(
    entity: EntityModel, kg: KnowledgeGraphSystem = Depends(get_kg_system)
) -> Any:
    """创建新实体"""
    try:
        # 创建实体对象
        entity_obj = Entity(
            id="",  # 会自动生成ID
            name=entity.name,
            entity_type=EntityType.from_string(entity.entity_type),
            properties=entity.properties,
        )

        # 添加到知识图谱
        entities, _ = kg.add_entities_and_relationships([entity_obj], [])

        if entities:
            return {"success": True, "entity": entities[0]}
        raise HTTPException(status_code=500, detail="创建实体失败")

    except Exception as e:
        logger.error(f"创建实体时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/entities", response_model=List[Dict[str, Any]])
async def get_entities(
    name: Optional[str] = None,
    entity_type: Optional[str] = None,
    limit: int = Query(100, ge=1, le=1000),
    kg: KnowledgeGraphSystem = Depends(get_kg_system),
):
    """获取实体列表"""
    try:
        # 构建查询参数
        kwargs = {}
        if name:
            kwargs["name"] = name
        if entity_type:
            kwargs["entity_type"] = EntityType.from_string(entity_type)

        # 查找实体
        entities = kg.find_entities(**kwargs)

        # 限制数量
        entities = entities[:limit]

        # 返回实体字典
        return [entity.to_dict() for entity in entities]

    except Exception as e:
        logger.error(f"获取实体时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/entities/{entity_id}", response_model=Dict[str, Any])
async def get_entity(entity_id: str, kg: KnowledgeGraphSystem = Depends(get_kg_system)) -> Any:
    """获取实体详情"""
    try:
        # 查找实体
        entities = kg.find_entities(id=entity_id)

        if entities:
            return entities[0].to_dict()
        raise HTTPException(status_code=404, detail=f"实体未找到: {entity_id}")

    except Exception as e:
        logger.error(f"获取实体时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.put("/api/entities/{entity_id}", response_model=Dict[str, Any])
async def update_entity(
    entity_id: str, entity_update: Dict[str, Any], kg: KnowledgeGraphSystem = Depends(get_kg_system)
):
    """更新实体属性"""
    try:
        # 检查实体是否存在
        entities = kg.find_entities(id=entity_id)

        if not entities:
            raise HTTPException(status_code=404, detail=f"实体未找到: {entity_id}")

        # 更新实体
        success = kg.update_entity(entity_id, entity_update)

        if success:
            # 获取更新后的实体
            updated_entities = kg.find_entities(id=entity_id)
            return {"success": True, "entity": updated_entities[0].to_dict()}
        raise HTTPException(status_code=500, detail="更新实体失败")

    except Exception as e:
        logger.error(f"更新实体时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.delete("/api/entities/{entity_id}", response_model=Dict[str, Any])
async def delete_entity(entity_id: str, kg: KnowledgeGraphSystem = Depends(get_kg_system)) -> Any:
    """删除实体"""
    try:
        # 删除实体
        success = kg.delete_entity(entity_id)

        if success:
            return {"success": True, "message": f"实体 {entity_id} 已成功删除"}
        raise HTTPException(status_code=404, detail=f"实体未找到或删除失败: {entity_id}")

    except Exception as e:
        logger.error(f"删除实体时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


# 关系 API 端点 #


@app.post("/api/relationships", response_model=Dict[str, Any])
async def create_relationship(
    relationship: RelationshipModel, kg: KnowledgeGraphSystem = Depends(get_kg_system)
):
    """创建新关系"""
    try:
        # 检查源实体和目标实体是否存在
        source_entities = kg.find_entities(id=relationship.source_id)
        target_entities = kg.find_entities(id=relationship.target_id)

        if not source_entities:
            raise HTTPException(status_code=404, detail=f"源实体未找到: {relationship.source_id}")

        if not target_entities:
            raise HTTPException(status_code=404, detail=f"目标实体未找到: {relationship.target_id}")

        # 创建关系对象
        relationship_obj = Relationship(
            id="",  # 会自动生成ID
            source_id=relationship.source_id,
            target_id=relationship.target_id,
            relationship_type=RelationshipType.from_string(relationship.relationship_type),
            properties=relationship.properties,
        )

        # 添加到知识图谱
        _, relationships = kg.add_entities_and_relationships([], [relationship_obj])

        if relationships:
            return {"success": True, "relationship": relationships[0]}
        raise HTTPException(status_code=500, detail="创建关系失败")

    except Exception as e:
        logger.error(f"创建关系时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/relationships", response_model=List[Dict[str, Any]])
async def get_relationships(
    source_id: Optional[str] = None,
    target_id: Optional[str] = None,
    relationship_type: Optional[str] = None,
    limit: int = Query(100, ge=1, le=1000),
    kg: KnowledgeGraphSystem = Depends(get_kg_system),
):
    """获取关系列表"""
    try:
        # 构建查询参数
        kwargs = {}
        if source_id:
            kwargs["source_id"] = source_id
        if target_id:
            kwargs["target_id"] = target_id
        if relationship_type:
            kwargs["relationship_type"] = RelationshipType.from_string(relationship_type)

        # 查找关系
        relationships = kg.find_relationships(**kwargs)

        # 限制数量
        relationships = relationships[:limit]

        # 返回关系字典
        return [relationship.to_dict() for relationship in relationships]

    except Exception as e:
        logger.error(f"获取关系时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/relationships/{relationship_id}", response_model=Dict[str, Any])
async def get_relationship(
    relationship_id: str, kg: KnowledgeGraphSystem = Depends(get_kg_system)
) -> Any:
    """获取关系详情"""
    try:
        # 查找关系
        relationships = kg.find_relationships(id=relationship_id)

        if relationships:
            return relationships[0].to_dict()
        raise HTTPException(status_code=404, detail=f"关系未找到: {relationship_id}")

    except Exception as e:
        logger.error(f"获取关系时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.put("/api/relationships/{relationship_id}", response_model=Dict[str, Any])
async def update_relationship(
    relationship_id: str,
    relationship_update: Dict[str, Any],
    kg: KnowledgeGraphSystem = Depends(get_kg_system),
):
    """更新关系属性"""
    try:
        # 检查关系是否存在
        relationships = kg.find_relationships(id=relationship_id)

        if not relationships:
            raise HTTPException(status_code=404, detail=f"关系未找到: {relationship_id}")

        # 更新关系
        success = kg.update_relationship(relationship_id, relationship_update)

        if success:
            # 获取更新后的关系
            updated_relationships = kg.find_relationships(id=relationship_id)
            return {"success": True, "relationship": updated_relationships[0].to_dict()}
        raise HTTPException(status_code=500, detail="更新关系失败")

    except Exception as e:
        logger.error(f"更新关系时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.delete("/api/relationships/{relationship_id}", response_model=Dict[str, Any])
async def delete_relationship(
    relationship_id: str, kg: KnowledgeGraphSystem = Depends(get_kg_system)
):
    """删除关系"""
    try:
        # 删除关系
        success = kg.delete_relationship(relationship_id)

        if success:
            return {"success": True, "message": f"关系 {relationship_id} 已成功删除"}
        raise HTTPException(status_code=404, detail=f"关系未找到或删除失败: {relationship_id}")

    except Exception as e:
        logger.error(f"删除关系时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


# 查询 API 端点 #


@app.post("/api/query", response_model=List[Dict[str, Any]])
async def query_graph(
    query_params: QueryModel, kg: KnowledgeGraphSystem = Depends(get_kg_system)
) -> Any:
    """图谱查询"""
    try:
        # 执行查询
        results = kg.query_graph(query_params.conditions, query_params.limit)

        return results

    except Exception as e:
        logger.error(f"查询图谱时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/query/pattern", response_model=List[Dict[str, List[Dict[str, Any]]]])
async def pattern_query(
    pattern_query: PatternQueryModel, kg: KnowledgeGraphSystem = Depends(get_kg_system)
):
    """模式查询"""
    try:
        # 执行模式查询
        results = kg.execute_pattern_query(pattern_query.pattern, pattern_query.limit)

        return results

    except Exception as e:
        logger.error(f"执行模式查询时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


_CYPHER_READ_START = re.compile(
    r"^\s*(MATCH|RETURN|OPTIONAL\s+MATCH|WITH|UNWIND|EXPLAIN|PROFILE)\b", re.IGNORECASE
)
_CYPHER_WRITE_ANYWHERE = re.compile(
    r"\b(CREATE|DELETE|DETACH\s+DELETE|SET|MERGE|REMOVE|DROP|CALL|LOAD\s+CSV|FOREACH)\b",
    re.IGNORECASE,
)


@app.post("/api/query/cypher", response_model=List[Dict])
async def cypher_query(
    cypher_query: CypherQueryModel, kg: KnowledgeGraphSystem = Depends(get_kg_system)
):
    """Cypher查询（仅支持Neo4j存储，只读 — 双层校验）"""
    if not _CYPHER_READ_START.match(cypher_query.query):
        raise HTTPException(
            status_code=403,
            detail="Only read-only Cypher queries (MATCH/RETURN/WITH/UNWIND) are allowed",
        )
    if _CYPHER_WRITE_ANYWHERE.search(cypher_query.query):
        raise HTTPException(
            status_code=403,
            detail="Write operations (CREATE/DELETE/SET/MERGE/REMOVE/DROP/CALL/LOAD CSV/FOREACH) are not allowed",
        )
    try:
        results = kg.execute_cypher_query(cypher_query.query, cypher_query.params)

        return results

    except TypeError as e:
        if "Cypher queries are only supported with Neo4j storage" in str(e):
            raise HTTPException(status_code=400, detail="Cypher查询仅支持Neo4j存储")
        else:
            raise HTTPException(status_code=500, detail=str(e))

    except Exception as e:
        logger.error(f"执行Cypher查询时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/query/cypher-like", response_model=Dict[str, Any])
async def cypher_like_query(
    query_data: CypherLikeQueryModel, kg: KnowledgeGraphSystem = Depends(get_kg_system)
):
    """类Cypher查询（支持所有存储）"""
    try:
        # 执行类Cypher查询
        results = kg.execute_cypher_like_query(query_data.query)

        return results

    except Exception as e:
        logger.error(f"执行类Cypher查询时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/entity-neighborhood", response_model=Dict[str, Any])
async def get_entity_neighborhood(
    query_data: EntityNeighborhoodModel, kg: KnowledgeGraphSystem = Depends(get_kg_system)
):
    """获取实体邻域"""
    try:
        # 转换关系类型
        rel_types = None
        if query_data.rel_types:
            rel_types = [RelationshipType.from_string(rt) for rt in query_data.rel_types]

        # 获取实体邻域
        neighborhood = kg.get_entity_neighborhood(query_data.entity_id, query_data.depth, rel_types)

        return neighborhood

    except Exception as e:
        logger.error(f"获取实体邻域时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/paths/{source_id}/{target_id}", response_model=List[List[Dict[str, Any]]])
async def find_paths(
    source_id: str,
    target_id: str,
    max_depth: int = Query(3, ge=1, le=10),
    kg: KnowledgeGraphSystem = Depends(get_kg_system),
):
    """查找两个实体间的路径"""
    try:
        # 查找路径
        paths = kg.find_paths(source_id, target_id, max_depth)

        return paths

    except Exception as e:
        logger.error(f"查找路径时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


# 分析 API 端点 #


@app.get("/api/analysis/centrality", response_model=Dict[str, float])
async def analyze_centrality(kg: KnowledgeGraphSystem = Depends(get_kg_system)) -> Any:
    """分析实体中心性"""
    try:
        # 分析中心性
        centrality = kg.analyze_entity_centrality()

        return centrality

    except Exception as e:
        logger.error(f"分析实体中心性时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/analysis/communities", response_model=Dict[str, int])
async def detect_communities(kg: KnowledgeGraphSystem = Depends(get_kg_system)) -> Any:
    """检测社区结构"""
    try:
        # 检测社区
        communities = kg.detect_communities()

        return communities

    except Exception as e:
        logger.error(f"检测社区时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/analysis/infer-relationships", response_model=List[Dict[str, Any]])
async def infer_relationships(kg: KnowledgeGraphSystem = Depends(get_kg_system)) -> Any:
    """推断新关系"""
    try:
        # 推断关系
        inferred_relationships = kg.infer_new_relationships()

        return inferred_relationships

    except Exception as e:
        logger.error(f"推断关系时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/recommendations", response_model=List[Dict[str, Any]])
async def generate_recommendations(
    entity_id: Optional[str] = None, kg: KnowledgeGraphSystem = Depends(get_kg_system)
):
    """生成安全建议"""
    try:
        # 生成建议
        recommendations = kg.generate_security_recommendations(entity_id)

        return recommendations

    except Exception as e:
        logger.error(f"生成安全建议时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/report", response_model=Dict[str, Any])
async def generate_report(
    entity_id: Optional[str] = None, kg: KnowledgeGraphSystem = Depends(get_kg_system)
):
    """生成安全报告"""
    try:
        # 生成报告
        report = kg.generate_security_report(entity_id)

        return report

    except Exception as e:
        logger.error(f"生成安全报告时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


# 可视化 API 端点 #


@app.get("/api/visualization", response_class=HTMLResponse)
async def get_visualization(
    format: str = Query("html", description="可视化格式 (html, d3, cytoscape, graphml)"),
    kg: KnowledgeGraphSystem = Depends(get_kg_system),
):
    """获取图谱可视化"""
    try:
        # 获取可视化数据
        nodes, edges = kg.get_visualization_data()

        # 生成可视化
        visualization = kg.generate_visualization(nodes, edges, format)

        # 如果是HTML格式，直接返回
        if format == "html":
            return visualization

        # 否则返回JSON数据
        return JSONResponse(content=json.loads(visualization))

    except Exception as e:
        logger.error(f"生成可视化时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/visualization/clusters", response_class=HTMLResponse)
async def visualize_clusters(
    clusters: Dict[str, int], kg: KnowledgeGraphSystem = Depends(get_kg_system)
):
    """可视化聚类结果"""
    try:
        # 生成聚类可视化
        visualization = kg.visualize_clusters(clusters)

        return visualization

    except Exception as e:
        logger.error(f"可视化聚类时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


# 集成 API 端点 #


@app.post("/api/integrate/binary", response_model=Dict[str, Any])
async def integrate_binary_analysis(
    analysis_data: BinaryAnalysisModel, kg: KnowledgeGraphSystem = Depends(get_kg_system)
):
    """从二进制分析结果集成知识"""
    try:
        # 从二进制分析集成
        entities, relationships = kg.integrate_from_binary_analysis(analysis_data.analysis_result)

        return {
            "success": True,
            "entities_count": len(entities),
            "relationships_count": len(relationships),
        }

    except Exception as e:
        logger.error(f"集成二进制分析结果时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/integrate/vulnerability", response_model=Dict[str, Any])
async def integrate_vulnerability_report(
    report_data: VulnerabilityReportModel, kg: KnowledgeGraphSystem = Depends(get_kg_system)
):
    """从漏洞报告集成知识"""
    try:
        # 从漏洞报告集成
        entities, relationships = kg.integrate_from_vulnerability_report(report_data.report_data)

        return {
            "success": True,
            "entities_count": len(entities),
            "relationships_count": len(relationships),
        }

    except Exception as e:
        logger.error(f"集成漏洞报告时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/integrate/batch", response_model=Dict[str, Any])
async def integrate_batch(
    data_items: List[Dict[str, Any]], kg: KnowledgeGraphSystem = Depends(get_kg_system)
):
    """批量集成知识"""
    try:
        # 准备批量集成数据
        batch_data = []
        for item in data_items:
            data_type = item.get("type")
            source_data = item.get("data")
            if data_type and source_data:
                batch_data.append((data_type, source_data))

        # 批量集成
        entities, relationships = kg.integrate_knowledge_batch(batch_data)

        return {
            "success": True,
            "entities_count": len(entities),
            "relationships_count": len(relationships),
        }

    except Exception as e:
        logger.error(f"批量集成知识时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


# 管理 API 端点 #


@app.post("/api/graph/save", response_model=Dict[str, Any])
async def save_graph(
    filepath: Optional[str] = None, kg: KnowledgeGraphSystem = Depends(get_kg_system)
):
    """保存图谱"""
    try:
        # 保存图谱
        success = kg.save_graph(filepath)

        if success:
            return {"success": True, "message": "图谱已成功保存"}
        raise HTTPException(status_code=500, detail="保存图谱失败")

    except Exception as e:
        logger.error(f"保存图谱时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/graph/load", response_model=Dict[str, Any])
async def load_graph(
    filepath: Optional[str] = None, kg: KnowledgeGraphSystem = Depends(get_kg_system)
):
    """加载图谱"""
    try:
        # 加载图谱
        success = kg.load_graph(filepath)

        if success:
            return {"success": True, "message": "图谱已成功加载"}
        raise HTTPException(status_code=500, detail="加载图谱失败")

    except Exception as e:
        logger.error(f"加载图谱时出错: {e!s}")
        raise HTTPException(status_code=500, detail=str(e))


@app.on_event("shutdown")
async def shutdown_event() -> None:
    """应用关闭时执行"""
    global kg_system

    if kg_system:
        kg_system.close()
        logger.info("知识图谱系统已关闭")


# 启动应用
if __name__ == "__main__":
    import uvicorn

    # 获取端口
    port = int(os.environ.get("KG_API_PORT", 8000))

    # 启动服务
    uvicorn.run(app, host="0.0.0.0", port=port)
