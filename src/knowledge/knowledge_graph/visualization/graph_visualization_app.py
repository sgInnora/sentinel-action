"""
知识图谱可视化Web应用组件
-----------------------

提供知识图谱的Web可视化功能，包括交互式图谱、过滤、搜索和详情查看功能。
可作为独立应用运行，也可以集成到现有Web应用中。
"""

import argparse
import datetime
import json
import logging
import os
import tempfile
import time
import webbrowser
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi import Path as PathParam
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from src.core.config import get_cors_origins

from ..entity_model import Entity, EntityType, Relationship
from ..entity_model import RelationshipType as RelationType
from .graph_visualizer import GraphVisualizer


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class GraphVisualizationApp:
    """知识图谱可视化Web应用"""

    def __init__(
        self,
        nodes: List[Dict[str, Any]] = None,
        edges: List[Dict[str, Any]] = None,
        title: str = "Knowledge Graph Visualization",
        host: str = "127.0.0.1",
        port: int = 8088,
        static_dir: Optional[str] = None,
    ):
        """
        初始化知识图谱可视化Web应用

        Args:
            nodes: 节点列表
            edges: 边列表
            title: 可视化标题
            host: 主机
            port: 端口
            static_dir: 静态文件目录
        """
        self.visualizer = GraphVisualizer()
        self.nodes = nodes or []
        self.edges = edges or []
        self.title = title
        self.host = host
        self.port = port
        self.static_dir = static_dir

        # 创建临时目录存放资源文件
        if not self.static_dir:
            self.temp_dir = tempfile.TemporaryDirectory()
            self.static_dir = self.temp_dir.name

        # 创建FastAPI应用
        self.app = FastAPI(
            title="Knowledge Graph Visualization",
            description="Interactive Knowledge Graph Visualization",
            version="1.0.0",
        )

        # 添加CORS中间件
        self.app.add_middleware(
            CORSMiddleware,
            allow_origins=get_cors_origins(),
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

        # 注册路由
        self._register_routes()

    def _register_routes(self) -> Any:
        """注册API路由"""

        @self.app.get("/", response_class=HTMLResponse)
        async def get_visualization() -> Any:
            """获取可视化HTML页面"""
            html = self.visualizer.generate_html_visualization(self.nodes, self.edges, self.title)
            return html

        @self.app.get("/api/graph", response_model=Dict[str, Any])
        async def get_graph_data() -> Any:
            """获取图谱数据"""
            return {"nodes": self.nodes, "edges": self.edges}

        @self.app.get("/api/graph/d3", response_model=Dict[str, Any])
        async def get_d3_data() -> Any:
            """获取D3.js格式图谱数据"""
            return self.visualizer.generate_d3_json(self.nodes, self.edges)

        @self.app.get("/api/graph/cytoscape", response_model=List[Dict[str, Any]])
        async def get_cytoscape_data() -> Any:
            """获取Cytoscape.js格式图谱数据"""
            return self.visualizer.generate_cytoscape_json(self.nodes, self.edges)

        @self.app.get("/api/graph/gephi", response_model=Dict[str, Any])
        async def get_gephi_data() -> Any:
            """获取Gephi格式图谱数据"""
            return self.visualizer.generate_gephi_json(self.nodes, self.edges)

        @self.app.get("/api/node/{node_id}", response_model=Dict[str, Any])
        async def get_node(node_id: str = PathParam(...)) -> Any:
            """获取节点详情"""
            node = next((n for n in self.nodes if n["id"] == node_id), None)
            if not node:
                raise HTTPException(status_code=404, detail=f"Node {node_id} not found")
            return node

        @self.app.get("/api/edge/{edge_id}", response_model=Dict[str, Any])
        async def get_edge(edge_id: str = PathParam(...)) -> Any:
            """获取边详情"""
            edge = next((e for e in self.edges if e["id"] == edge_id), None)
            if not edge:
                raise HTTPException(status_code=404, detail=f"Edge {edge_id} not found")
            return edge

        @self.app.get("/api/filter/nodes", response_model=List[Dict[str, Any]])
        async def filter_nodes(
            type: Optional[str] = Query(None, description="Node type"),
            name: Optional[str] = Query(None, description="Node name (substring match)"),
        ):
            """过滤节点"""
            filtered_nodes = self.nodes

            if type:
                filtered_nodes = [n for n in filtered_nodes if n["type"] == type]

            if name:
                filtered_nodes = [n for n in filtered_nodes if name.lower() in n["name"].lower()]

            return filtered_nodes

        @self.app.get("/api/filter/edges", response_model=List[Dict[str, Any]])
        async def filter_edges(
            type: Optional[str] = Query(None, description="Edge type"),
            source_id: Optional[str] = Query(None, description="Source node ID"),
            target_id: Optional[str] = Query(None, description="Target node ID"),
        ):
            """过滤边"""
            filtered_edges = self.edges

            if type:
                filtered_edges = [e for e in filtered_edges if e["type"] == type]

            if source_id:
                filtered_edges = [e for e in filtered_edges if e["source"] == source_id]

            if target_id:
                filtered_edges = [e for e in filtered_edges if e["target"] == target_id]

            return filtered_edges

        @self.app.get("/api/node-types", response_model=List[str])
        async def get_node_types() -> Any:
            """获取节点类型列表"""
            return list(set(n["type"] for n in self.nodes))

        @self.app.get("/api/edge-types", response_model=List[str])
        async def get_edge_types() -> Any:
            """获取边类型列表"""
            return list(set(e["type"] for e in self.edges))

        @self.app.get("/api/search", response_model=Dict[str, List[Dict[str, Any]]])
        async def search_graph(query: str = Query(..., description="Search query")) -> Any:
            """搜索图谱"""
            query_lower = query.lower()

            # 查找匹配的节点
            matching_nodes = [
                n
                for n in self.nodes
                if query_lower in n["name"].lower()
                or any(
                    str(v).lower().find(query_lower) >= 0
                    for v in n.get("properties", {}).values()
                    if isinstance(v, (str, int, float, bool))
                )
            ]

            # 查找匹配的边
            matching_edges = [
                e
                for e in self.edges
                if query_lower in e["type"].lower()
                or any(
                    str(v).lower().find(query_lower) >= 0
                    for v in e.get("properties", {}).values()
                    if isinstance(v, (str, int, float, bool))
                )
            ]

            return {"nodes": matching_nodes, "edges": matching_edges}

        @self.app.get("/api/subgraph/{node_id}", response_model=Dict[str, Any])
        async def get_subgraph(
            node_id: str = PathParam(...),
            depth: int = Query(1, ge=1, le=3, description="Neighborhood depth"),
        ):
            """获取节点的子图（邻域）"""
            # 找到中心节点
            center_node = next((n for n in self.nodes if n["id"] == node_id), None)
            if not center_node:
                raise HTTPException(status_code=404, detail=f"Node {node_id} not found")

            # 使用BFS查找邻域
            subgraph_nodes = {node_id: center_node}
            subgraph_edges = {}

            # BFS队列: (节点ID, 当前深度)
            queue = [(node_id, 0)]
            visited = {node_id}

            while queue:
                current_id, current_depth = queue.pop(0)

                # 如果已达到最大深度，不再继续
                if current_depth >= depth:
                    continue

                # 查找与当前节点相关的边
                connected_edges = [
                    e for e in self.edges if e["source"] == current_id or e["target"] == current_id
                ]

                for edge in connected_edges:
                    # 添加边到子图
                    if edge["id"] not in subgraph_edges:
                        subgraph_edges[edge["id"]] = edge

                    # 确定下一个节点
                    next_id = edge["target"] if edge["source"] == current_id else edge["source"]

                    # 如果已访问，跳过
                    if next_id in visited:
                        continue

                    # 添加节点到子图
                    next_node = next((n for n in self.nodes if n["id"] == next_id), None)
                    if next_node:
                        subgraph_nodes[next_id] = next_node

                        # 加入队列继续搜索
                        queue.append((next_id, current_depth + 1))
                        visited.add(next_id)

            return {"nodes": list(subgraph_nodes.values()), "edges": list(subgraph_edges.values())}

        @self.app.get("/api/export", response_class=FileResponse)
        async def export_graph(
            format: str = Query(
                "json", description="Export format (json, d3, cytoscape, gephi, graphml)"
            ),
        ):
            """导出图谱数据"""
            filename = f"graph_export_{int(time.time())}"

            if format == "json":
                data = {"nodes": self.nodes, "edges": self.edges}
                filepath = os.path.join(self.static_dir, f"{filename}.json")
                with open(filepath, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2)

            elif format == "d3":
                data = self.visualizer.generate_d3_json(self.nodes, self.edges)
                filepath = os.path.join(self.static_dir, f"{filename}_d3.json")
                with open(filepath, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2)

            elif format == "cytoscape":
                data = self.visualizer.generate_cytoscape_json(self.nodes, self.edges)
                filepath = os.path.join(self.static_dir, f"{filename}_cytoscape.json")
                with open(filepath, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2)

            elif format == "gephi":
                data = self.visualizer.generate_gephi_json(self.nodes, self.edges)
                filepath = os.path.join(self.static_dir, f"{filename}_gephi.json")
                with open(filepath, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2)

            elif format == "graphml":
                data = self.visualizer.generate_graph_ml(self.nodes, self.edges)
                filepath = os.path.join(self.static_dir, f"{filename}.graphml")
                with open(filepath, "w", encoding="utf-8") as f:
                    f.write(data)

            else:
                raise HTTPException(status_code=400, detail=f"Unsupported format: {format}")

            return filepath

        @self.app.get("/api/component", response_class=HTMLResponse)
        async def get_react_component() -> Any:
            """获取React组件"""
            return self.visualizer.generate_react_visualization_component(self.nodes, self.edges)

    def set_graph_data(self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]) -> None:
        """
        设置图谱数据

        Args:
            nodes: 节点列表
            edges: 边列表
        """
        self.nodes = nodes
        self.edges = edges
        logger.info(f"已设置图谱数据: {len(nodes)} 个节点, {len(edges)} 条边")

    def add_node(self, node: Dict[str, Any]) -> None:
        """
        添加节点

        Args:
            node: 节点数据
        """
        # 检查ID是否已存在
        if any(n["id"] == node["id"] for n in self.nodes):
            # 更新现有节点
            for i, n in enumerate(self.nodes):
                if n["id"] == node["id"]:
                    self.nodes[i] = node
                    break
            logger.info(f"更新节点: {node['id']} ({node['name']})")
        else:
            # 添加新节点
            self.nodes.append(node)
            logger.info(f"添加节点: {node['id']} ({node['name']})")

    def add_edge(self, edge: Dict[str, Any]) -> None:
        """
        添加边

        Args:
            edge: 边数据
        """
        # 检查ID是否已存在
        if any(e["id"] == edge["id"] for e in self.edges):
            # 更新现有边
            for i, e in enumerate(self.edges):
                if e["id"] == edge["id"]:
                    self.edges[i] = edge
                    break
            logger.info(f"更新边: {edge['id']} ({edge['type']})")
        else:
            # 添加新边
            self.edges.append(edge)
            logger.info(f"添加边: {edge['id']} ({edge['type']})")

    def remove_node(self, node_id: str) -> bool:
        """
        删除节点

        Args:
            node_id: 节点ID

        Returns:
            是否成功删除
        """
        # 查找节点
        node_index = next((i for i, n in enumerate(self.nodes) if n["id"] == node_id), None)
        if node_index is None:
            logger.warning(f"节点不存在: {node_id}")
            return False

        # 删除节点
        self.nodes.pop(node_index)

        # 删除相关的边
        self.edges = [e for e in self.edges if e["source"] != node_id and e["target"] != node_id]

        logger.info(f"删除节点 {node_id} 及其相关边")
        return True

    def remove_edge(self, edge_id: str) -> bool:
        """
        删除边

        Args:
            edge_id: 边ID

        Returns:
            是否成功删除
        """
        # 查找边
        edge_index = next((i for i, e in enumerate(self.edges) if e["id"] == edge_id), None)
        if edge_index is None:
            logger.warning(f"边不存在: {edge_id}")
            return False

        # 删除边
        self.edges.pop(edge_index)

        logger.info(f"删除边 {edge_id}")
        return True

    def add_entity(self, entity: Entity) -> None:
        """
        添加实体

        Args:
            entity: 实体对象
        """
        # 转换为节点数据
        node = {
            "id": entity.id,
            "name": entity.name,
            "type": entity.entity_type.value,
            "properties": entity.properties.copy(),
        }

        # 添加节点
        self.add_node(node)

    def add_relationship(self, relationship: Relationship) -> None:
        """
        添加关系

        Args:
            relationship: 关系对象
        """
        # 转换为边数据
        edge = {
            "id": relationship.id,
            "source": relationship.source_id,
            "target": relationship.target_id,
            "type": relationship.relationship_type.value,
            "properties": relationship.properties.copy(),
        }

        # 添加边
        self.add_edge(edge)

    def save_graph_data(self, filepath: str) -> bool:
        """
        保存图谱数据到文件

        Args:
            filepath: 文件路径

        Returns:
            是否成功保存
        """
        try:
            data = {
                "nodes": self.nodes,
                "edges": self.edges,
                "metadata": {
                    "title": self.title,
                    "saved_at": datetime.datetime.now().isoformat(),
                    "node_count": len(self.nodes),
                    "edge_count": len(self.edges),
                },
            }

            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)

            logger.info(f"图谱数据已保存到 {filepath}")
            return True

        except Exception as e:
            logger.error(f"保存图谱数据时出错: {e}")
            return False

    def load_graph_data(self, filepath: str) -> bool:
        """
        从文件加载图谱数据

        Args:
            filepath: 文件路径

        Returns:
            是否成功加载
        """
        try:
            with open(filepath, encoding="utf-8") as f:
                data = json.load(f)

            if isinstance(data, dict) and "nodes" in data and "edges" in data:
                self.nodes = data["nodes"]
                self.edges = data["edges"]

                if "metadata" in data and "title" in data["metadata"]:
                    self.title = data["metadata"]["title"]

                logger.info(
                    f"从 {filepath} 加载了图谱数据: {len(self.nodes)} 个节点, {len(self.edges)} 条边"
                )
                return True

            logger.error(f"文件 {filepath} 格式不正确")
            return False

        except Exception as e:
            logger.error(f"加载图谱数据时出错: {e}")
            return False

    def get_graph_statistics(self) -> Dict[str, Any]:
        """
        获取图谱统计信息

        Returns:
            统计信息
        """
        # 节点类型分布
        node_type_counts = {}
        for node in self.nodes:
            node_type = node.get("type", "unknown")
            node_type_counts[node_type] = node_type_counts.get(node_type, 0) + 1

        # 边类型分布
        edge_type_counts = {}
        for edge in self.edges:
            edge_type = edge.get("type", "unknown")
            edge_type_counts[edge_type] = edge_type_counts.get(edge_type, 0) + 1

        # 计算平均度数
        node_degrees = {}
        for edge in self.edges:
            source = edge.get("source")
            target = edge.get("target")

            if source:
                node_degrees[source] = node_degrees.get(source, 0) + 1
            if target:
                node_degrees[target] = node_degrees.get(target, 0) + 1

        avg_degree = sum(node_degrees.values()) / len(node_degrees) if node_degrees else 0

        return {
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "node_type_distribution": node_type_counts,
            "edge_type_distribution": edge_type_counts,
            "average_degree": avg_degree,
            "isolated_nodes": len(self.nodes) - len(node_degrees),
            "connected_components": None,  # 需要更复杂的计算
            "density": (
                len(self.edges) / (len(self.nodes) * (len(self.nodes) - 1))
                if len(self.nodes) > 1
                else 0
            ),
        }

    def run(self, open_browser: bool = True) -> None:
        """
        运行可视化Web应用

        Args:
            open_browser: 是否自动打开浏览器
        """
        # 复制静态文件
        app_url = f"http://{self.host}:{self.port}"

        # 如果设置了自动打开浏览器，则启动浏览器
        if open_browser:
            try:
                webbrowser.open(app_url)
                logger.info(f"已在浏览器中打开可视化: {app_url}")
            except Exception as e:
                logger.warning(f"无法自动打开浏览器: {e}")

        # 运行FastAPI应用
        logger.info(f"知识图谱可视化应用已启动: {app_url}")
        uvicorn.run(self.app, host=self.host, port=self.port)

    def shutdown(self) -> None:
        """关闭可视化应用"""
        # 清理临时目录
        if hasattr(self, "temp_dir"):
            try:
                self.temp_dir.cleanup()
                logger.info("临时目录已清理")
            except Exception as e:
                logger.warning(f"清理临时目录时出错: {e}")


# 命令行入口
def main() -> None:
    """命令行入口"""
    parser = argparse.ArgumentParser(description="Knowledge Graph Visualization")
    parser.add_argument("--input", "-i", type=str, help="Input graph data file (JSON)")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Host to bind")
    parser.add_argument("--port", "-p", type=int, default=8088, help="Port to bind")
    parser.add_argument(
        "--title",
        "-t",
        type=str,
        default="Knowledge Graph Visualization",
        help="Visualization title",
    )
    parser.add_argument(
        "--no-browser", action="store_true", help="Don't open browser automatically"
    )

    args = parser.parse_args()

    # 创建可视化应用
    app = GraphVisualizationApp(title=args.title, host=args.host, port=args.port)

    # 如果提供了输入文件，加载图谱数据
    if args.input:
        if not app.load_graph_data(args.input):
            print(f"Error loading graph data from {args.input}")
            return

    try:
        # 运行应用
        app.run(open_browser=not args.no_browser)
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        app.shutdown()


if __name__ == "__main__":
    main()
