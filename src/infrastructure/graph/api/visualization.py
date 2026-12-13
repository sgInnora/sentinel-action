"""
知识图谱可视化组件模块

提供知识图谱的可视化组件，支持不同的布局算法、主题和交互模式。
可以生成静态的SVG图像或交互式的Web组件。
"""

import base64
import colorsys
import datetime
import json
import logging
import math
import os
import random
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

# 导入核心组件
from ..core.entity_model import EntityModel, EntityType
from ..core.graph_query import GraphQuery
from ..core.relation_model import RelationModel, RelationType


# 设置日志
logger = logging.getLogger(__name__)


class GraphLayoutAlgorithm(StrEnum):
    """图布局算法枚举"""

    FORCE_DIRECTED = "force_directed"  # 力导向布局
    CIRCULAR = "circular"  # 圆形布局
    HIERARCHICAL = "hierarchical"  # 层次布局
    RADIAL = "radial"  # 辐射布局
    GRID = "grid"  # 网格布局


class GraphTheme(StrEnum):
    """图主题枚举"""

    LIGHT = "light"  # 浅色主题
    DARK = "dark"  # 深色主题
    CONTRAST = "contrast"  # 高对比度主题
    COLORFUL = "colorful"  # 多彩主题
    MONOCHROME = "mono"  # 单色主题


@dataclass
class NodeStyle:
    """节点样式"""

    size: int = 30  # 节点大小
    color: str = "#5b8ff9"  # 节点颜色
    border_color: str = "#ffffff"  # 边框颜色
    border_width: int = 2  # 边框宽度
    label_font_size: int = 12  # 标签字体大小
    label_color: str = "#333333"  # 标签颜色
    label_position: str = "bottom"  # 标签位置
    icon: Optional[str] = None  # 图标（可选）
    shape: str = "circle"  # 形状（circle, rect, triangle, diamond, etc.）
    opacity: float = 1.0  # 不透明度


@dataclass
class EdgeStyle:
    """边样式"""

    width: int = 2  # 线宽
    color: str = "#aaa"  # 线颜色
    style: str = "solid"  # 线型（solid, dashed, dotted）
    arrow_size: int = 10  # 箭头大小
    label_font_size: int = 10  # 标签字体大小
    label_color: str = "#666666"  # 标签颜色
    curve: float = 0.0  # 曲率（0为直线）
    opacity: float = 0.8  # 不透明度


@dataclass
class VisualizationConfig:
    """可视化配置"""

    width: int = 800  # 宽度
    height: int = 600  # 高度
    layout: GraphLayoutAlgorithm = GraphLayoutAlgorithm.FORCE_DIRECTED  # 布局算法
    theme: GraphTheme = GraphTheme.LIGHT  # 主题
    background_color: str = "#ffffff"  # 背景颜色
    show_legend: bool = True  # 显示图例
    interactive: bool = True  # 是否交互式
    node_style: NodeStyle = field(default_factory=NodeStyle)  # 节点样式
    edge_style: EdgeStyle = field(default_factory=EdgeStyle)  # 边样式
    max_nodes: int = 100  # 最大节点数
    max_edges: int = 200  # 最大边数
    node_spacing: int = 50  # 节点间距
    show_labels: bool = True  # 显示标签
    entity_type_colors: Dict[str, str] = field(default_factory=dict)  # 实体类型颜色
    relation_type_colors: Dict[str, str] = field(default_factory=dict)  # 关系类型颜色
    zoom_level: float = 1.0  # 缩放级别
    center_x: Optional[float] = None  # 中心X坐标
    center_y: Optional[float] = None  # 中心Y坐标
    highlight_nodes: List[str] = field(default_factory=list)  # 高亮节点
    highlight_edges: List[str] = field(default_factory=list)  # 高亮边

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        result = {
            "width": self.width,
            "height": self.height,
            "layout": self.layout.value,
            "theme": self.theme.value,
            "background_color": self.background_color,
            "show_legend": self.show_legend,
            "interactive": self.interactive,
            "node_style": {
                "size": self.node_style.size,
                "color": self.node_style.color,
                "border_color": self.node_style.border_color,
                "border_width": self.node_style.border_width,
                "label_font_size": self.node_style.label_font_size,
                "label_color": self.node_style.label_color,
                "label_position": self.node_style.label_position,
                "shape": self.node_style.shape,
                "opacity": self.node_style.opacity,
            },
            "edge_style": {
                "width": self.edge_style.width,
                "color": self.edge_style.color,
                "style": self.edge_style.style,
                "arrow_size": self.edge_style.arrow_size,
                "label_font_size": self.edge_style.label_font_size,
                "label_color": self.edge_style.label_color,
                "curve": self.edge_style.curve,
                "opacity": self.edge_style.opacity,
            },
            "max_nodes": self.max_nodes,
            "max_edges": self.max_edges,
            "node_spacing": self.node_spacing,
            "show_labels": self.show_labels,
            "entity_type_colors": self.entity_type_colors,
            "relation_type_colors": self.relation_type_colors,
            "zoom_level": self.zoom_level,
        }

        if self.center_x is not None and self.center_y is not None:
            result["center"] = {"x": self.center_x, "y": self.center_y}

        if self.highlight_nodes:
            result["highlight_nodes"] = self.highlight_nodes

        if self.highlight_edges:
            result["highlight_edges"] = self.highlight_edges

        if self.node_style.icon:
            result["node_style"]["icon"] = self.node_style.icon

        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "VisualizationConfig":
        """从字典创建"""
        config = cls()

        if "width" in data:
            config.width = data["width"]

        if "height" in data:
            config.height = data["height"]

        if "layout" in data:
            config.layout = GraphLayoutAlgorithm(data["layout"])

        if "theme" in data:
            config.theme = GraphTheme(data["theme"])

        if "background_color" in data:
            config.background_color = data["background_color"]

        if "show_legend" in data:
            config.show_legend = data["show_legend"]

        if "interactive" in data:
            config.interactive = data["interactive"]

        if "node_style" in data:
            node_style = data["node_style"]
            if "size" in node_style:
                config.node_style.size = node_style["size"]
            if "color" in node_style:
                config.node_style.color = node_style["color"]
            if "border_color" in node_style:
                config.node_style.border_color = node_style["border_color"]
            if "border_width" in node_style:
                config.node_style.border_width = node_style["border_width"]
            if "label_font_size" in node_style:
                config.node_style.label_font_size = node_style["label_font_size"]
            if "label_color" in node_style:
                config.node_style.label_color = node_style["label_color"]
            if "label_position" in node_style:
                config.node_style.label_position = node_style["label_position"]
            if "icon" in node_style:
                config.node_style.icon = node_style["icon"]
            if "shape" in node_style:
                config.node_style.shape = node_style["shape"]
            if "opacity" in node_style:
                config.node_style.opacity = node_style["opacity"]

        if "edge_style" in data:
            edge_style = data["edge_style"]
            if "width" in edge_style:
                config.edge_style.width = edge_style["width"]
            if "color" in edge_style:
                config.edge_style.color = edge_style["color"]
            if "style" in edge_style:
                config.edge_style.style = edge_style["style"]
            if "arrow_size" in edge_style:
                config.edge_style.arrow_size = edge_style["arrow_size"]
            if "label_font_size" in edge_style:
                config.edge_style.label_font_size = edge_style["label_font_size"]
            if "label_color" in edge_style:
                config.edge_style.label_color = edge_style["label_color"]
            if "curve" in edge_style:
                config.edge_style.curve = edge_style["curve"]
            if "opacity" in edge_style:
                config.edge_style.opacity = edge_style["opacity"]

        if "max_nodes" in data:
            config.max_nodes = data["max_nodes"]

        if "max_edges" in data:
            config.max_edges = data["max_edges"]

        if "node_spacing" in data:
            config.node_spacing = data["node_spacing"]

        if "show_labels" in data:
            config.show_labels = data["show_labels"]

        if "entity_type_colors" in data:
            config.entity_type_colors = data["entity_type_colors"]

        if "relation_type_colors" in data:
            config.relation_type_colors = data["relation_type_colors"]

        if "zoom_level" in data:
            config.zoom_level = data["zoom_level"]

        if "center" in data:
            config.center_x = data["center"].get("x")
            config.center_y = data["center"].get("y")

        if "highlight_nodes" in data:
            config.highlight_nodes = data["highlight_nodes"]

        if "highlight_edges" in data:
            config.highlight_edges = data["highlight_edges"]

        return config

    @classmethod
    def create_theme(cls, theme: GraphTheme) -> "VisualizationConfig":
        """
        创建主题配置

        Args:
            theme: 主题

        Returns:
            配置实例
        """
        config = cls()
        config.theme = theme

        if theme == GraphTheme.LIGHT:
            config.background_color = "#ffffff"
            config.node_style.color = "#5b8ff9"
            config.node_style.border_color = "#ffffff"
            config.node_style.label_color = "#333333"
            config.edge_style.color = "#aaaaaa"
            config.edge_style.label_color = "#666666"

        elif theme == GraphTheme.DARK:
            config.background_color = "#242424"
            config.node_style.color = "#5b8ff9"
            config.node_style.border_color = "#333333"
            config.node_style.label_color = "#f0f0f0"
            config.edge_style.color = "#666666"
            config.edge_style.label_color = "#aaaaaa"

        elif theme == GraphTheme.CONTRAST:
            config.background_color = "#000000"
            config.node_style.color = "#ffffff"
            config.node_style.border_color = "#ff0000"
            config.node_style.label_color = "#ffffff"
            config.edge_style.color = "#ffffff"
            config.edge_style.label_color = "#ffffff"

        elif theme == GraphTheme.COLORFUL:
            config.background_color = "#f9f9f9"
            # 实体类型颜色会自动生成
            config.node_style.border_color = "#ffffff"
            config.node_style.label_color = "#333333"
            config.edge_style.color = "#666666"
            config.edge_style.label_color = "#666666"

        elif theme == GraphTheme.MONOCHROME:
            config.background_color = "#ffffff"
            config.node_style.color = "#555555"
            config.node_style.border_color = "#ffffff"
            config.node_style.label_color = "#333333"
            config.edge_style.color = "#888888"
            config.edge_style.label_color = "#666666"

        return config


class KnowledgeGraphVisualization:
    """知识图谱可视化"""

    def __init__(
        self, graph_query: GraphQuery, config: Optional[VisualizationConfig] = None
    ) -> None:
        """
        初始化知识图谱可视化

        Args:
            graph_query: 图查询组件
            config: 可视化配置(可选)
        """
        self.graph_query = graph_query
        self.config = config or VisualizationConfig()

        # 布局计算缓存
        self._layout_cache = {}

        # 实体和关系数据缓存
        self._entity_cache = {}
        self._relation_cache = {}

        # 分层渲染设置
        self._layer_thresholds = {
            "small": 100,  # 小规模图谱
            "medium": 500,  # 中等规模图谱
            "large": 1000,  # 大规模图谱
        }

        # 初始化实体类型和关系类型颜色
        self._init_type_colors()

    def _init_type_colors(self) -> None:
        """初始化类型颜色"""
        # 如果已有颜色配置，则不重新生成
        if self.config.entity_type_colors and self.config.relation_type_colors:
            return

        # 生成实体类型颜色
        entity_types = [t.value for t in EntityType]
        if not self.config.entity_type_colors:
            self.config.entity_type_colors = self._generate_colors(entity_types)

        # 生成关系类型颜色
        relation_types = [t.value for t in RelationType]
        if not self.config.relation_type_colors:
            self.config.relation_type_colors = self._generate_colors(relation_types)

    def _generate_colors(self, items: List[str]) -> Dict[str, str]:
        """
        为列表项生成颜色

        Args:
            items: 项目列表

        Returns:
            颜色字典
        """
        colors = {}
        count = len(items)

        for i, item in enumerate(items):
            # 使用HSL颜色空间生成均匀分布的颜色
            hue = i / count
            saturation = 0.7  # 固定饱和度
            lightness = 0.5  # 固定亮度

            # 转换为RGB，再转为十六进制
            r, g, b = colorsys.hls_to_rgb(hue, lightness, saturation)
            hex_color = f"#{int(r * 255):02x}{int(g * 255):02x}{int(b * 255):02x}"

            colors[item] = hex_color

        return colors

    def visualize_entity(
        self,
        entity_id: str,
        depth: int = 1,
        max_relations: int = 50,
        use_cache: bool = True,
        progressive_load: bool = False,
    ) -> Dict[str, Any]:
        """
        可视化实体及其关系，支持缓存和分层加载

        Args:
            entity_id: 实体ID
            depth: 关系深度
            max_relations: 最大关系数
            use_cache: 是否使用缓存
            progressive_load: 是否使用分层渐进式加载

        Returns:
            可视化数据
        """
        try:
            # 缓存键
            cache_key = f"entity_{entity_id}_d{depth}_r{max_relations}"

            # 检查缓存
            if use_cache and cache_key in self._layout_cache:
                logger.info(f"使用缓存的可视化数据: {cache_key}")
                return self._layout_cache[cache_key]

            # 获取实体
            if entity_id in self._entity_cache and use_cache:
                entity = self._entity_cache[entity_id]
            else:
                entity = self.graph_query.get_entity(entity_id)
                if entity and use_cache:
                    self._entity_cache[entity_id] = entity

            if not entity:
                raise ValueError(f"实体 {entity_id} 不存在")

            # 初始化节点和边集合
            nodes = {}
            edges = {}

            # 控制分层加载的性能参数
            batch_size = 20  # 每批次处理的关系数
            loading_interval = 0  # 批次间隔(毫秒)，可在交互模式中设置

            # 添加中心实体
            nodes[entity_id] = {
                "id": entity_id,
                "label": entity.name,
                "type": entity.entity_type.value,
                "properties": {
                    "description": entity.description,
                    "attributes": len(entity.attributes),
                },
            }

            # 如果深度为0，则只返回当前实体
            if depth <= 0:
                return self._create_visualization_data(nodes, edges)

            # 创建已访问集合
            visited = {entity_id}
            queue = [(entity_id, 0)]  # (实体ID, 当前深度)
            relation_count = 0

            # 广度优先遍历
            while queue and relation_count < max_relations:
                current_id, current_depth = queue.pop(0)

                # 获取关系
                relations = self.graph_query.get_entity_relations(current_id)

                for relation in relations:
                    # 检查是否达到关系数量限制
                    if relation_count >= max_relations:
                        break

                    relation_count += 1

                    # 添加关系
                    edges[relation.id] = {
                        "id": relation.id,
                        "source": relation.source_id,
                        "target": relation.target_id,
                        "label": relation.relation_type.value,
                        "type": relation.relation_type.value,
                        "properties": relation.properties or {},
                    }

                    # 处理相关实体
                    related_id = (
                        relation.target_id
                        if relation.source_id == current_id
                        else relation.source_id
                    )

                    # 如果实体未被访问，则添加
                    if related_id not in visited:
                        visited.add(related_id)

                        # 获取相关实体
                        related_entity = self.graph_query.get_entity(related_id)
                        if related_entity:
                            nodes[related_id] = {
                                "id": related_id,
                                "label": related_entity.name,
                                "type": related_entity.entity_type.value,
                                "properties": {
                                    "description": related_entity.description,
                                    "attributes": len(related_entity.attributes),
                                },
                            }

                            # 如果深度未达到限制，则将相关实体加入队列
                            if current_depth + 1 < depth:
                                queue.append((related_id, current_depth + 1))

            # 处理分层加载
            if progressive_load and max_relations > batch_size:
                # 创建分批次加载的节点和边
                total_nodes_count = len(nodes)
                total_edges_count = len(edges)

                logger.info(
                    f"开始分层加载: 总共 {total_nodes_count} 个节点, {total_edges_count} 个边"
                )

                # 确定图谱大小类别
                graph_size = self._determine_graph_size(total_nodes_count, total_edges_count)
                logger.info(f"图谱大小类别: {graph_size}")

                # 优化布局算法参数
                self._optimize_layout_params(graph_size)

            # 生成可视化数据
            result = self._create_visualization_data(nodes, edges)

            # 缓存结果
            if use_cache:
                self._layout_cache[cache_key] = result

            return result
        except Exception as e:
            logger.error(f"可视化实体 {entity_id} 失败: {e}")
            raise

    def _determine_graph_size(self, node_count: int, edge_count: int) -> str:
        """
        根据节点和边的数量确定图谱大小类别

        Args:
            node_count: 节点数量
            edge_count: 边数量

        Returns:
            图谱大小类别: 'small', 'medium', 'large'
        """
        # 综合考虑节点和边的数量
        total_elements = node_count + edge_count

        if total_elements < self._layer_thresholds["small"]:
            return "small"
        if total_elements < self._layer_thresholds["medium"]:
            return "medium"
        return "large"

    def _optimize_layout_params(self, graph_size: str) -> None:
        """
        根据图谱大小优化布局算法参数

        Args:
            graph_size: 图谱大小类别
        """
        if graph_size == "small":
            # 小规模图谱使用精细参数
            self.config.node_spacing = 50
            self._force_directed_iterations = 50
        elif graph_size == "medium":
            # 中等规模图谱使用平衡参数
            self.config.node_spacing = 30
            self._force_directed_iterations = 30
        else:
            # 大规模图谱使用性能优先参数
            self.config.node_spacing = 20
            self._force_directed_iterations = 15

    def visualize_query(self, query: Dict[str, Any], limit: int = 100) -> Dict[str, Any]:
        """
        可视化查询结果

        Args:
            query: 查询条件
            limit: 最大节点数

        Returns:
            可视化数据
        """
        try:
            # 执行查询
            entities, _ = self.graph_query.query_entities(
                filters=query.get("filters", {}),
                sorts=query.get("sorts", []),
                limit=limit,
                offset=0,
                include_relations=False,
            )

            # 初始化节点和边集合
            nodes = {}
            edges = {}

            # 添加实体节点
            for entity in entities:
                nodes[entity.id] = {
                    "id": entity.id,
                    "label": entity.name,
                    "type": entity.entity_type.value,
                    "properties": {
                        "description": entity.description,
                        "attributes": len(entity.attributes),
                    },
                }

                # 获取实体关系
                relations = self.graph_query.get_entity_relations(entity.id)

                # 过滤关系，只保留与当前实体集相关的关系
                for relation in relations:
                    source_id = relation.source_id
                    target_id = relation.target_id

                    # 如果源和目标都在实体集中，则添加关系
                    if source_id in nodes and target_id in nodes:
                        edges[relation.id] = {
                            "id": relation.id,
                            "source": source_id,
                            "target": target_id,
                            "label": relation.relation_type.value,
                            "type": relation.relation_type.value,
                            "properties": relation.properties or {},
                        }

            # 生成可视化数据
            return self._create_visualization_data(nodes, edges)
        except Exception as e:
            logger.error(f"可视化查询结果失败: {e}")
            raise

    def _create_visualization_data(
        self, nodes: Dict[str, Dict[str, Any]], edges: Dict[str, Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        创建可视化数据

        Args:
            nodes: 节点集合
            edges: 边集合

        Returns:
            可视化数据
        """
        # 转换为列表形式
        nodes_list = list(nodes.values())
        edges_list = list(edges.values())

        # 应用布局算法
        layout_data = self._apply_layout(nodes_list, edges_list, self.config.layout)

        # 应用样式
        styled_nodes = []
        for node in nodes_list:
            node_type = node.get("type", "entity")

            # 基本样式
            style = {
                "size": self.config.node_style.size,
                "color": self.config.entity_type_colors.get(
                    node_type, self.config.node_style.color
                ),
                "border_color": self.config.node_style.border_color,
                "border_width": self.config.node_style.border_width,
                "shape": self.config.node_style.shape,
                "opacity": self.config.node_style.opacity,
            }

            # 特殊节点类型样式处理
            if node_type == "conclusion":
                style["shape"] = "diamond"
                style["size"] = int(self.config.node_style.size * 1.5)
            elif node_type == "query":
                style["shape"] = "triangle"
                style["size"] = int(self.config.node_style.size * 1.3)

            # 高亮处理
            if node["id"] in self.config.highlight_nodes:
                style["border_width"] = self.config.node_style.border_width * 2
                style["border_color"] = "#ff5500"
                style["size"] = int(style["size"] * 1.2)

            # 合并位置
            node_data = {
                **node,
                "style": style,
                "x": layout_data["positions"].get(node["id"], {}).get("x", 0),
                "y": layout_data["positions"].get(node["id"], {}).get("y", 0),
            }

            styled_nodes.append(node_data)

        styled_edges = []
        for edge in edges_list:
            edge_type = edge.get("type", "relation")

            # 基本样式
            style = {
                "width": self.config.edge_style.width,
                "color": self.config.relation_type_colors.get(
                    edge_type, self.config.edge_style.color
                ),
                "style": self.config.edge_style.style,
                "arrow_size": self.config.edge_style.arrow_size,
                "opacity": self.config.edge_style.opacity,
                "curve": self.config.edge_style.curve,
            }

            # 特殊边类型样式处理
            if edge_type == "evidence":
                style["style"] = "dashed"
                style["width"] = int(self.config.edge_style.width * 1.5)
            elif edge_type == "similarity":
                style["style"] = "dotted"
                style["color"] = "#888888"

            # 高亮处理
            if edge["id"] in self.config.highlight_edges:
                style["width"] = self.config.edge_style.width * 2
                style["color"] = "#ff5500"

            # 合并边数据
            edge_data = {**edge, "style": style}

            styled_edges.append(edge_data)

        # 创建最终返回的可视化数据
        visualization_data = {
            "nodes": styled_nodes,
            "edges": styled_edges,
            "config": self.config.to_dict(),
            "meta": {
                "node_count": len(styled_nodes),
                "edge_count": len(styled_edges),
                "timestamp": datetime.datetime.now().isoformat(),
            },
        }

        return visualization_data

    def _apply_layout(
        self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]], layout: GraphLayoutAlgorithm
    ) -> Dict[str, Any]:
        """
        应用布局算法

        Args:
            nodes: 节点列表
            edges: 边列表
            layout: 布局算法

        Returns:
            布局数据
        """
        # 根据布局算法生成位置
        positions = {}

        if layout == GraphLayoutAlgorithm.FORCE_DIRECTED:
            positions = self._force_directed_layout(nodes, edges)
        elif layout == GraphLayoutAlgorithm.CIRCULAR:
            positions = self._circular_layout(nodes)
        elif layout == GraphLayoutAlgorithm.HIERARCHICAL:
            positions = self._hierarchical_layout(nodes, edges)
        elif layout == GraphLayoutAlgorithm.RADIAL:
            positions = self._radial_layout(nodes, edges)
        elif layout == GraphLayoutAlgorithm.GRID:
            positions = self._grid_layout(nodes)
        else:
            # 默认使用力导向布局
            positions = self._force_directed_layout(nodes, edges)

        return {"positions": positions, "layout": layout.value}

    def _force_directed_layout(
        self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]
    ) -> Dict[str, Dict[str, float]]:
        """
        优化的力导向布局算法，支持大规模图谱

        Args:
            nodes: 节点列表
            edges: 边列表

        Returns:
            节点位置字典
        """
        # 检查是否可以复用之前的布局
        cache_key = f"layout_{len(nodes)}_{len(edges)}"
        if cache_key in self._layout_cache and len(nodes) > 50:
            cached_result = self._layout_cache[cache_key]
            cached_positions = cached_result.get("positions", {})
            # 检查有多少节点在缓存中
            reusable_nodes = [node for node in nodes if node["id"] in cached_positions]
            if len(reusable_nodes) > len(nodes) * 0.7:  # 如果70%以上节点可复用
                logger.info(f"复用现有布局: {len(reusable_nodes)}/{len(nodes)} 节点")
                positions = cached_positions.copy()
                # 只为新节点生成位置
                for node in nodes:
                    if node["id"] not in positions:
                        positions[node["id"]] = {
                            "x": random.uniform(0, self.config.width),
                            "y": random.uniform(0, self.config.height),
                        }
                return positions

        # 优化大规模图布局
        node_count = len(nodes)
        is_large_graph = node_count > 200

        # 初始化随机位置（使用确定性种子以便调试）
        positions = {}
        random.seed(42)  # 使相同数据的布局一致

        # 对大图使用网格初始化以减少布局时间
        if is_large_graph:
            # 使用网格布局作为初始位置而不是随机位置
            grid_positions = self._grid_layout(nodes)
            positions = grid_positions
            logger.info(f"大规模图谱 ({node_count} 节点) 使用网格初始化")
        else:
            # 小图使用随机初始化
            for node in nodes:
                positions[node["id"]] = {
                    "x": random.uniform(0, self.config.width),
                    "y": random.uniform(0, self.config.height),
                }

        # 优化的边连接表构建
        connections = {}
        # 预分配空列表，避免反复检查和创建
        for node in nodes:
            connections[node["id"]] = []

        # 填充连接数据
        for edge in edges:
            source = edge["source"]
            target = edge["target"]

            if source in connections:
                connections[source].append(target)
            if target in connections:
                connections[target].append(source)

        # 迭代优化参数
        # 对于大图，减少迭代次数
        iterations = getattr(self, "_force_directed_iterations", 50)
        if is_large_graph:
            iterations = min(iterations, 20)  # 大图最多20次迭代

        cool_factor = 0.92 if is_large_graph else 0.95  # 更快的冷却
        temperature = self.config.width / (8 if is_large_graph else 10)  # 初始温度

        # 优化的力计算和更新过程
        for iteration in range(iterations):
            # 使用批处理以提高性能
            is_early_stage = iteration < iterations * 0.3

            # 对大图进行分批处理
            batch_size = len(nodes) if not is_large_graph else min(100, len(nodes))
            node_batches = [nodes[i : i + batch_size] for i in range(0, len(nodes), batch_size)]

            for batch in node_batches:
                forces = {}  # 预计算所有力

                # 计算斥力 - 对大图使用Barnes-Hut四叉树近似
                if is_large_graph and not is_early_stage:
                    # 使用空间网格划分减少计算量
                    grid_size = max(int(math.sqrt(len(nodes)) / 4), 4)  # 网格大小
                    node_grid = {}  # (grid_x, grid_y) -> nodes list

                    # 将节点放入网格
                    for node in nodes:
                        node_id = node["id"]
                        pos = positions[node_id]
                        grid_x = int(pos["x"] * grid_size / self.config.width)
                        grid_y = int(pos["y"] * grid_size / self.config.height)

                        grid_key = (grid_x, grid_y)
                        if grid_key not in node_grid:
                            node_grid[grid_key] = []
                        node_grid[grid_key].append(node_id)

                    # 只计算相邻网格的斥力
                    for node1 in batch:
                        node1_id = node1["id"]
                        pos1 = positions[node1_id]
                        grid_x = int(pos1["x"] * grid_size / self.config.width)
                        grid_y = int(pos1["y"] * grid_size / self.config.height)

                        force_x = 0
                        force_y = 0

                        # 检查当前和相邻网格
                        for dx in [-1, 0, 1]:
                            for dy in [-1, 0, 1]:
                                grid_key = (grid_x + dx, grid_y + dy)
                                if grid_key in node_grid:
                                    for node2_id in node_grid[grid_key]:
                                        if node1_id == node2_id:
                                            continue

                                        pos2 = positions[node2_id]
                                        dx = pos1["x"] - pos2["x"]
                                        dy = pos1["y"] - pos2["y"]

                                        distance = max(0.1, math.sqrt(dx * dx + dy * dy))
                                        force = (
                                            self.config.node_spacing
                                            * self.config.node_spacing
                                            / distance
                                        )

                                        force_x += (dx / distance) * force
                                        force_y += (dy / distance) * force

                        forces[node1_id] = (force_x, force_y)
                else:
                    # 对小图或早期阶段使用全O(n²)计算
                    for node1 in batch:
                        node1_id = node1["id"]
                        force_x = 0
                        force_y = 0

                        for node2 in nodes:
                            node2_id = node2["id"]
                            if node1_id == node2_id:
                                continue

                            dx = positions[node1_id]["x"] - positions[node2_id]["x"]
                            dy = positions[node1_id]["y"] - positions[node2_id]["y"]

                            distance = max(0.1, math.sqrt(dx * dx + dy * dy))
                            force = self.config.node_spacing * self.config.node_spacing / distance

                            force_x += (dx / distance) * force
                            force_y += (dy / distance) * force

                        forces[node1_id] = (force_x, force_y)

                # 计算引力并更新位置
                for node1 in batch:
                    node1_id = node1["id"]
                    force_x, force_y = forces[node1_id]

                    # 引力计算
                    if node1_id in connections:
                        for target_id in connections[node1_id]:
                            if target_id not in positions:
                                continue  # 跳过不存在的节点

                            dx = positions[node1_id]["x"] - positions[target_id]["x"]
                            dy = positions[node1_id]["y"] - positions[target_id]["y"]

                            distance = max(0.1, math.sqrt(dx * dx + dy * dy))
                            # 对不同距离的边使用不同强度
                            force = distance * distance / self.config.node_spacing

                            force_x -= (dx / distance) * force
                            force_y -= (dy / distance) * force

                    # 应用力 - 使用阻尼因子避免震荡
                    damping = 0.7 if is_large_graph else 0.9
                    delta_x = force_x * temperature * damping
                    delta_y = force_y * temperature * damping

                    positions[node1_id]["x"] += delta_x
                    positions[node1_id]["y"] += delta_y

                    # 限制在画布范围内
                    margin = 50
                    positions[node1_id]["x"] = max(
                        margin, min(self.config.width - margin, positions[node1_id]["x"])
                    )
                    positions[node1_id]["y"] = max(
                        margin, min(self.config.height - margin, positions[node1_id]["y"])
                    )

            # 降温
            temperature *= cool_factor

            # 提前收敛检测 - 如果变化很小则提前结束
            if iteration > iterations // 2 and temperature < 0.05:
                logger.info(f"提前收敛，迭代 {iteration}/{iterations}")
                break

        # 缓存布局结果
        self._layout_cache[cache_key] = {"positions": positions}

        return positions

    def _circular_layout(self, nodes: List[Dict[str, Any]]) -> Dict[str, Dict[str, float]]:
        """
        圆形布局算法

        Args:
            nodes: 节点列表

        Returns:
            节点位置字典
        """
        positions = {}

        # 计算圆的半径
        radius = min(self.config.width, self.config.height) / 2.5
        center_x = self.config.width / 2
        center_y = self.config.height / 2

        # 均匀分布在圆上
        for i, node in enumerate(nodes):
            angle = 2 * math.pi * i / len(nodes)
            positions[node["id"]] = {
                "x": center_x + radius * math.cos(angle),
                "y": center_y + radius * math.sin(angle),
            }

        return positions

    def _grid_layout(self, nodes: List[Dict[str, Any]]) -> Dict[str, Dict[str, float]]:
        """
        网格布局算法

        Args:
            nodes: 节点列表

        Returns:
            节点位置字典
        """
        positions = {}

        # 计算网格尺寸
        node_count = len(nodes)
        cols = math.ceil(math.sqrt(node_count))
        rows = math.ceil(node_count / cols)

        # 计算单元格大小
        cell_width = self.config.width / (cols + 1)
        cell_height = self.config.height / (rows + 1)

        # 放置节点
        for i, node in enumerate(nodes):
            row = i // cols
            col = i % cols

            positions[node["id"]] = {"x": cell_width * (col + 1), "y": cell_height * (row + 1)}

        return positions

    def _hierarchical_layout(
        self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]
    ) -> Dict[str, Dict[str, float]]:
        """
        层次布局算法

        Args:
            nodes: 节点列表
            edges: 边列表

        Returns:
            节点位置字典
        """
        positions = {}

        # 构建图
        graph = {}
        for node in nodes:
            graph[node["id"]] = []

        for edge in edges:
            source = edge["source"]
            target = edge["target"]

            if source in graph:
                graph[source].append(target)

        # 确定层次
        levels = {}
        visited = set()

        # 寻找根节点（入度为0的节点）
        in_degrees = {node["id"]: 0 for node in nodes}
        for edge in edges:
            target = edge["target"]
            if target in in_degrees:
                in_degrees[target] += 1

        roots = [node["id"] for node in nodes if in_degrees[node["id"]] == 0]

        # 如果没有根节点，则选择第一个节点
        if not roots and nodes:
            roots = [nodes[0]["id"]]

        # 广度优先遍历确定层次
        current_level = 0
        current_nodes = roots

        while current_nodes:
            next_nodes = []

            for node_id in current_nodes:
                if node_id not in visited:
                    visited.add(node_id)
                    levels[node_id] = current_level

                    for child in graph.get(node_id, []):
                        if child not in visited:
                            next_nodes.append(child)

            current_nodes = next_nodes
            current_level += 1

        # 处理未访问的节点
        orphan_level = 0
        for node in nodes:
            if node["id"] not in levels:
                levels[node["id"]] = orphan_level
                orphan_level += 1

        # 计算每层节点数
        level_counts = {}
        for node_id, level in levels.items():
            if level not in level_counts:
                level_counts[level] = 0
            level_counts[level] += 1

        # 计算每层节点的位置
        level_positions = {}
        for node_id, level in levels.items():
            if level not in level_positions:
                level_positions[level] = 0

            # 计算位置
            x = self.config.width * (level_positions[level] + 1) / (level_counts[level] + 1)
            y = self.config.height * (level + 1) / (max(levels.values()) + 2)

            positions[node_id] = {"x": x, "y": y}

            level_positions[level] += 1

        return positions

    def _radial_layout(
        self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]
    ) -> Dict[str, Dict[str, float]]:
        """
        辐射布局算法

        Args:
            nodes: 节点列表
            edges: 边列表

        Returns:
            节点位置字典
        """
        positions = {}

        # 查找中心节点（度最大的节点）
        node_degrees = {node["id"]: 0 for node in nodes}

        for edge in edges:
            source = edge["source"]
            target = edge["target"]

            if source in node_degrees:
                node_degrees[source] += 1
            if target in node_degrees:
                node_degrees[target] += 1

        # 找到度最大的节点
        center_node_id = max(node_degrees, key=node_degrees.get) if node_degrees else None

        # 如果没有边，随机选择一个中心节点
        if not center_node_id and nodes:
            center_node_id = nodes[0]["id"]

        # 计算到中心节点的距离
        distances = {node["id"]: float("inf") for node in nodes}
        distances[center_node_id] = 0

        # 构建图
        graph = {}
        for node in nodes:
            graph[node["id"]] = []

        for edge in edges:
            source = edge["source"]
            target = edge["target"]

            if source in graph:
                graph[source].append(target)
            if target in graph:
                graph[target].append(source)

        # 广度优先遍历计算距离
        queue = [center_node_id]
        visited = {center_node_id}

        while queue:
            node_id = queue.pop(0)

            for neighbor in graph.get(node_id, []):
                if neighbor not in visited:
                    visited.add(neighbor)
                    distances[neighbor] = distances[node_id] + 1
                    queue.append(neighbor)

        # 为未访问的节点分配距离
        max_distance = max(distances.values()) if distances.values() else 0
        for node_id, distance in distances.items():
            if distance == float("inf"):
                distances[node_id] = max_distance + 1

        # 计算每个距离层的节点数
        level_counts = {}
        for node_id, distance in distances.items():
            if distance not in level_counts:
                level_counts[distance] = 0
            level_counts[distance] += 1

        # 计算每个距离层的节点位置
        level_positions = {}
        center_x = self.config.width / 2
        center_y = self.config.height / 2

        # 设置中心节点位置
        positions[center_node_id] = {"x": center_x, "y": center_y}

        max_distance = max(distances.values())

        for node_id, distance in distances.items():
            if distance == 0:
                continue  # 中心节点已设置

            if distance not in level_positions:
                level_positions[distance] = 0

            # 计算角度
            angle = 2 * math.pi * level_positions[distance] / level_counts[distance]

            # 计算半径
            radius = (min(self.config.width, self.config.height) / 2) * (distance / max_distance)

            # 计算位置
            x = center_x + radius * math.cos(angle)
            y = center_y + radius * math.sin(angle)

            positions[node_id] = {"x": x, "y": y}

            level_positions[distance] += 1

        return positions

    def visualize_large_graph(
        self, query: Dict[str, Any], max_nodes: int = 1000, layer_count: int = 3
    ) -> Dict[str, Any]:
        """
        分层可视化大规模图谱，针对大数据量进行优化

        Args:
            query: 查询条件
            max_nodes: 最大节点数
            layer_count: 分层数量

        Returns:
            分层可视化数据
        """
        try:
            # 计算每层的节点数
            nodes_per_layer = max_nodes // layer_count

            # 初始化结果
            result = {"layers": [], "total_nodes": 0, "total_edges": 0, "complete": False}

            # 查询总数
            _, total_count = self.graph_query.query_entities(
                filters=query.get("filters", {}), limit=1, offset=0
            )

            if total_count == 0:
                return result

            # 设置分层查询
            for i in range(layer_count):
                # 计算当前层的查询参数
                current_limit = nodes_per_layer
                current_offset = i * nodes_per_layer

                # 如果已超出总数，结束查询
                if current_offset >= total_count:
                    break

                # 执行查询
                entities, _ = self.graph_query.query_entities(
                    filters=query.get("filters", {}),
                    sorts=query.get("sorts", []),
                    limit=current_limit,
                    offset=current_offset,
                    include_relations=False,
                )

                # 构建当前层的节点和边
                nodes = {}
                edges = {}

                # 添加实体节点
                for entity in entities:
                    nodes[entity.id] = {
                        "id": entity.id,
                        "label": entity.name,
                        "type": entity.entity_type.value,
                        "properties": {
                            "description": entity.description,
                            "attributes": len(entity.attributes),
                        },
                    }

                # 有选择地加载边 - 仅加载层内关系以减少复杂度
                for entity in entities:
                    # 获取实体关系
                    relations = self.graph_query.get_entity_relations(entity.id)

                    # 过滤关系，只保留当前层内的关系
                    for relation in relations:
                        source_id = relation.source_id
                        target_id = relation.target_id

                        # 如果源和目标都在节点集中，则添加关系
                        if source_id in nodes and target_id in nodes:
                            edges[relation.id] = {
                                "id": relation.id,
                                "source": source_id,
                                "target": target_id,
                                "label": relation.relation_type.value,
                                "type": relation.relation_type.value,
                                "properties": relation.properties or {},
                            }

                # 生成当前层的可视化数据
                layer_data = self._create_visualization_data(nodes, edges)

                # 添加层信息
                layer_data["layer_index"] = i
                layer_data["layer_offset"] = current_offset

                # 添加到结果
                result["layers"].append(layer_data)
                result["total_nodes"] += len(nodes)
                result["total_edges"] += len(edges)

            # 设置是否完成标记
            result["complete"] = result["total_nodes"] >= total_count

            return result
        except Exception as e:
            logger.error(f"分层可视化大规模图谱失败: {e}")
            raise


def create_visualization(
    graph_query: GraphQuery, config: Optional[Dict[str, Any]] = None
) -> KnowledgeGraphVisualization:
    """
    创建知识图谱可视化组件

    Args:
        graph_query: 图查询组件
        config: 可视化配置(可选)

    Returns:
        知识图谱可视化组件
    """
    # 转换配置字典为配置对象
    if config is not None:
        config_obj = VisualizationConfig.from_dict(config)
    else:
        config_obj = VisualizationConfig()

    return KnowledgeGraphVisualization(graph_query, config_obj)
