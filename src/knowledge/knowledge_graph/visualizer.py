"""
知识图谱可视化模块
提供知识图谱的可视化展示功能。
"""

import base64
import json
import logging
import math
import os
import tempfile
from io import BytesIO
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import networkx as nx
import numpy as np

from .entity_model import Entity, EntityType, Relationship, RelationshipType
from .graph_store import KnowledgeGraphStore


logger = logging.getLogger(__name__)


class KnowledgeGraphVisualizer:
    """知识图谱可视化器，提供多种可视化方法"""

    def __init__(self, graph_store: KnowledgeGraphStore) -> None:
        """
        初始化知识图谱可视化器

        Args:
            graph_store: 知识图谱存储
        """
        self.graph_store = graph_store
        self.graph = None
        self.pos = None  # 节点位置缓存

        # 实体类型颜色映射
        self.entity_colors = {
            EntityType.BINARY_FILE: "#FF5733",  # 红橙色
            EntityType.FUNCTION: "#33A1FD",  # 蓝色
            EntityType.VARIABLE: "#33FF57",  # 绿色
            EntityType.API: "#9B33FD",  # 紫色
            EntityType.VULNERABILITY: "#FD3380",  # 粉红色
            EntityType.CODE_PATTERN: "#FDBA33",  # 金黄色
            EntityType.ALGORITHM: "#33FDFD",  # 青色
            EntityType.SECTION: "#8C8C8C",  # 灰色
            EntityType.STRING: "#A1A1A1",  # 浅灰色
            EntityType.STRUCTURE: "#BF8040",  # 棕色
            EntityType.CLASS: "#40BF80",  # 绿松石色
            EntityType.METHOD: "#4073BF",  # 钴蓝色
            EntityType.PACKAGE: "#804080",  # 深紫色
            EntityType.LIBRARY: "#804040",  # 深红色
            EntityType.SYSTEM_CALL: "#408080",  # 深青色
        }

        # 关系类型样式映射
        self.relationship_styles = {
            RelationshipType.CONTAINS: {"color": "blue", "width": 1.5, "style": "solid"},
            RelationshipType.CALLS: {"color": "red", "width": 1.5, "style": "solid"},
            RelationshipType.IMPORTS: {"color": "green", "width": 1.5, "style": "solid"},
            RelationshipType.REFERENCES: {"color": "purple", "width": 1.0, "style": "dashed"},
            RelationshipType.INHERITS_FROM: {"color": "orange", "width": 2.0, "style": "solid"},
            RelationshipType.DEPENDS_ON: {"color": "brown", "width": 1.5, "style": "dashed"},
            RelationshipType.HAS_VULNERABILITY: {"color": "red", "width": 2.5, "style": "solid"},
            RelationshipType.IMPLEMENTS: {"color": "green", "width": 2.0, "style": "solid"},
            RelationshipType.USES: {"color": "blue", "width": 1.0, "style": "dotted"},
            RelationshipType.CONNECTS_TO: {"color": "gray", "width": 1.0, "style": "solid"},
            RelationshipType.SIMILAR_TO: {"color": "purple", "width": 1.0, "style": "dotted"},
            RelationshipType.COMPILED_TO: {"color": "black", "width": 1.5, "style": "solid"},
            RelationshipType.DEFINED_IN: {"color": "green", "width": 1.0, "style": "solid"},
            RelationshipType.ACCESSES: {"color": "red", "width": 1.0, "style": "dotted"},
            RelationshipType.MODIFIES: {"color": "red", "width": 1.5, "style": "solid"},
        }

        logger.info("初始化知识图谱可视化器")

    def _load_graph(self, refresh: bool = False) -> nx.MultiDiGraph:
        """
        加载图对象

        Args:
            refresh: 是否强制刷新

        Returns:
            NetworkX图对象
        """
        if self.graph is None or refresh:
            self.graph = self.graph_store.get_graph()
            self.pos = None  # 重置位置缓存

        return self.graph

    def _get_node_positions(self, layout: str = "spring") -> Dict[str, Tuple[float, float]]:
        """
        获取节点位置

        Args:
            layout: 布局算法，支持"spring", "circular", "spectral", "shell", "kamada_kawai"

        Returns:
            节点位置字典
        """
        graph = self._load_graph()

        if self.pos is not None:
            return self.pos

        if layout == "spring":
            self.pos = nx.spring_layout(graph, k=0.3, iterations=50)
        elif layout == "circular":
            self.pos = nx.circular_layout(graph)
        elif layout == "spectral":
            try:
                self.pos = nx.spectral_layout(graph)
            except Exception:
                # 对于某些图，谱布局可能失败
                self.pos = nx.spring_layout(graph)
        elif layout == "shell":
            self.pos = nx.shell_layout(graph)
        elif layout == "kamada_kawai":
            try:
                self.pos = nx.kamada_kawai_layout(graph)
            except Exception:
                self.pos = nx.spring_layout(graph)
        else:
            self.pos = nx.spring_layout(graph)

        return self.pos

    def visualize(
        self,
        output_path: Optional[str] = None,
        layout: str = "spring",
        figsize: Tuple[int, int] = (12, 10),
        show_labels: bool = True,
        show_types: bool = True,
        node_size: int = 1000,
        font_size: int = 8,
        title: Optional[str] = None,
        highlight_nodes: Optional[List[str]] = None,
        highlight_relationships: Optional[List[str]] = None,
        as_base64: bool = False,
    ) -> Optional[str]:
        """
        可视化知识图谱

        matplotlib is imported here rather than at module scope: this module is reached
        from the LangGraph tool registry, and importing pyplot there cost ~10s of cold start
        even when nobody draws a graph.

        Args:
            output_path: 输出文件路径，为None则显示图形
            layout: 布局算法
            figsize: 图形大小
            show_labels: 是否显示标签
            show_types: 是否显示类型
            node_size: 节点大小
            font_size: 字体大小
            title: 图标题
            highlight_nodes: 要高亮显示的节点ID列表
            highlight_relationships: 要高亮显示的关系ID列表
            as_base64: 是否返回base64编码的图像

        Returns:
            如果as_base64为True，返回base64编码的图像，否则返回None
        """
        import matplotlib.colors as mcolors
        import matplotlib.pyplot as plt

        graph = self._load_graph()

        if len(graph.nodes) == 0:
            logger.warning("图中没有节点，无法可视化")
            return None

        # 创建图形
        plt.figure(figsize=figsize)
        if title:
            plt.title(title, fontsize=font_size + 4)

        # 获取节点位置
        pos = self._get_node_positions(layout)

        # 准备节点颜色和大小
        node_colors = []
        node_sizes = []

        for node in graph.nodes:
            entity_type_str = graph.nodes[node].get("entity_type", "CODE_PATTERN")
            entity_type = EntityType.from_string(entity_type_str)

            # 设置颜色
            color = self.entity_colors.get(entity_type, "#BBBBBB")

            # 如果高亮节点，调整颜色和大小
            if highlight_nodes and node in highlight_nodes:
                # 高亮颜色：将原色变亮
                rgb = mcolors.hex2color(color)
                # 减小颜色饱和度，使其更亮
                hsv = mcolors.rgb_to_hsv(rgb[0], rgb[1], rgb[2])
                hsv[1] *= 0.7  # 降低饱和度
                hsv[2] = min(1.0, hsv[2] * 1.3)  # 增加亮度
                rgb = mcolors.hsv_to_rgb(hsv[0], hsv[1], hsv[2])
                color = mcolors.rgb2hex(rgb)

                # 增大节点
                node_sizes.append(node_size * 1.5)
            else:
                node_sizes.append(node_size)

            node_colors.append(color)

        # 绘制节点
        nx.draw_networkx_nodes(graph, pos, node_color=node_colors, node_size=node_sizes, alpha=0.8)

        # 准备边的样式
        for u, v, k, data in graph.edges(data=True, keys=True):
            rel_type_str = data.get("relationship_type", "REFERENCES")
            rel_type = RelationshipType.from_string(rel_type_str)

            # 获取样式
            style = self.relationship_styles.get(
                rel_type, {"color": "gray", "width": 1.0, "style": "solid"}
            )

            # 如果高亮关系，调整样式
            if highlight_relationships and k in highlight_relationships:
                # 增加宽度和饱和度
                style = style.copy()
                style["width"] *= 2.0

                # 使颜色更鲜艳
                color = style["color"]
                if color in mcolors.CSS4_COLORS:
                    rgb = mcolors.to_rgb(color)
                    hsv = mcolors.rgb_to_hsv(rgb[0], rgb[1], rgb[2])
                    hsv[1] = min(1.0, hsv[1] * 1.3)  # 增加饱和度
                    rgb = mcolors.hsv_to_rgb(hsv[0], hsv[1], hsv[2])
                    style["color"] = mcolors.rgb2hex(rgb)

            # 绘制边
            edge_style = style["style"]
            if edge_style == "dashed":
                style_args = {"linestyle": "--"}
            elif edge_style == "dotted":
                style_args = {"linestyle": ":"}
            else:
                style_args = {"linestyle": "-"}

            nx.draw_networkx_edges(
                graph,
                pos,
                edgelist=[(u, v, k)],
                width=style["width"],
                edge_color=style["color"],
                alpha=0.7,
                arrows=True,
                arrowsize=10,
                **style_args,
            )

        # 绘制节点标签
        if show_labels:
            labels = {}
            for node in graph.nodes:
                node_data = graph.nodes[node]
                label = node_data.get("name", "")

                if show_types:
                    entity_type = node_data.get("entity_type", "")
                    if entity_type:
                        label += f"\n({entity_type})"

                labels[node] = label

            nx.draw_networkx_labels(
                graph,
                pos,
                labels=labels,
                font_size=font_size,
                font_weight="bold",
                font_color="black",
            )

        # 绘制边标签
        if show_labels:
            edge_labels = {}
            for u, v, k, data in graph.edges(data=True, keys=True):
                rel_type = data.get("relationship_type", "")
                if rel_type:
                    # 只显示简短的关系类型
                    edge_labels[(u, v, k)] = rel_type

            # 注意：MultiDiGraph需要使用edge_labels参数
            for (u, v, k), label in edge_labels.items():
                # 计算边的中点
                x = (pos[u][0] + pos[v][0]) / 2
                y = (pos[u][1] + pos[v][1]) / 2

                # 调整标签位置，避免重叠
                # 如果两个节点之间有多条边，则根据边的索引调整位置
                edges_between = [
                    (a, b, c) for a, b, c in graph.edges(keys=True) if a == u and b == v
                ]
                index = edges_between.index((u, v, k))
                offset = (index - len(edges_between) / 2) * 0.1

                # 调整标签位置
                x += offset
                y += offset

                plt.text(
                    x,
                    y,
                    label,
                    fontsize=font_size - 2,
                    bbox=dict(
                        facecolor="white", alpha=0.7, edgecolor="none", boxstyle="round,pad=0.2"
                    ),
                    horizontalalignment="center",
                    verticalalignment="center",
                )

        # 添加图例
        if show_types:
            # 为实体类型创建图例
            entity_handles = []
            entity_labels = []

            for entity_type, color in self.entity_colors.items():
                patch = plt.Line2D(
                    [0],
                    [0],
                    marker="o",
                    color="w",
                    markerfacecolor=color,
                    markersize=10,
                    label=entity_type.value,
                )
                entity_handles.append(patch)
                entity_labels.append(entity_type.value)

            # 为关系类型创建图例
            rel_handles = []
            rel_labels = []

            for rel_type, style in self.relationship_styles.items():
                linestyle = "-"
                if style["style"] == "dashed":
                    linestyle = "--"
                elif style["style"] == "dotted":
                    linestyle = ":"

                line = plt.Line2D(
                    [0],
                    [0],
                    color=style["color"],
                    linewidth=style["width"],
                    linestyle=linestyle,
                    label=rel_type.value,
                )
                rel_handles.append(line)
                rel_labels.append(rel_type.value)

            # 分两列显示图例
            plt.legend(
                entity_handles + rel_handles,
                entity_labels + rel_labels,
                loc="best",
                ncol=2,
                fontsize=font_size - 2,
            )

        plt.axis("off")  # 隐藏坐标轴
        plt.tight_layout()

        # 保存或显示图形
        if output_path:
            plt.savefig(output_path, dpi=300, bbox_inches="tight")
            logger.info(f"图形已保存至: {output_path}")
            plt.close()
        elif as_base64:
            buf = BytesIO()
            plt.savefig(buf, format="png", dpi=300, bbox_inches="tight")
            plt.close()
            buf.seek(0)
            img_str = base64.b64encode(buf.read()).decode("utf-8")
            return img_str
        else:
            plt.show()

        return None

    def create_interactive_html(
        self,
        output_path: str,
        layout: str = "spring",
        title: str = "知识图谱可视化",
        include_properties: bool = True,
    ) -> None:
        """
        创建交互式HTML可视化

        Args:
            output_path: 输出HTML文件路径
            layout: 布局算法
            title: 图标题
            include_properties: 是否包含详细属性
        """
        graph = self._load_graph()

        if len(graph.nodes) == 0:
            logger.warning("图中没有节点，无法可视化")
            return

        # 获取节点位置
        pos = self._get_node_positions(layout)

        # 创建D3.js数据格式
        d3_data = {"nodes": [], "links": []}

        # 添加节点
        for node in graph.nodes:
            node_data = graph.nodes[node]
            entity_type_str = node_data.get("entity_type", "CODE_PATTERN")
            entity_type = EntityType.from_string(entity_type_str)

            # 基本节点数据
            node_item = {
                "id": node,
                "name": node_data.get("name", ""),
                "type": entity_type_str,
                "color": self.entity_colors.get(entity_type, "#BBBBBB"),
                "x": pos[node][0] * 500,  # 缩放坐标
                "y": pos[node][1] * 500,
            }

            # 添加属性
            if include_properties and "properties" in node_data:
                node_item["properties"] = node_data["properties"]

            d3_data["nodes"].append(node_item)

        # 添加边
        for u, v, k, data in graph.edges(data=True, keys=True):
            rel_type_str = data.get("relationship_type", "REFERENCES")
            rel_type = RelationshipType.from_string(rel_type_str)

            # 获取样式
            style = self.relationship_styles.get(
                rel_type, {"color": "gray", "width": 1.0, "style": "solid"}
            )

            # 基本边数据
            link_item = {
                "id": k,
                "source": u,
                "target": v,
                "type": rel_type_str,
                "color": style["color"],
                "width": style["width"],
                "style": style["style"],
            }

            # 添加属性
            if include_properties and "properties" in data:
                link_item["properties"] = data["properties"]

            d3_data["links"].append(link_item)

        # 生成HTML模板
        html_template = """
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="utf-8">
            <title>{title}</title>
            <script src="https://d3js.org/d3.v7.min.js"></script>
            <style>
                body {{ margin: 0; padding: 0; font-family: Arial, sans-serif; }}
                .container {{ width: 100%; height: 100vh; }}
                .node {{ stroke: #fff; stroke-width: 1.5px; cursor: pointer; }}
                .link {{ stroke-opacity: 0.6; cursor: pointer; }}
                .node-label {{ font-size: 10px; pointer-events: none; }}
                .link-label {{ font-size: 8px; pointer-events: none; fill: #666; }}
                #graph-info {{ position: absolute; top: 10px; right: 10px; background-color: rgba(255, 255, 255, 0.8);
                               padding: 10px; border-radius: 5px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }}
                #node-info {{ display: none; padding: 10px; margin-top: 10px; background-color: #f9f9f9;
                              border: 1px solid #ddd; border-radius: 4px; }}
                #title {{ text-align: center; margin-bottom: 0px; }}
                .property {{ margin: 2px 0; }}
                .property-key {{ font-weight: bold; }}
                .controls {{ position: absolute; top: 10px; left: 10px; background-color: rgba(255, 255, 255, 0.8);
                             padding: 10px; border-radius: 5px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }}
                button {{ margin: 2px; padding: 5px 10px; border: none; border-radius: 3px;
                          background-color: #4CAF50; color: white; cursor: pointer; }}
                button:hover {{ background-color: #45a049; }}
                #search-box {{ margin-top: 10px; }}
                #search-input {{ width: 100%; padding: 5px; }}
                #search-results {{ margin-top: 5px; max-height: 150px; overflow-y: auto; }}
                .search-result {{ padding: 3px; cursor: pointer; }}
                .search-result:hover {{ background-color: #f1f1f1; }}
                .highlight {{ stroke: #ff0; stroke-width: 3px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h2 id="title">{title}</h2>
                <div id="graph-container"></div>

                <div class="controls">
                    <button id="zoom-in">放大</button>
                    <button id="zoom-out">缩小</button>
                    <button id="reset">重置</button>
                    <div id="search-box">
                        <input type="text" id="search-input" placeholder="搜索节点...">
                        <div id="search-results"></div>
                    </div>
                </div>

                <div id="graph-info">
                    <h3>图信息</h3>
                    <p>节点数量: <span id="node-count">{node_count}</span></p>
                    <p>关系数量: <span id="link-count">{link_count}</span></p>
                    <div id="node-info"></div>
                </div>
            </div>

            <script>
                // 图数据
                const graphData = {graph_data};

                // 初始化D3力导向图
                const width = window.innerWidth;
                const height = window.innerHeight;

                // 创建SVG
                const svg = d3.select("#graph-container")
                    .append("svg")
                    .attr("width", width)
                    .attr("height", height);

                // 添加缩放功能
                const g = svg.append("g");

                const zoom = d3.zoom()
                    .scaleExtent([0.1, 4])
                    .on("zoom", (event) => {{
                        g.attr("transform", event.transform);
                    }});

                svg.call(zoom);

                // 创建力导向模拟
                const simulation = d3.forceSimulation(graphData.nodes)
                    .force("link", d3.forceLink(graphData.links).id(d => d.id).distance(100))
                    .force("charge", d3.forceManyBody().strength(-300))
                    .force("center", d3.forceCenter(width / 2, height / 2))
                    .force("collide", d3.forceCollide().radius(30));

                // 创建边
                const link = g.append("g")
                    .selectAll("line")
                    .data(graphData.links)
                    .enter().append("line")
                    .attr("class", "link")
                    .attr("stroke", d => d.color)
                    .attr("stroke-width", d => d.width)
                    .style("stroke-dasharray", d => d.style === "dashed" ? "5,5" :
                                                  d.style === "dotted" ? "2,2" : "none");

                // 创建节点
                const node = g.append("g")
                    .selectAll("circle")
                    .data(graphData.nodes)
                    .enter().append("circle")
                    .attr("class", "node")
                    .attr("r", 7)
                    .attr("fill", d => d.color)
                    .call(d3.drag()
                        .on("start", dragstarted)
                        .on("drag", dragged)
                        .on("end", dragended));

                // 添加节点标签
                const nodeLabel = g.append("g")
                    .selectAll("text")
                    .data(graphData.nodes)
                    .enter().append("text")
                    .attr("class", "node-label")
                    .attr("text-anchor", "middle")
                    .attr("dy", ".35em")
                    .text(d => d.name);

                // 添加边标签
                const linkLabel = g.append("g")
                    .selectAll("text")
                    .data(graphData.links)
                    .enter().append("text")
                    .attr("class", "link-label")
                    .attr("text-anchor", "middle")
                    .attr("dy", ".35em")
                    .text(d => d.type);

                // 更新模拟
                simulation.on("tick", () => {{
                    link
                        .attr("x1", d => d.source.x)
                        .attr("y1", d => d.source.y)
                        .attr("x2", d => d.target.x)
                        .attr("y2", d => d.target.y);

                    node
                        .attr("cx", d => d.x)
                        .attr("cy", d => d.y);

                    nodeLabel
                        .attr("x", d => d.x)
                        .attr("y", d => d.y - 12);

                    linkLabel
                        .attr("x", d => (d.source.x + d.target.x) / 2)
                        .attr("y", d => (d.source.y + d.target.y) / 2);
                }});

                // 拖拽功能
                function dragstarted(event, d) {{
                    if (!event.active) simulation.alphaTarget(0.3).restart();
                    d.fx = d.x;
                    d.fy = d.y;
                }}

                function dragged(event, d) {{
                    d.fx = event.x;
                    d.fy = event.y;
                }}

                function dragended(event, d) {{
                    if (!event.active) simulation.alphaTarget(0);
                    d.fx = null;
                    d.fy = null;
                }}

                // 点击节点显示详细信息
                node.on("click", (event, d) => {{
                    d3.selectAll(".node").classed("highlight", false);
                    d3.select(event.currentTarget).classed("highlight", true);

                    const nodeInfo = document.getElementById("node-info");
                    nodeInfo.style.display = "block";

                    let infoHTML = `<h4>${{d.name}} (${d.type})</h4>`;

                    if (d.properties) {{
                        infoHTML += "<div class='properties'>";
                        for (const [key, value] of Object.entries(d.properties)) {{
                            infoHTML += `<div class='property'><span class='property-key'>${{key}}</span>: ${{value}}</div>`;
                        }}
                        infoHTML += "</div>";
                    }}

                    nodeInfo.innerHTML = infoHTML;
                }});

                // 按钮功能
                document.getElementById("zoom-in").addEventListener("click", () => {{
                    svg.transition().duration(500).call(zoom.scaleBy, 1.5);
                }});

                document.getElementById("zoom-out").addEventListener("click", () => {{
                    svg.transition().duration(500).call(zoom.scaleBy, 0.75);
                }});

                document.getElementById("reset").addEventListener("click", () => {{
                    svg.transition().duration(500).call(zoom.transform, d3.zoomIdentity);
                }});

                // 搜索功能
                const searchInput = document.getElementById("search-input");
                const searchResults = document.getElementById("search-results");

                searchInput.addEventListener("input", () => {{
                    const query = searchInput.value.toLowerCase();

                    if (query.length < 2) {{
                        searchResults.innerHTML = "";
                        return;
                    }}

                    const matches = graphData.nodes.filter(node =>
                        node.name.toLowerCase().includes(query) ||
                        node.type.toLowerCase().includes(query)
                    );

                    searchResults.innerHTML = "";

                    matches.slice(0, 10).forEach(node => {{
                        const resultItem = document.createElement("div");
                        resultItem.className = "search-result";
                        resultItem.textContent = `${{node.name}} (${{node.type}})`;
                        resultItem.addEventListener("click", () => {{
                            // 高亮选中的节点
                            d3.selectAll(".node").classed("highlight", false);
                            d3.selectAll(".node").filter(d => d.id === node.id).classed("highlight", true);

                            // 居中查看
                            const targetNode = graphData.nodes.find(n => n.id === node.id);
                            if (targetNode) {{
                                const transform = d3.zoomIdentity
                                    .translate(width/2, height/2)
                                    .scale(1.5)
                                    .translate(-targetNode.x, -targetNode.y);

                                svg.transition().duration(750).call(zoom.transform, transform);

                                // 显示节点信息
                                const nodeInfo = document.getElementById("node-info");
                                nodeInfo.style.display = "block";

                                let infoHTML = `<h4>${{node.name}} (${{node.type}})</h4>`;

                                if (node.properties) {{
                                    infoHTML += "<div class='properties'>";
                                    for (const [key, value] of Object.entries(node.properties)) {{
                                        infoHTML += `<div class='property'><span class='property-key'>${{key}}</span>: ${{value}}</div>`;
                                    }}
                                    infoHTML += "</div>";
                                }}

                                nodeInfo.innerHTML = infoHTML;
                            }}
                        }});
                        searchResults.appendChild(resultItem);
                    }});
                }});
            </script>
        </body>
        </html>
        """

        # 填充模板
        html_content = html_template.format(
            title=title,
            node_count=len(graph.nodes),
            link_count=len(graph.edges),
            graph_data=json.dumps(d3_data),
        )

        # 写入文件
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        logger.info(f"交互式HTML已保存至: {output_path}")

    def visualize_subgraph(
        self,
        center_node_id: str,
        depth: int = 2,
        max_nodes: int = 50,
        output_path: Optional[str] = None,
        layout: str = "spring",
        title: Optional[str] = None,
    ) -> None:
        """
        可视化以指定节点为中心的子图

        Args:
            center_node_id: 中心节点ID
            depth: 探索深度
            max_nodes: 最大节点数
            output_path: 输出文件路径
            layout: 布局算法
            title: 图标题
        """
        # 获取完整图
        full_graph = self._load_graph()

        # 检查中心节点是否存在
        if center_node_id not in full_graph.nodes:
            logger.warning(f"节点 {center_node_id} 不存在")
            return

        # 生成子图
        subgraph = nx.MultiDiGraph()

        # 添加中心节点
        node_data = full_graph.nodes[center_node_id]
        subgraph.add_node(center_node_id, **node_data)

        # BFS遍历
        visited = {center_node_id}
        current_level = {center_node_id}

        for _ in range(depth):
            next_level = set()

            for node in current_level:
                # 获取出边和对应节点
                for u, v, k, data in full_graph.out_edges(node, data=True, keys=True):
                    if v not in visited and len(subgraph) < max_nodes:
                        # 添加目标节点
                        subgraph.add_node(v, **full_graph.nodes[v])
                        # 添加边
                        subgraph.add_edge(u, v, key=k, **data)
                        next_level.add(v)
                        visited.add(v)

                # 获取入边和对应节点
                for u, v, k, data in full_graph.in_edges(node, data=True, keys=True):
                    if u not in visited and len(subgraph) < max_nodes:
                        # 添加源节点
                        subgraph.add_node(u, **full_graph.nodes[u])
                        # 添加边
                        subgraph.add_edge(u, v, key=k, **data)
                        next_level.add(u)
                        visited.add(u)

            if not next_level or len(subgraph) >= max_nodes:
                break

            current_level = next_level

        # 保存当前图并可视化子图
        current_graph = self.graph
        self.graph = subgraph

        # 构建标题
        if title is None:
            center_name = full_graph.nodes[center_node_id].get("name", center_node_id)
            title = f"以 {center_name} 为中心的子图（深度={depth}）"

        # 可视化
        self.visualize(
            output_path=output_path, layout=layout, title=title, highlight_nodes=[center_node_id]
        )

        # 恢复原图
        self.graph = current_graph

    def visualize_path(
        self,
        start_node_id: str,
        end_node_id: str,
        output_path: Optional[str] = None,
        layout: str = "spring",
        max_paths: int = 3,
        title: Optional[str] = None,
    ) -> None:
        """
        可视化两节点间的路径

        Args:
            start_node_id: 起始节点ID
            end_node_id: 结束节点ID
            output_path: 输出文件路径
            layout: 布局算法
            max_paths: 最大路径数
            title: 图标题
        """
        # 获取完整图
        full_graph = self._load_graph()

        # 检查节点是否存在
        if start_node_id not in full_graph.nodes:
            logger.warning(f"起始节点 {start_node_id} 不存在")
            return

        if end_node_id not in full_graph.nodes:
            logger.warning(f"结束节点 {end_node_id} 不存在")
            return

        # 创建一个规则的有向图用于寻路
        path_graph = nx.DiGraph()

        # 添加所有节点
        for node, data in full_graph.nodes(data=True):
            path_graph.add_node(node, **data)

        # 添加所有边（保留属性但去除多重边）
        for u, v, data in full_graph.edges(data=True):
            # 如果边已存在，跳过
            if path_graph.has_edge(u, v):
                continue
            path_graph.add_edge(u, v, **data)

        # 寻找所有简单路径
        try:
            paths = list(nx.shortest_simple_paths(path_graph, start_node_id, end_node_id))[
                :max_paths
            ]
        except nx.NetworkXNoPath:
            logger.warning(f"节点 {start_node_id} 和 {end_node_id} 之间没有路径")
            return

        if not paths:
            logger.warning(f"节点 {start_node_id} 和 {end_node_id} 之间没有路径")
            return

        # 创建子图
        subgraph = nx.MultiDiGraph()
        path_edges = []

        # 添加所有路径上的节点和边
        for path in paths:
            for i in range(len(path) - 1):
                u, v = path[i], path[i + 1]

                # 添加节点
                if u not in subgraph:
                    subgraph.add_node(u, **full_graph.nodes[u])
                if v not in subgraph:
                    subgraph.add_node(v, **full_graph.nodes[v])

                # 获取多重边
                for k, data in full_graph.get_edge_data(u, v).items():
                    subgraph.add_edge(u, v, key=k, **data)
                    path_edges.append((u, v, k))

        # 保存当前图并可视化子图
        current_graph = self.graph
        self.graph = subgraph

        # 构建标题
        if title is None:
            start_name = full_graph.nodes[start_node_id].get("name", start_node_id)
            end_name = full_graph.nodes[end_node_id].get("name", end_node_id)
            title = f"{start_name} 到 {end_name} 的路径"

        # 可视化
        self.visualize(
            output_path=output_path,
            layout=layout,
            title=title,
            highlight_nodes=[start_node_id, end_node_id],
            highlight_relationships=[e[2] for e in path_edges],
        )

        # 恢复原图
        self.graph = current_graph

    def export_to_graphml(self, output_path: str) -> None:
        """
        导出图为GraphML格式

        Args:
            output_path: 输出文件路径
        """
        graph = self._load_graph()

        # 复制图，确保属性兼容性
        export_graph = nx.MultiDiGraph()

        # 添加节点和兼容属性
        for node, data in graph.nodes(data=True):
            # 过滤掉非GraphML兼容的属性
            node_attrs = {}
            for key, value in data.items():
                # 排除复杂对象
                if key == "entity":
                    continue
                # 确保值是简单类型
                if isinstance(value, (str, int, float, bool)):
                    node_attrs[key] = value
                elif isinstance(value, dict):
                    # 将字典转换为字符串
                    node_attrs[key] = json.dumps(value)

            export_graph.add_node(node, **node_attrs)

        # 添加边和兼容属性
        for u, v, k, data in graph.edges(data=True, keys=True):
            # 过滤掉非GraphML兼容的属性
            edge_attrs = {}
            for key, value in data.items():
                # 排除复杂对象
                if key == "relationship":
                    continue
                # 确保值是简单类型
                if isinstance(value, (str, int, float, bool)):
                    edge_attrs[key] = value
                elif isinstance(value, dict):
                    # 将字典转换为字符串
                    edge_attrs[key] = json.dumps(value)

            export_graph.add_edge(u, v, key=k, **edge_attrs)

        # 导出为GraphML
        nx.write_graphml(export_graph, output_path)
        logger.info(f"图已导出为GraphML格式: {output_path}")
