"""
知识图谱可视化模块
提供知识图谱的可视化功能。
"""

import datetime
import json
import logging
import os
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import networkx as nx
import numpy as np

from ...ontology.security_ontology import SecurityEntityType, SecurityRelationshipType
from ..entity_model import Entity, EntityType, Relationship, RelationshipType


logger = logging.getLogger(__name__)


class GraphVisualizer:
    """知识图谱可视化器，提供图谱可视化输出"""

    def __init__(self) -> None:
        """初始化知识图谱可视化器"""
        logger.info("初始化知识图谱可视化器")

    def generate_d3_json(
        self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        生成D3.js格式的JSON数据

        Args:
            nodes: 节点列表
            edges: 边列表

        Returns:
            D3.js格式的图数据
        """
        d3_data = {"nodes": [], "links": []}

        # 处理节点
        for node in nodes:
            d3_node = {
                "id": node["id"],
                "name": node["name"],
                "group": self._get_node_group(node["type"]),
                "type": node["type"],
                "properties": node.get("properties", {}),
            }
            d3_data["nodes"].append(d3_node)

        # 处理边
        for edge in edges:
            d3_link = {
                "id": edge["id"],
                "source": edge["source"],
                "target": edge["target"],
                "type": edge["type"],
                "properties": edge.get("properties", {}),
            }
            d3_data["links"].append(d3_link)

        return d3_data

    def generate_cytoscape_json(
        self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        生成Cytoscape.js格式的JSON数据

        Args:
            nodes: 节点列表
            edges: 边列表

        Returns:
            Cytoscape.js格式的图数据
        """
        cytoscape_data = []

        # 处理节点
        for node in nodes:
            cy_node = {
                "data": {
                    "id": node["id"],
                    "name": node["name"],
                    "type": node["type"],
                    "group": self._get_node_group(node["type"]),
                    "properties": node.get("properties", {}),
                },
                "classes": node["type"].replace("_", "-"),
            }
            cytoscape_data.append(cy_node)

        # 处理边
        for edge in edges:
            cy_edge = {
                "data": {
                    "id": edge["id"],
                    "source": edge["source"],
                    "target": edge["target"],
                    "type": edge["type"],
                    "properties": edge.get("properties", {}),
                },
                "classes": edge["type"].replace("_", "-"),
            }
            cytoscape_data.append(cy_edge)

        return cytoscape_data

    def generate_gephi_json(
        self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        生成Gephi格式的JSON数据

        Args:
            nodes: 节点列表
            edges: 边列表

        Returns:
            Gephi格式的图数据
        """
        gephi_data = {"nodes": [], "edges": []}

        # 处理节点
        for i, node in enumerate(nodes):
            gephi_node = {
                "id": node["id"],
                "label": node["name"],
                "type": node["type"],
                "attributes": {},
            }

            # 添加属性
            for prop_key, prop_value in node.get("properties", {}).items():
                if isinstance(prop_value, (str, int, float, bool)):
                    gephi_node["attributes"][prop_key] = prop_value
                elif isinstance(prop_value, list):
                    gephi_node["attributes"][prop_key] = ", ".join(str(v) for v in prop_value)

            gephi_data["nodes"].append(gephi_node)

        # 处理边
        for i, edge in enumerate(edges):
            gephi_edge = {
                "id": edge["id"],
                "source": edge["source"],
                "target": edge["target"],
                "label": edge["type"],
                "attributes": {},
            }

            # 添加属性
            for prop_key, prop_value in edge.get("properties", {}).items():
                if isinstance(prop_value, (str, int, float, bool)):
                    gephi_edge["attributes"][prop_key] = prop_value
                elif isinstance(prop_value, list):
                    gephi_edge["attributes"][prop_key] = ", ".join(str(v) for v in prop_value)

            gephi_data["edges"].append(gephi_edge)

        return gephi_data

    def generate_graph_ml(self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]) -> str:
        """
        生成GraphML格式数据

        Args:
            nodes: 节点列表
            edges: 边列表

        Returns:
            GraphML格式数据
        """
        # 创建NetworkX图
        G = nx.MultiDiGraph()

        # 添加节点
        for node in nodes:
            G.add_node(
                node["id"],
                name=node["name"],
                entity_type=node["type"],
                properties=json.dumps(node.get("properties", {})),
            )

        # 添加边
        for edge in edges:
            G.add_edge(
                edge["source"],
                edge["target"],
                key=edge["id"],
                relationship_type=edge["type"],
                properties=json.dumps(edge.get("properties", {})),
            )

        # 导出为GraphML
        import io

        output = io.StringIO()
        nx.write_graphml(G, output)

        return output.getvalue()

    def generate_html_visualization(
        self,
        nodes: List[Dict[str, Any]],
        edges: List[Dict[str, Any]],
        title: str = "Knowledge Graph Visualization",
    ) -> str:
        """
        生成HTML可视化

        Args:
            nodes: 节点列表
            edges: 边列表
            title: 可视化标题

        Returns:
            HTML代码
        """
        # 生成D3.js格式数据
        graph_data = self.generate_d3_json(nodes, edges)

        # 转换为JSON字符串
        graph_json = json.dumps(graph_data)

        # 构建HTML模板
        html_template = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="utf-8">
            <title>{title}</title>
            <style>
                body {{
                    margin: 0;
                    font-family: Arial, sans-serif;
                    overflow: hidden;
                }}
                #graph-container {{
                    width: 100vw;
                    height: 100vh;
                    background-color: #f9f9f9;
                }}
                .node {{
                    stroke: #fff;
                    stroke-width: 1.5px;
                }}
                .link {{
                    stroke: #999;
                    stroke-opacity: 0.6;
                }}
                .node text {{
                    font-size: 10px;
                    fill: #333;
                }}
                .tooltip {{
                    position: absolute;
                    background-color: white;
                    border: 1px solid #ddd;
                    border-radius: 4px;
                    padding: 10px;
                    font-size: 12px;
                    pointer-events: none;
                    opacity: 0;
                    max-width: 250px;
                    word-wrap: break-word;
                }}
                .controls {{
                    position: absolute;
                    top: 10px;
                    left: 10px;
                    z-index: 1;
                    background-color: rgba(255, 255, 255, 0.8);
                    padding: 10px;
                    border-radius: 4px;
                    border: 1px solid #ddd;
                }}
                .controls div {{
                    margin-bottom: 5px;
                }}
                .controls select, .controls input, .controls button {{
                    margin-left: 5px;
                }}
                .legend {{
                    position: absolute;
                    bottom: 10px;
                    left: 10px;
                    z-index: 1;
                    background-color: rgba(255, 255, 255, 0.8);
                    padding: 10px;
                    border-radius: 4px;
                    border: 1px solid #ddd;
                }}
                .legend-item {{
                    display: flex;
                    align-items: center;
                    margin-bottom: 5px;
                }}
                .legend-color {{
                    width: 12px;
                    height: 12px;
                    border-radius: 50%;
                    margin-right: 5px;
                }}
            </style>
            <script src="https://d3js.org/d3.v5.min.js"></script>
        </head>
        <body>
            <div id="graph-container"></div>
            <div class="tooltip" id="tooltip"></div>
            <div class="controls">
                <div>
                    <label for="search">Search:</label>
                    <input type="text" id="search">
                    <button onclick="searchNode()">Find</button>
                </div>
                <div>
                    <label for="node-filter">Filter Nodes:</label>
                    <select id="node-filter" onchange="filterNodes()">
                        <option value="all">All Types</option>
                    </select>
                </div>
                <div>
                    <label for="edge-filter">Filter Edges:</label>
                    <select id="edge-filter" onchange="filterEdges()">
                        <option value="all">All Types</option>
                    </select>
                </div>
                <div>
                    <button onclick="resetView()">Reset View</button>
                    <button onclick="togglePhysics()">Toggle Physics</button>
                </div>
            </div>
            <div class="legend" id="legend"></div>

            <script>
                // Graph data
                const graphData = {graph_json};

                // Color scale for node types
                const nodeColorScale = d3.scaleOrdinal(d3.schemeCategory10);

                // Set up the visualization
                const width = window.innerWidth;
                const height = window.innerHeight;
                const svg = d3.select('#graph-container')
                    .append('svg')
                    .attr('width', width)
                    .attr('height', height);

                // Add zoom behavior
                const g = svg.append('g');
                svg.call(d3.zoom().on('zoom', function() {{
                    g.attr('transform', d3.event.transform);
                }}));

                // Create force simulation
                const simulation = d3.forceSimulation()
                    .force('link', d3.forceLink().id(d => d.id).distance(100))
                    .force('charge', d3.forceManyBody().strength(-300))
                    .force('center', d3.forceCenter(width / 2, height / 2))
                    .force('collision', d3.forceCollide().radius(50));

                // Create links
                const link = g.append('g')
                    .attr('class', 'links')
                    .selectAll('line')
                    .data(graphData.links)
                    .enter().append('line')
                    .attr('stroke-width', 1)
                    .attr('class', 'link')
                    .attr('data-type', d => d.type);

                // Add arrows to links
                g.append('defs').selectAll('marker')
                    .data(['end'])
                    .enter().append('marker')
                    .attr('id', 'arrow')
                    .attr('viewBox', '0 -5 10 10')
                    .attr('refX', 20)
                    .attr('refY', 0)
                    .attr('markerWidth', 6)
                    .attr('markerHeight', 6)
                    .attr('orient', 'auto')
                    .append('path')
                    .attr('d', 'M0,-5L10,0L0,5');

                link.attr('marker-end', 'url(#arrow)');

                // Create node groups
                const node = g.append('g')
                    .attr('class', 'nodes')
                    .selectAll('g')
                    .data(graphData.nodes)
                    .enter().append('g')
                    .attr('class', 'node')
                    .attr('data-type', d => d.type)
                    .attr('data-id', d => d.id)
                    .attr('data-name', d => d.name.toLowerCase())
                    .call(d3.drag()
                        .on('start', dragstarted)
                        .on('drag', dragged)
                        .on('end', dragended));

                // Add circles to nodes
                node.append('circle')
                    .attr('r', 8)
                    .attr('fill', d => nodeColorScale(d.group));

                // Add text labels to nodes
                node.append('text')
                    .attr('dx', 12)
                    .attr('dy', '.35em')
                    .text(d => d.name)
                    .attr('stroke', 'none');

                // Add title for tooltip
                node.append('title')
                    .text(d => d.name);

                // Set up simulation
                simulation
                    .nodes(graphData.nodes)
                    .on('tick', ticked);

                simulation.force('link')
                    .links(graphData.links);

                // Set up tooltip
                const tooltip = d3.select('#tooltip');

                node.on('mouseover', function(d) {{
                    // Show tooltip with entity details
                    let tooltipContent = `<strong>${{d.name}}</strong><br>Type: ${{d.type}}<br>`;

                    // Add properties
                    if (d.properties && Object.keys(d.properties).length > 0) {{
                        tooltipContent += '<hr>Properties:<br>';
                        for (const [key, value] of Object.entries(d.properties)) {{
                            if (typeof value === 'object' && value !== null) {{
                                tooltipContent += `${{key}}: ${{JSON.stringify(value)}}<br>`;
                            }} else {{
                                tooltipContent += `${{key}}: ${{value}}<br>`;
                            }}
                        }}
                    }}

                    tooltip.html(tooltipContent)
                        .style('left', (d3.event.pageX + 10) + 'px')
                        .style('top', (d3.event.pageY - 10) + 'px')
                        .style('opacity', 0.9);
                }})
                .on('mouseout', function() {{
                    // Hide tooltip
                    tooltip.style('opacity', 0);
                }});

                link.on('mouseover', function(d) {{
                    // Show tooltip with relationship details
                    let tooltipContent = `<strong>Relationship: ${{d.type}}</strong><br>`;
                    tooltipContent += `From: ${{graphData.nodes.find(n => n.id === d.source.id).name}}<br>`;
                    tooltipContent += `To: ${{graphData.nodes.find(n => n.id === d.target.id).name}}<br>`;

                    // Add properties
                    if (d.properties && Object.keys(d.properties).length > 0) {{
                        tooltipContent += '<hr>Properties:<br>';
                        for (const [key, value] of Object.entries(d.properties)) {{
                            if (typeof value === 'object' && value !== null) {{
                                tooltipContent += `${{key}}: ${{JSON.stringify(value)}}<br>`;
                            }} else {{
                                tooltipContent += `${{key}}: ${{value}}<br>`;
                            }}
                        }}
                    }}

                    tooltip.html(tooltipContent)
                        .style('left', (d3.event.pageX + 10) + 'px')
                        .style('top', (d3.event.pageY - 10) + 'px')
                        .style('opacity', 0.9);
                }})
                .on('mouseout', function() {{
                    // Hide tooltip
                    tooltip.style('opacity', 0);
                }});

                // Update positions on simulation tick
                function ticked() {{
                    link
                        .attr('x1', d => d.source.x)
                        .attr('y1', d => d.source.y)
                        .attr('x2', d => d.target.x)
                        .attr('y2', d => d.target.y);

                    node
                        .attr('transform', d => `translate(${{d.x}},${{d.y}})`);
                }}

                // Drag functions
                function dragstarted(d) {{
                    if (!d3.event.active) simulation.alphaTarget(0.3).restart();
                    d.fx = d.x;
                    d.fy = d.y;
                }}

                function dragged(d) {{
                    d.fx = d3.event.x;
                    d.fy = d3.event.y;
                }}

                function dragended(d) {{
                    if (!d3.event.active) simulation.alphaTarget(0);
                    // Comment out the following lines to fix nodes in place after drag
                    // d.fx = null;
                    // d.fy = null;
                }}

                // Populate filter dropdowns
                const nodeTypes = [...new Set(graphData.nodes.map(n => n.type))];
                const nodeFilter = document.getElementById('node-filter');

                nodeTypes.forEach(type => {{
                    const option = document.createElement('option');
                    option.value = type;
                    option.textContent = type.replace(/_/g, ' ');
                    nodeFilter.appendChild(option);
                }});

                const edgeTypes = [...new Set(graphData.links.map(e => e.type))];
                const edgeFilter = document.getElementById('edge-filter');

                edgeTypes.forEach(type => {{
                    const option = document.createElement('option');
                    option.value = type;
                    option.textContent = type.replace(/_/g, ' ');
                    edgeFilter.appendChild(option);
                }});

                // Create legend
                const legend = document.getElementById('legend');
                const nodeGroups = [...new Set(graphData.nodes.map(n => n.group))];

                nodeGroups.forEach(group => {{
                    const groupNodes = graphData.nodes.filter(n => n.group === group);
                    if (groupNodes.length > 0) {{
                        const typeName = groupNodes[0].type.replace(/_/g, ' ');

                        const legendItem = document.createElement('div');
                        legendItem.className = 'legend-item';

                        const colorBox = document.createElement('div');
                        colorBox.className = 'legend-color';
                        colorBox.style.backgroundColor = nodeColorScale(group);

                        const label = document.createElement('span');
                        label.textContent = typeName;

                        legendItem.appendChild(colorBox);
                        legendItem.appendChild(label);
                        legend.appendChild(legendItem);
                    }}
                }});

                // Node search function
                function searchNode() {{
                    const searchText = document.getElementById('search').value.toLowerCase();

                    if (searchText) {{
                        // Reset styles
                        node.selectAll('circle').attr('r', 8);

                        // Highlight matching nodes
                        const matchingNodes = node.filter(function() {{
                            return d3.select(this).attr('data-name').includes(searchText);
                        }});

                        if (matchingNodes.size() > 0) {{
                            matchingNodes.selectAll('circle')
                                .attr('r', 12)
                                .attr('stroke', 'red')
                                .attr('stroke-width', 2);

                            // Center view on first match
                            const firstMatch = matchingNodes.data()[0];
                            centerViewOnNode(firstMatch);
                        }}
                    }}
                }}

                // Node type filter function
                function filterNodes() {{
                    const selectedType = document.getElementById('node-filter').value;

                    if (selectedType === 'all') {{
                        // Show all nodes
                        node.style('display', 'block');
                    }} else {{
                        // Filter nodes by type
                        node.style('display', function() {{
                            return d3.select(this).attr('data-type') === selectedType ? 'block' : 'none';
                        }});
                    }}

                    // Also update links
                    updateLinkVisibility();
                }}

                // Edge type filter function
                function filterEdges() {{
                    const selectedType = document.getElementById('edge-filter').value;

                    if (selectedType === 'all') {{
                        // Show all edges
                        link.style('display', 'block');
                    }} else {{
                        // Filter edges by type
                        link.style('display', function() {{
                            return d3.select(this).attr('data-type') === selectedType ? 'block' : 'none';
                        }});
                    }}
                }}

                // Update link visibility based on visible nodes
                function updateLinkVisibility() {{
                    link.style('display', function(d) {{
                        const sourceVisible = d3.select(`g[data-id="${{d.source.id}}"]`).style('display') !== 'none';
                        const targetVisible = d3.select(`g[data-id="${{d.target.id}}"]`).style('display') !== 'none';
                        return sourceVisible && targetVisible ? 'block' : 'none';
                    }});
                }}

                // Reset view function
                function resetView() {{
                    // Reset node styles
                    node.selectAll('circle')
                        .attr('r', 8)
                        .attr('stroke', '#fff')
                        .attr('stroke-width', 1.5);

                    // Reset filters
                    document.getElementById('node-filter').value = 'all';
                    document.getElementById('edge-filter').value = 'all';
                    document.getElementById('search').value = '';

                    // Show all nodes and links
                    node.style('display', 'block');
                    link.style('display', 'block');

                    // Reset zoom
                    svg.transition().duration(750).call(
                        d3.zoom().transform,
                        d3.zoomIdentity.translate(width/2, height/2).scale(0.8)
                    );
                }}

                // Toggle physics simulation
                let physicsEnabled = true;
                function togglePhysics() {{
                    if (physicsEnabled) {{
                        // Stop simulation
                        simulation.stop();
                    }} else {{
                        // Restart simulation
                        simulation.restart();
                    }}
                    physicsEnabled = !physicsEnabled;
                }}

                // Center view on a specific node
                function centerViewOnNode(d) {{
                    const scale = 2;
                    const x = width / 2 - d.x * scale;
                    const y = height / 2 - d.y * scale;

                    svg.transition().duration(750).call(
                        d3.zoom().transform,
                        d3.zoomIdentity.translate(x, y).scale(scale)
                    );
                }}

                // Initial view
                resetView();
            </script>
        </body>
        </html>
        """

        return html_template

    def generate_react_visualization_component(
        self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]
    ) -> str:
        """
        生成React可视化组件

        Args:
            nodes: 节点列表
            edges: 边列表

        Returns:
            React组件代码
        """
        # 生成Cytoscape.js格式数据
        cytoscape_data = self.generate_cytoscape_json(nodes, edges)

        # 转换为JSON字符串
        graph_json = json.dumps(cytoscape_data)

        # 构建React组件
        react_component = f"""
        import React, {{ useState, useEffect, useRef }} from 'react';
        import cytoscape from 'cytoscape';
        import cola from 'cytoscape-cola';
        import popper from 'cytoscape-popper';
        import tippy from 'tippy.js';
        import 'tippy.js/dist/tippy.css';

        // Register extensions
        cytoscape.use(cola);
        cytoscape.use(popper);

        const KnowledgeGraphVisualization = () => {{
            const cyRef = useRef(null);
            const containerRef = useRef(null);
            const [selectedNode, setSelectedNode] = useState(null);
            const [selectedEdge, setSelectedEdge] = useState(null);
            const [searchQuery, setSearchQuery] = useState('');
            const [nodeFilter, setNodeFilter] = useState('all');
            const [edgeFilter, setEdgeFilter] = useState('all');

            // Initial graph data
            const graphData = {graph_json};

            useEffect(() => {{
                if (!containerRef.current) return;

                // Initialize cytoscape
                const cy = cytoscape({{
                    container: containerRef.current,
                    elements: graphData,
                    style: [
                        {{
                            selector: 'node',
                            style: {{
                                'background-color': getNodeColor,
                                'label': 'data(name)',
                                'color': '#333',
                                'text-valign': 'center',
                                'text-halign': 'right',
                                'font-size': '10px'
                            }}
                        }},
                        {{
                            selector: 'edge',
                            style: {{
                                'width': 1,
                                'line-color': '#999',
                                'target-arrow-color': '#999',
                                'target-arrow-shape': 'triangle',
                                'curve-style': 'bezier',
                                'label': 'data(type)',
                                'font-size': '8px',
                                'text-rotation': 'autorotate'
                            }}
                        }},
                        {{
                            selector: ':selected',
                            style: {{
                                'background-color': '#B7E1CD',
                                'line-color': '#56B4E9',
                                'target-arrow-color': '#56B4E9',
                                'border-width': 2,
                                'border-color': '#444'
                            }}
                        }}
                    ],
                    layout: {{
                        name: 'cola',
                        nodeSpacing: 50,
                        edgeLengthVal: 100,
                        animate: true,
                        randomize: true,
                        maxSimulationTime: 1500
                    }}
                }});

                cyRef.current = cy;

                // Add tooltips to nodes
                cy.nodes().forEach(node => {{
                    node.popperRef = node.popper({{
                        content: () => {{
                            const div = document.createElement('div');
                            div.classList.add('tooltip');
                            div.style.maxWidth = '200px';
                            div.style.padding = '5px';
                            div.style.background = 'white';
                            div.style.border = '1px solid #ddd';
                            div.style.borderRadius = '4px';

                            const data = node.data();
                            let html = `<strong>${{data.name}}</strong><br/>Type: ${{data.type}}<br/>`;

                            if (data.properties) {{
                                html += '<hr/>Properties:<br/>';
                                for (const [key, val] of Object.entries(data.properties)) {{
                                    html += `${{key}}: ${{val}}<br/>`;
                                }}
                            }}

                            div.innerHTML = html;
                            document.body.appendChild(div);
                            return div;
                        }}
                    }});

                    node.tippy = tippy(node.popperRef, {{
                        trigger: 'manual',
                        hideOnClick: false,
                        arrow: true,
                        placement: 'bottom',
                        interactive: true,
                        appendTo: document.body
                    }});
                }});

                // Add tooltips to edges
                cy.edges().forEach(edge => {{
                    edge.popperRef = edge.popper({{
                        content: () => {{
                            const div = document.createElement('div');
                            div.classList.add('tooltip');
                            div.style.maxWidth = '200px';
                            div.style.padding = '5px';
                            div.style.background = 'white';
                            div.style.border = '1px solid #ddd';
                            div.style.borderRadius = '4px';

                            const data = edge.data();
                            let html = `<strong>Relationship: ${{data.type}}</strong><br/>`;
                            html += `From: ${{cy.$id(data.source).data('name')}}<br/>`;
                            html += `To: ${{cy.$id(data.target).data('name')}}<br/>`;

                            if (data.properties) {{
                                html += '<hr/>Properties:<br/>';
                                for (const [key, val] of Object.entries(data.properties)) {{
                                    html += `${{key}}: ${{val}}<br/>`;
                                }}
                            }}

                            div.innerHTML = html;
                            document.body.appendChild(div);
                            return div;
                        }}
                    }});

                    edge.tippy = tippy(edge.popperRef, {{
                        trigger: 'manual',
                        hideOnClick: false,
                        arrow: true,
                        placement: 'bottom',
                        interactive: true,
                        appendTo: document.body
                    }});
                }});

                // Show tooltip on mouseover
                cy.on('mouseover', 'node, edge', evt => {{
                    const ele = evt.target;
                    ele.tippy.show();
                }});

                cy.on('mouseout', 'node, edge', evt => {{
                    const ele = evt.target;
                    ele.tippy.hide();
                }});

                // Handle selection
                cy.on('tap', 'node', evt => {{
                    const node = evt.target;
                    setSelectedNode(node.data());
                    setSelectedEdge(null);
                }});

                cy.on('tap', 'edge', evt => {{
                    const edge = evt.target;
                    setSelectedEdge(edge.data());
                    setSelectedNode(null);
                }});

                cy.on('tap', evt => {{
                    if (evt.target === cy) {{
                        setSelectedNode(null);
                        setSelectedEdge(null);
                    }}
                }});

                // Clean up
                return () => {{
                    cy.nodes().forEach(node => {{
                        if (node.popperRef) {{
                            node.popperRef.destroy();
                        }}
                        if (node.tippy) {{
                            node.tippy.destroy();
                        }}
                    }});

                    cy.edges().forEach(edge => {{
                        if (edge.popperRef) {{
                            edge.popperRef.destroy();
                        }}
                        if (edge.tippy) {{
                            edge.tippy.destroy();
                        }}
                    }});

                    cy.destroy();
                }};
            }}, []);

            // Apply filters when they change
            useEffect(() => {{
                if (!cyRef.current) return;

                const cy = cyRef.current;

                // Reset view
                cy.elements().removeClass('hidden');

                // Apply node type filter
                if (nodeFilter !== 'all') {{
                    cy.nodes().filter(node => node.data('type') !== nodeFilter).addClass('hidden');
                }}

                // Apply edge type filter
                if (edgeFilter !== 'all') {{
                    cy.edges().filter(edge => edge.data('type') !== edgeFilter).addClass('hidden');
                }}

                // Apply search filter
                if (searchQuery) {{
                    const lowerQuery = searchQuery.toLowerCase();
                    cy.nodes().filter(node => !node.data('name').toLowerCase().includes(lowerQuery)).addClass('hidden');
                }}

                // Hide edges for hidden nodes
                cy.edges().filter(edge => {{
                    const source = cy.$id(edge.data('source'));
                    const target = cy.$id(edge.data('target'));
                    return source.hasClass('hidden') || target.hasClass('hidden');
                }}).addClass('hidden');

                // Update stylesheet to hide elements
                cy.style()
                    .selector('.hidden')
                    .style({{
                        'display': 'none'
                    }})
                    .update();

            }}, [nodeFilter, edgeFilter, searchQuery]);

            // Get color for node based on type
            function getNodeColor(ele) {{
                const nodeType = ele.data('type');
                const typeColorMap = {{
                    'binary_file': '#4285F4',       // Blue
                    'function': '#EA4335',          // Red
                    'variable': '#FBBC05',          // Yellow
                    'api': '#34A853',               // Green
                    'vulnerability': '#FF6D01',     // Orange
                    'section': '#46BDC6',           // Teal
                    'string': '#7E57C2',            // Purple
                    'library': '#26A69A',           // Mint
                    'crypto_algorithm': '#AB47BC',  // Violet
                    'attack_pattern': '#D81B60',    // Pink
                    'protection_mechanism': '#2E7D32' // Dark Green
                }};

                return typeColorMap[nodeType] || '#888888';
            }}

            // Reset view
            const resetView = () => {{
                if (!cyRef.current) return;

                const cy = cyRef.current;
                cy.elements().removeClass('hidden');

                cy.style()
                    .selector('.hidden')
                    .style({{
                        'display': 'none'
                    }})
                    .update();

                cy.fit();
                cy.center();

                setNodeFilter('all');
                setEdgeFilter('all');
                setSearchQuery('');
                setSelectedNode(null);
                setSelectedEdge(null);
            }};

            // Get all unique node types from data
            const nodeTypes = [...new Set(graphData
                .filter(el => !el.data.source) // Only nodes, not edges
                .map(el => el.data.type))];

            // Get all unique edge types from data
            const edgeTypes = [...new Set(graphData
                .filter(el => el.data.source) // Only edges, not nodes
                .map(el => el.data.type))];

            return (
                <div className="knowledge-graph-visualization">
                    <div className="controls-panel">
                        <div className="search-box">
                            <input
                                type="text"
                                placeholder="Search nodes..."
                                value={searchQuery}
                                onChange={{e => setSearchQuery(e.target.value)}}
                            />
                        </div>

                        <div className="filters">
                            <div className="filter-group">
                                <label>Node Type:</label>
                                <select value={nodeFilter} onChange={{e => setNodeFilter(e.target.value)}}>
                                    <option value="all">All Types</option>
                                    {{nodeTypes.map(type => (
                                        <option key={type} value={type}>
                                            {{type.replace(/_/g, ' ')}}
                                        </option>
                                    ))}}
                                </select>
                            </div>

                            <div className="filter-group">
                                <label>Edge Type:</label>
                                <select value={edgeFilter} onChange={{e => setEdgeFilter(e.target.value)}}>
                                    <option value="all">All Types</option>
                                    {{edgeTypes.map(type => (
                                        <option key={type} value={type}>
                                            {{type.replace(/_/g, ' ')}}
                                        </option>
                                    ))}}
                                </select>
                            </div>
                        </div>

                        <button onClick={resetView} className="reset-button">
                            Reset View
                        </button>
                    </div>

                    <div className="graph-container" ref={containerRef} />

                    {{selectedNode && (
                        <div className="details-panel">
                            <h3>{selectedNode.name}</h3>
                            <p><strong>Type:</strong> {{selectedNode.type.replace(/_/g, ' ')}}</p>
                            {{selectedNode.properties && Object.keys(selectedNode.properties).length > 0 && (
                                <>
                                    <h4>Properties</h4>
                                    <dl>
                                        {{Object.entries(selectedNode.properties).map(([key, value]) => (
                                            <React.Fragment key={key}>
                                                <dt>{{key}}</dt>
                                                <dd>
                                                    {{typeof value === 'object' ? JSON.stringify(value) : value}}
                                                </dd>
                                            </React.Fragment>
                                        ))}}
                                    </dl>
                                </>
                            )}}
                        </div>
                    )}}

                    {{selectedEdge && (
                        <div className="details-panel">
                            <h3>Relationship: {{selectedEdge.type.replace(/_/g, ' ')}}</h3>
                            <p>
                                <strong>From:</strong> {{cyRef.current.$id(selectedEdge.source).data('name')}}<br />
                                <strong>To:</strong> {{cyRef.current.$id(selectedEdge.target).data('name')}}
                            </p>
                            {{selectedEdge.properties && Object.keys(selectedEdge.properties).length > 0 && (
                                <>
                                    <h4>Properties</h4>
                                    <dl>
                                        {{Object.entries(selectedEdge.properties).map(([key, value]) => (
                                            <React.Fragment key={key}>
                                                <dt>{{key}}</dt>
                                                <dd>
                                                    {{typeof value === 'object' ? JSON.stringify(value) : value}}
                                                </dd>
                                            </React.Fragment>
                                        ))}}
                                    </dl>
                                </>
                            )}}
                        </div>
                    )}}
                </div>
            );
        }};

        export default KnowledgeGraphVisualization;
        """

        return react_component

    def _get_node_group(self, node_type: str) -> int:
        """
        获取节点分组

        Args:
            node_type: 节点类型

        Returns:
            分组ID
        """
        type_group_map = {
            "binary_file": 1,
            "function": 2,
            "variable": 3,
            "api": 4,
            "vulnerability": 5,
            "code_pattern": 6,
            "algorithm": 7,
            "section": 8,
            "string": 9,
            "structure": 10,
            "class": 11,
            "method": 12,
            "package": 13,
            "library": 14,
            "system_call": 15,
            "crypto_algorithm": 16,
            "crypto_key": 17,
            "crypto_operation": 18,
            "protection_mechanism": 19,
            "attack_pattern": 20,
        }

        return type_group_map.get(node_type, 0)


class GraphClusterVisualizer:
    """
    知识图谱聚类可视化器
    提供图谱聚类和社区可视化功能
    """

    def __init__(self, visualizer: GraphVisualizer = None) -> None:
        """
        初始化知识图谱聚类可视化器

        Args:
            visualizer: 基础图谱可视化器
        """
        self.visualizer = visualizer or GraphVisualizer()

        logger.info("初始化知识图谱聚类可视化器")

    def visualize_clusters(self, graph: nx.MultiDiGraph, clusters: Dict[str, int]) -> str:
        """
        生成聚类可视化HTML

        Args:
            graph: NetworkX图
            clusters: 节点ID到聚类ID的映射

        Returns:
            HTML代码
        """
        # 提取节点和边数据
        nodes = []
        for node_id, node_data in graph.nodes(data=True):
            cluster = clusters.get(node_id, 0)

            nodes.append(
                {
                    "id": node_id,
                    "name": node_data.get("name", ""),
                    "type": node_data.get("entity_type", ""),
                    "properties": node_data.get("properties", {}),
                    "cluster": cluster,
                }
            )

        edges = []
        for source, target, edge_key, edge_data in graph.edges(keys=True, data=True):
            edges.append(
                {
                    "id": edge_key,
                    "source": source,
                    "target": target,
                    "type": edge_data.get("relationship_type", ""),
                    "properties": edge_data.get("properties", {}),
                }
            )

        # 生成D3.js数据
        graph_data = self._generate_cluster_d3_json(nodes, edges)

        # 转换为JSON字符串
        graph_json = json.dumps(graph_data)

        # 构建HTML模板
        html_template = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="utf-8">
            <title>Knowledge Graph Clusters Visualization</title>
            <style>
                body {{
                    margin: 0;
                    font-family: Arial, sans-serif;
                    overflow: hidden;
                }}
                #graph-container {{
                    width: 100vw;
                    height: 100vh;
                    background-color: #f9f9f9;
                }}
                .node {{
                    stroke: #fff;
                    stroke-width: 1.5px;
                }}
                .link {{
                    stroke: #999;
                    stroke-opacity: 0.6;
                }}
                .node text {{
                    font-size: 10px;
                    fill: #333;
                }}
                .hull {{
                    fill: #ddd;
                    fill-opacity: 0.2;
                    stroke: #aaa;
                    stroke-width: 1px;
                    stroke-dasharray: 5, 5;
                }}
                .cluster-label {{
                    font-size: 14px;
                    font-weight: bold;
                    text-anchor: middle;
                    fill: #555;
                }}
                .tooltip {{
                    position: absolute;
                    background-color: white;
                    border: 1px solid #ddd;
                    border-radius: 4px;
                    padding: 10px;
                    font-size: 12px;
                    pointer-events: none;
                    opacity: 0;
                    max-width: 250px;
                    word-wrap: break-word;
                }}
                .controls {{
                    position: absolute;
                    top: 10px;
                    left: 10px;
                    z-index: 1;
                    background-color: rgba(255, 255, 255, 0.8);
                    padding: 10px;
                    border-radius: 4px;
                    border: 1px solid #ddd;
                }}
                .controls div {{
                    margin-bottom: 5px;
                }}
                .controls select, .controls input, .controls button {{
                    margin-left: 5px;
                }}
            </style>
            <script src="https://d3js.org/d3.v5.min.js"></script>
        </head>
        <body>
            <div id="graph-container"></div>
            <div class="tooltip" id="tooltip"></div>
            <div class="controls">
                <div>
                    <label for="search">Search:</label>
                    <input type="text" id="search">
                    <button onclick="searchNode()">Find</button>
                </div>
                <div>
                    <label for="cluster-filter">Filter Cluster:</label>
                    <select id="cluster-filter" onchange="filterClusters()">
                        <option value="all">All Clusters</option>
                    </select>
                </div>
                <div>
                    <button onclick="resetView()">Reset View</button>
                    <button onclick="toggleHulls()">Toggle Hulls</button>
                </div>
            </div>

            <script>
                // Graph data
                const graphData = {graph_json};

                // Color scale for clusters
                const clusterColorScale = d3.scaleOrdinal(d3.schemeCategory10);

                // Set up the visualization
                const width = window.innerWidth;
                const height = window.innerHeight;
                const svg = d3.select('#graph-container')
                    .append('svg')
                    .attr('width', width)
                    .attr('height', height);

                // Add zoom behavior
                const g = svg.append('g');
                svg.call(d3.zoom().on('zoom', function() {{
                    g.attr('transform', d3.event.transform);
                }}));

                // Add hulls layer
                const hullsLayer = g.append('g').attr('class', 'hulls');

                // Create force simulation
                const simulation = d3.forceSimulation()
                    .force('link', d3.forceLink().id(d => d.id).distance(100))
                    .force('charge', d3.forceManyBody().strength(-300))
                    .force('center', d3.forceCenter(width / 2, height / 2))
                    .force('collision', d3.forceCollide().radius(50));

                // Add cluster forces
                const clusterCenters = {{}};
                graphData.nodes.forEach(n => {{
                    if (!clusterCenters[n.cluster]) {{
                        clusterCenters[n.cluster] = {{
                            x: width / 2 + 200 * (Math.random() - 0.5),
                            y: height / 2 + 200 * (Math.random() - 0.5)
                        }};
                    }}
                }});

                simulation.force('x', d3.forceX().x(d => clusterCenters[d.cluster].x).strength(0.3));
                simulation.force('y', d3.forceY().y(d => clusterCenters[d.cluster].y).strength(0.3));

                // Create links
                const link = g.append('g')
                    .attr('class', 'links')
                    .selectAll('line')
                    .data(graphData.links)
                    .enter().append('line')
                    .attr('stroke-width', 1)
                    .attr('stroke', '#999')
                    .attr('data-source', d => d.source)
                    .attr('data-target', d => d.target);

                // Create node groups
                const node = g.append('g')
                    .attr('class', 'nodes')
                    .selectAll('g')
                    .data(graphData.nodes)
                    .enter().append('g')
                    .attr('class', 'node')
                    .attr('data-id', d => d.id)
                    .attr('data-cluster', d => d.cluster)
                    .attr('data-name', d => d.name.toLowerCase())
                    .call(d3.drag()
                        .on('start', dragstarted)
                        .on('drag', dragged)
                        .on('end', dragended));

                // Add circles to nodes
                node.append('circle')
                    .attr('r', 8)
                    .attr('fill', d => clusterColorScale(d.cluster));

                // Add text labels to nodes
                node.append('text')
                    .attr('dx', 12)
                    .attr('dy', '.35em')
                    .text(d => d.name)
                    .attr('stroke', 'none');

                // Draw convex hulls around clusters
                let showHulls = true;
                function drawHulls() {{
                    if (!showHulls) {{
                        hullsLayer.selectAll('*').remove();
                        return;
                    }}

                    // Group nodes by cluster
                    const clusters = {{}};
                    node.each(function(d) {{
                        const cluster = d.cluster;
                        if (!clusters[cluster]) {{
                            clusters[cluster] = [];
                        }}
                        clusters[cluster].push([d.x, d.y]);
                    }});

                    // Remove existing hulls
                    hullsLayer.selectAll('*').remove();

                    // Create hulls
                    for (const [cluster, points] of Object.entries(clusters)) {{
                        if (points.length < 3) continue; // Need at least 3 points for a hull

                        // Use d3.polygonHull to compute the convex hull
                        const hullPoints = d3.polygonHull(points);
                        if (!hullPoints) continue;

                        // Expand the hull slightly
                        const padding = 25;
                        const expandedHull = hullPoints.map(point => {{
                            const [x, y] = point;
                            const centroid = [
                                points.reduce((sum, p) => sum + p[0], 0) / points.length,
                                points.reduce((sum, p) => sum + p[1], 0) / points.length
                            ];
                            const dx = x - centroid[0];
                            const dy = y - centroid[1];
                            const dist = Math.sqrt(dx * dx + dy * dy);
                            const paddingFactor = padding / dist;
                            return [x + dx * paddingFactor, y + dy * paddingFactor];
                        }});

                        // Draw the hull
                        hullsLayer.append('path')
                            .attr('d', 'M' + expandedHull.join('L') + 'Z')
                            .attr('class', 'hull')
                            .attr('data-cluster', cluster)
                            .attr('stroke', clusterColorScale(cluster))
                            .attr('fill', clusterColorScale(cluster));

                        // Add cluster label
                        const centroid = [
                            expandedHull.reduce((sum, p) => sum + p[0], 0) / expandedHull.length,
                            expandedHull.reduce((sum, p) => sum + p[1], 0) / expandedHull.length
                        ];

                        hullsLayer.append('text')
                            .attr('class', 'cluster-label')
                            .attr('x', centroid[0])
                            .attr('y', centroid[1])
                            .attr('data-cluster', cluster)
                            .text('Cluster ' + cluster);
                    }}
                }}

                // Set up tooltip
                const tooltip = d3.select('#tooltip');

                node.on('mouseover', function(d) {{
                    // Show tooltip with entity details
                    let tooltipContent = `<strong>${{d.name}}</strong><br>Type: ${{d.type}}<br>Cluster: ${{d.cluster}}<br>`;

                    // Add properties
                    if (d.properties && Object.keys(d.properties).length > 0) {{
                        tooltipContent += '<hr>Properties:<br>';
                        for (const [key, value] of Object.entries(d.properties)) {{
                            if (typeof value === 'object' && value !== null) {{
                                tooltipContent += `${{key}}: ${{JSON.stringify(value)}}<br>`;
                            }} else {{
                                tooltipContent += `${{key}}: ${{value}}<br>`;
                            }}
                        }}
                    }}

                    tooltip.html(tooltipContent)
                        .style('left', (d3.event.pageX + 10) + 'px')
                        .style('top', (d3.event.pageY - 10) + 'px')
                        .style('opacity', 0.9);
                }})
                .on('mouseout', function() {{
                    // Hide tooltip
                    tooltip.style('opacity', 0);
                }});

                // Update positions on simulation tick
                simulation
                    .nodes(graphData.nodes)
                    .on('tick', ticked);

                simulation.force('link')
                    .links(graphData.links);

                function ticked() {{
                    link
                        .attr('x1', d => d.source.x)
                        .attr('y1', d => d.source.y)
                        .attr('x2', d => d.target.x)
                        .attr('y2', d => d.target.y);

                    node
                        .attr('transform', d => `translate(${{d.x}},${{d.y}})`);

                    // Update hulls
                    drawHulls();
                }}

                // Drag functions
                function dragstarted(d) {{
                    if (!d3.event.active) simulation.alphaTarget(0.3).restart();
                    d.fx = d.x;
                    d.fy = d.y;
                }}

                function dragged(d) {{
                    d.fx = d3.event.x;
                    d.fy = d3.event.y;
                }}

                function dragended(d) {{
                    if (!d3.event.active) simulation.alphaTarget(0);
                    // Comment out the following lines to fix nodes in place after drag
                    // d.fx = null;
                    // d.fy = null;
                }}

                // Populate cluster filter dropdown
                const clusters = [...new Set(graphData.nodes.map(n => n.cluster))].sort((a, b) => a - b);
                const clusterFilter = document.getElementById('cluster-filter');

                clusters.forEach(cluster => {{
                    const option = document.createElement('option');
                    option.value = cluster;
                    option.textContent = 'Cluster ' + cluster;
                    clusterFilter.appendChild(option);
                }});

                // Node search function
                function searchNode() {{
                    const searchText = document.getElementById('search').value.toLowerCase();

                    if (searchText) {{
                        // Reset styles
                        node.selectAll('circle').attr('r', 8);

                        // Highlight matching nodes
                        const matchingNodes = node.filter(function() {{
                            return d3.select(this).attr('data-name').includes(searchText);
                        }});

                        if (matchingNodes.size() > 0) {{
                            matchingNodes.selectAll('circle')
                                .attr('r', 12)
                                .attr('stroke', 'red')
                                .attr('stroke-width', 2);

                            // Center view on first match
                            const firstMatch = matchingNodes.data()[0];
                            centerViewOnNode(firstMatch);
                        }}
                    }}
                }}

                // Cluster filter function
                function filterClusters() {{
                    const selectedCluster = document.getElementById('cluster-filter').value;

                    if (selectedCluster === 'all') {{
                        // Show all nodes
                        node.style('display', 'block');
                        hullsLayer.selectAll('.hull').style('display', 'block');
                        hullsLayer.selectAll('.cluster-label').style('display', 'block');
                    }} else {{
                        // Filter nodes by cluster
                        node.style('display', function() {{
                            return d3.select(this).attr('data-cluster') === selectedCluster ? 'block' : 'none';
                        }});

                        // Filter hulls by cluster
                        hullsLayer.selectAll('.hull').style('display', function() {{
                            return d3.select(this).attr('data-cluster') === selectedCluster ? 'block' : 'none';
                        }});

                        hullsLayer.selectAll('.cluster-label').style('display', function() {{
                            return d3.select(this).attr('data-cluster') === selectedCluster ? 'block' : 'none';
                        }});
                    }}

                    // Also update links
                    updateLinkVisibility();
                }}

                // Update link visibility based on visible nodes
                function updateLinkVisibility() {{
                    link.style('display', function() {{
                        const sourceId = d3.select(this).attr('data-source');
                        const targetId = d3.select(this).attr('data-target');
                        const sourceVisible = d3.select(`g[data-id="${{sourceId}}"]`).style('display') !== 'none';
                        const targetVisible = d3.select(`g[data-id="${{targetId}}"]`).style('display') !== 'none';
                        return sourceVisible && targetVisible ? 'block' : 'none';
                    }});
                }}

                // Reset view function
                function resetView() {{
                    // Reset node styles
                    node.selectAll('circle')
                        .attr('r', 8)
                        .attr('stroke', '#fff')
                        .attr('stroke-width', 1.5);

                    // Reset filters
                    document.getElementById('cluster-filter').value = 'all';
                    document.getElementById('search').value = '';

                    // Show all nodes and links
                    node.style('display', 'block');
                    link.style('display', 'block');
                    hullsLayer.selectAll('.hull').style('display', 'block');
                    hullsLayer.selectAll('.cluster-label').style('display', 'block');

                    // Reset zoom
                    svg.transition().duration(750).call(
                        d3.zoom().transform,
                        d3.zoomIdentity.translate(width/2, height/2).scale(0.8)
                    );
                }}

                // Toggle hulls visibility
                function toggleHulls() {{
                    showHulls = !showHulls;
                    drawHulls();
                }}

                // Center view on a specific node
                function centerViewOnNode(d) {{
                    const scale = 2;
                    const x = width / 2 - d.x * scale;
                    const y = height / 2 - d.y * scale;

                    svg.transition().duration(750).call(
                        d3.zoom().transform,
                        d3.zoomIdentity.translate(x, y).scale(scale)
                    );
                }}

                // Initial view
                resetView();
            </script>
        </body>
        </html>
        """

        return html_template

    def _generate_cluster_d3_json(
        self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        生成带聚类信息的D3.js格式数据

        Args:
            nodes: 节点列表
            edges: 边列表

        Returns:
            D3.js格式的图数据
        """
        d3_data = {"nodes": [], "links": []}

        # 处理节点
        for node in nodes:
            d3_node = {
                "id": node["id"],
                "name": node["name"],
                "type": node["type"],
                "properties": node.get("properties", {}),
                "cluster": node.get("cluster", 0),
            }
            d3_data["nodes"].append(d3_node)

        # 处理边
        for edge in edges:
            d3_link = {
                "id": edge["id"],
                "source": edge["source"],
                "target": edge["target"],
                "type": edge["type"],
                "properties": edge.get("properties", {}),
            }
            d3_data["links"].append(d3_link)

        return d3_data
