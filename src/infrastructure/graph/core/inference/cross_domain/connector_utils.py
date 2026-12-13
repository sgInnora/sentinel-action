"""
connector.py 纯函数抽离模块

从 CrossDomainConnector 类中提取的无状态函数，用于图构建、BFS 路径、
中心度计算、连接去重和描述生成。
"""

from typing import Any, Dict, List, Tuple


def build_enhanced_graph(
    nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]
) -> Dict[str, List[Dict[str, Any]]]:
    """构建增强的图结构（含边属性和反向边）"""
    graph: Dict[str, List[Dict[str, Any]]] = {}

    for node in nodes:
        node_id = node.get("id")
        if node_id:
            graph[node_id] = []

    for edge in edges:
        source = edge.get("source")
        target = edge.get("target")

        if not source or not target:
            continue

        edge_info = {
            "node_id": target,
            "relation_type": edge.get("type", "unknown"),
            "weight": edge.get("weight", 1.0),
            "properties": edge.get("properties", {}),
        }

        if source in graph:
            graph[source].append(edge_info)

        reverse_edge_info = {
            "node_id": source,
            "relation_type": f"reverse_{edge.get('type', 'unknown')}",
            "weight": edge.get("weight", 1.0),
            "properties": edge.get("properties", {}),
        }

        if target in graph:
            graph[target].append(reverse_edge_info)

    return graph


def calculate_distances_with_paths(
    start_id: str, graph: Dict[str, List[Dict[str, Any]]]
) -> Tuple[Dict[str, float], Dict[str, List[Dict[str, Any]]]]:
    """BFS 计算从 start_id 到所有可达节点的距离和路径"""
    distances: Dict[str, float] = {start_id: 0}
    paths: Dict[str, List[Dict[str, Any]]] = {start_id: []}
    queue: list[tuple[str, int, list[Dict[str, Any]]]] = [(start_id, 0, [])]

    while queue:
        node_id, distance, path = queue.pop(0)

        for edge in graph.get(node_id, []):
            neighbor = edge.get("node_id")

            if neighbor not in distances:
                edge_info = {
                    "source": node_id,
                    "target": neighbor,
                    "type": edge.get("relation_type", "unknown"),
                    "weight": edge.get("weight", 1.0),
                    "properties": edge.get("properties", {}),
                }

                new_path = path + [edge_info]
                distances[neighbor] = distance + 1
                paths[neighbor] = new_path

                queue.append((neighbor, distance + 1, new_path))

    return distances, paths


def calculate_centrality(graph: Dict[str, List[Dict[str, Any]]]) -> Dict[str, float]:
    """度中心性归一化到 [0, 1]"""
    degrees = {node_id: len(edges) for node_id, edges in graph.items()}

    if not degrees:
        return {}

    max_degree = max(degrees.values()) if degrees else 1
    if max_degree == 0:
        max_degree = 1

    return {node_id: degree / max_degree for node_id, degree in degrees.items()}


def deduplicate_connections(
    connections: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """按 (source_id, target_id, relation_type) 去重，按 confidence 降序"""
    if not connections:
        return []

    seen: set[tuple[Any, ...]] = set()
    unique: list[Dict[str, Any]] = []

    for conn in connections:
        key = (conn["source_id"], conn["target_id"], conn["relation_type"])

        if key not in seen:
            seen.add(key)
            unique.append(conn)

    unique.sort(key=lambda x: x.get("confidence", 0.0), reverse=True)

    return unique


def generate_transitive_connection_description(
    source_id: str,
    target_id: str,
    intermediate_id: str,
    source_domain: str,
    intermediate_domain: str,
    target_domain: str,
    distance: float,
    path_quality: float,
    domain_path: List[str],
) -> str:
    """生成传递性连接描述"""
    if not domain_path:
        return (
            f"通过中间实体 {intermediate_id} ({intermediate_domain}) "
            f"建立跨领域连接，从 {source_domain} 到 {target_domain}，"
            f"路径长度: {distance:.0f}"
        )

    full_path = [source_domain] + domain_path + [target_domain]
    path_str = " -> ".join(full_path)

    if path_quality >= 0.8:
        quality_desc = "，路径质量: 高"
    elif path_quality >= 0.5:
        quality_desc = "，路径质量: 中"
    else:
        quality_desc = "，路径质量: 低"

    return (
        f"通过中间实体 {intermediate_id} ({intermediate_domain}) "
        f"建立跨领域连接，领域路径: {path_str}{quality_desc}，"
        f"路径长度: {distance:.0f}"
    )
