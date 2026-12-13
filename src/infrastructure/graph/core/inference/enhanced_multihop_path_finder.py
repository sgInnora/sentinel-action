"""
增强型多跳路径发现模块

提供高级的多跳跨领域路径发现和优化功能，支持路径排序和解释。
"""

import heapq
import logging
import math
import time
from collections import Counter, defaultdict, deque
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import networkx as nx
import numpy as np

from ..entity_model import EntityModel, EntityType
from ..relation_model import RelationType
from ..vector_storage import VectorStorageManager
from .cross_domain import CrossDomainConnector, DomainType
from .domain_transfer_enhancement import CrossDomainMetapath, EnhancedCrossDomainConnector
from .inference_engine import InferenceResult


# 配置日志
logger = logging.getLogger(__name__)


class PathNode:
    """
    路径节点

    表示多跳路径中的一个节点。
    """

    def __init__(
        self,
        entity_id: str,
        domain: DomainType,
        depth: int = 0,
        parent: Optional[Any] = None,
        relation: Optional[Any] = None,
    ):
        """
        初始化路径节点

        Args:
            entity_id: 实体ID
            domain: 领域
            depth: 深度
            parent: 父节点
            relation: 与父节点的关系
        """
        self.entity_id = entity_id
        self.domain = domain
        self.depth = depth
        self.parent = parent
        self.relation = relation

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, PathNode):
            return False
        return self.entity_id == other.entity_id

    def __hash__(self) -> Any:
        return hash(self.entity_id)

    def get_path(self) -> List[Dict[str, Any]]:
        """
        获取从根节点到当前节点的路径

        Returns:
            路径节点列表
        """
        path = []
        current = self

        while current is not None:
            node_info = {
                "entity_id": current.entity_id,
                "domain": current.domain.value if current.domain else None,
                "depth": current.depth,
            }

            if current.relation:
                node_info["relation"] = current.relation

            path.append(node_info)
            current = current.parent

        return list(reversed(path))


class EnhancedMultihopPathFinder:
    """
    增强型多跳路径发现器

    提供高级的多跳路径发现和优化功能。
    """

    def __init__(
        self,
        cross_domain_connector: CrossDomainConnector,
        vector_storage: VectorStorageManager = None,
    ):
        """
        初始化多跳路径发现器

        Args:
            cross_domain_connector: 跨领域连接器
            vector_storage: 向量存储管理器
        """
        self.connector = cross_domain_connector
        self.vector_storage = vector_storage

        # 增强型连接器
        if isinstance(cross_domain_connector, EnhancedCrossDomainConnector):
            self.enhanced_connector = cross_domain_connector
        else:
            self.enhanced_connector = None

        # 初始化内部组件引用
        self.relation_manager = cross_domain_connector.relation_manager
        self.graph_query = cross_domain_connector.graph_query

        # 路径解释对象
        self.path_explainer = PathExplainer(vector_storage)

        # 路径缓存
        self.path_cache = {}  # (source_id, target_domain) -> 结果

        # 统计信息
        self.stats = {
            "total_searches": 0,
            "successful_searches": 0,
            "total_paths_found": 0,
            "cache_hits": 0,
            "avg_search_time": 0,
            "start_time": time.time(),
        }

    def find_paths(
        self,
        source_id: str,
        target_domain: Union[DomainType, str],
        target_id: str = None,
        max_hops: int = 3,
        min_confidence: float = 0.5,
        expand_domains: bool = True,
        use_cache: bool = True,
        algorithm: str = "a_star",
    ) -> Dict[str, Any]:
        """
        查找跨领域路径

        Args:
            source_id: 源实体ID
            target_domain: 目标领域或具体实体ID
            target_id: 目标实体ID（可选）
            max_hops: 最大跳数
            min_confidence: 最小置信度
            expand_domains: 是否扩展中间领域搜索
            use_cache: 是否使用缓存
            algorithm: 搜索算法（"bfs", "a_star", "bidirectional"）

        Returns:
            路径搜索结果
        """
        start_time = time.time()

        # 转换领域类型
        if isinstance(target_domain, str):
            if target_domain in [dt.value for dt in DomainType]:
                target_domain = DomainType(target_domain)

        # 检查缓存（如果未指定具体目标实体）
        cache_key = None
        if use_cache and target_id is None:
            cache_key = (
                source_id,
                target_domain.value if isinstance(target_domain, DomainType) else target_domain,
                max_hops,
            )
            if cache_key in self.path_cache:
                self.stats["cache_hits"] += 1
                return self.path_cache[cache_key]

        # 获取源实体领域
        source_domain = self._identify_entity_domain(source_id)
        if not source_domain:
            result = {
                "success": False,
                "error": f"无法确定源实体 {source_id} 的领域",
                "duration": time.time() - start_time,
            }
            return result

        # 如果是同一领域，使用简单搜索
        if isinstance(target_domain, DomainType) and source_domain == target_domain:
            if target_id:
                result = self._find_same_domain_path(source_id, target_id, max_hops, min_confidence)
            else:
                result = {
                    "success": False,
                    "error": "搜索同一领域时需要指定目标实体ID",
                    "duration": time.time() - start_time,
                }
            return result

        # 选择算法
        if algorithm == "bfs":
            result = self._find_paths_bfs(
                source_id,
                source_domain,
                target_domain,
                target_id,
                max_hops,
                min_confidence,
                expand_domains,
            )
        elif algorithm == "bidirectional" and target_id:
            result = self._find_paths_bidirectional(
                source_id, source_domain, target_id, max_hops, min_confidence
            )
        else:  # 默认使用A*
            result = self._find_paths_a_star(
                source_id,
                source_domain,
                target_domain,
                target_id,
                max_hops,
                min_confidence,
                expand_domains,
            )

        # 添加路径解释
        if result["success"] and result.get("paths"):
            for path in result["paths"]:
                explanation = self.path_explainer.explain_path(path)
                path["explanation"] = explanation

        # 添加额外信息
        result["duration"] = time.time() - start_time
        result["source_id"] = source_id
        result["source_domain"] = source_domain.value
        result["target_domain"] = (
            target_domain.value if isinstance(target_domain, DomainType) else target_domain
        )

        # 更新缓存（如果未指定具体目标实体）
        if use_cache and cache_key and result["success"]:
            self.path_cache[cache_key] = result

        # 更新统计信息
        self.stats["total_searches"] += 1
        if result["success"]:
            self.stats["successful_searches"] += 1
            self.stats["total_paths_found"] += len(result.get("paths", []))

        # 更新平均搜索时间
        search_time = time.time() - start_time
        self.stats["avg_search_time"] = (
            self.stats["avg_search_time"] * (self.stats["total_searches"] - 1) + search_time
        ) / self.stats["total_searches"]

        return result

    def _find_same_domain_path(
        self, source_id: str, target_id: str, max_hops: int, min_confidence: float
    ) -> Dict[str, Any]:
        """
        在同一领域内查找路径

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            max_hops: 最大跳数
            min_confidence: 最小置信度

        Returns:
            路径搜索结果
        """
        start_time = time.time()

        # 使用图查询
        try:
            paths = self.graph_query.find_shortest_paths(
                source_id=source_id,
                target_id=target_id,
                max_depth=max_hops,
                min_confidence=min_confidence,
            )

            # 检查结果
            if not paths:
                return {
                    "success": False,
                    "message": f"未找到从 {source_id} 到 {target_id} 的路径",
                    "duration": time.time() - start_time,
                }

            # 格式化结果
            formatted_paths = []

            for path in paths:
                formatted_path = {
                    "nodes": path["nodes"],
                    "edges": path["edges"],
                    "hop_count": len(path["edges"]),
                    "confidence": path["confidence"],
                }

                formatted_paths.append(formatted_path)

            # 按置信度排序
            formatted_paths.sort(key=lambda x: x["confidence"], reverse=True)

            return {
                "success": True,
                "message": f"找到 {len(formatted_paths)} 条从 {source_id} 到 {target_id} 的路径",
                "paths": formatted_paths,
            }

        except Exception as e:
            logger.error(f"查找同领域路径时出错: {e}")
            return {
                "success": False,
                "error": f"查找路径时出错: {e!s}",
                "duration": time.time() - start_time,
            }

    def _find_paths_bfs(
        self,
        source_id: str,
        source_domain: DomainType,
        target_domain: Union[DomainType, str],
        target_id: str,
        max_hops: int,
        min_confidence: float,
        expand_domains: bool,
    ) -> Dict[str, Any]:
        """
        使用广度优先搜索查找路径

        Args:
            source_id: 源实体ID
            source_domain: 源实体领域
            target_domain: 目标领域
            target_id: 目标实体ID
            max_hops: 最大跳数
            min_confidence: 最小置信度
            expand_domains: 是否扩展中间领域

        Returns:
            路径搜索结果
        """
        start_time = time.time()

        # 创建起始节点
        start_node = PathNode(entity_id=source_id, domain=source_domain, depth=0)

        # 初始化队列
        queue = deque([start_node])

        # 已访问节点集合
        visited = {source_id}

        # 找到的路径
        found_paths = []

        # 开始搜索
        while queue and len(found_paths) < 10:  # 限制找到的最大路径数
            current = queue.popleft()

            # 如果达到最大跳数，跳过
            if current.depth >= max_hops:
                continue

            # 获取相邻节点
            for neighbor, relationship in self._get_neighbors(
                current.entity_id, current.depth, expand_domains
            ):
                neighbor_id = neighbor["entity_id"]
                neighbor_domain = neighbor["domain"]
                relation_type = relationship["type"]
                relation_confidence = relationship["confidence"]

                # 如果已访问，跳过
                if neighbor_id in visited:
                    continue

                # 如果置信度太低，跳过
                if relation_confidence < min_confidence:
                    continue

                # 创建新节点
                new_node = PathNode(
                    entity_id=neighbor_id,
                    domain=neighbor_domain,
                    depth=current.depth + 1,
                    parent=current,
                    relation={"type": relation_type, "confidence": relation_confidence},
                )

                # 添加到已访问集合
                visited.add(neighbor_id)

                # 检查是否达到目标
                if self._is_target(new_node, target_domain, target_id):
                    # 构建路径
                    path = new_node.get_path()

                    # 计算路径置信度
                    path_confidence = self._calculate_path_confidence(path)

                    # 添加到结果
                    found_paths.append(
                        {
                            "nodes": path,
                            "hop_count": current.depth + 1,
                            "confidence": path_confidence,
                        }
                    )

                    # 如果找到足够多的路径，退出
                    if len(found_paths) >= 10:
                        break

                # 添加到队列
                queue.append(new_node)

        # 处理结果
        if not found_paths:
            return {
                "success": False,
                "message": f"未找到从 {source_id} 到 {target_domain.value if isinstance(target_domain, DomainType) else target_id} 的路径",
                "duration": time.time() - start_time,
            }

        # 按置信度排序
        found_paths.sort(key=lambda x: x["confidence"], reverse=True)

        return {"success": True, "message": f"找到 {len(found_paths)} 条路径", "paths": found_paths}

    def _find_paths_a_star(
        self,
        source_id: str,
        source_domain: DomainType,
        target_domain: Union[DomainType, str],
        target_id: str,
        max_hops: int,
        min_confidence: float,
        expand_domains: bool,
    ) -> Dict[str, Any]:
        """
        使用A*算法查找路径

        Args:
            source_id: 源实体ID
            source_domain: 源实体领域
            target_domain: 目标领域
            target_id: 目标实体ID
            max_hops: 最大跳数
            min_confidence: 最小置信度
            expand_domains: 是否扩展中间领域

        Returns:
            路径搜索结果
        """
        start_time = time.time()

        # 获取目标域实体（用于启发式函数）
        target_entities = []
        if target_id:
            target_domain_actual = self._identify_entity_domain(target_id)
            if target_domain_actual:
                target_entities = [{"id": target_id, "domain": target_domain_actual}]
        elif isinstance(target_domain, DomainType):
            # 获取目标领域的一些代表性实体（用于启发式估计）
            target_entities = self._get_domain_representative_entities(target_domain)

        # 创建起始节点
        start_node = PathNode(entity_id=source_id, domain=source_domain, depth=0)

        # 计算起始节点的启发式值
        start_h = self._calculate_heuristic(source_id, target_entities)

        # 初始化优先级队列
        # (f = g + h, depth, entity_id, node)
        priority_queue = [(start_h, 0, source_id, start_node)]

        # 已访问节点和最佳父节点
        visited = {}  # entity_id -> (best_f, node)

        # 找到的路径
        found_paths = []

        # 开始搜索
        while priority_queue and len(found_paths) < 10:  # 限制找到的最大路径数
            # 弹出优先级最高的节点
            f, depth, _, current = heapq.heappop(priority_queue)

            # 检查是否已经有更好的路径
            if current.entity_id in visited and visited[current.entity_id][0] < f:
                continue

            # 如果达到最大跳数，跳过
            if depth >= max_hops:
                continue

            # 获取相邻节点
            for neighbor, relationship in self._get_neighbors(
                current.entity_id, depth, expand_domains
            ):
                neighbor_id = neighbor["entity_id"]
                neighbor_domain = neighbor["domain"]
                relation_type = relationship["type"]
                relation_confidence = relationship["confidence"]

                # 如果置信度太低，跳过
                if relation_confidence < min_confidence:
                    continue

                # 创建新节点
                new_node = PathNode(
                    entity_id=neighbor_id,
                    domain=neighbor_domain,
                    depth=depth + 1,
                    parent=current,
                    relation={"type": relation_type, "confidence": relation_confidence},
                )

                # 计算新节点的g值（当前路径长度）
                g = depth + 1

                # 计算新节点的h值（到目标的启发式估计）
                h = self._calculate_heuristic(neighbor_id, target_entities)

                # 计算f值
                f = g + h

                # 检查是否已有更好的路径
                if neighbor_id in visited and visited[neighbor_id][0] <= f:
                    continue

                # 更新最佳路径
                visited[neighbor_id] = (f, new_node)

                # 检查是否达到目标
                if self._is_target(new_node, target_domain, target_id):
                    # 构建路径
                    path = new_node.get_path()

                    # 计算路径置信度
                    path_confidence = self._calculate_path_confidence(path)

                    # 添加到结果
                    found_paths.append(
                        {
                            "nodes": path,
                            "hop_count": depth + 1,
                            "confidence": path_confidence,
                            "heuristic_score": h,
                        }
                    )

                    # 如果找到足够多的路径，退出
                    if len(found_paths) >= 10:
                        break

                # 添加到优先级队列
                heapq.heappush(priority_queue, (f, depth + 1, neighbor_id, new_node))

        # 处理结果
        if not found_paths:
            target_desc = (
                target_domain.value if isinstance(target_domain, DomainType) else target_id
            )
            return {
                "success": False,
                "message": f"未找到从 {source_id} 到 {target_desc} 的路径",
                "duration": time.time() - start_time,
            }

        # 按置信度排序
        found_paths.sort(key=lambda x: x["confidence"], reverse=True)

        return {"success": True, "message": f"找到 {len(found_paths)} 条路径", "paths": found_paths}

    def _find_paths_bidirectional(
        self,
        source_id: str,
        source_domain: DomainType,
        target_id: str,
        max_hops: int,
        min_confidence: float,
    ) -> Dict[str, Any]:
        """
        使用双向搜索查找路径

        Args:
            source_id: 源实体ID
            source_domain: 源实体领域
            target_id: 目标实体ID
            max_hops: 最大跳数
            min_confidence: 最小置信度

        Returns:
            路径搜索结果
        """
        start_time = time.time()

        # 获取目标实体的领域
        target_domain = self._identify_entity_domain(target_id)
        if not target_domain:
            return {
                "success": False,
                "error": f"无法确定目标实体 {target_id} 的领域",
                "duration": time.time() - start_time,
            }

        # 创建起始节点和目标节点
        start_node = PathNode(entity_id=source_id, domain=source_domain, depth=0)
        target_node = PathNode(entity_id=target_id, domain=target_domain, depth=0)

        # 初始化前向和后向队列
        forward_queue = deque([start_node])
        backward_queue = deque([target_node])

        # 已访问节点集合
        forward_visited = {source_id: start_node}
        backward_visited = {target_id: target_node}

        # 最大深度（每个方向）
        max_depth = max_hops // 2 + 1

        # 当前深度
        forward_depth = 0
        backward_depth = 0

        # 找到的交汇点
        meeting_points = []

        # 开始搜索
        while forward_queue and backward_queue and len(meeting_points) < 5:
            # 限制搜索深度
            if forward_depth + backward_depth > max_hops:
                break

            # 扩展前向搜索（优先级较低的方向）
            if len(forward_queue) <= len(backward_queue):
                forward_depth = self._expand_bidirectional_frontier(
                    forward_queue,
                    forward_visited,
                    backward_visited,
                    meeting_points,
                    forward_depth,
                    True,
                    min_confidence,
                )
            else:
                # 扩展后向搜索
                backward_depth = self._expand_bidirectional_frontier(
                    backward_queue,
                    backward_visited,
                    forward_visited,
                    meeting_points,
                    backward_depth,
                    False,
                    min_confidence,
                )

        # 处理结果
        if not meeting_points:
            return {
                "success": False,
                "message": f"未找到从 {source_id} 到 {target_id} 的路径",
                "duration": time.time() - start_time,
            }

        # 构建完整路径
        found_paths = []

        for meeting in meeting_points:
            forward_node = meeting["forward_node"]
            backward_node = meeting["backward_node"]

            # 获取前向路径
            forward_path = forward_node.get_path()

            # 获取后向路径（需要反转）
            backward_path = backward_node.get_path()
            backward_path.reverse()

            # 去掉重复的交汇点
            complete_path = forward_path + backward_path[1:]

            # 计算路径置信度
            path_confidence = self._calculate_path_confidence(complete_path)

            found_paths.append(
                {
                    "nodes": complete_path,
                    "hop_count": len(complete_path) - 1,
                    "confidence": path_confidence,
                }
            )

        # 按置信度排序
        found_paths.sort(key=lambda x: x["confidence"], reverse=True)

        return {"success": True, "message": f"找到 {len(found_paths)} 条路径", "paths": found_paths}

    def _expand_bidirectional_frontier(
        self,
        queue: deque,
        visited: Dict[str, PathNode],
        other_visited: Dict[str, PathNode],
        meeting_points: List[Dict[str, Any]],
        current_depth: int,
        is_forward: bool,
        min_confidence: float,
    ) -> int:
        """
        扩展双向搜索的前沿

        Args:
            queue: 当前方向的队列
            visited: 当前方向已访问的节点
            other_visited: 另一方向已访问的节点
            meeting_points: 交汇点列表
            current_depth: 当前深度
            is_forward: 是否是前向搜索
            min_confidence: 最小置信度

        Returns:
            新的深度
        """
        # 检查队列是否为空
        if not queue:
            return current_depth

        # 获取当前深度的节点数
        level_size = len(queue)
        new_depth = current_depth

        for _ in range(level_size):
            current = queue.popleft()

            # 如果当前节点深度大于当前层深度，更新深度
            if current.depth > new_depth:
                new_depth = current.depth

            # 获取相邻节点
            for neighbor, relationship in self._get_neighbors(
                current.entity_id, current.depth, True, is_forward
            ):
                neighbor_id = neighbor["entity_id"]
                neighbor_domain = neighbor["domain"]
                relation_type = relationship["type"]
                relation_confidence = relationship["confidence"]

                # 如果置信度太低，跳过
                if relation_confidence < min_confidence:
                    continue

                # 如果已访问，跳过
                if neighbor_id in visited:
                    continue

                # 创建新节点
                new_node = PathNode(
                    entity_id=neighbor_id,
                    domain=neighbor_domain,
                    depth=current.depth + 1,
                    parent=current,
                    relation={"type": relation_type, "confidence": relation_confidence},
                )

                # 添加到已访问集合
                visited[neighbor_id] = new_node

                # 检查是否是交汇点
                if neighbor_id in other_visited:
                    # 找到交汇点
                    if is_forward:
                        meeting_points.append(
                            {
                                "meeting_point": neighbor_id,
                                "forward_node": new_node,
                                "backward_node": other_visited[neighbor_id],
                            }
                        )
                    else:
                        meeting_points.append(
                            {
                                "meeting_point": neighbor_id,
                                "forward_node": other_visited[neighbor_id],
                                "backward_node": new_node,
                            }
                        )

                    # 限制交汇点数量
                    if len(meeting_points) >= 5:
                        return new_depth

                # 添加到队列
                queue.append(new_node)

        return new_depth

    def _get_neighbors(
        self, entity_id: str, current_depth: int, expand_domains: bool, is_forward: bool = True
    ) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
        """
        获取实体的相邻节点

        Args:
            entity_id: 实体ID
            current_depth: 当前深度
            expand_domains: 是否扩展中间领域
            is_forward: 是否是前向搜索

        Returns:
            (相邻节点, 关系)元组列表
        """
        # 获取实体关系
        direction = "outgoing" if is_forward else "incoming"
        relations = self.relation_manager.get_entity_relations(
            entity_id=entity_id, direction=direction
        )

        # 转换为邻居列表
        neighbors = []

        for relation in relations:
            # 获取相邻实体ID
            neighbor_id = relation.target_id if is_forward else relation.source_id

            # 跳过自环
            if neighbor_id == entity_id:
                continue

            # 获取相邻实体领域
            neighbor_domain = self._identify_entity_domain(neighbor_id)
            if not neighbor_domain:
                continue

            # 添加到邻居列表
            neighbor = {"entity_id": neighbor_id, "domain": neighbor_domain}

            relationship = {
                "type": relation.relationship_type.value,
                "confidence": getattr(relation, "confidence", 0.8),
            }

            neighbors.append((neighbor, relationship))

        # 如果需要跨领域扩展，添加跨领域连接
        if expand_domains and current_depth < 2:  # 限制跨领域扩展的深度
            # 获取实体领域
            entity_domain = self._identify_entity_domain(entity_id)
            if not entity_domain:
                return neighbors

            # 获取跨领域连接
            try:
                cross_domain_connections = self.connector.find_cross_domain_connections(
                    entity_id, entity_domain
                )

                for connection in cross_domain_connections:
                    # 获取目标实体
                    target_id = connection.get("target_entity_id")

                    # 获取目标领域
                    target_domain = self._identify_entity_domain(target_id)
                    if not target_domain:
                        continue

                    # 添加到邻居列表
                    neighbor = {"entity_id": target_id, "domain": target_domain}

                    relationship = {
                        "type": "CROSS_DOMAIN",
                        "confidence": connection.get("confidence", 0.7),
                    }

                    neighbors.append((neighbor, relationship))
            except Exception as e:
                logger.warning(f"获取跨领域连接时出错: {e}")

        return neighbors

    def _identify_entity_domain(self, entity_id: str) -> Optional[DomainType]:
        """
        识别实体所属领域

        使用跨领域连接器的方法。

        Args:
            entity_id: 实体ID

        Returns:
            领域类型或None
        """
        return self.connector._identify_entity_domain(entity_id)

    def _is_target(
        self, node: PathNode, target_domain: Union[DomainType, str], target_id: str
    ) -> bool:
        """
        检查节点是否是目标

        Args:
            node: 路径节点
            target_domain: 目标领域
            target_id: 目标实体ID

        Returns:
            是否是目标
        """
        # 如果指定了目标ID，直接比较
        if target_id and node.entity_id == target_id:
            return True

        # 如果指定了目标领域，比较领域
        if isinstance(target_domain, DomainType) and node.domain == target_domain:
            return True

        return False

    def _calculate_path_confidence(self, path: List[Dict[str, Any]]) -> float:
        """
        计算路径置信度

        Args:
            path: 路径节点列表

        Returns:
            路径置信度
        """
        # 提取关系置信度
        confidences = []

        for node in path:
            if "relation" in node:
                confidences.append(node["relation"]["confidence"])

        # 如果没有关系，返回默认值
        if not confidences:
            return 1.0

        # 计算加权平均置信度
        # 使用乘积衰减模型
        confidence = 1.0
        for conf in confidences:
            confidence *= conf

        return confidence

    def _calculate_heuristic(self, entity_id: str, target_entities: List[Dict[str, Any]]) -> float:
        """
        计算启发式值

        估计从当前实体到目标的"距离"。

        Args:
            entity_id: 实体ID
            target_entities: 目标实体列表

        Returns:
            启发式值
        """
        # 如果没有目标实体，返回默认值
        if not target_entities:
            return 1.0

        # 如果是向量存储可用，使用向量相似度
        if self.vector_storage and self.vector_storage.is_available():
            try:
                # 获取当前实体的向量
                entity_data = self.vector_storage.get_by_id(entity_id)
                if entity_data and hasattr(entity_data, "embedding"):
                    entity_embedding = entity_data.embedding

                    # 计算与目标实体的相似度
                    best_similarity = 0.0

                    for target in target_entities:
                        target_data = self.vector_storage.get_by_id(target["id"])
                        if target_data and hasattr(target_data, "embedding"):
                            similarity = self._calculate_similarity(
                                entity_embedding, target_data.embedding
                            )

                            best_similarity = max(best_similarity, similarity)

                    # 转换为启发式值（距离）
                    if best_similarity > 0:
                        return 1.0 - best_similarity
            except Exception as e:
                logger.warning(f"计算向量相似度时出错: {e}")

        # 如果无法使用向量相似度，使用领域相似度
        entity_domain = self._identify_entity_domain(entity_id)
        if not entity_domain:
            return 1.0

        # 检查是否与目标实体的领域相同
        for target in target_entities:
            if entity_domain == target.get("domain"):
                return 0.5  # 相同领域的启发式距离

        # 不同领域的启发式距离
        return 1.0

    def _calculate_similarity(self, vec1: np.ndarray, vec2: np.ndarray) -> float:
        """
        计算向量相似度

        使用余弦相似度。

        Args:
            vec1: 向量1
            vec2: 向量2

        Returns:
            相似度
        """
        # 归一化向量
        norm1 = np.linalg.norm(vec1)
        norm2 = np.linalg.norm(vec2)

        if norm1 == 0 or norm2 == 0:
            return 0.0

        vec1_norm = vec1 / norm1
        vec2_norm = vec2 / norm2

        # 计算余弦相似度
        return float(np.dot(vec1_norm, vec2_norm))

    def _get_domain_representative_entities(
        self, domain: DomainType, limit: int = 5
    ) -> List[Dict[str, Any]]:
        """
        获取领域的代表性实体

        Args:
            domain: 领域类型
            limit: 实体数量限制

        Returns:
            实体列表
        """
        entities = []

        # 尝试使用向量存储获取实体
        if self.vector_storage and self.vector_storage.is_available():
            try:
                # 查询该领域的实体
                results = self.vector_storage.search(
                    query="", filter={"domain": domain.value}, n_results=limit
                )

                # 转换为简单格式
                for result in results:
                    entities.append({"id": result.id, "domain": domain})

                if entities:
                    return entities
            except Exception as e:
                logger.warning(f"从向量存储获取领域代表性实体时出错: {e}")

        # 如果无法从向量存储获取，尝试使用查询
        try:
            # 查询该领域的一些实体（具体实现取决于实际存储机制）
            # 这里简化处理，使用预设的实体
            entities = [
                {"id": f"{domain.value.lower()}_entity_{i}", "domain": domain} for i in range(3)
            ]
        except Exception as e:
            logger.warning(f"获取领域代表性实体时出错: {e}")

        return entities

    def evaluate_path_quality(self, path: List[Dict[str, Any]]) -> Dict[str, float]:
        """
        评估路径质量

        Args:
            path: 路径节点列表

        Returns:
            质量评估指标
        """
        # 路径长度
        path_length = len(path) - 1  # 节点数 - 1

        # 置信度
        confidence = self._calculate_path_confidence(path)

        # 领域多样性
        domains = set()
        for node in path:
            if "domain" in node:
                domains.add(node["domain"])

        domain_diversity = len(domains) / max(1, path_length)

        # 关系类型多样性
        relation_types = set()
        for node in path:
            if "relation" in node and "type" in node["relation"]:
                relation_types.add(node["relation"]["type"])

        relation_diversity = len(relation_types) / max(1, path_length)

        # 计算综合分数
        score = (
            0.4 * confidence
            + 0.3 * (1.0 / (1.0 + path_length))  # 更短的路径得分更高
            + 0.15 * domain_diversity
            + 0.15 * relation_diversity
        )

        return {
            "confidence": confidence,
            "path_length": path_length,
            "domain_diversity": domain_diversity,
            "relation_diversity": relation_diversity,
            "score": score,
        }

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        # 更新统计信息
        self.stats["cache_size"] = len(self.path_cache)

        # 计算运行时间
        uptime = time.time() - self.stats["start_time"]
        self.stats["uptime"] = uptime

        # 计算成功率
        if self.stats["total_searches"] > 0:
            self.stats["success_rate"] = (
                self.stats["successful_searches"] / self.stats["total_searches"]
            )

        # 计算缓存命中率
        if self.stats["total_searches"] > 0:
            self.stats["cache_hit_rate"] = self.stats["cache_hits"] / self.stats["total_searches"]

        return self.stats


class PathExplainer:
    """
    路径解释器

    为多跳路径提供自然语言解释。
    """

    def __init__(self, vector_storage: VectorStorageManager = None) -> None:
        """
        初始化路径解释器

        Args:
            vector_storage: 向量存储管理器
        """
        self.vector_storage = vector_storage

        # 实体缓存
        self.entity_cache = {}  # 实体ID -> 实体信息

        # 关系类型描述模板
        self.relation_templates = {
            "RELATED_TO": "{source} 与 {target} 相关",
            "SIMILAR_TO": "{source} 与 {target} 相似",
            "BELONGS_TO": "{source} 属于 {target}",
            "CONTAINS": "{source} 包含 {target}",
            "DERIVES_FROM": "{source} 派生自 {target}",
            "AFFECTS": "{source} 影响 {target}",
            "IMPLEMENTS": "{source} 实现 {target}",
            "CROSS_DOMAIN": "{source} 跨领域连接到 {target}",
        }

    def explain_path(self, path: Dict[str, Any]) -> str:
        """
        解释路径

        Args:
            path: 路径信息

        Returns:
            路径解释
        """
        # 提取节点
        nodes = path.get("nodes", [])
        if len(nodes) < 2:
            return "路径太短，无法解释"

        # 提取关系置信度
        confidence = path.get("confidence", 0.0)

        # 构建解释
        explanation_parts = []

        # 起点和终点
        source_node = nodes[0]
        target_node = nodes[-1]

        source_info = self._get_entity_info(source_node["entity_id"])
        target_info = self._get_entity_info(target_node["entity_id"])

        source_name = source_info.get("name", source_node["entity_id"])
        target_name = target_info.get("name", target_node["entity_id"])

        source_domain = source_node.get("domain", "未知领域")
        target_domain = target_node.get("domain", "未知领域")

        # 路径基本信息
        explanation_parts.append(
            f"从 {source_name} ({source_domain}) 到 {target_name} ({target_domain}) "
            f"的路径包含 {len(nodes) - 1} 步，置信度为 {confidence:.2f}。"
        )

        # 路径详细解释
        steps = []

        for i in range(len(nodes) - 1):
            current = nodes[i]
            next_node = nodes[i + 1]
            relation = next_node.get("relation", {})

            current_info = self._get_entity_info(current["entity_id"])
            next_info = self._get_entity_info(next_node["entity_id"])

            current_name = current_info.get("name", current["entity_id"])
            next_name = next_info.get("name", next_node["entity_id"])

            relation_type = relation.get("type", "未知关系")
            relation_confidence = relation.get("confidence", 0.0)

            # 使用模板生成关系描述
            template = self.relation_templates.get(relation_type, "{source} {relation} {target}")
            relation_desc = template.format(
                source=current_name, target=next_name, relation=relation_type
            )

            # 添加步骤描述
            step = f"步骤 {i + 1}: {relation_desc} (置信度: {relation_confidence:.2f})"
            steps.append(step)

        # 添加步骤描述
        explanation_parts.append("\n".join(steps))

        # 添加领域转换描述
        if source_domain != target_domain:
            domain_transitions = self._identify_domain_transitions(nodes)
            if domain_transitions:
                transition_desc = "领域转换: " + ", ".join(
                    [f"{src} → {tgt}" for src, tgt in domain_transitions]
                )
                explanation_parts.append(transition_desc)

        # 组合解释
        return "\n\n".join(explanation_parts)

    def _get_entity_info(self, entity_id: str) -> Dict[str, Any]:
        """
        获取实体信息

        Args:
            entity_id: 实体ID

        Returns:
            实体信息
        """
        # 检查缓存
        if entity_id in self.entity_cache:
            return self.entity_cache[entity_id]

        # 默认实体信息
        entity_info = {"id": entity_id, "name": entity_id}

        # 尝试从向量存储获取
        if self.vector_storage and self.vector_storage.is_available():
            try:
                entity_data = self.vector_storage.get_by_id(entity_id)
                if entity_data:
                    # 提取名称
                    name = None
                    if hasattr(entity_data, "metadata") and "name" in entity_data.metadata:
                        name = entity_data.metadata["name"]

                    # 提取类型
                    entity_type = None
                    if hasattr(entity_data, "metadata") and "type" in entity_data.metadata:
                        entity_type = entity_data.metadata["type"]

                    # 更新实体信息
                    if name:
                        entity_info["name"] = name
                    if entity_type:
                        entity_info["type"] = entity_type

                    # 缓存实体信息
                    self.entity_cache[entity_id] = entity_info
            except Exception as e:
                logger.warning(f"获取实体 {entity_id} 信息时出错: {e}")

        return entity_info

    def _identify_domain_transitions(self, nodes: List[Dict[str, Any]]) -> List[Tuple[str, str]]:
        """
        识别领域转换

        Args:
            nodes: 路径节点列表

        Returns:
            领域转换列表 (源领域, 目标领域)
        """
        transitions = []

        for i in range(len(nodes) - 1):
            current = nodes[i]
            next_node = nodes[i + 1]

            current_domain = current.get("domain")
            next_domain = next_node.get("domain")

            if current_domain and next_domain and current_domain != next_domain:
                transitions.append((current_domain, next_domain))

        return transitions
