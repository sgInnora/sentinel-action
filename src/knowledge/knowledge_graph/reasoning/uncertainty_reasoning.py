"""
不确定性推理模块
提供基于概率和置信度的知识推理功能
"""

import logging
import math
from collections import defaultdict
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import networkx as nx
import numpy as np

from ..entity_model import Entity, EntityType, Relationship, RelationshipType


logger = logging.getLogger(__name__)


class EvidenceTheory:
    """
    D-S证据理论(Dempster-Shafer Theory)实现
    用于组合多个不确定性信息源的证据
    """

    @staticmethod
    def belief_plausibility(
        mass_function: Dict[frozenset, float],
    ) -> Tuple[Dict[frozenset, float], Dict[frozenset, float]]:
        """
        计算信度(Belief)和似真度(Plausibility)

        Args:
            mass_function: 基本概率分配函数(BPA)

        Returns:
            信度和似真度的元组
        """
        belief = defaultdict(float)
        plausibility = defaultdict(float)

        # 计算信度
        for set_a, mass_a in mass_function.items():
            for set_b, _ in mass_function.items():
                if set_a.issubset(set_b):
                    belief[set_b] += mass_a

        # 计算似真度
        for set_a, _ in mass_function.items():
            plausibility[set_a] = (
                1.0 - belief.get(frozenset() - set_a, 0.0) if len(frozenset() - set_a) > 0 else 1.0
            )

        return dict(belief), dict(plausibility)

    @staticmethod
    def dempster_rule(
        mass1: Dict[frozenset, float], mass2: Dict[frozenset, float]
    ) -> Dict[frozenset, float]:
        """
        实现Dempster组合规则，合并两个证据源

        Args:
            mass1: 第一个证据源的基本概率分配
            mass2: 第二个证据源的基本概率分配

        Returns:
            合并后的基本概率分配
        """
        combined = defaultdict(float)
        conflict = 0.0

        # 计算冲突度
        for set_a, mass_a in mass1.items():
            for set_b, mass_b in mass2.items():
                intersection = set_a.intersection(set_b)
                if not intersection:
                    conflict += mass_a * mass_b
                else:
                    combined[intersection] += mass_a * mass_b

        # 归一化
        if conflict < 1.0:  # 避免完全冲突
            normalization = 1.0 / (1.0 - conflict)
            for key in combined:
                combined[key] *= normalization

        return dict(combined)

    @staticmethod
    def combine_evidence(mass_functions: List[Dict[frozenset, float]]) -> Dict[frozenset, float]:
        """
        组合多个证据源

        Args:
            mass_functions: 多个证据源的基本概率分配列表

        Returns:
            合并后的基本概率分配
        """
        if not mass_functions:
            return {}

        result = mass_functions[0]
        for i in range(1, len(mass_functions)):
            result = EvidenceTheory.dempster_rule(result, mass_functions[i])

        return result


class BayesianNetwork:
    """
    贝叶斯网络实现
    用于建模概率依赖关系和推理
    """

    def __init__(self) -> None:
        """初始化贝叶斯网络"""
        self.graph = nx.DiGraph()  # 有向图表示变量之间的依赖关系
        self.cpt = {}  # 条件概率表

    def add_node(self, node: str, states: List[str]) -> None:
        """
        添加节点到网络

        Args:
            node: 节点名称
            states: 节点可能的状态列表
        """
        self.graph.add_node(node, states=states)

    def add_edge(self, parent: str, child: str) -> None:
        """
        添加边(依赖关系)到网络

        Args:
            parent: 父节点名称
            child: 子节点名称
        """
        self.graph.add_edge(parent, child)

    def set_cpt(self, node: str, cpt: Dict[Tuple[str, ...], Dict[str, float]]) -> None:
        """
        设置节点的条件概率表

        Args:
            node: 节点名称
            cpt: 条件概率表，键为父节点状态元组，值为当前节点各状态的概率
        """
        self.cpt[node] = cpt

    def get_parents(self, node: str) -> List[str]:
        """
        获取节点的父节点列表

        Args:
            node: 节点名称

        Returns:
            父节点列表
        """
        return list(self.graph.predecessors(node))

    def get_children(self, node: str) -> List[str]:
        """
        获取节点的子节点列表

        Args:
            node: 节点名称

        Returns:
            子节点列表
        """
        return list(self.graph.successors(node))

    def get_states(self, node: str) -> List[str]:
        """
        获取节点的可能状态

        Args:
            node: 节点名称

        Returns:
            状态列表
        """
        return self.graph.nodes[node]["states"]

    def query(
        self, query_vars: List[str], evidence: Dict[str, str] = None
    ) -> Dict[Tuple[str, ...], float]:
        """
        根据证据查询变量的概率分布

        Args:
            query_vars: 查询变量列表
            evidence: 已知证据变量的状态

        Returns:
            查询变量状态组合的概率分布
        """
        evidence = evidence or {}

        # 简单实现：仅适用于小型网络
        # 获取所有变量
        all_vars = list(self.graph.nodes())

        # 非证据变量
        hidden_vars = [var for var in all_vars if var not in query_vars and var not in evidence]

        # 生成所有状态组合并计算概率
        result = defaultdict(float)

        # 生成查询变量的所有可能状态组合
        query_states = []
        for var in query_vars:
            query_states.append([(var, state) for state in self.get_states(var)])

        # 生成笛卡尔积
        import itertools

        query_combinations = list(itertools.product(*query_states))

        # 对每个查询组合计算概率
        for query_comb in query_combinations:
            query_dict = {var: state for var, state in query_comb}
            query_tuple = tuple(query_dict[var] for var in query_vars)

            # 合并查询和证据
            assignment = {**query_dict, **evidence}

            # 计算该组合的概率
            probability = self._joint_probability(assignment, hidden_vars)
            result[query_tuple] = probability

        # 归一化
        total = sum(result.values())
        if total > 0:
            for key in result:
                result[key] /= total

        return dict(result)

    def _joint_probability(self, assignment: Dict[str, str], hidden_vars: List[str]) -> float:
        """
        计算联合概率P(assignment, hidden_vars)

        Args:
            assignment: 变量赋值
            hidden_vars: 隐藏变量列表

        Returns:
            联合概率
        """
        if not hidden_vars:
            # 没有隐藏变量，直接计算赋值的概率
            return self._probability(assignment)

        # 有隐藏变量，枚举所有可能的隐藏变量状态
        var = hidden_vars[0]
        remaining_hidden = hidden_vars[1:]

        # 计算所有可能状态的概率和
        probability = 0.0
        for state in self.get_states(var):
            new_assignment = assignment.copy()
            new_assignment[var] = state
            probability += self._joint_probability(new_assignment, remaining_hidden)

        return probability

    def _probability(self, assignment: Dict[str, str]) -> float:
        """
        计算完整赋值的概率

        Args:
            assignment: 所有变量的赋值

        Returns:
            概率值
        """
        probability = 1.0

        # 计算每个变量的条件概率之积
        for node in self.graph.nodes():
            if node not in assignment:
                return 0.0

            parents = self.get_parents(node)
            parent_states = tuple(assignment[parent] for parent in parents)

            # 获取条件概率
            node_cpt = self.cpt.get(node, {})
            if not parents:
                # 没有父节点，使用先验概率
                node_prob = node_cpt.get((), {}).get(assignment[node], 0.0)
            else:
                # 有父节点，使用条件概率
                node_prob = node_cpt.get(parent_states, {}).get(assignment[node], 0.0)

            probability *= node_prob

        return probability


class FuzzyLogic:
    """
    模糊逻辑实现
    用于处理不精确和不确定的知识推理
    """

    @staticmethod
    def membership_function(
        x: float, params: Dict[str, Any], func_type: str = "triangular"
    ) -> float:
        """
        计算隶属度函数值

        Args:
            x: 输入值
            params: 函数参数
            func_type: 函数类型（triangular, trapezoidal, gaussian）

        Returns:
            隶属度值
        """
        if func_type == "triangular":
            # 三角隶属度函数：params需包含a, b, c (a <= b <= c)
            a, b, c = params["a"], params["b"], params["c"]
            if x <= a or x >= c:
                return 0.0
            if a < x <= b:
                return (x - a) / (b - a)
            # b < x < c
            return (c - x) / (c - b)

        if func_type == "trapezoidal":
            # 梯形隶属度函数：params需包含a, b, c, d (a <= b <= c <= d)
            a, b, c, d = params["a"], params["b"], params["c"], params["d"]
            if x <= a or x >= d:
                return 0.0
            if a < x <= b:
                return (x - a) / (b - a)
            if b < x <= c:
                return 1.0
            # c < x < d
            return (d - x) / (d - c)

        if func_type == "gaussian":
            # 高斯隶属度函数：params需包含mean, sigma
            mean, sigma = params["mean"], params["sigma"]
            return math.exp(-((x - mean) ** 2) / (2 * sigma**2))

        return 0.0

    @staticmethod
    def fuzzy_and(a: float, b: float, method: str = "min") -> float:
        """
        模糊AND操作

        Args:
            a: 第一个隶属度值
            b: 第二个隶属度值
            method: 计算方法

        Returns:
            结果隶属度值
        """
        if method == "min":
            return min(a, b)
        if method == "product":
            return a * b
        return min(a, b)

    @staticmethod
    def fuzzy_or(a: float, b: float, method: str = "max") -> float:
        """
        模糊OR操作

        Args:
            a: 第一个隶属度值
            b: 第二个隶属度值
            method: 计算方法

        Returns:
            结果隶属度值
        """
        if method == "max":
            return max(a, b)
        if method == "sum":
            return a + b - a * b  # 概率和
        return max(a, b)

    @staticmethod
    def fuzzy_not(a: float) -> float:
        """
        模糊NOT操作

        Args:
            a: 隶属度值

        Returns:
            结果隶属度值
        """
        return 1.0 - a

    @staticmethod
    def defuzzify(fuzzy_set: Dict[float, float], method: str = "centroid") -> float:
        """
        解模糊化

        Args:
            fuzzy_set: 模糊集合（键为输出值，值为隶属度）
            method: 解模糊化方法

        Returns:
            清晰值
        """
        if not fuzzy_set:
            return 0.0

        if method == "centroid":
            # 重心法
            numerator = sum(value * membership for value, membership in fuzzy_set.items())
            denominator = sum(membership for _, membership in fuzzy_set.items())
            return numerator / denominator if denominator > 0 else 0.0

        if method == "bisector":
            # 二分法
            total_area = sum(membership for _, membership in fuzzy_set.items())
            current_area = 0.0
            sorted_values = sorted(fuzzy_set.items())

            for value, membership in sorted_values:
                current_area += membership
                if current_area >= total_area / 2:
                    return value
            return sorted_values[-1][0] if sorted_values else 0.0

        if method == "mom":
            # 最大隶属度平均法
            max_membership = max(fuzzy_set.values())
            max_values = [
                value for value, membership in fuzzy_set.items() if membership == max_membership
            ]
            return sum(max_values) / len(max_values) if max_values else 0.0

        if method == "som":
            # 最小的最大隶属度法
            max_membership = max(fuzzy_set.values())
            max_values = [
                value for value, membership in fuzzy_set.items() if membership == max_membership
            ]
            return min(max_values) if max_values else 0.0

        if method == "lom":
            # 最大的最大隶属度法
            max_membership = max(fuzzy_set.values())
            max_values = [
                value for value, membership in fuzzy_set.items() if membership == max_membership
            ]
            return max(max_values) if max_values else 0.0

        return 0.0


class UncertaintyReasoner:
    """
    不确定性推理引擎
    整合多种不确定性推理方法
    """

    def __init__(self) -> None:
        """初始化不确定性推理引擎"""
        self.evidence_theory = EvidenceTheory()
        self.bayesian_networks = {}  # 不同领域的贝叶斯网络
        self.fuzzy_logic = FuzzyLogic()
        self.certainty_factors = {}  # 确定性因子

        logger.info("初始化不确定性推理引擎")

    def create_bayesian_network(self, domain: str) -> BayesianNetwork:
        """
        为特定领域创建贝叶斯网络

        Args:
            domain: 领域名称

        Returns:
            贝叶斯网络实例
        """
        network = BayesianNetwork()
        self.bayesian_networks[domain] = network
        return network

    def get_bayesian_network(self, domain: str) -> Optional[BayesianNetwork]:
        """
        获取特定领域的贝叶斯网络

        Args:
            domain: 领域名称

        Returns:
            贝叶斯网络实例或None
        """
        return self.bayesian_networks.get(domain)

    def set_certainty_factor(self, rule_id: str, cf: float) -> None:
        """
        设置规则的确定性因子

        Args:
            rule_id: 规则ID
            cf: 确定性因子值
        """
        self.certainty_factors[rule_id] = cf

    def get_certainty_factor(self, rule_id: str) -> float:
        """
        获取规则的确定性因子

        Args:
            rule_id: 规则ID

        Returns:
            确定性因子值
        """
        return self.certainty_factors.get(rule_id, 0.0)

    def combine_certainty_factors(
        self, cf1: float, cf2: float, combination_type: str = "conjunctive"
    ) -> float:
        """
        组合两个确定性因子

        Args:
            cf1: 第一个确定性因子
            cf2: 第二个确定性因子
            combination_type: 组合类型（conjunctive-与, disjunctive-或）

        Returns:
            组合后的确定性因子
        """
        if combination_type == "conjunctive":
            # 合取组合：CF(H,E1 AND E2) = min(CF(H,E1), CF(H,E2))
            return min(cf1, cf2)
        if combination_type == "disjunctive":
            # 析取组合：CF(H,E1 OR E2) = max(CF(H,E1), CF(H,E2))
            return max(cf1, cf2)
        if combination_type == "sequential":
            # 序贯组合：CF(H,E1,E2) = CF(H,E1) + CF(H,E2) * (1 - CF(H,E1)) if CF(H,E1) > 0
            #                     = CF(H,E1) + CF(H,E2) * (1 + CF(H,E1)) if CF(H,E1) < 0
            #                     = 0                                      if CF(H,E1) = 0
            if cf1 > 0 and cf2 > 0:
                return cf1 + cf2 * (1 - cf1)
            if cf1 < 0 and cf2 < 0:
                return cf1 + cf2 * (1 + cf1)
            return (cf1 + cf2) / (1 - min(abs(cf1), abs(cf2)))

        return (cf1 + cf2) / 2  # 默认取平均值

    def evaluate_fuzzy_rule(
        self, antecedents: Dict[str, float], rule_weights: Dict[str, float]
    ) -> float:
        """
        评估模糊规则

        Args:
            antecedents: 前件变量的隶属度
            rule_weights: 规则的权重

        Returns:
            规则的激活度
        """
        # 计算所有前件的最小隶属度
        min_membership = min(antecedents.values())

        # 计算加权平均
        weighted_sum = sum(weight * min_membership for weight in rule_weights.values())
        weight_sum = sum(rule_weights.values())

        return weighted_sum / weight_sum if weight_sum > 0 else 0.0

    def infer_relationship_probability(
        self,
        graph: nx.MultiDiGraph,
        source_id: str,
        target_id: str,
        relationship_type: str,
        features: Dict[str, Any],
    ) -> float:
        """
        推断两个实体之间特定关系类型的概率

        Args:
            graph: 知识图谱
            source_id: 源实体ID
            target_id: 目标实体ID
            relationship_type: 关系类型
            features: 用于推断的特征

        Returns:
            关系存在的概率
        """
        # 提取源实体和目标实体的属性
        source_node = graph.nodes.get(source_id, {})
        target_node = graph.nodes.get(target_id, {})

        # 如果节点不存在，返回0概率
        if not source_node or not target_node:
            return 0.0

        source_type = source_node.get("entity_type", "")
        target_type = target_node.get("entity_type", "")

        # 根据实体类型选择适当的贝叶斯网络
        domain = f"{source_type}_{target_type}"
        network = self.get_bayesian_network(domain)

        if network:
            # 使用贝叶斯网络推断
            evidence = {}

            # 添加实体类型证据
            if "source_type" in features:
                evidence["source_type"] = features["source_type"]
            if "target_type" in features:
                evidence["target_type"] = features["target_type"]

            # 添加其他特征证据
            for key, value in features.items():
                if key not in ["source_type", "target_type"] and key in network.graph.nodes:
                    evidence[key] = value

            # 查询关系存在的概率
            query_result = network.query(["relationship_exists"], evidence)

            # 返回关系存在的概率
            if query_result and ("true",) in query_result:
                return query_result[("true",)]

        # 如果没有合适的贝叶斯网络，使用模糊逻辑推断

        # 定义相关特征的隶属度函数
        fuzzy_values = {}

        # 实体类型匹配度
        type_compatibility = features.get("type_compatibility", 0.0)
        fuzzy_values["type_compatibility"] = type_compatibility

        # 关系数量特征
        source_outgoing_count = len(list(graph.out_edges(source_id)))
        fuzzy_values["source_outgoing_count"] = min(1.0, source_outgoing_count / 10.0)  # 归一化

        target_incoming_count = len(list(graph.in_edges(target_id)))
        fuzzy_values["target_incoming_count"] = min(1.0, target_incoming_count / 10.0)  # 归一化

        # 名称相似度特征
        name_similarity = features.get("name_similarity", 0.0)
        fuzzy_values["name_similarity"] = name_similarity

        # 定义规则权重
        rule_weights = {
            "rule1": 0.5,  # 类型兼容性规则
            "rule2": 0.3,  # 连接模式规则
            "rule3": 0.2,  # 名称相似度规则
        }

        # 评估规则
        type_rule = self.fuzzy_logic.fuzzy_and(fuzzy_values["type_compatibility"], 0.8, "min")
        connection_rule = self.fuzzy_logic.fuzzy_and(
            fuzzy_values["source_outgoing_count"], fuzzy_values["target_incoming_count"], "product"
        )
        name_rule = fuzzy_values["name_similarity"]

        # 计算加权规则结果
        weighted_result = (
            rule_weights["rule1"] * type_rule
            + rule_weights["rule2"] * connection_rule
            + rule_weights["rule3"] * name_rule
        ) / sum(rule_weights.values())

        return weighted_result

    def infer_entity_property(
        self, graph: nx.MultiDiGraph, entity_id: str, property_name: str, features: Dict[str, Any]
    ) -> Dict[str, float]:
        """
        推断实体属性的可能值分布

        Args:
            graph: 知识图谱
            entity_id: 实体ID
            property_name: 属性名称
            features: 用于推断的特征

        Returns:
            属性可能值的概率分布
        """
        # 获取实体信息
        node_data = graph.nodes.get(entity_id, {})

        # 如果节点不存在，返回空分布
        if not node_data:
            return {}

        entity_type = node_data.get("entity_type", "")

        # 根据实体类型和属性选择合适的推理方法
        if property_name == "vulnerability_risk":
            # 使用D-S证据理论推断漏洞风险

            # 定义框架：风险等级（低、中、高）
            frame = frozenset(["low", "medium", "high"])

            # 定义证据源
            evidence_sources = []

            # 根据实体的出入边提取证据
            for _, neighbor, edge_key, edge_data in graph.out_edges(
                entity_id, keys=True, data=True
            ):
                rel_type = edge_data.get("relationship_type", "")

                # 收集不同类型关系的证据
                if rel_type == "has_vulnerability":
                    # 漏洞关系提供高风险证据
                    evidence = {
                        frozenset(["high"]): 0.7,
                        frozenset(["medium", "high"]): 0.2,
                        frame: 0.1,
                    }
                    evidence_sources.append(evidence)

                elif rel_type == "calls" or rel_type == "uses":
                    # 调用关系提供中等风险证据
                    evidence = {
                        frozenset(["medium"]): 0.5,
                        frozenset(["low", "medium"]): 0.3,
                        frame: 0.2,
                    }
                    evidence_sources.append(evidence)

            # 添加实体自身特征的证据
            complexity = features.get("complexity", "low")
            if complexity == "high":
                evidence = {
                    frozenset(["medium", "high"]): 0.6,
                    frozenset(["high"]): 0.3,
                    frame: 0.1,
                }
            elif complexity == "medium":
                evidence = {
                    frozenset(["medium"]): 0.6,
                    frozenset(["low", "medium"]): 0.3,
                    frame: 0.1,
                }
            else:
                evidence = {frozenset(["low"]): 0.6, frozenset(["low", "medium"]): 0.3, frame: 0.1}
            evidence_sources.append(evidence)

            # 组合所有证据
            if evidence_sources:
                combined_mass = self.evidence_theory.combine_evidence(evidence_sources)
                belief, plausibility = self.evidence_theory.belief_plausibility(combined_mass)

                # 转换为单点概率分布
                result = {}
                for value in ["low", "medium", "high"]:
                    value_set = frozenset([value])
                    # 使用皮尼尔(Pignistic)变换
                    result[value] = belief.get(value_set, 0.0) + sum(
                        (plausibility.get(s, 0.0) - belief.get(s, 0.0)) / len(s)
                        for s in combined_mass.keys()
                        if value in s and len(s) > 1
                    )

                # 归一化
                total = sum(result.values())
                if total > 0:
                    for key in result:
                        result[key] /= total

                return result

        elif property_name == "performance_impact":
            # 使用模糊逻辑推断性能影响

            # 定义模糊集合
            fuzzy_sets = {"low": {}, "medium": {}, "high": {}}

            # 提取特征
            complexity = features.get("complexity", 50)  # 0-100的复杂度分数
            size = features.get("size", 50)  # 0-100的大小分数
            dependencies = features.get("dependencies", 5)  # 依赖数量

            # 对每个输入计算隶属度

            # 复杂度隶属度
            complexity_low = self.fuzzy_logic.membership_function(
                complexity, {"a": 0, "b": 0, "c": 50}, "triangular"
            )
            complexity_medium = self.fuzzy_logic.membership_function(
                complexity, {"a": 30, "b": 50, "c": 70}, "triangular"
            )
            complexity_high = self.fuzzy_logic.membership_function(
                complexity, {"a": 50, "b": 100, "c": 100}, "triangular"
            )

            # 大小隶属度
            size_low = self.fuzzy_logic.membership_function(
                size, {"a": 0, "b": 0, "c": 40}, "triangular"
            )
            size_medium = self.fuzzy_logic.membership_function(
                size, {"a": 20, "b": 50, "c": 80}, "triangular"
            )
            size_high = self.fuzzy_logic.membership_function(
                size, {"a": 60, "b": 100, "c": 100}, "triangular"
            )

            # 依赖隶属度
            dependencies_low = self.fuzzy_logic.membership_function(
                dependencies, {"a": 0, "b": 0, "c": 5}, "triangular"
            )
            dependencies_medium = self.fuzzy_logic.membership_function(
                dependencies, {"a": 3, "b": 7, "c": 12}, "triangular"
            )
            dependencies_high = self.fuzzy_logic.membership_function(
                dependencies, {"a": 10, "b": 15, "c": 15}, "triangular"
            )

            # 应用模糊规则

            # 规则1: 如果复杂度低且大小低且依赖少，则性能影响低
            rule1 = self.fuzzy_logic.fuzzy_and(
                self.fuzzy_logic.fuzzy_and(complexity_low, size_low), dependencies_low
            )

            # 规则2: 如果复杂度中等或大小中等，则性能影响中等
            rule2 = self.fuzzy_logic.fuzzy_or(complexity_medium, size_medium)

            # 规则3: 如果复杂度高或大小高或依赖多，则性能影响高
            rule3 = self.fuzzy_logic.fuzzy_or(
                self.fuzzy_logic.fuzzy_or(complexity_high, size_high), dependencies_high
            )

            # 更新模糊集合
            for i in range(101):
                output_value = i / 100.0  # 归一化为0-1

                fuzzy_sets["low"][output_value] = min(
                    rule1,
                    self.fuzzy_logic.membership_function(
                        output_value, {"a": 0, "b": 0, "c": 0.4}, "triangular"
                    ),
                )

                fuzzy_sets["medium"][output_value] = min(
                    rule2,
                    self.fuzzy_logic.membership_function(
                        output_value, {"a": 0.3, "b": 0.5, "c": 0.7}, "triangular"
                    ),
                )

                fuzzy_sets["high"][output_value] = min(
                    rule3,
                    self.fuzzy_logic.membership_function(
                        output_value, {"a": 0.6, "b": 1, "c": 1}, "triangular"
                    ),
                )

            # 解模糊化
            result = {}
            for impact_level, fuzzy_set in fuzzy_sets.items():
                if fuzzy_set:
                    # 使用重心法解模糊化
                    defuzzified = self.fuzzy_logic.defuzzify(fuzzy_set)
                    result[impact_level] = defuzzified
                else:
                    result[impact_level] = 0.0

            # 归一化
            total = sum(result.values())
            if total > 0:
                for key in result:
                    result[key] /= total

            return result

        # 默认返回均匀分布
        return {"unknown": 1.0}

    def infer_missing_links(
        self, graph: nx.MultiDiGraph, min_confidence: float = 0.7
    ) -> List[Dict[str, Any]]:
        """
        推断图中可能缺失的链接

        Args:
            graph: 知识图谱
            min_confidence: 最小置信度阈值

        Returns:
            推断出的缺失链接列表
        """
        inferred_links = []

        # 获取所有节点
        nodes = list(graph.nodes())

        # 对每对节点，计算推断链接的置信度
        for i, source_id in enumerate(nodes):
            source_data = graph.nodes[source_id]

            for target_id in nodes[i + 1 :]:  # 避免重复检查
                if source_id == target_id:
                    continue

                target_data = graph.nodes[target_id]

                # 检查是否已存在边
                if graph.has_edge(source_id, target_id) or graph.has_edge(target_id, source_id):
                    continue

                # 获取实体类型
                source_type = source_data.get("entity_type", "")
                target_type = target_data.get("entity_type", "")

                # 根据实体类型确定可能的关系类型
                possible_relationships = self._get_possible_relationships(source_type, target_type)

                for rel_type in possible_relationships:
                    # 准备特征
                    features = {
                        "source_type": source_type,
                        "target_type": target_type,
                        "type_compatibility": self._calculate_type_compatibility(
                            source_type, target_type, rel_type
                        ),
                        "name_similarity": self._calculate_name_similarity(
                            source_data.get("name", ""), target_data.get("name", "")
                        ),
                    }

                    # 推断关系概率
                    confidence = self.infer_relationship_probability(
                        graph, source_id, target_id, rel_type, features
                    )

                    # 如果置信度超过阈值，添加到结果
                    if confidence >= min_confidence:
                        inferred_links.append(
                            {
                                "source_id": source_id,
                                "target_id": target_id,
                                "relationship_type": rel_type,
                                "confidence": confidence,
                                "evidence": f"推断出的关系，置信度: {confidence:.2f}",
                            }
                        )

        return inferred_links

    def _get_possible_relationships(self, source_type: str, target_type: str) -> List[str]:
        """
        根据源实体和目标实体类型，获取可能的关系类型

        Args:
            source_type: 源实体类型
            target_type: 目标实体类型

        Returns:
            可能的关系类型列表
        """
        # 定义类型间可能的关系映射
        type_rel_map = {
            # 函数与其他类型的关系
            ("FUNCTION", "FUNCTION"): ["CALLS", "SIMILAR_TO"],
            ("FUNCTION", "VARIABLE"): ["USES", "ACCESSES", "MODIFIES"],
            ("FUNCTION", "API"): ["CALLS", "USES"],
            ("FUNCTION", "VULNERABILITY"): ["HAS_VULNERABILITY"],
            # 变量与其他类型的关系
            ("VARIABLE", "FUNCTION"): ["USED_BY", "ACCESSED_BY", "MODIFIED_BY"],
            ("VARIABLE", "STRUCTURE"): ["DEFINED_IN"],
            # 库与其他类型的关系
            ("LIBRARY", "FUNCTION"): ["CONTAINS"],
            ("LIBRARY", "API"): ["PROVIDES"],
            ("LIBRARY", "VULNERABILITY"): ["HAS_VULNERABILITY"],
            # 类与其他类型的关系
            ("CLASS", "METHOD"): ["CONTAINS"],
            ("CLASS", "CLASS"): ["INHERITS_FROM", "SIMILAR_TO"],
            # 包/模块与其他类型的关系
            ("PACKAGE", "CLASS"): ["CONTAINS"],
            ("PACKAGE", "FUNCTION"): ["CONTAINS"],
            # 二进制文件与其他类型的关系
            ("BINARY_FILE", "FUNCTION"): ["CONTAINS"],
            ("BINARY_FILE", "SECTION"): ["CONTAINS"],
            ("BINARY_FILE", "VULNERABILITY"): ["HAS_VULNERABILITY"],
        }

        # 获取可能的关系类型，不区分大小写
        key = (source_type.upper(), target_type.upper())
        return type_rel_map.get(key, ["REFERENCES"])  # 默认返回REFERENCES关系

    def _calculate_type_compatibility(
        self, source_type: str, target_type: str, relationship_type: str
    ) -> float:
        """
        计算实体类型与关系类型的兼容性

        Args:
            source_type: 源实体类型
            target_type: 目标实体类型
            relationship_type: 关系类型

        Returns:
            兼容性分数(0-1)
        """
        # 定义类型与关系的兼容性分数
        compatibility_scores = {
            # 函数调用函数的兼容性高
            ("FUNCTION", "FUNCTION", "CALLS"): 0.9,
            # 函数使用变量的兼容性高
            ("FUNCTION", "VARIABLE", "USES"): 0.9,
            # 函数访问变量的兼容性高
            ("FUNCTION", "VARIABLE", "ACCESSES"): 0.9,
            # 函数修改变量的兼容性高
            ("FUNCTION", "VARIABLE", "MODIFIES"): 0.9,
            # 函数调用API的兼容性高
            ("FUNCTION", "API", "CALLS"): 0.9,
            # 函数有漏洞的兼容性中等
            ("FUNCTION", "VULNERABILITY", "HAS_VULNERABILITY"): 0.7,
            # 变量被函数使用的兼容性高
            ("VARIABLE", "FUNCTION", "USED_BY"): 0.9,
            # 变量在结构中定义的兼容性高
            ("VARIABLE", "STRUCTURE", "DEFINED_IN"): 0.9,
            # 库包含函数的兼容性高
            ("LIBRARY", "FUNCTION", "CONTAINS"): 0.9,
            # 库提供API的兼容性高
            ("LIBRARY", "API", "PROVIDES"): 0.9,
            # 库有漏洞的兼容性中等
            ("LIBRARY", "VULNERABILITY", "HAS_VULNERABILITY"): 0.7,
            # 类包含方法的兼容性高
            ("CLASS", "METHOD", "CONTAINS"): 0.9,
            # 类继承类的兼容性高
            ("CLASS", "CLASS", "INHERITS_FROM"): 0.9,
            # 包/模块包含类的兼容性高
            ("PACKAGE", "CLASS", "CONTAINS"): 0.9,
            # 包/模块包含函数的兼容性高
            ("PACKAGE", "FUNCTION", "CONTAINS"): 0.9,
            # 二进制文件包含函数的兼容性高
            ("BINARY_FILE", "FUNCTION", "CONTAINS"): 0.9,
            # 二进制文件包含节区的兼容性高
            ("BINARY_FILE", "SECTION", "CONTAINS"): 0.9,
            # 二进制文件有漏洞的兼容性中等
            ("BINARY_FILE", "VULNERABILITY", "HAS_VULNERABILITY"): 0.7,
        }

        # 获取兼容性分数，默认为0.5
        key = (source_type.upper(), target_type.upper(), relationship_type.upper())
        return compatibility_scores.get(key, 0.5)

    def _calculate_name_similarity(self, name1: str, name2: str) -> float:
        """
        计算两个名称的相似度

        Args:
            name1: 第一个名称
            name2: 第二个名称

        Returns:
            相似度分数(0-1)
        """
        # 如果名称为空，返回0
        if not name1 or not name2:
            return 0.0

        # 转换为小写
        name1 = name1.lower()
        name2 = name2.lower()

        # 如果名称完全相同，返回1
        if name1 == name2:
            return 1.0

        # 如果一个名称是另一个的子串，返回较高分数
        if name1 in name2 or name2 in name1:
            return 0.8

        # 计算Jaccard相似度
        set1 = set(name1)
        set2 = set(name2)

        intersection = len(set1.intersection(set2))
        union = len(set1.union(set2))

        jaccard = intersection / union if union > 0 else 0.0

        # 计算编辑距离相似度
        try:
            from Levenshtein import distance

            max_len = max(len(name1), len(name2))
            if max_len > 0:
                edit_sim = 1.0 - distance(name1, name2) / max_len
            else:
                edit_sim = 0.0
        except ImportError:
            # 如果没有Levenshtein库，使用简化的相似度计算
            common_chars = sum(1 for c in name1 if c in name2)
            edit_sim = (
                common_chars / max(len(name1), len(name2))
                if max(len(name1), len(name2)) > 0
                else 0.0
            )

        # 综合相似度
        return (jaccard + edit_sim) / 2


class ProbabilisticRuleEngine:
    """
    概率规则引擎
    支持不确定性推理规则的定义和执行
    """

    def __init__(self) -> None:
        """初始化概率规则引擎"""
        self.rules = []
        self.uncertainty_reasoner = UncertaintyReasoner()

        logger.info("初始化概率规则引擎")

    def add_rule(self, rule: Dict[str, Any]) -> None:
        """
        添加推理规则

        Args:
            rule: 规则定义
        """
        self.rules.append(rule)

        # 如果规则有确定性因子，设置到推理引擎
        if "certainty_factor" in rule:
            self.uncertainty_reasoner.set_certainty_factor(rule["id"], rule["certainty_factor"])

    def load_rules_from_json(self, filepath: str) -> None:
        """
        从JSON文件加载规则

        Args:
            filepath: 文件路径
        """
        import json

        with open(filepath, encoding="utf-8") as f:
            rules = json.load(f)

        for rule in rules:
            self.add_rule(rule)

    def apply_rules(self, graph: nx.MultiDiGraph) -> List[Dict[str, Any]]:
        """
        应用所有规则到知识图谱

        Args:
            graph: 知识图谱

        Returns:
            推断结果列表
        """
        results = []

        for rule in self.rules:
            # 应用规则
            rule_results = self._apply_rule(graph, rule)
            results.extend(rule_results)

        return results

    def _apply_rule(self, graph: nx.MultiDiGraph, rule: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        应用单个规则

        Args:
            graph: 知识图谱
            rule: 规则定义

        Returns:
            规则应用结果
        """
        rule_type = rule.get("type", "")

        if rule_type == "probabilistic_relationship":
            return self._apply_probabilistic_relationship_rule(graph, rule)
        if rule_type == "fuzzy_property":
            return self._apply_fuzzy_property_rule(graph, rule)
        if rule_type == "bayesian_inference":
            return self._apply_bayesian_inference_rule(graph, rule)
        if rule_type == "missing_link":
            return self._apply_missing_link_rule(graph, rule)
        logger.warning(f"未知规则类型: {rule_type}")
        return []

    def _apply_probabilistic_relationship_rule(
        self, graph: nx.MultiDiGraph, rule: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        应用概率关系规则

        Args:
            graph: 知识图谱
            rule: 规则定义

        Returns:
            规则应用结果
        """
        results = []

        # 获取规则参数
        source_type = rule.get("source_type", "")
        target_type = rule.get("target_type", "")
        relationship_type = rule.get("relationship_type", "")
        min_confidence = rule.get("min_confidence", 0.7)

        # 获取所有源类型的实体
        source_nodes = []
        for node_id, node_data in graph.nodes(data=True):
            if node_data.get("entity_type", "").upper() == source_type.upper():
                source_nodes.append((node_id, node_data))

        # 获取所有目标类型的实体
        target_nodes = []
        for node_id, node_data in graph.nodes(data=True):
            if node_data.get("entity_type", "").upper() == target_type.upper():
                target_nodes.append((node_id, node_data))

        # 对每对实体，应用规则
        for source_id, source_data in source_nodes:
            for target_id, target_data in target_nodes:
                if source_id == target_id:
                    continue

                # 检查是否已存在关系
                relation_exists = False
                for _, _, _, edge_data in graph.edges(source_id, target_id, keys=True, data=True):
                    if edge_data.get("relationship_type", "").upper() == relationship_type.upper():
                        relation_exists = True
                        break

                if relation_exists:
                    continue

                # 准备特征
                features = {
                    "source_type": source_data.get("entity_type", ""),
                    "target_type": target_data.get("entity_type", ""),
                    "type_compatibility": self.uncertainty_reasoner._calculate_type_compatibility(
                        source_data.get("entity_type", ""),
                        target_data.get("entity_type", ""),
                        relationship_type,
                    ),
                    "name_similarity": self.uncertainty_reasoner._calculate_name_similarity(
                        source_data.get("name", ""), target_data.get("name", "")
                    ),
                }

                # 推断关系概率
                confidence = self.uncertainty_reasoner.infer_relationship_probability(
                    graph, source_id, target_id, relationship_type, features
                )

                # 如果置信度超过阈值，添加结果
                if confidence >= min_confidence:
                    results.append(
                        {
                            "rule_id": rule.get("id", ""),
                            "source_id": source_id,
                            "target_id": target_id,
                            "relationship_type": relationship_type,
                            "confidence": confidence,
                            "evidence": f"规则 '{rule.get('name', '')}' 推断，置信度: {confidence:.2f}",
                        }
                    )

        return results
