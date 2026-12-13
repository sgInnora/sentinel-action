"""
性能分析Mixin模块

包含所有性能分析相关的方法：
- 查询统计
- 性能指标
- 索引使用分析
- 索引推荐
- 模板统计
- 查询分析
- 优化建议生成
"""

import datetime
import logging
import re
import time
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)

# 尝试导入Neo4j
try:
    from neo4j import GraphDatabase, Query, Result, Session, Transaction
    from neo4j.exceptions import ClientError, DatabaseError, TransientError

    NEO4J_AVAILABLE = True
except ImportError:
    NEO4J_AVAILABLE = False


class ProfilingMixin:
    """
    性能分析Mixin类

    提供查询统计、性能指标、索引分析和优化建议等功能。
    支持详细的查询分析、性能报告和索引推荐。
    """

    def get_query_stats(self) -> Dict[str, Dict[str, Any]]:
        """
        获取查询统计信息

        返回详细的查询统计信息，用于性能分析和优化

        Returns:
            查询统计信息字典
        """
        return self.query_stats

    def get_performance_metrics(self) -> Dict[str, Any]:
        """
        获取性能指标数据

        返回完整的性能监控指标，包括查询时间、缓存命中率和资源使用情况

        Returns:
            性能指标字典
        """
        with self._query_lock:
            metrics = self.perf_metrics.copy()

            # 计算缓存命中率
            total_queries = metrics["cache_hits"] + metrics["cache_misses"]
            if total_queries > 0:
                metrics["cache_hit_ratio"] = metrics["cache_hits"] / total_queries
            else:
                metrics["cache_hit_ratio"] = 0.0

            # 缓存状态
            metrics["cache_status"] = {
                "cache_size": len(self.query_cache),
                "max_cache_size": self.cache_size,
                "ttl": self.cache_ttl,
                "oldest_entry": (
                    min(self.cache_timestamps.values()) if self.cache_timestamps else None
                ),
                "newest_entry": (
                    max(self.cache_timestamps.values()) if self.cache_timestamps else None
                ),
            }

            # 查询模式统计
            metrics["query_patterns"] = {
                "total_patterns": len(self.query_patterns),
                "top_patterns": sorted(
                    [(pattern, count) for pattern, count in self.query_patterns.items()],
                    key=lambda x: x[1],
                    reverse=True,
                )[:10],  # 前10个最常用的模式
            }

            # 查询模板统计
            metrics["query_templates"] = {
                "total_templates": len(self.parameterized_templates),
                "template_usage": [
                    {
                        "name": name,
                        "usage_count": data["usage_count"],
                        "avg_execution_time": data["avg_execution_time"],
                        "description": data["description"],
                    }
                    for name, data in self.parameterized_templates.items()
                ],
            }

            # 属性访问统计
            metrics["property_access"] = {
                "top_properties": sorted(
                    [(prop, count) for prop, count in self.property_access_stats.items()],
                    key=lambda x: x[1],
                    reverse=True,
                )[:20]  # 前20个最常访问的属性
            }

            # 标签统计
            metrics["label_stats"] = {
                "top_labels": sorted(
                    [(label, count) for label, count in self.label_stats.items()],
                    key=lambda x: x[1],
                    reverse=True,
                )[:10]  # 前10个最常用的标签
            }

            return metrics

    def analyze_index_usage(self) -> Dict[str, Any]:
        """
        分析索引使用情况

        详细分析现有索引的使用情况，包括索引命中率和性能指标

        Returns:
            索引使用分析结果
        """
        if not self.graph_db:
            return {"error": "图数据库驱动未初始化"}

        try:
            # 获取索引使用情况
            with self.graph_db.session() as session:
                # 获取所有索引
                indices_result = session.run("CALL db.indexes()")
                indices = list(indices_result)

                # 分析每个索引的使用情况
                index_analysis = []

                for idx in indices:
                    # 基本信息
                    index_info = {
                        "name": idx["name"],
                        "labels": idx["labelsOrTypes"],
                        "properties": idx["properties"],
                        "type": idx.get("type", ""),
                        "provider": idx.get("provider", ""),
                        "state": idx.get("state", ""),
                    }

                    # 计算索引使用率
                    usage_count = 0

                    # 从属性访问统计中计算使用率
                    for label in index_info["labels"]:
                        for prop in index_info["properties"]:
                            prop_key = f"{label}.{prop}"
                            if prop_key in self.property_access_stats:
                                usage_count += self.property_access_stats[prop_key]

                    index_info["usage_count"] = usage_count

                    # 分析索引是否被充分利用
                    if usage_count > 20:
                        index_info["utilization"] = "高"
                    elif usage_count > 5:
                        index_info["utilization"] = "中"
                    else:
                        index_info["utilization"] = "低"

                    index_analysis.append(index_info)

                # 获取索引不足的高频属性
                missing_indices = []

                for prop_key, count in sorted(
                    self.property_access_stats.items(), key=lambda x: x[1], reverse=True
                ):
                    if count < 5:
                        # 忽略低频属性
                        continue

                    # 解析属性键
                    try:
                        node, prop = prop_key.split(".")
                    except ValueError:
                        continue

                    # 检查是否已有索引
                    has_index = any(
                        node in idx["labels"] and prop in idx["properties"]
                        for idx in index_analysis
                    )

                    if not has_index:
                        missing_indices.append(
                            {
                                "node": node,
                                "property": prop,
                                "usage_count": count,
                                "create_statement": f"CREATE INDEX {node}_{prop}_index FOR ({node}) ON ({node}.{prop})",
                            }
                        )

                # 简化结果
                return {
                    "total_indices": len(index_analysis),
                    "indices": index_analysis,
                    "missing_indices": missing_indices[:10],  # 前10个缺失索引
                }

        except Exception as e:
            logger.error(f"分析索引使用情况时出错: {e}")
            if self.verbose_logging:
                logger.exception("详细错误信息")
            return {"error": str(e)}

    def suggest_indices(self) -> List[Dict[str, Any]]:
        """
        推荐索引

        分析查询统计信息，推荐可能提高性能的索引。
        包括高频属性、ORDER BY条件和常用查询模式的索引推荐。

        Returns:
            推荐的索引列表
        """
        if not self.graph_db:
            return []

        # 分析查询统计信息和属性访问统计
        property_usage = {}

        # 从属性访问统计获取使用情况
        for prop_key, count in self.property_access_stats.items():
            try:
                node, prop = prop_key.split(".")
            except ValueError:
                continue

            if node not in property_usage:
                property_usage[node] = {}

            if prop not in property_usage[node]:
                property_usage[node][prop] = 0

            property_usage[node][prop] += count

        # 分析查询统计中的ORDER BY和WHERE条件
        for stats in self.query_stats.values():
            query = stats["original_query"]

            # 查找WHERE子句中的属性
            where_pattern = re.compile(r"WHERE\s+.*?(\w+)\.(\w+)\s*[=><]", re.IGNORECASE)
            for match in where_pattern.findall(query):
                node, prop = match

                if node not in property_usage:
                    property_usage[node] = {}

                if prop not in property_usage[node]:
                    property_usage[node][prop] = 0

                # 增加使用计数
                property_usage[node][prop] += stats["misses"] * 2  # WHERE子句权重加倍

            # 查找ORDER BY中的属性
            order_pattern = re.compile(r"ORDER BY\s+(\w+)\.(\w+)", re.IGNORECASE)
            for match in order_pattern.findall(query.upper()):
                node, prop = match

                if node not in property_usage:
                    property_usage[node] = {}

                if prop not in property_usage[node]:
                    property_usage[node][prop] = 0

                # 增加使用计数
                property_usage[node][prop] += stats["misses"] * 3  # ORDER BY权重更高

            # 查找JOIN条件中的属性（用于关系优化）
            join_pattern = re.compile(
                r"MATCH.*?(\w+)-\[.*?\]->(\w+).*?WHERE\s+\1\.(\w+)\s*=\s*\2\.(\w+)", re.IGNORECASE
            )
            for match in join_pattern.findall(query):
                node1, node2, prop1, prop2 = match

                # 给这些属性更高的权重
                if node1 not in property_usage:
                    property_usage[node1] = {}

                if prop1 not in property_usage[node1]:
                    property_usage[node1][prop1] = 0

                property_usage[node1][prop1] += stats["misses"] * 3

                if node2 not in property_usage:
                    property_usage[node2] = {}

                if prop2 not in property_usage[node2]:
                    property_usage[node2][prop2] = 0

                property_usage[node2][prop2] += stats["misses"] * 3

        # 查找现有索引
        existing_indices = []

        try:
            with self.graph_db.session() as session:
                result = session.run("CALL db.indexes()")

                for record in result:
                    existing_indices.append(
                        {
                            "name": record["name"],
                            "labels": record["labelsOrTypes"],
                            "properties": record["properties"],
                        }
                    )
        except Exception as e:
            logger.error(f"获取现有索引时出错: {e}")

        # 推荐新索引
        recommendations = []

        for node, props in property_usage.items():
            for prop, count in props.items():
                # 检查是否已有索引
                has_index = any(
                    node in idx["labels"] and prop in idx["properties"] for idx in existing_indices
                )

                # 如果没有索引且使用频率高，推荐创建
                # 使用频率高低的阈值是可配置的
                index_threshold = self.config.get("index_suggestion_threshold", 5)

                if not has_index and count >= index_threshold:
                    # 为各种类型的属性分配不同的索引类型
                    index_type = "B-Tree"  # 默认

                    # 检测字符串类型属性（基于命名规范）
                    if prop.lower() in ["name", "title", "description", "id", "uuid", "code"]:
                        # 这些属性可能是字符串，适合使用B-Tree
                        index_type = "B-Tree"
                    # 检测数值类型属性（基于命名规范）
                    elif prop.lower() in [
                        "count",
                        "amount",
                        "age",
                        "price",
                        "quantity",
                        "score",
                        "rank",
                    ]:
                        # 这些属性可能是数值，适合范围查询
                        index_type = "B-Tree"
                    # 检测时间类型属性
                    elif any(
                        time_keyword in prop.lower()
                        for time_keyword in ["time", "date", "created", "updated", "timestamp"]
                    ):
                        # 这些属性可能是时间，适合范围查询
                        index_type = "B-Tree"
                    # 检测点类型属性
                    elif any(
                        point_keyword in prop.lower()
                        for point_keyword in ["point", "location", "coordinate", "geo"]
                    ):
                        # 这些属性可能是空间点，适合空间索引
                        index_type = "Point"
                    # 检测全文搜索属性
                    elif any(
                        text_keyword in prop.lower()
                        for text_keyword in ["text", "content", "body", "message"]
                    ):
                        # 这些属性可能是文本，适合全文索引
                        index_type = "Text"

                    # 构建创建索引语句
                    create_statement = (
                        f"CREATE INDEX {node}_{prop}_index FOR ({node}:{node}) ON ({node}.{prop})"
                    )

                    # 如果是特殊索引类型，添加索引类型
                    if index_type == "Text":
                        create_statement = f"CREATE TEXT INDEX {node}_{prop}_index FOR ({node}:{node}) ON ({node}.{prop})"
                    elif index_type == "Point":
                        create_statement = f"CREATE POINT INDEX {node}_{prop}_index FOR ({node}:{node}) ON ({node}.{prop})"

                    recommendations.append(
                        {
                            "node": node,
                            "property": prop,
                            "usage_count": count,
                            "index_type": index_type,
                            "create_statement": create_statement,
                            "impact": "高" if count > 20 else "中" if count > 10 else "低",
                        }
                    )

        # 推荐复合索引（同时出现在多个查询中的属性组合）
        composite_candidates = {}

        for stats in self.query_stats.values():
            query = stats["original_query"]
            if "WHERE" in query.upper():
                # 查找WHERE中同时出现的多个属性
                where_clause = re.search(
                    r"WHERE\s+(.*?)(?:WITH|RETURN|ORDER BY|$)", query, re.IGNORECASE | re.DOTALL
                )
                if where_clause:
                    where_text = where_clause.group(1)

                    # 查找同一节点的多个条件
                    node_conditions = {}

                    # 使用正则表达式查找条件
                    conditions = re.findall(r"(\w+)\.(\w+)\s*[=><]", where_text, re.IGNORECASE)

                    # 按节点分组
                    for node, prop in conditions:
                        if node not in node_conditions:
                            node_conditions[node] = set()
                        node_conditions[node].add(prop)

                    # 检查有两个或以上属性的节点
                    for node, props in node_conditions.items():
                        if len(props) >= 2:
                            # 生成属性组合的键
                            props_sorted = sorted(props)
                            composite_key = f"{node}:{','.join(props_sorted)}"

                            if composite_key not in composite_candidates:
                                composite_candidates[composite_key] = {
                                    "node": node,
                                    "properties": props_sorted,
                                    "count": 0,
                                }

                            composite_candidates[composite_key]["count"] += stats["misses"]

        # 添加复合索引推荐
        for composite_key, candidate in composite_candidates.items():
            # 检查是否已有索引
            has_index = any(
                candidate["node"] in idx["labels"]
                and set(candidate["properties"]).issubset(set(idx["properties"]))
                for idx in existing_indices
            )

            # 如果没有索引且使用频率高，推荐创建
            if not has_index and candidate["count"] >= 5:
                props_str = ", ".join(
                    [f"{candidate['node']}.{prop}" for prop in candidate["properties"]]
                )
                create_statement = f"CREATE INDEX {candidate['node']}_composite_index FOR ({candidate['node']}:{candidate['node']}) ON ({props_str})"

                recommendations.append(
                    {
                        "node": candidate["node"],
                        "property": "复合索引: " + ", ".join(candidate["properties"]),
                        "usage_count": candidate["count"],
                        "index_type": "复合B-Tree",
                        "create_statement": create_statement,
                        "impact": (
                            "高"
                            if candidate["count"] > 15
                            else "中"
                            if candidate["count"] > 8
                            else "低"
                        ),
                    }
                )

        # 按使用计数和影响排序
        recommendations.sort(
            key=lambda x: (x["impact"] == "高", x["impact"] == "中", x["usage_count"]), reverse=True
        )

        return recommendations

    def get_template_stats(self) -> Dict[str, Dict[str, Any]]:
        """
        获取查询模板统计信息

        返回模板使用次数、平均执行时间等统计信息

        Returns:
            模板统计信息
        """
        result = {}

        for name, data in self.parameterized_templates.items():
            result[name] = {
                "usage_count": data["usage_count"],
                "avg_execution_time": data["avg_execution_time"],
                "description": data["description"],
                "parameter_types": data["parameter_types"],
                "created_at": data["created_at"],
            }

        # 添加未参数化的模板
        for name, template in self.query_templates.items():
            if name not in result:
                result[name] = {
                    "query": template,
                    "usage_count": 0,  # 无法追踪未参数化模板的使用
                    "description": "",
                    "parameter_types": {},
                }

        return result

    def analyze_query(
        self, query: str, parameters: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析查询性能

        Args:
            query: Cypher查询
            parameters: 查询参数

        Returns:
            性能分析结果
        """
        if not self.graph_db:
            return {"error": "图数据库驱动未初始化"}

        try:
            with self.graph_db.session() as session:
                # 执行PROFILE查询
                profile_query = f"PROFILE {query}"

                # 测量执行时间
                start_time = time.time()
                result = session.run(profile_query, parameters or {})
                result_list = list(result)
                end_time = time.time()

                # 获取查询计划
                summary = result.summary()
                plan = summary.plan

                # 提取性能指标
                db_hits = 0
                rows = 0

                if hasattr(plan, "db_hits"):
                    db_hits = plan.db_hits

                if hasattr(summary, "counters"):
                    rows = summary.counters.contains_updates

                # 组织结果
                analysis = {
                    "execution_time": end_time - start_time,
                    "db_hits": db_hits,
                    "rows_returned": len(result_list),
                    "rows_updated": rows,
                    "query": query,
                    "parameters": parameters,
                }

                return analysis

        except Exception as e:
            logger.error(f"分析查询时出错: {e}")
            return {"error": str(e)}

    def profile_query(
        self, query: str, parameters: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析查询性能

        执行PROFILE查询，返回详细的性能分析结果

        Args:
            query: Cypher查询
            parameters: 查询参数

        Returns:
            性能分析结果
        """
        if not self.graph_db:
            return {"error": "图数据库驱动未初始化"}

        try:
            with self.graph_db.session() as session:
                # 优化查询
                optimized_query = self.optimize_query(query, parameters)

                # 执行PROFILE查询
                profile_query = f"PROFILE {optimized_query}"

                # 测量执行时间
                start_time = time.time()
                result = session.run(profile_query, parameters or {})
                result_list = list(result)
                end_time = time.time()
                execution_time = end_time - start_time

                # 获取查询计划
                summary = result.summary()
                plan = summary.plan

                # 提取性能指标
                profile_result = {
                    "execution_time": execution_time,
                    "original_query": query,
                    "optimized_query": optimized_query,
                    "result_count": len(result_list),
                    "records_sample": result_list[:3] if result_list else [],  # 样本数据
                    "timestamp": datetime.datetime.now().isoformat(),
                }

                # 添加详细计划信息
                if hasattr(plan, "children"):
                    profile_result["plan"] = self._extract_plan_details(plan)

                # 提取统计信息
                if hasattr(summary, "counters"):
                    counters = summary.counters
                    profile_result["statistics"] = {
                        "contains_updates": counters.contains_updates,
                        "nodes_created": counters.nodes_created,
                        "nodes_deleted": counters.nodes_deleted,
                        "relationships_created": counters.relationships_created,
                        "relationships_deleted": counters.relationships_deleted,
                        "properties_set": counters.properties_set,
                        "labels_added": counters.labels_added,
                        "labels_removed": counters.labels_removed,
                    }

                # 添加优化建议
                profile_result["recommendations"] = self._generate_optimization_suggestions(
                    profile_result
                )

                return profile_result

        except Exception as e:
            logger.error(f"分析查询性能时出错: {e}")
            if self.verbose_logging:
                logger.exception("详细错误信息")
            return {"error": str(e), "query": query}

    def _extract_plan_details(self, plan: Any) -> Dict[str, Any]:
        """
        提取查询计划详细信息

        递归提取Neo4j查询计划的操作符、预估的行数和执行细节

        Args:
            plan: Neo4j查询计划对象

        Returns:
            计划详情字典
        """
        plan_details = {
            "operator": plan.operator_type,
            "arguments": dict(plan.arguments),
            "identifiers": list(plan.identifiers),
        }

        # 添加性能相关指标
        if hasattr(plan, "db_hits"):
            plan_details["db_hits"] = plan.db_hits
        if hasattr(plan, "rows"):
            plan_details["rows"] = plan.rows
        if hasattr(plan, "estimated_rows"):
            plan_details["estimated_rows"] = plan.estimated_rows

        # 递归处理子计划
        if hasattr(plan, "children") and plan.children:
            plan_details["children"] = [
                self._extract_plan_details(child) for child in plan.children
            ]

        return plan_details

    def _generate_optimization_suggestions(
        self, profile_result: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        生成查询优化建议

        基于查询计划分析结果，生成针对性的优化建议

        Args:
            profile_result: 查询性能分析结果

        Returns:
            优化建议列表
        """
        suggestions = []

        # 获取计划和统计信息
        plan = profile_result.get("plan", {})
        stats = profile_result.get("statistics", {})
        execution_time = profile_result.get("execution_time", 0)
        result_count = profile_result.get("result_count", 0)
        query = profile_result.get("original_query", "")

        # 分析计划找出可能的瓶颈
        def analyze_plan(plan_node: Any, depth: int = 0, parent: Optional[Any] = None) -> None:
            # 检查是否有大量db_hits
            if plan_node.get("db_hits", 0) > 1000:
                suggestions.append(
                    {
                        "type": "性能瓶颈",
                        "operator": plan_node["operator"],
                        "problem": f"操作符 {plan_node['operator']} 有大量数据库操作 ({plan_node['db_hits']} 次)",
                        "suggestion": "考虑为查询条件中的相关属性创建索引",
                        "impact": "高",
                    }
                )

            # 检查估计行数与实际行数的差距
            estimated = plan_node.get("estimated_rows", 0)
            actual = plan_node.get("rows", 0)

            if estimated > 0 and actual > 0:
                ratio = max(estimated / actual, actual / estimated)
                if ratio > 10:  # 10倍以上的差距
                    suggestions.append(
                        {
                            "type": "统计信息不准确",
                            "operator": plan_node["operator"],
                            "problem": f"估计行数 ({estimated}) 与实际行数 ({actual}) 相差 {ratio:.1f} 倍",
                            "suggestion": "执行ANALYZE命令更新统计信息，或检查是否需要更新索引",
                            "impact": "中",
                        }
                    )

            # 检查全表扫描
            if (
                plan_node["operator"] in ["AllNodesScan", "DirectedRelationshipTypeScan"]
                and plan_node.get("rows", 0) > 1000
            ):
                suggestions.append(
                    {
                        "type": "全表扫描",
                        "operator": plan_node["operator"],
                        "problem": f"执行了大范围的 {plan_node['operator']} 操作，扫描了 {plan_node.get('rows', 0)} 行",
                        "suggestion": "添加约束条件减少扫描范围，或为使用的属性创建索引",
                        "impact": "高",
                    }
                )

            # 检查多次排序操作
            if plan_node["operator"] == "Sort" and parent and parent.get("operator") == "Sort":
                suggestions.append(
                    {
                        "type": "多重排序",
                        "operator": plan_node["operator"],
                        "problem": "查询包含多次排序操作，这可能会影响性能",
                        "suggestion": "使用WITH子句整合排序逻辑，避免多次排序",
                        "impact": "中",
                    }
                )

            # 递归分析子计划
            for child in plan_node.get("children", []):
                analyze_plan(child, depth + 1, plan_node)

        # 分析初始计划
        if plan:
            analyze_plan(plan)

        # 分析查询字符串找出潜在优化点

        # 检查缺少LIMIT
        if "LIMIT" not in query.upper() and result_count > 100:
            suggestions.append(
                {
                    "type": "缺少结果限制",
                    "problem": "查询未包含LIMIT子句，返回了大量结果",
                    "suggestion": "添加LIMIT子句限制结果数量",
                    "impact": "中",
                }
            )

        # 检查复杂查询缺少WITH
        if query.count("MATCH") > 1 and "WITH" not in query.upper():
            suggestions.append(
                {
                    "type": "缺少中间处理",
                    "problem": "复杂查询中缺少WITH子句进行中间结果处理",
                    "suggestion": "使用WITH子句分解复杂查询，减少中间结果集大小",
                    "impact": "中",
                }
            )

        # 检查可能的索引使用
        where_pattern = re.compile(r"WHERE\s+.*?(\w+)\.(\w+)\s*[=><]", re.IGNORECASE)
        for match in where_pattern.findall(query):
            node, prop = match

            # 检查是否是高频访问属性
            prop_key = f"{node}.{prop}"
            if prop_key in self.property_access_stats and self.property_access_stats[prop_key] > 10:
                suggestions.append(
                    {
                        "type": "索引建议",
                        "problem": f"属性 {prop_key} 被频繁访问但可能没有索引",
                        "suggestion": f"考虑为属性 {prop_key} 创建索引: CREATE INDEX {node}_{prop}_index FOR ({node}) ON ({node}.{prop})",
                        "impact": "高",
                    }
                )

        # 检查执行时间
        if execution_time > 1.0:  # 超过1秒的查询
            suggestions.append(
                {
                    "type": "执行时间过长",
                    "problem": f"查询执行时间为 {execution_time:.2f} 秒，超过了推荐的阈值",
                    "suggestion": "考虑优化查询，添加适当的索引，或限制结果集大小",
                    "impact": "高" if execution_time > 5.0 else "中",
                }
            )

        # 查找可能的模式，推荐使用查询模板
        query_pattern = self._extract_query_pattern(query)
        if query_pattern in self.query_patterns and self.query_patterns[query_pattern] > 5:
            suggestions.append(
                {
                    "type": "查询模板建议",
                    "problem": "此查询模式重复出现多次，但未使用参数化模板",
                    "suggestion": "考虑创建查询模板以提高性能和可维护性",
                    "impact": "低",
                }
            )

        # 按影响程度排序
        impact_order = {"高": 3, "中": 2, "低": 1}
        suggestions.sort(key=lambda x: impact_order.get(x.get("impact", "低"), 0), reverse=True)

        return suggestions
