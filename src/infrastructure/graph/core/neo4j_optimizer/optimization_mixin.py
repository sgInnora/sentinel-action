"""
查询优化Mixin模块

包含所有查询优化相关的方法：
- 查询模式提取
- 索引提示添加
- 排序优化
- 聚合优化
- 复杂查询拆分
- 路径查询优化
- 并行提示
- 查询重写规则
- 属性统计更新
- 过滤条件优化
- 返回结果优化
- 查询限制添加
"""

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


class OptimizationMixin:
    """
    查询优化Mixin类

    提供Cypher查询的优化功能，包括查询模式提取、索引提示、
    排序优化、聚合优化等多种优化策略。
    """

    def _extract_query_pattern(self, query: str) -> str:
        """
        提取查询模式

        将查询转换为通用模式，忽略具体参数值和标识符名称

        Args:
            query: 原始查询

        Returns:
            查询模式字符串
        """
        if not query:
            return ""

        # 规范化查询（删除空白）
        normalized = re.sub(r"\s+", " ", query).strip().lower()

        # 替换参数占位符
        normalized = re.sub(r"\$\w+", "$PARAM", normalized)

        # 替换数字常量
        normalized = re.sub(r"\b\d+\b", "NUM", normalized)

        # 替换字符串常量
        normalized = re.sub(r'"[^"]*"', "STRING", normalized)
        normalized = re.sub(r"'[^']*'", "STRING", normalized)

        # 将模式字符串散列为固定长度键
        return str(hash(normalized))

    def _add_index_hints(self, query: str, parameters: Optional[Dict[str, Any]] = None) -> str:
        """
        添加索引提示

        根据查询参数和查询模式自动添加索引提示，提高查询性能

        Args:
            query: 原始查询
            parameters: 查询参数

        Returns:
            添加索引提示后的查询
        """
        # 检查是否有ID过滤
        if parameters and any(k.endswith("_id") for k in parameters.keys()):
            # 在MATCH后添加USING INDEX提示
            if "MATCH" in query and "USING INDEX" not in query:
                # 查找需要添加索引提示的节点
                for param_name, param_value in parameters.items():
                    if param_name.endswith("_id"):
                        node_name = param_name.replace("_id", "")

                        # 构建索引提示
                        index_hint = f"USING INDEX {node_name}:Entity({param_name})"

                        # 在MATCH后添加提示
                        match_pattern = re.compile(r"(MATCH\s+.*?)\s+WHERE", re.IGNORECASE)
                        if match_pattern.search(query):
                            query = match_pattern.sub(r"\1 " + index_hint + " WHERE", query)

        # 更新属性访问统计
        self._update_property_stats(query)

        # 添加更多索引提示 - 基于历史数据的智能提示
        if self.enable_auto_optimization:
            # 查找WHERE子句中的条件
            where_pattern = re.compile(
                r"WHERE\s+(.*?)(?:WITH|RETURN|ORDER BY|$)", re.IGNORECASE | re.DOTALL
            )
            if where_pattern.search(query):
                where_clause = where_pattern.search(query).group(1).strip()

                # 查找条件中的属性
                prop_pattern = re.compile(r"(\w+)\.(\w+)\s*[=><]", re.IGNORECASE)
                for match in prop_pattern.findall(where_clause):
                    node, prop = match

                    # 检查是否为高频访问属性
                    prop_key = f"{node}.{prop}"
                    if self.property_access_stats[prop_key] > 10:
                        # 属性被频繁访问，考虑添加索引提示
                        if f"USING INDEX {node}" not in query:
                            # 查找该节点的MATCH子句
                            node_pattern = re.compile(
                                rf"MATCH\s+.*?\({node}[:\s].*?\).*?(?:WHERE|WITH|RETURN)",
                                re.IGNORECASE | re.DOTALL,
                            )
                            if node_pattern.search(query):
                                match_clause = node_pattern.search(query).group(0)

                                # 构建索引提示
                                index_hint = f" USING INDEX {node}:Entity({prop}) "

                                # 在MATCH和WHERE之间添加提示
                                if "WHERE" in match_clause:
                                    query = query.replace(
                                        match_clause,
                                        match_clause.replace("WHERE", index_hint + "WHERE"),
                                        1,
                                    )

        return query

    def _optimize_order_by(self, query: str) -> str:
        """
        优化排序操作

        对ORDER BY子句进行优化，确保使用索引属性和合适的排序策略

        Args:
            query: 原始查询

        Returns:
            优化后的查询
        """
        if "ORDER BY" not in query.upper():
            return query

        # 查找ORDER BY子句
        order_pattern = re.compile(r"(ORDER BY\s+.*?)(?:LIMIT|SKIP|$)", re.IGNORECASE | re.DOTALL)
        if order_pattern.search(query):
            order_clause = order_pattern.search(query).group(1).strip()

            # 检查是否使用非索引属性排序
            prop_pattern = re.compile(r"ORDER BY\s+(\w+)\.(\w+)", re.IGNORECASE)
            if prop_pattern.search(order_clause):
                node, prop = prop_pattern.search(order_clause).group(1, 2)

                # 更新属性访问统计
                prop_key = f"{node}.{prop}"
                self.property_access_stats[prop_key] += 1

                # 如果是非索引属性且数据量大，添加WITH子句限制结果集
                if "ORDER BY" in query and "WITH" not in query:
                    return_pattern = re.compile(
                        r"RETURN\s+(.*?)(?:ORDER BY)", re.IGNORECASE | re.DOTALL
                    )
                    if return_pattern.search(query):
                        return_vars = return_pattern.search(query).group(1).strip()

                        # 提取返回变量
                        var_pattern = re.compile(r"(\w+)(?:\s*,|\s*$|\s+AS)")
                        vars = var_pattern.findall(return_vars)

                        if vars:
                            # 构建WITH子句
                            with_clause = f"WITH {', '.join(vars)} "

                            # 在RETURN和ORDER BY之间添加WITH子句
                            query = query.replace("ORDER BY", with_clause + "ORDER BY")

        return query

    def _optimize_aggregations(self, query: str) -> str:
        """
        优化聚合函数

        优化count, sum, avg等聚合函数的使用，确保性能

        Args:
            query: 原始查询

        Returns:
            优化后的查询
        """
        if not any(agg in query.lower() for agg in ["count(", "sum(", "avg(", "collect("]):
            return query

        # 检查是否有聚合但没有WITH子句
        if (
            "count(" in query.lower()
            or "sum(" in query.lower()
            or "avg(" in query.lower()
            or "collect(" in query.lower()
        ) and "WITH" not in query:
            # 查找需要聚合的模式
            match_pattern = re.compile(r"MATCH\s+(.*?)(?:WHERE|RETURN)", re.IGNORECASE | re.DOTALL)
            if match_pattern.search(query):
                match_clause = match_pattern.search(query).group(0)

                # 提取节点变量
                node_pattern = re.compile(r"\((\w+)[:\s]")
                nodes = node_pattern.findall(match_clause)

                # 查找RETURN子句
                return_pattern = re.compile(
                    r"RETURN\s+(.*?)(?:ORDER BY|LIMIT|$)", re.IGNORECASE | re.DOTALL
                )
                if return_pattern.search(query):
                    return_clause = return_pattern.search(query).group(1).strip()

                    # 检查是否需要添加WITH子句分步聚合
                    if len(nodes) > 2 and (
                        "count(" in return_clause.lower() or "collect(" in return_clause.lower()
                    ):
                        # 复杂查询使用分步聚合
                        # 提取用于聚合的变量
                        agg_pattern = re.compile(
                            r"(?:count|sum|avg|collect)\((\w+)\)", re.IGNORECASE
                        )
                        agg_vars = agg_pattern.findall(return_clause)

                        if agg_vars:
                            # 找到最后一个MATCH子句
                            last_match_pattern = re.compile(
                                r"(MATCH\s+.*?)(?:WITH|RETURN)", re.IGNORECASE | re.DOTALL
                            )
                            if last_match_pattern.search(query):
                                # 构建WITH子句，保留聚合所需变量
                                with_vars = list(set(agg_vars + nodes[:2]))
                                with_clause = f"WITH {', '.join(with_vars)} "

                                # 在最后一个MATCH和RETURN之间添加WITH子句
                                if "RETURN" in query:
                                    query = query.replace("RETURN", with_clause + "RETURN", 1)

        return query

    def _split_complex_query(self, query: str) -> str:
        """
        拆分复杂查询

        将复杂查询拆分为多个WITH子句，避免大型中间结果集

        Args:
            query: 原始查询

        Returns:
            优化后的查询
        """
        # 检查是否为复杂查询（多个MATCH、长路径等）
        complex_patterns = [
            r"MATCH.*MATCH.*MATCH",  # 3个或更多的MATCH
            r"\(.*\)-\[.*\]->.*-\[.*\]->.*-\[.*\]->",  # 3个或更多的关系
            r"WHERE.*AND.*AND",  # 3个或更多的条件
        ]

        is_complex = any(
            re.search(pattern, query, re.IGNORECASE | re.DOTALL) for pattern in complex_patterns
        )

        if not is_complex:
            return query

        # 计算添加WITH子句的位置
        with_positions = []

        # 在多个MATCH之间添加WITH
        match_positions = [m.start() for m in re.finditer(r"MATCH", query, re.IGNORECASE)]
        if len(match_positions) > 1:
            for i in range(1, len(match_positions)):
                # 查找上一个MATCH子句结束位置
                prev_match_end = query[match_positions[i - 1] : match_positions[i]].rfind(")")
                if prev_match_end > 0:
                    with_pos = match_positions[i - 1] + prev_match_end + 1
                    # 避免在已有WITH的地方再添加
                    if not re.search(
                        r"WITH\s+", query[with_pos : match_positions[i]], re.IGNORECASE
                    ):
                        with_positions.append(with_pos)

        # 在长路径中间添加WITH
        path_matches = list(
            re.finditer(r"\((\w+)\)(?:-\[.*?\]->){2,}", query, re.IGNORECASE | re.DOTALL)
        )
        for match in path_matches:
            path = match.group(0)
            # 查找路径中的节点变量
            node_vars = re.findall(r"\((\w+)\)", path)

            if len(node_vars) >= 3:
                # 在中间节点后添加WITH
                mid_point = len(node_vars) // 2
                mid_node = node_vars[mid_point]

                # 查找该中间节点在路径中的位置
                mid_pos = path.find(f"({mid_node})") + match.start() + len(f"({mid_node})")

                # 确保不在已有WITH的位置添加
                end_path_pos = match.end()
                if not re.search(r"WITH\s+", query[mid_pos:end_path_pos], re.IGNORECASE):
                    # 收集路径中所有变量
                    path_rel_vars = re.findall(r"\[(\w+)\]", path[: mid_pos - match.start()])
                    with_vars = node_vars[: mid_point + 1] + path_rel_vars
                    with_clause = f" WITH {', '.join(with_vars)} "
                    with_positions.append(mid_pos)

        # 按位置倒序排序，从后往前插入WITH子句
        with_positions.sort(reverse=True)

        # 构建优化后的查询
        optimized_query = query
        for pos in with_positions:
            # 收集需要传递的变量
            # 分析pos位置前后的子句找出所有变量
            before_part = optimized_query[:pos]
            after_part = optimized_query[pos:]

            # 收集之前定义的变量
            var_pattern = re.compile(r"\((\w+)[:\s)]|\[(\w+)[:\s)]")
            before_vars = [v for group in var_pattern.findall(before_part) for v in group if v]

            # 收集之后使用的变量
            used_pattern = re.compile(
                r"(?:WHERE|RETURN|ORDER BY).*?(?:\b(\w+)\b)", re.IGNORECASE | re.DOTALL
            )
            after_vars = used_pattern.findall(after_part)

            # 取交集获取需要传递的变量
            needed_vars = list(set(before_vars) & set(after_vars))

            if needed_vars:
                with_clause = f" WITH {', '.join(needed_vars)} "
                optimized_query = optimized_query[:pos] + with_clause + optimized_query[pos:]

        return optimized_query

    def _optimize_path_queries(self, query: str) -> str:
        """
        优化路径查询

        优化变长路径和复杂路径模式，提高查询效率

        Args:
            query: 原始查询

        Returns:
            优化后的查询
        """
        # 处理变长路径查询
        var_path_pattern = re.compile(r"-\[.*?\*(\d+)\.\.(\d+)\]->", re.IGNORECASE)

        if var_path_pattern.search(query):
            # 存在变长路径
            for match in var_path_pattern.finditer(query):
                min_len, max_len = match.groups()
                min_len, max_len = int(min_len), int(max_len)

                # 如果路径可能很长，添加LIMIT子句限制结果集
                if max_len > 3 and "LIMIT" not in query:
                    query += " LIMIT 1000"
                    break

                # 如果最小长度为0，考虑使用OPTIONAL MATCH
                if min_len == 0 and "OPTIONAL MATCH" not in query:
                    # 将MATCH替换为OPTIONAL MATCH
                    match_pos = query.upper().find("MATCH")
                    if match_pos >= 0 and query[match_pos - 9 : match_pos].upper() != "OPTIONAL ":
                        query = query[:match_pos] + "OPTIONAL " + query[match_pos:]

        # 优化复杂的最短路径查询
        shortest_path_pattern = re.compile(r"shortestPath\(.*?\)", re.IGNORECASE)
        if shortest_path_pattern.search(query):
            # 有最短路径查询，检查是否可以优化
            if "ORDER BY" in query and "WITH" not in query:
                # 添加WITH子句处理结果
                return_pattern = re.compile(
                    r"RETURN\s+(.*?)(?:ORDER BY|$)", re.IGNORECASE | re.DOTALL
                )
                if return_pattern.search(query):
                    return_vars = return_pattern.search(query).group(1).strip()

                    # 提取返回变量
                    var_pattern = re.compile(r"(\w+)(?:\s*,|\s*$|\s+AS)")
                    vars = var_pattern.findall(return_vars)

                    if vars:
                        # 构建WITH子句
                        with_clause = f"WITH {', '.join(vars)} "

                        # 在RETURN和ORDER BY之间添加WITH子句
                        query = query.replace("ORDER BY", with_clause + "ORDER BY")

        return query

    def _add_parallel_hints(self, query: str) -> str:
        """
        添加并行执行提示

        为适合并行执行的查询添加并行处理提示

        Args:
            query: 原始查询

        Returns:
            添加并行提示后的查询
        """
        # 检查查询是否适合并行执行
        if "MATCH" in query and (
            "UNION" in query
            or "FOREACH" in query
            or ("collect" in query.lower() and "unwind" in query.lower())
        ):
            # 添加并行处理提示
            if "CYPHER" not in query:
                query = "CYPHER runtime=parallel " + query

        return query

    def _apply_rewrite_rules(self, query: str, parameters: Optional[Dict[str, Any]] = None) -> str:
        """
        应用查询重写规则

        基于定义的规则模式重写查询，提高性能

        Args:
            query: 原始查询
            parameters: 查询参数

        Returns:
            重写后的查询
        """
        # 重写规则1: 使用UNWIND优化批量操作
        if parameters and any(isinstance(v, list) and len(v) > 10 for v in parameters.values()):
            for param_name, param_value in parameters.items():
                if isinstance(param_value, list) and len(param_value) > 10:
                    # 检查是否适合使用UNWIND
                    if f"${param_name}" in query and "UNWIND" not in query:
                        # 将IN操作重写为UNWIND
                        in_pattern = re.compile(rf"(\w+\.\w+)\s+IN\s+\${param_name}", re.IGNORECASE)
                        if in_pattern.search(query):
                            prop = in_pattern.search(query).group(1)
                            # 重写查询
                            unwind_clause = f"UNWIND ${param_name} AS _{param_name}_item "
                            where_replacement = f"{prop} = _{param_name}_item"

                            # 替换IN条件
                            query = in_pattern.sub(where_replacement, query)

                            # 添加UNWIND子句
                            if query.upper().startswith("MATCH"):
                                query = unwind_clause + query
                            else:
                                # 找到第一个MATCH的位置
                                match_pos = query.upper().find("MATCH")
                                if match_pos > 0:
                                    query = query[:match_pos] + unwind_clause + query[match_pos:]

        # 重写规则2: 使用FOREACH代替多次重复模式
        repeat_pattern = re.compile(
            r"(MATCH\s+\([^)]+\)-\[[^]]+\]->.*?\))[^;]*\1", re.IGNORECASE | re.DOTALL
        )
        if repeat_pattern.search(query):
            # 有重复模式，考虑使用FOREACH重写
            # 由于复杂性，简单标记但不进行自动重写
            if self.verbose_logging:
                logger.debug(f"查询包含重复模式，建议手动重写使用FOREACH: {query}")

        # 重写规则3: 优化大量OR条件
        or_pattern = re.compile(r"WHERE.*?((?:\s+OR\s+){3,})", re.IGNORECASE | re.DOTALL)
        if or_pattern.search(query):
            # 有大量OR条件，考虑使用UNION或IN代替
            or_count = len(re.findall(r"\bOR\b", query, re.IGNORECASE))
            if or_count > 5:
                # 尝试分析OR条件中的模式
                where_pattern = re.compile(
                    r"WHERE\s+(.*?)(?:WITH|RETURN|$)", re.IGNORECASE | re.DOTALL
                )
                if where_pattern.search(query):
                    where_clause = where_pattern.search(query).group(1).strip()
                    # 查找常见模式: prop = val1 OR prop = val2 OR ...
                    common_prop_pattern = re.compile(
                        r"(\w+\.\w+)\s*=\s*([^OR]+)(?:\s+OR\s+\1\s*=\s*[^OR]+)+", re.IGNORECASE
                    )
                    if common_prop_pattern.search(where_clause):
                        match = common_prop_pattern.search(where_clause)
                        prop = match.group(1)

                        # 提取所有值
                        values_pattern = re.compile(
                            rf"{re.escape(prop)}\s*=\s*([^OR]+)(?:\s+OR\s+|$)", re.IGNORECASE
                        )
                        values = [v.strip() for v in values_pattern.findall(where_clause)]

                        if len(values) >= 3:
                            # 替换为IN操作
                            in_clause = f"{prop} IN [{', '.join(values)}]"
                            # 替换OR条件
                            query = query.replace(match.group(0), in_clause)

        return query

    def _update_property_stats(self, query: str) -> None:
        """
        更新属性访问统计

        分析查询中的属性访问模式，更新统计信息

        Args:
            query: 原始查询
        """
        if not query:
            return

        # 查找WHERE子句中的条件
        where_pattern = re.compile(
            r"WHERE\s+(.*?)(?:WITH|RETURN|ORDER BY|$)", re.IGNORECASE | re.DOTALL
        )
        if where_pattern.search(query):
            where_clause = where_pattern.search(query).group(1).strip()

            # 查找条件中的属性
            prop_pattern = re.compile(r"(\w+)\.(\w+)\s*[=><]", re.IGNORECASE)
            for match in prop_pattern.findall(where_clause):
                node, prop = match

                # 更新属性访问统计
                prop_key = f"{node}.{prop}"
                self.property_access_stats[prop_key] += 1

                # 更新节点标签使用统计
                node_label_pattern = re.compile(rf"\({node}:(\w+)\)", re.IGNORECASE)
                if node_label_pattern.search(query):
                    label = node_label_pattern.search(query).group(1)
                    self.label_stats[label] += 1

        # 查找ORDER BY子句中的属性
        order_pattern = re.compile(r"ORDER BY\s+(.*?)(?:LIMIT|SKIP|$)", re.IGNORECASE | re.DOTALL)
        if order_pattern.search(query):
            order_clause = order_pattern.search(query).group(1).strip()

            # 查找ORDER BY中的属性
            prop_pattern = re.compile(r"(\w+)\.(\w+)", re.IGNORECASE)
            for match in prop_pattern.findall(order_clause):
                node, prop = match

                # 更新属性访问统计，排序属性权重更高
                prop_key = f"{node}.{prop}"
                self.property_access_stats[prop_key] += 2  # 排序属性权重加倍

    def _optimize_filters(self, query: str) -> str:
        """
        优化过滤条件

        根据查询模式优化过滤条件，提高查询性能

        Args:
            query: 原始查询

        Returns:
            优化过滤条件后的查询
        """
        # 优化IN操作符
        # 例如: id IN ["id1", "id2", ...] 优化为 id IN $id_list
        in_pattern = re.compile(r"(\w+)\s+IN\s+\[(.*?)\]", re.IGNORECASE)
        if in_pattern.search(query):
            query = in_pattern.sub(r"\1 IN $\1_list", query)

        # 优化多个AND条件
        # 添加括号提高优先级
        and_pattern = re.compile(r"((\w+)\s*=\s*.*?)\s+AND\s+((\w+)\s*=\s*.*?)", re.IGNORECASE)
        if and_pattern.search(query):
            query = and_pattern.sub(r"(\1) AND (\3)", query)

        # 优化IN条件 vs 多个等值条件
        # 如果有多个OR连接的等值条件，转换为IN操作
        # 例如: prop = "val1" OR prop = "val2" OR prop = "val3" --> prop IN ["val1", "val2", "val3"]
        where_pattern = re.compile(
            r"WHERE\s+(.*?)(?:WITH|RETURN|ORDER BY|$)", re.IGNORECASE | re.DOTALL
        )
        if where_pattern.search(query):
            where_clause = where_pattern.search(query).group(1).strip()

            # 查找常见模式: prop = val1 OR prop = val2 OR ...
            common_prop_pattern = re.compile(
                r"(\w+\.\w+)\s*=\s*([^OR]+)(?:\s+OR\s+\1\s*=\s*[^OR]+)+", re.IGNORECASE
            )
            if common_prop_pattern.search(where_clause):
                match = common_prop_pattern.search(where_clause)
                prop = match.group(1)

                # 提取所有值
                values_pattern = re.compile(
                    rf"{re.escape(prop)}\s*=\s*([^OR]+)(?:\s+OR\s+|$)", re.IGNORECASE
                )
                values = [v.strip() for v in values_pattern.findall(where_clause)]

                if len(values) >= 3:
                    # 替换为IN操作
                    in_clause = f"{prop} IN [{', '.join(values)}]"
                    # 替换OR条件
                    query = query.replace(match.group(0), in_clause)

        # 优化范围条件
        # 例如: prop >= val1 AND prop <= val2 --> val1 <= prop <= val2
        if "AND" in query:
            range_pattern = re.compile(
                r"(\w+\.\w+)\s*(>=|>)\s*([^AND]+)\s+AND\s+\1\s*(<=|<)\s*([^WHERE]+)", re.IGNORECASE
            )
            for match in range_pattern.finditer(query):
                prop, op1, val1, op2, val2 = match.groups()
                # 简化为范围条件
                range_clause = f"{val1.strip()} {op1} {prop} {op2} {val2.strip()}"
                query = query.replace(match.group(0), range_clause)

        return query

    def _optimize_returns(self, query: str) -> str:
        """
        优化返回结果

        Args:
            query: 原始查询

        Returns:
            优化返回结果后的查询
        """
        # 如果查询返回大量节点/关系，添加WITH子句进行中间处理
        if "RETURN" in query and "WITH" not in query and ("collect" not in query.lower()):
            # 在RETURN前添加WITH子句
            return_pattern = re.compile(r"(.*?)RETURN\s+(.*?)$", re.IGNORECASE | re.DOTALL)
            if return_pattern.search(query):
                match = return_pattern.search(query)
                return_vars = match.group(2).strip()

                # 提取返回变量
                var_pattern = re.compile(r"(\w+)(?:\s*,|\s*$)")
                vars = var_pattern.findall(return_vars)

                if vars:
                    # 构建WITH子句
                    with_clause = f"WITH {', '.join(vars)} "

                    # 替换
                    query = return_pattern.sub(r"\1" + with_clause + r"RETURN \2", query)

        return query

    def _add_query_limits(self, query: str) -> str:
        """
        添加查询限制

        Args:
            query: 原始查询

        Returns:
            添加查询限制后的查询
        """
        # 如果查询没有LIMIT，添加默认限制
        if "LIMIT" not in query:
            default_limit = self.config.get("default_limit", 1000)
            query = f"{query} LIMIT {default_limit}"

        return query
