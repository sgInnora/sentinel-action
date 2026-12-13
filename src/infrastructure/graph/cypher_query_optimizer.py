#!/usr/bin/env python3
"""
Cypher查询优化器

用于优化Neo4j Cypher查询语句，提高执行效率。
支持多种优化策略，包括索引提示、过滤条件优化、结果限制和返回结果优化等。
"""

import argparse
import logging
import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple


try:
    from neo4j import GraphDatabase

    NEO4J_AVAILABLE = True
except ImportError:
    NEO4J_AVAILABLE = False

# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


class CypherQueryOptimizer:
    """
    Cypher查询优化器

    提供多种优化策略，用于改进Cypher查询的性能。
    """

    def __init__(
        self, uri: str = None, username: str = None, password: str = None, database: str = None
    ):
        """
        初始化Cypher查询优化器

        Args:
            uri: Neo4j服务器URI
            username: 用户名
            password: 密码
            database: 数据库名称
        """
        self.driver = None
        self.database = database

        # 如果提供了连接信息，则连接Neo4j
        if uri and username and password:
            self._connect(uri, username, password)

        # 优化规则集合
        self.optimization_rules = [
            self._add_index_hints,
            self._optimize_filters,
            self._optimize_returns,
            self._add_query_limits,
            self._optimize_path_patterns,
            self._optimize_projections,
            self._optimize_aggregations,
            self._add_query_planner_hints,
        ]

        # 查询执行统计信息
        self.query_stats = {}

    def _connect(self, uri: str, username: str, password: str) -> None:
        """
        连接Neo4j数据库

        Args:
            uri: Neo4j服务器URI
            username: 用户名
            password: 密码
        """
        if not NEO4J_AVAILABLE:
            logger.error("未安装Neo4j Python驱动，无法连接数据库")
            return

        try:
            self.driver = GraphDatabase.driver(uri, auth=(username, password))
            # 验证连接
            with self.driver.session(database=self.database) as session:
                session.run("RETURN 1")
            logger.info(f"成功连接到Neo4j服务器: {uri}")
        except Exception as e:
            logger.error(f"连接Neo4j数据库失败: {e}")
            self.driver = None

    def optimize(self, query: str, parameters: Optional[Dict[str, Any]] = None) -> str:
        """
        优化Cypher查询

        应用一系列优化规则，改进查询性能。

        Args:
            query: 原始Cypher查询
            parameters: 查询参数

        Returns:
            优化后的Cypher查询
        """
        if not query:
            return query

        # 规范化查询（移除多余空白）
        optimized_query = self._normalize_query(query)

        # 应用每个优化规则
        for rule in self.optimization_rules:
            try:
                optimized_query = rule(optimized_query, parameters)
            except Exception as e:
                logger.warning(f"应用优化规则 {rule.__name__} 时出错: {e}")

        # 再次规范化
        optimized_query = self._normalize_query(optimized_query)

        return optimized_query

    def _normalize_query(self, query: str) -> str:
        """
        规范化查询

        移除多余空白，但保留基本格式。

        Args:
            query: 原始查询

        Returns:
            规范化的查询
        """
        # 移除开头和结尾的空白
        normalized = query.strip()

        # 将多个空白字符替换为单个空格（但保留换行）
        normalized = re.sub(r"[ \t]+", " ", normalized)

        # 确保关键字周围有空格
        for keyword in [
            "MATCH",
            "WHERE",
            "RETURN",
            "ORDER BY",
            "LIMIT",
            "WITH",
            "SKIP",
            "CREATE",
            "MERGE",
            "SET",
            "DELETE",
            "REMOVE",
            "USING",
        ]:
            # 替换前后没有空格的关键字
            normalized = re.sub(
                r"([^\s])(" + keyword + r")([^\s])", r"\1 \2 \3", normalized, flags=re.IGNORECASE
            )

            # 确保关键字后有空格
            normalized = re.sub(
                r"(" + keyword + r")([^\s])", r"\1 \2", normalized, flags=re.IGNORECASE
            )

            # 确保关键字前有空格
            normalized = re.sub(
                r"([^\s])(" + keyword + r")", r"\1 \2", normalized, flags=re.IGNORECASE
            )

        return normalized

    def _add_index_hints(self, query: str, parameters: Optional[Dict[str, Any]] = None) -> str:
        """
        添加索引提示

        在MATCH语句中添加USING INDEX提示，利用现有索引。

        Args:
            query: 原始查询
            parameters: 查询参数

        Returns:
            添加索引提示后的查询
        """
        if not parameters:
            return query

        # 查找基于ID的查询条件
        id_params = [k for k in parameters.keys() if k.endswith("_id") or k == "id"]

        # 如果没有ID参数，直接返回原查询
        if not id_params:
            return query

        modified_query = query

        # 针对每个ID参数添加索引提示
        for param_name in id_params:
            # 找出可能的节点变量名
            node_var = param_name.replace("_id", "")
            if node_var == param_name:  # 如果参数就是'id'
                # 尝试从查询中提取节点变量
                node_vars = self._extract_node_variables(query)
                if node_vars:
                    node_var = node_vars[0]  # 使用第一个找到的节点变量

            # 寻找匹配的MATCH子句
            match_pattern = re.compile(
                r"(MATCH\s+.*?\(" + node_var + r"[^)]*\).*?)(?:WHERE|RETURN|WITH|CREATE|MERGE|$)",
                re.IGNORECASE | re.DOTALL,
            )

            match = match_pattern.search(query)
            if match:
                # 构建索引提示
                index_hint = f" USING INDEX {node_var}:Entity({param_name})"

                # 在MATCH子句后添加提示
                insert_pos = match.end(1)
                modified_query = (
                    modified_query[:insert_pos] + index_hint + modified_query[insert_pos:]
                )

        return modified_query

    def _extract_node_variables(self, query: str) -> List[str]:
        """
        从查询中提取节点变量

        Args:
            query: Cypher查询

        Returns:
            节点变量列表
        """
        # 寻找形如 (var) 或 (var:Label) 的模式
        pattern = r"\((\w+)(?:\:\w+)?\)"
        return re.findall(pattern, query)

    def _optimize_filters(self, query: str, parameters: Optional[Dict[str, Any]] = None) -> str:
        """
        优化过滤条件

        优化WHERE子句中的过滤条件，添加括号提高优先级和可读性。

        Args:
            query: 原始查询
            parameters: 查询参数

        Returns:
            优化过滤条件后的查询
        """
        # 查找WHERE子句
        where_pattern = re.compile(
            r"(WHERE\s+)(.*?)(\s+(?:RETURN|WITH|ORDER|LIMIT|SKIP|$))", re.IGNORECASE | re.DOTALL
        )

        def optimize_condition(match: Any) -> Any:
            where_keyword = match.group(1)
            conditions = match.group(2)
            end_part = match.group(3)

            # 优化AND条件 - 添加括号
            conditions = re.sub(
                r"(\w+\.\w+\s*[=!<>]+\s*[^AND\s]+)\s+AND\s+(\w+\.\w+\s*[=!<>]+\s*[^AND\s]+)",
                r"(\1) AND (\2)",
                conditions,
            )

            # 优化OR条件 - 添加括号
            conditions = re.sub(
                r"(\w+\.\w+\s*[=!<>]+\s*[^OR\s]+)\s+OR\s+(\w+\.\w+\s*[=!<>]+\s*[^OR\s]+)",
                r"(\1) OR (\2)",
                conditions,
            )

            # 优化IN操作符 - 使用参数
            if parameters:
                for param_name, param_value in parameters.items():
                    if isinstance(param_value, list):
                        conditions = re.sub(
                            r"(\w+\.\w+)\s+IN\s+\[(.*?)\]", rf"\1 IN ${param_name}", conditions
                        )

            return where_keyword + conditions + end_part

        return where_pattern.sub(optimize_condition, query)

    def _optimize_returns(self, query: str, parameters: Optional[Dict[str, Any]] = None) -> str:
        """
        优化返回结果

        添加WITH子句进行中间处理，可以提高复杂查询的性能。

        Args:
            query: 原始查询
            parameters: 查询参数

        Returns:
            优化返回结果后的查询
        """
        # 如果查询已经包含WITH子句，或者它是一个简单的查询，则不添加
        if "WITH" in query.upper() or query.count("RETURN") <= 1:
            return query

        # 查找RETURN子句并提取返回变量
        return_pattern = re.compile(
            r"(RETURN\s+)(.*?)(\s+(?:ORDER|LIMIT|SKIP|$))", re.IGNORECASE | re.DOTALL
        )

        def add_with_clause(match: Any) -> Any:
            return_keyword = match.group(1)
            return_items = match.group(2)
            end_part = match.group(3)

            # 如果RETURN子句包含函数调用或聚合函数，则不添加WITH
            if re.search(r"(count|sum|avg|min|max|collect)\s*\(", return_items, re.IGNORECASE):
                return return_keyword + return_items + end_part

            # 提取返回变量
            # 处理 "as" 别名
            items = []
            for item in return_items.split(","):
                item = item.strip()
                alias_match = re.search(r"(.*?)\s+[aA][sS]\s+(\w+)", item)
                if alias_match:
                    items.append(alias_match.group(2))  # 使用别名
                else:
                    items.append(item)  # 使用原变量名

            # 构建WITH子句
            with_clause = f"WITH {', '.join(items)} "

            return with_clause + return_keyword + return_items + end_part

        return return_pattern.sub(add_with_clause, query)

    def _add_query_limits(self, query: str, parameters: Optional[Dict[str, Any]] = None) -> str:
        """
        添加查询限制

        如果查询没有LIMIT子句，添加默认限制以防止返回过多结果。

        Args:
            query: 原始查询
            parameters: 查询参数

        Returns:
            添加限制后的查询
        """
        # 如果查询已经包含LIMIT子句，则不添加
        if re.search(r"\bLIMIT\s+\d+", query, re.IGNORECASE):
            return query

        # 检查是否是修改查询（CREATE, MERGE, DELETE等）
        if re.search(r"\b(CREATE|MERGE|DELETE|REMOVE|SET)\b", query, re.IGNORECASE):
            return query  # 修改查询不添加LIMIT

        # 添加默认限制
        default_limit = 1000
        return f"{query} LIMIT {default_limit}"

    def _optimize_path_patterns(
        self, query: str, parameters: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        优化路径模式

        优化复杂的路径模式，特别是使用可变长度路径的查询。

        Args:
            query: 原始查询
            parameters: 查询参数

        Returns:
            优化路径模式后的查询
        """
        # 优化无界可变长度路径
        # 将 -[*]-> 替换为 -[*1..5]-> 以限制搜索深度
        unbounded_pattern = r"-\[\s*\*\s*\]->"
        bounded_pattern = r"-[*1..5]->"

        if re.search(unbounded_pattern, query):
            logger.info("优化无界可变长度路径")
            query = re.sub(unbounded_pattern, bounded_pattern, query)

        # 优化大范围可变长度路径
        # 例如 -[*1..20]-> 替换为更合理的范围
        large_range_pattern = r"-\[\s*\*\s*\d+\s*\.\.\s*(\d+)\s*\]->"

        def limit_path_length(match: Any) -> str:
            max_length = int(match.group(1))
            if max_length > 5:
                # 限制为更合理的长度
                return "-[*1..5]->"
            return match.group(0)

        return re.sub(large_range_pattern, limit_path_length, query)

    def _optimize_projections(self, query: str, parameters: Optional[Dict[str, Any]] = None) -> str:
        """
        优化投影

        优化RETURN子句，只返回必要的属性而不是整个节点。

        Args:
            query: 原始查询
            parameters: 查询参数

        Returns:
            优化投影后的查询
        """
        # 查找RETURN子句
        return_pattern = re.compile(
            r"(RETURN\s+)(.*?)(\s+(?:ORDER|LIMIT|SKIP|$))", re.IGNORECASE | re.DOTALL
        )

        def optimize_projection(match: Any) -> Any:
            return_keyword = match.group(1)
            return_items = match.group(2)
            end_part = match.group(3)

            # 如果返回整个节点，考虑只返回必要的属性
            # 但前提是查询不是用于探索或不确定用途的
            # 这需要具体的业务逻辑判断，此处仅作示例

            # 如果RETURN中只有单个节点变量，可能表示用户想要节点的所有信息
            if re.match(r"^\s*\w+\s*$", return_items):
                return return_keyword + return_items + end_part

            return return_keyword + return_items + end_part

        return return_pattern.sub(optimize_projection, query)

    def _optimize_aggregations(
        self, query: str, parameters: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        优化聚合操作

        优化聚合函数和分组操作。

        Args:
            query: 原始查询
            parameters: 查询参数

        Returns:
            优化聚合操作后的查询
        """
        # 对于包含聚合函数的查询，确保使用WITH进行预过滤
        if re.search(r"\b(count|sum|avg|min|max|collect)\s*\(", query, re.IGNORECASE):
            # 查找MATCH到RETURN之间的部分
            match_to_return_pattern = re.compile(
                r"(MATCH\s+.*?)(\s+RETURN\s+.*?\b(count|sum|avg|min|max|collect)\s*\()",
                re.IGNORECASE | re.DOTALL,
            )

            def add_with_prefilter(match: Any) -> Any:
                match_part = match.group(1)
                return_part = match.group(2)

                # 如果没有WITH子句和WHERE过滤，添加一个基本过滤
                if "WITH" not in match_part.upper() and "WHERE" not in match_part.upper():
                    # 提取节点变量
                    node_vars = self._extract_node_variables(match_part)
                    if node_vars:
                        # 添加WITH子句进行预过滤
                        with_clause = f" WITH {', '.join(node_vars)} "
                        return match_part + with_clause + return_part

                return match_part + return_part

            query = match_to_return_pattern.sub(add_with_prefilter, query)

        return query

    def _add_query_planner_hints(
        self, query: str, parameters: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        添加查询规划器提示

        为复杂查询添加查询规划器提示，帮助优化器做出更好的决策。

        Args:
            query: 原始查询
            parameters: 查询参数

        Returns:
            添加查询规划器提示后的查询
        """
        # 添加join策略提示
        # 对于涉及多个关系的复杂查询，可以提示使用特定的join策略
        if query.upper().count("MATCH") > 1:
            # 如果有多个MATCH子句，可能需要指定join策略
            # 但这需要根据实际查询和数据特点来决定
            # 此处仅作示例，实际应用中需要更复杂的逻辑
            pass

        return query

    def analyze_query(
        self, query: str, parameters: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析查询执行计划

        执行EXPLAIN命令获取查询执行计划并分析。

        Args:
            query: 原始查询
            parameters: 查询参数

        Returns:
            分析结果
        """
        if not self.driver:
            return {"error": "未连接到Neo4j数据库"}

        try:
            with self.driver.session(database=self.database) as session:
                # 执行EXPLAIN命令
                explain_query = f"EXPLAIN {query}"
                result = session.run(explain_query, parameters or {})

                # 获取执行计划
                summary = result.consume()
                plan = summary.plan

                # 分析执行计划
                analysis = {
                    "original_query": query,
                    "plan_operator": plan.operator_type if hasattr(plan, "operator_type") else None,
                    "identifiers": list(plan.identifiers) if hasattr(plan, "identifiers") else [],
                    "estimated_rows": (
                        plan.estimated_rows if hasattr(plan, "estimated_rows") else None
                    ),
                    "children": [],
                }

                # 分析子计划
                if hasattr(plan, "children"):
                    for child in plan.children:
                        child_analysis = {
                            "operator": (
                                child.operator_type if hasattr(child, "operator_type") else None
                            ),
                            "identifiers": (
                                list(child.identifiers) if hasattr(child, "identifiers") else []
                            ),
                            "estimated_rows": (
                                child.estimated_rows if hasattr(child, "estimated_rows") else None
                            ),
                        }
                        analysis["children"].append(child_analysis)

                # 提取索引使用情况
                index_usage = []
                if hasattr(summary, "plan"):
                    plan_str = str(summary.plan)
                    index_usage_pattern = r"IndexSeek\(.*?\)"
                    index_usage = re.findall(index_usage_pattern, plan_str)

                analysis["index_usage"] = index_usage

                # 提取提示信息
                optimization_hints = self._generate_optimization_hints(analysis)
                analysis["optimization_hints"] = optimization_hints

                return analysis

        except Exception as e:
            logger.error(f"分析查询时出错: {e}")
            return {"error": str(e)}

    def _generate_optimization_hints(self, analysis: Dict[str, Any]) -> List[str]:
        """
        根据执行计划分析生成优化提示

        Args:
            analysis: 执行计划分析结果

        Returns:
            优化提示列表
        """
        hints = []

        # 检查索引使用情况
        if not analysis.get("index_usage"):
            hints.append("查询未使用索引。考虑为频繁查询的属性创建索引。")

        # 检查预估行数
        estimated_rows = analysis.get("estimated_rows", 0)
        if estimated_rows and estimated_rows > 1000:
            hints.append(f"查询可能返回大量行({estimated_rows})。考虑使用LIMIT子句限制结果数量。")

        # 检查操作符
        operator = analysis.get("plan_operator")
        if operator == "AllNodesScan" or operator == "DirectedAllRelationshipsScan":
            hints.append(f"查询使用了全表扫描({operator})。增加筛选条件并使用索引可提高性能。")

        # 检查子计划
        for child in analysis.get("children", []):
            child_operator = child.get("operator")
            if child_operator in ["CartesianProduct", "NodeHashJoin"]:
                hints.append(
                    f"查询使用了可能低效的操作符({child_operator})。检查关系模式是否正确连接。"
                )

        return hints

    def benchmark_queries(
        self, queries: List[Tuple[str, Dict[str, Any]]], runs: int = 3
    ) -> Dict[str, Dict[str, Any]]:
        """
        基准测试多个查询

        比较原始查询和优化查询的性能。

        Args:
            queries: 查询列表，每项包含(查询, 参数)
            runs: 运行次数

        Returns:
            测试结果
        """
        if not self.driver:
            return {"error": "未连接到Neo4j数据库"}

        results = {}

        for i, (query, params) in enumerate(queries):
            query_name = f"query_{i + 1}"
            logger.info(f"基准测试查询 {query_name}")

            # 优化查询
            optimized_query = self.optimize(query, params)

            # 测试原始查询
            original_times = []
            original_result_count = 0

            try:
                with self.driver.session(database=self.database) as session:
                    # 预热
                    result = session.run(query, params)
                    original_result_count = len(list(result))

                    # 多次运行
                    for _ in range(runs):
                        start_time = time.time()
                        result = session.run(query, params)
                        list(result)  # 消费结果
                        end_time = time.time()
                        original_times.append(end_time - start_time)
            except Exception as e:
                logger.error(f"测试原始查询时出错: {e}")
                continue

            # 测试优化查询
            optimized_times = []
            optimized_result_count = 0

            try:
                with self.driver.session(database=self.database) as session:
                    # 预热
                    result = session.run(optimized_query, params)
                    optimized_result_count = len(list(result))

                    # 多次运行
                    for _ in range(runs):
                        start_time = time.time()
                        result = session.run(optimized_query, params)
                        list(result)  # 消费结果
                        end_time = time.time()
                        optimized_times.append(end_time - start_time)
            except Exception as e:
                logger.error(f"测试优化查询时出错: {e}")
                continue

            # 计算统计数据
            avg_original = sum(original_times) / len(original_times)
            avg_optimized = sum(optimized_times) / len(optimized_times)

            # 计算改进百分比
            improvement = (
                (avg_original - avg_optimized) / avg_original * 100 if avg_original > 0 else 0
            )

            # 记录结果
            results[query_name] = {
                "original_query": query,
                "optimized_query": optimized_query,
                "original_time": avg_original,
                "optimized_time": avg_optimized,
                "improvement_percentage": improvement,
                "original_result_count": original_result_count,
                "optimized_result_count": optimized_result_count,
                "runs": runs,
            }

            logger.info(f"查询 {query_name} 改进: {improvement:.2f}%")

        return results

    def suggest_indexes(self, queries: List[str]) -> List[str]:
        """
        为一组查询推荐索引

        分析查询并推荐可能有用的索引。

        Args:
            queries: 查询列表

        Returns:
            推荐的索引创建语句
        """
        if not queries:
            return []

        # 存储可能需要索引的属性
        indexable_properties = set()

        # 分析每个查询
        for query in queries:
            # 查找WHERE子句中的条件
            where_pattern = re.compile(
                r"WHERE\s+(.*?)(?:RETURN|WITH|ORDER|LIMIT|SKIP|$)", re.IGNORECASE | re.DOTALL
            )

            where_match = where_pattern.search(query)
            if where_match:
                where_clause = where_match.group(1)

                # 查找属性条件，如 n.property = value
                prop_pattern = r"(\w+)\.(\w+)\s*[=!<>]"
                for match in re.finditer(prop_pattern, where_clause):
                    node_var = match.group(1)
                    property_name = match.group(2)

                    # 如果不是id属性（通常已有索引）
                    if property_name != "id":
                        # 尝试从查询中找出节点的标签
                        label_pattern = r"\(" + node_var + r":(\w+)"
                        label_match = re.search(label_pattern, query)
                        label = label_match.group(1) if label_match else "Entity"

                        indexable_properties.add((label, property_name))

        # 生成索引创建语句
        index_suggestions = []
        for label, property_name in indexable_properties:
            index_name = f"{label.lower()}_{property_name}_idx"
            create_statement = f"CREATE INDEX {index_name} FOR (n:{label}) ON (n.{property_name})"
            index_suggestions.append(create_statement)

        return index_suggestions

    def close(self) -> None:
        """关闭Neo4j连接"""
        if self.driver:
            self.driver.close()
            logger.info("已关闭Neo4j连接")


def main() -> None:
    """主函数"""
    parser = argparse.ArgumentParser(description="Neo4j Cypher查询优化器")
    parser.add_argument("--query", help="要优化的Cypher查询")
    parser.add_argument("--query-file", help="包含要优化的查询的文件")
    parser.add_argument("--uri", default="bolt://192.168.80.2:7687", help="Neo4j服务器URI")
    parser.add_argument("--username", default="neo4j", help="Neo4j用户名")
    parser.add_argument("--password", default="password", help="Neo4j密码")
    parser.add_argument("--database", help="Neo4j数据库名称")
    parser.add_argument("--analyze", action="store_true", help="分析查询执行计划")

    args = parser.parse_args()

    # 获取要优化的查询
    query = args.query
    if args.query_file:
        try:
            with open(args.query_file, encoding="utf-8") as f:
                query = f.read()
        except Exception as e:
            print(f"读取查询文件时出错: {e}")
            return

    if not query:
        print("请提供要优化的查询")
        return

    # 初始化优化器
    optimizer = CypherQueryOptimizer(args.uri, args.username, args.password, args.database)

    # 优化查询
    optimized_query = optimizer.optimize(query)

    print(f"原始查询:\n{query}\n")
    print(f"优化查询:\n{optimized_query}\n")

    # 分析查询执行计划
    if args.analyze:
        analysis = optimizer.analyze_query(query)

        print("查询分析:")
        if "error" in analysis:
            print(f"分析错误: {analysis['error']}")
        else:
            print(f"  - 预估行数: {analysis.get('estimated_rows')}")
            print(f"  - 操作符: {analysis.get('plan_operator')}")
            print(f"  - 索引使用: {analysis.get('index_usage') or '无'}")

            if analysis.get("optimization_hints"):
                print("\n优化提示:")
                for i, hint in enumerate(analysis["optimization_hints"], 1):
                    print(f"  {i}. {hint}")

    # 关闭连接
    optimizer.close()


if __name__ == "__main__":
    main()
