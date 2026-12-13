"""
Neo4j查询监控系统

提供Neo4j查询性能监控、分析和优化建议功能。
此模块用于生产环境，帮助识别性能问题和优化查询。
"""

import json
import logging
import os
import re
import statistics
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple

# 导入Neo4j组件
from .neo4j_connection_manager import Neo4jConnectionManager
from .neo4j_optimizer import Neo4jOptimizer


# 配置日志
logger = logging.getLogger(__name__)


class Neo4jQueryMonitor:
    """
    Neo4j查询监控系统

    监控和分析Neo4j查询性能，提供优化建议。
    """

    # 单例模式
    _instance = None
    _lock = threading.Lock()

    def __new__(cls, *args: Any, **kwargs: Any) -> Any:
        """实现单例模式"""
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(
        self,
        connection_manager: Optional[Neo4jConnectionManager] = None,
        optimizer: Optional[Neo4jOptimizer] = None,
    ):
        """
        初始化查询监控系统

        Args:
            connection_manager: Neo4j连接管理器
            optimizer: Neo4j查询优化器
        """
        # 避免重复初始化
        if self._initialized:
            return

        # 设置连接管理器
        self.connection_manager = connection_manager or Neo4jConnectionManager()

        # 设置查询优化器
        self.optimizer = optimizer or Neo4jOptimizer()

        # 查询历史记录
        self.query_history = []

        # 查询统计
        self.query_stats = defaultdict(
            lambda: {
                "count": 0,
                "total_time": 0,
                "min_time": float("inf"),
                "max_time": 0,
                "times": [],
                "last_executed": None,
                "average_time": 0,
                "median_time": 0,
                "percentile_90": 0,
                "percentile_95": 0,
                "optimized": False,
                "optimization_suggested": False,
                "parameters": [],
            }
        )

        # 慢查询阈值（毫秒）
        self.slow_query_threshold = 500

        # 问题查询
        self.problematic_queries = set()

        # 最近的慢查询
        self.recent_slow_queries = []

        # 最大历史记录大小
        self.max_history_size = 1000

        # 最大参数样本数量
        self.max_param_samples = 10

        # 性能监控设置
        self.monitoring_enabled = True

        # 索引使用情况
        self.index_usage = {}

        # 启动日志分析线程
        self._start_log_analyzer()

        # 初始化优化建议线程
        self._start_optimization_advisor()

        # 收集索引使用情况
        self._collect_index_usage()

        self._initialized = True
        logger.info("Neo4j查询监控系统初始化完成")

    def _start_log_analyzer(self) -> None:
        """
        启动Neo4j日志分析线程

        分析Neo4j日志文件，提取查询信息和性能数据
        """

        def log_analyzer_task() -> None:
            logger.info("Neo4j日志分析线程已启动")

            # 获取Neo4j日志路径（取决于部署方式）
            log_file = os.environ.get("NEO4J_QUERY_LOG", "/var/lib/neo4j/logs/query.log")

            # 如果使用Docker部署，可能需要使用不同的路径
            if os.environ.get("DOCKER_DEPLOYMENT") == "true":
                log_file = "/logs/query.log"

            # 跟踪文件位置
            file_position = 0

            while True:
                try:
                    # 检查日志文件是否存在
                    if not os.path.isfile(log_file):
                        time.sleep(10)
                        continue

                    # 读取日志文件
                    with open(log_file, encoding="utf-8") as f:
                        # 移动到上次读取的位置
                        f.seek(file_position)

                        # 读取新内容
                        lines = f.readlines()

                        # 更新文件位置
                        file_position = f.tell()

                    # 分析日志行
                    for line in lines:
                        self._analyze_log_line(line)

                except Exception as e:
                    logger.error(f"日志分析出错: {e}")

                # 等待5秒
                time.sleep(5)

        # 创建并启动线程
        analyzer_thread = threading.Thread(target=log_analyzer_task, daemon=True)
        analyzer_thread.start()

    def _analyze_log_line(self, line: str) -> None:
        """
        分析日志行

        Args:
            line: 日志行文本
        """
        try:
            # 查询日志行示例：
            # 2023-04-30 12:34:56.789+0000 INFO  Query started: MATCH (n:Person) WHERE n.name = $name RETURN n {executable: ...}
            # 2023-04-30 12:34:56.889+0000 INFO  Query completed: MATCH (n:Person) WHERE n.name = $name RETURN n {runtime: ..., time: 100 ms, ...}

            # 提取查询完成记录
            match = re.search(r"Query completed: (.*) {.*time: (\d+) ms.*}", line)
            if match:
                query_text = match.group(1).strip()
                execution_time_ms = int(match.group(2))

                # 标准化查询文本（去除多余空白）
                normalized_query = self._normalize_query(query_text)

                # 记录查询
                self._record_query(normalized_query, execution_time_ms)
        except Exception as e:
            logger.error(f"分析日志行出错: {e}")

    def _normalize_query(self, query: str) -> str:
        """
        标准化查询文本

        移除多余空白，统一参数名称。

        Args:
            query: 原始查询文本

        Returns:
            标准化的查询文本
        """
        # 移除多余空白
        normalized = re.sub(r"\s+", " ", query).strip()

        # 替换参数值为占位符
        # 例如: {id: 123} -> {id: $param}
        normalized = re.sub(r"\{([^}]+):[^}]+\}", r"{$1: $param}", normalized)

        return normalized

    def _start_optimization_advisor(self) -> None:
        """
        启动查询优化建议线程

        定期分析查询性能，提供优化建议
        """

        def advisor_task() -> None:
            logger.info("查询优化建议线程已启动")

            while True:
                try:
                    # 分析慢查询
                    self._analyze_slow_queries()

                    # 分析索引使用情况
                    self._analyze_index_usage()

                    # 生成优化建议
                    self._generate_optimization_suggestions()

                except Exception as e:
                    logger.error(f"查询优化建议任务出错: {e}")

                # 每小时运行一次
                time.sleep(3600)

        # 创建并启动线程
        advisor_thread = threading.Thread(target=advisor_task, daemon=True)
        advisor_thread.start()

    def _record_query(self, query: str, execution_time_ms: int) -> None:
        """
        记录查询执行

        Args:
            query: 查询文本
            execution_time_ms: 执行时间(毫秒)
        """
        if not self.monitoring_enabled:
            return

        now = datetime.now()

        # 创建查询记录
        query_record = {
            "query": query,
            "execution_time_ms": execution_time_ms,
            "timestamp": now.isoformat(),
            "is_slow": execution_time_ms >= self.slow_query_threshold,
        }

        # 添加到历史记录
        self.query_history.append(query_record)

        # 限制历史记录大小
        if len(self.query_history) > self.max_history_size:
            self.query_history.pop(0)

        # 更新查询统计
        stats = self.query_stats[query]
        stats["count"] += 1
        stats["total_time"] += execution_time_ms
        stats["min_time"] = min(stats["min_time"], execution_time_ms)
        stats["max_time"] = max(stats["max_time"], execution_time_ms)
        stats["last_executed"] = now.isoformat()
        stats["times"].append(execution_time_ms)

        # 限制时间列表大小
        if len(stats["times"]) > self.max_history_size:
            stats["times"].pop(0)

        # 计算统计信息
        times = stats["times"]
        if times:
            stats["average_time"] = statistics.mean(times)
            stats["median_time"] = statistics.median(times)
            if len(times) >= 10:
                times_sorted = sorted(times)
                stats["percentile_90"] = times_sorted[int(len(times) * 0.9)]
                stats["percentile_95"] = times_sorted[int(len(times) * 0.95)]

        # 记录慢查询
        if execution_time_ms >= self.slow_query_threshold:
            self.recent_slow_queries.append(query_record)

            # 限制慢查询列表大小
            if len(self.recent_slow_queries) > 100:
                self.recent_slow_queries.pop(0)

            # 添加到问题查询集合
            self.problematic_queries.add(query)

            # 记录慢查询日志
            logger.warning(f"检测到慢查询: {execution_time_ms}ms - {query}")

    def _collect_index_usage(self) -> None:
        """
        收集索引使用情况
        """
        try:
            # 执行索引使用情况查询
            def get_index_usage(session: Any) -> Any:
                result = session.run(
                    """
                CALL db.indexes() YIELD name, type, labelsOrTypes, properties, state, uniqueness, provider, indexProvider
                RETURN name, type, labelsOrTypes, properties, state, uniqueness
                """
                )
                return [record.data() for record in result]

            # 执行查询
            indexes = self.connection_manager.execute_read(get_index_usage)

            # 更新索引使用情况
            self.index_usage = {
                index["name"]: {
                    "type": index["type"],
                    "labels": index["labelsOrTypes"],
                    "properties": index["properties"],
                    "state": index["state"],
                    "uniqueness": index["uniqueness"],
                    "last_checked": datetime.now().isoformat(),
                }
                for index in indexes
            }

            logger.info(f"收集了{len(indexes)}个索引的使用情况")

        except Exception as e:
            logger.error(f"收集索引使用情况出错: {e}")

    def _analyze_slow_queries(self) -> List[Dict[str, Any]]:
        """
        分析慢查询

        Returns:
            慢查询分析结果列表
        """
        slow_query_analysis = []

        for query in self.problematic_queries:
            try:
                stats = self.query_stats[query]

                # 跳过已优化的查询
                if stats["optimized"]:
                    continue

                # 分析查询
                analysis = self.optimizer.analyze_query(query)

                # 优化查询
                optimized_query = self.optimizer.optimize_query(query)

                # 记录分析结果
                result = {
                    "query": query,
                    "optimized_query": optimized_query,
                    "execution_count": stats["count"],
                    "average_time": stats["average_time"],
                    "max_time": stats["max_time"],
                    "analysis": analysis,
                    "optimization_hints": [],
                }

                # 添加优化提示
                if "optimization_hints" in analysis:
                    result["optimization_hints"] = analysis["optimization_hints"]

                # 将查询标记为已分析
                stats["optimization_suggested"] = True

                # 添加到分析结果
                slow_query_analysis.append(result)

                # 记录日志
                logger.info(f"分析慢查询: {query} -> {len(result['optimization_hints'])}条优化提示")

            except Exception as e:
                logger.error(f"分析慢查询出错: {query} - {e}")

        return slow_query_analysis

    def _analyze_index_usage(self) -> Dict[str, Any]:
        """
        分析索引使用情况

        Returns:
            索引使用分析结果
        """
        try:
            # 查询索引使用情况
            def get_index_usage_stats(session: Any) -> Any:
                result = session.run(
                    """
                CALL db.stats.retrieve('INDEXES USAGE')
                YIELD nodes
                RETURN nodes
                """
                )
                record = result.single()
                return record["nodes"] if record else {}

            # 执行查询
            usage_data = self.connection_manager.execute_read(get_index_usage_stats)

            # 分析使用情况
            index_analysis = {
                "unused_indexes": [],
                "most_used_indexes": [],
                "index_usage_data": usage_data,
            }

            # 查找未使用的索引
            for index_name, index_info in self.index_usage.items():
                index_id = index_name

                # 检查索引使用情况
                if str(index_id) not in usage_data or usage_data[str(index_id)].get("hits", 0) == 0:
                    index_analysis["unused_indexes"].append(
                        {
                            "name": index_name,
                            "labels": index_info["labels"],
                            "properties": index_info["properties"],
                        }
                    )

            # 排序找出最常用的索引
            if usage_data:
                sorted_indexes = sorted(
                    [(k, v.get("hits", 0)) for k, v in usage_data.items() if isinstance(v, dict)],
                    key=lambda x: x[1],
                    reverse=True,
                )

                # 获取前5个最常用的索引
                for index_id, hits in sorted_indexes[:5]:
                    index_name = None
                    index_info = None

                    # 查找索引名称
                    for name, info in self.index_usage.items():
                        if str(index_id) == name or str(index_id) == info.get("id"):
                            index_name = name
                            index_info = info
                            break

                    if index_name:
                        index_analysis["most_used_indexes"].append(
                            {
                                "name": index_name,
                                "hits": hits,
                                "labels": index_info["labels"] if index_info else [],
                                "properties": index_info["properties"] if index_info else [],
                            }
                        )

            # 记录日志
            logger.info(
                f"分析索引使用情况: {len(index_analysis['unused_indexes'])}个未使用索引, "
                f"{len(index_analysis['most_used_indexes'])}个常用索引"
            )

            return index_analysis

        except Exception as e:
            logger.error(f"分析索引使用情况出错: {e}")
            return {"error": str(e)}

    def _generate_optimization_suggestions(self) -> Dict[str, Any]:
        """
        生成查询优化建议

        Returns:
            优化建议
        """
        suggestions = {
            "slow_queries": self._analyze_slow_queries(),
            "index_usage": self._analyze_index_usage(),
            "suggested_indexes": [],
            "overall_recommendations": [],
        }

        try:
            # 获取查询模式
            query_patterns = set()
            for query in self.query_stats.keys():
                # 找出查询中的属性访问模式
                property_pattern = re.findall(r"(\w+)\.(\w+)\s*[=><]", query)
                for node, prop in property_pattern:
                    query_patterns.add((node, prop))

            # 与现有索引比较
            indexed_patterns = set()
            for index_info in self.index_usage.values():
                for label in index_info["labels"]:
                    for prop in index_info["properties"]:
                        indexed_patterns.add((label, prop))

            # 找出常用但未建索引的属性
            unindexed_patterns = query_patterns - indexed_patterns

            # 建议创建索引
            for node, prop in unindexed_patterns:
                # 统计属性使用频率
                usage_count = 0
                for query, stats in self.query_stats.items():
                    if f"{node}.{prop}" in query:
                        usage_count += stats["count"]

                # 如果使用频率高，则建议创建索引
                if usage_count >= 10:
                    suggestions["suggested_indexes"].append(
                        {
                            "node": node,
                            "property": prop,
                            "usage_count": usage_count,
                            "create_statement": f"CREATE INDEX {node}_{prop}_index FOR ({node}) ON ({node}.{prop})",
                        }
                    )

            # 排序建议的索引
            suggestions["suggested_indexes"].sort(key=lambda x: x["usage_count"], reverse=True)

            # 生成整体建议
            if suggestions["slow_queries"]:
                suggestions["overall_recommendations"].append(
                    f"发现{len(suggestions['slow_queries'])}个慢查询，建议优化这些查询以提高性能。"
                )

            if suggestions["index_usage"]["unused_indexes"]:
                suggestions["overall_recommendations"].append(
                    f"发现{len(suggestions['index_usage']['unused_indexes'])}个未使用的索引，考虑移除它们以减少维护成本。"
                )

            if suggestions["suggested_indexes"]:
                suggestions["overall_recommendations"].append(
                    f"建议为{len(suggestions['suggested_indexes'])}个常用属性创建索引，以加速查询。"
                )

            # 记录日志
            logger.info(
                f"生成优化建议: {len(suggestions['suggested_indexes'])}个建议的索引, "
                f"{len(suggestions['overall_recommendations'])}条整体建议"
            )

            return suggestions

        except Exception as e:
            logger.error(f"生成优化建议出错: {e}")
            suggestions["error"] = str(e)
            return suggestions

    def track_query(
        self, query: str, parameters: Optional[Dict[str, Any]] = None, execution_time_ms: int = None
    ) -> None:
        """
        手动跟踪查询执行

        Args:
            query: 查询文本
            parameters: 查询参数
            execution_time_ms: 执行时间(毫秒)
        """
        if not self.monitoring_enabled:
            return

        # 标准化查询
        normalized_query = self._normalize_query(query)

        # 记录参数（有限数量）
        if parameters:
            stats = self.query_stats[normalized_query]
            param_list = stats["parameters"]

            # 限制参数样本数量
            if len(param_list) < self.max_param_samples:
                param_list.append(parameters)

        # 如果提供了执行时间，则记录查询
        if execution_time_ms is not None:
            self._record_query(normalized_query, execution_time_ms)

    def wrap_query_execution(self, func: Any) -> Any:
        """
        包装查询执行函数，自动跟踪查询性能

        Args:
            func: 查询执行函数

        Returns:
            包装后的函数
        """

        def wrapped_function(*args: Any, **kwargs: Any) -> Any:
            query = None
            parameters = None

            # 提取查询和参数
            for arg in args:
                if isinstance(arg, str) and (
                    arg.strip().upper().startswith("MATCH")
                    or arg.strip().upper().startswith("CREATE")
                    or arg.strip().upper().startswith("MERGE")
                    or arg.strip().upper().startswith("RETURN")
                ):
                    query = arg
                    break

            if "query" in kwargs and isinstance(kwargs["query"], str):
                query = kwargs["query"]

            if "parameters" in kwargs and isinstance(kwargs["parameters"], dict):
                parameters = kwargs["parameters"]
            elif "params" in kwargs and isinstance(kwargs["params"], dict):
                parameters = kwargs["params"]

            # 如果找不到查询，则直接执行原函数
            if query is None:
                return func(*args, **kwargs)

            # 执行查询并计时
            start_time = time.time()
            try:
                result = func(*args, **kwargs)
                return result
            finally:
                # 计算执行时间
                execution_time_ms = int((time.time() - start_time) * 1000)

                # 记录查询
                self.track_query(query, parameters, execution_time_ms)

        return wrapped_function

    def get_stats(self) -> Dict[str, Any]:
        """
        获取查询监控统计信息

        Returns:
            统计信息
        """
        # 总查询数
        total_queries = sum(stats["count"] for stats in self.query_stats.values())

        # 慢查询数
        slow_query_count = len(self.problematic_queries)

        # 查询分布
        time_distribution = {
            "fast": 0,  # <50ms
            "medium": 0,  # 50-200ms
            "slow": 0,  # 200-500ms
            "very_slow": 0,  # >500ms
        }

        for query, stats in self.query_stats.items():
            avg_time = stats["average_time"]
            if avg_time < 50:
                time_distribution["fast"] += stats["count"]
            elif avg_time < 200:
                time_distribution["medium"] += stats["count"]
            elif avg_time < 500:
                time_distribution["slow"] += stats["count"]
            else:
                time_distribution["very_slow"] += stats["count"]

        # 计算百分比
        if total_queries > 0:
            for key in time_distribution:
                time_distribution[key + "_percent"] = time_distribution[key] / total_queries * 100

        # 最常用的10个查询
        top_queries = sorted(
            [(query, stats["count"]) for query, stats in self.query_stats.items()],
            key=lambda x: x[1],
            reverse=True,
        )[:10]

        # 最慢的10个查询
        slowest_queries = sorted(
            [
                (query, stats["average_time"])
                for query, stats in self.query_stats.items()
                if stats["count"] >= 5
            ],
            key=lambda x: x[1],
            reverse=True,
        )[:10]

        # 返回统计信息
        return {
            "total_queries": total_queries,
            "unique_queries": len(self.query_stats),
            "slow_queries": slow_query_count,
            "time_distribution": time_distribution,
            "top_queries": [{"query": q, "count": c} for q, c in top_queries],
            "slowest_queries": [{"query": q, "avg_time_ms": t} for q, t in slowest_queries],
            "recent_slow_queries": self.recent_slow_queries[-10:],
            "monitoring_enabled": self.monitoring_enabled,
            "index_count": len(self.index_usage),
        }

    def generate_report(self, report_file: str = None) -> Dict[str, Any]:
        """
        生成性能报告

        Args:
            report_file: 报告文件路径

        Returns:
            报告数据
        """
        # 获取统计信息
        stats = self.get_stats()

        # 分析慢查询
        slow_query_analysis = self._analyze_slow_queries()

        # 索引使用分析
        index_analysis = self._analyze_index_usage()

        # 生成优化建议
        optimization_suggestions = self._generate_optimization_suggestions()

        # 创建报告
        report = {
            "generated_at": datetime.now().isoformat(),
            "stats": stats,
            "slow_query_analysis": slow_query_analysis,
            "index_analysis": index_analysis,
            "optimization_suggestions": optimization_suggestions,
        }

        # 如果指定了报告文件，则保存报告
        if report_file:
            try:
                with open(report_file, "w", encoding="utf-8") as f:
                    json.dump(report, f, indent=2)
                logger.info(f"性能报告已保存到: {report_file}")
            except Exception as e:
                logger.error(f"保存性能报告失败: {e}")

        return report

    def set_slow_query_threshold(self, threshold_ms: int) -> None:
        """
        设置慢查询阈值

        Args:
            threshold_ms: 阈值(毫秒)
        """
        self.slow_query_threshold = threshold_ms
        logger.info(f"慢查询阈值已设置为: {threshold_ms}ms")

    def enable_monitoring(self, enabled: bool = True) -> None:
        """
        启用或禁用查询监控

        Args:
            enabled: 是否启用
        """
        self.monitoring_enabled = enabled
        status = "启用" if enabled else "禁用"
        logger.info(f"查询监控已{status}")

    def clear_history(self) -> None:
        """清除查询历史"""
        self.query_history = []
        self.recent_slow_queries = []
        self.problematic_queries = set()
        self.query_stats.clear()
        logger.info("查询历史已清除")

    def optimize_queries(self, queries: Optional[List[str]] = None) -> Dict[str, Dict[str, Any]]:
        """
        优化查询

        Args:
            queries: 要优化的查询列表，如果为None则优化所有慢查询

        Returns:
            优化结果
        """
        if queries is None:
            queries = list(self.problematic_queries)

        results = {}

        for query in queries:
            try:
                # 获取查询统计
                stats = self.query_stats.get(query)
                if not stats:
                    continue

                # 优化查询
                optimized_query = self.optimizer.optimize_query(query)

                # 更新统计信息
                stats["optimized"] = True
                stats["optimized_query"] = optimized_query

                # 记录结果
                results[query] = {
                    "original_query": query,
                    "optimized_query": optimized_query,
                    "average_time_ms": stats["average_time"],
                }

                logger.info(f"查询已优化: {query}")

            except Exception as e:
                logger.error(f"优化查询出错: {query} - {e}")
                results[query] = {"error": str(e)}

        return results

    def suggest_indexes(self) -> List[Dict[str, Any]]:
        """
        建议创建的索引

        Returns:
            索引建议列表
        """
        suggestions = self._generate_optimization_suggestions()
        return suggestions["suggested_indexes"]

    def create_suggested_index(self, node: str, property: str) -> bool:
        """
        创建建议的索引

        Args:
            node: 节点标签
            property: 属性名

        Returns:
            是否成功创建
        """
        try:
            # 构建索引创建语句
            index_name = f"{node}_{property}_index"
            create_statement = (
                f"CREATE INDEX {index_name} IF NOT EXISTS FOR ({node}) ON ({node}.{property})"
            )

            # 执行索引创建
            def create_index(session: Any) -> bool:
                session.run(create_statement)
                return True

            result = self.connection_manager.execute_write(create_index)

            # 更新索引使用情况
            self._collect_index_usage()

            logger.info(f"已创建索引: {index_name}")
            return result

        except Exception as e:
            logger.error(f"创建索引失败: {e}")
            return False

    def drop_unused_indexes(self) -> List[str]:
        """
        删除未使用的索引

        Returns:
            已删除的索引名称列表
        """
        try:
            # 分析索引使用情况
            index_analysis = self._analyze_index_usage()
            unused_indexes = index_analysis.get("unused_indexes", [])

            dropped_indexes = []

            for index in unused_indexes:
                index_name = index["name"]

                # 跳过系统索引
                if index_name.startswith("node_") or index_name.startswith("relationship_"):
                    continue

                # 删除索引
                def drop_index(session: Any, _name: Any = index_name) -> bool:
                    session.run(f"DROP INDEX {_name}")
                    return True

                try:
                    result = self.connection_manager.execute_write(drop_index)
                    if result:
                        dropped_indexes.append(index_name)
                        logger.info(f"已删除未使用的索引: {index_name}")
                except Exception as e:
                    logger.error(f"删除索引失败: {index_name} - {e}")

            # 更新索引使用情况
            self._collect_index_usage()

            return dropped_indexes

        except Exception as e:
            logger.error(f"删除未使用索引失败: {e}")
            return []

    def export_monitoring_data(self, file_path: str) -> bool:
        """
        导出监控数据

        Args:
            file_path: 文件路径

        Returns:
            是否成功导出
        """
        try:
            data = {
                "query_stats": {k: v for k, v in self.query_stats.items()},
                "index_usage": self.index_usage,
                "slow_query_threshold": self.slow_query_threshold,
                "problematic_queries": list(self.problematic_queries),
                "recent_slow_queries": self.recent_slow_queries,
            }

            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)

            logger.info(f"监控数据已导出到: {file_path}")
            return True

        except Exception as e:
            logger.error(f"导出监控数据失败: {e}")
            return False

    def import_monitoring_data(self, file_path: str) -> bool:
        """
        导入监控数据

        Args:
            file_path: 文件路径

        Returns:
            是否成功导入
        """
        try:
            with open(file_path, encoding="utf-8") as f:
                data = json.load(f)

            # 恢复数据
            self.query_stats = defaultdict(
                lambda: {
                    "count": 0,
                    "total_time": 0,
                    "min_time": float("inf"),
                    "max_time": 0,
                    "times": [],
                    "last_executed": None,
                    "average_time": 0,
                    "median_time": 0,
                    "percentile_90": 0,
                    "percentile_95": 0,
                    "optimized": False,
                    "optimization_suggested": False,
                    "parameters": [],
                }
            )

            for query, stats in data["query_stats"].items():
                self.query_stats[query].update(stats)

            self.index_usage = data["index_usage"]
            self.slow_query_threshold = data["slow_query_threshold"]
            self.problematic_queries = set(data["problematic_queries"])
            self.recent_slow_queries = data["recent_slow_queries"]

            logger.info(f"监控数据已从{file_path}导入")
            return True

        except Exception as e:
            logger.error(f"导入监控数据失败: {e}")
            return False


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )

    # 创建连接管理器
    import os

    from neo4j_connection_manager import Neo4jConnectionManager

    connection_manager = Neo4jConnectionManager(
        write_uri=os.environ.get("NEO4J_WRITE_URI", "bolt://localhost:7687"),
        username=os.environ.get("NEO4J_USERNAME", "neo4j"),
        password=os.environ.get("NEO4J_PASSWORD", ""),
    )

    # 创建查询监控器
    monitor = Neo4jQueryMonitor(connection_manager)

    try:
        # 包装查询执行函数
        wrapped_run_query = monitor.wrap_query_execution(connection_manager.run_cypher_query)

        # 执行一些查询
        wrapped_run_query("MATCH (n:Entity) RETURN count(n)", read_only=True)
        wrapped_run_query(
            "MATCH (n:Entity) WHERE n.name = $name RETURN n", {"name": "Test"}, read_only=True
        )

        # 获取统计信息
        stats = monitor.get_stats()
        print(f"查询统计: {stats}")

        # 生成报告
        report = monitor.generate_report("neo4j_performance_report.json")
        print(
            f"已生成性能报告: {len(report['optimization_suggestions']['suggested_indexes'])}个索引建议"
        )

        # 建议索引
        index_suggestions = monitor.suggest_indexes()
        print(f"索引建议: {index_suggestions}")

        # 优化慢查询
        optimized = monitor.optimize_queries()
        print(f"已优化{len(optimized)}个查询")

    finally:
        # 关闭连接
        connection_manager.close()
