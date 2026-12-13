#!/usr/bin/env python3
"""
Neo4j 查询监控系统

该脚本用于监控Neo4j查询性能，识别慢查询，并提供优化建议。
支持实时监控、历史性能分析以及自动生成优化建议。

功能:
1. 监控活动查询和性能指标
2. 识别和分析慢查询
3. 提供查询优化建议
4. 生成性能报告和可视化
5. 发送警报通知
6. 查询日志分析

使用方法:
    python query_monitor.py --mode live         # 实时监控模式
    python query_monitor.py --mode analyze      # 查询分析模式
    python query_monitor.py --mode optimize     # 优化建议模式
    python query_monitor.py --mode report       # 生成报告模式
    python query_monitor.py --mode all          # 执行所有操作
"""

import argparse
import csv
import json
import logging
import os
import re
import sys
import threading
import time

import matplotlib


matplotlib.use("Agg")  # 防止在无图形界面环境下报错
from collections import Counter, defaultdict
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import matplotlib.pyplot as plt


# 添加项目根目录到系统路径
script_dir = os.path.dirname(os.path.abspath(__file__))
project_root = os.path.abspath(os.path.join(script_dir, "..", ".."))
sys.path.insert(0, project_root)

# 导入连接池管理器
from src.infrastructure.graph.core.neo4j_connection_pool import ConnectionMode, Neo4jConnectionPool


# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.FileHandler(os.path.join(script_dir, "query_monitor.log")),
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger("QueryMonitor")


class Neo4jQueryMonitor:
    """Neo4j查询监控系统，监控和分析查询性能"""

    def __init__(self, conn_pool: Optional[Neo4jConnectionPool] = None) -> None:
        """
        初始化查询监控器

        Args:
            conn_pool: Neo4j连接池实例
        """
        self.conn_pool = conn_pool or Neo4jConnectionPool()
        self.report_dir = os.path.join(script_dir, "reports")
        os.makedirs(self.report_dir, exist_ok=True)

        # 监控配置
        self.slow_query_threshold_ms = 500  # 慢查询阈值(毫秒)
        self.history_retention_days = 7  # 历史数据保留天数
        self.monitoring_interval_sec = 10  # 监控间隔(秒)
        self.max_query_collect = 1000  # 最大收集查询数量

        # 存储活动查询和历史查询
        self.active_queries = []
        self.slow_queries = []
        self.query_history = []
        self.query_patterns = defaultdict(list)  # 查询模式 -> 查询列表

        # 监控线程控制
        self.stop_monitoring = threading.Event()
        self.monitoring_thread = None

    def start_live_monitoring(self) -> None:
        """启动实时监控"""
        if self.monitoring_thread and self.monitoring_thread.is_alive():
            logger.warning("监控线程已在运行")
            return

        self.stop_monitoring.clear()
        self.monitoring_thread = threading.Thread(target=self._monitoring_loop)
        self.monitoring_thread.daemon = True
        self.monitoring_thread.start()
        logger.info(f"已启动查询监控，间隔: {self.monitoring_interval_sec}秒")

    def stop_live_monitoring(self) -> None:
        """停止实时监控"""
        if not self.monitoring_thread or not self.monitoring_thread.is_alive():
            logger.warning("监控线程未在运行")
            return

        self.stop_monitoring.set()
        self.monitoring_thread.join(timeout=10)
        logger.info("已停止查询监控")

    def _monitoring_loop(self) -> None:
        """监控循环"""
        while not self.stop_monitoring.is_set():
            try:
                # 获取活动查询
                self.active_queries = self.get_active_queries()

                # 识别慢查询
                slow_queries = [
                    q
                    for q in self.active_queries
                    if q.get("elapsedTimeMillis", 0) > self.slow_query_threshold_ms
                ]

                if slow_queries:
                    # 记录慢查询
                    self.slow_queries.extend(slow_queries)
                    # 限制慢查询历史记录数量
                    if len(self.slow_queries) > self.max_query_collect:
                        self.slow_queries = self.slow_queries[-self.max_query_collect :]

                    # 分析慢查询模式
                    for query in slow_queries:
                        query_text = query.get("query", "")
                        pattern = self._extract_query_pattern(query_text)
                        self.query_patterns[pattern].append(query)

                    # 记录日志
                    logger.warning(f"发现 {len(slow_queries)} 个慢查询")
                    for i, query in enumerate(slow_queries):
                        logger.warning(
                            f"慢查询 #{i + 1}: {query.get('query', '')} - 已运行: {query.get('elapsedTimeMillis', 0)}毫秒"
                        )

                # 监控指标
                metrics = self.get_database_metrics()
                logger.debug(f"数据库指标: {metrics}")

                # 等待下一个监控周期
                self.stop_monitoring.wait(self.monitoring_interval_sec)

            except Exception as e:
                logger.error(f"监控循环发生错误: {e}", exc_info=True)
                time.sleep(self.monitoring_interval_sec)

    def get_active_queries(self) -> List[Dict[str, Any]]:
        """
        获取当前活动查询列表

        Returns:
            活动查询列表
        """
        try:
            with self.conn_pool.get_session(mode=ConnectionMode.READ_ONLY) as session:
                result = session.run("CALL db.listQueries()")
                queries = [dict(record) for record in result]

                # 添加时间戳
                timestamp = datetime.now().isoformat()
                for query in queries:
                    query["timestamp"] = timestamp

                return queries

        except Exception as e:
            logger.error(f"获取活动查询失败: {e}")
            return []

    def get_database_metrics(self) -> Dict[str, Any]:
        """
        获取数据库指标

        Returns:
            数据库指标字典
        """
        metrics = {
            "timestamp": datetime.now().isoformat(),
            "database_stats": {},
            "memory_stats": {},
            "transaction_stats": {},
            "cache_stats": {},
        }

        try:
            with self.conn_pool.get_session(mode=ConnectionMode.READ_ONLY) as session:
                # 数据库基本统计
                result = session.run("CALL db.stats.retrieve()")
                stats = result.single()
                if stats and stats[0]:
                    metrics["database_stats"] = stats[0]

                # 内存使用
                result = session.run("CALL dbms.memory()")
                memory = result.single()
                if memory:
                    metrics["memory_stats"] = dict(memory)

                # 缓存状态
                try:
                    result = session.run("CALL db.stats.retrieve('PAGE CACHE')")
                    cache = result.single()
                    if cache and cache[0]:
                        metrics["cache_stats"] = cache[0]
                except Exception as e:
                    logger.debug(f"获取缓存统计失败: {e}")

                # 事务统计
                try:
                    result = session.run("CALL db.stats.retrieve('TRANSACTIONS')")
                    transactions = result.single()
                    if transactions and transactions[0]:
                        metrics["transaction_stats"] = transactions[0]
                except Exception as e:
                    logger.debug(f"获取事务统计失败: {e}")

            # 添加到查询历史
            self.query_history.append(metrics)
            # 限制历史记录数量
            if len(self.query_history) > self.max_query_collect:
                self.query_history = self.query_history[-self.max_query_collect :]

            return metrics

        except Exception as e:
            logger.error(f"获取数据库指标失败: {e}")
            return metrics

    def analyze_slow_queries(self) -> Dict[str, Any]:
        """
        分析慢查询，识别模式并生成报告

        Returns:
            慢查询分析报告
        """
        logger.info("开始分析慢查询...")

        if not self.slow_queries:
            logger.info("没有慢查询记录可供分析")
            return {"status": "no_data", "message": "没有慢查询记录可供分析"}

        # 分析结果
        analysis = {
            "timestamp": datetime.now().isoformat(),
            "total_slow_queries": len(self.slow_queries),
            "query_patterns": {},
            "top_slowest_queries": [],
            "recommendations": [],
        }

        # 按模式分组
        for query in self.slow_queries:
            query_text = query.get("query", "")
            pattern = self._extract_query_pattern(query_text)

            if pattern not in analysis["query_patterns"]:
                analysis["query_patterns"][pattern] = {
                    "count": 0,
                    "avg_time_ms": 0,
                    "max_time_ms": 0,
                    "examples": [],
                }

            # 更新模式统计
            pattern_stats = analysis["query_patterns"][pattern]
            pattern_stats["count"] += 1

            query_time = query.get("elapsedTimeMillis", 0)

            # 更新平均时间
            old_avg = pattern_stats["avg_time_ms"]
            old_count = pattern_stats["count"] - 1
            if old_count > 0:
                pattern_stats["avg_time_ms"] = (old_avg * old_count + query_time) / pattern_stats[
                    "count"
                ]
            else:
                pattern_stats["avg_time_ms"] = query_time

            # 更新最大时间
            if query_time > pattern_stats["max_time_ms"]:
                pattern_stats["max_time_ms"] = query_time

            # 添加示例，限制数量
            if len(pattern_stats["examples"]) < 3:
                pattern_stats["examples"].append(
                    {
                        "query": query_text,
                        "time_ms": query_time,
                        "query_id": query.get("queryId", ""),
                        "timestamp": query.get("timestamp", ""),
                    }
                )

        # 获取最慢的查询（最多10个）
        sorted_queries = sorted(
            self.slow_queries, key=lambda q: q.get("elapsedTimeMillis", 0), reverse=True
        )
        analysis["top_slowest_queries"] = sorted_queries[:10]

        # 生成优化建议
        for pattern, stats in analysis["query_patterns"].items():
            if stats["count"] >= 3 and stats["avg_time_ms"] > self.slow_query_threshold_ms:
                recommendations = self._generate_optimization_recommendations(
                    pattern, stats["examples"]
                )
                for rec in recommendations:
                    analysis["recommendations"].append(rec)

        # 保存分析报告
        report_file = os.path.join(
            self.report_dir, f"slow_query_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        with open(report_file, "w", encoding="utf-8") as f:
            json.dump(analysis, f, indent=2)
        logger.info(f"慢查询分析报告已保存至: {report_file}")

        return analysis

    def _extract_query_pattern(self, query: str) -> str:
        """
        从查询中提取模式，替换参数为占位符

        Args:
            query: Cypher查询语句

        Returns:
            标准化的查询模式
        """
        if not query:
            return "EMPTY_QUERY"

        # 规范化空白字符
        pattern = re.sub(r"\s+", " ", query.strip())

        # 替换字符串字面量
        pattern = re.sub(r"'[^']*'", "'?'", pattern)
        pattern = re.sub(r'"[^"]*"', '"?"', pattern)

        # 替换数字
        pattern = re.sub(r"\b\d+\b", "?", pattern)

        # 替换参数占位符 ($param -> $?)
        pattern = re.sub(r"\$\w+", "$?", pattern)

        return pattern

    def _generate_optimization_recommendations(
        self, pattern: str, examples: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        为查询模式生成优化建议

        Args:
            pattern: 查询模式
            examples: 查询示例列表

        Returns:
            优化建议列表
        """
        recommendations = []
        pattern_lower = pattern.lower()

        # 检查是否使用了索引
        if "using index" not in pattern_lower and (
            "match" in pattern_lower or "where" in pattern_lower
        ):
            recommendations.append(
                {
                    "pattern": pattern,
                    "type": "INDEX_USAGE",
                    "recommendation": "考虑添加适当的索引以加速查询",
                    "details": "查询可能没有利用索引，导致全图扫描。检查查询中的过滤条件，确保相关属性已建立索引。",
                }
            )

        # 检查结果数量限制
        if "limit" not in pattern_lower and ("return" in pattern_lower or "with" in pattern_lower):
            recommendations.append(
                {
                    "pattern": pattern,
                    "type": "LIMIT_MISSING",
                    "recommendation": "添加LIMIT子句限制结果数量",
                    "details": "查询可能返回大量结果，增加内存使用和网络传输。添加LIMIT子句可以减少资源消耗。",
                }
            )

        # 检查是否包含无限制的变长路径
        if re.search(r"\[\*\]", pattern_lower) or re.search(r"\[\*\d+\.\.\]", pattern_lower):
            recommendations.append(
                {
                    "pattern": pattern,
                    "type": "UNBOUNDED_PATH",
                    "recommendation": "限制变长路径的深度",
                    "details": "查询包含无上限的变长路径，可能导致大量路径探索。添加明确的上限(如[*1..3])可减少计算量。",
                }
            )

        # 检查是否使用了WITH进行中间处理
        if (
            "match" in pattern_lower
            and "where" in pattern_lower
            and "with" not in pattern_lower
            and len(pattern) > 200
        ):
            recommendations.append(
                {
                    "pattern": pattern,
                    "type": "WITH_CLAUSE",
                    "recommendation": "使用WITH子句进行中间处理",
                    "details": "复杂查询可以使用WITH子句进行中间过滤和转换，减少后续处理的数据量，提高性能。",
                }
            )

        # 检查是否有很多可选匹配
        if pattern_lower.count("optional match") > 2:
            recommendations.append(
                {
                    "pattern": pattern,
                    "type": "MULTIPLE_OPTIONAL_MATCH",
                    "recommendation": "减少OPTIONAL MATCH的使用或进行重构",
                    "details": "多个OPTIONAL MATCH可能导致性能问题。考虑重构查询或使用CASE WHEN处理可选数据。",
                }
            )

        # 执行EXPLAIN查询分析
        try:
            if examples and len(examples) > 0:
                example_query = examples[0]["query"]
                with self.conn_pool.get_session(mode=ConnectionMode.READ_ONLY) as session:
                    result = session.run(f"EXPLAIN {example_query}")
                    # 分析执行计划
                    plan = result.consume().plan
                    if plan:
                        # 检查是否有AllNodesScan、NodeByLabelScan等全扫描操作
                        if "AllNodesScan" in str(plan) or "NodeByLabelScan" in str(plan):
                            recommendations.append(
                                {
                                    "pattern": pattern,
                                    "type": "FULL_SCAN",
                                    "recommendation": "避免全节点扫描",
                                    "details": "查询导致全节点扫描。添加合适的索引、使用更具体的标签或添加更多过滤条件。",
                                }
                            )

                        # 检查是否有CartesianProduct
                        if "CartesianProduct" in str(plan):
                            recommendations.append(
                                {
                                    "pattern": pattern,
                                    "type": "CARTESIAN_PRODUCT",
                                    "recommendation": "避免笛卡尔积",
                                    "details": "查询产生笛卡尔积，可能导致大量不必要的组合。确保MATCH语句之间有明确的关系连接。",
                                }
                            )
        except Exception as e:
            logger.warning(f"查询计划分析失败: {e}")

        return recommendations

    def kill_long_running_query(self, query_id: str) -> bool:
        """
        终止长时间运行的查询

        Args:
            query_id: 查询ID

        Returns:
            是否成功终止
        """
        try:
            with self.conn_pool.get_session(mode=ConnectionMode.READ_WRITE) as session:
                session.run("CALL db.killQuery($id)", id=query_id)
                logger.info(f"已终止查询: {query_id}")
                return True
        except Exception as e:
            logger.error(f"终止查询失败: {e}")
            return False

    def get_query_profile(self, query: str) -> Dict[str, Any]:
        """
        获取查询分析数据

        Args:
            query: 要分析的查询

        Returns:
            查询分析结果
        """
        try:
            with self.conn_pool.get_session(mode=ConnectionMode.READ_ONLY) as session:
                result = session.run(f"PROFILE {query}")
                profile = result.consume()

                profile_data = {
                    "query": query,
                    "plan": str(profile.plan),
                    "profile": {
                        "db_hits": profile.profile.db_hits,
                        "rows": profile.profile.rows,
                        "time": profile.profile.time,
                    },
                    "notifications": [
                        {
                            "code": n.code,
                            "title": n.title,
                            "description": n.description,
                            "severity": n.severity,
                        }
                        for n in profile.notifications
                    ],
                }

                return profile_data

        except Exception as e:
            logger.error(f"获取查询分析数据失败: {e}")
            return {"error": str(e)}

    def export_query_history_to_csv(self) -> str:
        """
        导出查询历史到CSV文件

        Returns:
            CSV文件路径
        """
        if not self.slow_queries:
            logger.info("没有慢查询记录可导出")
            return ""

        file_path = os.path.join(
            self.report_dir, f"query_history_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        )

        try:
            with open(file_path, "w", newline="", encoding="utf-8") as csvfile:
                fieldnames = [
                    "timestamp",
                    "queryId",
                    "query",
                    "elapsedTimeMillis",
                    "status",
                    "username",
                    "database",
                ]
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)

                writer.writeheader()
                for query in self.slow_queries:
                    writer.writerow(
                        {
                            "timestamp": query.get("timestamp", ""),
                            "queryId": query.get("queryId", ""),
                            "query": query.get("query", "")[:1000],  # 限制查询长度
                            "elapsedTimeMillis": query.get("elapsedTimeMillis", 0),
                            "status": query.get("status", ""),
                            "username": query.get("username", ""),
                            "database": query.get("database", ""),
                        }
                    )

            logger.info(f"查询历史已导出至: {file_path}")
            return file_path

        except Exception as e:
            logger.error(f"导出查询历史失败: {e}")
            return ""

    def generate_performance_report(self) -> Dict[str, Any]:
        """
        生成性能报告，包括图表和分析

        Returns:
            性能报告数据
        """
        if not self.query_history:
            logger.info("没有性能历史数据可供分析")
            return {"status": "no_data", "message": "没有性能历史数据可供分析"}

        report = {
            "timestamp": datetime.now().isoformat(),
            "period": {
                "start": self.query_history[0]["timestamp"] if self.query_history else "",
                "end": self.query_history[-1]["timestamp"] if self.query_history else "",
            },
            "summary": {
                "total_slow_queries": len(self.slow_queries),
                "max_active_queries": 0,
                "avg_active_queries": 0,
                "memory_usage": {},
                "cache_stats": {},
            },
            "charts": {},
            "recommendations": [],
        }

        # 生成时间序列数据
        timestamps = []
        active_queries_counts = []

        memory_heap_usage = []
        memory_heap_max = []

        cache_hits = []
        cache_misses = []

        for record in self.query_history:
            timestamp = datetime.fromisoformat(record["timestamp"])
            timestamps.append(timestamp)

            # 活动查询数量
            active_count = len(self.active_queries) if hasattr(self, "active_queries") else 0
            active_queries_counts.append(active_count)

            # 内存使用
            if "memory_stats" in record and record["memory_stats"]:
                memory_stats = record["memory_stats"]
                heap_used = memory_stats.get("heapUsed", 0)
                heap_max = memory_stats.get("heapMax", 0)

                memory_heap_usage.append(heap_used)
                memory_heap_max.append(heap_max)
            else:
                memory_heap_usage.append(0)
                memory_heap_max.append(0)

            # 缓存统计
            if "cache_stats" in record and record["cache_stats"]:
                cache_stats = record["cache_stats"]
                hits = cache_stats.get("hits", 0)
                misses = cache_stats.get("misses", 0)

                cache_hits.append(hits)
                cache_misses.append(misses)
            else:
                cache_hits.append(0)
                cache_misses.append(0)

        # 计算汇总数据
        if active_queries_counts:
            report["summary"]["max_active_queries"] = max(active_queries_counts)
            report["summary"]["avg_active_queries"] = sum(active_queries_counts) / len(
                active_queries_counts
            )

        if memory_heap_usage and memory_heap_max:
            avg_heap_usage = sum(memory_heap_usage) / len(memory_heap_usage)
            avg_heap_max = sum(memory_heap_max) / len(memory_heap_max)

            report["summary"]["memory_usage"] = {
                "avg_heap_usage": avg_heap_usage,
                "avg_heap_max": avg_heap_max,
                "avg_usage_percentage": (
                    (avg_heap_usage / avg_heap_max * 100) if avg_heap_max > 0 else 0
                ),
            }

        if cache_hits and cache_misses:
            total_hits = sum(cache_hits)
            total_misses = sum(cache_misses)
            total_accesses = total_hits + total_misses

            report["summary"]["cache_stats"] = {
                "total_hits": total_hits,
                "total_misses": total_misses,
                "hit_ratio": (total_hits / total_accesses * 100) if total_accesses > 0 else 0,
            }

        # 生成图表
        self._generate_report_charts(
            timestamps,
            active_queries_counts,
            memory_heap_usage,
            memory_heap_max,
            cache_hits,
            cache_misses,
        )

        # 添加图表文件引用
        report["charts"] = {
            "active_queries": os.path.join(self.report_dir, "active_queries_chart.png"),
            "memory_usage": os.path.join(self.report_dir, "memory_usage_chart.png"),
            "cache_performance": os.path.join(self.report_dir, "cache_performance_chart.png"),
        }

        # 生成优化建议
        # 1. 查询优化建议
        query_analysis = self.analyze_slow_queries()
        if "recommendations" in query_analysis:
            report["recommendations"].extend(query_analysis["recommendations"])

        # 2. 内存优化建议
        if report["summary"]["memory_usage"].get("avg_usage_percentage", 0) > 80:
            report["recommendations"].append(
                {
                    "type": "MEMORY_USAGE",
                    "recommendation": "增加Neo4j内存配置或优化查询减少内存压力",
                    "details": "内存使用率较高，可能影响性能。考虑增加堆内存配置，或优化大型查询减少内存消耗。",
                }
            )

        # 3. 缓存优化建议
        if report["summary"]["cache_stats"].get("hit_ratio", 0) < 70:
            report["recommendations"].append(
                {
                    "type": "CACHE_PERFORMANCE",
                    "recommendation": "增加页面缓存大小以提高缓存命中率",
                    "details": "缓存命中率较低，影响查询性能。考虑增加页面缓存大小或优化工作集大小。",
                }
            )

        # 保存报告
        report_file = os.path.join(
            self.report_dir, f"performance_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        with open(report_file, "w", encoding="utf-8") as f:
            # 移除不可序列化的对象
            serializable_report = {k: v for k, v in report.items() if k != "charts_data"}
            json.dump(serializable_report, f, indent=2)

        logger.info(f"性能报告已保存至: {report_file}")

        return report

    def _generate_report_charts(
        self,
        timestamps: Any,
        active_queries: Any,
        memory_usage: Any,
        memory_max: Any,
        cache_hits: Any,
        cache_misses: Any,
    ):
        """
        生成报告图表

        Args:
            timestamps: 时间戳列表
            active_queries: 活动查询数量列表
            memory_usage: 内存使用列表
            memory_max: 最大内存列表
            cache_hits: 缓存命中列表
            cache_misses: 缓存未命中列表
        """
        try:
            # 转换时间戳为matplotlib可用格式
            dates = [t.strftime("%H:%M:%S") if isinstance(t, datetime) else t for t in timestamps]
            x_ticks = range(len(dates))

            # 1. 活动查询图表
            plt.figure(figsize=(10, 6))
            plt.plot(x_ticks, active_queries, marker="o", linestyle="-")
            plt.title("活动查询数量")
            plt.xlabel("时间")
            plt.ylabel("查询数量")
            plt.xticks(
                x_ticks[:: max(1, len(x_ticks) // 10)],
                dates[:: max(1, len(dates) // 10)],
                rotation=45,
            )
            plt.grid(True)
            plt.tight_layout()
            plt.savefig(os.path.join(self.report_dir, "active_queries_chart.png"))
            plt.close()

            # 2. 内存使用图表
            plt.figure(figsize=(10, 6))
            plt.plot(
                x_ticks,
                [m / 1024 / 1024 for m in memory_usage],
                marker="o",
                linestyle="-",
                label="已用堆内存",
            )
            plt.plot(
                x_ticks,
                [m / 1024 / 1024 for m in memory_max],
                marker="x",
                linestyle="--",
                label="最大堆内存",
            )
            plt.title("内存使用情况")
            plt.xlabel("时间")
            plt.ylabel("内存 (MB)")
            plt.xticks(
                x_ticks[:: max(1, len(x_ticks) // 10)],
                dates[:: max(1, len(dates) // 10)],
                rotation=45,
            )
            plt.legend()
            plt.grid(True)
            plt.tight_layout()
            plt.savefig(os.path.join(self.report_dir, "memory_usage_chart.png"))
            plt.close()

            # 3. 缓存性能图表
            plt.figure(figsize=(10, 6))

            # 计算累积值
            cum_hits = [sum(cache_hits[: i + 1]) for i in range(len(cache_hits))]
            cum_misses = [sum(cache_misses[: i + 1]) for i in range(len(cache_misses))]

            # 计算命中率
            hit_ratios = []
            for i in range(len(cum_hits)):
                total = cum_hits[i] + cum_misses[i]
                ratio = (cum_hits[i] / total * 100) if total > 0 else 0
                hit_ratios.append(ratio)

            plt.plot(x_ticks, hit_ratios, marker="o", linestyle="-", color="green")
            plt.title("缓存命中率")
            plt.xlabel("时间")
            plt.ylabel("命中率 (%)")
            plt.xticks(
                x_ticks[:: max(1, len(x_ticks) // 10)],
                dates[:: max(1, len(dates) // 10)],
                rotation=45,
            )
            plt.grid(True)
            plt.ylim(0, 100)
            plt.tight_layout()
            plt.savefig(os.path.join(self.report_dir, "cache_performance_chart.png"))
            plt.close()

        except Exception as e:
            logger.error(f"生成图表失败: {e}", exc_info=True)

    def run_all_monitoring(self, duration_sec: int = 300) -> Dict[str, Any]:
        """
        运行所有监控操作

        Args:
            duration_sec: 监控持续时间(秒)

        Returns:
            监控结果报告
        """
        logger.info(f"开始全面监控，持续时间: {duration_sec}秒")

        # 启动实时监控
        self.start_live_monitoring()

        try:
            # 监控指定时间
            time.sleep(duration_sec)

        finally:
            # 停止监控
            self.stop_live_monitoring()

        # 分析慢查询
        self.analyze_slow_queries()

        # 导出查询历史
        csv_file = self.export_query_history_to_csv()

        # 生成性能报告
        report = self.generate_performance_report()

        # 更新结果
        if csv_file:
            report["csv_export"] = csv_file

        return report


def main() -> None:
    """命令行入口"""
    parser = argparse.ArgumentParser(description="Neo4j查询监控系统")

    parser.add_argument(
        "--mode",
        required=True,
        choices=["live", "analyze", "optimize", "report", "all"],
        help="执行模式: live(实时监控), analyze(分析), optimize(优化), report(报告), all(全部)",
    )

    parser.add_argument("--duration", type=int, default=300, help="监控持续时间(秒)")

    parser.add_argument("--threshold", type=int, default=500, help="慢查询阈值(毫秒)")

    args = parser.parse_args()

    # 初始化查询监控器
    monitor = Neo4jQueryMonitor()
    monitor.slow_query_threshold_ms = args.threshold

    try:
        if args.mode == "live":
            # 实时监控模式
            logger.info("启动实时监控，按Ctrl+C停止...")
            monitor.start_live_monitoring()
            try:
                # 保持运行直到用户中断
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                logger.info("用户中断，停止监控")
            finally:
                monitor.stop_live_monitoring()

        elif args.mode == "analyze":
            # 分析模式
            monitor.start_live_monitoring()
            try:
                logger.info(f"开始收集数据，持续{args.duration}秒...")
                time.sleep(args.duration)
            finally:
                monitor.stop_live_monitoring()

            # 分析慢查询
            analysis = monitor.analyze_slow_queries()
            logger.info(f"分析完成，发现{analysis.get('total_slow_queries', 0)}个慢查询")

        elif args.mode == "optimize":
            # 优化模式
            monitor.start_live_monitoring()
            try:
                logger.info(f"开始收集数据，持续{args.duration}秒...")
                time.sleep(args.duration)
            finally:
                monitor.stop_live_monitoring()

            # 分析慢查询并生成优化建议
            analysis = monitor.analyze_slow_queries()

            # 打印优化建议
            if "recommendations" in analysis:
                logger.info("优化建议:")
                for i, rec in enumerate(analysis["recommendations"]):
                    logger.info(f"{i + 1}. {rec['recommendation']}")
                    logger.info(f"   详情: {rec['details']}")
            else:
                logger.info("没有优化建议")

        elif args.mode == "report":
            # 报告模式
            monitor.start_live_monitoring()
            try:
                logger.info(f"开始收集数据，持续{args.duration}秒...")
                time.sleep(args.duration)
            finally:
                monitor.stop_live_monitoring()

            # 生成性能报告
            monitor.generate_performance_report()

            # 导出查询历史
            monitor.export_query_history_to_csv()

            logger.info(f"报告已生成，请查看: {monitor.report_dir}")

        elif args.mode == "all":
            # 执行所有操作
            report = monitor.run_all_monitoring(duration_sec=args.duration)
            logger.info("全面监控完成，报告已生成")

    except Exception as e:
        logger.error(f"监控操作失败: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
