"""
数据库索引优化模块

分析数据库查询模式，自动创建和优化索引以提高查询性能。
包括索引使用分析、建议生成和自动索引维护功能。
"""

import json
import logging
import os
import re
import time
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy import Column, Index, MetaData, Table, inspect, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.schema import CreateIndex, DropIndex

from .config import DATABASE_URL, ENABLE_QUERY_MONITORING, SLOW_QUERY_THRESHOLD_MS
from .connection import DatabaseConnection, get_db_session
from .models import Base


logger = logging.getLogger(__name__)

# 查询日志文件路径
QUERY_LOG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "logs", "database_queries.log"
)

# 索引建议日志路径
INDEX_SUGGESTIONS_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "logs", "index_suggestions.json"
)

# 索引分析配置
INDEX_ANALYSIS_THRESHOLD = 10  # 最少执行次数，低于此值的查询不会生成索引建议
SLOW_QUERY_FACTOR = 2.0  # 慢查询因子，平均执行时间超过此因子乘以阈值的查询会被标记为需要优化
MAX_INDEXES_PER_TABLE = 10  # 每个表的最大索引数量
MIN_INDEX_IMPACT = 0.2  # 最小索引影响因子（预计提升至少20%的性能）


class IndexAnalyzer:
    """数据库索引分析器，用于分析和优化数据库索引"""

    def __init__(self) -> None:
        """初始化索引分析器"""
        self.query_patterns = {}  # 存储查询模式统计
        self.table_statistics = {}  # 存储表使用统计
        self.existing_indexes = {}  # 存储现有索引信息
        self._load_existing_indexes()

    def _load_existing_indexes(self) -> None:
        """加载数据库中的现有索引"""
        try:
            inspector = inspect(DatabaseConnection()._write_engine)

            for table_name in inspector.get_table_names():
                indexes = inspector.get_indexes(table_name)
                self.existing_indexes[table_name] = indexes

                logger.debug(f"已加载表 {table_name} 的 {len(indexes)} 个索引")
        except Exception as e:
            logger.error(f"加载现有索引信息失败: {e!s}")

    def parse_query_logs(self, log_path: str = QUERY_LOG_PATH, days: int = 7) -> Dict[str, Any]:
        """
        解析数据库查询日志，提取查询模式和性能统计

        Args:
            log_path: 查询日志文件路径
            days: 分析最近几天的日志

        Returns:
            Dict[str, Any]: 查询分析统计
        """
        if not os.path.exists(log_path):
            logger.warning(f"查询日志文件不存在: {log_path}")
            return {}

        # 只分析最近N天的日志
        cutoff_date = datetime.now() - timedelta(days=days)
        cutoff_timestamp = cutoff_date.strftime("%Y-%m-%d")

        # 查询模式和统计
        query_stats = {}
        table_usage = {}

        try:
            with open(log_path, encoding="utf-8") as f:
                for line in f:
                    try:
                        # 解析日志行
                        if "慢查询检测" in line:
                            # 提取时间戳、查询时间和SQL语句
                            match = re.search(
                                r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3}).*慢查询检测 \((\d+\.\d+)ms\): (.*)",
                                line,
                            )
                            if match:
                                timestamp_str, execution_time_str, sql = match.groups()

                                # 检查日期是否在分析范围内
                                if timestamp_str < cutoff_timestamp:
                                    continue

                                execution_time = float(execution_time_str)

                                # 规范化查询（移除具体值，保留模式）
                                normalized_sql = self._normalize_sql(sql)

                                # 更新查询统计
                                if normalized_sql not in query_stats:
                                    query_stats[normalized_sql] = {
                                        "count": 0,
                                        "total_time": 0,
                                        "min_time": float("inf"),
                                        "max_time": 0,
                                        "avg_time": 0,
                                        "tables": self._extract_tables(sql),
                                        "conditions": self._extract_conditions(sql),
                                        "original_queries": [],
                                    }

                                stats = query_stats[normalized_sql]
                                stats["count"] += 1
                                stats["total_time"] += execution_time
                                stats["min_time"] = min(stats["min_time"], execution_time)
                                stats["max_time"] = max(stats["max_time"], execution_time)
                                stats["avg_time"] = stats["total_time"] / stats["count"]

                                # 添加原始查询（最多保存10个示例）
                                if len(stats["original_queries"]) < 10:
                                    stats["original_queries"].append(sql)

                                # 更新表使用统计
                                for table in stats["tables"]:
                                    if table not in table_usage:
                                        table_usage[table] = {"select_count": 0, "where_count": 0}

                                    # 增加表的使用计数
                                    table_usage[table]["select_count"] += 1

                                    # 检查该表是否出现在WHERE条件中
                                    for condition in stats["conditions"]:
                                        if table in condition:
                                            table_usage[table]["where_count"] += 1
                                            break
                    except Exception as e:
                        logger.warning(f"解析查询日志行失败: {e!s}, 行内容: {line}")
                        continue

            # 保存分析结果
            self.query_patterns = query_stats
            self.table_statistics = table_usage

            # 返回统计摘要
            return {
                "total_queries_analyzed": sum(s["count"] for s in query_stats.values()),
                "unique_query_patterns": len(query_stats),
                "tables_accessed": len(table_usage),
                "slowest_queries": sorted(
                    [(sql, s["avg_time"]) for sql, s in query_stats.items()],
                    key=lambda x: x[1],
                    reverse=True,
                )[:10],  # 前10个最慢的查询
            }
        except Exception as e:
            logger.error(f"解析查询日志失败: {e!s}")
            return {}

    def _normalize_sql(self, sql: str) -> str:
        """
        规范化SQL查询，移除具体值，保留查询模式

        Args:
            sql: 原始SQL查询

        Returns:
            str: 规范化后的SQL查询
        """
        # 移除注释
        sql = re.sub(r"--.*$", "", sql, flags=re.MULTILINE)

        # 替换数字值
        sql = re.sub(r"\b\d+\b", "N", sql)

        # 替换字符串值
        sql = re.sub(r"'[^']*'", "'S'", sql)
        sql = re.sub(r'"[^"]*"', '"S"', sql)

        # 替换参数绑定（如:param）
        sql = re.sub(r":[a-zA-Z0-9_]+", ":param", sql)

        # 移除多余空白
        sql = re.sub(r"\s+", " ", sql).strip()

        return sql

    def _extract_tables(self, sql: str) -> List[str]:
        """
        从SQL查询中提取表名

        Args:
            sql: SQL查询

        Returns:
            List[str]: 表名列表
        """
        # 提取FROM子句后的表名
        from_match = re.search(r"\bFROM\s+([^\s,;()]+)", sql, re.IGNORECASE)
        join_matches = re.findall(r"\bJOIN\s+([^\s,;()]+)", sql, re.IGNORECASE)

        tables = []
        if from_match:
            tables.append(from_match.group(1))

        tables.extend(join_matches)

        # 清理表名（移除别名）
        cleaned_tables = []
        for table in tables:
            # 处理可能的模式名前缀
            if "." in table:
                table = table.split(".")[-1]

            # 处理可能的别名
            table = table.split(" ")[0]

            # 清理引号
            table = table.strip("\"'`")

            cleaned_tables.append(table)

        return cleaned_tables

    def _extract_conditions(self, sql: str) -> List[str]:
        """
        从SQL查询中提取WHERE条件

        Args:
            sql: SQL查询

        Returns:
            List[str]: 条件列表
        """
        # 提取WHERE子句后的条件
        where_match = re.search(
            r"\bWHERE\s+(.*?)(?:\bGROUP BY\b|\bORDER BY\b|\bLIMIT\b|$)",
            sql,
            re.IGNORECASE | re.DOTALL,
        )
        if not where_match:
            return []

        where_clause = where_match.group(1).strip()

        # 按AND和OR分割条件
        conditions = re.split(r"\b(AND|OR)\b", where_clause, flags=re.IGNORECASE)
        return [
            c.strip() for c in conditions if c.strip() and c.strip().upper() not in ("AND", "OR")
        ]

    def generate_index_suggestions(self) -> List[Dict[str, Any]]:
        """
        基于查询模式生成索引建议

        Returns:
            List[Dict[str, Any]]: 索引建议列表
        """
        if not self.query_patterns:
            logger.warning("无查询模式数据，请先解析查询日志")
            return []

        # 查询模式按执行次数和平均时间排序
        sorted_patterns = sorted(
            [(sql, stats) for sql, stats in self.query_patterns.items()],
            key=lambda x: (x[1]["count"], x[1]["avg_time"]),
            reverse=True,
        )

        # 按表分组的列使用情况
        table_column_usage = {}

        # 分析查询模式
        for sql, stats in sorted_patterns:
            # 只考虑执行次数超过阈值的查询
            if stats["count"] < INDEX_ANALYSIS_THRESHOLD:
                continue

            # 只考虑平均执行时间较长的查询
            avg_time = stats["avg_time"]
            if avg_time < SLOW_QUERY_THRESHOLD_MS * SLOW_QUERY_FACTOR / 1000:
                continue

            # 分析WHERE条件中使用的列
            for condition in stats["conditions"]:
                # 提取列名
                column_match = re.search(
                    r"([a-zA-Z0-9_\.]+)\s*(?:=|!=|<>|>|<|>=|<=|LIKE|IN|IS|BETWEEN)",
                    condition,
                    re.IGNORECASE,
                )
                if column_match:
                    column_name = column_match.group(1)

                    # 处理表名.列名的情况
                    table_name = None
                    if "." in column_name:
                        parts = column_name.split(".")
                        if len(parts) == 2:
                            table_name, column_name = parts
                    else:
                        # 尝试从查询的表中确定列所属的表
                        if len(stats["tables"]) == 1:
                            table_name = stats["tables"][0]

                    if table_name:
                        if table_name not in table_column_usage:
                            table_column_usage[table_name] = {}

                        if column_name not in table_column_usage[table_name]:
                            table_column_usage[table_name][column_name] = {
                                "count": 0,
                                "queries": [],
                            }

                        table_column_usage[table_name][column_name]["count"] += 1
                        if len(table_column_usage[table_name][column_name]["queries"]) < 5:
                            table_column_usage[table_name][column_name]["queries"].append(sql)

        # 生成索引建议
        suggestions = []

        for table_name, columns in table_column_usage.items():
            # 按使用频率排序列
            sorted_columns = sorted(
                [(col, data) for col, data in columns.items()],
                key=lambda x: x[1]["count"],
                reverse=True,
            )

            # 检查现有索引
            existing_table_indexes = self.existing_indexes.get(table_name, [])
            existing_indexed_columns = set()

            for idx in existing_table_indexes:
                for col in idx.get("column_names", []):
                    existing_indexed_columns.add(col)

            # 为高频使用但未建索引的列生成建议
            for column_name, data in sorted_columns:
                if column_name in existing_indexed_columns:
                    continue

                # 计算索引影响因子
                impact_factor = self._calculate_index_impact(table_name, column_name, data)

                if impact_factor >= MIN_INDEX_IMPACT:
                    suggestions.append(
                        {
                            "table": table_name,
                            "columns": [column_name],
                            "usage_count": data["count"],
                            "impact_factor": impact_factor,
                            "example_queries": data["queries"],
                            "creation_sql": f"CREATE INDEX idx_{table_name}_{column_name} ON {table_name} ({column_name});",
                        }
                    )

            # 考虑多列索引（针对频繁一起出现在条件中的列）
            if len(sorted_columns) >= 2:
                # 简单检查，实际应该使用更复杂的算法
                top_columns = [col for col, _ in sorted_columns[:3]]

                # 检查这些列是否经常一起使用
                # 这里简化了实现，实际应分析条件的相关性
                multi_column_name = "_".join(top_columns)
                multi_column_sql = f"CREATE INDEX idx_{table_name}_multi ON {table_name} ({', '.join(top_columns)});"

                # 如果已存在包含这些列的索引，则跳过
                skip_multi = False
                for idx in existing_table_indexes:
                    if all(col in idx.get("column_names", []) for col in top_columns):
                        skip_multi = True
                        break

                if not skip_multi:
                    suggestions.append(
                        {
                            "table": table_name,
                            "columns": top_columns,
                            "usage_count": min(data["count"] for _, data in sorted_columns[:3]),
                            "impact_factor": 0.5,  # 简化估计
                            "example_queries": [],
                            "creation_sql": multi_column_sql,
                            "is_multi_column": True,
                        }
                    )

        # 按影响因子排序建议
        suggestions.sort(key=lambda x: x["impact_factor"], reverse=True)

        # 保存建议到文件
        try:
            with open(INDEX_SUGGESTIONS_PATH, "w", encoding="utf-8") as f:
                json.dump(
                    {"generated_at": datetime.now().isoformat(), "suggestions": suggestions},
                    f,
                    indent=2,
                )

            logger.info(f"已生成 {len(suggestions)} 条索引建议并保存到 {INDEX_SUGGESTIONS_PATH}")
        except Exception as e:
            logger.error(f"保存索引建议失败: {e!s}")

        return suggestions

    def _calculate_index_impact(
        self, table_name: str, column_name: str, usage_data: Dict[str, Any]
    ) -> float:
        """
        计算创建索引的影响因子

        Args:
            table_name: 表名
            column_name: 列名
            usage_data: 使用数据

        Returns:
            float: 影响因子（0-1之间的值，越高表示影响越大）
        """
        # 这里使用简化的计算方法，实际应考虑更多因素
        # 如表行数、列的唯一值比例、数据分布等

        # 基础因子：基于使用频率
        base_factor = min(usage_data["count"] / 100, 0.5)

        # 表大小因子：较大的表索引效果更明显
        table_size_factor = 0.2
        try:
            with get_db_session() as session:
                # 获取表行数（近似值）
                count_query = text(f"SELECT COUNT(*) FROM {table_name}")
                row_count = session.execute(count_query).scalar() or 0

                # 表大小影响
                if row_count > 1000000:  # 超过100万行
                    table_size_factor = 0.4
                elif row_count > 100000:  # 超过10万行
                    table_size_factor = 0.3
        except Exception as e:
            logger.warning(f"获取表 {table_name} 大小失败: {e!s}")

        # 查询类型因子：INSERT/UPDATE/DELETE操作频繁的表索引维护成本高
        query_type_factor = 0.2
        for query in usage_data.get("queries", []):
            if any(op in query.upper() for op in ["INSERT", "UPDATE", "DELETE"]):
                query_type_factor = 0.1
                break

        # 综合计算影响因子
        impact_factor = base_factor + table_size_factor + query_type_factor
        return min(impact_factor, 1.0)  # 确保不超过1.0

    def apply_index_suggestion(self, suggestion: Dict[str, Any], dry_run: bool = True) -> bool:
        """
        应用索引建议，创建新索引

        Args:
            suggestion: 索引建议
            dry_run: 是否只模拟执行

        Returns:
            bool: 操作是否成功
        """
        table_name = suggestion["table"]
        columns = suggestion["columns"]
        creation_sql = suggestion["creation_sql"]

        try:
            if dry_run:
                logger.info(f"模拟执行: {creation_sql}")
                return True

            with get_db_session() as session:
                logger.info(f"正在创建索引: {creation_sql}")
                session.execute(text(creation_sql))
                session.commit()

                # 更新现有索引信息
                self._load_existing_indexes()

                logger.info(f"已成功创建索引: {table_name} ({', '.join(columns)})")
                return True
        except SQLAlchemyError as e:
            logger.error(f"创建索引失败: {e!s}")
            return False

    def analyze_index_usage(self) -> Dict[str, Any]:
        """
        分析索引使用情况，识别未使用或低效的索引

        Returns:
            Dict[str, Any]: 索引使用分析结果
        """
        unused_indexes = []

        try:
            # 获取索引使用统计
            with get_db_session() as session:
                # 对于MySQL，可以从information_schema获取索引使用统计
                # 但并非所有数据库都支持，这里简化实现
                if "mysql" in DATABASE_URL:
                    query = text(
                        """
                        SELECT
                            t.name AS table_name,
                            i.name AS index_name,
                            i.cardinality,
                            s.user_seeks,
                            s.user_scans,
                            s.user_lookups,
                            s.user_updates
                        FROM
                            sys.indexes i
                        JOIN
                            sys.tables t ON i.object_id = t.object_id
                        LEFT JOIN
                            sys.dm_db_index_usage_stats s ON i.object_id = s.object_id AND i.index_id = s.index_id
                        WHERE
                            i.type_desc <> 'HEAP'
                        ORDER BY
                            t.name, i.name
                    """
                    )

                    try:
                        result = session.execute(query)

                        # 分析索引使用情况
                        for row in result:
                            # 检查索引是否未被用于查询（只用于更新）
                            seeks_scans = (
                                (row.user_seeks or 0)
                                + (row.user_scans or 0)
                                + (row.user_lookups or 0)
                            )
                            updates = row.user_updates or 0

                            if seeks_scans == 0 and updates > 0:
                                unused_indexes.append(
                                    {
                                        "table": row.table_name,
                                        "index": row.index_name,
                                        "updates": updates,
                                        "seeks_scans": seeks_scans,
                                        "recommendation": "考虑删除此索引，因为它仅用于更新而未用于查询",
                                    }
                                )
                            elif seeks_scans > 0 and updates > 0 and updates / seeks_scans > 10:
                                unused_indexes.append(
                                    {
                                        "table": row.table_name,
                                        "index": row.index_name,
                                        "updates": updates,
                                        "seeks_scans": seeks_scans,
                                        "recommendation": "考虑重新评估此索引，更新成本高于查询收益",
                                    }
                                )
                    except SQLAlchemyError as e:
                        logger.warning(f"获取索引使用统计失败: {e!s}")

            # 返回分析结果
            return {
                "unused_indexes": unused_indexes,
                "total_existing_indexes": sum(
                    len(indexes) for indexes in self.existing_indexes.values()
                ),
                "tables_analyzed": len(self.existing_indexes),
            }
        except Exception as e:
            logger.error(f"分析索引使用情况失败: {e!s}")
            return {"error": str(e)}

    def remove_unused_index(self, table_name: str, index_name: str, dry_run: bool = True) -> bool:
        """
        删除未使用的索引

        Args:
            table_name: 表名
            index_name: 索引名
            dry_run: 是否只模拟执行

        Returns:
            bool: 操作是否成功
        """
        try:
            drop_sql = f"DROP INDEX {index_name} ON {table_name}"

            if dry_run:
                logger.info(f"模拟执行: {drop_sql}")
                return True

            with get_db_session() as session:
                logger.info(f"正在删除索引: {drop_sql}")
                session.execute(text(drop_sql))
                session.commit()

                # 更新现有索引信息
                self._load_existing_indexes()

                logger.info(f"已成功删除索引: {index_name}")
                return True
        except SQLAlchemyError as e:
            logger.error(f"删除索引失败: {e!s}")
            return False

    def run_optimization_cycle(self, apply_changes: bool = False) -> Dict[str, Any]:
        """
        运行完整的索引优化周期

        Args:
            apply_changes: 是否应用生成的索引建议

        Returns:
            Dict[str, Any]: 优化结果摘要
        """
        results = {
            "log_analysis": None,
            "new_index_suggestions": [],
            "unused_indexes": [],
            "changes_applied": [],
            "summary": "",
        }

        # 1. 解析查询日志
        log_stats = self.parse_query_logs()
        results["log_analysis"] = log_stats

        # 2. 生成索引建议
        suggestions = self.generate_index_suggestions()
        results["new_index_suggestions"] = suggestions

        # 3. 分析现有索引使用情况
        index_usage = self.analyze_index_usage()
        results["unused_indexes"] = index_usage.get("unused_indexes", [])

        # 4. 应用建议（如果启用）
        if apply_changes:
            # 创建新索引
            for suggestion in suggestions[:5]:  # 限制每次创建的索引数量
                if self.apply_index_suggestion(suggestion, dry_run=False):
                    results["changes_applied"].append(
                        {
                            "action": "create_index",
                            "table": suggestion["table"],
                            "columns": suggestion["columns"],
                            "sql": suggestion["creation_sql"],
                        }
                    )

            # 删除未使用的索引
            for unused in results["unused_indexes"][:3]:  # 限制每次删除的索引数量
                if self.remove_unused_index(unused["table"], unused["index"], dry_run=False):
                    results["changes_applied"].append(
                        {"action": "drop_index", "table": unused["table"], "index": unused["index"]}
                    )

        # 5. 生成摘要
        results["summary"] = (
            f"分析了 {log_stats.get('total_queries_analyzed', 0)} 个查询, "
            f"发现 {len(suggestions)} 个可能的新索引建议, "
            f"识别了 {len(results['unused_indexes'])} 个未使用或低效的索引. "
            f"应用了 {len(results['changes_applied'])} 个变更."
        )

        # 6. 保存优化结果
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            result_file = os.path.join(
                os.path.dirname(INDEX_SUGGESTIONS_PATH), f"index_optimization_{timestamp}.json"
            )

            with open(result_file, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=2)

            logger.info(f"索引优化结果已保存到: {result_file}")
        except Exception as e:
            logger.error(f"保存优化结果失败: {e!s}")

        return results


def optimize_database_indexes(apply_changes: bool = False, days: int = 7) -> Dict[str, Any]:
    """
    执行数据库索引优化

    Args:
        apply_changes: 是否应用生成的索引建议
        days: 分析最近几天的日志

    Returns:
        Dict[str, Any]: 优化结果摘要
    """
    analyzer = IndexAnalyzer()
    results = analyzer.run_optimization_cycle(apply_changes=apply_changes)
    return results


def generate_index_report() -> str:
    """
    生成索引分析报告

    Returns:
        str: 报告文件路径
    """
    analyzer = IndexAnalyzer()

    # 解析查询日志
    log_stats = analyzer.parse_query_logs()

    # 生成索引建议
    suggestions = analyzer.generate_index_suggestions()

    # 分析索引使用情况
    index_usage = analyzer.analyze_index_usage()

    # 生成报告
    report = {
        "generated_at": datetime.now().isoformat(),
        "query_analysis": log_stats,
        "new_index_suggestions": suggestions,
        "index_usage_analysis": index_usage,
        "summary": {
            "total_queries_analyzed": log_stats.get("total_queries_analyzed", 0),
            "unique_query_patterns": log_stats.get("unique_query_patterns", 0),
            "tables_accessed": log_stats.get("tables_accessed", 0),
            "new_index_suggestions_count": len(suggestions),
            "unused_indexes_count": len(index_usage.get("unused_indexes", [])),
            "total_existing_indexes": index_usage.get("total_existing_indexes", 0),
        },
    }

    # 保存报告
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_file = os.path.join(
        os.path.dirname(INDEX_SUGGESTIONS_PATH), f"index_analysis_report_{timestamp}.json"
    )

    try:
        with open(report_file, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        logger.info(f"索引分析报告已保存到: {report_file}")
        return report_file
    except Exception as e:
        logger.error(f"生成索引分析报告失败: {e!s}")
        return ""


if __name__ == "__main__":
    # 作为脚本运行时的简单命令行界面
    import argparse

    parser = argparse.ArgumentParser(description="数据库索引优化工具")
    parser.add_argument("--analyze", action="store_true", help="分析数据库查询并生成索引建议")
    parser.add_argument("--apply", action="store_true", help="应用生成的索引建议")
    parser.add_argument("--report", action="store_true", help="生成详细的索引分析报告")
    parser.add_argument("--days", type=int, default=7, help="分析最近几天的日志")

    args = parser.parse_args()

    if args.analyze:
        if args.apply:
            print("正在执行索引优化并应用更改...")
            results = optimize_database_indexes(apply_changes=True, days=args.days)
        else:
            print("正在分析索引使用情况...")
            results = optimize_database_indexes(apply_changes=False, days=args.days)

        print(results["summary"])

    if args.report:
        print("正在生成索引分析报告...")
        report_file = generate_index_report()
        if report_file:
            print(f"报告已保存到: {report_file}")
