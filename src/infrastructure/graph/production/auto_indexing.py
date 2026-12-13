#!/usr/bin/env python3
"""
Neo4j 自动索引管理系统

该脚本用于自动分析 Neo4j 数据库中的数据模式，并创建最优索引。
它可以自动识别需要索引的属性，并执行索引创建、更新和维护操作。

功能:
1. 扫描数据库模式，识别节点标签和关系类型
2. 分析属性使用频率，确定索引候选属性
3. 自动创建和维护索引
4. 监控索引使用情况和性能
5. 支持批量操作以降低对数据库性能影响

使用方法:
    python auto_indexing.py --action scan      # 扫描模式并分析索引需求
    python auto_indexing.py --action create    # 创建推荐索引
    python auto_indexing.py --action monitor   # 监控索引使用情况
    python auto_indexing.py --action maintain  # 维护现有索引
    python auto_indexing.py --action all       # 执行全部索引管理操作
"""

import argparse
import csv
import json
import logging
import os
import re
import sys
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Union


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
        logging.FileHandler(os.path.join(script_dir, "auto_indexing.log")),
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger("AutoIndexing")


class Neo4jIndexManager:
    """Neo4j 索引管理器，自动分析和优化数据库索引"""

    def __init__(self, conn_pool: Optional[Neo4jConnectionPool] = None) -> None:
        """
        初始化索引管理器

        Args:
            conn_pool: Neo4j 连接池实例
        """
        self.conn_pool = conn_pool or Neo4jConnectionPool()
        self.report_dir = os.path.join(script_dir, "reports")
        os.makedirs(self.report_dir, exist_ok=True)

        # 索引配置
        self.min_property_count = 1000  # 建立索引的最小属性计数阈值
        self.min_usage_percentage = 0.1  # 属性最小使用比例
        self.batch_size = 5000  # 批量处理时的批次大小

        # 用于存储模式分析结果
        self.schema_data = {
            "node_labels": {},  # 节点标签及其计数
            "relationship_types": {},  # 关系类型及其计数
            "property_keys": {},  # 属性键及其计数
            "label_properties": {},  # 标签-属性关联及其计数
            "relationship_properties": {},  # 关系类型-属性关联及其计数
        }

        # 现有索引信息
        self.existing_indices = []
        self.index_usage_stats = {}

        # 索引推荐
        self.recommended_indices = []

    def scan_database_schema(self) -> Dict[str, Any]:
        """
        扫描数据库模式

        Returns:
            数据库模式分析结果
        """
        logger.info("开始扫描数据库模式...")
        start_time = time.time()

        # 重置模式数据
        self.schema_data = {
            "node_labels": {},
            "relationship_types": {},
            "property_keys": {},
            "label_properties": {},
            "relationship_properties": {},
        }

        with self.conn_pool.get_session(mode=ConnectionMode.READ_ONLY) as session:
            # 1. 获取节点标签统计
            logger.info("获取节点标签统计...")
            result = session.run(
                """
                CALL db.labels() YIELD label
                CALL apoc.cypher.run('MATCH (n:`' + $label + '`) RETURN count(n) as count', {}) YIELD value
                RETURN $label as label, value.count as count
                ORDER BY value.count DESC
            """
            )

            for record in result:
                label = record["label"]
                count = record["count"]
                self.schema_data["node_labels"][label] = count
                logger.debug(f"节点标签 {label}: {count}个")

            # 2. 获取关系类型统计
            logger.info("获取关系类型统计...")
            result = session.run(
                """
                CALL db.relationshipTypes() YIELD relationshipType
                CALL apoc.cypher.run('MATCH ()-[r:`' + $relationshipType + '`]->() RETURN count(r) as count', {}) YIELD value
                RETURN $relationshipType as relType, value.count as count
                ORDER BY value.count DESC
            """
            )

            for record in result:
                rel_type = record["relType"]
                count = record["count"]
                self.schema_data["relationship_types"][rel_type] = count
                logger.debug(f"关系类型 {rel_type}: {count}个")

            # 3. 获取属性键统计
            logger.info("获取属性键统计...")
            result = session.run(
                """
                CALL db.propertyKeys() YIELD propertyKey
                CALL apoc.cypher.run('MATCH (n) WHERE EXISTS(n.' + $propertyKey + ') RETURN count(n) as count', {}) YIELD value
                RETURN $propertyKey as property, value.count as count
                ORDER BY value.count DESC
            """
            )

            for record in result:
                prop = record["property"]
                count = record["count"]
                self.schema_data["property_keys"][prop] = count
                logger.debug(f"属性键 {prop}: {count}个")

            # 4. 获取标签-属性关联统计
            logger.info("获取标签-属性关联统计...")
            # 对每个标签执行属性统计
            for label in self.schema_data["node_labels"]:
                result = session.run(
                    """
                    MATCH (n:`"""
                    + label
                    + """`)
                    UNWIND keys(n) AS property
                    RETURN property, count(n) AS count
                    ORDER BY count DESC
                """
                )

                if label not in self.schema_data["label_properties"]:
                    self.schema_data["label_properties"][label] = {}

                for record in result:
                    prop = record["property"]
                    count = record["count"]
                    self.schema_data["label_properties"][label][prop] = count
                    logger.debug(f"标签-属性关联 {label}.{prop}: {count}个")

            # 5. 获取关系类型-属性关联统计
            logger.info("获取关系类型-属性关联统计...")
            # 对每个关系类型执行属性统计
            for rel_type in self.schema_data["relationship_types"]:
                result = session.run(
                    """
                    MATCH ()-[r:`"""
                    + rel_type
                    + """`]->()
                    UNWIND keys(r) AS property
                    RETURN property, count(r) AS count
                    ORDER BY count DESC
                """
                )

                if rel_type not in self.schema_data["relationship_properties"]:
                    self.schema_data["relationship_properties"][rel_type] = {}

                for record in result:
                    prop = record["property"]
                    count = record["count"]
                    self.schema_data["relationship_properties"][rel_type][prop] = count
                    logger.debug(f"关系类型-属性关联 {rel_type}.{prop}: {count}个")

            # 6. 获取现有索引信息
            logger.info("获取现有索引信息...")
            self.existing_indices = list(session.run("CALL db.indexes()"))

            # 7. 获取索引使用统计
            logger.info("获取索引使用统计...")
            try:
                result = session.run("CALL db.stats.retrieve('INDEXES USAGE')")
                stats = result.single()
                if stats and stats[0]:
                    self.index_usage_stats = stats[0]
            except Exception as e:
                logger.warning(f"获取索引使用统计失败: {e}")

        elapsed_time = time.time() - start_time
        logger.info(f"数据库模式扫描完成，耗时: {elapsed_time:.2f}秒")

        # 保存模式扫描报告
        report_file = os.path.join(
            self.report_dir, f"schema_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        with open(report_file, "w", encoding="utf-8") as f:
            json.dump(self.schema_data, f, indent=2)
        logger.info(f"模式扫描报告已保存至: {report_file}")

        return self.schema_data

    def analyze_index_needs(self) -> List[Dict[str, Any]]:
        """
        分析索引需求，生成索引推荐列表

        Returns:
            推荐的索引列表
        """
        logger.info("开始分析索引需求...")
        self.recommended_indices = []

        # 节点标签的属性索引分析
        for label, properties in self.schema_data["label_properties"].items():
            label_count = self.schema_data["node_labels"].get(label, 0)
            if label_count < self.min_property_count:
                continue

            # 按属性使用频率排序
            sorted_properties = sorted(properties.items(), key=lambda x: x[1], reverse=True)

            # 检查每个属性
            for prop, prop_count in sorted_properties:
                # 计算使用比例
                usage_percentage = prop_count / label_count if label_count > 0 else 0

                # 如果属性使用频率高且没有相应的索引，则推荐建立索引
                if (
                    prop_count >= self.min_property_count
                    or usage_percentage >= self.min_usage_percentage
                ):
                    # 检查是否已存在索引
                    index_exists = False
                    for idx in self.existing_indices:
                        if idx.get("labelsOrTypes") == [label] and idx.get("properties") == [prop]:
                            index_exists = True
                            break

                    if not index_exists:
                        self.recommended_indices.append(
                            {
                                "type": "NODE_PROPERTY",
                                "label": label,
                                "property": prop,
                                "count": prop_count,
                                "usage_percentage": usage_percentage,
                                "priority": self._calculate_index_priority(
                                    prop_count, usage_percentage
                                ),
                            }
                        )
                        logger.debug(f"推荐索引: {label}.{prop} (使用率: {usage_percentage:.2%})")

        # 关系类型的属性索引分析
        for rel_type, properties in self.schema_data["relationship_properties"].items():
            rel_count = self.schema_data["relationship_types"].get(rel_type, 0)
            if rel_count < self.min_property_count:
                continue

            # 按属性使用频率排序
            sorted_properties = sorted(properties.items(), key=lambda x: x[1], reverse=True)

            # 检查每个属性
            for prop, prop_count in sorted_properties:
                # 计算使用比例
                usage_percentage = prop_count / rel_count if rel_count > 0 else 0

                # 如果属性使用频率高且没有相应的索引，则推荐建立索引
                if (
                    prop_count >= self.min_property_count
                    or usage_percentage >= self.min_usage_percentage
                ):
                    # 检查是否已存在索引
                    index_exists = False
                    for idx in self.existing_indices:
                        if idx.get("labelsOrTypes") == [rel_type] and idx.get("properties") == [
                            prop
                        ]:
                            index_exists = True
                            break

                    if not index_exists:
                        self.recommended_indices.append(
                            {
                                "type": "RELATIONSHIP_PROPERTY",
                                "relationship_type": rel_type,
                                "property": prop,
                                "count": prop_count,
                                "usage_percentage": usage_percentage,
                                "priority": self._calculate_index_priority(
                                    prop_count, usage_percentage
                                ),
                            }
                        )
                        logger.debug(
                            f"推荐索引: {rel_type}.{prop} (使用率: {usage_percentage:.2%})"
                        )

        # 按优先级排序
        self.recommended_indices.sort(key=lambda x: x["priority"], reverse=True)

        # 保存索引推荐报告
        report_file = os.path.join(
            self.report_dir,
            f"index_recommendations_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
        )
        with open(report_file, "w", encoding="utf-8") as f:
            json.dump(self.recommended_indices, f, indent=2)
        logger.info(f"索引推荐报告已保存至: {report_file}")

        return self.recommended_indices

    def _calculate_index_priority(self, count: int, usage_percentage: float) -> float:
        """
        计算索引优先级得分

        Args:
            count: 属性使用计数
            usage_percentage: 属性使用比例

        Returns:
            索引优先级得分
        """
        # 基于使用计数和比例的加权得分
        # 可以根据实际需要调整权重
        count_weight = 0.7
        percentage_weight = 0.3

        # 归一化计数（假设最大计数为1,000,000）
        normalized_count = min(count / 1000000, 1.0)

        # 计算得分
        return (normalized_count * count_weight) + (usage_percentage * percentage_weight)

    def create_recommended_indices(self, limit: int = None) -> int:
        """
        创建推荐的索引

        Args:
            limit: 最大创建索引数量限制

        Returns:
            成功创建的索引数量
        """
        if not self.recommended_indices:
            logger.info("无推荐索引，请先执行 analyze_index_needs()")
            return 0

        logger.info("开始创建推荐索引...")

        # 限制创建数量
        indices_to_create = self.recommended_indices[:limit] if limit else self.recommended_indices

        created_count = 0
        failed_count = 0

        with self.conn_pool.get_session(mode=ConnectionMode.READ_WRITE) as session:
            for idx in indices_to_create:
                try:
                    if idx["type"] == "NODE_PROPERTY":
                        # 创建节点属性索引
                        query = f"""
                        CREATE INDEX {idx["label"]}_{idx["property"]}_idx IF NOT EXISTS
                        FOR (n:{idx["label"]})
                        ON (n.{idx["property"]})
                        """
                        session.run(query)
                        logger.info(f"创建节点索引: {idx['label']}.{idx['property']}")
                        created_count += 1

                    elif idx["type"] == "RELATIONSHIP_PROPERTY":
                        # 创建关系属性索引
                        query = f"""
                        CREATE INDEX {idx["relationship_type"]}_{idx["property"]}_idx IF NOT EXISTS
                        FOR ()-[r:{idx["relationship_type"]}]-()
                        ON (r.{idx["property"]})
                        """
                        session.run(query)
                        logger.info(f"创建关系索引: {idx['relationship_type']}.{idx['property']}")
                        created_count += 1

                except Exception as e:
                    logger.error(f"创建索引失败: {e}")
                    failed_count += 1

        logger.info(f"索引创建完成: 成功 {created_count} 个, 失败 {failed_count} 个")
        return created_count

    def monitor_index_usage(self) -> Dict[str, Any]:
        """
        监控索引使用情况

        Returns:
            索引使用情况统计
        """
        logger.info("开始监控索引使用情况...")

        with self.conn_pool.get_session(mode=ConnectionMode.READ_ONLY) as session:
            # 获取索引列表
            logger.info("获取索引列表...")
            self.existing_indices = list(session.run("CALL db.indexes()"))

            # 获取索引使用统计
            logger.info("获取索引使用统计...")
            try:
                result = session.run("CALL db.stats.retrieve('INDEXES USAGE')")
                stats = result.single()
                if stats and stats[0]:
                    self.index_usage_stats = stats[0]
            except Exception as e:
                logger.warning(f"获取索引使用统计失败: {e}")

        # 分析索引使用情况
        usage_report = {
            "timestamp": datetime.now().isoformat(),
            "total_indexes": len(self.existing_indices),
            "usage_details": self.index_usage_stats,
            "unused_indexes": [],
            "most_used_indexes": [],
        }

        # 识别未使用的索引
        for idx in self.existing_indices:
            idx_name = idx.get("name", "")
            if idx_name not in self.index_usage_stats.get("indexes", {}):
                usage_report["unused_indexes"].append(
                    {
                        "name": idx_name,
                        "labelsOrTypes": idx.get("labelsOrTypes", []),
                        "properties": idx.get("properties", []),
                        "state": idx.get("state", ""),
                        "type": idx.get("type", ""),
                    }
                )

        # 保存索引使用报告
        report_file = os.path.join(
            self.report_dir, f"index_usage_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        with open(report_file, "w", encoding="utf-8") as f:
            json.dump(usage_report, f, indent=2)
        logger.info(f"索引使用报告已保存至: {report_file}")

        return usage_report

    def maintain_indices(self) -> Dict[str, int]:
        """
        维护现有索引

        Returns:
            索引维护结果统计
        """
        logger.info("开始索引维护...")

        result_stats = {"indexed_properties": 0, "dropped_indices": 0, "rebuilt_indices": 0}

        with self.conn_pool.get_session(mode=ConnectionMode.READ_WRITE) as session:
            # 获取所有索引
            indices = list(session.run("CALL db.indexes()"))

            # 检查索引状态，重建失败的索引
            for idx in indices:
                idx_name = idx.get("name", "unknown")
                idx_state = idx.get("state", "")

                if idx_state != "ONLINE":
                    logger.warning(f"索引 {idx_name} 状态为 {idx_state}，尝试重建...")

                    try:
                        # 删除索引
                        session.run(f"DROP INDEX {idx_name}")

                        # 重新创建索引
                        labels_or_types = idx.get("labelsOrTypes", [])
                        properties = idx.get("properties", [])
                        index_type = idx.get("type", "")

                        if index_type == "LOOKUP":
                            # 特殊处理LOOKUP索引
                            continue

                        if len(labels_or_types) > 0 and len(properties) > 0:
                            label_or_type = labels_or_types[0]
                            property_name = properties[0]

                            if index_type == "NODE_LABEL_PROPERTY":
                                # 重建节点索引
                                query = f"""
                                CREATE INDEX {idx_name} IF NOT EXISTS
                                FOR (n:{label_or_type})
                                ON (n.{property_name})
                                """
                                session.run(query)
                                logger.info(f"重建节点索引: {idx_name}")
                                result_stats["rebuilt_indices"] += 1

                            elif index_type == "RELATIONSHIP_TYPE_PROPERTY":
                                # 重建关系索引
                                query = f"""
                                CREATE INDEX {idx_name} IF NOT EXISTS
                                FOR ()-[r:{label_or_type}]-()
                                ON (r.{property_name})
                                """
                                session.run(query)
                                logger.info(f"重建关系索引: {idx_name}")
                                result_stats["rebuilt_indices"] += 1

                    except Exception as e:
                        logger.error(f"重建索引 {idx_name} 失败: {e}")

            # 索引使用统计
            try:
                result = session.run("CALL db.stats.retrieve('INDEXES USAGE')")
                stats = result.single()
                if stats and stats[0]:
                    usage_stats = stats[0]

                    # 查找长期未使用的索引
                    for idx in indices:
                        idx_name = idx.get("name", "")
                        if idx_name not in usage_stats.get("indexes", {}):
                            logger.warning(f"索引 {idx_name} 未被使用，考虑删除")
                            # 此处不自动删除，仅提示
            except Exception as e:
                logger.warning(f"获取索引使用统计失败: {e}")

            # 强制刷新索引
            try:
                session.run("CALL db.index.fulltext.awaitEventuallyConsistentIndexRefresh()")
                logger.info("成功刷新索引")
            except Exception as e:
                logger.warning(f"刷新索引失败: {e}")

        logger.info("索引维护完成")
        return result_stats

    def export_index_csv_report(self) -> str:
        """
        导出索引CSV报告

        Returns:
            CSV报告文件路径
        """
        report_file = os.path.join(
            self.report_dir, f"index_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        )

        with open(report_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)

            # 写入标题行
            writer.writerow(
                [
                    "索引名称",
                    "类型",
                    "标签/关系类型",
                    "属性",
                    "状态",
                    "大小(字节)",
                    "唯一性",
                    "使用频率",
                ]
            )

            # 写入索引数据
            for idx in self.existing_indices:
                idx_name = idx.get("name", "unknown")
                idx_type = idx.get("type", "")
                labels_or_types = ",".join(idx.get("labelsOrTypes", []))
                properties = ",".join(idx.get("properties", []))
                state = idx.get("state", "")
                size = idx.get("size", 0)
                uniqueness = idx.get("uniqueness", "")

                # 获取使用频率
                usage_count = 0
                if idx_name in self.index_usage_stats.get("indexes", {}):
                    usage_count = self.index_usage_stats["indexes"][idx_name].get("hits", 0)

                writer.writerow(
                    [
                        idx_name,
                        idx_type,
                        labels_or_types,
                        properties,
                        state,
                        size,
                        uniqueness,
                        usage_count,
                    ]
                )

        logger.info(f"索引CSV报告已导出至: {report_file}")
        return report_file

    def run_all(self, create_limit: int = None) -> Dict[str, Any]:
        """
        执行所有索引管理操作

        Args:
            create_limit: 创建索引数量限制

        Returns:
            操作结果报告
        """
        logger.info("开始执行全面索引管理...")

        # 扫描数据库模式
        schema_data = self.scan_database_schema()

        # 分析索引需求
        recommended_indices = self.analyze_index_needs()

        # 创建推荐索引
        created_count = self.create_recommended_indices(limit=create_limit)

        # 监控索引使用情况
        usage_report = self.monitor_index_usage()

        # 维护索引
        maintenance_stats = self.maintain_indices()

        # 导出CSV报告
        csv_report = self.export_index_csv_report()

        # 综合报告
        report = {
            "timestamp": datetime.now().isoformat(),
            "database_stats": {
                "node_label_count": len(schema_data["node_labels"]),
                "relationship_type_count": len(schema_data["relationship_types"]),
                "property_key_count": len(schema_data["property_keys"]),
            },
            "index_stats": {
                "existing_indices": len(self.existing_indices),
                "recommended_indices": len(recommended_indices),
                "indices_created": created_count,
                "indices_rebuilt": maintenance_stats["rebuilt_indices"],
                "csv_report_path": csv_report,
            },
            "usage_stats": {"unused_indices": len(usage_report["unused_indexes"])},
        }

        logger.info("全面索引管理完成")
        return report


def main() -> None:
    """命令行入口函数"""
    parser = argparse.ArgumentParser(description="Neo4j 自动索引管理系统")

    parser.add_argument(
        "--action",
        required=True,
        choices=["scan", "create", "monitor", "maintain", "all"],
        help="执行的操作: scan(扫描), create(创建), monitor(监控), maintain(维护), all(全部)",
    )

    parser.add_argument("--limit", type=int, default=None, help="创建索引数量限制")

    args = parser.parse_args()

    # 初始化索引管理器
    index_manager = Neo4jIndexManager()

    try:
        if args.action == "scan":
            # 仅扫描模式
            index_manager.scan_database_schema()
            index_manager.analyze_index_needs()

        elif args.action == "create":
            # 创建推荐索引
            index_manager.scan_database_schema()
            index_manager.analyze_index_needs()
            index_manager.create_recommended_indices(limit=args.limit)

        elif args.action == "monitor":
            # 监控索引使用情况
            index_manager.monitor_index_usage()
            index_manager.export_index_csv_report()

        elif args.action == "maintain":
            # 索引维护
            index_manager.maintain_indices()

        elif args.action == "all":
            # 执行全部操作
            index_manager.run_all(create_limit=args.limit)

    except Exception as e:
        logger.error(f"索引管理操作失败: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
