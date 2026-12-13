#!/usr/bin/env python3
"""
Neo4j图数据库性能测试脚本

此脚本用于测试Neo4j的大规模数据导入和查询性能，
并比较不同查询优化策略的效果。
"""

import argparse
import json
import logging
import os
import random
import sys
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple


# 添加项目根目录到路径
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

# 导入知识图谱组件
from knowledge_graph.core.entity_model import EntityModel, EntityType
from knowledge_graph.core.graph_query import GraphQuery
from knowledge_graph.core.neo4j_optimizer import Neo4jOptimizer
from knowledge_graph.core.relation_manager import RelationManager, RelationQuery, RelationStorage
from knowledge_graph.core.relation_model import RelationModel, RelationType


# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(), logging.FileHandler("neo4j_performance_test.log")],
)
logger = logging.getLogger(__name__)


class Neo4jPerformanceTester:
    """Neo4j性能测试类"""

    # Neo4j连接配置
    NEO4J_CONFIG = {
        "uri": os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
        "username": os.environ.get("NEO4J_USERNAME", "neo4j"),
        "password": os.environ.get("NEO4J_PASSWORD", ""),
    }

    # 测试数据量定义
    DATA_SIZES = {
        "tiny": 100,  # 100个实体，约500个关系
        "small": 1000,  # 1000个实体，约5000个关系
        "medium": 10000,  # 10000个实体，约50000个关系
        "large": 100000,  # 100000个实体，约500000个关系（谨慎使用）
    }

    # 批处理大小选项
    BATCH_SIZES = [10, 100, 500, 1000, 5000, 10000]

    def __init__(self, data_size: str = "small", batch_size: int = 1000) -> None:
        """
        初始化性能测试器

        Args:
            data_size: 测试数据大小 ("tiny", "small", "medium", "large")
            batch_size: 批量处理大小
        """
        # 数据大小设置
        if data_size not in self.DATA_SIZES:
            raise ValueError(f"无效的数据大小: {data_size}，有效值: {list(self.DATA_SIZES.keys())}")

        self.entity_count = self.DATA_SIZES[data_size]
        self.batch_size = batch_size

        # 初始化关系管理器
        self.relation_manager = RelationManager(
            storage_type=RelationStorage.GRAPH_DB, graph_db_config=self.NEO4J_CONFIG
        )

        # 初始化图查询引擎
        self.graph_query = GraphQuery(relation_manager=self.relation_manager)

        # 初始化Neo4j优化器
        if hasattr(self.relation_manager, "graph_db"):
            self.optimizer = Neo4jOptimizer(
                graph_db=self.relation_manager.graph_db,
                config={"enable_cache": True, "cache_size": 2000},
            )
        else:
            self.optimizer = None

        # 保存结果的目录
        self.results_dir = os.path.join(os.path.dirname(__file__), "../../performance_results")
        os.makedirs(self.results_dir, exist_ok=True)

        # 测试结果
        self.test_results = {}

        logger.info(
            f"初始化性能测试器: 数据大小={data_size}({self.entity_count}个实体), 批大小={batch_size}"
        )

    def _generate_test_data(
        self, entity_count: int, relation_factor: float = 5.0
    ) -> Dict[str, Any]:
        """
        生成测试数据

        Args:
            entity_count: 实体数量
            relation_factor: 关系数量相对于实体数量的因子

        Returns:
            测试数据字典，包含实体和关系
        """
        logger.info(f"生成测试数据：{entity_count}个实体")

        # 实体类型列表
        entity_types = [
            EntityType.VULNERABILITY,
            EntityType.CODE_FUNCTION,
            EntityType.APP_COMPONENT,
            EntityType.SMART_CONTRACT,
            EntityType.CONCEPT,
            EntityType.TOOL,
        ]

        # 关系类型列表
        relation_types = [
            RelationType.AFFECTS,
            RelationType.CALLS,
            RelationType.CONTAINS,
            RelationType.DEPENDS_ON,
            RelationType.IMPLEMENTS,
            RelationType.MITIGATES,
            RelationType.PART_OF,
            RelationType.RELATED_TO,
        ]

        # 计算关系和实体的数量
        relation_count = int(entity_count * relation_factor)
        logger.info(f"预计生成 {entity_count} 个实体和 {relation_count} 个关系")

        # 生成实体
        start_time = time.time()
        entities = []
        for i in range(entity_count):
            entity_type = random.choice(entity_types)

            # 根据类型生成合适的属性
            attrs = {}
            if entity_type == EntityType.VULNERABILITY:
                attrs = {
                    "severity": random.choice(["low", "medium", "high", "critical"]),
                    "cvss_score": round(random.uniform(0, 10), 1),
                    "status": random.choice(["open", "fixed", "in_progress"]),
                }
            elif entity_type == EntityType.CODE_FUNCTION:
                attrs = {
                    "source_file": f"file_{random.randint(1, 100)}.c",
                    "line_start": random.randint(1, 1000),
                    "line_end": random.randint(1, 1000),
                    "complexity": random.randint(1, 100),
                }
            elif entity_type == EntityType.SMART_CONTRACT:
                attrs = {
                    "blockchain": random.choice(["ethereum", "solana", "polygon", "bsc"]),
                    "contract_size": random.randint(100, 10000),
                    "verified": random.choice([True, False]),
                }

            # 创建实体
            entity = EntityModel.create_from_schema(
                entity_type=entity_type, name=f"entity_{i}", description=f"测试实体 {i}", **attrs
            )

            entities.append(entity)

            # 每生成10%输出一次进度
            if (i + 1) % max(1, entity_count // 10) == 0:
                logger.info(f"生成实体进度: {(i + 1) / entity_count * 100:.1f}%")

        entity_gen_time = time.time() - start_time
        logger.info(f"实体生成完成，耗时: {entity_gen_time:.2f}秒")

        # 生成关系
        start_time = time.time()
        relations = []

        for i in range(relation_count):
            # 随机选择两个实体
            source_entity = random.choice(entities)
            target_entity = random.choice(entities)

            # 避免自环
            while target_entity.id == source_entity.id:
                target_entity = random.choice(entities)

            # 随机选择关系类型
            relation_type = random.choice(relation_types)

            # 生成关系权重和置信度
            confidence = round(random.uniform(0.5, 1.0), 2)
            weight = round(random.uniform(0.1, 2.0), 2)

            # 创建关系
            relation = RelationModel.create(
                relation_type=relation_type,
                source_id=source_entity.id,
                target_id=target_entity.id,
                description=f"测试关系 {i}",
                confidence=confidence,
                weight=weight,
            )

            relations.append(relation)

            # 每生成10%输出一次进度
            if (i + 1) % max(1, relation_count // 10) == 0:
                logger.info(f"生成关系进度: {(i + 1) / relation_count * 100:.1f}%")

        relation_gen_time = time.time() - start_time
        logger.info(f"关系生成完成，耗时: {relation_gen_time:.2f}秒")

        total_gen_time = entity_gen_time + relation_gen_time
        logger.info(f"数据生成总耗时: {total_gen_time:.2f}秒")
        logger.info(f"生成了 {len(entities)} 个实体和 {len(relations)} 个关系")

        return {"entities": entities, "relations": relations, "generation_time": total_gen_time}

    def test_import_performance(self, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        测试导入性能

        Args:
            data: 测试数据，如果未提供则自动生成

        Returns:
            性能指标
        """
        # 如果未提供数据，则生成测试数据
        if data is None:
            data = self._generate_test_data(self.entity_count)

        relations = data["relations"]
        total_relations = len(relations)

        logger.info(f"开始测试导入性能: {total_relations}个关系, 批大小={self.batch_size}")

        # 清空现有数据
        self.relation_manager.clear_all()

        # 测量导入时间
        start_time = time.time()
        total_time = 0

        try:
            # 分批导入关系
            for i in range(0, total_relations, self.batch_size):
                batch = relations[i : i + self.batch_size]
                batch_start = time.time()

                # 导入批次
                self.relation_manager.batch_add_relations(batch)

                batch_time = time.time() - batch_start
                total_time += batch_time

                # 每导入10%输出一次进度
                if (i + self.batch_size) % max(
                    self.batch_size, total_relations // 10
                ) < self.batch_size:
                    progress = min(100, (i + len(batch)) / total_relations * 100)
                    logger.info(f"导入进度: {progress:.1f}%, 批次耗时: {batch_time:.2f}秒")

            # 验证导入数量
            count = self.relation_manager.get_relation_count()
            logger.info(f"验证导入数量: 预期={total_relations}, 实际={count}")

            # 导入成功率
            success_rate = count / total_relations if total_relations > 0 else 0

            # 计算指标
            end_time = time.time()
            import_time = end_time - start_time
            import_rate = total_relations / total_time if total_time > 0 else 0

            logger.info("导入性能测试完成:")
            logger.info(f"  - 总时间: {import_time:.2f}秒")
            logger.info(f"  - 批次大小: {self.batch_size}")
            logger.info(f"  - 导入速率: {import_rate:.2f}条/秒")
            logger.info(f"  - 导入成功率: {success_rate:.2%}")

            # 返回性能指标
            return {
                "total_relations": total_relations,
                "batch_size": self.batch_size,
                "total_time": import_time,
                "actual_processing_time": total_time,
                "import_rate": import_rate,
                "success_rate": success_rate,
                "count_match": count == total_relations,
            }

        except Exception as e:
            logger.error(f"导入性能测试失败: {e}")
            return {
                "error": str(e),
                "total_relations": total_relations,
                "batch_size": self.batch_size,
                "total_time": time.time() - start_time,
            }

    def test_query_performance(
        self, data: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Dict[str, Any]]:
        """
        测试查询性能

        Args:
            data: 测试数据，如果未提供则使用当前数据库

        Returns:
            各类查询的性能指标
        """
        # 确保有数据可查询
        count = self.relation_manager.get_relation_count()
        if count == 0:
            logger.warning("数据库为空，先导入测试数据")
            if data is None:
                data = self._generate_test_data(self.entity_count)
            self.test_import_performance(data)

        logger.info("开始测试查询性能")

        # 获取测试用的实体和关系ID
        some_relation = None
        some_entity_id = None

        try:
            # 获取一些ID用于测试
            relations = self.relation_manager.query_relations(RelationQuery(), limit=10)
            if relations:
                some_relation = relations[0]
                some_entity_id = some_relation.source_id
        except Exception as e:
            logger.error(f"无法获取测试ID: {e}")
            return {"error": str(e)}

        if not some_relation:
            logger.error("无法获取测试关系，数据库可能为空")
            return {"error": "无法获取测试关系"}

        # 测试查询性能
        results = {}

        # 1. 按ID查询实体
        if some_entity_id:
            get_entity_result = self._measure_query_performance(
                "按ID查询实体", lambda: self.relation_manager.get_entity(some_entity_id), runs=10
            )
            results["get_entity_by_id"] = get_entity_result

        # 2. 按ID查询关系
        get_relation_result = self._measure_query_performance(
            "按ID查询关系", lambda: self.relation_manager.get_relation(some_relation.id), runs=10
        )
        results["get_relation_by_id"] = get_relation_result

        # 3. 按关系类型查询
        query_by_type_result = self._measure_query_performance(
            "按关系类型查询",
            lambda: self.relation_manager.query_relations(
                RelationQuery(relation_types=[some_relation.relation_type])
            ),
            runs=5,
        )
        results["query_by_relation_type"] = query_by_type_result

        # 4. 按实体ID查询相关关系
        if some_entity_id:
            entity_relations_result = self._measure_query_performance(
                "查询实体的所有关系",
                lambda: self.relation_manager.get_entity_relations(some_entity_id),
                runs=5,
            )
            results["get_entity_relations"] = entity_relations_result

        # 5. 路径查询
        if some_entity_id:
            # 获取一个不同的实体ID
            another_relations = self.relation_manager.query_relations(
                RelationQuery(), offset=10, limit=1
            )

            if another_relations:
                another_entity_id = another_relations[0].target_id

                # 路径查询测试
                path_query_result = self._measure_query_performance(
                    "路径查询",
                    lambda: self.graph_query.find_path(
                        some_entity_id, another_entity_id, max_depth=3
                    ),
                    runs=3,
                )
                results["path_query"] = path_query_result

        # 6. 子图探索
        if some_entity_id:
            subgraph_result = self._measure_query_performance(
                "子图探索",
                lambda: self.graph_query.explore_subgraph(
                    some_entity_id, max_depth=2, max_nodes=50
                ),
                runs=3,
            )
            results["subgraph_exploration"] = subgraph_result

        # 7. 复杂关系过滤
        complex_filter_result = self._measure_query_performance(
            "复杂关系过滤",
            lambda: self.relation_manager.query_relations(
                RelationQuery(
                    relation_types=[some_relation.relation_type],
                    min_confidence=0.6,
                    max_confidence=0.9,
                    min_weight=0.5,
                )
            ),
            runs=3,
        )
        results["complex_relation_filter"] = complex_filter_result

        logger.info("查询性能测试完成")
        return results

    def test_optimized_queries(self) -> Dict[str, Any]:
        """
        测试优化的查询性能

        比较原始查询和优化查询的性能差异

        Returns:
            优化结果
        """
        if not self.optimizer:
            logger.error("Neo4j优化器未初始化")
            return {"error": "Neo4j优化器未初始化"}

        logger.info("开始测试优化查询性能")

        # 获取测试用的实体和关系ID
        try:
            relations = self.relation_manager.query_relations(RelationQuery(), limit=10)
            if not relations:
                logger.error("无法获取测试关系，数据库可能为空")
                return {"error": "无法获取测试关系"}

            test_relation = relations[0]
            test_entity_id = test_relation.source_id

        except Exception as e:
            logger.error(f"无法获取测试ID: {e}")
            return {"error": str(e)}

        results = {}

        # 1. 标准查询 vs 带索引提示的查询
        standard_query = """
        MATCH (source {id: $entity_id})-[r]-()
        RETURN r LIMIT 100
        """

        optimized_query = """
        MATCH (source {id: $entity_id})-[r]-()
        USING INDEX source:Entity(id)
        RETURN r LIMIT 100
        """

        query_params = {"entity_id": test_entity_id}

        # 测量性能
        if hasattr(self.relation_manager, "graph_db") and self.relation_manager.graph_db:
            try:
                with self.relation_manager.graph_db.session() as session:
                    # 预热
                    session.run(standard_query, query_params)

                    # 标准查询性能
                    standard_times = []
                    for _ in range(5):
                        start_time = time.time()
                        standard_result = session.run(standard_query, query_params)
                        standard_relations = list(standard_result)
                        standard_times.append(time.time() - start_time)

                    # 优化查询性能
                    optimized_times = []
                    for _ in range(5):
                        start_time = time.time()
                        optimized_result = session.run(optimized_query, query_params)
                        optimized_relations = list(optimized_result)
                        optimized_times.append(time.time() - start_time)

                    # 计算结果
                    avg_standard_time = sum(standard_times) / len(standard_times)
                    avg_optimized_time = sum(optimized_times) / len(optimized_times)
                    speedup = (avg_standard_time - avg_optimized_time) / avg_standard_time * 100

                    logger.info(f"标准查询时间: {avg_standard_time:.4f}秒")
                    logger.info(f"优化查询时间: {avg_optimized_time:.4f}秒")
                    logger.info(f"加速比: {speedup:.2f}%")

                    results["index_hint_optimization"] = {
                        "standard_query": standard_query,
                        "optimized_query": optimized_query,
                        "standard_time": avg_standard_time,
                        "optimized_time": avg_optimized_time,
                        "speedup_percentage": speedup,
                        "result_count": len(standard_relations),
                    }

                    # 使用优化器自动优化
                    auto_optimized_query = self.optimizer.optimize_query(
                        standard_query, query_params
                    )

                    auto_optimized_times = []
                    for _ in range(5):
                        start_time = time.time()
                        auto_result = session.run(auto_optimized_query, query_params)
                        auto_relations = list(auto_result)
                        auto_optimized_times.append(time.time() - start_time)

                    avg_auto_time = sum(auto_optimized_times) / len(auto_optimized_times)
                    auto_speedup = (avg_standard_time - avg_auto_time) / avg_standard_time * 100

                    logger.info(f"自动优化查询: {auto_optimized_query}")
                    logger.info(f"自动优化时间: {avg_auto_time:.4f}秒")
                    logger.info(f"自动优化加速比: {auto_speedup:.2f}%")

                    results["auto_optimization"] = {
                        "standard_query": standard_query,
                        "optimized_query": auto_optimized_query,
                        "standard_time": avg_standard_time,
                        "optimized_time": avg_auto_time,
                        "speedup_percentage": auto_speedup,
                        "result_count": len(auto_relations),
                    }

            except Exception as e:
                logger.error(f"测试优化查询时出错: {e}")
                results["error"] = str(e)

        # 2. 过滤条件优化
        filter_query = """
        MATCH (n)-[r]->(m)
        WHERE n.id = $source_id AND r.relation_type = $relation_type
        RETURN n, r, m LIMIT 50
        """

        optimized_filter_query = """
        MATCH (n)-[r]->(m)
        WHERE (n.id = $source_id) AND (r.relation_type = $relation_type)
        RETURN n, r, m LIMIT 50
        """

        filter_params = {
            "source_id": test_entity_id,
            "relation_type": test_relation.relation_type.value,
        }

        # 测量性能
        if hasattr(self.relation_manager, "graph_db") and self.relation_manager.graph_db:
            try:
                with self.relation_manager.graph_db.session() as session:
                    # 预热
                    session.run(filter_query, filter_params)

                    # 原始过滤查询性能
                    filter_times = []
                    for _ in range(5):
                        start_time = time.time()
                        filter_result = session.run(filter_query, filter_params)
                        filter_data = list(filter_result)
                        filter_times.append(time.time() - start_time)

                    # 优化过滤查询性能
                    opt_filter_times = []
                    for _ in range(5):
                        start_time = time.time()
                        opt_filter_result = session.run(optimized_filter_query, filter_params)
                        opt_filter_data = list(opt_filter_result)
                        opt_filter_times.append(time.time() - start_time)

                    # 计算结果
                    avg_filter_time = sum(filter_times) / len(filter_times)
                    avg_opt_filter_time = sum(opt_filter_times) / len(opt_filter_times)
                    filter_speedup = (avg_filter_time - avg_opt_filter_time) / avg_filter_time * 100

                    logger.info(f"原始过滤查询时间: {avg_filter_time:.4f}秒")
                    logger.info(f"优化过滤查询时间: {avg_opt_filter_time:.4f}秒")
                    logger.info(f"过滤优化加速比: {filter_speedup:.2f}%")

                    results["filter_optimization"] = {
                        "standard_query": filter_query,
                        "optimized_query": optimized_filter_query,
                        "standard_time": avg_filter_time,
                        "optimized_time": avg_opt_filter_time,
                        "speedup_percentage": filter_speedup,
                        "result_count": len(filter_data),
                    }

            except Exception as e:
                logger.error(f"测试过滤优化查询时出错: {e}")
                results["filter_error"] = str(e)

        return results

    def test_batch_size_impact(self) -> Dict[str, List[Dict[str, Any]]]:
        """
        测试不同批处理大小对导入性能的影响

        Returns:
            不同批次大小的性能比较
        """
        logger.info("测试不同批处理大小的影响")

        # 生成一次测试数据
        data = self._generate_test_data(self.entity_count)

        results = []

        # 测试不同批处理大小
        for batch_size in self.BATCH_SIZES:
            # 跳过过大的批次以免太慢
            if batch_size > len(data["relations"]) / 2:
                continue

            logger.info(f"测试批处理大小: {batch_size}")

            # 临时设置批处理大小
            original_batch_size = self.batch_size
            self.batch_size = batch_size

            # 导入性能测试
            import_result = self.test_import_performance(data)

            # 记录结果
            result = {
                "batch_size": batch_size,
                "total_time": import_result["total_time"],
                "import_rate": import_result["import_rate"],
                "success_rate": import_result["success_rate"],
            }

            results.append(result)

            # 恢复原始批处理大小
            self.batch_size = original_batch_size

            # 等待一会儿，让数据库休息
            time.sleep(2)

        # 根据导入速率排序
        results.sort(key=lambda x: x["import_rate"], reverse=True)

        logger.info("批处理大小影响测试完成")
        logger.info(f"最佳批处理大小: {results[0]['batch_size']}")

        return {"batch_size_impact": results}

    def _measure_query_performance(
        self, name: str, query_func: Any, runs: int = 5
    ) -> Dict[str, Any]:
        """
        测量查询性能

        Args:
            name: 查询名称
            query_func: 查询函数
            runs: 运行次数

        Returns:
            性能指标
        """
        logger.info(f"测量查询性能: {name}")

        # 预热
        try:
            query_func()
        except Exception as e:
            logger.error(f"预热查询失败: {e}")
            return {"error": str(e)}

        # 测量执行时间
        times = []
        results = None

        for i in range(runs):
            try:
                start_time = time.time()
                result = query_func()
                end_time = time.time()

                times.append(end_time - start_time)

                # 保存第一次结果用于分析
                if i == 0:
                    if isinstance(result, list):
                        results = len(result)
                    else:
                        results = 1 if result else 0

            except Exception as e:
                logger.error(f"查询执行失败: {e}")
                return {"error": str(e)}

        # 计算统计数据
        avg_time = sum(times) / len(times)
        min_time = min(times)
        max_time = max(times)

        logger.info(
            f"查询性能 '{name}': 平均={avg_time:.4f}秒, 最小={min_time:.4f}秒, 最大={max_time:.4f}秒, 结果数={results}"
        )

        return {
            "name": name,
            "average_time": avg_time,
            "min_time": min_time,
            "max_time": max_time,
            "runs": runs,
            "result_count": results,
        }

    def run_all_tests(self) -> Dict[str, Any]:
        """
        运行所有测试

        Returns:
            所有测试结果
        """
        logger.info("开始运行所有性能测试")

        # 生成测试数据
        data = self._generate_test_data(self.entity_count)

        # 1. 导入性能测试
        import_result = self.test_import_performance(data)
        self.test_results["import_performance"] = import_result

        # 2. 查询性能测试
        query_results = self.test_query_performance()
        self.test_results["query_performance"] = query_results

        # 3. 优化查询测试
        optimization_results = self.test_optimized_queries()
        self.test_results["query_optimization"] = optimization_results

        # 4. 批处理大小影响测试
        batch_results = self.test_batch_size_impact()
        self.test_results["batch_size_impact"] = batch_results

        # 保存结果
        self.save_results()

        logger.info("所有性能测试完成")
        return self.test_results

    def save_results(self) -> str:
        """
        保存测试结果

        Returns:
            结果文件路径
        """
        if not self.test_results:
            logger.warning("没有测试结果可保存")
            return ""

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"neo4j_perf_test_{self.entity_count}_{timestamp}.json"
        filepath = os.path.join(self.results_dir, filename)

        try:
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(self.test_results, f, indent=2, ensure_ascii=False)

            logger.info(f"测试结果已保存到: {filepath}")

            # 生成HTML报告
            self._generate_html_report(filepath)

            return filepath

        except Exception as e:
            logger.error(f"保存测试结果失败: {e}")
            return ""

    def _generate_html_report(self, json_path: str) -> str:
        """
        生成HTML性能报告

        Args:
            json_path: JSON结果文件路径

        Returns:
            HTML报告路径
        """
        html_path = json_path.replace(".json", ".html")

        try:
            # 读取结果
            with open(json_path, encoding="utf-8") as f:
                results = json.load(f)

            # 生成HTML
            with open(html_path, "w", encoding="utf-8") as f:
                f.write(
                    """
                <!DOCTYPE html>
                <html>
                <head>
                    <meta charset="UTF-8">
                    <meta name="viewport" content="width=device-width, initial-scale=1.0">
                    <title>Neo4j性能测试报告</title>
                    <style>
                        body { font-family: Arial, sans-serif; margin: 20px; }
                        h1, h2, h3 { color: #336699; }
                        table { border-collapse: collapse; width: 100%; margin-bottom: 20px; }
                        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
                        th { background-color: #f2f2f2; }
                        tr:nth-child(even) { background-color: #f9f9f9; }
                        .chart-container { width: 800px; height: 400px; margin: 20px 0; }
                        .card { background: white; border-radius: 5px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); padding: 20px; margin-bottom: 20px; }
                        .summary { background-color: #e7f3fe; border-left: 5px solid #2196F3; padding: 10px; margin-bottom: 20px; }
                    </style>
                    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
                </head>
                <body>
                    <h1>Neo4j图数据库性能测试报告</h1>
                    <div class="summary">
                        <p><strong>测试日期:</strong> """
                    + datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    + """</p>
                        <p><strong>实体数量:</strong> """
                    + str(self.entity_count)
                    + """</p>
                        <p><strong>批处理大小:</strong> """
                    + str(self.batch_size)
                    + """</p>
                    </div>
                """
                )

                # 导入性能
                if "import_performance" in results:
                    import_data = results["import_performance"]
                    f.write(
                        """
                    <div class="card">
                        <h2>导入性能</h2>
                        <table>
                            <tr>
                                <th>指标</th>
                                <th>值</th>
                            </tr>
                            <tr>
                                <td>关系总数</td>
                                <td>"""
                        + str(import_data.get("total_relations", "N/A"))
                        + """</td>
                            </tr>
                            <tr>
                                <td>批处理大小</td>
                                <td>"""
                        + str(import_data.get("batch_size", "N/A"))
                        + """</td>
                            </tr>
                            <tr>
                                <td>总时间(秒)</td>
                                <td>"""
                        + str(round(import_data.get("total_time", 0), 2))
                        + """</td>
                            </tr>
                            <tr>
                                <td>导入速率(条/秒)</td>
                                <td>"""
                        + str(round(import_data.get("import_rate", 0), 2))
                        + """</td>
                            </tr>
                            <tr>
                                <td>导入成功率</td>
                                <td>"""
                        + str(round(import_data.get("success_rate", 0) * 100, 2))
                        + """%</td>
                            </tr>
                        </table>
                    </div>
                    """
                    )

                # 查询性能
                if "query_performance" in results:
                    query_data = results["query_performance"]
                    if isinstance(query_data, dict) and "error" not in query_data:
                        f.write(
                            """
                        <div class="card">
                            <h2>查询性能</h2>
                            <table>
                                <tr>
                                    <th>查询类型</th>
                                    <th>平均时间(秒)</th>
                                    <th>最小时间(秒)</th>
                                    <th>最大时间(秒)</th>
                                    <th>结果数量</th>
                                </tr>
                        """
                        )

                        # 生成查询性能图表数据
                        query_labels = []
                        query_times = []

                        for query_type, query_result in query_data.items():
                            if isinstance(query_result, dict) and "error" not in query_result:
                                f.write(
                                    """
                                <tr>
                                    <td>"""
                                    + query_result.get("name", query_type)
                                    + """</td>
                                    <td>"""
                                    + str(round(query_result.get("average_time", 0), 4))
                                    + """</td>
                                    <td>"""
                                    + str(round(query_result.get("min_time", 0), 4))
                                    + """</td>
                                    <td>"""
                                    + str(round(query_result.get("max_time", 0), 4))
                                    + """</td>
                                    <td>"""
                                    + str(query_result.get("result_count", "N/A"))
                                    + """</td>
                                </tr>
                                """
                                )

                                # 添加图表数据
                                query_labels.append(query_result.get("name", query_type))
                                query_times.append(round(query_result.get("average_time", 0), 4))

                        f.write(
                            """
                            </table>
                            <div class="chart-container">
                                <canvas id="queryPerformanceChart"></canvas>
                            </div>
                            <script>
                                new Chart(document.getElementById('queryPerformanceChart'), {
                                    type: 'bar',
                                    data: {
                                        labels: """
                            + json.dumps(query_labels)
                            + """,
                                        datasets: [{
                                            label: '平均查询时间(秒)',
                                            data: """
                            + json.dumps(query_times)
                            + """,
                                            backgroundColor: 'rgba(54, 162, 235, 0.5)',
                                            borderColor: 'rgba(54, 162, 235, 1)',
                                            borderWidth: 1
                                        }]
                                    },
                                    options: {
                                        scales: {
                                            y: {
                                                beginAtZero: true,
                                                title: {
                                                    display: true,
                                                    text: '时间(秒)'
                                                }
                                            }
                                        },
                                        plugins: {
                                            title: {
                                                display: true,
                                                text: '查询性能比较'
                                            }
                                        }
                                    }
                                });
                            </script>
                        </div>
                        """
                        )

                # 查询优化性能
                if "query_optimization" in results:
                    opt_data = results["query_optimization"]
                    if isinstance(opt_data, dict) and "error" not in opt_data:
                        f.write(
                            """
                        <div class="card">
                            <h2>查询优化性能</h2>
                            <table>
                                <tr>
                                    <th>优化类型</th>
                                    <th>标准查询时间(秒)</th>
                                    <th>优化查询时间(秒)</th>
                                    <th>加速比(%)</th>
                                </tr>
                        """
                        )

                        # 准备图表数据
                        opt_labels = []
                        standard_times = []
                        optimized_times = []

                        for opt_type, opt_result in opt_data.items():
                            if isinstance(opt_result, dict) and "error" not in opt_result:
                                f.write(
                                    """
                                <tr>
                                    <td>"""
                                    + opt_type
                                    + """</td>
                                    <td>"""
                                    + str(round(opt_result.get("standard_time", 0), 4))
                                    + """</td>
                                    <td>"""
                                    + str(round(opt_result.get("optimized_time", 0), 4))
                                    + """</td>
                                    <td>"""
                                    + str(round(opt_result.get("speedup_percentage", 0), 2))
                                    + """%</td>
                                </tr>
                                """
                                )

                                # 添加图表数据
                                opt_labels.append(opt_type)
                                standard_times.append(round(opt_result.get("standard_time", 0), 4))
                                optimized_times.append(
                                    round(opt_result.get("optimized_time", 0), 4)
                                )

                        f.write(
                            """
                            </table>
                            <div class="chart-container">
                                <canvas id="optimizationChart"></canvas>
                            </div>
                            <script>
                                new Chart(document.getElementById('optimizationChart'), {
                                    type: 'bar',
                                    data: {
                                        labels: """
                            + json.dumps(opt_labels)
                            + """,
                                        datasets: [{
                                            label: '标准查询(秒)',
                                            data: """
                            + json.dumps(standard_times)
                            + """,
                                            backgroundColor: 'rgba(255, 99, 132, 0.5)',
                                            borderColor: 'rgba(255, 99, 132, 1)',
                                            borderWidth: 1
                                        }, {
                                            label: '优化查询(秒)',
                                            data: """
                            + json.dumps(optimized_times)
                            + """,
                                            backgroundColor: 'rgba(75, 192, 192, 0.5)',
                                            borderColor: 'rgba(75, 192, 192, 1)',
                                            borderWidth: 1
                                        }]
                                    },
                                    options: {
                                        scales: {
                                            y: {
                                                beginAtZero: true,
                                                title: {
                                                    display: true,
                                                    text: '时间(秒)'
                                                }
                                            }
                                        },
                                        plugins: {
                                            title: {
                                                display: true,
                                                text: '查询优化效果比较'
                                            }
                                        }
                                    }
                                });
                            </script>
                        </div>
                        """
                        )

                # 批处理大小影响
                if "batch_size_impact" in results:
                    batch_data = results["batch_size_impact"].get("batch_size_impact", [])
                    if batch_data:
                        f.write(
                            """
                        <div class="card">
                            <h2>批处理大小影响</h2>
                            <table>
                                <tr>
                                    <th>批处理大小</th>
                                    <th>总时间(秒)</th>
                                    <th>导入速率(条/秒)</th>
                                    <th>成功率(%)</th>
                                </tr>
                        """
                        )

                        # 准备图表数据
                        batch_sizes = []
                        import_rates = []

                        for batch_result in batch_data:
                            f.write(
                                """
                            <tr>
                                <td>"""
                                + str(batch_result.get("batch_size", "N/A"))
                                + """</td>
                                <td>"""
                                + str(round(batch_result.get("total_time", 0), 2))
                                + """</td>
                                <td>"""
                                + str(round(batch_result.get("import_rate", 0), 2))
                                + """</td>
                                <td>"""
                                + str(round(batch_result.get("success_rate", 0) * 100, 2))
                                + """%</td>
                            </tr>
                            """
                            )

                            # 添加图表数据
                            batch_sizes.append(batch_result.get("batch_size", 0))
                            import_rates.append(round(batch_result.get("import_rate", 0), 2))

                        f.write(
                            """
                            </table>
                            <div class="chart-container">
                                <canvas id="batchSizeChart"></canvas>
                            </div>
                            <script>
                                new Chart(document.getElementById('batchSizeChart'), {
                                    type: 'line',
                                    data: {
                                        labels: """
                            + json.dumps(batch_sizes)
                            + """,
                                        datasets: [{
                                            label: '导入速率(条/秒)',
                                            data: """
                            + json.dumps(import_rates)
                            + """,
                                            backgroundColor: 'rgba(153, 102, 255, 0.5)',
                                            borderColor: 'rgba(153, 102, 255, 1)',
                                            borderWidth: 2,
                                            tension: 0.1
                                        }]
                                    },
                                    options: {
                                        scales: {
                                            x: {
                                                title: {
                                                    display: true,
                                                    text: '批处理大小'
                                                }
                                            },
                                            y: {
                                                beginAtZero: true,
                                                title: {
                                                    display: true,
                                                    text: '导入速率(条/秒)'
                                                }
                                            }
                                        },
                                        plugins: {
                                            title: {
                                                display: true,
                                                text: '批处理大小对导入性能的影响'
                                            }
                                        }
                                    }
                                });
                            </script>
                        </div>
                        """
                        )

                # 总结和建议
                f.write(
                    """
                <div class="card">
                    <h2>性能总结与优化建议</h2>
                    <ul>
                """
                )

                # 导入优化建议
                if "batch_size_impact" in results:
                    batch_data = results["batch_size_impact"].get("batch_size_impact", [])
                    if batch_data:
                        # 找出最佳批次大小
                        best_batch = max(batch_data, key=lambda x: x.get("import_rate", 0))
                        f.write(
                            f"""
                        <li>
                            <strong>导入性能优化:</strong> 最佳批处理大小约为 {best_batch.get("batch_size")}，
                            可达到约 {round(best_batch.get("import_rate", 0), 2)} 条/秒的导入速率。
                        </li>
                        """
                        )

                # 查询优化建议
                if "query_optimization" in results:
                    opt_data = results["query_optimization"]
                    if isinstance(opt_data, dict) and "error" not in opt_data:
                        # 计算平均加速比
                        speedups = [
                            result.get("speedup_percentage", 0)
                            for key, result in opt_data.items()
                            if isinstance(result, dict) and "speedup_percentage" in result
                        ]
                        if speedups:
                            avg_speedup = sum(speedups) / len(speedups)
                            f.write(
                                f"""
                            <li>
                                <strong>查询优化效果:</strong> 通过Cypher查询优化，平均可提高查询性能约 {round(avg_speedup, 2)}%。
                                建议对频繁执行的查询应用适当的优化技术。
                            </li>
                            """
                            )

                # 索引建议
                f.write(
                    """
                        <li>
                            <strong>索引优化:</strong> 确保为高频查询属性创建索引，特别是实体ID、关系类型和常用过滤属性。
                        </li>
                        <li>
                            <strong>内存配置:</strong> 根据数据规模适当调整Neo4j的内存配置，建议堆内存和页面缓存至少为数据集大小的2倍。
                        </li>
                        <li>
                            <strong>连接池:</strong> 对于高并发应用，适当增加Neo4j连接池大小和会话超时时间。
                        </li>
                    </ul>
                </div>
                """
                )

                # 结尾
                f.write(
                    """
                </body>
                </html>
                """
                )

            logger.info(f"HTML报告已生成: {html_path}")
            return html_path

        except Exception as e:
            logger.error(f"生成HTML报告失败: {e}")
            return ""


def main() -> None:
    """主函数"""
    parser = argparse.ArgumentParser(description="Neo4j图数据库性能测试工具")
    parser.add_argument(
        "--data-size",
        choices=["tiny", "small", "medium", "large"],
        default="small",
        help="测试数据大小 (tiny=100, small=1000, medium=10000, large=100000)",
    )
    parser.add_argument("--batch-size", type=int, default=1000, help="批处理大小")
    parser.add_argument(
        "--test",
        choices=["all", "import", "query", "optimize", "batch"],
        default="all",
        help="指定要运行的测试类型",
    )
    parser.add_argument("--uri", default="bolt://localhost:7687", help="Neo4j服务器URI")
    parser.add_argument("--username", default="neo4j", help="Neo4j用户名")
    parser.add_argument("--password", default="password", help="Neo4j密码")

    args = parser.parse_args()

    # 设置环境变量
    os.environ["NEO4J_URI"] = args.uri
    os.environ["NEO4J_USERNAME"] = args.username
    os.environ["NEO4J_PASSWORD"] = args.password

    # 创建测试器
    tester = Neo4jPerformanceTester(data_size=args.data_size, batch_size=args.batch_size)

    # 运行指定测试
    if args.test == "all":
        tester.run_all_tests()
    elif args.test == "import":
        data = tester._generate_test_data(tester.entity_count)
        tester.test_import_performance(data)
    elif args.test == "query":
        tester.test_query_performance()
    elif args.test == "optimize":
        tester.test_optimized_queries()
    elif args.test == "batch":
        tester.test_batch_size_impact()

    # 保存结果
    result_path = tester.save_results()
    print(f"测试完成，结果保存在: {result_path}")


if __name__ == "__main__":
    main()
