"""
查询优化示例

展示如何使用查询索引优化器、多层缓存和关系查询优化器来提高查询性能。
"""

import logging
import time
from typing import Any, Dict, List

from knowledge_graph.core.cache_decorators import cached_query, cached_relation_query

# 导入知识图谱组件
from knowledge_graph.core.entity_model import Entity, EntityType

# 导入优化器组件
from knowledge_graph.core.query_index_optimizer import QueryIndexOptimizer
from knowledge_graph.core.relation_manager import RelationManager
from knowledge_graph.core.relation_model import Relationship, RelationType
from knowledge_graph.core.relation_query_optimizer import RelationQueryOptimizer


# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


def create_sample_data(relation_manager: Any) -> Any:
    """创建样本数据"""
    logger.info("创建样本数据...")

    # 创建实体
    entities = []
    for i in range(1, 101):
        entity = Entity(
            id=f"E{i}",
            name=f"Entity{i}",
            entity_type=EntityType.BINARY_FILE,
            properties={"size": i * 100, "md5": f"md5_{i}", "version": f"1.{i % 10}"},
        )
        entities.append(entity)

    # 创建关系
    relations = []

    # 创建依赖关系 (每个实体依赖前5个)
    for i in range(6, 101):
        for j in range(max(1, i - 5), i):
            relation = Relationship(
                id=f"R_DEPENDS_{i}_{j}",
                source_id=f"E{i}",
                target_id=f"E{j}",
                relationship_type=RelationType.DEPENDS_ON,
                properties={"weight": (i - j) / 5, "timestamp": time.time()},
            )
            relations.append(relation)

    # 创建包含关系 (每10个实体包含接下来的3个)
    for i in range(1, 91, 10):
        for j in range(i + 1, i + 4):
            relation = Relationship(
                id=f"R_CONTAINS_{i}_{j}",
                source_id=f"E{i}",
                target_id=f"E{j}",
                relationship_type=RelationType.CONTAINS,
                properties={"weight": 1.0, "timestamp": time.time()},
            )
            relations.append(relation)

    # 创建调用关系 (随机调用模式)
    for i in range(1, 101, 2):
        for j in range(2, 101, 2):
            if i < j and (i + j) % 5 == 0:
                relation = Relationship(
                    id=f"R_CALLS_{i}_{j}",
                    source_id=f"E{i}",
                    target_id=f"E{j}",
                    relationship_type=RelationType.CALLS,
                    properties={"weight": 0.8, "timestamp": time.time()},
                )
                relations.append(relation)

    # 添加到关系管理器
    for relation in relations:
        relation_manager.add_relation(relation)

    logger.info(f"创建了 {len(entities)} 个实体和 {len(relations)} 个关系")
    return entities, relations


def run_basic_queries(relation_manager: Any, num_iterations: int = 10) -> Any:
    """运行基本查询"""
    logger.info(f"运行 {num_iterations} 次基本查询...")

    total_time = 0
    query_count = 0

    # 查询依赖关系
    for i in range(1, num_iterations + 1):
        start_time = time.time()
        entity_id = f"E{i * 10}"

        # 获取出边关系
        outgoing = relation_manager.get_relations_by_source(entity_id)

        # 获取入边关系
        incoming = relation_manager.get_relations_by_target(entity_id)

        query_time = time.time() - start_time
        total_time += query_time
        query_count += 1

        logger.info(
            f"Entity {entity_id}: {len(outgoing)} 出边, {len(incoming)} 入边 - 耗时: {query_time:.4f}秒"
        )

    avg_time = total_time / query_count if query_count > 0 else 0
    logger.info(f"基本查询平均耗时: {avg_time:.4f}秒")
    return avg_time


def run_optimized_queries(relation_query_optimizer: Any, num_iterations: int = 10) -> Any:
    """运行优化查询"""
    logger.info(f"运行 {num_iterations} 次优化查询...")

    total_time = 0
    query_count = 0

    # 查询依赖关系
    for i in range(1, num_iterations + 1):
        start_time = time.time()
        entity_id = f"E{i * 10}"

        # 获取出边关系
        outgoing = relation_query_optimizer.get_relations_by_source(entity_id)

        # 获取入边关系
        incoming = relation_query_optimizer.get_relations_by_target(entity_id)

        query_time = time.time() - start_time
        total_time += query_time
        query_count += 1

        logger.info(
            f"Entity {entity_id}: {len(outgoing)} 出边, {len(incoming)} 入边 - 耗时: {query_time:.4f}秒"
        )

    avg_time = total_time / query_count if query_count > 0 else 0
    logger.info(f"优化查询平均耗时: {avg_time:.4f}秒")
    return avg_time


def run_batch_queries(relation_query_optimizer: Any, batch_size: int = 5) -> Any:
    """运行批量查询"""
    logger.info(f"运行批量查询 (批次大小: {batch_size})...")

    # 准备 ID 批次
    batches = []
    for i in range(1, 101, batch_size):
        batch = [f"E{j}" for j in range(i, min(i + batch_size, 101))]
        batches.append(batch)

    total_time = 0
    total_relations = 0

    # 执行批量查询
    for i, batch in enumerate(batches):
        start_time = time.time()

        # 批量获取关系
        result = relation_query_optimizer.batch_get_relations_by_source(batch)

        query_time = time.time() - start_time
        total_time += query_time

        # 计算关系总数
        batch_relations = sum(len(relations) for relations in result.values())
        total_relations += batch_relations

        logger.info(
            f"批次 {i + 1}: {len(batch)} 个实体, {batch_relations} 个关系 - 耗时: {query_time:.4f}秒"
        )

    avg_time = total_time / len(batches) if batches else 0
    logger.info(f"批量查询平均耗时: {avg_time:.4f}秒, 总共获取了 {total_relations} 个关系")
    return avg_time


def compare_performance(basic_time: Any, optimized_time: Any) -> None:
    """比较性能"""
    if basic_time > 0:
        improvement = (basic_time - optimized_time) / basic_time * 100
        speedup = basic_time / optimized_time if optimized_time > 0 else float("inf")

        logger.info(f"性能提升: {improvement:.2f}%, 加速比: {speedup:.2f}x")
    else:
        logger.info("无法计算性能提升 (基准时间为0)")


def show_statistics(relation_query_optimizer: Any) -> None:
    """显示统计信息"""
    logger.info("统计信息:")

    # 获取统计
    stats = relation_query_optimizer.get_stats()

    # 查询统计
    logger.info(f"总查询数: {stats['query_count']}")
    logger.info(f"批量查询数: {stats['batch_query_count']}")
    logger.info(f"平均查询时间: {stats['avg_query_time_ms']:.2f}ms")

    # 预加载统计
    logger.info(f"预加载任务数: {stats['preload_count']}")
    logger.info(f"预加载命中率: {stats['preload_hit_ratio'] * 100:.2f}%")
    logger.info(f"预加载队列大小: {stats['preload_queue_size']}")

    # 缓存统计
    cache_stats = stats["index_optimizer"]["cache_stats"]
    logger.info(f"总缓存条目数: {cache_stats['total']['items_count']}")
    logger.info(f"L1 缓存命中率: {cache_stats['l1']['hit_ratio'] * 100:.2f}%")
    logger.info(f"L2 缓存命中率: {cache_stats['l2']['hit_ratio'] * 100:.2f}%")
    logger.info(f"L3 缓存命中率: {cache_stats['l3']['hit_ratio'] * 100:.2f}%")
    logger.info(f"总命中率: {cache_stats['total']['hit_ratio'] * 100:.2f}%")

    # 索引统计
    logger.info(f"索引大小: {stats['index_optimizer']['relation_index_size']} 关系")
    logger.info(f"索引命中率: {stats['index_optimizer']['index_hit_ratio'] * 100:.2f}%")
    logger.info(f"热点关系数: {stats['index_optimizer']['hot_relations_count']}")


def main() -> None:
    """主函数"""
    logger.info("启动查询优化示例...")

    # 创建关系管理器
    relation_manager = RelationManager()

    # 创建样本数据
    create_sample_data(relation_manager)

    # 运行基本查询
    basic_time = run_basic_queries(relation_manager)

    # 创建优化器
    index_optimizer = QueryIndexOptimizer(
        cache_size_mb=100,
        enable_hot_cache=True,
        enable_frequency_tracking=True,  # 100MB缓存
    )

    relation_query_optimizer = RelationQueryOptimizer(
        relation_manager=relation_manager,
        index_optimizer=index_optimizer,
        enable_preloading=True,
        enable_batch_processing=True,
    )

    # 运行优化查询
    optimized_time = run_optimized_queries(relation_query_optimizer)

    # 再次运行优化查询（验证缓存效果）
    logger.info("再次运行优化查询（验证缓存效果）...")
    second_optimized_time = run_optimized_queries(relation_query_optimizer)

    # 运行批量查询
    batch_time = run_batch_queries(relation_query_optimizer, batch_size=5)

    # 比较性能
    logger.info("\n性能比较:")
    logger.info(f"基本查询平均耗时: {basic_time:.4f}秒")
    logger.info(f"优化查询平均耗时: {optimized_time:.4f}秒")
    logger.info(f"二次优化查询平均耗时: {second_optimized_time:.4f}秒")
    logger.info(f"批量查询平均耗时: {batch_time:.4f}秒")

    compare_performance(basic_time, optimized_time)
    compare_performance(basic_time, second_optimized_time)

    # 显示统计信息
    show_statistics(relation_query_optimizer)

    logger.info("查询优化示例完成")


if __name__ == "__main__":
    main()
