"""
Neo4j查询优化器包

提供Neo4j图数据库查询的优化功能，包括Cypher查询优化、
索引管理、缓存策略、批量操作和性能监控等高级功能。
支持多级缓存、参数化查询模板和高级统计分析。

主要模块:
- optimization_mixin: 查询优化相关功能 (~700行)
- execution_mixin: 查询执行和缓存管理 (~600行)
- profiling_mixin: 性能分析和索引推荐 (~750行)
- optimizer: 核心优化器类 (~400行)

使用示例:
    from src.infrastructure.graph.core.neo4j_optimizer import Neo4jOptimizer

    optimizer = Neo4jOptimizer(graph_db, config={
        "enable_cache": True,
        "cache_size": 1000,
        "enable_profiling": False
    })

    optimized_query = optimizer.optimize_query(query)
    results = optimizer.execute_optimized_query(query, params)
"""

from .optimizer import Neo4jOptimizer


__all__ = ["Neo4jOptimizer"]
