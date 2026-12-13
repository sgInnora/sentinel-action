"""
查询索引优化器测试

测试查询索引优化器、多层缓存和关系查询优化器组件的功能和性能。
"""

import logging
import time
import unittest
from typing import Any, Dict, List, Optional

from knowledge_graph.core.cache_decorators import cached_query, cached_relation_query

# 导入所需组件
from knowledge_graph.core.entity_model import Entity, EntityType
from knowledge_graph.core.hot_relation_analyzer import HotRelationAnalyzer

# 导入测试对象
from knowledge_graph.core.query_index_optimizer import (
    CacheEntry,
    CacheKey,
    FrequencyBasedPolicy,
    LFUCachePolicy,
    LRUCachePolicy,
    MultiLayerCache,
    QueryIndexOptimizer,
    RelationIndex,
)
from knowledge_graph.core.relation_model import Relationship, RelationType
from knowledge_graph.core.relation_query_optimizer import RelationQueryOptimizer


# 禁用日志
logging.basicConfig(level=logging.CRITICAL)


class MockRelationManager:
    """模拟关系管理器"""

    def __init__(self) -> None:
        """初始化模拟关系管理器"""
        self.relations = {}  # ID到关系的映射
        self.source_index = {}  # 源ID到关系列表的映射
        self.target_index = {}  # 目标ID到关系列表的映射
        self.type_index = {}  # 类型到关系列表的映射
        self.call_count = 0  # 调用计数

    def add_relation(self, relation: Any) -> None:
        """添加关系"""
        self.relations[relation.id] = relation

        # 更新索引
        source_id = relation.source_id
        if source_id not in self.source_index:
            self.source_index[source_id] = []
        self.source_index[source_id].append(relation)

        target_id = relation.target_id
        if target_id not in self.target_index:
            self.target_index[target_id] = []
        self.target_index[target_id].append(relation)

        rel_type = relation.relationship_type.value
        if rel_type not in self.type_index:
            self.type_index[rel_type] = []
        self.type_index[rel_type].append(relation)

    def get_relation(self, relation_id: Any) -> Any:
        """获取关系"""
        self.call_count += 1
        time.sleep(0.01)  # 模拟查询延迟
        return self.relations.get(relation_id)

    def get_relations_by_source(self, source_id: Any) -> Any:
        """获取源关系"""
        self.call_count += 1
        time.sleep(0.01)  # 模拟查询延迟
        return self.source_index.get(source_id, [])

    def get_relations_by_target(self, target_id: Any) -> Any:
        """获取目标关系"""
        self.call_count += 1
        time.sleep(0.01)  # 模拟查询延迟
        return self.target_index.get(target_id, [])

    def get_relations_by_type(self, relation_type: Any) -> Any:
        """获取类型关系"""
        self.call_count += 1
        time.sleep(0.01)  # 模拟查询延迟
        return self.type_index.get(relation_type, [])

    def get_relations_by_source_and_type(self, source_id: Any, relation_type: Any) -> Any:
        """获取源和类型关系"""
        self.call_count += 1
        time.sleep(0.01)  # 模拟查询延迟
        relations = self.source_index.get(source_id, [])
        return [r for r in relations if r.relationship_type.value == relation_type]

    def batch_get_relations(self, relation_ids: Any) -> Any:
        """批量获取关系"""
        self.call_count += 1
        time.sleep(0.02)  # 模拟批量查询延迟
        return {
            rel_id: self.relations.get(rel_id)
            for rel_id in relation_ids
            if rel_id in self.relations
        }

    def batch_get_relations_by_source(self, source_ids: Any) -> Any:
        """批量获取源关系"""
        self.call_count += 1
        time.sleep(0.02)  # 模拟批量查询延迟
        return {s_id: self.source_index.get(s_id, []) for s_id in source_ids}


class TestCacheKey(unittest.TestCase):
    """测试缓存键生成"""

    def test_generate(self) -> None:
        """测试键生成"""
        key1 = CacheKey.generate("test", {"a": 1, "b": 2})
        key2 = CacheKey.generate("test", {"b": 2, "a": 1})  # 相同参数，不同顺序
        self.assertEqual(key1, key2, "相同参数应生成相同键")

        key3 = CacheKey.generate("test", {"a": 1, "c": 3})
        self.assertNotEqual(key1, key3, "不同参数应生成不同键")

    def test_specialized_keys(self) -> None:
        """测试专用键生成器"""
        # 关系查询键
        rel_key = CacheKey.for_relation_query("source_query", {"source_id": "E1"})
        self.assertTrue(rel_key.startswith("relation:source_query"), "关系查询键前缀错误")

        # 路径查询键
        path_key = CacheKey.for_path_query("E1", "E2", 3, ["DEPENDS_ON"])
        self.assertTrue(path_key.startswith("path:"), "路径查询键前缀错误")

        # 邻域查询键
        neighborhood_key = CacheKey.for_neighborhood_query("E1", 2)
        self.assertTrue(neighborhood_key.startswith("neighborhood:"), "邻域查询键前缀错误")


class TestCacheEntry(unittest.TestCase):
    """测试缓存条目"""

    def test_entry_properties(self) -> None:
        """测试条目属性"""
        data = {"test": "data"}
        entry = CacheEntry(data, time.time() + 60)

        self.assertEqual(entry.data, data, "数据应匹配")
        self.assertFalse(entry.is_expired(), "条目不应过期")

        # 测试访问
        old_access_count = entry.access_count
        old_access_time = entry.last_accessed

        # 等待小段时间
        time.sleep(0.01)

        # 触发访问
        entry.touch()
        self.assertEqual(entry.access_count, old_access_count + 1, "访问计数应增加")
        self.assertGreater(entry.last_accessed, old_access_time, "访问时间应更新")

    def test_expiry(self) -> None:
        """测试过期功能"""
        entry = CacheEntry({}, time.time() - 1)  # 创建已过期条目
        self.assertTrue(entry.is_expired(), "条目应已过期")

        entry = CacheEntry({}, None)  # 创建永不过期条目
        self.assertFalse(entry.is_expired(), "条目不应过期")


class TestCachePolicies(unittest.TestCase):
    """测试缓存策略"""

    def setUp(self) -> None:
        """设置测试环境"""
        # 创建测试条目
        self.entries = {
            "key1": CacheEntry({"data": 1}, None, 100),
            "key2": CacheEntry({"data": 2}, None, 200),
            "key3": CacheEntry({"data": 3}, None, 300),
        }

        # 更新访问情况
        self.entries["key1"].access_count = 10
        self.entries["key2"].access_count = 5
        self.entries["key3"].access_count = 2

        # 设置不同的访问时间
        self.entries["key1"].last_accessed = time.time() - 100
        self.entries["key2"].last_accessed = time.time() - 50
        self.entries["key3"].last_accessed = time.time() - 10

    def test_lru_policy(self) -> None:
        """测试LRU策略"""
        policy = LRUCachePolicy()

        # 注册条目
        for key, entry in self.entries.items():
            policy.on_add(key, entry)

        # 总大小为600，限制为500，应淘汰100个单位
        evict_keys = policy.should_evict(self.entries, 500)

        # 应淘汰最早访问的key1
        self.assertEqual(len(evict_keys), 1, "应淘汰一个键")
        self.assertIn("key1", evict_keys, "应淘汰key1")

    def test_lfu_policy(self) -> None:
        """测试LFU策略"""
        policy = LFUCachePolicy()

        # 注册条目
        for key, entry in self.entries.items():
            policy.on_add(key, entry)

        # 总大小为600，限制为500，应淘汰100个单位
        evict_keys = policy.should_evict(self.entries, 500)

        # 应淘汰访问次数最少的key3
        self.assertEqual(len(evict_keys), 1, "应淘汰一个键")
        self.assertIn("key3", evict_keys, "应淘汰key3")

    def test_frequency_based_policy(self) -> None:
        """测试频率策略"""
        policy = FrequencyBasedPolicy()

        # 注册条目
        for key, entry in self.entries.items():
            policy.on_add(key, entry)

        # 总大小为600，限制为500，应淘汰100个单位
        evict_keys = policy.should_evict(self.entries, 500)

        # 应淘汰热度最低的键（取决于频率和年龄的组合）
        self.assertEqual(len(evict_keys), 1, "应淘汰一个键")
        # 实际淘汰结果依赖具体实现


class TestMultiLayerCache(unittest.TestCase):
    """测试多层缓存"""

    def setUp(self) -> None:
        """设置测试环境"""
        # 创建小型缓存用于测试
        self.cache = MultiLayerCache(
            l1_size=1000,  # 1KB
            l2_size=2000,  # 2KB
            l3_size=3000,  # 3KB
            l1_ttl=10,
            l2_ttl=20,
            l3_ttl=30,
        )

    def test_cache_operations(self) -> None:
        """测试基本缓存操作"""
        # 添加到L1
        self.cache.put("key1", "value1", layer="l1")
        self.assertEqual(self.cache.get("key1"), "value1", "L1缓存读取失败")

        # 添加到L2
        self.cache.put("key2", "value2", layer="l2")
        self.assertEqual(self.cache.get("key2"), "value2", "L2缓存读取失败")

        # 添加到L3
        self.cache.put("key3", "value3", layer="l3")
        self.assertEqual(self.cache.get("key3"), "value3", "L3缓存读取失败")

        # 测试缓存失效
        self.cache.invalidate("key1")
        self.assertIsNone(self.cache.get("key1"), "缓存失效功能失败")

        # 测试前缀失效
        self.cache.put("prefix1_key", "value4", layer="l1")
        self.cache.put("prefix1_key2", "value5", layer="l2")
        invalid_count = self.cache.invalidate_pattern("prefix1_")
        self.assertEqual(invalid_count, 2, "前缀失效应影响2个键")
        self.assertIsNone(self.cache.get("prefix1_key"), "前缀失效功能失败")
        self.assertIsNone(self.cache.get("prefix1_key2"), "前缀失效功能失败")

        # 测试清空
        self.cache.clear()
        self.assertIsNone(self.cache.get("key2"), "清空功能失败")
        self.assertIsNone(self.cache.get("key3"), "清空功能失败")

    def test_layer_promotion(self) -> None:
        """测试层级提升功能"""
        # 添加到L3
        large_data = "x" * 500  # 创建略大的数据
        self.cache.put("promote_key", large_data, layer="l3")

        # 访问多次，触发提升
        for _ in range(5):
            self.cache.get("promote_key")

        # 验证L2缓存命中
        l2_stats = self.cache.stats["l2"]
        self.assertGreater(l2_stats["hits"], 0, "层级提升失败")

    def test_layer_ejection(self) -> None:
        """测试层级淘汰功能"""
        # 填满L1
        data_size = 300
        data = "x" * data_size

        # 添加3个项目，总共900字节
        self.cache.put("key1", data, layer="l1")
        self.cache.put("key2", data, layer="l1")
        self.cache.put("key3", data, layer="l1")

        # L1应包含3个项目
        self.assertEqual(len(self.cache.l1_cache), 3, "L1应包含3个项目")

        # 添加一个更大的项目，触发淘汰
        self.cache.put("key4", "x" * 500, layer="l1")

        # 验证某些项目被降级到L2
        self.assertLess(len(self.cache.l1_cache), 4, "L1应淘汰某些项目")
        self.assertGreater(len(self.cache.l2_cache), 0, "L2应包含降级项目")


class TestRelationIndex(unittest.TestCase):
    """测试关系索引"""

    def setUp(self) -> None:
        """设置测试环境"""
        self.index = RelationIndex()

        # 创建测试关系
        self.relation1 = Relationship(
            id="R1", source_id="E1", target_id="E2", relationship_type=RelationType.DEPENDS_ON
        )

        self.relation2 = Relationship(
            id="R2", source_id="E1", target_id="E3", relationship_type=RelationType.CONTAINS
        )

        self.relation3 = Relationship(
            id="R3", source_id="E2", target_id="E3", relationship_type=RelationType.DEPENDS_ON
        )

        # 添加到索引
        self.index.add_relation(self.relation1)
        self.index.add_relation(self.relation2)
        self.index.add_relation(self.relation3)

    def test_basic_queries(self) -> None:
        """测试基本查询"""
        # 按ID查询
        self.assertEqual(self.index.get_relation("R1"), self.relation1, "按ID查询失败")

        # 按源ID查询
        relations = self.index.get_relations_by_source("E1")
        self.assertEqual(len(relations), 2, "应返回2个关系")
        self.assertIn(self.relation1, relations, "关系1应在结果中")
        self.assertIn(self.relation2, relations, "关系2应在结果中")

        # 按目标ID查询
        relations = self.index.get_relations_by_target("E3")
        self.assertEqual(len(relations), 2, "应返回2个关系")
        self.assertIn(self.relation2, relations, "关系2应在结果中")
        self.assertIn(self.relation3, relations, "关系3应在结果中")

        # 按类型查询
        relations = self.index.get_relations_by_type("DEPENDS_ON")
        self.assertEqual(len(relations), 2, "应返回2个关系")
        self.assertIn(self.relation1, relations, "关系1应在结果中")
        self.assertIn(self.relation3, relations, "关系3应在结果中")

    def test_composite_queries(self) -> None:
        """测试复合查询"""
        # 按源ID和类型查询
        relations = self.index.get_relations_by_source_and_type("E1", "DEPENDS_ON")
        self.assertEqual(len(relations), 1, "应返回1个关系")
        self.assertIn(self.relation1, relations, "关系1应在结果中")

        # 按源ID和目标ID查询
        relations = self.index.get_relations_by_source_and_target("E1", "E3")
        self.assertEqual(len(relations), 1, "应返回1个关系")
        self.assertIn(self.relation2, relations, "关系2应在结果中")

        # 按完整条件查询
        relation = self.index.get_relation_by_endpoints_and_type("E1", "E2", "DEPENDS_ON")
        self.assertEqual(relation, self.relation1, "完整条件查询失败")

    def test_removal(self) -> None:
        """测试移除功能"""
        # 移除关系
        success = self.index.remove_relation("R1")
        self.assertTrue(success, "关系移除应成功")

        # 验证移除结果
        self.assertIsNone(self.index.get_relation("R1"), "关系应已移除")

        # 再次移除应失败
        success = self.index.remove_relation("R1")
        self.assertFalse(success, "重复移除应失败")

        # 验证其他索引也已更新
        relations = self.index.get_relations_by_source("E1")
        self.assertEqual(len(relations), 1, "应只剩1个关系")
        self.assertIn(self.relation2, relations, "关系2应在结果中")

        # 清空索引
        self.index.clear()
        self.assertEqual(self.index.size, 0, "索引应为空")


class TestQueryIndexOptimizer(unittest.TestCase):
    """测试查询索引优化器"""

    def setUp(self) -> Any:
        """设置测试环境"""
        self.optimizer = QueryIndexOptimizer(
            cache_size_mb=1,  # 1MB
            enable_hot_cache=True,
            enable_frequency_tracking=True,
        )

        # 模拟查询函数
        def mock_query(param1: Optional[Any] = None, param2: Optional[Any] = None) -> Any:
            time.sleep(0.01)  # 模拟查询延迟
            return {"param1": param1, "param2": param2}

        self.mock_query = mock_query

        # 准备测试数据
        self.relation1 = Relationship(
            id="R1", source_id="E1", target_id="E2", relationship_type=RelationType.DEPENDS_ON
        )

        # 更新索引
        self.optimizer.update_index(self.relation1)

    def test_optimize_query(self) -> None:
        """测试查询优化"""
        # 第一次查询（缓存未命中）
        start_time = time.time()
        result1 = self.optimizer.optimize_query(
            self.mock_query, "test:query", {"param1": "value1", "param2": "value2"}
        )
        query1_time = time.time() - start_time

        # 第二次查询（缓存命中）
        start_time = time.time()
        result2 = self.optimizer.optimize_query(
            self.mock_query, "test:query", {"param1": "value1", "param2": "value2"}
        )
        query2_time = time.time() - start_time

        # 验证结果相同
        self.assertEqual(result1, result2, "查询结果应相同")

        # 验证第二次查询更快
        self.assertLess(query2_time, query1_time, "缓存命中应更快")

        # 验证缓存命中统计
        stats = self.optimizer.get_stats()
        self.assertEqual(stats["cache_hit_count"], 1, "应有一次缓存命中")

    def test_index_query(self) -> None:
        """测试索引查询"""
        # 使用索引查询
        cache_key = "relation:id_query"
        query_args = {"relation_id": "R1"}

        # 应该命中索引
        result = self.optimizer.optimize_query(
            lambda **kwargs: None,  # 不应被调用
            cache_key,
            query_args,
        )

        # 验证结果
        self.assertEqual(result, self.relation1, "索引查询结果不正确")

        # 验证索引命中统计
        stats = self.optimizer.get_stats()
        self.assertEqual(stats["index_hit_count"], 1, "应有一次索引命中")


class TestRelationQueryOptimizer(unittest.TestCase):
    """测试关系查询优化器"""

    def setUp(self) -> None:
        """设置测试环境"""
        # 创建模拟关系管理器
        self.relation_manager = MockRelationManager()

        # 创建查询优化器
        self.query_optimizer = RelationQueryOptimizer(
            relation_manager=self.relation_manager,
            enable_preloading=True,
            enable_batch_processing=True,
        )

        # 创建测试关系
        for i in range(1, 11):
            relation = Relationship(
                id=f"R{i}",
                source_id=f"E{i}",
                target_id=f"E{i + 10}",
                relationship_type=RelationType.DEPENDS_ON,
            )
            self.relation_manager.add_relation(relation)

            relation = Relationship(
                id=f"RC{i}",
                source_id=f"E{i}",
                target_id=f"E{i + 20}",
                relationship_type=RelationType.CONTAINS,
            )
            self.relation_manager.add_relation(relation)

    def test_cached_queries(self) -> None:
        """测试缓存查询"""
        # 第一次查询
        start_time = time.time()
        relation = self.query_optimizer.get_relation("R1")
        first_query_time = time.time() - start_time

        # 第二次查询（应从缓存获取）
        start_time = time.time()
        relation_cached = self.query_optimizer.get_relation("R1")
        second_query_time = time.time() - start_time

        # 验证结果相同
        self.assertEqual(relation.id, relation_cached.id, "缓存结果应相同")

        # 验证第二次查询更快
        self.assertLess(second_query_time, first_query_time, "缓存查询应更快")

        # 验证调用计数
        self.assertEqual(self.relation_manager.call_count, 1, "应只有一次实际调用")

    def test_batch_queries(self) -> None:
        """测试批量查询"""
        # 批量查询
        relation_ids = ["R1", "R2", "R3", "R4", "R5"]

        start_time = time.time()
        batch_result = self.query_optimizer.batch_get_relations(relation_ids)
        batch_query_time = time.time() - start_time

        # 验证结果
        self.assertEqual(len(batch_result), 5, "应返回5个关系")
        for rel_id in relation_ids:
            self.assertIn(rel_id, batch_result, f"结果应包含{rel_id}")

        # 单个查询总时间
        start_time = time.time()
        for rel_id in relation_ids:
            self.query_optimizer.get_relation(rel_id)
        single_query_time = time.time() - start_time

        # 验证批量查询更快
        self.assertLess(batch_query_time, single_query_time, "批量查询应更快")

    def test_relation_type_query(self) -> None:
        """测试关系类型查询"""
        # 查询特定类型
        relations = self.query_optimizer.get_relations_by_type("DEPENDS_ON")

        # 验证结果
        self.assertEqual(len(relations), 10, "应返回10个DEPENDS_ON关系")

        # 测试第二次查询（缓存）
        call_count_before = self.relation_manager.call_count
        self.query_optimizer.get_relations_by_type("DEPENDS_ON")
        self.assertEqual(
            self.relation_manager.call_count, call_count_before, "第二次查询应使用缓存"
        )


class TestHotRelationAnalyzer(unittest.TestCase):
    """测试热点关系分析器"""

    def setUp(self) -> None:
        """设置测试环境"""
        # 创建分析器
        self.analyzer = HotRelationAnalyzer(
            scan_interval=1,  # 1秒扫描间隔，便于测试
            hot_threshold=5,  # 较低的热点阈值
            enable_auto_indexing=False,  # 禁用自动索引
        )

    def test_relation_tracking(self) -> None:
        """测试关系跟踪"""
        # 跟踪关系查询
        for _ in range(10):
            self.analyzer.track_relation_query(
                relation_type="DEPENDS_ON", source_id="E1", target_id="E2"
            )

        # 验证计数
        self.assertEqual(
            self.analyzer.relation_type_counter["DEPENDS_ON"], 10, "关系类型计数不正确"
        )

        self.assertEqual(self.analyzer.entity_counter["E1"], 10, "实体计数不正确")

        self.assertEqual(self.analyzer.entity_pair_counter["E1:E2"], 10, "实体对计数不正确")

        # 验证热点集合
        self.assertIn("DEPENDS_ON", self.analyzer.hot_relation_types, "应成为热点关系类型")
        self.assertIn("E1", self.analyzer.hot_entities, "应成为热点实体")
        self.assertIn("E1:E2", self.analyzer.hot_entity_pairs, "应成为热点实体对")

    def test_analysis(self) -> None:
        """测试分析功能"""
        # 添加多种查询模式
        for _ in range(8):
            self.analyzer.track_relation_query(relation_type="DEPENDS_ON")

        for _ in range(6):
            self.analyzer.track_relation_query(relation_type="CONTAINS")

        for _ in range(4):
            self.analyzer.track_relation_query(relation_type="CALLS")

        # 执行分析
        analysis = self.analyzer.analyze_hot_relations()

        # 验证分析结果
        self.assertGreaterEqual(len(analysis["top_relation_types"]), 3, "应包含至少3种关系类型")
        self.assertEqual(
            analysis["top_relation_types"][0]["type"], "DEPENDS_ON", "DEPENDS_ON应排第一"
        )

        # 验证优化建议
        self.assertGreater(len(analysis["optimization_suggestions"]), 0, "应有优化建议")

        # 重置计数器
        history = self.analyzer.reset_counters()

        # 验证计数器已重置
        self.assertEqual(len(self.analyzer.relation_type_counter), 0, "计数器应已重置")
        self.assertEqual(len(history["relation_type_counter"]), 3, "历史记录应保存3个类型")

    def test_auto_indexing(self) -> None:
        """测试自动索引功能"""
        # 创建索引优化器
        index_optimizer = QueryIndexOptimizer(
            cache_size_mb=1,  # 1MB
            enable_hot_cache=True,
            enable_frequency_tracking=True,
        )

        # 创建带有索引优化器的分析器
        analyzer = HotRelationAnalyzer(
            index_optimizer=index_optimizer,
            scan_interval=1,  # 1秒
            hot_threshold=2,  # 非常低的阈值，便于测试
            enable_auto_indexing=True,
        )

        # 添加中优先级处理支持（用于测试）
        analyzer.process_medium_priority = True

        # 创建模拟关系
        relation1 = Relationship(
            id="R1", source_id="E1", target_id="E2", relationship_type=RelationType.DEPENDS_ON
        )

        relation2 = Relationship(
            id="R2", source_id="E1", target_id="E3", relationship_type=RelationType.CONTAINS
        )

        relation3 = Relationship(
            id="R3", source_id="E4", target_id="E5", relationship_type=RelationType.DEPENDS_ON
        )

        # 将关系添加到缓存
        relation_key1 = "relation:type_query:DEPENDS_ON"
        index_optimizer.cache.put(relation_key1, [relation1, relation3], "l2")

        relation_key2 = "relation:type_query:CONTAINS"
        index_optimizer.cache.put(relation_key2, [relation2], "l3")

        source_key = "relation:source_query:E1"
        index_optimizer.cache.put(source_key, [relation1, relation2], "l2")

        # 跟踪多次查询以触发自动索引
        for _ in range(10):
            analyzer.track_relation_query(
                relation_type="DEPENDS_ON", source_id="E1", target_id="E2"
            )

        for _ in range(5):
            analyzer.track_relation_query(relation_type="CONTAINS", source_id="E1", target_id="E3")

        for _ in range(7):
            analyzer.track_relation_query(source_id="E1")

        # 触发分析
        analysis = analyzer.analyze_hot_relations()

        # 验证分析中包含优化建议
        self.assertIn("optimization_suggestions", analysis, "分析结果应包含优化建议")
        self.assertGreater(len(analysis["optimization_suggestions"]), 0, "应至少有一个优化建议")

        # 记录初始状态
        initial_triggers = analyzer.auto_index_triggers
        initial_indexed = analyzer.auto_indexed_relations

        # 手动调用自动索引功能
        analyzer._apply_auto_indexing(analysis)

        # 验证基本结果
        self.assertEqual(analyzer.auto_index_triggers, initial_triggers + 1, "索引触发计数应增加1")
        self.assertGreater(analyzer.auto_indexed_relations, initial_indexed, "索引关系计数应增加")

        # 验证热点键是否已添加到缓存
        self.assertIn(relation_key1, index_optimizer.cache.hot_keys, "关系类型应添加到热点键")

        # 测试关系类型索引功能
        self.assertGreater(
            len(index_optimizer.relation_index.type_index.get("DEPENDS_ON", [])),
            0,
            "DEPENDS_ON关系应添加到类型索引",
        )

        # 测试实体索引功能
        self.assertGreaterEqual(
            len(index_optimizer.relation_index.source_index.get("E1", [])),
            2,
            "E1实体应添加到源索引",
        )

        # 测试重复索引检测
        # 再次调用自动索引，应该检测到已有索引
        analyzer._apply_auto_indexing(analysis)
        # 验证计数增加但不会重复索引相同关系
        self.assertEqual(analyzer.auto_index_triggers, initial_triggers + 2, "索引触发计数应增加2")

        # 测试特殊情况：实体对索引
        for _ in range(10):
            analyzer.track_relation_query(source_id="E1", target_id="E3")

        analysis2 = analyzer.analyze_hot_relations()
        analyzer._apply_auto_indexing(analysis2)

        # 验证实体对索引
        pair_key = "relation:source_target_query:E1_E3"
        self.assertIn(pair_key, index_optimizer.cache.hot_keys, "实体对应添加到热点键")

        # 关闭分析器
        analyzer.stop()

    def test_auto_indexing_edge_cases(self) -> float:
        """测试自动索引边缘情况"""
        # 创建索引优化器
        index_optimizer = QueryIndexOptimizer(
            cache_size_mb=1,  # 1MB
            enable_hot_cache=True,
            enable_frequency_tracking=True,
        )

        # 创建带有索引优化器的分析器
        analyzer = HotRelationAnalyzer(
            index_optimizer=index_optimizer,
            scan_interval=1,  # 1秒
            hot_threshold=2,
            enable_auto_indexing=True,
        )

        # 测试空分析结果
        empty_analysis = {"optimization_suggestions": []}
        analyzer._apply_auto_indexing(empty_analysis)
        self.assertEqual(analyzer.auto_index_triggers, 0, "空分析不应增加触发计数")

        # 测试无优化建议的分析结果
        no_suggestions_analysis = {"other_key": "value"}
        analyzer._apply_auto_indexing(no_suggestions_analysis)
        self.assertEqual(analyzer.auto_index_triggers, 0, "无建议分析不应增加触发计数")

        # 记录初始触发计数
        initial_triggers = analyzer.auto_index_triggers

        # 测试缺少必要字段的建议
        incomplete_suggestion = {
            "optimization_suggestions": [
                {"type": "relation_type_index", "priority": "high"},  # 缺少value字段
                {"value": "CONTAINS", "priority": "high"},  # 缺少type字段
            ]
        }
        # 这应该被异常处理捕获并处理，不应抛出异常
        analyzer._apply_auto_indexing(incomplete_suggestion)
        self.assertEqual(analyzer.auto_index_triggers, initial_triggers + 1, "应增加触发计数")

        # 测试实体对索引缺少必要ID
        entity_pair_incomplete = {
            "optimization_suggestions": [
                {
                    "type": "entity_pair_index",
                    "value": "pair1",
                    "source_id": "E1",  # 缺少target_id
                    "priority": "high",
                }
            ]
        }
        analyzer._apply_auto_indexing(entity_pair_incomplete)
        self.assertEqual(analyzer.auto_index_triggers, initial_triggers + 2, "应增加触发计数")

        # 测试未知建议类型
        unknown_type_suggestion = {
            "optimization_suggestions": [
                {"type": "unknown_type", "value": "test", "priority": "high"}
            ]
        }
        analyzer._apply_auto_indexing(unknown_type_suggestion)
        self.assertEqual(analyzer.auto_index_triggers, initial_triggers + 3, "应增加触发计数")

        # 测试未找到的关系类型
        not_found_suggestion = {
            "optimization_suggestions": [
                {"type": "relation_type_index", "value": "NOT_EXIST_TYPE", "priority": "high"}
            ]
        }
        # 应正确处理找不到关系的情况
        analyzer._apply_auto_indexing(not_found_suggestion)
        self.assertEqual(analyzer.auto_index_triggers, initial_triggers + 4, "应增加触发计数")

        # 测试中优先级处理
        analyzer.process_medium_priority = True
        medium_priority_suggestion = {
            "optimization_suggestions": [
                {"type": "relation_type_index", "value": "MEDIUM_PRIORITY", "priority": "medium"}
            ]
        }
        analyzer._apply_auto_indexing(medium_priority_suggestion)
        self.assertEqual(analyzer.auto_index_triggers, initial_triggers + 5, "应增加触发计数")

        # 模拟内存使用率高的情况
        def mock_high_memory_usage() -> float:
            return 0.95

        original_get_memory = analyzer._get_current_memory_usage
        analyzer._get_current_memory_usage = mock_high_memory_usage

        # 测试在高内存使用率下跳过中优先级处理
        analyzer._apply_auto_indexing(medium_priority_suggestion)
        self.assertEqual(analyzer.auto_index_triggers, initial_triggers + 6, "应增加触发计数")

        # 恢复原始方法
        analyzer._get_current_memory_usage = original_get_memory

        # 关闭分析器
        analyzer.stop()


class TestIntegration(unittest.TestCase):
    """集成测试"""

    def setUp(self) -> None:
        """设置测试环境"""
        # 创建关系管理器
        self.relation_manager = MockRelationManager()

        # 创建索引优化器
        self.index_optimizer = QueryIndexOptimizer(
            cache_size_mb=1,  # 1MB
            enable_hot_cache=True,
            enable_frequency_tracking=True,
        )

        # 创建查询优化器
        self.query_optimizer = RelationQueryOptimizer(
            relation_manager=self.relation_manager,
            index_optimizer=self.index_optimizer,
            enable_preloading=True,
            enable_batch_processing=True,
        )

        # 创建热点分析器
        self.analyzer = HotRelationAnalyzer(
            index_optimizer=self.index_optimizer,
            scan_interval=1,  # 1秒
            hot_threshold=3,  # 较低的阈值
            enable_auto_indexing=True,
        )

        # 创建测试关系
        for i in range(1, 21):
            relation = Relationship(
                id=f"R{i}",
                source_id=f"E{i % 5 + 1}",  # 只使用5个源实体
                target_id=f"E{i + 20}",
                relationship_type=(
                    RelationType.DEPENDS_ON
                    if i % 3 == 0
                    else RelationType.CONTAINS
                    if i % 3 == 1
                    else RelationType.CALLS
                ),
            )
            self.relation_manager.add_relation(relation)

    def test_end_to_end_workflow(self) -> None:
        """测试端到端工作流"""
        # 阶段1：执行初始查询
        start_time = time.time()
        initial_results = []
        for i in range(1, 6):
            result = self.query_optimizer.get_relations_by_source(f"E{i}")
            initial_results.append(result)

            # 同时跟踪查询
            self.analyzer.track_relation_query(source_id=f"E{i}")

        initial_query_time = time.time() - start_time

        # 阶段2：执行重复查询（验证缓存效果）
        start_time = time.time()
        cached_results = []
        for i in range(1, 6):
            result = self.query_optimizer.get_relations_by_source(f"E{i}")
            cached_results.append(result)

        cached_query_time = time.time() - start_time

        # 验证缓存加速效果
        self.assertLess(cached_query_time, initial_query_time * 0.5, "缓存查询应至少快2倍")

        # 阶段3：执行热点查询以形成热点关系
        for _ in range(5):
            self.analyzer.track_relation_query(relation_type="DEPENDS_ON", source_id="E1")

        # 等待分析器运行
        time.sleep(1.5)

        # 阶段4：获取统计信息
        query_stats = self.query_optimizer.get_stats()
        index_stats = self.index_optimizer.get_stats()
        analyzer_stats = self.analyzer.get_stats()

        # 验证基本统计
        self.assertGreater(query_stats["query_count"], 0, "应有查询")
        self.assertGreater(query_stats["cache_hit_count"], 0, "应有缓存命中")

        # 验证热点识别
        self.assertGreaterEqual(analyzer_stats["hot_relation_types_count"], 1, "应有热点关系类型")

        # 关闭热点分析器
        self.analyzer.stop()


if __name__ == "__main__":
    unittest.main()
