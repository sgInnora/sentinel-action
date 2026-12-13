"""
批量导入集成测试

本模块测试知识图谱系统批量导入功能的端到端集成，包括与真实数据库和存储
系统的集成。这些测试将验证导入功能的实际效果和性能指标。
"""

import json
import logging
import os
import tempfile
import time
import unittest
from typing import Any, Dict, List, Optional

from knowledge_graph.core.batch_importer import BatchImporter

# 导入待测试模块
from knowledge_graph.core.entity_model import EntityModel, EntityType
from knowledge_graph.core.graph_query import GraphQuery
from knowledge_graph.core.relation_manager import BatchProcessingMode, RelationManager
from knowledge_graph.core.relation_model import RelationModel, RelationType
from knowledge_graph.core.vector_storage import VectorStorageManager


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class TestBatchIntegration(unittest.TestCase):
    """批量导入集成测试类"""

    @classmethod
    def setUpClass(cls) -> None:
        """测试类前准备"""
        # 准备测试数据目录
        cls.test_data_dir = os.path.join(os.path.dirname(__file__), "test_data")
        cls.sample_entities_json = os.path.join(cls.test_data_dir, "sample_entities.json")
        cls.sample_relations_json = os.path.join(cls.test_data_dir, "sample_relations.json")
        cls.sample_graph_json = os.path.join(cls.test_data_dir, "sample_graph.json")
        cls.sample_entities_jsonl = os.path.join(cls.test_data_dir, "sample_entities.jsonl")
        cls.sample_entities_csv = os.path.join(cls.test_data_dir, "sample_entities.csv")

    def setUp(self) -> None:
        """测试前准备"""
        # 创建真实的RelationManager和VectorStorageManager实例
        # 注意：这些测试将使用临时存储或测试数据库
        self.relation_manager = RelationManager(use_mock=True)  # 使用模拟模式避免真正的数据库访问
        self.vector_storage = VectorStorageManager(use_mock=True)  # 使用模拟模式
        self.graph_query = GraphQuery(
            relation_manager=self.relation_manager, vector_storage=self.vector_storage
        )

        # 创建BatchImporter实例
        self.importer = BatchImporter(
            relation_manager=self.relation_manager,
            vector_storage=self.vector_storage,
            graph_query=self.graph_query,
            max_workers=2,
            batch_size=10,
            retry_attempts=2,
        )

        logger.info("集成测试环境准备完成")

    def tearDown(self) -> None:
        """测试后清理"""
        # 关闭导入器
        self.importer.close()

        # 关闭其他资源
        if hasattr(self.relation_manager, "close"):
            self.relation_manager.close()

        if hasattr(self.vector_storage, "close"):
            self.vector_storage.close()

        if hasattr(self.graph_query, "close"):
            self.graph_query.close()

        logger.info("集成测试环境清理完成")

    def test_entity_import_with_embeddings(self) -> None:
        """测试实体导入和向量嵌入创建的集成"""
        # 跳过真实数据库测试，除非明确设置了环境变量
        if os.environ.get("RUN_INTEGRATION_TESTS") != "true":
            self.skipTest("跳过集成测试，设置RUN_INTEGRATION_TESTS=true以运行")

        # 进行实体导入
        result = self.importer.import_entities_from_file(
            file_path=self.sample_entities_json,
            entity_type=EntityType.VULNERABILITY,
            create_embeddings=True,
        )

        # 验证导入成功
        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["succeeded_items"] > 0)

        # 验证向量嵌入已创建（通过向量搜索验证）
        if self.vector_storage.is_available():
            query_text = "high severity vulnerability"
            search_results = self.vector_storage.search(text=query_text, limit=3)

            # 应该找到至少一个匹配项
            self.assertTrue(len(search_results) > 0)

            logger.info(f"向量搜索结果: {search_results}")

    def test_relation_import_performance(self) -> None:
        """测试关系导入性能"""
        # 跳过真实数据库测试，除非明确设置了环境变量
        if os.environ.get("RUN_INTEGRATION_TESTS") != "true":
            self.skipTest("跳过集成测试，设置RUN_INTEGRATION_TESTS=true以运行")

        # 生成大量测试关系数据
        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as f:
            # 生成1000个测试关系（仅用于性能测试）
            for i in range(1000):
                relation = {
                    "relation_type": "affects",
                    "source_id": f"entity-vulnerability-{i}",
                    "target_id": f"entity-component-{i}",
                    "directed": True,
                    "weight": 1.0,
                    "confidence": 0.9,
                }
                f.write(json.dumps(relation).encode("utf-8") + b"\n")

            temp_file_path = f.name

        try:
            # 记录开始时间
            start_time = time.time()

            # 进行关系导入
            result = self.importer.import_relations_from_file(
                file_path=temp_file_path,
                format="jsonl",
                processing_mode=BatchProcessingMode.PARALLEL,
            )

            # 计算导入时间
            import_time = time.time() - start_time

            # 验证导入成功并记录性能指标
            self.assertEqual(result["status"], "completed")
            logger.info(f"导入 {result['total_items']} 个关系用时 {import_time:.2f} 秒")
            logger.info(f"每秒导入关系数: {result['total_items'] / import_time:.2f}")

            # 性能应该达到一定标准（仅作为参考）
            if import_time > 0:
                relations_per_second = result["total_items"] / import_time
                logger.info(f"每秒导入关系数: {relations_per_second:.2f}")

                # 这个阈值应根据实际环境调整
                # self.assertTrue(relations_per_second > 50, "关系导入性能低于预期")

        finally:
            # 清理临时文件
            if os.path.exists(temp_file_path):
                os.remove(temp_file_path)

    def test_complete_graph_import(self) -> None:
        """测试完整图（实体和关系）导入"""
        # 跳过真实数据库测试，除非明确设置了环境变量
        if os.environ.get("RUN_INTEGRATION_TESTS") != "true":
            self.skipTest("跳过集成测试，设置RUN_INTEGRATION_TESTS=true以运行")

        # 进行图导入
        result = self.importer.import_graph_from_file(
            file_path=self.sample_graph_json, create_embeddings=True
        )

        # 验证导入成功
        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["entity_count"] > 0)
        self.assertTrue(result["relation_count"] > 0)

        logger.info(f"导入了 {result['entity_count']} 个实体和 {result['relation_count']} 个关系")

        # 验证图查询是否能检索到导入的数据
        # 示例：获取特定实体的关系
        if "entity_ids" in result and result["entity_ids"]:
            entity_id = result["entity_ids"][0]
            relations = self.graph_query.get_entity_relations(entity_id)

            logger.info(f"实体 {entity_id} 的关系: {relations}")

    def test_streaming_import_large_data(self) -> None:
        """测试流式导入大量数据"""
        # 跳过真实数据库测试，除非明确设置了环境变量
        if os.environ.get("RUN_INTEGRATION_TESTS") != "true":
            self.skipTest("跳过集成测试，设置RUN_INTEGRATION_TESTS=true以运行")

        # 创建大量测试数据
        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as f:
            # 生成500个测试实体
            for i in range(500):
                entity = {
                    "entity_type": "vulnerability",
                    "name": f"Test Vulnerability {i}",
                    "description": f"Test description {i}",
                    "attributes": {
                        "severity": {
                            "name": "severity",
                            "value": "high" if i % 3 == 0 else "medium",
                            "data_type": "string",
                        }
                    },
                }
                f.write(json.dumps(entity).encode("utf-8") + b"\n")

            temp_file_path = f.name

        try:
            # 打开文件进行流式处理
            with open(temp_file_path, "rb") as stream_file:
                # 进行流式导入
                task_id = self.importer.import_streaming_data(
                    stream=stream_file, format="jsonl", task_type="entity", create_embeddings=True
                )

            # 等待任务完成
            max_wait = 30  # 最多等待30秒
            start_time = time.time()

            while time.time() - start_time < max_wait:
                task = self.importer.get_task(task_id)
                if task and task["status"] in ["completed", "failed"]:
                    break
                time.sleep(0.5)
                logger.info(f"等待任务完成... 进度: {task['progress']:.1f}%")

            # 验证任务完成状态
            task = self.importer.get_task(task_id)
            self.assertIsNotNone(task)
            self.assertEqual(task["status"], "completed")

            logger.info(f"流式导入完成: {task['succeeded_items']}/{task['total_items']} 成功")

        finally:
            # 清理临时文件
            if os.path.exists(temp_file_path):
                os.remove(temp_file_path)

    def test_different_file_formats(self) -> None:
        """测试不同文件格式的导入"""
        # 跳过真实数据库测试，除非明确设置了环境变量
        if os.environ.get("RUN_INTEGRATION_TESTS") != "true":
            self.skipTest("跳过集成测试，设置RUN_INTEGRATION_TESTS=true以运行")

        # 测试JSON格式导入
        json_result = self.importer.import_entities_from_file(
            file_path=self.sample_entities_json, create_embeddings=False
        )

        # 测试JSONL格式导入
        jsonl_result = self.importer.import_entities_from_file(
            file_path=self.sample_entities_jsonl, create_embeddings=False
        )

        # 测试CSV格式导入
        csv_result = self.importer.import_entities_from_file(
            file_path=self.sample_entities_csv, create_embeddings=False
        )

        # 验证所有格式都成功导入
        self.assertEqual(json_result["status"], "completed")
        self.assertEqual(jsonl_result["status"], "completed")
        self.assertEqual(csv_result["status"], "completed")

        logger.info(
            f"JSON格式导入: {json_result['succeeded_items']}/{json_result['total_items']} 成功"
        )
        logger.info(
            f"JSONL格式导入: {jsonl_result['succeeded_items']}/{jsonl_result['total_items']} 成功"
        )
        logger.info(
            f"CSV格式导入: {csv_result['succeeded_items']}/{csv_result['total_items']} 成功"
        )


if __name__ == "__main__":
    unittest.main()
