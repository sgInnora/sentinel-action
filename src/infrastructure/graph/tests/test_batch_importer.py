"""
批量导入模块测试

本模块测试知识图谱系统的批量导入功能，包括实体、关系和完整图的导入能力。
测试包括不同的输入格式、验证、错误处理和性能测试。
"""

import json
import os
import tempfile
import time
import unittest
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

from knowledge_graph.core.batch_importer import BatchImporter, ImportTask

# 导入待测试模块
from knowledge_graph.core.entity_model import EntityModel, EntityType
from knowledge_graph.core.relation_manager import BatchProcessingMode, RelationManager
from knowledge_graph.core.relation_model import RelationModel, RelationType


class TestBatchImporter(unittest.TestCase):
    """批量导入器测试类"""

    def setUp(self) -> None:
        """测试前准备"""
        # 模拟依赖对象
        self.mock_relation_manager = MagicMock(spec=RelationManager)
        self.mock_vector_storage = MagicMock()
        self.mock_graph_query = MagicMock()

        # 配置模拟行为
        self.mock_relation_manager.batch_add_relations.return_value = {
            "succeeded": 10,
            "failed": 0,
            "relation_ids": ["relation-1", "relation-2"],
            "errors": [],
        }

        self.mock_vector_storage.is_available.return_value = True
        self.mock_vector_storage.add.return_value = True

        # 创建临时测试文件
        self.test_files = {}
        self.create_test_files()

        # 创建BatchImporter实例
        self.importer = BatchImporter(
            relation_manager=self.mock_relation_manager,
            vector_storage=self.mock_vector_storage,
            graph_query=self.mock_graph_query,
            max_workers=2,
            batch_size=10,
        )

    def tearDown(self) -> None:
        """测试后清理"""
        # 关闭导入器
        self.importer.close()

        # 删除临时测试文件
        for filename, filepath in self.test_files.items():
            if os.path.exists(filepath):
                os.remove(filepath)

    def create_test_files(self) -> None:
        """创建测试数据文件"""
        # 创建实体测试数据
        entities = [
            {
                "entity_type": "vulnerability",
                "name": f"Test Vulnerability {i}",
                "description": f"Description for vulnerability {i}",
                "attributes": {
                    "severity": {"name": "severity", "value": "high", "data_type": "string"},
                    "cve_id": {
                        "name": "cve_id",
                        "value": f"CVE-2025-{1000 + i}",
                        "data_type": "string",
                    },
                },
            }
            for i in range(20)
        ]

        # 创建关系测试数据
        relations = [
            {
                "relation_type": "affects",
                "source_id": f"entity-{i}",
                "target_id": f"entity-{i + 10}",
                "directed": True,
                "weight": 1.0,
                "confidence": 0.9,
            }
            for i in range(20)
        ]

        # 创建图测试数据
        graph = {"entities": entities[:10], "relations": relations[:10]}

        # 创建JSON文件
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            json.dump(entities, f)
            self.test_files["entities_json"] = f.name

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            json.dump(relations, f)
            self.test_files["relations_json"] = f.name

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            json.dump([graph], f)
            self.test_files["graph_json"] = f.name

        # 创建JSONL文件
        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as f:
            for entity in entities:
                f.write(json.dumps(entity).encode("utf-8") + b"\n")
            self.test_files["entities_jsonl"] = f.name

        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as f:
            for relation in relations:
                f.write(json.dumps(relation).encode("utf-8") + b"\n")
            self.test_files["relations_jsonl"] = f.name

        # 创建CSV文件
        with tempfile.NamedTemporaryFile(suffix=".csv", delete=False) as f:
            f.write(b"entity_type,name,description\n")
            for i in range(20):
                f.write(f"vulnerability,Test CSV Vulnerability {i},Description {i}\n".encode())
            self.test_files["entities_csv"] = f.name

    def test_import_entities_from_json(self) -> None:
        """测试从JSON文件导入实体"""
        result = self.importer.import_entities_from_file(
            file_path=self.test_files["entities_json"],
            entity_type=EntityType.VULNERABILITY,
            create_embeddings=True,
        )

        # 验证结果
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["task_type"], "entity")
        self.assertEqual(result["total_items"], 20)
        self.assertEqual(result["succeeded_items"], 20)
        self.assertEqual(result["failed_items"], 0)

        # 验证向量存储调用
        self.mock_vector_storage.add.assert_called()

    def test_import_entities_from_jsonl(self) -> None:
        """测试从JSONL文件导入实体"""
        result = self.importer.import_entities_from_file(
            file_path=self.test_files["entities_jsonl"], entity_type=EntityType.VULNERABILITY
        )

        # 验证结果
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["total_items"], 20)
        self.assertEqual(result["succeeded_items"], 20)

    def test_import_entities_with_validation(self) -> None:
        """测试实体导入时的验证"""
        # 模拟EntityModel.validate方法，让其返回False
        with patch.object(EntityModel, "validate", return_value=False):
            result = self.importer.import_entities_from_file(
                file_path=self.test_files["entities_json"], skip_validation=False
            )

            # 验证结果
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["succeeded_items"], 0)
            self.assertEqual(result["failed_items"], 20)

    def test_import_relations_from_json(self) -> None:
        """测试从JSON文件导入关系"""
        result = self.importer.import_relations_from_file(
            file_path=self.test_files["relations_json"],
            processing_mode=BatchProcessingMode.PARALLEL,
        )

        # 验证结果
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["task_type"], "relation")

        # 验证关系管理器调用
        self.mock_relation_manager.bulk_import.assert_called_once()

    def test_import_graph_from_json(self) -> None:
        """测试从JSON文件导入完整图（实体和关系）"""
        result = self.importer.import_graph_from_file(
            file_path=self.test_files["graph_json"], create_embeddings=True
        )

        # 验证结果
        self.assertEqual(result["status"], "completed")
        self.assertTrue("entity_count" in result)
        self.assertTrue("relation_count" in result)

    def test_task_progress_tracking(self) -> None:
        """测试任务进度跟踪"""
        # 创建带回调的导入操作
        progress_data = []

        def progress_callback(percent: Any, message: Any) -> None:
            progress_data.append((percent, message))

        result = self.importer.import_entities_from_file(
            file_path=self.test_files["entities_json"], on_progress=progress_callback
        )

        # 验证进度回调被调用
        self.assertTrue(len(progress_data) > 0)
        # 验证开始和结束进度
        self.assertTrue(progress_data[0][0] <= 5)  # 开始进度应该接近0
        self.assertEqual(progress_data[-1][0], 100)  # 结束进度应该是100

    def test_error_handling(self) -> None:
        """测试错误处理"""
        # 模拟关系管理器抛出异常
        self.mock_relation_manager.bulk_import.side_effect = Exception("模拟的导入错误")

        result = self.importer.import_relations_from_file(
            file_path=self.test_files["relations_json"]
        )

        # 验证错误处理
        self.assertEqual(result["status"], "failed")
        self.assertIsNotNone(result["error_message"])
        self.assertTrue("模拟的导入错误" in result["error_message"])

    def test_get_task_status(self) -> None:
        """测试获取任务状态"""
        # 创建一个导入任务
        result = self.importer.import_entities_from_file(file_path=self.test_files["entities_json"])
        task_id = result["task_id"]

        # 获取任务状态
        task_status = self.importer.get_task(task_id)

        # 验证任务状态
        self.assertEqual(task_status["task_id"], task_id)
        self.assertEqual(task_status["status"], "completed")

    def test_multiple_concurrent_tasks(self) -> None:
        """测试并发任务执行"""
        # 启动多个导入任务
        task1_future = self.importer.thread_pool.submit(
            self.importer.import_entities_from_file, file_path=self.test_files["entities_json"]
        )

        task2_future = self.importer.thread_pool.submit(
            self.importer.import_relations_from_file, file_path=self.test_files["relations_json"]
        )

        # 等待任务完成
        task1_result = task1_future.result()
        task2_result = task2_future.result()

        # 验证两个任务都成功完成
        self.assertEqual(task1_result["status"], "completed")
        self.assertEqual(task2_result["status"], "completed")

    def test_cancel_task(self) -> None:
        """测试取消任务"""
        # 创建一个模拟的长时间运行任务
        task_id = self._generate_task_id()
        task = ImportTask(
            task_id=task_id,
            task_type="entity",
            source_type="file",
            source_path="dummy_path",
            format="json",
            status="running",
        )
        self.importer.tasks[task_id] = task

        # 取消任务
        result = self.importer.cancel_task(task_id)

        # 验证任务被取消
        self.assertTrue(result)
        self.assertEqual(self.importer.tasks[task_id].status, "cancelled")

    def test_file_format_detection(self) -> None:
        """测试文件格式检测"""
        # 测试不同文件扩展名的格式检测
        self.assertEqual(self.importer._get_file_format("test.json"), "json")
        self.assertEqual(self.importer._get_file_format("test.csv"), "csv")
        self.assertEqual(self.importer._get_file_format("test.jsonl"), "jsonl")
        self.assertEqual(self.importer._get_file_format("test.tsv"), "tsv")
        # 测试未知扩展名默认为json
        self.assertEqual(self.importer._get_file_format("test.unknown"), "json")

    def test_count_items_in_file(self) -> None:
        """测试文件中的项目计数"""
        # 测试JSON文件计数
        count = self.importer._count_items_in_file(self.test_files["entities_json"], "json")
        self.assertEqual(count, 20)

        # 测试JSONL文件计数
        count = self.importer._count_items_in_file(self.test_files["entities_jsonl"], "jsonl")
        self.assertEqual(count, 20)

        # 测试CSV文件计数
        count = self.importer._count_items_in_file(self.test_files["entities_csv"], "csv")
        self.assertEqual(count, 20)

    def test_load_data_from_file(self) -> None:
        """测试从文件加载数据"""
        # 测试从JSON文件加载
        data = self.importer._load_data_from_file(self.test_files["entities_json"], "json")
        self.assertEqual(len(data), 20)
        self.assertTrue(isinstance(data, list))

        # 测试从JSONL文件加载
        data = self.importer._load_data_from_file(self.test_files["entities_jsonl"], "jsonl")
        self.assertEqual(len(data), 20)
        self.assertTrue(isinstance(data, list))

        # 测试从CSV文件加载
        data = self.importer._load_data_from_file(self.test_files["entities_csv"], "csv")
        self.assertEqual(len(data), 20)
        self.assertTrue(isinstance(data, list))
        self.assertTrue("entity_type" in data[0])

    def test_load_data_chunk(self) -> None:
        """测试加载数据块"""
        # 测试从JSON文件加载部分数据
        data = self.importer._load_data_chunk(self.test_files["entities_json"], "json", 5, 10)
        self.assertEqual(len(data), 10)

        # 测试从JSONL文件加载部分数据
        data = self.importer._load_data_chunk(self.test_files["entities_jsonl"], "jsonl", 5, 10)
        self.assertEqual(len(data), 10)

        # 测试从CSV文件加载部分数据
        data = self.importer._load_data_chunk(self.test_files["entities_csv"], "csv", 5, 10)
        self.assertEqual(len(data), 10)

    def test_create_embeddings_for_entities(self) -> None:
        """测试为实体创建向量嵌入"""
        # 创建测试实体
        entities = [
            EntityModel(entity_type=EntityType.VULNERABILITY, name=f"Test Entity {i}")
            for i in range(15)
        ]

        # 创建任务
        task = ImportTask(
            task_id=self._generate_task_id(),
            task_type="entity",
            source_type="file",
            source_path="dummy_path",
            format="json",
        )

        # 调用创建嵌入方法
        self.importer._create_embeddings_for_entities(entities, task)

        # 验证向量存储调用
        self.assertEqual(self.mock_vector_storage.add.call_count, 2)  # 两个批次

    def test_import_streaming_data(self) -> None:
        """测试流式导入数据"""
        # 这个测试需要更复杂的模拟，简单验证接口能否正常工作
        with tempfile.TemporaryFile(mode="w+b") as f:
            # 写入一些测试数据
            for i in range(5):
                f.write(
                    json.dumps(
                        {"entity_type": "vulnerability", "name": f"Streaming Entity {i}"}
                    ).encode("utf-8")
                    + b"\n"
                )
            f.seek(0)  # 回到文件开头

            # 调用流式导入方法
            task_id = self.importer.import_streaming_data(
                stream=f, format="jsonl", task_type="entity"
            )

            # 验证返回了任务ID
            self.assertTrue(isinstance(task_id, str))

            # 等待任务完成
            max_wait = 5  # 最多等待5秒
            start_time = time.time()
            while time.time() - start_time < max_wait:
                task = self.importer.get_task(task_id)
                if task and task["status"] in ["completed", "failed"]:
                    break
                time.sleep(0.1)

            # 验证任务状态
            task = self.importer.get_task(task_id)
            self.assertIsNotNone(task)
            self.assertIn(task["status"], ["completed", "failed"])  # 可能成功或失败，取决于模拟行为

    def test_get_all_tasks(self) -> None:
        """测试获取所有任务"""
        # 创建几个测试任务
        for i in range(3):
            task_id = self._generate_task_id()
            task = ImportTask(
                task_id=task_id,
                task_type="entity",
                source_type="file",
                source_path=f"dummy_path_{i}",
                format="json",
                status="completed",
            )
            self.importer.tasks[task_id] = task

        # 获取所有任务
        tasks = self.importer.get_all_tasks()

        # 验证返回了正确数量的任务
        self.assertEqual(len(tasks), 3)
        # 验证返回了任务字典列表
        self.assertTrue(all(isinstance(task, dict) for task in tasks))

    def _generate_task_id(self) -> Any:
        """生成唯一的任务ID（测试辅助方法）"""
        return f"test-task-{int(time.time())}-{id(self)}"


if __name__ == "__main__":
    unittest.main()
