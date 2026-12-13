"""
BatchImporter 使用示例

本脚本演示了如何使用BatchImporter对知识图谱进行大批量数据导入操作，
包括导入实体、关系和完整图，以及不同的文件格式和处理模式。
"""

import json
import logging
import os
import sys
import time
from pathlib import Path


# 添加父目录到sys.path以便导入knowledge_graph模块
current_dir = Path(__file__).parent
parent_dir = current_dir.parent
sys.path.append(str(parent_dir.parent))

from typing import Any

# 导入知识图谱模块
from knowledge_graph.core.batch_importer import BatchImporter
from knowledge_graph.core.entity_model import EntityModel, EntityType
from knowledge_graph.core.graph_query import GraphQuery
from knowledge_graph.core.relation_manager import BatchProcessingMode, RelationManager
from knowledge_graph.core.relation_model import RelationModel, RelationType
from knowledge_graph.core.vector_storage import VectorStorageManager


# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


def progress_callback(percent: Any, message: Any) -> None:
    """进度回调函数"""
    logger.info(f"进度: {percent:.1f}% - {message}")


def demonstrate_entity_import(importer: Any, test_data_dir: Any) -> None:
    """演示实体导入功能"""
    logger.info("=== 演示实体导入 ===")

    # 从JSON文件导入实体
    entities_json = os.path.join(test_data_dir, "sample_entities.json")
    logger.info(f"从JSON文件导入实体: {entities_json}")

    result = importer.import_entities_from_file(
        file_path=entities_json,
        entity_type=EntityType.VULNERABILITY,  # 可选，如果数据中已有类型则不需要指定
        create_embeddings=True,  # 是否创建向量嵌入
        skip_validation=False,  # 是否跳过验证
        on_progress=progress_callback,  # 进度回调
    )

    logger.info(f"导入结果: {json.dumps(result, indent=2)}")

    # 从JSONL文件导入实体（适合大数据集）
    entities_jsonl = os.path.join(test_data_dir, "sample_entities.jsonl")
    logger.info(f"从JSONL文件导入实体: {entities_jsonl}")

    result = importer.import_entities_from_file(
        file_path=entities_jsonl, create_embeddings=True, on_progress=progress_callback
    )

    logger.info(f"导入结果: {json.dumps(result, indent=2)}")

    # 从CSV文件导入实体
    entities_csv = os.path.join(test_data_dir, "sample_entities.csv")
    logger.info(f"从CSV文件导入实体: {entities_csv}")

    # CSV导入支持字段映射
    field_mapping = {
        "severity": "severity_level",  # 将CSV中的severity字段映射为severity_level
        "cve_id": "cve_identifier",  # 将CSV中的cve_id字段映射为cve_identifier
    }

    result = importer.import_entities_from_file(
        file_path=entities_csv,
        entity_type=EntityType.VULNERABILITY,  # CSV文件通常需要指定实体类型
        field_mapping=field_mapping,
        on_progress=progress_callback,
    )

    logger.info(f"导入结果: {json.dumps(result, indent=2)}")


def demonstrate_relation_import(importer: Any, test_data_dir: Any) -> None:
    """演示关系导入功能"""
    logger.info("=== 演示关系导入 ===")

    # 从JSON文件导入关系
    relations_json = os.path.join(test_data_dir, "sample_relations.json")
    logger.info(f"从JSON文件导入关系: {relations_json}")

    # 使用并行处理模式
    result = importer.import_relations_from_file(
        file_path=relations_json,
        processing_mode=BatchProcessingMode.PARALLEL,  # 并行处理模式
        skip_validation=False,  # 是否跳过验证
        on_progress=progress_callback,  # 进度回调
    )

    logger.info(f"导入结果: {json.dumps(result, indent=2)}")

    # 从JSONL文件导入关系
    relations_jsonl = os.path.join(test_data_dir, "sample_relations.jsonl")
    logger.info(f"从JSONL文件导入关系: {relations_jsonl}")

    # 使用分块处理模式
    result = importer.import_relations_from_file(
        file_path=relations_jsonl,
        processing_mode=BatchProcessingMode.CHUNKED,  # 分块处理模式
        on_progress=progress_callback,
    )

    logger.info(f"导入结果: {json.dumps(result, indent=2)}")


def demonstrate_graph_import(importer: Any, test_data_dir: Any) -> None:
    """演示完整图导入功能"""
    logger.info("=== 演示完整图导入 ===")

    # 从JSON文件导入完整图（实体和关系）
    graph_json = os.path.join(test_data_dir, "sample_graph.json")
    logger.info(f"从JSON文件导入完整图: {graph_json}")

    result = importer.import_graph_from_file(
        file_path=graph_json,
        create_embeddings=True,  # 为实体创建向量嵌入
        skip_validation=False,  # 验证实体
        processing_mode=BatchProcessingMode.PARALLEL,  # 关系处理模式
        on_progress=progress_callback,  # 进度回调
    )

    logger.info(f"导入结果: {json.dumps(result, indent=2)}")


def demonstrate_streaming_import(importer: Any, test_data_dir: Any) -> None:
    """演示流式导入功能（适用于大数据集）"""
    logger.info("=== 演示流式导入 ===")

    # 打开流数据源（这里使用文件作为示例）
    entities_jsonl = os.path.join(test_data_dir, "sample_entities.jsonl")

    with open(entities_jsonl, "rb") as stream:
        logger.info(f"从流中导入数据: {entities_jsonl}")

        # 流式导入数据
        task_id = importer.import_streaming_data(
            stream=stream,
            format="jsonl",
            task_type="entity",  # 'entity', 'relation', 或 'graph'
            create_embeddings=True,
            processing_mode=BatchProcessingMode.CHUNKED,
            on_progress=progress_callback,
        )

        logger.info(f"导入任务已启动，任务ID: {task_id}")

        # 等待任务完成
        max_wait = 20  # 最多等待20秒
        start_time = time.time()

        while time.time() - start_time < max_wait:
            task = importer.get_task(task_id)
            if task and task["status"] in ["completed", "failed"]:
                break

            logger.info(f"等待任务完成... 进度: {task['progress']:.1f}%")
            time.sleep(0.5)

        # 获取最终任务状态
        task = importer.get_task(task_id)
        logger.info(f"流式导入完成: {json.dumps(task, indent=2)}")


def demonstrate_task_management(importer: Any) -> None:
    """演示任务管理功能"""
    logger.info("=== 演示任务管理 ===")

    # 获取所有任务
    tasks = importer.get_all_tasks()
    logger.info(f"当前有 {len(tasks)} 个任务")

    if tasks:
        # 显示第一个任务详情
        logger.info(f"第一个任务详情: {json.dumps(tasks[0], indent=2)}")

        # 尝试取消任务（如果仍在运行）
        task_id = tasks[0]["task_id"]
        if tasks[0]["status"] == "running":
            result = importer.cancel_task(task_id)
            logger.info(f"取消任务 {task_id}: {'成功' if result else '失败'}")


if __name__ == "__main__":
    logger.info("知识图谱批量导入示例")

    # 初始化组件
    relation_manager = RelationManager(use_mock=True)  # 使用模拟模式，实际使用时设为False
    vector_storage = VectorStorageManager(use_mock=True)  # 使用模拟模式，实际使用时设为False
    graph_query = GraphQuery(relation_manager=relation_manager, vector_storage=vector_storage)

    # 创建BatchImporter实例
    importer = BatchImporter(
        relation_manager=relation_manager,
        vector_storage=vector_storage,
        graph_query=graph_query,
        max_workers=4,  # 最大工作线程数
        batch_size=100,  # 批处理大小
        retry_attempts=3,  # 失败重试次数
        retry_delay=1.0,  # 重试延迟时间（秒）
    )

    try:
        # 获取测试数据目录
        test_data_dir = os.path.join(parent_dir, "tests", "test_data")

        if not os.path.exists(test_data_dir):
            logger.error(f"测试数据目录不存在: {test_data_dir}")
            logger.info("请确保已经运行了测试套件，以创建测试数据文件")
            sys.exit(1)

        # 演示各种导入功能
        demonstrate_entity_import(importer, test_data_dir)
        demonstrate_relation_import(importer, test_data_dir)
        demonstrate_graph_import(importer, test_data_dir)
        demonstrate_streaming_import(importer, test_data_dir)
        demonstrate_task_management(importer)

        logger.info("所有演示完成")

    except Exception as e:
        logger.exception(f"演示过程中出错: {e}")

    finally:
        # 关闭资源
        importer.close()
        if hasattr(relation_manager, "close"):
            relation_manager.close()
        if hasattr(vector_storage, "close"):
            vector_storage.close()

        logger.info("资源已关闭")
