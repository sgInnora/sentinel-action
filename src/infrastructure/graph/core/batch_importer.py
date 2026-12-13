"""
批量导入模块

提供高效的批量导入功能，用于将大量实体和关系数据导入知识图谱。
支持多种数据源和格式，包括JSON、CSV和数据库。结合了事务管理和
性能优化技术，提供高吞吐量、容错性和实时进度反馈。
"""

import concurrent.futures
import csv
import json
import logging
import os
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any, BinaryIO, Dict, List, Optional, Set, Tuple, Union

# 导入实体和关系模型
from .entity_model import EntityModel, EntityType
from .graph_query import GraphQuery
from .relation_manager import BatchProcessingMode, RelationManager, RelationQuery
from .relation_model import RelationModel, RelationType
from .vector_storage import VectorStorageManager


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class ImportTask:
    """导入任务"""

    task_id: str  # 任务ID
    task_type: str  # 任务类型（entity/relation/batch）
    source_type: str  # 源类型（file/db/api）
    source_path: str  # 源路径或标识符
    format: str  # 数据格式（json/csv/custom）
    started_at: float = field(default_factory=time.time)  # 开始时间
    completed_at: Optional[float] = None  # 完成时间
    total_items: int = 0  # 总项目数
    processed_items: int = 0  # 已处理项目数
    succeeded_items: int = 0  # 成功项目数
    failed_items: int = 0  # 失败项目数
    status: str = "pending"  # 状态（pending/running/completed/failed）
    error_message: Optional[str] = None  # 错误消息
    errors: List[Dict[str, Any]] = field(default_factory=list)  # 错误列表
    metadata: Dict[str, Any] = field(default_factory=dict)  # 元数据

    def mark_success(self, count: int = 1) -> None:
        """标记成功处理数量"""
        self.processed_items += count
        self.succeeded_items += count

    def mark_failure(self, item_id: str, error: Exception) -> None:
        """标记失败项目"""
        self.processed_items += 1
        self.failed_items += 1
        self.errors.append(
            {"item_id": item_id, "error": str(error), "traceback": traceback.format_exc()}
        )

    def get_progress(self) -> float:
        """获取进度百分比"""
        if self.total_items == 0:
            return 100.0
        return (self.processed_items / self.total_items) * 100.0

    def get_elapsed_time(self) -> float:
        """获取已消耗时间（秒）"""
        end_time = self.completed_at or time.time()
        return end_time - self.started_at

    def complete(self, success: bool = True) -> None:
        """完成任务"""
        self.completed_at = time.time()
        self.status = "completed" if success else "failed"
        if not success and not self.error_message:
            self.error_message = (
                f"任务失败：处理 {self.processed_items} 项中的 {self.failed_items} 项失败"
            )

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "task_id": self.task_id,
            "task_type": self.task_type,
            "source_type": self.source_type,
            "source_path": self.source_path,
            "format": self.format,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "total_items": self.total_items,
            "processed_items": self.processed_items,
            "succeeded_items": self.succeeded_items,
            "failed_items": self.failed_items,
            "status": self.status,
            "progress": self.get_progress(),
            "elapsed_time": self.get_elapsed_time(),
            "error_message": self.error_message,
            "errors_count": len(self.errors),
            "first_errors": self.errors[:5] if self.errors else [],
            "metadata": self.metadata,
        }


class BatchImporter:
    """
    批量导入器

    提供高效的批量导入功能，用于将大量实体和关系数据导入知识图谱。
    """

    def __init__(
        self,
        relation_manager: Optional[RelationManager] = None,
        vector_storage: Optional[VectorStorageManager] = None,
        graph_query: Optional[GraphQuery] = None,
        max_workers: int = 8,
        batch_size: int = 5000,
        retry_attempts: int = 3,
        retry_delay: float = 1.0,
    ):
        """
        初始化批量导入器

        Args:
            relation_manager: 关系管理器（如果为None，则创建新实例）
            vector_storage: 向量存储管理器（如果为None，则创建新实例）
            graph_query: 图查询（如果为None，则创建新实例）
            max_workers: 最大工作线程数
            batch_size: 批处理大小
            retry_attempts: 失败操作重试次数
            retry_delay: 重试延迟时间（秒）
        """
        # 初始化管理器
        self.relation_manager = relation_manager or RelationManager(
            max_workers=max_workers, batch_size=batch_size
        )
        self.vector_storage = vector_storage or VectorStorageManager()

        # 如果graph_query为None，创建新实例，否则使用传入的实例
        self.graph_query = graph_query or GraphQuery(
            relation_manager=self.relation_manager, vector_storage=self.vector_storage
        )

        # 配置参数
        self.max_workers = max_workers
        self.batch_size = batch_size
        self.retry_attempts = retry_attempts
        self.retry_delay = retry_delay

        # 线程池
        self.thread_pool = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)

        # 导入任务跟踪
        self.tasks = {}  # 任务ID -> ImportTask
        self.locks = {}  # 任务ID -> 锁

        # 计数器，用于生成任务ID
        self.task_counter = 0
        self.task_counter_lock = threading.Lock()

        logger.info(
            f"批量导入模块初始化完成，最大工作线程数：{max_workers}，批处理大小：{batch_size}"
        )

    def _generate_task_id(self) -> str:
        """生成唯一的任务ID"""
        with self.task_counter_lock:
            self.task_counter += 1
            return f"task-{int(time.time())}-{self.task_counter}"

    def _get_task_lock(self, task_id: str) -> threading.Lock:
        """获取任务锁"""
        if task_id not in self.locks:
            self.locks[task_id] = threading.Lock()
        return self.locks[task_id]

    def _update_task(self, task_id: str, updates: Dict[str, Any]) -> None:
        """更新任务信息"""
        with self._get_task_lock(task_id):
            if task_id in self.tasks:
                task = self.tasks[task_id]
                for key, value in updates.items():
                    if hasattr(task, key):
                        setattr(task, key, value)

    def _get_file_format(self, file_path: str) -> str:
        """根据文件路径获取文件格式"""
        _, ext = os.path.splitext(file_path)
        ext = ext.lower()

        if ext == ".json":
            return "json"
        if ext == ".csv":
            return "csv"
        if ext == ".tsv":
            return "tsv"
        if ext == ".jsonl":
            return "jsonl"
        # 默认为JSON
        return "json"

    def _count_items_in_file(self, file_path: str, format: str) -> int:
        """计算文件中的项目数量"""
        try:
            if format == "json":
                with open(file_path, encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        return len(data)
                    return 1
            elif format == "jsonl":
                count = 0
                with open(file_path, encoding="utf-8") as f:
                    for _ in f:
                        count += 1
                return count
            elif format in ["csv", "tsv"]:
                delimiter = "," if format == "csv" else "\t"
                with open(file_path, encoding="utf-8") as f:
                    reader = csv.reader(f, delimiter=delimiter)
                    # 减去标题行
                    return sum(1 for _ in reader) - 1
            else:
                logger.warning(f"未知格式：{format}，无法计算项目数量")
                return 0
        except Exception as e:
            logger.error(f"计算文件项目数量时出错：{e}")
            return 0

    def _load_data_from_file(self, file_path: str, format: str) -> List[Dict[str, Any]]:
        """从文件加载数据"""
        try:
            if format == "json":
                with open(file_path, encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        return data
                    return [data]
            elif format == "jsonl":
                data = []
                with open(file_path, encoding="utf-8") as f:
                    for line in f:
                        if line.strip():
                            data.append(json.loads(line))
                return data
            elif format in ["csv", "tsv"]:
                delimiter = "," if format == "csv" else "\t"
                data = []
                with open(file_path, encoding="utf-8") as f:
                    reader = csv.DictReader(f, delimiter=delimiter)
                    for row in reader:
                        data.append(dict(row))
                return data
            else:
                logger.warning(f"未知格式：{format}，无法加载数据")
                return []
        except Exception as e:
            logger.error(f"从文件加载数据时出错：{e}")
            raise

    def _load_data_chunk(
        self, file_path: str, format: str, offset: int, limit: int
    ) -> List[Dict[str, Any]]:
        """加载数据块"""
        try:
            if format == "json":
                with open(file_path, encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        return data[offset : offset + limit]
                    return [data] if offset == 0 else []
            elif format == "jsonl":
                data = []
                with open(file_path, encoding="utf-8") as f:
                    for i, line in enumerate(f):
                        if i < offset:
                            continue
                        if i >= offset + limit:
                            break
                        if line.strip():
                            data.append(json.loads(line))
                return data
            elif format in ["csv", "tsv"]:
                delimiter = "," if format == "csv" else "\t"
                data = []
                with open(file_path, encoding="utf-8") as f:
                    reader = csv.DictReader(f, delimiter=delimiter)
                    for i, row in enumerate(reader):
                        if i < offset:
                            continue
                        if i >= offset + limit:
                            break
                        data.append(dict(row))
                return data
            else:
                logger.warning(f"未知格式：{format}，无法加载数据块")
                return []
        except Exception as e:
            logger.error(f"加载数据块时出错：{e}")
            raise

    def import_relations_from_file(
        self,
        file_path: str,
        format: Optional[str] = None,
        processing_mode: BatchProcessingMode = BatchProcessingMode.CHUNKED,
        skip_validation: bool = False,
        field_mapping: Optional[Dict[str, str]] = None,
        on_progress: Optional[Callable[[float, str], None]] = None,
    ) -> Dict[str, Any]:
        """
        从文件导入关系

        Args:
            file_path: 文件路径
            format: 文件格式（如果为None，则从文件扩展名推断）
            processing_mode: 处理模式
            skip_validation: 是否跳过验证
            field_mapping: 字段映射（源字段 -> 目标字段）
            on_progress: 进度回调函数

        Returns:
            导入结果
        """
        # 确定文件格式
        if format is None:
            format = self._get_file_format(file_path)

        # 创建导入任务
        task_id = self._generate_task_id()
        task = ImportTask(
            task_id=task_id,
            task_type="relation",
            source_type="file",
            source_path=file_path,
            format=format,
        )

        # 存储任务
        self.tasks[task_id] = task

        # 更新任务状态
        task.status = "running"

        # 进度报告函数
        def report_progress(percent: float, message: str) -> None:
            if on_progress:
                on_progress(percent, message)
            logger.info(f"[{task_id}] 导入进度: {percent:.1f}% - {message}")

        try:
            # 计算文件中的项目数量
            report_progress(0, "计算文件项目数量")
            item_count = self._count_items_in_file(file_path, format)
            task.total_items = item_count

            if item_count == 0:
                report_progress(100, "文件为空，无需导入")
                task.complete(True)
                return task.to_dict()

            # 使用关系管理器的批量导入功能
            report_progress(5, f"准备导入 {item_count} 条关系")

            # 导入数据
            result = self.relation_manager.bulk_import(
                source_data=file_path,
                file_format=format,
                batch_size=self.batch_size,
                skip_validation=skip_validation,
                processing_mode=processing_mode,
                on_progress=lambda percent, msg: report_progress(5 + percent * 0.9, msg),
            )

            # 更新任务状态
            task.processed_items = task.total_items
            task.succeeded_items = result.get("imported_count", 0)
            task.failed_items = result.get("failed_count", 0)

            # 添加错误信息
            for error in result.get("errors", []):
                task.errors.append(error)

            # 完成任务
            task.complete(task.failed_items == 0)

            # 返回结果
            report_progress(100, f"导入完成: {task.succeeded_items}/{task.total_items} 成功")
            return {**task.to_dict(), "relation_ids": result.get("relation_ids", [])}

        except Exception as e:
            logger.error(f"从文件导入关系时出错: {e}")
            task.error_message = str(e)
            task.complete(False)
            return task.to_dict()

    def import_entities_from_file(
        self,
        file_path: str,
        format: Optional[str] = None,
        entity_type: Optional[Union[EntityType, str]] = None,
        create_embeddings: bool = True,
        skip_validation: bool = False,
        field_mapping: Optional[Dict[str, str]] = None,
        on_progress: Optional[Callable[[float, str], None]] = None,
    ) -> Dict[str, Any]:
        """
        从文件导入实体

        Args:
            file_path: 文件路径
            format: 文件格式（如果为None，则从文件扩展名推断）
            entity_type: 实体类型（如果为None，则从数据中获取）
            create_embeddings: 是否创建向量嵌入
            skip_validation: 是否跳过验证
            field_mapping: 字段映射（源字段 -> 目标字段）
            on_progress: 进度回调函数

        Returns:
            导入结果
        """
        # 确定文件格式
        if format is None:
            format = self._get_file_format(file_path)

        # 创建导入任务
        task_id = self._generate_task_id()
        task = ImportTask(
            task_id=task_id,
            task_type="entity",
            source_type="file",
            source_path=file_path,
            format=format,
            metadata={
                "entity_type": (
                    entity_type.value if isinstance(entity_type, EntityType) else entity_type
                ),
                "create_embeddings": create_embeddings,
            },
        )

        # 存储任务
        self.tasks[task_id] = task

        # 更新任务状态
        task.status = "running"

        # 进度报告函数
        def report_progress(percent: float, message: str) -> None:
            if on_progress:
                on_progress(percent, message)
            logger.info(f"[{task_id}] 导入进度: {percent:.1f}% - {message}")

        try:
            # 计算文件中的项目数量
            report_progress(0, "计算文件项目数量")
            item_count = self._count_items_in_file(file_path, format)
            task.total_items = item_count

            if item_count == 0:
                report_progress(100, "文件为空，无需导入")
                task.complete(True)
                return task.to_dict()

            # 加载数据
            report_progress(5, "加载数据")
            entity_data = self._load_data_from_file(file_path, format)

            # 转换字段名称（如果提供了映射）
            if field_mapping:
                report_progress(10, "应用字段映射")
                for i, entity in enumerate(entity_data):
                    for src_field, dst_field in field_mapping.items():
                        if src_field in entity:
                            entity[dst_field] = entity[src_field]
                            del entity[src_field]

            # 处理实体
            report_progress(15, f"开始处理 {len(entity_data)} 个实体")

            # 实体ID和实体对象字典
            entity_ids = []
            entities = []

            # 分批处理
            chunk_size = min(self.batch_size, len(entity_data))
            chunks = [
                entity_data[i : i + chunk_size] for i in range(0, len(entity_data), chunk_size)
            ]

            for i, chunk in enumerate(chunks):
                chunk_entities = []

                for j, data in enumerate(chunk):
                    try:
                        # 如果提供了实体类型，覆盖数据中的类型
                        if entity_type is not None:
                            if isinstance(entity_type, EntityType):
                                data["entity_type"] = entity_type.value
                            else:
                                data["entity_type"] = entity_type

                        # 创建实体对象
                        entity = EntityModel.from_dict(data)

                        # 验证实体（如果需要）
                        if not skip_validation and not entity.validate():
                            raise ValueError(f"实体验证失败: {entity.id}")

                        # 添加到批次
                        chunk_entities.append(entity)
                        entity_ids.append(entity.id)
                        entities.append(entity)

                        # 更新进度
                        task.mark_success()

                    except Exception as e:
                        # 记录错误
                        item_id = data.get("id", f"item-{i * chunk_size + j}")
                        task.mark_failure(item_id, e)

                # 更新进度
                percent_complete = min(15 + 65 * (i + 1) / len(chunks), 80)
                report_progress(
                    percent_complete,
                    f"处理批次 {i + 1}/{len(chunks)} - 已处理 {task.processed_items}/{task.total_items} 个实体",
                )

            # 创建向量嵌入（如果需要）
            if create_embeddings and self.vector_storage.is_available():
                report_progress(80, "创建向量嵌入")

                # 分批创建嵌入
                embedding_chunks = [
                    entities[i : i + chunk_size] for i in range(0, len(entities), chunk_size)
                ]

                for i, chunk in enumerate(embedding_chunks):
                    try:
                        # 准备文本和元数据
                        texts = []
                        metadatas = []
                        ids = []

                        for entity in chunk:
                            # 生成文本表示
                            text = f"{entity.name} {entity.description}"

                            # 添加属性
                            for attr_name, attr in entity.attributes.items():
                                text += f" {attr_name}: {attr.value}"

                            # 准备元数据
                            metadata = {
                                "id": entity.id,
                                "entity_type": entity.entity_type.value,
                                "name": entity.name,
                            }

                            texts.append(text)
                            metadatas.append(metadata)
                            ids.append(entity.id)

                        # 创建嵌入
                        self.vector_storage.add(texts=texts, metadatas=metadatas, ids=ids)

                    except Exception as e:
                        logger.error(f"创建向量嵌入时出错: {e}")

                    # 更新进度
                    percent_complete = min(80 + 20 * (i + 1) / len(embedding_chunks), 100)
                    report_progress(
                        percent_complete,
                        f"创建嵌入批次 {i + 1}/{len(embedding_chunks)} - 已处理 {min((i + 1) * chunk_size, len(entities))}/{len(entities)} 个实体",
                    )

            # 完成任务
            task.complete(task.failed_items == 0)

            # 返回结果
            report_progress(100, f"导入完成: {task.succeeded_items}/{task.total_items} 成功")
            return {**task.to_dict(), "entity_ids": entity_ids}

        except Exception as e:
            logger.error(f"从文件导入实体时出错: {e}")
            task.error_message = str(e)
            task.complete(False)
            return task.to_dict()

    def import_graph_from_file(
        self,
        file_path: str,
        format: Optional[str] = None,
        create_embeddings: bool = True,
        skip_validation: bool = False,
        processing_mode: BatchProcessingMode = BatchProcessingMode.CHUNKED,
        on_progress: Optional[Callable[[float, str], None]] = None,
    ) -> Dict[str, Any]:
        """
        从文件导入完整图（实体和关系）

        Args:
            file_path: 文件路径
            format: 文件格式（如果为None，则从文件扩展名推断）
            create_embeddings: 是否创建向量嵌入
            skip_validation: 是否跳过验证
            processing_mode: 处理模式
            on_progress: 进度回调函数

        Returns:
            导入结果
        """
        # 确定文件格式
        if format is None:
            format = self._get_file_format(file_path)

        # 创建导入任务
        task_id = self._generate_task_id()
        task = ImportTask(
            task_id=task_id,
            task_type="graph",
            source_type="file",
            source_path=file_path,
            format=format,
            metadata={"create_embeddings": create_embeddings},
        )

        # 存储任务
        self.tasks[task_id] = task

        # 更新任务状态
        task.status = "running"

        # 进度报告函数
        def report_progress(percent: float, message: str) -> None:
            if on_progress:
                on_progress(percent, message)
            logger.info(f"[{task_id}] 导入进度: {percent:.1f}% - {message}")

        try:
            # 加载数据
            report_progress(0, "加载数据")
            data = self._load_data_from_file(file_path, format)

            if not data:
                report_progress(100, "文件为空，无需导入")
                task.complete(True)
                return task.to_dict()

            # 提取实体和关系
            report_progress(5, "提取实体和关系")

            # 检查数据结构
            if "entities" not in data[0] or "relations" not in data[0]:
                # 假设每个数据项本身是一个图
                graphs = data
            else:
                # 假设数据是单个图
                graphs = [{"entities": data[0]["entities"], "relations": data[0]["relations"]}]

            # 统计总数
            total_entities = sum(len(graph.get("entities", [])) for graph in graphs)
            total_relations = sum(len(graph.get("relations", [])) for graph in graphs)

            task.total_items = total_entities + total_relations
            report_progress(10, f"开始处理 {total_entities} 个实体和 {total_relations} 个关系")

            # 处理实体
            entity_ids = []
            entities = []

            for graph in graphs:
                entities_data = graph.get("entities", [])

                for entity_data in entities_data:
                    try:
                        # 创建实体对象
                        entity = EntityModel.from_dict(entity_data)

                        # 验证实体（如果需要）
                        if not skip_validation and not entity.validate():
                            raise ValueError(f"实体验证失败: {entity.id}")

                        # 添加到列表
                        entity_ids.append(entity.id)
                        entities.append(entity)

                        # 更新进度
                        task.mark_success()

                    except Exception as e:
                        # 记录错误
                        item_id = entity_data.get("id", f"entity-{len(entity_ids)}")
                        task.mark_failure(item_id, e)

            report_progress(40, f"处理了 {len(entities)} 个实体，准备处理关系")

            # 处理关系
            relation_ids = []

            for graph in graphs:
                relations_data = graph.get("relations", [])

                # 分批处理关系
                chunk_size = min(self.batch_size, len(relations_data))
                chunks = [
                    relations_data[i : i + chunk_size]
                    for i in range(0, len(relations_data), chunk_size)
                ]

                for i, chunk in enumerate(chunks):
                    relations = []

                    for relation_data in chunk:
                        try:
                            # 创建关系对象
                            relation = RelationModel.from_dict(relation_data)

                            # 添加到批次
                            relations.append(relation)

                        except Exception as e:
                            # 记录错误
                            item_id = relation_data.get("id", f"relation-{len(relation_ids)}")
                            task.mark_failure(item_id, e)

                    # 批量添加关系
                    try:
                        result = self.relation_manager.batch_add_relations(
                            relations=relations, processing_mode=processing_mode
                        )

                        # 更新进度
                        task.mark_success(result.get("succeeded", 0))
                        relation_ids.extend(result.get("relation_ids", []))

                    except Exception as e:
                        logger.error(f"批量添加关系时出错: {e}")
                        for relation in relations:
                            task.mark_failure(relation.id, e)

                    # 更新进度
                    percent_complete = min(40 + 40 * (i + 1) / len(chunks), 80)
                    report_progress(
                        percent_complete,
                        f"处理关系批次 {i + 1}/{len(chunks)} - 已处理 {task.processed_items}/{task.total_items} 项",
                    )

            # 创建向量嵌入（如果需要）
            if create_embeddings and entities and self.vector_storage.is_available():
                report_progress(80, "创建向量嵌入")

                # 分批创建嵌入
                chunk_size = min(self.batch_size, len(entities))
                embedding_chunks = [
                    entities[i : i + chunk_size] for i in range(0, len(entities), chunk_size)
                ]

                for i, chunk in enumerate(embedding_chunks):
                    try:
                        # 准备文本和元数据
                        texts = []
                        metadatas = []
                        ids = []

                        for entity in chunk:
                            # 生成文本表示
                            text = f"{entity.name} {entity.description}"

                            # 添加属性
                            for attr_name, attr in entity.attributes.items():
                                text += f" {attr_name}: {attr.value}"

                            # 准备元数据
                            metadata = {
                                "id": entity.id,
                                "entity_type": entity.entity_type.value,
                                "name": entity.name,
                            }

                            texts.append(text)
                            metadatas.append(metadata)
                            ids.append(entity.id)

                        # 创建嵌入
                        self.vector_storage.add(texts=texts, metadatas=metadatas, ids=ids)

                    except Exception as e:
                        logger.error(f"创建向量嵌入时出错: {e}")

                    # 更新进度
                    percent_complete = min(80 + 20 * (i + 1) / len(embedding_chunks), 100)
                    report_progress(
                        percent_complete, f"创建嵌入批次 {i + 1}/{len(embedding_chunks)}"
                    )

            # 完成任务
            task.complete(task.failed_items == 0)

            # 返回结果
            report_progress(100, f"导入完成: {task.succeeded_items}/{task.total_items} 成功")
            return {
                **task.to_dict(),
                "entity_count": len(entity_ids),
                "relation_count": len(relation_ids),
                "entity_ids": entity_ids[:10],  # 仅返回前10个
                "relation_ids": relation_ids[:10],  # 仅返回前10个
            }

        except Exception as e:
            logger.error(f"从文件导入图时出错: {e}")
            task.error_message = str(e)
            task.complete(False)
            return task.to_dict()

    def import_streaming_data(
        self,
        stream: BinaryIO,
        format: str = "jsonl",
        task_type: str = "graph",
        create_embeddings: bool = True,
        skip_validation: bool = False,
        processing_mode: BatchProcessingMode = BatchProcessingMode.CHUNKED,
        on_progress: Optional[Callable[[float, str], None]] = None,
    ) -> str:
        """
        从流导入数据（适用于大数据集）

        Args:
            stream: 数据流
            format: 数据格式（建议使用jsonl格式）
            task_type: 任务类型（entity/relation/graph）
            create_embeddings: 是否创建向量嵌入
            skip_validation: 是否跳过验证
            processing_mode: 处理模式
            on_progress: 进度回调函数

        Returns:
            任务ID
        """
        # 创建导入任务
        task_id = self._generate_task_id()
        task = ImportTask(
            task_id=task_id,
            task_type=task_type,
            source_type="stream",
            source_path=f"stream-{task_id}",
            format=format,
            metadata={"create_embeddings": create_embeddings},
        )

        # 存储任务
        self.tasks[task_id] = task

        # 更新任务状态
        task.status = "running"

        # 进度报告函数
        def report_progress(percent: float, message: str) -> None:
            if on_progress:
                on_progress(percent, message)
            logger.info(f"[{task_id}] 导入进度: {percent:.1f}% - {message}")

        # 在后台线程中处理流数据
        def process_stream() -> None:
            try:
                # 初始化计数器
                entity_count = 0
                relation_count = 0
                entities = []
                relation_batches = []

                # 处理流
                if format == "jsonl":
                    # 逐行处理JSON对象
                    buffer = []
                    line_count = 0

                    for line in stream:
                        line_text = line.decode("utf-8").strip()
                        if not line_text:
                            continue

                        try:
                            data = json.loads(line_text)
                            buffer.append(data)
                            line_count += 1

                            # 达到批处理大小，处理缓冲区
                            if len(buffer) >= self.batch_size:
                                if task_type == "entity":
                                    self._process_entity_batch(
                                        buffer, task, entities, skip_validation
                                    )
                                    entity_count += len(buffer)
                                elif task_type == "relation":
                                    batch_result = self._process_relation_batch(
                                        buffer, task, processing_mode
                                    )
                                    relation_count += batch_result.get("succeeded", 0)
                                    relation_batches.append(batch_result)
                                elif task_type == "graph":
                                    entity_result, relation_result = self._process_graph_batch(
                                        buffer, task, processing_mode, skip_validation
                                    )
                                    entity_count += entity_result
                                    relation_count += relation_result

                                # 清空缓冲区
                                buffer = []

                                # 报告进度（假设我们不知道总数，用行数估计）
                                report_progress(
                                    min(99, line_count / (line_count + 1000) * 100),
                                    f"已处理 {line_count} 行，{entity_count} 个实体，{relation_count} 个关系",
                                )
                        except Exception as e:
                            # 记录错误但继续处理
                            logger.error(f"处理行 {line_count} 时出错: {e}")
                            task.mark_failure(f"line-{line_count}", e)

                    # 处理剩余的缓冲区
                    if buffer:
                        if task_type == "entity":
                            self._process_entity_batch(buffer, task, entities, skip_validation)
                            entity_count += len(buffer)
                        elif task_type == "relation":
                            batch_result = self._process_relation_batch(
                                buffer, task, processing_mode
                            )
                            relation_count += batch_result.get("succeeded", 0)
                            relation_batches.append(batch_result)
                        elif task_type == "graph":
                            entity_result, relation_result = self._process_graph_batch(
                                buffer, task, processing_mode, skip_validation
                            )
                            entity_count += entity_result
                            relation_count += relation_result

                # 创建向量嵌入（如果需要）
                if create_embeddings and entities and self.vector_storage.is_available():
                    report_progress(95, "创建向量嵌入")
                    self._create_embeddings_for_entities(entities, task)

                # 完成任务
                task.total_items = task.processed_items  # 设置总数为已处理数
                task.complete(task.failed_items == 0)

                # 更新任务元数据
                task.metadata.update(
                    {"entity_count": entity_count, "relation_count": relation_count}
                )

                report_progress(100, f"导入完成: {task.succeeded_items}/{task.total_items} 成功")

            except Exception as e:
                logger.error(f"处理流数据时出错: {e}")
                task.error_message = str(e)
                task.complete(False)

            finally:
                # 关闭流
                try:
                    stream.close()
                except Exception:
                    pass

        # 启动处理线程
        self.thread_pool.submit(process_stream)

        # 返回任务ID（注意：此时处理尚未完成）
        return task_id

    def _process_entity_batch(
        self,
        batch: List[Dict[str, Any]],
        task: ImportTask,
        entities_list: List[EntityModel],
        skip_validation: bool,
    ) -> int:
        """处理实体批次"""
        success_count = 0

        for data in batch:
            try:
                # 创建实体对象
                entity = EntityModel.from_dict(data)

                # 验证实体（如果需要）
                if not skip_validation and not entity.validate():
                    raise ValueError(f"实体验证失败: {entity.id}")

                # 添加到列表
                entities_list.append(entity)

                # 更新进度
                task.mark_success()
                success_count += 1

            except Exception as e:
                # 记录错误
                item_id = data.get("id", f"entity-{len(entities_list)}")
                task.mark_failure(item_id, e)

        return success_count

    def _process_relation_batch(
        self, batch: List[Dict[str, Any]], task: ImportTask, processing_mode: BatchProcessingMode
    ) -> Dict[str, Any]:
        """处理关系批次"""
        relations = []

        for data in batch:
            try:
                # 创建关系对象
                relation = RelationModel.from_dict(data)

                # 添加到批次
                relations.append(relation)

            except Exception as e:
                # 记录错误
                item_id = data.get("id", f"relation-{len(relations)}")
                task.mark_failure(item_id, e)

        # 批量添加关系
        try:
            result = self.relation_manager.batch_add_relations(
                relations=relations, processing_mode=processing_mode
            )

            # 更新进度
            task.mark_success(result.get("succeeded", 0))

            return result

        except Exception as e:
            logger.error(f"批量添加关系时出错: {e}")
            for relation in relations:
                task.mark_failure(relation.id, e)

            return {"succeeded": 0, "failed": len(relations), "relation_ids": []}

    def _process_graph_batch(
        self,
        batch: List[Dict[str, Any]],
        task: ImportTask,
        processing_mode: BatchProcessingMode,
        skip_validation: bool,
    ) -> Tuple[int, int]:
        """处理图批次（实体和关系）"""
        entities = []
        relations = []

        # 提取实体和关系
        for data in batch:
            # 处理实体
            if "entities" in data:
                entities_data = data["entities"]
                for entity_data in entities_data:
                    try:
                        entity = EntityModel.from_dict(entity_data)

                        # 验证实体（如果需要）
                        if not skip_validation and not entity.validate():
                            raise ValueError(f"实体验证失败: {entity.id}")

                        entities.append(entity)
                        task.mark_success()

                    except Exception as e:
                        item_id = entity_data.get("id", f"entity-{len(entities)}")
                        task.mark_failure(item_id, e)

            # 处理关系
            if "relations" in data:
                relations_data = data["relations"]
                for relation_data in relations_data:
                    try:
                        relation = RelationModel.from_dict(relation_data)
                        relations.append(relation)

                    except Exception as e:
                        item_id = relation_data.get("id", f"relation-{len(relations)}")
                        task.mark_failure(item_id, e)

        # 批量添加关系
        relation_count = 0
        if relations:
            try:
                result = self.relation_manager.batch_add_relations(
                    relations=relations, processing_mode=processing_mode
                )

                # 更新进度
                task.mark_success(result.get("succeeded", 0))
                relation_count = result.get("succeeded", 0)

            except Exception as e:
                logger.error(f"批量添加关系时出错: {e}")
                for relation in relations:
                    task.mark_failure(relation.id, e)

        return len(entities), relation_count

    def _create_embeddings_for_entities(
        self, entities: List[EntityModel], task: ImportTask
    ) -> None:
        """为实体创建向量嵌入"""
        if not entities or not self.vector_storage.is_available():
            return

        # 分批创建嵌入
        chunk_size = min(self.batch_size, len(entities))
        chunks = [entities[i : i + chunk_size] for i in range(0, len(entities), chunk_size)]

        for chunk in chunks:
            try:
                # 准备文本和元数据
                texts = []
                metadatas = []
                ids = []

                for entity in chunk:
                    # 生成文本表示
                    text = f"{entity.name} {entity.description}"

                    # 添加属性
                    for attr_name, attr in entity.attributes.items():
                        text += f" {attr_name}: {attr.value}"

                    # 准备元数据
                    metadata = {
                        "id": entity.id,
                        "entity_type": entity.entity_type.value,
                        "name": entity.name,
                    }

                    texts.append(text)
                    metadatas.append(metadata)
                    ids.append(entity.id)

                # 创建嵌入
                self.vector_storage.add(texts=texts, metadatas=metadatas, ids=ids)

            except Exception as e:
                logger.error(f"创建向量嵌入时出错: {e}")

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        """
        获取导入任务状态

        Args:
            task_id: 任务ID

        Returns:
            任务状态字典
        """
        if task_id in self.tasks:
            return self.tasks[task_id].to_dict()
        return None

    def get_all_tasks(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        """
        获取所有导入任务

        Args:
            limit: 结果数量限制
            offset: 结果偏移量

        Returns:
            任务状态字典列表
        """
        tasks = sorted(self.tasks.values(), key=lambda t: t.started_at, reverse=True)
        return [task.to_dict() for task in tasks[offset : offset + limit]]

    def cancel_task(self, task_id: str) -> bool:
        """
        取消导入任务

        Args:
            task_id: 任务ID

        Returns:
            是否成功取消
        """
        if task_id in self.tasks:
            with self._get_task_lock(task_id):
                task = self.tasks[task_id]
                if task.status == "running":
                    task.status = "cancelled"
                    task.error_message = "任务已取消"
                    task.completed_at = time.time()
                    return True
        return False

    def close(self) -> None:
        """关闭导入器"""
        # 关闭线程池
        self.thread_pool.shutdown(wait=True)

        # 关闭关系管理器
        if hasattr(self.relation_manager, "close"):
            self.relation_manager.close()

        # 关闭向量存储管理器
        if hasattr(self.vector_storage, "close"):
            self.vector_storage.close()

        # 关闭图查询
        if hasattr(self.graph_query, "close"):
            self.graph_query.close()

        logger.info("批量导入模块已关闭")


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建批量导入器
    importer = BatchImporter(max_workers=4, batch_size=1000)

    # 导入关系
    result = importer.import_relations_from_file(
        file_path="./sample_relations.json", processing_mode=BatchProcessingMode.CHUNKED
    )
    print(f"导入关系结果: {result}")

    # 导入实体
    result = importer.import_entities_from_file(
        file_path="./sample_entities.json",
        entity_type=EntityType.VULNERABILITY,
        create_embeddings=True,
    )
    print(f"导入实体结果: {result}")

    # 关闭
    importer.close()
