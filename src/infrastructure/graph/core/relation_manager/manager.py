"""
关系管理器核心类

组合所有Mixin类，提供完整的关系管理功能。
"""

import concurrent.futures
import json
import logging
import os
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any, Dict, List, Optional, Union


try:
    from neo4j import GraphDatabase, Transaction
    from neo4j.exceptions import ServiceUnavailable, TransientError

    NEO4J_AVAILABLE = True
except ImportError:
    NEO4J_AVAILABLE = False

    class Transaction:
        pass

    class ServiceUnavailable(Exception):
        pass

    class TransientError(Exception):
        pass


from ..relation_model import RelationModel, RelationType
from ..utils import Singleton
from .batch_mixin import BatchMixin
from .crud_mixin import CrudMixin
from .models import BatchOperation, BatchProcessingMode, RelationQuery, RelationStorage
from .query_mixin import QueryMixin


logger = logging.getLogger(__name__)


class RelationManager(CrudMixin, QueryMixin, BatchMixin, metaclass=Singleton):
    """
    关系管理器

    提供关系的创建、查询、更新和删除功能。支持内存存储和图数据库存储。
    """

    def __init__(
        self,
        storage_type: RelationStorage = RelationStorage.MEMORY,
        storage_path: Optional[str] = None,
        graph_db_config: Optional[Dict[str, Any]] = None,
        max_workers: int = 8,
        batch_size: int = 1000,
        retry_attempts: int = 3,
        retry_delay: float = 1.0,
        auto_commit: bool = True,
        transaction_timeout: float = 300.0,
    ):
        """
        初始化关系管理器

        Args:
            storage_type: 存储类型（内存、JSON文件或图数据库）
            storage_path: 存储路径（用于JSON文件存储）
            graph_db_config: 图数据库配置（用于图数据库存储）
            max_workers: 最大工作线程数（用于并行处理）
            batch_size: 批处理大小（分块处理时）
            retry_attempts: 失败操作重试次数
            retry_delay: 重试延迟时间（秒）
            auto_commit: 是否自动提交（批量操作）
            transaction_timeout: 事务超时时间（秒）
        """
        self.storage_type = storage_type
        self.storage_path = storage_path or "./relations"
        self.graph_db_config = graph_db_config or {}
        self.max_workers = max_workers
        self.batch_size = batch_size
        self.retry_attempts = retry_attempts
        self.retry_delay = retry_delay
        self.auto_commit = auto_commit
        self.transaction_timeout = transaction_timeout

        # 内部存储
        self.relations = {}
        self.source_index = {}
        self.target_index = {}
        self.type_index = {}

        # 锁，用于线程安全
        self.lock = threading.RLock()

        # 图数据库客户端
        self.graph_db = None

        # 线程池，用于并行处理
        self.thread_pool = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)

        # 批量操作跟踪
        self.batch_operations = {}
        self.active_transactions = {}

        # 性能指标
        self.performance_metrics = {
            "add_relation_count": 0,
            "update_relation_count": 0,
            "delete_relation_count": 0,
            "query_relation_count": 0,
            "batch_operation_count": 0,
            "add_relation_time": 0.0,
            "update_relation_time": 0.0,
            "delete_relation_time": 0.0,
            "query_relation_time": 0.0,
            "batch_operation_time": 0.0,
            "last_operation_time": time.time(),
        }

        # 初始化存储
        self._init_storage()

    def _init_storage(self) -> None:
        """初始化存储"""
        if self.storage_type == RelationStorage.JSON:
            # 确保目录存在
            os.makedirs(self.storage_path, exist_ok=True)

            # 加载已有关系
            self._load_from_json()

        elif self.storage_type == RelationStorage.GRAPH_DB:
            # 初始化图数据库连接
            self._init_graph_db()

        logger.info(f"关系管理器初始化完成，存储类型: {self.storage_type.value}")

    def _init_graph_db(self) -> None:
        """初始化图数据库连接"""
        if not NEO4J_AVAILABLE:
            logger.warning("Neo4j不可用，将使用内存存储")
            self.storage_type = RelationStorage.MEMORY
            return

        try:
            # 从配置获取Neo4j连接信息
            uri = self.graph_db_config.get("uri", "bolt://localhost:7687")
            username = self.graph_db_config.get("username", "neo4j")
            password = self.graph_db_config.get("password", "neo4j")

            # 创建Neo4j客户端
            self.graph_db = GraphDatabase.driver(uri, auth=(username, password))

            # 测试连接
            with self.graph_db.session() as session:
                result = session.run("MATCH (n) RETURN count(n) AS count LIMIT 1")
                count = result.single()["count"]
                logger.info(f"Neo4j连接成功，数据库中有 {count} 个节点")

        except Exception as e:
            logger.error(f"初始化Neo4j连接失败：{e}")
            self.graph_db = None
            self.storage_type = RelationStorage.MEMORY

    def _load_from_json(self) -> None:
        """从JSON文件加载关系"""
        if not os.path.exists(self.storage_path):
            logger.info(f"存储路径 {self.storage_path} 不存在，跳过加载")
            return

        try:
            # 关系文件路径
            relations_file = os.path.join(self.storage_path, "relations.json")

            if os.path.exists(relations_file):
                with open(relations_file, encoding="utf-8") as f:
                    relations_data = json.load(f)

                # 加载关系
                for relation_data in relations_data:
                    try:
                        relation = RelationModel.from_dict(relation_data)
                        self._add_to_indices(relation)
                    except Exception as e:
                        logger.error(f"加载关系时出错：{e}")

                logger.info(f"从 {relations_file} 加载了 {len(relations_data)} 个关系")
            else:
                logger.info(f"关系文件 {relations_file} 不存在，跳过加载")

        except Exception as e:
            logger.error(f"从JSON加载关系时出错：{e}")

    def _save_to_json(self) -> None:
        """保存关系到JSON文件"""
        if self.storage_type != RelationStorage.JSON:
            return

        try:
            # 关系文件路径
            relations_file = os.path.join(self.storage_path, "relations.json")

            # 准备数据
            relations_data = [relation.to_dict() for relation in self.relations.values()]

            # 保存到文件
            with open(relations_file, "w", encoding="utf-8") as f:
                json.dump(relations_data, f, ensure_ascii=False, indent=2)

            logger.info(f"已保存 {len(relations_data)} 个关系到 {relations_file}")

        except Exception as e:
            logger.error(f"保存关系到JSON时出错：{e}")

    def batch_update_relations(
        self,
        relations: List[RelationModel],
        processing_mode: BatchProcessingMode = BatchProcessingMode.CHUNKED,
    ) -> Dict[str, Any]:
        """批量更新关系"""
        if not relations:
            return {"success": True, "message": "没有关系需要更新", "updated_count": 0}

        start_time = time.time()

        try:
            # 定义处理函数
            def _update_relation(relation: RelationModel, tx: Optional[Transaction]) -> None:
                relation_id = relation.id

                # 检查关系是否存在
                if relation_id not in self.relations:
                    raise ValueError(f"关系 {relation_id} 不存在，无法更新")

                # 获取旧关系
                old_relation = self.relations[relation_id]

                # 检查是否需要重建索引
                rebuild_indices = (
                    old_relation.source_id != relation.source_id
                    or old_relation.target_id != relation.target_id
                    or old_relation.relation_type != relation.relation_type
                )

                # 更新内存存储
                with self.lock:
                    # 如果需要重建索引，先删除旧索引
                    if rebuild_indices:
                        self._remove_from_indices(old_relation)
                        self._add_to_indices(relation)
                    else:
                        # 否则直接更新主存储
                        self.relations[relation_id] = relation

                # 更新图数据库
                if self.storage_type == RelationStorage.GRAPH_DB and self.graph_db is not None:
                    self._update_relation_in_graph_db(relation, tx)

            # 处理关系
            batch_op = self._process_items(
                items=relations,
                process_func=_update_relation,
                operation_type="批量更新关系",
                processing_mode=processing_mode,
            )

            # 如果使用JSON存储，保存到文件
            if self.storage_type == RelationStorage.JSON:
                self._save_to_json()

            # 计算处理时间
            elapsed_time = time.time() - start_time

            # 更新性能指标
            self.performance_metrics["update_relation_count"] += batch_op.succeeded_items
            self.performance_metrics["update_relation_time"] += elapsed_time

            # 返回结果
            result = {
                "success": batch_op.failed_items == 0,
                "batch_id": batch_op.batch_id,
                "total": batch_op.total_items,
                "succeeded": batch_op.succeeded_items,
                "failed": batch_op.failed_items,
                "updated_count": batch_op.succeeded_items,
                "elapsed_time": elapsed_time,
                "errors": batch_op.errors[:5] if batch_op.errors else [],
            }

            logger.info(
                f"批量更新关系完成: {batch_op.succeeded_items}/{batch_op.total_items} 成功，耗时 {elapsed_time:.2f} 秒"
            )
            return result

        except Exception as e:
            logger.error(f"批量更新关系时出错: {e}")
            return {
                "success": False,
                "message": f"批量更新关系时出错: {e}",
                "updated_count": 0,
                "elapsed_time": time.time() - start_time,
            }

    def batch_query_relations(
        self,
        queries: List[RelationQuery],
        processing_mode: BatchProcessingMode = BatchProcessingMode.PARALLEL,
    ) -> Dict[str, Any]:
        """批量查询关系"""
        if not queries:
            return {"success": True, "message": "没有查询需要处理", "results": []}

        start_time = time.time()

        try:
            # 定义处理函数
            def _execute_query(
                query: RelationQuery, tx: Optional[Transaction]
            ) -> List[RelationModel]:
                return self.query_relations(query)

            # 处理查询
            batch_op = self._process_items(
                items=queries,
                process_func=_execute_query,
                operation_type="批量查询关系",
                processing_mode=processing_mode,
            )

            # 收集查询结果
            query_results = []
            for i in range(len(queries)):
                result_key = f"query_{i}"
                if hasattr(batch_op, result_key):
                    query_results.append(getattr(batch_op, result_key))
                else:
                    query_results.append([])

            # 计算处理时间
            elapsed_time = time.time() - start_time

            # 返回结果
            result = {
                "success": batch_op.failed_items == 0,
                "batch_id": batch_op.batch_id,
                "total": batch_op.total_items,
                "succeeded": batch_op.succeeded_items,
                "failed": batch_op.failed_items,
                "results": query_results,
                "elapsed_time": elapsed_time,
                "errors": batch_op.errors[:5] if batch_op.errors else [],
            }

            logger.info(
                f"批量查询关系完成: {batch_op.succeeded_items}/{batch_op.total_items} 成功，耗时 {elapsed_time:.2f} 秒"
            )
            return result

        except Exception as e:
            logger.error(f"批量查询关系时出错: {e}")
            return {
                "success": False,
                "message": f"批量查询关系时出错: {e}",
                "results": [[] for _ in range(len(queries))],
                "elapsed_time": time.time() - start_time,
            }

    def close(self) -> None:
        """关闭关系管理器"""
        # 关闭线程池
        try:
            self.thread_pool.shutdown(wait=True)
            logger.info("关闭线程池")
        except Exception as e:
            logger.error(f"关闭线程池时出错：{e}")

        # 关闭活动事务
        for batch_id, tx in self.active_transactions.items():
            try:
                if isinstance(tx, Transaction):
                    tx.close()
                logger.info(f"关闭事务 {batch_id}")
            except Exception as e:
                logger.error(f"关闭事务 {batch_id} 时出错：{e}")

        # 关闭图数据库连接
        if self.graph_db is not None:
            try:
                self.graph_db.close()
                logger.info("关闭图数据库连接")
            except Exception as e:
                logger.error(f"关闭图数据库连接时出错：{e}")

        # 如果使用JSON存储，确保保存到文件
        if self.storage_type == RelationStorage.JSON:
            self._save_to_json()

        logger.info("关系管理器已关闭")

    @contextmanager
    def transaction(self, batch_id: Optional[str] = None) -> Iterator[Optional[Transaction]]:
        """创建事务上下文管理器"""
        # 生成批次ID
        _batch_id = batch_id or str(uuid.uuid4())
        tx = None

        try:
            # 如果使用图数据库存储，创建事务
            if self.storage_type == RelationStorage.GRAPH_DB and self.graph_db is not None:
                session = self.graph_db.session()
                tx = session.begin_transaction()
                # 为事务添加开始时间，用于超时检测
                tx.start_time = time.time()
                self.active_transactions[_batch_id] = tx
                logger.debug(f"开始事务 {_batch_id}")

            # 返回事务
            yield tx

            # 如果事务存在且自动提交，提交事务
            if tx is not None and self.auto_commit:
                tx.commit()
                logger.debug(f"提交事务 {_batch_id}")

        except Exception as e:
            # 发生异常，回滚事务
            if tx is not None:
                try:
                    tx.rollback()
                    logger.warning(f"回滚事务 {_batch_id}：{e}")
                except Exception as rollback_e:
                    logger.error(f"回滚事务 {_batch_id} 时出错：{rollback_e}")
            raise

        finally:
            # 清理资源
            if tx is not None:
                try:
                    if not tx.closed():
                        tx.close()
                except Exception:
                    pass

                # 从活动事务中移除
                if _batch_id in self.active_transactions:
                    del self.active_transactions[_batch_id]

    def _retry_operation(self, operation: Callable, *args: Any, **kwargs: Any) -> Any:
        """重试操作"""
        last_error = None

        for attempt in range(self.retry_attempts):
            try:
                return operation(*args, **kwargs)
            except (ServiceUnavailable, TransientError) as e:
                # 这些错误可以重试
                last_error = e
                delay = self.retry_delay * (2**attempt)
                logger.warning(f"操作失败，{self.retry_attempts - attempt - 1} 次重试机会：{e}")
                time.sleep(delay)
                continue
            except Exception as e:
                # 其他错误直接抛出
                raise

        # 重试次数用尽，抛出最后一个错误
        if last_error:
            raise last_error

        raise RuntimeError("未知错误，重试次数用尽")

    def get_performance_metrics(self) -> Dict[str, Any]:
        """获取性能指标"""
        metrics = self.performance_metrics.copy()

        # 计算平均时间
        metrics["avg_add_relation_time"] = (
            metrics["add_relation_time"] / max(1, metrics["add_relation_count"])
            if metrics["add_relation_count"] > 0
            else 0
        )
        metrics["avg_update_relation_time"] = (
            metrics["update_relation_time"] / max(1, metrics["update_relation_count"])
            if metrics["update_relation_count"] > 0
            else 0
        )
        metrics["avg_delete_relation_time"] = (
            metrics["delete_relation_time"] / max(1, metrics["delete_relation_count"])
            if metrics["delete_relation_count"] > 0
            else 0
        )
        metrics["avg_query_relation_time"] = (
            metrics["query_relation_time"] / max(1, metrics["query_relation_count"])
            if metrics["query_relation_count"] > 0
            else 0
        )
        metrics["avg_batch_operation_time"] = (
            metrics["batch_operation_time"] / max(1, metrics["batch_operation_count"])
            if metrics["batch_operation_count"] > 0
            else 0
        )

        # 添加内存使用
        metrics["relation_count"] = len(self.relations)
        metrics["source_index_count"] = len(self.source_index)
        metrics["target_index_count"] = len(self.target_index)
        metrics["type_index_count"] = len(self.type_index)

        return metrics

    def reset_performance_metrics(self) -> None:
        """重置性能指标"""
        with self.lock:
            self.performance_metrics = {
                "add_relation_count": 0,
                "update_relation_count": 0,
                "delete_relation_count": 0,
                "query_relation_count": 0,
                "batch_operation_count": 0,
                "add_relation_time": 0.0,
                "update_relation_time": 0.0,
                "delete_relation_time": 0.0,
                "query_relation_time": 0.0,
                "batch_operation_time": 0.0,
                "last_operation_time": time.time(),
            }
            logger.debug("性能指标已重置")

    def clear_cache(self) -> None:
        """清除查询缓存"""
        with self.lock:
            if hasattr(self, "_query_cache"):
                self._query_cache.clear()
                logger.debug("查询缓存已清除")

    def get_version_info(self) -> Dict[str, str]:
        """获取版本信息"""
        return {"version": "1.0.0", "build_date": "2025-05-05", "description": "知识图谱关系管理器"}

    def get_relation_types(self) -> List[RelationType]:
        """获取所有使用的关系类型"""
        with self.lock:
            unique_types = set()
            for relation in self.relations.values():
                unique_types.add(relation.relation_type)
            return list(unique_types)

    def get_relations_by_endpoints(
        self, source_id: Optional[str] = None, target_id: Optional[str] = None
    ) -> List[RelationModel]:
        """通过端点获取关系"""
        query = RelationQuery(source_id=source_id, target_id=target_id)
        return self.query_relations(query)

    def bulk_import(
        self,
        source_data: Union[str, List[Dict[str, Any]]],
        file_format: str = "json",
        batch_size: int = 5000,
        skip_validation: bool = False,
        processing_mode: BatchProcessingMode = BatchProcessingMode.CHUNKED,
        on_progress: Optional[Callable[[float, str], None]] = None,
    ) -> Dict[str, Any]:
        """批量导入关系数据"""
        start_time = time.time()

        # 创建批量操作对象
        batch_op = BatchOperation(operation_type="批量导入关系", batch_id=str(uuid.uuid4()))

        # 存储批量操作
        self.batch_operations[batch_op.batch_id] = batch_op

        # 进度报告函数
        def report_progress(percent: float, message: str) -> None:
            if on_progress:
                on_progress(percent, message)
            else:
                logger.info(f"导入进度: {percent:.1f}% - {message}")

        report_progress(0, "开始导入")

        try:
            # 加载数据
            relations_data = []

            if isinstance(source_data, str):
                # 从文件加载
                report_progress(5, "加载文件数据")

                if file_format.lower() == "json":
                    with open(source_data, encoding="utf-8") as f:
                        relations_data = json.load(f)
                else:
                    raise ValueError(f"不支持的文件格式: {file_format}")
            else:
                # 直接使用提供的数据
                relations_data = source_data

            if not relations_data:
                return {
                    "success": True,
                    "message": "没有数据需要导入",
                    "imported_count": 0,
                    "elapsed_time": time.time() - start_time,
                }

            # 更新总项目数
            batch_op.total_items = len(relations_data)
            report_progress(10, f"准备导入 {len(relations_data)} 条关系")

            # 将数据分批处理
            chunk_size = min(batch_size, len(relations_data))
            chunks = [
                relations_data[i : i + chunk_size]
                for i in range(0, len(relations_data), chunk_size)
            ]

            # 处理每个批次
            for i, chunk in enumerate(chunks):
                # 转换数据为关系对象
                relations = []

                for j, relation_data in enumerate(chunk):
                    try:
                        # 创建关系对象
                        relation = RelationModel.from_dict(relation_data)

                        # 验证关系（如果需要）
                        if not skip_validation:
                            pass

                        relations.append(relation)
                    except Exception as e:
                        batch_op.mark_failure(f"item-{i * chunk_size + j}", e)

                # 批量添加关系
                result = self.batch_add_relations(
                    relations=relations, processing_mode=processing_mode
                )

                # 更新进度
                percent_complete = min(10 + 90 * (i + 1) / len(chunks), 100)
                report_progress(
                    percent_complete,
                    f"处理批次 {i + 1}/{len(chunks)} - 导入 {result['succeeded']}/{len(chunk)} 条关系",
                )

                # 更新批量操作状态
                batch_op.mark_success(result["succeeded"])
                batch_op.failed_items += result.get("failed", 0)

                # 合并错误信息
                for error in result.get("errors", []):
                    batch_op.errors.append(error)

            # 如果使用JSON存储，保存到文件
            if self.storage_type == RelationStorage.JSON:
                self._save_to_json()

            # 计算处理时间
            elapsed_time = time.time() - start_time

            # 更新性能指标
            self.performance_metrics["batch_operation_count"] += 1
            self.performance_metrics["batch_operation_time"] += elapsed_time

            # 返回结果
            result = {
                "success": batch_op.failed_items == 0,
                "batch_id": batch_op.batch_id,
                "total": batch_op.total_items,
                "imported_count": batch_op.succeeded_items,
                "failed_count": batch_op.failed_items,
                "elapsed_time": elapsed_time,
                "errors": batch_op.errors[:5] if batch_op.errors else [],
            }

            logger.info(
                f"批量导入关系完成: {batch_op.succeeded_items}/{batch_op.total_items} 成功，耗时 {elapsed_time:.2f} 秒"
            )
            return result

        except Exception as e:
            logger.error(f"批量导入关系时出错: {e}")
            elapsed_time = time.time() - start_time
            batch_op.errors.append(
                {
                    "item_id": "bulk",
                    "error": str(e),
                    "traceback": __import__("traceback").format_exc(),
                }
            )

            return {
                "success": False,
                "message": f"批量导入关系时出错: {e}",
                "imported_count": batch_op.succeeded_items,
                "failed_count": batch_op.failed_items,
                "elapsed_time": elapsed_time,
                "errors": batch_op.errors[:5] if batch_op.errors else [],
            }

    def export_to_file(
        self, file_path: str, query: Optional[RelationQuery] = None, file_format: str = "json"
    ) -> Dict[str, Any]:
        """导出关系到文件"""
        start_time = time.time()

        try:
            # 查询关系
            if query is not None:
                relations = self.query_relations(query)
            else:
                # 导出所有关系
                with self.lock:
                    relations = list(self.relations.values())

            # 转换关系为字典
            relations_data = [relation.to_dict() for relation in relations]

            # 确保目录存在
            os.makedirs(os.path.dirname(os.path.abspath(file_path)), exist_ok=True)

            # 写入文件
            if file_format.lower() == "json":
                with open(file_path, "w", encoding="utf-8") as f:
                    json.dump(relations_data, f, ensure_ascii=False, indent=2)
            else:
                raise ValueError(f"不支持的文件格式: {file_format}")

            # 计算处理时间
            elapsed_time = time.time() - start_time

            # 返回结果
            result = {
                "success": True,
                "exported_count": len(relations),
                "file_path": file_path,
                "elapsed_time": elapsed_time,
            }

            logger.info(
                f"导出关系完成: {len(relations)} 条关系导出到 {file_path}，耗时 {elapsed_time:.2f} 秒"
            )
            return result

        except Exception as e:
            logger.error(f"导出关系到文件时出错: {e}")
            return {
                "success": False,
                "message": f"导出关系到文件时出错: {e}",
                "elapsed_time": time.time() - start_time,
            }
