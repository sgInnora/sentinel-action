"""
批量操作Mixin

提供批量添加、删除、更新关系和事务管理的功能。
"""

import logging
import time
import uuid
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Union


try:
    from neo4j import Transaction
except ImportError:

    class Transaction:
        pass


from ..relation_model import RelationModel
from .models import BatchOperation, BatchProcessingMode, RelationQuery, RelationStorage


logger = logging.getLogger(__name__)


class BatchMixin:
    """批量操作混入类"""

    # 以下属性由RelationManager提供
    storage_type: RelationStorage
    relations: dict
    lock: object
    graph_db: object
    batch_operations: dict
    active_transactions: dict
    performance_metrics: dict
    batch_size: int
    retry_attempts: int
    auto_commit: bool
    transaction_timeout: float
    thread_pool: object

    def batch_add_relations(
        self,
        relations: List[RelationModel],
        processing_mode: BatchProcessingMode = BatchProcessingMode.CHUNKED,
    ) -> Dict[str, Any]:
        """
        批量添加关系

        Args:
            relations: 关系列表
            processing_mode: 处理模式（串行、并行或分块）

        Returns:
            批量操作结果
        """
        if not relations:
            return {"success": True, "message": "没有关系需要添加", "relation_ids": []}

        start_time = time.time()

        try:
            # 定义处理函数
            def _add_relation(relation: RelationModel, tx: Optional[Transaction]) -> None:
                # 添加到索引
                with self.lock:
                    self._add_to_indices(relation)

                # 添加到图数据库
                if self.storage_type == RelationStorage.GRAPH_DB and self.graph_db is not None:
                    self._add_relation_to_graph_db(relation, tx)

            # 处理关系
            batch_op = self._process_items(
                items=relations,
                process_func=_add_relation,
                operation_type="批量添加关系",
                processing_mode=processing_mode,
            )

            # 如果使用JSON存储，保存到文件
            if self.storage_type == RelationStorage.JSON:
                self._save_to_json()

            # 计算处理时间
            elapsed_time = time.time() - start_time

            # 更新性能指标
            self.performance_metrics["add_relation_count"] += batch_op.succeeded_items
            self.performance_metrics["add_relation_time"] += elapsed_time

            # 提取成功添加的关系ID
            relation_ids = [relation.id for relation in relations if relation.id in self.relations]

            # 返回结果
            result = {
                "success": batch_op.failed_items == 0,
                "batch_id": batch_op.batch_id,
                "total": batch_op.total_items,
                "succeeded": batch_op.succeeded_items,
                "failed": batch_op.failed_items,
                "relation_ids": relation_ids,
                "elapsed_time": elapsed_time,
                "errors": batch_op.errors[:5] if batch_op.errors else [],
            }

            logger.info(
                f"批量添加关系完成: {batch_op.succeeded_items}/{batch_op.total_items} 成功，耗时 {elapsed_time:.2f} 秒"
            )
            return result

        except Exception as e:
            logger.error(f"批量添加关系时出错: {e}")
            return {
                "success": False,
                "message": f"批量添加关系时出错: {e}",
                "relation_ids": [],
                "elapsed_time": time.time() - start_time,
            }

    def batch_delete_relations(
        self,
        relation_ids: List[str],
        processing_mode: BatchProcessingMode = BatchProcessingMode.CHUNKED,
    ) -> Dict[str, Any]:
        """
        批量删除关系

        Args:
            relation_ids: 关系ID列表
            processing_mode: 处理模式

        Returns:
            批量操作结果
        """
        if not relation_ids:
            return {"success": True, "message": "没有关系需要删除", "deleted_count": 0}

        start_time = time.time()

        # 收集要删除的关系
        relations_to_delete = []
        with self.lock:
            for relation_id in relation_ids:
                if relation_id in self.relations:
                    relations_to_delete.append(self.relations[relation_id])

        if not relations_to_delete:
            return {"success": True, "message": "没有找到要删除的关系", "deleted_count": 0}

        try:
            # 定义处理函数
            def _delete_relation(relation: RelationModel, tx: Optional[Transaction]) -> None:
                relation_id = relation.id

                # 从索引中删除
                with self.lock:
                    self._remove_from_indices(relation)

                # 从图数据库中删除
                if self.storage_type == RelationStorage.GRAPH_DB and self.graph_db is not None:
                    self._delete_relation_from_graph_db(relation_id, tx)

            # 处理关系
            batch_op = self._process_items(
                items=relations_to_delete,
                process_func=_delete_relation,
                operation_type="批量删除关系",
                processing_mode=processing_mode,
            )

            # 如果使用JSON存储，保存到文件
            if self.storage_type == RelationStorage.JSON:
                self._save_to_json()

            # 计算处理时间
            elapsed_time = time.time() - start_time

            # 更新性能指标
            self.performance_metrics["delete_relation_count"] += batch_op.succeeded_items
            self.performance_metrics["delete_relation_time"] += elapsed_time

            # 返回结果
            result = {
                "success": batch_op.failed_items == 0,
                "batch_id": batch_op.batch_id,
                "total": batch_op.total_items,
                "succeeded": batch_op.succeeded_items,
                "failed": batch_op.failed_items,
                "deleted_count": batch_op.succeeded_items,
                "elapsed_time": elapsed_time,
                "errors": batch_op.errors[:5] if batch_op.errors else [],
            }

            logger.info(
                f"批量删除关系完成: {batch_op.succeeded_items}/{batch_op.total_items} 成功，耗时 {elapsed_time:.2f} 秒"
            )
            return result

        except Exception as e:
            logger.error(f"批量删除关系时出错: {e}")
            return {
                "success": False,
                "message": f"批量删除关系时出错: {e}",
                "deleted_count": 0,
                "elapsed_time": time.time() - start_time,
            }

    def get_relation_count(self) -> int:
        """获取关系总数"""
        with self.lock:
            return len(self.relations)

    def clear_all(self, reset_storage: bool = False) -> None:
        """清除所有关系"""
        with self.lock:
            # 清空内存存储
            self.relations.clear()
            self.source_index.clear()
            self.target_index.clear()
            self.type_index.clear()

            # 如果使用图数据库存储，清空图数据库中的关系
            if self.storage_type == RelationStorage.GRAPH_DB and self.graph_db is not None:
                self._clear_all_in_graph_db()

            # 如果使用JSON存储，清空文件
            if self.storage_type == RelationStorage.JSON:
                self._save_to_json()

            logger.info("清除所有关系")

    def _clear_all_in_graph_db(self) -> None:
        """清空图数据库中的所有关系"""
        if self.graph_db is None:
            return

        try:
            # Cypher查询
            query = """
            MATCH ()-[r:RELATES]->()
            DELETE r
            """

            # 执行查询
            with self.graph_db.session() as session:
                session.run(query)

        except Exception as e:
            logger.error(f"清空图数据库中的关系时出错：{e}")

    def begin_transaction(self, batch_id: Optional[str] = None) -> Optional[Transaction]:
        """开始事务"""
        _batch_id = batch_id or str(uuid.uuid4())
        tx = None

        # 如果使用图数据库存储，创建事务
        if self.storage_type == RelationStorage.GRAPH_DB and self.graph_db is not None:
            try:
                session = self.graph_db.session()
                tx = session.begin_transaction()
                # 为事务添加开始时间，用于超时检测
                tx.start_time = time.time()
                self.active_transactions[_batch_id] = tx
                logger.debug(f"开始事务 {_batch_id}")
            except Exception as e:
                logger.error(f"开始事务 {_batch_id} 时出错：{e}")
                if tx is not None:
                    try:
                        tx.close()
                    except Exception:
                        pass
                tx = None

        return tx

    def commit_transaction(self, batch_id: str) -> bool:
        """提交事务"""
        if batch_id not in self.active_transactions:
            logger.warning(f"事务 {batch_id} 不存在，无法提交")
            return False

        tx = self.active_transactions[batch_id]

        try:
            if isinstance(tx, Transaction) and not tx.closed():
                tx.commit()
                logger.debug(f"提交事务 {batch_id}")

            # 从活动事务中移除
            del self.active_transactions[batch_id]
            return True

        except Exception as e:
            logger.error(f"提交事务 {batch_id} 时出错：{e}")
            return False

    def rollback_transaction(self, batch_id: str) -> bool:
        """回滚事务"""
        if batch_id not in self.active_transactions:
            logger.warning(f"事务 {batch_id} 不存在，无法回滚")
            return False

        tx = self.active_transactions[batch_id]

        try:
            if isinstance(tx, Transaction) and not tx.closed():
                tx.rollback()
                logger.debug(f"回滚事务 {batch_id}")

            # 从活动事务中移除
            del self.active_transactions[batch_id]
            return True

        except Exception as e:
            logger.error(f"回滚事务 {batch_id} 时出错：{e}")
            return False

    def get_active_transactions(self) -> Dict[str, Any]:
        """获取活动事务列表"""
        return self.active_transactions.copy()

    def _is_transaction_valid(self, tx_or_id: Union[str, Any]) -> bool:
        """检查事务是否有效（未超时）"""
        batch_id = tx_or_id if isinstance(tx_or_id, str) else None

        # 如果是批次ID，找到对应的事务
        if batch_id:
            if batch_id not in self.active_transactions:
                return False
            tx = self.active_transactions[batch_id]
        else:
            tx = tx_or_id
            # 尝试从活动事务中找到批次ID
            for bid, transaction in self.active_transactions.items():
                if transaction == tx:
                    batch_id = bid
                    break

        # 如果找不到批次ID，认为事务无效
        if not batch_id:
            return False

        # 检查事务是否关闭
        if hasattr(tx, "closed") and callable(tx.closed) and tx.closed():
            return False

        # 检查是否超时
        if hasattr(self, "transaction_timeout") and self.transaction_timeout > 0:
            # 获取事务开始时间
            start_time = getattr(tx, "start_time", None)
            if not start_time:
                # 如果没有开始时间，试图从批量操作中获取
                batch_op = self.batch_operations.get(batch_id)
                start_time = batch_op.start_time if batch_op else None

            if start_time:
                current_time = time.time()
                if current_time - start_time > self.transaction_timeout:
                    logger.warning(f"事务 {batch_id} 已超时 ({current_time - start_time:.2f} 秒)")
                    return False

        return True

    def clear_expired_transactions(self) -> int:
        """清理过期事务"""
        expired_batch_ids = []

        # 找出过期事务
        for batch_id, tx in list(self.active_transactions.items()):
            if not self._is_transaction_valid(batch_id):
                expired_batch_ids.append(batch_id)

        # 回滚并移除过期事务
        for batch_id in expired_batch_ids:
            try:
                tx = self.active_transactions[batch_id]
                if (
                    isinstance(tx, Transaction)
                    and hasattr(tx, "rollback")
                    and callable(tx.rollback)
                    and not tx.closed()
                ):
                    tx.rollback()
                logger.warning(f"回滚过期事务 {batch_id}")
            except Exception as e:
                logger.error(f"回滚过期事务 {batch_id} 时出错：{e}")
            finally:
                del self.active_transactions[batch_id]

        return len(expired_batch_ids)

    def _process_items(
        self,
        items: List[Any],
        process_func: Callable[[Any, Optional[Transaction]], Any],
        operation_type: str,
        processing_mode: BatchProcessingMode = BatchProcessingMode.PARALLEL,
        batch_id: Optional[str] = None,
    ) -> BatchOperation:
        """处理项目列表"""
        import concurrent.futures

        # 创建批量操作对象
        batch_op = BatchOperation(
            operation_type=operation_type,
            total_items=len(items),
            batch_id=batch_id or str(uuid.uuid4()),
        )

        # 存储批量操作
        self.batch_operations[batch_op.batch_id] = batch_op

        try:
            # 根据处理模式选择处理方法
            if processing_mode == BatchProcessingMode.SERIAL:
                # 串行处理
                with self.transaction(batch_op.batch_id) as tx:
                    for i, item in enumerate(items):
                        try:
                            result = process_func(item, tx)
                            setattr(batch_op, f"query_{i}", result)
                            batch_op.mark_success()
                        except Exception as e:
                            item_id = getattr(item, "id", str(item))
                            batch_op.mark_failure(item_id, e)

            elif processing_mode == BatchProcessingMode.CHUNKED:
                # 分块处理
                chunks = self._chunk_list(items, self.batch_size)

                item_index = 0
                for chunk in chunks:
                    with self.transaction(batch_op.batch_id) as tx:
                        for item in chunk:
                            try:
                                result = process_func(item, tx)
                                setattr(batch_op, f"query_{item_index}", result)
                                item_index += 1
                                batch_op.mark_success()
                            except Exception as e:
                                item_id = getattr(item, "id", str(item))
                                batch_op.mark_failure(item_id, e)
                                item_index += 1

            else:  # BatchProcessingMode.PARALLEL
                # 并行处理
                futures = {}

                for i, item in enumerate(items):
                    future = self.thread_pool.submit(
                        self._process_item_with_retry, process_func, item, batch_op, i
                    )
                    futures[future] = i

                # 等待所有任务完成
                for future in concurrent.futures.as_completed(futures):
                    try:
                        item_index = futures[future]
                        result = future.result()
                        if result is not None:
                            setattr(batch_op, f"query_{item_index}", result)
                    except Exception as e:
                        logger.error(f"处理项目时出错：{e}")

            # 更新性能指标
            self.performance_metrics["batch_operation_count"] += 1
            self.performance_metrics["batch_operation_time"] += batch_op.get_elapsed_time()

            return batch_op

        except Exception as e:
            logger.error(f"批量处理时出错：{e}")
            batch_op.errors.append(
                {
                    "item_id": "batch",
                    "error": str(e),
                    "traceback": __import__("traceback").format_exc(),
                }
            )
            return batch_op

    def _process_item_with_retry(
        self,
        process_func: Callable[[Any, Optional[Transaction]], Any],
        item: Any,
        batch_op: BatchOperation,
        item_index: Optional[int] = None,
    ) -> Any:
        """使用重试机制处理单个项目"""
        try:
            # 创建单独的事务
            with self.transaction() as tx:
                result = self._retry_operation(process_func, item, tx)
                batch_op.mark_success()
                return result
        except Exception as e:
            item_id = getattr(item, "id", str(item))
            batch_op.mark_failure(item_id, e)
            return None

    def _chunk_list(self, items: List[Any], chunk_size: int) -> List[List[Any]]:
        """将列表分块"""
        return [items[i : i + chunk_size] for i in range(0, len(items), chunk_size)]

    def get_batch_operation(self, batch_id: str) -> Optional[BatchOperation]:
        """获取批量操作"""
        return self.batch_operations.get(batch_id)

    # 这些方法由manager.py或其他mixin实现
    def transaction(self, batch_id: Optional[str] = None) -> None:
        pass

    def _add_to_indices(self, relation: RelationModel) -> None:
        pass

    def _remove_from_indices(self, relation: RelationModel) -> None:
        pass

    def _add_relation_to_graph_db(
        self, relation: RelationModel, tx: Optional[Transaction] = None
    ) -> None:
        pass

    def _delete_relation_from_graph_db(
        self, relation_id: str, tx: Optional[Transaction] = None
    ) -> None:
        pass

    def _save_to_json(self) -> None:
        pass

    def _retry_operation(self, operation: Callable, *args: Any, **kwargs: Any) -> Any:
        pass
