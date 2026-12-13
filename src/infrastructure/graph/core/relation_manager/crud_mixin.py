"""
CRUD操作Mixin

提供关系的创建、读取、更新和删除功能的基础实现。
"""

import logging
from typing import Optional


try:
    from neo4j import Transaction
except ImportError:

    class Transaction:
        pass


from ..relation_model import RelationModel
from .models import RelationStorage


logger = logging.getLogger(__name__)


class CrudMixin:
    """CRUD操作混入类"""

    # 以下属性由RelationManager提供
    storage_type: RelationStorage
    relations: dict
    source_index: dict
    target_index: dict
    type_index: dict
    lock: object
    graph_db: object

    def add_relation(self, relation: RelationModel) -> str:
        """
        添加关系

        Args:
            relation: 关系对象

        Returns:
            关系ID
        """
        with self.lock:
            # 添加到内存索引
            self._add_to_indices(relation)

            # 如果使用图数据库存储，也添加到图数据库
            if self.storage_type == RelationStorage.GRAPH_DB and self.graph_db is not None:
                self._add_relation_to_graph_db(relation)

            # 如果使用JSON存储，保存到文件
            if self.storage_type == RelationStorage.JSON:
                self._save_to_json()

            logger.debug(
                f"添加关系: {relation.relation_type.value} 从 {relation.source_id} 到 {relation.target_id}"
            )
            return relation.id

    def _add_relation_to_graph_db(
        self, relation: RelationModel, tx: Optional[Transaction] = None
    ) -> None:
        """
        添加关系到图数据库

        Args:
            relation: 关系对象
            tx: 事务对象（可选）
        """
        if self.graph_db is None:
            return

        try:
            # 准备属性
            properties = {
                "id": relation.id,
                "relation_type": relation.relation_type.value,
                "weight": relation.weight,
                "description": relation.description,
                "confidence": relation.confidence,
                "directed": relation.directed,
                "created_at": relation.created_at,
                "updated_at": relation.updated_at,
            }

            # 添加其他属性
            for name, attr in relation.attributes.items():
                properties[name] = attr.value

            # 添加来源属性
            if relation.provenance:
                properties["provenance"] = relation.provenance

            # Cypher查询
            query = """
            MERGE (source {id: $source_id})
            MERGE (target {id: $target_id})
            CREATE (source)-[r:RELATES $properties]->(target)
            RETURN r
            """

            params = {
                "source_id": relation.source_id,
                "target_id": relation.target_id,
                "properties": properties,
            }

            # 执行查询
            if tx is not None:
                # 使用传入的事务
                tx.run(query, params)
            else:
                # 创建新的会话
                with self.graph_db.session() as session:
                    session.run(query, params)

        except Exception as e:
            logger.error(f"添加关系到图数据库时出错：{e}")
            raise

    def get_relation(self, relation_id: str) -> Optional[RelationModel]:
        """
        获取关系

        Args:
            relation_id: 关系ID

        Returns:
            关系对象或None
        """
        with self.lock:
            return self.relations.get(relation_id)

    def update_relation(self, relation: RelationModel) -> bool:
        """
        更新关系

        Args:
            relation: 更新后的关系对象

        Returns:
            是否成功更新
        """
        with self.lock:
            relation_id = relation.id

            # 检查关系是否存在
            if relation_id not in self.relations:
                logger.warning(f"关系 {relation_id} 不存在，无法更新")
                return False

            # 获取旧关系
            old_relation = self.relations[relation_id]

            # 检查是否需要重建索引
            rebuild_indices = (
                old_relation.source_id != relation.source_id
                or old_relation.target_id != relation.target_id
                or old_relation.relation_type != relation.relation_type
            )

            # 如果需要重建索引，先删除旧索引
            if rebuild_indices:
                self._remove_from_indices(old_relation)
                self._add_to_indices(relation)
            else:
                # 否则直接更新主存储
                self.relations[relation_id] = relation

            # 如果使用图数据库存储，也更新图数据库
            if self.storage_type == RelationStorage.GRAPH_DB and self.graph_db is not None:
                self._update_relation_in_graph_db(relation)

            # 如果使用JSON存储，保存到文件
            if self.storage_type == RelationStorage.JSON:
                self._save_to_json()

            logger.debug(f"更新关系: {relation_id}")
            return True

    def _update_relation_in_graph_db(
        self, relation: RelationModel, tx: Optional[Transaction] = None
    ) -> None:
        """
        更新图数据库中的关系

        Args:
            relation: 关系对象
            tx: 事务对象（可选）
        """
        if self.graph_db is None:
            return

        try:
            # 准备属性
            properties = {
                "id": relation.id,
                "relation_type": relation.relation_type.value,
                "weight": relation.weight,
                "description": relation.description,
                "confidence": relation.confidence,
                "directed": relation.directed,
                "created_at": relation.created_at,
                "updated_at": relation.updated_at,
            }

            # 添加其他属性
            for name, attr in relation.attributes.items():
                properties[name] = attr.value

            # 添加来源属性
            if relation.provenance:
                properties["provenance"] = relation.provenance

            # 先删除旧关系
            delete_query = """
            MATCH ()-[r {id: $relation_id}]->()
            DELETE r
            """

            # 然后创建新关系
            create_query = """
            MATCH (source {id: $source_id})
            MATCH (target {id: $target_id})
            CREATE (source)-[r:RELATES $properties]->(target)
            RETURN r
            """

            delete_params = {"relation_id": relation.id}

            create_params = {
                "source_id": relation.source_id,
                "target_id": relation.target_id,
                "properties": properties,
            }

            # 执行查询
            if tx is not None:
                # 使用传入的事务
                tx.run(delete_query, delete_params)
                tx.run(create_query, create_params)
            else:
                # 创建新的会话
                with self.graph_db.session() as session:
                    session.run(delete_query, delete_params)
                    session.run(create_query, create_params)

        except Exception as e:
            logger.error(f"更新图数据库中的关系时出错：{e}")
            raise

    def delete_relation(self, relation_id: str) -> bool:
        """
        删除关系

        Args:
            relation_id: 关系ID

        Returns:
            是否成功删除
        """
        with self.lock:
            # 检查关系是否存在
            if relation_id not in self.relations:
                logger.warning(f"关系 {relation_id} 不存在，无法删除")
                return False

            # 获取关系对象
            relation = self.relations[relation_id]

            # 从索引中删除
            self._remove_from_indices(relation)

            # 如果使用图数据库存储，也从图数据库中删除
            if self.storage_type == RelationStorage.GRAPH_DB and self.graph_db is not None:
                self._delete_relation_from_graph_db(relation_id)

            # 如果使用JSON存储，保存到文件
            if self.storage_type == RelationStorage.JSON:
                self._save_to_json()

            logger.debug(f"删除关系: {relation_id}")
            return True

    def _delete_relation_from_graph_db(
        self, relation_id: str, tx: Optional[Transaction] = None
    ) -> None:
        """
        从图数据库中删除关系

        Args:
            relation_id: 关系ID
            tx: 事务对象（可选）
        """
        if self.graph_db is None:
            return

        try:
            # Cypher查询
            query = """
            MATCH ()-[r {id: $relation_id}]->()
            DELETE r
            """

            params = {"relation_id": relation_id}

            # 执行查询
            if tx is not None:
                # 使用传入的事务
                tx.run(query, params)
            else:
                # 创建新的会话
                with self.graph_db.session() as session:
                    session.run(query, params)

        except Exception as e:
            logger.error(f"从图数据库删除关系时出错：{e}")
            raise

    def _add_to_indices(self, relation: RelationModel) -> None:
        """添加关系到索引"""
        relation_id = relation.id

        # 添加到主存储
        self.relations[relation_id] = relation

        # 添加到源实体索引
        if relation.source_id not in self.source_index:
            self.source_index[relation.source_id] = set()
        self.source_index[relation.source_id].add(relation_id)

        # 添加到目标实体索引
        if relation.target_id not in self.target_index:
            self.target_index[relation.target_id] = set()
        self.target_index[relation.target_id].add(relation_id)

        # 添加到类型索引
        relation_type = relation.relation_type.value
        if relation_type not in self.type_index:
            self.type_index[relation_type] = set()
        self.type_index[relation_type].add(relation_id)

    def _remove_from_indices(self, relation: RelationModel) -> None:
        """从索引中删除关系"""
        relation_id = relation.id

        # 从源实体索引中删除
        if relation.source_id in self.source_index:
            self.source_index[relation.source_id].discard(relation_id)
            if not self.source_index[relation.source_id]:
                del self.source_index[relation.source_id]

        # 从目标实体索引中删除
        if relation.target_id in self.target_index:
            self.target_index[relation.target_id].discard(relation_id)
            if not self.target_index[relation.target_id]:
                del self.target_index[relation.target_id]

        # 从类型索引中删除
        relation_type = relation.relation_type.value
        if relation_type in self.type_index:
            self.type_index[relation_type].discard(relation_id)
            if not self.type_index[relation_type]:
                del self.type_index[relation_type]

        # 从主存储中删除
        if relation_id in self.relations:
            del self.relations[relation_id]

    def _save_to_json(self) -> None:
        """保存关系到JSON文件"""
        # 此方法在manager.py中实现
        pass
