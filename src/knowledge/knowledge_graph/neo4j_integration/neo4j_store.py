"""
Neo4j图数据库存储模块
提供知识图谱与Neo4j图数据库的集成功能。
"""

import datetime
import json
import logging
import os
import uuid
from collections.abc import Generator
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from neo4j import GraphDatabase
from neo4j.exceptions import AuthError, ServiceUnavailable

from ..entity_model import Entity, EntityType, Relationship, RelationshipType
from ..graph_store import GraphStore


logger = logging.getLogger(__name__)


class Neo4jGraphStore(GraphStore):
    """Neo4j实现的知识图谱存储"""

    def __init__(self, uri: str, user: str, password: str, database: str = "neo4j") -> None:
        """
        初始化Neo4j图谱存储

        Args:
            uri: Neo4j服务器URI
            user: 用户名
            password: 密码
            database: 数据库名称
        """
        self.uri = uri
        self.user = user
        self.password = password
        self.database = database
        self.driver = None

        # 连接数据库
        self._connect()

        # 创建索引
        self._create_indices()

        logger.info(f"初始化Neo4j图谱存储: {uri}, 数据库: {database}")

    def _connect(self) -> None:
        """连接Neo4j数据库"""
        try:
            self.driver = GraphDatabase.driver(self.uri, auth=(self.user, self.password))
            # 验证连接
            with self.driver.session(database=self.database) as session:
                session.run("MATCH (n) RETURN count(n) LIMIT 1")
            logger.info("成功连接到Neo4j数据库")
        except (ServiceUnavailable, AuthError) as e:
            logger.error(f"连接Neo4j数据库失败: {e}")
            raise

    def _create_indices(self) -> None:
        """创建必要的索引"""
        with self.driver.session(database=self.database) as session:
            # 实体ID索引
            session.run("CREATE INDEX entity_id IF NOT EXISTS FOR (n:Entity) ON (n.id)")
            # 实体名称索引
            session.run("CREATE INDEX entity_name IF NOT EXISTS FOR (n:Entity) ON (n.name)")
            # 实体类型索引
            session.run("CREATE INDEX entity_type IF NOT EXISTS FOR (n:Entity) ON (n.entity_type)")
            # 关系ID索引
            session.run(
                "CREATE INDEX relationship_id IF NOT EXISTS FOR ()-[r:RELATES_TO]-() ON (r.id)"
            )
            # 关系类型索引
            session.run(
                "CREATE INDEX relationship_type IF NOT EXISTS FOR ()-[r:RELATES_TO]-() ON (r.relationship_type)"
            )

            logger.info("成功创建Neo4j索引")

    def add_entity(self, entity: Entity) -> str:
        """
        添加实体

        Args:
            entity: 实体对象

        Returns:
            实体ID
        """
        # 准备属性
        properties = entity.properties.copy()
        properties.update(
            {
                "id": entity.id,
                "name": entity.name,
                "entity_type": entity.entity_type.value,
                "created_at": entity.created_at.isoformat(),
                "updated_at": entity.updated_at.isoformat() if entity.updated_at else None,
            }
        )

        # 创建节点的Cypher查询
        query = """
        MERGE (e:Entity {{id: $id}})
        SET e = $properties
        SET e:{}
        RETURN e.id
        """.format(entity.entity_type.value.title().replace("_", ""))

        with self.driver.session(database=self.database) as session:
            result = session.run(query, id=entity.id, properties=properties)
            return result.single()[0]

    def add_relationship(self, relationship: Relationship) -> str:
        """
        添加关系

        Args:
            relationship: 关系对象

        Returns:
            关系ID
        """
        # 准备属性
        properties = relationship.properties.copy()
        properties.update(
            {
                "id": relationship.id,
                "relationship_type": relationship.relationship_type.value,
                "created_at": relationship.created_at.isoformat(),
                "updated_at": (
                    relationship.updated_at.isoformat() if relationship.updated_at else None
                ),
            }
        )

        # 创建关系的Cypher查询
        rel_type = relationship.relationship_type.value.upper()
        query = f"""
        MATCH (source:Entity {{id: $source_id}})
        MATCH (target:Entity {{id: $target_id}})
        MERGE (source)-[r:{rel_type} {{id: $id}}]->(target)
        SET r = $properties
        RETURN r.id
        """

        with self.driver.session(database=self.database) as session:
            try:
                result = session.run(
                    query,
                    source_id=relationship.source_id,
                    target_id=relationship.target_id,
                    id=relationship.id,
                    properties=properties,
                )
                return result.single()[0]
            except Exception as e:
                logger.error(f"添加关系失败: {e}")
                # 检查源实体和目标实体是否存在
                source_exists = (
                    session.run(
                        "MATCH (e:Entity {id: $id}) RETURN count(e) as count",
                        id=relationship.source_id,
                    ).single()["count"]
                    > 0
                )

                target_exists = (
                    session.run(
                        "MATCH (e:Entity {id: $id}) RETURN count(e) as count",
                        id=relationship.target_id,
                    ).single()["count"]
                    > 0
                )

                if not source_exists:
                    logger.error(f"源实体不存在: {relationship.source_id}")
                if not target_exists:
                    logger.error(f"目标实体不存在: {relationship.target_id}")
                raise

    def get_entity(self, entity_id: str) -> Optional[Entity]:
        """
        获取实体

        Args:
            entity_id: 实体ID

        Returns:
            实体对象或None
        """
        query = """
        MATCH (e:Entity {id: $id})
        RETURN e
        """

        with self.driver.session(database=self.database) as session:
            result = session.run(query, id=entity_id)
            record = result.single()

            if not record:
                return None

            # 解析实体数据
            node = record["e"]
            properties = dict(node.items())

            # 分离实体属性和系统属性
            entity_props = {}
            for key, value in properties.items():
                if key not in ["id", "name", "entity_type", "created_at", "updated_at"]:
                    entity_props[key] = value

            # 创建实体对象
            created_at = datetime.datetime.fromisoformat(properties["created_at"])
            updated_at = (
                datetime.datetime.fromisoformat(properties["updated_at"])
                if properties.get("updated_at")
                else None
            )

            return Entity(
                id=properties["id"],
                name=properties["name"],
                entity_type=EntityType.from_string(properties["entity_type"]),
                properties=entity_props,
                created_at=created_at,
                updated_at=updated_at,
            )

    def get_relationship(self, relationship_id: str) -> Optional[Relationship]:
        """
        获取关系

        Args:
            relationship_id: 关系ID

        Returns:
            关系对象或None
        """
        query = """
        MATCH ()-[r {id: $id}]->()
        RETURN r, startNode(r) as source, endNode(r) as target
        """

        with self.driver.session(database=self.database) as session:
            result = session.run(query, id=relationship_id)
            record = result.single()

            if not record:
                return None

            # 解析关系数据
            rel = record["r"]
            properties = dict(rel.items())

            # 获取源实体和目标实体ID
            source_id = record["source"]["id"]
            target_id = record["target"]["id"]

            # 分离关系属性和系统属性
            rel_props = {}
            for key, value in properties.items():
                if key not in ["id", "relationship_type", "created_at", "updated_at"]:
                    rel_props[key] = value

            # 创建关系对象
            created_at = datetime.datetime.fromisoformat(properties["created_at"])
            updated_at = (
                datetime.datetime.fromisoformat(properties["updated_at"])
                if properties.get("updated_at")
                else None
            )

            return Relationship(
                id=properties["id"],
                source_id=source_id,
                target_id=target_id,
                relationship_type=RelationshipType.from_string(properties["relationship_type"]),
                properties=rel_props,
                created_at=created_at,
                updated_at=updated_at,
            )

    def find_entities(self, **kwargs: Any) -> List[Entity]:
        """
        查找实体

        Args:
            **kwargs: 查询参数，支持name, entity_type, property_key, property_value, limit等

        Returns:
            实体列表
        """
        # 构建查询条件
        conditions = []
        params = {}

        if "name" in kwargs:
            conditions.append("e.name = $name")
            params["name"] = kwargs["name"]

        if "entity_type" in kwargs:
            entity_type = kwargs["entity_type"]
            if isinstance(entity_type, EntityType):
                entity_type = entity_type.value
            conditions.append("e.entity_type = $entity_type")
            params["entity_type"] = entity_type

        # 处理属性查询
        if "property_key" in kwargs and "property_value" in kwargs:
            key = kwargs["property_key"]
            value = kwargs["property_value"]
            conditions.append(f"e.`{key}` = $prop_value")
            params["prop_value"] = value

        # 构建查询语句
        query = "MATCH (e:Entity) "
        if conditions:
            query += "WHERE " + " AND ".join(conditions)

        # 添加排序和限制
        if "order_by" in kwargs:
            query += f" ORDER BY e.{kwargs['order_by']}"
            if "order_dir" in kwargs and kwargs["order_dir"].lower() == "desc":
                query += " DESC"
            else:
                query += " ASC"

        if "limit" in kwargs:
            query += f" LIMIT {int(kwargs['limit'])}"

        query += " RETURN e"

        # 执行查询
        entities = []
        with self.driver.session(database=self.database) as session:
            result = session.run(query, **params)

            for record in result:
                node = record["e"]
                properties = dict(node.items())

                # 分离实体属性和系统属性
                entity_props = {}
                for key, value in properties.items():
                    if key not in ["id", "name", "entity_type", "created_at", "updated_at"]:
                        entity_props[key] = value

                # 创建实体对象
                created_at = datetime.datetime.fromisoformat(properties["created_at"])
                updated_at = (
                    datetime.datetime.fromisoformat(properties["updated_at"])
                    if properties.get("updated_at")
                    else None
                )

                entity = Entity(
                    id=properties["id"],
                    name=properties["name"],
                    entity_type=EntityType.from_string(properties["entity_type"]),
                    properties=entity_props,
                    created_at=created_at,
                    updated_at=updated_at,
                )

                entities.append(entity)

        return entities

    def find_relationships(self, **kwargs: Any) -> List[Relationship]:
        """
        查找关系

        Args:
            **kwargs: 查询参数，支持source_id, target_id, relationship_type等

        Returns:
            关系列表
        """
        # 构建查询条件
        match_clause = "MATCH (source:Entity)-[r]->(target:Entity)"
        where_conditions = []
        params = {}

        if "source_id" in kwargs:
            where_conditions.append("source.id = $source_id")
            params["source_id"] = kwargs["source_id"]

        if "target_id" in kwargs:
            where_conditions.append("target.id = $target_id")
            params["target_id"] = kwargs["target_id"]

        if "relationship_type" in kwargs:
            rel_type = kwargs["relationship_type"]
            if isinstance(rel_type, RelationshipType):
                rel_type = rel_type.value

            # 使用关系类型作为关系标签
            match_clause = f"MATCH (source:Entity)-[r:{rel_type.upper()}]->(target:Entity)"

        # 处理属性查询
        if "property_key" in kwargs and "property_value" in kwargs:
            key = kwargs["property_key"]
            value = kwargs["property_value"]
            where_conditions.append(f"r.`{key}` = $prop_value")
            params["prop_value"] = value

        # 构建查询语句
        query = match_clause
        if where_conditions:
            query += " WHERE " + " AND ".join(where_conditions)

        # 添加排序和限制
        if "order_by" in kwargs:
            query += f" ORDER BY r.{kwargs['order_by']}"
            if "order_dir" in kwargs and kwargs["order_dir"].lower() == "desc":
                query += " DESC"
            else:
                query += " ASC"

        if "limit" in kwargs:
            query += f" LIMIT {int(kwargs['limit'])}"

        query += " RETURN r, source, target"

        # 执行查询
        relationships = []
        with self.driver.session(database=self.database) as session:
            result = session.run(query, **params)

            for record in result:
                rel = record["r"]
                source = record["source"]
                target = record["target"]

                properties = dict(rel.items())

                # 分离关系属性和系统属性
                rel_props = {}
                for key, value in properties.items():
                    if key not in ["id", "relationship_type", "created_at", "updated_at"]:
                        rel_props[key] = value

                # 创建关系对象
                created_at = (
                    datetime.datetime.fromisoformat(properties["created_at"])
                    if "created_at" in properties
                    else datetime.datetime.now()
                )
                updated_at = (
                    datetime.datetime.fromisoformat(properties["updated_at"])
                    if properties.get("updated_at")
                    else None
                )

                relationship = Relationship(
                    id=properties.get("id", str(uuid.uuid4())),
                    source_id=source["id"],
                    target_id=target["id"],
                    relationship_type=RelationshipType.from_string(
                        properties.get("relationship_type", rel.type)
                    ),
                    properties=rel_props,
                    created_at=created_at,
                    updated_at=updated_at,
                )

                relationships.append(relationship)

        return relationships

    def update_entity(self, entity_id: str, properties: Dict[str, Any]) -> bool:
        """
        更新实体属性

        Args:
            entity_id: 实体ID
            properties: 要更新的属性字典

        Returns:
            是否成功更新
        """
        # 构建更新语句
        set_clauses = []
        params = {"id": entity_id, "updated_at": datetime.datetime.now().isoformat()}

        for key, value in properties.items():
            set_clauses.append(f"e.`{key}` = ${key}")
            params[key] = value

        set_clauses.append("e.updated_at = $updated_at")

        query = f"""
        MATCH (e:Entity {{id: $id}})
        SET {", ".join(set_clauses)}
        RETURN e.id
        """

        with self.driver.session(database=self.database) as session:
            result = session.run(query, **params)
            return result.single() is not None

    def update_relationship(self, relationship_id: str, properties: Dict[str, Any]) -> bool:
        """
        更新关系属性

        Args:
            relationship_id: 关系ID
            properties: 要更新的属性字典

        Returns:
            是否成功更新
        """
        # 构建更新语句
        set_clauses = []
        params = {"id": relationship_id, "updated_at": datetime.datetime.now().isoformat()}

        for key, value in properties.items():
            set_clauses.append(f"r.`{key}` = ${key}")
            params[key] = value

        set_clauses.append("r.updated_at = $updated_at")

        query = f"""
        MATCH ()-[r {{id: $id}}]->()
        SET {", ".join(set_clauses)}
        RETURN r.id
        """

        with self.driver.session(database=self.database) as session:
            result = session.run(query, **params)
            return result.single() is not None

    def delete_entity(self, entity_id: str) -> bool:
        """
        删除实体

        Args:
            entity_id: 实体ID

        Returns:
            是否成功删除
        """
        # 删除所有关联的关系，然后删除实体
        query = """
        MATCH (e:Entity {id: $id})
        OPTIONAL MATCH (e)-[r]-()
        DELETE r
        DELETE e
        """

        with self.driver.session(database=self.database) as session:
            result = session.run(query, id=entity_id)
            return result.consume().counters.nodes_deleted > 0

    def delete_relationship(self, relationship_id: str) -> bool:
        """
        删除关系

        Args:
            relationship_id: 关系ID

        Returns:
            是否成功删除
        """
        query = """
        MATCH ()-[r {id: $id}]->()
        DELETE r
        """

        with self.driver.session(database=self.database) as session:
            result = session.run(query, id=relationship_id)
            return result.consume().counters.relationships_deleted > 0

    def clear(self) -> None:
        """清空存储"""
        query = """
        MATCH (n)
        DETACH DELETE n
        """

        with self.driver.session(database=self.database) as session:
            session.run(query)

    def save(self) -> None:
        """保存数据（Neo4j实现不需要特别保存）"""
        pass

    def load(self) -> None:
        """加载数据（Neo4j实现不需要特别加载）"""
        pass

    def close(self) -> None:
        """关闭数据库连接"""
        if self.driver:
            self.driver.close()

    def run_cypher_query(self, query: str, params: Dict[str, Any] = None) -> List[Dict]:
        """
        执行自定义Cypher查询

        Args:
            query: Cypher查询语句
            params: 查询参数

        Returns:
            结果列表
        """
        with self.driver.session(database=self.database) as session:
            result = session.run(query, parameters=params or {})
            return [record.data() for record in result]

    def get_neighbors(
        self, entity_id: str, depth: int = 1, rel_types: List[str] = None
    ) -> Dict[str, Any]:
        """
        获取实体的邻居节点和关系

        Args:
            entity_id: 实体ID
            depth: 查找深度
            rel_types: 关系类型列表

        Returns:
            邻居信息字典
        """
        # 构建关系类型过滤
        rel_filter = ""
        if rel_types:
            type_list = "|".join([t.upper() for t in rel_types])
            rel_filter = f":[{type_list}]"

        query = f"""
        MATCH path = (e:Entity {{id: $id}})-[r{rel_filter}*1..{depth}]-(neighbor)
        RETURN path
        """

        with self.driver.session(database=self.database) as session:
            result = session.run(query, id=entity_id)

            # 处理结果
            nodes = {}
            relationships = {}

            for record in result:
                path = record["path"]

                # 添加节点
                for node in path.nodes:
                    if node["id"] not in nodes:
                        nodes[node["id"]] = dict(node.items())

                # 添加关系
                for rel in path.relationships:
                    if rel["id"] not in relationships:
                        rel_data = dict(rel.items())
                        rel_data["start_node"] = rel.start_node["id"]
                        rel_data["end_node"] = rel.end_node["id"]
                        rel_data["type"] = rel.type
                        relationships[rel["id"]] = rel_data

            return {"nodes": list(nodes.values()), "relationships": list(relationships.values())}

    def get_shortest_path(
        self, source_id: str, target_id: str, max_depth: int = 5
    ) -> Optional[Dict[str, Any]]:
        """
        获取两个实体之间的最短路径

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            max_depth: 最大深度

        Returns:
            路径信息字典或None
        """
        query = f"""
        MATCH path = shortestPath((source:Entity {{id: $source_id}})-[*1..{max_depth}]-(target:Entity {{id: $target_id}}))
        RETURN path
        """

        with self.driver.session(database=self.database) as session:
            result = session.run(query, source_id=source_id, target_id=target_id)
            record = result.single()

            if not record:
                return None

            path = record["path"]

            # 处理结果
            nodes = []
            for node in path.nodes:
                nodes.append(dict(node.items()))

            relationships = []
            for rel in path.relationships:
                rel_data = dict(rel.items())
                rel_data["start_node"] = rel.start_node["id"]
                rel_data["end_node"] = rel.end_node["id"]
                rel_data["type"] = rel.type
                relationships.append(rel_data)

            return {"nodes": nodes, "relationships": relationships, "length": len(relationships)}

    def find_patterns(
        self, patterns: List[Dict[str, Any]], limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        查找符合模式的子图

        Args:
            patterns: 模式定义列表，每个模式包含节点和关系定义
            limit: 返回结果限制

        Returns:
            匹配结果列表
        """
        # 构建查询
        match_clauses = []
        where_conditions = []
        return_items = []
        params = {}

        for i, pattern in enumerate(patterns):
            # 节点定义
            node_var = f"n{i}"
            node_type = pattern.get("node_type")
            node_props = pattern.get("node_properties", {})

            node_clause = f"({node_var}:Entity"
            if node_type:
                node_clause += f":{node_type.title().replace('_', '')}"
            node_clause += ")"

            match_clauses.append(f"MATCH {node_clause}")
            return_items.append(node_var)

            # 节点属性过滤
            for prop_key, prop_value in node_props.items():
                param_name = f"n{i}_{prop_key}"
                where_conditions.append(f"{node_var}.{prop_key} = ${param_name}")
                params[param_name] = prop_value

            # 关系定义
            if i > 0:
                rel_var = f"r{i}"
                rel_type = pattern.get("relationship_type", "").upper()
                direction = pattern.get("direction", "outgoing")

                rel_clause = f"-[{rel_var}"
                if rel_type:
                    rel_clause += f":{rel_type}"
                rel_clause += "]"

                if direction == "outgoing":
                    rel_clause += "->"
                elif direction == "incoming":
                    rel_clause = "<-" + rel_clause
                else:
                    rel_clause += "-"

                match_clauses[-1] += f" {rel_clause} ({node_var})"
                return_items.append(rel_var)

        # 组合查询
        query = "\n".join(match_clauses)
        if where_conditions:
            query += "\nWHERE " + " AND ".join(where_conditions)

        query += f"\nRETURN {', '.join(return_items)} LIMIT {limit}"

        # 执行查询
        with self.driver.session(database=self.database) as session:
            result = session.run(query, **params)
            return [record.data() for record in result]

    def execute_batch(self, operations: List[Dict[str, Any]]) -> None:
        """
        批量执行操作

        Args:
            operations: 操作列表，每个操作包含type、data等
        """
        with self.driver.session(database=self.database) as session:
            # 使用事务
            with session.begin_transaction() as tx:
                for op in operations:
                    op_type = op.get("type")
                    data = op.get("data", {})

                    if op_type == "add_entity":
                        # 创建实体
                        entity = data.get("entity")
                        if entity:
                            properties = entity.properties.copy()
                            properties.update(
                                {
                                    "id": entity.id,
                                    "name": entity.name,
                                    "entity_type": entity.entity_type.value,
                                    "created_at": entity.created_at.isoformat(),
                                    "updated_at": (
                                        entity.updated_at.isoformat() if entity.updated_at else None
                                    ),
                                }
                            )

                            query = f"""
                            MERGE (e:Entity {{id: $id}})
                            SET e = $properties
                            SET e:{entity.entity_type.value.title().replace("_", "")}
                            """

                            tx.run(query, id=entity.id, properties=properties)

                    elif op_type == "add_relationship":
                        # 创建关系
                        rel = data.get("relationship")
                        if rel:
                            properties = rel.properties.copy()
                            properties.update(
                                {
                                    "id": rel.id,
                                    "relationship_type": rel.relationship_type.value,
                                    "created_at": rel.created_at.isoformat(),
                                    "updated_at": (
                                        rel.updated_at.isoformat() if rel.updated_at else None
                                    ),
                                }
                            )

                            rel_type = rel.relationship_type.value.upper()
                            query = f"""
                            MATCH (source:Entity {{id: $source_id}})
                            MATCH (target:Entity {{id: $target_id}})
                            MERGE (source)-[r:{rel_type} {{id: $id}}]->(target)
                            SET r = $properties
                            """

                            tx.run(
                                query,
                                source_id=rel.source_id,
                                target_id=rel.target_id,
                                id=rel.id,
                                properties=properties,
                            )

                    elif op_type == "update_entity":
                        # 更新实体
                        entity_id = data.get("entity_id")
                        properties = data.get("properties", {})

                        if entity_id and properties:
                            # 构建更新语句
                            set_clauses = []
                            params = {
                                "id": entity_id,
                                "updated_at": datetime.datetime.now().isoformat(),
                            }

                            for key, value in properties.items():
                                set_clauses.append(f"e.`{key}` = ${key}")
                                params[key] = value

                            set_clauses.append("e.updated_at = $updated_at")

                            query = f"""
                            MATCH (e:Entity {{id: $id}})
                            SET {", ".join(set_clauses)}
                            """

                            tx.run(query, **params)

                    elif op_type == "update_relationship":
                        # 更新关系
                        rel_id = data.get("relationship_id")
                        properties = data.get("properties", {})

                        if rel_id and properties:
                            # 构建更新语句
                            set_clauses = []
                            params = {
                                "id": rel_id,
                                "updated_at": datetime.datetime.now().isoformat(),
                            }

                            for key, value in properties.items():
                                set_clauses.append(f"r.`{key}` = ${key}")
                                params[key] = value

                            set_clauses.append("r.updated_at = $updated_at")

                            query = f"""
                            MATCH ()-[r {{id: $id}}]->()
                            SET {", ".join(set_clauses)}
                            """

                            tx.run(query, **params)

                    elif op_type == "delete_entity":
                        # 删除实体
                        entity_id = data.get("entity_id")

                        if entity_id:
                            query = """
                            MATCH (e:Entity {id: $id})
                            OPTIONAL MATCH (e)-[r]-()
                            DELETE r
                            DELETE e
                            """

                            tx.run(query, id=entity_id)

                    elif op_type == "delete_relationship":
                        # 删除关系
                        rel_id = data.get("relationship_id")

                        if rel_id:
                            query = """
                            MATCH ()-[r {id: $id}]->()
                            DELETE r
                            """

                            tx.run(query, id=rel_id)

                    elif op_type == "custom_query":
                        # 自定义查询
                        query = data.get("query")
                        query_params = data.get("params", {})

                        if query:
                            tx.run(query, **query_params)


class Neo4jConfig:
    """Neo4j配置类"""

    def __init__(self, config_file: str = None) -> None:
        """
        初始化Neo4j配置

        Args:
            config_file: 配置文件路径
        """
        self.uri = os.environ.get("NEO4J_URI", "bolt://192.168.80.2:7687")
        self.user = os.environ.get("NEO4J_USER", "neo4j")
        self.password = os.environ.get("NEO4J_PASSWORD", "")
        self.database = os.environ.get("NEO4J_DATABASE", "neo4j")

        # 如果提供了配置文件，从文件加载
        if config_file and os.path.exists(config_file):
            self.load_config(config_file)

    def load_config(self, config_file: str) -> None:
        """
        从文件加载配置

        Args:
            config_file: 配置文件路径
        """
        try:
            with open(config_file, encoding="utf-8") as f:
                config = json.load(f)

            self.uri = config.get("neo4j_uri", self.uri)
            self.user = config.get("neo4j_user", self.user)
            self.password = config.get("neo4j_password", self.password)
            self.database = config.get("neo4j_database", self.database)

        except Exception as e:
            logger.error(f"加载Neo4j配置文件失败: {e}")

    def create_store(self) -> Neo4jGraphStore:
        """
        创建Neo4j图谱存储

        Returns:
            Neo4j图谱存储实例
        """
        return Neo4jGraphStore(
            uri=self.uri, user=self.user, password=self.password, database=self.database
        )
