"""
知识组织器
--------

提供知识的层次组织、分类和管理功能。
"""

import json
import logging
import os
import time
import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..embeddings import EmbeddingManager
from ..vector_store import VectorStore
from .knowledge_clusterer import ClusteringAlgorithm, ClusteringResult, KnowledgeClusterer


# 配置日志
logger = logging.getLogger(__name__)


class OrganizationType(StrEnum):
    """组织类型枚举"""

    FLAT = "flat"  # 扁平组织
    HIERARCHICAL = "hierarchical"  # 层次组织
    SEMANTIC = "semantic"  # 语义组织
    HYBRID = "hybrid"  # 混合组织


@dataclass
class Category:
    """知识类别"""

    id: str
    """类别ID"""

    name: str
    """类别名称"""

    description: str
    """类别描述"""

    parent_id: Optional[str] = None
    """父类别ID"""

    keywords: List[str] = field(default_factory=list)
    """关键词"""

    subcategories: List[str] = field(default_factory=list)
    """子类别ID列表"""

    items: List[str] = field(default_factory=list)
    """包含的知识条目ID列表"""

    metadata: Dict[str, Any] = field(default_factory=dict)
    """元数据"""

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "parent_id": self.parent_id,
            "keywords": self.keywords,
            "subcategories": self.subcategories,
            "items": self.items,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Category":
        """从字典创建类别"""
        return cls(
            id=data["id"],
            name=data["name"],
            description=data["description"],
            parent_id=data.get("parent_id"),
            keywords=data.get("keywords", []),
            subcategories=data.get("subcategories", []),
            items=data.get("items", []),
            metadata=data.get("metadata", {}),
        )


@dataclass
class OrganizationSchema:
    """知识组织模式"""

    id: str
    """模式ID"""

    type: OrganizationType
    """组织类型"""

    name: str
    """模式名称"""

    description: str
    """模式描述"""

    categories: Dict[str, Category]
    """所有类别"""

    root_categories: List[str]
    """根类别ID列表"""

    created_at: float = field(default_factory=time.time)
    """创建时间"""

    metadata: Dict[str, Any] = field(default_factory=dict)
    """元数据"""

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "id": self.id,
            "type": self.type.value,
            "name": self.name,
            "description": self.description,
            "categories": {cat_id: cat.to_dict() for cat_id, cat in self.categories.items()},
            "root_categories": self.root_categories,
            "created_at": self.created_at,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "OrganizationSchema":
        """从字典创建模式"""
        return cls(
            id=data["id"],
            type=OrganizationType(data["type"]),
            name=data["name"],
            description=data["description"],
            categories={
                cat_id: Category.from_dict(cat_data)
                for cat_id, cat_data in data.get("categories", {}).items()
            },
            root_categories=data.get("root_categories", []),
            created_at=data.get("created_at", time.time()),
            metadata=data.get("metadata", {}),
        )


class KnowledgeOrganizer:
    """知识组织器，用于组织和分类知识"""

    def __init__(
        self,
        vector_store: VectorStore,
        embedding_manager: EmbeddingManager,
        clusterer: Optional[KnowledgeClusterer] = None,
        storage_path: Optional[str] = None,
    ):
        """
        初始化知识组织器

        Args:
            vector_store: 向量存储
            embedding_manager: 嵌入管理器
            clusterer: 知识聚类器
            storage_path: 存储路径
        """
        self.vector_store = vector_store
        self.embedding_manager = embedding_manager
        self.storage_path = storage_path

        # 初始化聚类器（如果未提供）
        if clusterer is None:
            self.clusterer = KnowledgeClusterer(
                vector_store=vector_store,
                embedding_manager=embedding_manager,
                cache_dir=(
                    os.path.join(os.path.dirname(storage_path), "cluster_cache")
                    if storage_path
                    else None
                ),
            )
        else:
            self.clusterer = clusterer

        # 当前组织模式
        self.current_schema: Optional[OrganizationSchema] = None

        # 所有模式
        self.schemas: Dict[str, OrganizationSchema] = {}

        # 项目元数据缓存
        self.item_metadata_cache: Dict[str, Dict[str, Any]] = {}

        # 加载模式（如果存在）
        if storage_path:
            self._load_schemas()

    def _load_schemas(self) -> None:
        """加载已有的组织模式"""
        if not self.storage_path or not os.path.exists(self.storage_path):
            return

        try:
            with open(self.storage_path, encoding="utf-8") as f:
                data = json.load(f)

            # 加载所有模式
            schemas_data = data.get("schemas", {})
            for schema_id, schema_data in schemas_data.items():
                self.schemas[schema_id] = OrganizationSchema.from_dict(schema_data)

            # 设置当前模式
            current_schema_id = data.get("current_schema_id")
            if current_schema_id and current_schema_id in self.schemas:
                self.current_schema = self.schemas[current_schema_id]

            logger.info(f"已加载 {len(self.schemas)} 个组织模式")

        except Exception as e:
            logger.error(f"加载组织模式时出错: {e!s}")

    def _save_schemas(self) -> None:
        """保存组织模式"""
        if not self.storage_path:
            return

        try:
            # 创建目录（如果不存在）
            os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)

            # 准备数据
            data = {
                "schemas": {
                    schema_id: schema.to_dict() for schema_id, schema in self.schemas.items()
                },
                "current_schema_id": self.current_schema.id if self.current_schema else None,
                "last_updated": time.time(),
            }

            # 保存到文件
            with open(self.storage_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)

            logger.debug(f"已保存 {len(self.schemas)} 个组织模式")

        except Exception as e:
            logger.error(f"保存组织模式时出错: {e!s}")

    def create_schema(
        self,
        name: str,
        description: str,
        org_type: OrganizationType = OrganizationType.HIERARCHICAL,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> OrganizationSchema:
        """
        创建新的组织模式

        Args:
            name: 模式名称
            description: 模式描述
            org_type: 组织类型
            metadata: 元数据

        Returns:
            新的组织模式
        """
        # 创建模式
        schema = OrganizationSchema(
            id=str(uuid.uuid4()),
            type=org_type,
            name=name,
            description=description,
            categories={},
            root_categories=[],
            metadata=metadata or {},
        )

        # 保存到字典
        self.schemas[schema.id] = schema

        # 设置为当前模式
        self.current_schema = schema

        # 保存
        self._save_schemas()

        logger.info(f"创建了组织模式: {name} ({schema.id})")
        return schema

    def add_category(
        self,
        name: str,
        description: str,
        parent_id: Optional[str] = None,
        keywords: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        schema_id: Optional[str] = None,
    ) -> Category:
        """
        添加类别

        Args:
            name: 类别名称
            description: 类别描述
            parent_id: 父类别ID
            keywords: 关键词
            metadata: 元数据
            schema_id: 模式ID（如果为None，使用当前模式）

        Returns:
            添加的类别
        """
        # 获取模式
        schema = self._get_schema(schema_id)
        if not schema:
            raise ValueError("未找到指定的组织模式")

        # 验证父类别ID
        if parent_id and parent_id not in schema.categories:
            raise ValueError(f"父类别ID不存在: {parent_id}")

        # 创建类别
        category = Category(
            id=str(uuid.uuid4()),
            name=name,
            description=description,
            parent_id=parent_id,
            keywords=keywords or [],
            metadata=metadata or {},
        )

        # 添加到模式
        schema.categories[category.id] = category

        # 更新父类别的子类别列表
        if parent_id:
            parent = schema.categories[parent_id]
            parent.subcategories.append(category.id)
        else:
            # 根类别
            schema.root_categories.append(category.id)

        # 保存
        self._save_schemas()

        logger.info(f"添加了类别: {name} ({category.id})")
        return category

    def add_item_to_category(
        self, item_id: str, category_id: str, schema_id: Optional[str] = None
    ) -> bool:
        """
        将知识条目添加到类别

        Args:
            item_id: 知识条目ID
            category_id: 类别ID
            schema_id: 模式ID（如果为None，使用当前模式）

        Returns:
            是否成功添加
        """
        # 获取模式
        schema = self._get_schema(schema_id)
        if not schema:
            raise ValueError("未找到指定的组织模式")

        # 验证类别ID
        if category_id not in schema.categories:
            raise ValueError(f"类别ID不存在: {category_id}")

        # 获取类别
        category = schema.categories[category_id]

        # 添加条目
        if item_id not in category.items:
            category.items.append(item_id)

            # 保存
            self._save_schemas()

            logger.debug(f"将条目 {item_id} 添加到类别 {category.name} ({category_id})")
            return True
        return False

    def remove_item_from_category(
        self, item_id: str, category_id: str, schema_id: Optional[str] = None
    ) -> bool:
        """
        从类别中移除知识条目

        Args:
            item_id: 知识条目ID
            category_id: 类别ID
            schema_id: 模式ID（如果为None，使用当前模式）

        Returns:
            是否成功移除
        """
        # 获取模式
        schema = self._get_schema(schema_id)
        if not schema:
            raise ValueError("未找到指定的组织模式")

        # 验证类别ID
        if category_id not in schema.categories:
            raise ValueError(f"类别ID不存在: {category_id}")

        # 获取类别
        category = schema.categories[category_id]

        # 移除条目
        if item_id in category.items:
            category.items.remove(item_id)

            # 保存
            self._save_schemas()

            logger.debug(f"从类别 {category.name} ({category_id}) 移除条目 {item_id}")
            return True
        return False

    def organize_items(
        self,
        item_ids: List[str],
        schema_id: Optional[str] = None,
        org_type: Optional[OrganizationType] = None,
        n_categories: Optional[int] = None,
        fetch_metadata: bool = True,
    ) -> Optional[OrganizationSchema]:
        """
        组织知识条目

        Args:
            item_ids: 要组织的知识条目ID列表
            schema_id: 要使用的模式ID（如果为None，创建新模式）
            org_type: 组织类型（如果schema_id为None）
            n_categories: 类别数量
            fetch_metadata: 是否获取条目元数据

        Returns:
            组织模式
        """
        # 如果没有条目，返回None
        if not item_ids:
            return None

        # 获取或创建模式
        schema = None
        if schema_id:
            schema = self.schemas.get(schema_id)
            if not schema:
                logger.warning(f"未找到指定的组织模式: {schema_id}，将创建新模式")

        if not schema:
            # 创建新模式
            schema = self.create_schema(
                name=f"组织模式 {time.strftime('%Y-%m-%d %H:%M:%S')}",
                description="自动生成的组织模式",
                org_type=org_type or OrganizationType.HIERARCHICAL,
            )

        # 获取条目元数据
        items_metadata = {}
        if fetch_metadata:
            items_metadata = self._fetch_items_metadata(item_ids)

        # 根据组织类型选择组织方法
        if schema.type == OrganizationType.FLAT:
            self._organize_flat(schema, item_ids, items_metadata)
        elif schema.type == OrganizationType.HIERARCHICAL:
            self._organize_hierarchical(schema, item_ids, items_metadata, n_categories)
        elif schema.type == OrganizationType.SEMANTIC:
            self._organize_semantic(schema, item_ids, items_metadata, n_categories)
        elif schema.type == OrganizationType.HYBRID:
            self._organize_hybrid(schema, item_ids, items_metadata, n_categories)

        # 保存
        self._save_schemas()

        # 设置为当前模式
        self.current_schema = schema

        return schema

    def _organize_flat(
        self,
        schema: OrganizationSchema,
        item_ids: List[str],
        items_metadata: Dict[str, Dict[str, Any]],
    ) -> None:
        """
        扁平组织（按来源或类型分类）

        Args:
            schema: 组织模式
            item_ids: 知识条目ID列表
            items_metadata: 条目元数据
        """
        # 按来源分组
        by_source = defaultdict(list)
        by_category = defaultdict(list)

        for item_id in item_ids:
            # 获取元数据
            metadata = items_metadata.get(item_id, {})

            # 获取来源和类别
            source = metadata.get("source", "未知来源")
            category = metadata.get("category", "未知类别")

            # 添加到组
            by_source[source].append(item_id)
            by_category[category].append(item_id)

        # 清空现有类别
        schema.categories = {}
        schema.root_categories = []

        # 创建来源类别
        source_parent_id = self._add_category_to_schema(
            schema, "按来源", "按来源分类的知识", parent_id=None
        )

        for source, ids in by_source.items():
            # 创建来源子类别
            source_cat_id = self._add_category_to_schema(
                schema,
                f"来源: {source}",
                f"来自 {source} 的知识",
                parent_id=source_parent_id,
                keywords=[source],
            )

            # 添加条目
            self._add_items_to_category(schema, source_cat_id, ids)

        # 创建类别类别
        category_parent_id = self._add_category_to_schema(
            schema, "按类别", "按类别分类的知识", parent_id=None
        )

        for category, ids in by_category.items():
            # 创建类别子类别
            cat_id = self._add_category_to_schema(
                schema,
                f"类别: {category}",
                f"{category} 类别的知识",
                parent_id=category_parent_id,
                keywords=[category],
            )

            # 添加条目
            self._add_items_to_category(schema, cat_id, ids)

    def _organize_hierarchical(
        self,
        schema: OrganizationSchema,
        item_ids: List[str],
        items_metadata: Dict[str, Dict[str, Any]],
        n_categories: Optional[int] = None,
    ) -> None:
        """
        层次组织

        Args:
            schema: 组织模式
            item_ids: 知识条目ID列表
            items_metadata: 条目元数据
            n_categories: 顶级类别数量
        """
        # 清空现有类别
        schema.categories = {}
        schema.root_categories = []

        # 获取文本内容
        item_texts = {}
        for item_id in item_ids:
            metadata = items_metadata.get(item_id, {})
            text = metadata.get("content", "")
            item_texts[item_id] = text

        # 转换为列表格式（用于聚类器）
        items_list = []
        for item_id, metadata in items_metadata.items():
            items_list.append(
                {
                    "id": item_id,
                    "content": metadata.get("content", ""),
                    "embedding": metadata.get("embedding"),
                }
            )

        # 第一级聚类
        top_level_clusters = self.clusterer.cluster_items(
            items=items_list, algorithm=ClusteringAlgorithm.KMEANS, n_clusters=n_categories
        )

        # 创建顶级类别
        for cluster_id, metadata in top_level_clusters.cluster_metadata.items():
            # 创建顶级类别
            top_cat_id = self._add_category_to_schema(
                schema,
                metadata["name"],
                metadata["description"],
                parent_id=None,
                keywords=metadata.get("keywords", [])[:5],
            )

            # 获取簇中的条目
            cluster_items = top_level_clusters.clusters[cluster_id]
            cluster_item_ids = [items_list[idx]["id"] for idx in cluster_items]

            # 如果簇太小，直接添加条目
            if len(cluster_item_ids) <= 5:
                self._add_items_to_category(schema, top_cat_id, cluster_item_ids)
                continue

            # 第二级聚类
            sub_items = [items_list[idx] for idx in cluster_items]
            sub_clusters = self.clusterer.cluster_items(
                items=sub_items,
                algorithm=ClusteringAlgorithm.KMEANS,
                n_clusters=min(5, len(sub_items) // 3 + 1),
            )

            # 创建子类别
            for sub_cluster_id, sub_metadata in sub_clusters.cluster_metadata.items():
                # 创建子类别
                sub_cat_id = self._add_category_to_schema(
                    schema,
                    sub_metadata["name"],
                    sub_metadata["description"],
                    parent_id=top_cat_id,
                    keywords=sub_metadata.get("keywords", [])[:5],
                )

                # 获取簇中的条目
                sub_cluster_items = sub_clusters.clusters[sub_cluster_id]
                sub_item_ids = [sub_items[idx]["id"] for idx in sub_cluster_items]

                # 添加条目
                self._add_items_to_category(schema, sub_cat_id, sub_item_ids)

    def _organize_semantic(
        self,
        schema: OrganizationSchema,
        item_ids: List[str],
        items_metadata: Dict[str, Dict[str, Any]],
        n_categories: Optional[int] = None,
    ) -> None:
        """
        语义组织

        Args:
            schema: 组织模式
            item_ids: 知识条目ID列表
            items_metadata: 条目元数据
            n_categories: 顶级类别数量
        """
        # 清空现有类别
        schema.categories = {}
        schema.root_categories = []

        # 转换为列表格式（用于聚类器）
        items_list = []
        for item_id, metadata in items_metadata.items():
            items_list.append(
                {
                    "id": item_id,
                    "content": metadata.get("content", ""),
                    "embedding": metadata.get("embedding"),
                }
            )

        # 使用语义聚类
        semantic_clusters = self.clusterer.cluster_items(
            items=items_list, algorithm=ClusteringAlgorithm.SEMANTIC, n_clusters=n_categories
        )

        # 创建顶级类别
        for cluster_id, metadata in semantic_clusters.cluster_metadata.items():
            # 创建类别
            cat_id = self._add_category_to_schema(
                schema,
                metadata["name"],
                metadata["description"],
                parent_id=None,
                keywords=metadata.get("keywords", [])[:5],
            )

            # 获取簇中的条目
            cluster_items = semantic_clusters.clusters[cluster_id]
            cluster_item_ids = [items_list[idx]["id"] for idx in cluster_items]

            # 添加条目
            self._add_items_to_category(schema, cat_id, cluster_item_ids)

    def _organize_hybrid(
        self,
        schema: OrganizationSchema,
        item_ids: List[str],
        items_metadata: Dict[str, Dict[str, Any]],
        n_categories: Optional[int] = None,
    ) -> None:
        """
        混合组织（结合多种方法）

        Args:
            schema: 组织模式
            item_ids: 知识条目ID列表
            items_metadata: 条目元数据
            n_categories: 顶级类别数量
        """
        # 清空现有类别
        schema.categories = {}
        schema.root_categories = []

        # 创建按类型类别
        type_parent_id = self._add_category_to_schema(
            schema, "按类型", "按类型分类的知识", parent_id=None
        )

        # 按类型分组
        by_category = defaultdict(list)

        for item_id in item_ids:
            # 获取元数据
            metadata = items_metadata.get(item_id, {})

            # 获取类别
            category = metadata.get("category", "未知类别")

            # 添加到组
            by_category[category].append(item_id)

        # 创建类型子类别
        for category, ids in by_category.items():
            cat_id = self._add_category_to_schema(
                schema,
                f"类型: {category}",
                f"{category} 类型的知识",
                parent_id=type_parent_id,
                keywords=[category],
            )

            # 添加条目
            self._add_items_to_category(schema, cat_id, ids)

        # 创建按主题类别
        topic_parent_id = self._add_category_to_schema(
            schema, "按主题", "按主题分类的知识", parent_id=None
        )

        # 转换为列表格式（用于聚类器）
        items_list = []
        for item_id, metadata in items_metadata.items():
            items_list.append(
                {
                    "id": item_id,
                    "content": metadata.get("content", ""),
                    "embedding": metadata.get("embedding"),
                }
            )

        # 主题聚类
        topic_clusters = self.clusterer.cluster_items(
            items=items_list, algorithm=ClusteringAlgorithm.TOPIC, n_clusters=n_categories
        )

        # 创建主题子类别
        for cluster_id, metadata in topic_clusters.cluster_metadata.items():
            # 创建类别
            topic_cat_id = self._add_category_to_schema(
                schema,
                metadata["name"],
                metadata["description"],
                parent_id=topic_parent_id,
                keywords=metadata.get("keywords", [])[:5],
            )

            # 获取簇中的条目
            cluster_items = topic_clusters.clusters[cluster_id]
            cluster_item_ids = [items_list[idx]["id"] for idx in cluster_items]

            # 添加条目
            self._add_items_to_category(schema, topic_cat_id, cluster_item_ids)

        # 创建按标签类别
        tag_parent_id = self._add_category_to_schema(
            schema, "按标签", "按标签分类的知识", parent_id=None
        )

        # 收集所有标签
        all_tags = {}
        for item_id in item_ids:
            # 获取元数据
            metadata = items_metadata.get(item_id, {})

            # 获取标签
            tags = metadata.get("tags", [])

            # 添加到标签字典
            for tag in tags:
                if tag not in all_tags:
                    all_tags[tag] = []
                all_tags[tag].append(item_id)

        # 创建标签子类别（只使用频率较高的标签）
        tag_counts = {tag: len(ids) for tag, ids in all_tags.items()}
        sorted_tags = sorted(tag_counts.items(), key=lambda x: x[1], reverse=True)

        for tag, count in sorted_tags[:10]:  # 最多10个标签
            if count < 2:  # 至少2个条目
                continue

            tag_cat_id = self._add_category_to_schema(
                schema,
                f"标签: {tag}",
                f"标记为 {tag} 的知识",
                parent_id=tag_parent_id,
                keywords=[tag],
            )

            # 添加条目
            self._add_items_to_category(schema, tag_cat_id, all_tags[tag])

    def _add_category_to_schema(
        self,
        schema: OrganizationSchema,
        name: str,
        description: str,
        parent_id: Optional[str] = None,
        keywords: Optional[List[str]] = None,
    ) -> str:
        """
        向模式添加类别

        Args:
            schema: 组织模式
            name: 类别名称
            description: 类别描述
            parent_id: 父类别ID
            keywords: 关键词

        Returns:
            类别ID
        """
        # 创建类别
        category = Category(
            id=str(uuid.uuid4()),
            name=name,
            description=description,
            parent_id=parent_id,
            keywords=keywords or [],
        )

        # 添加到模式
        schema.categories[category.id] = category

        # 更新父类别的子类别列表
        if parent_id:
            parent = schema.categories[parent_id]
            parent.subcategories.append(category.id)
        else:
            # 根类别
            schema.root_categories.append(category.id)

        return category.id

    def _add_items_to_category(
        self, schema: OrganizationSchema, category_id: str, item_ids: List[str]
    ) -> None:
        """
        向类别添加条目

        Args:
            schema: 组织模式
            category_id: 类别ID
            item_ids: 条目ID列表
        """
        # 验证类别ID
        if category_id not in schema.categories:
            logger.warning(f"类别ID不存在: {category_id}")
            return

        # 获取类别
        category = schema.categories[category_id]

        # 添加条目
        for item_id in item_ids:
            if item_id not in category.items:
                category.items.append(item_id)

    def _fetch_items_metadata(self, item_ids: List[str]) -> Dict[str, Dict[str, Any]]:
        """
        获取条目元数据

        Args:
            item_ids: 条目ID列表

        Returns:
            元数据字典
        """
        # 检查缓存
        cached_items = {
            item_id: self.item_metadata_cache[item_id]
            for item_id in item_ids
            if item_id in self.item_metadata_cache
        }

        # 找出需要获取的条目
        missing_ids = [item_id for item_id in item_ids if item_id not in self.item_metadata_cache]

        if not missing_ids:
            return cached_items

        # 获取条目
        fetched_items = {}

        # 分批获取（避免请求过大）
        batch_size = 100
        for i in range(0, len(missing_ids), batch_size):
            batch_ids = missing_ids[i : i + batch_size]

            for item_id in batch_ids:
                # 从向量存储获取条目
                item = self.vector_store.get(item_id)
                if item:
                    fetched_items[item_id] = item
                    self.item_metadata_cache[item_id] = item

        # 合并结果
        result = {**cached_items, **fetched_items}

        # 如果缓存太大，清理一些旧条目
        if len(self.item_metadata_cache) > 10000:
            # 只保留最近查询的条目
            keep_ids = set(item_ids)
            self.item_metadata_cache = {
                item_id: metadata
                for item_id, metadata in self.item_metadata_cache.items()
                if item_id in keep_ids
            }

        return result

    def _get_schema(self, schema_id: Optional[str] = None) -> Optional[OrganizationSchema]:
        """
        获取组织模式

        Args:
            schema_id: 模式ID（如果为None，使用当前模式）

        Returns:
            组织模式或None
        """
        if schema_id:
            return self.schemas.get(schema_id)
        if self.current_schema:
            return self.current_schema
        return None

    def get_schema_by_id(self, schema_id: str) -> Optional[OrganizationSchema]:
        """
        通过ID获取组织模式

        Args:
            schema_id: 模式ID

        Returns:
            组织模式或None
        """
        return self.schemas.get(schema_id)

    def get_all_schemas(self) -> List[Dict[str, Any]]:
        """
        获取所有组织模式摘要

        Returns:
            模式摘要列表
        """
        return [
            {
                "id": schema.id,
                "name": schema.name,
                "description": schema.description,
                "type": schema.type.value,
                "created_at": schema.created_at,
                "category_count": len(schema.categories),
                "is_current": schema.id
                == (self.current_schema.id if self.current_schema else None),
            }
            for schema in self.schemas.values()
        ]

    def delete_schema(self, schema_id: str) -> bool:
        """
        删除组织模式

        Args:
            schema_id: 模式ID

        Returns:
            是否成功删除
        """
        if schema_id not in self.schemas:
            return False

        # 删除模式
        del self.schemas[schema_id]

        # 如果删除的是当前模式，重置当前模式
        if self.current_schema and self.current_schema.id == schema_id:
            self.current_schema = next(iter(self.schemas.values())) if self.schemas else None

        # 保存
        self._save_schemas()

        logger.info(f"删除了组织模式: {schema_id}")
        return True

    def set_current_schema(self, schema_id: str) -> bool:
        """
        设置当前组织模式

        Args:
            schema_id: 模式ID

        Returns:
            是否成功设置
        """
        if schema_id not in self.schemas:
            return False

        # 设置当前模式
        self.current_schema = self.schemas[schema_id]

        # 保存
        self._save_schemas()

        logger.info(f"设置当前组织模式: {schema_id}")
        return True

    def get_category_items(
        self, category_id: str, schema_id: Optional[str] = None, include_subcategories: bool = False
    ) -> List[str]:
        """
        获取类别中的知识条目

        Args:
            category_id: 类别ID
            schema_id: 模式ID（如果为None，使用当前模式）
            include_subcategories: 是否包含子类别的条目

        Returns:
            条目ID列表
        """
        # 获取模式
        schema = self._get_schema(schema_id)
        if not schema:
            return []

        # 验证类别ID
        if category_id not in schema.categories:
            return []

        # 获取类别
        category = schema.categories[category_id]
        items = category.items.copy()

        # 包含子类别的条目
        if include_subcategories:
            for subcategory_id in category.subcategories:
                subcategory_items = self.get_category_items(
                    subcategory_id, schema_id, include_subcategories=True
                )
                items.extend(subcategory_items)

        return items

    def get_category_hierarchy(self, schema_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        获取类别层次结构

        Args:
            schema_id: 模式ID（如果为None，使用当前模式）

        Returns:
            类别层次结构
        """
        # 获取模式
        schema = self._get_schema(schema_id)
        if not schema:
            return []

        # 构建层次结构
        def build_category_tree(category_id: str) -> Dict[str, Any]:
            category = schema.categories[category_id]

            # 构建子树
            subcategories = []
            for subcategory_id in category.subcategories:
                subcategories.append(build_category_tree(subcategory_id))

            return {
                "id": category.id,
                "name": category.name,
                "description": category.description,
                "keywords": category.keywords,
                "item_count": len(category.items),
                "subcategories": subcategories,
            }

        # 构建根类别的树
        result = []
        for root_id in schema.root_categories:
            result.append(build_category_tree(root_id))

        return result

    def search_categories(
        self, query: str, schema_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        搜索类别

        Args:
            query: 搜索查询
            schema_id: 模式ID（如果为None，使用当前模式）

        Returns:
            匹配的类别列表
        """
        # 获取模式
        schema = self._get_schema(schema_id)
        if not schema:
            return []

        # 搜索类别
        matches = []
        query_lower = query.lower()

        for category_id, category in schema.categories.items():
            score = 0

            # 检查名称
            if query_lower in category.name.lower():
                score += 3

            # 检查描述
            if query_lower in category.description.lower():
                score += 2

            # 检查关键词
            for keyword in category.keywords:
                if query_lower in keyword.lower():
                    score += 1

            # 添加匹配项
            if score > 0:
                matches.append(
                    {
                        "id": category.id,
                        "name": category.name,
                        "description": category.description,
                        "score": score,
                        "item_count": len(category.items),
                        "subcategory_count": len(category.subcategories),
                    }
                )

        # 按分数排序
        matches.sort(key=lambda x: x["score"], reverse=True)

        return matches
