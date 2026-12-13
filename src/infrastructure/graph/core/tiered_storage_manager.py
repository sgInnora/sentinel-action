import json
import logging
import os
import time
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np
import redis
from neo4j import GraphDatabase

from .entity_model import EntityModel, EntityType
from .neo4j_connection_pool import Neo4jConnectionPool
from .relation_model import RelationModel, RelationType
from .vector_storage import VectorStorageManager as VectorStorage


logger = logging.getLogger(__name__)


class StorageTier(Enum):
    HOT = "hot"
    WARM = "warm"
    COLD = "cold"


class TieredStorageManager:
    """
    Manages tiered storage for knowledge graph data with hot, warm, and cold tiers.

    - Hot tier: In-memory storage for frequently accessed data
    - Warm tier: Redis storage for moderately accessed data
    - Cold tier: Neo4j database for less frequently accessed data

    Implements policies for data promotion/demotion between tiers based on
    access patterns, entity types, and configurable rules.
    """

    def __init__(self, config_path: str = None) -> None:
        """
        Initialize the tiered storage manager with configuration.

        Args:
            config_path: Path to the tiered storage configuration file
        """
        self.config = self._load_config(config_path)
        self._initialize_storage_tiers()
        self._initialize_metrics()

    def _load_config(self, config_path: str = None) -> Dict[str, Any]:
        """Load configuration from file or use default settings."""
        if not config_path:
            config_path = os.path.join(
                os.path.dirname(os.path.dirname(__file__)), "config", "tiered_storage.json"
            )

        try:
            with open(config_path, encoding="utf-8") as f:
                config = json.load(f)
                logger.info(f"Loaded tiered storage configuration from {config_path}")
                return config
        except Exception as e:
            logger.error(f"Failed to load config from {config_path}: {e!s}")
            logger.warning("Using default tiered storage configuration")
            return self._default_config()

    def _default_config(self) -> Dict[str, Any]:
        """Return default configuration for tiered storage."""
        return {
            "tiers": {
                "hot": {
                    "type": "memory",
                    "max_size_mb": 512,
                    "ttl_seconds": 3600,
                    "eviction_policy": "lru",
                },
                "warm": {
                    "type": "redis",
                    "connection": {"host": "localhost", "port": 6379, "db": 0},
                    "ttl_seconds": 86400,
                    "max_size_mb": 2048,
                },
                "cold": {
                    "type": "neo4j",
                    "connection": {
                        "uri": "bolt://localhost:7687",
                        "user": "neo4j",
                        "password": "password",
                    },
                },
            },
            "entity_type_mapping": {
                "BINARY": "hot",
                "VULNERABILITY": "hot",
                "FUNCTION": "warm",
                "SYMBOL": "warm",
                "FILE": "warm",
                "CODE_SNIPPET": "cold",
                "REPORT": "cold",
                "DEFAULT": "cold",
            },
            "promotion_policy": {"access_count_threshold": 5, "time_window_seconds": 3600},
            "demotion_policy": {"idle_time_seconds": 7200, "check_interval_seconds": 600},
            "vector_storage": {
                "enabled": True,
                "dimension": 1536,
                "similarity_threshold": 0.85,
                "index_batch_size": 100,
            },
        }

    def _initialize_storage_tiers(self) -> None:
        """Initialize all storage tiers based on configuration."""
        self.hot_storage = {}  # In-memory storage

        # Initialize Redis connection for warm tier
        redis_config = self.config["tiers"]["warm"]["connection"]
        self.redis_client = redis.Redis(
            host=redis_config["host"],
            port=redis_config["port"],
            db=redis_config["db"],
            decode_responses=True,
        )

        # Initialize Neo4j connection for cold tier
        neo4j_config = self.config["tiers"]["cold"]["connection"]
        self.neo4j_pool = Neo4jConnectionPool(
            uri=neo4j_config["uri"], user=neo4j_config["user"], password=neo4j_config["password"]
        )

        # Initialize vector storage if enabled
        vector_config = self.config.get("vector_storage", {})
        if vector_config.get("enabled", False):
            self.vector_storage = VectorStorage(
                dimension=vector_config.get("dimension", 1536),
                similarity_threshold=vector_config.get("similarity_threshold", 0.85),
            )
        else:
            self.vector_storage = None

        logger.info("Initialized all storage tiers")

    def _initialize_metrics(self) -> None:
        """Initialize metrics for monitoring tier performance."""
        self.metrics = {
            "hot": {"hits": 0, "misses": 0, "promotions": 0, "demotions": 0, "size_bytes": 0},
            "warm": {"hits": 0, "misses": 0, "promotions": 0, "demotions": 0, "size_bytes": 0},
            "cold": {"hits": 0, "misses": 0, "promotions": 0, "size_bytes": 0},
            "access_history": {},  # Track entity access history for promotion decisions
        }

    def get_preferred_tier(self, entity_type: EntityType) -> StorageTier:
        """
        Determine the preferred storage tier for a given entity type.

        Args:
            entity_type: The type of entity to store

        Returns:
            The preferred storage tier
        """
        mapping = self.config["entity_type_mapping"]
        tier_name = mapping.get(entity_type.name, mapping["DEFAULT"])
        return StorageTier(tier_name)

    def store_entity(self, entity: EntityModel) -> bool:
        """
        Store an entity model in the appropriate tier.

        Args:
            entity: The entity model to store

        Returns:
            True if stored successfully, False otherwise
        """
        tier = self.get_preferred_tier(entity.entity_type)
        entity_id = entity.entity_id

        # Track access time for promotion/demotion policies
        self._record_access(entity_id)

        # Store vector embedding if available
        if self.vector_storage and entity.embedding is not None:
            self.vector_storage.add_item(
                id=entity_id,
                vector=entity.embedding,
                metadata={"entity_type": entity.entity_type.name, "tier": tier.value},
            )

        # Store in appropriate tier
        if tier == StorageTier.HOT:
            self.hot_storage[entity_id] = {"data": entity.to_dict(), "last_access": time.time()}
            self.metrics["hot"]["size_bytes"] += self._estimate_size(entity)
            return True

        if tier == StorageTier.WARM:
            try:
                self.redis_client.hset(
                    f"entity:{entity_id}",
                    mapping={"data": json.dumps(entity.to_dict()), "last_access": time.time()},
                )

                # Set TTL if configured
                ttl = self.config["tiers"]["warm"].get("ttl_seconds")
                if ttl:
                    self.redis_client.expire(f"entity:{entity_id}", ttl)

                return True
            except Exception as e:
                logger.error(f"Failed to store entity {entity_id} in warm tier: {e!s}")
                # Fallback to cold tier
                logger.info(f"Falling back to cold tier for entity {entity_id}")
                return self._store_in_cold_tier(entity)

        else:  # COLD tier
            return self._store_in_cold_tier(entity)

    def _store_in_cold_tier(self, entity: EntityModel) -> bool:
        """Store an entity in the cold tier (Neo4j)."""
        try:
            # Prepare for Neo4j
            props = entity.to_dict()
            props["last_access"] = time.time()

            # Convert embedding to string if present (Neo4j doesn't store arrays well)
            if props.get("embedding") is not None:
                props["embedding"] = json.dumps(props["embedding"].tolist())

            # Create query
            query = "MERGE (e:Entity {entity_id: $entity_id}) SET e = $props RETURN e"

            # Execute query
            with self.neo4j_pool.get_session() as session:
                session.run(query, entity_id=entity.entity_id, props=props)

            return True
        except Exception as e:
            logger.error(f"Failed to store entity {entity.entity_id} in cold tier: {e!s}")
            return False

    def store_relation(self, relation: RelationModel) -> bool:
        """
        Store a relation model in the Neo4j database.

        Args:
            relation: The relation model to store

        Returns:
            True if stored successfully, False otherwise
        """
        try:
            props = relation.to_dict()
            props["last_access"] = time.time()

            query = (
                "MATCH (source:Entity {entity_id: $source_id}) "
                "MATCH (target:Entity {entity_id: $target_id}) "
                "MERGE (source)-[r:RELATES {relation_id: $relation_id}]->(target) "
                "SET r = $props "
                "RETURN r"
            )

            with self.neo4j_pool.get_session() as session:
                session.run(
                    query,
                    source_id=relation.source_id,
                    target_id=relation.target_id,
                    relation_id=relation.relation_id,
                    props=props,
                )

            return True
        except Exception as e:
            logger.error(f"Failed to store relation {relation.relation_id}: {e!s}")
            return False

    def get_entity(self, entity_id: str) -> Optional[EntityModel]:
        """
        Retrieve an entity from the tiered storage system.

        Checks tiers in order: hot -> warm -> cold, and handles promotion
        based on access patterns.

        Args:
            entity_id: The ID of the entity to retrieve

        Returns:
            The entity model if found, None otherwise
        """
        # Track access time for promotion/demotion policies
        self._record_access(entity_id)

        # Check hot tier
        if entity_id in self.hot_storage:
            entity_data = self.hot_storage[entity_id]["data"]
            self.hot_storage[entity_id]["last_access"] = time.time()
            self.metrics["hot"]["hits"] += 1
            return EntityModel.from_dict(entity_data)

        self.metrics["hot"]["misses"] += 1

        # Check warm tier
        try:
            entity_data_json = self.redis_client.hget(f"entity:{entity_id}", "data")
            if entity_data_json:
                entity_data = json.loads(entity_data_json)
                self.redis_client.hset(f"entity:{entity_id}", "last_access", time.time())
                self.metrics["warm"]["hits"] += 1

                # Consider promotion to hot tier
                self._consider_promotion(entity_id, StorageTier.WARM)

                return EntityModel.from_dict(entity_data)
        except Exception as e:
            logger.error(f"Error checking warm tier for entity {entity_id}: {e!s}")

        self.metrics["warm"]["misses"] += 1

        # Check cold tier
        try:
            query = (
                "MATCH (e:Entity {entity_id: $entity_id}) SET e.last_access = $timestamp RETURN e"
            )

            with self.neo4j_pool.get_session() as session:
                result = session.run(query, entity_id=entity_id, timestamp=time.time())

                record = result.single()
                if record:
                    entity_data = dict(record["e"])

                    # Handle embedding
                    if "embedding" in entity_data and isinstance(entity_data["embedding"], str):
                        try:
                            entity_data["embedding"] = np.array(
                                json.loads(entity_data["embedding"])
                            )
                        except Exception:
                            entity_data["embedding"] = None

                    self.metrics["cold"]["hits"] += 1

                    # Consider promotion to warm tier
                    self._consider_promotion(entity_id, StorageTier.COLD)

                    return EntityModel.from_dict(entity_data)
        except Exception as e:
            logger.error(f"Error checking cold tier for entity {entity_id}: {e!s}")

        self.metrics["cold"]["misses"] += 1
        return None

    def find_similar_entities(
        self, embedding: np.ndarray, limit: int = 10
    ) -> List[Tuple[str, float]]:
        """
        Find entities with similar embeddings using vector search.

        Args:
            embedding: The vector embedding to search for
            limit: Maximum number of results to return

        Returns:
            List of (entity_id, similarity_score) tuples
        """
        if not self.vector_storage:
            logger.warning("Vector storage not enabled, cannot perform similarity search")
            return []

        try:
            results = self.vector_storage.search(query_vector=embedding, limit=limit)

            # Access entities to potentially trigger promotions
            for entity_id, _ in results:
                self._record_access(entity_id)

            return results
        except Exception as e:
            logger.error(f"Error during vector similarity search: {e!s}")
            return []

    def get_entity_relations(
        self, entity_id: str, relation_types: List[RelationType] = None
    ) -> List[RelationModel]:
        """
        Get all relations for a specific entity.

        Args:
            entity_id: The ID of the entity
            relation_types: Optional list of relation types to filter by

        Returns:
            List of relation models
        """
        try:
            if relation_types:
                type_names = [rt.name for rt in relation_types]
                type_filter = "AND r.relation_type IN $type_names"
            else:
                type_filter = ""
                type_names = []

            query = (
                f"MATCH (e:Entity {{entity_id: $entity_id}})-[r:RELATES]->(target:Entity) "
                f"WHERE r.relation_id IS NOT NULL {type_filter} "
                f"RETURN r, target.entity_id AS target_id"
            )

            relations = []
            with self.neo4j_pool.get_session() as session:
                result = session.run(query, entity_id=entity_id, type_names=type_names)

                for record in result:
                    rel_data = dict(record["r"])
                    rel_data["target_id"] = record["target_id"]
                    rel_data["source_id"] = entity_id
                    relations.append(RelationModel.from_dict(rel_data))

            return relations
        except Exception as e:
            logger.error(f"Error getting relations for entity {entity_id}: {e!s}")
            return []

    def _record_access(self, entity_id: str) -> None:
        """Record entity access for promotion/demotion decisions."""
        current_time = time.time()

        if entity_id not in self.metrics["access_history"]:
            self.metrics["access_history"][entity_id] = {
                "count": 0,
                "first_access": current_time,
                "last_access": current_time,
                "accesses": [],
            }

        history = self.metrics["access_history"][entity_id]
        history["count"] += 1
        history["last_access"] = current_time

        # Keep track of recent accesses for time window calculations
        time_window = self.config["promotion_policy"]["time_window_seconds"]
        cutoff_time = current_time - time_window

        # Add current access
        history["accesses"].append(current_time)

        # Remove old accesses outside the time window
        history["accesses"] = [t for t in history["accesses"] if t >= cutoff_time]

    def _consider_promotion(self, entity_id: str, current_tier: StorageTier) -> None:
        """
        Consider promoting an entity to a higher tier based on access patterns.

        Args:
            entity_id: The ID of the entity to potentially promote
            current_tier: The current storage tier of the entity
        """
        if entity_id not in self.metrics["access_history"]:
            return

        history = self.metrics["access_history"][entity_id]

        # Check if access count exceeds threshold within time window
        threshold = self.config["promotion_policy"]["access_count_threshold"]

        if len(history["accesses"]) >= threshold:
            if current_tier == StorageTier.COLD:
                # Promote from cold to warm
                entity = self.get_entity(entity_id)
                if entity:
                    try:
                        self.redis_client.hset(
                            f"entity:{entity_id}",
                            mapping={
                                "data": json.dumps(entity.to_dict()),
                                "last_access": time.time(),
                            },
                        )

                        # Set TTL if configured
                        ttl = self.config["tiers"]["warm"].get("ttl_seconds")
                        if ttl:
                            self.redis_client.expire(f"entity:{entity_id}", ttl)

                        self.metrics["warm"]["promotions"] += 1
                        logger.info(f"Promoted entity {entity_id} from cold to warm tier")
                    except Exception as e:
                        logger.error(f"Failed to promote entity {entity_id} to warm tier: {e!s}")

            elif current_tier == StorageTier.WARM:
                # Promote from warm to hot
                try:
                    entity_data_json = self.redis_client.hget(f"entity:{entity_id}", "data")
                    if entity_data_json:
                        entity_data = json.loads(entity_data_json)
                        self.hot_storage[entity_id] = {
                            "data": entity_data,
                            "last_access": time.time(),
                        }
                        self.metrics["hot"]["promotions"] += 1
                        logger.info(f"Promoted entity {entity_id} from warm to hot tier")

                        # Check if hot tier is too big and needs eviction
                        self._check_hot_tier_size()
                except Exception as e:
                    logger.error(f"Failed to promote entity {entity_id} to hot tier: {e!s}")

    def _check_hot_tier_size(self) -> None:
        """Check if hot tier size exceeds maximum and evict if necessary."""
        max_size_mb = self.config["tiers"]["hot"]["max_size_mb"]
        max_size_bytes = max_size_mb * 1024 * 1024

        if self.metrics["hot"]["size_bytes"] > max_size_bytes:
            self._evict_from_hot_tier()

    def _evict_from_hot_tier(self) -> None:
        """Evict least recently used entities from hot tier."""
        eviction_policy = self.config["tiers"]["hot"]["eviction_policy"]

        if eviction_policy == "lru":
            # Find least recently accessed entities
            candidates = sorted(
                [(k, v["last_access"]) for k, v in self.hot_storage.items()], key=lambda x: x[1]
            )

            # Evict 20% of entities
            evict_count = max(1, len(candidates) // 5)
            for i in range(evict_count):
                if i < len(candidates):
                    entity_id = candidates[i][0]

                    # Demote to warm tier before removing from hot
                    try:
                        entity_data = self.hot_storage[entity_id]["data"]
                        self.redis_client.hset(
                            f"entity:{entity_id}",
                            mapping={"data": json.dumps(entity_data), "last_access": time.time()},
                        )

                        # Set TTL if configured
                        ttl = self.config["tiers"]["warm"].get("ttl_seconds")
                        if ttl:
                            self.redis_client.expire(f"entity:{entity_id}", ttl)

                        # Remove from hot tier
                        entity_size = self._estimate_size(EntityModel.from_dict(entity_data))
                        self.metrics["hot"]["size_bytes"] -= entity_size
                        self.metrics["hot"]["demotions"] += 1
                        self.metrics["warm"]["promotions"] += 1

                        del self.hot_storage[entity_id]
                        logger.info(f"Evicted entity {entity_id} from hot tier to warm tier")
                    except Exception as e:
                        logger.error(f"Failed to evict entity {entity_id} from hot tier: {e!s}")
                        # Still remove from hot tier even if demotion fails
                        if entity_id in self.hot_storage:
                            del self.hot_storage[entity_id]

    def run_demotion_check(self) -> None:
        """
        Run scheduled check for entities to demote based on idle time.
        Should be called periodically from a scheduler.
        """
        current_time = time.time()
        idle_threshold = self.config["demotion_policy"]["idle_time_seconds"]

        # Check hot tier for demotions
        hot_demotions = []
        for entity_id, data in self.hot_storage.items():
            if current_time - data["last_access"] > idle_threshold:
                hot_demotions.append(entity_id)

        # Process demotions from hot to warm
        for entity_id in hot_demotions:
            try:
                entity_data = self.hot_storage[entity_id]["data"]
                self.redis_client.hset(
                    f"entity:{entity_id}",
                    mapping={"data": json.dumps(entity_data), "last_access": time.time()},
                )

                # Set TTL if configured
                ttl = self.config["tiers"]["warm"].get("ttl_seconds")
                if ttl:
                    self.redis_client.expire(f"entity:{entity_id}", ttl)

                # Remove from hot tier
                entity_size = self._estimate_size(EntityModel.from_dict(entity_data))
                self.metrics["hot"]["size_bytes"] -= entity_size
                self.metrics["hot"]["demotions"] += 1
                self.metrics["warm"]["promotions"] += 1

                del self.hot_storage[entity_id]
                logger.info(f"Demoted idle entity {entity_id} from hot tier to warm tier")
            except Exception as e:
                logger.error(f"Failed to demote entity {entity_id} from hot tier: {e!s}")

        # Check warm tier for demotions
        try:
            # Get all entity keys in Redis
            keys = self.redis_client.keys("entity:*")
            warm_demotions = []

            for key in keys:
                entity_id = key.split(":", 1)[1]
                last_access = float(self.redis_client.hget(key, "last_access") or 0)

                if current_time - last_access > idle_threshold:
                    warm_demotions.append(entity_id)

            # Process demotions from warm to cold (just let them expire)
            for entity_id in warm_demotions:
                self.metrics["warm"]["demotions"] += 1
                logger.info(f"Marked entity {entity_id} for demotion from warm tier to cold tier")

        except Exception as e:
            logger.error(f"Error checking warm tier for demotions: {e!s}")

    def get_metrics(self) -> Dict[str, Any]:
        """Get current metrics for all storage tiers."""
        # Update size metrics
        try:
            # Warm tier size
            warm_keys = self.redis_client.keys("entity:*")
            warm_size = 0
            for key in warm_keys[:100]:  # Sample for efficiency
                size = len(self.redis_client.hget(key, "data") or "")
                warm_size += size

            if warm_keys:
                # Extrapolate total size based on sample
                estimated_warm_size = warm_size * (len(warm_keys) / min(100, len(warm_keys)))
                self.metrics["warm"]["size_bytes"] = estimated_warm_size

            # Cold tier size - not accurate but gives an estimate via counts
            with self.neo4j_pool.get_session() as session:
                result = session.run("MATCH (e:Entity) RETURN count(e) as count")
                count = result.single()["count"]

                # Assume average entity size of 5KB
                self.metrics["cold"]["size_bytes"] = count * 5 * 1024

        except Exception as e:
            logger.error(f"Error updating metrics: {e!s}")

        return self.metrics

    def _estimate_size(self, entity: EntityModel) -> int:
        """Estimate memory size of an entity in bytes."""
        # Base size
        size = 100  # Base overhead

        # Add attribute sizes
        entity_dict = entity.to_dict()
        for key, value in entity_dict.items():
            if key == "embedding" and value is not None:
                # Each float is 4 bytes
                if isinstance(value, np.ndarray):
                    size += value.size * 4
                elif isinstance(value, list):
                    size += len(value) * 4
            elif isinstance(value, str):
                size += len(value)
            elif isinstance(value, (int, float)):
                size += 8

        return size
