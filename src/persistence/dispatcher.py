import asyncio
import logging
from typing import Any, Dict, Optional

from src.persistence.db_manager import (  # Import all managers
    ChromaDBManager,
    Neo4jManager,
    PostgreSQLManager,
)
from src.persistence.models import AnalysisRecord, Finding


logger = logging.getLogger(__name__)


class PersistenceDispatcher:
    _instance: Optional["PersistenceDispatcher"] = None
    _is_initialized: bool = False

    def __new__(cls, *args: Any, **kwargs: Any) -> Any:
        if not cls._instance:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(
        self,
        postgres_conn_str: Optional[str] = None,
        neo4j_uri: Optional[str] = None,
        neo4j_user: Optional[str] = None,
        neo4j_password: Optional[str] = None,
        chroma_db_path: Optional[str] = None,
    ):
        if self._is_initialized:
            return

        self.queue: asyncio.Queue = asyncio.Queue()
        self.pg_manager: Optional[PostgreSQLManager] = None
        self.neo4j_manager: Optional[Neo4jManager] = None
        self.chroma_manager: Optional[ChromaDBManager] = None
        self.processing_task: Optional[asyncio.Task] = None

        if postgres_conn_str:
            self.pg_manager = PostgreSQLManager(postgres_conn_str)
            asyncio.create_task(self.pg_manager.init_db())  # Initialize DB schema
            logger.info("PostgreSQL persistence enabled.")
        else:
            logger.warning(
                "PostgreSQL connection string not provided. PostgreSQL persistence disabled."
            )

        if neo4j_uri and neo4j_user and neo4j_password:
            self.neo4j_manager = Neo4jManager(neo4j_uri, neo4j_user, neo4j_password)
            logger.info("Neo4j persistence enabled (placeholder).")
        else:
            logger.warning(
                "Neo4j connection details not fully provided. Neo4j persistence disabled."
            )

        if chroma_db_path:
            self.chroma_manager = ChromaDBManager(chroma_db_path)
            logger.info("ChromaDB persistence enabled (placeholder).")
        else:
            logger.warning("ChromaDB path not provided. ChromaDB persistence disabled.")

        self._is_initialized = True
        logger.info("Persistence Dispatcher initialized.")

    async def _process_queue(self) -> None:
        while True:
            item = await self.queue.get()
            try:
                if isinstance(item, Finding):
                    if self.pg_manager:
                        await self.pg_manager.persist_finding(item)
                    if self.neo4j_manager:
                        await self.neo4j_manager.persist_finding(item)
                    if self.chroma_manager:
                        await self.chroma_manager.persist_finding_embedding(item)
                elif isinstance(item, AnalysisRecord):
                    if self.pg_manager:
                        await self.pg_manager.persist_analysis_record(item)
                else:
                    logger.warning(f"Unknown item type in persistence queue: {type(item)}")
            except Exception as e:
                logger.error(f"Failed to persist item {item} due to: {e}", exc_info=True)
            finally:
                self.queue.task_done()

    def start(self) -> None:
        if not self.processing_task or self.processing_task.done():
            self.processing_task = asyncio.create_task(self._process_queue())
            logger.info("Persistence Dispatcher worker started.")

    async def stop(self) -> None:
        if self.processing_task:
            logger.info("Stopping Persistence Dispatcher. Waiting for pending tasks...")
            await self.queue.join()  # Wait until all items in the queue are processed
            self.processing_task.cancel()
            try:
                await self.processing_task
            except asyncio.CancelledError:
                logger.info("Persistence Dispatcher worker stopped gracefully.")
            self.processing_task = None

    async def dispatch_finding(self, finding: Finding) -> None:
        await self.queue.put(finding)

    async def dispatch_analysis_record(self, record: AnalysisRecord) -> None:
        await self.queue.put(record)


# Global singleton instance. It will be initialized once in sentinel_analyze.
persistence_dispatcher: PersistenceDispatcher = PersistenceDispatcher()
