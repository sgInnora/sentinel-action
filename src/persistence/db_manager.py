import asyncio
import json
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    ForeignKey,
    String,
    Text,
    select,  # Import select for querying
)
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from sqlalchemy.sql import func

from src.persistence.models import AnalysisRecord, Finding


logger = logging.getLogger(__name__)
Base = declarative_base()


class DBFinding(Base):
    __tablename__ = "findings"
    id = Column(String, primary_key=True, index=True)
    task_id = Column(String, ForeignKey("analyses.task_id"), index=True)
    tool_name = Column(String, index=True)
    title = Column(String, index=True)
    description = Column(Text)
    severity = Column(String, index=True)
    type = Column(String, index=True)
    file_path = Column(String, nullable=True)
    masvs_category = Column(String, nullable=True)
    raw_data = Column(JSON)
    created_at = Column(DateTime, default=func.now())


class DBAnalysisRecord(Base):
    __tablename__ = "analyses"
    task_id = Column(String, primary_key=True, index=True)
    apk_path = Column(String)
    file_format = Column(String)
    strategy = Column(String)
    start_time = Column(DateTime)
    end_time = Column(DateTime, nullable=True)
    status = Column(String, index=True)
    terminate_reason = Column(Text, nullable=True)
    errors = Column(JSON, nullable=True)
    final_report = Column(JSON, nullable=True)


class PostgreSQLManager:
    def __init__(self, conn_str: str) -> None:
        self.engine = create_async_engine(conn_str, echo=False)
        self.AsyncSessionLocal = sessionmaker(
            self.engine, expire_on_commit=False, class_=AsyncSession
        )

    async def init_db(self) -> None:
        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def persist_finding(self, finding: Finding) -> None:
        async with self.AsyncSessionLocal() as session:
            db_finding = DBFinding(
                id=finding.finding_id,
                task_id=finding.task_id,
                tool_name=finding.tool_name,
                title=finding.title,
                description=finding.description,
                severity=finding.severity,
                type=finding.type,
                file_path=finding.file_path,
                masvs_category=finding.masvs_category,
                raw_data=finding.raw_data,
                created_at=finding.created_at,
            )
            session.add(db_finding)
            await session.commit()
            logger.debug(f"Finding {finding.finding_id} persisted to PostgreSQL.")

    async def persist_analysis_record(self, record: AnalysisRecord) -> None:
        async with self.AsyncSessionLocal() as session:
            # Check if record already exists and update, or create new
            existing_record = await session.get(DBAnalysisRecord, record.task_id)
            if existing_record:
                for key, value in record.dict(exclude_unset=True).items():
                    setattr(existing_record, key, value)
            else:
                db_record = DBAnalysisRecord(
                    task_id=record.task_id,
                    apk_path=record.apk_path,
                    file_format=record.file_format,
                    strategy=record.strategy,
                    start_time=record.start_time,
                    end_time=record.end_time,
                    status=record.status,
                    terminate_reason=record.terminate_reason,
                    errors=record.errors,
                    final_report=record.final_report,
                )
                session.add(db_record)
            await session.commit()
            logger.debug(f"Analysis record {record.task_id} persisted/updated in PostgreSQL.")

    async def get_findings_by_task(self, task_id: str) -> List[Finding]:
        async with self.AsyncSessionLocal() as session:
            result = await session.execute(select(DBFinding).filter(DBFinding.task_id == task_id))
            return [Finding.model_validate(f) for f in result.scalars().all()]

    async def get_analysis_record(self, task_id: str) -> Optional[AnalysisRecord]:
        async with self.AsyncSessionLocal() as session:
            db_record = await session.get(DBAnalysisRecord, task_id)
            return AnalysisRecord.model_validate(db_record) if db_record else None


# TODO: Neo4jManager for knowledge graph persistence
class Neo4jManager:
    def __init__(self, uri: str, user: str, password: str) -> None:
        # Placeholder for Neo4j connection
        self.uri = uri
        self.user = user
        self.password = password
        logger.warning("Neo4jManager is a placeholder and not fully implemented.")

    async def persist_finding(self, finding: Finding) -> None:
        # Example: Create nodes and relationships for APK, Finding, Tool, etc.
        # using Cypher queries
        logger.debug(f"Finding {finding.finding_id} dispatched to Neo4j (placeholder).")
        pass


# TODO: ChromaDBManager for vector embeddings and similarity search
class ChromaDBManager:
    def __init__(self, path: str = "chroma_db") -> None:
        # Placeholder for ChromaDB connection
        self.path = path
        logger.warning("ChromaDBManager is a placeholder and not fully implemented.")

    async def persist_finding_embedding(self, finding: Finding) -> None:
        # Example: Generate embedding from finding.description and store
        logger.debug(
            f"Finding {finding.finding_id} embedding dispatched to ChromaDB (placeholder)."
        )
        pass

    async def search_similar_findings(
        self, query_text: str, n_results: int = 5
    ) -> List[Dict[str, Any]]:
        # Example: Generate embedding for query_text and search ChromaDB
        logger.debug("Searching for similar findings in ChromaDB (placeholder).")
        return []
