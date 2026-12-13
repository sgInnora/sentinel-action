import logging
import uuid
from typing import Any, Dict, List, Optional, Type, TypeVar, Union, cast

from sqlalchemy import Column, and_, event, inspect, or_
from sqlalchemy.ext.declarative import DeclarativeMeta
from sqlalchemy.orm import Query, Session, scoped_session, sessionmaker
from sqlalchemy.sql import ClauseElement

from .tenant_context import TenantContextManager


logger = logging.getLogger(__name__)

T = TypeVar("T")


class TenantQueryFilter:
    """
    SQLAlchemy query filter that automatically adds tenant_id conditions
    to all queries, ensuring proper tenant data isolation.
    """

    def __init__(self, tenant_id_column: str = "tenant_id") -> None:
        """
        Initialize the tenant query filter.

        Args:
            tenant_id_column: The name of the tenant ID column in the database tables
        """
        self.tenant_id_column = tenant_id_column

    def get_tenant_id(self) -> Optional[uuid.UUID]:
        """Get the current tenant ID from the context."""
        return TenantContextManager.get_current_tenant_id()

    def has_tenant_id_column(self, model: Any) -> bool:
        """Check if a model has a tenant_id column."""
        return hasattr(model, self.tenant_id_column)

    def filter_query(self, query: Query, model_class: Any) -> Query:
        """
        Add tenant filtering to a query.

        Args:
            query: The SQLAlchemy query to filter
            model_class: The model class being queried

        Returns:
            The filtered query
        """
        tenant_id = self.get_tenant_id()

        # Skip filtering if no tenant context is set
        if tenant_id is None:
            logger.debug("No tenant context found, skipping query filtering")
            return query

        # Skip filtering for tenant models
        if model_class.__tablename__ == "tenants":
            return query

        # Skip if model doesn't have tenant_id column
        if not self.has_tenant_id_column(model_class):
            logger.debug(f"Model {model_class.__name__} doesn't have tenant_id column, skipping")
            return query

        # Add tenant filter to query
        tenant_column = getattr(model_class, self.tenant_id_column)
        filtered_query = query.filter(tenant_column == tenant_id)

        return filtered_query


class TenantScopedSession:
    """
    Factory for creating tenant-aware SQLAlchemy sessions
    that automatically apply tenant filtering to all queries.
    """

    def __init__(
        self, session_factory: scoped_session, tenant_id_column: str = "tenant_id"
    ) -> None:
        """
        Initialize the tenant-scoped session factory.

        Args:
            session_factory: The SQLAlchemy scoped session factory
            tenant_id_column: The name of the tenant ID column in the database tables
        """
        self.session_factory = session_factory
        self.query_filter = TenantQueryFilter(tenant_id_column)

        # Register event listeners to modify queries
        event.listen(Session, "do_orm_execute", self._add_tenant_filter_to_query)

    def __call__(self) -> Session:
        """
        Get a session instance.

        Returns:
            A SQLAlchemy session with tenant filtering
        """
        return self.session_factory()

    def _add_tenant_filter_to_query(self, execute_state: Any) -> None:
        """
        SQLAlchemy event listener to add tenant filtering to queries.

        This is called automatically before query execution.
        """
        # Skip filtering for statement execution
        if not execute_state.is_select:
            return

        # Skip for internal SQLAlchemy queries
        if execute_state.is_internal:
            return

        # Get the model from the query
        try:
            model_class = execute_state.statement.entity_description.entity
        except (AttributeError, TypeError):
            # Not an entity query
            return

        # Add tenant filter if model has tenant_id column
        if self.query_filter.has_tenant_id_column(model_class):
            tenant_id = self.query_filter.get_tenant_id()

            if tenant_id is not None:
                # Add tenant filter condition
                tenant_column = getattr(model_class, self.query_filter.tenant_id_column)
                tenant_condition = tenant_column == tenant_id

                # Combine with existing where conditions
                if execute_state.statement._where_criteria:
                    execute_state.statement = execute_state.statement.where(tenant_condition)
                else:
                    execute_state.statement = execute_state.statement.filter(tenant_condition)


class TenantAwareRepository:
    """
    Base repository class for tenant-aware database operations.
    All repositories that handle tenant-specific data should inherit from this.
    """

    def __init__(self, session: Session, model_class: Type[T]) -> None:
        """
        Initialize the repository.

        Args:
            session: SQLAlchemy session (should be a tenant-scoped session)
            model_class: The SQLAlchemy model class this repository manages
        """
        self.session = session
        self.model_class = model_class

    def _get_tenant_id(self) -> uuid.UUID:
        """
        Get the current tenant ID from the context.

        Returns:
            The tenant ID

        Raises:
            RuntimeError: If no tenant context is set
        """
        tenant_id = TenantContextManager.get_current_tenant_id()
        if tenant_id is None:
            raise RuntimeError("No tenant context available for repository operation")
        return tenant_id

    def query(self) -> Query:
        """
        Get a query builder for the repository's model.

        Returns:
            SQLAlchemy query object
        """
        return self.session.query(self.model_class)

    def get_by_id(self, id: Union[str, uuid.UUID]) -> Optional[T]:
        """
        Get an entity by ID.

        Args:
            id: The entity ID

        Returns:
            The entity or None if not found
        """
        if isinstance(id, str):
            id = uuid.UUID(id)

        return self.query().filter_by(id=id).first()

    def list(
        self,
        filters: Optional[Dict[str, Any]] = None,
        order_by: Optional[str] = None,
        limit: Optional[int] = None,
        offset: Optional[int] = 0,
    ) -> List[T]:
        """
        List entities with optional filtering, ordering and pagination.

        Args:
            filters: Dictionary of filter conditions
            order_by: Field to order by
            limit: Maximum number of results
            offset: Number of results to skip

        Returns:
            List of entities
        """
        query = self.query()

        # Apply filters
        if filters:
            query = query.filter_by(**filters)

        # Apply ordering
        if order_by:
            query = query.order_by(order_by)

        # Apply pagination
        if limit is not None:
            query = query.limit(limit)

        if offset:
            query = query.offset(offset)

        return query.all()

    def create(self, data: Dict[str, Any]) -> T:
        """
        Create a new entity.

        Args:
            data: Dictionary of entity fields

        Returns:
            The created entity
        """
        # Get the current tenant ID
        tenant_id = self._get_tenant_id()

        # Set the tenant ID in the data
        if hasattr(self.model_class, "tenant_id"):
            data["tenant_id"] = tenant_id

        # Create and save the entity
        entity = self.model_class(**data)
        self.session.add(entity)
        self.session.flush()

        return entity

    def update(self, id: Union[str, uuid.UUID], data: Dict[str, Any]) -> Optional[T]:
        """
        Update an entity.

        Args:
            id: The entity ID
            data: Dictionary of fields to update

        Returns:
            The updated entity or None if not found
        """
        if isinstance(id, str):
            id = uuid.UUID(id)

        # Get the entity
        entity = self.get_by_id(id)
        if not entity:
            return None

        # Update fields
        for key, value in data.items():
            setattr(entity, key, value)

        self.session.flush()
        return entity

    def delete(self, id: Union[str, uuid.UUID]) -> bool:
        """
        Delete an entity.

        Args:
            id: The entity ID

        Returns:
            True if deleted, False if not found
        """
        if isinstance(id, str):
            id = uuid.UUID(id)

        # Get the entity
        entity = self.get_by_id(id)
        if not entity:
            return False

        # Delete the entity
        self.session.delete(entity)
        self.session.flush()
        return True

    def count(self, filters: Optional[Dict[str, Any]] = None) -> int:
        """
        Count entities with optional filtering.

        Args:
            filters: Dictionary of filter conditions

        Returns:
            Count of entities
        """
        query = self.query()

        # Apply filters
        if filters:
            query = query.filter_by(**filters)

        return query.count()
