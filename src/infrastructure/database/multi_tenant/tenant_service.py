import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Dict, List, Optional, Union, cast

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .tenant_context import TenantContext, TenantContextManager
from .tenant_db_filter import TenantAwareRepository
from .tenant_model import Tenant, TenantApiKey, TenantUser


class TenantRepository(TenantAwareRepository):
    """
    Repository for managing tenant data in the database.
    Note: This repository doesn't apply tenant filtering since it manages tenants themselves.
    """

    def __init__(self, session: Session) -> None:
        """Initialize the tenant repository."""
        super().__init__(session, Tenant)

    def query(self) -> Any:
        """
        Override default query behavior to prevent tenant filtering,
        since tenant filtering doesn't apply to the tenant table itself.
        """
        return self.session.query(self.model_class)

    def get_by_id(self, id: Union[str, uuid.UUID]) -> Optional[Tenant]:
        """Get a tenant by ID."""
        if isinstance(id, str):
            id = uuid.UUID(id)

        return self.query().filter_by(id=id).first()

    def get_by_subdomain(self, subdomain: str) -> Optional[Tenant]:
        """Get a tenant by subdomain."""
        return self.query().filter_by(subdomain=subdomain).first()

    def get_active_tenants(self) -> List[Tenant]:
        """Get all active tenants."""
        return self.query().filter_by(status="active").all()


class TenantApiKeyRepository(TenantAwareRepository):
    """Repository for managing tenant API keys."""

    def __init__(self, session: Session) -> None:
        """Initialize the API key repository."""
        super().__init__(session, TenantApiKey)

    def get_by_key(self, key: str) -> Optional[TenantApiKey]:
        """Get an API key by its value."""
        return self.query().filter_by(key=key, is_enabled=True).first()

    def get_by_tenant(self, tenant_id: Union[str, uuid.UUID]) -> List[TenantApiKey]:
        """Get all API keys for a tenant."""
        if isinstance(tenant_id, str):
            tenant_id = uuid.UUID(tenant_id)

        return self.query().filter_by(tenant_id=tenant_id).all()


class TenantUserRepository(TenantAwareRepository):
    """Repository for managing tenant-user associations."""

    def __init__(self, session: Session) -> None:
        """Initialize the tenant-user repository."""
        super().__init__(session, TenantUser)

    def get_user_tenants(self, user_id: Union[str, uuid.UUID]) -> List[TenantUser]:
        """Get all tenant associations for a user."""
        if isinstance(user_id, str):
            user_id = uuid.UUID(user_id)

        return self.query().filter_by(user_id=user_id, is_active=True).all()

    def get_tenant_users(self, tenant_id: Union[str, uuid.UUID]) -> List[TenantUser]:
        """Get all user associations for a tenant."""
        if isinstance(tenant_id, str):
            tenant_id = uuid.UUID(tenant_id)

        return self.query().filter_by(tenant_id=tenant_id, is_active=True).all()

    def get_user_tenant_role(
        self, tenant_id: Union[str, uuid.UUID], user_id: Union[str, uuid.UUID]
    ) -> Optional[TenantUser]:
        """Get a user's role in a specific tenant."""
        if isinstance(tenant_id, str):
            tenant_id = uuid.UUID(tenant_id)
        if isinstance(user_id, str):
            user_id = uuid.UUID(user_id)

        return self.query().filter_by(tenant_id=tenant_id, user_id=user_id, is_active=True).first()


class TenantService:
    """
    Service for managing tenants, including creation, updates, and context management.
    """

    def __init__(self, session: Session) -> None:
        """
        Initialize the tenant service.

        Args:
            session: SQLAlchemy database session
        """
        self.session = session
        self.tenant_repo = TenantRepository(session)
        self.api_key_repo = TenantApiKeyRepository(session)
        self.tenant_user_repo = TenantUserRepository(session)

    def create_tenant(self, tenant_data: Dict[str, Any]) -> Tenant:
        """
        Create a new tenant.

        Args:
            tenant_data: Tenant information including name, subscription tier, etc.

        Returns:
            The created tenant

        Raises:
            ValueError: If tenant data is invalid
        """
        # Validate required fields
        if "name" not in tenant_data:
            raise ValueError("Tenant name is required")

        # Set default values
        if "subscription_tier" not in tenant_data:
            tenant_data["subscription_tier"] = "basic"
        if "status" not in tenant_data:
            tenant_data["status"] = "active"

        # Set up default feature flags based on subscription tier
        if "features" not in tenant_data:
            tenant_data["features"] = self._get_default_features(tenant_data["subscription_tier"])

        # Set up default resource limits
        if "limits" not in tenant_data:
            tenant_data["limits"] = self._get_default_limits(tenant_data["subscription_tier"])

        # Set trial end date if in trial status
        if tenant_data.get("status") == "trial" and "trial_ends_at" not in tenant_data:
            tenant_data["trial_ends_at"] = datetime.now(UTC) + timedelta(days=30)

        try:
            # Create the tenant
            tenant = self.tenant_repo.create(tenant_data)
            self.session.commit()
            return tenant
        except IntegrityError as e:
            self.session.rollback()
            if "subdomain" in str(e):
                raise ValueError(f"Subdomain '{tenant_data.get('subdomain')}' is already in use")
            raise ValueError(f"Error creating tenant: {e!s}")

    def update_tenant(
        self, tenant_id: Union[str, uuid.UUID], data: Dict[str, Any]
    ) -> Optional[Tenant]:
        """
        Update a tenant.

        Args:
            tenant_id: The tenant ID
            data: Dictionary of fields to update

        Returns:
            The updated tenant or None if not found
        """
        try:
            # Update the tenant
            tenant = self.tenant_repo.update(tenant_id, data)
            if tenant:
                self.session.commit()
            return tenant
        except IntegrityError as e:
            self.session.rollback()
            if "subdomain" in str(e):
                raise ValueError(f"Subdomain '{data.get('subdomain')}' is already in use")
            raise ValueError(f"Error updating tenant: {e!s}")

    def get_tenant(self, tenant_id: Union[str, uuid.UUID]) -> Optional[Tenant]:
        """
        Get a tenant by ID.

        Args:
            tenant_id: The tenant ID

        Returns:
            The tenant or None if not found
        """
        return self.tenant_repo.get_by_id(tenant_id)

    def get_tenant_by_subdomain(self, subdomain: str) -> Optional[Tenant]:
        """
        Get a tenant by subdomain.

        Args:
            subdomain: The tenant subdomain

        Returns:
            The tenant or None if not found
        """
        return self.tenant_repo.get_by_subdomain(subdomain)

    def get_tenant_by_api_key(self, api_key: str) -> Optional[Tenant]:
        """
        Get a tenant by API key.

        Args:
            api_key: The API key

        Returns:
            The tenant or None if not found
        """
        key_entity = self.api_key_repo.get_by_key(api_key)
        if not key_entity:
            return None

        # Check if key is expired
        if key_entity.expires_at and key_entity.expires_at < datetime.now(UTC):
            return None

        return self.tenant_repo.get_by_id(key_entity.tenant_id)

    def create_tenant_context(self, tenant_id: Union[str, uuid.UUID]) -> Optional[TenantContext]:
        """
        Create a tenant context for the given tenant ID.

        Args:
            tenant_id: The tenant ID

        Returns:
            A signed tenant context or None if tenant not found
        """
        tenant = self.get_tenant(tenant_id)
        if not tenant:
            return None

        # Extract tenant configuration
        tenant_config = {
            "name": tenant.name,
            "subscription_tier": tenant.subscription_tier,
            "features": tenant.features,
            "limits": tenant.limits,
            "settings": tenant.settings,
        }

        # Create metadata
        meta = {
            "created_at": datetime.now(UTC).isoformat(),
            "expires_at": (datetime.now(UTC) + timedelta(hours=24)).isoformat(),
            "source": "service",
            "trace_id": str(uuid.uuid4()),
        }

        # Create and sign the context
        return TenantContextManager.create_signed_context(
            tenant_id=tenant.id, tenant_config=tenant_config, meta=meta
        )

    def create_api_key(
        self,
        tenant_id: Union[str, uuid.UUID],
        name: str,
        permissions: Optional[Dict[str, Any]] = None,
        expires_in_days: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Create a new API key for a tenant.

        Args:
            tenant_id: The tenant ID
            name: Name/description of the API key
            permissions: Optional permissions for this key
            expires_in_days: Optional expiration in days

        Returns:
            Dictionary with key information including the generated key

        Raises:
            ValueError: If tenant doesn't exist
        """
        # Check if tenant exists
        tenant = self.get_tenant(tenant_id)
        if not tenant:
            raise ValueError(f"Tenant with ID {tenant_id} not found")

        # Generate a secure random API key
        api_key = secrets.token_hex(32)

        # Set expiration date if specified
        expires_at = None
        if expires_in_days:
            expires_at = datetime.now(UTC) + timedelta(days=expires_in_days)

        # Create API key entity
        key_data = {
            "tenant_id": tenant.id,
            "key": api_key,
            "name": name,
            "expires_at": expires_at,
            "permissions": permissions or {},
            "is_enabled": True,
        }

        key_entity = self.api_key_repo.create(key_data)
        self.session.commit()

        # Return API key information
        return {
            "id": str(key_entity.id),
            "key": api_key,  # Important: This is the only time the key is returned in full
            "name": key_entity.name,
            "tenant_id": str(key_entity.tenant_id),
            "expires_at": key_entity.expires_at.isoformat() if key_entity.expires_at else None,
            "created_at": key_entity.created_at.isoformat(),
        }

    def add_user_to_tenant(
        self,
        tenant_id: Union[str, uuid.UUID],
        user_id: Union[str, uuid.UUID],
        role: str,
        permissions: Optional[Dict[str, Any]] = None,
    ) -> TenantUser:
        """
        Add a user to a tenant with a specific role.

        Args:
            tenant_id: The tenant ID
            user_id: The user ID
            role: User's role within the tenant
            permissions: Optional additional permissions

        Returns:
            The created tenant-user association

        Raises:
            ValueError: If tenant or user association is invalid
        """
        # Check if tenant exists
        tenant = self.get_tenant(tenant_id)
        if not tenant:
            raise ValueError(f"Tenant with ID {tenant_id} not found")

        # Check if association already exists
        existing = self.tenant_user_repo.get_user_tenant_role(tenant_id, user_id)
        if existing:
            if existing.is_active:
                raise ValueError(
                    f"User already has access to this tenant with role '{existing.role}'"
                )

            # If there's an inactive association, reactivate it
            existing.is_active = True
            existing.role = role
            existing.permissions = permissions or {}
            self.session.commit()
            return existing

        # Create new association
        association_data = {
            "tenant_id": tenant.id,
            "user_id": user_id,
            "role": role,
            "permissions": permissions or {},
            "is_active": True,
        }

        association = self.tenant_user_repo.create(association_data)
        self.session.commit()
        return association

    def remove_user_from_tenant(
        self, tenant_id: Union[str, uuid.UUID], user_id: Union[str, uuid.UUID]
    ) -> bool:
        """
        Remove a user from a tenant.

        Args:
            tenant_id: The tenant ID
            user_id: The user ID

        Returns:
            True if user was removed, False otherwise
        """
        # Get the association
        association = self.tenant_user_repo.get_user_tenant_role(tenant_id, user_id)
        if not association:
            return False

        # Deactivate the association
        association.is_active = False
        self.session.commit()
        return True

    def update_user_role(
        self,
        tenant_id: Union[str, uuid.UUID],
        user_id: Union[str, uuid.UUID],
        role: str,
        permissions: Optional[Dict[str, Any]] = None,
    ) -> Optional[TenantUser]:
        """
        Update a user's role within a tenant.

        Args:
            tenant_id: The tenant ID
            user_id: The user ID
            role: User's new role within the tenant
            permissions: Optional new permissions

        Returns:
            The updated association or None if not found
        """
        # Get the association
        association = self.tenant_user_repo.get_user_tenant_role(tenant_id, user_id)
        if not association:
            return None

        # Update role and permissions
        association.role = role
        if permissions is not None:
            association.permissions = permissions

        self.session.commit()
        return association

    def _get_default_features(self, subscription_tier: str) -> Dict[str, bool]:
        """
        Get default feature flags based on subscription tier.

        Args:
            subscription_tier: Subscription tier

        Returns:
            Dictionary of feature flags
        """
        # Define feature sets by tier
        features = {
            "basic": {
                "basic_analysis": True,
                "api_access": True,
                "standard_reports": True,
                "advanced_analysis": False,
                "batch_processing": False,
                "custom_reports": False,
                "priority_support": False,
                "knowledge_graph": False,
                "ai_enhancement": False,
            },
            "professional": {
                "basic_analysis": True,
                "api_access": True,
                "standard_reports": True,
                "advanced_analysis": True,
                "batch_processing": True,
                "custom_reports": False,
                "priority_support": False,
                "knowledge_graph": True,
                "ai_enhancement": False,
            },
            "enterprise": {
                "basic_analysis": True,
                "api_access": True,
                "standard_reports": True,
                "advanced_analysis": True,
                "batch_processing": True,
                "custom_reports": True,
                "priority_support": True,
                "knowledge_graph": True,
                "ai_enhancement": True,
            },
            "custom": {
                # Custom tier will be set manually
                "basic_analysis": True,
                "api_access": True,
                "standard_reports": True,
            },
        }

        return features.get(subscription_tier, features["basic"])

    def _get_default_limits(self, subscription_tier: str) -> Dict[str, Any]:
        """
        Get default resource limits based on subscription tier.

        Args:
            subscription_tier: Subscription tier

        Returns:
            Dictionary of resource limits
        """
        # Define limits by tier
        limits = {
            "basic": {
                "api_rate_limit": 60,  # requests per minute
                "concurrent_analysis_limit": 2,
                "storage_limit": 5,  # GB
                "max_file_size": 50,  # MB
                "max_analyses_per_month": 50,
            },
            "professional": {
                "api_rate_limit": 300,
                "concurrent_analysis_limit": 10,
                "storage_limit": 50,
                "max_file_size": 500,
                "max_analyses_per_month": 500,
            },
            "enterprise": {
                "api_rate_limit": 1200,
                "concurrent_analysis_limit": 50,
                "storage_limit": 500,
                "max_file_size": 2000,
                "max_analyses_per_month": 5000,
            },
            "custom": {
                # Custom tier will be set manually
                "api_rate_limit": 60,
                "concurrent_analysis_limit": 2,
                "storage_limit": 5,
            },
        }

        return limits.get(subscription_tier, limits["basic"])
