from typing import Any, Dict, List, Optional
from uuid import uuid4

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func


# 使用统一的Base，确保所有模型共享同一metadata
try:
    from src.infrastructure.database.models import Base
except ImportError:
    try:
        from ..models import Base
    except ImportError:
        from sqlalchemy.orm import declarative_base

        Base = declarative_base()


class Tenant(Base):
    """
    Core tenant model that represents a customer in the SaaS platform.
    """

    __tablename__ = "tenants"

    # Primary tenant identifier (UUID format for security)
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid4)

    # Tenant name
    name = Column(String(255), nullable=False)

    # Subdomain for tenant-specific access
    subdomain = Column(String(100), unique=True, nullable=True)

    # Subscription tier: 'basic', 'professional', 'enterprise', 'custom'
    subscription_tier = Column(String(50), nullable=False, default="basic")

    # Tenant status: 'active', 'inactive', 'suspended', 'trial'
    status = Column(String(50), nullable=False, default="active")

    # Trial information
    trial_ends_at = Column(DateTime(timezone=True), nullable=True)

    # Feature flags (stored as JSON)
    features = Column(JSON, nullable=False, default=dict)

    # Resource limits (stored as JSON)
    limits = Column(JSON, nullable=False, default=dict)

    # Custom settings (stored as JSON)
    settings = Column(JSON, nullable=False, default=dict)

    # Contact information
    contact_email = Column(String(255), nullable=True)
    contact_name = Column(String(255), nullable=True)
    contact_phone = Column(String(50), nullable=True)

    # Billing information
    billing_email = Column(String(255), nullable=True)

    # Created and updated timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    def __repr__(self) -> Any:
        return f"<Tenant id={self.id}, name={self.name}, tier={self.subscription_tier}>"

    @property
    def is_active(self) -> bool:
        """Check if the tenant is active"""
        return self.status == "active"

    @property
    def is_in_trial(self) -> bool:
        """Check if the tenant is in trial period"""
        return self.status == "trial"


class TenantApiKey(Base):
    """
    API keys associated with tenants for authentication.
    """

    __tablename__ = "tenant_api_keys"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id = Column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )

    # API Key (should be securely hashed in production)
    key = Column(String(64), unique=True, nullable=False, index=True)

    # Name/description of this API key
    name = Column(String(255), nullable=False)

    # Optional expiration date
    expires_at = Column(DateTime(timezone=True), nullable=True)

    # Key permissions (stored as JSON)
    permissions = Column(JSON, nullable=False, default=dict)

    # Key is enabled/disabled
    is_enabled = Column(Boolean, nullable=False, default=True)

    # Created and updated timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    def __repr__(self) -> Any:
        return f"<TenantApiKey tenant_id={self.tenant_id}, name={self.name}>"


class TenantUser(Base):
    """
    Association table between users and tenants, with role information.
    """

    __tablename__ = "tenant_users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id = Column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)

    # User's role within this tenant: 'admin', 'member', 'readonly', etc.
    role = Column(String(50), nullable=False)

    # Additional permissions specific to this user-tenant relationship (JSON)
    permissions = Column(JSON, nullable=False, default=dict)

    # Is the user active in this tenant
    is_active = Column(Boolean, nullable=False, default=True)

    # Created and updated timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    # Unique constraint to ensure a user can only have one active relationship with a tenant
    __table_args__ = (UniqueConstraint("tenant_id", "user_id", name="uq_tenant_user"),)

    def __repr__(self) -> Any:
        return f"<TenantUser tenant_id={self.tenant_id}, user_id={self.user_id}, role={self.role}>"


class TenantAwareModelMixin:
    """
    Mixin to add tenant-aware columns to models.
    This should be added to all models that store tenant-specific data.
    """

    tenant_id = Column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
