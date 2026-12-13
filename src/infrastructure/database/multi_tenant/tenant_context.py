import hashlib
import hmac
import json
import os
import uuid
from asyncio import current_task
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any, Dict, Optional, Union, cast


# Context variable to store the current tenant context
# This allows the tenant context to be propagated across async calls
_tenant_context: ContextVar[Optional[Dict[str, Any]]] = ContextVar("tenant_context", default=None)


class TenantContext:
    """
    Tenant context object that holds tenant-specific information
    and provides methods for signature verification.
    """

    def __init__(
        self,
        tenant_id: Union[str, uuid.UUID],
        tenant_config: Dict[str, Any],
        meta: Optional[Dict[str, Any]] = None,
        signature: Optional[str] = None,
    ):
        """
        Initialize tenant context.

        Args:
            tenant_id: The unique identifier for the tenant
            tenant_config: Configuration data for the tenant including:
                - name: Tenant name
                - subscription_tier: Subscription level
                - features: Feature flags
                - limits: Resource limits
                - settings: Custom settings
            meta: Metadata about the context itself
            signature: HMAC signature for verification
        """
        if isinstance(tenant_id, str):
            tenant_id = uuid.UUID(tenant_id)

        self.tenant_id = tenant_id
        self.tenant_config = tenant_config

        # Set default meta values if not provided
        if meta is None:
            meta = {
                "created_at": datetime.now(UTC).isoformat(),
                "expires_at": None,
                "source": "manual",
                "trace_id": str(uuid.uuid4()),
            }
        self.meta = meta

        # Store signature
        self.signature = signature

    def to_dict(self) -> Dict[str, Any]:
        """Convert the context to a dictionary for serialization."""
        return {
            "tenant_id": str(self.tenant_id),
            "tenant_config": self.tenant_config,
            "meta": self.meta,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TenantContext":
        """Create a TenantContext from a dictionary."""
        return cls(
            tenant_id=data["tenant_id"],
            tenant_config=data["tenant_config"],
            meta=data["meta"],
            signature=data.get("signature"),
        )

    def to_json(self) -> str:
        """Serialize to JSON string."""
        return json.dumps(self.to_dict(), default=str)

    @classmethod
    def from_json(cls, json_str: str) -> "TenantContext":
        """Create a TenantContext from a JSON string."""
        data = json.loads(json_str)
        return cls.from_dict(data)


class TenantContextManager:
    """
    Manager for tenant context operations including context
    setting, retrieval, and signature verification.
    """

    # Secret key for signing tenant contexts
    _secret_key: Optional[str] = None

    @classmethod
    def init(cls, secret_key: Optional[str] = None) -> None:
        """Initialize the context manager with a secret key."""
        if secret_key is None:
            # Use environment variable or default for secret key
            cls._secret_key = os.environ.get(
                "TENANT_CONTEXT_SECRET", "default-development-secret-key"
            )
        else:
            cls._secret_key = secret_key

    @classmethod
    def set_current_context(cls, context: TenantContext) -> None:
        """Set the current tenant context."""
        _tenant_context.set(context.to_dict())

    @classmethod
    def get_current_context(cls) -> Optional[TenantContext]:
        """Get the current tenant context."""
        context_dict = _tenant_context.get()
        if context_dict is None:
            return None
        return TenantContext.from_dict(context_dict)

    @classmethod
    def clear_current_context(cls) -> None:
        """Clear the current tenant context."""
        _tenant_context.set(None)

    @classmethod
    def ensure_context(cls) -> TenantContext:
        """
        Get the current tenant context, or raise an exception if none exists.

        Raises:
            RuntimeError: If no tenant context is set
        """
        context = cls.get_current_context()
        if context is None:
            raise RuntimeError("No tenant context available in current execution context")
        return context

    @classmethod
    def get_current_tenant_id(cls) -> Optional[uuid.UUID]:
        """Get the current tenant ID from the context."""
        context = cls.get_current_context()
        if context is None:
            return None
        return context.tenant_id

    @classmethod
    def sign_context(cls, context: TenantContext) -> str:
        """
        Generate an HMAC signature for the tenant context.

        Args:
            context: The tenant context to sign

        Returns:
            The signature as a base64-encoded string

        Raises:
            RuntimeError: If the context manager is not initialized
        """
        if cls._secret_key is None:
            raise RuntimeError("TenantContextManager not initialized with a secret key")

        # Create a copy of the context dictionary without the signature
        context_dict = context.to_dict()
        context_dict.pop("signature", None)

        # Serialize to a stable format for signing
        serialized = json.dumps(context_dict, sort_keys=True, default=str)

        # Generate HMAC signature using SHA-256
        digest = hmac.new(
            cls._secret_key.encode("utf-8"), serialized.encode("utf-8"), hashlib.sha256
        ).hexdigest()

        return digest

    @classmethod
    def verify_signature(cls, context: TenantContext) -> bool:
        """
        Verify the signature of a tenant context.

        Args:
            context: The tenant context to verify

        Returns:
            True if the signature is valid, False otherwise
        """
        if not context.signature:
            return False

        expected_signature = cls.sign_context(context)
        return hmac.compare_digest(context.signature, expected_signature)

    @classmethod
    def create_signed_context(
        cls,
        tenant_id: Union[str, uuid.UUID],
        tenant_config: Dict[str, Any],
        meta: Optional[Dict[str, Any]] = None,
    ) -> TenantContext:
        """
        Create a new tenant context with a valid signature.

        Args:
            tenant_id: The tenant ID
            tenant_config: The tenant configuration
            meta: Optional metadata

        Returns:
            A signed tenant context
        """
        # Create the context without a signature first
        context = TenantContext(tenant_id=tenant_id, tenant_config=tenant_config, meta=meta)

        # Generate the signature
        signature = cls.sign_context(context)

        # Create a new context with the signature
        return TenantContext(
            tenant_id=tenant_id, tenant_config=tenant_config, meta=meta, signature=signature
        )


class TenantContextScope:
    """
    Context manager for executing code within a specific tenant context.
    """

    def __init__(self, context: TenantContext) -> None:
        self.context = context
        self.previous_context_token = None

    async def __aenter__(self) -> TenantContext:
        """Enter the tenant context scope asynchronously."""
        # Store the current context
        current_ctx = _tenant_context.get()

        # Set the new context
        context_token = _tenant_context.set(self.context.to_dict())

        # Store the token for reset later
        self.previous_context_token = context_token

        return self.context

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Exit the tenant context scope asynchronously."""
        # Restore the previous context
        if self.previous_context_token is not None:
            _tenant_context.reset(self.previous_context_token)

    def __enter__(self) -> TenantContext:
        """Enter the tenant context scope synchronously."""
        # Store the current context
        current_ctx = _tenant_context.get()

        # Set the new context
        context_token = _tenant_context.set(self.context.to_dict())

        # Store the token for reset later
        self.previous_context_token = context_token

        return self.context

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Exit the tenant context scope synchronously."""
        # Restore the previous context
        if self.previous_context_token is not None:
            _tenant_context.reset(self.previous_context_token)


async def run_with_tenant_context(
    context: TenantContext, func: Any, *args: Any, **kwargs: Any
) -> Any:
    """
    Execute a function within a specific tenant context.

    Args:
        context: The tenant context to use
        func: The function to execute
        *args: Arguments to pass to the function
        **kwargs: Keyword arguments to pass to the function

    Returns:
        The result of the function
    """
    async with TenantContextScope(context):
        if callable(func):
            return await func(*args, **kwargs)
