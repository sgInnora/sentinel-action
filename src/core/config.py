"""
Unified Configuration via Dynaconf
====================================
Single source of truth for all configuration.
Environment variable prefix: SENTINEL_

Usage:
    from src.core.config import settings
    print(settings.app.name)
    print(settings.database.url)
"""

import os
from functools import lru_cache
from pathlib import Path
from typing import Optional


# --- JWT secret: single source of truth (Top-1 audit C2) ----------------------
# Previously each auth module resolved the secret independently with divergent
# env-var chains (auth.py read only SECRET_KEY; security.py/services read the
# full chain), so a deployment that set only JWT_SECRET_KEY authenticated
# inconsistently. resolve_jwt_secret() unifies the resolution + fail-closed.
_INSECURE_JWT_SECRETS = frozenset(
    {
        "",
        "secret",
        "changeme",
        "change_this_in_production",
        "sentinel_dev_key_not_secure_please_change_in_production",
        "test-jwt-secret-key-for-development",
        "your-secret-key-change-in-production",
    }
)


def resolve_jwt_secret(environment: Optional[str] = None, min_len: int = 32) -> str:
    """Resolve the JWT signing secret from one canonical env-var chain.

    Chain (highest precedence first): SENTINEL_JWT_SECRET_KEY -> SECRET_KEY ->
    JWT_SECRET_KEY.

    - production: fail-closed — raise RuntimeError if the secret is unset, a
      known insecure default, or shorter than ``min_len``.
    - dev/test: warn and return an ephemeral random key when insecure (tokens
      won't survive a restart or work across workers); otherwise return as-is.
    """
    import secrets
    import warnings

    env = (environment or os.getenv("ENVIRONMENT", "development")).strip().lower()
    secret = (
        os.getenv("SENTINEL_JWT_SECRET_KEY")
        or os.getenv("SECRET_KEY")
        or os.getenv("JWT_SECRET_KEY")
        or ""
    ).strip()
    in_defaults = secret.lower() in _INSECURE_JWT_SECRETS

    if env == "production":
        if in_defaults or len(secret) < min_len:
            raise RuntimeError(
                "JWT secret unset/insecure in production — set SENTINEL_JWT_SECRET_KEY "
                f"(>= {min_len} chars, not a known default). "
                'Generate: python -c "import secrets; print(secrets.token_urlsafe(64))"'
            )
        return secret

    if in_defaults:
        warnings.warn(
            "JWT secret unset/insecure for dev — generating an ephemeral key "
            "(tokens won't survive restart or work across multiple workers).",
            stacklevel=2,
        )
        return secrets.token_urlsafe(min_len)
    return secret


def _get_version() -> str:
    """Read version from VERSION file or return default."""
    _project_root = Path(__file__).parent.parent.parent
    _version_file = _project_root / "VERSION"

    if _version_file.exists():
        try:
            return _version_file.read_text().strip()
        except Exception:
            pass
    return "0.3.4-beta"


try:
    from dynaconf import Dynaconf

    _project_root = Path(__file__).parent.parent.parent
    _config_dir = _project_root / "config"

    settings = Dynaconf(
        envvar_prefix="SENTINEL",
        settings_files=[
            str(_config_dir / "settings.yml"),
            str(_config_dir / "settings.development.yml"),
            str(_config_dir / "settings.production.yml"),
        ],
        environments=True,
        env=os.getenv("SENTINEL_ENV", "default"),
        load_dotenv=True,
    )

except ImportError as _dynaconf_err:
    # Fallback when dynaconf is not installed
    class _FallbackSettings:
        """Minimal fallback when dynaconf is unavailable."""

        class app:
            name = "Innora-Sentinel"
            version = _get_version()
            debug = os.getenv("DEBUG", "false").lower() == "true"

        class api:
            host = os.getenv("API_HOST", "0.0.0.0")
            port = int(os.getenv("API_PORT", "8000"))

        class database:
            url = os.getenv(
                "DATABASE_URL",
                "postgresql://postgres:postgres@localhost:5432/innora_sentinel",
            )

        class redis:
            url = os.getenv("REDIS_URL", "redis://localhost:6379/0")

    settings = _FallbackSettings()


_DEFAULT_DEV_ORIGINS = [
    "http://localhost:3000",
    "http://localhost:5173",
    "http://localhost:8080",
]


@lru_cache(maxsize=1)
def get_cors_origins() -> list:
    """Get CORS allowed origins from Dynaconf settings.

    Returns configured origins for the current environment,
    falling back to localhost origins for development.
    """
    try:
        origins = settings.api.cors_origins
        if isinstance(origins, (list, tuple)):
            return list(origins)
        return [str(origins)]
    except (AttributeError, KeyError):
        return list(_DEFAULT_DEV_ORIGINS)
