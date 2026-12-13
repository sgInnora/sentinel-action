"""Usage metering, token billing, license manager, and iOS analyzer tools.

Top1 rationale (2026-07-26):
- MultiTenantMetering provides multi-tenant API usage tracking —
  core for SaaS billing. Previously a capability island.
- TokenBillingService provides Redis-based token billing —
  essential for usage-based pricing. Previously a capability island.
- LicenseManager provides license key generation and verification —
  core for enterprise licensing. Previously a capability island.
- IOSAnalyzer provides iOS app analysis —
  essential for iOS security. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents usage data, billing results, license info, or iOS findings.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool
except ImportError:

    def tool(
        name: Optional[Any] = None, *, args_schema: Optional[Any] = None
    ):  # type -> Any: ignore[misc]
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# Lazy imports
_HAS_METERING = True
_HAS_BILLING = True
_HAS_LICENSE = True
_HAS_IOS = True


class UsageSummaryInput(BaseModel):
    customer_id: str = Field(description="Customer/tenant ID")


class TokenBalanceInput(BaseModel):
    tenant_id: str = Field(description="Tenant ID")


class LicenseCreateInput(BaseModel):
    customer_id: str = Field(description="Customer ID")
    customer_name: str = Field(description="Customer name")
    license_type: str = Field(
        default="enterprise", description="License type: enterprise, team, individual"
    )
    duration_days: int = Field(default=365, description="License duration in days")


class IosAnalyzeInput(BaseModel):
    file_path: str = Field(description="Path to the iOS app file (IPA) to analyze")


@tool("get_usage_summary", args_schema=UsageSummaryInput)
@standardize_tool_output
def get_usage_summary(customer_id: str) -> Dict[str, Any]:
    """Get API usage summary for a customer/tenant.

    Returns usage records, quota status, and meter information
    for multi-tenant billing.
    """
    if not _HAS_METERING:
        return {
            "backend_status": "unavailable",
            "error": "usage_metering not importable",
        }

    if not customer_id:
        return {
            "backend_status": "unavailable",
            "error": "customer_id is required",
        }

    try:
        from src.analyzers_unified.business.usage_metering import MultiTenantMetering

        metering = MultiTenantMetering()
        meter = metering.get_meter(customer_id)
        summary = meter.get_usage_summary()

        return {
            "backend_status": "real",
            "customer_id": customer_id,
            "summary": summary,
        }
    except Exception as e:
        logger.warning("get_usage_summary failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_token_balance", args_schema=TokenBalanceInput)
@standardize_tool_output
def get_token_balance(tenant_id: str) -> Dict[str, Any]:
    """Get token balance for a tenant.

    Returns current token balance, tier, and usage history
    for usage-based billing.
    """
    if not _HAS_BILLING:
        return {
            "backend_status": "unavailable",
            "error": "token_billing not importable",
        }

    if not tenant_id:
        return {
            "backend_status": "unavailable",
            "error": "tenant_id is required",
        }

    try:
        import asyncio

        from src.analyzers_unified.business.token_billing import TokenBillingService

        service = TokenBillingService()
        balance = asyncio.run(service.get_balance(tenant_id))

        return {
            "backend_status": "real",
            "tenant_id": tenant_id,
            "balance": balance.to_dict() if hasattr(balance, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("get_token_balance failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("create_license", args_schema=LicenseCreateInput)
@standardize_tool_output
def create_license(
    customer_id: str,
    customer_name: str,
    license_type: str = "enterprise",
    duration_days: int = 365,
) -> Dict[str, Any]:
    """Create a license key for a customer.

    Generates a signed license key with specified type, duration,
    and feature set.
    """
    if not _HAS_LICENSE:
        return {
            "backend_status": "unavailable",
            "error": "license_manager not importable",
        }

    if not customer_id or not customer_name:
        return {
            "backend_status": "unavailable",
            "error": "customer_id and customer_name are required",
        }

    try:
        from src.analyzers_unified.business.license_manager import LicenseManager, LicenseType

        manager = LicenseManager()

        type_map = {str(t).lower(): t for t in LicenseType}
        lt = type_map.get(license_type.lower(), LicenseType.ENTERPRISE)

        license_obj = manager.create_license(
            customer_id=customer_id,
            customer_name=customer_name,
            license_type=lt,
            duration_days=duration_days,
        )

        return {
            "backend_status": "real",
            "customer_id": customer_id,
            "license_key": license_obj.license_key if hasattr(license_obj, "license_key") else "",
            "license_type": (
                str(license_obj.license_type)
                if hasattr(license_obj, "license_type")
                else license_type
            ),
            "expires_at": str(license_obj.expires_at) if hasattr(license_obj, "expires_at") else "",
            "is_valid": license_obj.is_valid() if hasattr(license_obj, "is_valid") else False,
        }
    except Exception as e:
        logger.warning("create_license failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


def _is_json_safe(value: Any) -> bool:
    """值是否可 JSON 序列化（cycle 26 修复: 此前被调用但从未定义）."""
    try:
        import json

        json.dumps(value)
        return True
    except (TypeError, ValueError):
        return False


@tool("analyze_ios_app_business", args_schema=IosAnalyzeInput)
@standardize_tool_output
def analyze_ios_app_business(file_path: str) -> Dict[str, Any]:
    """Analyze an iOS app (IPA) for security vulnerabilities.

    Extracts and analyzes the app binary, Info.plist, embedded
    frameworks, and provisioning profile.
    """
    if not _HAS_IOS:
        return {
            "backend_status": "unavailable",
            "error": "ios_analyzer not importable",
        }

    if not file_path or not os.path.exists(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.ios.ios_analyzer import IOSAnalyzer

        analyzer = IOSAnalyzer()
        result = analyzer.analyze_file(file_path)

        # AnalysisResult 可能是统一框架类 (有 to_dict) 或本地 stub (仅 __dict__);
        # 两者都转为可 JSON 序列化的 dict, 避免 LangGraph 工具序列化失败。
        # 不可序列化字段不静默丢弃 — 记录到 omitted_fields 供调用方感知数据缺失。
        omitted_fields: list = []
        if hasattr(result, "to_dict"):
            result_payload = result.to_dict()
        elif hasattr(result, "__dict__"):
            result_payload = {}
            for k, v in vars(result).items():
                if k.startswith("_"):
                    continue
                if _is_json_safe(v):
                    result_payload[k] = v
                else:
                    omitted_fields.append({"field": k, "type": type(v).__name__})
        else:
            result_payload = str(result)

        return {
            "backend_status": "real",
            "file_path": file_path,
            "result": result_payload,
            **({"omitted_fields": omitted_fields} if omitted_fields else {}),
        }
    except Exception as e:
        logger.warning("analyze_ios_app failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
