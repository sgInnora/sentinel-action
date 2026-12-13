"""SaaS Quota, Auth & API Key management router."""

import logging
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from src.api.services.saas_auth import (
    create_api_key,
    list_api_keys,
    revoke_api_key,
    rotate_api_key,
    verify_api_key,
)
from src.api.services.scan_repository import ScanRepository


logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1", tags=["quota"])


class QuotaResponse(BaseModel):
    plan: str
    scans_used: int
    scans_limit: int
    scans_remaining: int
    credits_used: int
    credits_limit: int
    credits_remaining: int


class ApiKeyCreateRequest(BaseModel):
    name: str = Field("default", max_length=100)


class ApiKeyResponse(BaseModel):
    id: str
    key: Optional[str] = None
    key_prefix: str
    name: str
    created_at: str
    last_used_at: Optional[str] = None


# 【c676 新增】使用统计响应模型
class UsageStatsResponse(BaseModel):
    """租户使用统计响应（【c676 新增】多租户管理增强——使用统计 API 化）。"""

    tenant_id: str
    period_days: int
    usage_by_meter: Dict[str, Dict[str, Any]]
    quota_by_meter: Dict[str, Dict[str, Any]]
    billing_info: Optional[Dict[str, Any]] = None


# 【c676 新增】配额管理请求/响应模型（admin）
class QuotaUpdateRequest(BaseModel):
    """配额更新请求（【c676 新增】多租户管理增强——配额管理 API 化——admin）。"""

    plan: Optional[str] = Field(None, description="套餐计划（free/pro/enterprise）")
    scans_limit: Optional[int] = Field(None, ge=0, description="扫描配额上限")
    credits_limit: Optional[int] = Field(None, ge=0, description="积分配额上限")


class QuotaUpdateResponse(BaseModel):
    """配额更新响应（【c676 新增】多租户管理增强——配额管理 API 化——admin）。"""

    tenant_id: str
    plan: str
    scans_limit: int
    scans_used: int
    credits_limit: int
    credits_used: int
    updated_at: str


# 【c676 新增】使用统计端点
@router.get("/me/usage", response_model=UsageStatsResponse)
async def get_usage_stats(
    days: int = Query(30, ge=1, le=365, description="统计周期（天）"),
    tenant_id: str = Depends(verify_api_key),
):
    """获取当前租户的使用统计（【c676 新增】多租户管理增强——使用统计 API 化）。

    返回按计量类型分组的用量统计与配额状态。
    """
    from src.analyzers_unified.business.usage_metering import get_metering

    metering = get_metering()
    meter = metering.get_meter(tenant_id)

    # 按计量类型分组的用量统计
    usage_summary = meter.get_usage_summary(days=days)
    usage_by_meter: Dict[str, Dict[str, Any]] = {}
    for meter_type_str, data in usage_summary.items():
        usage_by_meter[meter_type_str] = {
            "total": data.get("total", 0),
            "period_days": data.get("period_days", days),
        }

    # 按计量类型分组的配额状态
    quota_by_meter: Dict[str, Dict[str, Any]] = {}
    from src.analyzers_unified.business.usage_metering import MeterType

    for mt in MeterType:
        quota_check = meter.check_quota(mt)
        quota_by_meter[mt.value] = quota_check

    return UsageStatsResponse(
        tenant_id=tenant_id,
        period_days=days,
        usage_by_meter=usage_by_meter,
        quota_by_meter=quota_by_meter,
    )


# 【c676 新增】配额管理端点（admin）
@router.put("/admin/tenants/{tenant_id}/quota", response_model=QuotaUpdateResponse)
async def update_tenant_quota(
    tenant_id: str,
    req: QuotaUpdateRequest,
    caller_tenant_id: str = Depends(verify_api_key),
):
    """更新租户配额（【c676 新增】多租户管理增强——配额管理 API 化——admin）。

    权限检查（与 team.py 的 _check_admin_permission 同构——API key 路径）:
    - 仅允许 admin 更新自己租户的配额（tenant_id == caller_tenant_id）
    - 跨租户操作 → 403（租户级隔离）
    """
    # 权限检查: 租户级隔离——仅允许操作自己租户的配额
    if tenant_id != caller_tenant_id:
        raise HTTPException(
            status_code=403,
            detail=(
                f"Cross-tenant quota update forbidden: "
                f"caller_tenant={caller_tenant_id} != target_tenant={tenant_id}"
            ),
        )

    from datetime import UTC, datetime

    from src.api.services.db_models import SaasQuota

    with ScanRepository(tenant_id=tenant_id) as repo:
        # 确保配额行存在（不存在则创建默认配额）
        repo.check_quota()

        # 查找配额行
        quota_row = repo.db.query(SaasQuota).filter(SaasQuota.tenant_id == tenant_id).first()
        if quota_row is None:
            raise HTTPException(
                status_code=404,
                detail=f"Tenant quota row not found for tenant_id={tenant_id}",
            )

        # 应用更新
        if req.plan is not None:
            quota_row.plan = req.plan
        if req.scans_limit is not None:
            quota_row.scans_limit = req.scans_limit
        if req.credits_limit is not None:
            quota_row.credits_limit = req.credits_limit

        repo.db.commit()
        repo.db.refresh(quota_row)

        return QuotaUpdateResponse(
            tenant_id=tenant_id,
            plan=quota_row.plan,
            scans_limit=quota_row.scans_limit,
            scans_used=quota_row.scans_used or 0,
            credits_limit=quota_row.credits_limit or 0,
            credits_used=quota_row.credits_used or 0,
            updated_at=datetime.now(UTC).isoformat(),
        )


@router.get("/me/quota", response_model=QuotaResponse)
async def get_quota(tenant_id: str = Depends(verify_api_key)) -> Any:
    with ScanRepository(tenant_id=tenant_id) as repo:
        q = repo.check_quota()
        return QuotaResponse(
            plan=q["plan"],
            scans_used=q["scans_used"],
            scans_limit=q["scans_limit"],
            scans_remaining=max(0, q["scans_limit"] - q["scans_used"]),
            credits_used=q["credits_used"],
            credits_limit=q["credits_limit"],
            credits_remaining=max(0, q["credits_limit"] - q["credits_used"]),
        )


@router.post("/auth/keys", response_model=ApiKeyResponse, status_code=201)
async def create_key(req: ApiKeyCreateRequest, tenant_id: str = Depends(verify_api_key)) -> Any:
    """Create a new API key for the authenticated tenant."""
    result = create_api_key(tenant_id, req.name)
    return ApiKeyResponse(**result)


@router.get("/auth/keys", response_model=list[ApiKeyResponse])
async def list_keys(tenant_id: str = Depends(verify_api_key)) -> Any:
    return [ApiKeyResponse(**k) for k in list_api_keys(tenant_id)]


@router.delete("/auth/keys/{key_id}")
async def delete_key(key_id: str, tenant_id: str = Depends(verify_api_key)) -> Any:
    if not revoke_api_key(tenant_id, key_id):
        raise HTTPException(status_code=404, detail="Key not found")
    return {"status": "revoked"}


@router.post("/auth/keys/{key_id}/rotate", response_model=ApiKeyResponse, status_code=201)
async def rotate_key(
    key_id: str,
    req: ApiKeyCreateRequest,
    tenant_id: str = Depends(verify_api_key),
):
    """Rotate an API key: revoke the old key and create a new one atomically.

    【c448 新增】rotate 轮换端点——旧密钥立即失效 + 新密钥立即生效。
    轮换后旧密钥不再可用——调用方须立即更新为新密钥。
    """
    try:
        result = rotate_api_key(tenant_id, key_id, req.name)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e
    return ApiKeyResponse(**result)
