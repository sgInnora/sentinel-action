"""Integrations API Router"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from src.analyzers_unified.integrations.brand_marketing import BrandMarketingManager
from src.analyzers_unified.integrations.case_manager import (
    AuthorizationScope,
    CaseManager,
    CaseScope,
    CaseStatus,
)
from src.analyzers_unified.integrations.cicd_plugins import GitLabCIPlugin, JenkinsPlugin
from src.analyzers_unified.integrations.compliance_readiness import (
    ComplianceFramework,
    ComplianceReadinessManager,
)
from src.analyzers_unified.integrations.container_image_scanner import ContainerImageScanner
from src.analyzers_unified.integrations.field_journal import FieldJournal, JournalEntryType
from src.analyzers_unified.integrations.free_tier import FreeTierManager, Tier
from src.analyzers_unified.integrations.funding_readiness import FundingReadinessManager
from src.analyzers_unified.integrations.gtm_strategy import GTMStrategyManager
from src.analyzers_unified.integrations.marketplace_listing import (
    MarketplaceListingGenerator,
    MarketplacePlatform,
)
from src.analyzers_unified.integrations.multi_region import DataSovereignty, MultiRegionManager
from src.analyzers_unified.integrations.partner_ecosystem import PartnerEcosystemManager
from src.analyzers_unified.integrations.pricing_page import PricingPageGenerator
from src.analyzers_unified.integrations.rule_registry import (
    RuleCategory,
    RuleRegistry,
    RuleSeverity,
)
from src.analyzers_unified.integrations.sales_enablement import (
    BattleCardType,
    SalesEnablementManager,
)
from src.analyzers_unified.integrations.security_training import (
    SecurityTrainingManager,
    TrainingCategory,
    TrainingLevel,
)
from src.analyzers_unified.integrations.status_page import StatusPageManager

# 【c476 清理】WebhookManager/WebhookConfig import 已移除——替代: webhooks.py（c455）
from src.analyzers_unified.integrations.white_label import WhiteLabelManager
from src.api.services.auth import require_principal


logger = logging.getLogger(__name__)
# Measured 2026-11-24: every endpoint under /integrations answered anonymously — POST /cases created
# CASE-D6CBB7A3F602 with no credential. The router now requires a principal (JWT or API key); health
# and marketing-read style visibility lives elsewhere, so nothing legitimate loses access.
router = APIRouter(
    prefix="/integrations",
    tags=["integrations"],
    dependencies=[Depends(require_principal)],
)

_case_mgr = CaseManager()
_journal = FieldJournal()
_free_tier = FreeTierManager()
_rule_registry = RuleRegistry.load_default()
_compliance = ComplianceReadinessManager.load_default()
_training = SecurityTrainingManager.load_default()
_status = StatusPageManager.load_default()
_gtm = GTMStrategyManager.load_default()
_sales = SalesEnablementManager.load_default()
_marketplace = MarketplaceListingGenerator
_white_label = WhiteLabelManager.load_default()
_multi_region = MultiRegionManager.load_default()
_funding = FundingReadinessManager.load_default()
_partner = PartnerEcosystemManager.load_default()
_brand = BrandMarketingManager.load_default()
# 【c476 清理】旧内存态 WebhookManager 全局实例已移除——
# 替代: webhooks.py 中的 _webhook_manager（c455 实现）


class CreateCaseRequest(BaseModel):
    title: str
    description: str
    scope: str = "analysis"
    tenant_id: str = ""
    user_id: str = ""
    sample_path: str = ""
    sample_hash: str = ""
    format: str = ""


class JournalEntryRequest(BaseModel):
    entry_type: str = "note"
    case_id: str = ""
    tool: str = ""
    input_data: str = ""
    output_data: str = ""
    finding: str = ""
    cwe_id: str = ""
    severity: str = ""
    reasoning: str = ""


@router.post("/cases")
async def create_case(req: CreateCaseRequest) -> dict:
    scope = AuthorizationScope(
        scope=CaseScope(req.scope), tenant_id=req.tenant_id, user_id=req.user_id
    )
    case = _case_mgr.create_case(
        req.title, req.description, scope, req.sample_path, req.sample_hash, req.format
    )
    return _case_mgr.to_dict(case)


@router.get("/cases")
async def list_cases(status: str = "", tenant_id: str = "") -> list[dict]:
    case_status = CaseStatus(status) if status else None
    cases = _case_mgr.list_cases(status=case_status, tenant_id=tenant_id)
    return [_case_mgr.to_dict(c) for c in cases]


@router.get("/cases/{case_id}")
async def get_case(case_id: str) -> dict:
    case = _case_mgr.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return _case_mgr.to_dict(case)


@router.post("/cases/{case_id}/authorize")
async def authorize_case(case_id: str) -> dict:
    if not _case_mgr.authorize(case_id):
        raise HTTPException(status_code=403, detail="Authorization failed")
    return {"status": "authorized", "case_id": case_id}


@router.post("/cases/{case_id}/start")
async def start_case(case_id: str) -> dict:
    if not _case_mgr.start(case_id):
        raise HTTPException(status_code=400, detail="Cannot start case")
    return {"status": "running", "case_id": case_id}


@router.post("/cases/{case_id}/complete")
async def complete_case(case_id: str, findings_count: int = 0) -> dict:
    if not _case_mgr.complete(case_id, findings_count):
        raise HTTPException(status_code=400, detail="Cannot complete case")
    return {"status": "completed", "case_id": case_id, "findings_count": findings_count}


@router.post("/journal/entries")
async def add_journal_entry(req: JournalEntryRequest) -> dict:
    entry = _journal.add_entry(
        JournalEntryType(req.entry_type),
        case_id=req.case_id,
        tool=req.tool,
        input_data=req.input_data,
        output_data=req.output_data,
        finding=req.finding,
        cwe_id=req.cwe_id,
        severity=req.severity,
        reasoning=req.reasoning,
    )
    return entry.to_dict()


@router.get("/journal/entries")
async def get_journal_entries(case_id: str = "", entry_type: str = "") -> list[dict]:
    et = JournalEntryType(entry_type) if entry_type else None
    entries = _journal.get_entries(case_id=case_id, entry_type=et)
    return [e.to_dict() for e in entries]


@router.get("/journal/cases/{case_id}/timeline")
async def get_case_timeline(case_id: str) -> list[dict]:
    return _journal.get_case_timeline(case_id)


@router.get("/quota")
async def get_quota(tenant_id: str = "default", tier: str = "free") -> dict:
    t = Tier(tier)
    scan_check = _free_tier.check_scan_quota(tenant_id, t)
    api_check = _free_tier.check_api_quota(tenant_id, t)
    return {
        "tier": tier,
        "scan_quota": scan_check,
        "api_quota": api_check,
        "tier_info": _free_tier.get_tier_info(t),
    }


@router.get("/pricing")
async def get_pricing() -> dict:
    return {
        "plans": PricingPageGenerator.PLANS,
        "comparison": PricingPageGenerator.COMPARISON_TABLE,
    }


@router.get("/rules")
async def list_rules(category: str = "", severity: str = "", language: str = "") -> list[dict]:
    cat = RuleCategory(category) if category else None
    sev = RuleSeverity(severity) if severity else None
    rules = _rule_registry.list_rules(category=cat, severity=sev, language=language)
    return [
        {
            "rule_id": r.rule_id,
            "name": r.name,
            "category": r.category.value,
            "severity": r.severity.value,
            "cwe_id": r.cwe_id,
            "language": r.language,
        }
        for r in rules
    ]


@router.get("/rules/search")
async def search_rules(q: str = "") -> list[dict]:
    rules = _rule_registry.search(q)
    return [{"rule_id": r.rule_id, "name": r.name, "description": r.description} for r in rules]


@router.get("/compliance/readiness")
async def get_compliance_readiness() -> dict:
    return _compliance.get_readiness_report()


@router.get("/compliance/readiness/{framework}")
async def get_framework_readiness(framework: str) -> dict:
    fw = ComplianceFramework(framework)
    return {
        "framework": framework,
        "readiness_score": _compliance.get_readiness_score(fw),
        "controls": [
            {"control_id": c.control_id, "title": c.title, "status": c.status.value}
            for c in _compliance.list_controls(framework=fw)
        ],
    }


@router.get("/compliance/gaps")
async def get_compliance_gaps() -> list[dict]:
    gaps = _compliance.identify_gaps()
    return [
        {
            "control_id": g.control_id,
            "framework": g.framework.value,
            "description": g.description,
            "severity": g.severity,
            "remediation": g.remediation,
        }
        for g in gaps
    ]


@router.get("/training/modules")
async def list_training_modules(category: str = "", level: str = "") -> list[dict]:
    cat = TrainingCategory(category) if category else None
    lvl = TrainingLevel(level) if level else None
    modules = _training.list_modules(category=cat, level=lvl)
    return [
        {
            "module_id": m.module_id,
            "title": m.title,
            "category": m.category.value,
            "level": m.level.value,
            "duration_min": m.duration_min,
        }
        for m in modules
    ]


@router.get("/training/modules/{module_id}")
async def get_training_module(module_id: str) -> dict:
    module = _training.get_module(module_id)
    if not module:
        raise HTTPException(status_code=404, detail="Module not found")
    return {
        "module_id": module.module_id,
        "title": module.title,
        "description": module.description,
        "content": module.content,
        "cwe_ids": module.cwe_ids,
        "duration_min": module.duration_min,
    }


@router.get("/status")
async def get_status() -> dict:
    return {
        "overall_status": _status.get_overall_status().value,
        "services": [
            {"id": s.service_id, "name": s.name, "status": s.status.value}
            for s in _status.services.values()
        ],
        "active_incidents": len(_status.get_active_incidents()),
    }


@router.get("/regions")
async def list_regions(active_only: bool = False) -> list[dict]:
    regions = _multi_region.list_regions(active_only=active_only)
    return [
        {
            "region": r.region.value,
            "name": r.name,
            "status": r.status,
            "is_primary": r.is_primary,
            "load_pct": round(r.load_pct, 1),
        }
        for r in regions
    ]


@router.get("/regions/best")
async def get_best_region(sovereignty: str = "standard") -> dict:
    sov = DataSovereignty(sovereignty)
    best = _multi_region.get_best_region(sovereignty=sov)
    if not best:
        raise HTTPException(status_code=503, detail="No available regions")
    return {"region": best.region.value, "name": best.name, "api_url": best.api_url}


@router.get("/whitelabel")
async def get_whitelabel(partner_id: str = "default") -> dict:
    brand = _white_label.get_brand(partner_id)
    if not brand:
        raise HTTPException(status_code=404, detail="Brand not found")
    return {
        "partner_id": brand.partner_id,
        "display_name": brand.display_name,
        "primary_color": brand.primary_color,
        "api_url": brand.api_url,
        "docs_url": brand.docs_url,
    }


@router.get("/gtm/strategy")
async def get_gtm_strategy() -> dict:
    return _gtm.get_strategy_summary()


@router.get("/gtm/funnel")
async def get_sales_funnel() -> list[dict]:
    return _gtm.generate_sales_funnel()


@router.get("/gtm/positioning")
async def get_competitive_positioning() -> dict:
    return _gtm.generate_competitive_positioning()


@router.get("/sales/battle-cards")
async def get_battle_cards() -> list[dict]:
    cards = _sales.list_battle_cards(BattleCardType.COMPETITOR)
    return [
        {
            "card_id": c.card_id,
            "title": c.title,
            "target": c.target,
            "strengths": c.strengths,
            "weaknesses": c.weaknesses,
            "key_messages": c.key_messages,
        }
        for c in cards
    ]


@router.get("/sales/roi")
async def calculate_roi(current_cost: float = 0, innora_cost: float = 0) -> dict:
    return _sales.generate_roi_calculator(
        current_costs={"current": current_cost}, innora_costs={"innora": innora_cost}
    )


@router.get("/marketplace/listings")
async def get_marketplace_listings() -> list[dict]:
    listings = _marketplace.generate_all_listings()
    return [
        {
            "platform": l.platform.value,
            "product_name": l.product_name,
            "short_description": l.short_description,
        }
        for l in listings
    ]


@router.get("/marketplace/listings/{platform}")
async def get_marketplace_listing(platform: str) -> dict:
    mp = MarketplacePlatform(platform)
    if mp == MarketplacePlatform.AWS:
        listing = _marketplace.generate_aws_listing()
    elif mp == MarketplacePlatform.GCP:
        listing = _marketplace.generate_gcp_listing()
    elif mp == MarketplacePlatform.AZURE:
        listing = _marketplace.generate_azure_listing()
    elif mp == MarketplacePlatform.GITHUB:
        listing = _marketplace.generate_github_listing()
    else:
        raise HTTPException(status_code=400, detail="Unknown platform")
    return _marketplace.to_dict(listing)


@router.get("/funding/pitch-deck")
async def get_pitch_deck() -> dict:
    """获取融资 pitch deck 内容"""
    return _funding.generate_pitch_deck_content()


@router.get("/funding/investor-summary")
async def get_investor_summary() -> dict:
    """获取投资者摘要"""
    return _funding.generate_investor_summary()


@router.get("/funding/data-room")
async def get_data_room_index() -> list[dict]:
    """获取数据室索引"""
    return _funding.generate_data_room_index()


@router.get("/funding/projections")
async def get_funding_projections() -> list[dict]:
    """获取财务预测"""
    projections = _funding.projections
    return [p.__dict__ if hasattr(p, "__dict__") else p for p in projections]


@router.get("/partners/summary")
async def get_partner_ecosystem_summary() -> dict:
    """获取合作伙伴生态摘要"""
    return _partner.get_ecosystem_summary()


@router.get("/partners")
async def list_partners() -> list[dict]:
    """列出所有合作伙伴"""
    return [p.__dict__ if hasattr(p, "__dict__") else p for p in _partner.list_partners()]


@router.get("/partners/benefits")
async def get_partner_benefits(tier: str = "gold") -> list[str]:
    """获取合作伙伴计划权益 (按层级)"""
    try:
        return _partner.generate_partner_program_benefits(tier)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Unknown tier: {e}")


@router.get("/brand/summary")
async def get_brand_marketing_summary() -> dict:
    """获取品牌营销摘要"""
    return _brand.get_marketing_summary()


@router.get("/brand/guidelines")
async def get_brand_guidelines() -> dict:
    """获取品牌指南"""
    return _brand.generate_brand_guidelines()


@router.get("/brand/content-calendar")
async def get_content_calendar() -> list[dict]:
    """获取内容日历"""
    return _brand.generate_content_calendar()


@router.get("/brand/seo-strategy")
async def get_seo_strategy() -> dict:
    """获取 SEO 策略"""
    return _brand.generate_seo_strategy()


@router.get("/brand/community-strategy")
async def get_community_strategy() -> dict:
    """获取社区策略"""
    return _brand.generate_community_strategy()


# 【c476 清理】旧内存态 webhook 端点已移除——
# 替代: /api/v1/webhooks/*（c455 实现——配置持久化 + 租户隔离 +
# c475 投递日志持久化）。旧端点从未在 main.py 注册（死代码——
# API 不可达）——移除消除双路由维护成本与混淆风险。


@router.get("/cicd/gitlab-ci")
async def get_gitlab_ci_config() -> dict:
    """获取 GitLab CI 配置模板"""
    return {
        "config": GitLabCIPlugin().generate_gitlab_ci(),
        "mr_template": GitLabCIPlugin().generate_mr_template(),
    }


@router.get("/cicd/jenkins")
async def get_jenkins_config() -> dict:
    """获取 Jenkins 配置模板"""
    return {
        "jenkinsfile": JenkinsPlugin().generate_jenkinsfile(),
        "plugin_xml": JenkinsPlugin().generate_plugin_xml(),
    }


class ContainerScanRequest(BaseModel):
    file_path: str = "Dockerfile"
    content: str = ""


@router.post("/container/scan")
async def scan_container_image(req: ContainerScanRequest) -> dict:
    """扫描容器镜像 (Dockerfile)"""
    scanner = ContainerImageScanner()
    findings = scanner.scan_dockerfile(req.file_path, req.content)
    return {
        "findings": [f.__dict__ if hasattr(f, "__dict__") else f for f in findings],
        "summary": scanner.summary(),
    }


@router.get("/container/sbom")
async def get_container_sbom() -> dict:
    """获取容器 SBOM 示例"""
    scanner = ContainerImageScanner()
    return scanner.generate_sbom([])
