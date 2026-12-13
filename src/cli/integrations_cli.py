"""CLI commands for integrations module"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from src.analyzers_unified.integrations.brand_marketing import BrandMarketingManager
from src.analyzers_unified.integrations.case_manager import (
    AuthorizationScope,
    CaseManager,
    CaseScope,
)
from src.analyzers_unified.integrations.compliance_readiness import (
    ComplianceFramework,
    ComplianceReadinessManager,
)
from src.analyzers_unified.integrations.field_journal import FieldJournal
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
from src.analyzers_unified.integrations.rule_registry import RuleRegistry
from src.analyzers_unified.integrations.sales_enablement import SalesEnablementManager
from src.analyzers_unified.integrations.security_training import SecurityTrainingManager
from src.analyzers_unified.integrations.status_page import StatusPageManager
from src.analyzers_unified.integrations.toolchain_bootstrap import ToolchainBootstrap
from src.analyzers_unified.integrations.white_label import WhiteLabelManager


def add_integrations_subparser(subparsers: Any) -> None:
    """添加集成子命令"""
    integ_parser = subparsers.add_parser("integrations", help="集成管理命令")
    integ_sub = integ_parser.add_subparsers(dest="integrations_cmd")

    # Case management
    case_parser = integ_sub.add_parser("case", help="案例管理")
    case_sub = case_parser.add_subparsers(dest="case_cmd")
    case_sub.add_parser("list", help="列出案例")
    case_create = case_sub.add_parser("create", help="创建案例")
    case_create.add_argument("--title", required=True)
    case_create.add_argument("--description", required=True)
    case_create.add_argument("--scope", default="analysis")
    case_create.add_argument("--format", default="")

    # Compliance
    comp_parser = integ_sub.add_parser("compliance", help="合规就绪")
    comp_sub = comp_parser.add_subparsers(dest="compliance_cmd")
    comp_sub.add_parser("report", help="合规就绪报告")
    comp_sub.add_parser("gaps", help="合规差距")
    fw_parser = comp_sub.add_parser("framework", help="框架就绪")
    fw_parser.add_argument("framework", choices=["soc2", "gdpr", "fedramp", "iso27001"])

    # Pricing
    integ_sub.add_parser("pricing", help="显示定价")

    # Rules
    rules_parser = integ_sub.add_parser("rules", help="规则注册表")
    rules_sub = rules_parser.add_subparsers(dest="rules_cmd")
    rules_sub.add_parser("list", help="列出规则")
    rules_search = rules_sub.add_parser("search", help="搜索规则")
    rules_search.add_argument("query")

    # Training
    train_parser = integ_sub.add_parser("training", help="安全培训")
    train_sub = train_parser.add_subparsers(dest="training_cmd")
    train_sub.add_parser("list", help="列出培训模块")

    # Status
    integ_sub.add_parser("status", help="系统状态")

    # Regions
    regions_parser = integ_sub.add_parser("regions", help="多区域")
    regions_sub = regions_parser.add_subparsers(dest="regions_cmd")
    regions_sub.add_parser("list", help="列出区域")

    # Toolchain
    integ_sub.add_parser("toolchain", help="工具链检查")

    # GTM
    integ_sub.add_parser("gtm", help="GTM策略")

    # Battle cards
    integ_sub.add_parser("battle-cards", help="竞品battle cards")

    # Marketplace
    mp_parser = integ_sub.add_parser("marketplace", help="Marketplace上架")
    mp_sub = mp_parser.add_subparsers(dest="marketplace_cmd")
    mp_sub.add_parser("list", help="列出平台")
    mp_platform = mp_sub.add_parser("show", help="显示平台上架材料")
    mp_platform.add_argument("platform", choices=["aws", "gcp", "azure", "github"])

    # White label
    wl_parser = integ_sub.add_parser("whitelabel", help="白标配置")
    wl_parser.add_argument("--partner-id", default="default")

    # Funding readiness
    funding_parser = integ_sub.add_parser("funding", help="融资准备")
    funding_sub = funding_parser.add_subparsers(dest="funding_cmd")
    funding_sub.add_parser("pitch", help="生成pitch deck内容")
    funding_sub.add_parser("investor", help="投资者摘要")
    funding_sub.add_parser("data-room", help="数据室索引")

    # Partner ecosystem
    partner_parser = integ_sub.add_parser("partners", help="合作伙伴生态")
    partner_sub = partner_parser.add_subparsers(dest="partners_cmd")
    partner_sub.add_parser("summary", help="生态摘要")
    partner_sub.add_parser("list", help="列出合作伙伴")
    partner_benefits = partner_sub.add_parser("benefits", help="合作伙伴权益")
    partner_benefits.add_argument("--tier", default="gold")

    # Brand marketing
    brand_parser = integ_sub.add_parser("brand", help="品牌营销")
    brand_sub = brand_parser.add_subparsers(dest="brand_cmd")
    brand_sub.add_parser("summary", help="营销摘要")
    brand_sub.add_parser("guidelines", help="品牌指南")
    brand_sub.add_parser("calendar", help="内容日历")
    brand_sub.add_parser("seo", help="SEO策略")
    brand_sub.add_parser("community", help="社区策略")


def handle_integrations_command(args: Any) -> int:
    """处理集成命令"""
    cmd = getattr(args, "integrations_cmd", None)
    if not cmd:
        print("Usage: sentinel integrations <command> [options]")
        return 1

    if cmd == "case":
        return _handle_case(args)
    elif cmd == "compliance":
        return _handle_compliance(args)
    elif cmd == "pricing":
        return _handle_pricing(args)
    elif cmd == "rules":
        return _handle_rules(args)
    elif cmd == "training":
        return _handle_training(args)
    elif cmd == "status":
        return _handle_status(args)
    elif cmd == "regions":
        return _handle_regions(args)
    elif cmd == "toolchain":
        return _handle_toolchain(args)
    elif cmd == "gtm":
        return _handle_gtm(args)
    elif cmd == "battle-cards":
        return _handle_battle_cards(args)
    elif cmd == "marketplace":
        return _handle_marketplace(args)
    elif cmd == "whitelabel":
        return _handle_whitelabel(args)
    elif cmd == "funding":
        return _handle_funding(args)
    elif cmd == "partners":
        return _handle_partners(args)
    elif cmd == "brand":
        return _handle_brand(args)
    else:
        print(f"Unknown integrations command: {cmd}")
        return 1


def _handle_case(args: Any) -> int:
    mgr = CaseManager()
    case_cmd = getattr(args, "case_cmd", None)
    if case_cmd == "list":
        cases = mgr.list_cases()
        for c in cases:
            print(f"{c.case_id} | {c.status.value} | {c.title}")
    elif case_cmd == "create":
        scope = AuthorizationScope(scope=CaseScope(args.scope))
        case = mgr.create_case(args.title, args.description, scope, format=args.format)
        print(json.dumps(mgr.to_dict(case), indent=2))
    else:
        print("Usage: sentinel integrations case <list|create>")
    return 0


def _handle_compliance(args: Any) -> int:
    mgr = ComplianceReadinessManager.load_default()
    comp_cmd = getattr(args, "compliance_cmd", None)
    if comp_cmd == "report":
        print(json.dumps(mgr.get_readiness_report(), indent=2))
    elif comp_cmd == "gaps":
        gaps = mgr.identify_gaps()
        for g in gaps:
            print(f"{g.control_id} | {g.severity} | {g.description[:80]}")
    elif comp_cmd == "framework":
        fw = ComplianceFramework(args.framework)
        score = mgr.get_readiness_score(fw)
        print(f"Framework: {args.framework}")
        print(f"Readiness: {score}%")
    return 0


def _handle_pricing(args: Any) -> int:
    for plan in PricingPageGenerator.PLANS:
        print(f"\n{plan['name']} — {plan['price_display']}/{plan['period']}")
        print(f"  {plan['description']}")
        for f in plan["features"][:5]:
            print(f"  ✓ {f}")
    return 0


def _handle_rules(args: Any) -> int:
    registry = RuleRegistry.load_default()
    rules_cmd = getattr(args, "rules_cmd", None)
    if rules_cmd == "list":
        for r in registry.list_rules():
            print(f"{r.rule_id} | {r.severity.value} | {r.name} | {r.cwe_id}")
    elif rules_cmd == "search":
        results = registry.search(args.query)
        for r in results:
            print(f"{r.rule_id} | {r.name}")
    return 0


def _handle_training(args: Any) -> int:
    mgr = SecurityTrainingManager.load_default()
    train_cmd = getattr(args, "training_cmd", None)
    if train_cmd == "list":
        for m in mgr.list_modules():
            print(f"{m.module_id} | {m.level.value} | {m.title} | {m.duration_min}min")
    return 0


def _handle_status(args: Any) -> int:
    mgr = StatusPageManager.load_default()
    print(f"Overall: {mgr.get_overall_status().value.upper()}")
    for s in mgr.services.values():
        print(f"  {s.name}: {s.status.value}")
    active = mgr.get_active_incidents()
    if active:
        print(f"\nActive incidents: {len(active)}")
    return 0


def _handle_regions(args: Any) -> int:
    mgr = MultiRegionManager.load_default()
    regions_cmd = getattr(args, "regions_cmd", None)
    if regions_cmd == "list":
        for r in mgr.list_regions():
            primary = " (PRIMARY)" if r.is_primary else ""
            print(f"{r.region.value} | {r.status} | {r.name}{primary}")
    return 0


def _handle_toolchain(args: Any) -> int:
    bootstrap = ToolchainBootstrap()
    result = bootstrap.check_all()
    print(f"Total: {result.total_tools}")
    print(f"Available: {result.available}")
    print(f"Missing: {result.missing}")
    print(
        f"Health: {result.available}/{result.total_tools} ({result.available / result.total_tools * 100:.1f}%)"
    )
    missing_required = bootstrap.get_missing_required()
    if missing_required:
        print("\nMissing required tools:")
        for t in missing_required:
            print(f"  {t.name}: {t.install_hint}")
    return 0


def _handle_gtm(args: Any) -> int:
    mgr = GTMStrategyManager.load_default()
    summary = mgr.get_strategy_summary()
    print(json.dumps(summary, indent=2))
    return 0


def _handle_battle_cards(args: Any) -> int:
    from src.analyzers_unified.integrations.sales_enablement import BattleCardType

    mgr = SalesEnablementManager.load_default()
    cards = mgr.list_battle_cards(BattleCardType.COMPETITOR)
    for c in cards:
        print(f"\n{'=' * 60}")
        print(f"{c.title} (vs {c.target})")
        print(f"{'=' * 60}")
        print("\nStrengths:")
        for s in c.strengths:
            print(f"  + {s}")
        print("\nWeaknesses:")
        for w in c.weaknesses:
            print(f"  - {w}")
        print("\nKey messages:")
        for m in c.key_messages:
            print(f"  → {m}")
        print(f"\nPricing: {c.pricing_comparison}")
    return 0


def _handle_marketplace(args: Any) -> int:
    mp_cmd = getattr(args, "marketplace_cmd", None)
    if mp_cmd == "list":
        listings = MarketplaceListingGenerator.generate_all_listings()
        for l in listings:
            print(f"{l.platform.value} | {l.product_name} | {l.short_description}")
    elif mp_cmd == "show":
        mp = MarketplacePlatform(args.platform)
        if mp == MarketplacePlatform.AWS:
            listing = MarketplaceListingGenerator.generate_aws_listing()
        elif mp == MarketplacePlatform.GCP:
            listing = MarketplaceListingGenerator.generate_gcp_listing()
        elif mp == MarketplacePlatform.AZURE:
            listing = MarketplaceListingGenerator.generate_azure_listing()
        else:
            listing = MarketplaceListingGenerator.generate_github_listing()
        print(json.dumps(MarketplaceListingGenerator.to_dict(listing), indent=2))
    return 0


def _handle_whitelabel(args: Any) -> int:
    mgr = WhiteLabelManager.load_default()
    brand = mgr.get_brand(args.partner_id)
    if not brand:
        print(f"Brand not found: {args.partner_id}")
        return 1
    print(f"Partner: {brand.partner_id}")
    print(f"Display: {brand.display_name}")
    print(f"Domain: {brand.domain}")
    print(f"Primary: {brand.primary_color}")
    print(f"API: {brand.api_url}")
    print(f"Docs: {brand.docs_url}")
    return 0


def _handle_funding(args: Any) -> int:
    """融资准备命令"""
    mgr = FundingReadinessManager.load_default()
    fcmd = getattr(args, "funding_cmd", None)
    if fcmd == "pitch":
        pitch = mgr.generate_pitch_deck_content()
        for section, content in pitch.items():
            print(f"\n=== {section.upper()} ===")
            print(content)
    elif fcmd == "investor":
        summary = mgr.generate_investor_summary()
        print(json.dumps(summary, indent=2, default=str))
    elif fcmd == "data-room":
        index = mgr.generate_data_room_index()
        for item in index:
            print(item if isinstance(item, str) else json.dumps(item, default=str))
    else:
        print("Usage: sentinel integrations funding <pitch|investor|data-room>")
        return 1
    return 0


def _handle_partners(args: Any) -> int:
    """合作伙伴生态命令"""
    mgr = PartnerEcosystemManager.load_default()
    pcmd = getattr(args, "partners_cmd", None)
    if pcmd == "summary":
        summary = mgr.get_ecosystem_summary()
        print(json.dumps(summary, indent=2, default=str))
    elif pcmd == "list":
        for p in mgr.list_partners():
            print(p if isinstance(p, str) else json.dumps(p, default=str))
    elif pcmd == "benefits":
        benefits = mgr.generate_partner_program_benefits(args.tier)
        print(json.dumps(benefits, indent=2, default=str))
    else:
        print("Usage: sentinel integrations partners <summary|list|benefits>")
        return 1
    return 0


def _handle_brand(args: Any) -> int:
    """品牌营销命令"""
    mgr = BrandMarketingManager.load_default()
    bcmd = getattr(args, "brand_cmd", None)
    if bcmd == "summary":
        print(json.dumps(mgr.get_marketing_summary(), indent=2, default=str))
    elif bcmd == "guidelines":
        print(json.dumps(mgr.generate_brand_guidelines(), indent=2, default=str))
    elif bcmd == "calendar":
        for item in mgr.generate_content_calendar():
            print(item if isinstance(item, str) else json.dumps(item, default=str))
    elif bcmd == "seo":
        print(json.dumps(mgr.generate_seo_strategy(), indent=2, default=str))
    elif bcmd == "community":
        print(json.dumps(mgr.generate_community_strategy(), indent=2, default=str))
    else:
        print("Usage: sentinel integrations brand <summary|guidelines|calendar|seo|community>")
        return 1
    return 0
