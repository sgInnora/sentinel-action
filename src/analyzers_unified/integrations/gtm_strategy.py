"""
GTM Strategy — 市场进入策略
================================

对标: Snyk PLG+企业销售, Veracode企业销售, Semgrep开源PLG
目标: 制定市场进入策略，包括目标客户、渠道、定价、销售流程
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


logger = logging.getLogger(__name__)


class GTMMotion(StrEnum):
    PLG = "plg"  # Product-Led Growth
    ENTERPRISE_SALES = "enterprise_sales"
    CHANNEL = "channel"
    COMMUNITY = "community"
    HYBRID = "hybrid"


class CustomerSegment(StrEnum):
    INDIVIDUAL_DEV = "individual_dev"
    SMALL_TEAM = "small_team"
    MID_ENTERPRISE = "mid_enterprise"
    LARGE_ENTERPRISE = "large_enterprise"
    GOVERNMENT = "government"
    MSP = "msp"  # Managed Service Provider


class SalesStage(StrEnum):
    AWARENESS = "awareness"
    INTEREST = "interest"
    EVALUATION = "evaluation"
    TRIAL = "trial"
    PURCHASE = "purchase"
    ONBOARDING = "onboarding"
    EXPANSION = "expansion"
    ADVOCACY = "advocacy"


@dataclass
class TargetCustomer:
    segment: CustomerSegment
    persona: str
    pain_points: list[str] = field(default_factory=list)
    buying_criteria: list[str] = field(default_factory=list)
    preferred_channels: list[str] = field(default_factory=list)
    budget_range: str = ""
    sales_cycle_weeks: int = 0


@dataclass
class ChannelStrategy:
    channel: str
    description: str
    target_segment: CustomerSegment
    cost_per_acquisition: str = ""
    expected_conversion: str = ""
    timeline: str = ""


@dataclass
class SalesPlay:
    name: str
    target_segment: CustomerSegment
    trigger: str
    value_prop: str
    key_messages: list[str] = field(default_factory=list)
    objection_handling: list[dict] = field(default_factory=list)
    success_metrics: list[str] = field(default_factory=list)


class GTMStrategyManager:
    """GTM策略管理器"""

    def __init__(self) -> None:
        self.target_customers: list[TargetCustomer] = []
        self.channels: list[ChannelStrategy] = []
        self.sales_plays: list[SalesPlay] = []

    def add_target_customer(self, customer: TargetCustomer) -> None:
        self.target_customers.append(customer)

    def add_channel(self, channel: ChannelStrategy) -> None:
        self.channels.append(channel)

    def add_sales_play(self, play: SalesPlay) -> None:
        self.sales_plays.append(play)

    def get_strategy_summary(self) -> dict:
        """获取策略摘要"""
        return {
            "motion": "Hybrid (PLG + Enterprise Sales)",
            "target_segments": [c.segment.value for c in self.target_customers],
            "channels": [c.channel for c in self.channels],
            "sales_plays": [p.name for p in self.sales_plays],
            "year_1_targets": {
                "free_users": 1000,
                "paid_customers": 10,
                "arr": 500000,
            },
            "year_3_targets": {
                "free_users": 10000,
                "paid_customers": 200,
                "arr": 20000000,
            },
        }

    def generate_sales_funnel(self) -> list[dict]:
        """生成销售漏斗"""
        return [
            {"stage": SalesStage.AWARENESS.value, "target": 10000, "conversion": "100%"},
            {"stage": SalesStage.INTEREST.value, "target": 2000, "conversion": "20%"},
            {"stage": SalesStage.EVALUATION.value, "target": 500, "conversion": "25%"},
            {"stage": SalesStage.TRIAL.value, "target": 200, "conversion": "40%"},
            {"stage": SalesStage.PURCHASE.value, "target": 50, "conversion": "25%"},
            {"stage": SalesStage.ONBOARDING.value, "target": 50, "conversion": "100%"},
            {"stage": SalesStage.EXPANSION.value, "target": 20, "conversion": "40%"},
            {"stage": SalesStage.ADVOCACY.value, "target": 10, "conversion": "50%"},
        ]

    def generate_pricing_strategy(self) -> dict:
        """生成定价策略"""
        return {
            "model": "Freemium + Subscription + Usage-based",
            "tiers": [
                {
                    "name": "Free",
                    "price": "$0",
                    "target": "Individual developers",
                    "goal": "PLG acquisition",
                },
                {
                    "name": "Starter",
                    "price": "$1,800/mo",
                    "target": "Small teams",
                    "goal": "Convert free users",
                },
                {
                    "name": "Professional",
                    "price": "$4,500/mo",
                    "target": "Mid-size enterprise",
                    "goal": "Primary revenue",
                },
                {
                    "name": "Enterprise",
                    "price": "$11,000/mo",
                    "target": "Large enterprise",
                    "goal": "Key accounts",
                },
                {
                    "name": "Sovereign",
                    "price": "$250K/yr",
                    "target": "Government",
                    "goal": "Strategic accounts",
                },
            ],
            "regional_pricing": True,
            "annual_discount": "20%",
            "overage_pricing": "Per-scan after quota",
        }

    def generate_competitive_positioning(self) -> dict:
        """生成竞争定位"""
        return {
            "positioning": "The only AI-driven multi-format security analysis platform",
            "category": "Application Security Testing (AST) + Binary Analysis",
            "differentiators": [
                "Only multi-format (APK/ELF/PE/Mach-O/firmware)",
                "Only 6-way AI multi-model voting",
                "Only MASVS 2.1 8/8 full coverage",
                "Only case-driven analysis lifecycle",
                "Only automated exploit verification with execution proof",
            ],
            "vs_snyk": "Snyk is source-only; Innora covers binaries + source",
            "vs_veracode": "Veracode is source-only; Innora covers binaries + source + AI",
            "vs_mobsf": "MobSF is basic; Innora has 950 tools + AI + MASVS 8/8",
            "vs_semgrep": "Semgrep is source-only; Innora covers binaries + AI",
        }

    def generate_launch_plan(self) -> list[dict]:
        """生成发布计划"""
        return [
            {
                "phase": "Phase 1: Foundation",
                "timeline": "Month 1-3",
                "activities": [
                    "Public benchmark release",
                    "Documentation site launch",
                    "Free tier launch",
                    "GitHub presence",
                ],
            },
            {
                "phase": "Phase 2: PLG",
                "timeline": "Month 3-6",
                "activities": [
                    "AWS/GCP Marketplace listing",
                    "VS Code plugin release",
                    "Community building",
                    "Content marketing (blog, CVE research)",
                ],
            },
            {
                "phase": "Phase 3: Enterprise",
                "timeline": "Month 6-12",
                "activities": [
                    "Enterprise sales team",
                    "Partner program",
                    "Conference talks (Black Hat, DEF CON)",
                    "Gartner/Forrester briefing",
                ],
            },
            {
                "phase": "Phase 4: Scale",
                "timeline": "Month 12-24",
                "activities": [
                    "Multi-region deployment",
                    "SOC2/ISO27001 certification",
                    "Series A funding",
                    "Channel partner program",
                ],
            },
        ]

    @classmethod
    def load_default(cls) -> GTMStrategyManager:
        """加载默认GTM策略"""
        mgr = cls()

        mgr.add_target_customer(
            TargetCustomer(
                segment=CustomerSegment.INDIVIDUAL_DEV,
                persona="Security Researcher / Indie Developer",
                pain_points=["Need binary analysis without expensive tools", "Want AI assistance"],
                buying_criteria=["Free tier", "Easy setup", "Good docs"],
                preferred_channels=["GitHub", "Documentation", "Community"],
                budget_range="$0-50/month",
                sales_cycle_weeks=0,
            )
        )
        mgr.add_target_customer(
            TargetCustomer(
                segment=CustomerSegment.SMALL_TEAM,
                persona="AppSec Team Lead (5-20 devs)",
                pain_points=["Need CI/CD integration", "Budget constraints"],
                buying_criteria=["GitHub Actions", "SARIF", "Affordable"],
                preferred_channels=["Marketplace", "Content", "Webinars"],
                budget_range="$1-5K/month",
                sales_cycle_weeks=4,
            )
        )
        mgr.add_target_customer(
            TargetCustomer(
                segment=CustomerSegment.MID_ENTERPRISE,
                persona="Director of Application Security",
                pain_points=["Need multi-format coverage", "Compliance requirements"],
                buying_criteria=["MASVS compliance", "Multi-tenant", "SSO"],
                preferred_channels=["Direct sales", "Partners", "Conferences"],
                budget_range="$5-15K/month",
                sales_cycle_weeks=12,
            )
        )
        mgr.add_target_customer(
            TargetCustomer(
                segment=CustomerSegment.LARGE_ENTERPRISE,
                persona="CISO / VP Security",
                pain_points=["Need enterprise-grade", "Audit requirements"],
                buying_criteria=["SOC2", "SLA", "Custom rules", "White-label"],
                preferred_channels=["Direct sales", "Analyst relations"],
                budget_range="$15-50K/month",
                sales_cycle_weeks=24,
            )
        )
        mgr.add_target_customer(
            TargetCustomer(
                segment=CustomerSegment.GOVERNMENT,
                persona="Government Security Officer",
                pain_points=["Air-gapped deployment", "Data sovereignty"],
                buying_criteria=["FedRAMP", "STIX/TAXII", "Offline"],
                preferred_channels=["GSA Schedule", "Direct"],
                budget_range="$250K+/year",
                sales_cycle_weeks=52,
            )
        )

        mgr.add_channel(
            ChannelStrategy(
                "GitHub Open Source",
                "Open source core for PLG",
                CustomerSegment.INDIVIDUAL_DEV,
                "$0",
                "5% to paid",
                "Month 1",
            )
        )
        mgr.add_channel(
            ChannelStrategy(
                "AWS Marketplace",
                "Cloud marketplace listing",
                CustomerSegment.SMALL_TEAM,
                "$500",
                "3%",
                "Month 3",
            )
        )
        mgr.add_channel(
            ChannelStrategy(
                "Content Marketing",
                "Blog, CVE research, tutorials",
                CustomerSegment.SMALL_TEAM,
                "$200",
                "2%",
                "Month 1",
            )
        )
        mgr.add_channel(
            ChannelStrategy(
                "Direct Sales",
                "Enterprise sales team",
                CustomerSegment.MID_ENTERPRISE,
                "$5000",
                "25%",
                "Month 6",
            )
        )
        mgr.add_channel(
            ChannelStrategy(
                "Partner Program",
                "MSPs and integrators",
                CustomerSegment.LARGE_ENTERPRISE,
                "$3000",
                "20%",
                "Month 9",
            )
        )
        mgr.add_channel(
            ChannelStrategy(
                "Conference Talks",
                "Black Hat, DEF CON, OWASP",
                CustomerSegment.MID_ENTERPRISE,
                "$10000",
                "5%",
                "Month 6",
            )
        )

        mgr.add_sales_play(
            SalesPlay(
                name="PLG Conversion",
                target_segment=CustomerSegment.INDIVIDUAL_DEV,
                trigger="Free user hits scan limit",
                value_prop="Upgrade to Starter for 5x more scans + binary analysis",
                key_messages=[
                    "50 scans/month vs 10",
                    "Binary analysis included",
                    "GitHub Actions CI/CD",
                ],
                objection_handling=[
                    {"objection": "Too expensive", "response": "Compare to $15K/year Veracode"},
                    {
                        "objection": "Need approval",
                        "response": "Start with monthly, cancel anytime",
                    },
                ],
                success_metrics=[
                    "Free-to-paid conversion rate",
                    "Time to conversion",
                    "ARR per converted user",
                ],
            )
        )
        mgr.add_sales_play(
            SalesPlay(
                name="Enterprise Security Audit",
                target_segment=CustomerSegment.MID_ENTERPRISE,
                trigger="Annual security audit requirement",
                value_prop="Comprehensive multi-format analysis with MASVS compliance",
                key_messages=[
                    "950 tools coverage",
                    "MASVS 8/8 compliance",
                    "AI-driven analysis",
                    "Case management",
                ],
                objection_handling=[
                    {
                        "objection": "Already have Snyk",
                        "response": "Snyk is source-only; we cover binaries too",
                    },
                    {
                        "objection": "Need SOC2",
                        "response": "SOC2 readiness in progress, Q1 2027 target",
                    },
                ],
                success_metrics=["Deal size", "Sales cycle length", "Win rate vs competitors"],
            )
        )

        return mgr
