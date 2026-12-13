"""
Sales Enablement — 销售赋能工具包
====================================

对标: Snyk sales enablement, Veracode sales tools
目标: 提供battle cards、demo scripts、onboarding材料
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


logger = logging.getLogger(__name__)


class BattleCardType(StrEnum):
    COMPETITOR = "competitor"
    OBJECTION = "objection"
    USE_CASE = "use_case"
    INDUSTRY = "industry"


@dataclass
class BattleCard:
    card_id: str
    card_type: BattleCardType
    title: str
    target: str
    overview: str = ""
    strengths: list[str] = field(default_factory=list)
    weaknesses: list[str] = field(default_factory=list)
    key_messages: list[str] = field(default_factory=list)
    objection_responses: list[dict] = field(default_factory=list)
    proof_points: list[str] = field(default_factory=list)
    pricing_comparison: str = ""


@dataclass
class DemoScript:
    script_id: str
    name: str
    target_audience: str
    duration_min: int = 15
    objective: str = ""
    steps: list[dict] = field(default_factory=list)
    talking_points: list[str] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)


@dataclass
class OnboardingChecklist:
    customer_name: str
    tier: str
    steps: list[dict] = field(default_factory=list)
    owner: str = ""
    due_date: str = ""
    status: str = "pending"


class SalesEnablementManager:
    """销售赋能管理器"""

    def __init__(self) -> None:
        self.battle_cards: dict[str, BattleCard] = {}
        self.demo_scripts: dict[str, DemoScript] = {}
        self.onboarding_templates: dict[str, OnboardingChecklist] = {}

    def add_battle_card(self, card: BattleCard) -> bool:
        self.battle_cards[card.card_id] = card
        return True

    def get_battle_card(self, card_id: str) -> BattleCard | None:
        return self.battle_cards.get(card_id)

    def add_demo_script(self, script: DemoScript) -> bool:
        self.demo_scripts[script.script_id] = script
        return True

    def add_onboarding_template(self, tier: str, checklist: OnboardingChecklist) -> bool:
        self.onboarding_templates[tier] = checklist
        return True

    def get_onboarding_template(self, tier: str) -> OnboardingChecklist | None:
        return self.onboarding_templates.get(tier)

    def list_battle_cards(self, card_type: BattleCardType | None = None) -> list[BattleCard]:
        cards = list(self.battle_cards.values())
        if card_type:
            cards = [c for c in cards if c.card_type == card_type]
        return cards

    def generate_roi_calculator(self, current_costs: dict, innora_costs: dict) -> dict:
        """生成ROI计算器"""
        current_total = sum(current_costs.values())
        innora_total = sum(innora_costs.values())
        savings = current_total - innora_total
        roi_pct = (savings / current_total * 100) if current_total > 0 else 0
        return {
            "current_annual_cost": current_total,
            "innora_annual_cost": innora_total,
            "annual_savings": savings,
            "roi_percentage": round(roi_pct, 1),
            "payback_months": round(innora_total / savings * 12, 1) if savings > 0 else 0,
            "breakdown": {
                "current": current_costs,
                "innora": innora_costs,
            },
        }

    @classmethod
    def load_default(cls) -> SalesEnablementManager:
        """加载默认销售赋能材料"""
        mgr = cls()

        # 竞品battle cards
        mgr.add_battle_card(
            BattleCard(
                card_id="BC-SNYK",
                card_type=BattleCardType.COMPETITOR,
                title="vs Snyk",
                target="Snyk",
                overview="Snyk is developer-first SAST/SCA, source-code only",
                strengths=[
                    "Developer-first UX",
                    "IDE plugins",
                    "CI/CD integration",
                    "$7.4B valuation",
                ],
                weaknesses=[
                    "No binary analysis",
                    "No MASVS",
                    "Single AI model",
                    "No case management",
                ],
                key_messages=[
                    "Snyk is source-only; Innora covers binaries (APK/ELF/PE/Mach-O)",
                    "Innora has 6-way AI voting; Snyk has limited AI",
                    "Innora has MASVS 8/8; Snyk has none",
                    "Innora has case-driven lifecycle; Snyk doesn't",
                ],
                objection_responses=[
                    {
                        "objection": "We already use Snyk",
                        "response": "Innora complements Snyk for binary analysis. Many customers use both.",
                    },
                    {
                        "objection": "Snyk is cheaper per dev",
                        "response": "Innora includes binary analysis that Snyk can't do. Compare total cost of ownership.",
                    },
                ],
                proof_points=[
                    "950 tools vs Snyk's ~4 products",
                    "MASVS 8/8 vs 0",
                    "6-way AI vs single",
                ],
                pricing_comparison="Snyk $25-105/dev/mo vs Innora $1.8-11K/mo (includes binary)",
            )
        )

        mgr.add_battle_card(
            BattleCard(
                card_id="BC-VERACODE",
                card_type=BattleCardType.COMPETITOR,
                title="vs Veracode",
                target="Veracode",
                overview="Veracode is enterprise SAST, 11x Gartner Leader",
                strengths=[
                    "11x Gartner Leader",
                    "SOC2/ISO27001/FedRAMP",
                    "2000+ customers",
                    "Enterprise sales",
                ],
                weaknesses=["No binary analysis", "No AI", "No MASVS", "Expensive"],
                key_messages=[
                    "Veracode is source-only; Innora covers binaries",
                    "Innora has AI-driven analysis; Veracode doesn't",
                    "Innora is more affordable ($11K vs $50-120K/year)",
                    "Innora has MASVS 8/8; Veracode has none",
                ],
                objection_responses=[
                    {
                        "objection": "Veracode is Gartner Leader",
                        "response": "Gartner covers source SAST. Innora covers binaries which Gartner doesn't evaluate yet.",
                    },
                    {
                        "objection": "We need SOC2",
                        "response": "SOC2 readiness in progress. We can start with a pilot while certification completes.",
                    },
                ],
                proof_points=["$11K/mo vs $50-120K/year", "950 tools", "6-way AI"],
                pricing_comparison="Veracode $50-120K/year vs Innora $132K/year Enterprise (includes binary+AI)",
            )
        )

        mgr.add_battle_card(
            BattleCard(
                card_id="BC-MOBSF",
                card_type=BattleCardType.COMPETITOR,
                title="vs MobSF",
                target="MobSF",
                overview="MobSF is open-source mobile security framework",
                strengths=["Free/open-source", "Python-based", "Active community"],
                weaknesses=[
                    "~50 tools vs 950",
                    "No AI",
                    "MASVS 5/8 vs 8/8",
                    "No SaaS",
                    "No case management",
                ],
                key_messages=[
                    "Innora has 950 tools vs MobSF's ~50",
                    "Innora has 6-way AI; MobSF has none",
                    "Innora has MASVS 8/8; MobSF has 5/8",
                    "Innora is SaaS; MobSF is self-hosted only",
                ],
                objection_responses=[
                    {
                        "objection": "MobSF is free",
                        "response": "Innora Free tier gives 10 scans/month. Pro adds AI, MASVS, and SaaS.",
                    },
                ],
                proof_points=["950 vs 50 tools", "MASVS 8/8 vs 5/8", "6-way AI vs none"],
                pricing_comparison="MobSF $0 vs Innora Free $0 (Pro $4.5K/mo for enterprise features)",
            )
        )

        # Demo scripts
        mgr.add_demo_script(
            DemoScript(
                script_id="DEMO-001",
                name="APK Security Analysis Demo",
                target_audience="Mobile AppSec Team",
                duration_min=15,
                objective="Show comprehensive APK analysis with AI",
                steps=[
                    {"step": 1, "action": "Upload APK file", "duration": "1 min"},
                    {"step": 2, "action": "Run full scan (950 tools)", "duration": "3 min"},
                    {"step": 3, "action": "Review findings (CWE-mapped)", "duration": "3 min"},
                    {"step": 4, "action": "Show MASVS compliance report", "duration": "2 min"},
                    {"step": 5, "action": "Demonstrate AI fix suggestion", "duration": "3 min"},
                    {"step": 6, "action": "Show case management", "duration": "3 min"},
                ],
                talking_points=[
                    "950 tools is the most comprehensive coverage",
                    "6-way AI voting ensures accuracy",
                    "MASVS 8/8 is unique in the market",
                    "Case management provides audit trail",
                ],
                prerequisites=["Sample APK file", "API key", "Demo dashboard"],
            )
        )

        mgr.add_demo_script(
            DemoScript(
                script_id="DEMO-002",
                name="CI/CD Integration Demo",
                target_audience="DevOps Team",
                duration_min=10,
                objective="Show seamless CI/CD integration",
                steps=[
                    {"step": 1, "action": "Show GitHub Actions config", "duration": "2 min"},
                    {"step": 2, "action": "Trigger scan on PR", "duration": "2 min"},
                    {"step": 3, "action": "Review SARIF in GitHub", "duration": "2 min"},
                    {"step": 4, "action": "Show auto-fix PR", "duration": "2 min"},
                    {"step": 5, "action": "Show security gate", "duration": "2 min"},
                ],
                talking_points=["SARIF integration", "Auto-fix PRs", "Security gates"],
                prerequisites=["GitHub repo", "Sentinel GitHub Action"],
            )
        )

        # Onboarding templates
        mgr.add_onboarding_template(
            "starter",
            OnboardingChecklist(
                customer_name="",
                tier="Starter",
                steps=[
                    {"step": 1, "action": "Create account", "owner": "Customer"},
                    {"step": 2, "action": "Set up API key", "owner": "Customer"},
                    {"step": 3, "action": "Install CLI", "owner": "Customer"},
                    {"step": 4, "action": "Run first scan", "owner": "Customer"},
                    {"step": 5, "action": "Review report", "owner": "Customer"},
                    {"step": 6, "action": "Set up GitHub Actions", "owner": "Customer"},
                ],
                status="template",
            ),
        )

        mgr.add_onboarding_template(
            "enterprise",
            OnboardingChecklist(
                customer_name="",
                tier="Enterprise",
                steps=[
                    {"step": 1, "action": "Kickoff meeting", "owner": "AE + CSM"},
                    {"step": 2, "action": "SSO/SAML configuration", "owner": "IT + Customer"},
                    {"step": 3, "action": "Multi-tenant setup", "owner": "Engineering"},
                    {"step": 4, "action": "CI/CD integration", "owner": "DevOps"},
                    {"step": 5, "action": "Custom rules setup", "owner": "Security team"},
                    {"step": 6, "action": "Training session", "owner": "CSM"},
                    {"step": 7, "action": "First scan review", "owner": "Security team"},
                    {"step": 8, "action": "Quarterly review setup", "owner": "CSM"},
                ],
                status="template",
            ),
        )

        return mgr
