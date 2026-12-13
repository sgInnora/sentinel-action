"""
Partner Ecosystem — 合作伙伴生态管理
======================================

对标: Snyk合作伙伴计划, Veracode渠道伙伴, Checkmarx合作伙伴
目标: 管理合作伙伴生态，包括MSP、集成商、技术伙伴、转销商
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


logger = logging.getLogger(__name__)


class PartnerType(StrEnum):
    MSP = "msp"  # Managed Service Provider
    INTEGRATOR = "integrator"
    RESELLER = "reseller"
    TECHNOLOGY = "technology"
    REFERRAL = "referral"
    OEM = "oem"


class PartnerStatus(StrEnum):
    PROSPECT = "prospect"
    ONBOARDED = "onboarded"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    TERMINATED = "terminated"


class PartnerTier(StrEnum):
    REGISTERED = "registered"
    SILVER = "silver"
    GOLD = "gold"
    PLATINUM = "platinum"


@dataclass
class Partner:
    partner_id: str
    name: str
    partner_type: PartnerType
    tier: PartnerTier = PartnerTier.REGISTERED
    status: PartnerStatus = PartnerStatus.PROSPECT
    contact_name: str = ""
    contact_email: str = ""
    website: str = ""
    region: str = ""
    deal_registrations: int = 0
    revenue_share_pct: float = 0.0
    total_revenue: float = 0.0
    joined_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    last_activity: str = ""
    certifications: list[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class DealRegistration:
    deal_id: str
    partner_id: str
    customer_name: str
    deal_value: float
    status: str = "pending"  # pending, approved, rejected, won, lost
    registered_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    close_date: str = ""
    notes: str = ""


class PartnerEcosystemManager:
    """合作伙伴生态管理器"""

    def __init__(self) -> None:
        self.partners: dict[str, Partner] = {}
        self.deal_registrations: dict[str, DealRegistration] = {}

    def add_partner(self, partner: Partner) -> bool:
        self.partners[partner.partner_id] = partner
        return True

    def get_partner(self, partner_id: str) -> Partner | None:
        return self.partners.get(partner_id)

    def update_partner_status(self, partner_id: str, status: PartnerStatus) -> bool:
        p = self.partners.get(partner_id)
        if not p:
            return False
        p.status = status
        return True

    def update_partner_tier(self, partner_id: str, tier: PartnerTier) -> bool:
        p = self.partners.get(partner_id)
        if not p:
            return False
        p.tier = tier
        return True

    def list_partners(
        self,
        partner_type: PartnerType | None = None,
        status: PartnerStatus | None = None,
        tier: PartnerTier | None = None,
    ) -> list[Partner]:
        partners = list(self.partners.values())
        if partner_type:
            partners = [p for p in partners if p.partner_type == partner_type]
        if status:
            partners = [p for p in partners if p.status == status]
        if tier:
            partners = [p for p in partners if p.tier == tier]
        return partners

    def register_deal(
        self, partner_id: str, customer_name: str, deal_value: float, close_date: str = ""
    ) -> DealRegistration | None:
        """注册交易"""
        if partner_id not in self.partners:
            return None
        deal_id = f"DEAL-{len(self.deal_registrations) + 1:04d}"
        deal = DealRegistration(
            deal_id=deal_id,
            partner_id=partner_id,
            customer_name=customer_name,
            deal_value=deal_value,
            close_date=close_date,
        )
        self.deal_registrations[deal_id] = deal
        self.partners[partner_id].deal_registrations += 1
        return deal

    def approve_deal(self, deal_id: str) -> bool:
        deal = self.deal_registrations.get(deal_id)
        if not deal:
            return False
        deal.status = "approved"
        return True

    def close_deal_won(self, deal_id: str) -> bool:
        deal = self.deal_registrations.get(deal_id)
        if not deal:
            return False
        deal.status = "won"
        partner = self.partners.get(deal.partner_id)
        if partner:
            partner.total_revenue += deal.deal_value
            partner.last_activity = datetime.now(UTC).isoformat()
        return True

    def get_partner_revenue(self, partner_id: str) -> float:
        p = self.partners.get(partner_id)
        return p.total_revenue if p else 0.0

    def calculate_partner_payout(self, partner_id: str) -> dict:
        """计算合作伙伴分成"""
        p = self.partners.get(partner_id)
        if not p:
            return {}
        payout = p.total_revenue * p.revenue_share_pct / 100
        return {
            "partner_id": partner_id,
            "total_revenue": p.total_revenue,
            "revenue_share_pct": p.revenue_share_pct,
            "payout_amount": round(payout, 2),
        }

    def get_ecosystem_summary(self) -> dict:
        """获取生态摘要"""
        by_type = {t.value: 0 for t in PartnerType}
        by_status = {s.value: 0 for s in PartnerStatus}
        by_tier = {t.value: 0 for t in PartnerTier}
        total_revenue = 0.0
        for p in self.partners.values():
            by_type[p.partner_type.value] += 1
            by_status[p.status.value] += 1
            by_tier[p.tier.value] += 1
            total_revenue += p.total_revenue
        return {
            "total_partners": len(self.partners),
            "total_deals": len(self.deal_registrations),
            "total_revenue": round(total_revenue, 2),
            "by_type": by_type,
            "by_status": by_status,
            "by_tier": by_tier,
        }

    def generate_partner_program_benefits(self, tier: PartnerTier) -> list[str]:
        """生成合作伙伴计划权益"""
        benefits = {
            PartnerTier.REGISTERED: [
                "Access to partner portal",
                "Technical documentation",
                "Community support",
                "10% revenue share",
            ],
            PartnerTier.SILVER: [
                "All Registered benefits",
                "Co-marketing fund ($5K/quarter)",
                "Technical training (2 seats)",
                "15% revenue share",
                "Deal registration protection",
            ],
            PartnerTier.GOLD: [
                "All Silver benefits",
                "Co-marketing fund ($15K/quarter)",
                "Technical training (5 seats)",
                "20% revenue share",
                "Dedicated partner manager",
                "Early access to features",
            ],
            PartnerTier.PLATINUM: [
                "All Gold benefits",
                "Co-marketing fund ($50K/quarter)",
                "Technical training (unlimited)",
                "25% revenue share",
                "Executive sponsor",
                "Joint roadmap planning",
                "White-label option",
            ],
        }
        return benefits.get(tier, [])

    @classmethod
    def load_default(cls) -> PartnerEcosystemManager:
        """加载默认合作伙伴生态"""
        mgr = cls()
        mgr.add_partner(
            Partner(
                partner_id="P-001",
                name="SecurityPro MSP",
                partner_type=PartnerType.MSP,
                tier=PartnerTier.GOLD,
                status=PartnerStatus.ACTIVE,
                contact_name="John Smith",
                contact_email="john@securitypro.com",
                region="US-East",
                revenue_share_pct=20.0,
                certifications=["SOC2", "ISO27001"],
            )
        )
        mgr.add_partner(
            Partner(
                partner_id="P-002",
                name="TechIntegrate Ltd",
                partner_type=PartnerType.INTEGRATOR,
                tier=PartnerTier.SILVER,
                status=PartnerStatus.ACTIVE,
                contact_name="Jane Doe",
                contact_email="jane@techintegrate.com",
                region="EU-West",
                revenue_share_pct=15.0,
            )
        )
        mgr.add_partner(
            Partner(
                partner_id="P-003",
                name="GlobalResell Inc",
                partner_type=PartnerType.RESELLER,
                tier=PartnerTier.PLATINUM,
                status=PartnerStatus.ACTIVE,
                contact_name="Bob Wilson",
                contact_email="bob@globalresell.com",
                region="APAC",
                revenue_share_pct=25.0,
                certifications=["SOC2", "ISO27001", "FedRAMP"],
            )
        )
        return mgr
