"""
Marketplace Listing — Marketplace上架准备
================================================

对标: Checkmarx AWS Marketplace, Snyk AWS/GCP Marketplace
目标: 生成AWS/GCP/Azure Marketplace上架材料
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path


logger = logging.getLogger(__name__)


class MarketplacePlatform(StrEnum):
    AWS = "aws"
    GCP = "gcp"
    AZURE = "azure"
    GITHUB = "github"
    GITLAB = "gitlab"


class ListingStatus(StrEnum):
    DRAFT = "draft"
    SUBMITTED = "submitted"
    IN_REVIEW = "in_review"
    APPROVED = "approved"
    PUBLISHED = "published"
    REJECTED = "rejected"


@dataclass
class PricingOption:
    name: str
    description: str
    price_monthly: float
    price_yearly: float
    unit: str = "per month"
    features: list[str] = field(default_factory=list)


@dataclass
class MarketplaceListing:
    platform: MarketplacePlatform
    product_name: str
    short_description: str
    long_description: str
    categories: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)
    pricing_options: list[PricingOption] = field(default_factory=list)
    support_url: str = ""
    documentation_url: str = ""
    privacy_url: str = ""
    terms_url: str = ""
    logo_url: str = ""
    status: ListingStatus = ListingStatus.DRAFT
    submission_date: str = ""
    approval_date: str = ""


class MarketplaceListingGenerator:
    """Marketplace上架材料生成器"""

    PRODUCT_NAME = "Innora-Sentinel"
    SHORT_DESC = "AI-driven multi-format security analysis platform"
    LONG_DESC = """Innora-Sentinel is an AI-driven security analysis platform that provides comprehensive binary and source code security analysis across multiple formats (APK, ELF, PE, Mach-O, firmware).

Key Features:
- 950+ analysis tools across all binary formats
- 6-way AI multi-model voting (MLX+Ollama+Z.AI+Codex+GPT+Gemini)
- MASVS 2.1 8/8 compliance coverage
- Automated exploit verification with execution proof
- Case-driven analysis lifecycle management
- Multi-region deployment with data sovereignty
- White-label support for partners

Compliance: MASVS, OWASP Top 10, ASVS, PCI DSS, NIST 800-53, ISO 27001, CIS Controls, CWE Top 25, MITRE ATT&CK

Report Formats: SARIF 2.1, HTML, JSON, Markdown, CycloneDX SBOM, SPDX SBOM, VEX, CSAF
"""

    CATEGORIES = ["Security", "Application Security", "DevSecOps", "Compliance"]
    KEYWORDS = [
        "security",
        "sast",
        "dast",
        "iast",
        "sca",
        "binary analysis",
        "mobile security",
        "ai security",
        "compliance",
        "masvs",
        "owasp",
    ]

    PRICING = [
        PricingOption(
            "Free",
            "For individual developers",
            0,
            0,
            "per month",
            ["10 scans/month", "Basic analysis", "SARIF reports", "Community support"],
        ),
        PricingOption(
            "Starter",
            "For small teams",
            1800,
            18000,
            "per month",
            ["50 scans/month", "3 users", "Basic binary analysis", "GitHub Actions"],
        ),
        PricingOption(
            "Professional",
            "For mid-size teams",
            4500,
            48000,
            "per month",
            [
                "200 scans/month",
                "10 users",
                "Dynamic sandbox",
                "AI vuln discovery",
                "MASVS reports",
                "SSO/SAML",
            ],
        ),
        PricingOption(
            "Enterprise",
            "For large organizations",
            11000,
            120000,
            "per month",
            [
                "1000 scans/month",
                "25 users",
                "Full capabilities",
                "Multi-tenant",
                "Any CI/CD",
                "SLA 99.9%",
            ],
        ),
    ]

    @classmethod
    def generate_aws_listing(cls) -> MarketplaceListing:
        """生成AWS Marketplace上架材料"""
        return MarketplaceListing(
            platform=MarketplacePlatform.AWS,
            product_name=cls.PRODUCT_NAME,
            short_description=cls.SHORT_DESC,
            long_description=cls.LONG_DESC,
            categories=cls.CATEGORIES,
            keywords=cls.KEYWORDS,
            pricing_options=cls.PRICING,
            support_url="https://support.innora.ai",
            documentation_url="https://docs.innora.ai",
            privacy_url="https://innora.ai/privacy",
            terms_url="https://innora.ai/terms",
            logo_url="https://innora.ai/logo.png",
        )

    @classmethod
    def generate_gcp_listing(cls) -> MarketplaceListing:
        """生成GCP Marketplace上架材料"""
        return MarketplaceListing(
            platform=MarketplacePlatform.GCP,
            product_name=cls.PRODUCT_NAME,
            short_description=cls.SHORT_DESC,
            long_description=cls.LONG_DESC,
            categories=cls.CATEGORIES,
            keywords=cls.KEYWORDS,
            pricing_options=cls.PRICING,
            support_url="https://support.innora.ai",
            documentation_url="https://docs.innora.ai",
        )

    @classmethod
    def generate_azure_listing(cls) -> MarketplaceListing:
        """生成Azure Marketplace上架材料"""
        return MarketplaceListing(
            platform=MarketplacePlatform.AZURE,
            product_name=cls.PRODUCT_NAME,
            short_description=cls.SHORT_DESC,
            long_description=cls.LONG_DESC,
            categories=cls.CATEGORIES,
            keywords=cls.KEYWORDS,
            pricing_options=cls.PRICING,
            support_url="https://support.innora.ai",
            documentation_url="https://docs.innora.ai",
        )

    @classmethod
    def generate_github_listing(cls) -> MarketplaceListing:
        """生成GitHub Marketplace上架材料"""
        return MarketplaceListing(
            platform=MarketplacePlatform.GITHUB,
            product_name=cls.PRODUCT_NAME,
            short_description=cls.SHORT_DESC,
            long_description=cls.LONG_DESC,
            categories=["Developer Tools", "Security"],
            keywords=cls.KEYWORDS,
            pricing_options=cls.PRICING[:3],  # GitHub Marketplace typically fewer tiers
            support_url="https://support.innora.ai",
            documentation_url="https://docs.innora.ai",
        )

    @classmethod
    def generate_all_listings(cls) -> list[MarketplaceListing]:
        """生成所有平台上架材料"""
        return [
            cls.generate_aws_listing(),
            cls.generate_gcp_listing(),
            cls.generate_azure_listing(),
            cls.generate_github_listing(),
        ]

    @classmethod
    def to_dict(cls, listing: MarketplaceListing) -> dict:
        return {
            "platform": listing.platform.value,
            "product_name": listing.product_name,
            "short_description": listing.short_description,
            "long_description": listing.long_description,
            "categories": listing.categories,
            "keywords": listing.keywords,
            "pricing_options": [
                {
                    "name": p.name,
                    "description": p.description,
                    "price_monthly": p.price_monthly,
                    "price_yearly": p.price_yearly,
                    "unit": p.unit,
                    "features": p.features,
                }
                for p in listing.pricing_options
            ],
            "support_url": listing.support_url,
            "documentation_url": listing.documentation_url,
            "privacy_url": listing.privacy_url,
            "terms_url": listing.terms_url,
            "logo_url": listing.logo_url,
            "status": listing.status.value,
        }

    @classmethod
    def generate_submission_checklist(cls, platform: MarketplacePlatform) -> list[dict]:
        """生成提交检查清单"""
        common = [
            {"item": "Product name and description", "status": "ready"},
            {"item": "Pricing options defined", "status": "ready"},
            {"item": "Product logo (PNG, 512x512)", "status": "pending"},
            {"item": "Screenshots (min 3)", "status": "pending"},
            {"item": "Demo video (optional)", "status": "pending"},
            {"item": "Privacy policy URL", "status": "ready"},
            {"item": "Terms of service URL", "status": "ready"},
            {"item": "Support URL", "status": "ready"},
            {"item": "Documentation URL", "status": "ready"},
        ]

        platform_specific = {
            MarketplacePlatform.AWS: [
                {"item": "AWS seller account", "status": "pending"},
                {"item": "Tax information", "status": "pending"},
                {"item": "Banking information", "status": "pending"},
                {"item": "Product ID (AWS assigned)", "status": "pending"},
            ],
            MarketplacePlatform.GCP: [
                {"item": "GCP partner account", "status": "pending"},
                {"item": "Solution ready", "status": "pending"},
            ],
            MarketplacePlatform.AZURE: [
                {"item": "Microsoft partner account", "status": "pending"},
                {"item": "AppSource listing", "status": "pending"},
            ],
            MarketplacePlatform.GITHUB: [
                {"item": "GitHub App", "status": "pending"},
                {"item": "OAuth app", "status": "pending"},
            ],
        }

        return common + platform_specific.get(platform, [])

    @classmethod
    def save_listings(cls, output_dir: str) -> None:
        """保存所有上架材料"""
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        for listing in cls.generate_all_listings():
            filename = f"{listing.platform.value}_listing.json"
            (out / filename).write_text(
                json.dumps(cls.to_dict(listing), indent=2, ensure_ascii=False)
            )
            checklist = cls.generate_submission_checklist(listing.platform)
            (out / f"{listing.platform.value}_checklist.json").write_text(
                json.dumps(checklist, indent=2)
            )
