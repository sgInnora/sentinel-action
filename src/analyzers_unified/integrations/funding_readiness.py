"""
Funding Readiness — 融资准备工具
====================================

对标: Snyk $1.32B融资, Checkmarx $1.15B收购, Semgrep $204M融资
目标: 为融资准备材料，包括pitch deck、财务模型、市场分析
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


logger = logging.getLogger(__name__)


class FundingStage(StrEnum):
    PRE_SEED = "pre_seed"
    SEED = "seed"
    SERIES_A = "series_a"
    SERIES_B = "series_b"
    SERIES_C = "series_c"
    GROWTH = "growth"
    IPO = "ipo"


class PitchSection(StrEnum):
    PROBLEM = "problem"
    SOLUTION = "solution"
    MARKET = "market"
    PRODUCT = "product"
    TRACTION = "traction"
    BUSINESS_MODEL = "business_model"
    TEAM = "team"
    FINANCIALS = "financials"
    COMPETITION = "competition"
    ASK = "ask"


@dataclass
class MarketMetric:
    metric: str
    value: str
    source: str = ""


@dataclass
class CompetitorInfo:
    name: str
    funding: str = ""
    valuation: str = ""
    arr: str = ""
    customers: str = ""
    strengths: list[str] = field(default_factory=list)
    weaknesses: list[str] = field(default_factory=list)


@dataclass
class FinancialProjection:
    year: int
    arr_target: float
    customers_target: int
    burn_rate_monthly: float = 0.0
    runway_months: int = 0


class FundingReadinessManager:
    """融资准备管理器"""

    def __init__(self) -> None:
        self.market_metrics: list[MarketMetric] = []
        self.competitors: list[CompetitorInfo] = []
        self.projections: list[FinancialProjection] = []

    def add_market_metric(self, metric: str, value: str, source: str = "") -> None:
        self.market_metrics.append(MarketMetric(metric, value, source))

    def add_competitor(self, info: CompetitorInfo) -> None:
        self.competitors.append(info)

    def add_projection(self, projection: FinancialProjection) -> None:
        self.projections.append(projection)

    def generate_pitch_deck_content(self, stage: FundingStage = FundingStage.SEED) -> dict:
        """生成pitch deck内容"""
        ask_amount = {
            FundingStage.PRE_SEED: "$500K",
            FundingStage.SEED: "$2-5M",
            FundingStage.SERIES_A: "$10-15M",
            FundingStage.SERIES_B: "$30-50M",
            FundingStage.SERIES_C: "$50-100M",
        }.get(stage, "$TBD")

        return {
            "problem": {
                "title": "The Security Analysis Gap",
                "points": [
                    "Existing SAST tools (Semgrep, Snyk) only cover source code, not binaries",
                    "Mobile security tools (MobSF) lack AI-driven analysis",
                    "Binary analysis (IDA, Ghidra) requires manual expertise",
                    "No unified platform covers APK/ELF/PE/Mach-O/firmware",
                ],
            },
            "solution": {
                "title": "Innora-Sentinel: AI-Driven Multi-Format Security Analysis",
                "points": [
                    "950+ analysis tools across all binary formats",
                    "6-way AI multi-model voting (MLX+Ollama+Z.AI+Codex+GPT+Gemini)",
                    "MASVS 2.1 8/8 compliance coverage",
                    "Automated exploit verification with execution proof",
                    "Case-driven analysis lifecycle management",
                ],
            },
            "market": {
                "tam": "$7.6B (AST market by 2031, 26.7% CAGR)",
                "sam": "$3.2B (MAST market by 2028, 28.3% CAGR)",
                "som": "$100M (Year 3 target, 3% of SAM)",
                "metrics": [
                    {"metric": m.metric, "value": m.value, "source": m.source}
                    for m in self.market_metrics
                ],
            },
            "product": {
                "title": "Unified Security Analysis Platform",
                "features": [
                    "Multi-format: APK/ELF/PE/Mach-O/firmware",
                    "AI-driven: 6-way multi-model voting",
                    "SaaS: multi-tenant, API, CLI, IDE plugins",
                    "Compliance: MASVS/OWASP/PCI/NIST/ISO/CIS",
                    "Automation: Git auto-fix PR, AI fix verification",
                ],
            },
            "traction": {
                "status": "Pre-release beta v0.8.0",
                "metrics": [
                    "950 tools, 34K+ tests, 0 lint errors",
                    "28 new modules covering all competitive gaps",
                    "Docker deployment, health check 200",
                    "Precision 0.727, Recall 0.762 (benchmark)",
                ],
            },
            "business_model": {
                "pricing": "Freemium: Free → Starter $1.8K/mo → Pro $4.5K/mo → Enterprise $11K/mo → Sovereign $250K/yr",
                "metrics": "ARR per customer, scan volume, API usage",
            },
            "team": {
                "note": "Team details to be added",
            },
            "financials": {
                "projections": [
                    {"year": p.year, "arr": p.arr_target, "customers": p.customers_target}
                    for p in self.projections
                ],
            },
            "competition": {
                "competitors": [
                    {
                        "name": c.name,
                        "funding": c.funding,
                        "valuation": c.valuation,
                        "arr": c.arr,
                        "customers": c.customers,
                        "strengths": c.strengths,
                        "weaknesses": c.weaknesses,
                    }
                    for c in self.competitors
                ],
                "differentiation": [
                    "Only multi-format binary+source SAST",
                    "Only 6-way AI multi-model voting",
                    "Only MASVS 2.1 8/8 + IAST isolation",
                    "Only case-driven analysis lifecycle",
                ],
            },
            "ask": {
                "amount": ask_amount,
                "use_of_funds": [
                    "40% Engineering (expand format coverage, AI models)",
                    "30% Go-to-market (sales, marketing, partnerships)",
                    "20% Infrastructure (multi-region, compliance)",
                    "10% Operations (legal, finance, HR)",
                ],
            },
        }

    def generate_investor_summary(self) -> dict:
        """生成投资者摘要"""
        return {
            "company": "Innora-Sentinel",
            "stage": "Pre-release beta",
            "version": "0.8.0",
            "market_opportunity": {
                "tam": "$7.6B (AST by 2031)",
                "sam": "$3.2B (MAST by 2028)",
                "cagr": "26.7-28.3%",
            },
            "competitive_advantages": [
                "950 tools (most comprehensive)",
                "6-way AI voting (only multi-model)",
                "Multi-format (only APK/ELF/PE/Mach-O/firmware)",
                "MASVS 8/8 (only full coverage)",
                "Case-driven lifecycle (enterprise-grade)",
            ],
            "competitor_benchmarks": [
                {"name": c.name, "funding": c.funding, "valuation": c.valuation}
                for c in self.competitors
            ],
            "technical_validation": {
                "tests": "395 new tests, all passing",
                "lint": "0 errors",
                "modules": "28 new modules",
                "verification_rounds": "58 cross-validation rounds",
            },
            "generated_at": datetime.now(UTC).isoformat(),
        }

    def generate_data_room_index(self) -> list[dict]:
        """生成数据室索引"""
        return [
            {"category": "Company", "documents": ["Cap table", "Incorporation", "Bylaws"]},
            {
                "category": "Financial",
                "documents": ["P&L", "Balance sheet", "Cash flow", "Projections"],
            },
            {
                "category": "Product",
                "documents": ["Architecture", "Roadmap", "Benchmark results", "Test coverage"],
            },
            {
                "category": "Market",
                "documents": ["Market analysis", "Competitive analysis", "Customer research"],
            },
            {
                "category": "Legal",
                "documents": ["IP assignment", "Employment agreements", "Vendor contracts"],
            },
            {
                "category": "Technical",
                "documents": ["Code audit", "Security assessment", "Compliance readiness"],
            },
        ]

    @classmethod
    def load_default(cls) -> FundingReadinessManager:
        """加载默认融资数据"""
        mgr = cls()

        mgr.add_market_metric("AST Market 2025", "$1.83B", "MarketsandMarkets")
        mgr.add_market_metric("AST Market 2031", "$7.6B", "MarketsandMarkets")
        mgr.add_market_metric("AST CAGR", "26.7%", "MarketsandMarkets")
        mgr.add_market_metric("MAST Market 2023", "$0.9B", "MarketsandMarkets")
        mgr.add_market_metric("MAST Market 2028", "$3.2B", "MarketsandMarkets")
        mgr.add_market_metric("MAST CAGR", "28.3%", "MarketsandMarkets")

        mgr.add_competitor(
            CompetitorInfo(
                name="Snyk",
                funding="$1.32B",
                valuation="$7.4B",
                arr="~$322M",
                customers="2000+",
                strengths=["Developer-first", "IDE plugins", "CI/CD integration"],
                weaknesses=["No binary analysis", "No MASVS", "Single AI model"],
            )
        )
        mgr.add_competitor(
            CompetitorInfo(
                name="Veracode",
                funding="Acquired $950M",
                valuation="$950M",
                arr="N/A",
                customers="2000+",
                strengths=["11x Gartner Leader", "SOC2/ISO27001/FedRAMP", "Enterprise sales"],
                weaknesses=["No binary analysis", "No AI", "No MASVS"],
            )
        )
        mgr.add_competitor(
            CompetitorInfo(
                name="Checkmarx",
                funding="Acquired $1.15B",
                valuation="$1.15B",
                arr="N/A",
                customers="1700+",
                strengths=["Forrester highest", "White-label", "CxQL"],
                weaknesses=["No binary analysis", "Limited AI", "No MASVS"],
            )
        )
        mgr.add_competitor(
            CompetitorInfo(
                name="Semgrep",
                funding="$204M",
                valuation="N/A",
                arr="~$100M",
                customers="N/A",
                strengths=["Open source", "50+ languages", "30K+ rules"],
                weaknesses=["No binary analysis", "Challenger not Leader", "No MASVS"],
            )
        )

        mgr.add_projection(FinancialProjection(2026, 500000, 10, 100000, 18))
        mgr.add_projection(FinancialProjection(2027, 5000000, 50, 300000, 24))
        mgr.add_projection(FinancialProjection(2028, 20000000, 200, 800000, 30))
        mgr.add_projection(FinancialProjection(2029, 50000000, 500, 1500000, 36))

        return mgr
