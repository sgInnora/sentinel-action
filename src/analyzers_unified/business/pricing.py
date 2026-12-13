"""
Pricing Model - 商业定价策略 (v2.0)
==================================

Sentinel 全球定价策略 - 基于5轮深度LLM分析

竞争对手基准:
- NowSecure: $15K-25K/app
- Zimperium: $30K+
- Mandiant: $50K-100K+
- MobSF: 免费-€100K

定位: 全球最全面的二进制分析SaaS平台
"""

from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional


class PlanTier(StrEnum):
    """订阅计划层级"""

    STARTER = "starter"
    PROFESSIONAL = "professional"
    ENTERPRISE = "enterprise"
    SOVEREIGN = "sovereign"


class BillingCycle(StrEnum):
    """计费周期"""

    MONTHLY = "monthly"
    YEARLY = "yearly"
    TWO_YEAR = "two_year"


class Region(StrEnum):
    """地理区域"""

    NORTH_AMERICA = "na"  # 北美
    WESTERN_EUROPE = "we"  # 西欧
    JAPAN_KOREA = "jk"  # 日韩
    SOUTHEAST_ASIA = "sea"  # 东南亚
    INDIA = "in"  # 印度
    MIDDLE_EAST = "me"  # 中东
    LATAM = "latam"  # 拉美
    AFRICA = "africa"  # 非洲


@dataclass
class TokenPackage:
    """Token包"""

    name: str
    tokens: int
    price: float
    validity_days: int

    @property
    def price_per_token(self) -> float:
        return self.price / self.tokens


# Token包定义
TOKEN_PACKAGES = {
    "micro": TokenPackage("Micro", 500, 400, 90),  # $0.80/token
    "standard": TokenPackage("Standard", 2500, 1500, 180),  # $0.60/token
    "bulk": TokenPackage("Bulk", 10000, 4000, 365),  # $0.40/token
    "enterprise": TokenPackage("Enterprise", 50000, 14000, 365),  # $0.28/token
}


# Token消耗矩阵
TOKEN_CONSUMPTION = {
    "static_basic": 5,  # 静态分析(基础)
    "static_deep": 15,  # 静态分析(深度)
    "dynamic_sandbox": 25,  # 动态沙箱
    "full_stack": 40,  # 全栈分析
    "firmware": 50,  # 固件分析
    "supply_chain": 80,  # 供应链审计
    "deobfuscation": 60,  # 反混淆/脱壳
    "compliance_report": 10,  # 合规报告
    "api_call": 1,  # API调用
    "incremental_rescan": 0.3,  # 增量重扫(倍数)
}


@dataclass
class PricingPlan:
    """定价计划"""

    tier: PlanTier
    name: str
    monthly_price: float
    yearly_price: float
    features: List[str]
    limits: Dict[str, Any]
    support_level: str
    sla_response: str
    description: str
    target_customer: str
    scan_quota_monthly: int
    overage_price: float

    def get_price(self, cycle: BillingCycle) -> float:
        """获取指定周期的价格"""
        if cycle == BillingCycle.MONTHLY:
            return self.monthly_price
        if cycle == BillingCycle.YEARLY:
            return self.yearly_price
        return self.yearly_price * 1.8  # 2年折扣

    def get_yearly_discount(self) -> float:
        """年付折扣率"""
        return (1 - self.yearly_price / (self.monthly_price * 12)) * 100


# 区域定价系数
REGIONAL_ADJUSTMENT = {
    Region.NORTH_AMERICA: 1.0,
    Region.WESTERN_EUROPE: 0.95,
    Region.JAPAN_KOREA: 1.0,
    Region.SOUTHEAST_ASIA: 0.65,
    Region.INDIA: 0.50,
    Region.MIDDLE_EAST: 1.15,
    Region.LATAM: 0.60,
    Region.AFRICA: 0.45,
}


# 定价计划定义 (基于5轮深度分析)
PRICING_PLANS = {
    PlanTier.STARTER: PricingPlan(
        tier=PlanTier.STARTER,
        name="Starter",
        monthly_price=1800,
        yearly_price=18000,
        features=[
            "基础静态二进制分析 (APK/ELF/PE)",
            "基础漏洞扫描",
            "基础报告生成 (PDF)",
            "3用户席位",
            "50次扫描/月",
            "SBOM基础格式",
            "GitHub Actions CI/CD",
            "OWASP合规映射",
            "社区支持",
        ],
        limits={
            "users": 3,
            "scans_per_month": 50,
            "file_size_mb": 500,
            "api_rate_limit": "100/hour",
            "concurrent_scans": 2,
            "firmware_analysis": False,
            "dynamic_sandbox": False,
            "ai_vuln_discovery": False,
            "custom_rules": False,
        },
        support_level="community",
        sla_response="48h 工单响应",
        description="适合独立开发者和小团队",
        target_customer="独立安全研究者/小型AppSec团队",
        scan_quota_monthly=50,
        overage_price=35,
    ),
    PlanTier.PROFESSIONAL: PricingPlan(
        tier=PlanTier.PROFESSIONAL,
        name="Professional",
        monthly_price=4500,
        yearly_price=48000,
        features=[
            "深度静态分析 + 自定义规则",
            "动态沙箱分析 (Frida)",
            "MASVS合规报告",
            "SBOM生成 (SPDX/CycloneDX)",
            "10用户席位",
            "200次扫描/月",
            "固件分析 (有限架构)",
            "AI漏洞发现 (基础)",
            "API访问 (标准吞吐)",
            "GitHub/GitLab/Jenkins CI/CD",
            "SIEM集成 (Splunk/Elastic)",
            "SSO/SAML",
            "Slack支持",
            "邮件支持",
            "季度培训 Webinar",
        ],
        limits={
            "users": 10,
            "scans_per_month": 200,
            "file_size_mb": 2000,
            "api_rate_limit": "1000/hour",
            "concurrent_scans": 5,
            "firmware_analysis": "limited",
            "dynamic_sandbox": True,
            "ai_vuln_discovery": True,
            "custom_rules": 5,
        },
        support_level="priority",
        sla_response="8h 工单 + 邮件响应",
        description="适合中型企业安全团队",
        target_customer="中型企业/金融科技/医疗",
        scan_quota_monthly=200,
        overage_price=25,
    ),
    PlanTier.ENTERPRISE: PricingPlan(
        tier=PlanTier.ENTERPRISE,
        name="Enterprise",
        monthly_price=11000,
        yearly_price=120000,
        features=[
            "完整TOP1分析能力",
            "深度静态 + 自定义规则 (无限)",
            "动态沙箱 (无限)",
            "固件分析 (全架构)",
            "AI漏洞发现 (高级)",
            "自动化反混淆/脱壳",
            "25用户席位",
            "1000次扫描/月",
            "API高吞吐",
            "任意CI/CD集成",
            "全主流SIEM集成",
            "多租户隔离",
            "SSO/SAML + CAC/PIV",
            "SaaS/私有云部署",
            "SOC2/ISO27001/PCI合规",
            "完整审计日志",
            "Slack + 季度复盘",
            "年度现场培训",
            "专属TAM",
            "SLA 99.9%",
        ],
        limits={
            "users": 25,
            "scans_per_month": 1000,
            "file_size_mb": 5000,
            "api_rate_limit": "unlimited",
            "concurrent_scans": 50,
            "firmware_analysis": True,
            "dynamic_sandbox": True,
            "ai_vuln_discovery": True,
            "custom_rules": -1,  # 无限
        },
        support_level="enterprise",
        sla_response="4h + Slack/Teams响应",
        description="适合大型企业安全运营",
        target_customer="大型企业/金融/医疗/政府",
        scan_quota_monthly=1000,
        overage_price=18,
    ),
    PlanTier.SOVEREIGN: PricingPlan(
        tier=PlanTier.SOVEREIGN,
        name="Sovereign",
        monthly_price=0,  # 仅年付
        yearly_price=250000,
        features=[
            "政府/国防级安全分析",
            "完全离线部署 (气隙环境)",
            "无限用户席位",
            "无限扫描",
            "无限API调用",
            "固件分析 + 定制硬件支持",
            "供应链深度审计",
            "合规报告 (STIX/TAXII)",
            "FedRAMP/CC/国防标准",
            "区块链锚定审计日志",
            "专属客户成功经理",
            "1h SLA响应 + 电话支持",
            "现场支持",
            "定制培训课程",
            "零日研究辅助",
            "定制规则引擎",
            "中国/欧盟数据主权",
        ],
        limits={
            "users": -1,
            "scans_per_month": -1,
            "file_size_mb": -1,
            "api_rate_limit": "unlimited",
            "concurrent_scans": -1,
            "firmware_analysis": True,
            "dynamic_sandbox": True,
            "ai_vuln_discovery": True,
            "custom_rules": -1,
        },
        support_level="sovereign",
        sla_response="1h + 专属TAM + 电话",
        description="政府/国防/关键基础设施",
        target_customer="政府/国防承包商/关键基础设施",
        scan_quota_monthly=-1,
        overage_price=0,
    ),
}


class PricingCalculator:
    """定价计算器"""

    def __init__(
        self,
        tier: PlanTier,
        cycle: BillingCycle = BillingCycle.YEARLY,
        region: Region = Region.NORTH_AMERICA,
    ):
        self.tier = tier
        self.cycle = cycle
        self.region = region
        self.plan = PRICING_PLANS[tier]

        # 应用区域调整
        self.regional_multiplier = REGIONAL_ADJUSTMENT.get(region, 1.0)

    def calculate_total(self, seats: int = None) -> float:
        """计算总价"""
        if seats is None:
            seats = self.plan.limits.get("users", 1)

        base_price = self.plan.get_price(self.cycle)

        # 团队折扣 (仅Enterprise以下)
        if self.tier != PlanTier.SOVEREIGN and seats > 1:
            if seats >= 50:
                discount = 0.70
            elif seats >= 20:
                discount = 0.80
            elif seats >= 10:
                discount = 0.90
            else:
                discount = 1.0
            base_price = base_price * seats * discount
        else:
            base_price = base_price * seats

        # 应用区域调整
        return base_price * self.regional_multiplier

    def calculate_with_tokens(
        self,
        token_package: str = None,
        token_count: int = 0,
    ) -> Dict[str, Any]:
        """计算含Token的价格"""
        total = self.calculate_total()

        token_info = {}
        if token_package and token_package in TOKEN_PACKAGES:
            pkg = TOKEN_PACKAGES[token_package]
            token_info = {
                "package": pkg.name,
                "tokens": pkg.tokens,
                "token_price": pkg.price,
                "price_per_token": pkg.price_per_token,
            }
        elif token_count > 0:
            # 按量计费
            token_price = 0.80 if token_count < 500 else 0.60
            if token_count >= 10000:
                token_price = 0.40
            elif token_count >= 50000:
                token_price = 0.28
            token_info = {
                "tokens": token_count,
                "token_price": token_count * token_price,
                "price_per_token": token_price,
            }

        return {
            "base_price": total,
            "token_info": token_info,
            "total": total + token_info.get("token_price", 0),
        }

    def get_features(self) -> List[str]:
        """获取功能列表"""
        return self.plan.features

    def get_limits(self) -> Dict[str, Any]:
        """获取限制列表"""
        return self.plan.limits


def get_recommended_plan(usage: Dict[str, Any]) -> PlanTier:
    """根据使用情况推荐计划"""
    scans = usage.get("scans_per_month", 0)
    users = usage.get("users", 1)
    needs_firmware = usage.get("firmware_analysis", False)
    needs_ai = usage.get("ai_vuln_discovery", False)
    is_government = usage.get("government", False)

    if is_government or needs_firmware and scans > 500:
        return PlanTier.SOVEREIGN
    if scans > 200 or needs_ai or users > 10:
        return PlanTier.ENTERPRISE
    if scans > 50 or users > 3:
        return PlanTier.PROFESSIONAL
    return PlanTier.STARTER


def generate_quote(
    tier: PlanTier,
    seats: int = None,
    cycle: BillingCycle = BillingCycle.YEARLY,
    region: Region = Region.NORTH_AMERICA,
    token_package: str = None,
    token_count: int = 0,
) -> Dict:
    """生成报价单"""
    calculator = PricingCalculator(tier, cycle, region)

    if token_package or token_count > 0:
        pricing = calculator.calculate_with_tokens(token_package, token_count)
    else:
        pricing = {
            "base_price": calculator.calculate_total(seats),
            "total": calculator.calculate_total(seats),
        }

    return {
        "plan": calculator.plan.name,
        "tier": calculator.tier.value,
        "seats": seats or calculator.plan.limits.get("users"),
        "region": region.value,
        "cycle": cycle.value,
        "pricing": pricing,
        "features": calculator.get_features(),
        "limits": calculator.get_limits(),
        "support": calculator.plan.support_level,
        "sla": calculator.plan.sla_response,
        "target_customer": calculator.plan.target_customer,
        "scan_quota": calculator.plan.scan_quota_monthly,
        "overage_price": calculator.plan.overage_price,
    }


def calculate_roi(
    tier: PlanTier,
    avoided_loss: float,
    sentinel_cost: float = None,
) -> Dict[str, Any]:
    """计算ROI"""
    if sentinel_cost is None:
        sentinel_cost = PRICING_PLANS[tier].yearly_price

    roi = ((avoided_loss - sentinel_cost) / sentinel_cost) * 100 if sentinel_cost > 0 else 0

    return {
        "sentinel_cost": sentinel_cost,
        "avoided_loss": avoided_loss,
        "roi_percentage": roi,
        "value_ratio": avoided_loss / sentinel_cost if sentinel_cost > 0 else 0,
        "message": f"每投入$1 Sentinel，平均避免${avoided_loss / sentinel_cost:.0f}安全债务",
    }
