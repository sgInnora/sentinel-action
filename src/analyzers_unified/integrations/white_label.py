"""
White Label — 白标能力
========================

对标: Checkmarx白标, Veracode OEM
目标: 支持品牌定制，允许合作伙伴以自有品牌提供安全分析服务
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)


class BrandAssetType(StrEnum):
    LOGO = "logo"
    FAVICON = "favicon"
    PRIMARY_COLOR = "primary_color"
    SECONDARY_COLOR = "secondary_color"
    REPORT_TEMPLATE = "report_template"
    EMAIL_TEMPLATE = "email_template"
    DASHBOARD_THEME = "dashboard_theme"


@dataclass
class BrandConfig:
    partner_id: str
    partner_name: str
    display_name: str
    domain: str = ""
    logo_url: str = ""
    favicon_url: str = ""
    primary_color: str = "#58a6ff"
    secondary_color: str = "#0d1117"
    report_footer: str = ""
    email_from: str = ""
    support_email: str = ""
    docs_url: str = ""
    api_url: str = ""
    terms_url: str = ""
    privacy_url: str = ""
    custom_css: str = ""
    enabled: bool = True
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    assets: dict[str, str] = field(default_factory=dict)


class WhiteLabelManager:
    """白标管理器"""

    def __init__(self) -> None:
        self.brands: dict[str, BrandConfig] = {}

    def register_brand(self, config: BrandConfig) -> bool:
        self.brands[config.partner_id] = config
        logger.info(f"White-label brand registered: {config.partner_id}")
        return True

    def get_brand(self, partner_id: str) -> BrandConfig | None:
        return self.brands.get(partner_id)

    def remove_brand(self, partner_id: str) -> bool:
        if partner_id in self.brands:
            del self.brands[partner_id]
            return True
        return False

    def list_brands(self) -> list[dict]:
        return [
            {
                "partner_id": b.partner_id,
                "partner_name": b.partner_name,
                "display_name": b.display_name,
                "domain": b.domain,
                "enabled": b.enabled,
            }
            for b in self.brands.values()
        ]

    def update_brand(self, partner_id: str, updates: dict) -> bool:
        brand = self.brands.get(partner_id)
        if not brand:
            return False
        for key, value in updates.items():
            if hasattr(brand, key):
                setattr(brand, key, value)
        return True

    def generate_branded_report_html(self, partner_id: str, content: str, title: str = "") -> str:
        """生成品牌化报告HTML"""
        brand = self.get_brand(partner_id)
        if not brand:
            return content

        display_name = brand.display_name or brand.partner_name
        logo = (
            f'<img src="{brand.logo_url}" alt="{display_name}" height="40">'
            if brand.logo_url
            else f"<h1>{display_name}</h1>"
        )
        footer = brand.report_footer or f"© {datetime.now(UTC).year} {display_name}"

        return f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>{title or "Security Report"}</title>
<style>
body {{ font-family: -apple-system, sans-serif; margin: 40px; }}
.header {{ border-bottom: 2px solid {brand.primary_color}; padding-bottom: 20px; margin-bottom: 30px; }}
.footer {{ border-top: 1px solid #ccc; padding-top: 20px; margin-top: 40px; color: #666; font-size: 0.9em; }}
a {{ color: {brand.primary_color}; }}
{brand.custom_css}
</style></head><body>
<div class="header">{logo}</div>
{content}
<div class="footer">{footer}</div>
</body></html>"""

    def generate_branded_email(self, partner_id: str, subject: str, body: str) -> dict:
        """生成品牌化邮件"""
        brand = self.get_brand(partner_id)
        if not brand:
            return {"subject": subject, "body": body}

        display_name = brand.display_name or brand.partner_name
        branded_body = f"""
<html><body>
<div style="border-bottom: 2px solid {brand.primary_color}; padding-bottom: 10px; margin-bottom: 20px;">
{f'<img src="{brand.logo_url}" height="30">' if brand.logo_url else f"<strong>{display_name}</strong>"}
</div>
{body}
<div style="border-top: 1px solid #ccc; padding-top: 10px; margin-top: 30px; color: #666; font-size: 0.85em;">
{brand.report_footer or f"© {datetime.now(UTC).year} {display_name}"}
{f'<br><a href="{brand.terms_url}">Terms</a> | <a href="{brand.privacy_url}">Privacy</a>' if brand.terms_url else ""}
</div>
</body></html>"""
        return {
            "subject": f"[{display_name}] {subject}",
            "body": branded_body,
            "from": brand.email_from or f"noreply@{brand.domain or 'innora.ai'}",
        }

    def get_api_config(self, partner_id: str) -> dict:
        """获取API配置"""
        brand = self.get_brand(partner_id)
        if not brand:
            return {}
        return {
            "api_url": brand.api_url or "https://api.innora.ai/v1",
            "docs_url": brand.docs_url or "https://docs.innora.ai",
            "partner_name": brand.display_name,
            "primary_color": brand.primary_color,
        }

    def is_enabled(self, partner_id: str) -> bool:
        brand = self.get_brand(partner_id)
        return brand is not None and brand.enabled

    @classmethod
    def load_default(cls) -> WhiteLabelManager:
        """加载默认品牌配置"""
        mgr = cls()
        mgr.register_brand(
            BrandConfig(
                partner_id="default",
                partner_name="Innora",
                display_name="Innora-Sentinel",
                domain="innora.ai",
                primary_color="#58a6ff",
                secondary_color="#0d1117",
                docs_url="https://docs.innora.ai",
                api_url="https://api.innora.ai/v1",
            )
        )
        return mgr
