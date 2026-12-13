"""
AutoJS handlers for device integration and template management.
"""

from .autojs_handler import AutoJSHandler, create_autojs_handler
from .template_handler import TemplateHandler, create_template_handler


__all__ = ["AutoJSHandler", "create_autojs_handler", "TemplateHandler", "create_template_handler"]
