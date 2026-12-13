"""Native tool manager and task callback service tools.

Top1 rationale (2026-07-26):
- NativeToolManager manages native binary analysis tools (aapt, apktool, jadx, java)
  with discovery, validation, and version detection — core infrastructure for
  Android analysis. Previously a capability island.
- TaskCallbackService provides webhook-based task completion notifications with
  HMAC signatures — essential for async analysis workflows. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the tool/service is missing.
- Never invents tool availability or callback results.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool
except ImportError:

    def tool(
        name: Optional[Any] = None, *, args_schema: Optional[Any] = None
    ):  # type -> Any: ignore[misc]
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# Lazy imports
_HAS_TOOL_MGR = True
_HAS_CALLBACK = True


class ToolValidateInput(BaseModel):
    pass


class ToolInfoInput(BaseModel):
    pass


class CallbackWebhooksInput(BaseModel):
    pass


class CallbackAddWebhookInput(BaseModel):
    name: str = Field(description="Webhook name")
    url: str = Field(description="Webhook URL")
    secret: Optional[str] = Field(default=None, description="Optional HMAC secret")


@tool("validate_native_tools", args_schema=ToolValidateInput)
@standardize_tool_output
def validate_native_tools() -> Dict[str, Any]:
    """Validate availability of native binary analysis tools.

    Checks for aapt, aapt2, apktool, jadx, java, and strings.
    Returns a dict of tool name to availability boolean.
    """
    if not _HAS_TOOL_MGR:
        return {
            "backend_status": "unavailable",
            "error": "tool_manager not importable",
        }

    try:
        from src.analyzers_unified.core.tool_manager import NativeToolManager

        manager = NativeToolManager()
        tools_status = manager.validate_tools()

        return {
            "backend_status": "real",
            "tools": tools_status,
            "available_count": sum(1 for v in tools_status.values() if v),
            "total_count": len(tools_status),
        }
    except Exception as e:
        logger.warning("validate_native_tools failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_native_tool_info", args_schema=ToolInfoInput)
@standardize_tool_output
def get_native_tool_info() -> Dict[str, Any]:
    """Get detailed information about native binary analysis tools.

    Returns platform, architecture, tools directory, and per-tool
    path and version information.
    """
    if not _HAS_TOOL_MGR:
        return {
            "backend_status": "unavailable",
            "error": "tool_manager not importable",
        }

    try:
        from src.analyzers_unified.core.tool_manager import NativeToolManager

        manager = NativeToolManager()
        info = manager.get_tool_info()

        return {
            "backend_status": "real",
            "tool_info": info,
        }
    except Exception as e:
        logger.warning("get_native_tool_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("list_callback_webhooks", args_schema=CallbackWebhooksInput)
@standardize_tool_output
def list_callback_webhooks() -> Dict[str, Any]:
    """List all registered task callback webhooks.

    Returns webhook names and their configuration status.
    Useful for monitoring async analysis notification infrastructure.
    """
    if not _HAS_CALLBACK:
        return {
            "backend_status": "unavailable",
            "error": "task_callback not importable",
        }

    try:
        from src.analyzers_unified.binary.task_callback import TaskCallbackService

        service = TaskCallbackService()
        names = service._dispatcher.get_webhook_names() if hasattr(service, "_dispatcher") else []

        return {
            "backend_status": "real",
            "total_webhooks": len(names),
            "webhook_names": names,
        }
    except Exception as e:
        logger.warning("list_callback_webhooks failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("add_callback_webhook", args_schema=CallbackAddWebhookInput)
@standardize_tool_output
def add_callback_webhook(
    name: str,
    url: str,
    secret: Optional[str] = None,
) -> Dict[str, Any]:
    """Add a task callback webhook for async analysis notifications.

    Registers a webhook endpoint that receives HMAC-signed notifications
    when analysis tasks complete.
    """
    if not _HAS_CALLBACK:
        return {
            "backend_status": "unavailable",
            "error": "task_callback not importable",
        }

    if not name or not url:
        return {
            "backend_status": "unavailable",
            "error": "name and url are required",
        }

    try:
        from src.analyzers_unified.binary.task_callback import TaskCallbackService, WebhookConfig

        service = TaskCallbackService()
        service.add_webhook(name, url, secret=secret)

        return {
            "backend_status": "real",
            "webhook_name": name,
            "url": url,
            "has_secret": secret is not None,
        }
    except Exception as e:
        logger.warning("add_callback_webhook failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
