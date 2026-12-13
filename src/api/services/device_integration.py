"""
Device integration service for AutoJS operations.
"""

import asyncio
from typing import Any, Dict, Optional, Type

from src.utils.http_client import get, post
from src.utils.logger import get_logger


logger = get_logger(__name__)


class DeviceIntegrationService:
    """Service for device integration with AutoJS."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """Initialize the service with configuration."""
        self.config = config or {}
        self.device_api_base = self.config.get(
            "device_api_base", "http://localhost:8080/api/devices"
        )
        logger.info(f"Initialized DeviceIntegrationService with base URL: {self.device_api_base}")

    async def execute_autojs_script(self, device_id: str, script: str) -> Dict[str, Any]:
        """Execute AutoJS script on a device.

        Args:
            device_id: Device identifier
            script: JavaScript code to execute

        Returns:
            Script execution result
        """
        logger.info(f"Executing AutoJS script on device {device_id}")
        try:
            url = f"{self.device_api_base}/{device_id}/script"
            response = await post(url, json={"script": script})
            logger.info(f"Script execution completed on device {device_id}")
            return response.get("data", {})
        except Exception as e:
            logger.error(f"Failed to execute script on device {device_id}: {e!s}")
            raise

    async def install_apk_via_autojs(self, device_id: str, apk_url: str) -> None:
        """Install APK on a device via AutoJS.

        Args:
            device_id: Device identifier
            apk_url: URL to APK file for installation
        """
        logger.info(f"Installing APK from {apk_url} on device {device_id}")
        try:
            url = f"{self.device_api_base}/{device_id}/install"
            await post(url, json={"apk_url": apk_url})
            logger.info(f"APK installation initiated on device {device_id}")
        except Exception as e:
            logger.error(f"Failed to install APK on device {device_id}: {e!s}")
            raise

    async def send_input_event(
        self, device_id: str, event_type: str, params: Dict[str, Any] = None
    ) -> None:
        """Send input event to a device.

        Args:
            device_id: Device identifier
            event_type: Type of input event
            params: Event parameters
        """
        params = params or {}
        logger.info(f"Sending input event {event_type} to device {device_id}")
        try:
            url = f"{self.device_api_base}/{device_id}/input"
            await post(url, json={"type": event_type, "params": params})
            logger.info(f"Input event sent to device {device_id}")
        except Exception as e:
            logger.error(f"Failed to send input event to device {device_id}: {e!s}")
            raise
