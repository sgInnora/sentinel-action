"""
AutoJS handlers for device integration and automation.
"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from src.api.services.device_integration import DeviceIntegrationService
from src.utils.logger import get_logger


logger = get_logger(__name__)


# Request models
class ScriptRequest(BaseModel):
    script: str


class ApkInstallRequest(BaseModel):
    apk_url: str


class InputEventRequest(BaseModel):
    event_type: str
    params: Dict[str, Any] = {}


class AutoJSHandler:
    """Handler for AutoJS related functionality."""

    def __init__(self, integration_service: DeviceIntegrationService) -> None:
        self.integration_service = integration_service
        self.router = APIRouter()
        self.setup_routes()

    def setup_routes(self) -> None:
        """Setup router for AutoJS endpoints."""
        self.router.post("/devices/{device_id}/script", status_code=status.HTTP_200_OK)(
            self.execute_script
        )
        self.router.post("/devices/{device_id}/install", status_code=status.HTTP_200_OK)(
            self.install_apk
        )
        self.router.post("/devices/{device_id}/input", status_code=status.HTTP_200_OK)(
            self.send_input_event
        )

    async def execute_script(self, device_id: str, request: ScriptRequest) -> Any:
        """Execute AutoJS script on device."""
        if not device_id:
            logger.error("Missing device ID in execute script request")
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing device ID")

        try:
            result = await self.integration_service.execute_autojs_script(device_id, request.script)
            return {"success": True, "message": "Script executed successfully", "data": result}
        except Exception as e:
            logger.error(f"Failed to execute script: {e!s}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to execute script: {e!s}",
            )

    async def install_apk(self, device_id: str, request: ApkInstallRequest) -> Any:
        """Install APK on device via AutoJS."""
        if not device_id:
            logger.error("Missing device ID in install APK request")
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing device ID")

        try:
            await self.integration_service.install_apk_via_autojs(device_id, request.apk_url)
            return {"success": True, "message": "APK installation initiated successfully"}
        except Exception as e:
            logger.error(f"Failed to install APK: {e!s}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to install APK: {e!s}",
            )

    async def send_input_event(self, device_id: str, request: InputEventRequest) -> Any:
        """Send input event to device via AutoJS."""
        if not device_id:
            logger.error("Missing device ID in send input event request")
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing device ID")

        try:
            await self.integration_service.send_input_event(
                device_id, request.event_type, request.params
            )
            return {"success": True, "message": "Input event sent successfully"}
        except Exception as e:
            logger.error(f"Failed to send input event: {e!s}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to send input event: {e!s}",
            )


def create_autojs_handler(
    integration_service: DeviceIntegrationService = Depends(),
) -> AutoJSHandler:
    """Create AutoJS handler instance with dependencies."""
    return AutoJSHandler(integration_service)
