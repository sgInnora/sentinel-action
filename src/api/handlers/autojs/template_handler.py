"""
AutoJS template handlers for managing script templates.
"""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel

from src.api.models.user import User
from src.api.services.auth import get_current_user
from src.api.services.template_service import TemplateService
from src.utils.logger import get_logger


logger = get_logger(__name__)


# Request and response models
class CreateTemplateRequest(BaseModel):
    name: str
    category: str
    description: str
    script: str
    is_public: bool = False
    tags: List[str] = []


class UpdateTemplateRequest(BaseModel):
    name: Optional[str] = None
    category: Optional[str] = None
    description: Optional[str] = None
    script: Optional[str] = None
    is_public: Optional[bool] = None
    tags: Optional[List[str]] = None


class TemplateResponse(BaseModel):
    id: str
    name: str
    category: str
    description: str
    script: str
    author_id: str
    is_public: bool
    created_at: str
    updated_at: str
    tags: List[str] = []


class TemplateHandler:
    """Handler for script template functionality."""

    def __init__(self, template_service: TemplateService) -> None:
        self.template_service = template_service
        self.router = APIRouter()
        self.setup_routes()

    def setup_routes(self) -> None:
        """Setup router for template endpoints."""
        self.router.get("/templates", response_model=List[TemplateResponse])(self.get_all_templates)
        self.router.get("/templates/categories", response_model=List[str])(self.get_all_categories)
        self.router.get("/templates/category/{category}", response_model=List[TemplateResponse])(
            self.get_templates_by_category
        )
        self.router.get("/templates/{template_id}", response_model=TemplateResponse)(
            self.get_template_by_id
        )
        self.router.post(
            "/templates", response_model=TemplateResponse, status_code=status.HTTP_201_CREATED
        )(self.create_template)
        self.router.put("/templates/{template_id}", status_code=status.HTTP_200_OK)(
            self.update_template
        )
        self.router.delete("/templates/{template_id}", status_code=status.HTTP_200_OK)(
            self.delete_template
        )

    async def get_all_templates(self, request: Request) -> Any:
        """Get all templates."""
        try:
            templates = await self.template_service.get_all_templates()
            return templates
        except Exception as e:
            logger.error(f"Failed to get templates: {e!s}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"获取模板失败: {e!s}"
            )

    async def get_templates_by_category(self, category: str, request: Request) -> Any:
        """Get templates by category."""
        try:
            templates = await self.template_service.get_templates_by_category(category)
            return templates
        except Exception as e:
            logger.error(f"Failed to get templates by category: {e!s}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"获取模板失败: {e!s}"
            )

    async def get_template_by_id(self, template_id: str, request: Request) -> Any:
        """Get template by ID."""
        try:
            template = await self.template_service.get_template_by_id(template_id)
            if not template:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="模板不存在或获取失败"
                )
            return template
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Failed to get template: {e!s}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"获取模板失败: {e!s}"
            )

    async def create_template(
        self, request: CreateTemplateRequest, current_user: User = Depends(get_current_user)
    ):
        """Create a new template."""
        try:
            template = await self.template_service.create_template(
                user_id=current_user.id, template_data=request
            )
            return template
        except Exception as e:
            logger.error(f"Failed to create template: {e!s}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"创建模板失败: {e!s}"
            )

    async def update_template(
        self,
        template_id: str,
        request: UpdateTemplateRequest,
        current_user: User = Depends(get_current_user),
    ):
        """Update an existing template."""
        try:
            await self.template_service.update_template(
                template_id=template_id, template_data=request
            )
            return {"message": "模板更新成功"}
        except Exception as e:
            logger.error(f"Failed to update template: {e!s}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"更新模板失败: {e!s}"
            )

    async def delete_template(
        self, template_id: str, current_user: User = Depends(get_current_user)
    ):
        """Delete a template."""
        try:
            await self.template_service.delete_template(template_id)
            return {"message": "模板删除成功"}
        except Exception as e:
            logger.error(f"Failed to delete template: {e!s}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"删除模板失败: {e!s}"
            )

    async def get_all_categories(self, request: Request) -> Any:
        """Get all template categories."""
        try:
            categories = await self.template_service.get_all_categories()
            return categories
        except Exception as e:
            logger.error(f"Failed to get categories: {e!s}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"获取分类失败: {e!s}"
            )


def create_template_handler(template_service: TemplateService = Depends()) -> TemplateHandler:
    """Create template handler instance with dependencies."""
    return TemplateHandler(template_service)
