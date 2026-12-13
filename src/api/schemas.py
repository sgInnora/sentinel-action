from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class ErrorDetail(BaseModel):
    """API错误详情"""

    code: str = Field(..., description="错误代码")
    message: str = Field(..., description="错误消息")
    details: Optional[Dict[str, Any]] = Field(None, description="错误详情")


class ErrorResponse(BaseModel):
    """API错误响应"""

    status: str = Field("error", description="响应状态")
    error: ErrorDetail = Field(..., description="错误信息")
    meta: Dict[str, Any] = Field(
        default_factory=lambda: {"timestamp": datetime.now().isoformat(), "version": "1.0.0"},
        description="元数据",
    )


class ApiResponse(BaseModel):
    """API成功响应"""

    status: str = Field("success", description="响应状态")
    data: Any = Field(..., description="响应数据")
    meta: Dict[str, Any] = Field(
        default_factory=lambda: {"timestamp": datetime.now().isoformat(), "version": "1.0.0"},
        description="元数据",
    )


# 文件相关模式
class File(BaseModel):
    """文件基础模式"""

    id: int = Field(..., description="文件唯一标识")
    filename: str = Field(..., description="文件名")
    file_size: int = Field(..., description="文件大小（字节）", alias="size")
    file_type: str = Field(..., description="文件类型")
    upload_time: datetime = Field(..., description="上传时间")
    saved_path: Optional[str] = Field(None, description="文件保存路径")
    hash_md5: Optional[str] = Field(None, description="MD5哈希值")
    hash_sha1: Optional[str] = Field(None, description="SHA1哈希值")
    hash_sha256: Optional[str] = Field(None, description="SHA256哈希值")

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)


class FileDetail(BaseModel):
    """文件详细信息模式"""

    id: str = Field(..., description="文件唯一标识")
    filename: str = Field(..., description="文件名")
    size: int = Field(..., description="文件大小（字节）")
    content_type: str = Field(..., description="MIME类型")
    upload_time: datetime = Field(..., description="上传时间")
    status: str = Field(..., description="文件状态")
    path: Optional[str] = Field(None, description="文件路径")
    hash_md5: Optional[str] = Field(None, description="MD5哈希值")
    hash_sha256: Optional[str] = Field(None, description="SHA256哈希值")
    analysis_status: Optional[str] = Field(None, description="分析状态")
    tags: List[str] = Field(default_factory=list, description="文件标签")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="额外元数据")


class FileSearchResult(BaseModel):
    """文件搜索结果模式"""

    id: str = Field(..., description="文件唯一标识")
    filename: str = Field(..., description="文件名")
    size: int = Field(..., description="文件大小（字节）")
    content_type: str = Field(..., description="MIME类型")
    upload_time: datetime = Field(..., description="上传时间")
    score: float = Field(..., description="搜索相关度评分")
    highlight: Dict[str, List[str]] = Field(default_factory=dict, description="搜索高亮")


# 文件创建模式
class FileCreate(BaseModel):
    """文件创建模式"""

    filename: str = Field(..., description="文件名")
    saved_path: str = Field(..., description="保存路径")
    file_type: str = Field(..., description="文件类型")
    file_size: int = Field(..., description="文件大小")


# 分析相关模式
class AnalysisRequest(BaseModel):
    """分析请求模式"""

    file_id: int = Field(..., description="文件ID")
    analysis_type: Optional[str] = Field("static", description="分析类型")
    options: Optional[Dict[str, Any]] = Field(default_factory=dict, description="分析选项")


class ExportRequest(BaseModel):
    """导出请求模式"""

    format: str = Field("pdf", description="导出格式")
    include_details: bool = Field(True, description="是否包含详细信息")
    language: str = Field("zh", description="报告语言")
