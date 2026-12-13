from datetime import datetime
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Union

from pydantic import BaseModel, Field, field_validator


# File create schema definition
class FileCreate(BaseModel):
    """文件创建模式"""

    filename: str = Field(..., description="文件名")
    saved_path: str = Field(..., description="保存路径")
    file_type: str = Field(..., description="文件类型")
    file_size: int = Field(..., description="文件大小")


# Analysis request schema definition
class AnalysisRequest(BaseModel):
    """分析请求模式"""

    file_id: int = Field(..., description="文件ID")
    analysis_type: Optional[str] = Field("static", description="分析类型")
    options: Optional[Dict[str, Any]] = Field(default_factory=dict, description="分析选项")


# Export request schema definition
class ExportRequest(BaseModel):
    """导出请求模式"""

    format: str = Field("pdf", description="导出格式")
    include_details: bool = Field(True, description="是否包含详细信息")
    language: str = Field("zh", description="报告语言")


# API Response schemas
class ApiResponse(BaseModel):
    """API成功响应"""

    status: str = Field("success", description="响应状态")
    data: Any = Field(..., description="响应数据")
    meta: Dict[str, Any] = Field(
        default_factory=lambda: {"timestamp": datetime.now().isoformat(), "version": "1.0.0"},
        description="元数据",
    )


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


class AnalysisStatus(StrEnum):
    PENDING = "pending"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELED = "canceled"  # analysis.py:336 终态判定引用; 对齐 models/handlers 枚举


class AnalysisType(StrEnum):
    STATIC = "static"
    DYNAMIC = "dynamic"
    HYBRID = "hybrid"
    AI = "ai"
    SECURITY = "security"


# 文件相关模式
class File(BaseModel):
    """文件基础模式"""

    id: str = Field(..., description="文件唯一标识")
    filename: str = Field(..., description="文件名")
    size: int = Field(..., description="文件大小（字节）")
    content_type: str = Field(..., description="MIME类型")
    upload_time: datetime = Field(..., description="上传时间")
    status: str = Field("uploaded", description="文件状态")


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


# 分析相关模式
class AnalysisResult(BaseModel):
    """分析结果模式"""

    id: str = Field(..., description="分析唯一标识")
    file_id: str = Field(..., description="文件标识")
    analysis_type: AnalysisType = Field(..., description="分析类型")
    status: AnalysisStatus = Field(..., description="分析状态")
    created_at: datetime = Field(..., description="创建时间")
    updated_at: datetime = Field(..., description="更新时间")
    completed_at: Optional[datetime] = Field(None, description="完成时间")

    # 结果数据
    results: Dict[str, Any] = Field(default_factory=dict, description="分析结果数据")
    findings: List[Dict[str, Any]] = Field(default_factory=list, description="发现的问题")
    summary: Dict[str, Any] = Field(default_factory=dict, description="分析摘要")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="分析元数据")

    # 性能数据
    execution_time: Optional[float] = Field(None, description="执行时间（秒）")
    confidence_score: Optional[float] = Field(None, description="置信度评分")
    risk_level: Optional[str] = Field(None, description="风险等级")

    # 错误处理
    error_message: Optional[str] = Field(None, description="错误消息")
    error_details: Optional[Dict[str, Any]] = Field(None, description="错误详情")


class AnalysisConfig(BaseModel):
    """分析配置模式"""

    analysis_type: AnalysisType = Field(..., description="分析类型")
    depth: Optional[str] = Field(
        "standard", description="分析深度: basic, standard, deep, comprehensive"
    )
    enable_ai: bool = Field(True, description="是否启用AI增强分析")
    ai_models: List[str] = Field(default_factory=lambda: ["gpt-4"], description="使用的AI模型")
    timeout: int = Field(300, description="超时时间（秒）")
    max_memory: int = Field(2048, description="最大内存使用（MB）")

    # 高级选项
    enable_dynamic_analysis: bool = Field(False, description="是否启用动态分析")
    enable_crypto_analysis: bool = Field(True, description="是否启用加密分析")
    enable_network_analysis: bool = Field(True, description="是否启用网络分析")
    enable_malware_detection: bool = Field(True, description="是否启用恶意软件检测")

    # 输出选项
    output_format: str = Field("json", description="输出格式: json, xml, html")
    include_raw_data: bool = Field(False, description="是否包含原始数据")
    include_visualization: bool = Field(True, description="是否包含可视化数据")

    # 自定义配置
    custom_rules: List[str] = Field(default_factory=list, description="自定义规则列表")
    plugins: List[str] = Field(default_factory=list, description="启用的插件列表")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="额外配置")


class BatchAnalysisRequest(BaseModel):
    """批量分析请求模式"""

    file_ids: List[str] = Field(..., description="文件ID列表")
    analysis_type: AnalysisType = Field(..., description="分析类型")
    config: Optional[AnalysisConfig] = Field(None, description="分析配置")
    priority: int = Field(1, description="优先级（1-10）")
    notification_webhook: Optional[str] = Field(None, description="通知回调URL")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="额外元数据")


class BatchAnalysisResponse(BaseModel):
    """批量分析响应模式"""

    batch_id: str = Field(..., description="批量分析ID")
    status: AnalysisStatus = Field(..., description="批量分析状态")
    total_files: int = Field(..., description="总文件数")
    completed_files: int = Field(0, description="已完成文件数")
    failed_files: int = Field(0, description="失败文件数")
    progress: float = Field(0.0, description="进度百分比")
    created_at: datetime = Field(..., description="创建时间")
    estimated_completion: Optional[datetime] = Field(None, description="预计完成时间")
    results: List[AnalysisResult] = Field(default_factory=list, description="分析结果列表")


class AnalysisProgress(BaseModel):
    """分析进度模式"""

    analysis_id: str = Field(..., description="分析ID")
    status: AnalysisStatus = Field(..., description="分析状态")
    progress: float = Field(0.0, description="进度百分比")
    current_step: str = Field("", description="当前步骤")
    estimated_remaining: Optional[int] = Field(None, description="预计剩余时间（秒）")
    logs: List[str] = Field(default_factory=list, description="最近日志")
    updated_at: datetime = Field(..., description="更新时间")


class DynamicAnalysisConfig(BaseModel):
    """动态分析配置模式"""

    enable_emulation: bool = Field(True, description="是否启用模拟器")
    emulator_type: str = Field("android", description="模拟器类型: android, ios")
    timeout: int = Field(600, description="超时时间（秒）")
    api_monitoring: bool = Field(True, description="是否监控API调用")
    network_monitoring: bool = Field(True, description="是否监控网络流量")
    file_monitoring: bool = Field(True, description="是否监控文件操作")
    memory_monitoring: bool = Field(False, description="是否监控内存操作")

    # 高级选项
    root_detection_bypass: bool = Field(True, description="是否绕过Root检测")
    anti_debug_bypass: bool = Field(True, description="是否绕过反调试")
    frida_scripts: List[str] = Field(default_factory=list, description="Frida脚本列表")
    custom_hooks: List[str] = Field(default_factory=list, description="自定义Hook列表")

    # 输出配置
    capture_screenshots: bool = Field(True, description="是否截屏")
    capture_network_traffic: bool = Field(True, description="是否捕获网络流量")
    generate_timeline: bool = Field(True, description="是否生成时间线")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="额外配置")


class SecurityAnalysisResult(BaseModel):
    """安全分析结果模式"""

    id: str = Field(..., description="分析结果ID")
    file_id: str = Field(..., description="文件ID")
    analysis_type: str = Field("security", description="分析类型")
    status: AnalysisStatus = Field(..., description="分析状态")
    created_at: datetime = Field(..., description="创建时间")
    completed_at: Optional[datetime] = Field(None, description="完成时间")

    # 安全分析特定字段
    risk_score: float = Field(0.0, description="风险评分（0-100）")
    risk_level: str = Field("low", description="风险等级: low, medium, high, critical")
    vulnerabilities: List[Dict[str, Any]] = Field(default_factory=list, description="发现的漏洞")
    threats: List[Dict[str, Any]] = Field(default_factory=list, description="威胁列表")
    permissions: List[str] = Field(default_factory=list, description="权限列表")
    certificates: List[Dict[str, Any]] = Field(default_factory=list, description="证书信息")

    # 恶意软件检测
    malware_detected: Optional[bool] = Field(
        None,
        description="恶意软件检测状态；null 表示后端未形成可证实结论",
    )
    malware_families: List[str] = Field(default_factory=list, description="恶意软件家族")
    suspicious_behaviors: List[str] = Field(default_factory=list, description="可疑行为")

    # MASVS合规性
    masvs_compliance: Optional[Dict[str, Any]] = Field(None, description="MASVS合规性分析")

    # 原始数据
    raw_results: Dict[str, Any] = Field(default_factory=dict, description="原始分析数据")
    execution_time: Optional[float] = Field(None, description="执行时间（秒）")
    error_message: Optional[str] = Field(None, description="错误消息")


class BatchComparisonRequest(BaseModel):
    """批量比较请求模式"""

    source_files: List[str] = Field(..., description="源文件ID列表")
    target_files: List[str] = Field(..., description="目标文件ID列表")
    comparison_types: List[str] = Field(
        default_factory=lambda: ["structural", "semantic"], description="比较类型"
    )
    threshold: float = Field(0.8, description="相似度阈值")
    include_details: bool = Field(True, description="是否包含详细差异")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="额外配置")


class ComparisonResult(BaseModel):
    """比较结果模式"""

    id: str = Field(..., description="比较结果ID")
    source_file_id: str = Field(..., description="源文件ID")
    target_file_id: str = Field(..., description="目标文件ID")
    similarity_score: float = Field(..., description="相似度评分（0-1）")
    comparison_type: str = Field(..., description="比较类型")
    created_at: datetime = Field(..., description="创建时间")

    # 差异详情
    differences: List[Dict[str, Any]] = Field(default_factory=list, description="差异列表")
    similarities: List[Dict[str, Any]] = Field(default_factory=list, description="相似点列表")
    summary: Dict[str, Any] = Field(default_factory=dict, description="比较摘要")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="额外数据")


# 认证相关模式
class TokenResponse(BaseModel):
    """Token响应模式"""

    access_token: str = Field(..., description="访问令牌")
    token_type: str = Field("bearer", description="令牌类型")
    expires_in: int = Field(3600, description="过期时间（秒）")
    refresh_token: Optional[str] = Field(None, description="刷新令牌")
    scope: Optional[str] = Field(None, description="权限范围")


class LoginRequest(BaseModel):
    """登录请求模式"""

    username: str = Field(..., description="用户名")
    password: str = Field(..., description="密码")
    remember_me: bool = Field(False, description="记住登录状态")


class RegisterRequest(BaseModel):
    """注册请求模式"""

    username: str = Field(..., min_length=3, max_length=50, description="用户名")
    email: str = Field(..., description="邮箱地址")
    password: str = Field(..., min_length=8, description="密码")
    confirm_password: str = Field(..., description="确认密码")
    role: Optional[str] = Field("user", description="用户角色")


class RefreshTokenRequest(BaseModel):
    """刷新令牌请求模式"""

    refresh_token: str = Field(..., description="刷新令牌")


class UserResponse(BaseModel):
    """用户响应模式"""

    id: str = Field(..., description="用户ID")
    username: str = Field(..., description="用户名")
    email: str = Field(..., description="邮箱地址")
    role: str = Field(..., description="用户角色")
    is_active: bool = Field(..., description="是否激活")
    created_at: datetime = Field(..., description="创建时间")
    last_login: Optional[datetime] = Field(None, description="最后登录时间")
    tenant_id: Optional[str] = Field(None, description="租户 UUID（渐进多租户）")


class LogoutRequest(BaseModel):
    """登出请求模式"""

    token: Optional[str] = Field(None, description="访问令牌")
    refresh_token: Optional[str] = Field(None, description="刷新令牌")


class UserInfo(BaseModel):
    """用户信息模式"""

    # id historically mixed int (ORM) and str (docs); accept both for product path safety.
    id: Union[int, str] = Field(..., description="用户ID")
    username: str = Field(..., description="用户名")
    email: str = Field(..., description="邮箱地址")
    full_name: Optional[str] = Field(None, description="全名")
    role: str = Field(..., description="用户角色")
    is_active: bool = Field(..., description="是否激活")
    created_at: datetime = Field(..., description="创建时间")
    last_login: Optional[datetime] = Field(None, description="最后登录时间")
    tenant_id: Optional[str] = Field(None, description="租户 UUID（渐进多租户，可空）")

    @field_validator("tenant_id", mode="before")
    @classmethod
    def _coerce_tenant_id(cls, v: Any) -> None:
        if v is None or v == "":
            return None
        return str(v)

    @field_validator("id", mode="before")
    @classmethod
    def _coerce_id(cls, v: Any) -> Any:
        # Keep int when provided as int; stringify only non-int non-str edge cases.
        if isinstance(v, (int, str)):
            return v
        return str(v)


class UserCreate(BaseModel):
    """创建用户模式"""

    username: str = Field(..., min_length=3, max_length=50, description="用户名")
    email: str = Field(..., description="邮箱地址")
    full_name: Optional[str] = Field(None, description="全名")
    password: str = Field(..., min_length=8, description="密码")
    role: Optional[str] = Field("viewer", description="用户角色")


class ApiKeyResponse(BaseModel):
    """API密钥响应模式"""

    api_key: str = Field(..., description="API密钥")


class UserStatusUpdate(BaseModel):
    """用户状态更新模式"""

    is_active: bool = Field(..., description="是否激活")


class UserRoleUpdate(BaseModel):
    """用户角色更新模式"""

    role: str = Field(..., description="新角色名称")


class RoleInfo(BaseModel):
    """角色信息模式"""

    id: str = Field(..., description="角色ID")
    name: str = Field(..., description="角色名称")
    display_name: str = Field(..., description="显示名称")
    description: Optional[str] = Field(None, description="角色描述")
    permissions: List[str] = Field(default_factory=list, description="权限列表")
    created_at: datetime = Field(..., description="创建时间")
