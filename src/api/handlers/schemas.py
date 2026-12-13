import os

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))
from datetime import datetime
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Union

from pydantic import BaseModel, EmailStr, Field


# 用户相关模型
class UserBase(BaseModel):
    username: str
    email: EmailStr
    full_name: Optional[str] = None


class UserRegister(BaseModel):
    email: EmailStr
    password: str
    full_name: Optional[str] = None
    company: Optional[str] = None
    referral_code: Optional[str] = None
    timezone: Optional[str] = "UTC"
    language: Optional[str] = "zh-CN"


class UserCreate(UserBase):
    password: str
    roles: Optional[List[str]] = None  # Changed from single role string to list of roles
    company: Optional[str] = None
    phone: Optional[str] = None
    address: Optional[str] = None
    timezone: Optional[str] = "UTC"
    language: Optional[str] = "zh-CN"
    credits: Optional[int] = 0


class UserUpdate(BaseModel):
    email: Optional[EmailStr] = None
    full_name: Optional[str] = None
    password: Optional[str] = None
    company: Optional[str] = None
    phone: Optional[str] = None
    address: Optional[str] = None
    profile_image: Optional[str] = None
    timezone: Optional[str] = None
    language: Optional[str] = None
    roles: Optional[List[str]] = None  # Added for role updates


class UserInfo(UserBase):
    user_id: str  # Changed from id: int to user_id: str (UUID)
    roles: List[str]  # Changed from single role string to list of roles
    is_active: bool
    created_at: datetime
    last_login: Optional[datetime] = None
    company: Optional[str] = None
    email_verified: bool = False
    credits: int = 0
    referral_code: Optional[str] = None
    timezone: str = "UTC"
    language: str = "zh-CN"

    class Config:
        from_attributes = True


class UserDetailInfo(UserInfo):
    """详细用户信息，包括更多字段"""

    phone: Optional[str] = None
    address: Optional[str] = None
    profile_image: Optional[str] = None
    subscription: Optional["SubscriptionInfo"] = None
    total_analysis_count: int = 0
    total_files_count: int = 0
    account_age_days: int = 0

    class Config:
        from_attributes = True


class UserStatusUpdate(BaseModel):
    is_active: bool


class UserRoleUpdate(BaseModel):
    roles: List[str]  # Changed from single role string to list of roles


class UserPermissions(BaseModel):
    permissions: List[str]


# 认证相关模型
class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str
    expires_in: int
    user_id: str  # Added user_id
    username: str
    roles: List[str]  # Changed from single role to list of roles
    permissions: List[str]


class RefreshTokenRequest(BaseModel):
    refresh_token: str


class LogoutRequest(BaseModel):
    token: Optional[str] = None
    refresh_token: Optional[str] = None


class ApiKeyResponse(BaseModel):
    api_key: str


# 角色相关模型
class RoleInfo(BaseModel):
    name: str
    description: Optional[str] = None
    permissions: List[str]


# 订阅计划相关模型
class SubscriptionPlanBase(BaseModel):
    name: str
    plan_type: str
    description: str
    price_monthly: float
    price_yearly: float
    credits: int
    features: Optional[Dict[str, Any]] = None


class SubscriptionPlanCreate(SubscriptionPlanBase):
    pass


class SubscriptionPlanUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    price_monthly: Optional[float] = None
    price_yearly: Optional[float] = None
    credits: Optional[int] = None
    features: Optional[Dict[str, Any]] = None
    is_active: Optional[bool] = None


class SubscriptionPlanInfo(SubscriptionPlanBase):
    id: int
    is_active: bool
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# 订阅相关模型
class SubscriptionBase(BaseModel):
    plan_id: int
    is_auto_renew: bool = True
    payment_method: Optional[str] = None


class SubscriptionCreate(SubscriptionBase):
    user_id: int
    status: str = "active"
    payment_id: Optional[str] = None


class SubscriptionUpdate(BaseModel):
    status: Optional[str] = None
    is_auto_renew: Optional[bool] = None
    end_date: Optional[datetime] = None


class SubscriptionInfo(BaseModel):
    id: int
    user_id: int
    plan: SubscriptionPlanInfo
    status: str
    start_date: datetime
    end_date: Optional[datetime] = None
    is_auto_renew: bool
    payment_method: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True


# 积分价格相关模型
class CreditPriceBase(BaseModel):
    amount: int
    price: float
    discount_percentage: float = 0.0


class CreditPriceCreate(CreditPriceBase):
    is_active: bool = True


class CreditPriceUpdate(BaseModel):
    amount: Optional[int] = None
    price: Optional[float] = None
    discount_percentage: Optional[float] = None
    is_active: Optional[bool] = None


class CreditPriceInfo(CreditPriceBase):
    id: int
    is_active: bool
    created_at: datetime
    updated_at: Optional[datetime] = None
    final_price: float  # 计算后的价格（考虑折扣）

    class Config:
        from_attributes = True


# 积分交易相关模型
class CreditTransactionBase(BaseModel):
    amount: int
    transaction_type: str
    entity_type: Optional[str] = None
    entity_id: Optional[int] = None
    description: str


class CreditTransactionCreate(CreditTransactionBase):
    user_id: int
    balance_after: int


class CreditTransactionInfo(CreditTransactionBase):
    id: int
    user_id: int
    balance_after: int
    created_at: datetime

    class Config:
        from_attributes = True


# 积分转账相关模型
class CreditTransferBase(BaseModel):
    recipient_id: int
    amount: int
    message: Optional[str] = None


class CreditTransferCreate(CreditTransferBase):
    sender_id: int


class CreditTransferInfo(CreditTransferBase):
    id: int
    sender_id: int
    created_at: datetime
    sender_username: str
    recipient_username: str

    class Config:
        from_attributes = True


# 积分充值相关模型
class CreditPurchaseRequest(BaseModel):
    credit_amount: int
    payment_method: str


class CreditPurchaseResponse(BaseModel):
    order_id: str
    user_id: int
    credit_amount: int
    price: float
    payment_url: str
    expires_at: datetime


# 兑换码相关模型
class RedeemCodeBase(BaseModel):
    credit_amount: int
    expires_at: Optional[datetime] = None


class RedeemCodeCreate(RedeemCodeBase):
    count: int = 1  # 生成的兑换码数量


class RedeemCodeInfo(BaseModel):
    id: int
    code: str
    credit_amount: int
    is_used: bool
    is_active: bool
    expires_at: Optional[datetime] = None
    created_by_username: Optional[str] = None
    redeemed_by_username: Optional[str] = None
    redeemed_at: Optional[datetime] = None
    created_at: datetime

    class Config:
        from_attributes = True


class RedeemCodeRedeemRequest(BaseModel):
    code: str


class RedeemCodeRedeemResponse(BaseModel):
    success: bool
    credits_added: int
    new_balance: int
    message: str


# 发票相关模型
class InvoiceBase(BaseModel):
    amount: float
    credits_purchased: int
    payment_method: str
    payment_id: Optional[str] = None


class InvoiceCreate(InvoiceBase):
    user_id: int
    invoice_number: str
    status: str = "paid"


class InvoiceInfo(InvoiceBase):
    id: int
    user_id: int
    invoice_number: str
    status: str
    invoice_date: datetime
    created_at: datetime
    user_name: Optional[str] = None
    user_email: Optional[str] = None

    class Config:
        from_attributes = True


# 功能成本相关模型
class FeatureCostBase(BaseModel):
    feature_name: str
    description: str
    category: str
    base_cost: int
    unit_type: Optional[str] = None
    unit_cost: Optional[float] = None
    min_cost: int
    max_cost: Optional[int] = None


class FeatureCostCreate(FeatureCostBase):
    is_active: bool = True


class FeatureCostUpdate(BaseModel):
    description: Optional[str] = None
    base_cost: Optional[int] = None
    unit_cost: Optional[float] = None
    min_cost: Optional[int] = None
    max_cost: Optional[int] = None
    is_active: Optional[bool] = None


class FeatureCostInfo(FeatureCostBase):
    id: int
    is_active: bool
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# 引擎成本相关模型
class EngineCostBase(BaseModel):
    engine_name: str
    description: str
    base_cost: int
    unit_cost: Optional[float] = None


class EngineCostCreate(EngineCostBase):
    is_active: bool = True


class EngineCostUpdate(BaseModel):
    description: Optional[str] = None
    base_cost: Optional[int] = None
    unit_cost: Optional[float] = None
    is_active: Optional[bool] = None


class EngineCostInfo(EngineCostBase):
    id: int
    is_active: bool
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# 报告模板相关模型
class ReportTemplateBase(BaseModel):
    name: str
    description: str
    template_type: str
    template_data: Dict[str, Any]
    is_public: bool = False
    cover_image: Optional[str] = None


class ReportTemplateCreate(ReportTemplateBase):
    pass


class ReportTemplateUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    template_data: Optional[Dict[str, Any]] = None
    is_public: Optional[bool] = None
    cover_image: Optional[str] = None
    is_active: Optional[bool] = None


class ReportTemplateInfo(ReportTemplateBase):
    id: int
    is_system: bool
    creator_id: Optional[int] = None
    creator_username: Optional[str] = None
    is_active: bool
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# 生成报告相关模型
class ReportGenerateRequest(BaseModel):
    name: str
    template_id: int
    entity_type: str
    entity_id: int
    output_format: str = "pdf"
    is_public: bool = False


class ReportInfo(BaseModel):
    id: int
    name: str
    user_id: int
    user_username: str
    template_id: int
    template_name: str
    entity_type: str
    entity_id: int
    output_format: str
    file_path: str
    credits_used: int
    is_public: bool
    created_at: datetime

    class Config:
        from_attributes = True


class FileBase(BaseModel):
    filename: str
    file_type: str
    file_size: int


class File(FileBase):
    id: int
    saved_path: str
    hash_md5: Optional[str] = None
    hash_sha1: Optional[str] = None
    hash_sha256: Optional[str] = None
    upload_time: datetime

    class Config:
        from_attributes = True


class AnalysisStatus(StrEnum):
    PENDING = "pending"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELED = "canceled"
    DEPRECATED = "deprecated"


class AnalysisType(StrEnum):
    STATIC = "static"
    DYNAMIC = "dynamic"
    HYBRID = "hybrid"


class AnalysisBase(BaseModel):
    file_id: int
    status: AnalysisStatus = AnalysisStatus.PENDING
    analysis_type: AnalysisType = AnalysisType.STATIC


class AnalysisConfig(BaseModel):
    """高级分析配置选项"""

    engines: List[str] = ["radare2", "ghidra", "angr"]
    fusion_strategy: str = "weighted_average"
    engine_weights: Optional[Dict[str, float]] = None
    plugins: List[str] = []
    depth: str = "normal"  # "fast", "normal", "deep"
    include_decompiled: bool = True
    include_symbolic: bool = False
    include_dataflow: bool = False
    include_controlflow: bool = False
    export_formats: List[str] = ["json"]
    timeout: int = 3600  # 默认超时时间(秒)
    priority: int = 0  # 优先级，0为正常


class Analysis(AnalysisBase):
    id: int
    start_time: datetime
    end_time: Optional[datetime] = None
    result_path: Optional[str] = None
    config: Optional[AnalysisConfig] = None
    progress: int = 0  # 进度(0-100)

    class Config:
        from_attributes = True


class FunctionBase(BaseModel):
    name: str
    address: str
    size: int
    complexity: float
    is_library: bool = False
    ai_annotation: Optional[str] = None


class Function(FunctionBase):
    id: int
    analysis_id: int

    class Config:
        from_attributes = True


class FunctionCall(BaseModel):
    id: int
    caller_id: int
    callee_id: int

    class Config:
        from_attributes = True


class StringData(BaseModel):
    id: int
    analysis_id: int
    value: str
    address: str

    class Config:
        from_attributes = True


class Vulnerability(BaseModel):
    id: int
    analysis_id: int
    type: str
    severity: str
    description: str
    function_id: Optional[int] = None
    address: Optional[str] = None
    confidence: str

    class Config:
        from_attributes = True


class Annotation(BaseModel):
    id: int
    analysis_id: int
    user_id: int
    content: str
    target_type: str  # "function", "string", "vulnerability", etc.
    target_id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class SharedNote(BaseModel):
    id: int
    analysis_id: int
    user_id: int
    title: str
    content: str
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class Tag(BaseModel):
    id: int
    name: str
    color: Optional[str] = None

    class Config:
        from_attributes = True


class AnalysisTag(BaseModel):
    id: int
    analysis_id: int
    tag_id: int
    user_id: int
    created_at: datetime

    class Config:
        from_attributes = True


class FileDetail(File):
    analysis: Optional[Analysis] = None


class SecurityFinding(BaseModel):
    """安全机制发现"""

    id: Optional[int] = None
    analysis_id: Optional[int] = None
    name: str
    type: str  # "anti_root", "anti_emulator", "device_fingerprinting", "other_security"
    severity: str  # "Critical", "High", "Medium", "Low"
    description: str
    matches: List[Dict[str, Any]] = []
    mitigation: Optional[str] = None
    detection_confidence: str  # "high", "medium", "low"
    metadata: Optional[Dict[str, Any]] = None

    class Config:
        from_attributes = True


class SecurityAnalysisResult(BaseModel):
    """安全分析结果汇总"""

    anti_root_mechanisms: List[SecurityFinding] = []
    anti_emulator_mechanisms: List[SecurityFinding] = []
    device_fingerprinting_mechanisms: List[SecurityFinding] = []
    other_security_mechanisms: List[SecurityFinding] = []
    security_risk_summary: Dict[str, int] = {}
    poc_suggestions: List[Dict[str, Any]] = []
    security_recommendations: List[Dict[str, Any]] = []


class AnalysisResult(Analysis):
    functions: List[Function] = []
    strings: List[StringData] = []
    vulnerabilities: List[Vulnerability] = []
    security_findings: Optional[SecurityAnalysisResult] = None
    crypto_findings: Optional[Dict[str, Any]] = None  # 加密分析结果
    quality_score: float = 0.0
    metadata: Optional[Dict[str, Any]] = None


class CollaborationData(BaseModel):
    annotations: List[Annotation] = []
    shared_notes: List[SharedNote] = []
    tags: List[Tag] = []


class AnalysisResultDetail(AnalysisResult):
    collaboration: CollaborationData = Field(default_factory=CollaborationData)


class BatchAnalysisRequest(BaseModel):
    file_ids: List[int]
    config: Optional[AnalysisConfig] = None


class FilePair(BaseModel):
    file1_id: int
    file2_id: int


class BatchComparisonRequest(BaseModel):
    file_pairs: List[FilePair]
    comparison_type: str = "all"  # "all", "functions", "strings", "vulnerabilities", "binary"


class AnalysisComparisonRequest(BaseModel):
    analysis_ids: List[int]
    comparison_type: str = "all"  # "all", "functions", "strings", "vulnerabilities", "binary"


class BinaryDiffResult(BaseModel):
    function_name: str
    similarity: float
    status: str  # "identical", "modified", "added", "removed"
    importance: int
    is_sensitive: bool = False
    changes: Dict[str, Any] = {}


class BinaryDiffCluster(BaseModel):
    category: str
    functions: List[str]
    count: int
    importance: float
    added: int = 0
    modified: int = 0
    removed: int = 0


class BinaryDiffSummary(BaseModel):
    total_functions: int
    identical_functions: int
    modified_functions: int
    added_functions: int
    removed_functions: int
    critical_changes: int
    high_importance_changes: int


class FileCreate(FileBase):
    saved_path: str


class AnalysisCreate(AnalysisBase):
    config: Optional[AnalysisConfig] = None


class AnnotationCreate(BaseModel):
    content: str
    target_type: str
    target_id: int


class SharedNoteCreate(BaseModel):
    title: str
    content: str


class TagCreate(BaseModel):
    name: str
    color: Optional[str] = None


class FileSearchResult(BaseModel):
    file_id: int
    filename: str
    file_type: str
    match_type: str  # "string", "function", "vulnerability", etc.
    match_content: str
    match_location: str
    score: float
    metadata: Optional[Dict[str, Any]] = None


class WebSocketMessage(BaseModel):
    type: str  # "analysis_progress", "collaboration_update", etc.
    data: Dict[str, Any]


class DynamicAnalysisConfig(BaseModel):
    """动态分析配置选项"""

    timeout: int = 120  # 超时时间(秒)
    device_type: str = "local"  # "local", "usb", "remote"
    remote_host: Optional[str] = None  # 远程设备主机名
    remote_port: Optional[int] = None  # 远程设备端口
    monitors: Dict[str, bool] = {
        "api_calls": True,
        "memory_operations": True,
        "network_traffic": True,
        "syscalls": True,
        "file_operations": True,
    }
    custom_script: Optional[str] = None  # 自定义脚本内容
    args: Optional[List[str]] = None  # 命令行参数
    package_name: Optional[str] = None  # 应用包名(Android)
    target_process: Optional[str] = None  # 目标进程名(针对dll/so)
    user_interaction_simulation: bool = False  # 是否模拟用户交互


class DynamicAnalysisResult(BaseModel):
    """动态分析结果"""

    api_calls: List[Dict[str, Any]] = []  # API调用
    memory_operations: List[Dict[str, Any]] = []  # 内存操作
    network_traffic: List[Dict[str, Any]] = []  # 网络流量
    syscalls: List[Dict[str, Any]] = []  # 系统调用
    file_operations: List[Dict[str, Any]] = []  # 文件操作
    behaviors: List[Dict[str, Any]] = []  # 行为特征
    runtime: Dict[str, Any] = {}  # 运行时信息


class AnalysisType(StrEnum):
    STATIC = "static"
    DYNAMIC = "dynamic"
    HYBRID = "hybrid"
