import os

from dotenv import load_dotenv


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))
import enum
from uuid import uuid4

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    String,
    Table,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import backref, relationship
from sqlalchemy.sql import func

from .database import Base


# 默认系统租户ID（用于向后兼容）
DEFAULT_TENANT_ID = "00000000-0000-0000-0000-000000000001"


# 用户角色枚举
class UserRole(enum.StrEnum):
    ADMIN = "admin"  # 管理员
    ANALYST = "analyst"  # 分析师
    VIEWER = "viewer"  # 查看者
    API_USER = "api_user"  # API用户


# 权限枚举
class Permission(enum.StrEnum):
    UPLOAD_FILE = "upload_file"  # 上传文件
    DELETE_FILE = "delete_file"  # 删除文件
    VIEW_FILE = "view_file"  # 查看文件
    RUN_ANALYSIS = "run_analysis"  # 运行分析
    VIEW_ANALYSIS = "view_analysis"  # 查看分析结果
    MODIFY_ANALYSIS = "modify_analysis"  # 修改分析设置
    ADMIN_USERS = "admin_users"  # 管理用户
    ADMIN_SYSTEM = "admin_system"  # 管理系统设置
    API_ACCESS = "api_access"  # API访问


# 角色-权限关联表
role_permissions = Table(
    "role_permissions",
    Base.metadata,
    Column("role", String, ForeignKey("roles.name")),
    Column("permission", String),
)


# 角色表
class Role(Base):
    __tablename__ = "roles"

    name = Column(String, primary_key=True)
    description = Column(String)

    # 配置级联删除
    users = relationship("User", back_populates="role")


# 订阅计划类型
class PlanType(enum.StrEnum):
    FREE = "free"  # 免费计划
    BASIC = "basic"  # 基础计划
    PRO = "pro"  # 专业计划
    ENTERPRISE = "enterprise"  # 企业计划


# 订阅计划表
class SubscriptionPlan(Base):
    __tablename__ = "subscription_plans"

    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    plan_type = Column(String, nullable=False)
    description = Column(Text)
    price_monthly = Column(Float, nullable=False)  # 月度价格
    price_yearly = Column(Float, nullable=False)  # 年度价格
    credits = Column(Integer, nullable=False)  # 包含的积分数量
    features = Column(Text, nullable=True)  # JSON格式的功能列表
    is_active = Column(Boolean, default=True)  # 是否可用
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    subscriptions = relationship("Subscription", back_populates="plan")


# 用户表
class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(
        UUID(as_uuid=True), nullable=True, index=True
    )  # multi-tenant 解耦(方向d): tenants 属独立 infrastructure Base(api 未激活), 去 DB 级 FK 约束保留 UUID 列供未来 reconcile
    tenant_name = Column(String, nullable=True)  # progressive: display name for personal workspace
    username = Column(String, unique=True, index=True)
    email = Column(String, unique=True, index=True)
    full_name = Column(String)
    hashed_password = Column(String)
    role_name = Column(String, ForeignKey("roles.name"))
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    last_login = Column(DateTime(timezone=True), nullable=True)
    api_key = Column(String, unique=True, nullable=True)

    # 邮箱验证
    email_verified = Column(Boolean, default=False)
    email_verification_token = Column(String, nullable=True)

    # 详细信息
    company = Column(String, nullable=True)
    phone = Column(String, nullable=True)
    address = Column(String, nullable=True)
    profile_image = Column(String, nullable=True)
    timezone = Column(String, default="UTC")
    language = Column(String, default="zh-CN")

    # 积分相关
    credits = Column(Integer, default=0)  # 当前积分余额

    # 推荐关系
    referral_code = Column(String, unique=True, nullable=True, index=True)
    referred_by = Column(Integer, ForeignKey("users.id"), nullable=True)

    role = relationship("Role", back_populates="users")
    files = relationship("File", back_populates="owner")
    analysis_jobs = relationship("Analysis", back_populates="user")
    tokens = relationship("Token", back_populates="user")
    subscription = relationship("Subscription", back_populates="user", uselist=False)
    credit_transactions = relationship("CreditTransaction", back_populates="user")
    credit_transfers = relationship(
        "CreditTransfer", foreign_keys="CreditTransfer.sender_id", back_populates="sender"
    )
    credit_received = relationship(
        "CreditTransfer", foreign_keys="CreditTransfer.recipient_id", back_populates="recipient"
    )
    invoices = relationship("Invoice", back_populates="user")
    referrals = relationship("User", backref=backref("referrer", remote_side=[id]))
    redeem_codes = relationship(
        "RedeemCode", foreign_keys="RedeemCode.created_by_id", back_populates="created_by"
    )


# 订阅表
class Subscription(Base):
    __tablename__ = "subscriptions"

    id = Column(Integer, primary_key=True)
    tenant_id = Column(
        UUID(as_uuid=True), nullable=True, index=True
    )  # multi-tenant 解耦(方向d): tenants 属独立 infrastructure Base(api 未激活), 去 DB 级 FK 约束保留 UUID 列供未来 reconcile
    user_id = Column(Integer, ForeignKey("users.id"), unique=True)
    plan_id = Column(Integer, ForeignKey("subscription_plans.id"))
    status = Column(String)  # active, canceled, expired
    start_date = Column(DateTime(timezone=True), server_default=func.now())
    end_date = Column(DateTime(timezone=True), nullable=True)
    is_auto_renew = Column(Boolean, default=True)
    payment_method = Column(String, nullable=True)
    payment_id = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    user = relationship("User", back_populates="subscription")
    plan = relationship("SubscriptionPlan", back_populates="subscriptions")


# 积分交易记录
class CreditTransaction(Base):
    __tablename__ = "credit_transactions"

    id = Column(Integer, primary_key=True)
    tenant_id = Column(
        UUID(as_uuid=True), nullable=True, index=True
    )  # multi-tenant 解耦(方向d): tenants 属独立 infrastructure Base(api 未激活), 去 DB 级 FK 约束保留 UUID 列供未来 reconcile
    user_id = Column(Integer, ForeignKey("users.id"))
    amount = Column(Integer, nullable=False)  # 正数为增加，负数为减少
    transaction_type = Column(
        String, nullable=False
    )  # purchase, usage, transfer, refund, promotion, referral
    entity_type = Column(String, nullable=True)  # 相关实体类型，如 analysis, file, api, etc.
    entity_id = Column(Integer, nullable=True)  # 相关实体ID
    description = Column(String)
    balance_after = Column(Integer, nullable=False)  # 交易后余额
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    user = relationship("User", back_populates="credit_transactions")


# 积分转账记录
class CreditTransfer(Base):
    __tablename__ = "credit_transfers"

    id = Column(Integer, primary_key=True)
    sender_id = Column(Integer, ForeignKey("users.id"))
    recipient_id = Column(Integer, ForeignKey("users.id"))
    amount = Column(Integer, nullable=False)
    message = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    sender = relationship("User", foreign_keys=[sender_id], back_populates="credit_transfers")
    recipient = relationship("User", foreign_keys=[recipient_id], back_populates="credit_received")


# 积分价格表
class CreditPrice(Base):
    __tablename__ = "credit_prices"

    id = Column(Integer, primary_key=True)
    amount = Column(Integer, nullable=False)  # 积分数量
    price = Column(Float, nullable=False)  # 价格（元）
    is_active = Column(Boolean, default=True)
    discount_percentage = Column(Float, default=0.0)  # 折扣百分比
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())


# 积分兑换码
class RedeemCode(Base):
    __tablename__ = "redeem_codes"

    id = Column(Integer, primary_key=True)
    code = Column(String, unique=True, nullable=False, index=True)
    credit_amount = Column(Integer, nullable=False)  # 兑换积分数量
    is_used = Column(Boolean, default=False)
    is_active = Column(Boolean, default=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    created_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    redeemed_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    redeemed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    created_by = relationship("User", foreign_keys=[created_by_id], back_populates="redeem_codes")
    redeemed_by = relationship("User", foreign_keys=[redeemed_by_id])


# 发票/收据表
class Invoice(Base):
    __tablename__ = "invoices"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    invoice_number = Column(String, unique=True, nullable=False)
    amount = Column(Float, nullable=False)
    credits_purchased = Column(Integer, nullable=False)
    payment_method = Column(String)
    payment_id = Column(String, nullable=True)
    status = Column(String)  # paid, pending, canceled
    invoice_date = Column(DateTime(timezone=True), server_default=func.now())
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    user = relationship("User", back_populates="invoices")


# API令牌表
class Token(Base):
    __tablename__ = "tokens"

    id = Column(Integer, primary_key=True)
    token = Column(String, unique=True, index=True)
    token_type = Column(String)  # access, refresh
    user_id = Column(Integer, ForeignKey("users.id"))
    expires_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    is_revoked = Column(Boolean, default=False)

    user = relationship("User", back_populates="tokens")


# 访问日志表
class AccessLog(Base):
    __tablename__ = "access_logs"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    ip_address = Column(String)
    endpoint = Column(String)
    method = Column(String)
    status_code = Column(Integer)
    timestamp = Column(DateTime(timezone=True), server_default=func.now())
    user_agent = Column(String, nullable=True)
    request_id = Column(String, nullable=True)
    execution_time = Column(Float, nullable=True)  # 毫秒


class File(Base):
    __tablename__ = "files"

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(
        UUID(as_uuid=True), nullable=True, index=True
    )  # multi-tenant 解耦(方向d): tenants 属独立 infrastructure Base(api 未激活), 去 DB 级 FK 约束保留 UUID 列供未来 reconcile
    filename = Column(String, index=True)
    saved_path = Column(String, unique=True, index=True)
    file_type = Column(String, index=True)
    file_size = Column(Integer)
    hash_md5 = Column(String)
    hash_sha1 = Column(String)
    hash_sha256 = Column(String)
    upload_time = Column(DateTime(timezone=True), server_default=func.now())
    # 添加用户关联
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    is_public = Column(Boolean, default=False)  # 是否公开分享

    owner = relationship("User", back_populates="files")
    analysis = relationship("Analysis", back_populates="file", uselist=False)
    # 添加访问控制关联
    shared_with = relationship("FileSharing", back_populates="file")


# 功能成本配置
class FeatureCost(Base):
    __tablename__ = "feature_costs"

    id = Column(Integer, primary_key=True)
    feature_name = Column(String, nullable=False, unique=True)
    description = Column(Text)
    category = Column(String)  # analysis, comparison, api, etc.
    base_cost = Column(Integer, nullable=False)  # 基础积分成本
    unit_type = Column(String, nullable=True)  # 计量单位类型（文件大小，时间等）
    unit_cost = Column(Float, nullable=True)  # 每单位额外成本
    min_cost = Column(Integer, nullable=False)  # 最低成本
    max_cost = Column(Integer, nullable=True)  # 最高成本（如果有）
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())


# 引擎特定成本
class EngineCost(Base):
    __tablename__ = "engine_costs"

    id = Column(Integer, primary_key=True)
    engine_name = Column(String, nullable=False, unique=True)
    description = Column(Text)
    base_cost = Column(Integer, nullable=False)  # 基础积分成本
    unit_cost = Column(Float, nullable=True)  # 每MB额外成本
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())


# 报告模板
class ReportTemplate(Base):
    __tablename__ = "report_templates"

    id = Column(Integer, primary_key=True)
    tenant_id = Column(
        UUID(as_uuid=True), nullable=True, index=True
    )  # multi-tenant 解耦(方向d): tenants 属独立 infrastructure Base(api 未激活), 去 DB 级 FK 约束保留 UUID 列供未来 reconcile
    name = Column(String, nullable=False)
    description = Column(Text)
    template_type = Column(String, nullable=False)  # analysis, comparison, batch, custom
    is_system = Column(Boolean, default=False)  # 是否系统内置模板
    creator_id = Column(Integer, ForeignKey("users.id"), nullable=True)  # 为空表示系统模板
    template_data = Column(Text, nullable=False)  # JSON 格式的模板数据
    is_public = Column(Boolean, default=False)  # 是否公开分享
    cover_image = Column(String, nullable=True)  # 封面图片
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    creator = relationship("User", backref="templates")
    reports = relationship("Report", back_populates="template")


# 导出的报告
class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True)
    tenant_id = Column(
        UUID(as_uuid=True), nullable=True, index=True
    )  # multi-tenant 解耦(方向d): tenants 属独立 infrastructure Base(api 未激活), 去 DB 级 FK 约束保留 UUID 列供未来 reconcile
    name = Column(String, nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"))
    template_id = Column(Integer, ForeignKey("report_templates.id"))
    entity_type = Column(String, nullable=False)  # analysis, comparison, batch
    entity_id = Column(Integer, nullable=False)  # 分析ID、比较ID或批次ID
    report_data = Column(Text, nullable=False)  # JSON 格式的报告数据
    output_format = Column(String, nullable=False)  # pdf, html, docx
    file_path = Column(String, nullable=False)  # 生成的报告文件路径
    credits_used = Column(Integer, nullable=False)  # 生成报告消耗的积分
    is_public = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    user = relationship("User", backref="reports")
    template = relationship("ReportTemplate", back_populates="reports")


# 文件共享表
class FileSharing(Base):
    __tablename__ = "file_sharing"

    id = Column(Integer, primary_key=True)
    file_id = Column(Integer, ForeignKey("files.id"))
    shared_with_user_id = Column(Integer, ForeignKey("users.id"))
    shared_by_user_id = Column(Integer, ForeignKey("users.id"))
    permission_level = Column(String)  # view, analyze, full
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    expires_at = Column(DateTime(timezone=True), nullable=True)

    file = relationship("File", back_populates="shared_with")
    shared_with_user = relationship("User", foreign_keys=[shared_with_user_id])
    shared_by_user = relationship("User", foreign_keys=[shared_by_user_id])


class Analysis(Base):
    __tablename__ = "analyses"

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(
        UUID(as_uuid=True), nullable=True, index=True
    )  # multi-tenant 解耦(方向d): tenants 属独立 infrastructure Base(api 未激活), 去 DB 级 FK 约束保留 UUID 列供未来 reconcile
    file_id = Column(Integer, ForeignKey("files.id"))
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)  # 执行分析的用户
    status = Column(String, index=True)  # pending, processing, completed, failed
    analysis_type = Column(String, index=True, default="static")  # static, dynamic, hybrid
    start_time = Column(DateTime(timezone=True), server_default=func.now())
    end_time = Column(DateTime(timezone=True), nullable=True)
    result_path = Column(String, nullable=True)
    config_json = Column(Text, nullable=True)  # 保存分析配置的JSON
    progress = Column(Integer, default=0)  # 进度百分比0-100
    task_id = Column(String, nullable=True)  # 外部任务ID
    error_message = Column(Text, nullable=True)  # 错误消息

    # 批处理字段
    batch_id = Column(String, nullable=True, index=True)  # 批处理ID
    batch_index = Column(Integer, nullable=True)  # 在批处理中的索引
    batch_total = Column(Integer, nullable=True)  # 批处理总数

    # 访问控制
    is_public = Column(Boolean, default=False)  # 结果是否公开

    file = relationship("File", back_populates="analysis")
    user = relationship("User", back_populates="analysis_jobs")
    functions = relationship("Function", back_populates="analysis")
    strings = relationship("StringData", back_populates="analysis")
    vulnerabilities = relationship("Vulnerability", back_populates="analysis")
    # 添加访问控制记录
    shared_with = relationship("AnalysisSharing", back_populates="analysis")


# 分析结果共享表
class AnalysisSharing(Base):
    __tablename__ = "analysis_sharing"

    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"))
    shared_with_user_id = Column(Integer, ForeignKey("users.id"))
    shared_by_user_id = Column(Integer, ForeignKey("users.id"))
    permission_level = Column(String)  # view, annotate, full
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    expires_at = Column(DateTime(timezone=True), nullable=True)

    analysis = relationship("Analysis", back_populates="shared_with")
    shared_with_user = relationship("User", foreign_keys=[shared_with_user_id])
    shared_by_user = relationship("User", foreign_keys=[shared_by_user_id])


class Function(Base):
    __tablename__ = "functions"

    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"))
    name = Column(String, index=True)
    address = Column(String)
    size = Column(Integer)
    complexity = Column(Float)
    is_library = Column(Boolean, default=False)
    ai_annotation = Column(Text, nullable=True)

    analysis = relationship("Analysis", back_populates="functions")
    calls = relationship(
        "FunctionCall", foreign_keys="FunctionCall.caller_id", back_populates="caller"
    )


class FunctionCall(Base):
    __tablename__ = "function_calls"

    id = Column(Integer, primary_key=True, index=True)
    caller_id = Column(Integer, ForeignKey("functions.id"))
    callee_id = Column(Integer, ForeignKey("functions.id"))

    caller = relationship("Function", foreign_keys=[caller_id], back_populates="calls")
    callee = relationship("Function", foreign_keys=[callee_id])


class StringData(Base):
    __tablename__ = "strings"

    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"))
    value = Column(Text)
    address = Column(String)

    analysis = relationship("Analysis", back_populates="strings")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"))
    type = Column(String, index=True)
    severity = Column(String, index=True)  # Critical, High, Medium, Low, Info
    description = Column(Text)
    function_id = Column(Integer, ForeignKey("functions.id"), nullable=True)
    address = Column(String, nullable=True)
    confidence = Column(String)  # High, Medium, Low
    metadata_json = Column(Text, nullable=True)  # 存储额外数据的JSON

    analysis = relationship("Analysis", back_populates="vulnerabilities")
    function = relationship("Function", foreign_keys=[function_id])


# APK追踪相关模型


# 追踪的APP表
class TrackedApp(Base):
    __tablename__ = "tracked_apps"

    id = Column(Integer, primary_key=True)
    package_name = Column(String, unique=True, index=True, nullable=False)
    app_name = Column(String, nullable=False)
    tracking_enabled = Column(Boolean, default=True)
    tracking_frequency = Column(String, default="daily")  # hourly, daily, weekly
    auto_download = Column(Boolean, default=False)  # 是否自动下载新版本
    last_check = Column(DateTime(timezone=True), nullable=True)  # 最后检查时间
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    versions = relationship("AppVersion", back_populates="app")


# 应用版本表
class AppVersion(Base):
    __tablename__ = "app_versions"

    id = Column(Integer, primary_key=True)
    app_id = Column(Integer, ForeignKey("tracked_apps.id"))
    version_name = Column(String, nullable=False)
    version_code = Column(Integer, nullable=False)
    release_date = Column(DateTime(timezone=True), nullable=True)
    download_url = Column(String, nullable=True)
    file_size = Column(Integer, nullable=True)
    file_id = Column(Integer, ForeignKey("files.id"), nullable=True)  # 关联下载的文件
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    app = relationship("TrackedApp", back_populates="versions")
    file = relationship("File")

    # 唯一约束：每个应用的版本名称唯一
    __table_args__ = (UniqueConstraint("app_id", "version_name", name="uq_app_version_name"),)


# 下载任务表
class DownloadTask(Base):
    __tablename__ = "download_tasks"

    id = Column(Integer, primary_key=True)
    task_id = Column(String, unique=True, index=True, nullable=False)
    package_name = Column(String, nullable=False)
    source = Column(String, nullable=False)  # apkpure, apkmirror, aptoide, emulator
    version = Column(String, nullable=True)  # 版本号，可选
    emulator_id = Column(String, nullable=True)  # 模拟器ID，用于模拟器下载
    status = Column(String, nullable=False)  # pending, processing, completed, failed
    file_id = Column(Integer, ForeignKey("files.id"), nullable=True)  # 下载的文件ID
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    completed_at = Column(DateTime(timezone=True), nullable=True)

    file = relationship("File")

    # 注意：外键已在Column定义中声明，此处删除重复声明


# 更新检查任务表
class UpdateCheckTask(Base):
    __tablename__ = "update_check_tasks"

    id = Column(Integer, primary_key=True)
    task_id = Column(String, unique=True, index=True, nullable=False)
    app_id = Column(Integer, ForeignKey("tracked_apps.id"))
    status = Column(String, nullable=False)  # pending, processing, completed, failed
    has_updates = Column(Boolean, nullable=True)  # 是否有更新
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    completed_at = Column(DateTime(timezone=True), nullable=True)

    app = relationship("TrackedApp")


# 版本比较任务表
class VersionComparisonTask(Base):
    __tablename__ = "version_comparison_tasks"

    id = Column(Integer, primary_key=True)
    task_id = Column(String, unique=True, index=True, nullable=False)
    app_id = Column(Integer, ForeignKey("tracked_apps.id"))
    version1_id = Column(Integer, ForeignKey("app_versions.id"))
    version2_id = Column(Integer, ForeignKey("app_versions.id"))
    file1_id = Column(Integer, ForeignKey("files.id"))
    file2_id = Column(Integer, ForeignKey("files.id"))
    analysis1_id = Column(Integer, ForeignKey("analyses.id"))
    analysis2_id = Column(Integer, ForeignKey("analyses.id"))
    comparison_type = Column(
        String, nullable=False
    )  # all, binary, functions, strings, vulnerabilities
    status = Column(String, nullable=False)  # pending, processing, completed, failed
    result_path = Column(String, nullable=True)  # 比较结果文件路径
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    completed_at = Column(DateTime(timezone=True), nullable=True)

    app = relationship("TrackedApp")
    version1 = relationship("AppVersion", foreign_keys=[version1_id])
    version2 = relationship("AppVersion", foreign_keys=[version2_id])
    file1 = relationship("File", foreign_keys=[file1_id])
    file2 = relationship("File", foreign_keys=[file2_id])
    analysis1 = relationship("Analysis", foreign_keys=[analysis1_id])
    analysis2 = relationship("Analysis", foreign_keys=[analysis2_id])


# 安全发现
class SecurityFinding(Base):
    __tablename__ = "security_findings"

    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"), index=True)
    name = Column(String, nullable=False)
    type = Column(
        String, nullable=False
    )  # anti_root, anti_emulator, device_fingerprinting, other_security
    severity = Column(String, nullable=False)  # Critical, High, Medium, Low
    description = Column(Text, nullable=False)
    matches = Column(Text, nullable=True)  # JSON格式的匹配结果
    mitigation = Column(Text, nullable=True)  # 缓解措施
    detection_confidence = Column(String, nullable=False)  # high, medium, low
    used_for = Column(Text, nullable=True)  # 用途（设备指纹专用）
    category = Column(String, nullable=True)  # 类别（其他安全机制专用）
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    analysis = relationship("Analysis")


# 安全POC建议
class SecurityPOC(Base):
    __tablename__ = "security_pocs"

    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"), index=True)
    target_mechanism = Column(String, nullable=False)  # 针对的机制
    poc_type = Column(String, nullable=False)  # Xposed模块, Frida脚本等
    description = Column(Text, nullable=False)
    code_snippet = Column(Text, nullable=True)  # POC代码片段
    verification_steps = Column(Text, nullable=True)  # JSON格式的验证步骤
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    analysis = relationship("Analysis")


# 安全建议
class SecurityRecommendation(Base):
    __tablename__ = "security_recommendations"

    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("analyses.id"), index=True)
    category = Column(String, nullable=False)  # anti_root, anti_emulator, privacy, general
    title = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    recommendations = Column(Text, nullable=False)  # JSON格式的建议列表
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    analysis = relationship("Analysis")
