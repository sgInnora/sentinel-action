"""
重构后的API主入口

本文件实现了统一的API入口，包括所有API路由的注册、中间件配置和全局异常处理。
"""

from __future__ import annotations

import logging
import os
import time
import traceback
import uuid
from datetime import datetime

import structlog
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import JSONResponse

from src.api.middleware.correlation import CorrelationOtelMiddleware
from src.api.tracing import setup_tracing
from src.core.config import get_cors_origins

# 导入API路由
from .routers import router as base_api_router
from .routes import websocket_monitor
from .schemas import ErrorDetail, ErrorResponse


# 加载环境变量
load_dotenv()


# 从VERSION文件读取版本号（唯一版本源）
def _read_version() -> str:
    try:
        vf = os.path.join(os.path.dirname(__file__), "..", "..", "VERSION")
        return open(vf).read().strip()
    except FileNotFoundError:
        return "0.0.0-unknown"


_VERSION = _read_version()

# 配置结构化日志
try:
    from src.core.logging import configure_logging, get_logger

    configure_logging()
    logger = get_logger("api")
except ImportError:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )
    logger = logging.getLogger("api")

# OpenAPI tag descriptions
_OPENAPI_TAGS = [
    {"name": "analysis", "description": "二进制文件分析 — 启动/查询/导出/批量分析"},
    {"name": "security", "description": "安全分析 — 漏洞检测/反分析检测/安全报告"},
    {"name": "apk-analysis", "description": "APK专项分析 — Android应用安全审计"},
    {"name": "ai-analysis", "description": "AI增强分析 — 代码分析/智能生成"},
    {"name": "认证与授权", "description": "用户认证/JWT令牌/角色管理/API密钥"},
    {"name": "files", "description": "文件管理 — 上传/查询/搜索/删除"},
    {"name": "reports", "description": "报告管理 — 生成/查询分析报告"},
    {"name": "statistics", "description": "统计面板 — 分析统计/函数复杂度"},
    {"name": "PDF导出", "description": "PDF导出 — HTML/JSON/文件转PDF"},
    {"name": "knowledge_graph", "description": "知识图谱 — 实体/关系/路径查询/社区分析"},
    {"name": "apk-tracker", "description": "APK追踪 — 应用商店搜索/版本追踪/差异比较"},
    {"name": "pipeline", "description": "统一分析管线 — v2 pipeline触发"},
    {"name": "system", "description": "系统管理 — 健康检查/配置/审计日志"},
]

# 创建FastAPI应用
app = FastAPI(
    title="Innora-Sentinel API",
    description=(
        "AI驱动的二进制安全分析平台。支持 ELF/PE/Mach-O/APK 四格式分析，"
        "集成 Radare2/Angr/GDB/Frida(stnel) 工具链，637个LangGraph分析工具，"
        "多模型投票(MLX+Ollama+Claude+Gemini)，OWASP MASVS 2.1全覆盖。"
    ),
    version=_VERSION,
    openapi_tags=_OPENAPI_TAGS,
    license_info={"name": "MIT", "url": "https://opensource.org/licenses/MIT"},
)

# 配置CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 配置GZIP压缩 - 提升大响应性能 (改进点#54)
app.add_middleware(GZipMiddleware, minimum_size=1000)

# --- Observability Setup (OTel Tracing & Correlation ID) ---
# IMPORTANT: Instrument before adding custom middleware that needs trace context.
setup_tracing(app, service_name="innora-sentinel")
# This middleware must come after tracing is set up.
app.add_middleware(CorrelationOtelMiddleware)
# ---------------------------------------------------------

# 401/403 按路由模板计数：拒绝也是需要被看见的事实（凭据缺失、租户不符、权限不足）。
try:
    from src.middleware.rejection_metrics import RejectionMetricsMiddleware

    app.add_middleware(RejectionMetricsMiddleware)
    logger.info("鉴权拒绝指标中间件已启用")
except ImportError as e:
    logger.warning(f"鉴权拒绝指标中间件未加载: {e}")

# 请求体大小上限中间件 (H10 anti memory/disk DoS): 在 body 被 Starlette 缓冲到
# SpooledTemporaryFile 之前, 按 Content-Length header 拒绝超大请求 (413)。upload_file
# 仍保留精确的 500MB 单文件 post-read 检查作为兜底 (含 chunked 无 Content-Length 的情况)。
try:
    from src.api.middleware.body_size_limit import MaxBodySizeMiddleware

    app.add_middleware(MaxBodySizeMiddleware)
    logger.info("请求体大小上限中间件已启用")
except ImportError as e:
    logger.warning(f"请求体大小上限中间件未加载: {e}")

# 注册速率限制中间件
try:
    from src.api.middleware.rate_limiter import rate_limit_middleware

    app.middleware("http")(rate_limit_middleware)
    logger.info("速率限制中间件已启用")
except ImportError as e:
    logger.warning(f"速率限制中间件未启用: {e}")

# 创建必要的目录
uploads_dir = os.getenv("UPLOADS_DIR", "../data/uploads")
results_dir = os.getenv("ANALYSIS_RESULTS_DIR", "../data/analysis_results")
tuning_dir = os.getenv("TUNING_DIR", "../data/tuning")

try:
    os.makedirs(uploads_dir, exist_ok=True)
    os.makedirs(results_dir, exist_ok=True)
    os.makedirs(tuning_dir, exist_ok=True)
except OSError:
    uploads_dir = "/tmp/uploads"
    results_dir = "/tmp/analysis_results"
    tuning_dir = "/tmp/tuning"
    os.makedirs(uploads_dir, exist_ok=True)
    os.makedirs(results_dir, exist_ok=True)
    os.makedirs(tuning_dir, exist_ok=True)

# 注册基础路由
app.include_router(base_api_router, prefix="/api/v1")

# Auth is already mounted exactly once inside base_api_router.
app.include_router(websocket_monitor.router)

# === SaaS routers (merged from saas_app.py per R9 decision — unified /api/v1 prefix) ===
# Internal router prefixes are /v1/scans, /v1/files, /v1 — mounting at "/api" gives /api/v1/*.
# Protected routers use Depends(verify_api_key) for B2B API-Key auth (sk_live_xxx).
# Quota router has per-endpoint API-key authentication.
from .routers.saas_files import router as _saas_files_router  # noqa: E402
from .routers.saas_quota import router as _saas_quota_router  # noqa: E402
from .routers.saas_scans import router as _saas_scans_router  # noqa: E402
from .services.saas_auth import verify_api_key as _saas_verify_api_key  # noqa: E402


app.include_router(_saas_scans_router, prefix="/api", dependencies=[Depends(_saas_verify_api_key)])
app.include_router(_saas_files_router, prefix="/api", dependencies=[Depends(_saas_verify_api_key)])
app.include_router(_saas_quota_router, prefix="/api")

# === 【c449 新增】通知系统 REST API——通知系统 API 化（P0） ===
# notifications router 内部 prefix=/v1 → 挂 /api 得 /api/v1/notifications/*;
# 认证: Depends(verify_api_key)（B2B API-Key auth——sk_live_xxx）。
from .routers.notifications import router as _notifications_router  # noqa: E402


app.include_router(
    _notifications_router, prefix="/api", dependencies=[Depends(_saas_verify_api_key)]
)

# === Observability routers — 此前从未注册导致 Prometheus scrape 永远 404 ===
# metrics router 内部 prefix=/metrics → 挂 /api/v1 得 /api/v1/metrics/*;
# sla router 内部已带 /api/v1/sla 完整 prefix → 不再加前缀.
from .metrics_endpoints import router as _metrics_router  # noqa: E402
from .sla_endpoints import router as _sla_router  # noqa: E402


app.include_router(_metrics_router, prefix="/api/v1", dependencies=[Depends(_saas_verify_api_key)])
app.include_router(_sla_router, dependencies=[Depends(_saas_verify_api_key)])


@app.get(
    "/",
    tags=["system"],
    summary="API根路径",
    response_description="平台基础信息和文档链接",
)
def read_root() -> Any:
    """返回API名称、版本号、文档入口等基础信息。"""
    return {
        "name": "Innora-Sentinel API",
        "version": _VERSION,
        "description": "二进制文件分析和AI增强的安全分析平台API",
        "documentation": "/docs",
        "server_time": datetime.now().isoformat(),
    }


@app.get(
    "/health",
    tags=["system"],
    summary="健康检查",
    response_description="服务运行状态",
)
def health_check() -> Any:
    """监控探针端点。返回服务状态、时间戳和版本号，用于Prometheus/k8s liveness probe。"""
    return {"status": "healthy", "time": datetime.now().isoformat(), "version": _VERSION}


@app.get(
    "/api/v1/audit/recent",
    tags=["system"],
    summary="最近审计事件",
    response_description="审计日志列表",
    dependencies=[Depends(_saas_verify_api_key)],
)
def get_recent_audit_events(limit: int = 50) -> Any:
    """获取最近的审计日志事件（管理员接口）。返回最近N条审计记录，包含操作类型、用户、时间。"""
    try:
        import json

        from src.core.audit import audit_log

        if not audit_log._log_file.exists():
            return {"events": [], "total": 0}
        lines = audit_log._log_file.read_text(encoding="utf-8").strip().split("\n")
        events = [json.loads(line) for line in lines[-limit:] if line.strip()]
        events.reverse()
        return {"events": events, "total": len(lines)}
    except Exception as e:
        return {"events": [], "total": 0, "error": str(e)}


@app.get(
    "/config",
    tags=["system"],
    summary="公开配置",
    response_description="可用引擎、AI服务和支持的文件类型",
)
def get_public_config() -> Any:
    """返回平台公开配置：支持的分析引擎、AI服务、文件格式和上传限制。"""
    return {
        "available_engines": ["radare2", "angr", "ghidra"],
        "ai_services": ["openai", "claude", "ollama"],
        "supported_file_types": ["elf", "pe", "apk", "dex", "so", "dll", "exe", "jar", "class"],
        "use_pipeline": True,
        "enable_tuning": True,
        "max_upload_size_mb": 100,
    }


@app.on_event("startup")
async def startup_event() -> None:
    """应用启动事件处理"""
    # === Production secrets validation (refuses start if critical env vars missing) ===
    # Lazy import to avoid circular dependency at module load time.
    from src.api.services.startup_validation import (
        StartupValidationError,
        validate_production_secrets,
    )

    try:
        validate_production_secrets()  # raises in production if SECRET_KEY etc unset/insecure
    except StartupValidationError:
        logger.critical("Startup validation failed — refusing to start in production")
        raise  # propagate to uvicorn; container will exit non-zero, kept failing in deploys

    logger.info("API服务已启动")

    # 初始化目录
    logger.info(f"上传目录: {uploads_dir}")
    logger.info(f"分析结果目录: {results_dir}")
    logger.info(f"微调目录: {tuning_dir}")

    # 检查AI服务可用性
    try:
        from .services.ai_service import AIService

        ai_service = AIService()
        provider_name = ai_service.provider_name

        try:
            test_response = ai_service.generate_response("Hello AI")
            logger.info(f"✅ AI服务可用 ({provider_name}): {test_response[:30]}...")
        except Exception as e:
            logger.warning(f"❌ AI服务 ({provider_name}) 初始化失败: {e!s}")

        # 检查所有可用提供商
        available_providers = ai_service.get_available_providers()
        if available_providers:
            logger.info(f"可用AI提供商: {', '.join(available_providers)}")
        else:
            logger.warning("没有可用的AI提供商。部分功能可能受限。")

    except Exception as e:
        logger.error(f"❌ AI服务模块错误: {e!s}")

    # 重启后 reset 孤儿 PROCESSING 分析 → FAILED (Web UI in-process BackgroundTasks 随重启死,
    # 原无 reset → 永久死锁 WebUI 看不到 COMPLETED)。SaaS 路径独立 SaasScan+worker 不受影响。
    try:
        from .handlers.database import SessionLocal
        from .services.analysis_management import reset_stale_processing_analyses

        _sweep_db = SessionLocal()
        try:
            _n = reset_stale_processing_analyses(_sweep_db)
            if _n:
                logger.info(f"启动 sweep: reset {_n} 个孤儿 PROCESSING 分析 → FAILED")
        finally:
            _sweep_db.close()
    except Exception as e:
        logger.error(f"启动 PROCESSING sweep 失败: {e!s}")


@app.on_event("shutdown")
async def shutdown_event() -> None:
    """应用关闭事件处理"""
    logger.info("API服务已关闭")


# 异常处理器 - SentinelError统一层级
try:
    import structlog

    from src.core.exceptions import SentinelError

    @app.exception_handler(SentinelError)
    async def sentinel_exception_handler(request: Request, exc: SentinelError) -> Any:
        """统一SentinelError异常处理"""
        context_vars = structlog.contextvars.get_contextvars()
        request_id = context_vars.get("request_id", "unknown")

        logger.error(f"SentinelError: {exc.error_code} - {exc.detail}", exc_info=exc)
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "status": "error",
                "error": exc.to_dict(),
                "meta": {
                    "timestamp": datetime.now().isoformat(),
                    "request_id": request_id,
                    "version": _VERSION,
                },
            },
        )

except ImportError:
    pass


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> Any:
    """处理请求验证错误"""
    context_vars = structlog.contextvars.get_contextvars()
    request_id = context_vars.get("request_id", "unknown")
    logger.error("请求验证错误", details=exc.errors())

    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content=ErrorResponse(
            status="error",
            error=ErrorDetail(
                code="validation_error",
                message="请求数据验证失败",
                details={"errors": exc.errors()},
            ),
            meta={
                "timestamp": datetime.now().isoformat(),
                "request_id": request_id,
                "version": _VERSION,
            },
        ).dict(),
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> Any:
    """全局异常处理器"""
    context_vars = structlog.contextvars.get_contextvars()
    request_id = context_vars.get("request_id", "unknown")
    logger.error("未处理的异常", exc_info=exc)

    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content=ErrorResponse(
            status="error",
            error=ErrorDetail(
                code="internal_server_error",
                message="服务器内部错误",
                details=(
                    {"error": str(exc)} if os.getenv("DEBUG", "false").lower() == "true" else None
                ),
            ),
            meta={
                "timestamp": datetime.now().isoformat(),
                "request_id": request_id,
                "version": _VERSION,
            },
        ).dict(),
    )


# 主入口
if __name__ == "__main__":
    import uvicorn

    host = os.getenv("API_HOST", "0.0.0.0")
    port = int(os.getenv("API_PORT", "8000"))
    debug = os.getenv("API_DEBUG", "false").lower() == "true"
    reload = os.getenv("API_RELOAD", "false").lower() == "true"
    workers = int(os.getenv("API_WORKERS", "4"))

    # 生产环境配置 - 1000 QPS 优化
    if not debug and not reload:
        # 使用 uvloop 提升性能
        try:
            import uvloop

            uvloop.install()
            logger.info("Using uvloop for high performance")
        except ImportError:
            logger.warning("uvloop not available, using default event loop")

    logger.info(f"Starting API server on {host}:{port} (workers={workers}, debug={debug})")

    # 生产配置
    uvicorn.run(
        "src.api.main:app",
        host=host,
        port=port,
        reload=reload,
        workers=workers,
        loop="uvloop" if not debug else "auto",
        http="h2c",
        limit_concurrency=1000,
        limit_max_requests=10000,
        timeout_keep_alive=120,
    )

# === 【c455 新增】Webhook 集成 REST API——Webhook 集成 API 化（P1） ===
# webhooks router 内部 prefix=/v1 → 挂 /api 得 /api/v1/webhooks/*;
# 认证: Depends(verify_api_key)（B2B API-Key auth——sk_live_xxx）。
# 修复: 修复前 integrations.py 的 webhook 端点未在 main.py 注册（API 不可达）
# + WebhookManager 内存存储（重启丢失）+ 无租户隔离。
from .routers.webhooks import router as _webhooks_router  # noqa: E402


app.include_router(_webhooks_router, prefix="/api", dependencies=[Depends(_saas_verify_api_key)])

# === 【c457 新增】审计日志 REST API——审计日志 API 化（P2 / Phase 3 第 1 项） ===
# audit_logs router 内部 prefix=/v1 → 挂 /api 得 /api/v1/audit-logs/*;
# 认证: Depends(verify_api_key)（B2B API-Key auth——sk_live_xxx）。
# 合规框架: SOC2 / ISO27001 / PCI-DSS。
from .routers.audit_logs import router as _audit_logs_router  # noqa: E402


app.include_router(_audit_logs_router, prefix="/api", dependencies=[Depends(_saas_verify_api_key)])

# === 【c458 新增】团队协作 REST API——团队协作 API 化（P2 / Phase 3 第 2 项） ===
# team router 内部 prefix=/v1/team → 挂 /api 得 /api/v1/team/*;
# 认证: Depends(verify_api_key)（B2B API-Key auth——sk_live_xxx）
# ——accept/reject 端点为公开端点（通过邀请码认证——无需 API key）。
from .routers.team import router as _team_router  # noqa: E402


app.include_router(_team_router, prefix="/api")

# === 【c461 新增】实时监控/告警 REST API——实时监控/告警 API 化（P1） ===
# monitoring router 内部 prefix=/v1 → 挂 /api 得 /api/v1/metrics/*,
# /api/v1/alert-rules/*, /api/v1/alerts/*;
# 认证: Depends(verify_api_key)（B2B API-Key auth——sk_live_xxx）。
from .routers.monitoring import router as _monitoring_router  # noqa: E402


app.include_router(_monitoring_router, prefix="/api", dependencies=[Depends(_saas_verify_api_key)])

# === 【c467 新增】Stripe 计费 REST API——Stripe 计费集成（P3 / Phase 4: 补充功能） ===
# stripe_billing router 内部 prefix=/v1/billing → 挂 /api 得 /api/v1/billing/*;
# 认证: Depends(verify_api_key)（B2B API-Key auth——sk_live_xxx）
# ——plans/webhook 端点为公开端点（无需认证）。
from typing import Any

from .routers.stripe_billing import router as _stripe_billing_router  # noqa: E402


app.include_router(_stripe_billing_router, prefix="/api")
