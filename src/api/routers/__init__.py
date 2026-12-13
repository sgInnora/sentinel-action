import os

from dotenv import load_dotenv
from fastapi import APIRouter


# 加载环境变量
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "../.env"))
# API routers module

# Create main router
router = APIRouter()

# 导入基础设施路由组件（认证、支付、文件管理等）
from src.analyzers_unified.api.v1.ai_analysis import router as ai_analysis_router

# 分析路由已迁移到 analyzers_unified/api/v1/
from src.analyzers_unified.api.v1.analysis import router as analysis_router
from src.analyzers_unified.api.v1.apk_analysis import router as analyze_apk_router
from src.analyzers_unified.api.v1.apk_tracker import router as apk_tracker_router
from src.analyzers_unified.api.v1.comparison import router as comparison_router
from src.analyzers_unified.api.v1.security import router as security_router

from .auth import router as auth_router
from .dashboard import router as dashboard_router
from .files import router as files_router
from .health import router as health_router

# Integrations router (Top1 competitive modules)
from .integrations import router as integrations_router

# 【c673 重新启用】知识图谱路由器——原「Temporarily disabled due to dependency issues」
# 已验证: 导入实测成功（routes=20）——依赖问题已不存在（历史遗留注释）
# 重新启用使前端知识图谱可视化组件（KnowledgeGraphViewer 等）可正常对接后端 API
from .knowledge_graph import router as knowledge_graph_router
from .pdf_export import router as pdf_export_router
from .report import router as report_router
from .statistics import router as statistics_router


# 包含所有路由（移除重复的前缀 - 它们已在各个路由中定义）
router.include_router(files_router)
router.include_router(analysis_router)
router.include_router(security_router)
router.include_router(statistics_router)
router.include_router(comparison_router)
router.include_router(report_router)
router.include_router(analyze_apk_router)
router.include_router(ai_analysis_router)
router.include_router(auth_router)
router.include_router(apk_tracker_router)
router.include_router(knowledge_graph_router)  # 【c673 重新启用】知识图谱路由器
router.include_router(pdf_export_router)
router.include_router(health_router)
router.include_router(integrations_router)

# G3-W2 Web UI Dashboard (MVP): 上传→扫描→可视化。
# 2026-10-31 挂载 (top1_cycle_20261031 C1-1.6): 原先仅 tests 引用 = 假健康信号;
# 挂载消除假信号并保留 G3-W2 交付物。MVP 内存存储, 生产部署前需 upload 加固 (R6 P1)。
router.include_router(dashboard_router)

# Demo mode API (C4, top1 产品层强化 P0-2): 匿名公开演示入口。
# 默认关 (SENTINEL_DEMO_MODE=0)——生产部署不暴露匿名入口;
# demo.innora.ai 部署时开启 (SENTINEL_DEMO_MODE=1)。
# 安全护栏: 限流 (per-IP) + 大小上限 + 格式白名单 + 样本隔离存储 + TTL 清理。
from .demo import router as demo_router


router.include_router(demo_router)

# Bing search and PayPal routers removed from public mount (v0.9.0 security hardening).
# Re-enable behind auth when needed:
#   router.include_router(bing_search_router)
#   paypal_webhook_router = create_paypal_router()
#   if paypal_webhook_router:
#       router.include_router(paypal_webhook_router)
#   paypal_payment_router = create_payment_router()
#   if paypal_payment_router:
#       router.include_router(paypal_payment_router)
