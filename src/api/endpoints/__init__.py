"""
API端点模块

包含系统的所有API端点实现。
"""

from ..routers import router as main_api_router


# 导出所有路由器
routers = [main_api_router]
