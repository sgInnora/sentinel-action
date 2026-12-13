"""
Account Security Pipeline Stage - 账户安全测试 Pipeline Stage

此模块实现 Pipeline Stage 接口，用于与 AnalysisPipeline 集成。
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Optional

from ..context import PipelineContext
from .base import BasePipelineStage


logger = logging.getLogger(__name__)


class AccountSecurityStage(BasePipelineStage):
    """账户安全测试 Stage

    在 Pipeline 中执行账户安全测试，包括：
    - Token/ Session安全检测
    - 认证绕过漏洞检测
    - Cookie安全测试
    - 凭证存储检测
    """

    name = "account_security"
    description = "账户安全测试 - Token/凭证/加密检测"
    required = False  # 可选阶段

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._tester = None
        self._config = kwargs.get("config", {})

    @property
    def tester(self) -> Any:
        """延迟初始化测试器"""
        if self._tester is None:
            try:
                from ...account_security import AccountSecurityTester

                self._tester = AccountSecurityTester(config=self._config)
            except ImportError as e:
                logger.warning(f"AccountSecurityTester not available: {e}")
        return self._tester

    async def execute(self, context: PipelineContext) -> PipelineContext:
        """执行账户安全测试

        Args:
            context: Pipeline 上下文

        Returns:
            更新后的上下文
        """
        if not self.tester:
            logger.warning("AccountSecurityTester not available, skipping stage")
            context.set_result(self.name, {"error": "Tester not available"})
            return context

        try:
            # 获取输入（二进制文件路径）
            binary_path = context.target_path
            if not binary_path:
                binary_path = context.config.get("target_path")

            if not binary_path or not Path(binary_path).exists():
                logger.warning(f"Binary path not found: {binary_path}")
                context.set_result(self.name, {"error": "Binary path not found"})
                return context

            self.logger.info(f"Testing account security for: {binary_path}")

            # 执行测试
            result = self.tester.test(binary_path)

            # 将结果存入上下文
            result_data = result.to_dict()
            context.set_result(self.name, result_data)

            # 更新上下文中的安全相关信息
            if not hasattr(context, "security_data"):
                context.security_data = {}

            context.security_data["risk_score"] = result.risk_score
            context.security_data["critical_findings"] = [
                {"title": f.title, "severity": f.severity.name}
                for f in result.findings
                if f.severity.name == "CRITICAL"
            ]
            context.security_data["vulnerabilities"] = result.vulnerabilities

            self.logger.info(
                f"Account security test complete: {len(result.findings)} findings, "
                f"risk score: {result.risk_score:.2f}"
            )

        except Exception as e:
            self.logger.error(f"Account security test failed: {e}")
            context.set_result(self.name, {"error": str(e)})

        return context

    def should_skip(self, context: PipelineContext) -> bool:
        """判断是否跳过此 Stage"""
        if context.config.get("skip_account_security", False):
            return True
        return super().should_skip(context)


# ==================== 导出 ====================


__all__ = ["AccountSecurityStage"]
