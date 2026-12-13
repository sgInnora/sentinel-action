#!/usr/bin/env python3
"""
增强的安全知识库服务
------------------

整合AI学习能力的安全知识管理服务，支持漏洞模式识别和安全规则学习
"""

import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.ai_enhanced_apk_analyzer import AIEnhancedAPKAnalyzer
from src.api.services.knowledge_service import KnowledgeService


# 配置日志
logger = logging.getLogger(__name__)


class EnhancedKnowledgeService(KnowledgeService):
    """
    增强的安全知识库服务

    在传统知识库基础上，增加AI学习能力，能够从分析结果中学习并强化安全评估能力
    """

    def __init__(self, knowledge_db_path: Optional[str] = None, use_ai: bool = True) -> None:
        """
        初始化增强的知识库服务

        Args:
            knowledge_db_path: 知识库路径
            use_ai: 是否使用AI增强功能
        """
        super().__init__(knowledge_db_path)
        self.use_ai = use_ai
        self.ai_analyzer = (
            AIEnhancedAPKAnalyzer(knowledge_db_path=knowledge_db_path) if use_ai else None
        )
        logger.info(f"增强知识库服务已初始化，AI增强状态: {use_ai}")

    def update_knowledge(self, analysis_result: Dict[str, Any]) -> bool:
        """
        将分析结果添加到知识库

        Args:
            analysis_result: 分析结果

        Returns:
            bool: 更新是否成功
        """
        try:
            # 提取安全问题和验证结果
            security_issues = analysis_result.get("security_issues", [])
            verification_results = analysis_result.get("verification_results", {})

            # 更新传统知识库
            success = super().update_knowledge(analysis_result)

            # 如果启用了AI，更新AI分析器的知识库
            if self.use_ai and self.ai_analyzer:
                try:
                    self.ai_analyzer._update_knowledge_db(security_issues, verification_results)
                    logger.info("AI知识库更新成功")
                except Exception as e:
                    logger.error(f"更新AI知识库时出错: {e!s}", exc_info=True)
                    # 如果AI更新失败但传统更新成功，仍然返回成功
                    return success

            return success
        except Exception as e:
            logger.error(f"更新知识库时出错: {e!s}", exc_info=True)
            return False

    def query_similar_vulnerabilities(self, vuln_info: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        查询与给定漏洞相似的历史漏洞

        Args:
            vuln_info: 漏洞信息

        Returns:
            List[Dict[str, Any]]: 相似漏洞列表
        """
        try:
            # 如果启用了AI，使用AI查询相似漏洞
            if self.use_ai and self.ai_analyzer:
                # 构建查询提示
                vuln_desc = vuln_info.get("description", "")
                vuln_type = vuln_info.get("category", "")

                # 获取AI分析器的知识库
                knowledge_db = self.ai_analyzer.security_knowledge
                vulnerability_patterns = knowledge_db.get("vulnerability_patterns", {})

                # 查找相关类型的漏洞
                similar_vulns = []
                if vuln_type in vulnerability_patterns:
                    type_vulns = vulnerability_patterns[vuln_type]
                    similar_vulns.extend(type_vulns)

                # 如果找到了相似漏洞，返回结果
                if similar_vulns:
                    return similar_vulns

            # 如果AI查询失败或未启用，使用传统方法查询
            return super().query_similar_vulnerabilities(vuln_info)
        except Exception as e:
            logger.error(f"查询相似漏洞时出错: {e!s}", exc_info=True)
            return []

    def get_knowledge_stats(self) -> Dict[str, Any]:
        """
        获取知识库统计信息

        Returns:
            Dict[str, Any]: 知识库统计信息
        """
        try:
            # 获取传统知识库统计信息
            stats = super().get_knowledge_stats()

            # 如果启用了AI，添加AI知识库统计
            if self.use_ai and self.ai_analyzer:
                ai_knowledge = self.ai_analyzer.security_knowledge

                # 统计AI知识库信息
                learning_history = ai_knowledge.get("learning_history", [])
                vulnerability_patterns = ai_knowledge.get("vulnerability_patterns", {})

                # 添加AI知识库统计
                stats["ai_enhanced"] = {
                    "learning_count": len(learning_history),
                    "last_updated": ai_knowledge.get("last_updated", "未知"),
                    "pattern_categories": len(vulnerability_patterns),
                    "total_patterns": sum(
                        len(patterns) for patterns in vulnerability_patterns.values()
                    ),
                }

            return stats
        except Exception as e:
            logger.error(f"获取知识库统计信息时出错: {e!s}", exc_info=True)
            return {"error": str(e)}

    def toggle_ai_enhancement(self, enabled: bool = True) -> None:
        """
        启用或禁用AI增强功能

        Args:
            enabled: 是否启用AI增强
        """
        if enabled and not self.use_ai:
            self.use_ai = True
            self.ai_analyzer = AIEnhancedAPKAnalyzer(knowledge_db_path=self.knowledge_db_path)
            logger.info("AI增强功能已启用")
        elif not enabled and self.use_ai:
            self.use_ai = False
            self.ai_analyzer = None
            logger.info("AI增强功能已禁用")

    def export_knowledge(self, output_file: str, format: str = "json") -> bool:
        """
        导出知识库

        Args:
            output_file: 输出文件路径
            format: 输出格式，目前仅支持json

        Returns:
            bool: 导出是否成功
        """
        try:
            # 获取完整知识库
            knowledge = self.get_knowledge()

            # 如果启用了AI，合并AI知识库
            if self.use_ai and self.ai_analyzer:
                knowledge["ai_knowledge"] = self.ai_analyzer.security_knowledge

            # 确保输出目录存在
            output_path = Path(output_file)
            output_path.parent.mkdir(parents=True, exist_ok=True)

            # 导出知识库
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(knowledge, f, indent=2)

            logger.info(f"知识库已导出至: {output_file}")
            return True
        except Exception as e:
            logger.error(f"导出知识库时出错: {e!s}", exc_info=True)
            return False
