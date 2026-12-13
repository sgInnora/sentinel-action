"""
APK综合分析器
============

整合静态和动态分析能力，提供完整的APK安全分析。

主要功能:
- 静态分析集成
- 动态分析集成
- 安全检查协调
- 高级分析管理
- 结果融合和报告
"""

import asyncio
import hashlib
import json
import logging
import os
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


# T2-4: 结果缓存分析器版本 (bump 此值使旧缓存失效, 当分析逻辑变更时)
_COMPREHENSIVE_ANALYZER_VERSION = "comprehensive-1.0"

# 导入已有组件
from ..core.dynamic_analysis import DynamicAnalysisConfig, DynamicAnalysisOrchestrator
from ..core.ghidra_native import NativeGhidraAnalyzer
from ..formats.apk.mobsf_analyzer import MobSFAnalyzer
from .advanced_analysis_engine import AdvancedAnalysisEngine
from .analysis_fusion_engine import AnalysisFusionEngine
from .security_check_engine import SecurityCheckEngine

# 导入各分析引擎
from .static_analysis_engine import StaticAnalysisEngine


logger = logging.getLogger(__name__)


class AnalysisLevel(Enum):
    """分析级别"""

    BASIC = "basic"  # 基础分析
    STANDARD = "standard"  # 标准分析
    DEEP = "deep"  # 深度分析
    COMPREHENSIVE = "comprehensive"  # 全面分析


@dataclass
class ComprehensiveAnalysisConfig:
    """综合分析配置"""

    # 分析级别
    level: AnalysisLevel = AnalysisLevel.COMPREHENSIVE

    # 静态分析配置
    enable_manifest_analysis: bool = True
    enable_bytecode_analysis: bool = True
    enable_native_analysis: bool = True
    enable_resource_analysis: bool = True
    enable_certificate_analysis: bool = True

    # 动态分析配置
    enable_dynamic_analysis: bool = True
    dynamic_duration: int = 300  # 5分钟
    enable_ui_interaction: bool = True

    # 安全检查配置
    enable_root_detection: bool = True
    enable_anti_debug: bool = True
    enable_obfuscation_check: bool = True
    enable_packing_analysis: bool = True
    enable_vulnerability_scan: bool = True

    # 高级分析配置
    enable_data_flow: bool = True
    enable_control_flow: bool = True
    enable_taint_analysis: bool = True
    enable_symbolic_execution: bool = False  # 资源密集

    # AI分析配置
    enable_ai_analysis: bool = True
    ai_models: List[str] = field(default_factory=lambda: ["claude", "gpt", "qwen"])

    # 报告配置
    generate_poc: bool = True
    generate_detailed_report: bool = True
    output_format: str = "json"  # json, html, pdf

    # T2-4: 结果缓存 (相同 APK+config 免重复全量分析; 由文件 hash+mtime+analyzer_version 失效)
    enable_result_cache: bool = True


@dataclass
class AnalysisProgress:
    """分析进度"""

    total_steps: int = 0
    completed_steps: int = 0
    current_phase: str = ""
    current_step: str = ""
    progress_percentage: float = 0.0
    estimated_time_remaining: Optional[float] = None

    def update(self, phase: str, step: str, completed: int = None) -> None:
        """更新进度"""
        self.current_phase = phase
        self.current_step = step
        if completed is not None:
            self.completed_steps = completed
        self.progress_percentage = (
            (self.completed_steps / self.total_steps * 100) if self.total_steps > 0 else 0
        )


class ComprehensiveAPKAnalyzer:
    """APK综合分析器"""

    def __init__(self, work_dir: str = "analysis_workspace") -> None:
        """
        初始化综合分析器

        Args:
            work_dir: 工作目录
        """
        self.work_dir = Path(work_dir)
        self.work_dir.mkdir(exist_ok=True)

        # 初始化各分析引擎
        self.static_engine = StaticAnalysisEngine()
        self.security_engine = SecurityCheckEngine()
        self.advanced_engine = AdvancedAnalysisEngine()
        self.fusion_engine = AnalysisFusionEngine()

        # 动态分析编排器（延迟初始化）
        self.dynamic_orchestrator: Optional[DynamicAnalysisOrchestrator] = None

        # 分析状态
        self.current_analysis: Optional[Dict[str, Any]] = None
        self.progress = AnalysisProgress()

        # T2-4: 结果缓存 (延迟初始化, 复用 core.cache_system.AnalysisCache 两层 LRU+sqlite)
        self._result_cache = None

    async def initialize(self) -> None:
        """初始化分析器"""
        logger.info("Initializing Comprehensive APK Analyzer")

        # 初始化动态分析能力
        if not self.dynamic_orchestrator:
            self.dynamic_orchestrator = DynamicAnalysisOrchestrator(
                max_concurrent_analyses=1, result_dir=str(self.work_dir / "dynamic_results")
            )
            await self.dynamic_orchestrator.initialize()

        # 初始化其他引擎
        await self.static_engine.initialize()
        await self.security_engine.initialize()
        await self.advanced_engine.initialize()

        logger.info("Comprehensive APK Analyzer initialized")

    async def analyze_apk(
        self, apk_path: str, config: Optional[ComprehensiveAnalysisConfig] = None
    ) -> Dict[str, Any]:
        """
        执行APK综合分析

        Args:
            apk_path: APK文件路径
            config: 分析配置

        Returns:
            综合分析结果
        """
        if not os.path.exists(apk_path):
            raise ValueError(f"APK file not found: {apk_path}")

        if config is None:
            config = ComprehensiveAnalysisConfig()

        # T2-4: 结果缓存命中检查 (相同 APK+config 免重复全量; 文件变更/版本自动失效)
        cache = self._get_result_cache() if config.enable_result_cache else None
        cache_options = self._cache_options(config) if cache else None
        if cache is not None:
            try:
                cached = cache.get(
                    apk_path, "comprehensive", _COMPREHENSIVE_ANALYZER_VERSION, cache_options
                )
            except Exception as e:
                logger.warning(f"result cache get failed: {e}")
                cached = None
            if cached is not None:
                logger.info(f"Comprehensive analysis result cache HIT for {apk_path}")
                return cached

        # 创建分析会话
        analysis_id = f"comprehensive_{int(time.time())}"
        analysis_dir = self.work_dir / analysis_id
        analysis_dir.mkdir(exist_ok=True)

        logger.info(f"Starting comprehensive analysis {analysis_id} for {apk_path}")

        # 初始化分析状态
        self.current_analysis = {
            "id": analysis_id,
            "apk_path": apk_path,
            "config": config,
            "start_time": time.time(),
            "work_dir": str(analysis_dir),
            "results": {},
        }

        # 计算总步骤数
        self._calculate_total_steps(config)

        try:
            # 1. 基础信息提取
            basic_info = await self._extract_basic_info(apk_path)
            self.current_analysis["basic_info"] = basic_info

            # 2. 静态分析
            if self._should_perform_static_analysis(config):
                static_results = await self._perform_static_analysis(apk_path, config, analysis_dir)
                self.current_analysis["results"]["static_analysis"] = static_results

            # 3. 动态分析
            if config.enable_dynamic_analysis and self.dynamic_orchestrator:
                dynamic_results = await self._perform_dynamic_analysis(apk_path, config)
                self.current_analysis["results"]["dynamic_analysis"] = dynamic_results

            # 4. 安全检查
            security_results = await self._perform_security_checks(apk_path, config, analysis_dir)
            self.current_analysis["results"]["security_checks"] = security_results

            # 5. 高级分析
            if self._should_perform_advanced_analysis(config):
                advanced_results = await self._perform_advanced_analysis(
                    apk_path, config, analysis_dir
                )
                self.current_analysis["results"]["advanced_analysis"] = advanced_results

            # 6. 结果融合
            fused_results = await self._fuse_analysis_results(
                self.current_analysis["results"], config
            )
            self.current_analysis["results"]["fused_analysis"] = fused_results

            # 7. AI增强分析
            if config.enable_ai_analysis:
                ai_results = await self._perform_ai_analysis(fused_results, config)
                self.current_analysis["results"]["ai_analysis"] = ai_results

            # 8. 生成报告
            report = await self._generate_comprehensive_report(self.current_analysis, config)
            self.current_analysis["report"] = report

            # 记录完成
            self.current_analysis["end_time"] = time.time()
            self.current_analysis["duration"] = (
                self.current_analysis["end_time"] - self.current_analysis["start_time"]
            )

            # 保存结果
            await self._save_results(analysis_id, self.current_analysis)

            # T2-4: 存储结果到缓存 (供相同 APK+config 重复分析时命中)
            if cache is not None:
                try:
                    cache.put(
                        apk_path,
                        "comprehensive",
                        _COMPREHENSIVE_ANALYZER_VERSION,
                        self.current_analysis,
                        cache_options,
                    )
                except Exception as e:
                    logger.warning(f"result cache put failed: {e}")

            logger.info(
                f"Comprehensive analysis {analysis_id} completed in {self.current_analysis['duration']:.2f} seconds"
            )

            return self.current_analysis

        except Exception as e:
            logger.error(f"Comprehensive analysis failed: {e}", exc_info=True)
            self.current_analysis["error"] = str(e)
            raise

    def _get_result_cache(self) -> Any:
        """延迟初始化结果缓存 (复用 core.cache_system.AnalysisCache)。失败返回 None (诚实降级)。"""
        if self._result_cache is None:
            try:
                from ..core.cache_system import AnalysisCache

                self._result_cache = AnalysisCache(cache_dir=str(self.work_dir / ".result_cache"))
            except Exception as e:
                logger.warning(f"result cache init failed (caching disabled): {e}")
                self._result_cache = False  # 哨兵: 初始化失败, 不再重试
        return self._result_cache or None

    @staticmethod
    def _cache_options(config: "ComprehensiveAnalysisConfig") -> Dict[str, Any]:
        """构建缓存 key 的 options (分析影响因素); 排除 enable_result_cache 自身 (开关不应改变 key)。"""
        opts = asdict(config)
        opts.pop("enable_result_cache", None)
        return opts

    def _calculate_total_steps(self, config: ComprehensiveAnalysisConfig) -> None:
        """计算总步骤数"""
        steps = 3  # 基础信息、安全检查、报告生成

        if self._should_perform_static_analysis(config):
            steps += 5  # manifest, bytecode, native, resource, certificate

        if config.enable_dynamic_analysis:
            steps += 1

        if self._should_perform_advanced_analysis(config):
            steps += sum(
                [
                    config.enable_data_flow,
                    config.enable_control_flow,
                    config.enable_taint_analysis,
                    config.enable_symbolic_execution,
                ]
            )

        if config.enable_ai_analysis:
            steps += 1

        self.progress.total_steps = steps

    def _should_perform_static_analysis(self, config: ComprehensiveAnalysisConfig) -> bool:
        """判断是否需要执行静态分析"""
        return any(
            [
                config.enable_manifest_analysis,
                config.enable_bytecode_analysis,
                config.enable_native_analysis,
                config.enable_resource_analysis,
                config.enable_certificate_analysis,
            ]
        )

    def _should_perform_advanced_analysis(self, config: ComprehensiveAnalysisConfig) -> bool:
        """判断是否需要执行高级分析"""
        return any(
            [
                config.enable_data_flow,
                config.enable_control_flow,
                config.enable_taint_analysis,
                config.enable_symbolic_execution,
            ]
        )

    async def _extract_basic_info(self, apk_path: str) -> Dict[str, Any]:
        """提取APK基础信息"""
        self.progress.update("Basic Info", "Extracting APK metadata", 0)

        file_size = os.path.getsize(apk_path)

        # 计算文件哈希
        sha256_hash = hashlib.sha256()
        md5_hash = hashlib.md5(usedforsecurity=False)

        with open(apk_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256_hash.update(chunk)
                md5_hash.update(chunk)

        basic_info = {
            "file_name": os.path.basename(apk_path),
            "file_size": file_size,
            "file_size_mb": round(file_size / (1024 * 1024), 2),
            "sha256": sha256_hash.hexdigest(),
            "md5": md5_hash.hexdigest(),
            "analysis_timestamp": time.time(),
        }

        self.progress.completed_steps += 1

        return basic_info

    async def _perform_static_analysis(
        self, apk_path: str, config: ComprehensiveAnalysisConfig, work_dir: Path
    ) -> Dict[str, Any]:
        """执行静态分析"""
        logger.info("Performing static analysis")

        static_results = await self.static_engine.analyze(
            apk_path=apk_path,
            work_dir=work_dir,
            config={
                "manifest_analysis": config.enable_manifest_analysis,
                "bytecode_analysis": config.enable_bytecode_analysis,
                "native_analysis": config.enable_native_analysis,
                "resource_analysis": config.enable_resource_analysis,
                "certificate_analysis": config.enable_certificate_analysis,
            },
        )

        # 更新进度
        if config.enable_manifest_analysis:
            self.progress.completed_steps += 1
        if config.enable_bytecode_analysis:
            self.progress.completed_steps += 1
        if config.enable_native_analysis:
            self.progress.completed_steps += 1
        if config.enable_resource_analysis:
            self.progress.completed_steps += 1
        if config.enable_certificate_analysis:
            self.progress.completed_steps += 1

        return static_results

    async def _perform_dynamic_analysis(
        self, apk_path: str, config: ComprehensiveAnalysisConfig
    ) -> Dict[str, Any]:
        """执行动态分析"""
        self.progress.update("Dynamic Analysis", "Launching dynamic analysis", None)
        logger.info("Performing dynamic analysis")

        # 配置动态分析
        dynamic_config = DynamicAnalysisConfig(
            analysis_duration=config.dynamic_duration,
            interaction_enabled=config.enable_ui_interaction,
            ai_analysis_enabled=False,  # 在后面单独做AI分析
        )

        # 提交动态分析任务
        task_id = await self.dynamic_orchestrator.submit_analysis(apk_path, dynamic_config)

        # 等待分析完成
        while True:
            status = self.dynamic_orchestrator.get_task_status(task_id)
            if status["status"] in ["completed", "failed", "cancelled"]:
                break
            await asyncio.sleep(5)

        # 获取结果
        if status["status"] == "completed":
            result = await self.dynamic_orchestrator.get_analysis_result(task_id)
        else:
            result = {
                "error": f"Dynamic analysis {status['status']}: {status.get('error', 'Unknown error')}"
            }

        self.progress.completed_steps += 1

        return result

    async def _perform_security_checks(
        self, apk_path: str, config: ComprehensiveAnalysisConfig, work_dir: Path
    ) -> Dict[str, Any]:
        """执行安全检查"""
        self.progress.update("Security Checks", "Running security scans", None)
        logger.info("Performing security checks")

        security_results = await self.security_engine.check(
            apk_path=apk_path,
            work_dir=work_dir,
            config={
                "root_detection": config.enable_root_detection,
                "anti_debugging": config.enable_anti_debug,
                "obfuscation": config.enable_obfuscation_check,
                "packing": config.enable_packing_analysis,
                "vulnerability_scan": config.enable_vulnerability_scan,
            },
        )

        self.progress.completed_steps += 1

        return security_results

    async def _perform_advanced_analysis(
        self, apk_path: str, config: ComprehensiveAnalysisConfig, work_dir: Path
    ) -> Dict[str, Any]:
        """执行高级分析"""
        logger.info("Performing advanced analysis")

        advanced_results = {}

        if config.enable_data_flow:
            self.progress.update("Advanced Analysis", "Data flow analysis", None)
            advanced_results["data_flow"] = await self.advanced_engine.analyze_data_flow(
                apk_path, work_dir
            )
            self.progress.completed_steps += 1

        if config.enable_control_flow:
            self.progress.update("Advanced Analysis", "Control flow analysis", None)
            advanced_results["control_flow"] = await self.advanced_engine.analyze_control_flow(
                apk_path, work_dir
            )
            self.progress.completed_steps += 1

        if config.enable_taint_analysis:
            self.progress.update("Advanced Analysis", "Taint analysis", None)
            advanced_results["taint_analysis"] = await self.advanced_engine.analyze_taint(
                apk_path, work_dir
            )
            self.progress.completed_steps += 1

        if config.enable_symbolic_execution:
            self.progress.update("Advanced Analysis", "Symbolic execution", None)
            advanced_results["symbolic_execution"] = await self.advanced_engine.analyze_symbolic(
                apk_path, work_dir
            )
            self.progress.completed_steps += 1

        return advanced_results

    async def _fuse_analysis_results(
        self, results: Dict[str, Any], config: ComprehensiveAnalysisConfig
    ) -> Dict[str, Any]:
        """融合分析结果"""
        self.progress.update("Result Fusion", "Fusing analysis results", None)
        logger.info("Fusing analysis results")

        fused_results = await self.fusion_engine.fuse(
            static_results=results.get("static_analysis", {}),
            dynamic_results=results.get("dynamic_analysis", {}),
            security_results=results.get("security_checks", {}),
            advanced_results=results.get("advanced_analysis", {}),
        )

        return fused_results

    async def _perform_ai_analysis(
        self, fused_results: Dict[str, Any], config: ComprehensiveAnalysisConfig
    ) -> Dict[str, Any]:
        """执行AI增强分析"""
        self.progress.update("AI Analysis", "Running AI models", None)
        logger.info("Performing AI analysis")
        self.progress.completed_steps += 1

        # T2-1 AI M-fix: wire 真实 AIServiceFactory (替代原硬编码 risk_score=0.65 等合成伪造)。
        # 对真实 fused findings 产 LLM 安全 narrative (insights/recommendations/classification)。
        # 反欺骗设计:
        #  - backend_status=real 仅当 AI 服务可用且真实响应; 无 API 配置 → 诚实 unavailable
        #  - risk_score 恒 None: 不注入非确定 LLM 数字到 overall_risk (头条风险数字由 static/
        #    dynamic/security/taint 确定性子分析计算; 见 _generate_comprehensive_report real-gated 守卫)
        #  - 仅做 narrative, 不臆造结论; LLM 调用失败/无服务 → 诚实降级不伪造
        return await self._real_ai_analysis(fused_results)

    @staticmethod
    def _ai_unavailable(note: str) -> Dict[str, Any]:
        """诚实的 AI unavailable 返回 (无伪造, risk_score=None 不污染 overall_risk)。"""
        return {
            "risk_score": None,
            "confidence": None,
            "classification": None,
            "ai_insights": [],
            "recommendations": [],
            "backend_status": "unavailable",
            "note": note,
        }

    @staticmethod
    def _build_ai_binary_info(fused_results: Dict[str, Any]) -> Dict[str, Any]:
        """从真实 fused_results 构建 LLM 输入摘要 (count+sample 截断, 防 prompt 爆炸, 非臆造)。"""
        summary: Dict[str, Any] = {}
        for k, v in (fused_results or {}).items():
            if isinstance(v, list):
                summary[k] = {"count": len(v), "sample": v[:5]}
            elif isinstance(v, dict):
                summary[k] = {
                    kk: (len(vv) if isinstance(vv, (list, dict)) else vv)
                    for kk, vv in list(v.items())[:20]
                }
            else:
                summary[k] = v
        return {"file_type": "Android APK", "architecture": "multi", "analysis_summary": summary}

    async def _real_ai_analysis(self, fused_results: Dict[str, Any]) -> Dict[str, Any]:
        """真实 LLM 安全 narrative (AIServiceFactory.analyze_binary)。"""
        try:
            from src.infrastructure.ai_clients.ai_service_factory import AIServiceFactory
        except Exception as e:  # pragma: no cover - 依赖缺失诚实降级
            return self._ai_unavailable(f"AI service factory import failed: {e}")

        try:
            service = AIServiceFactory.create_default_service()
        except Exception as e:
            return self._ai_unavailable(f"AI service init failed: {e}")
        if service is None:
            return self._ai_unavailable(
                "no AI service configured (no API key env); narrative skipped"
            )

        binary_info = self._build_ai_binary_info(fused_results)
        try:
            result = await service.analyze_binary(binary_info, analysis_type="security")
        except Exception as e:
            return self._ai_unavailable(f"AI analysis call failed: {e}")
        finally:
            close = getattr(service, "close", None)
            if close is not None:
                try:
                    await close()
                except Exception:
                    pass

        if not isinstance(result, dict) or result.get("error"):
            err = result.get("error") if isinstance(result, dict) else "invalid response"
            return self._ai_unavailable(f"AI analysis returned error: {err}")

        # LLM 真实响应 → 解析 narrative (backend_status=real)
        if "raw_analysis" in result:
            insights = [str(result["raw_analysis"])[:2000]]
            recommendations: List[str] = []
            classification = None
        else:
            recommendations = list(result.get("recommendations", []) or [])
            insights = list(result.get("risk_factors", []) or [])
            for v in result.get("vulnerabilities", []) or []:
                if isinstance(v, dict) and v.get("name"):
                    insights.append(
                        f"{v['name']} ({v.get('severity', '?')}): {v.get('description', '')}"
                    )
            rating = result.get("security_rating")
            classification = {"高": "high_risk", "中": "medium_risk", "低": "low_risk"}.get(
                rating, rating
            )

        return {
            "risk_score": None,  # 不注入非确定 LLM 数字到 overall_risk
            "confidence": None,
            "classification": classification,
            "ai_insights": insights,
            "recommendations": recommendations,
            "backend_status": "real",
            "backend": "ai_service:security_analysis",
            "note": (
                "LLM security narrative over fused findings (analyze_binary); "
                "risk_score intentionally None (overall_risk from deterministic sub-analyses)"
            ),
        }

    async def _generate_comprehensive_report(
        self, analysis: Dict[str, Any], config: ComprehensiveAnalysisConfig
    ) -> Dict[str, Any]:
        """生成综合报告"""
        self.progress.update("Report Generation", "Generating comprehensive report", None)
        logger.info("Generating comprehensive report")

        # 提取关键信息
        basic_info = analysis.get("basic_info", {})
        results = analysis.get("results", {})

        # 计算总体风险评分
        risk_scores = []

        # 从各个分析结果中提取风险评分
        if "static_analysis" in results:
            static_risk = results["static_analysis"].get("risk_score", 0)
            risk_scores.append(static_risk)

        if "dynamic_analysis" in results:
            dynamic_risk = results["dynamic_analysis"].get("summary", {}).get("risk_score", 0)
            risk_scores.append(dynamic_risk)

        if "security_checks" in results:
            security_risk = results["security_checks"].get("overall_risk", 0)
            risk_scores.append(security_risk)

        if "ai_analysis" in results:
            # 反欺骗: 仅当 AI 分析真实可用 (backend_status==real) 且有有效 risk_score 才纳入
            # overall_risk 加权。unavailable/伪造的 ai_risk 绝不污染头条风险数字。
            ai_block = results["ai_analysis"]
            ai_risk = ai_block.get("risk_score")
            if ai_block.get("backend_status") == "real" and ai_risk is not None:
                risk_scores.append(ai_risk * 100)  # 转换为百分制

        # 计算加权平均风险
        overall_risk = sum(risk_scores) / len(risk_scores) if risk_scores else 0

        # 生成报告结构
        report = {
            "summary": {
                "apk_name": basic_info.get("file_name", "Unknown"),
                "package_name": results.get("static_analysis", {})
                .get("package_info", {})
                .get("package_name", "Unknown"),
                "version": results.get("static_analysis", {})
                .get("package_info", {})
                .get("version_name", "Unknown"),
                "file_size": basic_info.get("file_size_mb", 0),
                "sha256": basic_info.get("sha256", ""),
                "analysis_level": config.level.value,
                "analysis_duration": analysis.get("duration", 0),
                "overall_risk_score": round(overall_risk, 2),
                "risk_level": self._get_risk_level(overall_risk),
            },
            "findings": {"critical": [], "high": [], "medium": [], "low": [], "info": []},
            "vulnerabilities": [],
            "recommendations": [],
            "technical_details": results,
        }

        # 收集所有发现
        self._collect_findings(results, report["findings"])

        # 收集漏洞
        self._collect_vulnerabilities(results, report["vulnerabilities"])

        # 生成建议
        report["recommendations"] = self._generate_recommendations(report)

        # 生成POC（如果配置）
        if config.generate_poc:
            report["poc_codes"] = await self._generate_poc_codes(report["vulnerabilities"])

        self.progress.completed_steps += 1

        return report

    def _get_risk_level(self, risk_score: float) -> str:
        """根据风险分数获取风险级别"""
        if risk_score >= 80:
            return "Critical"
        if risk_score >= 60:
            return "High"
        if risk_score >= 40:
            return "Medium"
        if risk_score >= 20:
            return "Low"
        return "Safe"

    def _collect_findings(self, results: Dict[str, Any], findings: Dict[str, List]) -> None:
        """收集所有发现"""
        # 从静态分析收集
        if "static_analysis" in results:
            static = results["static_analysis"]

            # 权限相关
            if "permissions" in static:
                dangerous_perms = static["permissions"].get("dangerous_permissions", [])
                if dangerous_perms:
                    findings["high"].append(
                        {
                            "type": "permissions",
                            "title": "Dangerous Permissions",
                            "description": f"应用请求了 {len(dangerous_perms)} 个危险权限",
                            "details": dangerous_perms,
                        }
                    )

        # 从安全检查收集
        if "security_checks" in results:
            security = results["security_checks"]

            if security.get("root_detection", {}).get("detected", False):
                findings["medium"].append(
                    {
                        "type": "root_detection",
                        "title": "Root Detection Found",
                        "description": "应用包含Root检测机制",
                    }
                )

            if security.get("anti_debugging", {}).get("detected", False):
                findings["medium"].append(
                    {
                        "type": "anti_debugging",
                        "title": "Anti-Debugging Found",
                        "description": "应用包含反调试保护",
                    }
                )

            if security.get("obfuscation", {}).get("level", "none") != "none":
                findings["info"].append(
                    {
                        "type": "obfuscation",
                        "title": "Code Obfuscation",
                        "description": f"代码混淆级别: {security['obfuscation']['level']}",
                    }
                )

    def _collect_vulnerabilities(
        self, results: Dict[str, Any], vulnerabilities: List[Dict]
    ) -> None:
        """收集漏洞信息"""
        vuln_id = 1

        # 从各个分析结果中收集漏洞
        if "security_checks" in results:
            vulns = results["security_checks"].get("vulnerabilities", [])
            for vuln in vulns:
                vulnerabilities.append(
                    {
                        "id": f"VULN-{vuln_id:04d}",
                        "title": vuln.get("title", "Unknown Vulnerability"),
                        "severity": vuln.get("severity", "medium"),
                        "cwe": vuln.get("cwe", "Unknown"),
                        "description": vuln.get("description", ""),
                        "location": vuln.get("location", ""),
                        "remediation": vuln.get("remediation", ""),
                    }
                )
                vuln_id += 1

    def _generate_recommendations(self, report: Dict[str, Any]) -> List[str]:
        """生成安全建议"""
        recommendations = []

        risk_level = report["summary"]["risk_level"]

        if risk_level in ["Critical", "High"]:
            recommendations.append("强烈建议对该应用进行深入的人工安全审查")
            recommendations.append("在生产环境使用前进行完整的渗透测试")

        if report["findings"]["high"]:
            recommendations.append("修复所有高危安全问题后再发布应用")

        if any(
            "permissions" in f["type"] for findings in report["findings"].values() for f in findings
        ):
            recommendations.append("审查并移除不必要的权限请求")

        if report["vulnerabilities"]:
            recommendations.append("根据漏洞报告修复所有已知安全漏洞")

        recommendations.append("实施安全编码最佳实践")
        recommendations.append("定期进行安全评估和代码审计")

        return recommendations

    async def _generate_poc_codes(self, vulnerabilities: List[Dict]) -> Dict[str, str]:
        """生成POC代码"""
        poc_codes = {}

        for vuln in vulnerabilities:
            vuln_id = vuln["id"]
            vuln_type = vuln.get("type", "generic")

            # 根据漏洞类型生成相应的POC
            if "injection" in vuln["title"].lower():
                poc_codes[vuln_id] = self._generate_injection_poc(vuln)
            elif "overflow" in vuln["title"].lower():
                poc_codes[vuln_id] = self._generate_overflow_poc(vuln)
            else:
                poc_codes[vuln_id] = self._generate_generic_poc(vuln)

        return poc_codes

    def _generate_injection_poc(self, vuln: Dict) -> str:
        """生成注入漏洞POC"""
        return f"""#!/usr/bin/env python3
# POC for {vuln["id"]}: {vuln["title"]}

import requests

# Target information
target_url = "http://target.app/vulnerable/endpoint"
payload = "'; DROP TABLE users; --"

# Exploit
def exploit():
    data = {{
        'input': payload
    }}

    response = requests.post(target_url, data=data)

    if "error" in response.text.lower():
        print("[+] Vulnerable to SQL injection!")
    else:
        print("[-] Not vulnerable or patched")

if __name__ == "__main__":
    exploit()
"""

    def _generate_overflow_poc(self, vuln: Dict) -> str:
        """生成溢出漏洞POC"""
        return f"""#!/usr/bin/env python3
# POC for {vuln["id"]}: {vuln["title"]}

import struct
import socket

# Target information
target_host = "127.0.0.1"
target_port = 8080

# Craft overflow payload
buffer_size = 1024
padding = b"A" * buffer_size
eip = struct.pack("<I", 0x41414141)  # Control EIP
shellcode = b"\\x90" * 16  # NOP sled

payload = padding + eip + shellcode

# Send exploit
def exploit():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((target_host, target_port))
    s.send(payload)
    s.close()

if __name__ == "__main__":
    exploit()
"""

    def _generate_generic_poc(self, vuln: Dict) -> str:
        """生成通用POC"""
        return f"""#!/usr/bin/env python3
# POC for {vuln["id"]}: {vuln["title"]}

# This is a generic POC template
# Modify according to the specific vulnerability

def verify_vulnerability():
    '''
    Verify if the target is vulnerable
    '''
    print("[*] Checking vulnerability...")

    # Example verification
    vulnerable = True  # Replace with actual check

    if vulnerable:
        print("[+] Target is vulnerable!")
        return True
    else:
        print("[-] Target is not vulnerable")
        return False

def exploit():
    '''
    Exploit the vulnerability
    '''
    if verify_vulnerability():
        print("[*] Exploiting...")
        print("[+] Exploit successful!")

if __name__ == "__main__":
    exploit()
"""

    async def _save_results(self, analysis_id: str, results: Dict[str, Any]) -> None:
        """保存分析结果"""
        results_dir = self.work_dir / analysis_id

        # 保存JSON格式结果
        results_file = results_dir / "comprehensive_analysis.json"
        with open(results_file, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)

        # 保存报告
        if "report" in results:
            report_file = results_dir / "analysis_report.json"
            with open(report_file, "w", encoding="utf-8") as f:
                json.dump(results["report"], f, indent=2, ensure_ascii=False)

            # 生成Markdown报告
            md_report = self._generate_markdown_report(results["report"])
            md_file = results_dir / "analysis_report.md"
            with open(md_file, "w", encoding="utf-8") as f:
                f.write(md_report)

        logger.info(f"Results saved to {results_dir}")

    def _generate_markdown_report(self, report: Dict[str, Any]) -> str:
        """生成Markdown格式报告"""
        summary = report["summary"]

        md = f"""# APK综合安全分析报告

## 执行摘要

- **APK名称**: {summary["apk_name"]}
- **包名**: {summary["package_name"]}
- **版本**: {summary["version"]}
- **文件大小**: {summary["file_size"]} MB
- **SHA256**: `{summary["sha256"]}`
- **分析级别**: {summary["analysis_level"]}
- **分析耗时**: {summary["analysis_duration"]:.2f} 秒

## 风险评估

- **总体风险评分**: {summary["overall_risk_score"]}/100
- **风险级别**: **{summary["risk_level"]}**

## 安全发现

"""

        # 添加各级别发现
        for level in ["critical", "high", "medium", "low", "info"]:
            findings = report["findings"][level]
            if findings:
                md += f"### {level.capitalize()} 级别问题 ({len(findings)})\n\n"
                for finding in findings:
                    md += f"- **{finding['title']}**: {finding['description']}\n"
                md += "\n"

        # 添加漏洞信息
        if report["vulnerabilities"]:
            md += f"## 发现的漏洞 ({len(report['vulnerabilities'])})\n\n"
            for vuln in report["vulnerabilities"]:
                md += f"### {vuln['id']}: {vuln['title']}\n"
                md += f"- **严重程度**: {vuln['severity']}\n"
                md += f"- **CWE**: {vuln['cwe']}\n"
                md += f"- **描述**: {vuln['description']}\n"
                md += f"- **位置**: {vuln['location']}\n"
                md += f"- **修复建议**: {vuln['remediation']}\n\n"

        # 添加建议
        if report["recommendations"]:
            md += "## 安全建议\n\n"
            for i, rec in enumerate(report["recommendations"], 1):
                md += f"{i}. {rec}\n"

        # 添加POC信息
        if "poc_codes" in report and report["poc_codes"]:
            md += "\n## POC代码\n\n"
            md += "已为发现的漏洞生成POC验证代码，详见分析结果目录。\n"

        md += f"\n---\n*报告生成时间: {time.strftime('%Y-%m-%d %H:%M:%S')}*\n"

        return md

    def get_analysis_progress(self) -> Dict[str, Any]:
        """获取分析进度"""
        return {
            "total_steps": self.progress.total_steps,
            "completed_steps": self.progress.completed_steps,
            "progress_percentage": self.progress.progress_percentage,
            "current_phase": self.progress.current_phase,
            "current_step": self.progress.current_step,
        }
