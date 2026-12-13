"""
调试策略引擎
===========

提供智能调试策略制定和执行功能，集成多种调试技术和方法。

主要功能:
- 调试策略自动生成
- 多阶段调试计划
- 策略执行和监控
- 结果分析和优化
"""

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


class DebugStrategy(Enum):
    """调试策略类型"""

    BASIC_ANALYSIS = "basic_analysis"
    VULNERABILITY_FOCUSED = "vulnerability_focused"
    CRASH_INVESTIGATION = "crash_investigation"
    MEMORY_ANALYSIS = "memory_analysis"
    CONTROL_FLOW_ANALYSIS = "control_flow_analysis"
    COMPREHENSIVE = "comprehensive"


class DebugPhase(Enum):
    """调试阶段"""

    PREPARATION = "preparation"
    INITIAL_ANALYSIS = "initial_analysis"
    DEEP_INVESTIGATION = "deep_investigation"
    VULNERABILITY_VERIFICATION = "vulnerability_verification"
    EXPLOITATION_ANALYSIS = "exploitation_analysis"
    REPORTING = "reporting"


@dataclass
class DebugStep:
    """调试步骤"""

    step_id: str
    phase: DebugPhase
    description: str
    commands: List[str] = field(default_factory=list)
    expected_outcome: str = ""
    timeout: int = 30
    success_criteria: List[str] = field(default_factory=list)
    failure_handling: str = "continue"
    dependencies: List[str] = field(default_factory=list)


@dataclass
class DebugPlan:
    """调试计划"""

    plan_id: str
    strategy: DebugStrategy
    target_binary: str
    vulnerability_focus: List[str] = field(default_factory=list)
    steps: List[DebugStep] = field(default_factory=list)
    estimated_duration: int = 0
    created_at: datetime = field(default_factory=datetime.now)


@dataclass
class DebugExecution:
    """调试执行记录"""

    execution_id: str
    plan_id: str
    session_id: str
    current_step: int = 0
    completed_steps: List[str] = field(default_factory=list)
    failed_steps: List[str] = field(default_factory=list)
    results: Dict[str, Any] = field(default_factory=dict)
    start_time: datetime = field(default_factory=datetime.now)
    end_time: Optional[datetime] = None
    status: str = "running"


class DebuggingStrategies:
    """调试策略引擎"""

    def __init__(self, gdb_manager: Any) -> None:
        """
        初始化调试策略引擎

        Args:
            gdb_manager: GDB管理器实例
        """
        self.gdb_manager = gdb_manager
        self.active_plans: Dict[str, DebugPlan] = {}
        self.active_executions: Dict[str, DebugExecution] = {}
        self.execution_history: List[DebugExecution] = []

        # 策略模板
        self.strategy_templates = {
            DebugStrategy.BASIC_ANALYSIS: self._get_basic_analysis_template(),
            DebugStrategy.VULNERABILITY_FOCUSED: self._get_vulnerability_focused_template(),
            DebugStrategy.CRASH_INVESTIGATION: self._get_crash_investigation_template(),
            DebugStrategy.MEMORY_ANALYSIS: self._get_memory_analysis_template(),
            DebugStrategy.CONTROL_FLOW_ANALYSIS: self._get_control_flow_template(),
            DebugStrategy.COMPREHENSIVE: self._get_comprehensive_template(),
        }

        logger.info("调试策略引擎初始化完成")

    async def create_debug_plan(
        self,
        strategy: DebugStrategy,
        target_binary: str,
        vulnerability_hints: Optional[List[str]] = None,
        custom_requirements: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        创建调试计划

        Args:
            strategy: 调试策略类型
            target_binary: 目标二进制文件
            vulnerability_hints: 漏洞提示
            custom_requirements: 自定义要求

        Returns:
            计划ID
        """
        try:
            # 生成计划ID
            plan_id = f"debug_plan_{int(datetime.now().timestamp())}"

            # 获取策略模板
            template = self.strategy_templates.get(strategy)
            if not template:
                raise ValueError(f"不支持的调试策略: {strategy}")

            # 创建调试步骤
            steps = await self._generate_debug_steps(
                strategy, target_binary, vulnerability_hints, custom_requirements
            )

            # 估算执行时间
            estimated_duration = sum(step.timeout for step in steps)

            # 创建调试计划
            plan = DebugPlan(
                plan_id=plan_id,
                strategy=strategy,
                target_binary=target_binary,
                vulnerability_focus=vulnerability_hints or [],
                steps=steps,
                estimated_duration=estimated_duration,
            )

            # 注册计划
            self.active_plans[plan_id] = plan

            logger.info(f"调试计划创建成功: {plan_id} ({strategy.value})")
            return plan_id

        except Exception as e:
            logger.error(f"创建调试计划失败: {e}")
            raise

    async def _generate_debug_steps(
        self,
        strategy: DebugStrategy,
        target_binary: str,
        vulnerability_hints: Optional[List[str]],
        custom_requirements: Optional[Dict[str, Any]],
    ) -> List[DebugStep]:
        """生成调试步骤"""
        steps = []

        if strategy == DebugStrategy.BASIC_ANALYSIS:
            steps.extend(self._create_basic_analysis_steps(target_binary))
        elif strategy == DebugStrategy.VULNERABILITY_FOCUSED:
            steps.extend(
                self._create_vulnerability_focused_steps(target_binary, vulnerability_hints)
            )
        elif strategy == DebugStrategy.CRASH_INVESTIGATION:
            steps.extend(self._create_crash_investigation_steps(target_binary))
        elif strategy == DebugStrategy.MEMORY_ANALYSIS:
            steps.extend(self._create_memory_analysis_steps(target_binary))
        elif strategy == DebugStrategy.CONTROL_FLOW_ANALYSIS:
            steps.extend(self._create_control_flow_steps(target_binary))
        elif strategy == DebugStrategy.COMPREHENSIVE:
            steps.extend(self._create_comprehensive_steps(target_binary, vulnerability_hints))

        # 应用自定义要求
        if custom_requirements:
            steps = self._apply_custom_requirements(steps, custom_requirements)

        return steps

    def _create_basic_analysis_steps(self, target_binary: str) -> List[DebugStep]:
        """创建基础分析步骤"""
        return [
            DebugStep(
                step_id="basic_001",
                phase=DebugPhase.PREPARATION,
                description="加载目标程序",
                commands=[f"file {target_binary}"],
                expected_outcome="程序成功加载",
                timeout=10,
                success_criteria=["程序信息显示", "符号表加载"],
            ),
            DebugStep(
                step_id="basic_002",
                phase=DebugPhase.INITIAL_ANALYSIS,
                description="获取程序基本信息",
                commands=["info file", "info functions", "info variables"],
                expected_outcome="收集程序基本信息",
                timeout=15,
                success_criteria=["函数列表", "变量信息"],
            ),
            DebugStep(
                step_id="basic_003",
                phase=DebugPhase.INITIAL_ANALYSIS,
                description="设置主函数断点",
                commands=["break main", "run"],
                expected_outcome="程序在主函数停止",
                timeout=20,
                success_criteria=["断点命中", "程序状态正常"],
            ),
            DebugStep(
                step_id="basic_004",
                phase=DebugPhase.INITIAL_ANALYSIS,
                description="检查程序运行状态",
                commands=["info registers", "bt", "info locals"],
                expected_outcome="获取运行时状态",
                timeout=10,
                success_criteria=["寄存器信息", "调用栈", "局部变量"],
            ),
        ]

    def _create_vulnerability_focused_steps(
        self, target_binary: str, vulnerability_hints: Optional[List[str]]
    ) -> List[DebugStep]:
        """创建漏洞focused步骤"""
        steps = self._create_basic_analysis_steps(target_binary)

        if vulnerability_hints:
            for i, vuln_hint in enumerate(vulnerability_hints):
                steps.append(
                    DebugStep(
                        step_id=f"vuln_{i + 1:03d}",
                        phase=DebugPhase.VULNERABILITY_VERIFICATION,
                        description=f"检查{vuln_hint}漏洞",
                        commands=self._get_vulnerability_commands(vuln_hint),
                        expected_outcome=f"验证{vuln_hint}漏洞存在性",
                        timeout=30,
                        success_criteria=[f"{vuln_hint}检测完成"],
                    )
                )

        return steps

    def _create_crash_investigation_steps(self, target_binary: str) -> List[DebugStep]:
        """创建崩溃调查步骤"""
        return [
            DebugStep(
                step_id="crash_001",
                phase=DebugPhase.PREPARATION,
                description="启用核心转储",
                commands=["set environment MALLOC_CHECK_ 2", "set environment MALLOC_PERTURB_ 42"],
                expected_outcome="环境配置完成",
                timeout=5,
            ),
            DebugStep(
                step_id="crash_002",
                phase=DebugPhase.INITIAL_ANALYSIS,
                description="运行程序直到崩溃",
                commands=["run", "continue"],
                expected_outcome="程序崩溃",
                timeout=60,
                failure_handling="expected",
            ),
            DebugStep(
                step_id="crash_003",
                phase=DebugPhase.DEEP_INVESTIGATION,
                description="分析崩溃状态",
                commands=["info registers", "bt", "info frame", "x/32wx $sp"],
                expected_outcome="收集崩溃信息",
                timeout=15,
                success_criteria=["寄存器状态", "调用栈", "内存状态"],
            ),
            DebugStep(
                step_id="crash_004",
                phase=DebugPhase.VULNERABILITY_VERIFICATION,
                description="分析漏洞利用可能性",
                commands=["info proc mappings", "x/i $pc"],
                expected_outcome="评估安全影响",
                timeout=20,
            ),
        ]

    def _create_memory_analysis_steps(self, target_binary: str) -> List[DebugStep]:
        """创建内存分析步骤"""
        basic_steps = self._create_basic_analysis_steps(target_binary)

        memory_steps = [
            DebugStep(
                step_id="mem_001",
                phase=DebugPhase.DEEP_INVESTIGATION,
                description="分析堆内存布局",
                commands=["info heap", "info proc mappings"],
                expected_outcome="获取内存布局信息",
                timeout=20,
            ),
            DebugStep(
                step_id="mem_002",
                phase=DebugPhase.DEEP_INVESTIGATION,
                description="设置内存观察点",
                commands=["watch malloc", "watch free"],
                expected_outcome="内存操作监控就绪",
                timeout=15,
            ),
            DebugStep(
                step_id="mem_003",
                phase=DebugPhase.DEEP_INVESTIGATION,
                description="执行内存操作追踪",
                commands=["continue"],
                expected_outcome="收集内存操作数据",
                timeout=60,
            ),
        ]

        return basic_steps + memory_steps

    def _create_control_flow_steps(self, target_binary: str) -> List[DebugStep]:
        """创建控制流分析步骤"""
        return [
            DebugStep(
                step_id="flow_001",
                phase=DebugPhase.INITIAL_ANALYSIS,
                description="分析函数调用图",
                commands=["info functions", "disassemble main"],
                expected_outcome="获取控制流信息",
                timeout=20,
            ),
            DebugStep(
                step_id="flow_002",
                phase=DebugPhase.DEEP_INVESTIGATION,
                description="设置关键函数断点",
                commands=["break malloc", "break free", "break strcpy"],
                expected_outcome="关键点监控就绪",
                timeout=15,
            ),
            DebugStep(
                step_id="flow_003",
                phase=DebugPhase.DEEP_INVESTIGATION,
                description="执行并记录控制流",
                commands=["run", "continue"],
                expected_outcome="控制流执行轨迹",
                timeout=120,
            ),
        ]

    def _create_comprehensive_steps(
        self, target_binary: str, vulnerability_hints: Optional[List[str]]
    ) -> List[DebugStep]:
        """创建综合分析步骤"""
        steps = []

        # 组合所有类型的步骤
        steps.extend(self._create_basic_analysis_steps(target_binary))
        steps.extend(self._create_memory_analysis_steps(target_binary)[4:])  # 跳过重复的基础步骤
        steps.extend(self._create_control_flow_steps(target_binary))

        if vulnerability_hints:
            steps.extend(
                self._create_vulnerability_focused_steps(target_binary, vulnerability_hints)[4:]
            )

        return steps

    def _get_vulnerability_commands(self, vuln_hint: str) -> List[str]:
        """获取特定漏洞的检测命令"""
        vuln_commands = {
            "buffer_overflow": [
                "break strcpy",
                "break strcat",
                "break sprintf",
                "continue",
                "info args",
                "x/32wx $sp",
            ],
            "null_pointer": [
                "break malloc",
                "break calloc",
                "break realloc",
                "continue",
                "info registers",
                "x/gx $rax",
            ],
            "format_string": [
                "break printf",
                "break fprintf",
                "break sprintf",
                "continue",
                "x/s $rdi",
                "x/s $rsi",
            ],
            "use_after_free": ["break free", "break malloc", "continue", "info heap", "x/32wx"],
        }

        return vuln_commands.get(vuln_hint, ["info functions"])

    def _apply_custom_requirements(
        self, steps: List[DebugStep], requirements: Dict[str, Any]
    ) -> List[DebugStep]:
        """应用自定义要求"""
        # 调整超时时间
        if "timeout_multiplier" in requirements:
            multiplier = requirements["timeout_multiplier"]
            for step in steps:
                step.timeout = int(step.timeout * multiplier)

        # 添加自定义步骤
        if "additional_steps" in requirements:
            additional = requirements["additional_steps"]
            for add_step in additional:
                steps.append(
                    DebugStep(
                        step_id=f"custom_{len(steps) + 1:03d}",
                        phase=DebugPhase.DEEP_INVESTIGATION,
                        description=add_step.get("description", "自定义步骤"),
                        commands=add_step.get("commands", []),
                        timeout=add_step.get("timeout", 30),
                    )
                )

        return steps

    async def execute_debug_plan(self, plan_id: str, session_id: str) -> str:
        """
        执行调试计划

        Args:
            plan_id: 计划ID
            session_id: GDB会话ID

        Returns:
            执行ID
        """
        try:
            plan = self.active_plans.get(plan_id)
            if not plan:
                raise ValueError(f"调试计划不存在: {plan_id}")

            # 创建执行记录
            execution_id = f"exec_{int(datetime.now().timestamp())}"
            execution = DebugExecution(
                execution_id=execution_id, plan_id=plan_id, session_id=session_id
            )

            # 注册执行
            self.active_executions[execution_id] = execution

            # 执行调试步骤
            await self._execute_debug_steps(execution, plan)

            # 标记执行完成
            execution.end_time = datetime.now()
            execution.status = "completed"

            # 移动到历史记录
            self.execution_history.append(execution)
            del self.active_executions[execution_id]

            logger.info(f"调试计划执行完成: {execution_id}")
            return execution_id

        except Exception as e:
            logger.error(f"调试计划执行失败: {e}")
            # 标记执行失败
            if execution_id in self.active_executions:
                self.active_executions[execution_id].status = "failed"
                self.active_executions[execution_id].end_time = datetime.now()
            raise

    async def _execute_debug_steps(self, execution: DebugExecution, plan: DebugPlan) -> None:
        """执行调试步骤"""
        for i, step in enumerate(plan.steps):
            execution.current_step = i

            try:
                logger.info(f"执行调试步骤: {step.step_id} - {step.description}")

                # 检查依赖
                if not self._check_step_dependencies(step, execution):
                    logger.warning(f"步骤依赖不满足，跳过: {step.step_id}")
                    continue

                # 执行步骤命令
                step_result = await self._execute_debug_step(execution.session_id, step)

                # 验证执行结果
                if self._validate_step_result(step, step_result):
                    execution.completed_steps.append(step.step_id)
                    execution.results[step.step_id] = step_result
                    logger.info(f"步骤执行成功: {step.step_id}")
                else:
                    execution.failed_steps.append(step.step_id)
                    if step.failure_handling == "stop":
                        logger.error(f"关键步骤失败，停止执行: {step.step_id}")
                        break
                    else:
                        logger.warning(f"步骤执行失败，继续: {step.step_id}")

            except Exception as e:
                logger.error(f"步骤执行异常: {step.step_id}, 错误: {e}")
                execution.failed_steps.append(step.step_id)
                execution.results[step.step_id] = {"error": str(e)}

                if step.failure_handling == "stop":
                    break

    async def _execute_debug_step(self, session_id: str, step: DebugStep) -> Dict[str, Any]:
        """执行单个调试步骤"""
        step_result = {
            "step_id": step.step_id,
            "commands": step.commands,
            "outputs": [],
            "success": True,
            "timestamp": datetime.now().isoformat(),
        }

        try:
            for command in step.commands:
                cmd_result = await self.gdb_manager.execute_gdb_command(
                    session_id, command, timeout=step.timeout
                )

                step_result["outputs"].append({"command": command, "result": cmd_result})

                if not cmd_result.get("success", False):
                    step_result["success"] = False
                    logger.warning(f"命令执行失败: {command}")

            return step_result

        except Exception as e:
            step_result["success"] = False
            step_result["error"] = str(e)
            return step_result

    def _check_step_dependencies(self, step: DebugStep, execution: DebugExecution) -> bool:
        """检查步骤依赖"""
        for dep in step.dependencies:
            if dep not in execution.completed_steps:
                return False
        return True

    def _validate_step_result(self, step: DebugStep, result: Dict[str, Any]) -> bool:
        """验证步骤执行结果"""
        if not result.get("success", False):
            return False

        # 检查成功条件
        if step.success_criteria:
            # 简化的条件检查
            outputs = result.get("outputs", [])
            output_text = " ".join(
                [str(output.get("result", {}).get("response", "")) for output in outputs]
            ).lower()

            for criteria in step.success_criteria:
                if criteria.lower() not in output_text:
                    return False

        return True

    def get_plan_status(self, plan_id: str) -> Optional[Dict[str, Any]]:
        """获取计划状态"""
        plan = self.active_plans.get(plan_id)
        if not plan:
            return None

        return {
            "plan_id": plan.plan_id,
            "strategy": plan.strategy.value,
            "target_binary": plan.target_binary,
            "total_steps": len(plan.steps),
            "estimated_duration": plan.estimated_duration,
            "created_at": plan.created_at.isoformat(),
            "vulnerability_focus": plan.vulnerability_focus,
        }

    def get_execution_status(self, execution_id: str) -> Optional[Dict[str, Any]]:
        """获取执行状态"""
        execution = self.active_executions.get(execution_id)
        if not execution:
            # 检查历史记录
            for hist_exec in self.execution_history:
                if hist_exec.execution_id == execution_id:
                    execution = hist_exec
                    break

            if not execution:
                return None

        duration = None
        if execution.end_time:
            duration = (execution.end_time - execution.start_time).total_seconds()
        else:
            duration = (datetime.now() - execution.start_time).total_seconds()

        return {
            "execution_id": execution.execution_id,
            "plan_id": execution.plan_id,
            "session_id": execution.session_id,
            "status": execution.status,
            "current_step": execution.current_step,
            "completed_steps": len(execution.completed_steps),
            "failed_steps": len(execution.failed_steps),
            "duration_seconds": duration,
            "start_time": execution.start_time.isoformat(),
            "end_time": execution.end_time.isoformat() if execution.end_time else None,
        }

    def _get_basic_analysis_template(self) -> Dict[str, Any]:
        """获取基础分析模板"""
        return {
            "name": "基础分析",
            "description": "对目标程序进行基础的静态和动态分析",
            "phases": ["preparation", "initial_analysis"],
            "estimated_time": 60,
        }

    def _get_vulnerability_focused_template(self) -> Dict[str, Any]:
        """获取漏洞focused模板"""
        return {
            "name": "漏洞focused分析",
            "description": "针对特定漏洞类型进行深度分析",
            "phases": ["preparation", "initial_analysis", "vulnerability_verification"],
            "estimated_time": 120,
        }

    def _get_crash_investigation_template(self) -> Dict[str, Any]:
        """获取崩溃调查模板"""
        return {
            "name": "崩溃调查",
            "description": "调查程序崩溃原因和安全影响",
            "phases": ["preparation", "initial_analysis", "deep_investigation"],
            "estimated_time": 180,
        }

    def _get_memory_analysis_template(self) -> Dict[str, Any]:
        """获取内存分析模板"""
        return {
            "name": "内存分析",
            "description": "深度分析内存使用和相关漏洞",
            "phases": ["preparation", "initial_analysis", "deep_investigation"],
            "estimated_time": 240,
        }

    def _get_control_flow_template(self) -> Dict[str, Any]:
        """获取控制流模板"""
        return {
            "name": "控制流分析",
            "description": "分析程序执行流和控制流漏洞",
            "phases": ["initial_analysis", "deep_investigation"],
            "estimated_time": 180,
        }

    def _get_comprehensive_template(self) -> Dict[str, Any]:
        """获取综合分析模板"""
        return {
            "name": "综合分析",
            "description": "全面的安全分析，包含所有检测方法",
            "phases": [
                "preparation",
                "initial_analysis",
                "deep_investigation",
                "vulnerability_verification",
                "exploitation_analysis",
            ],
            "estimated_time": 600,
        }

    def get_strategy_stats(self) -> Dict[str, Any]:
        """获取策略统计信息"""
        return {
            "active_plans": len(self.active_plans),
            "active_executions": len(self.active_executions),
            "execution_history": len(self.execution_history),
            "available_strategies": len(self.strategy_templates),
            "strategy_types": [strategy.value for strategy in DebugStrategy],
        }
