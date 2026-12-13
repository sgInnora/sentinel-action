#!/usr/bin/env python3

"""
混合执行引擎 (Concolic Executor)
===============================

结合具体执行和符号执行的高级技术，提供：
- 具体值引导的符号执行
- 动态符号执行优化
- 路径约束求解和测试用例生成
- 自适应执行策略切换
"""

import asyncio
import json
import logging
import os
import subprocess
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .constraint_solver import Constraint, ConstraintSolver, Z3Solver
from .state_manager import ExecutionState, StateManager
from .symbolic_engine import SymbolicExecutionEngine
from .vulnerability_finder import VulnerabilityFinder


logger = logging.getLogger(__name__)


class ConcolicMode(Enum):
    """混合执行模式"""

    CONCRETE_FIRST = "concrete_first"  # 具体执行优先
    SYMBOLIC_FIRST = "symbolic_first"  # 符号执行优先
    ALTERNATING = "alternating"  # 交替执行
    ADAPTIVE = "adaptive"  # 自适应选择


class ExecutionBackend(Enum):
    """执行后端"""

    GDB = "gdb"
    QEMU = "qemu"
    FRIDA = "frida"
    NATIVE = "native"
    EMULATION = "emulation"


@dataclass
class ConcreteTrace:
    """具体执行轨迹"""

    trace_id: str
    instructions: List[Tuple[int, str]] = field(default_factory=list)  # (address, instruction)
    register_values: List[Dict[str, int]] = field(default_factory=list)
    memory_accesses: List[Tuple[int, str, bytes]] = field(default_factory=list)  # (addr, op, data)
    function_calls: List[Tuple[int, str]] = field(default_factory=list)  # (addr, function)
    execution_time: float = 0.0
    return_value: Optional[int] = None
    crashed: bool = False
    crash_info: Optional[str] = None


@dataclass
class ConcolicInput:
    """混合执行输入"""

    concrete_values: Dict[str, Any] = field(default_factory=dict)
    symbolic_constraints: List[str] = field(default_factory=list)
    input_data: Optional[bytes] = None
    environment_vars: Dict[str, str] = field(default_factory=dict)
    command_line_args: List[str] = field(default_factory=list)


@dataclass
class ConcolicResult:
    """混合执行结果"""

    execution_id: str
    concrete_trace: ConcreteTrace
    symbolic_state: ExecutionState
    generated_inputs: List[ConcolicInput] = field(default_factory=list)
    vulnerabilities_found: List[Any] = field(default_factory=list)
    coverage_info: Dict[str, Any] = field(default_factory=dict)
    execution_statistics: Dict[str, Any] = field(default_factory=dict)


class ConcreteExecutor:
    """具体执行器"""

    def __init__(self, backend: ExecutionBackend = ExecutionBackend.GDB) -> None:
        self.backend = backend
        self.timeout = 30
        self.trace_memory = True
        self.trace_registers = True

    async def execute_with_input(
        self, binary_path: str, input_data: ConcolicInput
    ) -> ConcreteTrace:
        """使用给定输入执行程序"""
        trace_id = f"trace_{int(time.time())}"
        start_time = time.time()

        try:
            if self.backend == ExecutionBackend.GDB:
                trace = await self._execute_with_gdb(binary_path, input_data, trace_id)
            elif self.backend == ExecutionBackend.QEMU:
                trace = await self._execute_with_qemu(binary_path, input_data, trace_id)
            elif self.backend == ExecutionBackend.NATIVE:
                trace = await self._execute_native(binary_path, input_data, trace_id)
            else:
                raise ValueError(f"不支持的执行后端: {self.backend}")

            trace.execution_time = time.time() - start_time

            logger.debug(f"具体执行完成: {trace_id}, 耗时: {trace.execution_time:.2f}s")

            return trace

        except Exception as e:
            logger.error(f"具体执行失败: {e}")
            # 返回空轨迹
            return ConcreteTrace(
                trace_id=trace_id,
                execution_time=time.time() - start_time,
                crashed=True,
                crash_info=str(e),
            )

    async def _execute_with_gdb(
        self, binary_path: str, input_data: ConcolicInput, trace_id: str
    ) -> ConcreteTrace:
        """使用GDB执行程序"""
        trace = ConcreteTrace(trace_id=trace_id)

        # 创建GDB脚本
        gdb_script = await self._create_gdb_script(binary_path, input_data)

        with tempfile.NamedTemporaryFile(mode="w", suffix=".gdb", delete=False) as f:
            f.write(gdb_script)
            script_path = f.name

        try:
            # 执行GDB
            cmd = ["gdb", "-batch", "-x", script_path, binary_path]
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                stdin=asyncio.subprocess.PIPE,
            )

            # 准备输入数据
            stdin_data = input_data.input_data if input_data.input_data else b""

            stdout, stderr = await asyncio.wait_for(
                process.communicate(input=stdin_data), timeout=self.timeout
            )

            # 解析GDB输出
            await self._parse_gdb_output(stdout.decode(), trace)

            if stderr:
                logger.warning(f"GDB stderr: {stderr.decode()}")

        except TimeoutError:
            logger.warning(f"GDB执行超时: {trace_id}")
            trace.crashed = True
            trace.crash_info = "执行超时"
        except Exception as e:
            logger.error(f"GDB执行失败: {e}")
            trace.crashed = True
            trace.crash_info = str(e)
        finally:
            os.unlink(script_path)

        return trace

    async def _create_gdb_script(self, binary_path: str, input_data: ConcolicInput) -> str:
        """创建GDB脚本"""
        script = f"""
set confirm off
set pagination off
set logging file /tmp/gdb_trace_{int(time.time())}.log
set logging on

# 设置断点
break main

# 运行程序
run {" ".join(input_data.command_line_args)}

# 单步执行并记录
set logging file /tmp/gdb_instructions_{int(time.time())}.log
while 1
    x/i $pc
    info registers
    stepi
    if $_exitcode != void
        quit
    end
end
"""
        return script

    async def _parse_gdb_output(self, output: str, trace: ConcreteTrace) -> None:
        """解析GDB输出"""
        lines = output.split("\n")

        for line in lines:
            line = line.strip()

            # 解析指令
            if "=>" in line and "0x" in line:
                try:
                    parts = line.split()
                    addr_str = parts[1].replace(":", "")
                    addr = int(addr_str, 16)
                    instruction = " ".join(parts[2:])
                    trace.instructions.append((addr, instruction))
                except (ValueError, IndexError):
                    continue

            # 解析寄存器值
            elif "rax" in line or "eax" in line:
                reg_values = {}
                # 简化的寄存器解析
                reg_parts = line.split()
                for i in range(0, len(reg_parts) - 1, 2):
                    try:
                        reg_name = reg_parts[i]
                        reg_value = int(reg_parts[i + 1], 16)
                        reg_values[reg_name] = reg_value
                    except (ValueError, IndexError):
                        continue

                if reg_values:
                    trace.register_values.append(reg_values)

    async def _execute_with_qemu(
        self, binary_path: str, input_data: ConcolicInput, trace_id: str
    ) -> ConcreteTrace:
        """使用QEMU执行程序"""
        trace = ConcreteTrace(trace_id=trace_id)

        # QEMU用户模式执行
        cmd = ["qemu-x86_64", "-d", "in_asm,cpu", binary_path] + input_data.command_line_args

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                stdin=asyncio.subprocess.PIPE,
            )

            stdin_data = input_data.input_data if input_data.input_data else b""
            stdout, stderr = await asyncio.wait_for(
                process.communicate(input=stdin_data), timeout=self.timeout
            )

            # 解析QEMU跟踪输出
            await self._parse_qemu_output(stderr.decode(), trace)

        except TimeoutError:
            trace.crashed = True
            trace.crash_info = "QEMU执行超时"
        except Exception as e:
            trace.crashed = True
            trace.crash_info = str(e)

        return trace

    async def _parse_qemu_output(self, output: str, trace: ConcreteTrace) -> None:
        """解析QEMU输出"""
        lines = output.split("\n")

        for line in lines:
            if "0x" in line and ":" in line:
                try:
                    # 解析指令地址
                    addr_part = line.split(":")[0].strip()
                    if "0x" in addr_part:
                        addr = int(addr_part, 16)
                        instruction = line.split(":", 1)[1].strip()
                        trace.instructions.append((addr, instruction))
                except (ValueError, IndexError):
                    continue

    async def _execute_native(
        self, binary_path: str, input_data: ConcolicInput, trace_id: str
    ) -> ConcreteTrace:
        """原生执行程序"""
        trace = ConcreteTrace(trace_id=trace_id)

        # 构建执行命令
        cmd = [binary_path] + input_data.command_line_args

        # 设置环境变量
        env = os.environ.copy()
        env.update(input_data.environment_vars)

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                stdin=asyncio.subprocess.PIPE,
                env=env,
            )

            stdin_data = input_data.input_data if input_data.input_data else b""
            stdout, stderr = await asyncio.wait_for(
                process.communicate(input=stdin_data), timeout=self.timeout
            )

            trace.return_value = process.returncode

            # 原生执行无法获取详细的指令跟踪
            # 但可以记录基本的执行信息
            trace.instructions.append((0, "native_execution_completed"))

        except TimeoutError:
            trace.crashed = True
            trace.crash_info = "原生执行超时"
        except Exception as e:
            trace.crashed = True
            trace.crash_info = str(e)

        return trace


class ConcolicExecutor:
    """混合执行引擎主类"""

    def __init__(self, mode: ConcolicMode = ConcolicMode.ADAPTIVE) -> None:
        self.mode = mode
        self.concrete_executor = ConcreteExecutor()
        self.symbolic_engine = SymbolicExecutionEngine()
        self.constraint_solver = Z3Solver()
        self.vulnerability_finder = VulnerabilityFinder()

        # 执行配置
        self.max_iterations = 100
        self.max_execution_time = 3600  # 1小时
        self.coverage_threshold = 0.8

        # 内部状态
        self.global_coverage: Set[int] = set()
        self.generated_inputs: List[ConcolicInput] = []
        self.execution_count = 0

        logger.info(f"混合执行引擎初始化完成，模式: {mode.value}")

    async def analyze_binary(
        self, binary_path: str, initial_input: Optional[ConcolicInput] = None
    ) -> ConcolicResult:
        """分析二进制文件"""
        start_time = time.time()

        # 加载二进制文件到符号执行引擎
        await self.symbolic_engine.load_binary(binary_path)

        # 初始输入
        if initial_input is None:
            initial_input = ConcolicInput(input_data=b"AAAA")

        # 执行混合分析
        result = await self._concolic_analysis_loop(binary_path, initial_input)

        # 计算总执行时间
        total_time = time.time() - start_time
        result.execution_statistics["total_execution_time"] = total_time
        result.execution_statistics["iterations_completed"] = self.execution_count

        logger.info(f"混合执行分析完成，耗时: {total_time:.2f}s，迭代: {self.execution_count}")

        return result

    async def _concolic_analysis_loop(
        self, binary_path: str, initial_input: ConcolicInput
    ) -> ConcolicResult:
        """混合分析循环"""
        current_input = initial_input
        best_trace = None
        best_symbolic_state = None
        all_vulnerabilities = []

        for iteration in range(self.max_iterations):
            self.execution_count = iteration + 1

            logger.debug(f"开始第 {iteration + 1} 次迭代")

            # 1. 具体执行
            concrete_trace = await self.concrete_executor.execute_with_input(
                binary_path, current_input
            )

            if concrete_trace.crashed:
                logger.info(f"发现崩溃: {concrete_trace.crash_info}")
                # 分析崩溃原因
                crash_vuln = await self._analyze_crash(concrete_trace)
                if crash_vuln:
                    all_vulnerabilities.extend(crash_vuln)

            # 2. 更新覆盖率
            trace_coverage = set(addr for addr, _ in concrete_trace.instructions)
            new_coverage = trace_coverage - self.global_coverage
            self.global_coverage.update(trace_coverage)

            logger.debug(f"新覆盖的基本块: {len(new_coverage)}")

            # 3. 符号执行（基于具体轨迹）
            symbolic_state = await self._symbolic_execution_guided_by_trace(concrete_trace)

            # 4. 漏洞检测
            vulnerabilities = await self.vulnerability_finder.analyze_state(symbolic_state)
            all_vulnerabilities.extend(vulnerabilities)

            # 5. 生成新的测试输入
            new_inputs = await self._generate_new_inputs(symbolic_state, concrete_trace)
            self.generated_inputs.extend(new_inputs)

            # 6. 选择下一个输入
            next_input = await self._select_next_input(new_inputs)

            if next_input is None:
                logger.info("没有新的输入可以探索，分析结束")
                break

            current_input = next_input
            best_trace = concrete_trace
            best_symbolic_state = symbolic_state

            # 7. 检查覆盖率阈值
            current_coverage_ratio = len(self.global_coverage) / 1000.0  # 假设总共1000个基本块
            if current_coverage_ratio >= self.coverage_threshold:
                logger.info(f"达到覆盖率阈值 {self.coverage_threshold:.2%}")
                break

        # 构建结果
        result = ConcolicResult(
            execution_id=f"concolic_{int(time.time())}",
            concrete_trace=best_trace or ConcreteTrace("empty"),
            symbolic_state=best_symbolic_state or ExecutionState(),
            generated_inputs=self.generated_inputs,
            vulnerabilities_found=all_vulnerabilities,
            coverage_info={
                "total_blocks_covered": len(self.global_coverage),
                "coverage_percentage": current_coverage_ratio * 100,
                "unique_inputs_generated": len(self.generated_inputs),
            },
        )

        return result

    async def _symbolic_execution_guided_by_trace(self, trace: ConcreteTrace) -> ExecutionState:
        """基于具体轨迹引导的符号执行"""
        # 创建符号状态
        if trace.instructions:
            initial_addr = trace.instructions[0][0]
        else:
            initial_addr = 0

        symbolic_state = ExecutionState(address=initial_addr)

        # 根据具体轨迹设置符号状态
        for i, (addr, instruction) in enumerate(trace.instructions):
            symbolic_state.step(addr)

            # 根据指令类型更新符号状态
            if "mov" in instruction.lower():
                # 模拟寄存器操作
                symbolic_state.set_register("rax", f"sym_var_{i}", is_symbolic=True)

            elif "call" in instruction.lower():
                # 模拟函数调用
                symbolic_state.push_call_frame(addr, addr + 4)

            elif "ret" in instruction.lower():
                # 模拟函数返回
                symbolic_state.pop_call_frame()

        # 根据寄存器轨迹设置约束
        for reg_snapshot in trace.register_values:
            for reg_name, value in reg_snapshot.items():
                if reg_name in symbolic_state.registers:
                    constraint = f"{reg_name} == {value}"
                    symbolic_state.add_constraint(constraint)

        return symbolic_state

    async def _analyze_crash(self, trace: ConcreteTrace) -> List[Any]:
        """分析崩溃原因"""
        vulnerabilities = []

        if trace.crash_info:
            # 根据崩溃信息推断漏洞类型
            if "segmentation fault" in trace.crash_info.lower():
                vuln = {
                    "type": "segmentation_fault",
                    "severity": "high",
                    "description": "程序发生段错误，可能存在内存访问漏洞",
                    "crash_info": trace.crash_info,
                }
                vulnerabilities.append(vuln)

            elif "timeout" in trace.crash_info.lower():
                vuln = {
                    "type": "infinite_loop",
                    "severity": "medium",
                    "description": "程序执行超时，可能存在无限循环",
                    "crash_info": trace.crash_info,
                }
                vulnerabilities.append(vuln)

        return vulnerabilities

    async def _generate_new_inputs(
        self, symbolic_state: ExecutionState, trace: ConcreteTrace
    ) -> List[ConcolicInput]:
        """生成新的测试输入"""
        new_inputs = []

        # 1. 基于路径约束生成输入
        path_constraints = symbolic_state.get_path_constraints()

        if path_constraints:
            # 否定每个分支条件来生成新的路径
            for i, constraint in enumerate(path_constraints):
                if "==" in constraint:
                    # 创建相反的约束
                    negated_constraint = constraint.replace("==", "!=")

                    # 求解约束
                    constraints_to_solve = path_constraints[:i] + [negated_constraint]
                    solution = await self._solve_constraints(constraints_to_solve)

                    if solution and solution.is_satisfiable:
                        new_input = ConcolicInput()
                        # 将求解结果转换为输入数据
                        if solution.model:
                            input_bytes = await self._model_to_input_bytes(solution.model)
                            new_input.input_data = input_bytes
                        new_inputs.append(new_input)

        # 2. 基于符号变量生成随机输入
        for var_name in symbolic_state.symbolic_variables:
            new_input = ConcolicInput()
            # 生成随机值
            import random

            random_bytes = bytes([random.randint(0, 255) for _ in range(32)])
            new_input.input_data = random_bytes
            new_inputs.append(new_input)

        logger.debug(f"生成了 {len(new_inputs)} 个新输入")

        return new_inputs

    async def _solve_constraints(self, constraints: List[str]) -> Any:
        """求解约束条件"""
        try:
            # 转换为Constraint对象
            constraint_objects = []
            for constraint_str in constraints:
                constraint_obj = Constraint(
                    expression=constraint_str,
                    variables=set(re.findall(r"\b[a-zA-Z_]\w*\b", constraint_str)),
                )
                constraint_objects.append(constraint_obj)

            # 使用约束求解器
            solution = await self.constraint_solver.solve(constraint_objects)
            return solution

        except Exception as e:
            logger.error(f"约束求解失败: {e}")
            return None

    async def _model_to_input_bytes(self, model: Dict[str, Any]) -> bytes:
        """将求解模型转换为输入字节"""
        # 简化实现：将模型值转换为字节
        input_data = bytearray()

        for var_name, value in model.items():
            if isinstance(value, int):
                # 将整数值转换为字节（小端序）
                input_data.extend(value.to_bytes(4, "little"))
            elif isinstance(value, str):
                # 字符串值转换为字节
                input_data.extend(value.encode("utf-8"))

        # 如果没有数据，返回默认值
        if not input_data:
            input_data = b"generated_input"

        return bytes(input_data)

    async def _select_next_input(self, new_inputs: List[ConcolicInput]) -> Optional[ConcolicInput]:
        """选择下一个要执行的输入"""
        if not new_inputs:
            return None

        # 根据模式选择输入
        if self.mode == ConcolicMode.ADAPTIVE:
            # 选择最有潜力的输入（简化策略：选择第一个）
            return new_inputs[0]
        # 随机选择
        import random

        return random.choice(new_inputs)

    async def generate_test_suite(
        self, binary_path: str, target_coverage: float = 0.8
    ) -> List[ConcolicInput]:
        """生成高覆盖率测试套件"""
        result = await self.analyze_binary(binary_path)

        # 过滤出能提供新覆盖的输入
        high_coverage_inputs = []
        current_coverage = set()

        for input_data in result.generated_inputs:
            # 执行输入并检查覆盖率贡献
            trace = await self.concrete_executor.execute_with_input(binary_path, input_data)
            trace_coverage = set(addr for addr, _ in trace.instructions)

            new_coverage = trace_coverage - current_coverage
            if new_coverage:  # 如果有新的覆盖
                high_coverage_inputs.append(input_data)
                current_coverage.update(trace_coverage)

                # 检查是否达到目标覆盖率
                coverage_ratio = len(current_coverage) / 1000.0  # 假设总共1000个基本块
                if coverage_ratio >= target_coverage:
                    break

        logger.info(f"生成了 {len(high_coverage_inputs)} 个高覆盖率测试用例")

        return high_coverage_inputs

    def get_statistics(self) -> Dict[str, Any]:
        """获取执行统计信息"""
        return {
            "execution_count": self.execution_count,
            "global_coverage_size": len(self.global_coverage),
            "generated_inputs_count": len(self.generated_inputs),
            "mode": self.mode.value,
        }


# 便捷函数
async def concolic_analyze(
    binary_path: str,
    initial_input: Optional[bytes] = None,
    mode: ConcolicMode = ConcolicMode.ADAPTIVE,
) -> ConcolicResult:
    """混合执行分析的便捷函数"""
    executor = ConcolicExecutor(mode)

    if initial_input:
        input_obj = ConcolicInput(input_data=initial_input)
    else:
        input_obj = None

    return await executor.analyze_binary(binary_path, input_obj)


async def generate_test_cases(binary_path: str, target_coverage: float = 0.8) -> List[bytes]:
    """生成测试用例的便捷函数"""
    executor = ConcolicExecutor()
    inputs = await executor.generate_test_suite(binary_path, target_coverage)

    return [inp.input_data for inp in inputs if inp.input_data]
