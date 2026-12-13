"""
增强GDB管理器
============

提供GDB调试功能的高级封装，集成AI助手、智能断点和内存分析等增强功能。

主要功能:
- GDB会话管理和生命周期控制
- 集成现有AutoGDB功能
- AI增强调试分析
- 智能断点和内存观察点管理
- 高级内存模式分析
"""

import asyncio
import logging
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


logger = logging.getLogger(__name__)


@dataclass
class GDBSession:
    """GDB会话信息"""

    session_id: str
    binary_path: str
    process_id: Optional[int] = None
    gdb_process: Optional[subprocess.Popen] = None
    temp_dir: str = ""
    created_at: datetime = field(default_factory=datetime.now)
    is_active: bool = True
    breakpoints: Dict[str, Any] = field(default_factory=dict)
    watchpoints: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DebugContext:
    """调试上下文信息"""

    session_id: str
    binary_info: Dict[str, Any] = field(default_factory=dict)
    current_frame: Dict[str, Any] = field(default_factory=dict)
    stack_trace: List[Dict[str, Any]] = field(default_factory=list)
    memory_state: Dict[str, Any] = field(default_factory=dict)
    register_state: Dict[str, Any] = field(default_factory=dict)
    recent_commands: List[str] = field(default_factory=list)


class EnhancedGDBManager:
    """增强GDB管理器"""

    def __init__(self, gdb_path: str = "gdb", config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化增强GDB管理器

        Args:
            gdb_path: GDB可执行文件路径
            config: 管理器配置
        """
        # C-S10 (cycle 21, 对标 semgrep CODE-10122): 按名调用 + cwd=样本
        # temp_dir — Windows 解析按名程序时先查当前目录, 样本目录内恶意
        # gdb.exe 会在分析时被执行。启动前解析为全限定绝对路径。
        if gdb_path and not os.path.isabs(gdb_path) and not Path(gdb_path).exists():
            resolved = shutil.which(gdb_path)
            if resolved:
                gdb_path = resolved
        self.gdb_path = gdb_path
        self.config = config or {}

        # 会话管理
        self.active_sessions: Dict[str, GDBSession] = {}
        self.session_counter = 0

        # 组件初始化
        self.breakpoint_manager = None
        self.memory_analyzer = None
        self.ai_assistant = None
        self.debugging_strategies = None

        # 状态管理
        self.is_initialized = False
        self.temp_base_dir = Path(tempfile.gettempdir()) / "gdb_enhanced"
        self.temp_base_dir.mkdir(exist_ok=True)

        # 性能统计
        self.performance_stats = {
            "total_sessions": 0,
            "successful_debugs": 0,
            "failed_debugs": 0,
            "ai_analyses": 0,
            "breakpoints_set": 0,
            "memory_analyses": 0,
        }

        logger.info("增强GDB管理器初始化完成")

    async def initialize(self) -> bool:
        """
        初始化管理器和所有组件

        Returns:
            初始化是否成功
        """
        try:
            if self.is_initialized:
                return True

            # 验证GDB可用性
            await self._validate_gdb_environment()

            # 初始化组件
            await self._initialize_components()

            self.is_initialized = True
            logger.info("增强GDB管理器初始化成功")
            return True

        except Exception as e:
            logger.error(f"增强GDB管理器初始化失败: {e}")
            return False

    async def _validate_gdb_environment(self) -> None:
        """验证GDB环境"""
        try:
            # 检查GDB版本
            result = await asyncio.create_subprocess_exec(
                self.gdb_path,
                "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await result.communicate()

            if result.returncode != 0:
                raise RuntimeError(f"GDB验证失败: {stderr.decode()}")

            version_info = stdout.decode()
            logger.info(
                f"GDB环境验证成功: {version_info.split()[2] if version_info.split() else 'unknown'}"
            )

        except Exception as e:
            raise RuntimeError(f"GDB环境验证失败: {e}")

    async def _initialize_components(self) -> None:
        """初始化所有增强组件"""
        try:
            # 导入并初始化组件（延迟导入避免循环依赖）
            from .ai_assistant import AIDebuggingAssistant
            from .breakpoint_manager import IntelligentBreakpointManager
            from .debugging_strategies import DebuggingStrategies
            from .memory_analyzer import AdvancedMemoryAnalyzer

            self.breakpoint_manager = IntelligentBreakpointManager(self)
            self.memory_analyzer = AdvancedMemoryAnalyzer(self)
            self.ai_assistant = AIDebuggingAssistant()
            self.debugging_strategies = DebuggingStrategies(self)

            logger.info("所有增强组件初始化完成")

        except Exception as e:
            logger.error(f"组件初始化失败: {e}")
            raise

    async def create_debug_session(
        self,
        binary_path: str,
        args: Optional[List[str]] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> str:
        """
        创建新的调试会话

        Args:
            binary_path: 目标二进制文件路径
            args: 程序参数
            env: 环境变量

        Returns:
            会话ID
        """
        if not self.is_initialized:
            await self.initialize()

        # 验证二进制文件
        if not Path(binary_path).exists():
            raise FileNotFoundError(f"二进制文件不存在: {binary_path}")

        # 生成会话ID
        self.session_counter += 1
        session_id = f"gdb_session_{self.session_counter}_{int(datetime.now().timestamp())}"

        # 创建临时目录
        session_temp_dir = self.temp_base_dir / f"session_{session_id}"
        session_temp_dir.mkdir(exist_ok=True)

        # 创建会话对象
        session = GDBSession(
            session_id=session_id, binary_path=binary_path, temp_dir=str(session_temp_dir)
        )

        # 启动GDB进程
        try:
            gdb_process = await self._start_gdb_process(session, args, env)
            session.gdb_process = gdb_process

            # 注册会话
            self.active_sessions[session_id] = session

            # 更新统计
            self.performance_stats["total_sessions"] += 1

            logger.info(f"调试会话创建成功: {session_id}")
            return session_id

        except Exception as e:
            # 清理失败的会话
            await self._cleanup_session_resources(session)
            raise RuntimeError(f"创建调试会话失败: {e}")

    async def _start_gdb_process(
        self,
        session: GDBSession,
        args: Optional[List[str]] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> subprocess.Popen:
        """启动GDB进程"""
        # 创建GDB初始化脚本
        init_script = Path(session.temp_dir) / "gdb_init.txt"

        with open(init_script, "w", encoding="utf-8") as f:
            f.write("set pagination off\n")
            f.write("set width 0\n")
            f.write("set height 0\n")
            f.write("set confirm off\n")
            f.write("set print pretty on\n")
            f.write("set print array on\n")
            f.write("set print address on\n")
            f.write("set print symbol on\n")
            f.write(f"file {session.binary_path}\n")

            # 设置程序参数
            if args:
                f.write(f"set args {' '.join(args)}\n")

        # 构建GDB命令
        cmd = [
            self.gdb_path,
            "--init-command",
            str(init_script),
            "--interpreter=mi2",  # 使用MI接口
            "--quiet",
        ]

        # 设置环境变量
        process_env = os.environ.copy()
        if env:
            process_env.update(env)

        # 启动进程
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=process_env,
            cwd=session.temp_dir,
        )

        logger.debug(f"GDB进程启动成功: PID {process.pid}")
        return process

    async def execute_gdb_command(
        self, session_id: str, command: str, timeout: float = 30.0
    ) -> Dict[str, Any]:
        """
        执行GDB命令

        Args:
            session_id: 会话ID
            command: GDB命令
            timeout: 超时时间（秒）

        Returns:
            命令执行结果
        """
        session = self.active_sessions.get(session_id)
        if not session or not session.gdb_process:
            raise ValueError(f"无效的会话ID: {session_id}")

        try:
            # 记录命令
            if hasattr(session, "recent_commands"):
                session.recent_commands.append(command)
                if len(session.recent_commands) > 50:  # 限制命令历史
                    session.recent_commands = session.recent_commands[-25:]

            # 发送命令
            command_line = f"{command}\n"
            session.gdb_process.stdin.write(command_line.encode())
            await session.gdb_process.stdin.drain()

            # 读取响应（简化版，实际需要解析MI协议）
            try:
                response = await asyncio.wait_for(
                    session.gdb_process.stdout.readline(), timeout=timeout
                )

                result = {
                    "success": True,
                    "command": command,
                    "response": response.decode().strip(),
                    "timestamp": datetime.now().isoformat(),
                }

                logger.debug(f"GDB命令执行成功: {command}")
                return result

            except TimeoutError:
                raise TimeoutError(f"GDB命令超时: {command}")

        except Exception as e:
            logger.error(f"GDB命令执行失败: {command}, 错误: {e}")
            return {
                "success": False,
                "command": command,
                "error": str(e),
                "timestamp": datetime.now().isoformat(),
            }

    async def set_smart_breakpoints(
        self, session_id: str, vulnerability_hints: List[str], use_ai: bool = True
    ) -> Dict[str, Any]:
        """
        设置智能断点

        Args:
            session_id: 会话ID
            vulnerability_hints: 漏洞提示列表
            use_ai: 是否使用AI辅助

        Returns:
            断点设置结果
        """
        if not self.breakpoint_manager:
            raise RuntimeError("断点管理器未初始化")

        session = self.active_sessions.get(session_id)
        if not session:
            raise ValueError(f"无效的会话ID: {session_id}")

        try:
            result = await self.breakpoint_manager.set_smart_breakpoints(
                session, vulnerability_hints, use_ai
            )

            # 更新统计
            self.performance_stats["breakpoints_set"] += len(result.get("breakpoints", []))

            logger.info(f"智能断点设置完成: {session_id}")
            return result

        except Exception as e:
            logger.error(f"智能断点设置失败: {e}")
            return {"success": False, "error": str(e)}

    async def analyze_heap_patterns(self, session_id: str) -> Dict[str, Any]:
        """
        分析堆内存模式

        Args:
            session_id: 会话ID

        Returns:
            内存分析结果
        """
        if not self.memory_analyzer:
            raise RuntimeError("内存分析器未初始化")

        session = self.active_sessions.get(session_id)
        if not session:
            raise ValueError(f"无效的会话ID: {session_id}")

        try:
            result = await self.memory_analyzer.analyze_heap_patterns(session)

            # 更新统计
            self.performance_stats["memory_analyses"] += 1

            logger.info(f"堆内存分析完成: {session_id}")
            return result

        except Exception as e:
            logger.error(f"堆内存分析失败: {e}")
            return {"success": False, "error": str(e)}

    async def analyze_crash_with_ai(
        self, session_id: str, crash_context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        使用AI分析崩溃

        Args:
            session_id: 会话ID
            crash_context: 崩溃上下文信息

        Returns:
            AI分析结果
        """
        if not self.ai_assistant:
            raise RuntimeError("AI助手未初始化")

        session = self.active_sessions.get(session_id)
        if not session:
            raise ValueError(f"无效的会话ID: {session_id}")

        try:
            # 收集调试上下文
            if not crash_context:
                crash_context = await self._collect_crash_context(session)

            result = await self.ai_assistant.analyze_crash_context(crash_context)

            # 更新统计
            self.performance_stats["ai_analyses"] += 1

            logger.info(f"AI崩溃分析完成: {session_id}")
            return result

        except Exception as e:
            logger.error(f"AI崩溃分析失败: {e}")
            return {"success": False, "error": str(e)}

    async def _collect_crash_context(self, session: GDBSession) -> Dict[str, Any]:
        """收集崩溃上下文信息"""
        context = {
            "session_id": session.session_id,
            "binary_path": session.binary_path,
            "timestamp": datetime.now().isoformat(),
        }

        try:
            # 获取基本信息
            commands = [
                ("info registers", "register_info"),
                ("bt", "backtrace"),
                ("info frame", "frame_info"),
                ("x/32wx $sp", "stack_dump"),
                ("info proc mappings", "memory_mappings"),
            ]

            for cmd, key in commands:
                try:
                    result = await self.execute_gdb_command(session.session_id, cmd, timeout=10.0)
                    if result.get("success"):
                        context[key] = result["response"]
                except Exception as e:
                    context[key] = f"Error: {e}"
                    logger.warning(f"收集上下文信息失败 {cmd}: {e}")

            return context

        except Exception as e:
            logger.error(f"收集崩溃上下文失败: {e}")
            return context

    async def close_session(self, session_id: str) -> bool:
        """
        关闭调试会话

        Args:
            session_id: 会话ID

        Returns:
            关闭是否成功
        """
        session = self.active_sessions.get(session_id)
        if not session:
            logger.warning(f"会话不存在: {session_id}")
            return False

        try:
            # 终止GDB进程
            if session.gdb_process:
                try:
                    session.gdb_process.terminate()
                    await asyncio.sleep(0.5)
                    if session.gdb_process.returncode is None:
                        session.gdb_process.kill()
                except Exception as e:
                    logger.warning(f"终止GDB进程失败: {e}")

            # 清理资源
            await self._cleanup_session_resources(session)

            # 移除会话
            del self.active_sessions[session_id]

            logger.info(f"调试会话关闭成功: {session_id}")
            return True

        except Exception as e:
            logger.error(f"关闭调试会话失败: {e}")
            return False

    async def _cleanup_session_resources(self, session: GDBSession) -> None:
        """清理会话资源"""
        try:
            # 清理临时目录
            if session.temp_dir and Path(session.temp_dir).exists():
                import shutil

                shutil.rmtree(session.temp_dir, ignore_errors=True)

            # 标记会话为非活动
            session.is_active = False

        except Exception as e:
            logger.warning(f"清理会话资源失败: {e}")

    async def get_session_status(self, session_id: str) -> Optional[Dict[str, Any]]:
        """获取会话状态"""
        session = self.active_sessions.get(session_id)
        if not session:
            return None

        return {
            "session_id": session.session_id,
            "binary_path": session.binary_path,
            "process_id": session.process_id,
            "created_at": session.created_at.isoformat(),
            "is_active": session.is_active,
            "breakpoints_count": len(session.breakpoints),
            "watchpoints_count": len(session.watchpoints),
            "gdb_process_alive": session.gdb_process and session.gdb_process.returncode is None,
        }

    def get_manager_status(self) -> Dict[str, Any]:
        """获取管理器状态"""
        return {
            "gdb_path": self.gdb_path,
            "is_initialized": self.is_initialized,
            "active_sessions": len(self.active_sessions),
            "performance_stats": self.performance_stats,
            "components_status": {
                "breakpoint_manager": self.breakpoint_manager is not None,
                "memory_analyzer": self.memory_analyzer is not None,
                "ai_assistant": self.ai_assistant is not None,
                "debugging_strategies": self.debugging_strategies is not None,
            },
        }

    async def shutdown(self) -> None:
        """关闭管理器"""
        logger.info("关闭增强GDB管理器...")

        # 关闭所有会话
        session_ids = list(self.active_sessions.keys())
        for session_id in session_ids:
            await self.close_session(session_id)

        # 重置状态
        self.is_initialized = False

        logger.info("增强GDB管理器已关闭")
